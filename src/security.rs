//! Read-only Defender/Firewall status plus narrowly scoped, explicit actions.
//! No shell interpolation is used for executable paths; firewall operations use
//! netsh's argument vector and Sentinel-owned rule names only.

pub use crate::domain::NetworkStatus;
#[cfg(windows)]
use std::os::windows::process::CommandExt;
use std::process::Command;
#[cfg(windows)]
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x08000000;

#[derive(Clone, Copy, Debug, Default)]
pub struct PersistentModes {
    pub cloudflare_dns: bool,
    pub port_lockdown: bool,
    pub scheduled_scan: bool,
}

fn persistent_policy_path() -> std::path::PathBuf {
    let root = std::env::var_os("ProgramData")
        .map(std::path::PathBuf::from)
        .or_else(|| std::env::var_os("PROGRAMDATA").map(std::path::PathBuf::from))
        .unwrap_or_else(std::env::temp_dir);
    root.join("Sentinel").join("security-policy.ini")
}

pub fn persistent_modes() -> PersistentModes {
    let text = std::fs::read_to_string(persistent_policy_path()).unwrap_or_default();
    let enabled = |key: &str| {
        text.lines().any(|line| {
            let mut pair = line.splitn(2, '=');
            pair.next() == Some(key) && pair.next() == Some("1")
        })
    };
    PersistentModes {
        cloudflare_dns: enabled("cloudflare_dns"),
        port_lockdown: enabled("port_lockdown"),
        scheduled_scan: enabled("scheduled_scan"),
    }
}

#[cfg(windows)]
#[link(name = "Kernel32")]
unsafe extern "system" {
    fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
    fn GetCurrentProcess() -> *mut std::ffi::c_void;
    fn CloseHandle(handle: *mut std::ffi::c_void) -> i32;
}

#[cfg(windows)]
#[link(name = "Advapi32")]
unsafe extern "system" {
    fn OpenProcessToken(
        process_handle: *mut std::ffi::c_void,
        desired_access: u32,
        token_handle: *mut *mut std::ffi::c_void,
    ) -> i32;
    fn GetTokenInformation(
        token_handle: *mut std::ffi::c_void,
        information_class: u32,
        information: *mut std::ffi::c_void,
        information_length: u32,
        return_length: *mut u32,
    ) -> i32;
}

#[cfg(windows)]
#[repr(C)]
struct TokenElevation {
    token_is_elevated: u32,
}

/// True when Sentinel is running with an elevated (administrator) token.
/// Firewall rule changes are silently refused without elevation.
#[cfg(windows)]
pub fn is_elevated() -> bool {
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_ELEVATION_CLASS: u32 = 20;
    unsafe {
        let mut token: *mut std::ffi::c_void = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation = TokenElevation {
            token_is_elevated: 0,
        };
        let mut returned: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TOKEN_ELEVATION_CLASS,
            (&mut elevation as *mut TokenElevation).cast(),
            std::mem::size_of::<TokenElevation>() as u32,
            &mut returned,
        );
        CloseHandle(token);
        ok != 0 && elevation.token_is_elevated != 0
    }
}

#[cfg(not(windows))]
pub fn is_elevated() -> bool {
    false
}

#[cfg(windows)]
pub fn system_binary(relative_path: &str) -> Result<std::path::PathBuf, String> {
    use std::os::windows::ffi::OsStringExt;
    let mut buffer = vec![0u16; 32768];
    let len = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    if len == 0 || len >= buffer.len() {
        return Err("Windows could not locate its system directory.".into());
    }
    Ok(std::ffi::OsString::from_wide(&buffer[..len])
        .into_string()
        .map(std::path::PathBuf::from)
        .map_err(|_| "Windows system directory path is invalid.".to_string())?
        .join(relative_path))
}

fn block_list_path() -> std::path::PathBuf {
    let base = std::env::var_os("APPDATA")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    base.join("Sentinel").join("managed-firewall-blocks.txt")
}

fn ip_block_list_path() -> std::path::PathBuf {
    let base = std::env::var_os("APPDATA")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    base.join("Sentinel").join("managed-firewall-ip-blocks.txt")
}

pub fn managed_block_ips() -> Vec<String> {
    std::fs::read_to_string(ip_block_list_path())
        .map(|text| {
            text.lines()
                .filter(|line| !line.trim().is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn update_ip_block_list(ip: &str, block: bool) -> Result<(), String> {
    let mut ips = managed_block_ips();
    if block {
        if !ips.iter().any(|saved| saved == ip) {
            ips.push(ip.to_owned());
        }
    } else {
        ips.retain(|saved| saved != ip);
    }
    let path = ip_block_list_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("Could not create block list folder: {e}"))?;
    }
    std::fs::write(path, ips.join("\n"))
        .map_err(|e| format!("Could not save managed IP block: {e}"))
}

pub fn managed_block_paths() -> Vec<String> {
    std::fs::read_to_string(block_list_path())
        .map(|s| {
            s.lines()
                .filter(|line| !line.trim().is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn update_block_list(exe: &str, block: bool) -> Result<(), String> {
    let mut paths = managed_block_paths();
    if block {
        if !paths.iter().any(|p| p.eq_ignore_ascii_case(exe)) {
            paths.push(exe.to_owned());
        }
    } else {
        paths.retain(|p| !p.eq_ignore_ascii_case(exe));
    }
    let path = block_list_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("Could not create block list folder: {e}"))?;
    }
    let data = paths.join("\n");
    std::fs::write(path, data).map_err(|e| format!("Could not save managed application block: {e}"))
}

#[derive(Debug, Clone, Default)]
pub struct SecurityStatus {
    pub defender: String,
    pub realtime: String,
    pub tamper: String,
    pub signatures: String,
    pub firewall: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VpnConnection {
    pub name: String,
    pub server: String,
    pub connected: bool,
}

/// Read configured Windows VPN profiles and their current connection state.
/// This reports the OS profile state; it does not claim that all traffic uses
/// the tunnel or that a kill switch is active.
#[cfg(windows)]
pub fn query_vpn_connections() -> Vec<VpnConnection> {
    let script = "$OutputEncoding=[Console]::OutputEncoding=[Text.UTF8Encoding]::new(); $v=@(Get-VpnConnection -ErrorAction SilentlyContinue; Get-VpnConnection -AllUserConnection -ErrorAction SilentlyContinue); $v | Sort-Object Name -Unique | ForEach-Object { '{0}{3}{1}{3}{2}' -f $_.Name,$_.ServerAddress,$_.ConnectionStatus,[char]9 }";
    let executable = match system_binary("WindowsPowerShell\\v1.0\\powershell.exe") {
        Ok(path) => path,
        Err(_) => return Vec::new(),
    };
    let output = match Command::new(executable)
        .creation_flags(CREATE_NO_WINDOW)
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output()
    {
        Ok(output) if output.status.success() => output,
        _ => return Vec::new(),
    };
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| {
            let mut fields = line.trim().splitn(3, '\t');
            let name = fields.next()?.trim();
            let server = fields.next()?.trim();
            let status = fields.next()?.trim();
            if name.is_empty() {
                return None;
            }
            Some(VpnConnection {
                name: name.to_owned(),
                server: server.to_owned(),
                connected: status.eq_ignore_ascii_case("Connected"),
            })
        })
        .collect()
}

#[cfg(not(windows))]
pub fn query_vpn_connections() -> Vec<VpnConnection> {
    Vec::new()
}

/// Connect or disconnect an existing Windows VPN profile by its exact name.
#[cfg(windows)]
pub fn set_vpn_connection(name: &str, connect: bool) -> String {
    if name.trim().is_empty() || name.chars().any(|c| matches!(c, '\r' | '\n' | '\0')) {
        return "Invalid VPN profile name.".into();
    }
    let rasdial = match system_binary("rasdial.exe") {
        Ok(path) => path,
        Err(error) => return format!("Could not locate Windows VPN client: {error}"),
    };
    let mut command = Command::new(rasdial);
    command.creation_flags(CREATE_NO_WINDOW);
    command.arg(name);
    if !connect {
        command.arg("/disconnect");
    }
    match command.output() {
        Ok(output) if output.status.success() => format!(
            "{} VPN profile '{}'{}.",
            if connect { "Connected" } else { "Disconnected" },
            name,
            if connect {
                "; verify Windows routes and kill-switch settings"
            } else {
                ""
            }
        ),
        Ok(output) => {
            let detail = String::from_utf8_lossy(&output.stdout).trim().to_owned();
            let detail = if detail.is_empty() {
                String::from_utf8_lossy(&output.stderr).trim().to_owned()
            } else {
                detail
            };
            format!(
                "Could not {} VPN profile '{}': {}",
                if connect { "connect" } else { "disconnect" },
                name,
                if detail.is_empty() {
                    "Windows VPN client returned an error"
                } else {
                    &detail
                }
            )
        }
        Err(error) => format!("Could not start Windows VPN client: {error}"),
    }
}

#[cfg(windows)]
pub fn open_vpn_settings() -> Result<(), String> {
    Command::new("cmd.exe")
        .creation_flags(CREATE_NO_WINDOW)
        .args(["/c", "start", "", "ms-settings:network-vpn"])
        .spawn()
        .map(|_| ())
        .map_err(|error| format!("Could not open Windows VPN settings: {error}"))
}

#[cfg(windows)]
pub fn open_windows_security() -> Result<(), String> {
    Command::new("cmd.exe")
        .creation_flags(CREATE_NO_WINDOW)
        .args(["/c", "start", "", "windowsdefender:"])
        .spawn()
        .map(|_| ())
        .map_err(|error| format!("Could not open Windows Security: {error}"))
}

fn startup_shortcut_path() -> Option<std::path::PathBuf> {
    std::env::var_os("APPDATA").map(|app_data| {
        std::path::PathBuf::from(app_data)
            .join("Microsoft")
            .join("Windows")
            .join("Start Menu")
            .join("Programs")
            .join("Startup")
            .join("Lotts Labs Widget.lnk")
    })
}

fn startup_opt_out_path() -> Option<std::path::PathBuf> {
    std::env::var_os("APPDATA").map(|app_data| {
        std::path::PathBuf::from(app_data)
            .join("Sentinel")
            .join("startup-disabled")
    })
}

pub fn launch_at_startup_enabled() -> bool {
    startup_shortcut_path().is_some_and(|path| path.is_file())
}

pub fn launch_at_startup_disabled_by_user() -> bool {
    startup_opt_out_path().is_some_and(|path| path.is_file())
}

#[cfg(windows)]
pub fn set_launch_at_startup(enabled: bool) -> Result<(), String> {
    let shortcut = startup_shortcut_path()
        .ok_or_else(|| "Could not locate the current user's Startup folder.".to_string())?;
    if !enabled {
        let remove_shortcut = match std::fs::remove_file(shortcut) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(format!(
                "Could not remove the Lotts Labs startup shortcut: {error}"
            )),
        };
        remove_shortcut?;
        if let Some(opt_out) = startup_opt_out_path() {
            if let Some(parent) = opt_out.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|error| format!("Could not save the startup preference: {error}"))?;
            }
            std::fs::write(opt_out, b"disabled")
                .map_err(|error| format!("Could not save the startup preference: {error}"))?;
        }
        return Ok(());
    }

    let executable =
        std::env::current_exe().map_err(|error| format!("Could not locate Lotts Labs: {error}"))?;
    let powershell = system_binary("WindowsPowerShell\\v1.0\\powershell.exe")?;
    let script = r#"$ErrorActionPreference='Stop'
$link=$env:SENTINEL_STARTUP_LINK
New-Item -ItemType Directory -Path (Split-Path -Parent $link) -Force | Out-Null
$shell=New-Object -ComObject WScript.Shell
$shortcut=$shell.CreateShortcut($link)
$shortcut.TargetPath=$env:SENTINEL_EXE
$shortcut.Arguments='--compact'
$shortcut.WorkingDirectory=Split-Path -Parent $env:SENTINEL_EXE
$shortcut.IconLocation=$env:SENTINEL_EXE + ',0'
$shortcut.Save()"#;
    let output = Command::new(powershell)
        .creation_flags(CREATE_NO_WINDOW)
        .env("SENTINEL_STARTUP_LINK", &shortcut)
        .env("SENTINEL_EXE", &executable)
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output()
        .map_err(|error| format!("Could not create the Lotts Labs startup shortcut: {error}"))?;
    if !output.status.success() || !shortcut.is_file() {
        let detail = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(if detail.is_empty() {
            "Windows did not create the Lotts Labs startup shortcut.".into()
        } else {
            format!("Could not create the Lotts Labs startup shortcut: {detail}")
        });
    }
    if let Some(app_data) = std::env::var_os("APPDATA") {
        let old_shortcut = std::path::PathBuf::from(app_data)
            .join("Microsoft")
            .join("Windows")
            .join("Start Menu")
            .join("Programs")
            .join("Startup")
            .join("Sentinel Widget.lnk");
        let _ = std::fs::remove_file(old_shortcut);
    }
    if let Some(opt_out) = startup_opt_out_path() {
        let _ = std::fs::remove_file(opt_out);
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn set_vpn_connection(_name: &str, _connect: bool) -> String {
    "Windows VPN controls are available only on Windows.".into()
}

#[cfg(not(windows))]
pub fn open_vpn_settings() -> Result<(), String> {
    Err("Windows VPN settings are available only on Windows.".into())
}

#[cfg(not(windows))]
pub fn open_windows_security() -> Result<(), String> {
    Err("Windows Security is available only on Windows.".into())
}

#[cfg(not(windows))]
pub fn set_launch_at_startup(_enabled: bool) -> Result<(), String> {
    Err("Automatic startup is available only on Windows.".into())
}

/// Windows connectivity state; this reads the OS network profile and needs no
/// internet access, so local process monitoring remains available offline.
#[cfg(windows)]
pub fn query_network_status() -> NetworkStatus {
    let script = "$ErrorActionPreference='Stop'; try { $p=@(Get-NetConnectionProfile -ErrorAction Stop); if ($p.Count -eq 0) { 'OFFLINE' } else { $c=@($p | ForEach-Object { $_.IPv4Connectivity; $_.IPv6Connectivity }); if ($c -contains 'Internet') { 'INTERNET' } elseif ($c -contains 'LocalNetwork' -or $c -contains 'Subnet' -or $c -contains 'NoTraffic') { 'LOCAL' } else { 'OFFLINE' } } } catch { 'UNKNOWN' }";
    let executable = match system_binary("WindowsPowerShell\\v1.0\\powershell.exe") {
        Ok(path) => path,
        Err(_) => return NetworkStatus::Unknown,
    };
    let output = Command::new(executable)
        .creation_flags(CREATE_NO_WINDOW)
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output();
    match output {
        Ok(output) if output.status.success() => {
            match String::from_utf8_lossy(&output.stdout).trim() {
                "INTERNET" => NetworkStatus::Internet,
                "LOCAL" => NetworkStatus::LocalOnly,
                "OFFLINE" => NetworkStatus::Offline,
                _ => NetworkStatus::Unknown,
            }
        }
        _ => NetworkStatus::Unknown,
    }
}

#[cfg(not(windows))]
pub fn query_network_status() -> NetworkStatus {
    NetworkStatus::Unknown
}

/// Keep essential Windows processes and Sentinel itself out of the end-task UI.
pub fn process_can_be_terminated(pid: u32, name: &str, _exe: &str, sentinel_pid: u32) -> bool {
    if pid <= 4 || pid == sentinel_pid {
        return false;
    }
    let name = name.to_ascii_lowercase();
    !matches!(
        name.as_str(),
        "system"
            | "registry"
            | "smss.exe"
            | "csrss.exe"
            | "wininit.exe"
            | "winlogon.exe"
            | "services.exe"
            | "lsass.exe"
            | "svchost.exe"
            | "fontdrvhost.exe"
            | "dwm.exe"
    )
}

/// True for built-in Windows system executables (e.g. cmd.exe, powershell.exe in System32).
/// We terminate rogue instances of these rather than adding a machine-wide firewall block on the binary itself.
pub fn is_windows_system_binary(exe: &str) -> bool {
    let normalized = exe.to_ascii_lowercase().replace('/', "\\");
    normalized.contains(":\\windows\\system32\\")
        || normalized.contains(":\\windows\\syswow64\\")
        || normalized.contains(":\\windows\\winsxs\\")
}

#[cfg(windows)]
fn run_elevated_program(executable: &std::path::Path, args: &[String]) -> Result<(), String> {
    let powershell = system_binary("WindowsPowerShell\\v1.0\\powershell.exe")?;
    let quote_ps = |value: &str| format!("'{}'", value.replace('\'', "''"));
    let arguments = args
        .iter()
        .map(|arg| quote_ps(arg))
        .collect::<Vec<_>>()
        .join(",");
    let script = format!(
        "$ErrorActionPreference='Stop'; $p=Start-Process -FilePath {} -ArgumentList @({arguments}) -Verb RunAs -Wait -PassThru; exit $p.ExitCode",
        quote_ps(&executable.to_string_lossy())
    );
    let output = Command::new(powershell)
        .creation_flags(CREATE_NO_WINDOW)
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .map_err(|error| format!("Could not request administrator permission: {error}"))?;
    if output.status.success() {
        Ok(())
    } else {
        let detail = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        if detail.to_lowercase().contains("canceled") || detail.to_lowercase().contains("cancelled")
        {
            Err("Administrator permission was cancelled (UAC).".into())
        } else {
            Err(if detail.is_empty() {
                "Administrator task failed.".into()
            } else {
                detail
            })
        }
    }
}

/// Forcefully terminate an offending process and its child process tree.
/// Works for user-session processes without elevation, and falls back to UAC
/// if `allow_uac` is true and access is denied.
#[cfg(windows)]
pub fn terminate_process_tree_with_elevation(
    pid: u32,
    name: &str,
    exe: &str,
    sentinel_pid: u32,
    allow_uac: bool,
) -> Result<String, String> {
    if !process_can_be_terminated(pid, name, exe, sentinel_pid) {
        return Err(
            "Refusing to terminate a protected system process or Lotts Labs itself.".into(),
        );
    }
    let executable = system_binary("taskkill.exe")?;
    let output = Command::new(&executable)
        .creation_flags(CREATE_NO_WINDOW)
        .args(["/F", "/PID", &pid.to_string(), "/T"])
        .output()
        .map_err(|e| format!("Failed to invoke taskkill: {e}"))?;
    if output.status.success() {
        return Ok(format!(
            "Stopped {name} (PID {pid}) and its child process tree."
        ));
    }
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let detail = if !stderr.is_empty() { stderr } else { stdout };
    let still_same_process = if allow_uac && !is_elevated() {
        let process_id = Pid::from_u32(pid);
        let mut sys = System::new();
        sys.refresh_processes_specifics(
            ProcessesToUpdate::Some(&[process_id]),
            true,
            ProcessRefreshKind::new().with_exe(UpdateKind::OnlyIfNotSet),
        );
        sys.process(process_id).is_some_and(|process| {
            let actual_name = process.name().to_string_lossy();
            let actual_exe = process
                .exe()
                .map(|path| path.to_string_lossy().to_string())
                .unwrap_or_default();
            actual_name.eq_ignore_ascii_case(name)
                && !exe.is_empty()
                && actual_exe.eq_ignore_ascii_case(exe)
        })
    } else {
        false
    };
    if still_same_process {
        let args = [
            "/F".to_string(),
            "/PID".into(),
            pid.to_string(),
            "/T".into(),
        ];
        match run_elevated_program(&executable, &args) {
            Ok(()) => {
                return Ok(format!(
                    "Stopped {name} (PID {pid}) with administrator permission."
                ));
            }
            Err(error) => return Err(error),
        }
    }
    Err(if detail.is_empty() {
        format!("Could not stop PID {pid} (access denied or already exited).")
    } else {
        detail
    })
}

#[cfg(windows)]
pub fn terminate_process_tree(
    pid: u32,
    name: &str,
    exe: &str,
    sentinel_pid: u32,
) -> Result<String, String> {
    terminate_process_tree_with_elevation(pid, name, exe, sentinel_pid, false)
}

#[cfg(not(windows))]
pub fn terminate_process_tree_with_elevation(
    _pid: u32,
    _name: &str,
    _exe: &str,
    _sentinel_pid: u32,
    _allow_uac: bool,
) -> Result<String, String> {
    Err("Process tree termination is available only on Windows.".into())
}

#[cfg(not(windows))]
pub fn terminate_process_tree(
    _pid: u32,
    _name: &str,
    _exe: &str,
    _sentinel_pid: u32,
) -> Result<String, String> {
    Err("Process tree termination is available only on Windows.".into())
}

#[cfg(windows)]
pub fn query_status() -> SecurityStatus {
    let script = "$ErrorActionPreference='Stop'; $d=$null; try { $d=Get-MpComputerStatus } catch {}; $f=Get-NetFirewallProfile; $av=''; $rt=''; $tp=''; $age=''; if ($null -ne $d) { $av=$d.AntivirusEnabled; $rt=$d.RealTimeProtectionEnabled; $tp=$d.IsTamperProtected; $age=$d.AntivirusSignatureAge }; Write-Output ('SENTINEL|' + $av + '|' + $rt + '|' + $tp + '|' + $age + '|' + (@($f | ForEach-Object { $_.Name + ':' + $_.Enabled }) -join ','))";
    let executable = match system_binary("WindowsPowerShell\\v1.0\\powershell.exe") {
        Ok(path) => path,
        Err(error) => return status_unavailable(&error),
    };
    let out = Command::new(executable)
        .creation_flags(CREATE_NO_WINDOW)
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output();
    match out {
        Ok(out) if out.status.success() => {
            let line = String::from_utf8_lossy(&out.stdout);
            let fields: Vec<_> = line.trim().split('|').collect();
            if fields.len() != 6 || fields[0] != "SENTINEL" {
                return status_unavailable("Could not parse Windows security status");
            }
            SecurityStatus {
                defender: bool_text(fields[1]),
                realtime: bool_text(fields[2]),
                tamper: bool_text(fields[3]),
                signatures: fields[4]
                    .parse::<u32>()
                    .map(|age| format!("{age} day(s) old"))
                    .unwrap_or_else(|_| "Unknown".into()),
                firewall: fields[5].replace("True", "On").replace("False", "Off"),
            }
        }
        Ok(out) => status_unavailable(&String::from_utf8_lossy(&out.stderr)),
        Err(e) => status_unavailable(&e.to_string()),
    }
}

#[cfg(not(windows))]
pub fn query_status() -> SecurityStatus {
    status_unavailable("Windows-only integration")
}

fn status_unavailable(reason: &str) -> SecurityStatus {
    let reason = if reason.trim().is_empty() {
        "Command failed"
    } else {
        reason.trim()
    };
    SecurityStatus {
        defender: format!("Unavailable: {reason}"),
        realtime: "Unknown".into(),
        tamper: "Unknown".into(),
        signatures: "Unknown".into(),
        firewall: "Unknown".into(),
    }
}

#[cfg(windows)]
fn bool_text(v: &str) -> String {
    match v.trim() {
        "True" => "On".into(),
        "False" => "Off".into(),
        _ => "Unknown".into(),
    }
}

pub fn start_quick_scan() -> String {
    #[cfg(windows)]
    {
        let script = "Start-MpScan -ScanType QuickScan -ErrorAction Stop; Write-Output 'Microsoft Defender quick scan started.'";
        match run_elevated_powershell(script) {
            Ok(_) => "Microsoft Defender quick scan started. See Windows Security for its results."
                .into(),
            Err(error) => format!("Defender scan could not start: {error}"),
        }
    }
    #[cfg(not(windows))]
    {
        "Defender scanning is available only on Windows.".into()
    }
}

/// Run a PowerShell script directly when elevated, or via a single UAC-elevated
/// `Start-Process -Verb RunAs -Wait` wrapper when running as a standard user.
#[cfg(windows)]
fn run_elevated_powershell(script: &str) -> Result<String, String> {
    let powershell = system_binary("WindowsPowerShell\\v1.0\\powershell.exe")?;
    let checked_script = format!(
        "$ErrorActionPreference='Stop'; try {{\n{script}\n}} catch {{ [Console]::Error.WriteLine($_.Exception.Message); exit 1 }}"
    );
    if is_elevated() {
        let out = Command::new(&powershell)
            .creation_flags(CREATE_NO_WINDOW)
            .args(["-NoProfile", "-NonInteractive", "-Command", &checked_script])
            .output()
            .map_err(|e| format!("Failed to run PowerShell: {e}"))?;
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        if out.status.success() {
            Ok(if !stdout.is_empty() { stdout } else { stderr })
        } else {
            Err(if !stderr.is_empty() { stderr } else { stdout })
        }
    } else {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let temp = std::env::temp_dir();
        let script_path = temp.join(format!("sentinel-elev-{stamp}.ps1"));
        let out_path = temp.join(format!("sentinel-elev-{stamp}.out"));
        let out_literal = out_path.display().to_string().replace('\'', "''");
        let wrapped = format!(
            "$ErrorActionPreference='Stop'\r\n\
             try {{\r\n\
               $__result = & {{\r\n{script}\r\n}} 2>&1 | Out-String\r\n\
               [System.IO.File]::WriteAllText('{out_literal}', $__result, [System.Text.UTF8Encoding]::new($false))\r\n\
             }} catch {{\r\n\
               [System.IO.File]::WriteAllText('{out_literal}', ('ERROR: ' + $_.Exception.Message), [System.Text.UTF8Encoding]::new($false))\r\n\
               exit 1\r\n\
             }}\r\n"
        );
        std::fs::write(&script_path, wrapped)
            .map_err(|e| format!("Could not stage elevated script: {e}"))?;
        let launch_cmd = "$ErrorActionPreference='Stop'; \
            $psArgs = '-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File \"' + $env:SENTINEL_SCRIPT + '\"'; \
            $p = Start-Process -FilePath $env:SENTINEL_PS -ArgumentList $psArgs -Verb RunAs -Wait -PassThru; \
            exit $p.ExitCode";
        let res = Command::new(&powershell)
            .creation_flags(CREATE_NO_WINDOW)
            .env("SENTINEL_PS", &powershell)
            .env("SENTINEL_SCRIPT", &script_path)
            .args(["-NoProfile", "-NonInteractive", "-Command", launch_cmd])
            .output();
        let output_text = std::fs::read_to_string(&out_path).unwrap_or_default();
        let _ = std::fs::remove_file(&script_path);
        let _ = std::fs::remove_file(&out_path);
        match res {
            Ok(out) if out.status.success() && !output_text.starts_with("ERROR:") => {
                Ok(output_text.trim().to_string())
            }
            Ok(out) => {
                let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                if err.to_lowercase().contains("canceled")
                    || err.to_lowercase().contains("cancelled")
                {
                    Err("Administrator permission was cancelled (UAC).".into())
                } else {
                    Err(if !output_text.trim().is_empty() {
                        output_text.trim().to_string()
                    } else if !err.is_empty() {
                        err
                    } else {
                        "Elevated command failed or was cancelled.".into()
                    })
                }
            }
            Err(e) => Err(format!("Could not request elevation: {e}")),
        }
    }
}

#[cfg(windows)]
fn update_persistent_modes_script(modes: PersistentModes) -> String {
    const ENFORCER: &str = r#"$ErrorActionPreference = 'Stop'
$root = Join-Path $env:ProgramData 'Sentinel'
$config = Join-Path $root 'security-policy.ini'
$settings = @(Get-Content -LiteralPath $config -ErrorAction Stop)
if ($settings -contains 'cloudflare_dns=1') {
    $changed = $false
    $adapters = @(Get-NetAdapter -ErrorAction Stop | Where-Object { $_.Status -eq 'Up' -and $_.HardwareInterface })
    foreach ($adapter in $adapters) {
        $v4 = @('1.1.1.2','1.0.0.2')
        $current4 = @((Get-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses)
        if (($current4 -join ',') -ne ($v4 -join ',')) { Set-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -ServerAddresses $v4 -ErrorAction Stop; $changed = $true }
        $v6 = @('2606:4700:4700::1112','2606:4700:4700::1002')
        try {
            $current6 = @((Get-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -AddressFamily IPv6 -ErrorAction SilentlyContinue).ServerAddresses)
            if (($current6 -join ',') -ne ($v6 -join ',')) { Set-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -ServerAddresses $v6 -ErrorAction Stop; $changed = $true }
        } catch {}
    }
    if (Get-Command Add-DnsClientDohServerAddress -ErrorAction SilentlyContinue) {
        foreach ($server in @('1.1.1.2','1.0.0.2')) {
            $known = @(Get-DnsClientDohServerAddress -ErrorAction Stop | Where-Object { $_.ServerAddress -eq $server -and $_.DohTemplate -eq 'https://security.cloudflare-dns.com/dns-query' })
            if ($known.Count -eq 0) { Add-DnsClientDohServerAddress -ServerAddress $server -DohTemplate 'https://security.cloudflare-dns.com/dns-query' -AllowFallbackToUdp $true -AutoUpgrade $true -ErrorAction Stop | Out-Null }
            $verified = @(Get-DnsClientDohServerAddress -ErrorAction Stop | Where-Object { $_.ServerAddress -eq $server -and $_.DohTemplate -eq 'https://security.cloudflare-dns.com/dns-query' })
            if ($verified.Count -eq 0) { throw "Windows did not retain the DoH mapping for $server." }
        }
    }
    if ($changed) { Clear-DnsClientCache }
}
if ($settings -contains 'port_lockdown=1') {
    $profiles = @(Get-NetFirewallProfile -ErrorAction Stop)
    if (@($profiles | Where-Object { -not $_.Enabled -or $_.DefaultInboundAction -ne 'Block' }).Count -gt 0) {
        Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True -DefaultInboundAction Block -AllowUnicastResponseToMulticast False -ErrorAction Stop
    }
}
if ($settings -contains 'scheduled_scan=1') {
    try { Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction Stop } catch {}
    $lastScan = Join-Path $root 'last-scheduled-scan.txt'
    $today = (Get-Date).ToString('yyyy-MM-dd')
    $alreadyScanned = (Test-Path -LiteralPath $lastScan) -and ((Get-Content -LiteralPath $lastScan -Raw).Trim() -eq $today)
    if (-not $alreadyScanned) {
        Start-MpScan -ScanType QuickScan -ErrorAction Stop
        [System.IO.File]::WriteAllText($lastScan, $today, [System.Text.UTF8Encoding]::new($false))
    }
}"#;

    let mut script = String::from(
        "$ErrorActionPreference='Stop'\n$root=Join-Path $env:ProgramData 'Sentinel'\nNew-Item -ItemType Directory -Path $root -Force | Out-Null\n$config=Join-Path $root 'security-policy.ini'\n",
    );
    script.push_str(&format!(
        "@('cloudflare_dns={}', 'port_lockdown={}', 'scheduled_scan={}') | Set-Content -LiteralPath $config -Encoding ASCII\n",
        u8::from(modes.cloudflare_dns),
        u8::from(modes.port_lockdown),
        u8::from(modes.scheduled_scan)
    ));
    script.push_str("$enforcer=Join-Path $root 'enforce-policy.ps1'\n$body=@'\n");
    script.push_str(ENFORCER);
    script.push_str("\n'@\nSet-Content -LiteralPath $enforcer -Value $body -Encoding UTF8\n");
    if modes.cloudflare_dns || modes.port_lockdown || modes.scheduled_scan {
        script.push_str(
            "$task='Sentinel Persistent Security Policy'\n\
             $ps=Join-Path $env:WINDIR 'System32\\WindowsPowerShell\\v1.0\\powershell.exe'\n\
             $taskArgs='-NoProfile -NonInteractive -ExecutionPolicy Bypass -File ' + [char]34 + $enforcer + [char]34\n\
             $action=New-ScheduledTaskAction -Execute $ps -Argument $taskArgs\n\
             $trigger=New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 5) -RepetitionDuration (New-TimeSpan -Days 3650)\n\
             $principal=New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest\n\
             $settings=New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 5)\n\
             Register-ScheduledTask -TaskName $task -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null\n\
             Start-ScheduledTask -TaskName $task\n\
             Write-Output 'Persistent Sentinel security policy saved and scheduled.'\n",
        );
    } else {
        script.push_str(
            "Unregister-ScheduledTask -TaskName 'Sentinel Persistent Security Policy' -Confirm:$false -ErrorAction SilentlyContinue\nWrite-Output 'Persistent Sentinel security policy disabled.'\n",
        );
    }
    script
}

#[cfg(windows)]
pub fn set_scheduled_scan(enabled: bool) -> String {
    let mut modes = persistent_modes();
    modes.scheduled_scan = enabled;
    let script = update_persistent_modes_script(modes);
    match run_elevated_powershell(&script) {
        Ok(_) if enabled => {
            "Continuous Defender monitoring is enabled, with one quick scan per day.".into()
        }
        Ok(_) => "Scheduled Defender quick scans are disabled.".into(),
        Err(error) => format!("Could not update scheduled scanning: {error}"),
    }
}

#[cfg(not(windows))]
pub fn set_scheduled_scan(_enabled: bool) -> String {
    "Scheduled Defender scanning is available only on Windows.".into()
}

/// Explicit, user-confirmed hardening: enable Windows Firewall on every
/// profile with an inbound-block default and request core Defender protections.
/// Tamper protection or a third-party antivirus may reject parts of this.
pub fn harden_windows() -> String {
    #[cfg(windows)]
    {
        let script = r#"$ErrorActionPreference='Continue'
$out=@()
try {
    Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True -DefaultInboundAction Block -ErrorAction Stop
    $out += 'Firewall: all profiles enabled with inbound default block'
} catch { $out += ('Firewall: ' + $_.Exception.Message) }
try {
    # EnableNetworkProtection accepts the Defender enum values (0=Disabled, 1=Enabled, 2=AuditMode); "Block" is not a valid value for this parameter.
    Set-MpPreference -DisableRealtimeMonitoring $false -DisableBehaviorMonitoring $false -DisableScriptScanning $false -DisableIOAVProtection $false -PUAProtection 1 -EnableNetworkProtection 1 -MAPSReporting Advanced -SubmitSamplesConsent SendSafeSamples -ErrorAction Stop
    $out += 'Defender: real-time, behavior, script, network and PUA protection requested'
} catch { $out += ('Defender: ' + $_.Exception.Message) }
try {
    Add-MpPreference -AttackSurfaceReductionRules_Ids 'D4F940AB-401B-4EFC-AADC-AD5F3C50688A','3B576869-A4EC-4529-8536-B80A7769E899','D3E037E1-3EB8-44C8-A917-57927947596D','5BEB7EFE-FD9A-4556-801D-275E5FFC04CC','BE9BA2D9-53EA-4CDC-84E5-9B1EEEE46550','92E97FA1-2EDF-4476-BDD6-9DD0B4DDDC7B','7674BA52-37EB-4A4F-A9A1-F0F9A1619A2C','26190899-1602-49E8-8B27-EB1D0A1CE869' -AttackSurfaceReductionRules_Actions Enabled -ErrorAction Stop
    $out += 'ASR: Office, script, email and PDF child-process rules enabled'
} catch { $out += ('ASR: ' + $_.Exception.Message) }
$out -join '; '"#;
        match run_elevated_powershell(script) {
            Ok(text) if !text.is_empty() => text,
            Ok(_) => "Windows protection hardening applied. Check status above.".into(),
            Err(err) => format!("Hardening could not complete: {err}"),
        }
    }
    #[cfg(not(windows))]
    {
        "Windows hardening is available only on Windows.".into()
    }
}

#[cfg(windows)]
pub fn relaunch_as_admin() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("Could not locate Lotts Labs: {e}"))?;
    let workdir = std::env::current_dir().unwrap_or_else(|_| {
        exe.parent()
            .map(std::path::Path::to_path_buf)
            .unwrap_or_else(|| std::path::PathBuf::from("."))
    });
    let executable = system_binary("WindowsPowerShell\\v1.0\\powershell.exe")?;
    let result = Command::new(executable)
        .creation_flags(CREATE_NO_WINDOW)
        .env("SENTINEL_EXE", exe)
        .env("SENTINEL_DIR", workdir)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Start-Process -FilePath $env:SENTINEL_EXE -WorkingDirectory $env:SENTINEL_DIR -Verb RunAs",
        ])
        .output()
        .map_err(|e| format!("Could not request administrator launch: {e}"))?;
    if result.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&result.stderr).trim().to_owned())
    }
}

#[cfg(not(windows))]
pub fn relaunch_as_admin() -> Result<(), String> {
    Err("Administrator relaunch is available only on Windows.".into())
}

fn rule_id(exe: &str) -> String {
    // Stable FNV-1a over a normalized path, to identify only this app's rules.
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in exe.to_lowercase().replace('/', "\\").bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("{hash:016x}")
}

#[cfg(windows)]
fn powershell_literal(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

#[cfg(windows)]
pub fn set_firewall_block(exe: &str, block: bool) -> String {
    let path = std::path::Path::new(exe);
    if !path.is_absolute() || (block && !path.is_file()) {
        return "Refusing firewall rule: executable path is missing or not an absolute file path."
            .into();
    }
    let id = rule_id(exe);
    let exe_ps = powershell_literal(exe);
    let script = if block {
        format!(
            "$exe={exe_ps}; $names=@('Sentinel-{id}-Inbound','Sentinel-{id}-Outbound');\n\
             foreach ($name in $names) {{ Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue }}\n\
             try {{ New-NetFirewallRule -DisplayName $names[0] -Direction Inbound -Program $exe -Action Block -Profile Any -Enabled True -ErrorAction Stop | Out-Null; New-NetFirewallRule -DisplayName $names[1] -Direction Outbound -Program $exe -Action Block -Profile Any -Enabled True -ErrorAction Stop | Out-Null; $count=@($names | ForEach-Object {{ Get-NetFirewallRule -DisplayName $_ -ErrorAction SilentlyContinue }}).Count; if ($count -ne 2) {{ throw 'Windows did not retain both application firewall rules.' }} }} catch {{ foreach ($name in $names) {{ Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue }}; throw }}\n\
             Write-Output 'Lotts Labs added inbound and outbound block rules.'"
        )
    } else {
        format!(
            "$names=@('Sentinel-{id}-Inbound','Sentinel-{id}-Outbound'); foreach ($name in $names) {{ Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction Stop }}; Write-Output 'Sentinel removed its inbound and outbound application rules.'"
        )
    };
    match run_elevated_powershell(&script) {
        Ok(_) => {
            match update_block_list(exe, block) {
                Ok(()) if block => format!("Lotts Labs added inbound and outbound block rules for {exe}."),
                Ok(()) => "Lotts Labs removed its inbound and outbound block rules for this app.".into(),
                Err(error) => format!("Firewall rules were updated, but Lotts Labs could not save its managed block list: {error}"),
            }
        }
        Err(error) => format!("Application firewall update failed: {error}"),
    }
}

#[cfg(windows)]
pub fn set_firewall_ip_block(ip_text: &str, block: bool) -> String {
    let ip: std::net::IpAddr = match ip_text.parse() {
        Ok(ip) => ip,
        Err(_) => return "Refusing firewall rule: the peer is not a valid IP address.".into(),
    };
    let ip = ip.to_string();
    let id = rule_id(&ip);
    let ip_ps = powershell_literal(&ip);
    let script = if block {
        format!(
            "$ip={ip_ps}; $names=@('Sentinel-IP-{id}-Inbound','Sentinel-IP-{id}-Outbound');\n\
             foreach ($name in $names) {{ Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue }}\n\
             try {{ New-NetFirewallRule -DisplayName $names[0] -Direction Inbound -RemoteAddress $ip -Action Block -Profile Any -Enabled True -ErrorAction Stop | Out-Null; New-NetFirewallRule -DisplayName $names[1] -Direction Outbound -RemoteAddress $ip -Action Block -Profile Any -Enabled True -ErrorAction Stop | Out-Null; $count=@($names | ForEach-Object {{ Get-NetFirewallRule -DisplayName $_ -ErrorAction SilentlyContinue }}).Count; if ($count -ne 2) {{ throw 'Windows did not retain both IP firewall rules.' }} }} catch {{ foreach ($name in $names) {{ Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue }}; throw }}\n\
             Write-Output 'Lotts Labs added inbound and outbound IP block rules.'"
        )
    } else {
        format!(
            "$names=@('Sentinel-IP-{id}-Inbound','Sentinel-IP-{id}-Outbound'); foreach ($name in $names) {{ Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction Stop }}; Write-Output 'Sentinel removed its inbound and outbound IP rules.'"
        )
    };
    match run_elevated_powershell(&script) {
        Ok(_) => {
            match update_ip_block_list(&ip, block) {
                Ok(()) if block => format!("Lotts Labs blocked {ip} inbound and outbound. This applies machine-wide and may affect multiple apps."),
                Ok(()) => format!("Lotts Labs removed its inbound and outbound rules for {ip}."),
                Err(error) => format!("Firewall rules were updated, but Lotts Labs could not save its managed IP block list: {error}"),
            }
        }
        Err(error) => format!("IP firewall update failed: {error}"),
    }
}

#[cfg(not(windows))]
pub fn set_firewall_ip_block(_ip: &str, _block: bool) -> String {
    "Windows Firewall integration is available only on Windows.".into()
}

#[cfg(not(windows))]
pub fn set_firewall_block(_exe: &str, _block: bool) -> String {
    "Windows Firewall integration is available only on Windows.".into()
}

fn port_block_list_path() -> std::path::PathBuf {
    let base = std::env::var_os("APPDATA")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    base.join("Sentinel")
        .join("managed-firewall-port-blocks.txt")
}

fn udp_port_block_list_path() -> std::path::PathBuf {
    let base = std::env::var_os("APPDATA")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    base.join("Sentinel")
        .join("managed-firewall-udp-port-blocks.txt")
}

pub fn managed_block_ports() -> Vec<u16> {
    let mut ports: Vec<u16> = std::fs::read_to_string(port_block_list_path())
        .map(|text| {
            text.lines()
                .filter_map(|line| line.trim().parse::<u16>().ok())
                .filter(|&p| p > 0)
                .collect()
        })
        .unwrap_or_default();
    ports.sort_unstable();
    ports.dedup();
    ports
}

pub fn managed_block_udp_ports() -> Vec<u16> {
    let mut ports: Vec<u16> = std::fs::read_to_string(udp_port_block_list_path())
        .map(|text| {
            text.lines()
                .filter_map(|line| line.trim().parse::<u16>().ok())
                .filter(|&p| p > 0)
                .collect()
        })
        .unwrap_or_default();
    ports.sort_unstable();
    ports.dedup();
    ports
}

fn update_port_block_list(port: u16, block: bool) -> Result<(), String> {
    let mut ports = managed_block_ports();
    if block {
        if !ports.contains(&port) {
            ports.push(port);
        }
    } else {
        ports.retain(|&p| p != port);
    }
    ports.sort_unstable();
    let path = port_block_list_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("Could not create managed port block folder: {e}"))?;
    }
    let data: Vec<String> = ports.into_iter().map(|p| p.to_string()).collect();
    std::fs::write(path, data.join("\n"))
        .map_err(|e| format!("Could not save managed port block: {e}"))
}

fn update_udp_port_block_list(port: u16, block: bool) -> Result<(), String> {
    let mut ports = managed_block_udp_ports();
    if block {
        if !ports.contains(&port) {
            ports.push(port);
        }
    } else {
        ports.retain(|&p| p != port);
    }
    ports.sort_unstable();
    let path = udp_port_block_list_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("Could not create managed UDP port block folder: {e}"))?;
    }
    let data: Vec<String> = ports.into_iter().map(|p| p.to_string()).collect();
    std::fs::write(path, data.join("\n"))
        .map_err(|e| format!("Could not save managed UDP port block: {e}"))
}

/// Block or unblock inbound TCP traffic to a local listening port.
#[cfg(windows)]
pub fn set_firewall_port_block(port: u16, block: bool) -> String {
    set_firewall_protocol_port_block(port, "TCP", block)
}

#[cfg(windows)]
pub fn set_firewall_udp_port_block(port: u16, block: bool) -> String {
    set_firewall_protocol_port_block(port, "UDP", block)
}

#[cfg(windows)]
fn set_firewall_protocol_port_block(port: u16, protocol: &str, block: bool) -> String {
    if port == 0 {
        return "Refusing firewall rule: invalid port 0.".into();
    }
    let port_str = port.to_string();
    let rule_name = if protocol == "TCP" {
        format!("Sentinel-Port-{port}-In")
    } else {
        format!("Sentinel-Port-{port}-UDP-In")
    };
    let script = if block {
        format!(
            "$ErrorActionPreference='Stop'\n\
             $name='{rule_name}'\n\
             Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction Stop\n\
             New-NetFirewallRule -DisplayName $name -Direction Inbound -Action Block -Protocol {protocol} -LocalPort {port_str} -Profile Any -Enabled True -ErrorAction Stop | Out-Null\n\
             $rules=@(Get-NetFirewallRule -DisplayName $name -ErrorAction Stop)\n\
             $filters=@($rules | Get-NetFirewallPortFilter -ErrorAction Stop | Where-Object {{ $_.LocalPort -eq '{port_str}' -and $_.Protocol -eq '{protocol}' }})\n\
             if ($rules.Count -ne 1 -or $filters.Count -ne 1) {{ Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue; throw 'Windows did not retain the requested port block.' }}\n\
             Write-Output 'Lotts Labs port block verified.'"
        )
    } else {
        format!(
            "$ErrorActionPreference='Stop'\n\
             $name='{rule_name}'\n\
             Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction Stop\n\
             if (@(Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue).Count -ne 0) {{ throw 'Windows still reports the Sentinel port block.' }}\n\
             Write-Output 'Lotts Labs port block removed.'"
        )
    };
    match run_elevated_powershell(&script) {
        Ok(_) => {
            let tracking = if protocol == "TCP" {
                update_port_block_list(port, block)
            } else {
                update_udp_port_block_list(port, block)
            };
            if let Err(error) = tracking {
                return format!("Windows Firewall updated the {protocol} port {port} rule, but Lotts Labs could not update its managed block list: {error}");
            }
            if block {
                format!(
                    "Lotts Labs blocked inbound {protocol} port {port} across all firewall profiles."
                )
            } else {
                format!("Lotts Labs removed its inbound {protocol} block rule for port {port}.")
            }
        }
        Err(detail) => format!("Port {port} {protocol} firewall update failed: {detail}"),
    }
}

#[cfg(not(windows))]
pub fn set_firewall_udp_port_block(_port: u16, _block: bool) -> String {
    "Windows Firewall integration is available only on Windows.".into()
}

#[cfg(not(windows))]
pub fn set_firewall_port_block(_port: u16, _block: bool) -> String {
    "Windows Firewall integration is available only on Windows.".into()
}

/// Highest-standard Windows listening-port lockdown in a single elevated step:
/// 1. Enables Windows Firewall on Domain, Private, and Public with DefaultInboundAction=Block.
/// 2. Disables unicast response to multicast probes.
/// 3. Explicitly blocks commonly attacked inbound ports (21, 22, 23, 135, 139, 445, 1433, 3389, 5985, 5986, 7680).
#[cfg(windows)]
pub fn lockdown_listening_ports() -> String {
    let high_risk_ports: &[u16] = &[21, 22, 23, 135, 139, 445, 1433, 3389, 5985, 5986, 7680];
    let port_list = high_risk_ports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let mut script = format!(
        "$ErrorActionPreference='Stop'\n\
         Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True -DefaultInboundAction Block -AllowUnicastResponseToMulticast False -ErrorAction Stop\n\
         $blocked=0\n\
         foreach ($p in @({port_list})) {{\n\
             $name = \"Sentinel-Port-$p-In\"\n\
             Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction Stop\n\
             New-NetFirewallRule -DisplayName $name -Direction Inbound -Action Block -Protocol TCP -LocalPort $p -Profile Any -Enabled True -ErrorAction Stop | Out-Null\n\
             $rule = @(Get-NetFirewallRule -DisplayName $name -ErrorAction Stop)\n\
             $portFilter = @($rule | Get-NetFirewallPortFilter -ErrorAction Stop | Where-Object {{ $_.LocalPort -eq [string]$p -and $_.Protocol -eq 'TCP' }})\n\
             if ($rule.Count -ne 1 -or $portFilter.Count -ne 1) {{ throw \"Windows did not retain the inbound TCP block for port $p.\" }}\n\
             $blocked++\n\
         }}\n\
         Write-Output \"Firewall lockdown active: inbound default block plus $blocked verified high-risk TCP ports.\""
    );
    let mut modes = persistent_modes();
    modes.port_lockdown = true;
    script.push('\n');
    script.push_str(&update_persistent_modes_script(modes));
    match run_elevated_powershell(&script) {
        Ok(msg) => {
            for &port in high_risk_ports {
                if let Err(error) = update_port_block_list(port, true) {
                    return format!("Windows Firewall lockdown was applied, but Lotts Labs could not save managed port {port}: {error}");
                }
            }
            if msg.is_empty() {
                "Listening ports locked down.".into()
            } else {
                msg
            }
        }
        Err(err) => format!("Listening port lockdown failed: {err}"),
    }
}

#[cfg(not(windows))]
pub fn lockdown_listening_ports() -> String {
    "Listening port lockdown is available only on Windows.".into()
}

/// Check if active network adapters are using Cloudflare Malware-Blocking DNS (1.1.1.2 / 1.0.0.2).
#[cfg(windows)]
pub fn query_cloudflare_dns_status() -> String {
    let executable = match system_binary("WindowsPowerShell\\v1.0\\powershell.exe") {
        Ok(path) => path,
        Err(_) => return "Unknown".into(),
    };
    let script = r#"$ErrorActionPreference='Stop'
try {
    $adapters=@(Get-NetAdapter -ErrorAction Stop | Where-Object { $_.Status -eq 'Up' -and $_.HardwareInterface })
    if ($adapters.Count -eq 0) { $adapters=@(Get-NetAdapter -ErrorAction Stop | Where-Object { $_.Status -eq 'Up' }) }
    if ($adapters.Count -eq 0) { 'NO_ADAPTER'; exit 0 }
    $dnsByAdapter=@($adapters | ForEach-Object { ,@((Get-DnsClientServerAddress -InterfaceIndex $_.ifIndex -AddressFamily IPv4 -ErrorAction Stop).ServerAddresses) })
    $malwareCount=@($dnsByAdapter | Where-Object { $_ -contains '1.1.1.2' }).Count
    if ($malwareCount -eq $adapters.Count) { 'CLOUDFLARE_MALWARE' }
    elseif ($malwareCount -gt 0) { 'CLOUDFLARE_PARTIAL' }
    elseif (@($dnsByAdapter | Where-Object { $_ -contains '1.1.1.3' }).Count -eq $adapters.Count) { 'CLOUDFLARE_FAMILY' }
    elseif (@($dnsByAdapter | Where-Object { $_ -contains '1.1.1.1' }).Count -eq $adapters.Count) { 'CLOUDFLARE_STD' }
    else { 'CUSTOM:' + (($dnsByAdapter | ForEach-Object { $_ } | Select-Object -Unique) -join ',') }
} catch { 'UNKNOWN' }"#;
    match Command::new(executable)
        .creation_flags(CREATE_NO_WINDOW)
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output()
    {
        Ok(out) if out.status.success() => {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            match s.as_str() {
                "CLOUDFLARE_MALWARE" => "Cloudflare 1.1.1.2 (Malware Blocking)".into(),
                "CLOUDFLARE_PARTIAL" => "Cloudflare DNS partially applied".into(),
                "CLOUDFLARE_FAMILY" => "Cloudflare 1.1.1.3 (Malware + Family)".into(),
                "CLOUDFLARE_STD" => "Cloudflare 1.1.1.1 (No Malware Filter)".into(),
                "NO_ADAPTER" => "No active adapter".into(),
                other if other.starts_with("CUSTOM:") => {
                    let list = other.trim_start_matches("CUSTOM:");
                    if list.is_empty() {
                        "DHCP / Automatic".into()
                    } else {
                        format!("Custom ({list})")
                    }
                }
                _ => "Unknown".into(),
            }
        }
        _ => "Unknown".into(),
    }
}

#[cfg(not(windows))]
pub fn query_cloudflare_dns_status() -> String {
    "Windows-only".into()
}

/// Configure active network adapters to use Cloudflare Malware-Blocking DNS (1.1.1.2 / 1.0.0.2)
/// with Windows DNS-over-HTTPS (DoH) encryption, or reset to DHCP automatic DNS.
#[cfg(windows)]
pub fn set_cloudflare_security_dns(enable: bool) -> String {
    let mut script = if enable {
        r#"$ErrorActionPreference='Stop'
$adapters = @(Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and $_.Virtual -eq $false })
if ($adapters.Count -eq 0) { $adapters = @(Get-NetAdapter | Where-Object { $_.Status -eq 'Up' }) }
if ($adapters.Count -eq 0) { throw 'No active network adapter found.' }
foreach ($a in $adapters) {
    Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ServerAddresses @('1.1.1.2','1.0.0.2')
    try { Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ServerAddresses @('2606:4700:4700::1112','2606:4700:4700::1002') } catch {}
}
$dohStatus = 'DoH cmdlets unavailable'
if (Get-Command Add-DnsClientDohServerAddress -ErrorAction SilentlyContinue) {
    $dohError = ''
    foreach ($server in @('1.1.1.2','1.0.0.2')) {
        try {
            $known = @(Get-DnsClientDohServerAddress -ErrorAction Stop | Where-Object { $_.ServerAddress -eq $server -and $_.DohTemplate -eq 'https://security.cloudflare-dns.com/dns-query' })
            if ($known.Count -eq 0) { Add-DnsClientDohServerAddress -ServerAddress $server -DohTemplate 'https://security.cloudflare-dns.com/dns-query' -AllowFallbackToUdp $true -AutoUpgrade $true -ErrorAction Stop | Out-Null }
            $verified = @(Get-DnsClientDohServerAddress -ErrorAction Stop | Where-Object { $_.ServerAddress -eq $server -and $_.DohTemplate -eq 'https://security.cloudflare-dns.com/dns-query' })
            if ($verified.Count -eq 0) { throw "Windows did not retain the DoH mapping for $server." }
        } catch {
            $dohError = $_.Exception.Message
            break
        }
    }
    $dohStatus = if ($dohError) { 'DoH setup failed: ' + $dohError } else { 'DoH active' }
}
Clear-DnsClientCache
Write-Output ("Configured Cloudflare Malware-Blocking DNS on " + $adapters.Count + " adapter(s); " + $dohStatus + ".")"#
    } else {
        r#"$ErrorActionPreference='Stop'
$adapters = @(Get-NetAdapter | Where-Object { $_.Status -eq 'Up' })
foreach ($a in $adapters) {
    Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ResetServerAddresses
}
Clear-DnsClientCache
Write-Output ("Reset DNS to automatic (DHCP) on " + $adapters.Count + " adapter(s).")"#
    }
    .to_string();
    let mut modes = persistent_modes();
    modes.cloudflare_dns = enable;
    script.push('\n');
    script.push_str(&update_persistent_modes_script(modes));
    match run_elevated_powershell(&script) {
        Ok(out) if !out.is_empty() => out,
        Ok(_) => {
            if enable {
                "Configured Cloudflare 1.1.1.2 Malware-Blocking DNS + DoH.".into()
            } else {
                "Reset DNS to automatic (DHCP).".into()
            }
        }
        Err(err) => format!("DNS update failed: {err}"),
    }
}

#[cfg(not(windows))]
pub fn set_cloudflare_security_dns(_enable: bool) -> String {
    "Cloudflare DNS integration is available only on Windows.".into()
}
