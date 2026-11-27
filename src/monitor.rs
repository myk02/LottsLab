//! Background collector. Samples once per second:
//!  * inbound / outbound byte rates (all non-loopback interfaces)
//!  * every TCP socket with its owning process
//!  * heuristic rules that flag suspicious behaviour
//! Local samples stay on-device; opted-in AI sends a reduced snapshot separately.

use crate::domain::{Alert, Conn, ProcessInfo, Severity, Snapshot, TransportProtocol};
use chrono::Local;
use eframe::egui;
use netstat2::{get_sockets_info, AddressFamilyFlags, ProtocolFlags, ProtocolSocketInfo, TcpState};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use sysinfo::{Networks, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

const SAMPLE_SECS: u64 = 1;
const HISTORY: usize = 180; // 3 minutes of one-second samples
const MAX_ALERTS: usize = 200;
const UPLOAD_SPIKE_BPS: f64 = 10.0 * 1024.0 * 1024.0; // 10 MB/s

/// Ports commonly used by reverse shells, RATs, IRC bots and Tor.
const SUSPICIOUS_PORTS: &[u16] = &[4444, 5555, 1337, 31337, 6667, 9001, 12345, 54321];
/// Shells should almost never hold a live network connection.
const SHELLS: &[&str] = &["sh", "bash", "zsh", "dash", "cmd", "powershell", "pwsh"];
/// Script interpreters that are flagged as reverse shells when corroborated by
/// command-line, parent process, temp path, or suspicious port indicators.
const SCRIPT_INTERPRETERS: &[&str] = &["python", "python3", "pythonw", "perl", "ruby", "php"];
/// Tools often abused for download / execution / tunnelling.
const RISKY_TOOLS: &[&str] = &[
    "nc",
    "ncat",
    "netcat",
    "socat",
    "mshta",
    "certutil",
    "bitsadmin",
    "regsvr32",
    "rundll32",
    "wscript",
    "cscript",
    "msbuild",
];
/// Desktop apps that should never spawn a network-connected shell.
const USER_APP_PARENTS: &[&str] = &[
    "winword",
    "excel",
    "powerpnt",
    "outlook",
    "msaccess",
    "mspub",
    "visio",
    "onenote",
    "chrome",
    "msedge",
    "firefox",
    "brave",
    "opera",
    "iexplore",
    "acrobat",
    "acrord32",
    "foxitreader",
    "sumatrapdf",
    "pdfxcview",
    "wps",
    "et",
    "wpp",
    "teams",
    "slack",
    "discord",
    "zoom",
    "skype",
    "telegram",
    "whatsapp",
    "signal",
    "thunderbird",
    "dropbox",
    "onedrive",
];

#[derive(Clone)]
struct ProcMeta {
    name: String,
    exe: String,
    start_time: u64,
    cmdline: String,
    parent_name: String,
}

struct ReverseShellFinding {
    reason: String,
    corroborated: bool,
}

fn norm(name: &str) -> String {
    let n = name.to_lowercase();
    n.strip_suffix(".exe").unwrap_or(&n).to_string()
}

fn is_shell_like(name: &str) -> bool {
    SHELLS.contains(&name) || RISKY_TOOLS.contains(&name) || SCRIPT_INTERPRETERS.contains(&name)
}

/// Look for command-line fragments used by reverse shells, in-memory loaders,
/// and download-and-execute chains. This is evidence for triage, not a verdict.
fn suspicious_command_line(name: &str, cmdline: &str) -> Option<&'static str> {
    if cmdline.is_empty() {
        return None;
    }
    let lower = cmdline.to_lowercase();
    let has = |needle: &str| lower.contains(needle);
    if has("-encodedcommand") || has("-enc ") {
        return Some("encoded PowerShell");
    }
    if has("frombase64string")
        || has("downloadstring")
        || has("downloadfile")
        || has("system.net.webclient")
        || has("start-bitstransfer")
    {
        return Some("in-memory download/execution");
    }
    if has("invoke-expression") || has("iex(") || has("iex (") || has("iex $") {
        return Some("expression execution");
    }
    if has("net.socket")
        || has("tcpclient")
        || has("socket.socket")
        || has("fsockopen")
        || has("pty.spawn")
        || has("os.dup2")
    {
        return Some("raw TCP socket / reverse-shell code");
    }
    if has("/dev/tcp/") || has("bash -i") || has("sh -i") || has("mkfifo") {
        return Some("Unix reverse-shell syntax");
    }
    if has("nc -e") || has("ncat -e") || has("socat exec") {
        return Some("netcat/socat execution");
    }
    if has("-w hidden") || has("-windowstyle hidden") {
        return Some("hidden window");
    }
    if has("mshta http") || has("mshta https") {
        return Some("remote HTA execution");
    }
    if has("javascript:") || has("scrobj.dll") {
        return Some("scriptlet execution");
    }
    let n = norm(name);
    if n.contains("certutil") && has("-urlcache") {
        return Some("certutil download");
    }
    if n.contains("bitsadmin") && has("/transfer") {
        return Some("bitsadmin transfer");
    }
    None
}

fn reverse_shell_finding(
    meta: &ProcMeta,
    remote: IpAddr,
    rport: u16,
) -> Option<ReverseShellFinding> {
    if remote.is_loopback() || remote.is_unspecified() || remote.is_multicast() {
        return None;
    }
    let n = norm(&meta.name);
    let is_shell = SHELLS.contains(&n.as_str());
    let is_risky = RISKY_TOOLS.contains(&n.as_str());
    let is_script = SCRIPT_INTERPRETERS.contains(&n.as_str());
    if !is_shell && !is_risky && !is_script {
        return None;
    }
    let command_hit = suspicious_command_line(&meta.name, &meta.cmdline);
    let parent = norm(&meta.parent_name);
    let parent_hit = USER_APP_PARENTS.contains(&parent.as_str());
    let temp = is_temp_path(&meta.exe);
    let bad_port = SUSPICIOUS_PORTS.contains(&rport);
    let corroborated = command_hit.is_some() || parent_hit || temp || bad_port;
    if !is_shell && !corroborated {
        return None;
    }
    let mut evidence = Vec::new();
    if let Some(pattern) = command_hit {
        evidence.push(format!("command line indicates {pattern}"));
    }
    if parent_hit {
        evidence.push(format!("spawned by {}", meta.parent_name));
    }
    if temp {
        evidence.push("runs from a temp/download folder".into());
    }
    if bad_port {
        evidence.push(format!("uses commonly abused port {rport}"));
    }
    if evidence.is_empty() {
        evidence.push("shell holds a live outbound connection".into());
    }
    Some(ReverseShellFinding {
        reason: format!(
            "Reverse-shell pattern: {} -> {remote}:{rport} ({})",
            meta.name,
            evidence.join("; ")
        ),
        corroborated,
    })
}

fn is_temp_path(exe: &str) -> bool {
    let p = exe.to_lowercase().replace('\\', "/");
    p.starts_with("/tmp/")
        || p.starts_with("/var/tmp/")
        || p.starts_with("/dev/shm/")
        || p.contains("/appdata/local/temp/")
        || p.contains("/downloads/")
}

fn is_loopback_iface(name: &str) -> bool {
    let n = name.to_lowercase();
    n == "lo" || n.starts_with("lo0") || n.contains("loopback")
}

fn is_network_bind(address: IpAddr) -> bool {
    !address.is_loopback()
}

fn bind_scope(address: IpAddr) -> &'static str {
    if address.is_unspecified() {
        "all interfaces"
    } else if address.is_loopback() {
        "this PC only"
    } else {
        "network interface"
    }
}

fn log_path() -> std::path::PathBuf {
    let base = std::env::var("APPDATA")
        .or_else(|_| std::env::var("HOME"))
        .unwrap_or_else(|_| ".".into());
    std::path::Path::new(&base).join("sentinel-alerts.log")
}

fn log_alert(a: &Alert) {
    use std::io::Write;
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path())
    {
        let _ = writeln!(
            f,
            "{} [{}] {} - {} (pid {})",
            a.time,
            a.sev.label(),
            a.title,
            a.detail,
            a.pid
        );
    }
}

/// Rules for an established outbound connection. Returns the worst finding and
/// whether the executable is corroborated enough to block, not just the peer.
fn evaluate(meta: &ProcMeta, remote: IpAddr, rport: u16) -> Option<(Severity, String, bool)> {
    if remote.is_loopback() || remote.is_unspecified() || remote.is_multicast() {
        return None;
    }
    let n = norm(&meta.name);
    let mut best: Option<(Severity, String, bool)> = None;
    let mut consider = |sev: Severity, msg: String, contain_exe: bool| {
        if best.as_ref().map_or(true, |b| sev > b.0) {
            best = Some((sev, msg, contain_exe));
        }
    };
    if is_temp_path(&meta.exe) {
        consider(
            Severity::High,
            format!("Program running from a temp/download folder is talking to {remote}:{rport}"),
            true,
        );
    }
    if is_shell_like(&n) {
        match reverse_shell_finding(meta, remote, rport) {
            Some(finding) => consider(Severity::High, finding.reason, finding.corroborated),
            None if RISKY_TOOLS.contains(&n.as_str()) => consider(
                Severity::Medium,
                format!("{n} is connected to {remote}:{rport}; this tool is often abused"),
                false,
            ),
            None => {}
        }
    }
    if SUSPICIOUS_PORTS.contains(&rport) {
        consider(
            Severity::Medium,
            format!("Connection to {remote} on port {rport}, commonly used by malware"),
            false,
        );
    }
    best
}

fn push_hist(h: &mut VecDeque<f32>, v: f32) {
    h.push_back(v);
    while h.len() > HISTORY {
        h.pop_front();
    }
}

pub fn spawn(shared: Arc<Mutex<Snapshot>>, ctx: egui::Context) {
    let network_shared = shared.clone();
    let network_ctx = ctx.clone();
    std::thread::spawn(move || loop {
        let status = crate::security::query_network_status();
        if let Ok(mut snapshot) = network_shared.lock() {
            snapshot.network_status = status;
            snapshot.network_checked_at = Local::now().format("%H:%M:%S").to_string();
        }
        network_ctx.request_repaint();
        std::thread::sleep(Duration::from_secs(5));
    });

    let vpn_shared = shared.clone();
    let vpn_ctx = ctx.clone();
    std::thread::spawn(move || loop {
        let vpn_connections = crate::security::query_vpn_connections();
        if let Ok(mut snapshot) = vpn_shared.lock() {
            snapshot.vpn_connections = vpn_connections;
        }
        vpn_ctx.request_repaint();
        std::thread::sleep(Duration::from_secs(15));
    });

    std::thread::spawn(move || {
        let mut sys = System::new();
        let mut nets = Networks::new_with_refreshed_list();
        let mut known_listeners: HashSet<(u32, u16)> = HashSet::new();
        let mut known_udp_listeners: HashSet<(u32, u16)> = HashSet::new();
        let mut seen_alerts: HashSet<String> = HashSet::new();
        let mut baseline_done = false;
        let mut last = Instant::now();
        let mut tick: u64 = 0;
        let mut security = crate::security::SecurityStatus::default();
        let mut dns_status = String::from("Checking…");
        let mut contained_ips: HashSet<String> =
            crate::security::managed_block_ips().into_iter().collect();
        let mut contained_exes: HashSet<String> = crate::security::managed_block_paths()
            .into_iter()
            .map(|path| path.to_lowercase())
            .collect();
        let mut contained_ports: HashSet<(u16, TransportProtocol)> =
            crate::security::managed_block_ports()
                .into_iter()
                .map(|port| (port, TransportProtocol::Tcp))
                .chain(
                    crate::security::managed_block_udp_ports()
                        .into_iter()
                        .map(|port| (port, TransportProtocol::Udp)),
                )
                .collect();
        let mut pending_shield_ports: HashSet<(u16, TransportProtocol)> = HashSet::new();
        let mut shield_last_attempt: HashMap<(u16, TransportProtocol), Instant> = HashMap::new();
        let mut contained_pids: HashSet<(u32, u64)> = HashSet::new();
        let mut guard_stopped: usize = 0;
        let mut guard_events: usize = 0;
        let mut guard_pause_reported = false;

        loop {
            std::thread::sleep(Duration::from_secs(SAMPLE_SECS));
            tick += 1;
            if tick == 1 || tick % 30 == 0 {
                security = crate::security::query_status();
                dns_status = crate::security::query_cloudflare_dns_status();
            }
            let (guard_enabled, port_shield_enabled) = shared
                .lock()
                .map(|s| (s.guard_enabled, s.port_shield_enabled))
                .unwrap_or((false, false));
            let guard_elevated = crate::security::is_elevated();
            let dt = last.elapsed().as_secs_f64().max(0.1);
            last = Instant::now();

            sys.refresh_processes_specifics(
                ProcessesToUpdate::All,
                true,
                ProcessRefreshKind::new()
                    .with_cpu()
                    .with_memory()
                    .with_exe(UpdateKind::OnlyIfNotSet)
                    .with_cmd(UpdateKind::OnlyIfNotSet),
            );
            nets.refresh();

            // ---- traffic ----
            let (mut rx, mut tx, mut total_rx, mut total_tx) = (0u64, 0u64, 0u64, 0u64);
            for (name, d) in &nets {
                if is_loopback_iface(name) {
                    continue;
                }
                rx += d.received();
                tx += d.transmitted();
                total_rx += d.total_received();
                total_tx += d.total_transmitted();
            }
            let rx_bps = rx as f64 / dt;
            let tx_bps = tx as f64 / dt;

            // ---- sockets ----
            let process_meta: HashMap<u32, ProcMeta> = sys
                .processes()
                .iter()
                .map(|(pid, process)| {
                    let parent_name = process
                        .parent()
                        .and_then(|parent| sys.process(parent))
                        .map(|parent| parent.name().to_string_lossy().to_string())
                        .unwrap_or_default();
                    (
                        pid.as_u32(),
                        ProcMeta {
                            name: process.name().to_string_lossy().to_string(),
                            exe: process
                                .exe()
                                .map(|path| path.to_string_lossy().to_string())
                                .unwrap_or_default(),
                            start_time: process.start_time(),
                            cmdline: process
                                .cmd()
                                .iter()
                                .map(|part| part.to_string_lossy())
                                .collect::<Vec<_>>()
                                .join(" "),
                            parent_name,
                        },
                    )
                })
                .collect();

            let socket_result = get_sockets_info(
                AddressFamilyFlags::IPV4 | AddressFamilyFlags::IPV6,
                ProtocolFlags::TCP | ProtocolFlags::UDP,
            );
            let coverage_limited = socket_result.is_err();
            let socks = socket_result.unwrap_or_default();

            let mut conns: Vec<Conn> = Vec::new();
            let mut listeners: Vec<Conn> = Vec::new();
            let mut udp_listeners: Vec<Conn> = Vec::new();
            let mut new_alerts: Vec<Alert> = Vec::new();

            for s in socks {
                let pid = s.associated_pids.first().copied().unwrap_or(0);
                let meta = process_meta.get(&pid).cloned().unwrap_or_else(|| ProcMeta {
                    name: "unknown".into(),
                    exe: String::new(),
                    start_time: 0,
                    cmdline: String::new(),
                    parent_name: String::new(),
                });
                let name = meta.name.clone();
                let exe = meta.exe.clone();
                let start_time = meta.start_time;
                let t = match s.protocol_socket_info {
                    ProtocolSocketInfo::Udp(u) => {
                        let key = (pid, u.local_port);
                        let open_to_network = is_network_bind(u.local_addr);
                        let mut flag = None;
                        if is_temp_path(&exe) {
                            flag = Some((Severity::High, format!("Program from a temp/download folder is listening on UDP port {}", u.local_port)));
                        } else if baseline_done
                            && open_to_network
                            && !known_udp_listeners.contains(&key)
                        {
                            flag = Some((Severity::Medium, format!("New UDP port {} opened to the whole network since Lotts Labs started", u.local_port)));
                        }
                        known_udp_listeners.insert(key);
                        if let Some((severity, detail)) = &flag {
                            let alert_key = format!("u-{pid}-{}", u.local_port);
                            if seen_alerts.insert(alert_key) {
                                new_alerts.push(Alert {
                                    time: Local::now().format("%H:%M:%S").to_string(),
                                    sev: *severity,
                                    title: format!("{name} (PID {pid})"),
                                    detail: detail.clone(),
                                    pid,
                                    exe: exe.clone(),
                                    start_time,
                                });
                            }
                        }
                        udp_listeners.push(Conn {
                            protocol: TransportProtocol::Udp,
                            pid,
                            process: name,
                            exe,
                            start_time,
                            local: format!("{}:{}", u.local_addr, u.local_port),
                            local_port: u.local_port,
                            open_to_network,
                            remote: bind_scope(u.local_addr).into(),
                            remote_ip: None,
                            flag,
                            contain_exe: is_temp_path(&meta.exe),
                        });
                        continue;
                    }
                    ProtocolSocketInfo::Tcp(t) => t,
                };
                match t.state {
                    TcpState::Established => {
                        let evaluation = evaluate(&meta, t.remote_addr, t.remote_port);
                        let contain_exe = evaluation
                            .as_ref()
                            .map(|(_, _, contain)| *contain)
                            .unwrap_or(false);
                        let flag = evaluation.map(|(severity, message, _)| (severity, message));
                        if let Some((sev, msg)) = &flag {
                            let key = format!("c-{pid}-{}-{}", t.remote_addr, t.remote_port);
                            if seen_alerts.insert(key) {
                                new_alerts.push(Alert {
                                    time: Local::now().format("%H:%M:%S").to_string(),
                                    sev: *sev,
                                    title: format!("{name} (PID {pid})"),
                                    detail: msg.clone(),
                                    pid,
                                    exe: exe.clone(),
                                    start_time,
                                });
                            }
                        }
                        conns.push(Conn {
                            protocol: TransportProtocol::Tcp,
                            pid,
                            process: name,
                            exe,
                            start_time,
                            local: format!("{}:{}", t.local_addr, t.local_port),
                            local_port: t.local_port,
                            open_to_network: false,
                            remote: format!("{}:{}", t.remote_addr, t.remote_port),
                            remote_ip: Some(t.remote_addr),
                            flag,
                            contain_exe,
                        });
                    }
                    TcpState::Listen => {
                        let key = (pid, t.local_port);
                        let open_to_network = is_network_bind(t.local_addr);
                        let n_norm = norm(&name);
                        let shell_like = SHELLS.contains(&n_norm.as_str())
                            || RISKY_TOOLS.contains(&n_norm.as_str())
                            || (SCRIPT_INTERPRETERS.contains(&n_norm.as_str())
                                && (suspicious_command_line(&name, &meta.cmdline).is_some()
                                    || USER_APP_PARENTS
                                        .contains(&norm(&meta.parent_name).as_str())));
                        let mut flag: Option<(Severity, String)> = None;
                        let mut contain_exe = false;
                        if is_temp_path(&exe) {
                            flag = Some((
                                Severity::High,
                                format!(
                                    "Program from a temp/download folder is listening on port {}",
                                    t.local_port
                                ),
                            ));
                            contain_exe = true;
                        } else if shell_like && open_to_network {
                            flag = Some((
                                Severity::High,
                                format!(
                                    "Bind-shell pattern: {} is listening on port {} on all interfaces",
                                    name, t.local_port
                                ),
                            ));
                            contain_exe = true;
                        } else if shell_like {
                            flag = Some((
                                Severity::Medium,
                                format!(
                                    "Shell-like process is listening on port {} on this PC",
                                    t.local_port
                                ),
                            ));
                        } else if baseline_done
                            && open_to_network
                            && !known_listeners.contains(&key)
                        {
                            flag = Some((
                                Severity::Medium,
                                format!(
                                    "New port {} opened to the whole network since Lotts Labs started",
                                    t.local_port
                                ),
                            ));
                        }
                        known_listeners.insert(key);
                        if let Some((sev, msg)) = &flag {
                            let akey = format!("l-{pid}-{}", t.local_port);
                            if seen_alerts.insert(akey) {
                                new_alerts.push(Alert {
                                    time: Local::now().format("%H:%M:%S").to_string(),
                                    sev: *sev,
                                    title: format!("{name} (PID {pid})"),
                                    detail: msg.clone(),
                                    pid,
                                    exe: exe.clone(),
                                    start_time,
                                });
                            }
                        }
                        listeners.push(Conn {
                            protocol: TransportProtocol::Tcp,
                            pid,
                            process: name,
                            exe,
                            start_time,
                            local: format!("{}:{}", t.local_addr, t.local_port),
                            local_port: t.local_port,
                            open_to_network,
                            remote: bind_scope(t.local_addr).to_string(),
                            remote_ip: None,
                            flag,
                            contain_exe,
                        });
                    }
                    _ => {}
                }
            }
            baseline_done = true;

            // Preserve newly exposed ports beyond their first flagged sample.
            // Windows Firewall can reject an attempt temporarily; Port Shield
            // retries instead of silently considering that port handled.
            if port_shield_enabled {
                for listener in listeners.iter().chain(udp_listeners.iter()) {
                    if listener.open_to_network && listener.flag.is_some() {
                        pending_shield_ports.insert((listener.local_port, listener.protocol));
                    }
                }
            }

            // Build an offline-capable inventory from the local OS process
            // table. The rule labels are triage hints, not malware verdicts.
            let mut process_connections: HashMap<u32, (usize, usize, usize)> = HashMap::new();
            let mut process_endpoints: HashMap<u32, Vec<String>> = HashMap::new();
            for c in &conns {
                process_connections.entry(c.pid).or_default().0 += 1;
                if c.remote_ip.is_some() {
                    process_endpoints
                        .entry(c.pid)
                        .or_default()
                        .push(c.remote.clone());
                }
            }
            for endpoints in process_endpoints.values_mut() {
                endpoints.sort();
                endpoints.dedup();
            }
            for c in &listeners {
                process_connections.entry(c.pid).or_default().1 += 1;
            }
            for c in &udp_listeners {
                process_connections.entry(c.pid).or_default().2 += 1;
            }
            let mut processes: Vec<ProcessInfo> = sys
                .processes()
                .iter()
                .map(|(pid, process)| {
                    let pid_u32 = pid.as_u32();
                    let name = process.name().to_string_lossy().to_string();
                    let exe = process
                        .exe()
                        .map(|path| path.to_string_lossy().to_string())
                        .unwrap_or_default();
                    let meta = process_meta.get(&pid_u32);
                    let cmdline = meta.map(|m| m.cmdline.as_str()).unwrap_or("");
                    let parent_name = meta.map(|m| m.parent_name.as_str()).unwrap_or("");
                    let (tcp_connections, tcp_listeners, udp_listener_count) = process_connections
                        .get(&pid_u32)
                        .copied()
                        .unwrap_or_default();
                    let remote_endpoints =
                        process_endpoints.get(&pid_u32).cloned().unwrap_or_default();
                    let has_network = tcp_connections + tcp_listeners + udp_listener_count > 0;
                    let normalized = norm(&name);
                    let mut risk: Option<(Severity, String)> = None;
                    let mut consider = |severity, detail: String| {
                        if risk
                            .as_ref()
                            .map_or(true, |(current, _)| severity > *current)
                        {
                            risk = Some((severity, detail));
                        }
                    };
                    if is_temp_path(&exe) {
                        consider(
                            if has_network {
                                Severity::High
                            } else {
                                Severity::Medium
                            },
                            if has_network {
                                "Runs from a temporary or Downloads folder and has a network socket"
                                    .into()
                            } else {
                                "Runs from a temporary or Downloads folder; verify its source"
                                    .into()
                            },
                        );
                    }
                    if has_network && SHELLS.contains(&normalized.as_str()) {
                        consider(
                            Severity::High,
                            "A command shell has a live network connection".into(),
                        );
                    }
                    if has_network && RISKY_TOOLS.contains(&normalized.as_str()) {
                        consider(
                            Severity::Medium,
                            "A dual-use administration or transfer tool has a network socket".into(),
                        );
                    }
                    if has_network && is_shell_like(&normalized) {
                        if let Some(pattern) = suspicious_command_line(&name, cmdline) {
                            consider(
                                Severity::High,
                                format!(
                                    "Shell-like process has a network socket and a suspicious command line ({pattern})"
                                ),
                            );
                        }
                        if USER_APP_PARENTS.contains(&norm(parent_name).as_str()) {
                            consider(
                                Severity::High,
                                format!(
                                    "Shell-like process spawned by {parent_name} has a network socket"
                                ),
                            );
                        }
                    }
                    if let Some((severity, detail)) = conns
                        .iter()
                        .chain(listeners.iter())
                        .chain(udp_listeners.iter())
                        .filter(|connection| connection.pid == pid_u32)
                        .filter_map(|connection| connection.flag.as_ref())
                        .max_by_key(|(severity, _)| *severity)
                    {
                        consider(*severity, detail.clone());
                    }
                    ProcessInfo {
                        pid: pid_u32,
                        name,
                        exe,
                        start_time: process.start_time(),
                        cpu_percent: process.cpu_usage(),
                        memory_bytes: process.memory(),
                        tcp_connections,
                        tcp_listeners,
                        udp_listeners: udp_listener_count,
                        remote_endpoints,
                        risk,
                        can_terminate: crate::security::process_can_be_terminated(
                            pid_u32,
                            process.name().to_string_lossy().as_ref(),
                            process
                                .exe()
                                .map(|path| path.to_string_lossy().to_string())
                                .as_deref()
                                .unwrap_or_default(),
                            std::process::id(),
                        ),
                    }
                })
                .collect();
            processes.sort_by(|a, b| {
                b.risk
                    .as_ref()
                    .map(|risk| risk.0)
                    .cmp(&a.risk.as_ref().map(|risk| risk.0))
                    .then_with(|| b.cpu_percent.total_cmp(&a.cpu_percent))
                    .then_with(|| a.name.cmp(&b.name))
            });

            for process in &processes {
                if let Some((severity, detail)) = &process.risk {
                    let key = format!("p-{}-{}", process.pid, process.start_time);
                    if seen_alerts.insert(key) {
                        new_alerts.push(Alert {
                            time: Local::now().format("%H:%M:%S").to_string(),
                            sev: *severity,
                            title: format!("{} (PID {})", process.name, process.pid),
                            detail: detail.clone(),
                            pid: process.pid,
                            exe: process.exe.clone(),
                            start_time: process.start_time,
                        });
                    }
                }
            }

            // ---- reverse-shell guard: deterministic, local containment ----
            let high_activity = conns
                .iter()
                .chain(listeners.iter())
                .chain(udp_listeners.iter())
                .any(|connection| {
                    connection.pid != std::process::id()
                        && matches!(connection.flag.as_ref(), Some((Severity::High, _)))
                });
            if guard_enabled && !guard_elevated && high_activity && !guard_pause_reported {
                guard_pause_reported = true;
                new_alerts.push(Alert {
                    time: Local::now().format("%H:%M:%S").to_string(),
                    sev: Severity::High,
                    title: "Firewall auto-block requires administrator".into(),
                    detail: "Lotts Labs will attempt to stop user-mode reverse-shell processes automatically, but needs administrator rights to add Windows Firewall blocks. Use Relaunch as administrator in Windows security.".into(),
                    pid: 0,
                    exe: String::new(),
                    start_time: 0,
                });
            }
            let mut guard_actions: Vec<String> = Vec::new();
            if guard_enabled {
                for connection in conns
                    .iter()
                    .chain(listeners.iter())
                    .chain(udp_listeners.iter())
                {
                    if connection.pid == std::process::id() {
                        continue;
                    }
                    if !matches!(connection.flag.as_ref(), Some((Severity::High, _))) {
                        continue;
                    }
                    // 1. Stop the offending reverse-shell process tree immediately.
                    if crate::security::process_can_be_terminated(
                        connection.pid,
                        &connection.process,
                        &connection.exe,
                        std::process::id(),
                    ) && contained_pids.insert((connection.pid, connection.start_time))
                    {
                        let stop_result = crate::security::terminate_process_tree(
                            connection.pid,
                            &connection.process,
                            &connection.exe,
                            std::process::id(),
                        );
                        let stopped = match stop_result {
                            Ok(msg) => {
                                guard_actions.push(msg);
                                true
                            }
                            Err(err) => {
                                let fallback = sys
                                    .process(sysinfo::Pid::from_u32(connection.pid))
                                    .map(|proc_| proc_.kill())
                                    .unwrap_or(false);
                                if fallback {
                                    guard_actions.push(format!(
                                        "Stopped {} (PID {})",
                                        connection.process, connection.pid
                                    ));
                                    true
                                } else {
                                    new_alerts.push(Alert {
                                        time: Local::now().format("%H:%M:%S").to_string(),
                                        sev: Severity::High,
                                        title: format!(
                                            "Could not stop {} (PID {})",
                                            connection.process, connection.pid
                                        ),
                                        detail: format!(
                                            "{err}. Relaunch Lotts Labs as administrator if this process is elevated."
                                        ),
                                        pid: connection.pid,
                                        exe: connection.exe.clone(),
                                        start_time: connection.start_time,
                                    });
                                    false
                                }
                            }
                        };
                        if stopped {
                            guard_stopped += 1;
                            new_alerts.push(Alert {
                                time: Local::now().format("%H:%M:%S").to_string(),
                                sev: Severity::High,
                                title: format!(
                                    "Stopped reverse shell: {} (PID {})",
                                    connection.process, connection.pid
                                ),
                                detail: connection
                                    .flag
                                    .as_ref()
                                    .map(|(_, reason)| reason.clone())
                                    .unwrap_or_else(|| {
                                        "High-confidence reverse-shell activity".into()
                                    }),
                                pid: connection.pid,
                                exe: connection.exe.clone(),
                                start_time: connection.start_time,
                            });
                        }
                    }

                    // 2. Add Windows Firewall block rules when running elevated.
                    if guard_elevated {
                        if let Some(ip) = connection.remote_ip {
                            let ip_text = ip.to_string();
                            if contained_ips.insert(ip_text.clone()) {
                                let message =
                                    crate::security::set_firewall_ip_block(&ip_text, true);
                                if message.starts_with("Lotts Labs blocked") {
                                    guard_actions.push(format!(
                                        "blocked peer {ip_text} for {} (PID {})",
                                        connection.process, connection.pid
                                    ));
                                } else {
                                    guard_actions.push(format!(
                                        "peer {ip_text} for {} (PID {}): {message}",
                                        connection.process, connection.pid
                                    ));
                                }
                            }
                        }
                        if connection.contain_exe
                            && !connection.exe.is_empty()
                            && !crate::security::is_windows_system_binary(&connection.exe)
                        {
                            let exe_key = connection.exe.to_lowercase();
                            if contained_exes.insert(exe_key) {
                                let message =
                                    crate::security::set_firewall_block(&connection.exe, true);
                                if message.starts_with("Lotts Labs added") {
                                    guard_actions.push(format!(
                                        "blocked executable {} (PID {})",
                                        connection.process, connection.pid
                                    ));
                                } else {
                                    guard_actions.push(format!(
                                        "{} (PID {}): {message}",
                                        connection.process, connection.pid
                                    ));
                                }
                            }
                        }
                    }
                }
            }
            if port_shield_enabled && guard_elevated {
                let pending: Vec<_> = pending_shield_ports.iter().copied().collect();
                for (port, protocol) in pending {
                    let listener = listeners.iter().chain(udp_listeners.iter()).find(|entry| {
                        entry.local_port == port
                            && entry.protocol == protocol
                            && entry.open_to_network
                            && entry.pid != std::process::id()
                    });
                    let Some(listener) = listener else {
                        pending_shield_ports.remove(&(port, protocol));
                        shield_last_attempt.remove(&(port, protocol));
                        continue;
                    };
                    if contained_ports.contains(&(port, protocol)) {
                        pending_shield_ports.remove(&(port, protocol));
                        continue;
                    }
                    if shield_last_attempt
                        .get(&(port, protocol))
                        .is_some_and(|last| last.elapsed() < Duration::from_secs(10))
                    {
                        continue;
                    }
                    shield_last_attempt.insert((port, protocol), Instant::now());
                    let msg = match protocol {
                        TransportProtocol::Tcp => {
                            crate::security::set_firewall_port_block(port, true)
                        }
                        TransportProtocol::Udp => {
                            crate::security::set_firewall_udp_port_block(port, true)
                        }
                    };
                    if msg.starts_with("Lotts Labs blocked") {
                        contained_ports.insert((port, protocol));
                        pending_shield_ports.remove(&(port, protocol));
                        shield_last_attempt.remove(&(port, protocol));
                        guard_actions.push(format!(
                            "blocked exposed {} port {} ({})",
                            match protocol {
                                TransportProtocol::Tcp => "TCP",
                                TransportProtocol::Udp => "UDP",
                            },
                            port,
                            listener.process
                        ));
                    } else {
                        let alert_key = format!("port-shield-{protocol:?}-{port}");
                        if seen_alerts.insert(alert_key) {
                            new_alerts.push(Alert {
                                time: Local::now().format("%H:%M:%S").to_string(),
                                sev: Severity::Medium,
                                title: format!(
                                    "Port Shield could not block {protocol:?} port {port}"
                                ),
                                detail: msg,
                                pid: listener.pid,
                                exe: listener.exe.clone(),
                                start_time: listener.start_time,
                            });
                        }
                    }
                }
            }
            if !guard_actions.is_empty() {
                guard_events += guard_actions.len();
                new_alerts.push(Alert {
                    time: Local::now().format("%H:%M:%S").to_string(),
                    sev: Severity::High,
                    title: "Lotts Labs guard containment".into(),
                    detail: guard_actions.join("; "),
                    pid: 0,
                    exe: String::new(),
                    start_time: 0,
                });
            }
            let guard_status = if !guard_enabled {
                "Guard off · high-confidence patterns are alerted but not auto-stopped or blocked"
                    .to_string()
            } else if !guard_elevated {
                if guard_stopped > 0 {
                    format!("Guard on · stopped {guard_stopped} process(es) (run as admin for firewall blocks)")
                } else {
                    "Guard on · auto-stopping user reverse shells (run as admin for firewall blocks)".to_string()
                }
            } else if guard_stopped > 0 || guard_events > 0 {
                format!("Guard on · stopped {guard_stopped} process(es), {guard_events} containment action(s)")
            } else {
                "Guard on · watching & auto-stopping reverse shells (terminate + firewall)"
                    .to_string()
            };
            let guard_status = format!(
                "{guard_status} · Port Shield {}",
                if !port_shield_enabled {
                    "off"
                } else if guard_elevated {
                    "active"
                } else {
                    "needs admin"
                }
            );

            // ---- upload spike (possible data exfiltration) ----
            let spiking = tx_bps > UPLOAD_SPIKE_BPS;
            if spiking && seen_alerts.insert(format!("spike-{}", tick / 30)) {
                new_alerts.push(Alert {
                    time: Local::now().format("%H:%M:%S").to_string(),
                    sev: Severity::Medium,
                    title: "Heavy upload".into(),
                    detail: format!(
                        "Sending {:.1} MB/s; check the connection list",
                        tx_bps / 1_048_576.0
                    ),
                    pid: 0,
                    exe: String::new(),
                    start_time: 0,
                });
            }
            if seen_alerts.len() > 5000 {
                seen_alerts.clear();
            }

            // ---- score: based on what is flagged right now ----
            let mut penalty: u32 = if spiking { 10 } else { 0 };
            for c in conns
                .iter()
                .chain(listeners.iter())
                .chain(udp_listeners.iter())
            {
                if let Some((sev, _)) = &c.flag {
                    penalty += match sev {
                        Severity::High => 25,
                        Severity::Medium => 10,
                    };
                }
            }
            let score = 100u32.saturating_sub(penalty);

            let order = |a: &Conn, b: &Conn| {
                b.flag
                    .as_ref()
                    .map(|f| f.0)
                    .cmp(&a.flag.as_ref().map(|f| f.0))
                    .then_with(|| a.process.cmp(&b.process))
            };
            conns.sort_by(order);
            listeners.sort_by(order);
            udp_listeners.sort_by(order);

            for a in &new_alerts {
                log_alert(a);
            }

            if let Ok(mut s) = shared.lock() {
                s.ready = true;
                s.rx_bps = rx_bps;
                s.tx_bps = tx_bps;
                s.total_rx = total_rx;
                s.total_tx = total_tx;
                push_hist(&mut s.rx_hist, rx_bps as f32);
                push_hist(&mut s.tx_hist, tx_bps as f32);
                s.conns = conns;
                s.listeners = listeners;
                s.udp_listeners = udp_listeners;
                s.processes = processes;
                s.score = score;
                s.coverage_limited = coverage_limited;
                s.coverage_status = if coverage_limited {
                    "Socket inventory unavailable; connection and listener results are incomplete"
                        .into()
                } else {
                    "TCP connections and TCP/UDP listeners sampled; UDP peers, packet contents, and some process ownership are not covered".into()
                };
                s.defender_status = security.defender.clone();
                s.defender_realtime = security.realtime.clone();
                s.defender_tamper = security.tamper.clone();
                s.defender_signatures = security.signatures.clone();
                s.firewall_status = security.firewall.clone();
                s.guard_elevated = guard_elevated;
                s.guard_status = guard_status;
                s.dns_status = dns_status.clone();
                s.managed_blocks = crate::security::managed_block_paths();
                s.managed_block_ips = crate::security::managed_block_ips();
                s.managed_block_ports = crate::security::managed_block_ports();
                s.managed_block_udp_ports = crate::security::managed_block_udp_ports();
                s.process_count = s.processes.len();
                s.updated = Local::now().format("%H:%M:%S").to_string();
                for a in new_alerts {
                    s.alerts.push_front(a);
                }
                s.alerts.truncate(MAX_ALERTS);
            }
            ctx.request_repaint();
        }
    });
}
