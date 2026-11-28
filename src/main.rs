#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod ai;
mod brand;
mod domain;
mod monitor;
mod security;

use domain::{Conn, NetworkStatus, Severity, Snapshot};
use eframe::egui::{self, Color32, RichText};
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use sysinfo::{Pid, ProcessesToUpdate, System};

#[derive(Clone, Copy, PartialEq, Eq)]
enum AppTheme {
    Midnight,
    Graphite,
    Twilight,
}

impl AppTheme {
    const ALL: [Self; 3] = [Self::Midnight, Self::Graphite, Self::Twilight];

    fn label(self) -> &'static str {
        match self {
            Self::Midnight => "Midnight teal",
            Self::Graphite => "Graphite lime",
            Self::Twilight => "Twilight violet",
        }
    }

    fn key(self) -> &'static str {
        match self {
            Self::Midnight => "midnight",
            Self::Graphite => "graphite",
            Self::Twilight => "twilight",
        }
    }

    fn from_key(key: &str) -> Self {
        match key.trim() {
            "graphite" => Self::Graphite,
            "twilight" => Self::Twilight,
            _ => Self::Midnight,
        }
    }

    fn accent(self) -> Color32 {
        match self {
            Self::Midnight => Color32::from_rgb(80, 222, 207),
            Self::Graphite => Color32::from_rgb(154, 231, 139),
            Self::Twilight => Color32::from_rgb(195, 151, 255),
        }
    }
}

#[derive(Clone, Copy)]
struct ColorPalette {
    canvas: Color32,
    chrome: Color32,
    card: Color32,
    elevated: Color32,
    border: Color32,
    text: Color32,
    muted: Color32,
    accent: Color32,
}

thread_local! {
    static ACTIVE_THEME: std::cell::Cell<AppTheme> = const { std::cell::Cell::new(AppTheme::Midnight) };
}

fn set_active_theme(theme: AppTheme) {
    ACTIVE_THEME.with(|active| active.set(theme));
}

fn theme_file_path() -> Option<PathBuf> {
    std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .map(PathBuf::from)
                .map(|home| home.join(".config"))
        })
        .map(|root| root.join("Lotts Labs").join("theme.txt"))
}

fn load_theme() -> AppTheme {
    theme_file_path()
        .and_then(|path| std::fs::read_to_string(path).ok())
        .map(|key| AppTheme::from_key(&key))
        .unwrap_or(AppTheme::Midnight)
}

fn save_theme(theme: AppTheme) {
    let Some(path) = theme_file_path() else {
        return;
    };
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(path, theme.key());
}

fn color_palette() -> ColorPalette {
    ACTIVE_THEME.with(|active| match active.get() {
        AppTheme::Midnight => ColorPalette {
            canvas: Color32::from_rgb(10, 16, 27),
            chrome: Color32::from_rgb(14, 22, 36),
            card: Color32::from_rgb(20, 31, 49),
            elevated: Color32::from_rgb(29, 44, 65),
            border: Color32::from_rgb(48, 67, 90),
            text: Color32::from_rgb(241, 246, 252),
            muted: Color32::from_rgb(166, 183, 202),
            accent: Color32::from_rgb(80, 222, 207),
        },
        AppTheme::Graphite => ColorPalette {
            canvas: Color32::from_rgb(15, 19, 22),
            chrome: Color32::from_rgb(20, 26, 29),
            card: Color32::from_rgb(27, 35, 37),
            elevated: Color32::from_rgb(38, 49, 49),
            border: Color32::from_rgb(62, 79, 72),
            text: Color32::from_rgb(239, 246, 239),
            muted: Color32::from_rgb(170, 190, 177),
            accent: Color32::from_rgb(154, 231, 139),
        },
        AppTheme::Twilight => ColorPalette {
            canvas: Color32::from_rgb(17, 14, 29),
            chrome: Color32::from_rgb(23, 19, 39),
            card: Color32::from_rgb(32, 26, 52),
            elevated: Color32::from_rgb(46, 37, 72),
            border: Color32::from_rgb(77, 63, 107),
            text: Color32::from_rgb(246, 241, 255),
            muted: Color32::from_rgb(189, 177, 213),
            accent: Color32::from_rgb(195, 151, 255),
        },
    })
}

#[allow(non_snake_case)]
fn BG_CANVAS() -> Color32 {
    color_palette().canvas
}
#[allow(non_snake_case)]
fn BG_CHROME() -> Color32 {
    color_palette().chrome
}
#[allow(non_snake_case)]
fn BG_CARD() -> Color32 {
    color_palette().card
}
#[allow(non_snake_case)]
fn BG_ELEVATED() -> Color32 {
    color_palette().elevated
}
#[allow(non_snake_case)]
fn BORDER() -> Color32 {
    color_palette().border
}
#[allow(non_snake_case)]
fn TEXT_PRIMARY() -> Color32 {
    color_palette().text
}
#[allow(non_snake_case)]
fn MUTED() -> Color32 {
    color_palette().muted
}
#[allow(non_snake_case)]
fn ACCENT() -> Color32 {
    color_palette().accent
}
const GREEN: Color32 = Color32::from_rgb(66, 220, 164);
const AMBER: Color32 = Color32::from_rgb(255, 194, 92);
const RED: Color32 = Color32::from_rgb(255, 112, 132);
const BLUE: Color32 = Color32::from_rgb(91, 183, 255);

fn firewall_profiles(status: &str) -> Vec<(&'static str, Option<bool>)> {
    status
        .split(',')
        .filter_map(|entry| {
            let (name, value) = entry.split_once(':')?;
            let name = match name.trim().to_ascii_lowercase().as_str() {
                "domain" => "Domain",
                "private" => "Private",
                "public" => "Public",
                _ => return None,
            };
            let enabled = match value.trim().to_ascii_lowercase().as_str() {
                "on" | "true" => Some(true),
                "off" | "false" => Some(false),
                _ => None,
            };
            Some((name, enabled))
        })
        .collect()
}

fn firewall_summary(status: &str) -> String {
    let profiles = firewall_profiles(status);
    if profiles.is_empty() {
        return match status.trim().to_ascii_lowercase().as_str() {
            "on" | "true" => "On".into(),
            "off" | "false" => "Off".into(),
            "" => "Unknown".into(),
            value if value.contains("unknown") || value.contains("unavailable") => "Unknown".into(),
            _ => "Check details".into(),
        };
    }

    let known = profiles
        .iter()
        .filter(|(_, enabled)| enabled.is_some())
        .count();
    let enabled = profiles
        .iter()
        .filter(|(_, enabled)| *enabled == Some(true))
        .count();
    if known == 0 {
        "Unknown".into()
    } else {
        format!("{enabled}/{} on", profiles.len().max(3))
    }
}

fn firewall_color(status: &str) -> Color32 {
    let profiles = firewall_profiles(status);
    if profiles.is_empty() {
        return match firewall_summary(status).as_str() {
            "On" => GREEN,
            "Off" => RED,
            "Unknown" => MUTED(),
            _ => AMBER,
        };
    }
    let known = profiles
        .iter()
        .filter(|(_, enabled)| enabled.is_some())
        .count();
    let enabled = profiles
        .iter()
        .filter(|(_, enabled)| *enabled == Some(true))
        .count();
    if known == 0 {
        MUTED()
    } else if known == profiles.len() && profiles.len() >= 3 && enabled == known {
        GREEN
    } else if known == profiles.len() && profiles.len() >= 3 && enabled == 0 {
        RED
    } else {
        AMBER
    }
}

fn firewall_profile_badges(ui: &mut egui::Ui, status: &str) {
    let profiles = firewall_profiles(status);
    if profiles.is_empty() {
        return;
    }
    ui.horizontal_wrapped(|ui| {
        for (name, enabled) in profiles {
            let (label, color) = match enabled {
                Some(true) => (format!("{name} on"), GREEN),
                Some(false) => (format!("{name} off"), RED),
                None => (format!("{name} unknown"), MUTED()),
            };
            badge(ui, &label, color);
        }
    });
}

const DOWNLOAD_URL: &str = match option_env!("LOTTS_LABS_DOWNLOAD_URL") {
    Some(url) => url,
    None => "https://github.com/myk02/LottsLab/releases/latest",
};

#[cfg(windows)]
use std::os::windows::process::CommandExt;
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x08000000;

fn find_project_root(executable: &Path) -> Option<PathBuf> {
    executable
        .ancestors()
        .find(|path| path.join("Cargo.toml").is_file())
        .map(Path::to_path_buf)
        .or_else(|| {
            std::env::current_dir().ok().and_then(|cwd| {
                cwd.ancestors()
                    .find(|path| path.join("Cargo.toml").is_file())
                    .map(Path::to_path_buf)
            })
        })
}

/// Locate VsDevCmd.bat by probing vswhere, then known fixed paths used
/// by Build Tools installs that live outside "Program Files".
#[cfg(windows)]
fn find_vsdevcmd() -> Option<PathBuf> {
    let vswhere_candidates = [
        r"C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe",
        r"C:\Program Files\Microsoft Visual Studio\Installer\vswhere.exe",
    ];
    for vswhere in &vswhere_candidates {
        let vswhere_path = PathBuf::from(vswhere);
        if vswhere_path.is_file() {
            if let Ok(out) = Command::new(&vswhere_path)
                .creation_flags(CREATE_NO_WINDOW)
                .args([
                    "-latest",
                    "-products",
                    "*",
                    "-requires",
                    "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
                    "-property",
                    "installationPath",
                ])
                .output()
            {
                let install = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !install.is_empty() {
                    let candidate = PathBuf::from(&install)
                        .join("Common7")
                        .join("Tools")
                        .join("VsDevCmd.bat");
                    if candidate.is_file() {
                        return Some(candidate);
                    }
                }
            }
        }
    }
    for root_dir in &[r"C:\Program", r"C:\VSBuildTools", r"C:\BuildTools"] {
        let candidate = PathBuf::from(root_dir)
            .join("Common7")
            .join("Tools")
            .join("VsDevCmd.bat");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Update the desktop shortcut to point at launch-sentinel.ps1 so every
/// double-click rebuilds and runs the latest source automatically.
#[cfg(windows)]
fn update_desktop_shortcut(_executable: &Path, root: &Path) -> String {
    let profile = std::env::var_os("USERPROFILE").map(PathBuf::from);
    let mut desktop_dirs = Vec::new();
    if let Some(one_drive) = std::env::var_os("OneDrive") {
        desktop_dirs.push(PathBuf::from(one_drive).join("Desktop"));
    }
    if let Some(ref profile) = profile {
        desktop_dirs.push(profile.join("OneDrive").join("Desktop"));
        desktop_dirs.push(profile.join("Desktop"));
    }
    desktop_dirs.dedup();
    let shortcut_name = "Lotts Labs.lnk";
    let mut shortcut = desktop_dirs
        .iter()
        .map(|desktop| desktop.join(shortcut_name))
        .find(|path| path.is_file());
    if shortcut.is_none() {
        for desktop in &desktop_dirs {
            let legacy = desktop.join("Sentinel.lnk");
            let branded = desktop.join(shortcut_name);
            if legacy.is_file() && !branded.exists() {
                if let Err(error) = std::fs::rename(&legacy, &branded) {
                    return format!("Could not rename the desktop shortcut: {error}");
                }
                shortcut = Some(branded);
                break;
            }
        }
    }
    if shortcut.is_none() {
        shortcut = desktop_dirs
            .iter()
            .find(|desktop| desktop.is_dir())
            .map(|desktop| desktop.join(shortcut_name));
    }
    let Some(shortcut) = shortcut else {
        return "Could not find a desktop folder for the Lotts Labs shortcut.".into();
    };
    let powershell = match security::system_binary("WindowsPowerShell\\v1.0\\powershell.exe") {
        Ok(path) => path,
        Err(error) => return format!("Could not update desktop shortcut: {error}"),
    };
    let launcher = root.join("launch-sentinel.ps1");
    let icon = root.join("assets").join("sentinel.ico");
    // Always point at the launcher so it rebuilds on every open.
    // We set the Arguments as a fixed string without embedded path quoting;
    // the launcher path is passed via LOTTS_LABS_LAUNCHER and read by
    // the PowerShell script itself.
    let script = "\
        $ErrorActionPreference='Stop'; \
        $shell=New-Object -ComObject WScript.Shell; \
        $link=$shell.CreateShortcut($env:LOTTS_LABS_LINK); \
        $link.TargetPath=$env:LOTTS_LABS_POWERSHELL; \
        $link.Arguments='-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File ' + '\"' + $env:LOTTS_LABS_LAUNCHER + '\"'; \
        $link.WorkingDirectory=$env:LOTTS_LABS_ROOT; \
        if (Test-Path $env:LOTTS_LABS_ICON) { $link.IconLocation=$env:LOTTS_LABS_ICON + ',0' }; \
        $link.Save()";
    match Command::new(&powershell)
        .creation_flags(CREATE_NO_WINDOW)
        .env("LOTTS_LABS_LINK", &shortcut)
        .env("LOTTS_LABS_POWERSHELL", &powershell)
        .env("LOTTS_LABS_LAUNCHER", &launcher)
        .env("LOTTS_LABS_ICON", &icon)
        .env("LOTTS_LABS_ROOT", root)
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
    {
        Ok(output) if output.status.success() => {
            "Desktop shortcut updated to use the launcher (rebuilds on every open).".into()
        }
        Ok(output) => format!(
            "New build ready; shortcut update failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ),
        Err(error) => format!("New build ready; shortcut update failed: {error}"),
    }
}

#[cfg(not(windows))]
fn update_desktop_shortcut(_executable: &Path, _root: &Path) -> String {
    "Desktop shortcut updates are available only on Windows.".into()
}

#[derive(PartialEq, Clone, Copy)]
enum Tab {
    Overview,
    Infrastructure,
    Processes,
    Connections,
    Listeners,
    Security,
    Ai,
}

struct App {
    shared: Arc<Mutex<Snapshot>>,
    tab: Tab,
    theme: AppTheme,
    filter: String,
    flagged_only: bool,
    exposed_only: bool,
    pending_kill: Option<(u32, String, String, u64)>,
    status_msg: String,
    pending_firewall: Option<(String, bool)>,
    pending_firewall_ip: Option<(String, bool)>,
    pending_firewall_port: Option<(u16, bool, domain::TransportProtocol)>,
    pending_harden: bool,
    compact: bool,
    launch_at_startup: bool,
    exit_confirm: bool,
    exit_requested: bool,
    ai_enabled: bool,
    ai_key_entry: String,
    ai_key_saved: bool,
    ai_auto: bool,
    ai_auto_pending: bool,
    ai_manual_pending: bool,
    ai_last_alerts: usize,
    ai_last_request: Option<std::time::Instant>,
    ai_requests_this_run: u32,
    ai_last_endpoint_fingerprint: String,
    last_alert_signature: String,
    last_notification: Option<std::time::Instant>,
    build_progress: Arc<Mutex<BuildProgress>>,
}

#[derive(Default)]
struct BuildProgress {
    running: bool,
    message: String,
    launch: Option<(PathBuf, PathBuf)>,
}

fn apply_theme(ctx: &egui::Context) {
    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = egui::vec2(10.0, 8.0);
    style.spacing.button_padding = egui::vec2(12.0, 8.0);
    style.spacing.window_margin = egui::Margin::same(20.0);
    style.spacing.indent = 16.0;
    style
        .text_styles
        .insert(egui::TextStyle::Body, egui::FontId::proportional(14.5));
    style
        .text_styles
        .insert(egui::TextStyle::Button, egui::FontId::proportional(14.0));
    style
        .text_styles
        .insert(egui::TextStyle::Heading, egui::FontId::proportional(25.0));
    style
        .text_styles
        .insert(egui::TextStyle::Small, egui::FontId::proportional(12.0));
    style
        .text_styles
        .insert(egui::TextStyle::Monospace, egui::FontId::monospace(12.5));

    // Prefer the native Windows 11 UI typeface. Retain egui's bundled font as
    // a glyph fallback for missing files and symbols.
    #[cfg(windows)]
    if let Some(windows_dir) = std::env::var_os("WINDIR") {
        let font_dir = PathBuf::from(windows_dir).join("Fonts");
        let preferred_fonts = ["SegUIVar.ttf", "segoeui.ttf"];
        let mut fonts = egui::FontDefinitions::default();
        if let Some(font_bytes) = preferred_fonts
            .iter()
            .find_map(|filename| std::fs::read(font_dir.join(filename)).ok())
        {
            fonts.font_data.insert(
                "Sentinel-SegoeUI".into(),
                egui::FontData::from_owned(font_bytes),
            );
            if let Some(proportional) = fonts.families.get_mut(&egui::FontFamily::Proportional) {
                proportional.insert(0, "Sentinel-SegoeUI".into());
            }
            ctx.set_fonts(fonts);
        }
    }

    let r_card = egui::Rounding::same(14.0);
    let r_ctrl = egui::Rounding::same(9.0);

    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = BG_CANVAS();
    visuals.window_fill = BG_CARD();
    visuals.extreme_bg_color = BG_CHROME();
    visuals.faint_bg_color = BG_ELEVATED();
    visuals.window_rounding = r_card;
    visuals.window_stroke = egui::Stroke::new(1.0_f32, BORDER());
    visuals.selection.bg_fill =
        Color32::from_rgba_unmultiplied(ACCENT().r(), ACCENT().g(), ACCENT().b(), 45);
    visuals.selection.stroke = egui::Stroke::new(1.0_f32, ACCENT());
    visuals.override_text_color = Some(TEXT_PRIMARY());
    visuals.hyperlink_color = BLUE;
    visuals.warn_fg_color = AMBER;
    visuals.error_fg_color = RED;

    visuals.widgets.noninteractive.bg_fill = BG_CARD();
    visuals.widgets.noninteractive.bg_stroke = egui::Stroke::new(1.0_f32, BORDER());
    visuals.widgets.noninteractive.fg_stroke = egui::Stroke::new(1.0_f32, TEXT_PRIMARY());
    visuals.widgets.noninteractive.rounding = r_ctrl;

    visuals.widgets.inactive.bg_fill = BG_ELEVATED();
    visuals.widgets.inactive.bg_stroke = egui::Stroke::new(1.0_f32, BORDER());
    visuals.widgets.inactive.fg_stroke = egui::Stroke::new(1.0_f32, TEXT_PRIMARY());
    visuals.widgets.inactive.rounding = r_ctrl;

    visuals.widgets.hovered.bg_fill = BG_ELEVATED();
    visuals.widgets.hovered.bg_stroke = egui::Stroke::new(1.0_f32, ACCENT());
    visuals.widgets.hovered.fg_stroke = egui::Stroke::new(1.0_f32, TEXT_PRIMARY());
    visuals.widgets.hovered.rounding = r_ctrl;

    let accent = ACCENT();
    visuals.widgets.active.bg_fill =
        Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), 92);
    visuals.widgets.active.bg_stroke = egui::Stroke::new(1.0_f32, ACCENT());
    visuals.widgets.active.fg_stroke = egui::Stroke::new(1.0_f32, TEXT_PRIMARY());
    visuals.widgets.active.rounding = r_ctrl;

    style.visuals = visuals;
    ctx.set_style(style);
}

fn main() -> eframe::Result<()> {
    let launch_compact = std::env::args().any(|arg| arg == "--compact");
    let (launch_at_startup, startup_status) = if cfg!(windows)
        && (security::launch_at_startup_enabled()
            || !security::launch_at_startup_disabled_by_user())
    {
        match security::set_launch_at_startup(true) {
            Ok(()) => (true, String::new()),
            Err(error) => (false, format!("Could not enable startup: {error}")),
        }
    } else {
        (false, String::new())
    };
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size(if launch_compact {
                [520.0, 460.0]
            } else {
                [1180.0, 780.0]
            })
            .with_min_inner_size(if launch_compact {
                [500.0, 430.0]
            } else {
                [900.0, 620.0]
            })
            .with_icon(brand::icon_data())
            .with_title("Lotts Labs"),
        ..Default::default()
    };
    eframe::run_native(
        "Lotts Labs",
        options,
        Box::new(|cc| {
            let theme = load_theme();
            set_active_theme(theme);
            apply_theme(&cc.egui_ctx);
            let shared = Arc::new(Mutex::new(Snapshot {
                network_status: NetworkStatus::Checking,
                guard_enabled: true,
                port_shield_enabled: true,
                ..Snapshot::default()
            }));
            monitor::spawn(shared.clone(), cc.egui_ctx.clone());
            Ok(Box::new(App {
                shared,
                tab: Tab::Overview,
                theme,
                filter: String::new(),
                flagged_only: false,
                exposed_only: false,
                pending_kill: None,
                pending_firewall: None,
                pending_firewall_ip: None,
                pending_firewall_port: None,
                pending_harden: false,
                status_msg: startup_status,
                compact: launch_compact,
                launch_at_startup,
                exit_confirm: false,
                exit_requested: false,
                ai_enabled: false,
                ai_key_entry: String::new(),
                ai_key_saved: ai::has_key(),
                ai_auto: false,
                ai_auto_pending: false,
                ai_manual_pending: false,
                ai_last_alerts: 0,
                ai_last_request: None,
                ai_requests_this_run: 0,
                ai_last_endpoint_fingerprint: String::new(),
                last_alert_signature: String::new(),
                last_notification: None,
                build_progress: Arc::new(Mutex::new(BuildProgress::default())),
            }))
        }),
    )
}

fn sev_color(s: Severity) -> Color32 {
    match s {
        Severity::High => RED,
        Severity::Medium => AMBER,
    }
}

fn fmt_rate(bps: f64) -> String {
    if bps >= 1_048_576.0 {
        format!("{:.2} MB/s", bps / 1_048_576.0)
    } else if bps >= 1024.0 {
        format!("{:.1} KB/s", bps / 1024.0)
    } else {
        format!("{:.0} B/s", bps.max(0.0))
    }
}

fn fmt_total(bytes: u64) -> String {
    let bytes = bytes as f64;
    if bytes >= 1_073_741_824.0 {
        format!("{:.2} GB", bytes / 1_073_741_824.0)
    } else if bytes >= 1_048_576.0 {
        format!("{:.1} MB", bytes / 1_048_576.0)
    } else if bytes >= 1024.0 {
        format!("{:.1} KB", bytes / 1024.0)
    } else {
        format!("{bytes:.0} B")
    }
}

fn traffic_panel(
    ui: &mut egui::Ui,
    title: &str,
    rate: f64,
    total: u64,
    history: &VecDeque<f32>,
    color: Color32,
) {
    card(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label(RichText::new(title).size(10.5).strong().color(MUTED()));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                badge(ui, "Live", color);
            });
        });
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(fmt_rate(rate))
                    .size(20.0)
                    .strong()
                    .color(color),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(
                    RichText::new(format!("{} total", fmt_total(total)))
                        .small()
                        .color(MUTED()),
                );
            });
        });
        let (response, painter) =
            ui.allocate_painter(egui::vec2(ui.available_width(), 58.0), egui::Sense::hover());
        let rect = response.rect;
        painter.rect_filled(rect, 8.0, BG_CHROME());
        painter.rect_stroke(rect, 8.0, egui::Stroke::new(1.0_f32, BORDER()));
        let inset = egui::Rect::from_min_max(
            rect.min + egui::vec2(8.0, 8.0),
            rect.max - egui::vec2(8.0, 8.0),
        );
        for step in 1..4 {
            let y = egui::lerp(inset.top()..=inset.bottom(), step as f32 / 4.0);
            painter.line_segment(
                [egui::pos2(inset.left(), y), egui::pos2(inset.right(), y)],
                egui::Stroke::new(1.0_f32, BORDER()),
            );
        }
        if history.len() > 1 {
            let max = history.iter().copied().fold(1024.0_f32, f32::max).max(1.0);
            let points: Vec<egui::Pos2> = history
                .iter()
                .enumerate()
                .map(|(index, sample)| {
                    let x = egui::lerp(
                        inset.left()..=inset.right(),
                        index as f32 / (history.len() - 1) as f32,
                    );
                    let normalized = (*sample / max).clamp(0.0, 1.0);
                    let y = egui::lerp(inset.bottom()..=inset.top(), normalized);
                    egui::pos2(x, y)
                })
                .collect();
            painter.add(egui::Shape::line(
                points.clone(),
                egui::Stroke::new(2.0_f32, color),
            ));
            if let Some(last) = points.last() {
                painter.circle_filled(*last, 3.5, color);
            }
        }
        painter.text(
            egui::pos2(inset.left(), inset.top()),
            egui::Align2::LEFT_TOP,
            "3 MIN",
            egui::FontId::proportional(9.0),
            MUTED(),
        );
        painter.text(
            egui::pos2(inset.right(), inset.top()),
            egui::Align2::RIGHT_TOP,
            "NOW",
            egui::FontId::proportional(9.0),
            MUTED(),
        );
    });
}

fn card(ui: &mut egui::Ui, add_contents: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::none()
        .fill(BG_CARD())
        .stroke(egui::Stroke::new(1.0_f32, BORDER()))
        .rounding(14.0)
        .inner_margin(egui::Margin::symmetric(16.0, 13.0))
        .show(ui, add_contents);
}

fn row_card(ui: &mut egui::Ui, add_contents: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::none()
        .fill(BG_CHROME())
        .stroke(egui::Stroke::new(1.0_f32, BORDER()))
        .rounding(10.0)
        .inner_margin(egui::Margin::symmetric(12.0, 9.0))
        .show(ui, add_contents);
}

fn badge(ui: &mut egui::Ui, text: &str, color: Color32) -> egui::Response {
    let fill = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 26);
    let stroke = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 70);
    egui::Frame::none()
        .fill(fill)
        .stroke(egui::Stroke::new(1.0_f32, stroke))
        .rounding(12.0)
        .inner_margin(egui::Margin::symmetric(8.0, 3.0))
        .show(ui, |ui| {
            ui.label(RichText::new(text).size(11.5).strong().color(color));
        })
        .response
}

fn stat_card(ui: &mut egui::Ui, label: &str, value: &str, color: Color32) {
    egui::Frame::none()
        .fill(BG_CARD())
        .stroke(egui::Stroke::new(1.0_f32, Color32::from_rgb(35, 52, 74)))
        .rounding(14.0)
        .inner_margin(egui::Margin::symmetric(15.0, 13.0))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                let (marker, _) =
                    ui.allocate_exact_size(egui::vec2(3.0, 44.0), egui::Sense::hover());
                ui.painter().rect_filled(marker, 2.0, color);
                ui.add_space(7.0);
                ui.vertical(|ui| {
                    ui.label(RichText::new(label).size(11.0).strong().color(MUTED()));
                    ui.add_space(2.0);
                    ui.label(
                        RichText::new(value)
                            .size(24.0)
                            .strong()
                            .color(color)
                            .text_style(egui::TextStyle::Heading),
                    );
                });
            });
        });
}

fn filter_toggle(ui: &mut egui::Ui, enabled: &mut bool, title: &str, hint: &str, count: usize) {
    let fill = if *enabled { BG_ELEVATED() } else { BG_CARD() };
    let border = if *enabled { ACCENT() } else { BORDER() };
    egui::Frame::none()
        .fill(fill)
        .stroke(egui::Stroke::new(1.0_f32, border))
        .rounding(12.0)
        .inner_margin(egui::Margin::symmetric(14.0, 11.0))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.checkbox(enabled, "");
                ui.vertical(|ui| {
                    ui.label(RichText::new(title).strong().size(12.5));
                    ui.label(RichText::new(hint).small().color(MUTED()));
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let status = if *enabled {
                        format!("{count} exposed")
                    } else {
                        "Off".into()
                    };
                    badge(ui, &status, if *enabled { ACCENT() } else { MUTED() });
                });
            });
        });
}

fn protection_tile(ui: &mut egui::Ui, label: &str, value: &str, color: Color32) {
    egui::Frame::none()
        .fill(BG_CHROME())
        .rounding(10.0)
        .inner_margin(egui::Margin::symmetric(10.0, 8.0))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                let (dot, _) = ui.allocate_exact_size(egui::vec2(8.0, 8.0), egui::Sense::hover());
                ui.painter().circle_filled(dot.center(), 4.0, color);
                ui.vertical(|ui| {
                    ui.label(RichText::new(label).size(10.0).strong().color(MUTED()));
                    ui.label(RichText::new(value).size(12.0).strong().color(color));
                });
            });
        });
}

fn compact_metric(ui: &mut egui::Ui, label: &str, value: &str, color: Color32) {
    egui::Frame::none()
        .fill(BG_CHROME())
        .rounding(10.0)
        .inner_margin(egui::Margin::symmetric(6.0, 8.0))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.vertical_centered(|ui| {
                ui.label(RichText::new(value).size(22.0).strong().color(color));
                ui.label(RichText::new(label).size(9.5).strong().color(MUTED()));
            });
        });
}

fn setting_toggle(ui: &mut egui::Ui, enabled: &mut bool, title: &str, hint: &str) -> bool {
    let fill = if *enabled { BG_ELEVATED() } else { BG_CHROME() };
    let mut changed = false;
    egui::Frame::none()
        .fill(fill)
        .stroke(egui::Stroke::new(1.0_f32, BORDER()))
        .rounding(12.0)
        .inner_margin(egui::Margin::symmetric(13.0, 10.0))
        .show(ui, |ui| {
            changed = ui.checkbox(enabled, title).changed();
            ui.label(RichText::new(hint).small().color(MUTED()));
        });
    changed
}

fn page_header(
    ui: &mut egui::Ui,
    title: &str,
    subtitle: &str,
    context: &str,
    context_color: Color32,
) {
    egui::Frame::none()
        .fill(BG_CARD())
        .stroke(egui::Stroke::new(1.0_f32, BORDER()))
        .rounding(14.0)
        .inner_margin(egui::Margin::symmetric(18.0, 15.0))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.heading(RichText::new(title).size(25.0).strong());
                    ui.label(RichText::new(subtitle).size(13.5).color(MUTED()));
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    badge(ui, context, context_color);
                });
            });
        });
}

fn feedback_color(message: &str) -> Color32 {
    let message = message.to_ascii_lowercase();
    if [
        "failed",
        "could not",
        "error",
        "partial",
        "refusing",
        "cancelled",
        "canceled",
    ]
    .iter()
    .any(|needle| message.contains(needle))
    {
        RED
    } else if [
        "starting",
        "updating",
        "configuring",
        "locking",
        "unavailable",
        "…",
    ]
    .iter()
    .any(|needle| message.contains(needle))
    {
        AMBER
    } else {
        GREEN
    }
}

fn kv_row(ui: &mut egui::Ui, key: &str, value: &str, color: Color32) {
    egui::Frame::none()
        .fill(BG_CHROME())
        .rounding(7.0)
        .inner_margin(egui::Margin::symmetric(10.0, 6.0))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(RichText::new(key).color(MUTED()));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(RichText::new(value).strong().color(color));
                });
            });
        });
}

fn nav_button(ui: &mut egui::Ui, selected: bool, label: &str, count: Option<usize>) -> bool {
    let width = ui.available_width();
    let desired = egui::vec2(width, 40.0);
    let (rect, response) = ui.allocate_exact_size(desired, egui::Sense::click());
    let bg = if selected {
        Color32::from_rgba_unmultiplied(ACCENT().r(), ACCENT().g(), ACCENT().b(), 26)
    } else if response.hovered() {
        Color32::from_rgb(24, 37, 56)
    } else {
        Color32::TRANSPARENT
    };
    ui.painter().rect_filled(rect, 9.0, bg);
    if selected {
        let bar = egui::Rect::from_min_size(
            egui::pos2(rect.left(), rect.top() + 6.0),
            egui::vec2(3.0, rect.height() - 12.0),
        );
        ui.painter().rect_filled(bar, 2.0, ACCENT());
        ui.painter().rect_stroke(
            rect,
            9.0,
            egui::Stroke::new(
                1.0_f32,
                Color32::from_rgba_unmultiplied(ACCENT().r(), ACCENT().g(), ACCENT().b(), 48),
            ),
        );
    }
    if response.has_focus() {
        ui.painter()
            .rect_stroke(rect, 9.0, egui::Stroke::new(2.0_f32, ACCENT()));
    }
    let text_color = if selected { TEXT_PRIMARY() } else { MUTED() };
    ui.painter().text(
        egui::pos2(rect.left() + 14.0, rect.center().y),
        egui::Align2::LEFT_CENTER,
        label,
        egui::FontId::proportional(14.5),
        text_color,
    );
    if let Some(n) = count {
        let count_rect = egui::Rect::from_center_size(
            egui::pos2(rect.right() - 20.0, rect.center().y),
            egui::vec2(28.0, 20.0),
        );
        ui.painter().rect_filled(
            count_rect,
            7.0,
            if selected {
                Color32::from_rgba_unmultiplied(ACCENT().r(), ACCENT().g(), ACCENT().b(), 30)
            } else {
                BG_ELEVATED()
            },
        );
        ui.painter().text(
            count_rect.center(),
            egui::Align2::CENTER_CENTER,
            n.to_string(),
            egui::FontId::proportional(11.0),
            if selected { ACCENT() } else { MUTED() },
        );
    }
    response.clicked()
}

fn filter_bar(ui: &mut egui::Ui, filter: &mut String, flagged_only: &mut bool, hint: &str) {
    ui.horizontal(|ui| {
        let search_width = (ui.available_width() * 0.52).clamp(210.0, 380.0);
        ui.add(
            egui::TextEdit::singleline(filter)
                .hint_text(hint)
                .desired_width(search_width),
        );
        if !filter.is_empty() && ui.small_button("Clear").clicked() {
            filter.clear();
        }
        ui.checkbox(flagged_only, "Flagged");
    });
}

fn kill_process(pid: u32, expected_exe: &str, expected_start: u64) -> String {
    if pid <= 4 || pid == std::process::id() {
        return "Refusing to terminate a system process or Lotts Labs itself".into();
    }
    let p = Pid::from_u32(pid);
    let mut sys = System::new();
    sys.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[p]),
        true,
        sysinfo::ProcessRefreshKind::new().with_exe(sysinfo::UpdateKind::OnlyIfNotSet),
    );
    match sys.process(p) {
        Some(proc_) => {
            if expected_start != 0 && proc_.start_time() != expected_start {
                return format!("Refusing to terminate PID {pid}: the process has changed since it was selected");
            }
            let proc_name = proc_.name().to_string_lossy().to_string();
            let actual = proc_
                .exe()
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_default();
            let exe_mismatch = !expected_exe.is_empty()
                && !actual.is_empty()
                && !actual.eq_ignore_ascii_case(expected_exe);
            if exe_mismatch
                || !security::process_can_be_terminated(
                    pid,
                    &proc_name,
                    &actual,
                    std::process::id(),
                )
            {
                return format!("Refusing to terminate PID {pid}: its executable identity changed or is protected");
            }
            match security::terminate_process_tree_with_elevation(
                pid,
                &proc_name,
                &actual,
                std::process::id(),
                true,
            ) {
                Ok(msg) => msg,
                Err(err) => format!("Could not terminate {proc_name} (PID {pid}): {err}"),
            }
        }
        None => "Process had already exited".into(),
    }
}

#[cfg(windows)]
fn play_alert_sound() {
    #[link(name = "User32")]
    unsafe extern "system" {
        fn MessageBeep(kind: u32) -> i32;
    }
    unsafe {
        let _ = MessageBeep(0x30); // MB_ICONEXCLAMATION
    }
}

/// Show a native Windows notification area pop-up. Windows places this in the
/// same right-side notification area used by other desktop apps; the call is
/// intentionally fire-and-forget so monitoring never waits for the pop-up.
#[cfg(windows)]
fn show_windows_alert(title: &str, detail: &str) {
    let Ok(powershell) = security::system_binary("WindowsPowerShell\\v1.0\\powershell.exe") else {
        return;
    };
    let script = r#"
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
$icon = New-Object System.Windows.Forms.NotifyIcon
$icon.Icon = [System.Drawing.SystemIcons]::Warning
$icon.BalloonTipIcon = [System.Windows.Forms.ToolTipIcon]::Warning
$icon.BalloonTipTitle = $env:SENTINEL_ALERT_TITLE
$icon.BalloonTipText = $env:SENTINEL_ALERT_DETAIL
$icon.Visible = $true
$icon.ShowBalloonTip(10000)
Start-Sleep -Seconds 11
$icon.Dispose()
"#;
    let _ = Command::new(powershell)
        .creation_flags(CREATE_NO_WINDOW)
        .env(
            "SENTINEL_ALERT_TITLE",
            title.chars().take(63).collect::<String>(),
        )
        .env(
            "SENTINEL_ALERT_DETAIL",
            detail.chars().take(240).collect::<String>(),
        )
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle",
            "Hidden",
            "-Command",
            script,
        ])
        .spawn();
}

#[cfg(not(windows))]
fn show_windows_alert(_title: &str, _detail: &str) {}

#[cfg(not(windows))]
fn play_alert_sound() {}

fn read_cargo_version(root: &Path) -> String {
    std::fs::read_to_string(root.join("Cargo.toml"))
        .ok()
        .and_then(|text| {
            text.lines().find_map(|line| {
                let trimmed = line.trim();
                trimmed
                    .strip_prefix("version")
                    .and_then(|rest| rest.trim().strip_prefix('='))
                    .and_then(|val| val.trim().strip_prefix('"'))
                    .and_then(|val| val.strip_suffix('"'))
                    .map(str::to_owned)
            })
        })
        .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string())
}

fn stage_run_executable(built_exe: &Path, root: &Path, version: &str) -> PathBuf {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let run_dir = root
        .join("target")
        .join("sentinel-runs")
        .join(format!("v{version}-live-{stamp}"));
    if std::fs::create_dir_all(&run_dir).is_ok() {
        let dest = run_dir.join("lotts-labs.exe");
        if std::fs::copy(built_exe, &dest).is_ok() {
            return dest;
        }
    }
    built_exe.to_path_buf()
}

impl App {
    fn enter_compact(&mut self, ctx: &egui::Context) {
        self.compact = true;
        ctx.send_viewport_cmd(egui::ViewportCommand::MinInnerSize(egui::vec2(
            500.0, 430.0,
        )));
        ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(egui::vec2(520.0, 460.0)));
        ctx.send_viewport_cmd(egui::ViewportCommand::WindowLevel(
            egui::WindowLevel::AlwaysOnTop,
        ));
        ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
    }

    fn open_dashboard(&mut self, ctx: &egui::Context) {
        self.compact = false;
        ctx.send_viewport_cmd(egui::ViewportCommand::MinInnerSize(egui::vec2(
            900.0, 620.0,
        )));
        ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(egui::vec2(1180.0, 780.0)));
        ctx.send_viewport_cmd(egui::ViewportCommand::WindowLevel(
            egui::WindowLevel::Normal,
        ));
        ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
    }

    fn start_source_update(&mut self, ctx: &egui::Context) {
        let Some(root) = std::env::current_exe()
            .ok()
            .and_then(|executable| find_project_root(&executable))
        else {
            self.status_msg = "Could not find Cargo.toml beside this app. Open the source project to build updates.".into();
            return;
        };
        if let Ok(mut state) = self.build_progress.lock() {
            if state.running {
                return;
            }
            state.running = true;
            state.message = "Building latest source…".into();
            state.launch = None;
        }
        let progress = self.build_progress.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let default_release = root.join("target").join("release").join("lotts-labs.exe");
            let running_default_release = std::env::current_exe()
                .ok()
                .map(|cur| {
                    cur.to_string_lossy()
                        .eq_ignore_ascii_case(&default_release.to_string_lossy())
                })
                .unwrap_or(false);
            let use_live_dir = running_default_release;
            let live_target = root.join("target").join("sentinel-live-update");
            let built_exe = if use_live_dir {
                live_target.join("release").join("lotts-labs.exe")
            } else {
                default_release
            };

            let result = {
                #[cfg(windows)]
                {
                    let cmd_file = std::env::temp_dir()
                        .join(format!("sentinel-live-build-{}.cmd", std::process::id()));
                    let mut script = String::from("@echo off\r\n");
                    if let Some(vsdevcmd) = find_vsdevcmd() {
                        script.push_str(&format!(
                            "call \"{}\" -arch=x64 -host_arch=x64 >nul\r\nif errorlevel 1 exit /b %errorlevel%\r\n",
                            vsdevcmd.display()
                        ));
                    }
                    if use_live_dir {
                        script.push_str(&format!(
                            "cargo build --release --offline --target-dir \"{}\"\r\n",
                            live_target.display()
                        ));
                    } else {
                        script.push_str("cargo build --release --offline\r\n");
                    }
                    script.push_str("exit /b %errorlevel%\r\n");
                    let write_res = std::fs::write(&cmd_file, &script);
                    let out = match write_res {
                        Ok(()) => Command::new(
                            std::env::var_os("ComSpec")
                                .map(PathBuf::from)
                                .unwrap_or_else(|| PathBuf::from("cmd.exe")),
                        )
                        .creation_flags(CREATE_NO_WINDOW)
                        .current_dir(&root)
                        .args(["/d", "/c"])
                        .arg(&cmd_file)
                        .output(),
                        Err(e) => Err(e),
                    };
                    let _ = std::fs::remove_file(&cmd_file);
                    out
                }
                #[cfg(not(windows))]
                {
                    let mut cmd = Command::new("cargo");
                    cmd.current_dir(&root)
                        .args(["build", "--release", "--offline"]);
                    if use_live_dir {
                        cmd.arg("--target-dir").arg(&live_target);
                    }
                    cmd.output()
                }
            };

            match result {
                Ok(output) if output.status.success() => {
                    if !built_exe.is_file() {
                        if let Ok(mut state) = progress.lock() {
                            state.running = false;
                            state.message = format!(
                                "Build reported success but {} was not created.",
                                built_exe.display()
                            );
                        }
                        ctx.request_repaint();
                        return;
                    }
                    let version = read_cargo_version(&root);
                    let run_exe = stage_run_executable(&built_exe, &root, &version);
                    let shortcut = update_desktop_shortcut(&run_exe, &root);
                    if let Ok(mut state) = progress.lock() {
                        state.message = format!("Updated to v{version}. {shortcut} Restarting…");
                        state.launch = Some((run_exe, root));
                    }
                    ctx.request_repaint();
                }
                Ok(output) => {
                    let detail = String::from_utf8_lossy(&output.stderr).trim().to_owned();
                    let detail: String = detail
                        .chars()
                        .rev()
                        .take(1600)
                        .collect::<String>()
                        .chars()
                        .rev()
                        .collect();
                    if let Ok(mut state) = progress.lock() {
                        state.running = false;
                        state.message = if detail.is_empty() {
                            "Build failed. Install Visual Studio C++ Build Tools, including link.exe, then retry.".into()
                        } else {
                            detail
                        };
                    }
                    ctx.request_repaint();
                }
                Err(error) => {
                    if let Ok(mut state) = progress.lock() {
                        state.running = false;
                        state.message = format!("Could not start Cargo: {error}");
                    }
                    ctx.request_repaint();
                }
            }
        });
    }

    fn request_vpn_connection(&self, name: String, connect: bool, ctx: &egui::Context) {
        if let Ok(mut state) = self.shared.lock() {
            state.action_status = format!(
                "{} VPN profile '{}'…",
                if connect {
                    "Connecting"
                } else {
                    "Disconnecting"
                },
                name
            );
        }
        let shared = self.shared.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let message = security::set_vpn_connection(&name, connect);
            let connections = security::query_vpn_connections();
            if let Ok(mut state) = shared.lock() {
                state.action_status = message;
                state.vpn_connections = connections;
            }
            ctx.request_repaint();
        });
    }

    fn conn_table(
        &mut self,
        ui: &mut egui::Ui,
        _ctx: &egui::Context,
        id: &str,
        title: &str,
        rows: &[Conn],
        blocked_ports: &[u16],
        blocked_udp_ports: &[u16],
        remote_header: &str,
        show_filters: bool,
    ) {
        let is_listeners = id.contains("listeners");
        let overview_table = id.starts_with("overview_");
        ui.horizontal(|ui| {
            if !title.is_empty() {
                ui.heading(RichText::new(title).size(22.0).strong());
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if is_listeners && !overview_table && show_filters {
                    ui.checkbox(&mut self.exposed_only, "Exposed only");
                }
                if !overview_table && show_filters {
                    filter_bar(
                        ui,
                        &mut self.filter,
                        &mut self.flagged_only,
                        "Search apps, PIDs, or addresses…",
                    );
                }
            });
        });
        ui.add_space(8.0);
        let q = self.filter.trim().to_lowercase();
        let filtered: Vec<&Conn> = rows
            .iter()
            .filter(|c| {
                if self.flagged_only && c.flag.is_none() {
                    return false;
                }
                if is_listeners && self.exposed_only && !c.open_to_network {
                    return false;
                }
                if q.is_empty() {
                    return true;
                }
                c.process.to_lowercase().contains(&q)
                    || c.pid.to_string().contains(&q)
                    || c.local.to_lowercase().contains(&q)
                    || c.remote.to_lowercase().contains(&q)
            })
            .collect();
        if filtered.is_empty() {
            card(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.vertical_centered(|ui| {
                    ui.add_space(16.0);
                    ui.label(RichText::new("No matching entries").size(16.0).strong());
                    ui.label(RichText::new("Everything looks quiet here.").color(MUTED()));
                    ui.add_space(16.0);
                });
            });
            return;
        }
        let draw_rows = |this: &mut Self, ui: &mut egui::Ui| {
            ui.push_id(id, |ui| {
                for c in &filtered {
                    let port_blocked = is_listeners
                        && match c.protocol {
                            domain::TransportProtocol::Tcp => blocked_ports.contains(&c.local_port),
                            domain::TransportProtocol::Udp => {
                                blocked_udp_ports.contains(&c.local_port)
                            }
                        };
                    ui.push_id((c.pid, &c.local, &c.remote), |ui| {
                        row_card(ui, |ui| {
                            ui.vertical(|ui| {
                                ui.horizontal(|ui| {
                                    match &c.flag {
                                        Some((sev, msg)) => {
                                            badge(ui, sev.label(), sev_color(*sev))
                                                .on_hover_text(msg);
                                        }
                                        None if port_blocked => {
                                            badge(ui, "Blocked", BLUE);
                                        }
                                        None if is_listeners && c.open_to_network => {
                                            badge(ui, "Exposed", AMBER);
                                        }
                                        None => {
                                            badge(ui, "OK", GREEN);
                                        }
                                    }
                                    if c.protocol == domain::TransportProtocol::Udp {
                                        badge(ui, "UDP", BLUE);
                                    }
                                    ui.vertical(|ui| {
                                        ui.label(RichText::new(&c.process).size(14.0).strong())
                                            .on_hover_text(&c.exe);
                                        ui.label(
                                            RichText::new(format!("PID {}", c.pid))
                                                .size(10.5)
                                                .color(MUTED()),
                                        );
                                    });
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            if security::process_can_be_terminated(
                                                c.pid,
                                                &c.process,
                                                &c.exe,
                                                std::process::id(),
                                            ) && ui.small_button("End task").clicked()
                                            {
                                                this.pending_kill = Some((
                                                    c.pid,
                                                    c.process.clone(),
                                                    c.exe.clone(),
                                                    c.start_time,
                                                ));
                                            }
                                            if is_listeners && c.local_port > 0 {
                                                let btn_label = if port_blocked {
                                                    "Unblock port"
                                                } else {
                                                    "Block port"
                                                };
                                                if ui.small_button(btn_label).clicked() {
                                                    this.pending_firewall_port = Some((
                                                        c.local_port,
                                                        !port_blocked,
                                                        c.protocol,
                                                    ));
                                                }
                                            }
                                            if !c.exe.is_empty()
                                                && ui.small_button("Block app").clicked()
                                            {
                                                this.pending_firewall = Some((c.exe.clone(), true));
                                            }
                                            if let Some(ip) = c.remote_ip {
                                                if ui.small_button("Block IP").clicked() {
                                                    this.pending_firewall_ip =
                                                        Some((ip.to_string(), true));
                                                }
                                            }
                                        },
                                    );
                                });
                                ui.add_space(4.0);
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(
                                        RichText::new(format!(
                                            "{}  →  {}: {}",
                                            c.local, remote_header, c.remote
                                        ))
                                        .size(12.0)
                                        .color(TEXT_PRIMARY()),
                                    );
                                    if let Some((_, msg)) = &c.flag {
                                        ui.label(RichText::new(msg).size(11.0).color(AMBER));
                                    }
                                });
                            });
                        });
                    });
                    ui.add_space(6.0);
                }
            });
        };
        if overview_table {
            draw_rows(self, ui);
        } else {
            egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .show(ui, |ui| draw_rows(self, ui));
        }
    }

    fn overview(&mut self, ui: &mut egui::Ui, snap: &Snapshot) {
        let flagged_processes = snap.processes.iter().filter(|p| p.risk.is_some()).count();
        let flagged_endpoints = snap
            .conns
            .iter()
            .chain(snap.listeners.iter())
            .chain(snap.udp_listeners.iter())
            .filter(|entry| entry.flag.is_some())
            .count();
        let flagged = flagged_processes + flagged_endpoints;
        let suspicious_peers: Vec<_> = snap
            .conns
            .iter()
            .filter_map(|connection| {
                connection.flag.as_ref().and_then(|(severity, reason)| {
                    connection.remote_ip.map(|ip| {
                        (
                            ip,
                            connection.remote.as_str(),
                            connection.process.as_str(),
                            *severity,
                            reason.as_str(),
                        )
                    })
                })
            })
            .collect();
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let wide = ui.available_width() >= 760.0;
                let (status_text, status_color, status_detail) = if !snap.ready {
                    ("Scanning", BLUE, "Gathering your first network snapshot")
                } else if flagged == 0 {
                    ("All clear", GREEN, "No suspicious activity detected")
                } else {
                    ("Review activity", AMBER, "Items need your review")
                };
                egui::Frame::none()
                    .fill(BG_ELEVATED())
                    .stroke(egui::Stroke::new(1.0_f32, BORDER()))
                    .rounding(18.0)
                    .inner_margin(egui::Margin::symmetric(22.0, 20.0))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            brand::paint_mark(ui, 46.0);
                            ui.add_space(6.0);
                            ui.vertical(|ui| {
                                ui.label(RichText::new("LOTTS LABS  /  OVERVIEW").size(10.5).strong().color(ACCENT()));
                                ui.add_space(3.0);
                                ui.heading(RichText::new("Network at a glance").size(25.0).strong());
                                ui.label(RichText::new("Live visibility into your device and its connections").size(12.0).color(MUTED()));
                            });
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                egui::Frame::none().fill(BG_CHROME()).stroke(egui::Stroke::new(1.0_f32, BORDER())).rounding(12.0).inner_margin(egui::Margin::symmetric(13.0, 9.0)).show(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        let (dot, _) = ui.allocate_exact_size(egui::vec2(8.0, 8.0), egui::Sense::hover());
                                        ui.painter().circle_filled(dot.center(), 4.0, status_color);
                                        ui.vertical(|ui| {
                                            badge(ui, status_text, status_color).on_hover_text("Based on Lotts Labs' latest local snapshot.");
                                            ui.label(RichText::new(status_detail).size(10.5).color(MUTED()));
                                            if !snap.updated.is_empty() {
                                                ui.label(RichText::new(format!("Updated {}", snap.updated)).size(9.5).color(MUTED()));
                                            }
                                        });
                                    });
                                });
                            });
                        });
                    });
                ui.add_space(10.0);

                let metric_columns = if wide { 4 } else { 2 };
                ui.columns(metric_columns, |cols| {
                    let metrics = [
                        ("Connections", snap.conns.len().to_string(), BLUE),
                        (
                            "Listeners",
                            format!(
                                "{} TCP · {} UDP",
                                snap.listeners.len(),
                                snap.udp_listeners.len()
                            ),
                            AMBER,
                        ),
                        ("Processes", snap.process_count.to_string(), TEXT_PRIMARY()),
                        (
                            "Flagged",
                            flagged.to_string(),
                            if flagged == 0 { GREEN } else { RED },
                        ),
                    ];
                    for (index, (label, value, color)) in metrics.iter().enumerate() {
                        stat_card(&mut cols[index % metric_columns], label, value, *color);
                    }
                });
                ui.add_space(7.0);
                ui.horizontal_wrapped(|ui| {
                    let download_button = egui::Button::new(
                        RichText::new("Get Lotts Labs")
                            .strong()
                            .color(BG_CANVAS()),
                    )
                    .fill(ACCENT())
                    .rounding(egui::Rounding::same(9.0));
                    if ui.add(download_button).clicked() {
                        if DOWNLOAD_URL.starts_with("https://") {
                            ui.ctx().open_url(egui::OpenUrl::new_tab(DOWNLOAD_URL));
                        } else {
                            self.status_msg = "Lotts Labs download page must use a secure HTTPS address.".into();
                        }
                    }
                    let review_label = if flagged > 0 {
                        format!("Review activity · {flagged}")
                    } else {
                        "View connections".to_string()
                    };
                    if ui.small_button(review_label).clicked() {
                        self.tab = Tab::Connections;
                    }
                });
                ui.add_space(8.0);

                ui.label(
                    RichText::new("Network traffic")
                        .size(10.5)
                        .strong()
                        .color(MUTED()),
                );
                ui.add_space(4.0);
                ui.columns(if wide { 2 } else { 1 }, |cols| {
                    traffic_panel(
                        &mut cols[0],
                        "Incoming",
                        snap.rx_bps,
                        snap.total_rx,
                        &snap.rx_hist,
                        BLUE,
                    );
                    if wide {
                        traffic_panel(
                            &mut cols[1],
                            "Outgoing",
                            snap.tx_bps,
                            snap.total_tx,
                            &snap.tx_hist,
                            ACCENT(),
                        );
                    } else {
                        traffic_panel(
                            &mut cols[0],
                            "Outgoing",
                            snap.tx_bps,
                            snap.total_tx,
                            &snap.tx_hist,
                            ACCENT(),
                        );
                    }
                });
                ui.add_space(8.0);

                ui.columns(if wide { 2 } else { 1 }, |cols| {
                    card(&mut cols[0], |ui| {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("Protection").size(12.0).strong().color(MUTED()));
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if ui.small_button("Open security").clicked() {
                                        self.tab = Tab::Security;
                                    }
                                },
                            );
                        });
                        ui.add_space(8.0);
                        ui.columns(3, |cols| {
                            protection_tile(
                                &mut cols[0],
                                "Defender",
                                &snap.defender_status,
                                if snap.defender_status == "On" { GREEN } else { AMBER },
                            );
                            protection_tile(
                                &mut cols[1],
                                "Firewall",
                                &firewall_summary(&snap.firewall_status),
                                firewall_color(&snap.firewall_status),
                            );
                            protection_tile(
                                &mut cols[2],
                                "Lotts Labs guard",
                                if snap.guard_enabled { "On" } else { "Off" },
                                if snap.guard_enabled { GREEN } else { MUTED() },
                            );
                        });
                    });

                    let vpn_index = snap
                        .vpn_connections
                        .iter()
                        .position(|vpn| vpn.connected)
                        .or_else(|| {
                            if snap.vpn_connections.is_empty() {
                                None
                            } else {
                                Some(0)
                            }
                        });
                    card(&mut cols[if wide { 1 } else { 0 }], |ui| {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("VPN").size(12.0).strong().color(MUTED()));
                            let connected = snap.vpn_connections.iter().any(|vpn| vpn.connected);
                            badge(
                                ui,
                                if connected { "Connected" } else { "Off" },
                                if connected { GREEN } else { MUTED() },
                            );
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if ui.small_button("Windows settings").clicked() {
                                        if let Err(error) = security::open_vpn_settings() {
                                            self.status_msg = error;
                                        }
                                    }
                                },
                            );
                        });
                        if let Some(index) = vpn_index {
                            let vpn = &snap.vpn_connections[index];
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(&vpn.name).strong());
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui
                                            .small_button(if vpn.connected {
                                                "Disconnect"
                                            } else {
                                                "Connect"
                                            })
                                            .clicked()
                                        {
                                            self.request_vpn_connection(
                                                vpn.name.clone(),
                                                !vpn.connected,
                                                ui.ctx(),
                                            );
                                        }
                                    },
                                );
                            });
                            if snap.vpn_connections.len() > 1 {
                                ui.label(
                                    RichText::new(format!(
                                        "{} profiles configured",
                                        snap.vpn_connections.len()
                                    ))
                                    .small()
                                    .color(MUTED()),
                                );
                            }
                        } else {
                            ui.label(
                                RichText::new("No VPN profile configured")
                                    .small()
                                    .color(MUTED()),
                            );
                        }
                    });
                });
                ui.add_space(8.0);

                ui.horizontal(|ui| {
                    ui.label(RichText::new("Recent alerts").size(15.0).strong());
                    ui.label(
                        RichText::new(format!("{}", snap.alerts.len()))
                            .small()
                            .color(MUTED()),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.small_button("View all").clicked() {
                            self.tab = Tab::Security;
                        }
                    });
                });
                if snap.alerts.is_empty() {
                    card(ui, |ui| {
                        ui.horizontal(|ui| {
                            badge(ui, "No recent alerts", GREEN);
                            ui.label(RichText::new("Monitoring is active.").small().color(MUTED()));
                        });
                    });
                } else {
                    for (index, alert) in snap.alerts.iter().take(2).enumerate() {
                        ui.push_id(("overview_alert", index, alert.pid, &alert.time), |ui| {
                            let mut detail: String = alert.detail.chars().take(96).collect();
                            if alert.detail.chars().count() > 96 {
                                detail.push('…');
                            }
                            row_card(ui, |ui| {
                                ui.horizontal(|ui| {
                                    badge(ui, alert.sev.label(), sev_color(alert.sev));
                                    ui.vertical(|ui| {
                                        ui.label(RichText::new(&alert.title).strong());
                                        ui.label(RichText::new(detail).small().color(MUTED()));
                                    });
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            if alert.pid > 4
                                                && ui.small_button("End task").clicked()
                                            {
                                                self.pending_kill = Some((
                                                    alert.pid,
                                                    alert.title.clone(),
                                                    alert.exe.clone(),
                                                    alert.start_time,
                                                ));
                                            }
                                        },
                                    );
                                });
                            });
                        });
                    }
                }
                if !suspicious_peers.is_empty() {
                    ui.add_space(6.0);
                    ui.label(RichText::new("Flagged remote addresses").size(12.0).strong().color(MUTED()));
                    for (ip, endpoint, process, severity, reason) in suspicious_peers.iter().take(4) {
                        row_card(ui, |ui| {
                            ui.horizontal(|ui| {
                                badge(ui, severity.label(), sev_color(*severity));
                                ui.vertical(|ui| {
                                    ui.label(RichText::new(ip.to_string()).strong().monospace());
                                    ui.label(RichText::new(format!("{process} · {endpoint}")).small().color(MUTED()));
                                    ui.label(RichText::new(*reason).small().color(AMBER));
                                });
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    if ui.small_button("Block IP").clicked() {
                                        self.pending_firewall_ip = Some((ip.to_string(), true));
                                    }
                                });
                            });
                        });
                    }
                    ui.label(RichText::new("Rule-based suspicion; Lotts Labs has no live IP reputation feed.").small().color(MUTED()));
                }
                ui.add_space(8.0);

                ui.label(
                    RichText::new("Live activity")
                        .size(10.5)
                        .strong()
                        .color(MUTED()),
                );
                ui.add_space(4.0);
                egui::CollapsingHeader::new(format!("Connections  ·  {}", snap.conns.len()))
                    .id_salt("overview_connections")
                    .default_open(false)
                    .show(ui, |ui| {
                        self.conn_table(
                            ui,
                            &ui.ctx().clone(),
                            "overview_connections_table",
                            "",
                            &snap.conns,
                            &[],
                            &[],
                            "Remote",
                            false,
                        )
                    });
                egui::CollapsingHeader::new(format!(
                    "Listeners  ·  {}",
                    snap.listeners.len() + snap.udp_listeners.len()
                ))
                .id_salt("overview_listeners")
                .default_open(false)
                .show(ui, |ui| {
                    ui.checkbox(&mut self.exposed_only, "Exposed to network only");
                    self.conn_table(
                        ui,
                        &ui.ctx().clone(),
                        "overview_listeners_table",
                        "",
                        &snap.listeners,
                        &snap.managed_block_ports,
                        &snap.managed_block_udp_ports,
                        "Bind",
                        false,
                    );
                    self.conn_table(
                        ui,
                        &ui.ctx().clone(),
                        "overview_udp_listeners_table",
                        "",
                        &snap.udp_listeners,
                        &snap.managed_block_ports,
                        &snap.managed_block_udp_ports,
                        "Bind",
                        false,
                    );
                });
                egui::CollapsingHeader::new(format!("Processes  ·  {}", snap.processes.len()))
                    .id_salt("overview_processes")
                    .default_open(false)
                    .show(ui, |ui| self.process_rows(ui, snap, false, usize::MAX));
                ui.add_space(8.0);
                ui.label(RichText::new(&snap.coverage_status).small().color(MUTED()));
            });
    }

    fn infrastructure_panel(&mut self, ui: &mut egui::Ui, snap: &Snapshot) {
        let modes = security::persistent_modes();
        let exposed_tcp = snap.listeners.iter().filter(|c| c.open_to_network).count();
        let exposed_udp = snap
            .udp_listeners
            .iter()
            .filter(|c| c.open_to_network)
            .count();
        let vpn_connected = snap.vpn_connections.iter().any(|vpn| vpn.connected);
        let network_label = match snap.network_status {
            NetworkStatus::Internet => "Internet connected",
            NetworkStatus::LocalOnly => "Local network only",
            NetworkStatus::Offline => "Offline",
            NetworkStatus::Checking => "Checking",
            NetworkStatus::Unknown => "Unknown",
        };
        let network_color = match snap.network_status {
            NetworkStatus::Internet => GREEN,
            NetworkStatus::LocalOnly => AMBER,
            NetworkStatus::Offline => RED,
            NetworkStatus::Checking | NetworkStatus::Unknown => MUTED(),
        };
        let defender_ok = snap.defender_status == "On";
        let sampled = if snap.updated.is_empty() {
            "Awaiting sample".to_string()
        } else {
            format!("Updated {}", snap.updated)
        };
        let wide = ui.available_width() >= 820.0;
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                page_header(
                    ui,
                    "Infrastructure",
                    "Network, protection, and exposed services",
                    &sampled,
                    if snap.ready { ACCENT() } else { MUTED() },
                );
                ui.add_space(12.0);

                let metric_columns = if wide { 4 } else { 2 };
                ui.columns(metric_columns, |cols| {
                    let metrics = [
                        ("Connectivity", network_label.to_string(), network_color),
                        (
                            "Defender",
                            format!("{} · RT {}", snap.defender_status, snap.defender_realtime),
                            if defender_ok && snap.defender_realtime == "On" {
                                GREEN
                            } else {
                                AMBER
                            },
                        ),
                        (
                            "Firewall",
                            firewall_summary(&snap.firewall_status),
                            firewall_color(&snap.firewall_status),
                        ),
                        (
                            "Exposed ports",
                            format!("{} TCP · {} UDP", exposed_tcp, exposed_udp),
                            if exposed_tcp + exposed_udp == 0 {
                                GREEN
                            } else {
                                AMBER
                            },
                        ),
                    ];
                    for (index, (label, value, color)) in metrics.iter().enumerate() {
                        stat_card(&mut cols[index % metric_columns], label, value, *color);
                    }
                });
                ui.add_space(12.0);

                ui.columns(if wide { 2 } else { 1 }, |cols| {
                    card(&mut cols[0], |ui| {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new("Local defense")
                                    .size(13.0)
                                    .strong()
                                    .color(MUTED()),
                            );
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if ui.small_button("Security details →").clicked() {
                                        self.tab = Tab::Security;
                                    }
                                },
                            );
                        });
                        ui.add_space(8.0);
                        let mut guard = snap.guard_enabled;
                        if ui.checkbox(&mut guard, "Reverse-shell guard").changed() {
                            if let Ok(mut state) = self.shared.lock() {
                                state.guard_enabled = guard;
                            }
                        }
                        ui.label(
                            RichText::new(&snap.guard_status)
                                .small()
                                .color(if snap.guard_enabled { GREEN } else { AMBER }),
                        );
                        ui.add_space(5.0);
                        let mut shield = snap.port_shield_enabled;
                        if ui.checkbox(&mut shield, "Port Shield").changed() {
                            if let Ok(mut state) = self.shared.lock() {
                                state.port_shield_enabled = shield;
                            }
                        }
                        ui.label(
                            RichText::new("Alerts on newly exposed ports.")
                                .small()
                                .color(MUTED()),
                        );
                        ui.add_space(7.0);
                        kv_row(
                            ui,
                            "Defender real-time",
                            &snap.defender_realtime,
                            if snap.defender_realtime == "On" {
                                GREEN
                            } else {
                                AMBER
                            },
                        );
                        kv_row(
                            ui,
                            "Tamper protection",
                            &snap.defender_tamper,
                            if snap.defender_tamper == "On" {
                                GREEN
                            } else {
                                AMBER
                            },
                        );
                    });
                    card(&mut cols[if wide { 1 } else { 0 }], |ui| {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new("Network and DNS")
                                    .size(13.0)
                                    .strong()
                                    .color(MUTED()),
                            );
                            badge(
                                ui,
                                if vpn_connected {
                                    "VPN connected"
                                } else {
                                    "No VPN"
                                },
                                if vpn_connected { GREEN } else { MUTED() },
                            );
                        });
                        ui.add_space(8.0);
                        kv_row(ui, "Connection", network_label, network_color);
                        kv_row(
                            ui,
                            "Last network check",
                            if snap.network_checked_at.is_empty() {
                                "Waiting for sample"
                            } else {
                                &snap.network_checked_at
                            },
                            MUTED(),
                        );
                        kv_row(
                            ui,
                            "Cloudflare DNS",
                            &snap.dns_status,
                            if snap.dns_status.contains("1.1.1.2")
                                || snap.dns_status.contains("1.1.1.3")
                            {
                                GREEN
                            } else if snap.dns_status.contains("partially") {
                                AMBER
                            } else {
                                MUTED()
                            },
                        );
                        kv_row(
                            ui,
                            "DNS enforcement",
                            if modes.cloudflare_dns {
                                "Persistent"
                            } else {
                                "Until network changes"
                            },
                            if modes.cloudflare_dns { GREEN } else { MUTED() },
                        );
                        kv_row(
                            ui,
                            "Firewall lockdown",
                            if modes.port_lockdown {
                                "Persistent"
                            } else {
                                "Standard policy"
                            },
                            if modes.port_lockdown { GREEN } else { MUTED() },
                        );
                        ui.add_space(8.0);
                        if snap.vpn_connections.is_empty() {
                            ui.label(
                                RichText::new("No VPN profiles are configured in Windows.")
                                    .small()
                                    .color(MUTED()),
                            );
                        } else {
                            for (index, vpn) in snap.vpn_connections.iter().take(3).enumerate() {
                                ui.push_id(("infrastructure_vpn", index, &vpn.name), |ui| {
                                    ui.horizontal(|ui| {
                                        ui.vertical(|ui| {
                                            ui.label(RichText::new(&vpn.name).strong());
                                            if !vpn.server.is_empty() {
                                                ui.label(
                                                    RichText::new(&vpn.server)
                                                        .small()
                                                        .color(MUTED()),
                                                );
                                            }
                                        });
                                        ui.with_layout(
                                            egui::Layout::right_to_left(egui::Align::Center),
                                            |ui| {
                                                if ui
                                                    .small_button(if vpn.connected {
                                                        "Disconnect"
                                                    } else {
                                                        "Connect"
                                                    })
                                                    .clicked()
                                                {
                                                    self.request_vpn_connection(
                                                        vpn.name.clone(),
                                                        !vpn.connected,
                                                        ui.ctx(),
                                                    );
                                                }
                                            },
                                        );
                                    });
                                });
                            }
                            if snap.vpn_connections.len() > 3 {
                                ui.label(
                                    RichText::new(format!(
                                        "+ {} more profiles",
                                        snap.vpn_connections.len() - 3
                                    ))
                                    .small()
                                    .color(MUTED()),
                                );
                            }
                        }
                    });
                });
                ui.add_space(12.0);

                card(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.label(RichText::new("Exposed services").size(16.0).strong());
                            ui.label(
                                RichText::new(
                                    "Listeners reachable from other devices on your network.",
                                )
                                .small()
                                .color(MUTED()),
                            );
                        });
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.button("Manage listeners  →").clicked() {
                                self.tab = Tab::Listeners;
                            }
                            badge(
                                ui,
                                &format!("{} TCP  ·  {} UDP", exposed_tcp, exposed_udp),
                                if exposed_tcp + exposed_udp == 0 {
                                    GREEN
                                } else {
                                    AMBER
                                },
                            );
                        });
                    });
                });
                ui.add_space(7.0);
                if exposed_tcp + exposed_udp == 0 {
                    ui.horizontal_wrapped(|ui| {
                        badge(ui, "No exposed listeners", GREEN);
                        ui.label(
                            RichText::new(
                                "No TCP or UDP listener is currently bound beyond this PC.",
                            )
                            .small()
                            .color(MUTED()),
                        );
                    });
                } else {
                    filter_toggle(
                        ui,
                        &mut self.exposed_only,
                        "External listeners only",
                        "Hide services bound to this device only.",
                        exposed_tcp + exposed_udp,
                    );
                    ui.add_space(8.0);
                    self.conn_table(
                        ui,
                        &ui.ctx().clone(),
                        "infrastructure_tcp_listeners",
                        "",
                        &snap.listeners,
                        &snap.managed_block_ports,
                        &snap.managed_block_udp_ports,
                        "Bind",
                        false,
                    );
                    self.conn_table(
                        ui,
                        &ui.ctx().clone(),
                        "infrastructure_udp_listeners",
                        "",
                        &snap.udp_listeners,
                        &snap.managed_block_ports,
                        &snap.managed_block_udp_ports,
                        "Bind",
                        false,
                    );
                }
                ui.add_space(8.0);
                ui.label(RichText::new(&snap.coverage_status).small().color(MUTED()));
            });
    }

    fn connections_panel(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, snap: &Snapshot) {
        let flagged = snap
            .conns
            .iter()
            .filter(|connection| connection.flag.is_some())
            .count();
        let apps = snap
            .conns
            .iter()
            .map(|connection| connection.pid)
            .collect::<std::collections::HashSet<_>>()
            .len();
        page_header(
            ui,
            "Connections",
            "Live TCP connections and remote peers",
            if flagged == 0 {
                "No flagged peers"
            } else {
                "Review flagged peers"
            },
            if flagged == 0 { GREEN } else { AMBER },
        );
        ui.add_space(12.0);
        ui.columns(3, |cols| {
            stat_card(
                &mut cols[0],
                "Active peers",
                &snap.conns.len().to_string(),
                BLUE,
            );
            stat_card(
                &mut cols[1],
                "Flagged",
                &flagged.to_string(),
                if flagged == 0 { GREEN } else { AMBER },
            );
            stat_card(&mut cols[2], "Apps", &apps.to_string(), TEXT_PRIMARY());
        });
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            ui.label(RichText::new("Connection list").size(15.0).strong());
            ui.label(
                RichText::new("Search by app, PID, or IP")
                    .small()
                    .color(MUTED()),
            );
        });
        self.conn_table(ui, ctx, "conns", "", &snap.conns, &[], &[], "Remote", true);
    }

    fn listeners_panel(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, snap: &Snapshot) {
        let exposed = snap
            .listeners
            .iter()
            .filter(|listener| listener.open_to_network)
            .count();
        let udp_exposed = snap
            .udp_listeners
            .iter()
            .filter(|listener| listener.open_to_network)
            .count();
        let exposed_total = exposed + udp_exposed;
        let flagged = snap
            .listeners
            .iter()
            .chain(snap.udp_listeners.iter())
            .filter(|listener| listener.flag.is_some())
            .count();
        let listener_context = if flagged > 0 {
            format!("{flagged} FLAGGED")
        } else if exposed_total == 0 {
            "Local only".to_string()
        } else {
            format!("{exposed_total} exposed")
        };
        page_header(
            ui,
            "Listeners",
            "Apps listening for network traffic",
            &listener_context,
            if flagged > 0 {
                RED
            } else if exposed_total == 0 {
                GREEN
            } else {
                AMBER
            },
        );
        ui.add_space(12.0);
        ui.columns(3, |cols| {
            stat_card(
                &mut cols[0],
                "TCP / UDP",
                &format!("{} / {}", snap.listeners.len(), snap.udp_listeners.len()),
                BLUE,
            );
            stat_card(
                &mut cols[1],
                "Exposed",
                &exposed_total.to_string(),
                if exposed_total == 0 { GREEN } else { AMBER },
            );
            stat_card(
                &mut cols[2],
                "Port blocks",
                &(snap.managed_block_ports.len() + snap.managed_block_udp_ports.len()).to_string(),
                TEXT_PRIMARY(),
            );
        });
        ui.add_space(8.0);
        self.conn_table(
            ui,
            ctx,
            "listeners",
            "TCP listeners",
            &snap.listeners,
            &snap.managed_block_ports,
            &snap.managed_block_udp_ports,
            "Bind",
            true,
        );
        ui.add_space(8.0);
        self.conn_table(
            ui,
            ctx,
            "udp_listeners",
            "UDP listeners",
            &snap.udp_listeners,
            &snap.managed_block_ports,
            &snap.managed_block_udp_ports,
            "Bind",
            false,
        );
    }

    fn process_rows(
        &mut self,
        ui: &mut egui::Ui,
        snap: &Snapshot,
        flagged_only: bool,
        limit: usize,
    ) {
        let q = self.filter.trim().to_lowercase();
        let rows: Vec<&domain::ProcessInfo> = snap
            .processes
            .iter()
            .filter(|p| {
                if flagged_only && p.risk.is_none() {
                    return false;
                }
                if q.is_empty() {
                    return true;
                }
                p.name.to_lowercase().contains(&q)
                    || p.exe.to_lowercase().contains(&q)
                    || p.pid.to_string().contains(&q)
                    || p.remote_endpoints
                        .iter()
                        .any(|e| e.to_lowercase().contains(&q))
            })
            .take(limit)
            .collect();

        if rows.is_empty() {
            card(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.label(RichText::new("No matching processes.").color(MUTED()));
            });
            return;
        }
        for p in rows {
            ui.push_id((p.pid, p.start_time), |ui| {
                row_card(ui, |ui| {
                    let (status, color) = p
                        .risk
                        .as_ref()
                        .map(|(s, _)| (s.label(), sev_color(*s)))
                        .unwrap_or(("No flag", GREEN));
                    ui.vertical(|ui| {
                        ui.horizontal(|ui| {
                            badge(ui, status, color);
                            ui.add_space(4.0);
                            ui.vertical(|ui| {
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new(&p.name).size(14.5).strong())
                                        .on_hover_text(&p.exe);
                                    ui.label(
                                        RichText::new(format!("PID {}", p.pid))
                                            .size(11.5)
                                            .color(MUTED()),
                                    );
                                });
                            });
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if p.can_terminate && ui.small_button("End task").clicked() {
                                        self.pending_kill = Some((
                                            p.pid,
                                            p.name.clone(),
                                            p.exe.clone(),
                                            p.start_time,
                                        ));
                                    }
                                    if !p.exe.is_empty() && ui.small_button("Block app").clicked() {
                                        self.pending_firewall = Some((p.exe.clone(), true));
                                    }
                                },
                            );
                        });
                        ui.add_space(4.0);
                        ui.horizontal_wrapped(|ui| {
                            if let Some((_, reason)) = &p.risk {
                                ui.label(RichText::new(reason).size(11.5).color(color));
                            }
                            ui.label(
                                RichText::new(format!(
                                    "{} TCP · {} UDP · {:.1}% CPU · {:.0} MB",
                                    p.tcp_connections + p.tcp_listeners,
                                    p.udp_listeners,
                                    p.cpu_percent,
                                    p.memory_bytes as f64 / 1_048_576.0
                                ))
                                .size(11.0)
                                .color(MUTED()),
                            );
                            if !p.remote_endpoints.is_empty() {
                                let shown: Vec<&str> = p
                                    .remote_endpoints
                                    .iter()
                                    .take(4)
                                    .map(String::as_str)
                                    .collect();
                                let extra = p.remote_endpoints.len().saturating_sub(4);
                                let peer_text = if extra > 0 {
                                    format!("{} (+{extra} more)", shown.join(" · "))
                                } else {
                                    shown.join(" · ")
                                };
                                ui.label(
                                    RichText::new(peer_text)
                                        .size(11.0)
                                        .color(if p.risk.is_some() { color } else { MUTED() }),
                                );
                            }
                        });
                    });
                });
            });
            ui.add_space(5.0);
        }
    }

    fn processes_panel(&mut self, ui: &mut egui::Ui, snap: &Snapshot) {
        let flagged_count = snap.processes.iter().filter(|p| p.risk.is_some()).count();
        let networked = snap
            .processes
            .iter()
            .filter(|p| p.tcp_connections + p.tcp_listeners + p.udp_listeners > 0)
            .count();
        let high = snap
            .processes
            .iter()
            .filter(|p| {
                p.risk
                    .as_ref()
                    .is_some_and(|(severity, _)| *severity == Severity::High)
            })
            .count();
        page_header(
            ui,
            "Processes",
            "Running apps, resource use, and network activity",
            if flagged_count == 0 {
                "No flags observed"
            } else {
                "Review risk flags"
            },
            if flagged_count == 0 { GREEN } else { RED },
        );
        ui.add_space(12.0);
        ui.columns(3, |cols| {
            stat_card(&mut cols[0], "Networked", &networked.to_string(), BLUE);
            stat_card(
                &mut cols[1],
                "High risk",
                &high.to_string(),
                if high == 0 { GREEN } else { RED },
            );
            stat_card(
                &mut cols[2],
                "All processes",
                &snap.process_count.to_string(),
                TEXT_PRIMARY(),
            );
        });
        ui.add_space(8.0);
        filter_bar(
            ui,
            &mut self.filter,
            &mut self.flagged_only,
            "Filter process or PID…",
        );
        ui.add_space(6.0);
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                self.process_rows(ui, snap, self.flagged_only, usize::MAX)
            });
    }

    fn security_panel(&mut self, ui: &mut egui::Ui, snap: &Snapshot) {
        let modes = security::persistent_modes();
        let wide = ui.available_width() >= 820.0;
        let managed_block_count = snap.managed_blocks.len()
            + snap.managed_block_ips.len()
            + snap.managed_block_ports.len()
            + snap.managed_block_udp_ports.len();
        page_header(
            ui,
            "Windows security",
            "Protection at a glance",
            if snap.guard_elevated {
                "Administrator access"
            } else {
                "Standard access"
            },
            if snap.guard_elevated { GREEN } else { MUTED() },
        );
        ui.add_space(12.0);
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let metric_columns = if wide { 4 } else { 2 };
                let vpn_connected = snap.vpn_connections.iter().any(|vpn| vpn.connected);
                let firewall_value = firewall_summary(&snap.firewall_status);
                ui.columns(metric_columns, |cols| {
                    let metrics = [
                        ("Defender", snap.defender_status.as_str(), if snap.defender_status == "On" { GREEN } else { AMBER }),
                        ("Firewall", firewall_value.as_str(), firewall_color(&snap.firewall_status)),
                        ("Guard", if snap.guard_enabled { "On" } else { "Off" }, if snap.guard_enabled { GREEN } else { MUTED() }),
                        ("VPN", if vpn_connected { "On" } else { "Off" }, if vpn_connected { GREEN } else { MUTED() }),
                    ];
                    for (index, (label, value, color)) in metrics.iter().enumerate() {
                        stat_card(&mut cols[index % metric_columns], label, value, *color);
                    }
                });
                ui.add_space(8.0);
                ui.columns(if wide { 2 } else { 1 }, |cols| {
                    card(&mut cols[0], |ui| {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("Windows protection").size(15.0).strong());
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if ui.button("Open Security").clicked() {
                                    if let Err(error) = security::open_windows_security() {
                                        self.status_msg = error;
                                    }
                                }
                            });
                        });
                        ui.add_space(8.0);
                        kv_row(ui, "Defender", &snap.defender_status, if snap.defender_status == "On" { GREEN } else { AMBER });
                        kv_row(ui, "Real-time", &snap.defender_realtime, if snap.defender_realtime == "On" { GREEN } else { AMBER });
                        kv_row(ui, "Tamper", &snap.defender_tamper, if snap.defender_tamper == "On" { GREEN } else { MUTED() });
                        kv_row(ui, "Signatures", &snap.defender_signatures, TEXT_PRIMARY());
                        kv_row(ui, "Firewall", &firewall_value, firewall_color(&snap.firewall_status));
                        firewall_profile_badges(ui, &snap.firewall_status);
                        kv_row(
                            ui,
                            "Cloudflare DNS",
                            &snap.dns_status,
                            if snap.dns_status.contains("1.1.1.2") || snap.dns_status.contains("1.1.1.3") {
                                GREEN
                            } else {
                                AMBER
                            },
                        );
                        ui.add_space(10.0);
                        if !snap.guard_elevated {
                            ui.horizontal_wrapped(|ui| {
                                ui.label(RichText::new("Admin access is needed for firewall changes.").small().color(MUTED()));
                                if ui.button("Relaunch as admin").clicked() {
                                    match security::relaunch_as_admin() {
                                        Ok(()) => ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close),
                                        Err(e) => self.status_msg = format!("Administrator relaunch failed: {e}"),
                                    }
                                }
                            });
                            ui.add_space(8.0);
                        }
                        ui.separator();
                        ui.add_space(4.0);
                        ui.label(RichText::new("Persistent policies").size(14.0).strong());
                        ui.label(RichText::new("Reapplies every 5 minutes and after restart.").small().color(MUTED()));
                        ui.add_space(5.0);
                        ui.horizontal_wrapped(|ui| {
                            badge(ui, if modes.cloudflare_dns { "Secure DNS · On" } else { "Secure DNS · Off" }, if modes.cloudflare_dns { GREEN } else { MUTED() });
                            badge(ui, if modes.port_lockdown { "Port lockdown · On" } else { "Port lockdown · Off" }, if modes.port_lockdown { GREEN } else { MUTED() });
                            badge(ui, if modes.scheduled_scan { "Daily scan · On" } else { "Daily scan · Off" }, if modes.scheduled_scan { ACCENT() } else { MUTED() });
                        });
                        ui.add_space(10.0);
                        ui.separator();
                        ui.add_space(8.0);
                        ui.label(RichText::new("Protection actions").size(14.0).strong());
                        ui.label(RichText::new("Defender · firewall · DNS").small().color(MUTED()));
                        ui.add_space(7.0);
                        ui.horizontal_wrapped(|ui| {
                            if ui.button("Quick scan").clicked() {
                                if let Ok(mut s) = self.shared.lock() {
                                    s.action_status = "Starting Microsoft Defender quick scan…".into();
                                }
                                let shared = self.shared.clone();
                                let ctx_rep = ui.ctx().clone();
                                std::thread::spawn(move || {
                                    let message = security::start_quick_scan();
                                    if let Ok(mut s) = shared.lock() {
                                        s.action_status = message;
                                    }
                                    ctx_rep.request_repaint();
                                });
                            }
                            if ui.button(if modes.port_lockdown { "Reapply lockdown" } else { "Enable lockdown" }).clicked() {
                                if let Ok(mut s) = self.shared.lock() {
                                    s.action_status = "Applying persistent Windows Firewall lockdown (UAC may prompt)…".into();
                                }
                                let shared = self.shared.clone();
                                let ctx_rep = ui.ctx().clone();
                                std::thread::spawn(move || {
                                    let message = security::lockdown_listening_ports();
                                    if let Ok(mut state) = shared.lock() { state.action_status = message; }
                                    ctx_rep.request_repaint();
                                });
                            }
                            if ui.button("Harden Windows").clicked() {
                                self.pending_harden = true;
                            }
                        });
                        ui.add_space(8.0);
                        ui.horizontal_wrapped(|ui| {
                            if ui.button(if modes.cloudflare_dns { "Reapply Cloudflare DNS" } else { "Apply Cloudflare DNS" }).clicked() {
                                if let Ok(mut s) = self.shared.lock() {
                                    s.action_status = "Configuring persistent Cloudflare DNS policy (UAC may prompt)…".into();
                                }
                                let shared = self.shared.clone();
                                let ctx_rep = ui.ctx().clone();
                                std::thread::spawn(move || {
                                    let message = security::set_cloudflare_security_dns(true);
                                    let new_dns = security::query_cloudflare_dns_status();
                                    if let Ok(mut s) = shared.lock() {
                                        s.action_status = message;
                                        s.dns_status = new_dns;
                                    }
                                    ctx_rep.request_repaint();
                                });
                            }
                            if ui.button("Reset DNS").clicked() {
                                if let Ok(mut s) = self.shared.lock() {
                                    s.action_status = "Resetting DNS to automatic DHCP (UAC may prompt)…".into();
                                }
                                let shared = self.shared.clone();
                                let ctx_rep = ui.ctx().clone();
                                std::thread::spawn(move || {
                                    let message = security::set_cloudflare_security_dns(false);
                                    let new_dns = security::query_cloudflare_dns_status();
                                    if let Ok(mut s) = shared.lock() {
                                        s.action_status = message;
                                        s.dns_status = new_dns;
                                    }
                                    ctx_rep.request_repaint();
                                });
                            }
                        });
                        let mut scheduled_scan = modes.scheduled_scan;
                        if setting_toggle(ui, &mut scheduled_scan, "Daily quick scan", "Defender real-time stays on.") {
                            if let Ok(mut s) = self.shared.lock() {
                                s.action_status = if scheduled_scan { "Enabling persistent Defender scanning (UAC may prompt)…" } else { "Disabling scheduled Defender scans…" }.into();
                            }
                            let shared = self.shared.clone();
                            let ctx_rep = ui.ctx().clone();
                            std::thread::spawn(move || {
                                let message = security::set_scheduled_scan(scheduled_scan);
                                if let Ok(mut state) = shared.lock() { state.action_status = message; }
                                ctx_rep.request_repaint();
                            });
                        }
                        if !snap.action_status.is_empty() {
                            ui.add_space(6.0);
                            ui.label(RichText::new(&snap.action_status).small().color(feedback_color(&snap.action_status)));
                        }
                    });

                    card(&mut cols[if wide { 1 } else { 0 }], |ui| {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("Active Guards").size(15.0).strong());
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                badge(
                                    ui,
                                    if !snap.guard_enabled && !snap.port_shield_enabled {
                                        "Off"
                                    } else if snap.guard_elevated {
                                        "Full"
                                    } else {
                                        "Limited"
                                    },
                                    if !snap.guard_enabled && !snap.port_shield_enabled {
                                        MUTED()
                                    } else if snap.guard_elevated {
                                        GREEN
                                    } else {
                                        AMBER
                                    },
                                );
                            });
                        });
                        ui.add_space(6.0);
                        let mut guard_enabled = snap.guard_enabled;
                        if setting_toggle(ui, &mut guard_enabled, "Reverse shell guard", "Stops reverse shells and blocks peers.") {
                            if let Ok(mut state) = self.shared.lock() {
                                state.guard_enabled = guard_enabled;
                            }
                        }
                        ui.add_space(7.0);
                        let mut port_shield = snap.port_shield_enabled;
                        if setting_toggle(ui, &mut port_shield, "Port Shield", "Watches exposed TCP and UDP ports.") {
                            if let Ok(mut state) = self.shared.lock() {
                                state.port_shield_enabled = port_shield;
                            }
                        }
                        ui.label(RichText::new(&snap.guard_status).small().color(MUTED()));
                        ui.add_space(10.0);
                        ui.separator();
                        ui.add_space(6.0);
                        egui::CollapsingHeader::new(format!("Managed firewall blocks · {managed_block_count}"))
                            .id_salt("security_managed_firewall_blocks")
                            .default_open(false)
                            .show(ui, |ui| {
                            if managed_block_count == 0 {
                                ui.label(RichText::new("No active Lotts Labs blocks.").small().color(MUTED()));
                            } else {
                            for (idx, port) in snap.managed_block_ports.iter().enumerate() {
                                ui.push_id(("unblock_port", idx, port), |ui| {
                                    ui.horizontal(|ui| {
                                        ui.label(RichText::new(format!("Inbound TCP Port {port}")).small());
                                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                            if ui.small_button("Unblock").clicked() {
                                                self.pending_firewall_port = Some((*port, false, domain::TransportProtocol::Tcp));
                                            }
                                        });
                                    });
                                });
                            }
                            for (idx, port) in snap.managed_block_udp_ports.iter().enumerate() {
                                ui.push_id(("unblock_udp_port", idx, port), |ui| {
                                    ui.horizontal(|ui| {
                                        ui.label(RichText::new(format!("Inbound UDP Port {port}")).small());
                                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                            if ui.small_button("Unblock").clicked() {
                                                self.pending_firewall_port = Some((*port, false, domain::TransportProtocol::Udp));
                                            }
                                        });
                                    });
                                });
                            }
                            for (idx, exe) in snap.managed_blocks.iter().enumerate() {
                                ui.push_id(("unblock_exe", idx, exe), |ui| {
                                    ui.horizontal(|ui| {
                                        ui.label(RichText::new(exe).small());
                                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                            if ui.small_button("Unblock").clicked() {
                                                self.pending_firewall = Some((exe.clone(), false));
                                            }
                                        });
                                    });
                                });
                            }
                            for (idx, ip) in snap.managed_block_ips.iter().enumerate() {
                                ui.push_id(("unblock_ip", idx, ip), |ui| {
                                    ui.horizontal(|ui| {
                                        ui.label(RichText::new(ip).small());
                                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                            if ui.small_button("Unblock").clicked() {
                                                self.pending_firewall_ip = Some((ip.clone(), false));
                                            }
                                        });
                                    });
                                });
                            }
                            }
                        });
                    });
                });
            });
    }

    fn ai_panel(&mut self, ui: &mut egui::Ui, snap: &Snapshot) {
        let wide = ui.available_width() >= 820.0;
        page_header(
            ui,
            "AI advisor",
            "Optional analysis of a reduced security snapshot",
            if self.ai_key_saved {
                "Key saved"
            } else {
                "Setup needed"
            },
            if self.ai_key_saved { ACCENT() } else { MUTED() },
        );
        ui.add_space(12.0);
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let metric_columns = if wide { 3 } else { 1 };
                ui.columns(metric_columns, |cols| {
                    let metrics = [
                        (
                            "API key",
                            if self.ai_key_saved {
                                "Saved"
                            } else {
                                "Not set"
                            },
                            if self.ai_key_saved { GREEN } else { MUTED() },
                        ),
                        (
                            "Advisor",
                            if self.ai_enabled && self.ai_key_saved {
                                "On"
                            } else {
                                "Off"
                            },
                            if self.ai_enabled && self.ai_key_saved {
                                GREEN
                            } else {
                                MUTED()
                            },
                        ),
                        (
                            "Auto alerts",
                            if self.ai_auto { "On" } else { "Off" },
                            if self.ai_auto { ACCENT() } else { MUTED() },
                        ),
                    ];
                    for (index, (label, value, color)) in metrics.iter().enumerate() {
                        stat_card(&mut cols[index % metric_columns], label, value, *color);
                    }
                });
                ui.add_space(8.0);
                card(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("OpenRouter key").size(15.0).strong());
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            badge(
                                ui,
                                if self.ai_key_saved {
                                    "Saved"
                                } else {
                                    "Not set"
                                },
                                if self.ai_key_saved { GREEN } else { MUTED() },
                            );
                        });
                    });
                    ui.add_space(6.0);
                    let input_width = ui.available_width();
                    ui.add_sized(
                        [input_width, 30.0],
                        egui::TextEdit::singleline(&mut self.ai_key_entry)
                            .password(true)
                            .hint_text("sk-or-...")
                            .desired_width(input_width),
                    );
                    ui.horizontal_wrapped(|ui| {
                        if ui.button("Save").clicked() {
                            match ai::save_key(&self.ai_key_entry) {
                                Ok(()) => {
                                    self.ai_key_saved = true;
                                    self.ai_key_entry.clear();
                                    self.status_msg = "API key saved securely.".into();
                                }
                                Err(e) => self.status_msg = e,
                            }
                        }
                        if self.ai_key_saved && ui.button("Remove").clicked() {
                            match ai::clear_key() {
                                Ok(()) => {
                                    self.ai_key_saved = false;
                                    self.ai_enabled = false;
                                    self.ai_auto = false;
                                    self.status_msg = "API key removed.".into();
                                }
                                Err(e) => self.status_msg = e,
                            }
                        }
                    });
                    ui.add_space(8.0);
                    ui.checkbox(&mut self.ai_enabled, "Enable AI explanations");
                    ui.add_enabled_ui(self.ai_key_saved, |ui| {
                        let was_auto = self.ai_auto;
                        ui.checkbox(&mut self.ai_auto, "Analyze new alerts automatically");
                        if self.ai_auto && !was_auto {
                            self.ai_auto_pending = true;
                        }
                        ui.add_space(4.0);
                        if ui.button("Analyze now").clicked() {
                            self.ai_enabled = true;
                            self.ai_manual_pending = true;
                        }
                    });
                    if self.ai_key_saved {
                        ui.label(
                            RichText::new("Key encrypted locally · preserved across updates")
                                .size(10.0)
                                .color(MUTED()),
                        );
                    }
                    ui.label(
                        RichText::new(
                            "Enabled analysis shares a reduced snapshot with OpenRouter.",
                        )
                        .small()
                        .color(MUTED()),
                    );
                });
                ui.add_space(10.0);
                card(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Latest analysis").size(15.0).strong());
                        if snap.ai_busy {
                            ui.spinner();
                            ui.label(RichText::new("Analyzing…").small().color(ACCENT()));
                        }
                        if !snap.ai_model.is_empty() {
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    ui.label(RichText::new(&snap.ai_model).small().color(MUTED()));
                                },
                            );
                        }
                    });
                    ui.add_space(6.0);
                    if snap.ai_model.is_empty() {
                        ui.label(RichText::new("No analysis yet.").color(MUTED()));
                    } else {
                        egui::ScrollArea::vertical()
                            .max_height(300.0)
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                ui.label(&snap.ai_advice);
                            });
                    }
                    if !snap.ai_status.is_empty() {
                        ui.add_space(4.0);
                        ui.label(RichText::new(&snap.ai_status).small().color(AMBER));
                    }
                });
            });
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let snap = self.shared.lock().map(|g| g.clone()).unwrap_or_default();

        if ctx.input(|input| input.viewport().close_requested()) && !self.exit_requested {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            if self.compact {
                ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
            } else {
                self.enter_compact(ctx);
            }
        }

        let launch = self
            .build_progress
            .lock()
            .ok()
            .and_then(|mut state| state.launch.take());
        if let Some((executable, root)) = launch {
            match Command::new(&executable).current_dir(&root).spawn() {
                Ok(_) => {
                    self.exit_requested = true;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
                Err(error) => {
                    if let Ok(mut state) = self.build_progress.lock() {
                        state.running = false;
                        state.message =
                            format!("New build is ready, but could not launch it: {error}");
                    }
                }
            }
        }

        if let Some(alert) = snap.alerts.iter().find(|alert| alert.sev == Severity::High) {
            let signature = format!("{}|{}|{}", alert.time, alert.title, alert.detail);
            if signature != self.last_alert_signature {
                self.last_alert_signature = signature;
                let sound_due = self.last_notification.map_or(true, |last| {
                    last.elapsed() >= std::time::Duration::from_secs(4)
                });
                if sound_due {
                    play_alert_sound();
                    show_windows_alert(&format!("Lotts Labs · {}", alert.title), &alert.detail);
                    ctx.send_viewport_cmd(egui::ViewportCommand::RequestUserAttention(
                        egui::UserAttentionType::Informational,
                    ));
                    self.last_notification = Some(std::time::Instant::now());
                }
            }
        }

        let mut endpoints: Vec<String> = snap
            .conns
            .iter()
            .map(|c| format!("{}|{}", c.pid, c.remote))
            .collect();
        endpoints.sort();
        endpoints.dedup();
        let endpoint_fingerprint = endpoints.join(";");
        if self.ai_auto
            && self.ai_enabled
            && self.ai_key_saved
            && !endpoint_fingerprint.is_empty()
            && endpoint_fingerprint != self.ai_last_endpoint_fingerprint
        {
            self.ai_auto_pending = true;
        }
        self.ai_last_endpoint_fingerprint = endpoint_fingerprint;

        if let (Some(alert), Some(shown_at)) = (
            snap.alerts.iter().find(|alert| alert.sev == Severity::High),
            self.last_notification,
        ) {
            if !self.compact && shown_at.elapsed() < std::time::Duration::from_secs(8) {
                let mut detail: String = alert.detail.chars().take(112).collect();
                if alert.detail.chars().count() > 112 {
                    detail.push('…');
                }
                egui::TopBottomPanel::top("sentinel_alert_banner")
                    .frame(
                        egui::Frame::none()
                            .fill(BG_CARD())
                            .stroke(egui::Stroke::new(1.0_f32, RED))
                            .rounding(10.0)
                            .inner_margin(egui::Margin::symmetric(12.0, 7.0)),
                    )
                    .show(ctx, |ui| {
                        ui.horizontal(|ui| {
                            badge(ui, &format!("{} alert", alert.sev.label()), RED);
                            ui.vertical(|ui| {
                                ui.label(RichText::new(&alert.title).strong());
                                ui.label(RichText::new(&detail).small().color(MUTED()));
                            });
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if ui.small_button("Dismiss").clicked() {
                                        self.last_notification = None;
                                    }
                                    if ui.small_button("Review").clicked() {
                                        self.tab = Tab::Security;
                                    }
                                },
                            );
                        });
                    });
            }
        }

        let flagged_now = snap
            .processes
            .iter()
            .filter(|process| process.risk.is_some())
            .count()
            + snap
                .conns
                .iter()
                .chain(snap.listeners.iter())
                .chain(snap.udp_listeners.iter())
                .filter(|entry| entry.flag.is_some())
                .count();
        let compact_suspicious_peers: Vec<_> = snap
            .conns
            .iter()
            .filter_map(|connection| {
                connection.flag.as_ref().and_then(|(severity, reason)| {
                    connection.remote_ip.map(|ip| {
                        (
                            ip,
                            connection.remote.as_str(),
                            connection.process.as_str(),
                            *severity,
                            reason.as_str(),
                        )
                    })
                })
            })
            .collect();
        if self.compact {
            egui::CentralPanel::default()
                .frame(egui::Frame::none().fill(BG_CANVAS()).inner_margin(12.0))
                .show(ctx, |ui| {
                    card(ui, |ui| {
                        ui.horizontal(|ui| {
                            brand::paint_mark(ui, 32.0);
                            ui.vertical(|ui| {
                                ui.label(RichText::new("LOTTS LABS").size(16.0).strong());
                                ui.label(
                                    RichText::new("Live monitor")
                                        .size(9.0)
                                        .strong()
                                        .color(ACCENT()),
                                );
                            });
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    badge(
                                        ui,
                                        if flagged_now == 0 {
                                            "Watching"
                                        } else {
                                            "Review"
                                        },
                                        if flagged_now == 0 { GREEN } else { AMBER },
                                    );
                                    if !snap.updated.is_empty() {
                                        ui.label(
                                            RichText::new(&snap.updated).size(9.0).color(MUTED()),
                                        );
                                    }
                                },
                            );
                        });
                        ui.add_space(8.0);
                        ui.columns(4, |cols| {
                            compact_metric(
                                &mut cols[0],
                                "Connections",
                                &snap.conns.len().to_string(),
                                BLUE,
                            );
                            compact_metric(
                                &mut cols[1],
                                "Listeners",
                                &(snap.listeners.len() + snap.udp_listeners.len()).to_string(),
                                AMBER,
                            );
                            compact_metric(
                                &mut cols[2],
                                "Processes",
                                &snap.process_count.to_string(),
                                TEXT_PRIMARY(),
                            );
                            compact_metric(
                                &mut cols[3],
                                "Flags",
                                &flagged_now.to_string(),
                                if flagged_now == 0 { GREEN } else { RED },
                            );
                        });
                        ui.add_space(8.0);
                        ui.columns(3, |cols| {
                            protection_tile(
                                &mut cols[0],
                                "Defender",
                                &snap.defender_status,
                                if snap.defender_status == "On" {
                                    GREEN
                                } else {
                                    AMBER
                                },
                            );
                            protection_tile(
                                &mut cols[1],
                                "Firewall",
                                &firewall_summary(&snap.firewall_status),
                                firewall_color(&snap.firewall_status),
                            );
                            protection_tile(
                                &mut cols[2],
                                "Lotts Labs guard",
                                if snap.guard_enabled { "On" } else { "Off" },
                                if snap.guard_enabled { GREEN } else { MUTED() },
                            );
                        });
                        ui.add_space(8.0);
                        egui::Frame::none()
                            .fill(BG_CHROME())
                            .rounding(10.0)
                            .inner_margin(egui::Margin::symmetric(10.0, 7.0))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.vertical(|ui| {
                                        ui.label(
                                            RichText::new("Network traffic")
                                                .size(8.5)
                                                .strong()
                                                .color(MUTED()),
                                        );
                                        ui.label(
                                            RichText::new(format!(
                                                "↓ {}   ↑ {}",
                                                fmt_rate(snap.rx_bps),
                                                fmt_rate(snap.tx_bps)
                                            ))
                                            .size(12.0)
                                            .strong()
                                            .color(TEXT_PRIMARY()),
                                        );
                                    });
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            let network = match snap.network_status {
                                                NetworkStatus::Internet => ("Online", GREEN),
                                                NetworkStatus::LocalOnly => ("Local", BLUE),
                                                NetworkStatus::Offline => ("Offline", AMBER),
                                                NetworkStatus::Checking => ("Checking", MUTED()),
                                                NetworkStatus::Unknown => ("Unknown", AMBER),
                                            };
                                            badge(
                                                ui,
                                                if snap
                                                    .vpn_connections
                                                    .iter()
                                                    .any(|vpn| vpn.connected)
                                                {
                                                    "VPN on"
                                                } else {
                                                    "VPN off"
                                                },
                                                if snap
                                                    .vpn_connections
                                                    .iter()
                                                    .any(|vpn| vpn.connected)
                                                {
                                                    GREEN
                                                } else {
                                                    MUTED()
                                                },
                                            );
                                            badge(ui, network.0, network.1);
                                        },
                                    );
                                });
                                ui.add_space(3.0);
                                let dns: String = snap.dns_status.chars().take(52).collect();
                                ui.label(
                                    RichText::new(format!("DNS  ·  {dns}"))
                                        .size(9.5)
                                        .color(MUTED()),
                                );
                            });
                        ui.add_space(5.0);
                        if let Some(alert) = snap.alerts.front() {
                            ui.horizontal(|ui| {
                                badge(ui, alert.sev.label(), sev_color(alert.sev));
                                ui.label(RichText::new(&alert.title).size(10.0).strong());
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        ui.label(
                                            RichText::new(&alert.time).size(9.0).color(MUTED()),
                                        );
                                    },
                                );
                            });
                        } else {
                            ui.label(RichText::new("No recent alerts").size(9.5).color(MUTED()));
                        }
                        if !compact_suspicious_peers.is_empty() {
                            ui.add_space(3.0);
                            ui.label(
                                RichText::new("Flagged peers")
                                    .size(8.5)
                                    .strong()
                                    .color(AMBER),
                            );
                            for (ip, endpoint, process, severity, reason) in
                                compact_suspicious_peers.iter().take(2)
                            {
                                ui.horizontal_wrapped(|ui| {
                                    badge(ui, severity.label(), sev_color(*severity));
                                    ui.label(
                                        RichText::new(ip.to_string())
                                            .size(9.5)
                                            .strong()
                                            .monospace(),
                                    );
                                    ui.label(
                                        RichText::new(format!("{process} · {endpoint}"))
                                            .size(8.5)
                                            .color(MUTED()),
                                    );
                                    ui.label(RichText::new(*reason).size(8.5).color(AMBER));
                                });
                            }
                        }
                        if !snap.guard_status.is_empty() {
                            ui.label(RichText::new(&snap.guard_status).size(8.5).color(MUTED()));
                        }
                    });
                    ui.add_space(7.0);
                    ui.horizontal(|ui| {
                        if ui
                            .add_sized(
                                [145.0, 32.0],
                                egui::Button::new(
                                    RichText::new("Open dashboard").strong().color(BG_CANVAS()),
                                )
                                .fill(ACCENT()),
                            )
                            .clicked()
                        {
                            self.open_dashboard(ctx);
                        }
                        let mut startup = self.launch_at_startup;
                        if ui.checkbox(&mut startup, "Launch at sign-in").changed() {
                            match security::set_launch_at_startup(startup) {
                                Ok(()) => {
                                    self.launch_at_startup = startup;
                                    self.status_msg = if startup {
                                        "Lotts Labs will start in widget mode when you sign in."
                                    } else {
                                        "Lotts Labs will no longer start automatically."
                                    }
                                    .into();
                                }
                                Err(error) => self.status_msg = error,
                            }
                        }
                    });
                    if !self.status_msg.is_empty() {
                        ui.label(
                            RichText::new(&self.status_msg)
                                .small()
                                .color(feedback_color(&self.status_msg)),
                        );
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.small_button("Exit Lotts Labs").clicked() {
                            self.exit_confirm = true;
                        }
                    });
                    ui.label(
                        RichText::new("Window close keeps monitoring active in the taskbar.")
                            .size(8.5)
                            .color(MUTED()),
                    );
                });
        } else {
            let (status, color) = if !snap.ready {
                ("Starting", MUTED())
            } else if flagged_now > 0 {
                ("Review activity", AMBER)
            } else {
                ("Monitoring", GREEN)
            };
            let status_owned = status.to_string();
            egui::TopBottomPanel::top("header")
                .frame(
                    egui::Frame::none()
                        .fill(BG_CHROME())
                        .stroke(egui::Stroke::new(1.0_f32, BORDER()))
                        .inner_margin(egui::Margin::symmetric(16.0, 10.0)),
                )
                .show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        brand::paint_mark(ui, 28.0);
                        ui.vertical(|ui| {
                            ui.label(RichText::new("Lotts Labs").size(18.0).strong());
                            ui.label(
                                RichText::new("Security console")
                                    .size(9.0)
                                    .strong()
                                    .color(MUTED()),
                            );
                        });
                        badge(ui, &format!("v{}", env!("CARGO_PKG_VERSION")), ACCENT());
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            badge(ui, &status_owned, color);
                            let (net_label, net_color) = match snap.network_status {
                                security::NetworkStatus::Internet => ("Online", GREEN),
                                security::NetworkStatus::LocalOnly => ("Local", BLUE),
                                security::NetworkStatus::Offline => ("Offline", AMBER),
                                security::NetworkStatus::Checking => ("Checking", MUTED()),
                                security::NetworkStatus::Unknown => ("Network ?", AMBER),
                            };
                            badge(ui, net_label, net_color);
                            if !snap.updated.is_empty() {
                                ui.label(RichText::new(&snap.updated).small().color(MUTED()));
                            }
                        });
                    });
                });
            egui::SidePanel::left("navigation")
                .resizable(false)
                .exact_width(198.0)
                .frame(
                    egui::Frame::none()
                        .fill(BG_CHROME())
                        .stroke(egui::Stroke::new(1.0_f32, BORDER()))
                        .inner_margin(egui::Margin::symmetric(12.0, 14.0)),
                )
                .show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        brand::paint_mark(ui, 34.0);
                        ui.vertical(|ui| {
                            ui.label(
                                RichText::new("LOTTS LABS")
                                    .size(14.0)
                                    .strong()
                                    .color(TEXT_PRIMARY()),
                            );
                            ui.label(
                                RichText::new("Network defense")
                                    .size(9.0)
                                    .strong()
                                    .color(ACCENT()),
                            );
                        });
                    });
                    ui.add_space(20.0);
                    ui.label(
                        RichText::new("Workspace")
                            .size(11.0)
                            .strong()
                            .color(MUTED()),
                    );
                    ui.add_space(7.0);
                    for (tab, label, count) in [
                        (Tab::Overview, "◈  Overview", None),
                        (Tab::Infrastructure, "▦  Infrastructure", None),
                    ] {
                        if nav_button(ui, self.tab == tab, label, count) {
                            self.tab = tab;
                        }
                        ui.add_space(3.0);
                    }
                    ui.add_space(13.0);
                    ui.label(RichText::new("Activity").size(11.0).strong().color(MUTED()));
                    ui.add_space(7.0);
                    for (tab, label, count) in [
                        (Tab::Processes, "▤  Processes", Some(snap.process_count)),
                        (Tab::Connections, "↔  Connections", Some(snap.conns.len())),
                        (
                            Tab::Listeners,
                            "⌁  Listeners",
                            Some(snap.listeners.len() + snap.udp_listeners.len()),
                        ),
                    ] {
                        if nav_button(ui, self.tab == tab, label, count) {
                            self.tab = tab;
                        }
                        ui.add_space(3.0);
                    }
                    ui.add_space(13.0);
                    ui.label(
                        RichText::new("Protection")
                            .size(11.0)
                            .strong()
                            .color(MUTED()),
                    );
                    ui.add_space(7.0);
                    for (tab, label) in [(Tab::Security, "⬡  Security"), (Tab::Ai, "✦  AI Advisor")]
                    {
                        if nav_button(ui, self.tab == tab, label, None) {
                            self.tab = tab;
                        }
                        ui.add_space(3.0);
                    }
                    ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
                        if ui
                            .add_sized(
                                [ui.available_width(), 32.0],
                                egui::Button::new("▣  Compact mode"),
                            )
                            .clicked()
                        {
                            self.enter_compact(ctx);
                        }
                        ui.add_space(8.0);
                        egui::Frame::none()
                            .fill(BG_CARD())
                            .stroke(egui::Stroke::new(1.0_f32, BORDER()))
                            .rounding(9.0)
                            .inner_margin(egui::Margin::symmetric(8.0, 6.0))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.label(
                                    RichText::new("Appearance").small().strong().color(MUTED()),
                                );
                                egui::ComboBox::from_id_salt("app_theme_picker")
                                    .width((ui.available_width() - 2.0).max(100.0))
                                    .selected_text(self.theme.label())
                                    .show_ui(ui, |ui| {
                                        for theme in AppTheme::ALL {
                                            ui.horizontal(|ui| {
                                                let (swatch, _) = ui.allocate_exact_size(
                                                    egui::vec2(10.0, 10.0),
                                                    egui::Sense::hover(),
                                                );
                                                ui.painter().circle_filled(
                                                    swatch.center(),
                                                    4.5,
                                                    theme.accent(),
                                                );
                                                ui.selectable_value(
                                                    &mut self.theme,
                                                    theme,
                                                    theme.label(),
                                                );
                                            });
                                        }
                                    });
                            });
                        if ACTIVE_THEME.with(|active| active.get()) != self.theme {
                            set_active_theme(self.theme);
                            save_theme(self.theme);
                            apply_theme(ctx);
                        }
                        ui.add_space(6.0);
                        let update_running = self
                            .build_progress
                            .lock()
                            .map(|state| state.running)
                            .unwrap_or(false);
                        if let Ok(state) = self.build_progress.lock() {
                            if !state.message.is_empty() {
                                ui.label(
                                    RichText::new(&state.message)
                                        .small()
                                        .color(if state.running { ACCENT() } else { AMBER }),
                                )
                                .on_hover_text(&state.message);
                                ui.add_space(4.0);
                            }
                        }
                        if ui
                            .add_enabled(
                                !update_running,
                                egui::Button::new(
                                    RichText::new(if update_running {
                                        "Building…"
                                    } else {
                                        "↻  Apply changes"
                                    })
                                    .strong()
                                    .color(BG_CANVAS()),
                                )
                                .fill(ACCENT())
                                .min_size(egui::vec2(ui.available_width(), 32.0)),
                            )
                            .clicked()
                        {
                            self.start_source_update(ctx);
                        }
                    });
                });
            let banner_msg = if !self.status_msg.is_empty() {
                self.status_msg.clone()
            } else {
                snap.action_status.clone()
            };
            if !banner_msg.is_empty() {
                egui::TopBottomPanel::bottom("footer")
                    .frame(
                        egui::Frame::none()
                            .fill(BG_CHROME())
                            .stroke(egui::Stroke::new(1.0_f32, BORDER()))
                            .inner_margin(egui::Margin::symmetric(16.0, 6.0)),
                    )
                    .show(ctx, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(&banner_msg)
                                    .small()
                                    .color(feedback_color(&banner_msg)),
                            );
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if ui.small_button("Dismiss").clicked() {
                                        self.status_msg.clear();
                                        if let Ok(mut s) = self.shared.lock() {
                                            s.action_status.clear();
                                        }
                                    }
                                },
                            );
                        });
                    });
            }
            egui::CentralPanel::default()
                .frame(
                    egui::Frame::none()
                        .fill(BG_CANVAS())
                        .inner_margin(egui::Margin::same(18.0)),
                )
                .show(ctx, |ui| match self.tab {
                    Tab::Overview => self.overview(ui, &snap),
                    Tab::Infrastructure => self.infrastructure_panel(ui, &snap),
                    Tab::Processes => self.processes_panel(ui, &snap),
                    Tab::Connections => self.connections_panel(ui, ctx, &snap),
                    Tab::Listeners => self.listeners_panel(ui, ctx, &snap),
                    Tab::Security => self.security_panel(ui, &snap),
                    Tab::Ai => self.ai_panel(ui, &snap),
                });
        }

        if self.pending_kill.is_some()
            || self.pending_firewall.is_some()
            || self.pending_firewall_ip.is_some()
            || self.pending_firewall_port.is_some()
            || self.pending_harden
        {
            egui::Area::new("modal_backdrop".into())
                .fixed_pos(egui::pos2(0.0, 0.0))
                .order(egui::Order::Middle)
                .show(ctx, |ui| {
                    let screen = ctx.screen_rect();
                    ui.allocate_rect(screen, egui::Sense::click());
                    ui.painter()
                        .rect_filled(screen, 0.0, Color32::from_black_alpha(140));
                });
        }

        if self.compact && self.exit_confirm {
            egui::Window::new("Exit Lotts Labs?")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.label("Background monitoring will stop until Lotts Labs starts again.");
                    ui.horizontal(|ui| {
                        if ui.button("Exit now").clicked() {
                            self.exit_requested = true;
                            self.exit_confirm = false;
                            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                        }
                        if ui.button("Keep monitoring").clicked() {
                            self.exit_confirm = false;
                        }
                    });
                });
        }

        if let Some((pid, name, exe, start_time)) = self.pending_kill.clone() {
            egui::Window::new("Terminate process?")
                .collapsible(false)
                .resizable(false)
                .order(egui::Order::Foreground)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.label(format!("Forcefully end {name} (PID {pid})? It may lose unsaved work or interrupt dependent apps. This action cannot be undone."));
                    ui.horizontal(|ui| {
                        if ui.button("Terminate").clicked() {
                            if let Ok(mut s) = self.shared.lock() {
                                s.action_status = format!("Terminating {name} (PID {pid})…");
                            }
                            let shared = self.shared.clone();
                            let ctx_rep = ctx.clone();
                            std::thread::spawn(move || {
                                let msg = kill_process(pid, &exe, start_time);
                                let terminated = msg.starts_with("Stopped ");
                                if let Ok(mut s) = shared.lock() {
                                    s.action_status = msg;
                                    if terminated {
                                        s.processes.retain(|p| p.pid != pid);
                                        s.conns.retain(|c| c.pid != pid);
                                        s.listeners.retain(|l| l.pid != pid);
                                    }
                                }
                                ctx_rep.request_repaint();
                            });
                            self.pending_kill = None;
                        }
                        if ui.button("Cancel").clicked() {
                            self.pending_kill = None;
                        }
                    });
                });
        }

        if let Some((exe, block)) = self.pending_firewall.clone() {
            egui::Window::new("Change Windows Firewall?")
                .collapsible(false)
                .resizable(false)
                .order(egui::Order::Foreground)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.label(if block {
                        "Block all network traffic for this executable? This applies to every user and network profile on this PC. The app may lose access to updates, sign-in, or network features until you remove the rule."
                    } else {
                        "Remove only Lotts Labs' rules for this executable?"
                    });
                    ui.label(RichText::new(&exe).color(MUTED()));
                    ui.horizontal(|ui| {
                        if ui
                            .button(if block {
                                "Add block rules"
                            } else {
                                "Remove rules"
                            })
                            .clicked()
                        {
                            if let Ok(mut s) = self.shared.lock() {
                                s.action_status =
                                    "Updating Windows Firewall app rule (UAC may prompt)…".into();
                            }
                            let shared = self.shared.clone();
                            let ctx_rep = ctx.clone();
                            std::thread::spawn(move || {
                                let message = security::set_firewall_block(&exe, block);
                                if let Ok(mut s) = shared.lock() {
                                    s.action_status = message;
                                }
                                ctx_rep.request_repaint();
                            });
                            self.pending_firewall = None;
                        }
                        if ui.button("Cancel").clicked() {
                            self.pending_firewall = None;
                        }
                    });
                });
        }

        if let Some((ip, block)) = self.pending_firewall_ip.clone() {
            egui::Window::new(if block { "Block this peer IP?" } else { "Remove IP block?" })
                .collapsible(false)
                .resizable(false)
                .order(egui::Order::Foreground)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.label(if block {
                        "This creates machine-wide inbound and outbound Windows Firewall rules for this exact IP. It can affect multiple apps; Lotts Labs has no verified threat reputation for this address."
                    } else {
                        "Remove only Lotts Labs' inbound and outbound rules for this exact IP?"
                    });
                    ui.label(RichText::new(&ip).color(MUTED()).strong());
                    ui.horizontal(|ui| {
                        if ui.button(if block { "Block this IP" } else { "Remove block" }).clicked() {
                            if let Ok(mut s) = self.shared.lock() {
                                s.action_status = format!("Updating firewall rule for {ip} (UAC may prompt)…");
                            }
                            let shared = self.shared.clone();
                            let ctx_rep = ctx.clone();
                            std::thread::spawn(move || {
                                let message = security::set_firewall_ip_block(&ip, block);
                                if let Ok(mut state) = shared.lock() { state.action_status = message; }
                                ctx_rep.request_repaint();
                            });
                            self.pending_firewall_ip = None;
                        }
                        if ui.button("Cancel").clicked() { self.pending_firewall_ip = None; }
                    });
                });
        }

        if let Some((port, block, protocol)) = self.pending_firewall_port {
            let protocol_name = match protocol {
                domain::TransportProtocol::Tcp => "TCP",
                domain::TransportProtocol::Udp => "UDP",
            };
            egui::Window::new(if block { "Block listening port?" } else { "Unblock listening port?" })
                .collapsible(false)
                .resizable(false)
                .order(egui::Order::Foreground)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.label(if block {
                        format!("Block all inbound {protocol_name} traffic to port {port} across all Windows Firewall profiles?")
                    } else {
                        format!("Remove Lotts Labs' inbound {protocol_name} block rule for port {port}?")
                    });
                    ui.horizontal(|ui| {
                        if ui.button(if block { "Block port" } else { "Unblock port" }).clicked() {
                            if let Ok(mut s) = self.shared.lock() {
                                s.action_status = format!(
                                    "{} {protocol_name} port {port} (UAC may prompt)…",
                                    if block { "Blocking" } else { "Unblocking" }
                                );
                            }
                            let shared = self.shared.clone();
                            let ctx_rep = ctx.clone();
                            std::thread::spawn(move || {
                                let message = match protocol {
                                    domain::TransportProtocol::Tcp => security::set_firewall_port_block(port, block),
                                    domain::TransportProtocol::Udp => security::set_firewall_udp_port_block(port, block),
                                };
                                if let Ok(mut s) = shared.lock() {
                                    s.action_status = message;
                                    s.managed_block_ports = security::managed_block_ports();
                                    s.managed_block_udp_ports = security::managed_block_udp_ports();
                                }
                                ctx_rep.request_repaint();
                            });
                            self.pending_firewall_port = None;
                        }
                        if ui.button("Cancel").clicked() {
                            self.pending_firewall_port = None;
                        }
                    });
                });
        }

        if self.pending_harden {
            egui::Window::new("Harden Windows protections?")
                .collapsible(false)
                .resizable(false)
                .order(egui::Order::Foreground)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.label("Turns on Windows Firewall with inbound blocking, Defender real-time and behavior protection, and recommended attack surface rules. Some macros or scripts may stop working. Tamper Protection or third-party antivirus may reject changes. This does not set up a VPN.");
                    ui.horizontal(|ui| {
                        if ui.button("Apply hardening").clicked() {
                            if let Ok(mut state) = self.shared.lock() {
                                state.action_status = "Applying Windows hardening (UAC may prompt)…".into();
                            }
                            let shared = self.shared.clone();
                            let ctx_rep = ctx.clone();
                            std::thread::spawn(move || {
                                let message = security::harden_windows();
                                if let Ok(mut state) = shared.lock() {
                                    state.action_status = message;
                                }
                                ctx_rep.request_repaint();
                            });
                            self.pending_harden = false;
                        }
                        if ui.button("Cancel").clicked() {
                            self.pending_harden = false;
                        }
                    });
                });
        }

        let current_alert_count = snap.alerts.len();
        if self.ai_auto
            && self.ai_enabled
            && self.ai_key_saved
            && current_alert_count > self.ai_last_alerts
        {
            self.ai_auto_pending = true;
        }
        self.ai_last_alerts = current_alert_count;
        if !self.ai_auto {
            self.ai_auto_pending = false;
        }
        let manual = std::mem::take(&mut self.ai_manual_pending);
        if manual && (!self.ai_enabled || !self.ai_key_saved) {
            if let Ok(mut shared) = self.shared.lock() {
                shared.ai_status =
                    "Enable AI advice and save an OpenRouter key before requesting analysis."
                        .into();
            }
        }
        let auto_due = self.ai_auto_pending && self.ai_enabled && self.ai_auto && self.ai_key_saved;
        let cooldown_ok = self.ai_last_request.map_or(true, |last| {
            last.elapsed() >= std::time::Duration::from_secs(60)
        });
        if manual && snap.ai_busy {
            self.ai_manual_pending = true;
        } else if manual && !cooldown_ok {
            self.ai_manual_pending = true;
            let remaining = self
                .ai_last_request
                .map(|last| 60u64.saturating_sub(last.elapsed().as_secs()))
                .unwrap_or(0);
            if let Ok(mut shared) = self.shared.lock() {
                shared.ai_status = format!("Please wait {remaining}s before the next AI analysis.");
            }
        }
        if (manual && self.ai_enabled && self.ai_key_saved || auto_due)
            && !snap.ai_busy
            && cooldown_ok
        {
            if self.ai_requests_this_run >= 10 {
                if let Ok(mut shared) = self.shared.lock() {
                    shared.ai_status =
                        "Lotts Labs' session limit of 10 AI analyses has been reached.".into();
                }
            } else {
                self.ai_auto_pending = false;
                self.ai_last_request = Some(std::time::Instant::now());
                self.ai_requests_this_run += 1;
                let request_snapshot = snap.clone();
                let shared = self.shared.clone();
                let ctx_rep = ctx.clone();
                if let Ok(mut state) = shared.lock() {
                    state.ai_busy = true;
                    state.ai_status.clear();
                }
                std::thread::spawn(move || {
                    let result = ai::analyze(&request_snapshot);
                    if let Ok(mut state) = shared.lock() {
                        state.ai_busy = false;
                        match result {
                            Ok(advice) => {
                                state.ai_model = advice.model;
                                state.ai_advice = advice.text;
                                state.ai_status.clear();
                            }
                            Err(error) => state.ai_status = error,
                        }
                    }
                    ctx_rep.request_repaint();
                });
            }
        }
    }
}
