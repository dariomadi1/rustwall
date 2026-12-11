//! rustwall-ui — menu-bar front end with a rule editor.
#![allow(clippy::items_after_test_module)]
//!
//! Three-pane layout modelled on the reference product: a process sidebar, a
//! central connection/rule list, and a summary panel. Shares the engine with
//! the CLI; the background scanner keeps verdicts fresh.

use rw_core::flow::FlowTable;
use rw_core::{
    Action, Connection, Direction, HostPattern, PortSpec, Priority, ProcessMatcher, Protocol,
    RemoteMatcher, Rule, RuleSet, Verdict,
};
use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use tray_icon::{Icon, TrayIcon, TrayIconBuilder};

use std::sync::atomic::{AtomicBool, Ordering};

fn rgb(hex: u32) -> egui::Color32 {
    egui::Color32::from_rgb((hex >> 16) as u8, (hex >> 8) as u8, hex as u8)
}

/// Pick the light or dark variant of a palette entry.
fn themed(light: u32, dark: u32) -> egui::Color32 {
    rgb(if light_theme() { light } else { dark })
}

fn accent() -> egui::Color32 {
    themed(0x2563eb, 0x5294ff)
}

fn orange() -> egui::Color32 {
    themed(0xb45309, 0xfbbf24)
}

fn deny_color() -> egui::Color32 {
    themed(0xdc2626, 0xf87171)
}

fn allow_color() -> egui::Color32 {
    themed(0x15803d, 0x34d399)
}

/// Primary text colour; applied globally so no widget falls back to a
/// low-contrast default.
fn text_primary() -> egui::Color32 {
    themed(0x0f172a, 0xf1f5f9)
}

/// Ink used on top of the map imagery.
fn map_text() -> egui::Color32 {
    themed(0x0d141d, 0xffffff)
}

static LIGHT_THEME: AtomicBool = AtomicBool::new(false);

fn light_theme() -> bool {
    LIGHT_THEME.load(Ordering::Relaxed)
}

fn bg() -> egui::Color32 {
    themed(0xf3f5f9, 0x0b0e14)
}

fn panel() -> egui::Color32 {
    themed(0xffffff, 0x131722)
}

fn raised() -> egui::Color32 {
    themed(0xeaedf4, 0x1b2130)
}

fn muted() -> egui::Color32 {
    themed(0x475569, 0x94a3b8)
}

fn hover_fill() -> egui::Color32 {
    themed(0xdfe5f0, 0x242c3e)
}

fn border_stroke() -> egui::Color32 {
    themed(0xd8dee9, 0x252d3f)
}

/// Persisted appearance settings.
#[derive(Clone, Debug)]
struct Settings {
    dark: bool,
    font_scale: f32,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            dark: true,
            font_scale: 1.0,
        }
    }
}

fn settings_path() -> Option<String> {
    std::env::var("HOME")
        .ok()
        .map(|home| format!("{home}/.rustwall/settings.json"))
}

fn load_settings() -> Settings {
    let Some(path) = settings_path() else {
        return Settings::default();
    };
    let Ok(text) = std::fs::read_to_string(path) else {
        return Settings::default();
    };
    let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
        return Settings::default();
    };
    Settings {
        dark: value.get("dark").and_then(|v| v.as_bool()).unwrap_or(true),
        font_scale: value
            .get("font_scale")
            .and_then(|v| v.as_f64())
            .map(|v| (v as f32).clamp(0.8, 1.6))
            .unwrap_or(1.0),
    }
}

fn save_settings(settings: &Settings) {
    let Some(path) = settings_path() else {
        return;
    };
    if let Some(parent) = std::path::Path::new(&path).parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let body = serde_json::json!({
        "dark": settings.dark,
        "font_scale": settings.font_scale,
    });
    let _ = rw_core::atomic::write_atomic(&path, body.to_string().as_bytes());
}

fn home_rules_path() -> String {
    match std::env::var("HOME") {
        Ok(home) => format!("{home}/.rustwall/rules.json"),
        Err(_) => "rules.json".to_string(),
    }
}

/// Check that `path` can be atomically rewritten: both the file itself (if it
/// exists) and its parent directory (for the sibling temp file) must be writable.
fn can_write_atomic(path: &str) -> bool {
    if path.is_empty() {
        return false;
    }
    let p = std::path::Path::new(path);
    if p.exists() && std::fs::OpenOptions::new().append(true).open(p).is_err() {
        return false;
    }
    let Some(parent) = p.parent().filter(|d| !d.as_os_str().is_empty()) else {
        return false;
    };
    let probe = parent.join(format!(".rustwall-probe-{}", std::process::id()));
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
    {
        Ok(_) => {
            let _ = std::fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

/// Edit the file the daemon enforces when there is one we may write;
/// otherwise the per-user file. Editing a file nobody reads is the most
/// common way to believe something is blocked when it is not.
fn default_rules_path() -> String {
    if let Some(report) = read_daemon_report(DAEMON_STATUS_FILE) {
        let path = report.rules_path;
        if can_write_atomic(&path) {
            return path;
        }
    }
    home_rules_path()
}

/// Health report written by `rustwall watch --status-file`.
const DAEMON_STATUS_FILE: &str = "/var/db/rustwall/status.json";

/// What the enforcing daemon last told us about itself.
#[derive(Clone, Debug, Default)]
struct DaemonReport {
    updated_at: u64,
    rules_path: String,
    rules_loaded_at: u64,
    rules_error: Option<String>,
    scan_error: Option<String>,
    enforce: bool,
    pf_enabled: bool,
    anchor_referenced: bool,
    applied_rules: u64,
    apply_error: Option<String>,
    warnings: Vec<String>,
}

fn read_daemon_report(path: &str) -> Option<DaemonReport> {
    let text = std::fs::read_to_string(path).ok()?;
    let value: serde_json::Value = serde_json::from_str(&text).ok()?;
    let text_of = |key: &str| value.get(key).and_then(|v| v.as_str()).map(str::to_string);
    let number = |key: &str| value.get(key).and_then(|v| v.as_u64()).unwrap_or(0);
    let pf = value.get("pf");
    let pf_flag = |key: &str| {
        pf.and_then(|pf| pf.get(key))
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
    };
    Some(DaemonReport {
        updated_at: number("updated_at"),
        rules_path: text_of("rules_path").unwrap_or_default(),
        rules_loaded_at: number("rules_loaded_at"),
        rules_error: text_of("rules_error"),
        scan_error: text_of("scan_error"),
        enforce: value
            .get("enforce")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        pf_enabled: pf_flag("enabled"),
        anchor_referenced: pf_flag("anchor_referenced"),
        applied_rules: number("applied_rules"),
        apply_error: text_of("apply_error"),
        warnings: value
            .get("warnings")
            .and_then(|v| v.as_array())
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| item.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default(),
    })
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// What the user can rely on right now, in one word.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Protection {
    /// No daemon: the app observes and edits rules, nothing is blocked.
    MonitoringOnly,
    /// The daemon runs without `--enforce`.
    WatchingOnly,
    /// The daemon has not loaded the latest saved rules yet.
    Pending,
    /// The daemon enforces a different rules file than this window edits.
    OtherFile,
    /// pf is enabled, the anchor is referenced and the rules are loaded.
    Enforcing,
    /// The daemon reports a failure (pf disabled, anchor missing, apply error).
    NotEnforcing,
    /// The daemon stopped reporting.
    Stale,
}

impl Protection {
    fn label(self) -> &'static str {
        match self {
            Protection::MonitoringOnly => "Monitoring only",
            Protection::WatchingOnly => "Watching, not enforcing",
            Protection::Pending => "Applying changes\u{2026}",
            Protection::OtherFile => "Daemon uses another file",
            Protection::Enforcing => "Enforcing",
            Protection::NotEnforcing => "Not enforcing",
            Protection::Stale => "Daemon not responding",
        }
    }

    fn color(self) -> egui::Color32 {
        match self {
            Protection::Enforcing => allow_color(),
            Protection::Pending | Protection::WatchingOnly | Protection::OtherFile => orange(),
            Protection::MonitoringOnly => muted(),
            Protection::NotEnforcing | Protection::Stale => deny_color(),
        }
    }
}

fn same_file(a: &str, b: &str) -> bool {
    let canonical = |p: &str| std::fs::canonicalize(p).unwrap_or_else(|_| p.into());
    canonical(a) == canonical(b)
}

/// Decide what the header pill says, with a sentence explaining why.
fn protection_state(
    report: Option<&DaemonReport>,
    rules_path: &str,
    last_saved_at: u64,
    now: u64,
) -> (Protection, String) {
    let Some(report) = report else {
        return (
            Protection::MonitoringOnly,
            "Observing live connections without blocking traffic. \
             Click Firewall Active above to enable kernel pf enforcement."
                .to_string(),
        );
    };
    let age = now.saturating_sub(report.updated_at);
    if age > 30 {
        return (
            Protection::Stale,
            format!(
                "The daemon last reported {} ago. pf keeps the last loaded rules, \
                 but new decisions are not being applied.",
                format_age(age)
            ),
        );
    }
    if !report.enforce {
        return (
            Protection::WatchingOnly,
            "Monitor Only mode — the daemon is running with pf rules flushed. \
             Switch to Firewall Active to resume blocking."
                .to_string(),
        );
    }
    if let Some(error) = report.apply_error.as_ref().or(report.scan_error.as_ref()) {
        return (Protection::NotEnforcing, error.clone());
    }
    if !report.pf_enabled {
        return (
            Protection::NotEnforcing,
            "pf is disabled, so loaded rules filter nothing.".to_string(),
        );
    }
    if !report.anchor_referenced {
        return (
            Protection::NotEnforcing,
            "The main pf ruleset does not reference the rustwall anchor. \
             Run sudo ./scripts/install-anchor.sh once."
                .to_string(),
        );
    }
    if !report.rules_path.is_empty() && !same_file(&report.rules_path, rules_path) {
        return (
            Protection::OtherFile,
            format!(
                "The daemon enforces {} but this window edits {}.",
                report.rules_path, rules_path
            ),
        );
    }
    if let Some(error) = &report.rules_error {
        return (
            Protection::NotEnforcing,
            format!("The daemon could not load the latest rules: {error}"),
        );
    }
    if last_saved_at > report.rules_loaded_at {
        return (
            Protection::Pending,
            "Saved; waiting for the daemon to load the new rules.".to_string(),
        );
    }
    let mut detail = format!(
        "pf is enabled and {} block rule(s) are loaded. Last report {} ago.",
        report.applied_rules,
        format_age(age)
    );
    for warning in &report.warnings {
        detail.push('\n');
        detail.push_str(warning);
    }
    (Protection::Enforcing, detail)
}

fn format_age(seconds: u64) -> String {
    match seconds {
        0..=59 => format!("{seconds}s"),
        60..=3599 => format!("{}m", seconds / 60),
        _ => format!("{}h", seconds / 3600),
    }
}

const DAEMON_RULES_FILE: &str = "/usr/local/etc/rustwall/rules.json";
const DAEMON_PLIST_PATH: &str = "/Library/LaunchDaemons/com.rustwall.agent.plist";

enum DaemonOpResult {
    Enabled(String),
    Uninstalled,
}

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn find_cli_binary() -> Option<std::path::PathBuf> {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join("rustwall");
            if sibling.is_file() {
                return Some(sibling);
            }
        }
    }
    for candidate in [
        "/usr/local/libexec/rustwall",
        "target/release/rustwall",
        "target/debug/rustwall",
    ] {
        let path = std::path::PathBuf::from(candidate);
        if path.is_file() {
            return Some(path);
        }
    }
    None
}

fn run_privileged_script(script: &str, prompt: &str) -> Result<(), String> {
    let apple_script = format!(
        "on run argv\n\
         do shell script (item 1 of argv) with administrator privileges with prompt \"{}\"\n\
         end run",
        prompt.replace('"', "\\\"")
    );
    let output = std::process::Command::new("osascript")
        .args(["-e", &apple_script, "--", script])
        .output()
        .map_err(|err| format!("failed to launch macOS authorization dialog: {err}"))?;
    if output.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        if stderr.contains("-128") || stderr.to_ascii_lowercase().contains("cancel") {
            Err("administrator authorization was cancelled".to_string())
        } else if stderr.is_empty() {
            Err(format!("privileged setup exited with {}", output.status))
        } else {
            Err(stderr)
        }
    }
}

fn install_and_start_daemon(rules_source: &str) -> Result<String, String> {
    let cli = find_cli_binary().ok_or_else(|| {
        "cannot locate the `rustwall` CLI binary; rebuild with `./scripts/package-app.sh`"
            .to_string()
    })?;
    let user = std::env::var("USER").unwrap_or_else(|_| "root".to_string());
    let plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.rustwall.agent</string>
    <key>ProgramArguments</key>
    <array>
        <string>/usr/local/libexec/rustwall</string>
        <string>watch</string>
        <string>--rules</string>
        <string>/usr/local/etc/rustwall/rules.json</string>
        <string>--state</string>
        <string>/var/db/rustwall/state.json</string>
        <string>--interval</string>
        <string>2</string>
        <string>--status-file</string>
        <string>/var/db/rustwall/status.json</string>
        <string>--enforce</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>ThrottleInterval</key>
    <integer>10</integer>
    <key>ProcessType</key>
    <string>Background</string>
    <key>StandardOutPath</key>
    <string>/var/log/rustwall.log</string>
    <key>StandardErrorPath</key>
    <string>/var/log/rustwall.log</string>
</dict>
</plist>"#;

    let cli_q = shell_quote(&cli.to_string_lossy());
    let user_q = shell_quote(&user);
    let src_q = shell_quote(rules_source);
    let dst_q = shell_quote(DAEMON_RULES_FILE);
    let plist_q = shell_quote(DAEMON_PLIST_PATH);

    let script = format!(
        "set -e\n\
install -d /usr/local/libexec /var/db/rustwall\n\
install -d -o {user_q} /usr/local/etc/rustwall\n\
if [ {cli_q} != '/usr/local/libexec/rustwall' ]; then\n\
  install -m 755 {cli_q} /usr/local/libexec/rustwall\n\
fi\n\
if [ -f {src_q} ] && [ {src_q} != {dst_q} ]; then\n\
  install -m 644 -o {user_q} {src_q} {dst_q}\n\
elif [ ! -f {dst_q} ]; then\n\
  printf '{{\"version\":1,\"enforcing\":true,\"default_action\":\"ask\",\"rules\":[]}}\\n' > {dst_q}\n\
  chown {user_q} {dst_q}\n\
  chmod 644 {dst_q}\n\
else\n\
  chown {user_q} {dst_q}\n\
fi\n\
if ! grep -qE '^[[:space:]]*anchor[[:space:]]+\"rustwall\"' /etc/pf.conf; then\n\
  cp -p /etc/pf.conf \"/etc/pf.conf.rustwall-backup-$(date +%Y%m%d%H%M%S)\"\n\
  printf '\\n# rustwall: anchor point for the rustwall rule engine\\nanchor \"rustwall\"\\n' >> /etc/pf.conf\n\
fi\n\
pfctl -e >/dev/null 2>&1 || true\n\
pfctl -f /etc/pf.conf >/dev/null 2>&1\n\
cat > {plist_q} <<'PLIST'\n\
{plist}\n\
PLIST\n\
chmod 644 {plist_q}\n\
launchctl bootout system/com.rustwall.agent >/dev/null 2>&1 || true\n\
launchctl bootstrap system {plist_q}\n"
    );

    run_privileged_script(
        &script,
        "rustwall needs administrator privileges to enable the pf firewall daemon.",
    )?;
    Ok(DAEMON_RULES_FILE.to_string())
}

fn uninstall_daemon() -> Result<(), String> {
    let plist_q = shell_quote(DAEMON_PLIST_PATH);
    let script = format!(
        "launchctl bootout system/com.rustwall.agent >/dev/null 2>&1 || true\n\
         rm -f {plist_q} /var/db/rustwall/status.json\n\
         pfctl -a rustwall -F rules >/dev/null 2>&1 || true\n"
    );
    run_privileged_script(
        &script,
        "rustwall needs administrator privileges to stop and remove the firewall daemon.",
    )
}

/// Liveness of the background scanner.
#[derive(Clone, Default)]
struct ScanHealth {
    last_ok: Option<std::time::Instant>,
    last_error: Option<String>,
}

fn main() -> eframe::Result<()> {
    let rules_path = std::env::args().nth(1).unwrap_or_else(default_rules_path);
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_inner_size([1180.0, 720.0])
            .with_min_inner_size([900.0, 520.0])
            .with_title("rustwall"),
        ..Default::default()
    };
    let settings = load_settings();
    eframe::run_native(
        "rustwall",
        options,
        Box::new(move |cc| {
            install_system_fonts(&cc.egui_ctx);
            apply_appearance(&cc.egui_ctx, &settings);
            Ok(Box::new(App::new(rules_path, settings)))
        }),
    )
}

/// Load native macOS SF Pro and SF Mono fonts when available, keeping egui's
/// built-in fonts as fallbacks for icons and Unicode glyphs.
fn install_system_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    let mut loaded_any = false;

    for candidate in [
        "/System/Library/Fonts/SFNS.ttf",
        "/System/Library/Fonts/Supplemental/SF-Pro-Display-Regular.otf",
        "/System/Library/Fonts/Helvetica.ttc",
    ] {
        if let Ok(bytes) = std::fs::read(candidate) {
            fonts.font_data.insert(
                "macos_sans".to_owned(),
                std::sync::Arc::new(egui::FontData::from_owned(bytes)),
            );
            if let Some(family) = fonts.families.get_mut(&egui::FontFamily::Proportional) {
                family.insert(0, "macos_sans".to_owned());
            }
            loaded_any = true;
            break;
        }
    }

    for candidate in [
        "/System/Library/Fonts/SFNSMono.ttf",
        "/System/Library/Fonts/Menlo.ttc",
    ] {
        if let Ok(bytes) = std::fs::read(candidate) {
            fonts.font_data.insert(
                "macos_mono".to_owned(),
                std::sync::Arc::new(egui::FontData::from_owned(bytes)),
            );
            if let Some(family) = fonts.families.get_mut(&egui::FontFamily::Monospace) {
                family.insert(0, "macos_mono".to_owned());
            }
            loaded_any = true;
            break;
        }
    }

    if loaded_any {
        ctx.set_fonts(fonts);
    }
}

fn apply_appearance(ctx: &egui::Context, settings: &Settings) {
    LIGHT_THEME.store(!settings.dark, Ordering::Relaxed);
    let theme = if settings.dark {
        egui::ThemePreference::Dark
    } else {
        egui::ThemePreference::Light
    };
    ctx.set_theme(theme);

    let mut visuals = if settings.dark {
        egui::Visuals::dark()
    } else {
        egui::Visuals::light()
    };
    visuals.panel_fill = bg();
    visuals.window_fill = panel();
    visuals.extreme_bg_color = if settings.dark {
        egui::Color32::from_rgb(0x0d, 0x0f, 0x14)
    } else {
        egui::Color32::WHITE
    };
    visuals.faint_bg_color = panel();
    visuals.selection.bg_fill = accent();
    visuals.widgets.noninteractive.bg_fill = panel();
    visuals.widgets.inactive.bg_fill = raised();
    visuals.widgets.hovered.bg_fill = hover_fill();
    visuals.widgets.active.bg_fill = accent();
    visuals.window_stroke = egui::Stroke::new(1.0, border_stroke());
    visuals.override_text_color = Some(text_primary());
    // Selected rows/tabs draw on an accent fill, so their text must stay white.
    visuals.selection.stroke = egui::Stroke::new(1.0, egui::Color32::WHITE);
    visuals.text_edit_bg_color = Some(visuals.extreme_bg_color);
    visuals.window_corner_radius = egui::CornerRadius::from(10.0);
    visuals.menu_corner_radius = egui::CornerRadius::from(8.0);
    visuals.widgets.noninteractive.bg_stroke = egui::Stroke::new(1.0, border_stroke());
    visuals.widgets.inactive.weak_bg_fill = raised();
    visuals.widgets.inactive.bg_stroke = egui::Stroke::new(1.0, border_stroke());
    visuals.widgets.hovered.weak_bg_fill = hover_fill();
    visuals.widgets.hovered.bg_stroke = egui::Stroke::new(1.0, accent().gamma_multiply(0.7));
    visuals.widgets.active.weak_bg_fill = accent();
    visuals.widgets.open.weak_bg_fill = hover_fill();
    for widget in [
        &mut visuals.widgets.noninteractive,
        &mut visuals.widgets.inactive,
        &mut visuals.widgets.hovered,
        &mut visuals.widgets.active,
        &mut visuals.widgets.open,
    ] {
        widget.corner_radius = egui::CornerRadius::from(6.0);
        widget.expansion = 0.0;
    }

    let mut style = (*ctx.global_style()).clone();
    style.visuals = visuals;
    style.spacing.item_spacing = egui::vec2(8.0, 6.0);
    style.spacing.button_padding = egui::vec2(10.0, 5.0);
    style.spacing.window_margin = egui::Margin::same(12);

    // Rebuild text styles from fixed bases so repeated scaling never compounds.
    let scale = settings.font_scale;
    style.text_styles = [
        (
            egui::TextStyle::Small,
            egui::FontId::proportional(10.0 * scale),
        ),
        (
            egui::TextStyle::Body,
            egui::FontId::proportional(13.0 * scale),
        ),
        (
            egui::TextStyle::Button,
            egui::FontId::proportional(13.0 * scale),
        ),
        (
            egui::TextStyle::Heading,
            egui::FontId::proportional(20.0 * scale),
        ),
        (
            egui::TextStyle::Monospace,
            egui::FontId::monospace(12.5 * scale),
        ),
    ]
    .into();
    style.spacing.item_spacing = egui::vec2(8.0, 6.0);
    style.spacing.button_padding = egui::vec2(10.0, 4.0);
    style.spacing.interact_size.y = 24.0 * scale;
    ctx.set_global_style(style);
}

/// Stable identity for a connection across refreshes.
#[derive(Clone, PartialEq, Eq)]
struct ConnKey {
    pid: u32,
    ip: String,
    port: u16,
}

impl ConnKey {
    fn of(conn: &Connection) -> Self {
        Self {
            pid: conn.pid,
            ip: conn.remote_ip.clone(),
            port: conn.remote_port,
        }
    }

    fn matches(&self, conn: &Connection) -> bool {
        self.pid == conn.pid && self.ip == conn.remote_ip && self.port == conn.remote_port
    }
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum Tab {
    Connections,
    Map,
    Rules,
}

/// Rule-list categories, mirroring the reference product's sidebar.
#[derive(PartialEq, Eq, Clone, Copy)]
enum RuleFilter {
    All,
    Active,
    Deny,
    Allow,
    Ask,
    Issues,
}

impl RuleFilter {
    const ALL: [(RuleFilter, &'static str); 6] = [
        (RuleFilter::All, "All"),
        (RuleFilter::Active, "Active"),
        (RuleFilter::Deny, "Deny"),
        (RuleFilter::Allow, "Allow"),
        (RuleFilter::Ask, "Ask"),
        (RuleFilter::Issues, "Issues"),
    ];

    fn matches(self, rule: &Rule, has_issues: bool) -> bool {
        match self {
            RuleFilter::All => true,
            RuleFilter::Active => rule.enabled,
            RuleFilter::Deny => rule.action == Action::Deny,
            RuleFilter::Allow => rule.action == Action::Allow,
            RuleFilter::Ask => rule.action == Action::Ask,
            RuleFilter::Issues => has_issues,
        }
    }
}

/// Verdict chips above the connection table.
#[derive(PartialEq, Eq, Clone, Copy)]
enum VerdictFilter {
    All,
    Denied,
    Unconfirmed,
    Allowed,
    Incoming,
}

impl VerdictFilter {
    const ALL: [(VerdictFilter, &'static str); 5] = [
        (VerdictFilter::All, "All"),
        (VerdictFilter::Denied, "Denied"),
        (VerdictFilter::Unconfirmed, "Unconfirmed"),
        (VerdictFilter::Allowed, "Allowed"),
        (VerdictFilter::Incoming, "Incoming"),
    ];

    fn matches(self, conn: &Connection, verdict: &Verdict) -> bool {
        match self {
            VerdictFilter::All => true,
            VerdictFilter::Denied => verdict.action.blocks(),
            VerdictFilter::Unconfirmed => verdict.action == Action::Ask,
            VerdictFilter::Allowed => verdict.action == Action::Allow,
            VerdictFilter::Incoming => conn.direction == Direction::Incoming,
        }
    }
}

/// Sortable connection-table columns.
#[derive(PartialEq, Eq, Clone, Copy)]
enum SortKey {
    Process,
    Remote,
    Verdict,
    Traffic,
}

// ---------------------------------------------------------------- statistics

#[derive(Default)]
struct ProcStat {
    name: String,
    total: usize,
    denied: usize,
    ask: usize,
    allowed: usize,
    pids: std::collections::BTreeSet<u32>,
    bytes_in: u64,
    bytes_out: u64,
}

#[derive(Default)]
struct Stats {
    total: usize,
    denied: usize,
    ask: usize,
    allowed: usize,
    /// Presentation-only actions (notify, play sound, hide), which this build
    /// treats as allow at the packet level.
    other: usize,
    processes: Vec<ProcStat>,
    destinations: Vec<(String, usize)>,
    requirement_rules: usize,
    bytes_in: u64,
    bytes_out: u64,
}

impl Stats {
    fn build(
        decisions: &[(Connection, Verdict)],
        rules: &RuleSet,
        traffic: &std::collections::HashMap<u32, rw_proc::ProcessTraffic>,
    ) -> Self {
        let mut processes: BTreeMap<String, ProcStat> = BTreeMap::new();
        let mut destinations: BTreeMap<String, usize> = BTreeMap::new();
        let mut stats = Stats {
            requirement_rules: rules
                .rules
                .iter()
                .filter(|rule| {
                    rule.process
                        .as_ref()
                        .and_then(|p| p.requirement.as_ref())
                        .is_some()
                })
                .count(),
            ..Default::default()
        };

        for (conn, verdict) in decisions {
            stats.total += 1;
            match verdict.action {
                Action::Deny => stats.denied += 1,
                Action::Allow => stats.allowed += 1,
                Action::Ask => stats.ask += 1,
                _ => stats.other += 1,
            }
            let entry = processes
                .entry(conn.process_name.clone())
                .or_insert_with(|| ProcStat {
                    name: conn.process_name.clone(),
                    ..Default::default()
                });
            entry.total += 1;
            entry.pids.insert(conn.pid);
            match verdict.action {
                Action::Deny => entry.denied += 1,
                Action::Ask => entry.ask += 1,
                Action::Allow => entry.allowed += 1,
                _ => {}
            }
            *destinations
                .entry(format!("{}:{}", conn.remote_ip, conn.remote_port))
                .or_insert(0) += 1;
        }

        let mut processes: Vec<ProcStat> = processes.into_values().collect();
        let mut seen = std::collections::BTreeSet::new();
        for process in processes.iter_mut() {
            for pid in &process.pids {
                if let Some(entry) = traffic.get(pid) {
                    process.bytes_in += entry.bytes_in;
                    process.bytes_out += entry.bytes_out;
                }
            }
            for pid in &process.pids {
                if seen.insert(*pid) {
                    if let Some(entry) = traffic.get(pid) {
                        stats.bytes_in += entry.bytes_in;
                        stats.bytes_out += entry.bytes_out;
                    }
                }
            }
        }
        processes.sort_by(|a, b| {
            b.bytes_in
                .cmp(&a.bytes_in)
                .then(b.total.cmp(&a.total))
                .then(a.name.cmp(&b.name))
        });
        let mut destinations: Vec<(String, usize)> = destinations.into_iter().collect();
        destinations.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        stats.processes = processes;
        stats.destinations = destinations;
        stats
    }
}

// ------------------------------------------------------------------- editing

struct Draft {
    id: String,
    action: Action,
    direction: Direction,
    priority: Priority,
    comment: String,
    process_name: String,
    process_path: String,
    bundle_id: String,
    signing_id: String,
    team_id: String,
    requirement: String,
    host: String,
    ip: String,
    port: String,
    protocol: Protocol,
    enabled: bool,
    /// Last validation failure, shown inside the editor.
    error: Option<String>,
}

impl Default for Draft {
    fn default() -> Self {
        Self {
            id: String::new(),
            action: Action::Deny,
            direction: Direction::Outgoing,
            priority: Priority::High,
            comment: String::new(),
            process_name: String::new(),
            process_path: String::new(),
            bundle_id: String::new(),
            signing_id: String::new(),
            team_id: String::new(),
            requirement: String::new(),
            host: String::new(),
            ip: String::new(),
            port: String::new(),
            protocol: Protocol::Tcp,
            enabled: true,
            error: None,
        }
    }
}

const ACTIONS: [Action; 6] = Action::ALL;
const PRIORITIES: [Priority; 5] = [
    Priority::Internal,
    Priority::InternalHigh,
    Priority::Regular,
    Priority::High,
    Priority::ExtraHigh,
];
const DIRECTIONS: [Direction; 3] = [Direction::Outgoing, Direction::Incoming, Direction::Both];
const PROTOCOLS: [Protocol; 3] = [Protocol::Tcp, Protocol::Udp, Protocol::Any];

fn priority_label(priority: Priority) -> &'static str {
    match priority {
        Priority::Internal => "internal",
        Priority::InternalHigh => "internal high",
        Priority::Regular => "regular",
        Priority::High => "high",
        Priority::ExtraHigh => "extra high",
    }
}

fn direction_label(direction: Direction) -> &'static str {
    direction.as_str()
}

fn direction_glyph(direction: Direction) -> &'static str {
    match direction {
        Direction::Outgoing => "\u{2192}",
        Direction::Incoming => "\u{2190}",
        Direction::Both => "\u{2190}\u{2192}",
    }
}

fn action_label(action: Action) -> &'static str {
    match action {
        Action::Allow => "allow",
        Action::Deny => "deny",
        Action::Ask => "ask",
        Action::Notify => "notify",
        Action::PlaySound => "play sound",
        Action::HideFromMonitor => "hide",
    }
}

fn protocol_label(protocol: Protocol) -> &'static str {
    match protocol {
        Protocol::Tcp => "tcp",
        Protocol::Udp => "udp",
        Protocol::Any => "any",
    }
}

fn action_color(action: Action) -> egui::Color32 {
    match action {
        Action::Deny => deny_color(),
        Action::Allow => allow_color(),
        Action::Ask => orange(),
        _ => muted(),
    }
}

fn summarize(rule: &Rule) -> String {
    let mut parts = Vec::new();
    if let Some(process) = &rule.process {
        if let Some(name) = &process.name {
            parts.push(format!("app ~ {name}"));
        }
        if let Some(team) = &process.team_id {
            parts.push(format!("team {team}"));
        }
        if let Some(bundle) = &process.bundle_id {
            parts.push(format!("bundle {bundle}"));
        }
        if let Some(signing) = &process.signing_id {
            parts.push(format!("signed {signing}"));
        }
        if let Some(path) = &process.path {
            parts.push(format!("path ~ {path}"));
        }
        if process.requirement.is_some() {
            parts.push("requirement".to_string());
        }
    }
    if let Some(remote) = &rule.remote {
        if let Some(host) = &remote.host {
            parts.push(match host {
                HostPattern::Any => "any host".to_string(),
                HostPattern::Exact(value) => format!("host {value}"),
                HostPattern::Suffix(value) => format!("*.{}", HostPattern::suffix_base(value)),
            });
        }
        if let Some(ip) = &remote.ip {
            parts.push(format!("ip {ip}"));
        }
        if let Some(port) = &remote.port {
            parts.push(match port {
                PortSpec::Any => "any port".to_string(),
                PortSpec::Single(p) => format!("port {p}"),
                PortSpec::Range(lo, hi) => format!("ports {lo}-{hi}"),
            });
        }
        if let Some(protocol) = remote.protocol {
            parts.push(protocol_label(protocol).to_string());
        }
    }
    if parts.is_empty() {
        "matches everything".to_string()
    } else {
        parts.join("  \u{00b7}  ")
    }
}

impl Draft {
    fn from_rule(rule: &Rule) -> Self {
        let process = rule.process.clone().unwrap_or_default();
        let remote = rule.remote.clone().unwrap_or_default();
        let host = match &remote.host {
            Some(HostPattern::Suffix(value)) => format!("*.{}", HostPattern::suffix_base(value)),
            Some(HostPattern::Exact(value)) => value.clone(),
            Some(HostPattern::Any) => "*".to_string(),
            None => String::new(),
        };
        let port = match remote.port {
            Some(PortSpec::Single(p)) => p.to_string(),
            Some(PortSpec::Range(lo, hi)) => format!("{lo}-{hi}"),
            _ => String::new(),
        };
        Self {
            id: rule.id.clone(),
            action: rule.action,
            direction: rule.direction,
            priority: rule.priority,
            comment: rule.comment.clone().unwrap_or_default(),
            process_name: process.name.unwrap_or_default(),
            process_path: process.path.unwrap_or_default(),
            bundle_id: process.bundle_id.unwrap_or_default(),
            signing_id: process.signing_id.unwrap_or_default(),
            team_id: process.team_id.unwrap_or_default(),
            requirement: process.requirement.unwrap_or_default(),
            host,
            ip: remote.ip.unwrap_or_default(),
            port,
            protocol: remote.protocol.unwrap_or(Protocol::Any),
            enabled: rule.enabled,
            error: None,
        }
    }

    /// A custom rule pre-filled from an observed connection.
    fn from_connection(conn: &Connection, id: String) -> Self {
        let signing = conn.signing.clone().unwrap_or_default();
        Self {
            id,
            action: Action::Deny,
            direction: match conn.direction {
                Direction::Both => Direction::Outgoing,
                other => other,
            },
            priority: Priority::High,
            comment: format!("from {}", conn.process_name),
            process_name: conn.process_name.clone(),
            team_id: signing.team_id.unwrap_or_default(),
            ip: conn.remote_ip.clone(),
            port: conn.effective_port().to_string(),
            protocol: conn.protocol,
            ..Default::default()
        }
    }

    fn opt(value: &str) -> Option<String> {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    }

    fn parse_port(text: &str) -> Result<Option<PortSpec>, String> {
        let text = text.trim();
        if text.is_empty() || text == "any" {
            return Ok(None);
        }
        if let Some((lo, hi)) = text.split_once('-') {
            let lo: u16 = lo
                .trim()
                .parse()
                .map_err(|_| format!("bad port '{text}'"))?;
            let hi: u16 = hi
                .trim()
                .parse()
                .map_err(|_| format!("bad port '{text}'"))?;
            if lo == 0 {
                return Err("port 0 never carries traffic".to_string());
            }
            if lo > hi {
                return Err(format!("inverted port range '{text}'"));
            }
            return Ok(Some(PortSpec::Range(lo, hi)));
        }
        let port: u16 = text.parse().map_err(|_| format!("bad port '{text}'"))?;
        if port == 0 {
            return Err("port 0 never carries traffic".to_string());
        }
        Ok(Some(PortSpec::Single(port)))
    }

    fn parse_host(text: &str) -> Option<HostPattern> {
        let text = text.trim();
        if text.is_empty() {
            return None;
        }
        if text == "*" {
            return Some(HostPattern::Any);
        }
        if let Some(base) = text.strip_prefix("*.") {
            return Some(HostPattern::Suffix(base.to_string()));
        }
        Some(HostPattern::Exact(text.to_string()))
    }

    fn to_rule(&self) -> Result<Rule, String> {
        if self.id.trim().is_empty() {
            return Err("rule id is required".to_string());
        }
        let process = {
            let matcher = ProcessMatcher {
                name: Self::opt(&self.process_name),
                path: Self::opt(&self.process_path),
                bundle_id: Self::opt(&self.bundle_id),
                signing_id: Self::opt(&self.signing_id),
                team_id: Self::opt(&self.team_id),
                requirement: Self::opt(&self.requirement),
            };
            if matcher == ProcessMatcher::default() {
                None
            } else {
                Some(matcher)
            }
        };
        if let Some(ip) = Self::opt(&self.ip) {
            if !rw_core::is_valid_ip_spec(&ip) {
                return Err(format!(
                    "'{ip}' is not an address, CIDR block (10.0.0.0/8) or wildcard (10.0.*.*)"
                ));
            }
        }
        let remote = {
            let matcher = RemoteMatcher {
                host: Self::parse_host(&self.host),
                ip: Self::opt(&self.ip),
                port: Self::parse_port(&self.port)?,
                protocol: if self.protocol == Protocol::Any {
                    None
                } else {
                    Some(self.protocol)
                },
            };
            if matcher == RemoteMatcher::default() {
                None
            } else {
                Some(matcher)
            }
        };
        if process.is_none() && remote.is_none() {
            return Err("add at least one process or remote matcher".to_string());
        }
        Ok(Rule {
            id: self.id.trim().to_string(),
            enabled: self.enabled,
            action: self.action,
            direction: self.direction,
            priority: self.priority,
            comment: Self::opt(&self.comment),
            process,
            remote,
        })
    }
}

/// Shield silhouette shared by the tray icon, the header mark and the app
/// icon, in a unit square (x right, y down): straight sides down to
/// `SHIELD_SHOULDER`, then a convex curve to the point at `SHIELD_TIP`.
const SHIELD_TOP: f32 = 0.06;
const SHIELD_SHOULDER: f32 = 0.42;
const SHIELD_TIP: f32 = 0.96;
const SHIELD_HALF: f32 = 0.38;
/// Mortar rows between the three courses of bricks.
const BRICK_ROWS: [f32; 2] = [0.31, 0.56];

fn shield_half_width(y: f32) -> f32 {
    if y <= SHIELD_SHOULDER {
        return SHIELD_HALF;
    }
    let t = ((y - SHIELD_SHOULDER) / (SHIELD_TIP - SHIELD_SHOULDER)).clamp(0.0, 1.0);
    SHIELD_HALF * (1.0 - t.powf(1.8))
}

fn shield_contains(x: f32, y: f32) -> bool {
    (SHIELD_TOP..=SHIELD_TIP).contains(&y) && (x - 0.5).abs() <= shield_half_width(y)
}

/// Brick joints cut out of the shield: courses of 2, 3 and 2 bricks.
fn brick_joint(x: f32, y: f32) -> bool {
    let joint = 0.035;
    let row = |center: f32| (y - center).abs() < joint;
    let gap = |center: f32| (x - center).abs() < joint;
    let [first, second] = BRICK_ROWS;
    let top = y < first && gap(0.5);
    let middle = y > first && y < second && (gap(0.36) || gap(0.64));
    let bottom = y > second && gap(0.5);
    row(first) || row(second) || top || middle || bottom
}

/// Monochrome template image: macOS recolours it for light and dark menu bars.
fn tray_icon_image() -> Icon {
    const SIZE: u32 = 44;
    let mut rgba = vec![0u8; (SIZE * SIZE * 4) as usize];
    for py in 0..SIZE {
        for px in 0..SIZE {
            // 4x supersampling for smooth edges.
            let mut coverage = 0u32;
            for sy in 0..4 {
                for sx in 0..4 {
                    let x = (px as f32 + (sx as f32 + 0.5) / 4.0) / SIZE as f32;
                    let y = (py as f32 + (sy as f32 + 0.5) / 4.0) / SIZE as f32;
                    if shield_contains(x, y) && !brick_joint(x, y) {
                        coverage += 1;
                    }
                }
            }
            let index = ((py * SIZE + px) * 4) as usize;
            rgba[index + 3] = (coverage * 255 / 16) as u8;
        }
    }
    Icon::from_rgba(rgba, SIZE, SIZE).expect("icon dimensions are valid")
}

/// Paint the shield mark at `rect` (used in the header).
fn paint_shield(painter: &egui::Painter, rect: egui::Rect, fill: egui::Color32) {
    let at = |x: f32, y: f32| rect.min + egui::vec2(x * rect.width(), y * rect.height());
    // Walk down the right edge and back up the left one; the outline is convex.
    let steps = 12;
    let mut outline = vec![
        at(0.5 - SHIELD_HALF, SHIELD_TOP),
        at(0.5 + SHIELD_HALF, SHIELD_TOP),
    ];
    for step in 0..=steps {
        let y = SHIELD_SHOULDER + (SHIELD_TIP - SHIELD_SHOULDER) * step as f32 / steps as f32;
        outline.push(at(0.5 + shield_half_width(y), y));
    }
    for step in (0..steps).rev() {
        let y = SHIELD_SHOULDER + (SHIELD_TIP - SHIELD_SHOULDER) * step as f32 / steps as f32;
        outline.push(at(0.5 - shield_half_width(y), y));
    }
    painter.add(egui::Shape::convex_polygon(
        outline,
        fill,
        egui::Stroke::NONE,
    ));

    let joint = egui::Stroke::new((rect.width() * 0.07).max(1.0), panel());
    let [first, second] = BRICK_ROWS;
    for y in BRICK_ROWS {
        let half = shield_half_width(y);
        painter.line_segment([at(0.5 - half, y), at(0.5 + half, y)], joint);
    }
    painter.line_segment([at(0.5, SHIELD_TOP), at(0.5, first)], joint);
    painter.line_segment([at(0.36, first), at(0.36, second)], joint);
    painter.line_segment([at(0.64, first), at(0.64, second)], joint);
    painter.line_segment([at(0.5, second), at(0.5, SHIELD_TIP)], joint);
}

/// A rounded, tinted label used for verdicts and states.
fn pill(ui: &mut egui::Ui, text: &str, color: egui::Color32) -> egui::Response {
    egui::Frame::new()
        .fill(color.gamma_multiply(0.16))
        .stroke(egui::Stroke::new(1.0, color.gamma_multiply(0.45)))
        .corner_radius(10.0)
        .inner_margin(egui::Margin::symmetric(8, 2))
        .show(ui, |ui| {
            ui.label(egui::RichText::new(text).small().strong().color(color));
        })
        .response
}

/// Compact neutral or tinted micro-badge for protocols, directions, and country codes.
fn micro_badge(ui: &mut egui::Ui, text: &str, color: egui::Color32) -> egui::Response {
    egui::Frame::new()
        .fill(color.gamma_multiply(0.13))
        .stroke(egui::Stroke::new(1.0, color.gamma_multiply(0.32)))
        .corner_radius(5.0)
        .inner_margin(egui::Margin::symmetric(5, 1))
        .show(ui, |ui| {
            ui.label(egui::RichText::new(text).size(10.0).strong().color(color));
        })
        .response
}

/// Modern rounded filter chip with an inline count badge.
fn filter_chip(
    ui: &mut egui::Ui,
    label: &str,
    count: usize,
    active: bool,
    tint: egui::Color32,
) -> egui::Response {
    let fill = if active {
        tint.gamma_multiply(0.18)
    } else {
        raised()
    };
    let stroke = if active {
        egui::Stroke::new(1.0, tint.gamma_multiply(0.75))
    } else {
        egui::Stroke::new(1.0, border_stroke())
    };
    let text_color = if active { tint } else { text_primary() };
    let inner = egui::Frame::new()
        .fill(fill)
        .stroke(stroke)
        .corner_radius(14.0)
        .inner_margin(egui::Margin::symmetric(10, 4))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                ui.label(egui::RichText::new(label).small().strong().color(text_color));
                egui::Frame::new()
                    .fill(if active {
                        tint.gamma_multiply(0.25)
                    } else {
                        hover_fill()
                    })
                    .corner_radius(8.0)
                    .inner_margin(egui::Margin::symmetric(5, 0))
                    .show(ui, |ui| {
                        ui.label(
                            egui::RichText::new(count.to_string())
                                .size(10.0)
                                .strong()
                                .color(if active { tint } else { muted() }),
                        );
                    });
            });
        });
    ui.interact(
        inner.response.rect,
        ui.make_persistent_id(("chip", label)),
        egui::Sense::click(),
    )
}

/// Soft-tinted row action button (for inline Deny / Allow).
fn tinted_button(
    ui: &mut egui::Ui,
    label: &str,
    color: egui::Color32,
    enabled: bool,
) -> egui::Response {
    let text = egui::RichText::new(label)
        .size(11.0)
        .strong()
        .color(if enabled {
            color
        } else {
            muted().gamma_multiply(0.55)
        });
    let btn = egui::Button::new(text)
        .fill(if enabled {
            color.gamma_multiply(0.14)
        } else {
            egui::Color32::TRANSPARENT
        })
        .stroke(egui::Stroke::new(
            1.0,
            if enabled {
                color.gamma_multiply(0.42)
            } else {
                border_stroke().gamma_multiply(0.5)
            },
        ))
        .corner_radius(6.0)
        .min_size(egui::vec2(48.0, 22.0));
    ui.add_enabled(enabled, btn)
}

/// Custom macOS-style pill toggle switch.
fn toggle_switch(ui: &mut egui::Ui, on: &mut bool) -> egui::Response {
    let desired_size = egui::vec2(32.0, 18.0);
    let (rect, mut response) = ui.allocate_exact_size(desired_size, egui::Sense::click());
    if response.clicked() {
        *on = !*on;
        response.mark_changed();
    }
    if ui.is_rect_visible(rect) {
        let how_on = ui.ctx().animate_bool_responsive(response.id, *on);
        let radius = 0.5 * rect.height();
        let bg_fill = if *on {
            allow_color()
        } else {
            hover_fill()
        };
        let stroke = if *on {
            egui::Stroke::new(1.0, allow_color().gamma_multiply(0.85))
        } else {
            egui::Stroke::new(1.0, border_stroke())
        };
        ui.painter()
            .rect(rect, radius, bg_fill, stroke, egui::StrokeKind::Inside);
        let circle_x = egui::lerp((rect.left() + radius)..=(rect.right() - radius), how_on);
        let center = egui::pos2(circle_x, rect.center().y);
        ui.painter()
            .circle_filled(center, radius - 2.5, egui::Color32::WHITE);
    }
    response
}

/// Elevated surface card frame used around tables, map, and summary sections.
fn card_frame() -> egui::Frame {
    egui::Frame::new()
        .fill(panel())
        .stroke(egui::Stroke::new(1.0, border_stroke()))
        .corner_radius(12.0)
        .inner_margin(egui::Margin::symmetric(14, 12))
}

/// Horizontal metric row with a sleek 3px progress bar underneath.
fn bar_row(
    ui: &mut egui::Ui,
    label: &str,
    value: &str,
    fraction: f32,
    color: egui::Color32,
    mono: bool,
) -> egui::Response {
    let inner = ui.vertical(|ui| {
        ui.spacing_mut().item_spacing.y = 3.0;
        ui.horizontal(|ui| {
            let text = if mono {
                egui::RichText::new(label).monospace().small()
            } else {
                egui::RichText::new(label).small()
            };
            ui.label(text);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(
                    egui::RichText::new(value)
                        .small()
                        .monospace()
                        .color(muted()),
                );
            });
        });
        let (bar_rect, _) = ui.allocate_exact_size(
            egui::vec2(ui.available_width().max(40.0), 3.5),
            egui::Sense::hover(),
        );
        let painter = ui.painter();
        painter.rect_filled(bar_rect, 2.0, raised());
        let frac = fraction.clamp(0.04, 1.0);
        let filled = egui::Rect::from_min_size(
            bar_rect.min,
            egui::vec2(bar_rect.width() * frac, bar_rect.height()),
        );
        painter.rect_filled(filled, 2.0, color.gamma_multiply(0.75));
    });
    ui.add_space(4.0);
    inner.response
}

// ---------------------------------------------------------------------- app

struct App {
    rules: RuleSet,
    rules_path: String,
    status: String,
    tab: Tab,
    connections: Arc<Mutex<Vec<Connection>>>,
    requirements: Arc<Mutex<Vec<String>>>,
    history: Arc<Mutex<VecDeque<f32>>>,
    rate: Arc<Mutex<(f64, f64)>>,
    traffic: Arc<Mutex<std::collections::HashMap<u32, rw_proc::ProcessTraffic>>>,
    health: Arc<Mutex<ScanHealth>>,
    daemon: Arc<Mutex<Option<DaemonReport>>>,
    draft: Option<Draft>,
    edit_index: Option<usize>,
    search: String,
    focus_search: bool,
    rule_filter: RuleFilter,
    verdict_filter: VerdictFilter,
    sort: (SortKey, bool),
    settings: Settings,
    asn: Option<rw_geo::AsnDb>,
    selected_connection: Option<ConnKey>,
    show_summary: bool,
    expanded_country: Option<String>,
    selected_process: Option<String>,
    plan_preview: Option<String>,
    geo: Option<rw_geo::GeoDb>,
    geo_note: String,
    basemap: Option<egui::TextureHandle>,
    basemap_light: bool,
    location: Option<(f32, f32)>,
    location_guessed: bool,
    loc_lat: f32,
    loc_lon: f32,
    map_zoom: f32,
    map_pan: egui::Vec2,
    /// Rules changed in this window but not yet written to disk.
    dirty: bool,
    /// Unix time of the last successful save, to tell when the daemon caught up.
    last_saved_at: u64,
    /// The most recently deleted rule and where it was, for Undo.
    last_deleted: Option<(usize, Rule)>,
    _tray: Option<TrayIcon>,
    tray_status: Option<muda::MenuItem>,
    tray_status_text: String,
    tray_toggle: Option<muda::MenuItem>,
    tray_toggle_text: String,
    /// Protection state, refreshed at most once per second (or on save).
    protection_now: (Protection, String),
    last_protection_check: Option<std::time::Instant>,
    /// Background privileged daemon install/uninstall task result.
    daemon_op: Arc<Mutex<Option<Result<DaemonOpResult, String>>>>,
    daemon_busy: bool,
    toggle_mode_id: muda::MenuId,
    show_id: muda::MenuId,
    quit_id: muda::MenuId,
    first_frame: bool,
}

impl App {
    fn new(rules_path: String, settings: Settings) -> Self {
        let (rules, status) = match std::fs::read_to_string(&rules_path) {
            Ok(text) => match serde_json::from_str::<RuleSet>(&text) {
                Ok(rules) => {
                    let count = rules.rules.len();
                    (rules, format!("{count} rules loaded from {rules_path}"))
                }
                Err(error) => {
                    // Never overwrite a file we could not understand: move it
                    // aside so the user can inspect it, then start empty.
                    let kept = rw_core::atomic::quarantine(&rules_path);
                    let suffix = match kept {
                        Some(path) => format!("kept as {}", path.display()),
                        None => "could not be moved aside".to_string(),
                    };
                    (
                        RuleSet::default(),
                        format!("rules file unreadable ({error}); {suffix}"),
                    )
                }
            },
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (
                RuleSet::default(),
                "no rules file yet — empty rule set".to_string(),
            ),
            Err(error) => (
                RuleSet::default(),
                format!("cannot read rules file: {error}"),
            ),
        };

        let geo_path = match std::env::var("HOME") {
            Ok(home) => format!("{home}/.rustwall/dbip-country-lite.csv"),
            Err(_) => String::new(),
        };
        let (geo, geo_note) = if geo_path.is_empty() {
            (None, "geo database unavailable".to_string())
        } else {
            match rw_geo::GeoDb::load(&geo_path) {
                Ok(db) if !db.is_empty() => {
                    let note = format!("geo: {} ranges", db.len());
                    (Some(db), note)
                }
                Ok(_) => (None, "geo database is empty".to_string()),
                Err(_) => (None, "geo database not installed".to_string()),
            }
        };
        let asn = std::env::var("HOME").ok().and_then(|home| {
            rw_geo::AsnDb::load(&format!("{home}/.rustwall/dbip-asn-lite.csv"))
                .ok()
                .filter(|db| !db.is_empty())
        });
        let (location, location_guessed) = match load_location() {
            Some(saved) => (Some(saved), false),
            None => (guess_location_from_timezone(), true),
        };

        let connections = Arc::new(Mutex::new(Vec::new()));
        // Requirement rules must be known before the first snapshot.
        let requirements = Arc::new(Mutex::new(rw_core::required_patterns(&rules)));
        let history = Arc::new(Mutex::new(VecDeque::new()));
        let traffic = Arc::new(Mutex::new(std::collections::HashMap::new()));
        let rate = Arc::new(Mutex::new((0.0f64, 0.0f64)));
        let health = Arc::new(Mutex::new(ScanHealth::default()));
        let daemon = Arc::new(Mutex::new(read_daemon_report(DAEMON_STATUS_FILE)));
        spawn_scanner(Scanner {
            connections: Arc::clone(&connections),
            requirements: Arc::clone(&requirements),
            history: Arc::clone(&history),
            rate: Arc::clone(&rate),
            traffic: Arc::clone(&traffic),
            health: Arc::clone(&health),
            daemon: Arc::clone(&daemon),
        });

        let (toggle_mode_id, show_id, quit_id, tray, tray_status, tray_toggle) = {
            use muda::{Menu, MenuItem, PredefinedMenuItem};
            let menu = Menu::new();
            let state = MenuItem::new("rustwall: starting", false, None);
            let toggle = MenuItem::new("Enable Firewall", true, None);
            let show = MenuItem::new("Show rustwall", true, None);
            let quit = MenuItem::new("Quit rustwall", true, None);
            let _ = menu.append(&state);
            let _ = menu.append(&toggle);
            let _ = menu.append(&PredefinedMenuItem::separator());
            let _ = menu.append(&show);
            let _ = menu.append(&quit);
            let tray = TrayIconBuilder::new()
                .with_tooltip("rustwall")
                .with_icon(tray_icon_image())
                .with_icon_as_template(true)
                .with_menu(Box::new(menu))
                .build()
                .ok();
            (
                toggle.id().clone(),
                show.id().clone(),
                quit.id().clone(),
                tray,
                Some(state),
                Some(toggle),
            )
        };

        log_startup(&format!(
            "start geo={} rules={} path={} location={:?}",
            geo_note,
            rules.rules.len(),
            rules_path,
            location
        ));

        Self {
            rules,
            rules_path,
            status,
            tab: Tab::Connections,
            connections,
            requirements,
            history,
            rate,
            traffic,
            health,
            daemon,
            draft: None,
            edit_index: None,
            search: String::new(),
            focus_search: false,
            rule_filter: RuleFilter::All,
            verdict_filter: VerdictFilter::All,
            sort: (SortKey::Verdict, false),
            settings: settings.clone(),
            asn,
            selected_connection: None,
            show_summary: true,
            expanded_country: None,
            selected_process: None,
            plan_preview: None,
            geo,
            geo_note,
            basemap: None,
            basemap_light: false,
            location,
            location_guessed,
            loc_lat: location.map(|l| l.0).unwrap_or(0.0),
            loc_lon: location.map(|l| l.1).unwrap_or(0.0),
            map_zoom: 1.0,
            map_pan: egui::Vec2::ZERO,
            dirty: false,
            last_saved_at: 0,
            last_deleted: None,
            _tray: tray,
            tray_status,
            tray_status_text: String::new(),
            tray_toggle,
            tray_toggle_text: String::new(),
            protection_now: (Protection::MonitoringOnly, String::new()),
            last_protection_check: None,
            daemon_op: Arc::new(Mutex::new(None)),
            daemon_busy: false,
            toggle_mode_id,
            show_id,
            quit_id,
            first_frame: true,
        }
    }

    fn apply_settings(&mut self, ctx: &egui::Context) {
        apply_appearance(ctx, &self.settings);
        // Drop the cached basemap so the next frame rebuilds it for the new theme.
        self.basemap = None;
        ctx.request_repaint();
        save_settings(&self.settings);
    }

    fn compute_protection(&self) -> (Protection, String) {
        let report = self.daemon.lock().ok().and_then(|slot| slot.clone());
        protection_state(
            report.as_ref(),
            &self.rules_path,
            self.last_saved_at,
            unix_now(),
        )
    }

    fn protection(&self) -> (Protection, String) {
        self.protection_now.clone()
    }

    fn is_firewall_active(&self) -> bool {
        matches!(
            self.protection_now.0,
            Protection::Enforcing | Protection::Pending
        ) && self.rules.enforcing
    }

    fn has_daemon(&self) -> bool {
        self.daemon
            .lock()
            .ok()
            .and_then(|slot| slot.as_ref().map(|r| unix_now().saturating_sub(r.updated_at) <= 30))
            .unwrap_or(false)
    }

    fn switch_to_monitor_mode(&mut self) {
        if self.daemon_busy {
            return;
        }
        self.rules.enforcing = false;
        if !self.save() {
            return;
        }
        self.status = if self.has_daemon() {
            "Switched to Monitor Only — daemon is flushing pf rules".to_string()
        } else {
            "Monitor Only mode — observing traffic without blocking".to_string()
        };
    }

    fn enable_firewall_mode(&mut self) {
        if self.daemon_busy {
            return;
        }
        self.rules.enforcing = true;
        let saved = self.save();

        // If the daemon is already alive, watching this rules file, and pf +
        // anchor are healthy, toggling `enforcing = true` in rules.json is
        // instant and needs no administrator password.
        let ready_for_instant_toggle = saved
            && self
                .daemon
                .lock()
                .ok()
                .and_then(|slot| {
                    slot.as_ref().map(|r| {
                        unix_now().saturating_sub(r.updated_at) <= 30
                            && r.pf_enabled
                            && r.anchor_referenced
                            && !r.rules_path.is_empty()
                            && same_file(&r.rules_path, &self.rules_path)
                    })
                })
                .unwrap_or(false);

        if ready_for_instant_toggle {
            self.status = "Firewall Active — daemon is applying deny rules".to_string();
            return;
        }

        // Otherwise, invoke macOS native admin authorization to install/start
        // the LaunchDaemon and pf anchor in a background thread.
        self.daemon_busy = true;
        self.status = "Waiting for administrator approval to enable firewall\u{2026}".to_string();
        let rules_source = self.rules_path.clone();
        let slot = Arc::clone(&self.daemon_op);
        thread::spawn(move || {
            let outcome = install_and_start_daemon(&rules_source).map(DaemonOpResult::Enabled);
            if let Ok(mut guard) = slot.lock() {
                *guard = Some(outcome);
            }
        });
    }

    fn request_uninstall_daemon(&mut self) {
        if self.daemon_busy {
            return;
        }
        self.daemon_busy = true;
        self.status = "Waiting for administrator approval to stop daemon\u{2026}".to_string();
        let slot = Arc::clone(&self.daemon_op);
        thread::spawn(move || {
            let outcome = uninstall_daemon().map(|()| DaemonOpResult::Uninstalled);
            if let Ok(mut guard) = slot.lock() {
                *guard = Some(outcome);
            }
        });
    }

    fn poll_daemon_op(&mut self) {
        let finished = self
            .daemon_op
            .lock()
            .ok()
            .and_then(|mut guard| guard.take());
        let Some(result) = finished else {
            return;
        };
        self.daemon_busy = false;
        match result {
            Ok(DaemonOpResult::Enabled(daemon_rules)) => {
                self.rules_path = daemon_rules;
                self.rules.enforcing = true;
                self.last_saved_at = unix_now();
                if let Ok(mut slot) = self.daemon.lock() {
                    *slot = read_daemon_report(DAEMON_STATUS_FILE);
                }
                self.protection_now = self.compute_protection();
                self.last_protection_check = Some(std::time::Instant::now());
                self.status =
                    "Firewall enabled — daemon started and pf anchor is active".to_string();
            }
            Ok(DaemonOpResult::Uninstalled) => {
                if let Ok(mut slot) = self.daemon.lock() {
                    *slot = None;
                }
                self.protection_now = self.compute_protection();
                self.last_protection_check = Some(std::time::Instant::now());
                self.status =
                    "Firewall daemon stopped and removed — now in Monitor Only mode".to_string();
            }
            Err(error) => {
                self.status = format!("Firewall setup did not complete: {error}");
            }
        }
    }

    fn decide_process(&mut self, process_name: &str, action: Action) {
        let removed = self.rules.set_process_decision(process_name, action);
        self.refresh_requirements();
        if !self.save() {
            return;
        }
        let replaced = if removed.is_empty() {
            String::new()
        } else {
            format!(" (replaced {})", removed.join(", "))
        };
        self.status = format!(
            "{} all traffic for {process_name}{replaced} — {}",
            action_label(action),
            self.effect_note()
        );
    }

    /// What a saved change means for traffic, in words the status bar can use.
    fn effect_note(&self) -> &'static str {
        match self.protection().0 {
            Protection::Enforcing | Protection::Pending => {
                "the daemon applies it within a few seconds"
            }
            Protection::MonitoringOnly => "not enforced: no rustwall daemon is running",
            Protection::WatchingOnly => "not enforced: the daemon runs without --enforce",
            Protection::OtherFile => "not enforced: the daemon reads a different rules file",
            Protection::NotEnforcing | Protection::Stale => {
                "not enforced: the daemon reports a problem"
            }
        }
    }

    fn save(&mut self) -> bool {
        let issues = self.rules.lint();
        let errors = issues
            .iter()
            .filter(|issue| issue.severity == rw_core::Severity::Error)
            .count();
        let ok = match serde_json::to_string_pretty(&self.rules) {
            Ok(text) => match write_rules(&self.rules_path, &text) {
                Ok(()) => {
                    self.dirty = false;
                    self.last_saved_at = unix_now();
                    self.protection_now = self.compute_protection();
                    self.last_protection_check = Some(std::time::Instant::now());
                    self.status = if errors > 0 {
                        format!(
                            "saved {} rules with {errors} error(s) — see Rules > Issues",
                            self.rules.rules.len()
                        )
                    } else {
                        format!(
                            "saved {} rules — {}",
                            self.rules.rules.len(),
                            self.effect_note()
                        )
                    };
                    true
                }
                Err(error) => {
                    self.status = format!("save failed: {error}");
                    false
                }
            },
            Err(error) => {
                self.status = format!("serialize failed: {error}");
                false
            }
        };
        self.refresh_requirements();
        ok
    }

    fn reload(&mut self) {
        match std::fs::read_to_string(&self.rules_path) {
            Ok(text) => match serde_json::from_str::<RuleSet>(&text) {
                Ok(rules) => {
                    self.rules = rules;
                    self.dirty = false;
                    self.last_deleted = None;
                    self.status = format!("reloaded {} rules", self.rules.rules.len());
                    self.refresh_requirements();
                }
                Err(error) => self.status = format!("reload failed: {error}"),
            },
            Err(error) => self.status = format!("reload failed: {error}"),
        }
    }

    fn undo_delete(&mut self) {
        if let Some((index, rule)) = self.last_deleted.take() {
            let index = index.min(self.rules.rules.len());
            self.status = format!("restored '{}'", rule.id);
            self.rules.rules.insert(index, rule);
            self.dirty = true;
            self.refresh_requirements();
        }
    }

    fn decide_quick(&mut self, conn: &Connection, action: Action) {
        let removed = self.rules.set_decision_for(conn, action);
        self.refresh_requirements();
        // Decisions are meant to take effect, so persist them immediately.
        if !self.save() {
            return;
        }
        let replaced = if removed.is_empty() {
            String::new()
        } else {
            format!(" (replaced {})", removed.join(", "))
        };
        self.status = format!(
            "{} rule saved for {} \u{2192} {}:{}{replaced} — {}",
            action_label(action),
            conn.process_name,
            conn.remote_ip,
            conn.effective_port(),
            self.effect_note()
        );
    }

    fn refresh_requirements(&self) {
        if let Ok(mut slot) = self.requirements.lock() {
            *slot = rw_core::required_patterns(&self.rules);
        }
    }

    /// Traffic for a set of process ids, deduplicated so one process is never
    /// counted twice when it holds several connections.
    fn bytes_for(&self, pids: &std::collections::BTreeSet<u32>) -> (u64, u64) {
        let map = match self.traffic.lock() {
            Ok(map) => map,
            Err(_) => return (0, 0),
        };
        let mut bytes_in = 0;
        let mut bytes_out = 0;
        for pid in pids {
            if let Some(entry) = map.get(pid) {
                bytes_in += entry.bytes_in;
                bytes_out += entry.bytes_out;
            }
        }
        (bytes_in, bytes_out)
    }

    fn decisions(&self) -> Vec<(Connection, Verdict)> {
        let connections = self
            .connections
            .lock()
            .map(|c| c.clone())
            .unwrap_or_default();
        connections
            .into_iter()
            .map(|conn| {
                let verdict = self.rules.evaluate(&conn);
                (conn, verdict)
            })
            .collect()
    }

    fn unused_rule_id(&self, base: &str) -> String {
        let taken = |id: &str| self.rules.rules.iter().any(|rule| rule.id == id);
        let mut n = self.rules.rules.len() + 1;
        loop {
            let candidate = format!("{base}-{n}");
            if !taken(&candidate) {
                return candidate;
            }
            n += 1;
        }
    }

    fn open_new_rule(&mut self) {
        self.edit_index = None;
        self.draft = Some(Draft {
            id: self.unused_rule_id("rule"),
            ..Default::default()
        });
    }

    fn matches_filter(&self, conn: &Connection) -> bool {
        if let Some(process) = &self.selected_process {
            if &conn.process_name != process {
                return false;
            }
        }
        if self.search.trim().is_empty() {
            return true;
        }
        let needle = self.search.trim().to_ascii_lowercase();
        conn.process_name.to_ascii_lowercase().contains(&needle)
            || conn.remote_ip.contains(&needle)
            || conn.remote_port.to_string().contains(&needle)
            || conn
                .process_path
                .as_deref()
                .is_some_and(|path| path.to_ascii_lowercase().contains(&needle))
    }

    // ------------------------------------------------------------------ chrome

    fn top_bar(&mut self, ui: &mut egui::Ui) {
        let (protection, detail) = self.protection();
        let firewall_on = self.is_firewall_active();
        let busy = self.daemon_busy;
        let has_daemon = self.has_daemon();
        egui::Panel::top("topbar")
            .frame(
                egui::Frame::new()
                    .fill(panel())
                    .stroke(egui::Stroke::new(1.0, border_stroke()))
                    .inner_margin(egui::Margin::symmetric(16, 10)),
            )
            .show(ui, |ui| {
                // Row 1: identity, segmented navigation, and live mode switcher.
                ui.horizontal(|ui| {
                    let (mark, _) =
                        ui.allocate_exact_size(egui::vec2(22.0, 24.0), egui::Sense::hover());
                    paint_shield(
                        ui.painter(),
                        mark,
                        if firewall_on { allow_color() } else { accent() },
                    );
                    ui.label(egui::RichText::new("rustwall").size(18.0).strong());
                    ui.add_space(16.0);

                    // Segmented tab navigation
                    egui::Frame::new()
                        .fill(raised())
                        .stroke(egui::Stroke::new(1.0, border_stroke()))
                        .corner_radius(8.0)
                        .inner_margin(egui::Margin::same(3))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 2.0;
                                for (tab, label, key) in [
                                    (Tab::Connections, "Connections", "Cmd+1"),
                                    (Tab::Map, "Map", "Cmd+2"),
                                    (Tab::Rules, "Rules", "Cmd+3"),
                                ] {
                                    let selected = self.tab == tab;
                                    let text =
                                        egui::RichText::new(label).strong().color(if selected {
                                            egui::Color32::WHITE
                                        } else {
                                            muted()
                                        });
                                    let mut button = egui::Button::new(text)
                                        .corner_radius(6.0)
                                        .min_size(egui::vec2(92.0, 24.0));
                                    button = if selected {
                                        button.fill(accent()).stroke(egui::Stroke::NONE)
                                    } else {
                                        button
                                            .fill(egui::Color32::TRANSPARENT)
                                            .stroke(egui::Stroke::NONE)
                                    };
                                    if ui.add(button).on_hover_text(key).clicked() {
                                        self.tab = tab;
                                    }
                                }
                            });
                        });

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        // Segmented Firewall Active / Monitor Only toggle
                        let mut want_firewall: Option<bool> = None;
                        egui::Frame::new()
                            .fill(raised())
                            .stroke(egui::Stroke::new(1.0, border_stroke()))
                            .corner_radius(8.0)
                            .inner_margin(egui::Margin::same(3))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 2.0;
                                    let mon_selected = !firewall_on;
                                    let mon_text = egui::RichText::new("Monitor Only")
                                        .small()
                                        .strong()
                                        .color(if mon_selected {
                                            text_primary()
                                        } else {
                                            muted()
                                        });
                                    let mut mon_btn = egui::Button::new(mon_text)
                                        .corner_radius(6.0)
                                        .min_size(egui::vec2(96.0, 24.0));
                                    mon_btn = if mon_selected {
                                        mon_btn
                                            .fill(orange().gamma_multiply(0.22))
                                            .stroke(egui::Stroke::new(
                                                1.0,
                                                orange().gamma_multiply(0.55),
                                            ))
                                    } else {
                                        mon_btn
                                            .fill(egui::Color32::TRANSPARENT)
                                            .stroke(egui::Stroke::NONE)
                                    };
                                    if ui
                                        .add_enabled(!busy, mon_btn)
                                        .on_hover_text(
                                            "Observe connections without blocking any traffic",
                                        )
                                        .clicked()
                                        && firewall_on
                                    {
                                        want_firewall = Some(false);
                                    }

                                    let fw_label = if busy {
                                        "Working\u{2026}"
                                    } else {
                                        "\u{25cf} Firewall Active"
                                    };
                                    let fw_text = egui::RichText::new(fw_label)
                                        .small()
                                        .strong()
                                        .color(if firewall_on {
                                            egui::Color32::WHITE
                                        } else {
                                            muted()
                                        });
                                    let mut fw_btn = egui::Button::new(fw_text)
                                        .corner_radius(6.0)
                                        .min_size(egui::vec2(114.0, 24.0));
                                    fw_btn = if firewall_on {
                                        fw_btn.fill(allow_color()).stroke(egui::Stroke::NONE)
                                    } else {
                                        fw_btn
                                            .fill(egui::Color32::TRANSPARENT)
                                            .stroke(egui::Stroke::NONE)
                                    };
                                    if ui
                                        .add_enabled(!busy, fw_btn)
                                        .on_hover_text(
                                            "Enforce deny rules in the macOS pf packet filter",
                                        )
                                        .clicked()
                                        && !firewall_on
                                    {
                                        want_firewall = Some(true);
                                    }
                                });
                            });
                        if let Some(enable) = want_firewall {
                            if enable {
                                self.enable_firewall_mode();
                            } else {
                                self.switch_to_monitor_mode();
                            }
                        }

                        ui.add_space(6.0);
                        pill(
                            ui,
                            &format!("\u{25cf} {}", protection.label()),
                            protection.color(),
                        )
                        .on_hover_text(detail.as_str());
                    });
                });
                ui.add_space(8.0);

                // Row 2: scope-aware search and the actions for this tab.
                ui.horizontal(|ui| {
                    let hint = match self.tab {
                        Tab::Rules => "\u{1f50d} Search rules  (Cmd+F)",
                        _ => "\u{1f50d} Search process, path, address or port  (Cmd+F)",
                    };
                    let search = ui.add(
                        egui::TextEdit::singleline(&mut self.search)
                            .hint_text(hint)
                            .desired_width(300.0),
                    );
                    if self.focus_search {
                        search.request_focus();
                        self.focus_search = false;
                    }
                    if !self.search.is_empty() && ui.small_button("\u{00d7}").clicked() {
                        self.search.clear();
                    }

                    ui.add_space(8.0);
                    ui.label(
                        egui::RichText::new("Unmatched:")
                            .small()
                            .color(muted()),
                    );
                    let mut changed = false;
                    egui::ComboBox::from_id_salt("mode")
                        .selected_text(mode_label(self.rules.default_action))
                        .show_ui(ui, |ui| {
                            for (action, label) in [
                                (Action::Ask, "Mark for review"),
                                (Action::Allow, "Allow silently"),
                                (Action::Deny, "Deny silently"),
                            ] {
                                if ui
                                    .selectable_value(&mut self.rules.default_action, action, label)
                                    .clicked()
                                {
                                    changed = true;
                                }
                            }
                        })
                        .response
                        .on_hover_text(
                            "The default action. There is no connect-time prompt: \
                             'Mark for review' lists unmatched connections as unconfirmed.",
                        );
                    if changed {
                        self.save();
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.menu_button("More \u{25be}", |ui| {
                            ui.label(egui::RichText::new("Appearance").small().color(muted()));
                            let theme = if self.settings.dark {
                                "Switch to light theme"
                            } else {
                                "Switch to dark theme"
                            };
                            if ui.button(theme).clicked() {
                                self.settings.dark = !self.settings.dark;
                                self.apply_settings(ui.ctx());
                            }
                            ui.horizontal(|ui| {
                                if ui.button("A-").clicked() {
                                    self.settings.font_scale =
                                        (self.settings.font_scale - 0.1).max(0.8);
                                    self.apply_settings(ui.ctx());
                                }
                                ui.label(format!("{:.0}%", self.settings.font_scale * 100.0));
                                if ui.button("A+").clicked() {
                                    self.settings.font_scale =
                                        (self.settings.font_scale + 0.1).min(1.6);
                                    self.apply_settings(ui.ctx());
                                }
                            });
                            ui.separator();
                            ui.label(egui::RichText::new("Firewall Daemon").small().color(muted()));
                            if firewall_on {
                                if ui
                                    .add_enabled(!busy, egui::Button::new("Switch to Monitor Only"))
                                    .clicked()
                                {
                                    self.switch_to_monitor_mode();
                                    ui.close();
                                }
                            } else if ui
                                .add_enabled(!busy, egui::Button::new("Enable Firewall\u{2026}"))
                                .clicked()
                            {
                                self.enable_firewall_mode();
                                ui.close();
                            }
                            if has_daemon
                                && ui
                                    .add_enabled(
                                        !busy,
                                        egui::Button::new("Stop & uninstall daemon\u{2026}"),
                                    )
                                    .clicked()
                            {
                                self.request_uninstall_daemon();
                                ui.close();
                            }
                            ui.separator();
                            ui.label(egui::RichText::new("Diagnostics").small().color(muted()));
                            if ui.button("Preview pf plan").clicked() {
                                let decisions = self.decisions();
                                match rw_enforce::build_plan("rustwall", &decisions) {
                                    Ok(plan) => {
                                        self.status =
                                            format!("{} pf rules would load", plan.lines.len());
                                        let mut text = plan.render();
                                        for skipped in &plan.skipped {
                                            text.push_str(&format!(
                                                "# not expressible: {skipped}\n"
                                            ));
                                        }
                                        self.plan_preview = Some(text);
                                    }
                                    Err(error) => self.status = error,
                                }
                                ui.close();
                            }
                            if ui.button("Validate rules").clicked() {
                                let issues = self.rules.lint();
                                self.status = if issues.is_empty() {
                                    format!("{} rules, no problems", self.rules.rules.len())
                                } else {
                                    format!("{} issue(s): {}", issues.len(), issues[0])
                                };
                                if !issues.is_empty() {
                                    self.tab = Tab::Rules;
                                    self.rule_filter = RuleFilter::Issues;
                                }
                                ui.close();
                            }
                            ui.separator();
                            ui.label(
                                egui::RichText::new(format!("Rules file: {}", self.rules_path))
                                    .small()
                                    .color(muted()),
                            );
                        });
                        if ui
                            .button("Reload")
                            .on_hover_text("Discard unsaved edits and re-read the rules file")
                            .clicked()
                        {
                            self.reload();
                        }
                        let save_text = if self.dirty {
                            egui::RichText::new("Save \u{25cf}")
                                .strong()
                                .color(egui::Color32::WHITE)
                        } else {
                            egui::RichText::new("Save")
                        };
                        let mut save = egui::Button::new(save_text);
                        if self.dirty {
                            save = save.fill(accent());
                        }
                        if ui.add(save).on_hover_text("Cmd+S").clicked() {
                            self.save();
                        }
                        if ui.button("+ New rule").on_hover_text("Cmd+N").clicked() {
                            self.open_new_rule();
                        }
                    });
                });
            });
    }

    fn status_bar(
        &mut self,
        ui: &mut egui::Ui,
        stats: &Stats,
        history: &[f32],
        rate_in: f64,
        rate_out: f64,
    ) {
        let health = self.health.lock().map(|h| h.clone()).unwrap_or_default();
        let stalled = match health.last_ok {
            Some(at) => at.elapsed() > Duration::from_secs(10),
            None => health.last_error.is_some(),
        };
        egui::Panel::bottom("statusbar")
            .frame(
                egui::Frame::new()
                    .fill(panel())
                    .stroke(egui::Stroke::new(1.0, border_stroke()))
                    .inner_margin(egui::Margin::symmetric(16, 7)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    if stalled {
                        let reason = health
                            .last_error
                            .clone()
                            .unwrap_or_else(|| "no recent snapshot".to_string());
                        pill(ui, "Scanner stalled", deny_color())
                            .on_hover_text(format!("Connection data may be out of date: {reason}"));
                    }
                    if self.dirty {
                        pill(ui, "Unsaved changes", orange());
                    }
                    if let Some((_, rule)) = &self.last_deleted {
                        let label = format!("Undo delete '{}'", truncate(&rule.id, 18));
                        if ui.small_button(label).on_hover_text("Cmd+Z").clicked() {
                            self.undo_delete();
                        }
                    }
                    ui.label(
                        egui::RichText::new(truncate(&self.status, 120))
                            .small()
                            .color(muted()),
                    )
                    .on_hover_text(self.status.as_str());
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(
                            egui::RichText::new(format!(
                                "\u{2193} {}/s   \u{2191} {}/s",
                                format_bytes(rate_in as u64),
                                format_bytes(rate_out as u64)
                            ))
                            .small()
                            .monospace()
                            .color(muted()),
                        );
                        ui.separator();
                        if stats.other > 0 {
                            count_label(ui, stats.other, "other", muted());
                        }
                        count_label(ui, stats.allowed, "allowed", allow_color());
                        count_label(ui, stats.ask, "unconfirmed", orange());
                        count_label(ui, stats.denied, "denied", deny_color());
                        ui.label(
                            egui::RichText::new(format!("{} connections", stats.total))
                                .small()
                                .color(muted()),
                        );
                    });
                });
                let peak = history.iter().copied().fold(0.0f32, f32::max);
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new(format!(
                            "Throughput, last 6 min \u{00b7} peak {}/s",
                            format_bytes((peak * 1024.0) as u64)
                        ))
                        .small()
                        .color(muted()),
                    );
                    let (rect, _) = ui.allocate_exact_size(
                        egui::vec2(ui.available_width(), 24.0),
                        egui::Sense::hover(),
                    );
                    draw_sparkline(ui, rect, history);
                });
            });
    }

    fn sidebar(&mut self, ui: &mut egui::Ui, stats: &Stats) {
        let max_bytes = stats
            .processes
            .iter()
            .map(|p| p.bytes_in + p.bytes_out)
            .max()
            .unwrap_or(1)
            .max(1);
        egui::Panel::left("sidebar")
            .resizable(true)
            .default_size(252.0)
            .size_range(196.0..=380.0)
            .frame(
                egui::Frame::new()
                    .fill(panel())
                    .stroke(egui::Stroke::new(1.0, border_stroke()))
                    .inner_margin(egui::Margin::symmetric(12, 12)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(egui::RichText::new("Processes").size(14.0).strong());
                    micro_badge(ui, &stats.processes.len().to_string(), muted());
                });
                ui.add_space(6.0);

                // "All processes" pill row
                let all_selected = self.selected_process.is_none();
                let all_frame = egui::Frame::new()
                    .fill(if all_selected {
                        accent().gamma_multiply(0.16)
                    } else {
                        raised()
                    })
                    .stroke(egui::Stroke::new(
                        1.0,
                        if all_selected {
                            accent().gamma_multiply(0.6)
                        } else {
                            border_stroke()
                        },
                    ))
                    .corner_radius(8.0)
                    .inner_margin(egui::Margin::symmetric(10, 6))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(egui::RichText::new("All processes").strong().color(
                                if all_selected {
                                    accent()
                                } else {
                                    text_primary()
                                },
                            ));
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    ui.label(
                                        egui::RichText::new(stats.total.to_string())
                                            .small()
                                            .monospace()
                                            .color(muted()),
                                    );
                                },
                            );
                        });
                    });
                if ui
                    .interact(
                        all_frame.response.rect,
                        ui.make_persistent_id("sidebar-all"),
                        egui::Sense::click(),
                    )
                    .clicked()
                {
                    self.selected_process = None;
                }
                ui.add_space(8.0);

                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        if stats.processes.is_empty() {
                            ui.add_space(16.0);
                            ui.label(
                                egui::RichText::new("Waiting for the first snapshot\u{2026}")
                                    .small()
                                    .color(muted()),
                            );
                        }
                        for process in &stats.processes {
                            let selected =
                                self.selected_process.as_deref() == Some(process.name.as_str());
                            let (color, meaning) = if process.denied > 0 {
                                (deny_color(), "has denied connections")
                            } else if process.ask > 0 {
                                (orange(), "has unconfirmed connections")
                            } else if process.allowed == process.total {
                                (allow_color(), "all connections allowed")
                            } else {
                                (muted(), "presentation-only rules")
                            };
                            let row_fill = if selected {
                                accent().gamma_multiply(0.15)
                            } else {
                                egui::Color32::TRANSPARENT
                            };
                            let row_stroke = if selected {
                                egui::Stroke::new(1.0, accent().gamma_multiply(0.55))
                            } else {
                                egui::Stroke::NONE
                            };
                            let row = egui::Frame::new()
                                .fill(row_fill)
                                .stroke(row_stroke)
                                .corner_radius(7.0)
                                .inner_margin(egui::Margin::symmetric(8, 5))
                                .show(ui, |ui| {
                                    ui.vertical(|ui| {
                                        ui.spacing_mut().item_spacing.y = 3.0;
                                        ui.horizontal(|ui| {
                                            ui.colored_label(color, "\u{25cf}")
                                                .on_hover_text(meaning);
                                            ui.label(
                                                egui::RichText::new(truncate(&process.name, 20))
                                                    .strong()
                                                    .color(if selected {
                                                        accent()
                                                    } else {
                                                        text_primary()
                                                    }),
                                            );
                                            ui.with_layout(
                                                egui::Layout::right_to_left(egui::Align::Center),
                                                |ui| {
                                                    micro_badge(
                                                        ui,
                                                        &process.total.to_string(),
                                                        if process.denied > 0 {
                                                            deny_color()
                                                        } else {
                                                            muted()
                                                        },
                                                    );
                                                    ui.label(
                                                        egui::RichText::new(format_bytes(
                                                            process.bytes_in,
                                                        ))
                                                        .size(10.5)
                                                        .monospace()
                                                        .color(muted()),
                                                    );
                                                },
                                            );
                                        });
                                        let total_bytes = process.bytes_in + process.bytes_out;
                                        if total_bytes > 0 {
                                            let frac = (total_bytes as f32 / max_bytes as f32)
                                                .clamp(0.03, 1.0);
                                            let (bar_rect, _) = ui.allocate_exact_size(
                                                egui::vec2(ui.available_width().max(24.0), 2.0),
                                                egui::Sense::hover(),
                                            );
                                            let p = ui.painter();
                                            p.rect_filled(bar_rect, 1.0, raised());
                                            p.rect_filled(
                                                egui::Rect::from_min_size(
                                                    bar_rect.min,
                                                    egui::vec2(bar_rect.width() * frac, 2.0),
                                                ),
                                                1.0,
                                                color.gamma_multiply(0.55),
                                            );
                                        }
                                    });
                                });
                            if ui
                                .interact(
                                    row.response.rect,
                                    ui.make_persistent_id(("proc-row", &process.name)),
                                    egui::Sense::click(),
                                )
                                .on_hover_text(format!(
                                    "{}\n{} connections · {} in / {} out",
                                    process.name,
                                    process.total,
                                    format_bytes(process.bytes_in),
                                    format_bytes(process.bytes_out)
                                ))
                                .clicked()
                            {
                                self.selected_process = if selected {
                                    None
                                } else {
                                    Some(process.name.clone())
                                };
                            }
                            ui.add_space(2.0);
                        }
                    });
            });
    }

    fn connection_detail(&mut self, ui: &mut egui::Ui, conn: &Connection, verdict: &Verdict) {
        ui.horizontal(|ui| {
            ui.label(egui::RichText::new("Connection").size(16.0).strong());
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .small_button("\u{00d7}")
                    .on_hover_text("Close (Esc)")
                    .clicked()
                {
                    self.selected_connection = None;
                }
            });
        });
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            pill(
                ui,
                action_label(verdict.action),
                action_color(verdict.action),
            );
            ui.label(
                egui::RichText::new(match &verdict.rule_id {
                    Some(id) => format!("by rule {}", truncate(id, 26)),
                    None => "by the default action".to_string(),
                })
                .small()
                .color(muted()),
            );
        });
        ui.add_space(6.0);

        egui::Frame::new()
            .fill(raised())
            .corner_radius(8.0)
            .inner_margin(egui::Margin::symmetric(10, 8))
            .show(ui, |ui| {
                detail_row(ui, "Process", &conn.process_name);
                detail_row(ui, "PID", &conn.pid.to_string());
                if let Some(path) = &conn.process_path {
                    detail_row(ui, "Path", path);
                }
                if let Some(signing) = &conn.signing {
                    if let Some(identifier) = &signing.identifier {
                        detail_row(ui, "Signed as", identifier);
                    }
                    if let Some(team) = &signing.team_id {
                        detail_row(ui, "Team", team);
                    }
                }
                ui.separator();
                detail_row(
                    ui,
                    "Remote",
                    &format!("{}:{}", conn.remote_ip, conn.remote_port),
                );
                if let Some(local) = conn.local_port {
                    detail_row(ui, "Local port", &local.to_string());
                }
                detail_row(
                    ui,
                    "Direction",
                    &format!(
                        "{} {}",
                        direction_glyph(conn.direction),
                        direction_label(conn.direction)
                    ),
                );
                detail_row(ui, "Protocol", protocol_label(conn.protocol));
                if let Some(geo) = &self.geo {
                    if let Some(found) = geo.lookup(&conn.remote_ip) {
                        detail_row(ui, "Country", &format!("{} ({})", found.name, found.code));
                    } else if geo.country_code(&conn.remote_ip).is_some() {
                        detail_row(ui, "Country", "known, no map point");
                    } else {
                        detail_row(ui, "Country", "local / private");
                    }
                }
                if let Some(asn) = &self.asn {
                    if let Some(network) = asn.lookup(&conn.remote_ip) {
                        detail_row(
                            ui,
                            "Network",
                            &format!("AS{} \u{00b7} {}", network.asn, network.organization),
                        );
                    }
                }
                let (bytes_in, bytes_out) = self.bytes_for(&std::iter::once(conn.pid).collect());
                detail_row(
                    ui,
                    "App traffic",
                    &format!(
                        "{} in / {} out",
                        format_bytes(bytes_in),
                        format_bytes(bytes_out)
                    ),
                );
            });

        ui.add_space(10.0);
        ui.label(egui::RichText::new("Decide for this destination").strong());
        ui.label(
            egui::RichText::new(format!(
                "{} \u{2192} {}:{} over {}",
                truncate(&conn.process_name, 20),
                conn.remote_ip,
                conn.remote_port,
                protocol_label(conn.protocol)
            ))
            .small()
            .color(muted()),
        );
        ui.horizontal(|ui| {
            let deny = egui::Button::new(
                egui::RichText::new("Deny")
                    .strong()
                    .color(egui::Color32::WHITE),
            )
            .fill(deny_color())
            .min_size(egui::vec2(76.0, 26.0));
            if ui
                .add_enabled(verdict.action != Action::Deny, deny)
                .on_hover_text("Block this process from reaching this destination")
                .clicked()
            {
                self.decide_quick(conn, Action::Deny);
            }
            let allow = egui::Button::new(
                egui::RichText::new("Allow")
                    .strong()
                    .color(egui::Color32::WHITE),
            )
            .fill(allow_color())
            .min_size(egui::vec2(76.0, 26.0));
            if ui
                .add_enabled(verdict.action != Action::Allow, allow)
                .on_hover_text("Allow this process to reach this destination")
                .clicked()
            {
                self.decide_quick(conn, Action::Allow);
            }
            if ui
                .button("Custom\u{2026}")
                .on_hover_text("Open the rule editor pre-filled from this connection")
                .clicked()
            {
                self.edit_index = None;
                let id = self.unused_rule_id("rule");
                self.draft = Some(Draft::from_connection(conn, id));
            }
        });
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            if ui
                .small_button(format!("Block all for {}", truncate(&conn.process_name, 16)))
                .on_hover_text("Create a process-wide Deny rule for all destinations and ports")
                .clicked()
            {
                self.decide_process(&conn.process_name, Action::Deny);
            }
            if ui
                .small_button("Allow all")
                .on_hover_text("Create a process-wide Allow rule for all destinations and ports")
                .clicked()
            {
                self.decide_process(&conn.process_name, Action::Allow);
            }
        });
        ui.label(
            egui::RichText::new(self.effect_note())
                .small()
                .color(muted()),
        );
        ui.horizontal(|ui| {
            if ui.small_button("Copy address").clicked() {
                ui.ctx()
                    .copy_text(format!("{}:{}", conn.remote_ip, conn.remote_port));
                self.status = "address copied".to_string();
            }
            if let Some(path) = &conn.process_path {
                if ui.small_button("Copy path").clicked() {
                    ui.ctx().copy_text(path.clone());
                    self.status = "path copied".to_string();
                }
            }
        });
    }

    fn summary_panel(
        &mut self,
        ui: &mut egui::Ui,
        stats: &Stats,
        decisions: &[(Connection, Verdict)],
    ) {
        if !self.show_summary {
            egui::Panel::right("summary-collapsed")
                .resizable(false)
                .exact_size(32.0)
                .frame(
                    egui::Frame::new()
                        .fill(panel())
                        .stroke(egui::Stroke::new(1.0, border_stroke()))
                        .inner_margin(egui::Margin::symmetric(4, 10)),
                )
                .show(ui, |ui| {
                    ui.vertical_centered(|ui| {
                        let btn = egui::Button::new(egui::RichText::new("\u{00ab}").strong())
                            .frame(false)
                            .min_size(egui::vec2(22.0, 24.0));
                        if ui
                            .add(btn)
                            .on_hover_text("Expand summary panel")
                            .clicked()
                        {
                            self.show_summary = true;
                        }
                    });
                });
            return;
        }

        let selected = self.selected_connection.as_ref().and_then(|key| {
            decisions
                .iter()
                .find(|(conn, _)| key.matches(conn))
                .cloned()
        });
        let (protection, detail) = self.protection();
        let mut collapse_clicked = false;
        let panel_resp = egui::Panel::right("summary")
            .resizable(true)
            .default_size(296.0)
            .size_range(160.0..=440.0)
            .frame(
                egui::Frame::new()
                    .fill(panel())
                    .stroke(egui::Stroke::new(1.0, border_stroke()))
                    .inner_margin(egui::Margin::symmetric(12, 10)),
            )
            .show(ui, |ui| {
                // Prevent inner content from ever expanding the panel beyond its
                // dragged width (which would make the resize handle snap back).
                let panel_inner_w = ui.available_width();
                ui.set_max_width(panel_inner_w);

                ui.horizontal(|ui| {
                    let heading = if selected.is_some() {
                        "Inspector"
                    } else {
                        "Summary"
                    };
                    ui.label(egui::RichText::new(heading).size(14.0).strong());
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let btn = egui::Button::new(egui::RichText::new("\u{00bb}").strong())
                            .frame(false)
                            .min_size(egui::vec2(22.0, 20.0));
                        if ui
                            .add(btn)
                            .on_hover_text("Collapse panel")
                            .clicked()
                        {
                            collapse_clicked = true;
                        }
                    });
                });
                ui.add_space(6.0);

                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.set_max_width(ui.available_width());
                        if let Some((conn, verdict)) = selected {
                            self.connection_detail(ui, &conn, &verdict);
                            return;
                        }

                        // Protection card: what is actually being enforced, with one-click toggle.
                        let firewall_on = self.is_firewall_active();
                        let busy = self.daemon_busy;
                        let mut card_action: Option<bool> = None;
                        egui::Frame::new()
                            .fill(protection.color().gamma_multiply(0.10))
                            .stroke(egui::Stroke::new(
                                1.0,
                                protection.color().gamma_multiply(0.45),
                            ))
                            .corner_radius(10.0)
                            .inner_margin(egui::Margin::symmetric(10, 9))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.colored_label(protection.color(), "\u{25cf}");
                                    ui.label(
                                        egui::RichText::new(protection.label())
                                            .strong()
                                            .color(protection.color()),
                                    );
                                });
                                ui.add_space(2.0);
                                ui.label(egui::RichText::new(&detail).small().color(muted()));
                                ui.add_space(8.0);
                                let btn_w = (ui.available_width() - 2.0).max(100.0);
                                if firewall_on {
                                    let btn = egui::Button::new("Switch to Monitor Only")
                                        .min_size(egui::vec2(btn_w, 26.0));
                                    if ui.add_enabled(!busy, btn).clicked() {
                                        card_action = Some(false);
                                    }
                                } else {
                                    let label = if busy {
                                        "Enabling Firewall\u{2026}"
                                    } else if matches!(
                                        protection,
                                        Protection::NotEnforcing
                                            | Protection::Stale
                                            | Protection::OtherFile
                                    ) {
                                        "Repair & Enable Firewall"
                                    } else {
                                        "Enable Firewall"
                                    };
                                    let btn = egui::Button::new(
                                        egui::RichText::new(label)
                                            .strong()
                                            .color(egui::Color32::WHITE),
                                    )
                                    .fill(allow_color())
                                    .min_size(egui::vec2(btn_w, 28.0));
                                    if ui.add_enabled(!busy, btn).clicked() {
                                        card_action = Some(true);
                                    }
                                }
                            });
                        if let Some(enable) = card_action {
                            if enable {
                                self.enable_firewall_mode();
                            } else {
                                self.switch_to_monitor_mode();
                            }
                        }
                        ui.add_space(10.0);

                        let tile_width = ((ui.available_width() - 20.0) / 3.0).max(48.0);
                        ui.horizontal(|ui| {
                            if stat_tile(
                                ui,
                                tile_width,
                                stats.denied,
                                "denied",
                                deny_color(),
                                self.verdict_filter == VerdictFilter::Denied,
                            )
                            .on_hover_text("Filter connections to Denied")
                            .clicked()
                            {
                                self.tab = Tab::Connections;
                                self.verdict_filter = if self.verdict_filter == VerdictFilter::Denied {
                                    VerdictFilter::All
                                } else {
                                    VerdictFilter::Denied
                                };
                            }
                            if stat_tile(
                                ui,
                                tile_width,
                                stats.ask,
                                "unconfirmed",
                                orange(),
                                self.verdict_filter == VerdictFilter::Unconfirmed,
                            )
                            .on_hover_text("Filter connections to Unconfirmed")
                            .clicked()
                            {
                                self.tab = Tab::Connections;
                                self.verdict_filter =
                                    if self.verdict_filter == VerdictFilter::Unconfirmed {
                                        VerdictFilter::All
                                    } else {
                                        VerdictFilter::Unconfirmed
                                    };
                            }
                            if stat_tile(
                                ui,
                                tile_width,
                                stats.allowed,
                                "allowed",
                                allow_color(),
                                self.verdict_filter == VerdictFilter::Allowed,
                            )
                            .on_hover_text("Filter connections to Allowed")
                            .clicked()
                            {
                                self.tab = Tab::Connections;
                                self.verdict_filter =
                                    if self.verdict_filter == VerdictFilter::Allowed {
                                        VerdictFilter::All
                                    } else {
                                        VerdictFilter::Allowed
                                    };
                            }
                        });
                        ui.add_space(8.0);
                        // Recessed traffic summary card
                        egui::Frame::new()
                            .fill(raised())
                            .stroke(egui::Stroke::new(1.0, border_stroke()))
                            .corner_radius(9.0)
                            .inner_margin(egui::Margin::symmetric(10, 8))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.label(
                                        egui::RichText::new(format!(
                                            "\u{2193} {}",
                                            format_bytes(stats.bytes_in)
                                        ))
                                        .small()
                                        .strong()
                                        .monospace()
                                        .color(accent()),
                                    );
                                    ui.label(egui::RichText::new("in").small().color(muted()));
                                    ui.add_space(10.0);
                                    ui.label(
                                        egui::RichText::new(format!(
                                            "\u{2191} {}",
                                            format_bytes(stats.bytes_out)
                                        ))
                                        .small()
                                        .strong()
                                        .monospace()
                                        .color(allow_color()),
                                    );
                                    ui.label(egui::RichText::new("out").small().color(muted()));
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            ui.label(
                                                egui::RichText::new(format!(
                                                    "{} conns",
                                                    stats.total
                                                ))
                                                .small()
                                                .color(muted()),
                                            );
                                        },
                                    );
                                });
                            });

                        section_title(ui, "TOP PROCESSES");
                        let max_proc = stats
                            .processes
                            .iter()
                            .map(|p| p.bytes_in.max(1))
                            .max()
                            .unwrap_or(1) as f32;
                        for process in stats.processes.iter().take(6) {
                            let color = if process.denied > 0 {
                                deny_color()
                            } else if process.ask > 0 {
                                orange()
                            } else {
                                accent()
                            };
                            let resp = bar_row(
                                ui,
                                &truncate(&process.name, 22),
                                &format_bytes(process.bytes_in),
                                process.bytes_in as f32 / max_proc,
                                color,
                                false,
                            );
                            if ui
                                .interact(
                                    resp.rect,
                                    ui.make_persistent_id(("top-proc", &process.name)),
                                    egui::Sense::click(),
                                )
                                .on_hover_text(format!("Filter by {}", process.name))
                                .clicked()
                            {
                                self.selected_process = Some(process.name.clone());
                            }
                        }

                        section_title(ui, "TOP DESTINATIONS");
                        let max_dest = stats
                            .destinations
                            .iter()
                            .map(|(_, c)| *c)
                            .max()
                            .unwrap_or(1) as f32;
                        for (destination, count) in stats.destinations.iter().take(6) {
                            bar_row(
                                ui,
                                &truncate(destination, 24),
                                &count.to_string(),
                                *count as f32 / max_dest,
                                accent(),
                                true,
                            );
                        }

                        if let Some(geo) = &self.geo {
                            let mut countries: std::collections::BTreeMap<
                                String,
                                (usize, &'static str),
                            > = std::collections::BTreeMap::new();
                            for (conn, _) in decisions {
                                if !self.matches_filter(conn) {
                                    continue;
                                }
                                if let Some(code) = geo.country_code(&conn.remote_ip) {
                                    if code == "ZZ" {
                                        continue;
                                    }
                                    let name = rw_geo::centroid(&code)
                                        .map(|(name, _, _)| name)
                                        .unwrap_or("unmapped");
                                    let entry = countries.entry(code).or_insert((0, name));
                                    entry.0 += 1;
                                }
                            }
                            let mut list: Vec<(String, usize, &'static str)> = countries
                                .into_iter()
                                .map(|(code, (count, name))| (code, count, name))
                                .collect();
                            list.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
                            if !list.is_empty() {
                                section_title(ui, "TOP COUNTRIES");
                                let max_country =
                                    list.iter().map(|(_, c, _)| *c).max().unwrap_or(1) as f32;
                                for (code, count, name) in list.iter().take(6) {
                                    bar_row(
                                        ui,
                                        &truncate(name, 20),
                                        &format!("{code} \u{00b7} {count}"),
                                        *count as f32 / max_country,
                                        orange(),
                                        false,
                                    );
                                }
                            }
                        }

                        ui.add_space(10.0);
                        ui.separator();
                        ui.label(
                            egui::RichText::new(format!(
                                "{} rules \u{00b7} {} requirement-based",
                                self.rules.rules.len(),
                                stats.requirement_rules
                            ))
                            .small()
                            .color(muted()),
                        );
                    });
            });

        // Collapse when clicked, or when dragged narrow and released.
        let dragged_shut =
            panel_resp.response.rect.width() < 185.0 && !ui.input(|i| i.pointer.any_down());
        if collapse_clicked || dragged_shut {
            self.show_summary = false;
        }
    }

    // ------------------------------------------------------------------ tables

    fn connections_table(&mut self, ui: &mut egui::Ui, decisions: &[(Connection, Verdict)]) {
        let filter = self.verdict_filter;
        let mut rows: Vec<&(Connection, Verdict)> = decisions
            .iter()
            .filter(|(conn, verdict)| self.matches_filter(conn) && filter.matches(conn, verdict))
            .collect();

        let traffic: std::collections::HashMap<u32, u64> = self
            .traffic
            .lock()
            .map(|map| {
                map.iter()
                    .map(|(pid, row)| (*pid, row.bytes_in + row.bytes_out))
                    .collect()
            })
            .unwrap_or_default();
        let (key, ascending) = self.sort;
        rows.sort_by(|(a, va), (b, vb)| {
            let order = match key {
                SortKey::Process => a
                    .process_name
                    .to_ascii_lowercase()
                    .cmp(&b.process_name.to_ascii_lowercase()),
                SortKey::Remote => a
                    .remote_ip
                    .cmp(&b.remote_ip)
                    .then(a.remote_port.cmp(&b.remote_port)),
                SortKey::Verdict => va
                    .action
                    .restrictiveness()
                    .cmp(&vb.action.restrictiveness())
                    .reverse(),
                SortKey::Traffic => traffic
                    .get(&a.pid)
                    .unwrap_or(&0)
                    .cmp(traffic.get(&b.pid).unwrap_or(&0))
                    .reverse(),
            };
            let order = if ascending { order.reverse() } else { order };
            order.then_with(|| a.process_name.cmp(&b.process_name))
        });

        ui.horizontal(|ui| {
            ui.label(
                egui::RichText::new(match &self.selected_process {
                    Some(name) => format!("{name} \u{00b7} {} connections", rows.len()),
                    None => format!("{} connections", rows.len()),
                })
                .strong(),
            );
            let has_filters = self.selected_process.is_some()
                || !self.search.trim().is_empty()
                || self.verdict_filter != VerdictFilter::All;
            if has_filters && ui.small_button("Clear filters").clicked() {
                self.selected_process = None;
                self.search.clear();
                self.verdict_filter = VerdictFilter::All;
            }
            ui.add_space(10.0);
            for (candidate, label) in VerdictFilter::ALL {
                let count = decisions
                    .iter()
                    .filter(|(conn, verdict)| {
                        self.matches_filter(conn) && candidate.matches(conn, verdict)
                    })
                    .count();
                let tint = match candidate {
                    VerdictFilter::Denied => deny_color(),
                    VerdictFilter::Unconfirmed => orange(),
                    VerdictFilter::Allowed => allow_color(),
                    _ => accent(),
                };
                if filter_chip(ui, label, count, self.verdict_filter == candidate, tint).clicked() {
                    self.verdict_filter = candidate;
                }
            }
        });
        ui.add_space(8.0);
        ui.separator();
        ui.add_space(4.0);

        if rows.is_empty() {
            ui.add_space(40.0);
            ui.vertical_centered(|ui| {
                let message = if decisions.is_empty() {
                    "No connections yet. The first snapshot arrives within a few seconds."
                } else {
                    "Nothing matches the current search or filter."
                };
                ui.label(egui::RichText::new(message).color(muted()));
            });
            return;
        }

        let mut pending_decision: Option<(Connection, Action)> = None;
        let mut sort_clicked: Option<SortKey> = None;
        let mut select: Option<ConnKey> = None;
        let selected_key = self.selected_connection.clone();
        let geo = self.geo.as_ref();

        egui::ScrollArea::both()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                egui::Grid::new("conn-grid")
                    .striped(true)
                    .num_columns(7)
                    .spacing(egui::vec2(16.0, 9.0))
                    .show(ui, |ui| {
                        for (label, sort) in [
                            ("Process", Some(SortKey::Process)),
                            ("", None),
                            ("Remote", Some(SortKey::Remote)),
                            ("Where", None),
                            ("Proto", None),
                            ("Verdict", Some(SortKey::Verdict)),
                            ("Traffic", Some(SortKey::Traffic)),
                        ] {
                            match sort {
                                Some(sort) => {
                                    let arrow = if key == sort {
                                        if ascending {
                                            " \u{2191}"
                                        } else {
                                            " \u{2193}"
                                        }
                                    } else {
                                        ""
                                    };
                                    let text = egui::RichText::new(format!("{label}{arrow}"))
                                        .small()
                                        .strong()
                                        .color(muted());
                                    if ui.add(egui::Button::new(text).frame(false)).clicked() {
                                        sort_clicked = Some(sort);
                                    }
                                }
                                None => {
                                    ui.label(egui::RichText::new(label).small().color(muted()));
                                }
                            }
                        }
                        ui.end_row();

                        for (conn, verdict) in &rows {
                            let is_selected = selected_key
                                .as_ref()
                                .is_some_and(|selected| selected.matches(conn));
                            ui.horizontal(|ui| {
                                ui.colored_label(action_color(verdict.action), "\u{25cf}");
                                let hover = conn
                                    .process_path
                                    .clone()
                                    .unwrap_or_else(|| conn.process_name.clone());
                                let response = ui
                                    .selectable_label(is_selected, truncate(&conn.process_name, 28))
                                    .on_hover_text(format!("{hover}\nPID {}", conn.pid));
                                if response.clicked() {
                                    select = Some(ConnKey::of(conn));
                                }
                            });
                            let (dir_text, dir_color) = match conn.direction {
                                Direction::Incoming => ("IN", orange()),
                                Direction::Outgoing => ("OUT", accent()),
                                Direction::Both => ("BOTH", muted()),
                            };
                            micro_badge(ui, dir_text, dir_color)
                                .on_hover_text(direction_label(conn.direction));
                            let remote = format!("{}:{}", conn.remote_ip, conn.remote_port);
                            let remote_response = ui
                                .add(
                                    egui::Label::new(
                                        egui::RichText::new(&remote).monospace().small(),
                                    )
                                    .sense(egui::Sense::click()),
                                )
                                .on_hover_text("Right-click to copy");
                            let _ = remote_response.context_menu(|ui| {
                                if ui.button("Copy address").clicked() {
                                    ui.ctx().copy_text(remote.clone());
                                    ui.close();
                                }
                                if ui.button("Copy IP only").clicked() {
                                    ui.ctx().copy_text(conn.remote_ip.clone());
                                    ui.close();
                                }
                                if let Some(path) = &conn.process_path {
                                    if ui.button("Copy process path").clicked() {
                                        ui.ctx().copy_text(path.clone());
                                        ui.close();
                                    }
                                }
                            });
                            let country = geo
                                .and_then(|geo| geo.country_code(&conn.remote_ip))
                                .filter(|code| code != "ZZ")
                                .unwrap_or_else(|| "\u{2014}".to_string());
                            if country == "\u{2014}" {
                                ui.label(egui::RichText::new(country).small().color(muted()));
                            } else {
                                micro_badge(ui, &country, muted());
                            }
                            micro_badge(ui, protocol_label(conn.protocol), muted());
                            pill(
                                ui,
                                action_label(verdict.action),
                                action_color(verdict.action),
                            )
                            .on_hover_text(match &verdict.rule_id {
                                Some(id) => format!("rule '{id}'"),
                                None => "default action".to_string(),
                            });
                            ui.horizontal(|ui| {
                                let bytes = traffic.get(&conn.pid).copied().unwrap_or(0);
                                ui.label(
                                    egui::RichText::new(format_bytes(bytes))
                                        .small()
                                        .monospace()
                                        .color(muted()),
                                )
                                .on_hover_text("Process-wide traffic, not just this connection");
                                if tinted_button(
                                    ui,
                                    "Deny",
                                    deny_color(),
                                    verdict.action != Action::Deny,
                                )
                                .clicked()
                                {
                                    pending_decision = Some((conn.clone(), Action::Deny));
                                }
                                if tinted_button(
                                    ui,
                                    "Allow",
                                    allow_color(),
                                    verdict.action != Action::Allow,
                                )
                                .clicked()
                                {
                                    pending_decision = Some((conn.clone(), Action::Allow));
                                }
                            });
                            ui.end_row();
                        }
                    });
            });

        if let Some(sort) = sort_clicked {
            self.sort = if self.sort.0 == sort {
                (sort, !self.sort.1)
            } else {
                (sort, false)
            };
        }
        if let Some(key) = select {
            let same = self
                .selected_connection
                .as_ref()
                .is_some_and(|current| *current == key);
            self.selected_connection = if same { None } else { Some(key) };
            if self.selected_connection.is_some() {
                self.show_summary = true;
            }
        }
        if let Some((conn, action)) = pending_decision {
            self.decide_quick(&conn, action);
        }
    }

    fn rules_table(&mut self, ui: &mut egui::Ui) {
        let issues = self.rules.lint();
        let mut by_rule: std::collections::HashMap<String, Vec<String>> =
            std::collections::HashMap::new();
        let mut general: Vec<String> = Vec::new();
        for issue in &issues {
            match &issue.rule_id {
                Some(id) => by_rule
                    .entry(id.clone())
                    .or_default()
                    .push(issue.to_string()),
                None => general.push(issue.to_string()),
            }
        }
        let needle = self.search.trim().to_ascii_lowercase();
        let search_hit = |rule: &Rule| {
            needle.is_empty()
                || rule.id.to_ascii_lowercase().contains(&needle)
                || rule
                    .comment
                    .as_deref()
                    .is_some_and(|c| c.to_ascii_lowercase().contains(&needle))
                || summarize(rule).to_ascii_lowercase().contains(&needle)
        };

        ui.horizontal(|ui| {
            ui.label(egui::RichText::new(format!("{} rules", self.rules.rules.len())).strong());
            ui.label(
                egui::RichText::new(
                    "highest priority wins \u{00b7} then the more specific rule \u{00b7} \
                     then the more restrictive action",
                )
                .small()
                .color(muted()),
            );
        });
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            for (candidate, label) in RuleFilter::ALL {
                let count = self
                    .rules
                    .rules
                    .iter()
                    .filter(|rule| candidate.matches(rule, by_rule.contains_key(&rule.id)))
                    .count();
                let tint = match candidate {
                    RuleFilter::Deny => deny_color(),
                    RuleFilter::Allow => allow_color(),
                    RuleFilter::Ask | RuleFilter::Issues => orange(),
                    _ => accent(),
                };
                if filter_chip(ui, label, count, self.rule_filter == candidate, tint).clicked() {
                    self.rule_filter = candidate;
                }
            }
        });
        for message in &general {
            ui.colored_label(orange(), egui::RichText::new(message).small());
        }
        ui.add_space(6.0);
        ui.separator();
        ui.add_space(4.0);

        let filter = self.rule_filter;
        let before = self.rules.rules.clone();
        let mut rules = std::mem::take(&mut self.rules.rules);
        let mut edit: Option<usize> = None;
        let mut remove: Option<usize> = None;
        let mut shown = 0usize;

        egui::ScrollArea::both()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                egui::Grid::new("rules-grid")
                    .striped(true)
                    .num_columns(7)
                    .spacing(egui::vec2(14.0, 9.0))
                    .show(ui, |ui| {
                        for header in ["On", "Id", "Action", "Priority", "Dir", "Match", ""] {
                            ui.label(egui::RichText::new(header).small().strong().color(muted()));
                        }
                        ui.end_row();

                        for (index, rule) in rules.iter_mut().enumerate() {
                            let rule_issues = by_rule.get(&rule.id);
                            if !filter.matches(rule, rule_issues.is_some()) || !search_hit(rule) {
                                continue;
                            }
                            shown += 1;
                            toggle_switch(ui, &mut rule.enabled)
                                .on_hover_text("Enable or disable this rule");
                            let id_label = ui.label(
                                egui::RichText::new(truncate(&rule.id, 28))
                                    .monospace()
                                    .small(),
                            );
                            if let Some(comment) = &rule.comment {
                                id_label.on_hover_text(format!("{}\n{comment}", rule.id));
                            }
                            egui::ComboBox::from_id_salt(("action", index))
                                .selected_text(
                                    egui::RichText::new(action_label(rule.action))
                                        .color(action_color(rule.action)),
                                )
                                .show_ui(ui, |ui| {
                                    for action in ACTIONS {
                                        ui.selectable_value(
                                            &mut rule.action,
                                            action,
                                            egui::RichText::new(action_label(action))
                                                .color(action_color(action)),
                                        );
                                    }
                                });
                            egui::ComboBox::from_id_salt(("priority", index))
                                .selected_text(priority_label(rule.priority))
                                .show_ui(ui, |ui| {
                                    for priority in PRIORITIES {
                                        ui.selectable_value(
                                            &mut rule.priority,
                                            priority,
                                            priority_label(priority),
                                        );
                                    }
                                });
                            ui.label(direction_glyph(rule.direction))
                                .on_hover_text(direction_label(rule.direction));
                            let summary = summarize(rule);
                            ui.label(truncate(&summary, 60))
                                .on_hover_text(summary.as_str());
                            ui.horizontal(|ui| {
                                if let Some(list) = rule_issues {
                                    ui.colored_label(orange(), "\u{25cf}")
                                        .on_hover_text(list.join("\n"));
                                }
                                if ui.small_button("Edit").clicked() {
                                    edit = Some(index);
                                }
                                if ui
                                    .small_button(egui::RichText::new("Delete").color(deny_color()))
                                    .clicked()
                                {
                                    remove = Some(index);
                                }
                            });
                            ui.end_row();
                        }
                    });
                if shown == 0 {
                    ui.add_space(24.0);
                    ui.label(
                        egui::RichText::new(if before.is_empty() {
                            "No rules yet. Use + New rule, or Deny / Allow on a connection."
                        } else {
                            "No rules match this filter or search."
                        })
                        .color(muted()),
                    );
                }
            });

        if rules != before {
            self.dirty = true;
        }
        self.rules.rules = rules;

        if let Some(index) = edit {
            if let Some(rule) = self.rules.rules.get(index) {
                self.draft = Some(Draft::from_rule(rule));
                self.edit_index = Some(index);
            }
        }
        if let Some(index) = remove {
            if index < self.rules.rules.len() {
                let removed = self.rules.rules.remove(index);
                self.status = format!("deleted '{}' — Save to keep the change", removed.id);
                self.last_deleted = Some((index, removed));
                self.dirty = true;
                self.refresh_requirements();
            }
        }
    }

    // ----------------------------------------------------------------- windows

    fn draft_window(&mut self, ctx: &egui::Context) {
        let Some(mut draft) = self.draft.take() else {
            return;
        };
        let mut open = true;
        let mut commit = false;
        let mut cancel = false;
        let editing = self.edit_index;
        let title = if editing.is_some() {
            "Edit rule"
        } else {
            "New rule"
        };

        egui::Window::new(title)
            .open(&mut open)
            .collapsible(false)
            .resizable(true)
            .default_width(620.0)
            .show(ctx, |ui| {
                let id_taken = self
                    .rules
                    .rules
                    .iter()
                    .enumerate()
                    .any(|(index, rule)| rule.id == draft.id.trim() && Some(index) != editing);

                section_title(ui, "Rule");
                egui::Grid::new("draft-basics")
                    .num_columns(2)
                    .spacing(egui::vec2(12.0, 6.0))
                    .show(ui, |ui| {
                        ui.label("Id");
                        ui.vertical(|ui| {
                            ui.text_edit_singleline(&mut draft.id);
                            if id_taken {
                                ui.colored_label(
                                    deny_color(),
                                    egui::RichText::new("another rule already uses this id").small(),
                                );
                            }
                        });
                        ui.end_row();
                        ui.label("Comment");
                        ui.text_edit_singleline(&mut draft.comment);
                        ui.end_row();
                        ui.label("Action");
                        ui.horizontal(|ui| {
                            for action in ACTIONS {
                                let selected = draft.action == action;
                                let text = egui::RichText::new(action_label(action)).color(
                                    if selected {
                                        egui::Color32::WHITE
                                    } else {
                                        action_color(action)
                                    },
                                );
                                if ui.selectable_label(selected, text).clicked() {
                                    draft.action = action;
                                }
                            }
                        });
                        ui.end_row();
                        ui.label("Direction");
                        ui.horizontal(|ui| {
                            for direction in DIRECTIONS {
                                ui.selectable_value(
                                    &mut draft.direction,
                                    direction,
                                    format!(
                                        "{} {}",
                                        direction_glyph(direction),
                                        direction_label(direction)
                                    ),
                                );
                            }
                        });
                        ui.end_row();
                        ui.label("Priority");
                        egui::ComboBox::from_id_salt("draft-priority")
                            .selected_text(priority_label(draft.priority))
                            .show_ui(ui, |ui| {
                                for priority in PRIORITIES {
                                    ui.selectable_value(
                                        &mut draft.priority,
                                        priority,
                                        priority_label(priority),
                                    );
                                }
                            });
                        ui.end_row();
                        ui.label("Enabled");
                        ui.checkbox(&mut draft.enabled, "");
                        ui.end_row();
                    });
                if draft.action.is_presentation_only() {
                    hint(
                        ui,
                        "This build has no notification, sound or hiding pipeline; the rule \
                         behaves like allow.",
                    );
                }
                if draft.direction == Direction::Incoming {
                    hint(
                        ui,
                        "Incoming is detected for TCP connections accepted on a listening \
                         port; the block is keyed on that local port.",
                    );
                }

                section_title(ui, "Process  (all filled fields must match)");
                egui::Grid::new("draft-process")
                    .num_columns(2)
                    .spacing(egui::vec2(12.0, 6.0))
                    .show(ui, |ui| {
                        ui.label("Name");
                        ui.add(
                            egui::TextEdit::singleline(&mut draft.process_name)
                                .hint_text("Safari, Google Chrome Helper*")
                                .desired_width(380.0),
                        );
                        ui.end_row();
                        ui.label("Path");
                        ui.add(
                            egui::TextEdit::singleline(&mut draft.process_path)
                                .hint_text("/Applications/*/Contents/MacOS/*")
                                .desired_width(380.0),
                        );
                        ui.end_row();
                        ui.label("Bundle id");
                        ui.add(
                            egui::TextEdit::singleline(&mut draft.bundle_id)
                                .hint_text("com.example.app")
                                .desired_width(380.0),
                        );
                        ui.end_row();
                        ui.label("Signing id");
                        ui.add(
                            egui::TextEdit::singleline(&mut draft.signing_id)
                                .hint_text("code-signing identifier")
                                .desired_width(380.0),
                        );
                        ui.end_row();
                        ui.label("Team id");
                        ui.add(
                            egui::TextEdit::singleline(&mut draft.team_id)
                                .hint_text("EQHXZ8M8AV")
                                .desired_width(380.0),
                        );
                        ui.end_row();
                        ui.label("Requirement");
                        ui.add(
                            egui::TextEdit::singleline(&mut draft.requirement)
                                .desired_width(380.0)
                                .hint_text("anchor apple generic and \u{2026}"),
                        );
                        ui.end_row();
                    });

                section_title(ui, "Remote");
                let ip_error = {
                    let ip = draft.ip.trim();
                    !ip.is_empty() && !rw_core::is_valid_ip_spec(ip)
                };
                let port_error = Draft::parse_port(&draft.port).err();
                egui::Grid::new("draft-remote")
                    .num_columns(2)
                    .spacing(egui::vec2(12.0, 6.0))
                    .show(ui, |ui| {
                        ui.label("Address");
                        ui.vertical(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut draft.ip)
                                    .hint_text("1.2.3.4, 10.0.0.0/8 or 10.0.*.*")
                                    .desired_width(380.0),
                            );
                            if ip_error {
                                ui.colored_label(
                                    deny_color(),
                                    egui::RichText::new(
                                        "not an address, CIDR block or IPv4 wildcard",
                                    )
                                    .small(),
                                );
                            }
                        });
                        ui.end_row();
                        ui.label("Port");
                        ui.vertical(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut draft.port)
                                    .hint_text("443 or 1-1024")
                                    .desired_width(160.0),
                            );
                            if let Some(error) = &port_error {
                                ui.colored_label(deny_color(), egui::RichText::new(error).small());
                            }
                        });
                        ui.end_row();
                        ui.label("Protocol");
                        ui.horizontal(|ui| {
                            for protocol in PROTOCOLS {
                                ui.selectable_value(
                                    &mut draft.protocol,
                                    protocol,
                                    protocol_label(protocol),
                                );
                            }
                        });
                        ui.end_row();
                        ui.label("Host");
                        ui.add(
                            egui::TextEdit::singleline(&mut draft.host)
                                .hint_text("*.example.com")
                                .desired_width(380.0),
                        );
                        ui.end_row();
                    });
                if !draft.host.trim().is_empty() {
                    hint(
                        ui,
                        "The socket table carries addresses, not hostnames, so host rules \
                         only match connections whose hostname is known. Prefer an address, \
                         or use `rustwall dns` with a blocklist.",
                    );
                }

                if editing.is_none() {
                    if let Ok(rule) = draft.to_rule() {
                        let displaced = self.rules.would_displace(&rule);
                        if !displaced.is_empty() {
                            let ids: Vec<&str> =
                                displaced.iter().map(|rule| rule.id.as_str()).collect();
                            hint(
                                ui,
                                &format!(
                                    "Saving replaces lower-priority rule(s) with the same scope: {}",
                                    ids.join(", ")
                                ),
                            );
                        }
                    }
                }

                if let Some(error) = &draft.error {
                    ui.add_space(6.0);
                    ui.colored_label(deny_color(), error.as_str());
                }

                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    let save = egui::Button::new(
                        egui::RichText::new("Save rule")
                            .strong()
                            .color(egui::Color32::WHITE),
                    )
                    .fill(accent());
                    let blocked = id_taken || ip_error || port_error.is_some();
                    if ui.add_enabled(!blocked, save).clicked() {
                        commit = true;
                    }
                    if ui.button("Cancel").clicked() {
                        cancel = true;
                    }
                });
            });

        if commit {
            match draft.to_rule() {
                Ok(rule) => {
                    match self.edit_index {
                        Some(index) if index < self.rules.rules.len() => {
                            self.rules.rules[index] = rule;
                            self.status = "rule updated".to_string();
                        }
                        _ => {
                            let displaced = self.rules.insert_with_displacement(rule);
                            self.status = if displaced.is_empty() {
                                "rule added".to_string()
                            } else {
                                format!("rule added, replaced {}", displaced.len())
                            };
                        }
                    }
                    self.refresh_requirements();
                    self.save();
                    return;
                }
                Err(error) => draft.error = Some(error),
            }
        }

        if open && !cancel {
            self.draft = Some(draft);
        }
    }

    fn plan_window(&mut self, ctx: &egui::Context) {
        let Some(preview) = self.plan_preview.clone() else {
            return;
        };
        let mut open = true;
        let mut text = preview;
        egui::Window::new("pf plan (dry run)")
            .open(&mut open)
            .default_width(640.0)
            .show(ctx, |ui| {
                ui.label(
                    egui::RichText::new(
                        "Nothing is applied from here. The rustwall daemon loads this plan; \
                         `rustwall status` shows whether pf is actually enforcing it.",
                    )
                    .small()
                    .color(muted()),
                );
                ui.add(
                    egui::TextEdit::multiline(&mut text)
                        .desired_width(600.0)
                        .desired_rows(12)
                        .font(egui::TextStyle::Monospace),
                );
                if ui.button("Copy").clicked() {
                    ui.ctx().copy_text(text.clone());
                }
            });
        if !open {
            self.plan_preview = None;
        }
    }

    fn map_view(&mut self, ui: &mut egui::Ui, decisions: &[(Connection, Verdict)]) {
        struct CountryInfo {
            lat: f32,
            lon: f32,
            count: usize,
            denied: usize,
            ask: usize,
            allowed: usize,
            processes: std::collections::BTreeSet<String>,
            ips: std::collections::BTreeSet<String>,
            ports: std::collections::BTreeSet<u16>,
            pids: std::collections::BTreeSet<u32>,
        }

        // Clean, uncluttered map header
        ui.horizontal(|ui| {
            ui.label(egui::RichText::new("Global Connection Map").size(15.0).strong());
            match self.selected_process.clone() {
                Some(process) => {
                    micro_badge(ui, &truncate(&process, 22), accent());
                    if ui.small_button("Show all").clicked() {
                        self.selected_process = None;
                    }
                }
                None => {
                    micro_badge(ui, "All processes", muted());
                }
            }
            if self.location_guessed && self.location.is_some() {
                micro_badge(ui, "Location from timezone", orange());
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.menu_button("Location \u{25be}", |ui| {
                    ui.label(egui::RichText::new("Origin coordinates").small().strong().color(muted()));
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::DragValue::new(&mut self.loc_lat)
                                .speed(0.5)
                                .range(-85.0..=85.0)
                                .prefix("Lat "),
                        );
                        ui.add(
                            egui::DragValue::new(&mut self.loc_lon)
                                .speed(0.5)
                                .range(-180.0..=180.0)
                                .prefix("Lon "),
                        );
                    });
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        if ui.button("Apply").clicked() {
                            let lat = self.loc_lat.clamp(-85.0, 85.0);
                            let lon = self.loc_lon.clamp(-180.0, 180.0);
                            self.loc_lat = lat;
                            self.loc_lon = lon;
                            self.location = Some((lat, lon));
                            self.location_guessed = false;
                            save_location(self.location);
                            ui.close();
                        }
                        if self.location.is_some() && ui.button("Clear").clicked() {
                            self.location = None;
                            save_location(None);
                            ui.close();
                        }
                    });
                    ui.separator();
                    ui.label(egui::RichText::new(&self.geo_note).small().color(muted()));
                });
                if self.map_zoom > 1.01 || self.map_pan.length() > 1.0 {
                    if ui.small_button("Reset view").clicked() {
                        self.map_zoom = 1.0;
                        self.map_pan = egui::Vec2::ZERO;
                    }
                }
                if ui.small_button("+").on_hover_text("Zoom in").clicked() {
                    self.map_zoom = (self.map_zoom * 1.35).min(6.0);
                }
                if ui.small_button("\u{2212}").on_hover_text("Zoom out").clicked() {
                    self.map_zoom = (self.map_zoom / 1.35).max(1.0);
                    if self.map_zoom <= 1.01 {
                        self.map_pan = egui::Vec2::ZERO;
                    }
                }
                ui.label(
                    egui::RichText::new(format!("{:.1}\u{00d7}", self.map_zoom))
                        .small()
                        .monospace()
                        .color(muted()),
                );
            });
        });
        ui.add_space(6.0);

        let now = ui.input(|input| input.time) as f32;

        let size = ui.available_size();
        let (viewport, response) =
            ui.allocate_exact_size(size, egui::Sense::click_and_drag());

        // Smooth scroll-wheel zoom & click-drag panning
        if response.hovered() {
            let scroll = ui.input(|i| i.smooth_scroll_delta.y);
            if scroll.abs() > 0.5 {
                let factor = (1.0 + scroll * 0.003).clamp(0.75, 1.35);
                let old_zoom = self.map_zoom;
                let new_zoom = (old_zoom * factor).clamp(1.0, 6.0);
                if let Some(pointer) = response.hover_pos() {
                    let rel = pointer - viewport.center() - self.map_pan;
                    self.map_pan -= rel * (new_zoom / old_zoom - 1.0);
                }
                self.map_zoom = new_zoom;
            }
        }
        if response.dragged() && self.map_zoom > 1.01 {
            self.map_pan += response.drag_delta();
        }
        // Clamp pan so the map always fills the viewport cleanly
        let max_pan_x = viewport.width() * (self.map_zoom - 1.0) * 0.5;
        let max_pan_y = viewport.height() * (self.map_zoom - 1.0) * 0.5;
        self.map_pan.x = self.map_pan.x.clamp(-max_pan_x, max_pan_x);
        self.map_pan.y = self.map_pan.y.clamp(-max_pan_y, max_pan_y);

        let rect = egui::Rect::from_center_size(
            viewport.center() + self.map_pan,
            viewport.size() * self.map_zoom,
        );

        let painter = ui.painter_at(viewport);
        let light = light_theme();
        let hud_bg = if light {
            egui::Color32::from_rgba_unmultiplied(255, 255, 255, 224)
        } else {
            egui::Color32::from_rgba_unmultiplied(15, 20, 32, 218)
        };
        let hud_stroke = egui::Stroke::new(1.0, border_stroke());

        // Crisp rounded map container background
        painter.rect_filled(
            viewport,
            10.0,
            if light {
                rgb(0xe5eef8)
            } else {
                rgb(0x080d17)
            },
        );

        if let Some(texture) = &self.basemap {
            painter.image(
                texture.id(),
                rect,
                egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                egui::Color32::WHITE,
            );
        }

        // Subtle lat/lon graticule grid (30° intervals, stronger Equator & Prime Meridian)
        let grid_minor = if light {
            egui::Color32::from_rgba_unmultiplied(71, 85, 105, 22)
        } else {
            egui::Color32::from_rgba_unmultiplied(148, 163, 184, 18)
        };
        let grid_major = if light {
            egui::Color32::from_rgba_unmultiplied(71, 85, 105, 42)
        } else {
            egui::Color32::from_rgba_unmultiplied(148, 163, 184, 38)
        };
        for lon in (-150..=150).step_by(30) {
            let x = project(0.0, lon as f32, rect).x;
            if x >= viewport.left() && x <= viewport.right() {
                let stroke = if lon == 0 {
                    egui::Stroke::new(1.0, grid_major)
                } else {
                    egui::Stroke::new(0.75, grid_minor)
                };
                painter.line_segment(
                    [egui::pos2(x, viewport.top()), egui::pos2(x, viewport.bottom())],
                    stroke,
                );
            }
        }
        for lat in (-60..=60).step_by(30) {
            let y = project(lat as f32, 0.0, rect).y;
            if y >= viewport.top() && y <= viewport.bottom() {
                let stroke = if lat == 0 {
                    egui::Stroke::new(1.0, grid_major)
                } else {
                    egui::Stroke::new(0.75, grid_minor)
                };
                painter.line_segment(
                    [egui::pos2(viewport.left(), y), egui::pos2(viewport.right(), y)],
                    stroke,
                );
            }
        }

        // Subtle outer border around the map viewport
        painter.rect_stroke(
            viewport,
            10.0,
            hud_stroke,
            egui::StrokeKind::Inside,
        );

        let Some(geo) = &self.geo else {
            let msg = "Geo database not installed — run ./scripts/fetch-geo.sh";
            let galley = painter.layout_no_wrap(
                msg.to_string(),
                egui::FontId::proportional(13.0),
                text_primary(),
            );
            let box_rect = egui::Rect::from_center_size(
                viewport.center(),
                galley.size() + egui::vec2(28.0, 18.0),
            );
            painter.rect(box_rect, 10.0, hud_bg, hud_stroke, egui::StrokeKind::Inside);
            painter.galley(
                box_rect.center() - galley.size() * 0.5,
                galley,
                text_primary(),
            );
            return;
        };

        // The sidebar selection and the search box both narrow the map.
        let rows: Vec<&(Connection, Verdict)> = decisions
            .iter()
            .filter(|(conn, _)| self.matches_filter(conn))
            .collect();

        let mut points: std::collections::BTreeMap<String, CountryInfo> =
            std::collections::BTreeMap::new();
        let mut unplotted = 0usize;
        let mut local_count = 0usize;
        for (conn, verdict) in &rows {
            match geo.lookup(&conn.remote_ip) {
                Some(found) => {
                    let entry = points
                        .entry(found.code.clone())
                        .or_insert_with(|| CountryInfo {
                            lat: found.lat,
                            lon: found.lon,
                            count: 0,
                            denied: 0,
                            ask: 0,
                            allowed: 0,
                            processes: Default::default(),
                            ips: Default::default(),
                            ports: Default::default(),
                            pids: Default::default(),
                        });
                    entry.count += 1;
                    match verdict.action {
                        Action::Deny => entry.denied += 1,
                        Action::Ask => entry.ask += 1,
                        Action::Allow => entry.allowed += 1,
                        _ => {}
                    }
                    entry.processes.insert(conn.process_name.clone());
                    entry.ips.insert(conn.remote_ip.clone());
                    entry.ports.insert(conn.remote_port);
                    entry.pids.insert(conn.pid);
                }
                None => {
                    if geo.country_code(&conn.remote_ip).is_some() {
                        unplotted += 1;
                    } else {
                        local_count += 1;
                    }
                }
            }
        }

        if points.is_empty() {
            let msg = "No geolocated connections for the current filter";
            let galley = painter.layout_no_wrap(
                msg.to_string(),
                egui::FontId::proportional(13.0),
                muted(),
            );
            let box_rect = egui::Rect::from_center_size(
                viewport.center(),
                galley.size() + egui::vec2(24.0, 14.0),
            );
            painter.rect(box_rect, 8.0, hud_bg, hud_stroke, egui::StrokeKind::Inside);
            painter.galley(box_rect.center() - galley.size() * 0.5, galley, muted());
        }

        let local = self.location.map(|(lat, lon)| project(lat, lon, rect));
        // Smooth 30fps animation when arcs or radar pulses are active.
        if !points.is_empty() || local.is_some() {
            ui.ctx()
                .request_repaint_after(std::time::Duration::from_millis(40));
        }

        // 1) Draw verdict-colored glowing arcs first (underneath nodes)
        if let Some(start) = local {
            for info in points.values() {
                let end = project(info.lat, info.lon, rect);
                let arc_color = if info.denied > 0 {
                    deny_color()
                } else if info.ask > 0 {
                    orange()
                } else {
                    allow_color()
                };
                draw_arc(&painter, start, end, arc_color, info.count, now);
            }
        }

        // 2) Draw country nodes with verdict glow, radar pulse, and pill labels
        for (code, info) in &points {
            let end = project(info.lat, info.lon, rect);
            if !viewport.expand(40.0).contains(end) {
                continue;
            }
            let node_color = if info.denied > 0 {
                deny_color()
            } else if info.ask > 0 {
                orange()
            } else {
                allow_color()
            };
            let radius = (4.5 + (info.count as f32).sqrt() * 1.5).min(13.0);

            // Expanding radar pulse ring on denied countries (or busy nodes)
            if info.denied > 0 || info.count >= 4 {
                let phase = ((now * 0.55 + (end.x * 0.01).fract()) % 1.0).abs();
                let ring_r = radius + 2.0 + phase * 18.0;
                let alpha = (1.0 - phase) * 0.55;
                painter.circle_stroke(
                    end,
                    ring_r,
                    egui::Stroke::new(1.5, node_color.gamma_multiply(alpha)),
                );
            }

            // Soft layered halo
            painter.circle_filled(end, radius + 7.0, node_color.gamma_multiply(0.12));
            painter.circle_filled(end, radius + 3.0, node_color.gamma_multiply(0.24));
            painter.circle_filled(end, radius, node_color);
            painter.circle_stroke(
                end,
                radius,
                egui::Stroke::new(1.2, egui::Color32::WHITE.gamma_multiply(0.75)),
            );

            // Crisp frosted pill label next to node
            let label = format!("{code} \u{00b7} {}", info.count);
            let galley = painter.layout_no_wrap(
                label,
                egui::FontId::proportional(10.5),
                text_primary(),
            );
            let pill_pos = end + egui::vec2(radius + 6.0, -galley.size().y * 0.5 - 2.0);
            let pill_rect = egui::Rect::from_min_size(
                pill_pos,
                galley.size() + egui::vec2(10.0, 4.0),
            );
            painter.rect(
                pill_rect,
                6.0,
                hud_bg,
                egui::Stroke::new(1.0, node_color.gamma_multiply(0.45)),
                egui::StrokeKind::Inside,
            );
            painter.galley(pill_pos + egui::vec2(5.0, 2.0), galley, text_primary());
        }

        // 3) Draw "Home / You" beacon with animated radar ring
        if let Some(start) = local {
            if viewport.expand(30.0).contains(start) {
                let phase = (now * 0.45) % 1.0;
                painter.circle_stroke(
                    start,
                    8.0 + phase * 18.0,
                    egui::Stroke::new(1.5, accent().gamma_multiply((1.0 - phase) * 0.65)),
                );
                painter.circle_filled(start, 10.0, accent().gamma_multiply(0.22));
                painter.circle_filled(start, 5.5, accent());
                painter.circle_stroke(start, 5.5, egui::Stroke::new(1.8, egui::Color32::WHITE));

                let galley = painter.layout_no_wrap(
                    "You".to_string(),
                    egui::FontId::proportional(10.5),
                    accent(),
                );
                let pill_rect = egui::Rect::from_center_size(
                    start + egui::vec2(0.0, 18.0),
                    galley.size() + egui::vec2(10.0, 4.0),
                );
                painter.rect(
                    pill_rect,
                    6.0,
                    hud_bg,
                    egui::Stroke::new(1.0, accent().gamma_multiply(0.5)),
                    egui::StrokeKind::Inside,
                );
                painter.galley(
                    pill_rect.center() - galley.size() * 0.5,
                    galley,
                    accent(),
                );
            }
        }

        // 4) Frosted HUD overlay: top-left stats pill
        {
            let summary = format!(
                "{} countries  \u{00b7}  {} connections  \u{00b7}  {} local",
                points.len(),
                rows.len(),
                local_count + unplotted,
            );
            let galley = painter.layout_no_wrap(
                summary,
                egui::FontId::proportional(11.0),
                text_primary(),
            );
            let hud_rect = egui::Rect::from_min_size(
                viewport.left_top() + egui::vec2(12.0, 12.0),
                galley.size() + egui::vec2(18.0, 10.0),
            );
            painter.rect(hud_rect, 8.0, hud_bg, hud_stroke, egui::StrokeKind::Inside);
            painter.galley(hud_rect.min + egui::vec2(9.0, 5.0), galley, text_primary());
        }

        // 5) Frosted HUD overlay: bottom-right legend + interaction hint
        {
            let legend_items: [(&str, egui::Color32); 4] = [
                ("Denied", deny_color()),
                ("Unconfirmed", orange()),
                ("Allowed", allow_color()),
                ("You", accent()),
            ];
            let font = egui::FontId::proportional(10.5);
            let galleys: Vec<_> = legend_items
                .iter()
                .map(|(text, _)| painter.layout_no_wrap((*text).to_string(), font.clone(), muted()))
                .collect();
            let total_w: f32 = galleys.iter().map(|g| g.size().x + 22.0).sum::<f32>() + 12.0;
            let hud_h = 24.0;
            let hud_rect = egui::Rect::from_min_size(
                egui::pos2(
                    viewport.right() - total_w - 12.0,
                    viewport.bottom() - hud_h - 12.0,
                ),
                egui::vec2(total_w, hud_h),
            );
            painter.rect(hud_rect, 8.0, hud_bg, hud_stroke, egui::StrokeKind::Inside);
            let mut cursor_x = hud_rect.left() + 10.0;
            for ((_, color), galley) in legend_items.iter().zip(galleys) {
                let cy = hud_rect.center().y;
                painter.circle_filled(egui::pos2(cursor_x + 4.0, cy), 3.8, *color);
                cursor_x += 12.0;
                let w = galley.size().x;
                painter.galley(
                    egui::pos2(cursor_x, cy - galley.size().y * 0.5),
                    galley,
                    muted(),
                );
                cursor_x += w + 10.0;
            }
        }

        // 6) Frosted HUD hint: bottom-left controls
        {
            let hint_text = "Scroll to zoom \u{00b7} Drag to pan \u{00b7} Click country to inspect";
            let galley = painter.layout_no_wrap(
                hint_text.to_string(),
                egui::FontId::proportional(10.5),
                muted(),
            );
            let hud_rect = egui::Rect::from_min_size(
                egui::pos2(viewport.left() + 12.0, viewport.bottom() - 36.0),
                galley.size() + egui::vec2(16.0, 10.0),
            );
            painter.rect(hud_rect, 8.0, hud_bg, hud_stroke, egui::StrokeKind::Inside);
            painter.galley(hud_rect.min + egui::vec2(8.0, 5.0), galley, muted());
        }

        // 7) Expanded country radial cluster
        let mut member_hits: Vec<(ConnKey, egui::Pos2)> = Vec::new();
        if let Some(code) = self.expanded_country.clone() {
            if let Some(info) = points.get(&code) {
                let anchor = project(info.lat, info.lon, rect);
                let members: Vec<(&Connection, &Verdict)> = rows
                    .iter()
                    .filter_map(|(conn, verdict)| {
                        let matches =
                            geo.country_code(&conn.remote_ip).as_deref() == Some(code.as_str());
                        if matches {
                            Some((conn, verdict))
                        } else {
                            None
                        }
                    })
                    .collect();
                let count = members.len().max(1);
                let radius = (52.0 + 16.0 * (count as f32).sqrt()).min(155.0);
                painter.circle_filled(
                    anchor,
                    radius + 26.0,
                    if light {
                        egui::Color32::from_rgba_unmultiplied(255, 255, 255, 210)
                    } else {
                        egui::Color32::from_rgba_unmultiplied(11, 15, 25, 215)
                    },
                );
                painter.circle_stroke(
                    anchor,
                    radius + 26.0,
                    egui::Stroke::new(1.2, accent().gamma_multiply(0.75)),
                );
                let country_name = rw_geo::centroid(&code)
                    .map(|(n, _, _)| n)
                    .unwrap_or(code.as_str());
                let title = painter.layout_no_wrap(
                    format!("{country_name} ({code}) \u{00b7} {count}"),
                    egui::FontId::proportional(11.5),
                    text_primary(),
                );
                let title_rect = egui::Rect::from_center_size(
                    anchor + egui::vec2(0.0, -(radius + 38.0)),
                    title.size() + egui::vec2(14.0, 6.0),
                );
                painter.rect(title_rect, 7.0, hud_bg, hud_stroke, egui::StrokeKind::Inside);
                painter.galley(
                    title_rect.center() - title.size() * 0.5,
                    title,
                    text_primary(),
                );

                for (index, (conn, verdict)) in members.iter().enumerate() {
                    let angle = -std::f32::consts::FRAC_PI_2
                        + index as f32 * std::f32::consts::TAU / count as f32;
                    let position = anchor + egui::vec2(angle.cos(), angle.sin()) * radius;
                    let v_color = action_color(verdict.action);
                    painter.line_segment(
                        [anchor, position],
                        egui::Stroke::new(1.2, v_color.gamma_multiply(0.45)),
                    );
                    let selected = self
                        .selected_connection
                        .as_ref()
                        .is_some_and(|key| key.matches(conn));
                    painter.circle_filled(position, if selected { 6.5 } else { 5.0 }, v_color);
                    if selected {
                        painter.circle_stroke(
                            position,
                            9.5,
                            egui::Stroke::new(1.5, egui::Color32::WHITE),
                        );
                    }
                    painter.text(
                        position + egui::vec2(8.0, -5.0),
                        egui::Align2::LEFT_BOTTOM,
                        format!("{} ({}:{})", truncate(&conn.process_name, 12), conn.remote_ip, conn.remote_port),
                        egui::FontId::proportional(10.0),
                        text_primary(),
                    );
                    member_hits.push((ConnKey::of(conn), position));
                }
            }
        }

        // Interaction: click country to expand, click member dot to open Inspector
        if let Some(pointer) = response.interact_pointer_pos() {
            let nearest_country = points
                .iter()
                .map(|(code, info)| (code.clone(), project(info.lat, info.lon, rect)))
                .map(|(code, position)| (code, position.distance(pointer)))
                .filter(|(_, distance)| *distance < 20.0)
                .min_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal))
                .map(|(code, _)| code);

            if response.double_clicked() {
                if let Some(code) = nearest_country {
                    self.expanded_country =
                        if self.expanded_country.as_deref() == Some(code.as_str()) {
                            None
                        } else {
                            Some(code)
                        };
                    if self.expanded_country.is_none() {
                        self.selected_connection = None;
                    }
                } else {
                    self.map_zoom = 1.0;
                    self.map_pan = egui::Vec2::ZERO;
                }
            } else if response.clicked() {
                let hit = member_hits
                    .iter()
                    .find(|(_, position)| position.distance(pointer) < 13.0)
                    .map(|(key, _)| key.clone());
                if let Some(key) = hit {
                    self.selected_connection = Some(key);
                    self.show_summary = true;
                } else if let Some(code) = nearest_country {
                    self.expanded_country =
                        if self.expanded_country.as_deref() == Some(code.as_str()) {
                            None
                        } else {
                            Some(code)
                        };
                } else {
                    self.expanded_country = None;
                    self.selected_connection = None;
                }
            }
        }

        // Hover tooltip
        if let Some(pointer) = response.hover_pos() {
            let mut hovered: Option<(&String, &CountryInfo, egui::Pos2)> = None;
            let mut best = 22.0f32;
            for (code, info) in &points {
                let position = project(info.lat, info.lon, rect);
                let distance = position.distance(pointer);
                if distance < best {
                    best = distance;
                    hovered = Some((code, info, position));
                }
            }
            if let Some((code, info, anchor)) = hovered {
                let name = rw_geo::centroid(code)
                    .map(|(name, _, _)| name)
                    .unwrap_or("unknown");
                let ports: Vec<String> = info.ports.iter().take(6).map(u16::to_string).collect();
                let (bytes_in, bytes_out) = self.bytes_for(&info.pids);
                let lines = vec![
                    format!("{name} ({code})"),
                    format!(
                        "{} connections ({} denied · {} unconfirmed · {} allowed)",
                        info.count, info.denied, info.ask, info.allowed
                    ),
                    format!("Apps: {}", join_limited(&info.processes, 3)),
                    format!("IPs: {}", join_limited(&info.ips, 3)),
                    format!("Ports: {}", ports.join(", ")),
                    format!(
                        "Traffic: {} in / {} out",
                        format_bytes(bytes_in),
                        format_bytes(bytes_out)
                    ),
                ];
                draw_tooltip(&painter, anchor, &lines, viewport);
            }
        }
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();

        self.poll_daemon_op();

        while let Ok(event) = muda::MenuEvent::receiver().try_recv() {
            if event.id == self.toggle_mode_id {
                if self.is_firewall_active() {
                    self.switch_to_monitor_mode();
                } else {
                    self.enable_firewall_mode();
                }
            } else if event.id == self.show_id {
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
            } else if event.id == self.quit_id {
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
        }

        // Keyboard shortcuts.
        let typing = ctx.memory_mut(|memory| memory.focused().is_some());
        let (escape, find, save, new_rule, undo, tab) = ctx.input(|input| {
            let command = input.modifiers.command;
            let tab = if command && input.key_pressed(egui::Key::Num1) {
                Some(Tab::Connections)
            } else if command && input.key_pressed(egui::Key::Num2) {
                Some(Tab::Map)
            } else if command && input.key_pressed(egui::Key::Num3) {
                Some(Tab::Rules)
            } else {
                None
            };
            (
                input.key_pressed(egui::Key::Escape),
                command && input.key_pressed(egui::Key::F),
                command && input.key_pressed(egui::Key::S),
                command && input.key_pressed(egui::Key::N),
                command && input.key_pressed(egui::Key::Z),
                tab,
            )
        });
        if escape {
            self.selected_connection = None;
            self.expanded_country = None;
        }
        if find {
            self.focus_search = true;
        }
        if save {
            self.save();
        }
        if new_rule && self.draft.is_none() {
            self.open_new_rule();
        }
        if undo && !typing {
            self.undo_delete();
        }
        if let Some(tab) = tab {
            self.tab = tab;
        }

        if self.first_frame {
            self.first_frame = false;
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
            ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        }

        if self.tab == Tab::Map && (self.basemap.is_none() || self.basemap_light != light_theme()) {
            let light = light_theme();
            let image = build_basemap(1440, 720, light);
            self.basemap = Some(ctx.load_texture("basemap", image, egui::TextureOptions::LINEAR));
            self.basemap_light = light;
        }

        // The scanner refreshes every two seconds; repaint so the tables follow
        // even when nobody touches the window.
        ctx.request_repaint_after(Duration::from_secs(1));

        let should_refresh_protection = self
            .last_protection_check
            .is_none_or(|last| last.elapsed() >= Duration::from_secs(1));
        if should_refresh_protection {
            self.protection_now = self.compute_protection();
            self.last_protection_check = Some(std::time::Instant::now());
        }
        let (protection, _) = self.protection();
        let tray_text = format!("rustwall: {}", protection.label());
        if tray_text != self.tray_status_text {
            if let Some(item) = &self.tray_status {
                item.set_text(&tray_text);
            }
            self.tray_status_text = tray_text;
        }
        let toggle_label = if self.is_firewall_active() {
            "Switch to Monitor Only"
        } else {
            "Enable Firewall"
        };
        if toggle_label != self.tray_toggle_text {
            if let Some(item) = &self.tray_toggle {
                item.set_text(toggle_label);
            }
            self.tray_toggle_text = toggle_label.to_string();
        }

        let decisions = self.decisions();
        let traffic = self
            .traffic
            .lock()
            .map(|map| map.clone())
            .unwrap_or_default();
        let stats = Stats::build(&decisions, &self.rules, &traffic);
        let history: Vec<f32> = self
            .history
            .lock()
            .map(|h| h.iter().copied().collect())
            .unwrap_or_default();
        let (rate_in, rate_out) = self.rate.lock().map(|r| *r).unwrap_or((0.0, 0.0));

        self.top_bar(ui);
        self.status_bar(ui, &stats, &history, rate_in, rate_out);
        self.sidebar(ui, &stats);
        self.summary_panel(ui, &stats, &decisions);

        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(bg())
                    .inner_margin(egui::Margin::symmetric(14, 12)),
            )
            .show(ui, |ui| {
                card_frame().show(ui, |ui| match self.tab {
                    Tab::Connections => self.connections_table(ui, &decisions),
                    Tab::Map => self.map_view(ui, &decisions),
                    Tab::Rules => self.rules_table(ui),
                });
            });

        self.draft_window(&ctx);
        self.plan_window(&ctx);
    }
}

// ------------------------------------------------------------------ helpers

fn truncate(text: &str, limit: usize) -> String {
    if text.chars().count() <= limit {
        return text.to_string();
    }
    let mut out: String = text.chars().take(limit.saturating_sub(1)).collect();
    out.push('\u{2026}');
    out
}

fn draw_sparkline(ui: &egui::Ui, rect: egui::Rect, values: &[f32]) {
    let painter = ui.painter();
    painter.rect(
        rect,
        6.0,
        raised(),
        egui::Stroke::new(1.0, border_stroke()),
        egui::StrokeKind::Inside,
    );
    let mid_y = rect.center().y;
    painter.line_segment(
        [
            egui::pos2(rect.left() + 4.0, mid_y),
            egui::pos2(rect.right() - 4.0, mid_y),
        ],
        egui::Stroke::new(0.5, border_stroke().gamma_multiply(0.6)),
    );
    if values.len() < 2 {
        return;
    }
    let max = values.iter().copied().fold(0.0f32, f32::max).max(1.0);
    let last = values.len() - 1;
    let pad_x = 3.0;
    let pad_y = 3.0;
    let usable_w = (rect.width() - pad_x * 2.0).max(1.0);
    let usable_h = (rect.height() - pad_y * 2.0).max(1.0);
    let points: Vec<egui::Pos2> = values
        .iter()
        .enumerate()
        .map(|(index, value)| {
            let x = rect.left() + pad_x + usable_w * (index as f32 / last as f32);
            let y = rect.bottom() - pad_y - usable_h * (*value / max);
            egui::pos2(x, y)
        })
        .collect();
    let fill = egui::Stroke::new(1.5, accent().gamma_multiply(0.20));
    let step = (points.len() / 240).max(1);
    for point in points.iter().step_by(step) {
        painter.line_segment([*point, egui::pos2(point.x, rect.bottom() - 1.0)], fill);
    }
    if let Some(&tip) = points.last() {
        painter.add(egui::Shape::line(points, egui::Stroke::new(1.8, accent())));
        painter.circle_filled(tip, 3.0, accent());
    }
}

fn write_rules(path: &str, text: &str) -> std::io::Result<()> {
    rw_core::atomic::write_atomic(path, text.as_bytes())
}

/// Shared state the background scanner fills in.
struct Scanner {
    connections: Arc<Mutex<Vec<Connection>>>,
    requirements: Arc<Mutex<Vec<String>>>,
    history: Arc<Mutex<VecDeque<f32>>>,
    rate: Arc<Mutex<(f64, f64)>>,
    traffic: Arc<Mutex<std::collections::HashMap<u32, rw_proc::ProcessTraffic>>>,
    health: Arc<Mutex<ScanHealth>>,
    daemon: Arc<Mutex<Option<DaemonReport>>>,
}

fn spawn_scanner(shared: Scanner) {
    thread::spawn(move || {
        let mut table = FlowTable::default();
        let mut previous_traffic: std::collections::HashMap<u32, (u64, u64)> =
            std::collections::HashMap::new();
        let mut last_sample = std::time::Instant::now();
        let mut first = true;
        loop {
            // Take the first snapshot immediately so the window is not empty
            // for the first two seconds.
            if !first {
                thread::sleep(Duration::from_secs(2));
            }
            first = false;

            if let Ok(mut slot) = shared.daemon.lock() {
                *slot = read_daemon_report(DAEMON_STATUS_FILE);
            }

            let mut enriched = match rw_proc::snapshot() {
                Ok(snapshot) => {
                    if let Ok(mut health) = shared.health.lock() {
                        health.last_ok = Some(std::time::Instant::now());
                        health.last_error = None;
                    }
                    snapshot
                }
                Err(error) => {
                    if let Ok(mut health) = shared.health.lock() {
                        health.last_error = Some(error.to_string());
                    }
                    continue;
                }
            };
            let required = shared
                .requirements
                .lock()
                .map(|r| r.clone())
                .unwrap_or_default();
            rw_proc::attach_requirements(&mut enriched, &required);

            let now = unix_now();
            table.observe(&enriched, now);
            let merged = table.active_connections(now);

            let sample = rw_proc::traffic();
            if !sample.is_empty() {
                // Counters are cumulative per process; diff against the previous
                // sample to get bytes/second.
                let elapsed = last_sample.elapsed().as_secs_f64().max(0.1);
                last_sample = std::time::Instant::now();
                let mut delta_in = 0.0f64;
                let mut delta_out = 0.0f64;
                for row in &sample {
                    if let Some((in_before, out_before)) = previous_traffic.get(&row.pid) {
                        delta_in += row.bytes_in.saturating_sub(*in_before) as f64;
                        delta_out += row.bytes_out.saturating_sub(*out_before) as f64;
                    }
                }
                previous_traffic = sample
                    .iter()
                    .map(|row| (row.pid, (row.bytes_in, row.bytes_out)))
                    .collect();
                if let Ok(mut slot) = shared.traffic.lock() {
                    slot.clear();
                    for row in &sample {
                        slot.insert(row.pid, *row);
                    }
                }
                if let Ok(mut slot) = shared.rate.lock() {
                    *slot = (delta_in / elapsed, delta_out / elapsed);
                }
                let throughput = ((delta_in + delta_out) / elapsed / 1024.0) as f32;
                if let Ok(mut slot) = shared.history.lock() {
                    slot.push_back(throughput);
                    while slot.len() > 180 {
                        slot.pop_front();
                    }
                }
            }
            if let Ok(mut slot) = shared.connections.lock() {
                *slot = merged;
            }
        }
    });
}

fn load_location() -> Option<(f32, f32)> {
    let home = std::env::var("HOME").ok()?;
    let text = std::fs::read_to_string(format!("{home}/.rustwall/location.json")).ok()?;
    let value: serde_json::Value = serde_json::from_str(&text).ok()?;
    let lat = value.get("lat")?.as_f64()? as f32;
    let lon = value.get("lon")?.as_f64()? as f32;
    if !(-90.0..=90.0).contains(&lat) || !(-180.0..=180.0).contains(&lon) {
        return None;
    }
    Some((lat, lon))
}

fn save_location(location: Option<(f32, f32)>) {
    let Ok(home) = std::env::var("HOME") else {
        return;
    };
    let dir = format!("{home}/.rustwall");
    let _ = std::fs::create_dir_all(&dir);
    let path = format!("{dir}/location.json");
    match location {
        Some((lat, lon)) => {
            let body = serde_json::json!({ "lat": lat, "lon": lon });
            let _ = rw_core::atomic::write_atomic(path, body.to_string().as_bytes());
        }
        None => {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Equirectangular projection into `rect`.
fn project(lat: f32, lon: f32, rect: egui::Rect) -> egui::Pos2 {
    let x = (lon + 180.0) / 360.0;
    let y = (90.0 - lat) / 180.0;
    egui::pos2(
        rect.left() + rect.width() * x.clamp(0.0, 1.0),
        rect.top() + rect.height() * y.clamp(0.0, 1.0),
    )
}

fn quad_point(start: egui::Pos2, control: egui::Pos2, end: egui::Pos2, t: f32) -> egui::Pos2 {
    let one = 1.0 - t;
    egui::pos2(
        one * one * start.x + 2.0 * one * t * control.x + t * t * end.x,
        one * one * start.y + 2.0 * one * t * control.y + t * t * end.y,
    )
}

fn draw_arc(
    painter: &egui::Painter,
    start: egui::Pos2,
    end: egui::Pos2,
    color: egui::Color32,
    weight: usize,
    time: f32,
) {
    let delta = end - start;
    let length = delta.length().max(1.0);
    let perpendicular = egui::vec2(-delta.y, delta.x) / length;
    let lift = (length * 0.24).min(170.0);
    let control = start + delta * 0.5 - perpendicular * lift;

    let points: Vec<egui::Pos2> = (0..=44)
        .map(|step| quad_point(start, control, end, step as f32 / 44.0))
        .collect();
    let width = 1.2 + (weight as f32).min(4.0) * 0.32;
    // Outer soft glow + crisp inner arc
    painter.add(egui::Shape::line(
        points.clone(),
        egui::Stroke::new(width + 4.0, color.gamma_multiply(0.12)),
    ));
    painter.add(egui::Shape::line(
        points,
        egui::Stroke::new(width, color.gamma_multiply(0.68)),
    ));

    // Glowing travelling comet pulse with a 3-step fading tail
    let offset = (end.x * 0.013 + end.y * 0.007).fract();
    let head_t = ((time * 0.28 + offset) % 1.0).abs();
    for (step, (alpha, r)) in [(0.18, 2.0), (0.35, 2.4), (0.60, 2.8)].iter().enumerate() {
        let tail_t = (head_t - (3 - step) as f32 * 0.022).rem_euclid(1.0);
        let p = quad_point(start, control, end, tail_t);
        painter.circle_filled(p, *r, color.gamma_multiply(*alpha));
    }
    let pulse = quad_point(start, control, end, head_t);
    painter.circle_filled(pulse, 5.5, color.gamma_multiply(0.28));
    painter.circle_filled(pulse, 2.8, egui::Color32::WHITE);
}

/// Rasterise Natural Earth land polygons into an equirectangular texture with
/// crisp illuminated coastlines.
fn build_basemap(width: usize, height: usize, light: bool) -> egui::ColorImage {
    let (ocean, land, coast) = if light {
        (
            egui::Color32::from_rgb(0xe5, 0xee, 0xf8),
            egui::Color32::from_rgb(0xcb, 0xd8, 0xe6),
            egui::Color32::from_rgb(0x8f, 0xa8, 0xc4),
        )
    } else {
        (
            egui::Color32::from_rgb(0x08, 0x0d, 0x17),
            egui::Color32::from_rgb(0x17, 0x22, 0x34),
            egui::Color32::from_rgb(0x2d, 0x45, 0x68),
        )
    };
    let mut is_land = vec![false; width * height];
    let rings = land_rings();

    for y in 0..height {
        let lat = 90.0 - (y as f32 + 0.5) / height as f32 * 180.0;
        let mut crossings: Vec<f32> = Vec::new();
        for ring in &rings {
            for pair in ring.windows(2) {
                let (x0, y0) = pair[0];
                let (x1, y1) = pair[1];
                if (y0 > lat) != (y1 > lat) {
                    let t = (lat - y0) / (y1 - y0);
                    crossings.push(x0 + t * (x1 - x0));
                }
            }
        }
        crossings.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        for chunk in crossings.chunks_exact(2) {
            let from =
                (((chunk[0] + 180.0) / 360.0) * width as f32).clamp(0.0, width as f32) as usize;
            let to =
                (((chunk[1] + 180.0) / 360.0) * width as f32).clamp(0.0, width as f32) as usize;
            for x in from..to.min(width) {
                is_land[y * width + x] = true;
            }
        }
    }

    let mut pixels = vec![ocean; width * height];
    for y in 0..height {
        let row = y * width;
        for x in 0..width {
            if !is_land[row + x] {
                continue;
            }
            let edge = (x > 0 && !is_land[row + x - 1])
                || (x + 1 < width && !is_land[row + x + 1])
                || (y > 0 && !is_land[row - width + x])
                || (y + 1 < height && !is_land[row + width + x]);
            pixels[row + x] = if edge { coast } else { land };
        }
    }
    egui::ColorImage::new([width, height], pixels)
}

fn land_rings() -> Vec<Vec<(f32, f32)>> {
    let text = include_str!("../../../assets/land.geojson");
    let mut rings = Vec::new();
    let Ok(json) = serde_json::from_str::<serde_json::Value>(text) else {
        return rings;
    };
    let Some(features) = json.get("features").and_then(|value| value.as_array()) else {
        return rings;
    };
    for feature in features {
        let geometry = &feature["geometry"];
        match geometry["type"].as_str() {
            Some("Polygon") => push_rings(&geometry["coordinates"], &mut rings),
            Some("MultiPolygon") => {
                if let Some(polygons) = geometry["coordinates"].as_array() {
                    for polygon in polygons {
                        push_rings(polygon, &mut rings);
                    }
                }
            }
            _ => {}
        }
    }
    rings
}

fn push_rings(value: &serde_json::Value, out: &mut Vec<Vec<(f32, f32)>>) {
    let Some(rings) = value.as_array() else {
        return;
    };
    for ring in rings {
        let Some(points) = ring.as_array() else {
            continue;
        };
        let mut line = Vec::with_capacity(points.len());
        for point in points {
            if let (Some(lon), Some(lat)) = (
                point.get(0).and_then(|v| v.as_f64()),
                point.get(1).and_then(|v| v.as_f64()),
            ) {
                line.push((lon as f32, lat as f32));
            }
        }
        if line.len() > 2 {
            out.push(line);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pixel_at(image: &egui::ColorImage, lat: f32, lon: f32) -> egui::Color32 {
        let width = image.size[0];
        let height = image.size[1];
        let x = (((lon + 180.0) / 360.0) * width as f32) as usize;
        let y = (((90.0 - lat) / 180.0) * height as f32) as usize;
        image.pixels[y.min(height - 1) * width + x.min(width - 1)]
    }

    #[test]
    fn light_basemap_uses_the_light_palette() {
        let image = build_basemap(360, 180, true);
        assert_eq!(
            pixel_at(&image, 0.0, -140.0),
            egui::Color32::from_rgb(0xe5, 0xee, 0xf8),
            "light ocean"
        );
        assert_eq!(
            pixel_at(&image, 0.0, 20.0),
            egui::Color32::from_rgb(0xcb, 0xd8, 0xe6),
            "light land"
        );
    }

    #[test]
    fn basemap_places_land_and_ocean() {
        let image = build_basemap(360, 180, false);
        let ocean = egui::Color32::from_rgb(0x08, 0x0d, 0x17);

        // Land: central Africa, Australia, central Europe.
        for (lat, lon, name) in [
            (0.0, 20.0, "central Africa"),
            (-25.0, 134.0, "Australia"),
            (50.0, 10.0, "Europe"),
        ] {
            assert_ne!(pixel_at(&image, lat, lon), ocean, "{name} should be land");
        }
        // Ocean: mid-Atlantic, central Pacific, Southern Ocean.
        for (lat, lon, name) in [
            (0.0, -30.0, "mid-Atlantic"),
            (0.0, -140.0, "central Pacific"),
            (-60.0, 0.0, "Southern Ocean"),
        ] {
            assert_eq!(pixel_at(&image, lat, lon), ocean, "{name} should be ocean");
        }
    }

    #[test]
    fn projection_maps_corners_and_centre() {
        let rect = egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(360.0, 180.0));
        assert_eq!(project(90.0, -180.0, rect), egui::pos2(0.0, 0.0));
        assert_eq!(project(-90.0, 180.0, rect), egui::pos2(360.0, 180.0));
        let centre = project(0.0, 0.0, rect);
        assert!((centre.x - 180.0).abs() < 0.01 && (centre.y - 90.0).abs() < 0.01);
    }

    #[test]
    fn conn_key_identifies_one_connection() {
        let sample = Connection {
            pid: 7,
            process_name: "x".into(),
            process_path: None,
            signing: None,
            protocol: Protocol::Tcp,
            direction: Direction::Outgoing,
            remote_host: None,
            remote_ip: "1.2.3.4".into(),
            remote_port: 443,
            local_port: None,
        };
        let key = ConnKey::of(&sample);
        assert!(key.matches(&sample));

        let mut other_port = sample.clone();
        other_port.remote_port = 80;
        assert!(!key.matches(&other_port));

        let mut other_pid = sample.clone();
        other_pid.pid = 8;
        assert!(!key.matches(&other_pid));
    }

    #[test]
    fn formats_byte_totals() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1536), "1.5 KB");
        assert_eq!(format_bytes(3 * 1024 * 1024), "3.0 MB");
        assert_eq!(format_bytes(2 * 1024 * 1024 * 1024), "2.0 GB");
    }

    #[test]
    fn shield_mark_has_body_joints_and_a_point() {
        assert!(shield_contains(0.25, 0.2), "upper body");
        assert!(!shield_contains(0.15, 0.9), "tapers to a point");
        assert!(shield_contains(0.5, 0.9), "point");
        assert!(!shield_contains(0.5, 0.99), "nothing below the tip");
        assert!(brick_joint(0.5, 0.2), "top course is split");
        assert!(brick_joint(0.3, BRICK_ROWS[0]), "mortar row");
        assert!(!brick_joint(0.25, 0.2), "brick face is solid");
    }

    #[test]
    fn land_rings_parsed_from_embedded_asset() {
        let rings = land_rings();
        assert!(
            rings.len() > 100,
            "expected many land rings, got {}",
            rings.len()
        );
        assert!(rings.iter().all(|ring| ring.len() > 2));
    }
}

/// Coarse fallback so the map is useful before the user sets a location.
/// Reads the system zone from /etc/localtime and uses the zone's principal city.
fn guess_location_from_timezone() -> Option<(f32, f32)> {
    let link = std::fs::read_link("/etc/localtime").ok()?;
    let text = link.to_string_lossy();
    let zone = text.split("zoneinfo/").nth(1)?.to_string();
    let coords: &[(&str, f32, f32)] = &[
        ("Europe/Madrid", 40.42, -3.70),
        ("Europe/London", 51.51, -0.13),
        ("Europe/Dublin", 53.35, -6.26),
        ("Europe/Lisbon", 38.72, -9.14),
        ("Europe/Paris", 48.86, 2.35),
        ("Europe/Berlin", 52.52, 13.40),
        ("Europe/Amsterdam", 52.37, 4.90),
        ("Europe/Brussels", 50.85, 4.35),
        ("Europe/Zurich", 47.38, 8.54),
        ("Europe/Vienna", 48.21, 16.37),
        ("Europe/Rome", 41.90, 12.50),
        ("Europe/Madrid", 40.42, -3.70),
        ("Europe/Warsaw", 52.23, 21.01),
        ("Europe/Prague", 50.08, 14.44),
        ("Europe/Stockholm", 59.33, 18.07),
        ("Europe/Oslo", 59.91, 10.75),
        ("Europe/Helsinki", 60.17, 24.94),
        ("Europe/Athens", 37.98, 23.73),
        ("Europe/Istanbul", 41.01, 28.98),
        ("America/New_York", 40.71, -74.01),
        ("America/Chicago", 41.88, -87.63),
        ("America/Denver", 39.74, -104.99),
        ("America/Los_Angeles", 34.05, -118.24),
        ("America/Toronto", 43.65, -79.38),
        ("America/Mexico_City", 19.43, -99.13),
        ("America/Sao_Paulo", -23.55, -46.63),
        ("America/Argentina/Buenos_Aires", -34.60, -58.38),
        ("Asia/Tokyo", 35.68, 139.69),
        ("Asia/Seoul", 37.57, 126.98),
        ("Asia/Shanghai", 31.23, 121.47),
        ("Asia/Hong_Kong", 22.32, 114.17),
        ("Asia/Singapore", 1.35, 103.82),
        ("Asia/Kolkata", 22.57, 88.36),
        ("Asia/Dubai", 25.20, 55.27),
        ("Asia/Tel_Aviv", 32.09, 34.78),
        ("Africa/Johannesburg", -26.20, 28.05),
        ("Africa/Lagos", 6.52, 3.38),
        ("Africa/Cairo", 30.04, 31.24),
        ("Australia/Sydney", -33.87, 151.21),
        ("Australia/Perth", -31.95, 115.86),
        ("Pacific/Auckland", -36.85, 174.76),
    ];
    coords
        .iter()
        .find(|(name, _, _)| *name == zone)
        .map(|(_, lat, lon)| (*lat, *lon))
}

/// Append one line to ~/.rustwall/startup.log so a silent launch failure leaves
/// a trace.
fn log_startup(message: &str) {
    let Ok(home) = std::env::var("HOME") else {
        return;
    };
    let dir = format!("{home}/.rustwall");
    let _ = std::fs::create_dir_all(&dir);
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    use std::io::Write;
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(format!("{dir}/startup.log"))
    {
        let _ = writeln!(file, "{stamp} {message}");
    }
}

fn join_limited(values: &std::collections::BTreeSet<String>, limit: usize) -> String {
    let mut parts: Vec<&str> = values.iter().take(limit).map(String::as_str).collect();
    if values.len() > limit {
        parts.push("...");
    }
    if parts.is_empty() {
        "-".to_string()
    } else {
        parts.join(", ")
    }
}

fn draw_tooltip(painter: &egui::Painter, anchor: egui::Pos2, lines: &[String], bounds: egui::Rect) {
    let font = egui::FontId::proportional(11.0);
    let pad = 7.0f32;
    let gap = 3.0f32;
    let galleys: Vec<_> = lines
        .iter()
        .map(|line| painter.layout_no_wrap(line.clone(), font.clone(), map_text()))
        .collect();
    let width = galleys.iter().map(|g| g.size().x).fold(0.0f32, f32::max) + pad * 2.0;
    let height = galleys.iter().map(|g| g.size().y).sum::<f32>()
        + gap * galleys.len().saturating_sub(1) as f32
        + pad * 2.0;

    let mut origin = anchor + egui::vec2(16.0, -12.0);
    if origin.x + width > bounds.right() {
        origin.x = anchor.x - width - 16.0;
    }
    if origin.y + height > bounds.bottom() {
        origin.y = anchor.y - height - 12.0;
    }
    origin.x = origin.x.max(bounds.left() + 4.0);
    origin.y = origin.y.max(bounds.top() + 4.0);

    let box_rect = egui::Rect::from_min_size(origin, egui::vec2(width, height));
    painter.rect_filled(box_rect, 6.0, panel());
    painter.rect_stroke(
        box_rect,
        6.0,
        egui::Stroke::new(1.0, border_stroke()),
        egui::StrokeKind::Inside,
    );

    let mut y = origin.y + pad;
    for galley in galleys {
        let height = galley.size().y;
        painter.galley(egui::pos2(origin.x + pad, y), galley, map_text());
        y += height + gap;
    }
}

fn format_bytes(value: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut size = value as f64;
    let mut unit = 0;
    while size >= 1024.0 && unit < UNITS.len() - 1 {
        size /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{value} B")
    } else {
        format!("{size:.1} {}", UNITS[unit])
    }
}

fn mode_label(action: Action) -> &'static str {
    match action {
        Action::Allow => "Allow silently",
        Action::Deny => "Deny silently",
        _ => "Mark for review",
    }
}

fn detail_row(ui: &mut egui::Ui, label: &str, value: &str) {
    ui.horizontal(|ui| {
        ui.label(egui::RichText::new(label).color(muted()).small());
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            // Keep long paths inside the card; the full value is on hover.
            let room = ((ui.available_width() / 6.5) as usize).max(12);
            ui.label(egui::RichText::new(truncate_middle(value, room)).small())
                .on_hover_text(value);
        });
    });
}

/// Shorten from the middle, which keeps both the start and the file name of a
/// path readable.
fn truncate_middle(text: &str, limit: usize) -> String {
    let count = text.chars().count();
    if count <= limit || limit < 5 {
        return text.to_string();
    }
    let keep = limit - 1;
    let head = keep / 2;
    let tail = keep - head;
    let start: String = text.chars().take(head).collect();
    let end: String = text.chars().skip(count - tail).collect();
    format!("{start}\u{2026}{end}")
}

fn section_title(ui: &mut egui::Ui, text: &str) {
    ui.add_space(10.0);
    ui.label(egui::RichText::new(text).small().strong().color(muted()));
    ui.add_space(2.0);
}

fn hint(ui: &mut egui::Ui, text: &str) {
    egui::Frame::new()
        .fill(orange().gamma_multiply(0.10))
        .corner_radius(6.0)
        .inner_margin(egui::Margin::symmetric(8, 5))
        .show(ui, |ui| {
            ui.label(egui::RichText::new(text).small().color(text_primary()));
        });
}

fn count_label(ui: &mut egui::Ui, count: usize, label: &str, color: egui::Color32) {
    ui.label(egui::RichText::new(label).small().color(muted()));
    ui.label(
        egui::RichText::new(count.to_string())
            .small()
            .strong()
            .color(color),
    );
}

fn stat_tile(
    ui: &mut egui::Ui,
    width: f32,
    value: usize,
    label: &str,
    color: egui::Color32,
    active: bool,
) -> egui::Response {
    let fill = if active {
        color.gamma_multiply(0.18)
    } else {
        raised()
    };
    let stroke = if active {
        egui::Stroke::new(1.5, color)
    } else {
        egui::Stroke::new(1.0, border_stroke())
    };
    let inner = egui::Frame::new()
        .fill(fill)
        .stroke(stroke)
        .corner_radius(10.0)
        .inner_margin(egui::Margin::symmetric(8, 8))
        .show(ui, |ui| {
            let content_w = (width - 20.0).max(28.0);
            ui.set_min_width(content_w);
            ui.set_max_width(content_w);
            ui.vertical(|ui| {
                ui.label(
                    egui::RichText::new(value.to_string())
                        .size(22.0)
                        .strong()
                        .color(color),
                );
                ui.label(egui::RichText::new(label).size(10.5).color(muted()));
            });
        });
    let top_bar = egui::Rect::from_min_size(
        egui::pos2(
            inner.response.rect.left() + 8.0,
            inner.response.rect.top() + 1.0,
        ),
        egui::vec2((inner.response.rect.width() - 16.0).max(8.0), 2.5),
    );
    ui.painter().rect_filled(
        top_bar,
        1.5,
        color.gamma_multiply(if active { 0.95 } else { 0.55 }),
    );
    ui.interact(
        inner.response.rect,
        ui.make_persistent_id(("stat_tile", label)),
        egui::Sense::click(),
    )
}
