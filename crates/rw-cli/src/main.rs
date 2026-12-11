//! `rustwall` — observe active connections, evaluate them against a rule set,
//! and optionally load the resulting blocks into a `pf` anchor.

use rw_core::flow::FlowTable;
use rw_core::{Action, Connection, RuleSet, Verdict};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

static STOP: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
fn install_signal_handlers() {
    extern "C" fn handle_signal(_sig: i32) {
        STOP.store(true, Ordering::SeqCst);
    }
    extern "C" {
        fn signal(sig: i32, handler: extern "C" fn(i32)) -> usize;
    }
    const SIGINT: i32 = 2;
    const SIGTERM: i32 = 15;
    // SAFETY: `handle_signal` only performs an async-signal-safe atomic store.
    unsafe {
        signal(SIGINT, handle_signal);
        signal(SIGTERM, handle_signal);
    }
}

#[cfg(not(unix))]
fn install_signal_handlers() {}

const HELP: &str = "\
rustwall — a pf-backed, per-application connection firewall

USAGE:
  rustwall check    --rules <file> [--json] [--state <file>]
  rustwall enforce  --rules <file> [--dry-run | --apply] [--anchor <name>] [--state <file>]
  rustwall watch    --rules <file> [--interval <secs>] [--state <file>] [--enforce]
                    [--anchor <name>] [--flush-on-exit] [--status-file <file>]
  rustwall status   [--anchor <name>] [--status-file <file>]
  rustwall dns      --list <hosts file> [--list ...] [--listen 127.0.0.1:5300] [--upstream 1.1.1.1:53]
  rustwall validate --rules <file> [--json]
  rustwall help

  check      snapshot connections and print the verdict for each
  enforce    translate denied connections into pf rules (dry-run by default)
  watch      continuously evaluate connections and print verdict changes;
             the rules file is reloaded whenever it changes
             (--enforce also loads pf rules whenever the plan changes; needs root)
  status     show whether pf is enabled, the anchor is referenced, and what the
             watcher last reported
  dns        run a loopback DNS proxy that answers NXDOMAIN for blocklisted domains
  validate   report malformed rules (errors) and rules that cannot behave as
             written on this build (warnings); exits non-zero only on errors

  --state <file> persists a flow table between runs. UDP flows stay alive for
  their grace period after they leave the socket table, so verdicts and pf
  rules do not flap between snapshots.

  --status-file <file> makes `watch` write a small JSON health report each
  cycle (rules revision, last scan, last pf load). The app reads
  /var/db/rustwall/status.json to show whether enforcement is really active.
";

/// Where the LaunchDaemon writes its health report and the app looks for it.
pub const DEFAULT_STATUS_FILE: &str = "/var/db/rustwall/status.json";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        None | Some("help" | "--help" | "-h") => {
            print!("{HELP}");
            Ok(())
        }
        Some("check") => check(&args[1..]),
        Some("enforce") => enforce(&args[1..]),
        Some("watch") => watch(&args[1..]),
        Some("status") => status(&args[1..]),
        Some("dns") => dns(&args[1..]),
        Some("validate") => validate(&args[1..]),
        Some(other) => Err(format!("unknown command '{other}' (try `rustwall help`)")),
    }
}

struct Options {
    rules: String,
    json: bool,
    apply: bool,
    anchor: String,
    state: Option<String>,
    interval: u64,
    enforce_loop: bool,
    flush_on_exit: bool,
    status_file: Option<String>,
}

fn parse_options(args: &[String]) -> Result<Options, String> {
    let mut options = Options {
        rules: String::new(),
        json: false,
        apply: false,
        anchor: "rustwall".to_string(),
        state: None,
        interval: 2,
        enforce_loop: false,
        flush_on_exit: false,
        status_file: None,
    };
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--rules" => {
                options.rules = iter
                    .next()
                    .ok_or_else(|| "--rules needs a path".to_string())?
                    .clone();
            }
            "--anchor" => {
                options.anchor = iter
                    .next()
                    .ok_or_else(|| "--anchor needs a name".to_string())?
                    .clone();
            }
            "--state" => {
                options.state = Some(
                    iter.next()
                        .ok_or_else(|| "--state needs a path".to_string())?
                        .clone(),
                );
            }
            "--interval" => {
                options.interval = iter
                    .next()
                    .ok_or_else(|| "--interval needs seconds".to_string())?
                    .parse()
                    .map_err(|_| "--interval must be a number".to_string())?;
            }
            "--status-file" => {
                options.status_file = Some(
                    iter.next()
                        .ok_or_else(|| "--status-file needs a path".to_string())?
                        .clone(),
                );
            }
            "--enforce" => options.enforce_loop = true,
            "--flush-on-exit" => options.flush_on_exit = true,
            "--json" => options.json = true,
            "--apply" => options.apply = true,
            "--dry-run" => options.apply = false,
            other => return Err(format!("unknown option '{other}'")),
        }
    }
    Ok(options)
}

fn require_rules(options: &Options) -> Result<(), String> {
    if options.rules.is_empty() {
        return Err("--rules <file> is required".to_string());
    }
    Ok(())
}

fn load_rules(path: &str) -> Result<RuleSet, String> {
    let text =
        std::fs::read_to_string(path).map_err(|e| format!("cannot read rules '{path}': {e}"))?;
    let set: RuleSet =
        serde_json::from_str(&text).map_err(|e| format!("cannot parse rules '{path}': {e}"))?;
    if set.version != rw_core::SUPPORTED_VERSION {
        return Err(format!(
            "rules '{path}' use schema version {}, this build understands {}",
            set.version,
            rw_core::SUPPORTED_VERSION
        ));
    }
    Ok(set)
}

type FileStamp = (std::time::SystemTime, u64, u64);

fn file_stamp(path: &str) -> Option<FileStamp> {
    let meta = std::fs::metadata(path).ok()?;
    let modified = meta.modified().ok()?;
    let len = meta.len();
    #[cfg(unix)]
    let ino = {
        use std::os::unix::fs::MetadataExt;
        meta.ino()
    };
    #[cfg(not(unix))]
    let ino = 0;
    Some((modified, len, ino))
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn decide_with_table(
    set: &RuleSet,
    table: Option<&mut FlowTable>,
    state_path: Option<&str>,
) -> Result<Vec<(Connection, Verdict)>, String> {
    let mut connections = rw_proc::snapshot().map_err(|e| e.to_string())?;
    rw_proc::attach_requirements(&mut connections, &rw_core::required_patterns(set));

    if let Some(table) = table {
        let now = unix_now();
        let delta = table.observe(&connections, now);
        if !delta.started.is_empty() || !delta.ended.is_empty() {
            if let Some(path) = state_path {
                if let Err(error) = table.save(path) {
                    eprintln!("warning: {error}");
                }
            }
            eprintln!(
                "flows: {} started, {} ended ({} active)",
                delta.started.len(),
                delta.ended.len(),
                table.active_connections(now).len()
            );
        }
        connections = table.active_connections(now);
    }

    Ok(connections
        .into_iter()
        .map(|conn| {
            let verdict = set.evaluate(&conn);
            (conn, verdict)
        })
        .collect())
}

fn load_flow_table(path: &str) -> FlowTable {
    if std::path::Path::new(path).exists() {
        // A corrupt state file is quarantined by `load`; start clean
        // rather than refusing to run.
        FlowTable::load(path).unwrap_or_else(|error| {
            eprintln!("warning: {error}; starting with an empty flow table");
            FlowTable::default()
        })
    } else {
        FlowTable::default()
    }
}

fn decide(set: &RuleSet, state: Option<&str>) -> Result<Vec<(Connection, Verdict)>, String> {
    if let Some(path) = state {
        let mut table = load_flow_table(path);
        let result = decide_with_table(set, Some(&mut table), None)?;
        if let Err(error) = table.save(path) {
            eprintln!("warning: {error}");
        }
        Ok(result)
    } else {
        decide_with_table(set, None, None)
    }
}

fn print_issues(set: &RuleSet) -> usize {
    let issues = set.lint();
    for issue in &issues {
        eprintln!("{issue}");
    }
    issues
        .iter()
        .filter(|issue| issue.severity == rw_core::Severity::Error)
        .count()
}

fn check(args: &[String]) -> Result<(), String> {
    let options = parse_options(args)?;
    require_rules(&options)?;
    let set = load_rules(&options.rules)?;
    let decisions = decide(&set, options.state.as_deref())?;

    if options.json {
        let rows: Vec<serde_json::Value> = decisions
            .iter()
            .map(|(conn, verdict)| {
                serde_json::json!({
                    "pid": conn.pid,
                    "process": conn.process_name,
                    "path": conn.process_path,
                    "team_id": conn.signing.as_ref().and_then(|s| s.team_id.clone()),
                    "protocol": conn.protocol,
                    "direction": conn.direction,
                    "local_port": conn.local_port,
                    "remote_ip": conn.remote_ip,
                    "remote_port": conn.remote_port,
                    "action": verdict.action,
                    "rule_id": verdict.rule_id,
                })
            })
            .collect();
        let rendered = serde_json::to_string_pretty(&rows).map_err(|e| e.to_string())?;
        println!("{rendered}");
        return Ok(());
    }

    println!(
        "PID     PROCESS                PROTO DIR REMOTE                   ACTION           RULE"
    );
    for (conn, verdict) in &decisions {
        let remote = format!("{}:{}", conn.remote_ip, conn.remote_port);
        println!(
            "{:<7} {:<22} {:<5} {:<3} {:<24} {:<16} {}",
            conn.pid,
            truncate(&conn.process_name, 22),
            proto_label(conn),
            direction_arrow(conn.direction),
            truncate(&remote, 24),
            verdict.action.as_str(),
            verdict.rule_id.as_deref().unwrap_or("-")
        );
    }

    let denied = decisions.iter().filter(|(_, v)| v.action.blocks()).count();
    println!(
        "\n{} connections, {} denied, {} allowed/pending",
        decisions.len(),
        denied,
        decisions.len() - denied
    );
    Ok(())
}

fn enforce(args: &[String]) -> Result<(), String> {
    let options = parse_options(args)?;
    require_rules(&options)?;
    let set = load_rules(&options.rules)?;
    if print_issues(&set) > 0 && options.apply {
        return Err("refusing to apply a rule set with errors (see above)".to_string());
    }

    let decisions = decide(&set, options.state.as_deref())?;
    let plan = rw_enforce::build_plan(&options.anchor, &decisions)?;
    if options.apply {
        let outcome = rw_enforce::load(&plan)?;
        println!("{outcome}");
        if !outcome.status.is_effective() {
            return Err("rules were loaded but are not active".to_string());
        }
    } else {
        println!(
            "# dry run — nothing was changed (pass --apply to load)\n{}",
            plan.render()
        );
        for skipped in &plan.skipped {
            println!("# not expressible in pf: {skipped}");
        }
    }
    Ok(())
}

/// Health report written by `watch --status-file`, read by the app.
#[derive(Default)]
struct Health {
    started_at: u64,
    rules_path: String,
    rules_loaded_at: u64,
    rule_count: usize,
    rules_error: Option<String>,
    last_scan_at: u64,
    scan_error: Option<String>,
    connections: usize,
    denied: usize,
    enforce: bool,
    last_apply_at: u64,
    applied_rules: usize,
    pf: Option<rw_enforce::PfStatus>,
    apply_error: Option<String>,
    warnings: Vec<String>,
}

impl Health {
    fn write(&self, path: &str) {
        let pf = self.pf.as_ref().map(|pf| {
            serde_json::json!({
                "enabled": pf.enabled,
                "anchor_referenced": pf.anchor_referenced,
                "loaded_rules": pf.loaded_rules,
            })
        });
        let body = serde_json::json!({
            "version": 1,
            "pid": std::process::id(),
            "started_at": self.started_at,
            "updated_at": unix_now(),
            "rules_path": self.rules_path,
            "rules_loaded_at": self.rules_loaded_at,
            "rule_count": self.rule_count,
            "rules_error": self.rules_error,
            "last_scan_at": self.last_scan_at,
            "scan_error": self.scan_error,
            "connections": self.connections,
            "denied": self.denied,
            "enforce": self.enforce,
            "last_apply_at": self.last_apply_at,
            "applied_rules": self.applied_rules,
            "pf": pf,
            "apply_error": self.apply_error,
            "warnings": self.warnings,
        });
        let text = serde_json::to_string_pretty(&body).unwrap_or_default();
        if let Err(error) = rw_core::atomic::write_atomic_ephemeral(path, text.as_bytes()) {
            eprintln!("warning: cannot write status file '{path}': {error}");
        }
    }
}

fn watch(args: &[String]) -> Result<(), String> {
    let options = parse_options(args)?;
    require_rules(&options)?;
    if options.interval == 0 {
        return Err("--interval must be at least 1 second".to_string());
    }
    // Fail fast on a bad file at start-up; later bad edits keep the last good set.
    let mut set = load_rules(&options.rules)?;
    if print_issues(&set) > 0 && options.enforce_loop {
        return Err("refusing to enforce a rule set with errors (see above)".to_string());
    }
    let mut rules_stamp = file_stamp(&options.rules);
    let mut flow_table = options.state.as_deref().map(load_flow_table);
    install_signal_handlers();

    let mut health = Health {
        started_at: unix_now(),
        rules_path: options.rules.clone(),
        rules_loaded_at: unix_now(),
        rule_count: set.rules.len(),
        enforce: options.enforce_loop && set.enforcing,
        ..Default::default()
    };

    println!(
        "watching '{}' ({} rules) every {}s{} (ctrl-c to stop)",
        options.rules,
        set.rules.len(),
        options.interval,
        if options.enforce_loop {
            if set.enforcing {
                ", loading pf whenever the plan changes"
            } else {
                ", monitor-only mode (enforcing=false)"
            }
        } else {
            ""
        }
    );

    let mut previous: std::collections::HashMap<String, Action> = std::collections::HashMap::new();
    let mut applied: Option<rw_enforce::PfPlan> = None;
    let mut flushed_for_monitor = false;
    let mut last_apply = std::time::Instant::now();
    let mut failures: u32 = 0;
    // Re-load an unchanged plan now and then, in case something outside
    // rustwall flushed the anchor or disabled pf.
    let refresh = Duration::from_secs(60);

    while !STOP.load(Ordering::SeqCst) {
        // Hot reload: pick up edits from the app without a restart, and keep
        // enforcing the last good rules when an edit does not parse or has errors.
        let stamp = file_stamp(&options.rules);
        if stamp != rules_stamp {
            rules_stamp = stamp;
            match load_rules(&options.rules) {
                Ok(next) => {
                    let errors = print_issues(&next);
                    if errors > 0 {
                        let msg = format!(
                            "rules file has {errors} validation error(s); keeping previous rules"
                        );
                        eprintln!("rules reload rejected: {msg}");
                        health.rules_error = Some(msg);
                    } else {
                        println!("rules reloaded: {} rules", next.rules.len());
                        set = next;
                        previous.clear();
                        health.rules_loaded_at = unix_now();
                        health.rule_count = set.rules.len();
                        health.rules_error = None;
                    }
                }
                Err(error) => {
                    eprintln!("rules reload failed, keeping previous rules: {error}");
                    health.rules_error = Some(error);
                }
            }
        }

        match decide_with_table(&set, flow_table.as_mut(), options.state.as_deref()) {
            Ok(decisions) => {
                failures = 0;
                health.scan_error = None;
                health.last_scan_at = unix_now();
                health.connections = decisions.len();
                health.denied = decisions.iter().filter(|(_, v)| v.action.blocks()).count();

                let mut current = std::collections::HashMap::new();
                for (conn, verdict) in &decisions {
                    let key = format!(
                        "{}|{}|{}|{}|{:?}",
                        conn.pid,
                        conn.process_name,
                        conn.remote_ip,
                        conn.remote_port,
                        conn.protocol
                    );
                    current.insert(key.clone(), verdict.action);
                    if previous.get(&key) != Some(&verdict.action) {
                        println!(
                            "{:>6} {:<24} {} {:<22} {:<9} {}",
                            conn.pid,
                            truncate(&conn.process_name, 24),
                            direction_arrow(conn.direction),
                            truncate(&format!("{}:{}", conn.remote_ip, conn.remote_port), 22),
                            verdict.action.as_str(),
                            verdict.rule_id.as_deref().unwrap_or("-")
                        );
                    }
                }
                previous = current;

                if options.enforce_loop {
                    if set.enforcing {
                        health.enforce = true;
                        flushed_for_monitor = false;
                        match rw_enforce::build_plan(&options.anchor, &decisions) {
                            Ok(plan) => {
                                let changed = applied.as_ref() != Some(&plan);
                                if changed || last_apply.elapsed() >= refresh {
                                    match rw_enforce::load_diff(&plan, applied.as_ref()) {
                                        Ok(outcome) => {
                                            if changed {
                                                println!("{outcome}");
                                            }
                                            health.last_apply_at = unix_now();
                                            health.applied_rules = outcome.loaded;
                                            health.pf = Some(outcome.status.clone());
                                            health.apply_error = None;
                                            health.warnings = outcome.warnings.clone();
                                            applied = Some(plan);
                                        }
                                        Err(error) => {
                                            eprintln!("enforce failed: {error}");
                                            health.apply_error = Some(error);
                                            applied = None;
                                        }
                                    }
                                    last_apply = std::time::Instant::now();
                                }
                            }
                            Err(error) => {
                                eprintln!("enforce failed: {error}");
                                health.apply_error = Some(error);
                            }
                        }
                    } else {
                        health.enforce = false;
                        if applied.is_some() || !flushed_for_monitor {
                            match rw_enforce::clear(&options.anchor) {
                                Ok(msg) => {
                                    println!("monitor-only mode: {msg}");
                                    health.apply_error = None;
                                }
                                Err(error) => {
                                    eprintln!("monitor-only flush failed: {error}");
                                    health.apply_error = Some(error);
                                }
                            }
                            applied = None;
                            flushed_for_monitor = true;
                            health.applied_rules = 0;
                            health.warnings.clear();
                            health.pf = rw_enforce::status(&options.anchor).ok();
                        }
                    }
                }
            }
            Err(error) => {
                // Do not exit: under launchd KeepAlive that becomes a tight
                // restart loop. Back off and keep the last pf plan in place.
                failures = failures.saturating_add(1);
                eprintln!("scan failed ({failures} in a row): {error}");
                health.scan_error = Some(error);
            }
        }

        if let Some(path) = &options.status_file {
            health.write(path);
        }

        let backoff = if failures == 0 {
            options.interval
        } else {
            (options.interval << failures.min(5)).min(60)
        };
        for _ in 0..backoff {
            if STOP.load(Ordering::SeqCst) {
                break;
            }
            thread::sleep(Duration::from_secs(1));
        }
    }

    if let (Some(table), Some(path)) = (&flow_table, options.state.as_deref()) {
        if let Err(error) = table.save(path) {
            eprintln!("warning: {error}");
        }
    }
    if options.enforce_loop && options.flush_on_exit {
        match rw_enforce::clear(&options.anchor) {
            Ok(msg) => println!("{msg}"),
            Err(error) => eprintln!("warning: {error}"),
        }
    }
    Ok(())
}

fn status(args: &[String]) -> Result<(), String> {
    let options = parse_options(args)?;
    match rw_enforce::status(&options.anchor) {
        Ok(pf) => {
            println!(
                "pf:      {}",
                if pf.enabled { "enabled" } else { "DISABLED" }
            );
            println!(
                "anchor:  '{}' {}",
                options.anchor,
                if pf.anchor_referenced {
                    "referenced by the main ruleset"
                } else {
                    "NOT referenced — run sudo ./scripts/install-anchor.sh"
                }
            );
            println!("loaded:  {} rule(s) in the anchor", pf.loaded_rules);
            println!(
                "verdict: {}",
                if pf.is_effective() {
                    "rules in the anchor are being enforced"
                } else {
                    "nothing rustwall loads can take effect yet"
                }
            );
        }
        Err(error) => println!("pf:      unknown ({error}; try sudo)"),
    }

    let path = options
        .status_file
        .unwrap_or_else(|| DEFAULT_STATUS_FILE.to_string());
    match std::fs::read_to_string(&path) {
        Ok(text) => println!("\nwatcher report ({path}):\n{text}"),
        Err(_) => println!("\nwatcher: no report at {path} (daemon not installed or not running)"),
    }
    Ok(())
}

fn dns(args: &[String]) -> Result<(), String> {
    let mut listen = "127.0.0.1:5300".to_string();
    let mut upstream = "1.1.1.1:53".to_string();
    let mut lists: Vec<String> = Vec::new();

    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--listen" => {
                listen = iter.next().ok_or("--listen needs an address")?.clone();
            }
            "--upstream" => {
                upstream = iter.next().ok_or("--upstream needs an address")?.clone();
            }
            "--list" => {
                lists.push(iter.next().ok_or("--list needs a path")?.clone());
            }
            other => return Err(format!("unknown option '{other}'")),
        }
    }
    if lists.is_empty() {
        return Err("at least one --list <hosts file> is required".to_string());
    }

    let mut blocklist = rw_dns::Blocklist::default();
    for path in &lists {
        let text = std::fs::read_to_string(path)
            .map_err(|error| format!("cannot read '{path}': {error}"))?;
        let parsed = rw_dns::Blocklist::parse(&text);
        println!("{path}: {} domains", parsed.len());
        blocklist.merge(parsed);
    }
    if blocklist.is_empty() {
        return Err("no domains parsed from the supplied lists".to_string());
    }

    let listen: std::net::SocketAddr = listen
        .parse()
        .map_err(|_| format!("invalid --listen address '{listen}'"))?;
    let upstream: std::net::SocketAddr = upstream
        .parse()
        .map_err(|_| format!("invalid --upstream address '{upstream}'"))?;
    rw_dns::serve(listen, upstream, blocklist)
}

fn validate(args: &[String]) -> Result<(), String> {
    let options = parse_options(args)?;
    require_rules(&options)?;
    let set = load_rules(&options.rules)?;
    let issues = set.lint();
    if options.json {
        let rendered = serde_json::to_string_pretty(&issues).map_err(|e| e.to_string())?;
        println!("{rendered}");
    } else if issues.is_empty() {
        println!("{} rules, no problems found", set.rules.len());
    } else {
        for issue in &issues {
            println!("{issue}");
        }
    }
    let errors = issues
        .iter()
        .filter(|issue| issue.severity == rw_core::Severity::Error)
        .count();
    if errors > 0 {
        return Err(format!("{errors} error(s) found"));
    }
    Ok(())
}

fn direction_arrow(direction: rw_core::Direction) -> &'static str {
    match direction {
        rw_core::Direction::Incoming => "in",
        rw_core::Direction::Outgoing => "out",
        rw_core::Direction::Both => "-",
    }
}

fn proto_label(conn: &Connection) -> &'static str {
    match conn.protocol {
        rw_core::Protocol::Tcp => "tcp",
        rw_core::Protocol::Udp => "udp",
        rw_core::Protocol::Any => "-",
    }
}

fn truncate(text: &str, limit: usize) -> String {
    if text.chars().count() <= limit {
        return text.to_string();
    }
    let mut out: String = text.chars().take(limit.saturating_sub(1)).collect();
    out.push('…');
    out
}
