//! Core rule model for a per-connection firewall.
//!
//! The data model mirrors the structure recovered from the reference product's
//! rule engine: a flat set of prioritized rules, each with an action, a
//! direction, a process matcher, and a remote-endpoint matcher. Resolution is
//! "highest priority wins, then most specific", which is the observable
//! behaviour of a priority-resolved rule tree.

pub mod atomic;
pub mod flow;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Allow,
    Deny,
    #[default]
    Ask,
    Notify,
    PlaySound,
    HideFromMonitor,
}

impl Action {
    /// Only `Deny` is enforced by the packet-filter backend; `Ask`/`Notify`
    /// are pending-decision actions surfaced by the monitor.
    pub fn blocks(self) -> bool {
        matches!(self, Action::Deny)
    }

    /// Every action, in the order editors should list them.
    pub const ALL: [Action; 6] = [
        Action::Allow,
        Action::Deny,
        Action::Ask,
        Action::Notify,
        Action::PlaySound,
        Action::HideFromMonitor,
    ];

    /// Actions that only change how the monitor presents a connection. This
    /// build has no notification/sound/hide pipeline, so they behave like
    /// `allow` at the packet level.
    pub fn is_presentation_only(self) -> bool {
        matches!(
            self,
            Action::Notify | Action::PlaySound | Action::HideFromMonitor
        )
    }

    /// How restrictive an action is. Used to break exact ties between rules
    /// deterministically: when two equally ranked rules disagree, the safer
    /// verdict wins instead of whichever happens to come first in the file.
    pub fn restrictiveness(self) -> u8 {
        match self {
            Action::Deny => 5,
            Action::Ask => 4,
            Action::Notify => 3,
            Action::PlaySound => 2,
            Action::HideFromMonitor => 1,
            Action::Allow => 0,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Action::Allow => "allow",
            Action::Deny => "deny",
            Action::Ask => "ask",
            Action::Notify => "notify",
            Action::PlaySound => "play_sound",
            Action::HideFromMonitor => "hide_from_monitor",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Outgoing,
    Incoming,
    #[default]
    Both,
}

impl Direction {
    pub fn as_str(self) -> &'static str {
        match self {
            Direction::Outgoing => "outgoing",
            Direction::Incoming => "incoming",
            Direction::Both => "both",
        }
    }

    /// True when a rule with direction `self` can apply to traffic flowing in
    /// direction `other`.
    pub fn overlaps(self, other: Direction) -> bool {
        self == Direction::Both || other == Direction::Both || self == other
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Priority {
    Internal,
    InternalHigh,
    #[default]
    Regular,
    High,
    ExtraHigh,
}

impl Priority {
    fn rank(self) -> u32 {
        match self {
            Priority::Internal => 0,
            Priority::InternalHigh => 1,
            Priority::Regular => 2,
            Priority::High => 3,
            Priority::ExtraHigh => 4,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Tcp,
    Udp,
    #[default]
    Any,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum HostPattern {
    Any,
    Exact(String),
    /// Wildcard suffix, e.g. `*.example.com`.
    Suffix(String),
}

impl HostPattern {
    /// The domain a suffix pattern covers, without any leading `*.`.
    pub fn suffix_base(value: &str) -> &str {
        value.trim_start_matches("*.")
    }

    pub fn matches(&self, host: &str) -> bool {
        let host = host.to_ascii_lowercase();
        match self {
            HostPattern::Any => true,
            HostPattern::Exact(want) => host == want.to_ascii_lowercase(),
            HostPattern::Suffix(base) => {
                let base = Self::suffix_base(base).to_ascii_lowercase();
                host == base || host.ends_with(&format!(".{base}"))
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortSpec {
    Any,
    Single(u16),
    Range(u16, u16),
}

impl PortSpec {
    pub fn matches(&self, port: u16) -> bool {
        match self {
            PortSpec::Any => true,
            PortSpec::Single(p) => *p == port,
            PortSpec::Range(lo, hi) => port >= *lo && port <= *hi,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessMatcher {
    /// Glob against the resolved executable path; supports `*` and `?`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bundle_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub team_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signing_id: Option<String>,
    /// Designer Requirement string, e.g. `identifier "x" and anchor apple generic`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requirement: Option<String>,
}

impl ProcessMatcher {
    fn is_empty(&self) -> bool {
        self.path.is_none()
            && self.name.is_none()
            && self.bundle_id.is_none()
            && self.team_id.is_none()
            && self.signing_id.is_none()
            && self.requirement.is_none()
    }

    fn specificity(&self) -> u32 {
        [
            self.path.is_some(),
            self.name.is_some(),
            // bundle_id and signing_id both match signing.identifier; count once.
            self.bundle_id.is_some() || self.signing_id.is_some(),
            self.team_id.is_some(),
            self.requirement.is_some(),
        ]
        .iter()
        .filter(|set| **set)
        .count() as u32
    }

    pub fn matches(&self, conn: &Connection) -> bool {
        if let Some(pattern) = &self.path {
            match &conn.process_path {
                Some(path) if glob_match(pattern, path) => {}
                _ => return false,
            }
        }
        if let Some(name) = &self.name {
            if !name_matches(name, &conn.process_name) {
                return false;
            }
        }
        // Code-signature identity, resolved by the process provider.
        let signing = conn.signing.as_ref();
        if let Some(want) = &self.bundle_id {
            if signing.and_then(|s| s.identifier.as_deref()) != Some(want.as_str()) {
                return false;
            }
        }
        if let Some(want) = &self.team_id {
            if signing.and_then(|s| s.team_id.as_deref()) != Some(want.as_str()) {
                return false;
            }
        }
        if let Some(want) = &self.signing_id {
            if signing.and_then(|s| s.identifier.as_deref()) != Some(want.as_str()) {
                return false;
            }
        }
        if let Some(requirement) = &self.requirement {
            // Unsatisfied or unevaluated requirement never matches.
            let satisfied = signing
                .and_then(|s| s.requirements.get(requirement).copied())
                .unwrap_or(false);
            if !satisfied {
                return false;
            }
        }
        true
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteMatcher {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<HostPattern>,
    /// Exact address or CIDR block, e.g. `10.0.0.0/8`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<PortSpec>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<Protocol>,
}

impl RemoteMatcher {
    fn is_empty(&self) -> bool {
        matches!(self.host, None | Some(HostPattern::Any))
            && self.ip.is_none()
            && matches!(self.port, None | Some(PortSpec::Any))
            && matches!(self.protocol, None | Some(Protocol::Any))
    }

    fn specificity(&self) -> u32 {
        [
            !matches!(self.host, None | Some(HostPattern::Any)),
            self.ip.is_some(),
            !matches!(self.port, None | Some(PortSpec::Any)),
            !matches!(self.protocol, None | Some(Protocol::Any)),
        ]
        .iter()
        .filter(|set| **set)
        .count() as u32
    }

    pub fn matches(&self, conn: &Connection) -> bool {
        if let Some(host) = &self.host {
            if !matches!(host, HostPattern::Any) {
                match &conn.remote_host {
                    Some(actual) if host.matches(actual) => {}
                    _ => return false,
                }
            }
        }
        if let Some(cidr) = &self.ip {
            if !cidr_match(cidr, &conn.remote_ip) {
                return false;
            }
        }
        if let Some(port) = &self.port {
            if !port.matches(conn.effective_port()) {
                return false;
            }
        }
        if let Some(proto) = &self.protocol {
            if *proto != Protocol::Any && *proto != conn.protocol {
                return false;
            }
        }
        true
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    pub id: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub action: Action,
    #[serde(default)]
    pub direction: Direction,
    #[serde(default)]
    pub priority: Priority,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<ProcessMatcher>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote: Option<RemoteMatcher>,
}

fn default_true() -> bool {
    true
}

impl Rule {
    pub fn matches(&self, conn: &Connection) -> bool {
        if !self.enabled {
            return false;
        }
        if self.direction != Direction::Both && self.direction != conn.direction {
            return false;
        }
        if let Some(process) = &self.process {
            if !process.matches(conn) {
                return false;
            }
        }
        if let Some(remote) = &self.remote {
            if !remote.matches(conn) {
                return false;
            }
        }
        true
    }

    /// More constrained rules win ties at equal priority.
    fn specificity(&self) -> u32 {
        let mut score = 0;
        if self.direction != Direction::Both {
            score += 1;
        }
        score += self.process.as_ref().map_or(0, |p| p.specificity());
        score += self.remote.as_ref().map_or(0, |r| r.specificity());
        score
    }

    /// True when the rule has no process or remote constraint at all.
    fn is_catch_all(&self) -> bool {
        self.process.as_ref().is_none_or(|p| p.is_empty())
            && self.remote.as_ref().is_none_or(|r| r.is_empty())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleSet {
    #[serde(default = "default_version")]
    pub version: u32,
    /// When `false`, the daemon stays in Monitor Only mode and flushes the
    /// `pf` anchor instead of blocking traffic. Defaults to `true` for
    /// backwards compatibility with existing rule files.
    #[serde(default = "default_true")]
    pub enforcing: bool,
    #[serde(default)]
    pub default_action: Action,
    #[serde(default)]
    pub rules: Vec<Rule>,
}

fn default_version() -> u32 {
    1
}

impl Default for RuleSet {
    fn default() -> Self {
        Self {
            version: default_version(),
            enforcing: true,
            default_action: Action::Ask,
            rules: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigningInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identifier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team_id: Option<String>,
    /// Requirement string -> satisfied, evaluated once per (path, requirement).
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub requirements: std::collections::BTreeMap<String, bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Connection {
    pub pid: u32,
    pub process_name: String,
    #[serde(default)]
    pub process_path: Option<String>,
    #[serde(default)]
    pub signing: Option<SigningInfo>,
    #[serde(default)]
    pub protocol: Protocol,
    #[serde(default)]
    pub direction: Direction,
    #[serde(default)]
    pub remote_host: Option<String>,
    pub remote_ip: String,
    pub remote_port: u16,
    /// Local port of the socket. Needed to express incoming blocks: for an
    /// accepted connection the remote port is the client's ephemeral port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_port: Option<u16>,
}

impl Connection {
    /// The service port a rule should match against: `local_port` for incoming
    /// connections (when known), and `remote_port` for outgoing connections.
    pub fn effective_port(&self) -> u16 {
        match self.direction {
            Direction::Incoming => self.local_port.unwrap_or(self.remote_port),
            _ => self.remote_port,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Verdict {
    pub action: Action,
    #[serde(default)]
    pub rule_id: Option<String>,
    pub reason: String,
}

/// Requirement patterns referenced by enabled rules.
///
/// The scanner needs these before the first snapshot, otherwise requirement
/// rules silently never match until something else triggers a refresh.
pub fn required_patterns(rules: &RuleSet) -> Vec<String> {
    let mut required: Vec<String> = rules
        .rules
        .iter()
        .filter(|rule| rule.enabled)
        .filter_map(|rule| {
            rule.process
                .as_ref()
                .and_then(|process| process.requirement.clone())
        })
        .collect();
    required.sort();
    required.dedup();
    required
}

/// Rule-file schema versions this build understands.
pub const SUPPORTED_VERSION: u32 = 1;

/// How serious a validation finding is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// The rule set does something the author probably did not intend, or
    /// relies on data this build cannot observe.
    Warning,
    /// The rule set is malformed; do not save or enforce it as-is.
    Error,
}

/// One validation finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Issue {
    pub severity: Severity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    pub message: String,
}

impl std::fmt::Display for Issue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let level = match self.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
        };
        write!(f, "{level}: {}", self.message)
    }
}

impl RuleSet {
    /// Resolve one connection to a verdict.
    ///
    /// Ordering is (priority, specificity) descending — the highest-priority
    /// matching rule wins, and equally-prioritized rules are broken by the
    /// more constrained matcher. A remaining exact tie goes to the more
    /// restrictive action, so the outcome never depends on file order.
    pub fn evaluate(&self, conn: &Connection) -> Verdict {
        let mut best: Option<(&Rule, (u32, u32, u8))> = None;
        for rule in &self.rules {
            if !rule.matches(conn) {
                continue;
            }
            let score = (
                rule.priority.rank(),
                rule.specificity(),
                rule.action.restrictiveness(),
            );
            if best.is_none_or(|(_, current)| score > current) {
                best = Some((rule, score));
            }
        }
        match best {
            Some((rule, _)) => Verdict {
                action: rule.action,
                rule_id: Some(rule.id.clone()),
                reason: format!("rule '{}' matched", rule.id),
            },
            None => Verdict {
                action: self.default_action,
                rule_id: None,
                reason: "no rule matched".to_string(),
            },
        }
    }

    /// The id a quick decision for this connection uses, so repeated clicks
    /// replace rather than accumulate.
    pub fn quick_rule_id(conn: &Connection) -> String {
        let proto = match conn.protocol {
            Protocol::Tcp => "tcp",
            Protocol::Udp => "udp",
            Protocol::Any => "any",
        };
        let dir = match conn.direction {
            Direction::Incoming => "in",
            _ => "out",
        };
        format!(
            "quick-{}-{}-{}-{proto}-{dir}",
            sanitize_id(&conn.process_name),
            sanitize_id(&conn.remote_ip),
            conn.effective_port()
        )
    }

    /// Id formats used before protocol and direction were part of quick-rule
    /// ids. Still recognised so older rule files do not accumulate duplicates.
    fn legacy_quick_rule_ids(conn: &Connection) -> [String; 2] {
        let proto = match conn.protocol {
            Protocol::Tcp => "tcp",
            Protocol::Udp => "udp",
            Protocol::Any => "any",
        };
        [
            format!(
                "quick-{}-{}-{}",
                sanitize_id(&conn.process_name),
                conn.remote_ip,
                conn.remote_port
            ),
            format!(
                "quick-{}-{}-{}-{proto}",
                sanitize_id(&conn.process_name),
                sanitize_id(&conn.remote_ip),
                conn.effective_port()
            ),
        ]
    }

    /// Express a decision for one connection.
    ///
    /// The previous quick rule for this connection is replaced, and any rule
    /// covering exactly the same process, destination, protocol and direction
    /// with a different action is dropped. Without this, "Allow" after "Block"
    /// would lose to the higher-priority deny that already exists. Broader
    /// rules (other ports, other protocols, globs) are never touched.
    pub fn set_decision_for(&mut self, conn: &Connection, action: Action) -> Vec<String> {
        let id = Self::quick_rule_id(conn);
        let legacy = Self::legacy_quick_rule_ids(conn);
        let mut removed = Vec::new();
        self.rules.retain(|rule| {
            let replaces_quick = rule.id == id || legacy.iter().any(|old| old == &rule.id);
            let conflicting = same_scope(rule, conn) && rule.action != action;
            if replaces_quick || conflicting {
                removed.push(rule.id.clone());
                false
            } else {
                true
            }
        });
        let direction = match conn.direction {
            Direction::Both => Direction::Outgoing,
            other => other,
        };
        self.rules.push(Rule {
            id,
            enabled: true,
            action,
            direction,
            priority: Priority::High,
            comment: Some(format!("decision from {}", conn.process_name)),
            process: Some(ProcessMatcher {
                name: Some(conn.process_name.clone()),
                ..Default::default()
            }),
            remote: Some(RemoteMatcher {
                ip: Some(conn.remote_ip.clone()),
                port: Some(PortSpec::Single(conn.effective_port())),
                protocol: Some(conn.protocol),
                ..Default::default()
            }),
        });
        removed
    }

    /// Express a process-wide decision (all destinations, ports, and protocols)
    /// for one process name. Replaces any previous process-wide quick rule for
    /// that process.
    pub fn set_process_decision(&mut self, process_name: &str, action: Action) -> Vec<String> {
        let id = format!("quick-app-{}", sanitize_id(process_name));
        let mut removed = Vec::new();
        self.rules.retain(|rule| {
            let same_app_rule = rule.id == id
                || (rule.remote.is_none()
                    && rule.process.as_ref().is_some_and(|p| {
                        p.name
                            .as_deref()
                            .is_some_and(|n| n.eq_ignore_ascii_case(process_name))
                            && p.path.is_none()
                            && p.bundle_id.is_none()
                            && p.team_id.is_none()
                            && p.signing_id.is_none()
                            && p.requirement.is_none()
                    })
                    && rule.action != action);
            if same_app_rule {
                removed.push(rule.id.clone());
                false
            } else {
                true
            }
        });
        self.rules.push(Rule {
            id,
            enabled: true,
            action,
            direction: Direction::Both,
            priority: Priority::High,
            comment: Some(format!("all traffic for {process_name}")),
            process: Some(ProcessMatcher {
                name: Some(process_name.to_string()),
                ..Default::default()
            }),
            remote: None,
        });
        removed
    }

    /// Add a rule, displacing lower-priority rules that cover the same
    /// process/remote identity and direction. Returns the displaced rules for
    /// audit.
    ///
    /// This mirrors `_registerRule:asBeingDisplacedByPriorityOfRule:`: raising
    /// priority evicts weaker rules from the set instead of leaving them to be
    /// outvoted at evaluation time.
    pub fn insert_with_displacement(&mut self, rule: Rule) -> Vec<Rule> {
        let displaced = self.would_displace(&rule);
        self.rules
            .retain(|existing| !displaced.iter().any(|gone| gone.id == existing.id));
        self.rules.push(rule);
        displaced
    }

    /// The rules `insert_with_displacement` would evict, without changing
    /// anything. Editors use this to preview the effect before committing.
    pub fn would_displace(&self, rule: &Rule) -> Vec<Rule> {
        self.rules
            .iter()
            .filter(|existing| {
                existing.id != rule.id
                    && existing.process == rule.process
                    && existing.remote == rule.remote
                    && existing.direction == rule.direction
                    && existing.priority < rule.priority
            })
            .cloned()
            .collect()
    }

    /// Structured validation: malformed rules are errors, rules that cannot
    /// behave as written on this build are warnings.
    pub fn lint(&self) -> Vec<Issue> {
        let mut issues = Vec::new();
        let mut push = |severity, rule_id: Option<&str>, message: String| {
            issues.push(Issue {
                severity,
                rule_id: rule_id.map(str::to_string),
                message,
            })
        };

        if self.version != SUPPORTED_VERSION {
            push(
                Severity::Error,
                None,
                format!(
                    "unsupported rule-file version {} (this build understands {SUPPORTED_VERSION})",
                    self.version
                ),
            );
        }
        if self.default_action.is_presentation_only() {
            push(
                Severity::Warning,
                None,
                format!(
                    "default action '{}' is not implemented by this build and behaves like allow",
                    self.default_action.as_str()
                ),
            );
        }

        let mut seen = std::collections::HashSet::new();
        for rule in &self.rules {
            let id = Some(rule.id.as_str());
            if rule.id.trim().is_empty() {
                push(Severity::Error, id, "a rule has an empty id".to_string());
            } else if !seen.insert(rule.id.clone()) {
                push(
                    Severity::Error,
                    id,
                    format!("duplicate rule id '{}'", rule.id),
                );
            }
            if rule.is_catch_all() {
                push(
                    Severity::Warning,
                    id,
                    format!(
                        "rule '{}' has no matchers and matches every connection",
                        rule.id
                    ),
                );
            }
            if rule.enabled && rule.action.is_presentation_only() {
                push(
                    Severity::Warning,
                    id,
                    format!(
                        "rule '{}' uses '{}', which this build does not implement (treated as allow)",
                        rule.id,
                        rule.action.as_str()
                    ),
                );
            }
            if let Some(process) = &rule.process {
                for (label, value) in [
                    ("name", &process.name),
                    ("path", &process.path),
                    ("bundle_id", &process.bundle_id),
                    ("team_id", &process.team_id),
                    ("signing_id", &process.signing_id),
                    ("requirement", &process.requirement),
                ] {
                    if value.as_deref().is_some_and(|v| v.trim().is_empty()) {
                        push(
                            Severity::Error,
                            id,
                            format!("rule '{}' has an empty process {label}", rule.id),
                        );
                    }
                }
            }
            if let Some(remote) = &rule.remote {
                if let Some(cidr) = &remote.ip {
                    if parse_cidr(cidr).is_none() {
                        push(
                            Severity::Error,
                            id,
                            format!("rule '{}' has invalid ip/cidr '{cidr}'", rule.id),
                        );
                    }
                }
                match remote.port {
                    Some(PortSpec::Range(lo, hi)) if lo > hi => push(
                        Severity::Error,
                        id,
                        format!("rule '{}' has inverted port range {lo}-{hi}", rule.id),
                    ),
                    Some(PortSpec::Single(0)) | Some(PortSpec::Range(0, _)) => push(
                        Severity::Error,
                        id,
                        format!(
                            "rule '{}' uses port 0, which never carries traffic",
                            rule.id
                        ),
                    ),
                    _ => {}
                }
                match &remote.host {
                    Some(HostPattern::Exact(value)) | Some(HostPattern::Suffix(value))
                        if HostPattern::suffix_base(value).trim().is_empty() =>
                    {
                        push(
                            Severity::Error,
                            id,
                            format!("rule '{}' has an empty host pattern", rule.id),
                        )
                    }
                    Some(HostPattern::Exact(_)) | Some(HostPattern::Suffix(_)) => push(
                        Severity::Warning,
                        id,
                        format!(
                            "rule '{}' matches on hostname, which the socket table does not \
                             report; it only matches connections whose hostname is known",
                            rule.id
                        ),
                    ),
                    _ => {}
                }
            }
        }

        // Equal-rank rules that cover exactly the same traffic but disagree.
        for (index, first) in self.rules.iter().enumerate() {
            for second in &self.rules[index + 1..] {
                if first.enabled
                    && second.enabled
                    && first.priority == second.priority
                    && first.direction == second.direction
                    && first.process == second.process
                    && first.remote == second.remote
                    && first.action != second.action
                {
                    let winner =
                        if first.action.restrictiveness() >= second.action.restrictiveness() {
                            first
                        } else {
                            second
                        };
                    push(
                        Severity::Warning,
                        Some(second.id.as_str()),
                        format!(
                            "rules '{}' and '{}' cover the same traffic at the same priority \
                             with different actions; '{}' ({}) wins",
                            first.id,
                            second.id,
                            winner.id,
                            winner.action.as_str()
                        ),
                    );
                }
            }
        }
        issues
    }

    /// Every finding as a human-readable line. Kept for callers that only
    /// need text; use [`RuleSet::lint`] to tell errors from warnings.
    pub fn validate(&self) -> Vec<String> {
        self.lint().into_iter().map(|issue| issue.message).collect()
    }

    /// True when [`RuleSet::lint`] reports at least one error.
    pub fn has_errors(&self) -> bool {
        self.lint()
            .iter()
            .any(|issue| issue.severity == Severity::Error)
    }
}

fn sanitize_id(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' {
                c
            } else {
                '-'
            }
        })
        .collect()
}

/// `lsof` truncated command names to nine characters before rustwall asked it
/// for full names, and quick rules captured those truncated names. A plain
/// (non-glob) name of exactly that length therefore also matches as a prefix,
/// so rules written against older snapshots keep working.
const LEGACY_LSOF_NAME_LEN: usize = 9;

fn name_matches(pattern: &str, actual: &str) -> bool {
    if pattern.contains(['*', '?']) {
        // Command names may carry suffixes such as "(Renderer)".
        return glob_match(&pattern.to_ascii_lowercase(), &actual.to_ascii_lowercase());
    }
    if actual.eq_ignore_ascii_case(pattern) {
        return true;
    }
    pattern.chars().count() == LEGACY_LSOF_NAME_LEN
        && actual.len() > pattern.len()
        && actual.is_char_boundary(pattern.len())
        && actual[..pattern.len()].eq_ignore_ascii_case(pattern)
}

/// True when the rule targets exactly this connection's process, destination,
/// protocol and direction.
fn same_scope(rule: &Rule, conn: &Connection) -> bool {
    let process_matches = rule.process.as_ref().is_some_and(|process| {
        process
            .name
            .as_ref()
            .is_some_and(|name| name.eq_ignore_ascii_case(&conn.process_name))
            && process.path.is_none()
            && process.bundle_id.is_none()
            && process.team_id.is_none()
            && process.signing_id.is_none()
            && process.requirement.is_none()
    });
    let remote_matches = rule.remote.as_ref().is_some_and(|remote| {
        remote.host.is_none()
            && remote.ip.as_deref() == Some(conn.remote_ip.as_str())
            && matches!(remote.port, Some(PortSpec::Single(port)) if port == conn.effective_port())
            && match remote.protocol {
                None | Some(Protocol::Any) => true,
                Some(protocol) => protocol == conn.protocol,
            }
    });
    process_matches && remote_matches && rule.direction.overlaps(conn.direction)
}

/// Wildcard match supporting `*` (any run) and `?` (single Unicode scalar).
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut mark) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            pi += 1;
            mark = ti;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Expand an IPv4 wildcard such as `10.0.*.*` into (network, prefix).
/// Mirrors `ODIPAddressRange _cidrStringFromIPv4WildcardString:`.
fn parse_wildcard(spec: &str) -> Option<(std::net::IpAddr, u8)> {
    let octets: Vec<&str> = spec.split('.').collect();
    if octets.len() != 4 {
        return None;
    }
    let mut literal = 0usize;
    for octet in &octets {
        if *octet == "*" {
            break;
        }
        octet.parse::<u8>().ok()?;
        literal += 1;
    }
    if octets[literal..].iter().any(|octet| *octet != "*") {
        return None;
    }
    if literal == 4 {
        return None;
    }
    let mut text = String::new();
    for (index, octet) in octets.iter().enumerate() {
        if index > 0 {
            text.push('.');
        }
        text.push_str(if index < literal { octet } else { "0" });
    }
    Some((text.parse().ok()?, (literal * 8) as u8))
}

fn parse_cidr(spec: &str) -> Option<(std::net::IpAddr, u8)> {
    if spec.contains('*') {
        return parse_wildcard(spec);
    }
    let (addr, prefix) = match spec.split_once('/') {
        Some((addr, prefix)) => (addr, Some(prefix.parse::<u8>().ok()?)),
        None => (spec, None),
    };
    let ip: std::net::IpAddr = addr.trim().parse().ok()?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    match prefix {
        // Out-of-range prefixes are rejected, not clamped: `/33` is a typo,
        // and silently reading it as `/32` changes what the rule means.
        Some(prefix) if prefix > max => None,
        Some(prefix) => Some((ip, prefix)),
        None => Some((ip, max)),
    }
}

/// True when `spec` is an address, CIDR block or IPv4 wildcard this engine
/// understands. Editors use it to validate input before saving.
pub fn is_valid_ip_spec(spec: &str) -> bool {
    parse_cidr(spec).is_some()
}

/// Normalize IPv4-mapped IPv6 addresses (`::ffff:1.2.3.4`) to plain IPv4 so
/// dual-stack sockets match IPv4 rules and emit IPv4 `pf` rules.
pub fn normalize_ip(ip: std::net::IpAddr) -> std::net::IpAddr {
    match ip {
        std::net::IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(std::net::IpAddr::V4)
            .unwrap_or(std::net::IpAddr::V6(v6)),
        v4 => v4,
    }
}

pub fn cidr_match(spec: &str, candidate: &str) -> bool {
    let Some((net, prefix)) = parse_cidr(spec) else {
        return false;
    };
    let Ok(candidate) = candidate.parse::<std::net::IpAddr>() else {
        return false;
    };
    let candidate = normalize_ip(candidate);
    let (net, prefix) = match net {
        std::net::IpAddr::V6(v6) if prefix >= 96 => match v6.to_ipv4_mapped() {
            Some(v4) => (std::net::IpAddr::V4(v4), prefix - 96),
            None => (std::net::IpAddr::V6(v6), prefix),
        },
        other => (other, prefix),
    };
    if net.is_ipv4() != candidate.is_ipv4() {
        return false;
    }
    let to_u128 = |ip: std::net::IpAddr| -> u128 {
        match ip {
            std::net::IpAddr::V4(v4) => u32::from(v4) as u128,
            std::net::IpAddr::V6(v6) => u128::from(v6),
        }
    };
    if prefix == 0 {
        return true;
    }
    let bits = if net.is_ipv4() { 32 } else { 128 };
    let mask: u128 = if prefix >= bits {
        u128::MAX
    } else {
        u128::MAX << (bits - prefix)
    };
    (to_u128(net) & mask) == (to_u128(candidate) & mask)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conn(ip: &str, port: u16, host: Option<&str>, name: &str) -> Connection {
        Connection {
            pid: 42,
            process_name: name.to_string(),
            process_path: Some(format!("/Applications/{name}.app/Contents/MacOS/{name}")),
            signing: None,
            protocol: Protocol::Tcp,
            direction: Direction::Outgoing,
            remote_host: host.map(str::to_string),
            remote_ip: ip.to_string(),
            remote_port: port,
            local_port: None,
        }
    }

    fn rule(id: &str, action: Action, priority: Priority) -> Rule {
        Rule {
            id: id.to_string(),
            enabled: true,
            action,
            direction: Direction::Both,
            priority,
            comment: None,
            process: None,
            remote: None,
        }
    }

    #[test]
    fn glob_matches_paths() {
        assert!(glob_match(
            "/Applications/*/Contents/MacOS/*",
            "/Applications/Safari.app/Contents/MacOS/Safari"
        ));
        assert!(!glob_match("/Applications/*", "/usr/bin/curl"));
        assert!(glob_match("a?c", "abc"));
    }

    #[test]
    fn host_suffix_matches_subdomains_and_base() {
        let p = HostPattern::Suffix("*.example.com".into());
        assert!(p.matches("api.example.com"));
        assert!(p.matches("example.com"));
        assert!(!p.matches("evil-example.com"));
    }

    #[test]
    fn cidr_matches() {
        assert!(cidr_match("10.0.0.0/8", "10.1.2.3"));
        assert!(!cidr_match("10.0.0.0/8", "11.1.2.3"));
        assert!(cidr_match("192.168.1.5", "192.168.1.5"));
        assert!(cidr_match("2001:db8::/32", "2001:db8::1"));
        // Wildcard form used by the reference product's endpoint editor.
        assert!(cidr_match("10.0.*.*", "10.0.5.7"));
        assert!(!cidr_match("10.0.*.*", "10.1.5.7"));
        assert!(cidr_match("*.*.*.*", "8.8.8.8"));
    }

    #[test]
    fn higher_priority_wins_regardless_of_order() {
        let mut allow = rule("allow-safari", Action::Allow, Priority::Regular);
        allow.process = Some(ProcessMatcher {
            name: Some("Safari".into()),
            ..Default::default()
        });
        let mut deny = rule("deny-all", Action::Deny, Priority::High);
        deny.remote = Some(RemoteMatcher {
            port: Some(PortSpec::Single(443)),
            ..Default::default()
        });

        let set = RuleSet {
            rules: vec![allow, deny],
            ..Default::default()
        };
        let verdict = set.evaluate(&conn("1.2.3.4", 443, None, "Safari"));
        assert_eq!(verdict.action, Action::Deny);
        assert_eq!(verdict.rule_id.as_deref(), Some("deny-all"));
    }

    #[test]
    fn specificity_breaks_priority_ties() {
        let broad = rule("deny-broad", Action::Deny, Priority::Regular);
        let mut narrow = rule("allow-narrow", Action::Allow, Priority::Regular);
        narrow.remote = Some(RemoteMatcher {
            host: Some(HostPattern::Exact("ok.test".into())),
            ..Default::default()
        });

        let set = RuleSet {
            rules: vec![broad, narrow],
            ..Default::default()
        };
        let verdict = set.evaluate(&conn("1.2.3.4", 443, Some("ok.test"), "curl"));
        assert_eq!(verdict.action, Action::Allow);
        assert_eq!(verdict.rule_id.as_deref(), Some("allow-narrow"));
    }

    #[test]
    fn default_action_applies_when_nothing_matches() {
        let set = RuleSet {
            default_action: Action::Deny,
            ..Default::default()
        };
        let verdict = set.evaluate(&conn("1.2.3.4", 443, None, "curl"));
        assert_eq!(verdict.action, Action::Deny);
        assert_eq!(verdict.rule_id, None);
    }

    #[test]
    fn validate_flags_catch_all_and_bad_cidr() {
        let mut bad = rule("bad", Action::Deny, Priority::Regular);
        bad.remote = Some(RemoteMatcher {
            ip: Some("not-a-cidr".into()),
            ..Default::default()
        });
        let set = RuleSet {
            rules: vec![rule("catch-all", Action::Allow, Priority::Regular), bad],
            ..Default::default()
        };
        let problems = set.validate();
        assert!(problems.iter().any(|p| p.contains("no matchers")));
        assert!(problems.iter().any(|p| p.contains("invalid ip/cidr")));
    }

    #[test]
    fn team_id_matching_uses_signing_identity() {
        let mut signed = conn("1.2.3.4", 443, None, "Safari");
        signed.signing = Some(SigningInfo {
            identifier: Some("com.apple.Safari".into()),
            team_id: Some("APPLE".into()),
            ..Default::default()
        });
        let mut team_rule = rule("deny-team", Action::Deny, Priority::High);
        team_rule.process = Some(ProcessMatcher {
            team_id: Some("APPLE".into()),
            ..Default::default()
        });

        let set = RuleSet {
            rules: vec![team_rule.clone()],
            ..Default::default()
        };
        assert_eq!(set.evaluate(&signed).action, Action::Deny);

        let mut stranger = conn("1.2.3.4", 443, None, "curl");
        stranger.signing = Some(SigningInfo {
            identifier: Some("curl".into()),
            team_id: Some("OTHER".into()),
            ..Default::default()
        });
        let set = RuleSet {
            rules: vec![team_rule],
            default_action: Action::Allow,
            ..Default::default()
        };
        assert_eq!(set.evaluate(&stranger).action, Action::Allow);
    }

    #[test]
    fn requirement_string_must_be_evaluated_and_true() {
        let mut conn_ok = conn("1.2.3.4", 443, None, "app");
        let mut requirements = std::collections::BTreeMap::new();
        requirements.insert("anchor apple generic".to_string(), true);
        conn_ok.signing = Some(SigningInfo {
            requirements,
            ..Default::default()
        });

        let mut req_rule = rule("req", Action::Allow, Priority::High);
        req_rule.process = Some(ProcessMatcher {
            requirement: Some("anchor apple generic".into()),
            ..Default::default()
        });
        let set = RuleSet {
            rules: vec![req_rule.clone()],
            default_action: Action::Deny,
            ..Default::default()
        };
        assert_eq!(set.evaluate(&conn_ok).action, Action::Allow);

        // Same rule, but the requirement was never evaluated for this process.
        let mut unknown = conn("1.2.3.4", 443, None, "other");
        unknown.signing = Some(SigningInfo::default());
        let set = RuleSet {
            rules: vec![req_rule],
            default_action: Action::Deny,
            ..Default::default()
        };
        assert_eq!(set.evaluate(&unknown).action, Action::Deny);
    }

    #[test]
    fn higher_priority_rule_displaces_weaker_rule_with_same_scope() {
        let mut base = rule("base", Action::Allow, Priority::Regular);
        base.remote = Some(RemoteMatcher {
            host: Some(HostPattern::Exact("a.test".into())),
            ..Default::default()
        });
        let mut stronger = rule("stronger", Action::Deny, Priority::High);
        stronger.remote = base.remote.clone();

        let mut set = RuleSet {
            rules: vec![base.clone()],
            ..Default::default()
        };
        let displaced = set.insert_with_displacement(stronger);
        assert_eq!(displaced.len(), 1);
        assert_eq!(displaced[0].id, "base");
        assert_eq!(set.rules.len(), 1);
        assert_eq!(set.rules[0].id, "stronger");
    }

    #[test]
    fn equal_priority_does_not_displace() {
        let mut first = rule("first", Action::Allow, Priority::High);
        first.remote = Some(RemoteMatcher {
            port: Some(PortSpec::Single(443)),
            ..Default::default()
        });
        let mut second = rule("second", Action::Deny, Priority::High);
        second.remote = first.remote.clone();

        let mut set = RuleSet {
            rules: vec![first],
            ..Default::default()
        };
        let displaced = set.insert_with_displacement(second);
        assert!(displaced.is_empty());
        assert_eq!(set.rules.len(), 2);
    }

    #[test]
    fn requirements_are_collected_before_the_first_scan() {
        let mut enabled = rule("with-requirement", Action::Deny, Priority::High);
        enabled.process = Some(ProcessMatcher {
            requirement: Some("anchor apple".to_string()),
            ..Default::default()
        });
        let mut disabled = rule("disabled", Action::Deny, Priority::High);
        disabled.enabled = false;
        disabled.process = Some(ProcessMatcher {
            requirement: Some("ignored".to_string()),
            ..Default::default()
        });

        let set = RuleSet {
            rules: vec![enabled, disabled],
            ..Default::default()
        };
        assert_eq!(required_patterns(&set), vec!["anchor apple".to_string()]);
    }

    #[test]
    fn allow_after_block_flips_the_verdict() {
        let conn = conn("1.2.3.4", 443, None, "curl");
        let mut set = RuleSet::default();

        set.set_decision_for(&conn, Action::Deny);
        assert_eq!(set.evaluate(&conn).action, Action::Deny);

        let removed = set.set_decision_for(&conn, Action::Allow);
        assert_eq!(removed.len(), 1, "the conflicting deny is replaced");
        assert_eq!(set.evaluate(&conn).action, Action::Allow);
        assert_eq!(set.rules.len(), 1, "no duplicate rules accumulate");
    }

    #[test]
    fn repeated_quick_decisions_do_not_accumulate() {
        let conn = conn("1.2.3.4", 443, None, "curl");
        let mut set = RuleSet::default();
        for _ in 0..5 {
            set.set_decision_for(&conn, Action::Deny);
            set.set_decision_for(&conn, Action::Allow);
        }
        assert_eq!(set.rules.len(), 1);
        assert_eq!(set.evaluate(&conn).action, Action::Allow);
    }

    #[test]
    fn quick_decision_leaves_unrelated_rules_alone() {
        let conn = conn("1.2.3.4", 443, None, "curl");
        let mut other = rule("other-app", Action::Deny, Priority::High);
        other.process = Some(ProcessMatcher {
            name: Some("other".into()),
            ..Default::default()
        });
        let mut set = RuleSet {
            rules: vec![other],
            ..Default::default()
        };
        set.set_decision_for(&conn, Action::Allow);
        assert!(set.rules.iter().any(|r| r.id == "other-app"));
        assert_eq!(set.rules.len(), 2);
    }

    #[test]
    fn out_of_range_prefixes_are_rejected() {
        assert!(is_valid_ip_spec("10.0.0.0/32"));
        assert!(!is_valid_ip_spec("10.0.0.0/33"));
        assert!(is_valid_ip_spec("2001:db8::/128"));
        assert!(!is_valid_ip_spec("2001:db8::/129"));
        assert!(!cidr_match("10.0.0.0/33", "10.0.0.0"));
    }

    #[test]
    fn exact_ties_go_to_the_more_restrictive_action() {
        let mut allow = rule("allow", Action::Allow, Priority::High);
        allow.remote = Some(RemoteMatcher {
            port: Some(PortSpec::Single(443)),
            ..Default::default()
        });
        let mut deny = rule("deny", Action::Deny, Priority::High);
        deny.remote = allow.remote.clone();
        let target = conn("1.2.3.4", 443, None, "curl");

        for rules in [vec![allow.clone(), deny.clone()], vec![deny, allow]] {
            let set = RuleSet {
                rules,
                ..Default::default()
            };
            assert_eq!(set.evaluate(&target).action, Action::Deny);
            assert!(set
                .lint()
                .iter()
                .any(|issue| issue.message.contains("same traffic")));
        }
    }

    #[test]
    fn quick_decisions_keep_protocols_apart() {
        let tcp = conn("1.2.3.4", 443, None, "curl");
        let mut udp = tcp.clone();
        udp.protocol = Protocol::Udp;
        let mut set = RuleSet::default();
        set.set_decision_for(&tcp, Action::Deny);
        set.set_decision_for(&udp, Action::Allow);
        assert_eq!(set.rules.len(), 2, "QUIC and TCP decisions are separate");
        assert_eq!(set.evaluate(&tcp).action, Action::Deny);
        assert_eq!(set.evaluate(&udp).action, Action::Allow);
    }

    #[test]
    fn quick_decisions_replace_legacy_ids() {
        let target = conn("1.2.3.4", 443, None, "curl");
        let mut set = RuleSet::default();
        set.set_decision_for(&target, Action::Deny);
        set.rules[0].id = "quick-curl-1.2.3.4-443".to_string();
        set.set_decision_for(&target, Action::Deny);
        assert_eq!(set.rules.len(), 1);
    }

    #[test]
    fn quick_decision_does_not_remove_constrained_user_rules() {
        let target = conn("1.2.3.4", 443, None, "curl");
        let mut signed = rule("signed-curl", Action::Deny, Priority::High);
        signed.process = Some(ProcessMatcher {
            name: Some("curl".into()),
            team_id: Some("TEAM".into()),
            ..Default::default()
        });
        signed.remote = Some(RemoteMatcher {
            ip: Some("1.2.3.4".into()),
            port: Some(PortSpec::Single(443)),
            ..Default::default()
        });
        let mut set = RuleSet {
            rules: vec![signed],
            ..Default::default()
        };
        let removed = set.set_decision_for(&target, Action::Allow);
        assert!(
            removed.is_empty(),
            "a team-scoped rule is not the same scope"
        );
        assert_eq!(set.rules.len(), 2);
    }

    #[test]
    fn displacement_respects_direction() {
        let mut inbound = rule("in", Action::Allow, Priority::Regular);
        inbound.direction = Direction::Incoming;
        inbound.remote = Some(RemoteMatcher {
            port: Some(PortSpec::Single(22)),
            ..Default::default()
        });
        let mut outbound = inbound.clone();
        outbound.id = "out".into();
        outbound.direction = Direction::Outgoing;
        outbound.priority = Priority::High;

        let mut set = RuleSet {
            rules: vec![inbound],
            ..Default::default()
        };
        assert!(set.would_displace(&outbound).is_empty());
        assert!(set.insert_with_displacement(outbound).is_empty());
        assert_eq!(set.rules.len(), 2);
    }

    #[test]
    fn lint_separates_errors_from_warnings() {
        let mut host = rule("host", Action::Deny, Priority::Regular);
        host.remote = Some(RemoteMatcher {
            host: Some(HostPattern::Suffix("*.ads.test".into())),
            ..Default::default()
        });
        let mut notify = rule("notify", Action::Notify, Priority::Regular);
        notify.remote = Some(RemoteMatcher {
            port: Some(PortSpec::Single(0)),
            ..Default::default()
        });
        let set = RuleSet {
            version: 2,
            rules: vec![host, notify],
            ..Default::default()
        };
        let issues = set.lint();
        let errors: Vec<_> = issues
            .iter()
            .filter(|i| i.severity == Severity::Error)
            .collect();
        assert!(errors.iter().any(|i| i.message.contains("version 2")));
        assert!(errors.iter().any(|i| i.message.contains("port 0")));
        assert!(issues
            .iter()
            .any(|i| i.severity == Severity::Warning && i.message.contains("hostname")));
        assert!(issues
            .iter()
            .any(|i| i.severity == Severity::Warning && i.message.contains("does not implement")));
        assert!(set.has_errors());
    }

    #[test]
    fn legacy_truncated_names_still_match() {
        let mut legacy = rule("legacy", Action::Deny, Priority::High);
        legacy.process = Some(ProcessMatcher {
            name: Some("com.apple".into()),
            ..Default::default()
        });
        let set = RuleSet {
            rules: vec![legacy],
            default_action: Action::Allow,
            ..Default::default()
        };
        let full = conn("1.2.3.4", 443, None, "com.apple.WebKit");
        assert_eq!(set.evaluate(&full).action, Action::Deny);
        // Names of any other length stay exact.
        assert!(!name_matches("curl", "curlish"));
        assert!(name_matches("Safari", "safari"));
    }

    #[test]
    fn rule_direction_must_overlap_connection_direction() {
        let mut incoming_only = rule("in", Action::Deny, Priority::High);
        incoming_only.direction = Direction::Incoming;
        incoming_only.remote = Some(RemoteMatcher {
            port: Some(PortSpec::Single(443)),
            ..Default::default()
        });
        let set = RuleSet {
            rules: vec![incoming_only],
            default_action: Action::Allow,
            ..Default::default()
        };
        let mut target = conn("1.2.3.4", 443, None, "curl");
        assert_eq!(set.evaluate(&target).action, Action::Allow);
        target.direction = Direction::Incoming;
        assert_eq!(set.evaluate(&target).action, Action::Deny);
    }

    #[test]
    fn incoming_rules_match_local_service_port() {
        let mut inbound = conn("10.0.0.9", 54_321, None, "sshd");
        inbound.direction = Direction::Incoming;
        inbound.local_port = Some(22);

        let mut ssh_rule = rule("deny-ssh", Action::Deny, Priority::High);
        ssh_rule.direction = Direction::Incoming;
        ssh_rule.remote = Some(RemoteMatcher {
            port: Some(PortSpec::Single(22)),
            ..Default::default()
        });
        let set = RuleSet {
            rules: vec![ssh_rule],
            default_action: Action::Allow,
            ..Default::default()
        };
        assert_eq!(set.evaluate(&inbound).action, Action::Deny);

        let mut quick = RuleSet::default();
        quick.set_decision_for(&inbound, Action::Deny);
        assert_eq!(
            quick.rules[0].remote.as_ref().unwrap().port,
            Some(PortSpec::Single(22))
        );
    }

    #[test]
    fn any_matchers_do_not_inflate_specificity_or_block_none_host() {
        let mut broad = rule("broad-any", Action::Deny, Priority::Regular);
        broad.remote = Some(RemoteMatcher {
            host: Some(HostPattern::Any),
            port: Some(PortSpec::Any),
            protocol: Some(Protocol::Any),
            ..Default::default()
        });
        let mut specific = rule("specific-ip", Action::Allow, Priority::Regular);
        specific.remote = Some(RemoteMatcher {
            ip: Some("1.2.3.4".into()),
            ..Default::default()
        });
        let target = conn("1.2.3.4", 443, None, "curl");
        assert!(broad.matches(&target), "HostPattern::Any matches when host is None");
        let set = RuleSet {
            rules: vec![broad, specific],
            ..Default::default()
        };
        assert_eq!(set.evaluate(&target).action, Action::Allow);
    }

    #[test]
    fn ipv4_mapped_ipv6_matches_ipv4_rules_and_unicode_glob_works() {
        assert!(cidr_match("10.0.0.0/8", "::ffff:10.1.2.3"));
        assert!(cidr_match("1.2.3.4", "::ffff:1.2.3.4"));
        assert!(glob_match("caf?", "café"));
    }
}
