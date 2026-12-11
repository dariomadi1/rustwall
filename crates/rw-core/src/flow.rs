//! Connection flow tracking.
//!
//! `pf` is stateless for UDP, and UDP sockets disappear from the system socket
//! table as soon as the owning process stops using them, so a snapshot alone
//! makes UDP verdicts flap. This table keeps a flow alive for a protocol-specific
//! grace period after it was last observed, and reports start/end transitions so
//! callers can log or act on them.

use crate::{Connection, Direction, Protocol, SigningInfo};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

fn default_tcp_ttl() -> u64 {
    15
}

fn default_udp_ttl() -> u64 {
    60
}

fn default_direction() -> Direction {
    Direction::Outgoing
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FlowKey {
    pub pid: u32,
    pub protocol: Protocol,
    #[serde(default = "default_direction")]
    pub direction: Direction,
    pub remote_ip: String,
    pub remote_port: u16,
    #[serde(default)]
    pub local_port: Option<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Flow {
    pub key: FlowKey,
    pub process_name: String,
    #[serde(default)]
    pub process_path: Option<String>,
    #[serde(default)]
    pub signing: Option<SigningInfo>,
    /// Direction inferred when the flow was observed. Older state files lack
    /// it and default to outgoing, which is what every flow used to be.
    #[serde(default = "default_direction")]
    pub direction: Direction,
    #[serde(default)]
    pub remote_host: Option<String>,
    #[serde(default)]
    pub local_port: Option<u16>,
    pub first_seen: u64,
    pub last_seen: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FlowDelta {
    pub started: Vec<FlowKey>,
    pub ended: Vec<FlowKey>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowTable {
    #[serde(default)]
    pub flows: Vec<Flow>,
    #[serde(default = "default_tcp_ttl")]
    pub tcp_ttl_secs: u64,
    #[serde(default = "default_udp_ttl")]
    pub udp_ttl_secs: u64,
}

impl Default for FlowTable {
    fn default() -> Self {
        Self {
            flows: Vec::new(),
            tcp_ttl_secs: default_tcp_ttl(),
            udp_ttl_secs: default_udp_ttl(),
        }
    }
}

impl FlowTable {
    /// How long a flow survives after it was last seen.
    pub fn ttl_for(&self, protocol: Protocol) -> u64 {
        match protocol {
            Protocol::Udp => self.udp_ttl_secs,
            _ => self.tcp_ttl_secs,
        }
    }

    /// Merge one snapshot into the table, returning what started and what ended.
    pub fn observe(&mut self, connections: &[Connection], now: u64) -> FlowDelta {
        let mut existing: HashMap<FlowKey, Flow> = self
            .flows
            .drain(..)
            .map(|flow| (flow.key.clone(), flow))
            .collect();
        let mut started = Vec::new();

        for conn in connections {
            let key = FlowKey {
                pid: conn.pid,
                protocol: conn.protocol,
                direction: conn.direction,
                remote_ip: conn.remote_ip.clone(),
                remote_port: conn.remote_port,
                local_port: if conn.direction == Direction::Incoming {
                    conn.local_port
                } else {
                    None
                },
            };
            match existing.get_mut(&key) {
                Some(flow) => {
                    flow.last_seen = now;
                    flow.process_name = conn.process_name.clone();
                    if conn.process_path.is_some() {
                        flow.process_path = conn.process_path.clone();
                    }
                    if conn.signing.is_some() {
                        flow.signing = conn.signing.clone();
                    }
                    if conn.direction != Direction::Both {
                        flow.direction = conn.direction;
                    }
                    if conn.remote_host.is_some() {
                        flow.remote_host = conn.remote_host.clone();
                    }
                    if conn.local_port.is_some() {
                        flow.local_port = conn.local_port;
                    }
                }
                None => {
                    started.push(key.clone());
                    existing.insert(
                        key.clone(),
                        Flow {
                            key,
                            process_name: conn.process_name.clone(),
                            process_path: conn.process_path.clone(),
                            signing: conn.signing.clone(),
                            direction: conn.direction,
                            remote_host: conn.remote_host.clone(),
                            local_port: conn.local_port,
                            first_seen: now,
                            last_seen: now,
                        },
                    );
                }
            }
        }

        let mut ended = Vec::new();
        for (key, flow) in existing {
            if now.saturating_sub(flow.last_seen) <= self.ttl_for(flow.key.protocol) {
                self.flows.push(flow);
            } else {
                ended.push(key);
            }
        }
        self.flows.sort_by(|a, b| {
            a.key
                .remote_ip
                .cmp(&b.key.remote_ip)
                .then(a.key.remote_port.cmp(&b.key.remote_port))
                .then(a.key.pid.cmp(&b.key.pid))
        });
        FlowDelta { started, ended }
    }

    /// Flows still inside their grace period, as evaluable connections.
    pub fn active_connections(&self, now: u64) -> Vec<Connection> {
        self.flows
            .iter()
            .filter(|flow| now.saturating_sub(flow.last_seen) <= self.ttl_for(flow.key.protocol))
            .map(|flow| Connection {
                pid: flow.key.pid,
                process_name: flow.process_name.clone(),
                process_path: flow.process_path.clone(),
                signing: flow.signing.clone(),
                protocol: flow.key.protocol,
                direction: flow.direction,
                remote_host: flow.remote_host.clone(),
                remote_ip: flow.key.remote_ip.clone(),
                remote_port: flow.key.remote_port,
                local_port: flow.local_port,
            })
            .collect()
    }

    pub fn load(path: &str) -> Result<Self, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read state '{path}': {e}"))?;
        match serde_json::from_str(&text) {
            Ok(table) => Ok(table),
            Err(error) => {
                // Keep the unreadable file instead of crash-looping on it.
                crate::atomic::quarantine(path);
                Err(format!("cannot parse state '{path}': {error}"))
            }
        }
    }

    pub fn save(&self, path: &str) -> Result<(), String> {
        let text = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        crate::atomic::write_atomic(path, text.as_bytes())
            .map_err(|e| format!("cannot write state '{path}': {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conn(protocol: Protocol, port: u16) -> Connection {
        Connection {
            pid: 7,
            process_name: "dns".into(),
            process_path: Some("/usr/sbin/dns".into()),
            signing: None,
            protocol,
            direction: Direction::Outgoing,
            remote_host: None,
            remote_ip: "9.9.9.9".into(),
            remote_port: port,
            local_port: Some(50_000),
        }
    }

    #[test]
    fn observe_reports_start_then_keeps_flow() {
        let mut table = FlowTable::default();
        let delta = table.observe(&[conn(Protocol::Tcp, 443)], 100);
        assert_eq!(delta.started.len(), 1);
        assert_eq!(delta.ended.len(), 0);

        let delta = table.observe(&[conn(Protocol::Tcp, 443)], 105);
        assert!(delta.started.is_empty(), "same flow must not restart");
        assert_eq!(table.active_connections(105).len(), 1);
    }

    #[test]
    fn udp_outlives_tcp_after_disappearing() {
        let mut table = FlowTable::default();
        table.observe(&[conn(Protocol::Udp, 53), conn(Protocol::Tcp, 443)], 0);
        // Neither appears in the new snapshot.
        let delta = table.observe(&[], 20);
        let active = table.active_connections(20);
        assert_eq!(
            active.len(),
            1,
            "tcp (ttl 15) expires, udp (ttl 60) survives"
        );
        assert_eq!(active[0].protocol, Protocol::Udp);
        assert_eq!(delta.ended.len(), 1);
    }

    #[test]
    fn flow_expires_after_udp_ttl() {
        let mut table = FlowTable::default();
        table.observe(&[conn(Protocol::Udp, 53)], 0);
        table.observe(&[], 61);
        assert!(table.active_connections(61).is_empty());
    }

    #[test]
    fn active_connections_preserve_identity() {
        let mut table = FlowTable::default();
        table.observe(&[conn(Protocol::Tcp, 443)], 10);
        let active = table.active_connections(11);
        assert_eq!(active[0].process_path.as_deref(), Some("/usr/sbin/dns"));
        assert_eq!(active[0].remote_port, 443);
        assert_eq!(active[0].local_port, Some(50_000));
    }

    #[test]
    fn active_connections_preserve_direction() {
        let mut table = FlowTable::default();
        let mut inbound = conn(Protocol::Tcp, 51_000);
        inbound.direction = Direction::Incoming;
        table.observe(&[inbound], 10);
        assert_eq!(
            table.active_connections(11)[0].direction,
            Direction::Incoming
        );
    }
}
