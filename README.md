# rustwall

A per-application macOS firewall and network monitor written in Rust, backed by macOS `pf` (Packet Filter), Security.framework code-signing verification, offline GeoIP/ASN mapping, and an optional loopback DNS blocklist proxy.

---

## Overview

`rustwall` observes the macOS socket table, attributes every active TCP and UDP connection to its owning process and verified code-signing identity, evaluates a prioritized rule set, and enforces `deny` verdicts through a dedicated `pf` anchor.

It ships as both:
- **`rustwall-ui` (`rustwall.app`)** — a native macOS desktop & menu-bar application with live **Monitor Only ↔ Firewall Active** mode switching, an interactive global connection map, per-process traffic analytics, and a visual rule editor.
- **`rustwall` (CLI & LaunchDaemon)** — a lightweight command-line tool and root LaunchDaemon (`com.rustwall.agent`) for continuous `pf` enforcement, rule validation, diagnostics, and loopback DNS filtering.

---

## Features

- **Live Mode Switching (`Monitor Only` ↔ `Firewall Active`)**
  - Switch between observing traffic and enforcing `pf` blocks from the app header, summary panel, or menu-bar icon.
  - First-time activation prompts once via macOS native administrator authorization to install the bundled daemon and configure the `pf` anchor. Subsequent toggles between **Monitor Only** (flushes the `pf` anchor) and **Firewall Active** (re-applies deny rules) are instant and passwordless.
- **Process Attribution & Code-Signing Identity**
  - Resolves owning executables via `libproc` (`proc_pidpath`) and validates code signatures in-process through Apple's `Security.framework` (`SecStaticCodeCreateWithPath`, `SecStaticCodeCheckValidity`, `SecCodeCopySigningInformation`, `SecRequirementCreateWithString`).
  - Supports matching by process name (with `*`/`?` globs), executable path, bundle/signing identifier, Apple Team ID, and full macOS Designated Requirement expressions.
- **Prioritized Rule Engine**
  - Deterministic resolution: highest priority wins (`extra_high` → `high` → `regular` → `internal_high` → `internal`), breaking ties by matcher specificity and then action restrictiveness (`deny` > `ask` > `allow`), independent of file order.
  - Supports exact IPs, CIDR ranges (IPv4 & IPv6, with IPv4-mapped IPv6 normalization), IPv4 wildcards (`10.0.*.*`), single ports and port ranges, TCP/UDP protocols, and incoming/outgoing directions.
  - Includes one-click per-connection **Deny / Allow** and process-wide **Block all / Allow all** actions.
- **Interactive Global Connection Map**
  - Offline Natural Earth basemap with illuminated coastlines and 30° lat/lon graticule.
  - Scroll-to-zoom (`1.0×`–`6.0×`) and drag-to-pan navigation.
  - Verdict-colored glowing arcs (red = Denied, amber = Unconfirmed, emerald = Allowed) with animated packet trails, pulsing radar rings, frosted HUD overlays, and expandable per-country connection clusters.
  - Uses local DB-IP Lite country and ASN CSV databases — no IP address ever leaves your machine.
- **Per-Process Bandwidth & Live Throughput**
  - Reads per-process cumulative byte counters via `nettop`, displaying live ↓/↑ transfer rates, a 6-minute throughput sparkline, and top processes/destinations/countries.
- **Loopback DNS Blocklist Proxy (`rw-dns`)**
  - Optional local DNS forwarder that answers `NXDOMAIN` for blocklisted domains (supports hosts files, bare domains, `*.domain` wildcards, and Adblock `||domain^` syntax while ignoring `@@` exception rules and URL-path rules).
  - Bounded worker pool with upstream transaction/question validation and EDNS0-aware TCP fallback.

---

## Architecture

| Crate | Responsibility |
|---|---|
| [`rw-core`](crates/rw-core) | Rule model, priority/specificity evaluation, CIDR & Unicode glob matching, flow tracking (`FlowTable`), validation/linting, and crash-safe atomic file I/O |
| [`rw-proc`](crates/rw-proc) | Live socket snapshots (`lsof`), executable path resolution (`libproc`), in-process `Security.framework` signature & requirement checks, and `nettop` traffic sampling |
| [`rw-enforce`](crates/rw-enforce) | `pf` anchor rule generation, syntax preflight (`pfctl -n`), directional state killing (`pfctl -k`), status inspection, and anchor flushing |
| [`rw-dns`](crates/rw-dns) | Hosts/Adblock list parser and bounded-pool loopback DNS proxy |
| [`rw-geo`](crates/rw-geo) | Offline IPv4/IPv4-mapped country & ASN lookup (DB-IP Lite CSV) and Natural Earth country centroids |
| [`rw-cli`](crates/rw-cli) | The `rustwall` CLI and LaunchDaemon (`check`, `enforce`, `watch`, `status`, `dns`, `validate`) |
| [`rw-ui`](crates/rw-ui) | Native macOS desktop & menu-bar GUI (`eframe` / `egui`) |

---

## Getting Started

### Prerequisites

- macOS 11.0+ (Apple Silicon or Intel)
- Rust toolchain (`cargo`, `rustc`)

### Build & Test

```bash
cargo build --release
cargo test --workspace
```

### Package & Launch the macOS App

```bash
bash ./scripts/package-app.sh
open dist/rustwall.app
```

`package-app.sh` builds both `rustwall-ui` and `rustwall` in release mode, bundles them into `dist/rustwall.app`, and applies an ad-hoc signature for local execution.

### Optional: Offline GeoIP & ASN Data (for the Map Tab)

No IP lookups are ever sent to third-party servers. To populate country locations and ASN/organization names on the Map tab, download the free DB-IP Lite CSVs once:

```bash
bash ./scripts/fetch-geo.sh
```

Files are saved to `~/.rustwall/dbip-country-lite.csv` and `~/.rustwall/dbip-asn-lite.csv`.

---

## CLI Usage

```bash
# Evaluate live connections against a rule set
./target/release/rustwall check --rules rules.example.json
./target/release/rustwall check --rules rules.example.json --json

# Validate a rule file (errors vs warnings)
./target/release/rustwall validate --rules rules.example.json

# Preview generated pf rules (dry-run by default)
./target/release/rustwall enforce --rules rules.example.json

# Apply pf rules once (requires root)
sudo ./target/release/rustwall enforce --rules rules.example.json --apply

# Inspect pf status, anchor reference, and daemon health report
sudo ./target/release/rustwall status

# Continuous monitor/enforcer with hot rule reload and flow state persistence
sudo ./target/release/rustwall watch \
  --rules /usr/local/etc/rustwall/rules.json \
  --state /var/db/rustwall/state.json \
  --status-file /var/db/rustwall/status.json \
  --interval 2 \
  --enforce
```

### Manual LaunchDaemon Setup (Optional)

You can enable the daemon directly from the app by clicking **Firewall Active**, or install it manually:

```bash
# 1. Reference the rustwall anchor in /etc/pf.conf (backs up pf.conf and runs a loopback packet proof)
sudo ./scripts/install-anchor.sh

# 2. Install the binary, user-writable rules directory, and LaunchDaemon
sudo install -d /usr/local/libexec /var/db/rustwall
sudo install -d -o "$USER" /usr/local/etc/rustwall
sudo install -m 755 target/release/rustwall /usr/local/libexec/rustwall
sudo install -m 644 -o "$USER" rules.example.json /usr/local/etc/rustwall/rules.json
sudo install -m 644 packaging/com.rustwall.agent.plist /Library/LaunchDaemons/
sudo launchctl bootstrap system /Library/LaunchDaemons/com.rustwall.agent.plist
```

To uninstall:

```bash
sudo launchctl bootout system/com.rustwall.agent
sudo rm -f /Library/LaunchDaemons/com.rustwall.agent.plist /var/db/rustwall/status.json
sudo ./scripts/install-anchor.sh --uninstall
```

### Loopback DNS Blocklist Proxy

```bash
bash ./scripts/fetch-blocklists.sh
./target/release/rustwall dns \
  --list ~/.rustwall/blocklists/stevenblack.txt \
  --listen 127.0.0.1:5300 \
  --upstream 1.1.1.1:53
```

---

## Rule Schema

```json
{
  "version": 1,
  "enforcing": true,
  "default_action": "ask",
  "rules": [
    {
      "id": "deny-by-requirement",
      "enabled": true,
      "action": "deny",
      "direction": "outgoing",
      "priority": "high",
      "comment": "Block a signed app to a specific subnet on port 443",
      "process": {
        "name": "ExampleApp*",
        "path": "/Applications/*/Contents/MacOS/*",
        "bundle_id": "com.example.app",
        "team_id": "ABCDE12345",
        "requirement": "anchor apple generic and certificate leaf[subject.OU] = \"ABCDE12345\""
      },
      "remote": {
        "ip": "10.0.*.*",
        "port": { "single": 443 },
        "protocol": "tcp"
      }
    }
  ]
}
```

---

## Safety Model & Known Limitations

- **Snapshot-based enforcement, not inline interception:** `rustwall` evaluates the live socket table on a polling interval and enforces blocks via `pf`. Connections that open and close between polls are not intercepted, and there is no connect-time blocking prompt (which on macOS requires an Apple-granted `NEFilterDataProvider` entitlement).
- **Destination-level `pf` rules:** Because `pf` cannot filter by process directly, denied connections are enforced as directional IP/port blocks in the `rustwall` anchor. Outgoing blocks use `block return` for immediate failure; incoming blocks drop silently and are keyed on the local service port.
- **Validated `pf` generation:** All IPs are parsed as `IpAddr` (and IPv4-mapped IPv6 addresses are normalized to IPv4), anchor names are strictly restricted to `[A-Za-z0-9_-]`, and every generated plan is syntax-checked with `pfctl -n -f -` before loading.
- **Crash-safe configuration writes:** Rule and state files are written exclusively to sibling temporary files, synced, and atomically renamed; unreadable files are quarantined as `<file>.corrupt-<epoch>` rather than overwritten.
- **Socket-table hostnames:** The kernel socket table reports IP addresses rather than DNS hostnames. Prefer IP/CIDR rules for `pf` enforcement, or pair with `rustwall dns` for domain-level blocking.

---

## Third-Party Data & Licenses

- **IP Geolocation & ASN:** [DB-IP Lite](https://db-ip.com) (CC BY 4.0) — fetched explicitly by the user via `scripts/fetch-geo.sh`.
- **Map Basemap & Country Centroids:** [Natural Earth](https://www.naturalearthdata.com/) (Public Domain).
- **Optional DNS Blocklists:** [StevenBlack](https://github.com/StevenBlack/hosts) (MIT), [OISD](https://oisd.nl), [1Hosts](https://github.com/badmojr/1Hosts).

---

## License

Dual-licensed under either of:

- Apache License, Version 2.0
- MIT License

at your option.
