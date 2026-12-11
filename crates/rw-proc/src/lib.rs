//! Process attribution for active network connections.
//!
//! `snapshot()` reads the system socket table via `lsof -F` (machine-readable
//! field output) and resolves each owning PID to an executable path through
//! `libproc`'s `proc_pidpath`. Reading other users' sockets requires the
//! process to run as root, matching the privilege needed for enforcement.

use rw_core::{Connection, Direction, Protocol, SigningInfo};
use std::collections::HashMap;
#[cfg(target_os = "macos")]
use std::ffi::c_void;
use std::process::Command;
use std::sync::{Mutex, OnceLock};

#[derive(Debug)]
pub struct ProcError(pub String);

impl std::fmt::Display for ProcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for ProcError {}

#[cfg(target_os = "macos")]
mod libproc {
    use super::c_void;

    #[link(name = "proc")]
    extern "C" {
        fn proc_pidpath(pid: i32, buffer: *mut c_void, buffersize: u32) -> i32;
    }

    pub fn path_for_pid(pid: u32) -> Option<String> {
        let mut buffer = vec![0u8; 4096];
        // SAFETY: buffer is valid for `buffer.len()` writable bytes and the
        // call writes at most that many.
        let len = unsafe {
            proc_pidpath(
                pid as i32,
                buffer.as_mut_ptr() as *mut c_void,
                buffer.len() as u32,
            )
        };
        if len <= 0 {
            return None;
        }
        buffer.truncate(len as usize);
        String::from_utf8(buffer).ok()
    }
}

#[cfg(not(target_os = "macos"))]
mod libproc {
    pub fn path_for_pid(_pid: u32) -> Option<String> {
        None
    }
}

/// One socket as reported by `lsof`, before attribution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawSocket {
    pub pid: u32,
    pub command: String,
    pub protocol: Protocol,
    pub local_port: Option<u16>,
    /// `None` for listening or unconnected sockets.
    pub remote: Option<(String, u16)>,
    /// TCP state (`ESTABLISHED`, `LISTEN`, ...) when lsof reports one.
    pub state: Option<String>,
}

/// Parse `lsof -F pcfnPT` output into sockets.
///
/// Field output is a sequence of process sets (`p`, `c`) each followed by file
/// sets that start with `f`. The TCP state (`TST=`) arrives *after* the name
/// (`n`) line, so a socket is only complete once the next file or process set
/// begins.
pub fn parse_lsof(text: &str) -> Vec<RawSocket> {
    fn flush(pending: &mut Option<RawSocket>, out: &mut Vec<RawSocket>) {
        if let Some(socket) = pending.take() {
            if socket.protocol != Protocol::Any {
                out.push(socket);
            }
        }
    }

    let mut out = Vec::new();
    let mut pid: Option<u32> = None;
    let mut command = String::new();
    let mut pending: Option<RawSocket> = None;

    for line in text.lines() {
        let Some((tag, value)) = line.split_at_checked(1) else {
            continue;
        };
        match tag {
            "p" => {
                flush(&mut pending, &mut out);
                pid = value.parse().ok();
                command.clear();
            }
            "c" => command = unescape_lsof(value),
            "f" => {
                flush(&mut pending, &mut out);
                if let Some(pid) = pid {
                    pending = Some(RawSocket {
                        pid,
                        command: command.clone(),
                        protocol: Protocol::Any,
                        local_port: None,
                        remote: None,
                        state: None,
                    });
                }
            }
            "P" => {
                if let Some(socket) = pending.as_mut() {
                    socket.protocol = match value {
                        "UDP" => Protocol::Udp,
                        "TCP" => Protocol::Tcp,
                        _ => Protocol::Any,
                    };
                }
            }
            "n" => {
                if let Some(socket) = pending.as_mut() {
                    let (local, remote) = match value.split_once("->") {
                        Some((local, remote)) => (local, Some(remote)),
                        None => (value, None),
                    };
                    socket.local_port = local_port(local);
                    socket.remote = remote.and_then(split_endpoint);
                }
            }
            "T" => {
                if let (Some(socket), Some(state)) = (pending.as_mut(), value.strip_prefix("ST=")) {
                    socket.state = Some(state.to_string());
                }
            }
            _ => {}
        }
    }
    flush(&mut pending, &mut out);
    out
}

/// Turn parsed sockets into connections, inferring direction.
///
/// A TCP connection whose local port is a port some process is listening on
/// was accepted, so it is incoming; everything else is outgoing. UDP has no
/// accept step and stays outgoing.
pub fn connections_from_sockets(
    sockets: &[RawSocket],
    mut resolve: impl FnMut(u32) -> (Option<String>, Option<SigningInfo>),
) -> Vec<Connection> {
    let listening: std::collections::HashSet<u16> = sockets
        .iter()
        .filter(|socket| socket.protocol == Protocol::Tcp)
        .filter(|socket| socket.state.as_deref() == Some("LISTEN"))
        .filter_map(|socket| socket.local_port)
        .collect();

    let mut identities: HashMap<u32, (Option<String>, Option<SigningInfo>)> = HashMap::new();
    let mut connections = Vec::new();
    for socket in sockets {
        let Some((ip, port)) = socket.remote.clone() else {
            continue;
        };
        if socket.state.as_deref() == Some("LISTEN") {
            continue;
        }
        let incoming = socket.protocol == Protocol::Tcp
            && socket
                .local_port
                .is_some_and(|local| listening.contains(&local));
        let (path, signing) = identities
            .entry(socket.pid)
            .or_insert_with(|| resolve(socket.pid))
            .clone();
        connections.push(Connection {
            pid: socket.pid,
            process_name: socket.command.clone(),
            process_path: path,
            signing,
            protocol: socket.protocol,
            direction: if incoming {
                Direction::Incoming
            } else {
                Direction::Outgoing
            },
            remote_host: None,
            remote_ip: ip,
            remote_port: port,
            local_port: socket.local_port,
        });
    }

    connections.sort_by(|a, b| {
        a.pid
            .cmp(&b.pid)
            .then_with(|| a.remote_ip.cmp(&b.remote_ip))
            .then_with(|| a.remote_port.cmp(&b.remote_port))
            .then_with(|| a.local_port.cmp(&b.local_port))
            .then_with(|| (a.protocol as u8).cmp(&(b.protocol as u8)))
            .then_with(|| (a.direction as u8).cmp(&(b.direction as u8)))
    });
    connections.dedup();
    connections
}

/// Every connected socket on the system, attributed to its process.
pub fn snapshot() -> Result<Vec<Connection>, ProcError> {
    // `+c 0` asks for the full command name; lsof truncates to nine
    // characters otherwise ("com.apple" for every WebKit helper).
    let output = Command::new("lsof")
        .args(["-nP", "+c", "0", "-i", "-F", "pcfnPT"])
        .output()
        .map_err(|e| ProcError(format!("failed to run lsof: {e}")))?;

    if !output.status.success() {
        // lsof exits 1 when nothing matches; only fail on unexpected codes.
        let code = output.status.code().unwrap_or(-1);
        if code != 1 {
            return Err(ProcError(format!(
                "lsof exited {code}: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
    }

    let sockets = parse_lsof(&String::from_utf8_lossy(&output.stdout));
    Ok(connections_from_sockets(&sockets, |pid| {
        let path = libproc::path_for_pid(pid);
        let signing = path.as_deref().and_then(cached_signing_identity);
        (path, signing)
    }))
}

/// Executable identity is expensive to compute (Security.framework parses the
/// code signature), and the scanner asks every two seconds. Results are cached
/// per path and invalidated when the file's modification time, size, or inode
/// changes, so a replaced binary is re-examined.
type Stamp = (std::time::SystemTime, u64, u64);

fn file_stamp(path: &str) -> Option<Stamp> {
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

const CACHE_LIMIT: usize = 4096;

type IdentityCache = Mutex<HashMap<String, (Stamp, Option<SigningInfo>)>>;
type RequirementCache = Mutex<HashMap<(String, String), (Stamp, bool)>>;

fn identity_cache() -> &'static IdentityCache {
    static CACHE: OnceLock<IdentityCache> = OnceLock::new();
    CACHE.get_or_init(Default::default)
}

fn requirement_cache() -> &'static RequirementCache {
    static CACHE: OnceLock<RequirementCache> = OnceLock::new();
    CACHE.get_or_init(Default::default)
}

/// [`signing_identity`] with a per-path cache.
pub fn cached_signing_identity(path: &str) -> Option<SigningInfo> {
    let stamp = file_stamp(path)?;
    if let Ok(cache) = identity_cache().lock() {
        if let Some((cached_stamp, info)) = cache.get(path) {
            if *cached_stamp == stamp {
                return info.clone();
            }
        }
    }
    let info = signing_identity(path);
    if let Ok(mut cache) = identity_cache().lock() {
        if cache.len() >= CACHE_LIMIT {
            cache.clear();
        }
        cache.insert(path.to_string(), (stamp, info.clone()));
    }
    info
}

/// [`evaluate_requirement`] with a per-(path, requirement) cache.
pub fn cached_requirement(path: &str, requirement: &str) -> bool {
    let Some(stamp) = file_stamp(path) else {
        return false;
    };
    let key = (path.to_string(), requirement.to_string());
    if let Ok(cache) = requirement_cache().lock() {
        if let Some((cached_stamp, satisfied)) = cache.get(&key) {
            if *cached_stamp == stamp {
                return *satisfied;
            }
        }
    }
    let satisfied = evaluate_requirement(path, requirement);
    if let Ok(mut cache) = requirement_cache().lock() {
        if cache.len() >= CACHE_LIMIT {
            cache.clear();
        }
        cache.insert(key, (stamp, satisfied));
    }
    satisfied
}

/// Evaluate every Designer Requirement referenced by the rules against each
/// connection's executable and record the result on the connection, so
/// requirement rules can match. Shared by the CLI and the UI.
pub fn attach_requirements(connections: &mut [Connection], requirements: &[String]) {
    if requirements.is_empty() {
        return;
    }
    for conn in connections.iter_mut() {
        let Some(path) = conn.process_path.clone() else {
            continue;
        };
        let signing = conn.signing.get_or_insert_with(Default::default);
        for requirement in requirements {
            let satisfied = cached_requirement(&path, requirement);
            signing.requirements.insert(requirement.clone(), satisfied);
        }
    }
}

/// Resolve identifier/team through Security.framework (or `codesign` on non-macOS).
pub fn signing_identity(path: &str) -> Option<SigningInfo> {
    #[cfg(target_os = "macos")]
    {
        sec::identity(path)
    }
    #[cfg(not(target_os = "macos"))]
    {
        signing_identity_via_codesign(path)
    }
}

/// Evaluate a Designer Requirement through Security.framework.
///
/// On macOS this uses `SecRequirementCreateWithString` + `SecStaticCodeCheckValidity`
/// directly, which avoids spawning `codesign` per rule.
pub fn evaluate_requirement(path: &str, requirement: &str) -> bool {
    #[cfg(target_os = "macos")]
    {
        sec::satisfies(path, requirement)
    }
    #[cfg(not(target_os = "macos"))]
    {
        evaluate_requirement_via_codesign(path, requirement)
    }
}

/// Cumulative bytes for one process, from `nettop`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProcessTraffic {
    pub pid: u32,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

/// One `nettop` sample. Counters are cumulative per process since it started,
/// so callers should diff successive samples for a rate.
///
/// Takes about 10 ms: `-L 1` prints a single CSV sample and exits.
pub fn traffic() -> Vec<ProcessTraffic> {
    let output = Command::new("nettop")
        .args(["-P", "-L", "1", "-x", "-J", "bytes_in,bytes_out"])
        .output();
    match output {
        Ok(output) if output.status.success() => {
            parse_nettop(&String::from_utf8_lossy(&output.stdout))
        }
        _ => Vec::new(),
    }
}

/// Parse `nettop -P -L 1 -x -J bytes_in,bytes_out` CSV.
///
/// Rows look like `apsd.373,25803,57408,` — the first column is `name.pid`.
/// Splitting from the right keeps process names containing commas intact.
pub fn parse_nettop(text: &str) -> Vec<ProcessTraffic> {
    let mut rows = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with(',') {
            continue; // header: ,bytes_in,bytes_out,
        }
        let body = line.strip_suffix(',').unwrap_or(line);
        let mut rev = body.rsplitn(3, ',');
        let (Some(out_str), Some(in_str), Some(name_pid)) = (rev.next(), rev.next(), rev.next())
        else {
            continue;
        };
        let Some((_, pid)) = name_pid.rsplit_once('.') else {
            continue;
        };
        let (Ok(pid), Ok(bytes_in), Ok(bytes_out)) = (
            pid.parse::<u32>(),
            in_str.trim().parse::<u64>(),
            out_str.trim().parse::<u64>(),
        ) else {
            continue;
        };
        rows.push(ProcessTraffic {
            pid,
            bytes_in,
            bytes_out,
        });
    }
    rows
}

/// Resolve the code-signing identity for an executable path.
///
/// Uses `codesign -d` rather than the Security.framework API: it needs no FFI
/// and returns the same identifier/team pair the reference product stores in
/// `ODCodeSignatureCheckResult`.
#[cfg_attr(target_os = "macos", allow(dead_code))]
fn signing_identity_via_codesign(path: &str) -> Option<SigningInfo> {
    let output = Command::new("codesign")
        .args(["-dv", "--verbose=4", path])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&output.stderr);
    let mut identifier = None;
    let mut team_id = None;
    for line in text.lines() {
        if let Some(value) = line.strip_prefix("Identifier=") {
            identifier = Some(value.trim().to_string());
        } else if let Some(value) = line.strip_prefix("TeamIdentifier=") {
            let value = value.trim();
            if !value.is_empty() && value != "not set" {
                team_id = Some(value.to_string());
            }
        }
    }
    if identifier.is_none() && team_id.is_none() {
        return None;
    }
    Some(SigningInfo {
        identifier,
        team_id,
        ..Default::default()
    })
}

/// Evaluate a Designer Requirement string against an executable.
///
/// `codesign -v -R` parses the requirement with the same Security.framework
/// machinery the reference product uses (`SecRequirementCreateWithString`).
/// The requirement is passed as a single argv element, never through a shell.
#[cfg_attr(target_os = "macos", allow(dead_code))]
fn evaluate_requirement_via_codesign(path: &str, requirement: &str) -> bool {
    // codesign treats `-R` values starting with '=' as inline requirement text.
    let inline = if requirement.starts_with('=') {
        requirement.to_string()
    } else {
        format!("={requirement}")
    };
    Command::new("codesign")
        .args(["-v", "-R", &inline, path])
        .output()
        .map(|output| output.status.success())
        .unwrap_or(false)
}

/// Decode `\xHH` hex escapes that `lsof -F` emits in command names on macOS
/// (most commonly `\x20` for spaces).
fn unescape_lsof(text: &str) -> String {
    if !text.contains("\\x") {
        return text.to_string();
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if i + 3 < bytes.len() && bytes[i] == b'\\' && bytes[i + 1] == b'x' {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 2..i + 4]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    out.push(val);
                    i += 4;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Port of a local endpoint such as `*:443`, `127.0.0.1:5300` or `[::1]:53`.
fn local_port(endpoint: &str) -> Option<u16> {
    endpoint.trim().rsplit_once(':')?.1.parse().ok()
}

/// Split `1.2.3.4:443`, `[2001:db8::1]:443`, or `*:80` into (ip, port).
fn split_endpoint(endpoint: &str) -> Option<(String, u16)> {
    let endpoint = endpoint.trim();
    let (host, port) = if let Some(rest) = endpoint.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        (host.to_string(), tail.strip_prefix(':')?)
    } else {
        let (host, port) = endpoint.rsplit_once(':')?;
        (host.to_string(), port)
    };
    let port: u16 = port.parse().ok()?;
    if host.is_empty() || host == "*" {
        return None;
    }
    let host = match host.parse::<std::net::IpAddr>() {
        Ok(ip) => rw_core::normalize_ip(ip).to_string(),
        Err(_) => host,
    };
    Some((host, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nettop_csv() {
        let sample = "\
,bytes_in,bytes_out,
apsd.373,25803,57408,
mDNSResponder.515,264586,154351,
broken-row
";
        let rows = parse_nettop(sample);
        assert_eq!(rows.len(), 2);
        assert_eq!(
            rows[0],
            ProcessTraffic {
                pid: 373,
                bytes_in: 25803,
                bytes_out: 57408
            }
        );
        assert_eq!(rows[1].pid, 515);
    }

    #[test]
    fn parses_ipv4_and_ipv6_endpoints() {
        assert_eq!(
            split_endpoint("93.184.216.34:443"),
            Some(("93.184.216.34".into(), 443))
        );
        assert_eq!(
            split_endpoint("[2001:db8::1]:443"),
            Some(("2001:db8::1".into(), 443))
        );
        assert_eq!(split_endpoint("*:80"), None);
    }

    const LSOF: &str = "\
p100
cGoogle Chrome Helper
f20
PTCP
n192.168.1.5:50000->142.250.1.1:443
TST=ESTABLISHED
TQR=0
f21
PUDP
n*:5353
p200
csshd
f3
PTCP
n*:22
TST=LISTEN
f4
PTCP
n192.168.1.5:22->10.0.0.9:61000
TST=ESTABLISHED
f5
PUDP
n192.168.1.5:61001->9.9.9.9:53
";

    #[test]
    fn parses_lsof_field_output() {
        let sockets = parse_lsof(LSOF);
        assert_eq!(sockets.len(), 5);
        assert_eq!(sockets[0].command, "Google Chrome Helper");
        assert_eq!(sockets[0].state.as_deref(), Some("ESTABLISHED"));
        assert_eq!(sockets[0].local_port, Some(50000));
        assert_eq!(sockets[2].state.as_deref(), Some("LISTEN"));
        assert_eq!(sockets[2].remote, None);
    }

    #[test]
    fn infers_direction_from_listening_ports() {
        let sockets = parse_lsof(LSOF);
        let connections = connections_from_sockets(&sockets, |_| (None, None));
        assert_eq!(
            connections.len(),
            3,
            "listeners and unconnected UDP are skipped"
        );

        let chrome = connections.iter().find(|c| c.pid == 100).unwrap();
        assert_eq!(chrome.direction, Direction::Outgoing);
        assert_eq!(chrome.process_name, "Google Chrome Helper");

        let ssh = connections
            .iter()
            .find(|c| c.pid == 200 && c.protocol == Protocol::Tcp)
            .unwrap();
        assert_eq!(ssh.direction, Direction::Incoming);
        assert_eq!(ssh.local_port, Some(22));
        assert_eq!(ssh.remote_ip, "10.0.0.9");

        let dns = connections
            .iter()
            .find(|c| c.protocol == Protocol::Udp)
            .unwrap();
        assert_eq!(dns.direction, Direction::Outgoing);
    }
}

#[cfg(target_os = "macos")]
mod sec {
    use super::SigningInfo;
    use std::ffi::CString;
    use std::os::raw::c_void;

    type CFTypeRef = *const c_void;

    #[allow(clippy::duplicated_attributes)] // one #[link] per framework
    #[link(name = "CoreFoundation", kind = "framework")]
    #[link(name = "Security", kind = "framework")]
    extern "C" {
        fn CFURLCreateFromFileSystemRepresentation(
            allocator: CFTypeRef,
            buffer: *const u8,
            length: isize,
            is_directory: u8,
        ) -> CFTypeRef;
        fn CFStringCreateWithCString(
            allocator: CFTypeRef,
            c_str: *const i8,
            encoding: u32,
        ) -> CFTypeRef;
        fn CFStringGetCString(
            the_string: CFTypeRef,
            buffer: *mut i8,
            buffer_size: isize,
            encoding: u32,
        ) -> u8;
        fn CFStringGetLength(the_string: CFTypeRef) -> isize;
        fn CFStringGetMaximumSizeForEncoding(length: isize, encoding: u32) -> isize;
        fn CFDictionaryGetValue(dict: CFTypeRef, key: CFTypeRef) -> CFTypeRef;
        fn CFRelease(cf: CFTypeRef);
        fn SecStaticCodeCreateWithPath(
            url: CFTypeRef,
            flags: u32,
            static_code: *mut CFTypeRef,
        ) -> i32;
        fn SecCodeCopySigningInformation(
            code: CFTypeRef,
            flags: u32,
            information: *mut CFTypeRef,
        ) -> i32;
        fn SecRequirementCreateWithString(
            text: CFTypeRef,
            flags: u32,
            requirement: *mut CFTypeRef,
        ) -> i32;
        fn SecStaticCodeCheckValidity(code: CFTypeRef, flags: u32, requirement: CFTypeRef) -> i32;
        static kSecCodeInfoIdentifier: CFTypeRef;
        static kSecCodeInfoTeamIdentifier: CFTypeRef;
    }

    const UTF8: u32 = 0x0800_0100;
    const SIGNING_INFORMATION: u32 = 2;

    /// SAFETY: `value` must be null or a valid CFStringRef.
    unsafe fn cfstring_to_string(value: CFTypeRef) -> Option<String> {
        if value.is_null() {
            return None;
        }
        let length = CFStringGetLength(value);
        let capacity = CFStringGetMaximumSizeForEncoding(length, UTF8) + 1;
        if capacity <= 1 {
            return None;
        }
        let mut buffer = vec![0u8; capacity as usize];
        if CFStringGetCString(value, buffer.as_mut_ptr().cast::<i8>(), capacity, UTF8) == 0 {
            return None;
        }
        let end = buffer
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(buffer.len());
        String::from_utf8(buffer[..end].to_vec()).ok()
    }

    /// SAFETY: `path` must be a valid filesystem path; returns an owned SecStaticCodeRef.
    unsafe fn static_code(path: &str) -> Option<CFTypeRef> {
        let url = CFURLCreateFromFileSystemRepresentation(
            std::ptr::null(),
            path.as_ptr(),
            path.len() as isize,
            0,
        );
        if url.is_null() {
            return None;
        }
        let mut code: CFTypeRef = std::ptr::null();
        let status = SecStaticCodeCreateWithPath(url, 0, &mut code);
        CFRelease(url);
        if status != 0 || code.is_null() {
            return None;
        }
        Some(code)
    }

    pub fn identity(path: &str) -> Option<SigningInfo> {
        // SAFETY: all CF objects are released before returning.
        unsafe {
            let code = static_code(path)?;
            // Verify signature integrity before trusting embedded identifier/team.
            if SecStaticCodeCheckValidity(code, 0, std::ptr::null()) != 0 {
                CFRelease(code);
                return None;
            }
            let mut info: CFTypeRef = std::ptr::null();
            let status = SecCodeCopySigningInformation(code, SIGNING_INFORMATION, &mut info);
            CFRelease(code);
            if status != 0 || info.is_null() {
                return None;
            }
            let identifier = cfstring_to_string(CFDictionaryGetValue(info, kSecCodeInfoIdentifier));
            let team_id =
                cfstring_to_string(CFDictionaryGetValue(info, kSecCodeInfoTeamIdentifier));
            CFRelease(info);
            if identifier.is_none() && team_id.is_none() {
                return None;
            }
            Some(SigningInfo {
                identifier,
                team_id,
                ..Default::default()
            })
        }
    }

    pub fn satisfies(path: &str, requirement: &str) -> bool {
        // SAFETY: CF objects released on every path.
        unsafe {
            let Ok(c_text) = CString::new(requirement) else {
                return false;
            };
            let text = CFStringCreateWithCString(std::ptr::null(), c_text.as_ptr(), UTF8);
            if text.is_null() {
                return false;
            }
            let mut req: CFTypeRef = std::ptr::null();
            let status = SecRequirementCreateWithString(text, 0, &mut req);
            CFRelease(text);
            if status != 0 || req.is_null() {
                return false;
            }
            let Some(code) = static_code(path) else {
                CFRelease(req);
                return false;
            };
            let satisfied = SecStaticCodeCheckValidity(code, 0, req) == 0;
            CFRelease(code);
            CFRelease(req);
            satisfied
        }
    }
}
