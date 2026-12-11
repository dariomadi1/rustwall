//! Domain blocklists and a loopback DNS proxy.
//!
//! The proxy answers `NXDOMAIN` for blocked names and forwards everything else
//! to an upstream resolver. It binds to loopback and does **not** touch the
//! system resolver: a client has to be pointed at it explicitly, which is the
//! same trade-off the reference implementation makes.
//!
//! Each forwarded query runs on its own worker with its own upstream socket,
//! connected to the configured resolver, so a slow or lost answer never stalls
//! other clients and replies from anywhere else are discarded by the kernel.
//! Replies are checked against the query's transaction id and question before
//! they are relayed; truncated UDP answers are retried over TCP.
//!
//! Scope limits worth knowing: no DoH/DoT, no caching, and matching is
//! suffix-based on the parsed domain set.

use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

/// Queued + in-flight upstream lookups before new queries are answered SERVFAIL.
const MAX_IN_FLIGHT: usize = 256;
const WORKER_THREADS: usize = 32;
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(3);

/// A set of blocked domains in hosts-file form.
#[derive(Debug, Default, Clone)]
pub struct Blocklist {
    domains: HashSet<String>,
}

impl Blocklist {
    pub fn len(&self) -> usize {
        self.domains.len()
    }

    pub fn is_empty(&self) -> bool {
        self.domains.is_empty()
    }

    /// Parse a hosts file: `0.0.0.0 ads.example`, `127.0.0.1 tracker.example`,
    /// a bare domain per line, wildcard entries (`*.ads.example`) or Adblock
    /// domain rules (`||ads.example^`). Comments and blanks are ignored;
    /// aliases after the first hostname are kept. Matching is always by suffix,
    /// so a wildcard entry is stored as its base domain.
    pub fn parse(text: &str) -> Self {
        let mut domains = HashSet::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty()
                || line.starts_with('#')
                || line.starts_with('!')
                || line.starts_with("@@")
            {
                continue;
            }
            // Strip inline comments.
            let line = match line.find('#') {
                Some(index) => line[..index].trim(),
                None => line,
            };
            let mut fields = line.split_whitespace();
            let Some(first) = fields.next() else {
                continue;
            };
            let hosts: Vec<&str> = if first.parse::<std::net::IpAddr>().is_ok() {
                fields.collect()
            } else {
                std::iter::once(first).chain(fields).collect()
            };
            for host in hosts {
                let host = normalize_entry(host);
                if host.is_empty() || host == "localhost" || host == "localhost.localdomain" {
                    continue;
                }
                if host.contains('.') && host.chars().any(|c| c.is_ascii_alphabetic()) {
                    domains.insert(host);
                }
            }
        }
        Self { domains }
    }

    /// Add domains from code or tests.
    pub fn insert(&mut self, domain: &str) {
        let domain = normalize_entry(domain);
        if !domain.is_empty() {
            self.domains.insert(domain);
        }
    }

    /// Add another parsed list to this one.
    pub fn merge(&mut self, other: Blocklist) {
        self.domains.extend(other.domains);
    }

    /// Exact match, or any parent domain is blocked.
    pub fn is_blocked(&self, domain: &str) -> bool {
        if self.domains.is_empty() {
            return false;
        }
        let domain = domain.trim_end_matches('.').to_ascii_lowercase();
        if domain.is_empty() {
            return false;
        }
        if self.domains.contains(&domain) {
            return true;
        }
        let mut rest = domain.as_str();
        while let Some((_, parent)) = rest.split_once('.') {
            if self.domains.contains(parent) {
                return true;
            }
            rest = parent;
        }
        false
    }
}

/// Reduce a list entry to the domain it blocks.
fn normalize_entry(entry: &str) -> String {
    let mut host = entry.trim();
    if host.starts_with("@@") {
        return String::new();
    }
    // Adblock syntax: ||domain^ (optionally with $options).
    // URL-path rules like ||example.com/ads.js are skipped rather than blocking
    // the entire domain.
    if let Some(rest) = host.strip_prefix("||") {
        let domain_part = rest.split(['^', '$']).next().unwrap_or("");
        if domain_part.contains('/') {
            return String::new();
        }
        host = domain_part;
    }
    let host = host.trim_start_matches("*.").trim_start_matches('.');
    host.trim_end_matches('.').to_ascii_lowercase()
}

/// One DNS query, reduced to what the proxy needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    pub name: String,
    /// Byte offset just past the question section.
    pub end: usize,
}

/// Read the first question from a DNS message.
pub fn parse_question(message: &[u8]) -> Option<Question> {
    if message.len() < 12 {
        return None;
    }
    // Responses (QR=1) are never treated as queries; that stops reflection
    // loops if something sends answers to the listener.
    if message[2] & 0x80 != 0 {
        return None;
    }
    let questions = u16::from_be_bytes([message[4], message[5]]);
    if questions == 0 {
        return None;
    }
    let mut offset = 12;
    let mut labels = Vec::new();
    loop {
        let length = *message.get(offset)? as usize;
        offset += 1;
        if length == 0 {
            break;
        }
        // Compression pointers are not expected in a query; refuse rather than
        // guess, so a malformed packet can never produce a bad answer.
        if length & 0xC0 != 0 {
            return None;
        }
        let label = message.get(offset..offset + length)?;
        labels.push(String::from_utf8_lossy(label).to_string());
        offset += length;
        if offset > message.len() {
            return None;
        }
    }
    // QTYPE + QCLASS
    let end = offset + 4;
    if end > message.len() {
        return None;
    }
    Some(Question {
        name: labels.join(".").to_ascii_lowercase(),
        end,
    })
}

/// Build an `NXDOMAIN` response that echoes the original question.
pub fn nxdomain_response(query: &[u8], question: &Question) -> Vec<u8> {
    let mut response = Vec::with_capacity(question.end);
    response.extend_from_slice(&query[..question.end]);
    // QR=1, RA=1, RCODE=3 (NXDOMAIN); keep the caller's opcode and RD bit.
    let request_flags = if query.len() >= 4 {
        u16::from_be_bytes([query[2], query[3]])
    } else {
        0
    };
    let flags = 0x8000 | (request_flags & 0x7900) | 0x0080 | 0x0003;
    response[2..4].copy_from_slice(&flags.to_be_bytes());
    // Exactly one question, no answers/authority/additional records.
    response[4..6].copy_from_slice(&1u16.to_be_bytes());
    for slot in [6..8, 8..10, 10..12] {
        response[slot].copy_from_slice(&0u16.to_be_bytes());
    }
    response
}

/// Build a `SERVFAIL` response so a client retries or fails over promptly
/// instead of waiting for its own timeout.
pub fn servfail_response(query: &[u8], question: &Question) -> Vec<u8> {
    let mut response = nxdomain_response(query, question);
    let flags = u16::from_be_bytes([response[2], response[3]]);
    let flags = (flags & !0x000F) | 0x0002;
    response[2..4].copy_from_slice(&flags.to_be_bytes());
    response
}

/// True when `reply` answers `query`: same transaction id, QR set, and the
/// same question section. Anything else is dropped rather than relayed.
pub fn reply_matches(query: &[u8], question: &Question, reply: &[u8]) -> bool {
    reply.len() >= question.end
        && reply[0..2] == query[0..2]
        && reply[2] & 0x80 != 0
        && reply[4..6] == query[4..6]
        && reply[12..question.end].eq_ignore_ascii_case(&query[12..question.end])
}

fn is_truncated(reply: &[u8]) -> bool {
    reply.len() > 2 && reply[2] & 0x02 != 0
}

fn forward_udp(
    query: &[u8],
    question: &Question,
    upstream: SocketAddr,
) -> std::io::Result<Vec<u8>> {
    let bind: SocketAddr = if upstream.is_ipv4() {
        ([0, 0, 0, 0], 0).into()
    } else {
        (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
    };
    // A fresh ephemeral port per query, connected to the resolver: the kernel
    // drops datagrams from any other source.
    let socket = UdpSocket::bind(bind)?;
    socket.connect(upstream)?;
    socket.send(query)?;
    let deadline = std::time::Instant::now() + UPSTREAM_TIMEOUT;
    let mut buffer = vec![0u8; 4096];
    loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        socket.set_read_timeout(Some(remaining))?;
        let received = socket.recv(&mut buffer)?;
        // Keep waiting past datagrams that do not answer this query, so a
        // spoofed packet can neither be relayed nor force a failure.
        if reply_matches(query, question, &buffer[..received]) {
            buffer.truncate(received);
            return Ok(buffer);
        }
    }
}

fn forward_tcp(query: &[u8], upstream: SocketAddr) -> std::io::Result<Vec<u8>> {
    let mut stream = TcpStream::connect_timeout(&upstream, UPSTREAM_TIMEOUT)?;
    stream.set_read_timeout(Some(UPSTREAM_TIMEOUT))?;
    stream.set_write_timeout(Some(UPSTREAM_TIMEOUT))?;
    let length = u16::try_from(query.len())
        .map_err(|_| std::io::Error::other("query too large for TCP framing"))?;
    let mut framed = Vec::with_capacity(query.len() + 2);
    framed.extend_from_slice(&length.to_be_bytes());
    framed.extend_from_slice(query);
    stream.write_all(&framed)?;
    let mut prefix = [0u8; 2];
    stream.read_exact(&mut prefix)?;
    let mut reply = vec![0u8; u16::from_be_bytes(prefix) as usize];
    stream.read_exact(&mut reply)?;
    Ok(reply)
}

/// Maximum UDP payload size advertised by the client via EDNS0 OPT, or 512
/// bytes per RFC 1035 when no OPT record is present.
fn client_udp_limit(query: &[u8], question_end: usize) -> usize {
    if query.len() < 12 {
        return 512;
    }
    let an = u16::from_be_bytes([query[6], query[7]]);
    let ns = u16::from_be_bytes([query[8], query[9]]);
    let ar = u16::from_be_bytes([query[10], query[11]]);
    if an != 0 || ns != 0 || ar == 0 {
        return 512;
    }
    // Look for a root-named OPT record (NAME=0x00, TYPE=41) in the Additional section.
    let mut offset = question_end;
    for _ in 0..ar {
        let Some(&first) = query.get(offset) else {
            break;
        };
        if first == 0 {
            offset += 1;
        } else if first & 0xC0 == 0xC0 {
            offset += 2;
        } else {
            break;
        }
        if offset + 10 > query.len() {
            break;
        }
        let rtype = u16::from_be_bytes([query[offset], query[offset + 1]]);
        let class = u16::from_be_bytes([query[offset + 2], query[offset + 3]]);
        let rdlen = u16::from_be_bytes([query[offset + 8], query[offset + 9]]) as usize;
        if rtype == 41 {
            return (class as usize).max(512);
        }
        offset += 10 + rdlen;
    }
    512
}

/// Resolve one query upstream, validating the reply and falling back to TCP
/// when the UDP answer was truncated (as long as the full answer fits within
/// the client's UDP payload limit). Returns the bytes to send back.
fn resolve(query: &[u8], question: &Question, upstream: SocketAddr) -> Vec<u8> {
    let udp = match forward_udp(query, question, upstream) {
        Ok(reply) => reply,
        Err(_) => return servfail_response(query, question),
    };
    if !is_truncated(&udp) {
        return udp;
    }
    let max_udp = client_udp_limit(query, question.end);
    match forward_tcp(query, upstream) {
        Ok(reply) if reply.len() <= max_udp && reply_matches(query, question, &reply) => reply,
        // Return the truncated UDP answer when the full reply exceeds the
        // client's UDP limit (or TCP failed) so the client can retry over TCP.
        _ => udp,
    }
}

struct Job {
    query: Vec<u8>,
    question: Question,
    peer: SocketAddr,
}

/// Serve loopback DNS forever. `upstream` must be a plain DNS resolver
/// reachable over UDP (and TCP for large answers).
pub fn serve(listen: SocketAddr, upstream: SocketAddr, blocklist: Blocklist) -> Result<(), String> {
    if !listen.ip().is_loopback() {
        eprintln!(
            "dns: warning: {listen} is not a loopback address; other machines can use this resolver"
        );
    }
    let socket =
        UdpSocket::bind(listen).map_err(|error| format!("cannot bind {listen}: {error}"))?;
    let socket = Arc::new(socket);
    let blocklist = Arc::new(blocklist);

    let (tx, rx) = mpsc::sync_channel::<Job>(MAX_IN_FLIGHT);
    let rx = Arc::new(Mutex::new(rx));
    for idx in 0..WORKER_THREADS {
        let rx = Arc::clone(&rx);
        let socket = Arc::clone(&socket);
        let _ = std::thread::Builder::new()
            .name(format!("rw-dns-worker-{idx}"))
            .spawn(move || loop {
                let job = match rx.lock().ok().and_then(|guard| guard.recv().ok()) {
                    Some(job) => job,
                    None => break,
                };
                let reply = resolve(&job.query, &job.question, upstream);
                let _ = socket.send_to(&reply, job.peer);
            });
    }

    println!(
        "dns: listening on {listen}, forwarding to {upstream}, {} blocked domains",
        blocklist.len()
    );

    let mut buffer = [0u8; 4096];
    loop {
        let (size, peer) = match socket.recv_from(&mut buffer) {
            Ok(received) => received,
            Err(_) => continue,
        };
        let query = buffer[..size].to_vec();
        let Some(question) = parse_question(&query) else {
            continue;
        };

        if blocklist.is_blocked(&question.name) {
            let response = nxdomain_response(&query, &question);
            let _ = socket.send_to(&response, peer);
            continue;
        }

        if let Err(err) = tx.try_send(Job {
            query,
            question,
            peer,
        }) {
            let job = match err {
                mpsc::TrySendError::Full(job) | mpsc::TrySendError::Disconnected(job) => job,
            };
            let _ = socket.send_to(&servfail_response(&job.query, &job.question), job.peer);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOSTS: &str = "\
# comment
0.0.0.0 ads.example.com
127.0.0.1 tracker.example.com # inline
0.0.0.0 dual.example.com alias.example.com
example.org
localhost
";

    #[test]
    fn parses_hosts_lines() {
        let list = Blocklist::parse(HOSTS);
        assert!(list.is_blocked("ads.example.com"));
        assert!(list.is_blocked("tracker.example.com"));
        assert!(list.is_blocked("alias.example.com"));
        assert!(list.is_blocked("example.org"));
        assert!(!list.is_blocked("localhost"));
        assert!(!list.is_blocked("example.com"));
    }

    #[test]
    fn blocks_subdomains_of_listed_domains() {
        let list = Blocklist::parse(HOSTS);
        assert!(list.is_blocked("deep.ads.example.com"));
        assert!(list.is_blocked("ADS.EXAMPLE.COM"));
        assert!(list.is_blocked("ads.example.com."));
        assert!(!list.is_blocked("notads.example.com"));
    }

    #[test]
    fn understands_wildcard_and_adblock_entries() {
        let list = Blocklist::parse(
            "*.wild.example\n||adblock.example^\n||opts.example^$third-party\n\
             @@||allowed.example^\n||pathonly.example/ads.js\n",
        );
        assert!(list.is_blocked("wild.example"));
        assert!(list.is_blocked("x.wild.example"));
        assert!(list.is_blocked("adblock.example"));
        assert!(list.is_blocked("cdn.opts.example"));
        assert!(!list.is_blocked("allowed.example"));
        assert!(!list.is_blocked("pathonly.example"));
        assert_eq!(list.len(), 3);
    }

    #[test]
    fn replies_must_match_the_query() {
        let message = query("example.com");
        let question = parse_question(&message).unwrap();
        let mut reply = message.clone();
        reply[2] |= 0x80;
        assert!(reply_matches(&message, &question, &reply));

        let mut wrong_id = reply.clone();
        wrong_id[1] ^= 0xFF;
        assert!(!reply_matches(&message, &question, &wrong_id));

        let other = query("evil.com");
        let mut spoof = other.clone();
        spoof[2] |= 0x80;
        assert!(!reply_matches(&message, &question, &spoof));

        assert!(
            !reply_matches(&message, &question, &message),
            "QR must be set"
        );
    }

    #[test]
    fn responses_are_not_parsed_as_queries() {
        let mut message = query("example.com");
        message[2] |= 0x80;
        assert!(parse_question(&message).is_none());
    }

    #[test]
    fn servfail_keeps_question_and_sets_rcode() {
        let message = query("example.com");
        let question = parse_question(&message).unwrap();
        let response = servfail_response(&message, &question);
        let flags = u16::from_be_bytes([response[2], response[3]]);
        assert_eq!(flags & 0x000F, 0x0002);
        assert_eq!(&response[0..2], &message[0..2]);
    }

    #[test]
    fn forwards_through_a_local_resolver_and_ignores_strangers() {
        let resolver = UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = resolver.local_addr().unwrap();
        let worker = std::thread::spawn(move || {
            let mut buffer = [0u8; 512];
            let (size, peer) = resolver.recv_from(&mut buffer).unwrap();
            // A forged answer with the wrong id arrives first; it must be
            // skipped, not relayed and not treated as a failure.
            let mut bogus = buffer[..size].to_vec();
            bogus[0] ^= 0xFF;
            bogus[2] |= 0x80;
            let _ = resolver.send_to(&bogus, peer);
            let mut reply = buffer[..size].to_vec();
            reply[2] |= 0x80;
            resolver.send_to(&reply, peer).unwrap();
        });
        let message = query("example.com");
        let question = parse_question(&message).unwrap();
        let reply = resolve(&message, &question, address);
        worker.join().unwrap();
        assert!(reply_matches(&message, &question, &reply));
        assert_eq!(
            u16::from_be_bytes([reply[2], reply[3]]) & 0x000F,
            0,
            "NOERROR"
        );
    }

    #[test]
    fn empty_list_blocks_nothing() {
        let list = Blocklist::default();
        assert!(!list.is_blocked("ads.example.com"));
        assert!(list.is_empty());
    }

    fn query(name: &str) -> Vec<u8> {
        let mut message = vec![
            0x12, 0x34, // id
            0x01, 0x00, // RD
            0x00, 0x01, // QDCOUNT
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        for label in name.split('.') {
            message.push(label.len() as u8);
            message.extend_from_slice(label.as_bytes());
        }
        message.push(0);
        message.extend_from_slice(&1u16.to_be_bytes()); // A
        message.extend_from_slice(&1u16.to_be_bytes()); // IN
        message
    }

    #[test]
    fn parses_question_names() {
        let message = query("ads.example.com");
        let question = parse_question(&message).expect("question");
        assert_eq!(question.name, "ads.example.com");
        assert_eq!(question.end, message.len());
        assert!(parse_question(&[0u8; 4]).is_none());
    }

    #[test]
    fn nxdomain_response_is_well_formed() {
        let message = query("ads.example.com");
        let question = parse_question(&message).unwrap();
        let response = nxdomain_response(&message, &question);

        assert_eq!(&response[0..2], &message[0..2], "id preserved");
        let flags = u16::from_be_bytes([response[2], response[3]]);
        assert_eq!(flags & 0x8000, 0x8000, "QR set");
        assert_eq!(flags & 0x000F, 0x0003, "RCODE = NXDOMAIN");
        assert_eq!(flags & 0x0100, 0x0100, "RD preserved");
        assert_eq!(
            u16::from_be_bytes([response[6], response[7]]),
            0,
            "no answers"
        );
        assert_eq!(response.len(), message.len(), "question echoed verbatim");
    }
}
