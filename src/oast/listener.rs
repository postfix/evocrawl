//! Opt-in self-hosted OAST listener (OAST-03, `oast-listener`, P48).
//!
//! A hand-rolled, **capture-only** collaborator with **no new default-graph crate** (`[RT:M4]`):
//! a DNS responder (tokio UDP — parses the QNAME AND emits a valid A answer) + a minimal HTTP/1.1
//! capture (tokio TCP), modeled on the in-tree fixture-server pattern. It NEVER fetches / forwards /
//! proxies and makes ZERO outbound requests (no HTTP client here — the `src/oast/` carve-out gate
//! confirms it); it records ONLY the tokens the scanner minted. Reads are bounded.
//!
//! In a real deployment the operator delegates `*.<domain>` DNS to the listener's host and points the
//! HTTP capture at port 80; here (net-free tests) callbacks are driven directly at the bound ports.

use std::collections::HashSet;
use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

use parking_lot::Mutex;
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha8Rng;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::task::JoinHandle;

use super::{Collaborator, Interaction, InteractionProtocol, MintedToken};
use crate::capability::CapabilityStatus;

/// Max bytes read from a single HTTP capture connection (bounded; capture-only).
const MAX_HTTP_BYTES: usize = 8 * 1024;
/// Max bytes read from a single DNS datagram.
const MAX_DNS_BYTES: usize = 512;
/// Most HTTP connections served at once; a connection over the limit is closed at once. Each holds one
/// 8 KiB buffer, so the cost stays near 2 MiB however many connections an attacker opens.
const MAX_CONNECTIONS: usize = 256;
/// A connection that has not sent its request and received its answer by now is closed (a client that
/// stays open on purpose must not hold a slot, or memory, for long).
const IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// How long a connection over the limit waits for a free slot before it is turned away. The accept loop
/// waits (one connection at a time), so memory stays bounded; the kernel's backlog holds the rest. The wait
/// is shared by a whole burst (the connections already queued when one is taken): once it has run out
/// the rest of the burst gets a slot only if one is free at that moment, so a full backlog is worked off
/// in about this time and not in this time for each connection.
const SLOT_WAIT: std::time::Duration = std::time::Duration::from_secs(2);
/// The accept queue of the HTTP port (the kernel caps it at `net.core.somaxconn`, 4096 on current Linux
/// defaults): a burst waits in it instead of being dropped.
const BACKLOG: u32 = 4096;

/// Bind the HTTP capture port with a large accept queue (`TcpListener::bind` would use 1024).
fn bind_tcp(ip: Ipv4Addr, port: u16) -> std::io::Result<TcpListener> {
    let socket = tokio::net::TcpSocket::new_v4()?;
    socket.set_reuseaddr(true)?;
    socket.bind(SocketAddr::from((ip, port)))?;
    socket.listen(BACKLOG)
}

/// The HTTP connections that have not ended yet and have given no token. One that waits for a slot or
/// is still being read at a poll may carry the callback, so a poll counts it as a possible miss; once
/// it has ended it counts only if its own outcome was a miss. The `missed` count of ended connections
/// is changed under this lock, together with the removal, so that a poll sees either the entry or the
/// miss, never neither and never both.
type OpenConnections = Arc<Mutex<HashSet<u64>>>;

/// What the capture tasks keep: only interactions for tokens this listener minted, one per token and
/// protocol. The memory is bounded by the number of minted tokens, however many packets arrive, and a
/// hit for a minted token is never dropped (a repeat of it carries nothing new).
#[derive(Default)]
struct Inbox {
    minted: HashSet<String>,
    seen: HashSet<(String, &'static str)>,
    items: Vec<Interaction>,
}

impl Inbox {
    fn record(&mut self, interaction: Interaction) {
        if self.minted.contains(&interaction.token) && self.seen.insert((interaction.token.clone(), interaction.protocol.as_str())) {
            self.items.push(interaction);
        }
    }
}

/// The ports of the listener: `(DNS, HTTP)`. A resolver asks port 53 and a planted address
/// `http://<token>.<zone>` means port 80; `0` takes a random port.
const PUBLIC_PORTS: (u16, u16) = (53, 80);

/// What `start` reads the kernel's count of dropped connections with (the tests pass `|| 0` instead,
/// so that no other program on the host can change their result).
const START_OVERFLOWS: fn() -> usize = listen_overflows;

/// What `--oast-listen` carries: `<zone>` or `<zone>=<public IPv4>`. An invalid value is an error and
/// is never read as a zone name; the error does not repeat the value.
fn parse_listen(spec: &str) -> anyhow::Result<(String, Option<Ipv4Addr>)> {
    let (zone, address) = match spec.split_once('=') {
        Some((zone, address)) => {
            let address: Ipv4Addr = address
                .parse()
                .map_err(|_| anyhow::anyhow!("the address after `=` in the OAST listener value is not an IPv4 address (form: <zone>=<public IPv4>)"))?;
            anyhow::ensure!(
                !address.is_unspecified() && !address.is_broadcast() && !address.is_multicast(),
                "the address after `=` in the OAST listener value cannot be reached by a target (not an unspecified, broadcast or multicast address)"
            );
            (zone, Some(address))
        }
        None => (spec, None),
    };
    let label_ok = |label: &str| !label.is_empty() && label.len() <= 63 && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    anyhow::ensure!(
        !zone.is_empty() && zone.len() <= 200 && zone.split('.').all(label_ok),
        "the zone in the OAST listener value is empty or not a domain name (form: <zone> or <zone>=<public IPv4>)"
    );
    Ok((zone.to_ascii_lowercase(), address))
}

/// A self-hosted, capture-only collaborator listening for OOB callbacks on local UDP (DNS) + TCP (HTTP).
pub struct LocalCollaborator {
    domain: String,
    /// The limits that every callback family's note names: ports that could not be bound (with the
    /// port a forward must lead to) and a missing public address. Built once at the start; holds
    /// ports and fixed text only.
    note: Option<String>,
    /// Port 53 (the DNS port asked for) could not be bound, so queries arrive only through a forward.
    dns_forward: bool,
    /// A DNS query for the zone has arrived.
    dns_seen: Arc<AtomicBool>,
    inbox: Arc<Mutex<Inbox>>,
    /// Connections turned away and failed accepts and receives: callbacks that may have been missed.
    missed: Arc<AtomicUsize>,
    /// Connections open now that have given no token.
    open: OpenConnections,
    /// `missed` + the connections open at the last poll + the kernel's dropped datagrams: what
    /// `undecodable` reports. It can fall (a connection that ended with a token or another name is no
    /// miss). A miss becomes visible with the poll after it, so the drain, which compares the count
    /// before and after its own polls, names every miss since the previous poll, including those
    /// during the scan.
    surfaced: AtomicUsize,
    dns_addr_for_drops: (Ipv4Addr, u16),
    /// Reads the kernel's drop count of the DNS socket (a field so that a test can supply the count).
    drops: fn(Ipv4Addr, u16) -> usize,
    /// Reads the kernel's count of connections dropped because an accept queue was full (host wide), and
    /// its value when the listener started (a test supplies both).
    overflows: fn() -> usize,
    overflow_base: usize,
    rng: Mutex<ChaCha8Rng>,
    dns_addr: SocketAddr,
    http_addr: SocketAddr,
    tasks: Vec<JoinHandle<()>>,
}

impl LocalCollaborator {
    /// Start the listener for `listen`, `<zone>` or `<zone>=<public IPv4>` (the value of `--oast-listen`).
    /// The sockets are bound to ports 53 (DNS) and 80 (HTTP), each falling back to a random port, with a
    /// warning that names the port to forward, when it cannot be bound. Without an address no A record
    /// is answered. Net-free; the operator wires the delegation.
    pub async fn start(listen: impl Into<String>, bind_ip: Ipv4Addr, seed: u64) -> anyhow::Result<Self> {
        let listen = listen.into();
        Self::start_on(&listen, bind_ip, seed, PUBLIC_PORTS, MAX_CONNECTIONS, IDLE_TIMEOUT, START_OVERFLOWS).await
    }

    /// `start` with the limits of the HTTP capture settable (so a test need not open hundreds of
    /// connections or wait for the real idle time); the ports are random.
    #[doc(hidden)]
    pub async fn start_with_limits(
        listen: impl Into<String>,
        bind_ip: Ipv4Addr,
        seed: u64,
        max_connections: usize,
        idle: std::time::Duration,
    ) -> anyhow::Result<Self> {
        Self::start_on(&listen.into(), bind_ip, seed, (0, 0), max_connections, idle, || 0).await
    }

    /// `start` with the ports `(dns, http)` asked for (so a test needs no privileges).
    #[doc(hidden)]
    pub async fn start_with_ports(listen: impl Into<String>, bind_ip: Ipv4Addr, seed: u64, ports: (u16, u16)) -> anyhow::Result<Self> {
        Self::start_on(&listen.into(), bind_ip, seed, ports, MAX_CONNECTIONS, IDLE_TIMEOUT, || 0).await
    }

    async fn start_on(
        listen: &str,
        bind_ip: Ipv4Addr,
        seed: u64,
        ports: (u16, u16),
        max_connections: usize,
        idle: std::time::Duration,
        overflows: fn() -> usize,
    ) -> anyhow::Result<Self> {
        let (domain, address) = parse_listen(listen)?;
        let mut limits: Vec<String> = Vec::new();
        let inbox: Arc<Mutex<Inbox>> = Arc::new(Mutex::new(Inbox::default()));
        let missed = Arc::new(AtomicUsize::new(0));

        let udp = match UdpSocket::bind((bind_ip, ports.0)).await {
            Ok(udp) => udp,
            Err(_) if ports.0 != 0 => {
                let udp = UdpSocket::bind((bind_ip, 0)).await?;
                tracing::warn!("OAST listener: UDP port {} could not be bound; DNS uses port {}, forward port {} to it", ports.0, udp.local_addr()?.port(), ports.0);
                limits.push(format!(
                    "UDP port {0} could not be bound, so DNS callbacks arrive only if port {0} is forwarded to port {1}",
                    ports.0,
                    udp.local_addr()?.port()
                ));
                udp
            }
            Err(e) => return Err(e.into()),
        };
        let dns_addr = udp.local_addr()?;
        let tcp = match bind_tcp(bind_ip, ports.1) {
            Ok(tcp) => tcp,
            Err(_) if ports.1 != 0 => {
                let tcp = bind_tcp(bind_ip, 0)?;
                tracing::warn!("OAST listener: TCP port {} could not be bound; HTTP uses port {}, forward port {} to it", ports.1, tcp.local_addr()?.port(), ports.1);
                limits.push(format!(
                    "TCP port {0} could not be bound, so HTTP callbacks arrive only if port {0} is forwarded to port {1}",
                    ports.1,
                    tcp.local_addr()?.port()
                ));
                tcp
            }
            Err(e) => return Err(e.into()),
        };
        let http_addr = tcp.local_addr()?;

        let dns_forward = !limits.is_empty() && ports.0 != 0 && udp.local_addr()?.port() != ports.0;
        if address.is_none() {
            limits.push(
                "the listener has no public address, so it answers no A record: an HTTP callback arrives only if another name server gives the address of this host (or use the form <zone>=<public IPv4>)"
                    .to_string(),
            );
        }
        let note = (!limits.is_empty()).then(|| limits.join("; "));
        let dns_seen = Arc::new(AtomicBool::new(false));
        let task_seen = dns_seen.clone();
        let dns_domain = domain.clone();
        let dns_inbox = inbox.clone();
        let dns_missed = missed.clone();
        let dns_task = tokio::spawn(async move {
            let udp = udp;
            let mut buf = [0u8; MAX_DNS_BYTES];
            loop {
                // an error here must not end the capture: keep listening
                let Ok((n, src)) = udp.recv_from(&mut buf).await else {
                    dns_missed.fetch_add(1, Ordering::Relaxed);
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    continue;
                };
                let query = &buf[..n];
                // a query (not a response) for the zone has arrived: a forward to this port works
                if query.get(2).is_some_and(|flags| flags & 0x80 == 0) && qname_end(query).is_some_and(|(name, _)| in_zone(&name, &dns_domain)) {
                    task_seen.store(true, Ordering::Relaxed);
                }
                if let Some(token) = extract_dns_token(query, &dns_domain) {
                    dns_inbox.lock().record(Interaction {
                        token,
                        protocol: InteractionProtocol::Dns,
                        source: Some(src.to_string()),
                        raw: "dns query".to_string(),
                    });
                }
                // Answer from the header and the question only (capture-only, no fetch).
                if let Some(answer) = dns_reply(query, &dns_domain, address) {
                    let _ = udp.send_to(&answer, src).await;
                }
            }
        });

        let http_domain = domain.clone();
        let http_inbox = inbox.clone();
        let http_missed = missed.clone();
        let open: OpenConnections = Arc::default();
        let http_open = open.clone();
        let next_id = Arc::new(AtomicU64::new(0));
        let slots = Arc::new(tokio::sync::Semaphore::new(max_connections));
        let http_task = tokio::spawn(async move {
            let mut deadline: Option<tokio::time::Instant> = None; // the end of the wait shared by a burst
            loop {
                // a connection that was already queued belongs to the burst in progress; one that had to
                // be waited for starts a new burst (and a new wait)
                let accepted = match tokio::time::timeout(std::time::Duration::ZERO, tcp.accept()).await {
                    Ok(accepted) => accepted,
                    Err(_) => {
                        deadline = None;
                        tcp.accept().await
                    }
                };
                // an error here (for example no free file descriptor) must not end the capture
                let Ok((stream, peer)) = accepted else {
                    http_missed.fetch_add(1, Ordering::Relaxed);
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    continue;
                };
                let id = next_id.fetch_add(1, Ordering::Relaxed);
                http_open.lock().insert(id);
                // over the limit: wait a short time for a slot, then turn the connection away (it is
                // counted, so the drain reports the family as unknown); nothing is kept for it
                let end = *deadline.get_or_insert_with(|| tokio::time::Instant::now() + SLOT_WAIT);
                let Ok(Ok(slot)) = tokio::time::timeout_at(end, slots.clone().acquire_owned()).await else {
                    end_connection(&http_open, id, &http_missed, true);
                    continue;
                };
                let (domain, inbox, missed, open) = (http_domain.clone(), http_inbox.clone(), http_missed.clone(), http_open.clone());
                tokio::spawn(async move {
                    let _slot = slot; // held until the connection ends
                    let token = capture_request(stream, peer, &domain, &inbox, &open, id, idle).await;
                    end_connection(&open, id, &missed, token == Capture::Missed);
                });
            }
        });

        Ok(Self {
            domain,
            note,
            dns_forward,
            dns_seen,
            inbox,
            missed,
            open,
            surfaced: AtomicUsize::new(0),
            dns_addr_for_drops: (bind_ip, dns_addr.port()),
            drops: udp_drops,
            overflows,
            overflow_base: overflows(),
            rng: Mutex::new(ChaCha8Rng::seed_from_u64(seed)),
            dns_addr,
            http_addr,
            tasks: vec![dns_task, http_task],
        })
    }

    /// The bound DNS (UDP) capture address (tests send callbacks here).
    pub fn dns_addr(&self) -> SocketAddr {
        self.dns_addr
    }

    /// The bound HTTP (TCP) capture address (tests send callbacks here).
    pub fn http_addr(&self) -> SocketAddr {
        self.http_addr
    }
}

impl Drop for LocalCollaborator {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

/// Extract the correlation token (leftmost label) from a DNS query for `<token>.<domain>`.
fn extract_dns_token(packet: &[u8], domain: &str) -> Option<String> {
    let name = parse_qname(packet)?;
    in_zone(&name, domain).then(|| label_token(&name, domain)).flatten()
}

/// Whether `name` is the zone or a name below it (case does not matter; a resolver may randomize it).
fn in_zone(name: &str, zone: &str) -> bool {
    let name = name.to_ascii_lowercase();
    let name = name.trim_end_matches('.');
    name == zone || name.strip_suffix(zone).is_some_and(|rest| rest.ends_with('.'))
}

/// Parse the QNAME from a DNS query (labels start at offset 12; length-prefixed until a 0 byte).
fn parse_qname(packet: &[u8]) -> Option<String> {
    qname_end(packet).map(|(name, _)| name)
}

/// The QNAME of a query and the offset just after its terminating 0 byte. `None` for a name that is
/// cut off or uses a compression pointer (unexpected in a question).
fn qname_end(packet: &[u8]) -> Option<(String, usize)> {
    let mut i = 12;
    let mut labels = Vec::new();
    loop {
        let len = usize::from(*packet.get(i)?);
        if len == 0 {
            break;
        }
        // a label is at most 63 bytes (longer prefixes are compression pointers)
        if len > 63 {
            return None;
        }
        i += 1;
        let label = packet.get(i..i + len)?;
        if label.contains(&b'.') {
            return None; // joined with dots below, it would read as more than one label
        }
        labels.push(String::from_utf8_lossy(label).to_string());
        i += len;
    }
    // the whole name, with its terminating 0 byte, is at most 255 bytes on the wire
    (!labels.is_empty() && i + 1 - 12 <= 255).then(|| (labels.join("."), i + 1))
}

/// The reply to a DNS packet, built from its header and its one question only (an EDNS record or any
/// other later part of the query is not copied, so the reply is never larger than the question and one
/// record). Authoritative inside the zone, no recursion offered. Inside the zone an A query gets
/// `address` when there is one, and any other query, or an A query with no address, an empty answer
/// without an error. There is no reply at all to a packet that is a response (two responders would
/// answer each other for ever), to a name outside the zone, to a query with other than one question or a
/// malformed one, or to anything but a standard query: the port would otherwise reflect traffic to a
/// forged source address.
fn dns_reply(query: &[u8], zone: &str, address: Option<Ipv4Addr>) -> Option<Vec<u8>> {
    if query.len() < 12 || query[2] & 0x80 != 0 || (query[2] >> 3) & 0x0F != 0 || u16::from_be_bytes([query[4], query[5]]) != 1 {
        return None;
    }
    let (name, end) = qname_end(query)?;
    let question = query.get(12..end + 4)?;
    if !in_zone(&name, zone) {
        return None;
    }
    let (qtype, qclass) = (u16::from_be_bytes([query[end], query[end + 1]]), u16::from_be_bytes([query[end + 2], query[end + 3]]));
    // id, QR + authoritative + the query's RD bit, no error and no RA, one question
    let mut reply = vec![query[0], query[1], 0x80 | 0x04 | (query[2] & 0x01), 0, 0, 1, 0, 0, 0, 0, 0, 0];
    reply.extend_from_slice(question);
    if let (1, 1, Some(address)) = (qtype, qclass, address) {
        reply[7] = 1;
        // the name points at the question; TTL 60 seconds
        reply.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04]);
        reply.extend_from_slice(&address.octets());
    }
    Some(reply)
}

/// How a connection ended: a token was recorded, nothing was found and it could have been ours
/// (`Missed`), or nothing was found and it was not ours.
#[derive(Debug, PartialEq, Eq)]
enum Capture {
    Recorded,
    Missed,
    Nothing,
}

/// A connection is over. One that ended without a token and could have been ours (or was turned
/// away) is a miss; any other no longer counts.
fn end_connection(open: &OpenConnections, id: u64, missed: &AtomicUsize, possibly_ours: bool) {
    let mut open = open.lock();
    open.remove(&id);
    if possibly_ours {
        missed.fetch_add(1, Ordering::Relaxed); // under the lock: a poll sees the miss or the entry
    }
}

/// Read one request as it arrives and record its token as soon as a complete Host line (or an
/// absolute address) gives one, then answer. Reads stop at the token, at the end of the headers, at
/// the end of the stream, at `MAX_HTTP_BYTES` or at the idle time. What has arrived by then is all that
/// is looked at, and a connection that the idle time cut without a token may have been a callback.
async fn capture_request(
    mut stream: tokio::net::TcpStream,
    peer: SocketAddr,
    domain: &str,
    inbox: &Mutex<Inbox>,
    open: &OpenConnections,
    id: u64,
    idle: std::time::Duration,
) -> Capture {
    let mut buf = vec![0u8; MAX_HTTP_BYTES];
    let mut n = 0;
    let mut token = None;
    let mut scan = HeaderScan::default();
    let cut = tokio::time::timeout(idle, async {
        while n < MAX_HTTP_BYTES {
            match stream.read(&mut buf[n..]).await {
                Ok(0) | Err(_) => break,
                Ok(k) => n += k,
            }
            let raw = String::from_utf8_lossy(&buf[..n]);
            // the names are collected without the lock; the lock is held only to compare them
            let names = scan.names(&raw, domain);
            token = first_minted(&names, &inbox.lock().minted);
            if token.is_some() || scan.ended {
                break;
            }
        }
    })
    .await
    .is_err();
    let raw = String::from_utf8_lossy(&buf[..n]).into_owned();
    let outcome = match token {
        Some(token) => {
            inbox.lock().record(Interaction {
                token,
                protocol: InteractionProtocol::Http,
                source: Some(peer.to_string()),
                raw: raw.lines().next().unwrap_or("").chars().take(256).collect(),
            });
            // the hit is in the inbox; the connection is no possible miss any more
            open.lock().remove(&id);
            Capture::Recorded
        }
        // the listener itself hung up on a client that had not finished: it cannot know whose request
        // that was; a request that fills the buffer without a token, or a Host line cut off inside a
        // name that could still be ours, may also have been a callback
        None if cut => Capture::Missed,
        None if n >= MAX_HTTP_BYTES => Capture::Missed,
        None if !scan.ended && cut_off_host_could_be_ours(&raw[scan.done.min(raw.len())..], &inbox.lock().minted) => Capture::Missed,
        None => Capture::Nothing,
    };
    if n > 0 {
        // Respond 200 (capture-only; never fetch/forward/proxy the callback). The answer is 59 bytes
        // and always fits the socket's send buffer of a fresh connection, so this cannot block.
        let _ = stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await;
    }
    outcome
}

/// What has been read of the headers of one request. `names` looks only at the lines that arrived
/// since the last call (from the start of the line that was unfinished), so the work over a request is
/// proportional to its size however many reads it comes in.
#[derive(Default)]
struct HeaderScan {
    /// Offset of the first byte not yet examined: the start of the unfinished last line.
    done: usize,
    /// Complete lines examined so far.
    lines: usize,
    /// An empty line has ended the headers (CRLF or bare LF): what follows is a body.
    ended: bool,
}

impl HeaderScan {
    /// The names a request has put forward since the last call, in order: the authority of an absolute
    /// request address, the value of each complete Host line, and the unfinished last line when it is
    /// a Host line (a whole token needs no line break). Nothing after the empty line is looked at.
    fn names(&mut self, raw: &str, domain: &str) -> Vec<String> {
        let mut found = Vec::new();
        let mut push = |host: &str| found.extend(label_token(host.split(':').next().unwrap_or(""), domain));
        while !self.ended {
            let rest = &raw[self.done.min(raw.len())..];
            let Some(end) = rest.find('\n') else { break };
            // empty means nothing but a carriage return before the line feed; empty lines before the
            // request line are skipped
            let empty = matches!(&rest[..end], "" | "\r");
            if empty && self.lines == 0 {
                self.done += end + 1;
                continue;
            }
            let line = rest[..end].trim();
            if self.lines == 0 {
                // `GET http://<name>/path HTTP/1.1`
                let target = line.split_whitespace().nth(1).unwrap_or("");
                let authority = target.strip_prefix("http://").or_else(|| target.strip_prefix("https://"));
                if let Some(authority) = authority {
                    push(authority.split(['/', '?']).next().unwrap_or(""));
                }
            } else if empty {
                self.ended = true;
            }
            if let Some(value) = host_value(line) {
                push(value);
            }
            self.done += end + 1;
            self.lines += 1;
        }
        if !self.ended {
            // the unfinished line is looked at again with the next read, when it has grown
            if let Some(value) = host_value(raw[self.done.min(raw.len())..].trim()) {
                push(value);
            }
        }
        found
    }
}

/// The first of `names` that is a token this session minted.
fn first_minted(names: &[String], minted: &HashSet<String>) -> Option<String> {
    names.iter().find(|name| minted.contains(*name)).cloned()
}

/// The token of a minted name in a (partial) request. A name cut off inside the token is never taken: a
/// token has a fixed length, so a name that equals a minted token is whole.
#[cfg(test)]
fn request_token(raw: &str, domain: &str, minted: &HashSet<String>) -> Option<String> {
    first_minted(&HeaderScan::default().names(raw, domain), minted)
}

/// The value of a `Host:` line (the name is case-insensitive), trimmed.
fn host_value(line: &str) -> Option<&str> {
    let (name, value) = line.split_once(':')?;
    name.eq_ignore_ascii_case("host").then(|| value.trim())
}

/// Whether the last, unfinished line of a request is a Host line whose name could still be a token of
/// this session (its first label so far is empty or the start of a minted token, and no dot after
/// it shows that the label is whole).
fn cut_off_host_could_be_ours(partial: &str, minted: &HashSet<String>) -> bool {
    let Some(value) = host_value(partial.trim()) else {
        return false;
    };
    let value = value.to_ascii_lowercase();
    let name = value.split(':').next().unwrap_or("");
    name.is_empty() || minted.iter().any(|t| t.starts_with(name))
}

/// Datagrams the kernel dropped before the socket at `ip:port` read them (full receive buffer), from
/// the table of UDP sockets: one line per socket, the local address in hex (`0100007F:C350`, the IPv4
/// bytes as a little-endian number, then the port), the drop count in the last column. `0` when the
/// table is not there (not Linux).
fn udp_drops(ip: Ipv4Addr, port: u16) -> usize {
    std::fs::read_to_string("/proc/net/udp").map_or(0, |table| udp_drops_in(&table, ip, port))
}

/// Connections the kernel dropped since boot because an accept queue was full (`ListenOverflows` in the
/// `TcpExt` lines of `/proc/net/netstat`: a line of names, then a line of values). `0` when the table is
/// not there (not Linux).
fn listen_overflows() -> usize {
    std::fs::read_to_string("/proc/net/netstat").map_or(0, |table| listen_overflows_in(&table))
}

fn listen_overflows_in(table: &str) -> usize {
    let mut lines = table.lines();
    while let (Some(names), Some(values)) = (lines.next(), lines.next()) {
        if names.starts_with("TcpExt:") {
            let at = names.split_whitespace().position(|name| name == "ListenOverflows");
            return at.and_then(|at| values.split_whitespace().nth(at)?.parse().ok()).unwrap_or(0);
        }
    }
    0
}

fn udp_drops_in(table: &str, ip: Ipv4Addr, port: u16) -> usize {
    let wanted = format!("{:08X}:{port:04X}", u32::from_le_bytes(ip.octets()));
    table
        .lines()
        .skip(1)
        .filter_map(|line| {
            let mut cols = line.split_whitespace();
            let local = cols.nth(1)?;
            if !local.eq_ignore_ascii_case(&wanted) {
                return None;
            }
            line.split_whitespace().last()?.parse::<usize>().ok()
        })
        .sum()
}

/// The leftmost label of `name` when it is a subdomain of `domain` (or the first label otherwise).
fn label_token(name: &str, domain: &str) -> Option<String> {
    // a resolver may randomize the case of the name (0x20 encoding) and minted tokens are lowercase
    let name = name.to_ascii_lowercase();
    let domain = domain.to_ascii_lowercase();
    let name = name.trim_end_matches('.');
    let prefix = match name.strip_suffix(domain.as_str()) {
        Some(p) => p.trim_end_matches('.'),
        None => name,
    };
    let first = prefix.split('.').next()?.trim();
    if first.is_empty() {
        None
    } else {
        Some(first.to_string())
    }
}

impl Collaborator for LocalCollaborator {
    fn domain(&self) -> &str {
        &self.domain
    }

    fn mint(&self) -> MintedToken {
        let nonce: u64 = self.rng.lock().random();
        let token = format!("evo{nonce:016x}");
        // only tokens minted here are kept from the network
        self.inbox.lock().minted.insert(token.clone());
        let host = format!("{token}.{}", self.domain);
        MintedToken { token, host }
    }

    fn register<'a>(
        &'a self,
    ) -> Pin<Box<dyn std::future::Future<Output = anyhow::Result<()>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }

    fn poll<'a>(
        &'a self,
    ) -> Pin<Box<dyn std::future::Future<Output = anyhow::Result<Vec<Interaction>>> + Send + 'a>>
    {
        Box::pin(async move {
            // an ended capture task is a listener that hears nothing: not "nothing observed"
            if self.tasks.iter().any(|t| t.is_finished()) {
                anyhow::bail!("the OAST listener stopped capturing");
            }
            // connections open now that have given no token may carry the callback; those that ended
            // count only as misses (read under the lock the ending connections use)
            let (ip, port) = self.dns_addr_for_drops;
            let counted = {
                let open = self.open.lock();
                open.len() + self.missed.load(Ordering::Relaxed)
            };
            // connections the kernel dropped before the accept loop saw them: the count is host wide, so it
            // can only make a result more cautious
            let overflowed = (self.overflows)().saturating_sub(self.overflow_base);
            self.surfaced.store(counted + (self.drops)(ip, port) + overflowed, Ordering::Relaxed);
            Ok(std::mem::take(&mut self.inbox.lock().items))
        })
    }

    fn deregister<'a>(
        &'a self,
    ) -> Pin<Box<dyn std::future::Future<Output = anyhow::Result<()>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }

    fn undecodable(&self) -> usize {
        self.surfaced.load(Ordering::Relaxed)
    }

    fn undecodable_cause(&self) -> &str {
        "connections, packets or requests of the listener were turned away, were still open without a \
         token, were closed at the listener's time limit without a token, were cut off in the Host \
         line or were dropped by the kernel, so a callback may have been missed"
    }

    fn limits_note(&self) -> Option<&str> {
        self.note.as_deref()
    }

    fn callbacks_may_be_unreachable(&self) -> bool {
        self.dns_forward && !self.dns_seen.load(Ordering::Relaxed)
    }

    fn status(&self) -> CapabilityStatus {
        if self.tasks.iter().any(|t| t.is_finished()) {
            return CapabilityStatus::Unavailable;
        }
        CapabilityStatus::Supported
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_qname_and_extracts_token() {
        // A DNS query for "tok123.oast.local": header(12) + labels + 0 + qtype + qclass.
        let mut pkt = vec![0u8; 12];
        for label in ["tok123", "oast", "local"] {
            pkt.push(label.len() as u8);
            pkt.extend_from_slice(label.as_bytes());
        }
        pkt.push(0);
        pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // A, IN
        assert_eq!(parse_qname(&pkt).as_deref(), Some("tok123.oast.local"));
        assert_eq!(extract_dns_token(&pkt, "oast.local").as_deref(), Some("tok123"));
    }

    #[test]
    fn builds_valid_a_answer() {
        let mut query = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        query.extend_from_slice(&[3, b'w', b'w', b'w', 9, b'o', b'a', b's', b't', b'.', b'l', b'o', b'c', b'a', 0, 0x00, 0x01, 0x00, 0x01]);
        // "www" + "oast.loca" is not in the zone `oast.local`: no reply at all
        assert!(dns_reply(&query, "oast.local", Some(Ipv4Addr::LOCALHOST)).is_none());
        let mut query = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        query.extend_from_slice(&[3, b'w', b'w', b'w', 4, b'o', b'a', b's', b't', 5, b'l', b'o', b'c', b'a', b'l', 0, 0x00, 0x01, 0x00, 0x01]);
        let ans = dns_reply(&query, "oast.local", Some(Ipv4Addr::new(192, 0, 2, 7))).unwrap();
        assert_eq!(ans[2] & 0x80, 0x80, "QR set");
        assert_eq!(ans[2] & 0x04, 0x04, "authoritative");
        assert_eq!(&ans[6..8], &[0x00, 0x01], "ANCOUNT = 1");
        assert_eq!(&ans[ans.len() - 4..], &[192, 0, 2, 7], "A RDATA = the configured address");
    }

    /// The kernel's drops are part of what `undecodable` reports: with a count supplied, a poll adds it
    /// to the connections that were missed.
    #[tokio::test]
    async fn the_drops_of_the_kernel_are_added_to_the_count_of_a_poll() {
        let mut l = LocalCollaborator::start_with_ports("oast.local", Ipv4Addr::LOCALHOST, 9, (0, 0)).await.unwrap();
        l.drops = |_, _| 7;
        l.poll().await.unwrap();
        assert_eq!(l.undecodable(), 7);
    }

    /// The rise of the kernel's count of connections dropped at a full accept queue is added to the count
    /// of a poll; with no rise nothing is added.
    #[tokio::test]
    async fn the_rise_of_the_accept_queue_overflows_is_added_to_the_count_of_a_poll() {
        let mut l = LocalCollaborator::start_with_ports("oast.local", Ipv4Addr::LOCALHOST, 10, (0, 0)).await.unwrap();
        l.overflows = || 13;
        l.overflow_base = 10;
        l.poll().await.unwrap();
        assert_eq!(l.undecodable(), 3, "a rise of 3 gives 3");
        l.overflow_base = 13;
        l.poll().await.unwrap();
        assert_eq!(l.undecodable(), 0, "no rise adds nothing");
    }

    #[test]
    fn the_overflow_count_is_read_from_the_tcpext_lines() {
        let table = "TcpExt: SyncookiesSent ListenOverflows ListenDrops\nTcpExt: 5 4581 4600\nIpExt: InNoRoutes\nIpExt: 1\n";
        assert_eq!(listen_overflows_in(table), 4581);
        assert_eq!(listen_overflows_in("Ip: Forwarding\nIp: 1\n"), 0);
    }

    /// The search resumes at the unfinished line: a request that arrives one byte at a time and holds
    /// thousands of Host lines is examined once, line by line, and still gives the token at the end.
    #[test]
    fn the_search_goes_on_at_the_last_unfinished_line() {
        let minted = HashSet::from(["abc999".to_string()]);
        let mut request = String::from("GET / HTTP/1.1\r\n");
        for i in 0..3000 {
            request.push_str(&format!("Host: n{i}.invalid\r\n"));
        }
        request.push_str("Host: abc999.oast.local\r\n");
        let mut scan = HeaderScan::default();
        let mut seen = 0;
        for end in 1..=request.len() {
            if !request.is_char_boundary(end) {
                continue;
            }
            seen += scan.names(&request[..end], "oast.local").len();
        }
        assert_eq!(scan.lines, 3002, "every line examined once");
        assert!(seen < 3 * 3002 + request.len(), "{seen} names for {} reads", request.len());
        assert_eq!(request_token(&request, "oast.local", &minted).as_deref(), Some("abc999"));
    }

    #[test]
    fn extracts_http_host_token() {
        let raw = "GET / HTTP/1.1\r\nHost: abc999.oast.local\r\n\r\n";
        let minted = HashSet::from(["abc999".to_string()]);
        assert_eq!(request_token(raw, "oast.local", &minted).as_deref(), Some("abc999"));
    }

    /// A capture task that has ended must not look like a quiet network: the poll fails and the
    /// status says the listener is unavailable.
    #[tokio::test]
    async fn a_poll_fails_when_a_capture_task_has_ended() {
        let l = LocalCollaborator::start_with_ports("oast.local", Ipv4Addr::LOCALHOST, 7, (0, 0)).await.unwrap();
        assert!(l.poll().await.is_ok());
        assert_eq!(l.status(), CapabilityStatus::Supported);
        l.tasks[1].abort();
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(l.poll().await.is_err());
        assert_ne!(l.status(), CapabilityStatus::Supported);
    }

    /// The kernel's count of datagrams it dropped before the socket read them is read from the
    /// table of UDP sockets (`/proc/net/udp`): one line per socket, the port in hex after the colon
    /// of the local address, the drop count in the last column.
    #[test]
    fn the_drop_count_of_a_udp_socket_is_read_from_the_socket_table() {
        let table = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n\
                     \u{20} 3: 0100007F:C350 00000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 12345 2 0000000000000000 17\n\
                     \u{20} 4: 0100007F:C351 00000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 12346 2 0000000000000000 3\n";
        let lo = Ipv4Addr::LOCALHOST;
        assert_eq!(udp_drops_in(table, lo, 0xC350), 17);
        assert_eq!(udp_drops_in(table, lo, 0xC351), 3);
        assert_eq!(udp_drops_in(table, lo, 1), 0, "an unknown port has none");
        assert_eq!(udp_drops_in(table, Ipv4Addr::new(10, 0, 0, 1), 0xC350), 0, "the same port on another address is another socket");
    }

    // ── oast-limits-5 ──

    /// A query packet for the labels given, each as raw bytes (the question is `A IN`).
    fn packet(labels: &[&[u8]]) -> Vec<u8> {
        let mut pkt = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        for label in labels {
            pkt.push(label.len() as u8);
            pkt.extend_from_slice(label);
        }
        pkt.extend_from_slice(&[0, 0x00, 0x01, 0x00, 0x01]);
        pkt
    }

    /// listener-v1-3: no reply, and no token, for a label over 63 bytes, a name over 255 bytes, and a label
    /// that holds a dot (it would be read as two labels).
    #[test]
    fn malformed_names_and_names_with_a_dot_inside_a_label_get_no_reply() {
        let zone = "oast.local";
        let ok = packet(&[b"tok", b"oast", b"local"]);
        assert!(dns_reply(&ok, zone, None).is_some());
        let long_label = [b'a'; 64];
        let bad = [
            packet(&[&long_label, b"oast", b"local"]),
            packet(&[b"evil.oast", b"local"]),
            packet(&[b"x.oast.local"]),
            packet(&[&[b'b'; 60], &[b'c'; 60], &[b'd'; 60], &[b'e'; 60], b"oast", b"local"]), // 256 bytes or more
        ];
        for pkt in bad {
            assert!(dns_reply(&pkt, zone, None).is_none());
            assert!(extract_dns_token(&pkt, zone).is_none());
        }
        let longest = packet(&[&[b'a'; 63], b"oast", b"local"]); // 63-byte label stays valid
        assert!(dns_reply(&longest, zone, None).is_some());
    }

    /// listener-v1-5: no A record for another class, and no reply to an opcode other than a query.
    #[test]
    fn another_class_gets_no_a_record_and_another_opcode_gets_no_reply() {
        let zone = "oast.local";
        let address = Some(Ipv4Addr::new(192, 0, 2, 7));
        let mut chaos = packet(&[b"tok", b"oast", b"local"]);
        let n = chaos.len();
        chaos[n - 1] = 3; // class CH
        let reply = dns_reply(&chaos, zone, address).unwrap();
        assert_eq!(&reply[6..8], &[0, 0], "no answer record for another class");
        let mut notify = packet(&[b"tok", b"oast", b"local"]);
        notify[2] |= 4 << 3; // opcode 4
        assert!(dns_reply(&notify, zone, address).is_none());
    }

    /// listener-v1-2: the constructors for tests read no counter of the host.
    #[tokio::test]
    async fn the_constructors_for_tests_do_not_read_the_counter_of_the_host() {
        let l = LocalCollaborator::start_with_ports("oast.local", Ipv4Addr::LOCALHOST, 100, (0, 0)).await.unwrap();
        assert_eq!(((l.overflows)(), l.overflow_base), (0, 0));
        let l = LocalCollaborator::start_with_limits("oast.local", Ipv4Addr::LOCALHOST, 101, 8, std::time::Duration::from_secs(1)).await.unwrap();
        assert_eq!(((l.overflows)(), l.overflow_base), (0, 0));
    }

    /// listener-v1-5: `start` asks for ports 53 and 80 and reads the real counter.
    #[test]
    fn start_asks_for_ports_53_and_80_and_reads_the_real_counter() {
        assert_eq!(PUBLIC_PORTS, (53, 80));
        assert_eq!(START_OVERFLOWS as usize, listen_overflows as fn() -> usize as usize);
    }
}
