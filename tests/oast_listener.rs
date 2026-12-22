//! v8.0 opt-in OAST listener — net-free e2e (P48, OAST-03, SC5, BUILD-16).
//!
//! Gated on `oast-listener`. Runs:  cargo test --features oast-listener --test oast_listener
//!
//! Exercises the hand-rolled capture-only `LocalCollaborator` end to end WITHOUT any real network
//! beyond loopback: a minted token's callback is driven directly at the bound UDP (DNS) + TCP (HTTP)
//! ports, then `drain_and_correlate` (P46) confirms plant→harvest→correlate against a real-ish
//! collaborator (not only the Mock). SC5: this drives the plant DIRECTLY (a synthetic PendingProbe);
//! the detector-driven e2e is a P49 criterion.

#![cfg(feature = "oast-listener")]

mod common;

use std::net::Ipv4Addr;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

use evocrawl::capability::CapabilityStatus;
use evocrawl::detect::findings::{Confidence, Severity};
use evocrawl::detect::inject::coverage::FamilyCoverage;
use evocrawl::detect::ScanReport;
use evocrawl::oast::pending::{ConfidenceRule, PendingProbe, PendingRegistry};
use evocrawl::oast::{drain_and_correlate, Collaborator, LocalCollaborator, PollConfig};
use evocrawl::report::AttackSurface;

const DOMAIN: &str = "oast.local";

/// Build a minimal DNS A query packet for `name`.
fn dns_query(name: &str) -> Vec<u8> {
    let mut pkt = vec![0x13, 0x37, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]; // id, RD, qd=1
    for label in name.split('.') {
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // A, IN
    pkt
}

async fn send_dns(addr: std::net::SocketAddr, name: &str) {
    let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    sock.send_to(&dns_query(name), addr).await.unwrap();
    // Read the answer so the responder path (emit valid A answer) is exercised.
    let mut buf = [0u8; 512];
    let _ = tokio::time::timeout(std::time::Duration::from_millis(500), sock.recv_from(&mut buf)).await;
}

async fn send_http(addr: std::net::SocketAddr, host: &str) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let req = format!("GET /callback HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(std::time::Duration::from_millis(500), stream.read_to_end(&mut buf)).await;
}

/// The listener captures both a DNS and an HTTP callback for a minted token (emits a valid DNS answer).
#[tokio::test]
async fn listener_captures_dns_and_http_callbacks() {
    let listener = LocalCollaborator::start_with_ports(DOMAIN, Ipv4Addr::LOCALHOST, 1, (0, 0)).await.unwrap();
    let m = listener.mint();
    let host = format!("{}.{DOMAIN}", m.token);

    send_dns(listener.dns_addr(), &host).await;
    send_http(listener.http_addr(), &host).await;
    // Give the capture tasks a moment to record.
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    let interactions = listener.poll().await.unwrap();
    assert_eq!(interactions.len(), 2, "captured DNS + HTTP callbacks: {interactions:?}");
    assert!(interactions.iter().all(|i| i.token == m.token), "both tagged with the minted token");
    assert!(interactions.iter().any(|i| matches!(i.protocol, evocrawl::oast::InteractionProtocol::Dns)));
    assert!(interactions.iter().any(|i| matches!(i.protocol, evocrawl::oast::InteractionProtocol::Http)));
}

fn minimal_report() -> ScanReport {
    use evocrawl::crawl::StopReason;
    crate::common::blank_report(AttackSurface {
        stopped_reason: StopReason::MaxPages,
        ..crate::common::blank_surface("http://target.example/".to_string())
    })
}

fn synthetic_probe(m: &evocrawl::oast::MintedToken) -> PendingProbe {
    PendingProbe {
        token: m.token.clone(),
        family: "ssrf".to_string(),
        kind: "ssrf".to_string(),
        severity: Severity::High,
        cwe: 918,
        confidence: ConfidenceRule::ByProtocol {
            http: Confidence::Firm,
            dns: Confidence::Tentative,
        },
        endpoint: "http://target.example/fetch".to_string(),
        param: "url".to_string(),
        payload: m.host.clone(),
        request: evocrawl::detect::findings::ReproducibleRequest {
            method: "GET".to_string(),
            url: "http://target.example/fetch".to_string(),
            headers: vec![],
            body: None,
            curl: String::new(),
        },
        note: "ssrf synthetic plant".to_string(),
    }
}

/// SC5 — plant→harvest→correlate against the real listener (synthetic probe): a recorded PendingProbe
/// whose token calls back over HTTP correlates into a Firm finding + Supported coverage.
#[tokio::test]
async fn plant_harvest_correlate_via_listener() {
    let listener = LocalCollaborator::start_with_ports(DOMAIN, Ipv4Addr::LOCALHOST, 2, (0, 0)).await.unwrap();
    let registry = PendingRegistry::new();
    registry.register_family("ssrf");

    let m = listener.mint();
    registry.record(synthetic_probe(&m));

    // The target "fetches" the collaborator URL over HTTP.
    send_http(listener.http_addr(), &m.host).await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    let mut report = minimal_report();
    let poll = PollConfig { rounds: 3, interval: std::time::Duration::ZERO };
    drain_and_correlate(&mut report, &registry, Some(&listener as &dyn Collaborator), &poll)
        .await
        .unwrap();

    assert_eq!(report.findings.len(), 1, "HTTP callback correlated into a finding");
    assert_eq!(report.findings[0].kind, "ssrf");
    assert_eq!(report.findings[0].confidence, Confidence::Firm, "HTTP ⇒ Firm");
    let cov: &FamilyCoverage = report.family_coverage.iter().find(|r| r.family == "ssrf").unwrap();
    assert_eq!(cov.status, CapabilityStatus::Supported);
}

/// Poll until `token` is among the captured interactions (a callback may be retried, as a resolver does).
async fn poll_until(listener: &LocalCollaborator, token: &str, mut resend: impl FnMut()) -> Vec<evocrawl::oast::Interaction> {
    let mut seen = Vec::new();
    for _ in 0..50 {
        resend();
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        seen.extend(listener.poll().await.unwrap());
        if seen.iter().any(|i| i.token == token) {
            break;
        }
    }
    seen
}

/// A resolver that randomizes the case of the name (0x20 encoding) and a client that writes the Host in
/// capitals both still reach the token: minted tokens are lowercase and the match ignores case.
#[tokio::test]
async fn callbacks_match_whatever_the_case_of_the_name() {
    let listener = LocalCollaborator::start_with_ports(DOMAIN, Ipv4Addr::LOCALHOST, 3, (0, 0)).await.unwrap();
    let m = listener.mint();
    assert_eq!(m.token, m.token.to_ascii_lowercase(), "minted tokens are lowercase");
    let mixed: String = m.host.chars().enumerate().map(|(i, c)| if i % 2 == 0 { c.to_ascii_uppercase() } else { c }).collect();
    assert_ne!(mixed, m.host);

    send_dns(listener.dns_addr(), &mixed).await;
    send_http(listener.http_addr(), &mixed.to_ascii_uppercase()).await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let interactions = listener.poll().await.unwrap();
    assert_eq!(interactions.len(), 2, "DNS and HTTP: {interactions:?}");
    assert!(interactions.iter().all(|i| i.token == m.token), "{interactions:?}");
}

/// A flood of queries and requests for names that were never minted, and of repeats of a minted one,
/// leaves at most one interaction per token and protocol in the inbox, and the planted token is still found.
#[tokio::test]
async fn a_flood_does_not_fill_the_inbox_and_the_planted_token_is_found() {
    let listener = LocalCollaborator::start_with_ports(DOMAIN, Ipv4Addr::LOCALHOST, 4, (0, 0)).await.unwrap();
    let m = listener.mint();
    let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    for i in 0..3000 {
        sock.send_to(&dns_query(&format!("junk{i}.{DOMAIN}")), listener.dns_addr()).await.unwrap();
        sock.send_to(&dns_query(&format!("junk{i}.elsewhere.example")), listener.dns_addr()).await.unwrap();
        sock.send_to(&dns_query(&m.host), listener.dns_addr()).await.unwrap();
    }
    for i in 0..30 {
        send_http(listener.http_addr(), &format!("junk{i}.{DOMAIN}")).await;
        send_http(listener.http_addr(), &m.host).await;
    }
    let dns = listener.dns_addr();
    let host = m.host.clone();
    let interactions = poll_until(&listener, &m.token, || {
        let host = host.clone();
        tokio::spawn(async move { send_dns(dns, &host).await });
    })
    .await;
    assert!(interactions.iter().any(|i| i.token == m.token), "the planted token is found");
    assert!(interactions.iter().all(|i| i.token == m.token), "only tokens of this session are kept: {}", interactions.len());
    assert!(interactions.len() <= 2, "one per token and protocol, got {}", interactions.len());
    // later repeats are not kept either
    send_dns(listener.dns_addr(), &m.host).await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert!(listener.poll().await.unwrap().is_empty());
}

/// Connections that stay open do not pile up: past the limit a connection is closed at once, and an idle
/// one is closed after the idle time, so a planted callback still gets through afterwards.
#[tokio::test]
async fn idle_and_surplus_connections_are_closed() {
    let idle = std::time::Duration::from_millis(1500);
    let listener = LocalCollaborator::start_with_limits(DOMAIN, Ipv4Addr::LOCALHOST, 5, 2, idle).await.unwrap();
    let m = listener.mint();
    let mut held = vec![TcpStream::connect(listener.http_addr()).await.unwrap(), TcpStream::connect(listener.http_addr()).await.unwrap()];
    tokio::time::sleep(std::time::Duration::from_millis(200)).await; // both are accepted and counted
    let mut surplus = TcpStream::connect(listener.http_addr()).await.unwrap();
    let mut buf = [0u8; 16];
    let closed = tokio::time::timeout(std::time::Duration::from_secs(10), surplus.read(&mut buf)).await;
    assert!(matches!(closed, Ok(Ok(0)) | Ok(Err(_))), "a connection over the limit is closed at once: {closed:?}");
    for stream in &mut held {
        let closed = tokio::time::timeout(std::time::Duration::from_secs(30), stream.read(&mut buf)).await;
        assert!(matches!(closed, Ok(Ok(0)) | Ok(Err(_))), "an idle connection is closed: {closed:?}");
    }
    send_http(listener.http_addr(), &m.host).await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert_eq!(listener.poll().await.unwrap().len(), 1, "the planted callback gets through");
}

/// A request whose headers arrive in pieces (the Host header in a second packet) still gives its token.
#[tokio::test]
async fn a_host_header_in_a_second_packet_is_captured() {
    let listener = LocalCollaborator::start_with_ports(DOMAIN, Ipv4Addr::LOCALHOST, 6, (0, 0)).await.unwrap();
    let m = listener.mint();
    let mut stream = TcpStream::connect(listener.http_addr()).await.unwrap();
    stream.set_nodelay(true).unwrap();
    stream.write_all(b"GET /callback HTTP/1.1\r\n").await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    stream.write_all(format!("Host: {}\r\nConnection: close\r\n\r\n", m.host).as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), stream.read_to_end(&mut buf)).await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert_eq!(listener.poll().await.unwrap().len(), 1, "the token of the second packet is captured");
}

/// A callback turned away because every slot is held is counted, and the drain then reports the family
/// as unknown (`Unavailable`), not "nothing observed": the planted hit may have been that callback.
#[tokio::test]
async fn a_hit_turned_away_while_all_slots_are_held_makes_the_family_unknown() {
    let listener = LocalCollaborator::start_with_limits(DOMAIN, Ipv4Addr::LOCALHOST, 8, 1, std::time::Duration::from_secs(10)).await.unwrap();
    let registry = PendingRegistry::new();
    registry.register_family("ssrf");
    let m = listener.mint();
    registry.record(synthetic_probe(&m));
    let _held = TcpStream::connect(listener.http_addr()).await.unwrap(); // takes the only slot, sends nothing
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    // the listener waits a short, bounded time for a slot, then turns the connection away: it closes it
    let mut turned_away = TcpStream::connect(listener.http_addr()).await.unwrap();
    turned_away.write_all(format!("GET / HTTP/1.1\r\nHost: {}\r\n\r\n", m.host).as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    let closed = tokio::time::timeout(std::time::Duration::from_secs(20), turned_away.read_to_end(&mut buf)).await;
    assert!(closed.is_ok() && buf.is_empty(), "closed without an answer");

    let mut report = minimal_report();
    let poll = PollConfig { rounds: 2, interval: std::time::Duration::ZERO };
    drain_and_correlate(&mut report, &registry, Some(&listener as &dyn Collaborator), &poll).await.unwrap();
    assert!(report.findings.is_empty());
    let cov = report.family_coverage.iter().find(|r| r.family == "ssrf").unwrap();
    assert_eq!(cov.status, CapabilityStatus::Unavailable, "{}", cov.note);
    assert!(!cov.note.contains("no out-of-band interaction observed"), "{}", cov.note);
}

/// A client that sends a complete Host line and then hangs is a real callback: when the idle time runs
/// out the token is looked for in what arrived. A Host line cut off in the middle of the name is never
/// taken as a token (it could be a wrong one), and counts as missed when it could still have been ours.
#[tokio::test]
async fn a_complete_host_line_is_captured_when_the_client_hangs_and_a_cut_off_one_is_missed() {
    let idle = std::time::Duration::from_millis(800);
    let listener = LocalCollaborator::start_with_limits(DOMAIN, Ipv4Addr::LOCALHOST, 9, 8, idle).await.unwrap();
    let m = listener.mint();
    let mut hung = TcpStream::connect(listener.http_addr()).await.unwrap();
    hung.write_all(format!("GET / HTTP/1.1\r\nHost: {}\r\n", m.host).as_bytes()).await.unwrap(); // no empty line, then silence
    let mut cut = TcpStream::connect(listener.http_addr()).await.unwrap();
    cut.write_all(format!("GET / HTTP/1.1\r\nHost: {}", &m.host[..8]).as_bytes()).await.unwrap(); // cut off, no line break
    tokio::time::sleep(std::time::Duration::from_millis(2500)).await; // both are past the idle time
    let seen = listener.poll().await.unwrap();
    assert_eq!(seen.len(), 1, "only the complete Host line is a hit: {seen:?}");
    assert_eq!(seen[0].token, m.token);
    assert_eq!(listener.undecodable(), 1, "the cut-off Host line counts as missed");
    drop((hung, cut));
}

// ── requests read as they arrive, and connections that may hide a callback (code-review-v6-7/-8/-14) ──

/// Open a connection to the HTTP capture, send `bytes` and keep the connection open (nothing else is
/// sent, nothing is read), as a client that waits for its answer does.
async fn hold(listener: &LocalCollaborator, bytes: &[u8]) -> TcpStream {
    let mut stream = TcpStream::connect(listener.http_addr()).await.unwrap();
    stream.write_all(bytes).await.unwrap();
    stream
}

/// Poll for up to 2 s (far below the idle time of 5 s) until `token` shows up.
async fn found_within_two_seconds(listener: &LocalCollaborator, token: &str) -> bool {
    for _ in 0..20 {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        if listener.poll().await.unwrap().iter().any(|i| i.token == token) {
            return true;
        }
    }
    false
}

/// The token is used when its Host line has arrived, not when the reading ends: a client that sends
/// a complete Host line and then waits is a real callback and is found well before the idle time.
#[tokio::test]
async fn a_complete_host_line_then_silence_is_found_at_once() {
    let listener = LocalCollaborator::start_with_ports(DOMAIN, Ipv4Addr::LOCALHOST, 11, (0, 0)).await.unwrap();
    let m = listener.mint();
    let _client = hold(&listener, format!("GET / HTTP/1.1\r\nHost: {}\r\n", m.host).as_bytes()).await;
    assert!(found_within_two_seconds(&listener, &m.token).await);
}

/// Line feeds only (no carriage returns), and the client waits for the answer: found.
#[tokio::test]
async fn line_feeds_only_and_a_waiting_client_is_found_at_once() {
    let listener = LocalCollaborator::start_with_ports(DOMAIN, Ipv4Addr::LOCALHOST, 12, (0, 0)).await.unwrap();
    let m = listener.mint();
    let _client = hold(&listener, format!("GET / HTTP/1.1\nHost: {}\n\n", m.host).as_bytes()).await;
    assert!(found_within_two_seconds(&listener, &m.token).await);
}

/// A whole name without a line break is taken when the dot after the token shows that the token is
/// complete; a name cut off inside the token is never taken.
#[tokio::test]
async fn a_whole_name_without_a_line_break_is_found_and_a_cut_off_token_is_not_taken() {
    let listener = LocalCollaborator::start_with_ports(DOMAIN, Ipv4Addr::LOCALHOST, 13, (0, 0)).await.unwrap();
    let m = listener.mint();
    let _whole = hold(&listener, format!("GET / HTTP/1.1\r\nHost: {}", m.host).as_bytes()).await;
    assert!(found_within_two_seconds(&listener, &m.token).await);

    let other = listener.mint();
    let _cut = hold(&listener, format!("GET / HTTP/1.1\r\nHost: {}", &other.token[..8]).as_bytes()).await;
    assert!(!found_within_two_seconds(&listener, &other.token).await, "a cut-off token is not taken");
}

/// An absolute request address names the host; and a Host line of someone else before ours does
/// not hide ours.
#[tokio::test]
async fn an_absolute_address_and_a_second_host_line_are_read() {
    let listener = LocalCollaborator::start_with_ports(DOMAIN, Ipv4Addr::LOCALHOST, 14, (0, 0)).await.unwrap();
    let a = listener.mint();
    let _abs = hold(&listener, format!("GET http://{}/ HTTP/1.1\r\nHost: proxy.invalid\r\n\r\n", a.host).as_bytes()).await;
    assert!(found_within_two_seconds(&listener, &a.token).await, "absolute address");
    let b = listener.mint();
    let _two = hold(&listener, format!("GET / HTTP/1.1\r\nHost: first.invalid\r\nHost: {}\r\n\r\n", b.host).as_bytes()).await;
    assert!(found_within_two_seconds(&listener, &b.token).await, "second Host line");
}

/// A request that fills the buffer without a Host line may have been a callback: it is counted.
#[tokio::test]
async fn a_full_buffer_without_a_host_line_counts_as_missed() {
    let listener = LocalCollaborator::start_with_ports(DOMAIN, Ipv4Addr::LOCALHOST, 15, (0, 0)).await.unwrap();
    let mut junk = b"GET / HTTP/1.1\r\n".to_vec();
    junk.extend(std::iter::repeat_n(b'a', 9 * 1024));
    let _client = hold(&listener, &junk).await;
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    let _ = listener.poll().await.unwrap();
    assert_eq!(listener.undecodable(), 1);
}

/// Every slot is held and a callback waits for one. At the poll that connection is neither read nor
/// turned away yet, but it may be the callback: the family is unknown, never `not_observed`, and the
/// note names the listener's own causes (no interactsh version).
#[tokio::test]
async fn a_callback_that_waits_for_a_slot_makes_the_family_unknown() {
    let listener = LocalCollaborator::start_with_limits(DOMAIN, Ipv4Addr::LOCALHOST, 16, 2, std::time::Duration::from_secs(30)).await.unwrap();
    let registry = PendingRegistry::new();
    registry.register_family("ssrf");
    let m = listener.mint();
    registry.record(synthetic_probe(&m));
    let _held = [hold(&listener, b"").await, hold(&listener, b"").await];
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let _waiting = hold(&listener, format!("GET / HTTP/1.1\r\nHost: {}\r\n\r\n", m.host).as_bytes()).await;
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;

    let mut report = minimal_report();
    let poll = PollConfig { rounds: 2, interval: std::time::Duration::from_millis(200) };
    drain_and_correlate(&mut report, &registry, Some(&listener as &dyn Collaborator), &poll).await.unwrap();
    let cov = report.family_coverage.iter().find(|r| r.family == "ssrf").unwrap();
    assert_eq!(cov.status, CapabilityStatus::Unavailable, "{}", cov.note);
    assert!(!cov.note.contains("interactsh"), "the listener names its own causes: {}", cov.note);
    assert!(cov.note.contains("listener"), "{}", cov.note);
}

/// A client that resolves the name first and then fetches it: DNS and HTTP in one poll give one
/// Firm finding; DNS alone stays Tentative.
#[tokio::test]
async fn a_dns_lookup_and_the_http_request_give_one_firm_finding() {
    let listener = LocalCollaborator::start_with_ports(DOMAIN, Ipv4Addr::LOCALHOST, 17, (0, 0)).await.unwrap();
    let registry = PendingRegistry::new();
    registry.register_family("ssrf");
    let m = listener.mint();
    registry.record(synthetic_probe(&m));
    send_dns(listener.dns_addr(), &m.host).await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await; // DNS first, then HTTP
    send_http(listener.http_addr(), &m.host).await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let mut report = minimal_report();
    let poll = PollConfig { rounds: 3, interval: std::time::Duration::ZERO };
    drain_and_correlate(&mut report, &registry, Some(&listener as &dyn Collaborator), &poll).await.unwrap();
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].confidence, Confidence::Firm);
}

#[tokio::test]
async fn a_dns_lookup_alone_stays_tentative() {
    let listener = LocalCollaborator::start_with_ports(DOMAIN, Ipv4Addr::LOCALHOST, 18, (0, 0)).await.unwrap();
    let registry = PendingRegistry::new();
    registry.register_family("ssrf");
    let m = listener.mint();
    registry.record(synthetic_probe(&m));
    send_dns(listener.dns_addr(), &m.host).await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let mut report = minimal_report();
    let poll = PollConfig { rounds: 2, interval: std::time::Duration::ZERO };
    drain_and_correlate(&mut report, &registry, Some(&listener as &dyn Collaborator), &poll).await.unwrap();
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].confidence, Confidence::Tentative);
}

// ── the count follows the connections that are open now (a connection that ended is no miss) ──

/// Poll until `undecodable` is `want` (the server tasks run on their own time), up to 10 s.
async fn undecodable_settles_at(listener: &LocalCollaborator, want: usize) -> bool {
    for _ in 0..100 {
        let _ = listener.poll().await.unwrap();
        if listener.undecodable() == want {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    false
}

/// A foreign client that is open at one poll and then finishes with a whole Host line of another
/// name is no miss any more: the count falls back, and later drains do not read "unknown".
#[tokio::test]
async fn a_foreign_connection_that_ended_is_not_counted_any_more() {
    let listener = LocalCollaborator::start_with_ports(DOMAIN, Ipv4Addr::LOCALHOST, 21, (0, 0)).await.unwrap();
    let mut client = hold(&listener, b"GET / HTTP/1.1\r\n").await; // open, no Host line yet
    assert!(undecodable_settles_at(&listener, 1).await, "open at a poll: counted");
    client.write_all(b"Host: elsewhere.invalid\r\n\r\n").await.unwrap();
    assert!(undecodable_settles_at(&listener, 0).await, "ended with another name: not counted any more");

    // a later drain with a planted probe and no hit is `not_observed`
    let registry = PendingRegistry::new();
    registry.register_family("ssrf");
    registry.record(synthetic_probe(&listener.mint()));
    let mut report = minimal_report();
    let poll = PollConfig { rounds: 2, interval: std::time::Duration::ZERO };
    drain_and_correlate(&mut report, &registry, Some(&listener as &dyn Collaborator), &poll).await.unwrap();
    let cov = report.family_coverage.iter().find(|r| r.family == "ssrf").unwrap();
    assert_eq!(cov.status, CapabilityStatus::NotObserved, "{}", cov.note);
}

/// Our own slow callback, open at the first poll, gives its token later: it was recorded, so it is
/// no miss, and the other families stay `not_observed`.
#[tokio::test]
async fn a_slow_callback_that_gave_its_token_is_not_counted_any_more() {
    let listener = LocalCollaborator::start_with_ports(DOMAIN, Ipv4Addr::LOCALHOST, 22, (0, 0)).await.unwrap();
    let m = listener.mint();
    let mut client = hold(&listener, b"GET / HTTP/1.1\r\n").await;
    assert!(undecodable_settles_at(&listener, 1).await);
    client.write_all(format!("Host: {}\r\n\r\n", m.host).as_bytes()).await.unwrap();
    let mut found = false;
    for _ in 0..50 {
        found |= listener.poll().await.unwrap().iter().any(|i| i.token == m.token);
        if found && listener.undecodable() == 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(found, "the callback is found");
    assert_eq!(listener.undecodable(), 0, "it gave its token: no miss");
}

/// A connection that is open at a poll and then ends cut off in the Host line counts once, not twice.
#[tokio::test]
async fn a_connection_that_ends_as_missed_counts_once() {
    let listener = LocalCollaborator::start_with_ports(DOMAIN, Ipv4Addr::LOCALHOST, 23, (0, 0)).await.unwrap();
    let m = listener.mint();
    let client = hold(&listener, format!("GET / HTTP/1.1\r\nHost: {}", &m.token[..8]).as_bytes()).await;
    assert!(undecodable_settles_at(&listener, 1).await, "open: counted");
    drop(client); // closed with the Host line cut off: ends as Missed
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    let _ = listener.poll().await.unwrap();
    assert_eq!(listener.undecodable(), 1, "once");
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let _ = listener.poll().await.unwrap();
    assert_eq!(listener.undecodable(), 1, "and it stays one");
}

// ── a connection the listener cuts at its time limit is a possible miss (code-review-v6-15) ──

/// Wait until the listener has closed `client` (it answers a request that sent bytes, then closes).
async fn closed_by_the_listener(client: &mut TcpStream) {
    let mut sink = Vec::new();
    let done = tokio::time::timeout(std::time::Duration::from_secs(30), client.read_to_end(&mut sink)).await;
    assert!(done.is_ok(), "the listener did not close the connection");
}

/// A client that gives no token before the idle limit and is then cut by the listener may have been
/// the callback. After the cut the count is one, and the drain reports the family as unknown with a
/// note that names the number and this cause, never "no out-of-band interaction observed".
#[tokio::test]
async fn a_connection_cut_at_the_time_limit_without_a_token_makes_the_family_unknown_and_is_named() {
    let idle = std::time::Duration::from_millis(400);
    for (n, label) in ["request line, then silence", "connects, sends nothing", "one byte every 150 ms"].into_iter().enumerate() {
        let listener = LocalCollaborator::start_with_limits(DOMAIN, Ipv4Addr::LOCALHOST, 30 + n as u64, 8, idle).await.unwrap();
        let registry = PendingRegistry::new();
        registry.register_family("ssrf");
        registry.record(synthetic_probe(&listener.mint()));
        let mut client = TcpStream::connect(listener.http_addr()).await.unwrap();
        match n {
            0 => client.write_all(b"GET / HTTP/1.1\r\n").await.unwrap(),
            1 => {}
            _ => {
                for byte in b"GET / HT" {
                    let _ = client.write_all(&[*byte]).await; // the listener cuts the connection meanwhile
                    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
                }
            }
        }
        closed_by_the_listener(&mut client).await;
        tokio::time::sleep(std::time::Duration::from_millis(300)).await; // the connection task ends

        let mut report = minimal_report();
        let poll = PollConfig { rounds: 2, interval: std::time::Duration::ZERO };
        drain_and_correlate(&mut report, &registry, Some(&listener as &dyn Collaborator), &poll).await.unwrap();
        let cov = report.family_coverage.iter().find(|r| r.family == "ssrf").unwrap();
        assert_eq!(cov.status, CapabilityStatus::Unavailable, "{label}: {}", cov.note);
        assert!(!cov.note.contains("no out-of-band interaction observed"), "{label}: {}", cov.note);
        assert!(cov.note.contains("1 ") && cov.note.contains("time limit"), "{label}: the note names the number and the cause: {}", cov.note);
        assert_eq!(listener.undecodable(), 1, "{label}: the cut connection counts once");
    }
}

// ── the search stops at the empty line and takes a whole token without a dot (code-review-v6-16) ──

/// A body line that looks like a Host line is no callback: the headers ended before it.
#[tokio::test]
async fn a_host_line_in_the_body_is_no_callback() {
    let listener = LocalCollaborator::start_with_ports(DOMAIN, Ipv4Addr::LOCALHOST, 40, (0, 0)).await.unwrap();
    let m = listener.mint();
    let mut client = hold(&listener, format!("POST / HTTP/1.1\r\nHost: other.invalid\r\n\r\nHost: {}\r\n", m.host).as_bytes()).await;
    closed_by_the_listener(&mut client).await;
    assert!(!found_within_two_seconds(&listener, &m.token).await, "a body line is not a Host header");
}

/// A Host line that holds the whole token and nothing else (no domain, no dot): the token cannot be
/// cut off, because a token has a fixed length, so it is taken.
#[tokio::test]
async fn a_whole_token_without_a_dot_is_found() {
    let listener = LocalCollaborator::start_with_ports(DOMAIN, Ipv4Addr::LOCALHOST, 41, (0, 0)).await.unwrap();
    let m = listener.mint();
    let _client = hold(&listener, format!("GET / HTTP/1.1\r\nHost: {}", m.token).as_bytes()).await;
    assert!(found_within_two_seconds(&listener, &m.token).await);
}

// ── a test for each condition that had none (code-review-v6-18) ──

/// Bare line feeds end the headers: a foreign client that sends `\n\n` and waits is answered and closed
/// at once, not held until the idle time (here far longer than the wait).
#[tokio::test]
async fn bare_line_feeds_end_the_headers_of_a_foreign_request() {
    let listener = LocalCollaborator::start_with_limits(DOMAIN, Ipv4Addr::LOCALHOST, 42, 8, std::time::Duration::from_secs(60)).await.unwrap();
    let mut client = hold(&listener, b"GET / HTTP/1.1\nHost: foreign.invalid\n\n").await;
    let mut buf = Vec::new();
    let done = tokio::time::timeout(std::time::Duration::from_secs(5), client.read_to_end(&mut buf)).await;
    assert!(done.is_ok() && !buf.is_empty(), "answered and closed at once");
}

/// A callback that is turned away still counts after the connection that held the only slot has
/// ended: the count comes from the turned-away connection itself, not from the open one.
#[tokio::test]
async fn a_turned_away_connection_counts_after_the_holder_has_ended() {
    let listener = LocalCollaborator::start_with_limits(DOMAIN, Ipv4Addr::LOCALHOST, 43, 1, std::time::Duration::from_secs(30)).await.unwrap();
    let m = listener.mint();
    let mut holder = hold(&listener, b"GET / HTTP/1.1\r\n").await; // takes the only slot
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let mut turned_away = hold(&listener, format!("GET / HTTP/1.1\r\nHost: {}\r\n\r\n", m.host).as_bytes()).await;
    let mut buf = Vec::new();
    let closed = tokio::time::timeout(std::time::Duration::from_secs(20), turned_away.read_to_end(&mut buf)).await;
    assert!(closed.is_ok() && buf.is_empty(), "turned away without an answer");
    // the holder ends with the name of someone else: it is no miss
    holder.write_all(b"Host: elsewhere.invalid\r\n\r\n").await.unwrap();
    closed_by_the_listener(&mut holder).await;
    assert!(undecodable_settles_at(&listener, 1).await, "the turned-away connection is still a miss");
}

// ── the listener answers with its public address and builds a clean authoritative reply ──

/// A DNS query for `name` of type `qtype`, with an EDNS record (OPT, 4096 bytes) when `edns`.
fn query(name: &str, qtype: u16, edns: bool) -> Vec<u8> {
    let mut pkt = vec![0x42, 0x24, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, u8::from(edns)];
    for label in name.split('.') {
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&[0x00, 0x01]);
    if edns {
        pkt.extend_from_slice(&[0, 0x00, 0x29, 0x10, 0x00, 0, 0, 0, 0, 0x00, 0x00]);
    }
    pkt
}

/// Send `packet` to the DNS capture of the listener and return the reply (empty when none comes).
async fn ask(listener: &LocalCollaborator, packet: &[u8]) -> Vec<u8> {
    let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    sock.send_to(packet, listener.dns_addr()).await.unwrap();
    let mut buf = [0u8; 1024];
    match tokio::time::timeout(std::time::Duration::from_secs(2), sock.recv_from(&mut buf)).await {
        Ok(Ok((n, _))) => buf[..n].to_vec(),
        _ => Vec::new(),
    }
}

/// One answer record: `(type, class, rdata)`.
type Answer = (u16, u16, Vec<u8>);

/// A reply read by a small parser that shares nothing with the listener: `(flags, counts, answers)`,
/// every answer as `(type, class, rdata)`. Panics on a malformed reply.
fn read_reply(reply: &[u8]) -> (u16, [u16; 4], Vec<Answer>, usize) {
    let word = |at: usize| u16::from_be_bytes([reply[at], reply[at + 1]]);
    let counts = [word(4), word(6), word(8), word(10)];
    let mut at = 12;
    for _ in 0..counts[0] {
        while reply[at] != 0 {
            at += 1 + usize::from(reply[at]);
        }
        at += 1 + 4;
    }
    let mut answers = Vec::new();
    for _ in 0..counts[1] {
        at += if reply[at] & 0xC0 == 0xC0 { 2 } else { panic!("an answer name that is not a pointer") };
        let (kind, class, len) = (word(at), word(at + 2), usize::from(word(at + 8)));
        answers.push((kind, class, reply[at + 10..at + 10 + len].to_vec()));
        at += 10 + len;
    }
    (word(2), counts, answers, at)
}

const AUTHORITATIVE: u16 = 0x0400;
const RECURSION_AVAILABLE: u16 = 0x0080;

async fn addressed(seed: u64) -> LocalCollaborator {
    LocalCollaborator::start_with_limits("oast.local=192.0.2.7", Ipv4Addr::LOCALHOST, seed, 8, std::time::Duration::from_secs(5)).await.unwrap()
}

/// An A query with an EDNS record gets one A record with the configured address, the authoritative bit,
/// no recursion bit, the counts of what is there, no EDNS record, and no more bytes than the question
/// and the answer need.
#[tokio::test]
async fn an_a_query_with_edns_gets_one_authoritative_record_with_the_configured_address() {
    let listener = addressed(50).await;
    let m = listener.mint();
    let packet = query(&m.host, 1, true);
    let reply = ask(&listener, &packet).await;
    assert!(!reply.is_empty(), "no reply");
    let (flags, counts, answers, end) = read_reply(&reply);
    assert_eq!(flags & 0x8000, 0x8000, "a response");
    assert_eq!(flags & AUTHORITATIVE, AUTHORITATIVE, "authoritative");
    assert_eq!(flags & RECURSION_AVAILABLE, 0, "no recursion offered");
    assert_eq!(flags & 0x000F, 0, "no error");
    assert_eq!(counts, [1, 1, 0, 0], "no EDNS record is copied");
    assert_eq!(answers, vec![(1, 1, vec![192, 0, 2, 7])]);
    assert_eq!(reply.len(), end, "nothing after the answer");
    assert!(reply.len() <= packet.len() - 11 + 16, "never larger than the question and one record");
}

/// AAAA (and any other type) inside the zone: an empty answer without an error.
#[tokio::test]
async fn other_types_inside_the_zone_get_an_empty_answer_without_an_error() {
    let listener = addressed(51).await;
    let m = listener.mint();
    for qtype in [28u16, 16, 255] {
        let reply = ask(&listener, &query(&m.host, qtype, true)).await;
        let (flags, counts, _, end) = read_reply(&reply);
        assert_eq!((flags & 0x000F, counts), (0, [1, 0, 0, 0]), "type {qtype}");
        assert_eq!(flags & AUTHORITATIVE, AUTHORITATIVE, "type {qtype}");
        assert_eq!(reply.len(), end);
    }
}

/// The first reply that arrives after `bad` and a valid query were sent from one socket must be the
/// reply to the valid query: `bad` got none (and nothing is waited for).
async fn gets_no_reply(listener: &LocalCollaborator, bad: &[u8]) -> bool {
    let mut valid = query(&listener.mint().host, 1, false);
    valid[0] = 0x22;
    valid[1] = 0x22;
    let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    sock.send_to(bad, listener.dns_addr()).await.unwrap();
    sock.send_to(&valid, listener.dns_addr()).await.unwrap();
    let mut buf = [0u8; 1024];
    let (n, _) = tokio::time::timeout(std::time::Duration::from_secs(5), sock.recv_from(&mut buf)).await.expect("no reply to the valid query").unwrap();
    assert!(n >= 12);
    buf[0] == 0x22 && buf[1] == 0x22
}

/// A response, a name outside the zone and a query with two questions get no reply at all (two
/// responders would answer each other, and the port would reflect traffic to a forged address); the
/// token name and the zone itself are answered, in any case.
#[tokio::test]
async fn responses_foreign_names_and_several_questions_get_no_reply_but_the_zone_is_answered() {
    let listener = addressed(52).await;
    let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
    for name in ["token.other.example", "oast.local.evil.example", "xoast.local"] {
        cases.push((name, query(name, 1, false)));
    }
    let mut response = query("a.oast.local", 1, false);
    response[2] |= 0x80;
    cases.push(("a response", response));
    let mut two = query("a.oast.local", 1, false);
    two[5] = 2;
    two.extend_from_slice(&query("b.oast.local", 1, false)[12..]);
    cases.push(("two questions", two));
    let mut none = query("a.oast.local", 1, false);
    none[5] = 0;
    cases.push(("no question", none));
    cases.push(("a cut-off name", query("a.oast.local", 1, false)[..20].to_vec()));
    for (label, bad) in &cases {
        assert!(gets_no_reply(&listener, bad).await, "{label}: a reply came");
    }
    // the zone itself and a mixed-case token name are answered
    let m = listener.mint();
    for name in ["oast.local".to_string(), "OAST.Local".to_string(), m.host.to_ascii_uppercase()] {
        let reply = ask(&listener, &query(&name, 1, false)).await;
        let (flags, counts, answers, _) = read_reply(&reply);
        assert_eq!((flags & 0x000F, counts[1], answers.len()), (0, 1, 1), "{name}");
    }
}

/// Without an address no record is given, in the zone or at its apex, and nothing is an error.
#[tokio::test]
async fn without_an_address_the_zone_answers_with_no_record() {
    let listener = LocalCollaborator::start_with_ports(DOMAIN, Ipv4Addr::LOCALHOST, 53, (0, 0)).await.unwrap();
    let m = listener.mint();
    for name in [m.host.as_str(), DOMAIN] {
        let reply = ask(&listener, &query(name, 1, false)).await;
        let (flags, counts, _, _) = read_reply(&reply);
        assert_eq!((flags & 0x000F, counts[1]), (0, 0), "{name}");
    }
    // the callback is still recorded
    let found = poll_until(&listener, &m.token, || ()).await;
    assert!(found.iter().any(|i| i.token == m.token));
}

/// A client that resolves the name through the listener and fetches what it got gives `Firm`.
#[tokio::test]
async fn a_client_that_resolves_through_the_listener_and_then_fetches_gives_firm() {
    let listener = addressed(54).await;
    let registry = PendingRegistry::new();
    registry.register_family("ssrf");
    let m = listener.mint();
    registry.record(synthetic_probe(&m));
    let reply = ask(&listener, &query(&m.host, 1, true)).await;
    let (_, _, answers, _) = read_reply(&reply);
    assert_eq!(answers[0].2, vec![192, 0, 2, 7], "resolved to the configured address");
    // the address of the test is loopback and the port is the listener's, as a port forward would be
    send_http(listener.http_addr(), &m.host).await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let mut report = minimal_report();
    let poll = PollConfig { rounds: 3, interval: std::time::Duration::ZERO };
    drain_and_correlate(&mut report, &registry, Some(&listener as &dyn Collaborator), &poll).await.unwrap();
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].confidence, Confidence::Firm);
}

/// Without an address only DNS callbacks are possible: the note of each callback family says so and
/// names the form with the address; a family with a hit keeps its status.
#[tokio::test]
async fn without_an_address_the_note_names_the_limit_and_a_hit_keeps_its_status() {
    let listener = LocalCollaborator::start_with_ports(DOMAIN, Ipv4Addr::LOCALHOST, 55, (0, 0)).await.unwrap();
    let registry = PendingRegistry::new();
    registry.register_family("ssrf");
    registry.register_family("rfi");
    let m = listener.mint();
    registry.record(synthetic_probe(&m));
    let mut report = minimal_report();
    let poll = PollConfig { rounds: 2, interval: std::time::Duration::ZERO };
    drain_and_correlate(&mut report, &registry, Some(&listener as &dyn Collaborator), &poll).await.unwrap();
    for family in ["ssrf", "rfi"] {
        let cov = report.family_coverage.iter().find(|r| r.family == family).unwrap();
        assert!(cov.note.contains("answers no A record") && cov.note.contains("another name server") && cov.note.contains("<zone>=<public IPv4>"), "{family}: {}", cov.note);
    }
    // a DNS hit: Supported, the note still names the limit
    let registry = PendingRegistry::new();
    registry.register_family("ssrf");
    let m = listener.mint();
    registry.record(synthetic_probe(&m));
    send_dns(listener.dns_addr(), &m.host).await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let mut report = minimal_report();
    drain_and_correlate(&mut report, &registry, Some(&listener as &dyn Collaborator), &poll).await.unwrap();
    let cov = report.family_coverage.iter().find(|r| r.family == "ssrf").unwrap();
    assert_eq!(cov.status, CapabilityStatus::Supported, "{}", cov.note);
    assert!(cov.note.contains("answers no A record"), "{}", cov.note);
    // with an address there is no such note
    let with = addressed(56).await;
    let registry = PendingRegistry::new();
    registry.register_family("ssrf");
    registry.record(synthetic_probe(&with.mint()));
    let mut report = minimal_report();
    drain_and_correlate(&mut report, &registry, Some(&with as &dyn Collaborator), &poll).await.unwrap();
    let cov = report.family_coverage.iter().find(|r| r.family == "ssrf").unwrap();
    assert!(!cov.note.contains("answers no A record"), "{}", cov.note);
}

/// An invalid value is an error at the start, never read as a zone name, and its text holds none of
/// the value.
#[tokio::test]
async fn an_invalid_listen_value_is_an_error_that_does_not_echo_it() {
    for bad in ["", "=192.0.2.7", "oast.local=", "oast.local=notanip", "oast.local=1.2.3", "oast.local=::1", "oast.local=192.0.2.7=1", "bad zone=192.0.2.7", ".oast.local", "oast..local=192.0.2.7"] {
        let started = LocalCollaborator::start_with_ports(bad, Ipv4Addr::LOCALHOST, 57, (0, 0)).await;
        let Err(error) = started else { panic!("`{bad}` was accepted") };
        let text = format!("{error:#}");
        assert!(bad.is_empty() || !text.contains(bad), "the error repeats the value: {text}");
    }
    assert!(LocalCollaborator::start_with_ports("OAST.local=192.0.2.7", Ipv4Addr::LOCALHOST, 58, (0, 0)).await.is_ok());
    assert!(LocalCollaborator::start_with_ports("oast.local", Ipv4Addr::LOCALHOST, 59, (0, 0)).await.is_ok());
}

/// The ports are asked for and used when they can be bound; a port that is taken gives a random one
/// (with a warning). No test needs a privileged port: the hidden constructor takes the ports.
#[tokio::test]
async fn a_port_that_cannot_be_bound_falls_back_to_a_random_one() {
    let taken_udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let taken_tcp = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let (udp_port, tcp_port) = (taken_udp.local_addr().unwrap().port(), taken_tcp.local_addr().unwrap().port());
    let fallback = LocalCollaborator::start_with_ports("oast.local=192.0.2.7", Ipv4Addr::LOCALHOST, 60, (udp_port, tcp_port)).await.unwrap();
    assert_ne!(fallback.dns_addr().port(), udp_port);
    assert_ne!(fallback.http_addr().port(), tcp_port);
    // a free port is the one asked for
    let free = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let free_port = free.local_addr().unwrap().port();
    drop(free);
    let asked = LocalCollaborator::start_with_ports("oast.local=192.0.2.7", Ipv4Addr::LOCALHOST, 61, (free_port, 0)).await.unwrap();
    assert_eq!(asked.dns_addr().port(), free_port);
}

// ── the kernel drops connections when the accept queue is full (security-v6-14) ──

/// `ListenOverflows` of the whole host (connections the kernel dropped because an accept queue was
/// full), from `/proc/net/netstat`; `None` where the file is not there.
fn listen_overflows() -> Option<usize> {
    let table = std::fs::read_to_string("/proc/net/netstat").ok()?;
    let mut lines = table.lines();
    while let Some(names) = lines.next() {
        let values = lines.next()?;
        if names.starts_with("TcpExt:") {
            let at = names.split_whitespace().position(|name| name == "ListenOverflows")?;
            return values.split_whitespace().nth(at)?.parse().ok();
        }
    }
    None
}

/// A burst of silent connections while every slot is held is worked off at once (one wait for the whole
/// burst, not one for each connection), and a real callback behind the burst is recorded or, when it
/// finds no slot, named as possibly missed: never "nothing observed".
#[tokio::test]
async fn a_callback_behind_a_burst_of_silent_connections_is_recorded_or_named() {
    let listener = LocalCollaborator::start_with_limits(DOMAIN, Ipv4Addr::LOCALHOST, 70, 4, std::time::Duration::from_secs(1)).await.unwrap();
    let mut holders = Vec::new();
    for _ in 0..4 {
        holders.push(hold(&listener, b"GET / HTTP/1.1\r\n").await); // every slot is held
    }
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let m = listener.mint();
    let mut burst = tokio::task::JoinSet::new();
    for _ in 0..400 {
        let addr = listener.http_addr();
        // silent clients; each ends when the listener closes its side
        burst.spawn(async move {
            let mut s = TcpStream::connect(addr).await.unwrap();
            let mut b = [0u8; 16];
            tokio::time::timeout(std::time::Duration::from_secs(6), s.read(&mut b)).await.is_ok()
        });
    }
    send_http(listener.http_addr(), &m.host).await; // the real callback, behind the burst
    let started = std::time::Instant::now();
    let mut closed = 0;
    while let Some(done) = burst.join_next().await {
        closed += usize::from(done.unwrap());
    }
    assert_eq!(closed, 400, "every silent connection was ended by the listener");
    assert!(started.elapsed() < std::time::Duration::from_secs(6), "the burst took {:?} to work off", started.elapsed());
    let recorded = listener.poll().await.unwrap().iter().any(|i| i.token == m.token);
    assert!(recorded || listener.undecodable() > 0, "the callback is neither recorded nor named as possibly missed");
    drop(holders);
}

/// The accept queue is large enough for a burst of 400 connections: the kernel drops none (the counter is
/// host wide, so this runs alone: `-- --ignored a_burst_of_400`).
#[tokio::test]
#[ignore = "reads the host-wide ListenOverflows counter: run it alone"]
async fn a_burst_of_400_connections_does_not_overflow_the_kernel_queue() {
    let Some(before) = listen_overflows() else { return };
    let listener = LocalCollaborator::start_with_limits(DOMAIN, Ipv4Addr::LOCALHOST, 71, 1, std::time::Duration::from_secs(30)).await.unwrap();
    let _holder = hold(&listener, b"GET / HTTP/1.1\r\n").await;
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let mut burst = tokio::task::JoinSet::new();
    for _ in 0..400 {
        let addr = listener.http_addr();
        burst.spawn(async move { TcpStream::connect(addr).await.ok() });
    }
    let mut kept = Vec::new();
    while let Some(done) = burst.join_next().await {
        kept.extend(done.unwrap());
    }
    let rise = listen_overflows().unwrap().saturating_sub(before);
    println!("overflows during the burst: {rise}");
    assert_eq!(rise, 0, "the kernel dropped {rise} of 400 connections");
    drop(kept);
}

// ── oast-limits-5: ports that could not be bound (listener-v1-1) ──────────────────────────────────

/// The `ssrf` row after a drain of two polls with one planted probe and no hit.
async fn ssrf_row_without_a_hit(listener: &LocalCollaborator) -> FamilyCoverage {
    let registry = PendingRegistry::new();
    registry.register_family("ssrf");
    registry.record(synthetic_probe(&listener.mint()));
    let mut report = minimal_report();
    let poll = PollConfig { rounds: 2, interval: std::time::Duration::ZERO };
    drain_and_correlate(&mut report, &registry, Some(listener as &dyn Collaborator), &poll).await.unwrap();
    report.family_coverage.iter().find(|r| r.family == "ssrf").unwrap().clone()
}

/// Two sockets that hold a UDP and a TCP port, and the ports.
async fn held_ports() -> (UdpSocket, tokio::net::TcpListener, u16, u16) {
    let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let tcp = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let (u, t) = (udp.local_addr().unwrap().port(), tcp.local_addr().unwrap().port());
    (udp, tcp, u, t)
}

/// The DNS port cannot be bound and no query has arrived: nothing shows that a callback can arrive, so
/// a family with a sent probe and no hit is `Degraded`, and the note names each port that was not bound
/// and the port a forward must lead to.
#[tokio::test]
async fn an_unbound_dns_port_without_any_query_is_degraded_and_the_note_names_the_ports() {
    let (_udp, _tcp, udp_port, tcp_port) = held_ports().await;
    let l = LocalCollaborator::start_with_ports("oast.local=192.0.2.7", Ipv4Addr::LOCALHOST, 90, (udp_port, tcp_port)).await.unwrap();
    let row = ssrf_row_without_a_hit(&l).await;
    assert_eq!(row.status, CapabilityStatus::Degraded, "{}", row.note);
    let (dns, http) = (l.dns_addr().port(), l.http_addr().port());
    assert!(row.note.contains(&format!("port {udp_port} could not be bound")) && row.note.contains(&format!("forwarded to port {dns}")), "{}", row.note);
    assert!(row.note.contains(&format!("port {tcp_port} could not be bound")) && row.note.contains(&format!("forwarded to port {http}")), "{}", row.note);
}

/// A query has arrived (the forward works): the status stays, and the note still names the port.
#[tokio::test]
async fn an_unbound_dns_port_with_a_query_received_keeps_the_status_and_names_the_port() {
    let (_udp, _tcp, udp_port, _) = held_ports().await;
    let l = LocalCollaborator::start_with_ports("oast.local=192.0.2.7", Ipv4Addr::LOCALHOST, 91, (udp_port, 0)).await.unwrap();
    send_dns(l.dns_addr(), "something.oast.local").await; // not a minted token: only shows that queries arrive
    let row = ssrf_row_without_a_hit(&l).await;
    assert_eq!(row.status, CapabilityStatus::NotObserved, "{}", row.note);
    assert!(row.note.contains(&format!("port {udp_port} could not be bound")), "{}", row.note);
}

/// Only the HTTP port is missing: the status stays, the note names that port and not the DNS one.
#[tokio::test]
async fn an_unbound_http_port_alone_keeps_the_status_and_is_named() {
    let (_udp, _tcp, _, tcp_port) = held_ports().await;
    let l = LocalCollaborator::start_with_ports("oast.local=192.0.2.7", Ipv4Addr::LOCALHOST, 92, (0, tcp_port)).await.unwrap();
    let row = ssrf_row_without_a_hit(&l).await;
    assert_eq!(row.status, CapabilityStatus::NotObserved, "{}", row.note);
    assert!(row.note.contains(&format!("port {tcp_port} could not be bound")) && row.note.contains(&format!("forwarded to port {}", l.http_addr().port())), "{}", row.note);
    assert!(!row.note.contains("DNS callbacks arrive only"), "{}", row.note);
}

/// Both ports bound: no such sentence, and the status is the usual one.
#[tokio::test]
async fn bound_ports_leave_no_note_about_ports() {
    let l = addressed(93).await;
    let row = ssrf_row_without_a_hit(&l).await;
    assert_eq!(row.status, CapabilityStatus::NotObserved, "{}", row.note);
    assert!(!row.note.contains("could not be bound"), "{}", row.note);
}

/// A stranger's text never reaches the note: the sentence holds ports only.
#[tokio::test]
async fn the_port_note_repeats_nothing_a_stranger_sent() {
    let (_udp, _tcp, udp_port, _) = held_ports().await;
    let l = LocalCollaborator::start_with_ports("oast.local=192.0.2.7", Ipv4Addr::LOCALHOST, 94, (udp_port, 0)).await.unwrap();
    let mut client = hold(&l, b"GET / HTTP/1.1\r\nHost: strangertext.invalid\r\n\r\n").await;
    closed_by_the_listener(&mut client).await;
    let row = ssrf_row_without_a_hit(&l).await;
    assert!(!row.note.contains("strangertext"), "{}", row.note);
}

// ── oast-limits-5: addresses that no target can reach (listener-v1-6) ─────────────────────────────

#[tokio::test]
async fn an_unspecified_broadcast_or_multicast_address_is_invalid_and_loopback_and_private_stay_valid() {
    for bad in ["oast.local=0.0.0.0", "oast.local=255.255.255.255", "oast.local=224.0.0.1", "oast.local=239.255.255.250"] {
        assert!(LocalCollaborator::start_with_ports(bad, Ipv4Addr::LOCALHOST, 95, (0, 0)).await.is_err(), "`{bad}` was accepted");
    }
    for good in ["oast.local=127.0.0.1", "oast.local=10.1.2.3", "oast.local=192.168.0.9", "oast.local=172.16.0.1"] {
        assert!(LocalCollaborator::start_with_ports(good, Ipv4Addr::LOCALHOST, 96, (0, 0)).await.is_ok(), "`{good}` was refused");
    }
}

// ── oast-limits-5: the reading of the headers (code-review-v6-21, -23) ────────────────────────────

/// Empty lines before the request, a line of blanks before Host, and an empty line before an absolute
/// address do not hide the name.
#[tokio::test]
async fn blank_lines_before_or_among_the_headers_do_not_hide_the_host() {
    let listener = LocalCollaborator::start_with_ports(DOMAIN, Ipv4Addr::LOCALHOST, 97, (0, 0)).await.unwrap();
    let forms = [
        "\r\n\r\nGET / HTTP/1.1\r\nHost: {h}\r\n\r\n",
        "GET / HTTP/1.1\r\n \r\nHost: {h}\r\n\r\n",
        "GET / HTTP/1.1\r\nX: a\r\n\t\r\nHost: {h}\r\n\r\n",
        "\r\nGET http://{h}/ HTTP/1.1\r\n\r\n",
    ];
    for form in forms {
        let m = listener.mint();
        let _client = hold(&listener, form.replace("{h}", &m.host).as_bytes()).await;
        assert!(found_within_two_seconds(&listener, &m.token).await, "not found: {form:?}");
    }
}

/// A foreign body that begins with an unfinished `Host:` after the headers have ended is no miss: the
/// cut-off check applies to the headers only.
#[tokio::test]
async fn a_foreign_body_that_begins_with_an_unfinished_host_line_is_no_miss() {
    let listener = LocalCollaborator::start_with_ports(DOMAIN, Ipv4Addr::LOCALHOST, 98, (0, 0)).await.unwrap();
    let mut client = hold(&listener, b"POST / HTTP/1.1\r\nHost: other.invalid\r\n\r\nHost: ").await;
    client.shutdown().await.unwrap();
    closed_by_the_listener(&mut client).await;
    assert!(undecodable_settles_at(&listener, 0).await, "a body is not a cut-off Host line");
}

// ── oast-limits-5: tests for behaviour that had none (listener-v1-5) ──────────────────────────────

/// A connection over the limit waits for a free slot (here: until the holder's idle time), and a later
/// burst gets a new wait: twice in a row, more than the 2 s wait apart.
#[tokio::test]
async fn a_connection_over_the_limit_waits_for_a_slot_and_a_later_burst_waits_again() {
    let listener = LocalCollaborator::start_with_limits(DOMAIN, Ipv4Addr::LOCALHOST, 99, 1, std::time::Duration::from_millis(700)).await.unwrap();
    let started = std::time::Instant::now();
    for round in 0..2 {
        if round == 1 {
            tokio::time::sleep(std::time::Duration::from_millis(2300).saturating_sub(started.elapsed())).await;
        }
        let m = listener.mint();
        let _holder = hold(&listener, b"GET / HTTP/1.1\r\n").await; // takes the only slot, then idles out
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let mut waiting = hold(&listener, format!("GET / HTTP/1.1\r\nHost: {}\r\n\r\n", m.host).as_bytes()).await;
        closed_by_the_listener(&mut waiting).await;
        assert!(found_within_two_seconds(&listener, &m.token).await, "round {round}: the waiting callback got its slot");
    }
}
