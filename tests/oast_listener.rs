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
    let listener = LocalCollaborator::start(DOMAIN, Ipv4Addr::LOCALHOST, 1).await.unwrap();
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
    ScanReport {
        surface: AttackSurface {
            seed: "http://target.example/".to_string(),
            target_revision: Default::default(),
            #[cfg(feature = "proto")]
            rest_operations: Vec::new(),
            #[cfg(feature = "proto")]
            graphql_operations: Vec::new(),
            #[cfg(feature = "proto")]
            ws_endpoints: Vec::new(),
            stopped_reason: StopReason::MaxPages,
            pages: vec![],
            forms: vec![],
            endpoints: vec![],
            discovered_endpoints: vec![],
            evo: Default::default(),
            evo_fidelity: None,
            #[cfg(feature = "proto")]
            declared_invariants: Vec::new(),
            #[cfg(feature = "multistep")]
            declared_flows: Vec::new(),
        },
        findings: vec![],
        finding_fidelity: vec![],
        coverage: vec![],
        #[cfg(feature = "proto")]
        adapter_capabilities: vec![],
        family_coverage: vec![],
    }
}

/// SC5 — plant→harvest→correlate against the real listener (synthetic probe): a recorded PendingProbe
/// whose token calls back over HTTP correlates into a Firm finding + Supported coverage.
#[tokio::test]
async fn plant_harvest_correlate_via_listener() {
    let listener = LocalCollaborator::start(DOMAIN, Ipv4Addr::LOCALHOST, 2).await.unwrap();
    let registry = PendingRegistry::new();
    registry.register_family("ssrf");

    let m = listener.mint();
    registry.record(PendingProbe {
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
    });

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
