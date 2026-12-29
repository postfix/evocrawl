//! v12.0 P72 source-to-sink chain oracle integration tests (MULTISTEP-05/06).
//!
//! Net-free: an in-process multi-step flow fixture (plant at source A, observe at sink B) drives
//! the `ChainDetector` through the EXISTING `Harness::inject`/`observe` doors + the P70
//! `TaintChainRegistry` + `drain_and_correlate_chains`.
//!
//! Covers:
//! - **MULTISTEP-05**: chain plant→observe→correlate (TaintChainRegistry + ChainToken,
//!   run-scoped unguessable, reflection-only ⇒ Degraded).
//! - **MULTISTEP-06**: 5 sink-class oracles (SQLi CWE-89 / cmdi CWE-78 / SSRF CWE-918 /
//!   open-redirect CWE-601 / authz CWE-639), each with a per-sink execution witness for Firm.
//! - **[FORK:chain-plant-destructive]**: mutating source PolicyBlocked without
//!   `--allow-destructive`; GET/read-only sources fire regardless.
//!
//!   cargo test --features multistep --test multistep_chain
#![cfg(feature = "multistep")]

mod common;

use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use url::Url;

use evocrawl::capability::CapabilityStatus;
use evocrawl::detect::Detector;
use evocrawl::detect::findings::Confidence;
use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
use evocrawl::detect::multistep::{ChainClass, ChainDetector};
use evocrawl::evo::default_executor::TaintGen;
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::report::AttackSurface;
use evocrawl::scope::Scope;
use evocrawl::surface::{DeclaredFlow, FlowSource, Step, WitnessSpec};

use common::FixtureServer;

// ── Test helpers ──────────────────────────────────────────────────────────────

fn harness_for(server: &FixtureServer) -> Harness {
    let seed = Url::parse(&server.base_url()).unwrap();
    let scope = Scope::new(&seed, &[], &[], &[]);
    let budget = 1000usize;
    let config = Arc::new(ScanConfig {
        scope,
        allow_destructive: true,
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(budget)),
        budget_max: budget,
    });
    Harness {
        config,
        identity: Arc::new(Identity::anonymous().unwrap()),
    }
}

/// `harness_for` for a client whose own time limit is `limit`: a request the server never answers
/// ends by the client's time limit (whatever the load), as a hung plant does.
fn harness_with_limit(server_base: &str, limit: std::time::Duration) -> Harness {
    let seed = Url::parse(server_base).unwrap();
    let scope = Scope::new(&seed, &[], &[], &[]);
    let config = Arc::new(ScanConfig {
        scope,
        allow_destructive: true,
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(1000)),
        budget_max: 1000,
    });
    let mut identity = Identity::anonymous().unwrap();
    let _ = rustls::crypto::ring::default_provider().install_default(); // a client built here needs one
    identity.client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(limit)
        .build()
        .unwrap();
    Harness { config, identity: Arc::new(identity) }
}

/// A server whose `/source` stores the planted form field and then never answers (the connection
/// stays open until the test ends), and whose `/sink` answers with what was stored plus `sink_tail`
/// (`redirect`: a 302 to the stored host). Returns the base URL; `held` keeps the open connections.
async fn never_answering_source(sink_tail: &'static str, redirect: bool, echo: bool, drop_plant: bool) -> (String, Arc<parking_lot::Mutex<Vec<tokio::net::TcpStream>>>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let held: Arc<parking_lot::Mutex<Vec<tokio::net::TcpStream>>> = Arc::default();
    let stored = Arc::new(parking_lot::Mutex::new(String::new()));
    let held2 = held.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else { break };
            let (held, stored) = (held2.clone(), stored.clone());
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut buf = vec![0u8; 4096];
                // read the head and the (small) form body
                while !String::from_utf8_lossy(&raw).contains("\r\n\r\n") {
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    raw.extend_from_slice(&buf[..n]);
                }
                let text = String::from_utf8_lossy(&raw).to_string();
                let (head, body) = text.split_once("\r\n\r\n").unwrap();
                let path = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                if path == "/source" {
                    *stored.lock() = extract_form_field(body, "data").unwrap_or_default();
                    if !drop_plant {
                        held.lock().push(stream); // arrived, never answered
                    } // else: closed without an answer, a request error that is no timeout
                } else {
                    let value = stored.lock().clone();
                    let value = if echo { value } else { String::new() };
                    let reply = if redirect {
                        let host = if value.is_empty() { "elsewhere.invalid".to_string() } else { value };
                        format!("HTTP/1.1 302 Found\r\nLocation: https://{host}/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    } else {
                        let body = format!("{value}\n{sink_tail}");
                        format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
                    };
                    let _ = stream.write_all(reply.as_bytes()).await;
                }
            });
        }
    });
    (base, held)
}

fn harness_readonly(server: &FixtureServer) -> Harness {
    let seed = Url::parse(&server.base_url()).unwrap();
    let scope = Scope::new(&seed, &[], &[], &[]);
    let budget = 1000usize;
    let config = Arc::new(ScanConfig {
        scope,
        allow_destructive: false,
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(budget)),
        budget_max: budget,
    });
    Harness {
        config,
        identity: Arc::new(Identity::anonymous().unwrap()),
    }
}

fn empty_surface(seed: &str) -> AttackSurface {
    use evocrawl::crawl::StopReason;
    AttackSurface {
        seed: seed.to_string(),
        stopped_reason: StopReason::Completed,
        pages: vec![],
        forms: vec![],
        endpoints: vec![],
        discovered_endpoints: vec![],
        evo: Default::default(),
        evo_fidelity: None,
        target_revision: Default::default(),
        #[cfg(feature = "proto")]
        rest_operations: vec![],
        #[cfg(feature = "proto")]
        graphql_operations: vec![],
        #[cfg(feature = "proto")]
        ws_endpoints: vec![],
        #[cfg(feature = "proto")]
        soap_operations: vec![],
        #[cfg(feature = "proto")]
        grpcweb_endpoints: vec![],
        #[cfg(feature = "proto")]
        asyncapi_channels: vec![],
        #[cfg(feature = "proto")]
        declared_invariants: Vec::new(),
        #[cfg(feature = "multistep")]
        declared_flows: Vec::new(),
        #[cfg(feature = "secretscan")]
        secret_findings: Vec::new(),
        #[cfg(feature = "secretscan")]
        secret_coverage: Default::default(),
        #[cfg(feature = "secretscan")]
        secret_scanned_bodies: 0,
        #[cfg(feature = "secretscan")]
        secret_literal_scripts: 0,
        #[cfg(feature = "secretscan")]
        secret_literal_incomplete: false,
    }
}

fn chain_surface(seed: &str, sink_class: &str) -> AttackSurface {
    let mut s = empty_surface(seed);
    s.declared_flows.push(DeclaredFlow {
        id: "chain".to_string(),
        source: FlowSource::Declared,
        steps: vec![Step {
            id: "plant".to_string(),
            order: 0,
            method: "POST".to_string(),
            url: "/source".to_string(),
            field: "data".to_string(),
            body: None,
            privileged: false,
            prerequisites: vec![],
            auth_transition: false,
            witness: Some(WitnessSpec {
                readback_url: "/sink".to_string(),
                sink_class: Some(sink_class.to_string()),
            }),
        }],
        variants: vec![],
    });
    s
}

async fn run_chain(det: &ChainDetector, surface: &AttackSurface, harness: &Harness) -> Vec<evocrawl::detect::findings::Finding> {
    let cands = det.candidates(surface);
    assert!(!cands.is_empty(), "detector must extract chain candidates");
    let mut all = Vec::new();
    for c in &cands {
        let f = det.run(c, harness).await.unwrap();
        all.extend(f);
    }
    all
}

fn extract_form_field(body: &str, field: &str) -> Option<String> {
    for (k, v) in url::form_urlencoded::parse(body.as_bytes()) {
        if k == field {
            return Some(v.into_owned());
        }
    }
    None
}

/// Parse the arithmetic canary payload and simulate shell execution (compute a*b, return the tag).
fn simulate_shell_exec(payload: &str) -> String {
    if let Some(start) = payload.find("$((") {
        let rest = &payload[start + 3..];
        if let Some(end) = rest.find("))") {
            let expr = &rest[..end];
            if let Some(star) = expr.find('*') {
                let a: u32 = expr[..star].parse().unwrap_or(0);
                let b: u32 = expr[star + 1..].parse().unwrap_or(0);
                let product = a * b;
                let after = &rest[end + 2..];
                let before_idx = payload[..start].rfind("m").unwrap_or(0);
                let r1 = &payload[before_idx + 1..start];
                let r2 = after.trim_start_matches('m');
                return format!("output: m{r1}{product}m{r2}");
            }
        }
    }
    payload.to_string()
}

// ── MULTISTEP-06: SQLi chain (CWE-89) ──────────────────────────────────────────

#[tokio::test]
async fn sqli_chain_fires_firm_on_dbms_error() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    let surface = chain_surface(&base, "sqli");
    let store = Arc::new(parking_lot::Mutex::new(String::new()));
    {
        let store = store.clone();
        server.register_raw("/source", Arc::new(move |req| {
            let val = extract_form_field(&req.body, "data").unwrap_or_default();
            *store.lock() = val;
            (200, vec![("Content-Type".into(), "text/plain".into())], "stored".into())
        }));
    }
    {
        let store = store.clone();
        server.register_raw("/sink", Arc::new(move |_req| {
            let stored = store.lock().clone();
            let body = format!("{stored}\nYou have an error in your SQL syntax; check the manual");
            (200, vec![("Content-Type".into(), "text/plain".into())], body)
        }));
    }
    let harness = harness_for(&server);
    let det = ChainDetector::new(ChainClass::Sqli);
    let findings = run_chain(&det, &surface, &harness).await;
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].kind, "chain-sqli");
    assert_eq!(findings[0].cwe, Some(89));
    assert_eq!(findings[0].confidence, Confidence::Firm);
}

// ── MULTISTEP-06: cmdi chain (CWE-78) ──────────────────────────────────────────

#[tokio::test]
async fn cmdi_chain_fires_firm_on_arithmetic_canary() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    let surface = chain_surface(&base, "cmdi");
    let store = Arc::new(parking_lot::Mutex::new(String::new()));
    {
        let store = store.clone();
        server.register_raw("/source", Arc::new(move |req| {
            let val = extract_form_field(&req.body, "data").unwrap_or_default();
            *store.lock() = val;
            (200, vec![("Content-Type".into(), "text/plain".into())], "stored".into())
        }));
    }
    {
        let store = store.clone();
        server.register_raw("/sink", Arc::new(move |_req| {
            let stored = store.lock().clone();
            // Body includes BOTH the reflected stored value (contains the marker for surfacing)
            // AND the simulated shell execution output (contains the arithmetic canary product).
            let exec = simulate_shell_exec(&stored);
            let body = format!("{stored}\n{exec}");
            (200, vec![("Content-Type".into(), "text/plain".into())], body)
        }));
    }
    let harness = harness_for(&server);
    let det = ChainDetector::new(ChainClass::Cmdi);
    let findings = run_chain(&det, &surface, &harness).await;
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].kind, "chain-cmdi");
    assert_eq!(findings[0].cwe, Some(78));
    assert_eq!(findings[0].confidence, Confidence::Firm);
}

// ── MULTISTEP-06: SSRF chain (CWE-918) ────────────────────────────────────────

#[tokio::test]
async fn ssrf_chain_fires_firm_on_http_callback() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    let surface = chain_surface(&base, "ssrf");
    let callback_log = Arc::new(parking_lot::Mutex::new(String::new()));
    let store = Arc::new(parking_lot::Mutex::new(String::new()));
    {
        let store = store.clone();
        let callback_log = callback_log.clone();
        server.register_raw("/source", Arc::new(move |req| {
            let val = extract_form_field(&req.body, "data").unwrap_or_default();
            *store.lock() = val.clone();
            if val.starts_with("http")
                && let Some(path_start) = val.rfind('/')
            {
                *callback_log.lock() = val[path_start + 1..].to_string();
            }
            (200, vec![("Content-Type".into(), "text/plain".into())], "stored".into())
        }));
    }
    {
        let callback_log = callback_log.clone();
        server.register_raw("/sink", Arc::new(move |_req| {
            let log = callback_log.lock().clone();
            let body = format!("callback log: {log}");
            (200, vec![("Content-Type".into(), "text/plain".into())], body)
        }));
    }
    let harness = harness_for(&server);
    let det = ChainDetector::new(ChainClass::Ssrf);
    let findings = run_chain(&det, &surface, &harness).await;
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].kind, "chain-ssrf");
    assert_eq!(findings[0].cwe, Some(918));
    assert_eq!(findings[0].confidence, Confidence::Firm);
}

// ── MULTISTEP-06: open-redirect chain (CWE-601) ───────────────────────────────

#[tokio::test]
async fn redirect_chain_fires_firm_on_off_origin_location() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    let surface = chain_surface(&base, "redirect");
    let store = Arc::new(parking_lot::Mutex::new(String::new()));
    {
        let store = store.clone();
        server.register_raw("/source", Arc::new(move |req| {
            let val = extract_form_field(&req.body, "data").unwrap_or_default();
            *store.lock() = val;
            (200, vec![("Content-Type".into(), "text/plain".into())], "stored".into())
        }));
    }
    {
        let store = store.clone();
        server.register_raw("/sink", Arc::new(move |_req| {
            let host = store.lock().clone();
            (
                302,
                vec![
                    ("Content-Type".into(), "text/plain".into()),
                    ("Location".into(), format!("https://{host}/")),
                ],
                "redirecting".into(),
            )
        }));
    }
    let harness = harness_for(&server);
    let det = ChainDetector::new(ChainClass::Redirect);
    let findings = run_chain(&det, &surface, &harness).await;
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].kind, "chain-redirect");
    assert_eq!(findings[0].cwe, Some(601));
    assert_eq!(findings[0].confidence, Confidence::Firm);
}

// ── MULTISTEP-06: authz chain (CWE-639) ───────────────────────────────────────

#[tokio::test]
async fn authz_chain_fires_firm_on_privilege_boundary() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    let surface = chain_surface(&base, "authz");
    let store = Arc::new(parking_lot::Mutex::new(String::new()));
    {
        let store = store.clone();
        server.register_raw("/source", Arc::new(move |req| {
            let val = extract_form_field(&req.body, "data").unwrap_or_default();
            *store.lock() = val;
            (200, vec![("Content-Type".into(), "text/plain".into())], "comment posted".into())
        }));
    }
    {
        let store = store.clone();
        server.register_raw("/sink", Arc::new(move |_req| {
            let comment = store.lock().clone();
            let body = format!("admin comments:\n{comment}");
            (200, vec![("Content-Type".into(), "text/plain".into())], body)
        }));
    }
    let harness = harness_for(&server);
    let det = ChainDetector::new(ChainClass::Authz);
    let findings = run_chain(&det, &surface, &harness).await;
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].kind, "chain-authz");
    assert_eq!(findings[0].cwe, Some(639));
    assert_eq!(findings[0].confidence, Confidence::Firm);
}

// ── MULTISTEP-05: reflection-only ⇒ Degraded ─────────────────────────────────

#[tokio::test]
async fn reflection_only_is_degraded_no_cwe() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    let surface = chain_surface(&base, "sqli");
    let store = Arc::new(parking_lot::Mutex::new(String::new()));
    {
        let store = store.clone();
        server.register_raw("/source", Arc::new(move |req| {
            let val = extract_form_field(&req.body, "data").unwrap_or_default();
            *store.lock() = val;
            (200, vec![("Content-Type".into(), "text/plain".into())], "stored".into())
        }));
    }
    {
        let store = store.clone();
        server.register_raw("/sink", Arc::new(move |_req| {
            let stored = store.lock().clone();
            (200, vec![("Content-Type".into(), "text/plain".into())], stored)
        }));
    }
    let harness = harness_for(&server);
    let det = ChainDetector::new(ChainClass::Sqli);
    let findings = run_chain(&det, &surface, &harness).await;
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].cwe, None, "Degraded: CWE NOT emitted");
    assert_eq!(findings[0].confidence, Confidence::Tentative);
    assert!(findings[0].evidence.contains("Degraded"));
}

// ── MULTISTEP-05: marker does NOT surface ⇒ no finding (negative control) ─────

#[tokio::test]
async fn marker_not_surfaced_no_finding() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    let surface = chain_surface(&base, "sqli");
    let store = Arc::new(parking_lot::Mutex::new(String::new()));
    {
        let store = store.clone();
        server.register_raw("/source", Arc::new(move |req| {
            let val = extract_form_field(&req.body, "data").unwrap_or_default();
            *store.lock() = val;
            (200, vec![("Content-Type".into(), "text/plain".into())], "stored".into())
        }));
    }
    server.register_raw("/sink", Arc::new(move |_req| {
        (200, vec![("Content-Type".into(), "text/plain".into())], "no stored data here".into())
    }));
    let harness = harness_for(&server);
    let det = ChainDetector::new(ChainClass::Sqli);
    let findings = run_chain(&det, &surface, &harness).await;
    assert!(findings.is_empty(), "marker did not surface ⇒ no finding");
    let cov = det.family_coverage();
    assert_eq!(cov[0].status, CapabilityStatus::NotObserved);
}

// ── MULTISTEP-05: run-scoped unguessable marker (TaintGen) ────────────────────

#[test]
fn taintgen_markers_are_run_scoped_and_unguessable() {
    let seed_a: u64 = 0x4348_494E;
    let seed_b = seed_a.wrapping_add(1);
    let mut tg_a = TaintGen::new(seed_a);
    let mut tg_b = TaintGen::new(seed_b);
    let m_a = tg_a.next_marker("chain-sqli");
    let m_b = tg_b.next_marker("chain-sqli");
    assert_ne!(m_a, m_b, "different seeds must produce different markers");
    assert!(m_a.len() > TaintGen::MIN_ENTROPY_HEX, "marker is high-entropy");
}

// ── [FORK:chain-plant-destructive]: PolicyBlocked without --allow-destructive ─

#[tokio::test]
async fn policy_blocked_without_allow_destructive() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    let surface = chain_surface(&base, "sqli");
    server.register_raw("/source", Arc::new(move |_req| {
        (200, vec![("Content-Type".into(), "text/plain".into())], "stored".into())
    }));
    server.register_raw("/sink", Arc::new(move |_req| {
        (200, vec![("Content-Type".into(), "text/plain".into())], "sink".into())
    }));
    let harness = harness_readonly(&server);
    let det = ChainDetector::new(ChainClass::Sqli);
    let findings = run_chain(&det, &surface, &harness).await;
    assert!(findings.is_empty());
    let cov = det.family_coverage();
    assert_eq!(cov[0].status, CapabilityStatus::PolicyBlocked);
}

// ── TaintChainRegistry integration ────────────────────────────────────────────

#[tokio::test]
async fn registry_record_take_on_correlation() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    let surface = chain_surface(&base, "authz");
    let store = Arc::new(parking_lot::Mutex::new(String::new()));
    {
        let store = store.clone();
        server.register_raw("/source", Arc::new(move |req| {
            let val = extract_form_field(&req.body, "data").unwrap_or_default();
            *store.lock() = val;
            (200, vec![("Content-Type".into(), "text/plain".into())], "ok".into())
        }));
    }
    {
        let store = store.clone();
        server.register_raw("/sink", Arc::new(move |_req| {
            let v = store.lock().clone();
            (200, vec![("Content-Type".into(), "text/plain".into())], v)
        }));
    }
    let harness = harness_for(&server);
    let det = ChainDetector::new(ChainClass::Authz);
    let findings = run_chain(&det, &surface, &harness).await;
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].cwe, Some(639));
    assert_eq!(det.registry().pending_len(), 0, "registry empty after correlation");
}

// ── No matching sink_class ⇒ Unavailable ──────────────────────────────────────

#[tokio::test]
async fn no_matching_sink_class_reports_not_observed() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    let surface = chain_surface(&base, "ssrf");
    let det = ChainDetector::new(ChainClass::Sqli);
    let cands = det.candidates(&surface);
    assert!(cands.is_empty(), "SQLi detector must not match an ssrf-class chain");
}

#[tokio::test]
async fn no_flows_reports_unavailable() {
    let det = ChainDetector::new(ChainClass::Sqli);
    let cands = det.candidates(&empty_surface("http://ex.com/"));
    assert!(cands.is_empty());
    let cov = det.family_coverage();
    assert_eq!(cov[0].status, CapabilityStatus::Unavailable);
}

// ── Acceptance matrix: Firm⇒has-CWE; Degraded⇒no-CWE ─────────────────────────

#[tokio::test]
async fn acceptance_matrix_cwe_only_on_firm() {
    // SQLi Firm: has CWE-89.
    {
        let server = FixtureServer::new().await;
        let base = server.base_url();
        let surface = chain_surface(&base, "sqli");
        let store = Arc::new(parking_lot::Mutex::new(String::new()));
        {
            let store = store.clone();
            server.register_raw("/source", Arc::new(move |req| {
                let val = extract_form_field(&req.body, "data").unwrap_or_default();
                *store.lock() = val;
                (200, vec![("Content-Type".into(), "text/plain".into())], "ok".into())
            }));
        }
        {
            let store = store.clone();
            server.register_raw("/sink", Arc::new(move |_req| {
                let s = store.lock().clone();
                (200, vec![("Content-Type".into(), "text/plain".into())],
                 format!("{s}\nYou have an error in your SQL syntax"))
            }));
        }
        let harness = harness_for(&server);
        let det = ChainDetector::new(ChainClass::Sqli);
        let findings = run_chain(&det, &surface, &harness).await;
        for f in &findings {
            if f.confidence == Confidence::Firm {
                assert!(f.cwe.is_some(), "Firm must have CWE");
            } else {
                assert!(f.cwe.is_none(), "Degraded must NOT have CWE");
            }
        }
    }
    // Degraded: no CWE.
    {
        let server = FixtureServer::new().await;
        let base = server.base_url();
        let surface = chain_surface(&base, "sqli");
        let store = Arc::new(parking_lot::Mutex::new(String::new()));
        {
            let store = store.clone();
            server.register_raw("/source", Arc::new(move |req| {
                let val = extract_form_field(&req.body, "data").unwrap_or_default();
                *store.lock() = val;
                (200, vec![("Content-Type".into(), "text/plain".into())], "ok".into())
            }));
        }
        {
            let store = store.clone();
            server.register_raw("/sink", Arc::new(move |_req| {
                let s = store.lock().clone();
                (200, vec![("Content-Type".into(), "text/plain".into())], s)
            }));
        }
        let harness = harness_for(&server);
        let det = ChainDetector::new(ChainClass::Sqli);
        let findings = run_chain(&det, &surface, &harness).await;
        for f in &findings {
            assert_eq!(f.confidence, Confidence::Tentative);
            assert!(f.cwe.is_none(), "Degraded must NOT have CWE");
        }
    }
}

// ── a plant that ends in a request error may still have arrived (siblings-2) ──────────────────

const LIMIT: std::time::Duration = std::time::Duration::from_millis(500);

/// The plant reached the source and was stored, but its answer never came (the client's time limit
/// ended the request). The marker stays recorded and the sink is still observed: the late hit is
/// found, and the request error stays visible in the coverage note.
#[tokio::test]
async fn a_plant_that_timed_out_but_arrived_still_gives_the_finding() {
    let (base, _held) = never_answering_source("You have an error in your SQL syntax; check the manual", false, true, false).await;
    let surface = chain_surface(&base, "sqli");
    let harness = harness_with_limit(&base, LIMIT);
    let det = ChainDetector::new(ChainClass::Sqli);
    let cands = det.candidates(&surface);
    let findings = det.run(&cands[0], &harness).await.expect("a finding is a result, not an error");
    assert_eq!(findings.len(), 1, "the late hit at the sink is found");
    assert_eq!(findings[0].confidence, Confidence::Firm);
    let note = det.family_coverage().remove(0).note;
    assert!(note.contains("plant request failed"), "the error stays visible: {note}");
}

/// The same plant, but the sink never shows the marker: the error is returned (visible), and the
/// marker stays recorded for a later drain instead of being taken back.
#[tokio::test]
async fn a_failed_plant_without_a_surfacing_keeps_its_error_and_its_marker() {
    let (base, _held) = never_answering_source("nothing here", false, false, false).await;
    let surface = chain_surface(&base, "sqli");
    let harness = harness_with_limit(&base, LIMIT);
    let det = ChainDetector::new(ChainClass::Sqli);
    let cands = det.candidates(&surface);
    let err = det.run(&cands[0], &harness).await.expect_err("the request error stays visible");
    assert!(!err.to_string().is_empty());
    assert_eq!(det.registry().pending_len(), 1, "the marker stays recorded");
}

/// A request that never left (its URL could not be built) must leave nothing recorded: the
/// Redirect class counts the marker as surfaced whatever the sink says, so a marker that stayed
/// recorded would give a finding for a plant that never happened.
#[tokio::test]
async fn a_plant_that_never_left_gives_no_finding_and_no_marker() {
    let (base, _held) = never_answering_source("", true, true, false).await;
    let surface = chain_surface(&base, "redirect");
    let harness = harness_with_limit(&base, LIMIT);
    let det = ChainDetector::new(ChainClass::Redirect);
    let mut cands = det.candidates(&surface);
    cands[0].url = "http://[::bad".to_string(); // cannot be parsed: nothing is sent
    let result = det.run(&cands[0], &harness).await;
    assert!(result.is_err(), "the failure is visible");
    assert_eq!(det.registry().pending_len(), 0, "nothing was sent, so nothing stays recorded");
    assert!(det.family_coverage().iter().all(|c| c.status != CapabilityStatus::Supported));
}

/// The plant fails (the server closes the connection without an answer), and the sink already
/// redirects off-origin by itself, without the marker: the Redirect class counts a marker as
/// surfaced without looking, but after a failed plant only the marker itself counts. No finding.
#[tokio::test]
async fn a_failed_plant_and_a_sink_that_redirects_by_itself_give_no_finding() {
    let (base, _held) = never_answering_source("", true, false, true).await;
    let surface = chain_surface(&base, "redirect");
    let harness = harness_with_limit(&base, LIMIT);
    let det = ChainDetector::new(ChainClass::Redirect);
    let cands = det.candidates(&surface);
    let result = det.run(&cands[0], &harness).await;
    assert!(result.is_err(), "no finding; the request error stays visible: {result:?}");
    assert_eq!(det.registry().pending_len(), 1, "the marker stays recorded");
    assert!(det.family_coverage().iter().all(|c| c.status != CapabilityStatus::Supported));
}

// ── blind-chain-2: markers, canaries, reflection, unknown results ───────────────────────────────

fn plain(body: impl Into<String>) -> (u16, Vec<(String, String)>, String) {
    (200, vec![("Content-Type".into(), "text/plain".into())], body.into())
}

/// The markers a scan minted before the marker carried a per-process value (class seed + counter),
/// so a store that still holds them holds "the data of an earlier scan".
fn markers_of_an_old_scan(seed: u64, family: &str) -> String {
    (0..64u64).map(|id| TaintGen::new(seed.wrapping_add(id)).next_marker(family)).collect::<Vec<_>>().join("\n")
}

/// blind-v1-1: the sink still shows the markers of an earlier scan, and the plant of this scan is
/// refused (403) and stores nothing. No finding: the marker of this scan is not among the old ones.
#[tokio::test]
async fn a_sink_that_holds_the_markers_of_an_earlier_scan_gives_no_finding() {
    let server = FixtureServer::new().await;
    let surface = chain_surface(&server.base_url(), "sqli");
    let old = markers_of_an_old_scan(0x4348_494E, ChainClass::Sqli.family());
    server.register_raw("/source", Arc::new(|_| (403, vec![], "refused".into())));
    server.register_raw("/sink", Arc::new(move |_| plain(format!("{old}\nYou have an error in your SQL syntax"))));
    let findings = run_chain(&ChainDetector::new(ChainClass::Sqli), &surface, &harness_for(&server)).await;
    assert!(findings.is_empty(), "a marker of an earlier scan must not match: {findings:?}");
}

fn two_step_surface(seed: &str, sink_class: &str) -> AttackSurface {
    let mut s = chain_surface(seed, sink_class);
    let mut second = s.declared_flows[0].steps[0].clone();
    s.declared_flows[0].steps[0].id = "s0".into();
    s.declared_flows[0].steps[0].url = "/source0".into();
    second.id = "s1".into();
    second.url = "/source1".into();
    second.order = 1;
    s.declared_flows[0].steps.push(second);
    s
}

/// blind-v1-5: two steps share one sink page. The first value is executed by a shell, the second
/// is only stored. Only the first is Firm; the second shows the shell output of the first step but
/// not its own canary.
#[tokio::test]
async fn one_executed_command_does_not_make_the_other_step_on_the_sink_firm() {
    let server = FixtureServer::new().await;
    let surface = two_step_surface(&server.base_url(), "cmdi");
    let (s0, s1) = (Arc::new(parking_lot::Mutex::new(String::new())), Arc::new(parking_lot::Mutex::new(String::new())));
    for (path, slot) in [("/source0", s0.clone()), ("/source1", s1.clone())] {
        server.register_raw(path, Arc::new(move |req| {
            *slot.lock() = extract_form_field(&req.body, "data").unwrap_or_default();
            plain("stored")
        }));
    }
    server.register_raw("/sink", Arc::new(move |_| {
        let (a, b) = (s0.lock().clone(), s1.lock().clone());
        plain(format!("{a}\n{}\n{b}", simulate_shell_exec(&a)))
    }));
    let findings = run_chain(&ChainDetector::new(ChainClass::Cmdi), &surface, &harness_for(&server)).await;
    let firm: Vec<_> = findings.iter().filter(|f| f.confidence == Confidence::Firm).collect();
    assert_eq!(firm.len(), 1, "{findings:?}");
    assert_eq!(firm[0].endpoint, "chain/s0");
}

/// blind-v1-6: a page that only prints the stored address fetched nothing: Tentative, no CWE.
#[tokio::test]
async fn a_page_that_only_repeats_the_planted_address_is_not_a_firm_ssrf_finding() {
    let server = FixtureServer::new().await;
    let surface = chain_surface(&server.base_url(), "ssrf");
    let store = Arc::new(parking_lot::Mutex::new(String::new()));
    let s = store.clone();
    server.register_raw("/source", Arc::new(move |req| {
        *s.lock() = extract_form_field(&req.body, "data").unwrap_or_default();
        plain("stored")
    }));
    server.register_raw("/sink", Arc::new(move |_| plain(format!("comment: {}", store.lock()))));
    let findings = run_chain(&ChainDetector::new(ChainClass::Ssrf), &surface, &harness_for(&server)).await;
    assert_eq!(findings.len(), 1, "the address surfaced, so there is a finding");
    assert_eq!(findings[0].confidence, Confidence::Tentative);
    assert_eq!(findings[0].cwe, None);
}

/// blind-v1-9: the sink does not show the marker. No finding for the redirect class either.
#[tokio::test]
async fn a_redirect_sink_without_the_marker_gives_no_finding() {
    let server = FixtureServer::new().await;
    let surface = chain_surface(&server.base_url(), "redirect");
    server.register_raw("/source", Arc::new(|_| plain("stored")));
    server.register_raw("/sink", Arc::new(|_| plain("nothing")));
    let det = ChainDetector::new(ChainClass::Redirect);
    let findings = run_chain(&det, &surface, &harness_for(&server)).await;
    assert!(findings.is_empty(), "{findings:?}");
    assert_ne!(det.family_coverage()[0].status, CapabilityStatus::Degraded);
}

/// blind-v1-7: a plant without an answer after which the sink redirects to the stored host: the
/// marker is only in the `Location` header. The hit is found (Firm).
#[tokio::test]
async fn a_failed_plant_and_a_marker_in_a_location_header_give_the_firm_finding() {
    let (base, _held) = never_answering_source("", true, true, false).await;
    let surface = chain_surface(&base, "redirect");
    let det = ChainDetector::new(ChainClass::Redirect);
    let cands = det.candidates(&surface);
    let findings = det.run(&cands[0], &harness_with_limit(&base, LIMIT)).await.expect("a finding is a result");
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].confidence, Confidence::Firm);
}

/// A server whose `/source` answers (or never answers, `plant_hangs`) and whose `/sink` never answers.
async fn hanging_sink(plant_hangs: bool) -> (String, Arc<parking_lot::Mutex<Vec<tokio::net::TcpStream>>>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let held: Arc<parking_lot::Mutex<Vec<tokio::net::TcpStream>>> = Arc::default();
    let held2 = held.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else { break };
            let held = held2.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).to_string();
                if head.contains("/source") && !plant_hangs {
                    let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await;
                } else {
                    held.lock().push(stream);
                }
            });
        }
    });
    (base, held)
}

/// blind-v1-3: a result that is unknown never reads `NotObserved`, and the note claims no
/// observation that did not happen.
#[tokio::test]
async fn an_unread_sink_or_a_failed_plant_is_unassessed_never_not_observed() {
    // the plant is stored, the sink never answers
    let (base, _h1) = hanging_sink(false).await;
    let det = ChainDetector::new(ChainClass::Sqli);
    let cands = det.candidates(&chain_surface(&base, "sqli"));
    let _ = det.run(&cands[0], &harness_with_limit(&base, LIMIT)).await;
    let cov = det.family_coverage().remove(0);
    assert_eq!(cov.status, CapabilityStatus::Unassessed, "{}", cov.note);
    assert!(!cov.note.contains("did NOT surface"), "{}", cov.note);

    // the plant has no answer and the sink never answers
    let (base, _h2) = hanging_sink(true).await;
    let det = ChainDetector::new(ChainClass::Sqli);
    let cands = det.candidates(&chain_surface(&base, "sqli"));
    let _ = det.run(&cands[0], &harness_with_limit(&base, LIMIT)).await;
    let cov = det.family_coverage().remove(0);
    assert_eq!(cov.status, CapabilityStatus::Unassessed, "{}", cov.note);
    assert!(!cov.note.contains("was still observed"), "the sink gave no answer: {}", cov.note);

    // the plant has no answer and is not stored; the sink answers (and was read)
    let (base, _h3) = never_answering_source("nothing here", false, false, true).await;
    let det = ChainDetector::new(ChainClass::Sqli);
    let cands = det.candidates(&chain_surface(&base, "sqli"));
    let _ = det.run(&cands[0], &harness_with_limit(&base, LIMIT)).await;
    let cov = det.family_coverage().remove(0);
    assert_eq!(cov.status, CapabilityStatus::Unassessed, "{}", cov.note);
    assert!(cov.note.contains("was still observed"), "the sink was read: {}", cov.note);
}
