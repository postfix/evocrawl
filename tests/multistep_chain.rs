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
            if val.starts_with("http") {
                if let Some(path_start) = val.rfind('/') {
                    *callback_log.lock() = val[path_start + 1..].to_string();
                }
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
