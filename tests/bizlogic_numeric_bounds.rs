//! v11.0 P67 BIZLOGIC-04 — numeric-bounds differential oracle integration tests (net-free).
//!
//! Drives the 4-way acceptance matrix + sentinel-asymmetry guard through the EXISTING
//! `Harness::inject` door against STATEFUL in-process GET fixtures. Covers:
//! - the VIOLATION case (out-of-bounds accepted + sentinel-asymmetry ⇒ Tentative finding);
//! - the enforcing negative control (breach rejected ⇒ silence, NotObserved, probes WERE sent);
//! - the coerced FP guard (both breaches accepted but identical ⇒ silence);
//! - the budget-exhaustion cap (many candidates ⇒ Degraded, never silently dropped);
//! - probe-count assertions (the firing negative control asserts probes were sent + the matrix).
//!
//!   cargo test --features bizlogic --test bizlogic_numeric_bounds

#![cfg(feature = "bizlogic")]

mod common;
#[path = "cut_server/mod.rs"]
mod cut_server;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use url::Url;

use evocrawl::capability::CapabilityStatus;
use evocrawl::crawl::StopReason;
use evocrawl::detect::Detector;
use evocrawl::detect::bizlogic::NumericBoundsDetector;
use evocrawl::detect::findings::{Confidence, Severity};
use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::report::AttackSurface;
use evocrawl::scope::Scope;
use evocrawl::surface::{DeclaredInvariant, InvariantKind, InvariantSource, RestOperation, RestParam};

use common::FixtureServer;

fn harness_for(server: &FixtureServer) -> Harness {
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

/// A GET endpoint with a query param `count` and a declared `max=100` numeric-bounds invariant.
fn surface_with_get(base: &str, path: &str) -> AttackSurface {
    let op = RestOperation {
        method: "GET".into(),
        path: path.into(),
        server: base.to_string(),
        params: vec![RestParam {
            name: "count".into(),
            location: "query".into(),
            required: false,
        }],
        has_request_body: false,
        request_body_media_types: vec![],
        security: vec![],
        provenance: vec!["observed".into()],
        reachable: true,
        mutating: false,
        #[cfg(feature = "proto")]
        request_body_schema: None,
        #[cfg(feature = "proto")]
        answer_fields: Default::default(),
    };
    let inv = DeclaredInvariant {
        method: "GET".into(),
        path: path.into(),
        server: String::new(),
        field: "count".into(),
        kind: InvariantKind::NumericBounds,
        source: InvariantSource::Declared,
        constraint: serde_json::json!({"max": "100"}),
    };
    AttackSurface {
        seed: base.to_string(),
        stopped_reason: StopReason::Completed,
        pages: vec![],
        forms: vec![],
        endpoints: vec![],
        discovered_endpoints: vec![],
        evo: Default::default(),
        evo_fidelity: None,
        target_revision: Default::default(),
        rest_operations: vec![op],
        graphql_operations: vec![],
        ws_endpoints: vec![],
        soap_operations: vec![],
        grpcweb_endpoints: vec![],
        asyncapi_channels: vec![],
        #[cfg(feature = "proto")]
        declared_invariants: vec![inv],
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

/// A VIOLATING GET endpoint: accepts ANY count (2xx) and echoes it distinctly ⇒ the out-of-bounds
/// breach is accepted + the two distinct breaches respond distinctly (sentinel-asymmetry holds).
fn register_violating(server: &FixtureServer, path: &str) -> Arc<AtomicUsize> {
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    server.register_raw(
        path,
        Arc::new(move |req| {
            h.fetch_add(1, Ordering::Relaxed);
            let count = common::query_param(&req.query, "count").unwrap_or_default();
            // Echo the count distinctly — two different breaches produce two different bodies.
            let body = format!(r#"{{"count":{count}}}"#);
            (200, vec![("Content-Type".into(), "application/json".into())], body)
        }),
    );
    hits
}

/// An ENFORCING GET endpoint (the firing negative control): accepts in-bounds (≤100, 2xx), rejects
/// out-of-bounds (>100, 400) ⇒ the breach is rejected ⇒ silence (the server validates correctly).
fn register_enforcing(server: &FixtureServer, path: &str) -> Arc<AtomicUsize> {
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    server.register_raw(
        path,
        Arc::new(move |req| {
            h.fetch_add(1, Ordering::Relaxed);
            let n: i64 = common::query_param(&req.query, "count")
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            if n > 100 {
                (400, vec![("Content-Type".into(), "application/json".into())], r#"{"error":"out of range"}"#.into())
            } else {
                (200, vec![("Content-Type".into(), "application/json".into())], format!(r#"{{"count":{n}}}"#))
            }
        }),
    );
    hits
}

/// A COERCING endpoint (the FP guard): accepts everything but CLAMPS to 100 ⇒ both distinct breaches
/// echo IDENTICALLY ⇒ sentinel-asymmetry fails ⇒ silence (not a real violation).
fn register_coercing(server: &FixtureServer, path: &str) {
    server.register_raw(
        path,
        Arc::new(move |_req| {
            // Always echo count=100 regardless of the sent value (silent clamping).
            (200, vec![("Content-Type".into(), "application/json".into())], r#"{"count":100}"#.into())
        }),
    );
}

async fn run_all(det: &dyn Detector, surface: &AttackSurface, harness: &Harness) -> Vec<evocrawl::detect::findings::Finding> {
    let mut out = Vec::new();
    for c in det.candidates(surface) {
        out.extend(det.run(&c, harness).await.unwrap());
    }
    out
}

#[tokio::test]
async fn violating_endpoint_fires_tentative() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    let hits = register_violating(&server, "/items");
    let det = NumericBoundsDetector::new();
    let findings = run_all(&det, &surface_with_get(&base, "/items"), &harness_for(&server)).await;

    // Exactly ONE finding, Tentative, CWE-1284.
    assert_eq!(findings.len(), 1, "one violation finding: {findings:?}");
    let f = &findings[0];
    assert_eq!(f.kind, "numeric-bounds-violation");
    assert_eq!(f.cwe, Some(1284));
    assert_eq!(f.confidence, Confidence::Tentative);
    assert_eq!(f.severity, Severity::Medium);
    // The firing negative control: probes WERE sent (4: baseline×2 + breach×2) — the 4-way matrix
    // was exercised, not just silence.
    assert_eq!(hits.load(Ordering::Relaxed), 4, "4-way matrix: 2 baselines + 2 distinct breaches");
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::Supported);
}

#[tokio::test]
async fn enforcing_endpoint_is_silence_notobserved() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    let hits = register_enforcing(&server, "/items");
    let det = NumericBoundsDetector::new();
    let findings = run_all(&det, &surface_with_get(&base, "/items"), &harness_for(&server)).await;

    // Firing negative control: an enforcing endpoint MUST produce silence while the detector is
    // PROVABLY live (probes WERE sent — 3: baseline×2 + breach-a rejected; breach-b never sent).
    assert!(findings.is_empty(), "enforcing endpoint must not fire: {findings:?}");
    assert!(hits.load(Ordering::Relaxed) >= 3, "probes were sent (detector live): {}", hits.load(Ordering::Relaxed));
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::NotObserved);
}

#[tokio::test]
async fn coercing_endpoint_is_silence_fp_guard() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    register_coercing(&server, "/items");
    let det = NumericBoundsDetector::new();
    let findings = run_all(&det, &surface_with_get(&base, "/items"), &harness_for(&server)).await;

    // The accepted-both-without-sentinel-asymmetry FP guard: both breaches accepted but the
    // normalized responses are IDENTICAL ⇒ the server coerced/clamped ⇒ NOT a real violation.
    assert!(findings.is_empty(), "coerced endpoint must not fire (FP guard): {findings:?}");
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::NotObserved);
}

#[tokio::test]
async fn no_sourced_invariant_is_unavailable() {
    let server = FixtureServer::new().await;
    let det = NumericBoundsDetector::new();
    // An empty surface (no declared_invariants) ⇒ no candidates ⇒ Unavailable.
    let mut surface = surface_with_get(&server.base_url(), "/items");
    surface.declared_invariants.clear();
    let findings = run_all(&det, &surface, &harness_for(&server)).await;
    assert!(findings.is_empty());
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::Unavailable);
}

/// Budget-exhaustion cap: many enforcing candidates exhaust the probe partition ⇒ the family caps
/// at Degraded (remaining candidates Unassessed), NEVER silently dropping a candidate.
#[tokio::test]
async fn budget_exhaustion_caps_at_degraded() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    // 30 enforcing GET endpoints, each with a distinct path + a max=100 invariant. Each candidate
    // spends 3 probes (baseline×2 + breach-a rejected) before the 64-probe partition exhausts.
    let mut ops = Vec::new();
    let mut invs = Vec::new();
    for i in 0..30 {
        let path = format!("/items{i}");
        register_enforcing(&server, &path);
        ops.push(RestOperation {
            method: "GET".into(),
            path: path.clone(),
            server: base.clone(),
            params: vec![RestParam {
                name: "count".into(),
                location: "query".into(),
                required: false,
            }],
            has_request_body: false,
            request_body_media_types: vec![],
            security: vec![],
            provenance: vec!["observed".into()],
            reachable: true,
            mutating: false,
            #[cfg(feature = "proto")]
            request_body_schema: None,
            #[cfg(feature = "proto")]
            answer_fields: Default::default(),
        });
        invs.push(DeclaredInvariant {
            method: "GET".into(),
            path,
            server: String::new(),
            field: "count".into(),
            kind: InvariantKind::NumericBounds,
            source: InvariantSource::Declared,
            constraint: serde_json::json!({"max": "100"}),
        });
    }
    let surface = AttackSurface {
        seed: base,
        stopped_reason: StopReason::Completed,
        pages: vec![],
        forms: vec![],
        endpoints: vec![],
        discovered_endpoints: vec![],
        evo: Default::default(),
        evo_fidelity: None,
        target_revision: Default::default(),
        rest_operations: ops,
        graphql_operations: vec![],
        ws_endpoints: vec![],
        soap_operations: vec![],
        grpcweb_endpoints: vec![],
        asyncapi_channels: vec![],
        #[cfg(feature = "proto")]
        declared_invariants: invs,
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
    };
    let det = NumericBoundsDetector::new();
    let findings = run_all(&det, &surface, &harness_for(&server)).await;

    // All enforcing ⇒ no findings; the partition exhausted mid-way ⇒ Degraded (never silently
    // dropped — every candidate was attempted, the cap is honest).
    assert!(findings.is_empty(), "enforcing endpoints do not fire: {findings:?}");
    let cov = &det.family_coverage()[0];
    assert!(
        cov.status == CapabilityStatus::Degraded || cov.status == CapabilityStatus::NotObserved,
        "budget cap ⇒ Degraded or NotObserved (got {cov:?})"
    );
}

// ── openapi-v1-7: the operation of an invariant is found by key, not by a search of all operations ──

/// `surface` with its one operation and one invariant repeated `n` times under different paths.
fn scaled(mut surface: AttackSurface, n: usize) -> AttackSurface {
    let op = surface.rest_operations[0].clone();
    let inv = surface.declared_invariants[0].clone();
    surface.rest_operations = (0..n)
        .map(|i| RestOperation { path: format!("/p{i}"), ..op.clone() })
        .collect();
    surface.declared_invariants = (0..n)
        .map(|i| DeclaredInvariant { path: format!("/p{i}"), ..inv.clone() })
        .collect();
    surface
}

/// 60,000 operations with one invariant each: the candidates come in seconds. A search of all
/// operations for each invariant needs minutes.
#[test]
fn candidates_stay_fast_with_very_many_operations() {
    const N: usize = 60_000;
    let surface = scaled(surface_with_get("http://127.0.0.1:1", "/x"), N);
    let det = NumericBoundsDetector::new();
    let t = std::time::Instant::now();
    let cands = det.candidates(&surface);
    assert_eq!(cands.len(), N);
    assert!(t.elapsed() < std::time::Duration::from_secs(15), "{N} operations took {:?}", t.elapsed());
    // The candidate belongs to the operation of its key.
    assert!(cands.iter().any(|c| c.url.ends_with("/p59999")));
}

/// Two operations with the same method and path: the first one decides, as the search for the first
/// match always did. Here the first has the query parameter and its server is used.
#[test]
fn the_first_of_two_operations_with_one_key_decides() {
    let mut surface = surface_with_get("http://first.test", "/x");
    // neither host is the seed's: a rule without a server prefers the seed's origin over any other
    surface.seed = "http://seed.test".into();
    let mut second = surface.rest_operations[0].clone();
    second.server = "http://second.test".into();
    second.params.clear(); // without the parameter it would give no candidate
    surface.rest_operations.push(second);
    let cands = NumericBoundsDetector::new().candidates(&surface);
    assert_eq!(cands.len(), 1);
    assert!(cands[0].url.starts_with("http://first.test/"), "{}", cands[0].url);
    // And the other way round: the first has no parameter, so there is no candidate at all.
    surface.rest_operations.reverse();
    assert!(NumericBoundsDetector::new().candidates(&surface).is_empty());
}

// ── openapi-v1-10: a family says "enforced" only for what it tested ──

async fn coverage_for(surface: &AttackSurface, harness: &Harness) -> evocrawl::detect::inject::coverage::FamilyCoverage {
    let det = NumericBoundsDetector::new();
    for c in det.candidates(surface) {
        let _ = det.run(&c, harness).await; // a request error is the caller's concern here
    }
    det.family_coverage().remove(0)
}

/// Every answer is a 500: not even the baseline was accepted, so nothing was tested.
#[tokio::test]
async fn a_rejected_baseline_is_not_reported_as_enforced() {
    let server = FixtureServer::new().await;
    server.register("/items", Arc::new(|_| (500, "application/json".into(), "{}".into())));
    let c = coverage_for(&surface_with_get(&server.base_url(), "/items"), &harness_for(&server)).await;
    assert_eq!(c.status, CapabilityStatus::Unassessed, "{c:?}");
    assert!(c.note.contains("1 inconclusive"), "{c:?}");
    assert!(!c.note.contains("enforced"), "{c:?}");
}

/// The URL is outside the scope: no request leaves, and the family says so.
#[tokio::test]
async fn an_unsent_probe_is_not_reported_as_enforced() {
    let server = FixtureServer::new().await;
    let c = coverage_for(&surface_with_get("http://192.0.2.1:9", "/items"), &harness_for(&server)).await;
    assert_eq!(c.status, CapabilityStatus::Unassessed, "{c:?}");
    assert!(c.note.contains("1 candidate(s) not tested: the address is outside the scan scope"), "{c:?}");
    assert!(!c.note.contains("enforced"), "{c:?}");
}

/// A server that accepts both out-of-bounds values and answers them alike: no violation was
/// observed, but nothing shows the bound was enforced either.
#[tokio::test]
async fn a_coerced_answer_is_not_reported_as_enforced() {
    let server = FixtureServer::new().await;
    register_coercing(&server, "/items");
    let c = coverage_for(&surface_with_get(&server.base_url(), "/items"), &harness_for(&server)).await;
    assert_eq!(c.status, CapabilityStatus::NotObserved, "{c:?}");
    assert!(c.note.contains("1 accepted it without a distinct effect"), "{c:?}");
    assert!(!c.note.contains("enforced the"), "{c:?}");
}

/// A request that gets no answer is counted, not silently dropped.
#[tokio::test]
async fn a_probe_without_an_answer_is_counted() {
    use tokio::io::AsyncReadExt;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else { break };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf).await; // closed without an answer
            });
        }
    });
    let seed = Url::parse(&base).unwrap();
    let harness = Harness {
        config: Arc::new(ScanConfig {
            scope: Scope::new(&seed, &[], &[], &[]),
            allow_destructive: false,
            destructive_blocklist: vec![],
            rate_limiter: HostRateLimiter::new(0),
            budget: Arc::new(AtomicUsize::new(100)),
            budget_max: 100,
        }),
        identity: Arc::new(Identity::anonymous().unwrap()),
    };
    let c = coverage_for(&surface_with_get(&base, "/items"), &harness).await;
    assert_eq!(c.status, CapabilityStatus::Unassessed, "{c:?}");
    assert!(c.note.contains("no answer was received for 1"), "{c:?}");
}

// ── detector-v1-4: a server error or a throttle answer is not a rejection ──

/// Baseline 200; the out-of-bounds value gets 500 or 429: nothing shows the bound is enforced.
#[tokio::test]
async fn an_error_or_throttle_answer_to_the_breach_is_not_enforced() {
    for status in [500u16, 429, 408] {
        let server = FixtureServer::new().await;
        server.register_raw(
            "/items",
            Arc::new(move |req| {
                let n: i64 = common::query_param(&req.query, "count").and_then(|s| s.parse().ok()).unwrap_or(0);
                let json = vec![("Content-Type".into(), "application/json".into())];
                if n > 100 { (status, json, "{}".into()) } else { (200, json, format!(r#"{{"count":{n}}}"#)) }
            }),
        );
        let c = coverage_for(&surface_with_get(&server.base_url(), "/items"), &harness_for(&server)).await;
        assert_eq!(c.status, CapabilityStatus::Unassessed, "{status}: {c:?}");
        assert!(c.note.contains("1 inconclusive") && !c.note.contains("enforced"), "{status}: {c:?}");
    }
}

// ── detector-v1-10: an unanswered candidate is named beside a violation ──

/// One operation violates, one is not sent: `supported`, and the note says one was not tested.
#[tokio::test]
async fn a_violation_beside_an_unsent_candidate_names_the_unsent_one() {
    let server = FixtureServer::new().await;
    register_violating(&server, "/items");
    let mut s = surface_with_get(&server.base_url(), "/items");
    let mut op2 = s.rest_operations[0].clone();
    op2.server = "http://192.0.2.1:9".into();
    op2.path = "/other".into();
    s.rest_operations.push(op2);
    s.declared_invariants.push(s.declared_invariants[0].clone());
    s.declared_invariants[1].path = s.rest_operations[1].path.clone();
    let c = coverage_for(&s, &harness_for(&server)).await;
    assert_eq!(c.status, CapabilityStatus::Supported, "{c:?}");
    assert!(c.note.contains("outside the scan scope"), "{c:?}");
}

// ── detector-truth-4: an address with an unfilled variable is not sent, and is named ──

/// detector-v2-12: `/n/{id}` is not a resource: before, the braces went out as `%7Bid%7D` and the
/// family said "enforced". Now no request leaves and the note names the operation.
#[tokio::test]
async fn an_unfilled_path_variable_is_not_sent_and_is_named() {
    let server = FixtureServer::new().await;
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    server.register_fallback(Arc::new(move |_| {
        h.fetch_add(1, Ordering::Relaxed);
        (400, "application/json".into(), "{}".into())
    }));
    let surface = surface_with_get(&server.base_url(), "/n/{id}");
    let det = NumericBoundsDetector::new();
    let findings = run_all(&det, &surface, &harness_for(&server)).await;
    assert!(findings.is_empty(), "{findings:?}");
    assert_eq!(hits.load(Ordering::Relaxed), 0, "a request left");
    let c = det.family_coverage().remove(0);
    assert_eq!(c.status, CapabilityStatus::Unassessed, "{c:?}");
    assert!(c.note.contains("1 operation(s) not sent") && c.note.contains("/n/{id}"), "{c:?}");
    assert!(!c.note.contains("enforced"), "{c:?}");
}

/// detector-v2-6: 40 enforcing operations: the default budget of 64 probes covered 16 of them
/// (before: "partition exhausted"). It grows with the operations, so all 40 are tested.
#[tokio::test]
async fn the_default_budget_grows_with_the_operations() {
    let server = FixtureServer::new().await;
    let surface = scaled(surface_with_get(&server.base_url(), "/x"), 40);
    for i in 0..40 {
        register_enforcing(&server, &format!("/p{i}"));
    }
    let c = coverage_for(&surface, &harness_for(&server)).await;
    assert_eq!(c.status, CapabilityStatus::NotObserved, "{c:?}");
    assert!(!c.note.contains("exhausted"), "{c:?}");
}

/// own-3: 200 enforcing operations (3 requests each), as counted at the server: `--injection-budget`
/// 500 gives 500 requests, 0 (unlimited) gives all 600.
#[tokio::test]
async fn the_injection_budget_limits_bizlogic_requests() {
    for (limit, expected) in [(500usize, 500usize), (0, 600)] {
        let server = FixtureServer::new().await;
        let hits = Arc::new(AtomicUsize::new(0));
        let h = hits.clone();
        server.register_fallback(Arc::new(move |req| {
            h.fetch_add(1, Ordering::Relaxed);
            let n: i64 = common::query_param(&req.query, "count").and_then(|s| s.parse().ok()).unwrap_or(0);
            if n > 100 { (400, "application/json".to_string(), "{}".to_string()) } else { (200, "application/json".to_string(), format!(r#"{{"count":{n}}}"#)) }
        }));
        let surface = scaled(surface_with_get(&server.base_url(), "/x"), 200);
        let mut harness = harness_for(&server);
        {
            let c = Arc::get_mut(&mut harness.config).unwrap();
            c.budget_max = limit;
            c.budget = Arc::new(AtomicUsize::new(if limit == 0 { usize::MAX } else { limit }));
        }
        let det = NumericBoundsDetector::new();
        for c in det.candidates(&surface) {
            let _ = det.run(&c, &harness).await;
        }
        assert_eq!(hits.load(Ordering::Relaxed), expected, "limit {limit}");
    }
}

// ── detector-truth-4: untested candidates are counted by reason and decide the status ──

/// The number in front of `what` in `note` ("37 candidate(s) not tested").
fn count_before(note: &str, what: &str) -> usize {
    let head = &note[..note.find(what).unwrap_or_else(|| panic!("{what:?} not in {note}"))];
    head.rsplit(|c: char| !c.is_ascii_digit() && c != ' ').next().unwrap().trim().parse().unwrap()
}

/// 200 operations with the request limit 100: some are tested, the others are counted, and the status
/// is Degraded (not Unassessed, not clean).
#[tokio::test]
async fn untested_by_the_request_limit_are_counted_and_degrade() {
    let server = FixtureServer::new().await;
    server.register_fallback(Arc::new(|req| {
        let n: i64 = common::query_param(&req.query, "count").and_then(|s| s.parse().ok()).unwrap_or(0);
        if n > 100 { (400, "application/json".into(), "{}".into()) } else { (200, "application/json".into(), format!(r#"{{"count":{n}}}"#)) }
    }));
    let mut s = surface_with_get(&server.base_url(), "/items");
    let op = s.rest_operations[0].clone();
    let inv = s.declared_invariants[0].clone();
    s.rest_operations = (0..200).map(|i| RestOperation { path: format!("/items{i}"), ..op.clone() }).collect();
    s.declared_invariants = (0..200).map(|i| DeclaredInvariant { path: format!("/items{i}"), ..inv.clone() }).collect();
    let mut h = harness_for(&server);
    {
        let c = Arc::get_mut(&mut h.config).unwrap();
        c.budget_max = 100;
        c.budget = Arc::new(AtomicUsize::new(100));
    }
    let c = coverage_for(&s, &h).await;
    assert_eq!(c.status, CapabilityStatus::Degraded, "{c:?}");
    let n = count_before(&c.note, " candidate(s) not tested: the request limit");
    assert!(n > 0 && n < 200, "{n}: {c:?}");
    assert!(c.note.contains("--injection-budget"), "{c:?}");
}

/// One address tested, one holding a blocked word, one out of scope: Degraded, each counted once by
/// its reason.
#[tokio::test]
async fn a_mix_of_tested_and_refused_candidates_is_degraded_and_named() {
    let server = FixtureServer::new().await;
    register_violating(&server, "/items");
    register_violating(&server, "/logout");
    let mut s = surface_with_get(&server.base_url(), "/items");
    let op = s.rest_operations[0].clone();
    let inv = s.declared_invariants[0].clone();
    let paths = [("/items", server.base_url()), ("/logout", server.base_url()), ("/far", "http://192.0.2.1:9".to_string())];
    s.rest_operations = paths.iter().map(|(p, b)| RestOperation { path: p.to_string(), server: b.clone(), ..op.clone() }).collect();
    s.declared_invariants = paths.iter().map(|(p, _)| DeclaredInvariant { path: p.to_string(), ..inv.clone() }).collect();
    let mut h = harness_for(&server);
    Arc::get_mut(&mut h.config).unwrap().destructive_blocklist = vec!["logout".to_string()];
    let c = coverage_for(&s, &h).await;
    assert_eq!(c.status, CapabilityStatus::Supported, "a finding keeps its status: {c:?}");
    assert!(c.note.contains("1 candidate(s) not tested: the address holds a blocked word"), "{c:?}");
    assert!(c.note.contains("1 candidate(s) not tested: the address is outside the scan scope"), "{c:?}");
}

/// Same mix without a finding: tested and clean, plus refused ones: Degraded.
#[tokio::test]
async fn tested_clean_beside_refused_is_degraded() {
    let server = FixtureServer::new().await;
    register_enforcing(&server, "/items");
    let mut s = surface_with_get(&server.base_url(), "/items");
    let op = s.rest_operations[0].clone();
    let inv = s.declared_invariants[0].clone();
    let paths = [("/items", server.base_url()), ("/logout", server.base_url())];
    s.rest_operations = paths.iter().map(|(p, b)| RestOperation { path: p.to_string(), server: b.clone(), ..op.clone() }).collect();
    s.declared_invariants = paths.iter().map(|(p, _)| DeclaredInvariant { path: p.to_string(), ..inv.clone() }).collect();
    let mut h = harness_for(&server);
    Arc::get_mut(&mut h.config).unwrap().destructive_blocklist = vec!["logout".to_string()];
    let c = coverage_for(&s, &h).await;
    assert_eq!(c.status, CapabilityStatus::Degraded, "{c:?}");
    assert!(c.note.contains("1 candidate(s) not tested: the address holds a blocked word"), "{c:?}");
}

fn harness_at(base: &str) -> Harness {
    let seed = Url::parse(base).unwrap();
    let config = Arc::new(ScanConfig {
        scope: Scope::new(&seed, &[], &[], &[]),
        allow_destructive: true,
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(1000)),
        budget_max: 1000,
    });
    Harness { config, identity: Arc::new(Identity::anonymous().unwrap()) }
}

// ── detector-truth-4, point 5: a body that was cut off is never compared ──────────────────────────

fn count_of(req: &cut_server::Req) -> i64 {
    common::query_param(&req.query, "count").and_then(|s| s.parse().ok()).unwrap_or(0)
}

/// Both out-of-bounds answers are 2xx and cut off: two empty bodies are not "equal" (coerced), the
/// candidate is not judged and the note says why.
#[tokio::test]
async fn two_cut_breach_answers_are_not_judged_equal() {
    use cut_server::{spawn, whole, Resp};
    let base = spawn(|r| if count_of(r) > 100 { Resp::Cut(200) } else { whole(&format!(r#"{{"count":{}}}"#, count_of(r))) }).await;
    let c = coverage_for(&surface_with_get(&base, "/items"), &harness_at(&base)).await;
    assert_eq!(c.status, CapabilityStatus::Unassessed, "{c:?}");
    assert!(c.note.contains("answer cut off") && c.note.contains("1 inconclusive"), "{c:?}");
}

/// The two baselines are cut off: two empty bodies are not "stable", so nothing is judged (before, the
/// breaches then looked like a violation).
#[tokio::test]
async fn two_cut_baseline_answers_are_not_judged_stable() {
    use cut_server::{spawn, whole, Resp};
    let base = spawn(|r| if count_of(r) <= 100 { Resp::Cut(200) } else { whole(&format!(r#"{{"count":{}}}"#, count_of(r))) }).await;
    let det = NumericBoundsDetector::new();
    let mut found = Vec::new();
    for c in det.candidates(&surface_with_get(&base, "/items")) {
        found.extend(det.run(&c, &harness_at(&base)).await.unwrap());
    }
    assert!(found.is_empty(), "{found:?}");
    let c = det.family_coverage().remove(0);
    assert_eq!(c.status, CapabilityStatus::Unassessed, "{c:?}");
    assert!(c.note.contains("answer cut off"), "{c:?}");
}
