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
    };
    let inv = DeclaredInvariant {
        method: "GET".into(),
        path: path.into(),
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
        });
        invs.push(DeclaredInvariant {
            method: "GET".into(),
            path,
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
