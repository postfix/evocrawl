//! v11.0 P67 BIZLOGIC-05 — non-negative (money/quantity) differential oracle integration tests.
//!
//! Drives the exact-decimal `dec`-compared negative breach corpus + the money-moving PolicyBlocked
//! gate + the witness ladder (acceptance-only Tentative for GET; Degraded on a POST observe
//! readback) through the EXISTING doors. Net-free in-process fixtures.
//!
//!   cargo test --features bizlogic --test bizlogic_non_negative

#![cfg(feature = "bizlogic")]

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use url::Url;

use evocrawl::capability::CapabilityStatus;
use evocrawl::crawl::StopReason;
use evocrawl::detect::Detector;
use evocrawl::detect::bizlogic::NonNegativeDetector;
use evocrawl::detect::findings::Severity;
use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::report::AttackSurface;
use evocrawl::scope::Scope;
use evocrawl::surface::{DeclaredInvariant, InvariantKind, InvariantSource, RestOperation, RestParam};

use common::FixtureServer;

fn harness_for(server: &FixtureServer, allow_destructive: bool) -> Harness {
    let seed = Url::parse(&server.base_url()).unwrap();
    let scope = Scope::new(&seed, &[], &[], &[]);
    let budget = 1000usize;
    let config = Arc::new(ScanConfig {
        scope,
        allow_destructive,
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

/// A GET endpoint with a query param `amount` and a declared/spec-derived non-negative invariant.
fn get_surface(base: &str, path: &str, source: InvariantSource) -> AttackSurface {
    let op = RestOperation {
        method: "GET".into(),
        path: path.into(),
        server: base.to_string(),
        params: vec![RestParam {
            name: "amount".into(),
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
        field: "amount".into(),
        kind: InvariantKind::NonNegative,
        source,
        constraint: serde_json::Value::Null,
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

/// A POST endpoint with a JSON body field `amount` and a non-negative invariant (the mutating path).
fn post_surface(base: &str, path: &str, source: InvariantSource) -> AttackSurface {
    let op = RestOperation {
        method: "POST".into(),
        path: path.into(),
        server: base.to_string(),
        params: vec![],
        has_request_body: true,
        request_body_media_types: vec!["application/json".into()],
        security: vec![],
        provenance: vec!["observed".into()],
        reachable: true,
        mutating: true,
        #[cfg(feature = "proto")]
        request_body_schema: None,
    };
    let inv = DeclaredInvariant {
        method: "POST".into(),
        path: path.into(),
        field: "body.amount".into(),
        kind: InvariantKind::NonNegative,
        source,
        constraint: serde_json::Value::Null,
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

/// A VIOLATING GET endpoint: accepts any amount (incl. negative) and echoes it distinctly.
fn register_violating_get(server: &FixtureServer, path: &str) -> Arc<AtomicUsize> {
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    server.register_raw(
        path,
        Arc::new(move |req| {
            h.fetch_add(1, Ordering::Relaxed);
            let amt = common::query_param(&req.query, "amount").unwrap_or_default();
            let body = format!(r#"{{"amount":{amt}}}"#);
            (200, vec![("Content-Type".into(), "application/json".into())], body)
        }),
    );
    hits
}

/// An ENFORCING GET endpoint: accepts ≥0 (2xx), rejects <0 (400) — the firing negative control.
fn register_enforcing_get(server: &FixtureServer, path: &str) {
    server.register_raw(
        path,
        Arc::new(move |req| {
            let raw = common::query_param(&req.query, "amount").unwrap_or_default();
            // Exact-decimal sign check (mirrors the oracle's `dec` discipline — never f64).
            let neg = raw.trim_start().starts_with('-') && raw.trim_start() != "-0";
            if neg {
                (400, vec![("Content-Type".into(), "application/json".into())], r#"{"error":"negative"}"#.into())
            } else {
                (200, vec![("Content-Type".into(), "application/json".into())], format!(r#"{{"amount":{raw}}}"#))
            }
        }),
    );
}

/// A money-moving POST `/payment` that PERSISTS the body (a GET readback returns it) — used for the
/// Declared + --allow-destructive Degraded witness path.
fn register_persist_post(server: &FixtureServer, path: &str) {
    use parking_lot::Mutex;
    let store: Arc<Mutex<String>> = Arc::new(Mutex::new("{}".to_string()));
    let s = store.clone();
    server.register_raw(
        path,
        Arc::new(move |req| {
            if req.method == "GET" {
                (200, vec![("Content-Type".into(), "application/json".into())], s.lock().clone())
            } else {
                // Echo the written body DISTINCTLY (so two different breaches produce two different
                // write responses — the sentinel-asymmetry holds) AND persist it for the readback.
                *s.lock() = req.body.clone();
                (200, vec![("Content-Type".into(), "application/json".into())], req.body.clone())
            }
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
async fn get_violating_fires_tentative() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    let hits = register_violating_get(&server, "/cart");
    let det = NonNegativeDetector::new();
    let findings = run_all(&det, &get_surface(&base, "/cart", InvariantSource::Declared), &harness_for(&server, false)).await;

    // A negative value accepted on a non-negative field + sentinel-asymmetry ⇒ Tentative (CWE-681).
    assert_eq!(findings.len(), 1, "one non-negative violation: {findings:?}");
    assert_eq!(findings[0].kind, "non-negative-violation");
    assert_eq!(findings[0].cwe, Some(681));
    assert_eq!(findings[0].severity, Severity::Medium);
    // Firing negative control: the 4-way matrix was exercised (4 probes).
    assert_eq!(hits.load(Ordering::Relaxed), 4, "2 baselines + 2 distinct negative breaches");
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::Supported);
}

#[tokio::test]
async fn get_enforcing_is_silence_notobserved() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    register_enforcing_get(&server, "/cart");
    let det = NonNegativeDetector::new();
    let findings = run_all(&det, &get_surface(&base, "/cart", InvariantSource::Declared), &harness_for(&server, false)).await;

    // Firing negative control: an enforcing endpoint (rejects negatives) MUST be silence, with the
    // detector provably live (probes were sent).
    assert!(findings.is_empty(), "enforcing endpoint must not fire: {findings:?}");
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::NotObserved);
}

/// [FLAG:money-blocked-by-default]: a SPEC-DERIVED non-negative on a money-moving POST endpoint
/// stays PolicyBlocked (no user consent — a declaration IS the opt-in). No probe fires even with
/// --allow-destructive.
#[tokio::test]
async fn money_moving_specderived_post_is_policy_blocked() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    register_persist_post(&server, "/payment");
    let det = NonNegativeDetector::new();
    // SpecDerived + money-moving + --allow-destructive ⇒ STILL PolicyBlocked (no consent).
    let findings = run_all(
        &det,
        &post_surface(&base, "/payment", InvariantSource::SpecDerived),
        &harness_for(&server, true),
    )
    .await;

    assert!(findings.is_empty(), "money-moving + spec-derived ⇒ no probe (no consent): {findings:?}");
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::PolicyBlocked);
    assert!(det.family_coverage()[0].note.contains("money-moving") || det.family_coverage()[0].note.contains("consent"));
}

/// A DECLARED non-negative on a money-moving POST + --allow-destructive ⇒ user consented ⇒ probe
/// fires; a persisting readback ⇒ Degraded (effect witness; Firm deferred to v11.x).
#[tokio::test]
async fn money_moving_declared_post_with_destructive_fires_degraded() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    register_persist_post(&server, "/payment");
    let det = NonNegativeDetector::new();
    let findings = run_all(
        &det,
        &post_surface(&base, "/payment", InvariantSource::Declared),
        &harness_for(&server, true),
    )
    .await;

    // Declared (consent) + --allow-destructive ⇒ probe fires; persisting readback ⇒ Degraded.
    assert_eq!(findings.len(), 1, "declared+destructive money-moving fires: {findings:?}");
    assert_eq!(findings[0].kind, "non-negative-violation");
    assert_eq!(findings[0].severity, Severity::Low, "Degraded (effect witness) ⇒ Low");
    let cov = &det.family_coverage()[0];
    assert!(
        cov.status == CapabilityStatus::Degraded || cov.status == CapabilityStatus::Supported,
        "declared+destructive money-moving ⇒ Degraded/Supported (got {cov:?})"
    );
}

/// A money-moving POST without --allow-destructive ⇒ method-gated ⇒ PolicyBlocked (even Declared).
#[tokio::test]
async fn money_moving_post_without_destructive_is_policy_blocked() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    register_persist_post(&server, "/payment");
    let det = NonNegativeDetector::new();
    // Declared (consent) but NO --allow-destructive ⇒ the POST is method-gated ⇒ PolicyBlocked.
    let findings = run_all(
        &det,
        &post_surface(&base, "/payment", InvariantSource::Declared),
        &harness_for(&server, false),
    )
    .await;

    assert!(findings.is_empty(), "POST without --allow-destructive ⇒ method-gated: {findings:?}");
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::PolicyBlocked);
}

/// A read-safe GET on a money-moving path (`GET /payment?amount=-1`) fires UNCONDITIONALLY — a GET
/// is not a money-movement, so the money-blocked gate does not apply.
#[tokio::test]
async fn get_on_money_path_fires_regardless() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    let hits = register_violating_get(&server, "/payment");
    let det = NonNegativeDetector::new();
    // GET /payment (read-safe) + SpecDerived ⇒ still fires (GET is not a money-movement).
    let findings = run_all(
        &det,
        &get_surface(&base, "/payment", InvariantSource::SpecDerived),
        &harness_for(&server, false),
    )
    .await;

    assert_eq!(findings.len(), 1, "GET on money path fires (read-safe): {findings:?}");
    assert_eq!(hits.load(Ordering::Relaxed), 4);
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::Supported);
}

#[tokio::test]
async fn no_sourced_invariant_is_unavailable() {
    let server = FixtureServer::new().await;
    let det = NonNegativeDetector::new();
    let mut surface = get_surface(&server.base_url(), "/cart", InvariantSource::Declared);
    surface.declared_invariants.clear();
    let findings = run_all(&det, &surface, &harness_for(&server, false)).await;
    assert!(findings.is_empty());
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::Unavailable);
}
