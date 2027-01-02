//! v11.0 P67 BIZLOGIC-05 — non-negative (money/quantity) differential oracle integration tests.
//!
//! Drives the exact-decimal `dec`-compared negative breach corpus + the money-moving PolicyBlocked
//! gate + the witness ladder (acceptance-only Tentative for GET; Degraded on a POST observe
//! readback) through the EXISTING doors. Net-free in-process fixtures.
//!
//!   cargo test --features bizlogic --test bizlogic_non_negative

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
        #[cfg(feature = "proto")]
        answer_fields: Default::default(),
    };
    let inv = DeclaredInvariant {
        method: "GET".into(),
        path: path.into(),
        server: String::new(),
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
        #[cfg(feature = "proto")]
        answer_fields: Default::default(),
    };
    let inv = DeclaredInvariant {
        method: "POST".into(),
        path: path.into(),
        server: String::new(),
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
    let surface = scaled(get_surface("http://127.0.0.1:1", "/x", InvariantSource::Declared), N);
    let det = NonNegativeDetector::new();
    let t = std::time::Instant::now();
    let cands = det.candidates(&surface);
    assert_eq!(cands.len(), N);
    assert!(t.elapsed() < std::time::Duration::from_secs(15), "{N} operations took {:?}", t.elapsed());
    // The candidate belongs to the operation of its key.
    assert!(cands.iter().any(|c| c.url.ends_with("/p59999")));
}

/// openapi-v1-10: every answer is a 500, so nothing was tested; the family must not say "enforced".
#[tokio::test]
async fn a_rejected_baseline_is_not_reported_as_enforced() {
    let server = FixtureServer::new().await;
    server.register("/amounts", Arc::new(|_| (500, "application/json".into(), "{}".into())));
    let det = NonNegativeDetector::new();
    let _ = run_all(&det, &get_surface(&server.base_url(), "/amounts", InvariantSource::Declared), &harness_for(&server, false)).await;
    let c = det.family_coverage().remove(0);
    assert_eq!(c.status, CapabilityStatus::Unassessed, "{c:?}");
    assert!(c.note.contains("1 inconclusive") && !c.note.contains("enforced"), "{c:?}");
}

// ── detector-v1-4: a server error or a throttle answer is not a rejection ──

#[tokio::test]
async fn an_error_or_throttle_answer_to_the_breach_is_not_enforced() {
    for status in [500u16, 429, 408] {
        let server = FixtureServer::new().await;
        server.register_raw(
            "/amounts",
            Arc::new(move |req| {
                let raw = common::query_param(&req.query, "amount").unwrap_or_default();
                let json = vec![("Content-Type".into(), "application/json".into())];
                if raw.trim_start().starts_with('-') { (status, json, "{}".into()) } else { (200, json, format!(r#"{{"amount":{raw}}}"#)) }
            }),
        );
        let det = NonNegativeDetector::new();
        let _ = run_all(&det, &get_surface(&server.base_url(), "/amounts", InvariantSource::Declared), &harness_for(&server, false)).await;
        let c = det.family_coverage().remove(0);
        assert_eq!(c.status, CapabilityStatus::Unassessed, "{status}: {c:?}");
        assert!(c.note.contains("1 inconclusive") && !c.note.contains("enforced"), "{status}: {c:?}");
        assert!(c.note.contains("error or throttle answer, or only one value accepted"), "{status}: {c:?}");
    }
}

// ── detector-v1-8: the evidence names the method that was sent ──

/// A POST operation probed through its query is not a "read-safe GET probe".
#[tokio::test]
async fn a_post_probed_through_its_query_is_not_called_a_get_probe() {
    let server = FixtureServer::new().await;
    register_violating_get(&server, "/amounts");
    let mut s = get_surface(&server.base_url(), "/amounts", InvariantSource::Declared);
    s.rest_operations[0].method = "POST".into();
    s.rest_operations[0].mutating = true;
    s.declared_invariants[0].method = "POST".into();
    let det = NonNegativeDetector::new();
    let findings = run_all(&det, &s, &harness_for(&server, true)).await;
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0].request.method, "POST");
    assert!(!findings[0].evidence.contains("read-safe GET"), "{}", findings[0].evidence);
    assert!(findings[0].evidence.contains("state-changing"), "{}", findings[0].evidence);
    // A GET keeps its text.
    let server = FixtureServer::new().await;
    register_violating_get(&server, "/amounts");
    let findings = run_all(&NonNegativeDetector::new(), &get_surface(&server.base_url(), "/amounts", InvariantSource::Declared), &harness_for(&server, false)).await;
    assert!(findings[0].evidence.contains("read-safe GET probe"), "{}", findings[0].evidence);
}

// ── detector-v1-10: an untested candidate is named beside a violation ──

#[tokio::test]
async fn a_violation_beside_an_inconclusive_candidate_names_it() {
    let server = FixtureServer::new().await;
    register_violating_get(&server, "/p0");
    server.register("/p1", Arc::new(|_| (500, "application/json".into(), "{}".into())));
    let det = NonNegativeDetector::new();
    let s = scaled(get_surface(&server.base_url(), "/x", InvariantSource::Declared), 2);
    let _ = run_all(&det, &s, &harness_for(&server, false)).await;
    let c = det.family_coverage().remove(0);
    assert_eq!(c.status, CapabilityStatus::Supported, "{c:?}");
    assert!(c.note.contains("1 inconclusive"), "{c:?}");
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
    let surface = get_surface(&server.base_url(), "/n/{id}", InvariantSource::Declared);
    let det = NonNegativeDetector::new();
    let findings = run_all(&det, &surface, &harness_for(&server, false)).await;
    assert!(findings.is_empty(), "{findings:?}");
    assert_eq!(hits.load(Ordering::Relaxed), 0, "a request left");
    let c = det.family_coverage().remove(0);
    assert_eq!(c.status, CapabilityStatus::Unassessed, "{c:?}");
    assert!(c.note.contains("1 operation(s) not sent") && c.note.contains("/n/{id}"), "{c:?}");
    assert!(!c.note.contains("enforced"), "{c:?}");
}

/// detector-v2-5, for two rules of one kind: the same field of the same address declared twice (the
/// document and `--invariants`). Both are probed (before, the second replaced the first).
#[tokio::test]
async fn two_rules_on_one_field_are_both_probed() {
    let server = FixtureServer::new().await;
    let hits = register_violating_get(&server, "/amounts");
    let mut s = get_surface(&server.base_url(), "/amounts", InvariantSource::Declared);
    let again = s.declared_invariants[0].clone();
    s.declared_invariants.push(again);
    let det = NonNegativeDetector::new();
    let findings = run_all(&det, &s, &harness_for(&server, false)).await;
    assert_eq!(findings.len(), 2, "one finding for each rule: {findings:?}");
    assert_eq!(hits.load(Ordering::Relaxed), 8, "4 probes for each rule");
}

/// detector-v2-10 (d): a Degraded family (a negative value persisted) still names the candidates
/// that could not be tested.
#[tokio::test]
async fn a_degraded_family_names_the_inconclusive_candidate() {
    let server = FixtureServer::new().await;
    register_persist_post(&server, "/payment");
    server.register("/other", Arc::new(|_| (500, "application/json".into(), "{}".into())));
    let mut s = post_surface(&server.base_url(), "/payment", InvariantSource::Declared);
    let (mut op, mut inv) = (s.rest_operations[0].clone(), s.declared_invariants[0].clone());
    op.path = "/other".into();
    inv.path = "/other".into();
    s.rest_operations.push(op);
    s.declared_invariants.push(inv);
    let det = NonNegativeDetector::new();
    let findings = run_all(&det, &s, &harness_for(&server, true)).await;
    assert_eq!(findings.len(), 1, "{findings:?}");
    let c = det.family_coverage().remove(0);
    assert_eq!(c.status, CapabilityStatus::Degraded, "{c:?}");
    assert!(c.note.contains("1 inconclusive"), "{c:?}");
}

/// own-1: a date such as `2026-12-19` holds the text `-1`, but it is not the value of the tested field.
/// Before the write it must not count as "already held" (that hid the real persistence evidence), and
/// after the write it must not count as "persisted".
#[tokio::test]
async fn a_date_with_a_minus_one_in_it_is_not_the_value_of_the_field() {
    for (initial, after, expect_no) in [
        (r#"{"date":"2026-12-19","amount":0}"#, None, "already held"),
        ("{}", Some(r#"{"updated":"2026-12-19"}"#), "persisted"),
    ] {
        let server = FixtureServer::new().await;
        let store = Arc::new(parking_lot::Mutex::new(initial.to_string()));
        let s = store.clone();
        server.register_raw(
            "/payment",
            Arc::new(move |req| {
                let json = vec![("Content-Type".into(), "application/json".into())];
                if req.method == "GET" {
                    (200, json, s.lock().clone())
                } else {
                    if let Some(a) = after {
                        *s.lock() = a.to_string();
                    }
                    (200, json, req.body.clone())
                }
            }),
        );
        let det = NonNegativeDetector::new();
        let findings = run_all(&det, &post_surface(&server.base_url(), "/payment", InvariantSource::Declared), &harness_for(&server, true)).await;
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(!findings[0].evidence.contains(expect_no), "must not say `{expect_no}`: {}", findings[0].evidence);
        assert_ne!(det.family_coverage()[0].status, CapabilityStatus::Degraded);
    }
}

/// A readback answered with a failure status says nothing about persistence: the evidence must not
/// claim "the breach was not echoed".
#[tokio::test]
async fn a_failed_readback_is_not_reported_as_not_echoed() {
    let server = FixtureServer::new().await;
    let gets = Arc::new(AtomicUsize::new(0));
    let g = gets.clone();
    server.register_raw(
        "/payment",
        Arc::new(move |req| {
            let json = vec![("Content-Type".into(), "application/json".into())];
            // The readback after the write fails.
            if req.method == "GET" { g.fetch_add(1, Ordering::Relaxed); (500, json, "{}".into()) } else { (200, json, req.body.clone()) }
        }),
    );
    let findings = run_all(&NonNegativeDetector::new(), &post_surface(&server.base_url(), "/payment", InvariantSource::Declared), &harness_for(&server, true)).await;
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert!(!findings[0].evidence.contains("not echoed"), "{}", findings[0].evidence);
    assert!(findings[0].evidence.contains("persistence is unknown"), "{}", findings[0].evidence);
}

/// detector-truth-4: the requests of a state-changing non-negative family as counted at the server,
/// for 10 and 200 operations and the limits 500 and 0 (unlimited). The probes and the persistence
/// reads are all bounded by `--injection-budget`.
#[tokio::test]
async fn non_negative_requests_at_the_server_by_limit_and_operations() {
    for (ops, limit, expected) in [(10usize, 500usize, 30usize), (10, 0, 30), (200, 500, 500), (200, 0, 600)] {
        let server = FixtureServer::new().await;
        let hits = Arc::new(AtomicUsize::new(0));
        let h = hits.clone();
        server.register_fallback(Arc::new(move |req| {
            h.fetch_add(1, Ordering::SeqCst);
            let json = "application/json".to_string();
            if req.method == "GET" {
                (200, json, "{}".to_string())
            } else if req.body.contains("-") {
                (400, json, r#"{"error":"negative"}"#.to_string())
            } else {
                (200, json, req.body.clone())
            }
        }));
        let mut s = post_surface(&server.base_url(), "/p0", InvariantSource::Declared);
        let op = s.rest_operations[0].clone();
        let inv = s.declared_invariants[0].clone();
        s.rest_operations = (0..ops).map(|i| RestOperation { path: format!("/p{i}"), ..op.clone() }).collect();
        s.declared_invariants = (0..ops).map(|i| DeclaredInvariant { path: format!("/p{i}"), ..inv.clone() }).collect();
        let mut h = harness_for(&server, true);
        {
            let c = Arc::get_mut(&mut h.config).unwrap();
            c.budget_max = limit;
            c.budget = Arc::new(AtomicUsize::new(if limit == 0 { usize::MAX } else { limit }));
        }
        let det = NonNegativeDetector::new();
        let _ = run_all(&det, &s, &h).await;
        assert_eq!(hits.load(Ordering::SeqCst), expected, "ops {ops} limit {limit}");
    }
}

// ── unique-v1-5/-6: the reviewer's six records, and no read without a use ──────────────────────────

/// A record store: a GET returns the stored object, a write merges the written fields into it (the
/// target keeps every other field of the record).
fn register_record_store(server: &FixtureServer, path: &str, initial: &str) {
    let store: Arc<parking_lot::Mutex<serde_json::Value>> = Arc::new(parking_lot::Mutex::new(serde_json::from_str(initial).unwrap()));
    server.register_raw(
        path,
        Arc::new(move |req| {
            let json = vec![("Content-Type".into(), "application/json".into())];
            if req.method == "GET" {
                return (200, json, store.lock().to_string());
            }
            if let Ok(serde_json::Value::Object(w)) = serde_json::from_str::<serde_json::Value>(&req.body) {
                let mut s = store.lock();
                for (k, v) in w {
                    s[k] = v;
                }
            }
            (200, json, req.body.clone())
        }),
    );
}

/// The reviewer's records: whatever else the record holds, the write that persisted is called persisted
/// (Degraded effect witness), and the evidence does not say that the field held the value before.
#[tokio::test]
async fn a_persisted_write_is_called_persisted_on_any_record() {
    for initial in [
        r#"{}"#,
        r#"{"created":"2026-12-19T08:00:00Z"}"#,
        r#"{"id":"3f1a4c1e-1b2c-4d5e-8f1a-0123456789ab"}"#,
        r#"{"tz":-1}"#,
    ] {
        let server = FixtureServer::new().await;
        register_record_store(&server, "/payment", initial);
        let det = NonNegativeDetector::new();
        let findings = run_all(&det, &post_surface(&server.base_url(), "/payment", InvariantSource::Declared), &harness_for(&server, true)).await;
        assert_eq!(findings.len(), 1, "{initial}: {findings:?}");
        assert!(findings[0].evidence.contains("persisted") && !findings[0].evidence.contains("already held"), "{initial}: {}", findings[0].evidence);
        assert_eq!(det.family_coverage()[0].status, CapabilityStatus::Degraded, "{initial}");
    }
}

/// Two invariants on one address: the second field is not called "held before" for what this scan
/// wrote into the first.
#[tokio::test]
async fn two_invariants_on_one_address_are_each_called_persisted() {
    let server = FixtureServer::new().await;
    register_record_store(&server, "/payment", "{}");
    let mut s = post_surface(&server.base_url(), "/payment", InvariantSource::Declared);
    let mut second = s.declared_invariants[0].clone();
    second.field = "body.fee".into();
    s.declared_invariants.push(second);
    let det = NonNegativeDetector::new();
    let findings = run_all(&det, &s, &harness_for(&server, true)).await;
    assert_eq!(findings.len(), 2, "{findings:?}");
    for f in &findings {
        assert!(f.evidence.contains("persisted") && !f.evidence.contains("already held"), "{}", f.evidence);
    }
}

/// Child side of the two-scans test: one scan of `EVO_CHILD_BASE`, printing what it concluded.
#[tokio::test]
async fn child_scan() {
    let Ok(base) = std::env::var("EVO_CHILD_BASE") else { return };
    let seed = Url::parse(&base).unwrap();
    let config = Arc::new(ScanConfig {
        scope: Scope::new(&seed, &[], &[], &[]),
        allow_destructive: true,
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(1000)),
        budget_max: 1000,
    });
    let harness = Harness { config, identity: Arc::new(Identity::anonymous().unwrap()) };
    let det = NonNegativeDetector::new();
    let findings = run_all(&det, &post_surface(&base, "/payment", InvariantSource::Declared), &harness).await;
    println!("EVO_RESULT {} {:?}", findings.len(), det.family_coverage()[0].status);
    println!("EVO_EVIDENCE {}", findings.first().map(|f| f.evidence.replace('\n', " ")).unwrap_or_default());
}

fn scan_in_new_process(base: &str) -> String {
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["child_scan", "--exact", "--test-threads=1", "--nocapture"])
        .env("EVO_CHILD_BASE", base)
        .output()
        .unwrap();
    assert!(out.status.success(), "child scan failed: {}", String::from_utf8_lossy(&out.stdout));
    String::from_utf8_lossy(&out.stdout).to_string()
}

/// The same scan twice against a faulty target that stores every write: the second scan finds the
/// first scan's value on the target, and still tells that its own write persisted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_scan_of_a_target_that_stores_writes_is_called_persisted() {
    let server = FixtureServer::new().await;
    register_record_store(&server, "/payment", "{}");
    for scan in 0..2 {
        let out = scan_in_new_process(&server.base_url());
        assert!(out.contains("EVO_RESULT 1 Degraded"), "scan {scan}: {out}");
        assert!(out.contains("persisted") && !out.contains("already held"), "scan {scan}: {out}");
    }
}

/// Reads exist only to witness a write: without `--allow-destructive` no write can follow, so no read
/// leaves; and a field that enforces the limit gets no read either.
#[tokio::test]
async fn no_read_leaves_when_no_write_can_follow_or_the_field_enforces() {
    for allow in [false, true] {
        let server = FixtureServer::new().await;
        let gets = Arc::new(AtomicUsize::new(0));
        let g = gets.clone();
        server.register_fallback(Arc::new(move |req| {
            let json = "application/json".to_string();
            if req.method == "GET" {
                g.fetch_add(1, Ordering::SeqCst);
                (200, json, "{}".to_string())
            } else if req.body.contains('-') {
                (400, json, "{}".to_string())
            } else {
                (200, json, req.body.clone())
            }
        }));
        let mut s = post_surface(&server.base_url(), "/p0", InvariantSource::Declared);
        let op = s.rest_operations[0].clone();
        let inv = s.declared_invariants[0].clone();
        s.rest_operations = (0..100).map(|i| RestOperation { path: format!("/p{i}"), ..op.clone() }).collect();
        s.declared_invariants = (0..100).map(|i| DeclaredInvariant { path: format!("/p{i}"), ..inv.clone() }).collect();
        let det = NonNegativeDetector::new();
        let _ = run_all(&det, &s, &harness_for(&server, allow)).await;
        assert_eq!(gets.load(Ordering::SeqCst), 0, "allow_destructive {allow}");
    }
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

/// The write is accepted and answered whole, the readback is cut off: the finding stays acceptance-only
/// and says that persistence is unknown (before: "the breach was not echoed").
#[tokio::test]
async fn a_cut_readback_leaves_persistence_unknown() {
    use cut_server::{spawn, whole, Resp};
    let base = spawn(|r| if r.method == "GET" { Resp::Cut(200) } else { whole(&r.body) }).await;
    let det = NonNegativeDetector::new();
    let findings = run_all(&det, &post_surface(&base, "/payment", InvariantSource::Declared), &harness_at(&base)).await;
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert!(findings[0].evidence.contains("cut off") && findings[0].evidence.contains("persistence is unknown"), "{}", findings[0].evidence);
    assert!(!findings[0].evidence.contains("not echoed"), "{}", findings[0].evidence);
    assert_ne!(det.family_coverage()[0].status, CapabilityStatus::Degraded);
}

/// Both breach answers are cut off: not "equal", not "different": no finding, and the note says why.
#[tokio::test]
async fn two_cut_breach_answers_are_not_judged() {
    use cut_server::{spawn, whole, Resp};
    let base = spawn(|r| if r.body.contains('-') { Resp::Cut(200) } else { whole(&r.body) }).await;
    let det = NonNegativeDetector::new();
    let findings = run_all(&det, &post_surface(&base, "/payment", InvariantSource::Declared), &harness_at(&base)).await;
    assert!(findings.is_empty(), "{findings:?}");
    let c = det.family_coverage().remove(0);
    assert_eq!(c.status, CapabilityStatus::Unassessed, "{c:?}");
    assert!(c.note.contains("answer cut off"), "{c:?}");
}

#[tokio::test]
async fn two_cut_baseline_answers_are_not_judged_stable() {
    use cut_server::{spawn, whole, Resp};
    let base = spawn(|r| if r.body.contains('-') { whole(&r.body) } else { Resp::Cut(200) }).await;
    let det = NonNegativeDetector::new();
    let findings = run_all(&det, &post_surface(&base, "/payment", InvariantSource::Declared), &harness_at(&base)).await;
    assert!(findings.is_empty(), "{findings:?}");
    let c = det.family_coverage().remove(0);
    assert_eq!(c.status, CapabilityStatus::Unassessed, "{c:?}");
    assert!(c.note.contains("answer cut off"), "{c:?}");
}

// ── detector-truth-4, round 5: the test values are `-1` and one `-NN.NN` that proves the write ─────

fn amount_of(body: &str) -> Option<f64> {
    let v = serde_json::from_str::<serde_json::Value>(body).ok()?;
    let a = v.get("amount")?; // the harness sends the value as text: `{"amount":"-1"}`
    a.as_f64().or_else(|| a.as_str()?.parse().ok())
}

/// A field with a small range accepts `-1` and the value with two decimals, and rejects a large
/// negative number: the violation must still be found (a value of eight digits missed it).
#[tokio::test]
async fn a_field_with_a_small_range_is_still_found() {
    use cut_server::{spawn, whole, Resp};
    for floor in [-10_000.0_f64, -32_768.0] {
        let base = spawn(move |r| match (r.method.as_str(), amount_of(&r.body)) {
            ("GET", _) => whole("{}"),
            (_, Some(a)) if a < floor => Resp::Whole(400, r#"{"error":"range"}"#.to_string()),
            _ => whole(&r.body),
        })
        .await;
        let det = NonNegativeDetector::new();
        let findings = run_all(&det, &post_surface(&base, "/payment", InvariantSource::Declared), &harness_at(&base)).await;
        assert_eq!(findings.len(), 1, "floor {floor}: {findings:?}");
    }
}

/// The values are `-1` first and last a negative number with two decimals between 10.01 and 99.99
/// that is not a whole number and has no trailing zero (so a money field stores it unchanged).
#[tokio::test]
async fn the_test_values_are_minus_one_and_a_two_decimal_proof() {
    use cut_server::{spawn, whole};
    let seen: Arc<parking_lot::Mutex<Vec<String>>> = Arc::default();
    let s = seen.clone();
    let base = spawn(move |r| {
        if r.method != "GET" {
            s.lock().push(r.body.clone());
        }
        whole(&r.body)
    })
    .await;
    let det = NonNegativeDetector::new();
    let _ = run_all(&det, &post_surface(&base, "/payment", InvariantSource::Declared), &harness_at(&base)).await;
    let sent = seen.lock().clone();
    assert_eq!(sent.len(), 4, "{sent:?}");
    // write-v1-5 part 2: the values go out as JSON numbers, the way the base body holds `amount`.
    assert_eq!(sent[2], r#"{"amount":-1}"#, "{sent:?}");
    let last = amount_of(&sent[3]).unwrap();
    let text = sent[3].trim_start_matches(r#"{"amount":"#).trim_end_matches('}').to_string();
    let (int, frac) = text.trim_start_matches('-').split_once('.').unwrap_or_else(|| panic!("{text}"));
    assert!((-99.99..=-10.01).contains(&last), "{text}");
    assert!(frac.len() == 2 && !frac.ends_with('0') && int.len() == 2, "{text}");
}

/// A money field that keeps two decimals stores the value of the proof unchanged: persisted.
#[tokio::test]
async fn a_field_that_stores_two_decimals_is_called_persisted() {
    use cut_server::{spawn, whole};
    let store = Arc::new(parking_lot::Mutex::new("{}".to_string()));
    let st = store.clone();
    let base = spawn(move |r| {
        if r.method == "GET" {
            return whole(&st.lock().clone());
        }
        if let Some(a) = amount_of(&r.body) {
            *st.lock() = format!(r#"{{"amount":{:.2}}}"#, a);
        }
        whole(&r.body)
    })
    .await;
    let det = NonNegativeDetector::new();
    let findings = run_all(&det, &post_surface(&base, "/payment", InvariantSource::Declared), &harness_at(&base)).await;
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert!(findings[0].evidence.contains("persisted"), "{}", findings[0].evidence);
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::Degraded);
}

/// An old `-1` of an earlier scan is on the target and the write is ignored: the readback shows `-1`,
/// which is not the value of this scan's proof, so nothing persisted.
#[tokio::test]
async fn an_old_minus_one_on_the_target_is_not_called_persisted() {
    use cut_server::{spawn, whole};
    let base = spawn(|r| if r.method == "GET" { whole(r#"{"amount":-1}"#) } else { whole(&r.body) }).await;
    let det = NonNegativeDetector::new();
    let findings = run_all(&det, &post_surface(&base, "/payment", InvariantSource::Declared), &harness_at(&base)).await;
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert!(!findings[0].evidence.contains("persisted"), "{}", findings[0].evidence);
    assert_ne!(det.family_coverage()[0].status, CapabilityStatus::Degraded);
}

/// A declared rule whose operation is not in the surface gives no probe: the row says that a rule
/// was declared and names it, not that none was.
#[test]
fn a_rule_that_gives_no_probe_is_named_not_reported_as_undeclared() {
    let mut surface = get_surface("http://fixture.invalid", "/pay", InvariantSource::Declared);
    surface.declared_invariants[0].path = "/absent".into();
    let detector = NonNegativeDetector::new();
    assert!(detector.candidates(&surface).is_empty());
    let row = &detector.family_coverage()[0];
    assert_eq!(row.status, CapabilityStatus::Unassessed, "{}", row.note);
    assert!(row.note.contains("1 rule(s) gave no probe") && row.note.contains("GET /absent: amount"), "{}", row.note);
}
