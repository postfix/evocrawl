//! v11.0 P68 BIZLOGIC-07 — cross-field consistency differential oracle integration tests (net-free).
//!
//! Drives the solver-free declaration-driven typed-AST eval through the EXISTING
//! `Harness::inject` door (JSON-body locus) against STATEFUL in-process POST fixtures. Covers:
//! - the VIOLATION case (a body violating `quantity * unitPrice == totalPrice` accepted ⇒ Tentative);
//! - the enforcing negative control (violating body rejected ⇒ silence, NotObserved);
//! - the coerced FP guard (both violations accepted but identical ⇒ silence);
//! - the unparseable-relation ⇒ Unavailable (never a guess);
//! - the body-absent ⇒ Unavailable;
//! - probe-count assertions (the firing negative control asserts probes were sent + matrix).
//!
//!   cargo test --features bizlogic --test bizlogic_cross_field

#![cfg(feature = "bizlogic")]

mod common;
#[path = "cut_server/mod.rs"]
mod cut_server;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use url::Url;

use evocrawl::capability::CapabilityStatus;
use evocrawl::crawl::StopReason;
use evocrawl::detect::Detector;
use evocrawl::detect::bizlogic::CrossFieldDetector;
use evocrawl::detect::findings::{Confidence, Severity};
use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::report::AttackSurface;
use evocrawl::scope::Scope;
use evocrawl::surface::{BodyFieldSchema, DeclaredInvariant, InvariantKind, InvariantSource, RestOperation};

use common::FixtureServer;

fn harness_for(server: &FixtureServer) -> Harness {
    let seed = Url::parse(&server.base_url()).unwrap();
    let scope = Scope::new(&seed, &[], &[], &[]);
    let budget = 1000usize;
    let config = Arc::new(ScanConfig {
        scope,
        allow_destructive: true, // cross-field is a POST body oracle — needs the method gate open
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

/// A POST endpoint `/orders` with a body schema `{quantity, unitPrice, totalPrice}` and a
/// declared `quantity * unitPrice == totalPrice` cross-field invariant.
fn surface_crossfield(base: &str, relation: &str, has_body: bool) -> AttackSurface {
    let mut props = BTreeMap::new();
    props.insert("quantity".to_string(), mk_field("integer"));
    props.insert("unitPrice".to_string(), mk_field("integer"));
    props.insert("totalPrice".to_string(), mk_field("integer"));
    let schema = if has_body {
        Some(BodyFieldSchema {
            field_type: "object".into(),
            required: false,
            min: None,
            max: None,
            exclusive_min: None,
            exclusive_max: None,
            multiple_of: None,
            pattern: None,
            enum_values: vec![],
            items: None,
            properties: props,
            read_only: false,
            example: None,
            format: None,
            min_length: None,
            max_length: None,
        })
    } else {
        None
    };
    let op = RestOperation {
        method: "POST".into(),
        path: "/orders".into(),
        server: base.to_string(),
        params: vec![],
        has_request_body: has_body,
        request_body_media_types: vec!["application/json".into()],
        security: vec![],
        provenance: vec!["observed".into()],
        reachable: true,
        mutating: true,
        request_body_schema: schema,
        answer_fields: Default::default(),
    };
    let inv = DeclaredInvariant {
        method: "POST".into(),
        path: "/orders".into(),
        server: String::new(),
        field: "totalPrice".into(),
        kind: InvariantKind::CrossField,
        source: InvariantSource::Declared,
        constraint: serde_json::json!({"relation": relation}),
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

fn mk_field(t: &str) -> BodyFieldSchema {
    BodyFieldSchema {
        field_type: t.into(),
        required: false,
        min: None,
        max: None,
        exclusive_min: None,
        exclusive_max: None,
        multiple_of: None,
        pattern: None,
        enum_values: vec![],
        items: None,
        properties: BTreeMap::new(),
        read_only: false,
        example: None,
        format: None,
        min_length: None,
        max_length: None,
    }
}

/// Extract an integer field from the POST body JSON (tolerant of string-encoded numbers).
fn body_int(body: &str, field: &str) -> Option<i128> {
    let v: serde_json::Value = serde_json::from_str(body).ok()?;
    match v.get(field)? {
        serde_json::Value::Number(n) => n.as_i64().map(|i| i as i128),
        serde_json::Value::String(s) => s.trim().parse::<i128>().ok(),
        _ => None,
    }
}

/// A VIOLATING endpoint: accepts ANY totalPrice (2xx) and echoes it distinctly ⇒ the
/// violating body is accepted + two distinct breaches respond distinctly.
fn register_cf_violating(server: &FixtureServer, path: &str) -> Arc<AtomicUsize> {
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    server.register_raw(
        path,
        Arc::new(move |req| {
            h.fetch_add(1, Ordering::Relaxed);
            let tp = body_int(&req.body, "totalPrice").unwrap_or(-1);
            let body = format!(r#"{{"totalPrice":{tp}}}"#);
            (200, vec![("Content-Type".into(), "application/json".into())], body)
        }),
    );
    hits
}

/// An ENFORCING endpoint: rejects totalPrice != quantity * unitPrice (400) ⇒ silence.
fn register_cf_enforcing(server: &FixtureServer, path: &str) -> Arc<AtomicUsize> {
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    server.register_raw(
        path,
        Arc::new(move |req| {
            h.fetch_add(1, Ordering::Relaxed);
            let q = body_int(&req.body, "quantity").unwrap_or(0);
            let up = body_int(&req.body, "unitPrice").unwrap_or(0);
            let tp = body_int(&req.body, "totalPrice").unwrap_or(0);
            if tp == q * up {
                (200, vec![("Content-Type".into(), "application/json".into())], format!(r#"{{"totalPrice":{tp}}}"#))
            } else {
                (400, vec![("Content-Type".into(), "application/json".into())], r#"{"error":"totalPrice mismatch"}"#.into())
            }
        }),
    );
    hits
}

/// A COERCING endpoint: accepts everything but always echoes totalPrice=0 ⇒ both distinct
/// breaches echo IDENTICALLY ⇒ sentinel-asymmetry fails ⇒ silence.
fn register_cf_coercing(server: &FixtureServer, path: &str) {
    server.register_raw(
        path,
        Arc::new(move |_| {
            (200, vec![("Content-Type".into(), "application/json".into())], r#"{"totalPrice":0}"#.into())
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
async fn crossfield_violating_endpoint_fires_tentative() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    let hits = register_cf_violating(&server, "/orders");
    let det = CrossFieldDetector::new();
    let findings = run_all(
        &det,
        &surface_crossfield(&base, "quantity * unitPrice == totalPrice", true),
        &harness_for(&server),
    )
    .await;

    assert_eq!(findings.len(), 1, "one cross-field violation finding: {findings:?}");
    let f = &findings[0];
    assert_eq!(f.kind, "cross-field-violation");
    assert_eq!(f.cwe, Some(20));
    assert_eq!(f.confidence, Confidence::Tentative);
    assert_eq!(f.severity, Severity::Medium);
    // Firing negative control: 4-way matrix = 2 baselines + 2 distinct breaches.
    assert_eq!(hits.load(Ordering::Relaxed), 4, "4-way matrix exercised");
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::Supported);
}

#[tokio::test]
async fn crossfield_enforcing_endpoint_is_silence_notobserved() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    let hits = register_cf_enforcing(&server, "/orders");
    let det = CrossFieldDetector::new();
    let findings = run_all(
        &det,
        &surface_crossfield(&base, "quantity * unitPrice == totalPrice", true),
        &harness_for(&server),
    )
    .await;

    assert!(findings.is_empty(), "enforcing endpoint must not fire: {findings:?}");
    assert!(hits.load(Ordering::Relaxed) >= 3, "probes sent (detector live): {}", hits.load(Ordering::Relaxed));
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::NotObserved);
}

#[tokio::test]
async fn crossfield_coercing_endpoint_is_silence_fp_guard() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    register_cf_coercing(&server, "/orders");
    let det = CrossFieldDetector::new();
    let findings = run_all(
        &det,
        &surface_crossfield(&base, "quantity * unitPrice == totalPrice", true),
        &harness_for(&server),
    )
    .await;

    assert!(findings.is_empty(), "coerced endpoint must not fire (FP guard): {findings:?}");
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::NotObserved);
}

#[tokio::test]
async fn crossfield_unparseable_relation_is_named_and_unassessed() {
    let server = FixtureServer::new().await;
    let det = CrossFieldDetector::new();
    // Division is unparseable ⇒ family Unavailable (never a guess).
    let findings = run_all(
        &det,
        &surface_crossfield(&server.base_url(), "a / b == c", true),
        &harness_for(&server),
    )
    .await;
    assert!(findings.is_empty());
    // write-v1-7: a sourced rule that gives no probe is named, like the other three detectors do
    let row = &det.family_coverage()[0];
    assert_eq!(row.status, CapabilityStatus::Unassessed, "{row:?}");
    assert!(row.note.contains("1 rule(s) gave no probe") && row.note.contains("POST /orders: totalPrice"), "{}", row.note);
}

/// security-2-5 (amendment-2a-2.md): EvoCrawl sends no DELETE from any bizlogic detector. A rule
/// declared for a DELETE operation is skipped and counted as "EvoCrawl sends no DELETE", not probed.
#[tokio::test]
async fn a_delete_rule_is_skipped_and_named() {
    let server = FixtureServer::new().await;
    let det = CrossFieldDetector::new();
    let mut surface = surface_crossfield(&server.base_url(), "quantity * unitPrice == totalPrice", true);
    surface.rest_operations[0].method = "DELETE".into();
    surface.declared_invariants[0].method = "DELETE".into();
    let findings = run_all(&det, &surface, &harness_for(&server)).await;
    assert!(findings.is_empty(), "{findings:?}");
    let row = &det.family_coverage()[0];
    assert_eq!(row.status, CapabilityStatus::PolicyBlocked, "{row:?}");
    assert!(row.note.contains("EvoCrawl sends no DELETE"), "{}", row.note);
}

#[tokio::test]
async fn crossfield_no_invariant_is_unavailable() {
    let server = FixtureServer::new().await;
    let det = CrossFieldDetector::new();
    let mut surface = surface_crossfield(&server.base_url(), "quantity * unitPrice == totalPrice", true);
    surface.declared_invariants.clear();
    let findings = run_all(&det, &surface, &harness_for(&server)).await;
    assert!(findings.is_empty());
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::Unavailable);
}

#[tokio::test]
async fn crossfield_body_absent_is_named_and_unassessed() {
    let server = FixtureServer::new().await;
    let det = CrossFieldDetector::new();
    // No request body ⇒ no cross-field skeleton ⇒ Unavailable (BIZLOGIC-07 SC3).
    let findings = run_all(
        &det,
        &surface_crossfield(&server.base_url(), "quantity * unitPrice == totalPrice", false),
        &harness_for(&server),
    )
    .await;
    assert!(findings.is_empty());
    let row = &det.family_coverage()[0];
    assert_eq!(row.status, CapabilityStatus::Unassessed, "{row:?}");
    assert!(row.note.contains("gave no probe") && row.note.contains("POST /orders: totalPrice"), "{}", row.note);
}

/// write-v1-8: a `!=` rule is probed. Its only violation is equality, so the two breach values are the
/// same number written two ways; a server that accepts them answers each with its own text.
#[tokio::test]
async fn crossfield_not_equal_rule_is_probed_and_fires_on_a_permissive_endpoint() {
    let server = FixtureServer::new().await;
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    server.register_raw(
        "/orders",
        Arc::new(move |req| {
            h.fetch_add(1, Ordering::Relaxed);
            (200, vec![("Content-Type".into(), "application/json".into())], format!(r#"{{"saw":{:?}}}"#, req.body))
        }),
    );
    let det = CrossFieldDetector::new();
    let findings = run_all(&det, &surface_crossfield(&server.base_url(), "quantity != totalPrice", true), &harness_for(&server)).await;
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(hits.load(Ordering::Relaxed), 4);
}

/// ... and an endpoint that enforces it is silence, not a finding.
#[tokio::test]
async fn crossfield_not_equal_rule_on_an_enforcing_endpoint_is_silence() {
    let server = FixtureServer::new().await;
    server.register_raw(
        "/orders",
        Arc::new(move |req| {
            let (q, t) = (body_int(&req.body, "quantity"), body_int(&req.body, "totalPrice"));
            let status = if q == t { 400 } else { 200 };
            (status, vec![("Content-Type".into(), "application/json".into())], format!(r#"{{"saw":{:?}}}"#, req.body))
        }),
    );
    let det = CrossFieldDetector::new();
    let findings = run_all(&det, &surface_crossfield(&server.base_url(), "quantity != totalPrice", true), &harness_for(&server)).await;
    assert!(findings.is_empty(), "{findings:?}");
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::NotObserved);
}

/// A rule for an operation that is not in the surface is named too.
#[tokio::test]
async fn crossfield_rule_for_an_operation_not_in_the_surface_is_named() {
    let server = FixtureServer::new().await;
    let det = CrossFieldDetector::new();
    let mut surface = surface_crossfield(&server.base_url(), "quantity * unitPrice == totalPrice", true);
    surface.declared_invariants[0].path = "/elsewhere".into();
    let findings = run_all(&det, &surface, &harness_for(&server)).await;
    assert!(findings.is_empty());
    let row = &det.family_coverage()[0];
    assert!(row.note.contains("POST /elsewhere: totalPrice"), "{}", row.note);
}

/// A sum-equality relation `a + b == c` also resolves + probes.
#[tokio::test]
async fn crossfield_sum_equality_fires() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    let hits = register_cf_violating(&server, "/orders");
    let det = CrossFieldDetector::new();
    // Reuse the same surface shape but with a sum relation. The fixture accepts any totalPrice.
    let surface = surface_crossfield(&base, "quantity + unitPrice == totalPrice", true);
    // The fixture handler reads totalPrice; the relation names quantity+unitPrice as inputs.
    // Both are in the body schema (quantity, unitPrice exist), so this resolves.
    let findings = run_all(&det, &surface, &harness_for(&server)).await;
    assert_eq!(findings.len(), 1, "sum-equality should fire: {findings:?}");
    assert_eq!(findings[0].kind, "cross-field-violation");
    assert_eq!(hits.load(Ordering::Relaxed), 4);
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
    let surface = scaled(surface_crossfield("http://127.0.0.1:1", "quantity * unitPrice == totalPrice", true), N);
    let det = CrossFieldDetector::new();
    let t = std::time::Instant::now();
    let cands = det.candidates(&surface);
    assert_eq!(cands.len(), N);
    assert!(t.elapsed() < std::time::Duration::from_secs(15), "{N} operations took {:?}", t.elapsed());
    // The candidate belongs to the operation of its key.
    assert!(cands.iter().any(|c| c.url.ends_with("/p59999")));
}

// ── openapi-v1-9 / -10 ──

/// A PUT-only endpoint: the probes must go out as PUT, or the endpoint answers 405 and nothing is found.
#[tokio::test]
async fn a_put_only_endpoint_is_probed_with_put() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    let methods: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
    let m = methods.clone();
    server.register_raw(
        "/orders",
        Arc::new(move |req| {
            m.lock().unwrap().push(req.method.clone());
            if req.method != "PUT" {
                return (405, vec![], "{}".into());
            }
            let tp = body_int(&req.body, "totalPrice").unwrap_or(-1);
            (200, vec![("Content-Type".into(), "application/json".into())], format!(r#"{{"totalPrice":{tp}}}"#))
        }),
    );
    let mut surface = surface_crossfield(&base, "quantity * unitPrice == totalPrice", true);
    surface.rest_operations[0].method = "PUT".into();
    surface.declared_invariants[0].method = "PUT".into();
    let det = CrossFieldDetector::new();
    let findings = run_all(&det, &surface, &harness_for(&server)).await;
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0].request.method, "PUT");
    assert!(methods.lock().unwrap().iter().all(|m| m == "PUT"), "{:?}", methods.lock().unwrap());
}

#[tokio::test]
async fn a_rejected_baseline_is_not_reported_as_enforced() {
    let server = FixtureServer::new().await;
    server.register("/orders", Arc::new(|_| (500, "application/json".into(), "{}".into())));
    let surface = surface_crossfield(&server.base_url(), "quantity * unitPrice == totalPrice", true);
    let det = CrossFieldDetector::new();
    let _ = run_all(&det, &surface, &harness_for(&server)).await;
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
            "/orders",
            Arc::new(move |req| {
                let q = body_int(&req.body, "quantity").unwrap_or(0);
                let up = body_int(&req.body, "unitPrice").unwrap_or(0);
                let tp = body_int(&req.body, "totalPrice").unwrap_or(0);
                let json = vec![("Content-Type".into(), "application/json".into())];
                if tp == q * up { (200, json, format!(r#"{{"totalPrice":{tp}}}"#)) } else { (status, json, "{}".into()) }
            }),
        );
        let surface = surface_crossfield(&server.base_url(), "quantity * unitPrice == totalPrice", true);
        let det = CrossFieldDetector::new();
        let _ = run_all(&det, &surface, &harness_for(&server)).await;
        let c = det.family_coverage().remove(0);
        assert_eq!(c.status, CapabilityStatus::Unassessed, "{status}: {c:?}");
        assert!(c.note.contains("1 inconclusive") && !c.note.contains("enforced"), "{status}: {c:?}");
    }
}

// ── detector-v1-10: an untested candidate is named beside a violation ──

#[tokio::test]
async fn a_violation_beside_an_inconclusive_candidate_names_it() {
    let server = FixtureServer::new().await;
    register_cf_violating(&server, "/p0");
    server.register("/p1", Arc::new(|_| (500, "application/json".into(), "{}".into())));
    let det = CrossFieldDetector::new();
    let s = scaled(surface_crossfield(&server.base_url(), "quantity * unitPrice == totalPrice", true), 2);
    let _ = run_all(&det, &s, &harness_for(&server)).await;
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
    let surface = { let mut s = surface_crossfield(&server.base_url(), "quantity * unitPrice == totalPrice", true); s.rest_operations[0].path = "/n/{id}".into(); s.declared_invariants[0].path = "/n/{id}".into(); s };
    let det = CrossFieldDetector::new();
    let findings = run_all(&det, &surface, &harness_for(&server)).await;
    assert!(findings.is_empty(), "{findings:?}");
    assert_eq!(hits.load(Ordering::Relaxed), 0, "a request left");
    let c = det.family_coverage().remove(0);
    assert_eq!(c.status, CapabilityStatus::Unassessed, "{c:?}");
    assert!(c.note.contains("1 operation(s) not sent") && c.note.contains("/n/{id}"), "{c:?}");
    assert!(!c.note.contains("enforced"), "{c:?}");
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

fn holds(req: &cut_server::Req) -> bool {
    let q = body_int(&req.body, "quantity").unwrap_or(0);
    let up = body_int(&req.body, "unitPrice").unwrap_or(0);
    body_int(&req.body, "totalPrice").unwrap_or(0) == q * up
}

#[tokio::test]
async fn two_cut_breach_answers_are_not_judged_equal() {
    use cut_server::{spawn, whole, Resp};
    let base = spawn(|r| if holds(r) { whole(r#"{"ok":true}"#) } else { Resp::Cut(200) }).await;
    let det = CrossFieldDetector::new();
    let _ = run_all(&det, &surface_crossfield(&base, "quantity * unitPrice == totalPrice", true), &harness_at(&base)).await;
    let c = det.family_coverage().remove(0);
    assert_eq!(c.status, CapabilityStatus::Unassessed, "{c:?}");
    assert!(c.note.contains("answer cut off"), "{c:?}");
}

#[tokio::test]
async fn two_cut_baseline_answers_are_not_judged_stable() {
    use cut_server::{spawn, whole, Resp};
    let base = spawn(|r| if holds(r) { Resp::Cut(200) } else { whole(&format!(r#"{{"totalPrice":{}}}"#, body_int(&r.body, "totalPrice").unwrap_or(0))) }).await;
    let det = CrossFieldDetector::new();
    let found = run_all(&det, &surface_crossfield(&base, "quantity * unitPrice == totalPrice", true), &harness_at(&base)).await;
    assert!(found.is_empty(), "{found:?}");
    let c = det.family_coverage().remove(0);
    assert_eq!(c.status, CapabilityStatus::Unassessed, "{c:?}");
    assert!(c.note.contains("answer cut off"), "{c:?}");
}

// ── write-values-3b ──────────────────────────────────────────────────────────────

fn surface_dates(base: &str) -> AttackSurface {
    surface_crossfield(base, "startDate != endDate", true)
}

/// A date `!=` rule is probed: the violation is the same date, written two ways (`2024-06-15` and
/// `2024-06-15T00:00:00Z`), which a server comparing dates sees as equal and a text echo shows as two.
#[tokio::test]
async fn a_date_not_equal_rule_is_probed_and_fires_on_a_permissive_endpoint() {
    let server = FixtureServer::new().await;
    let seen = Arc::new(parking_lot::Mutex::new(Vec::<String>::new()));
    let log = seen.clone();
    server.register_raw(
        "/orders",
        Arc::new(move |req| {
            log.lock().push(req.body.clone());
            (200, vec![("Content-Type".into(), "application/json".into())], format!(r#"{{"saw":{:?}}}"#, req.body))
        }),
    );
    let det = CrossFieldDetector::new();
    let f = run_all(&det, &surface_dates(&server.base_url()), &harness_for(&server)).await;
    assert_eq!(f.len(), 1, "{f:?}");
    let bodies = seen.lock().clone();
    assert_eq!(bodies.len(), 4, "{bodies:?}");
    assert!(bodies[2].contains("2024-06-15\"") && bodies[3].contains("2024-06-15T00:00:00Z"), "{bodies:?}");
}

#[tokio::test]
async fn a_date_not_equal_rule_on_an_enforcing_endpoint_is_silence() {
    let server = FixtureServer::new().await;
    server.register_raw(
        "/orders",
        Arc::new(move |req| {
            let v: serde_json::Value = serde_json::from_str(&req.body).unwrap_or_default();
            let day = |k: &str| v.get(k).and_then(|x| x.as_str()).map(|t| t[..10.min(t.len())].to_string());
            let status = if day("startDate") == day("endDate") { 400 } else { 200 };
            (status, vec![("Content-Type".into(), "application/json".into())], format!(r#"{{"saw":{:?}}}"#, req.body))
        }),
    );
    let det = CrossFieldDetector::new();
    let f = run_all(&det, &surface_dates(&server.base_url()), &harness_for(&server)).await;
    assert!(f.is_empty(), "{f:?}");
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::NotObserved);
}

/// Answers 200 only when every field is a JSON number (`numbers`) or every field is text; else 422.
fn register_cf_typed(server: &FixtureServer, numbers: bool) -> Arc<parking_lot::Mutex<Vec<String>>> {
    let seen = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let log = seen.clone();
    server.register_raw(
        "/orders",
        Arc::new(move |req| {
            log.lock().push(req.body.clone());
            let v: serde_json::Value = serde_json::from_str(&req.body).unwrap_or_default();
            let right = ["quantity", "unitPrice", "totalPrice"]
                .iter()
                .all(|f| v.get(f).is_some_and(|x| if numbers { x.is_number() } else { x.is_string() }));
            let tp = body_int(&req.body, "totalPrice").unwrap_or(-1);
            let (status, body) = if right { (200, format!(r#"{{"totalPrice":{tp}}}"#)) } else { (422, r#"{"error":"type"}"#.to_string()) };
            (status, vec![("Content-Type".into(), "application/json".into())], body)
        }),
    );
    seen
}

#[tokio::test]
async fn a_cross_field_rule_on_a_server_that_takes_only_json_numbers_is_tested_with_numbers() {
    let server = FixtureServer::new().await;
    let seen = register_cf_typed(&server, true);
    let det = CrossFieldDetector::new();
    let f = run_all(&det, &surface_crossfield(&server.base_url(), "quantity * unitPrice == totalPrice", true), &harness_for(&server)).await;
    assert_eq!(f.len(), 1, "{f:?}");
    let bodies = seen.lock().clone();
    assert!(bodies.iter().all(|b| !b.contains(":\"")), "no field is sent as text: {bodies:?}");
    assert_eq!(bodies.len(), 4, "number first: no extra request {bodies:?}");
}

#[tokio::test]
async fn a_cross_field_rule_on_a_server_that_takes_only_text_is_tested_after_one_refused_number() {
    let server = FixtureServer::new().await;
    let seen = register_cf_typed(&server, false);
    let det = CrossFieldDetector::new();
    let f = run_all(&det, &surface_crossfield(&server.base_url(), "quantity * unitPrice == totalPrice", true), &harness_for(&server)).await;
    assert_eq!(f.len(), 1, "{f:?}");
    let bodies = seen.lock().clone();
    assert_eq!(bodies.len(), 5, "one refused number, then the 4-probe matrix as text: {bodies:?}");
    assert!(!bodies[0].contains(":\""), "{bodies:?}");
    assert!(bodies[1..].iter().all(|b| b.contains(":\"")), "{bodies:?}");
}
