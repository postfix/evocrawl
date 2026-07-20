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
    };
    let inv = DeclaredInvariant {
        method: "POST".into(),
        path: "/orders".into(),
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
async fn crossfield_unparseable_relation_is_unavailable() {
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
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::Unavailable);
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
async fn crossfield_body_absent_is_unavailable() {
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
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::Unavailable);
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
