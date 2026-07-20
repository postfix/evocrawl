//! v11.0 P68 BIZLOGIC-06 — enum/role-gated differential oracle integration tests (net-free).
//!
//! Drives the 4-way acceptance matrix + sentinel-asymmetry guard through the EXISTING
//! `Harness::inject` / `inject_as` doors against STATEFUL in-process fixtures. Covers:
//! - the enum VIOLATION case (out-of-enum accepted + sentinel-asymmetry ⇒ Tentative);
//! - the enum enforcing negative control (breach rejected ⇒ silence, NotObserved);
//! - the enum coerced FP guard (both breaches accepted but identical ⇒ silence);
//! - the role-gated single-identity Degraded ([FLAG:role-degraded] — no probes, Degraded);
//! - the role-gated multi-identity differential (inject_as under a lower-priv identity);
//! - probe-count assertions (the firing negative control asserts probes were sent + matrix).
//!
//!   cargo test --features bizlogic --test bizlogic_enum_role

#![cfg(feature = "bizlogic")]

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use url::Url;

use evocrawl::capability::CapabilityStatus;
use evocrawl::crawl::StopReason;
use evocrawl::detect::Detector;
use evocrawl::detect::bizlogic::EnumRoleDetector;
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

/// A GET endpoint with a query param `status` and a declared `allowed:["active","inactive"]`
/// enum-allowlist invariant.
fn surface_enum(base: &str, path: &str) -> AttackSurface {
    let op = RestOperation {
        method: "GET".into(),
        path: path.into(),
        server: base.to_string(),
        params: vec![RestParam {
            name: "status".into(),
            location: "query".into(),
            required: false,
        }],
        has_request_body: false,
        request_body_media_types: vec![],
        security: vec![],
        provenance: vec!["observed".into()],
        reachable: true,
        mutating: false,
        request_body_schema: None,
    };
    let inv = DeclaredInvariant {
        method: "GET".into(),
        path: path.into(),
        field: "status".into(),
        kind: InvariantKind::EnumOrRole,
        source: InvariantSource::Declared,
        constraint: serde_json::json!({"allowed": ["active", "inactive"]}),
    };
    mk_surface(base, vec![op], vec![inv])
}

/// A GET endpoint with a role-gated invariant (`roles:["admin"]`) on query param `actor`.
fn surface_role(base: &str, path: &str) -> AttackSurface {
    let op = RestOperation {
        method: "GET".into(),
        path: path.into(),
        server: base.to_string(),
        params: vec![RestParam {
            name: "actor".into(),
            location: "query".into(),
            required: false,
        }],
        has_request_body: false,
        request_body_media_types: vec![],
        security: vec![],
        provenance: vec!["observed".into()],
        reachable: true,
        mutating: false,
        request_body_schema: None,
    };
    let inv = DeclaredInvariant {
        method: "GET".into(),
        path: path.into(),
        field: "actor".into(),
        kind: InvariantKind::EnumOrRole,
        source: InvariantSource::Declared,
        constraint: serde_json::json!({"roles": ["admin"]}),
    };
    mk_surface(base, vec![op], vec![inv])
}

fn mk_surface(base: &str, ops: Vec<RestOperation>, invs: Vec<DeclaredInvariant>) -> AttackSurface {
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
        rest_operations: ops,
        graphql_operations: vec![],
        ws_endpoints: vec![],
        soap_operations: vec![],
        grpcweb_endpoints: vec![],
        asyncapi_channels: vec![],
        declared_invariants: invs,
        #[cfg(feature = "multistep")]
        declared_flows: Vec::new(),
    }
}

/// A VIOLATING endpoint: accepts ANY status (2xx) and echoes it distinctly ⇒ out-of-enum
/// breach accepted + two distinct breaches respond distinctly (sentinel-asymmetry holds).
fn register_enum_violating(server: &FixtureServer, path: &str) -> Arc<AtomicUsize> {
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    server.register_raw(
        path,
        Arc::new(move |req| {
            h.fetch_add(1, Ordering::Relaxed);
            let status = common::query_param(&req.query, "status").unwrap_or_default();
            let body = format!(r#"{{"status":"{status}"}}"#);
            (200, vec![("Content-Type".into(), "application/json".into())], body)
        }),
    );
    hits
}

/// An ENFORCING endpoint: accepts in-enum (`active`/`inactive`, 2xx), rejects out-of-enum
/// (400) ⇒ the breach is rejected ⇒ silence (server validates correctly).
fn register_enum_enforcing(server: &FixtureServer, path: &str) -> Arc<AtomicUsize> {
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    server.register_raw(
        path,
        Arc::new(move |req| {
            h.fetch_add(1, Ordering::Relaxed);
            let status = common::query_param(&req.query, "status").unwrap_or_default();
            if status == "active" || status == "inactive" {
                (200, vec![("Content-Type".into(), "application/json".into())], format!(r#"{{"status":"{status}"}}"#))
            } else {
                (400, vec![("Content-Type".into(), "application/json".into())], r#"{"error":"invalid status"}"#.into())
            }
        }),
    );
    hits
}

/// A COERCING endpoint: accepts everything but CLAMPS to "active" ⇒ both distinct breaches
/// echo IDENTICALLY ⇒ sentinel-asymmetry fails ⇒ silence (FP guard).
fn register_enum_coercing(server: &FixtureServer, path: &str) {
    server.register_raw(
        path,
        Arc::new(move |_| {
            (200, vec![("Content-Type".into(), "application/json".into())], r#"{"status":"active"}"#.into())
        }),
    );
}

/// A role-gated endpoint that accepts the `actor` field for ANY identity (the owner AND any
/// other) and echoes it distinctly ⇒ the lower-priv identity can set the role-gated field.
fn register_role_violating(server: &FixtureServer, path: &str) -> Arc<AtomicUsize> {
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    server.register_raw(
        path,
        Arc::new(move |req| {
            h.fetch_add(1, Ordering::Relaxed);
            let actor = common::query_param(&req.query, "actor").unwrap_or_default();
            let body = format!(r#"{{"actor":"{actor}"}}"#);
            (200, vec![("Content-Type".into(), "application/json".into())], body)
        }),
    );
    hits
}

async fn run_all(det: &dyn Detector, surface: &AttackSurface, harness: &Harness) -> Vec<evocrawl::detect::findings::Finding> {
    let mut out = Vec::new();
    for c in det.candidates(surface) {
        out.extend(det.run(&c, harness).await.unwrap());
    }
    out
}

// ── Enum-allowlist tests ──

#[tokio::test]
async fn enum_violating_endpoint_fires_tentative() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    let hits = register_enum_violating(&server, "/items");
    let det = EnumRoleDetector::default();
    let findings = run_all(&det, &surface_enum(&base, "/items"), &harness_for(&server)).await;

    assert_eq!(findings.len(), 1, "one enum violation finding: {findings:?}");
    let f = &findings[0];
    assert_eq!(f.kind, "enum-or-role-violation");
    assert_eq!(f.cwe, Some(20));
    assert_eq!(f.confidence, Confidence::Tentative);
    assert_eq!(f.severity, Severity::Medium);
    // Firing negative control: 4-way matrix = 2 baselines + 2 distinct breaches.
    assert_eq!(hits.load(Ordering::Relaxed), 4, "4-way matrix exercised");
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::Supported);
}

#[tokio::test]
async fn enum_enforcing_endpoint_is_silence_notobserved() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    let hits = register_enum_enforcing(&server, "/items");
    let det = EnumRoleDetector::default();
    let findings = run_all(&det, &surface_enum(&base, "/items"), &harness_for(&server)).await;

    assert!(findings.is_empty(), "enforcing endpoint must not fire: {findings:?}");
    assert!(hits.load(Ordering::Relaxed) >= 3, "probes sent (detector live): {}", hits.load(Ordering::Relaxed));
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::NotObserved);
}

#[tokio::test]
async fn enum_coercing_endpoint_is_silence_fp_guard() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    register_enum_coercing(&server, "/items");
    let det = EnumRoleDetector::default();
    let findings = run_all(&det, &surface_enum(&base, "/items"), &harness_for(&server)).await;

    assert!(findings.is_empty(), "coerced endpoint must not fire (FP guard): {findings:?}");
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::NotObserved);
}

#[tokio::test]
async fn enum_no_invariant_is_unavailable() {
    let server = FixtureServer::new().await;
    let det = EnumRoleDetector::default();
    let mut surface = surface_enum(&server.base_url(), "/items");
    surface.declared_invariants.clear();
    let findings = run_all(&det, &surface, &harness_for(&server)).await;
    assert!(findings.is_empty());
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::Unavailable);
}

// ── Role-gated tests ([FLAG:role-degraded]) ──

#[tokio::test]
async fn role_gated_single_identity_is_degraded() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    let hits = register_role_violating(&server, "/admin");
    // Single-identity: NO extra identities ⇒ Degraded ([FLAG:role-degraded]).
    let det = EnumRoleDetector::default();
    let findings = run_all(&det, &surface_role(&base, "/admin"), &harness_for(&server)).await;

    // No finding (the cross-role differential needs a second identity).
    assert!(findings.is_empty(), "single-identity role-gated must NOT fire: {findings:?}");
    // ZERO probes sent — the differential is not runnable.
    assert_eq!(hits.load(Ordering::Relaxed), 0, "no probes: single-identity ⇒ no differential");
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::Degraded);
}

#[tokio::test]
async fn role_gated_multi_identity_fires() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    let hits = register_role_violating(&server, "/admin");
    // Multi-identity: supply ONE extra identity ⇒ the role differential runs.
    let other = Arc::new(Identity::anonymous().unwrap());
    let det = EnumRoleDetector::new(vec![other]);
    let findings = run_all(&det, &surface_role(&base, "/admin"), &harness_for(&server)).await;

    // The lower-priv identity's field-setting was accepted ⇒ Tentative finding.
    assert_eq!(findings.len(), 1, "multi-identity role-gated should fire: {findings:?}");
    let f = &findings[0];
    assert_eq!(f.kind, "enum-or-role-violation");
    assert_eq!(f.cwe, Some(20));
    // Probes: 2 baselines (owner) + breach A (other, in_bounds) + breach B (other, sentinel) = 4.
    assert_eq!(hits.load(Ordering::Relaxed), 4, "4-way role differential exercised");
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::Supported);
}
