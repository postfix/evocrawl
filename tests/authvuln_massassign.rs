//! v9.0 mass-assignment oracle integration tests (MASSASGN-01, P58).
//!
//! Gated on `authvuln`. Net-free: STATEFUL in-process REST fixtures drive the extra-field write through
//! the method-gated `Harness::inject` (JSON body) and the effect witness through `Harness::observe`.
//! Covers the Firm persisted-effect case, the Degraded reflection-only case, the firing negative control
//! (an endpoint that ignores unknown fields), and the PolicyBlocked default (write gated off).

#![cfg(feature = "authvuln")]

mod common;

use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Mutex};

use url::Url;

use evocrawl::capability::CapabilityStatus;
use evocrawl::crawl::StopReason;
use evocrawl::detect::Detector;
use evocrawl::detect::authvuln::mass_assignment::MassAssignmentDetector;
use evocrawl::detect::findings::Severity;
use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::report::AttackSurface;
use evocrawl::scope::Scope;
use evocrawl::surface::{RestOperation, RestParam};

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

fn surface_with_put(base: &str, path: &str) -> AttackSurface {
    let op = RestOperation {
        method: "PUT".into(),
        path: path.into(),
        server: base.to_string(),
        params: Vec::<RestParam>::new(),
        has_request_body: true,
        request_body_media_types: vec!["application/json".into()],
        security: vec![],
        provenance: vec!["observed".into()],
        reachable: true,
        mutating: true,
        #[cfg(feature = "proto")]
        request_body_schema: None,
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
        declared_invariants: Vec::new(),
        #[cfg(feature = "multistep")]
        declared_flows: Vec::new(),
    }
}

/// A PUT endpoint that PERSISTS the written body (a GET readback returns it) — effective mass-assignment.
fn register_persist(server: &FixtureServer, path: &str) {
    let store: Arc<Mutex<String>> = Arc::new(Mutex::new("{}".to_string()));
    let s = store.clone();
    server.register_raw(
        path,
        Arc::new(move |req| {
            if req.method == "GET" {
                (200, vec![("Content-Type".into(), "application/json".into())], s.lock().unwrap().clone())
            } else {
                *s.lock().unwrap() = req.body.clone();
                (200, vec![("Content-Type".into(), "application/json".into())], "{}".into())
            }
        }),
    );
}

/// A PUT endpoint that ECHOES the body in its write response but does NOT persist it (reflection-only).
fn register_reflect(server: &FixtureServer, path: &str) {
    server.register_raw(
        path,
        Arc::new(move |req| {
            if req.method == "GET" {
                (200, vec![("Content-Type".into(), "application/json".into())], "{}".into())
            } else {
                (200, vec![("Content-Type".into(), "application/json".into())], req.body.clone())
            }
        }),
    );
}

/// A PUT endpoint that IGNORES unknown fields (accepts, echoes nothing, persists nothing).
fn register_ignore(server: &FixtureServer, path: &str) {
    server.register_raw(
        path,
        Arc::new(move |_req| (200, vec![("Content-Type".into(), "application/json".into())], "{}".into())),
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
async fn persisted_extra_field_is_firm() {
    let server = FixtureServer::new().await;
    register_persist(&server, "/account");
    let base = server.base_url();
    let det = MassAssignmentDetector::new();
    let findings = run_all(&det, &surface_with_put(&base, "/account"), &harness_for(&server, true)).await;

    let firm: Vec<_> = findings
        .iter()
        .filter(|f| f.kind == "mass-assignment" && f.severity == Severity::High)
        .collect();
    assert!(!firm.is_empty(), "expected a Firm mass-assignment finding: {findings:?}");
    assert!(firm.iter().all(|f| f.cwe == Some(915)));
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::Supported);
}

#[tokio::test]
async fn reflection_only_is_degraded() {
    let server = FixtureServer::new().await;
    register_reflect(&server, "/account");
    let base = server.base_url();
    let det = MassAssignmentDetector::new();
    let findings = run_all(&det, &surface_with_put(&base, "/account"), &harness_for(&server, true)).await;

    assert!(
        findings.iter().all(|f| f.severity != Severity::High),
        "reflection-only must not be Firm: {findings:?}"
    );
    assert!(
        findings.iter().any(|f| f.kind == "mass-assignment" && f.severity == Severity::Low),
        "expected a Degraded reflection-only finding: {findings:?}"
    );
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::Degraded);
}

/// NEGATIVE CONTROL: an endpoint that ignores unknown fields MUST NOT fire.
#[tokio::test]
async fn ignoring_endpoint_does_not_fire() {
    let server = FixtureServer::new().await;
    register_ignore(&server, "/account");
    let base = server.base_url();
    let det = MassAssignmentDetector::new();
    let findings = run_all(&det, &surface_with_put(&base, "/account"), &harness_for(&server, true)).await;

    assert!(findings.is_empty(), "ignoring endpoint must not fire: {findings:?}");
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::NotObserved);
}

#[tokio::test]
async fn destructive_gate_off_is_policy_blocked() {
    let server = FixtureServer::new().await;
    register_persist(&server, "/account");
    let base = server.base_url();
    let det = MassAssignmentDetector::new();
    // allow_destructive = false ⇒ the PUT write is method-denied.
    let findings = run_all(&det, &surface_with_put(&base, "/account"), &harness_for(&server, false)).await;

    assert!(findings.is_empty(), "no finding when the write is gated off: {findings:?}");
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::PolicyBlocked);
}

#[tokio::test]
async fn no_json_surface_is_unavailable() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    let mut surface = surface_with_put(&base, "/account");
    surface.rest_operations.clear(); // no mutating JSON op
    let det = MassAssignmentDetector::new();
    let findings = run_all(&det, &surface, &harness_for(&server, true)).await;
    assert!(findings.is_empty());
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::Unavailable);
}
