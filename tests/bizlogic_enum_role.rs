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
#[path = "cut_server/mod.rs"]
mod cut_server;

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
        answer_fields: Default::default(),
    };
    let inv = DeclaredInvariant {
        method: "GET".into(),
        path: path.into(),
        server: String::new(),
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
        answer_fields: Default::default(),
    };
    let inv = DeclaredInvariant {
        method: "GET".into(),
        path: path.into(),
        server: String::new(),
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
    let surface = scaled(surface_enum("http://127.0.0.1:1", "/x"), N);
    let det = EnumRoleDetector::new(Vec::new());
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
    server.register("/accounts", Arc::new(|_| (500, "application/json".into(), "{}".into())));
    let det = EnumRoleDetector::new(Vec::new());
    let _ = run_all(&det, &surface_enum(&server.base_url(), "/accounts"), &harness_for(&server)).await;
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
            "/accounts",
            Arc::new(move |req| {
                let v = common::query_param(&req.query, "status").unwrap_or_default();
                let json = vec![("Content-Type".into(), "application/json".into())];
                if v == "active" || v == "inactive" { (200, json, format!(r#"{{"status":"{v}"}}"#)) } else { (status, json, "{}".into()) }
            }),
        );
        let det = EnumRoleDetector::new(Vec::new());
        let _ = run_all(&det, &surface_enum(&server.base_url(), "/accounts"), &harness_for(&server)).await;
        let c = det.family_coverage().remove(0);
        assert_eq!(c.status, CapabilityStatus::Unassessed, "enum {status}: {c:?}");
        assert!(c.note.contains("1 inconclusive") && !c.note.contains("enforced"), "enum {status}: {c:?}");
        // detector-v2-8: the reason names what an inconclusive candidate can be.
        assert!(c.note.contains("error or throttle answer, or only one value accepted"), "enum {status}: {c:?}");
    }
}

/// The role-gated probe: the lower-privilege identity gets 500 or 429 (not a rejection), but 401,
/// 403 and 404 still show the gate enforced.
#[tokio::test]
async fn the_role_gated_probe_reads_throttle_and_errors_as_inconclusive_not_enforced() {
    for (status, enforced) in [(500u16, false), (429, false), (408, false), (401, true), (403, true), (404, true)] {
        let server = FixtureServer::new().await;
        let hits = Arc::new(AtomicUsize::new(0));
        let h = hits.clone();
        server.register_raw(
            "/admin",
            Arc::new(move |req| {
                let n = h.fetch_add(1, Ordering::Relaxed);
                let actor = common::query_param(&req.query, "actor").unwrap_or_default();
                let json = vec![("Content-Type".into(), "application/json".into())];
                // The first two requests are the owner's baselines; the lower identity gets `status`.
                if n < 2 { (200, json, format!(r#"{{"actor":"{actor}"}}"#)) } else { (status, json, "{}".into()) }
            }),
        );
        let other = Arc::new(Identity::anonymous().unwrap());
        let det = EnumRoleDetector::new(vec![other]);
        let _ = run_all(&det, &surface_role(&server.base_url(), "/admin"), &harness_for(&server)).await;
        let c = det.family_coverage().remove(0);
        if enforced {
            assert_eq!(c.status, CapabilityStatus::NotObserved, "role {status}: {c:?}");
        } else {
            assert_eq!(c.status, CapabilityStatus::Unassessed, "role {status}: {c:?}");
            assert!(c.note.contains("1 inconclusive") && !c.note.contains("enforced"), "role {status}: {c:?}");
        }
    }
}

// ── detector-v1-10: an untested candidate is named beside a violation ──

#[tokio::test]
async fn a_violation_beside_an_inconclusive_candidate_names_it() {
    let server = FixtureServer::new().await;
    register_enum_violating(&server, "/p0");
    server.register("/p1", Arc::new(|_| (500, "application/json".into(), "{}".into())));
    let det = EnumRoleDetector::new(Vec::new());
    let s = scaled(surface_enum(&server.base_url(), "/x"), 2);
    let _ = run_all(&det, &s, &harness_for(&server)).await;
    let c = det.family_coverage().remove(0);
    assert_eq!(c.status, CapabilityStatus::Supported, "{c:?}");
    assert!(c.note.contains("1 inconclusive"), "{c:?}");
}

// ── unique-scan-values: the out-of-set values of two scans differ ─────────────────────────────────
//
// A scan is one process. The test binary runs the scan as a CHILD process (`child_scan`, selected by
// the env var `EVO_CHILD_BASE`), so each scan has its own random value and probe counter, as two real
// scans have. The target is in the parent and records every value it was sent.

/// Child side: one scan against `EVO_CHILD_BASE`.
#[tokio::test]
async fn child_scan() {
    let Ok(base) = std::env::var("EVO_CHILD_BASE") else { return };
    let seed = Url::parse(&base).unwrap();
    let config = Arc::new(ScanConfig {
        scope: Scope::new(&seed, &[], &[], &[]),
        allow_destructive: false,
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(1000)),
        budget_max: 1000,
    });
    let harness = Harness { config, identity: Arc::new(Identity::anonymous().unwrap()) };
    let det = EnumRoleDetector::default();
    let found = run_all(&det, &surface_enum(&base, "/items"), &harness).await;
    assert_eq!(found.len(), 1, "{found:?}");
}

fn scan_in_new_process(base: &str) {
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["child_scan", "--exact", "--test-threads=1"])
        .env("EVO_CHILD_BASE", base)
        .output()
        .unwrap();
    assert!(out.status.success(), "child scan failed: {}", String::from_utf8_lossy(&out.stdout));
}

/// The target stores whatever it is sent (it keeps its data between the two scans), so a value that
/// is the same in every scan could be rejected as a duplicate or confused with old data. The two
/// scans send different out-of-set values, with the known prefix and only letters, digits and `-`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_scans_send_different_out_of_set_values() {
    let server = FixtureServer::new().await;
    let seen: Arc<parking_lot::Mutex<Vec<String>>> = Arc::default();
    let s = seen.clone();
    server.register_raw("/items", Arc::new(move |req| {
        let status = common::query_param(&req.query, "status").unwrap_or_default();
        s.lock().push(status.clone());
        (200, vec![("Content-Type".into(), "application/json".into())], format!(r#"{{"status":"{status}"}}"#))
    }));
    let base = server.base_url();
    scan_in_new_process(&base);
    let first: Vec<String> = seen.lock().iter().filter(|v| v.starts_with("zzz-evocrawl-")).cloned().collect();
    seen.lock().clear();
    scan_in_new_process(&base);
    let second: Vec<String> = seen.lock().iter().filter(|v| v.starts_with("zzz-evocrawl-")).cloned().collect();
    assert_eq!(first.len(), 2, "two out-of-set values per scan: {first:?}");
    assert_eq!(second.len(), 2, "{second:?}");
    assert!(first.iter().all(|v| second.iter().all(|w| v != w)), "{first:?} / {second:?}");
    assert!(first.iter().chain(&second).all(|v| v.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')), "{first:?} {second:?}");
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
    let surface = surface_enum(&server.base_url(), "/n/{id}");
    let det = EnumRoleDetector::new(Vec::new());
    let findings = run_all(&det, &surface, &harness_for(&server)).await;
    assert!(findings.is_empty(), "{findings:?}");
    assert_eq!(hits.load(Ordering::Relaxed), 0, "a request left");
    let c = det.family_coverage().remove(0);
    assert_eq!(c.status, CapabilityStatus::Unassessed, "{c:?}");
    assert!(c.note.contains("1 operation(s) not sent") && c.note.contains("/n/{id}"), "{c:?}");
    assert!(!c.note.contains("enforced"), "{c:?}");
}

// ── detector-truth-4 ──

/// detector-v2-5: an enum rule and a role rule on one field (one method, address and field). The server
/// accepts every value of `status` (the enum is violated) and refuses the second identity for the
/// role value `admin` (the role is enforced). Before, the role rule replaced the enum rule and both
/// candidates ran as the role probe: no finding, and no value outside the enum was sent.
#[tokio::test]
async fn an_enum_rule_and_a_role_rule_on_one_field_both_run() {
    let server = FixtureServer::new().await;
    let admin_hits = Arc::new(AtomicUsize::new(0));
    let a = admin_hits.clone();
    server.register_raw(
        "/items",
        Arc::new(move |req| {
            let v = common::query_param(&req.query, "status").unwrap_or_default();
            let json = vec![("Content-Type".into(), "application/json".into())];
            // The owner's two baselines get 200; later `admin` requests (the second identity) get 403.
            if v == "admin" && a.fetch_add(1, Ordering::Relaxed) >= 2 { (403, json, "{}".into()) } else { (200, json, format!(r#"{{"status":"{v}"}}"#)) }
        }),
    );
    let mut surface = surface_enum(&server.base_url(), "/items");
    let mut role = surface.declared_invariants[0].clone();
    role.constraint = serde_json::json!({"roles": ["admin"]});
    surface.declared_invariants.push(role);
    let det = EnumRoleDetector::new(vec![Arc::new(Identity::anonymous().unwrap())]);
    let findings = run_all(&det, &surface, &harness_for(&server)).await;
    assert_eq!(findings.len(), 1, "the enum violation is found: {findings:?}");
    assert_eq!(findings[0].param, "enum:status");
}

// ── unique-v1-2: short out-of-set values ──────────────────────────────────────────────────────────

/// The target rejects a value longer than its column: the out-of-set values have at most 23
/// characters (before, 39), so the violation is found at limits of 24 and more. (An allowlist that
/// the value fits is not measured: a longer value is rejected for its length, not for the allowlist.)
#[tokio::test]
async fn an_endpoint_with_a_length_limit_is_still_found() {
    for max in [24usize, 32, 36] {
        let server = FixtureServer::new().await;
        let seen: Arc<parking_lot::Mutex<Vec<String>>> = Arc::default();
        let s = seen.clone();
        server.register_raw("/items", Arc::new(move |req| {
            let status = common::query_param(&req.query, "status").unwrap_or_default();
            s.lock().push(status.clone());
            if status.len() > max {
                return (400, vec![("Content-Type".into(), "application/json".into())], r#"{"error":"too long"}"#.to_string());
            }
            (200, vec![("Content-Type".into(), "application/json".into())], format!(r#"{{"status":"{status}"}}"#))
        }));
        let det = EnumRoleDetector::default();
        let found = run_all(&det, &surface_enum(&server.base_url(), "/items"), &harness_for(&server)).await;
        assert_eq!(found.len(), 1, "limit {max}: {found:?}");
        let sent: Vec<String> = seen.lock().iter().filter(|v| v.starts_with("zzz-evocrawl-")).cloned().collect();
        assert!(!sent.is_empty() && sent.iter().all(|v| v.len() <= 23), "{sent:?}");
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

fn status_of(req: &cut_server::Req) -> String {
    common::query_param(&req.query, "status").unwrap_or_default()
}

#[tokio::test]
async fn two_cut_breach_answers_are_not_judged_equal() {
    use cut_server::{spawn, whole, Resp};
    let base = spawn(|r| if status_of(r).starts_with("zzz-") { Resp::Cut(200) } else { whole(&format!(r#"{{"status":"{}"}}"#, status_of(r))) }).await;
    let det = EnumRoleDetector::default();
    let found = run_all(&det, &surface_enum(&base, "/items"), &harness_at(&base)).await;
    assert!(found.is_empty(), "{found:?}");
    let c = det.family_coverage().remove(0);
    assert_eq!(c.status, CapabilityStatus::Unassessed, "{c:?}");
    assert!(c.note.contains("answer cut off"), "{c:?}");
}

#[tokio::test]
async fn two_cut_baseline_answers_are_not_judged_stable() {
    use cut_server::{spawn, whole, Resp};
    let base = spawn(|r| if status_of(r).starts_with("zzz-") { whole(&format!(r#"{{"status":"{}"}}"#, status_of(r))) } else { Resp::Cut(200) }).await;
    let det = EnumRoleDetector::default();
    let found = run_all(&det, &surface_enum(&base, "/items"), &harness_at(&base)).await;
    assert!(found.is_empty(), "{found:?}");
    let c = det.family_coverage().remove(0);
    assert_eq!(c.status, CapabilityStatus::Unassessed, "{c:?}");
    assert!(c.note.contains("answer cut off"), "{c:?}");
}

/// The role-gated arm compares the two answers of the lower identity too.
#[tokio::test]
async fn the_role_arm_does_not_judge_two_cut_answers_equal_or_different() {
    use cut_server::{spawn, whole, Resp};
    for cut_baselines in [false, true] {
        let n = Arc::new(AtomicUsize::new(0));
        let base = spawn(move |r| {
            let i = n.fetch_add(1, Ordering::Relaxed);
            let baseline = i < 2;
            let body = format!(r#"{{"actor":"{}"}}"#, common::query_param(&r.query, "actor").unwrap_or_default());
            if baseline == cut_baselines { Resp::Cut(200) } else { whole(&if baseline { body } else { format!("{body}{i}") }) }
        })
        .await;
        let other = Arc::new(Identity::anonymous().unwrap());
        let det = EnumRoleDetector::new(vec![other]);
        let found = run_all(&det, &surface_role(&base, "/admin"), &harness_at(&base)).await;
        assert!(found.is_empty(), "cut baselines {cut_baselines}: {found:?}");
        let c = det.family_coverage().remove(0);
        assert_eq!(c.status, CapabilityStatus::Unassessed, "cut baselines {cut_baselines}: {c:?}");
        assert!(c.note.contains("answer cut off"), "cut baselines {cut_baselines}: {c:?}");
    }
}
