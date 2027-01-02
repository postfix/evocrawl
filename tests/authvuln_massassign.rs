//! v9.0 mass-assignment oracle integration tests (MASSASGN-01, P58).
//!
//! Gated on `authvuln`. Net-free: STATEFUL in-process REST fixtures drive the extra-field write through
//! the method-gated `Harness::inject` (JSON body) and the effect witness through `Harness::observe`.
//! Covers the Firm persisted-effect case, the Degraded reflection-only case, the firing negative control
//! (an endpoint that ignores unknown fields), and the PolicyBlocked default (write gated off).

#![cfg(feature = "authvuln")]

mod common;
#[path = "cut_server/mod.rs"]
mod cut_server;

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
        #[cfg(feature = "proto")]
        answer_fields: Default::default(),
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
async fn reflection_only_is_degraded_and_no_finding() {
    let server = FixtureServer::new().await;
    register_reflect(&server, "/account");
    let base = server.base_url();
    let det = MassAssignmentDetector::new();
    let findings = run_all(&det, &surface_with_put(&base, "/account"), &harness_for(&server, true)).await;

    assert!(findings.is_empty(), "an echo of the request is no finding: {findings:?}");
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

// ── robustness2-6: an operation without an absolute server is tested, and the coverage tells the truth ──

/// A description with one `PUT /account` (JSON body); `servers` is added only when given.
#[cfg(feature = "proto-openapi")]
fn description(servers: Option<serde_json::Value>) -> String {
    let mut doc = serde_json::json!({
        "openapi": "3.0.0", "info": { "title": "t", "version": "1" },
        "paths": { "/account": { "put": {
            "requestBody": { "content": { "application/json": { "schema": { "type": "object" } } } },
            "responses": { "200": { "description": "ok" } } } } }
    });
    if let Some(servers) = servers {
        doc["servers"] = servers;
    }
    doc.to_string()
}

/// Import `spec` into an empty surface seeded at `seed`, as a scan does, and run the detector.
#[cfg(feature = "proto-openapi")]
async fn scan_description(spec: &str, seed: &str, harness: &Harness) -> (Vec<evocrawl::detect::findings::Finding>, MassAssignmentDetector) {
    let mut surface = surface_with_put(seed, "/account");
    surface.rest_operations.clear();
    evocrawl::protocol::openapi::OpenApiAdapter::enrich_surface(&mut surface, Some(spec), harness, false).await;
    let det = MassAssignmentDetector::new();
    let findings = run_all(&det, &surface, harness).await;
    (findings, det)
}

#[cfg(feature = "proto-openapi")]
#[tokio::test]
async fn an_absent_server_is_joined_with_the_seed_and_tested() {
    let server = FixtureServer::new().await;
    register_persist(&server, "/account");
    let (findings, det) = scan_description(&description(None), &server.base_url(), &harness_for(&server, true)).await;
    assert_eq!(findings.len(), 8, "one finding for each protected field: {findings:?}");
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::Supported);
}

#[cfg(feature = "proto-openapi")]
#[tokio::test]
async fn a_relative_server_is_joined_with_the_seed_and_tested() {
    let server = FixtureServer::new().await;
    register_persist(&server, "/api/v3/account");
    let spec = description(Some(serde_json::json!([{ "url": "/api/v3" }])));
    let (findings, det) = scan_description(&spec, &server.base_url(), &harness_for(&server, true)).await;
    assert_eq!(findings.len(), 8, "one finding for each protected field: {findings:?}");
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::Supported);
}

/// A server whose text was dropped for size is not the same as an absent one: the description named a
/// host, so no host is guessed for it.
#[cfg(feature = "proto-openapi")]
#[tokio::test]
async fn a_server_dropped_for_size_is_not_replaced_by_the_seed() {
    use evocrawl::protocol::openapi::MAX_COPIED_TEXT_BYTES;
    let server = FixtureServer::new().await;
    let long = format!("http://203.0.113.9/{}", "a".repeat(1 << 20));
    let mut doc: serde_json::Value = serde_json::from_str(&description(Some(serde_json::json!([{ "url": long }])))).unwrap();
    let operations = MAX_COPIED_TEXT_BYTES / long.len() + 4;
    let template = doc["paths"]["/account"].clone();
    for i in 0..operations {
        doc["paths"][format!("/a{i:03}")] = template.clone();
    }
    let mut surface = surface_with_put(&server.base_url(), "/account");
    surface.rest_operations.clear();
    evocrawl::protocol::openapi::OpenApiAdapter::enrich_surface(&mut surface, Some(&doc.to_string()), &harness_for(&server, true), false).await;
    let dropped: Vec<_> = surface.rest_operations.iter().filter(|op| op.server.is_empty()).collect();
    assert!(!dropped.is_empty() && dropped.len() < surface.rest_operations.len(), "{} of {}", dropped.len(), surface.rest_operations.len());
    assert!(surface.rest_operations.iter().all(|op| !op.server.starts_with(&server.base_url())), "no host was guessed for any operation");
}

/// No request went out, so the coverage must not say that the fields were sent and ignored.
async fn assert_not_reported_as_ignored(server: &FixtureServer, op_server: &str) {
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    server.register_fallback(Arc::new(move |_| {
        counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        (200, "application/json".into(), "{}".into())
    }));
    let mut surface = surface_with_put(op_server, "/account");
    surface.rest_operations[0].server = op_server.to_string();
    let det = MassAssignmentDetector::new();
    let harness = harness_for(server, true);
    for c in det.candidates(&surface) {
        let _ = det.run(&c, &harness).await; // a relative URL is an error, an out-of-scope one is not
    }
    let coverage = &det.family_coverage()[0];
    assert_eq!(coverage.status, CapabilityStatus::Unassessed, "{coverage:?}");
    assert!(!coverage.note.contains("ignored"), "{coverage:?}");
    assert_eq!(hits.load(std::sync::atomic::Ordering::Relaxed), 0, "no request may reach the server");
}

#[tokio::test]
async fn a_relative_url_is_not_reported_as_ignored() {
    let server = FixtureServer::new().await;
    assert_not_reported_as_ignored(&server, "").await;
    assert_not_reported_as_ignored(&server, "/api/v3").await;
}

#[tokio::test]
async fn an_out_of_scope_url_is_not_reported_as_ignored() {
    let server = FixtureServer::new().await;
    assert_not_reported_as_ignored(&server, "http://192.0.2.1:9").await;
}

// ── openapi-v1-9: the request is sent with the method of the operation, and the gate judges that method ──

type Log = Arc<Mutex<Vec<(String, String, String)>>>; // (method, content-type, body)

/// An endpoint that accepts only GET and `accept` (persisting the written body, readable by GET);
/// every other method gets 405. Every request is logged.
fn register_only(server: &FixtureServer, path: &str, accept: &'static str) -> Log {
    let log: Log = Arc::new(Mutex::new(Vec::new()));
    let store = Arc::new(Mutex::new("{}".to_string()));
    let l = log.clone();
    server.register_raw(
        path,
        Arc::new(move |req| {
            let ct = req
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                .map(|(_, v)| v.clone())
                .unwrap_or_default();
            l.lock().unwrap().push((req.method.clone(), ct, req.body.clone()));
            let json = vec![("Content-Type".to_string(), "application/json".to_string())];
            if req.method == "GET" {
                (200, json, store.lock().unwrap().clone())
            } else if req.method == accept {
                *store.lock().unwrap() = req.body.clone();
                (200, json, "{}".to_string())
            } else {
                (405, json, "{}".to_string())
            }
        }),
    );
    log
}

fn surface_with(method: &str, base: &str, path: &str) -> AttackSurface {
    let mut s = surface_with_put(base, path);
    s.rest_operations[0].method = method.into();
    s
}

fn writes(log: &Log) -> Vec<String> {
    log.lock().unwrap().iter().filter(|(m, _, _)| m != "GET").map(|(m, _, _)| m.clone()).collect()
}

/// A PUT-only endpoint: with the write sent as POST (405) nothing is found; sent as PUT, all 8
/// protected fields persist.
#[tokio::test]
async fn a_put_only_endpoint_gives_the_findings() {
    let server = FixtureServer::new().await;
    let log = register_only(&server, "/account", "PUT");
    let det = MassAssignmentDetector::new();
    let findings = run_all(&det, &surface_with("PUT", &server.base_url(), "/account"), &harness_for(&server, true)).await;
    assert_eq!(findings.len(), 8, "{findings:?}");
    assert!(findings.iter().all(|f| f.request.method == "PUT"), "{findings:?}");
    assert!(writes(&log).iter().all(|m| m == "PUT"), "{:?}", writes(&log));
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::Supported);
}

#[tokio::test]
async fn put_patch_and_delete_are_sent_as_themselves() {
    for method in ["PUT", "PATCH", "DELETE"] {
        let server = FixtureServer::new().await;
        let log = register_only(&server, "/account", method);
        let det = MassAssignmentDetector::new();
        let findings = run_all(&det, &surface_with(method, &server.base_url(), "/account"), &harness_for(&server, true)).await;
        let sent = writes(&log);
        // EvoCrawl sends no DELETE; PUT and PATCH get the baseline and the 8 fields
        let (writes_sent, found) = if method == "DELETE" { (0, 0) } else { (9, 8) };
        assert_eq!(sent.len(), writes_sent, "{method}: {sent:?}");
        assert!(sent.iter().all(|m| m == method), "{method}: {sent:?}");
        assert_eq!(findings.len(), found, "{method}: {findings:?}");
        assert!(findings.iter().all(|f| f.request.method == method), "{method}");
    }
}

/// Without `--allow-destructive` no PUT, PATCH or DELETE leaves.
#[tokio::test]
async fn without_allow_destructive_no_write_method_is_sent() {
    for method in ["PUT", "PATCH", "DELETE"] {
        let server = FixtureServer::new().await;
        let log = register_only(&server, "/account", method);
        let det = MassAssignmentDetector::new();
        let findings = run_all(&det, &surface_with(method, &server.base_url(), "/account"), &harness_for(&server, false)).await;
        assert!(findings.is_empty(), "{method}");
        assert!(log.lock().unwrap().is_empty(), "{method}: a request left: {:?}", log.lock().unwrap());
        assert_eq!(det.family_coverage()[0].status, CapabilityStatus::PolicyBlocked, "{method}");
    }
}

fn json_candidate(method: &str, url: &str) -> evocrawl::detect::candidate::Candidate {
    evocrawl::detect::candidate::Candidate {
        method: method.into(),
        url: url.into(),
        locus: evocrawl::detect::candidate::Locus::JsonBody { base: "{}".into(), path: vec!["role".into()] },
        endpoint_template: url.into(),
    }
}

/// The gate judges the method that goes on the wire: a candidate with a read method and a JSON body
/// is sent as POST, so without `--allow-destructive` it gets no request either.
#[tokio::test]
async fn the_gate_judges_the_method_that_is_sent() {
    let server = FixtureServer::new().await;
    let log = register_only(&server, "/account", "POST");
    let url = format!("{}/account", server.base_url());
    let denied = harness_for(&server, false).inject(&json_candidate("GET", &url), "x").await;
    assert!(matches!(denied, Err(evocrawl::detect::harness::HarnessError::MethodDenied { .. })), "{denied:?}");
    assert!(log.lock().unwrap().is_empty(), "a POST left although the gate judged a GET");
    // With the permission it is sent, as POST (today's behavior for a read method), and says so.
    let sent = harness_for(&server, true).inject(&json_candidate("GET", &url), "x").await.unwrap();
    assert_eq!(sent.request.method, "POST");
    assert_eq!(writes(&log), ["POST"]);
}

/// A path on the destructive list gets no request, whatever the method and the permission.
#[tokio::test]
async fn a_destructive_path_gets_no_write_even_with_the_permission() {
    let server = FixtureServer::new().await;
    let log = register_only(&server, "/admin/account", "PUT");
    let seed = Url::parse(&server.base_url()).unwrap();
    let harness = Harness {
        config: Arc::new(ScanConfig {
            scope: Scope::new(&seed, &[], &[], &[]),
            allow_destructive: true,
            destructive_blocklist: vec!["admin".into()],
            rate_limiter: HostRateLimiter::new(0),
            budget: Arc::new(AtomicUsize::new(100)),
            budget_max: 100,
        }),
        identity: Arc::new(Identity::anonymous().unwrap()),
    };
    let url = format!("{}/admin/account", server.base_url());
    let r = harness.inject(&json_candidate("PUT", &url), "x").await;
    assert!(matches!(r, Err(evocrawl::detect::harness::HarnessError::DestructiveUrl(_))), "{r:?}");
    assert!(log.lock().unwrap().is_empty());
}

/// The request shown in the report is the request that was sent: method, content type and body.
#[tokio::test]
async fn the_reported_request_equals_the_request_sent() {
    let server = FixtureServer::new().await;
    let log = register_only(&server, "/account", "PATCH");
    let url = format!("{}/account", server.base_url());
    let r = harness_for(&server, true).inject(&json_candidate("PATCH", &url), "canary").await.unwrap();
    let (method, ct, body) = log.lock().unwrap().last().cloned().unwrap();
    assert_eq!(r.request.method, method);
    assert_eq!(r.request.body.as_deref(), Some(body.as_str()));
    let shown_ct = r.request.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("content-type")).map(|(_, v)| v.clone());
    assert_eq!(shown_ct.as_deref(), Some(ct.as_str()));
}

// ── openapi-v1-10: the coverage counts accepted, rejected, unanswered and unsent operations ──

fn two_ops(first: (&str, &str), second: (&str, &str)) -> AttackSurface {
    // Each is (server, path); both PUT with a JSON body.
    let mut s = surface_with_put(first.0, first.1);
    let mut op2 = s.rest_operations[0].clone();
    s.rest_operations[0].server = first.0.into();
    op2.server = second.0.into();
    op2.path = second.1.into();
    s.rest_operations.push(op2);
    s
}

async fn coverage_of(surface: &AttackSurface, harness: &Harness) -> evocrawl::detect::inject::coverage::FamilyCoverage {
    let det = MassAssignmentDetector::new();
    for c in det.candidates(surface) {
        let _ = det.run(&c, harness).await; // a request error is the caller's concern here
    }
    det.family_coverage().remove(0)
}

/// One operation answered and ignored the fields, one never sent (a relative URL): not "ignored"
/// for both, in either order, and the note says what was not tested.
#[tokio::test]
async fn an_unsent_operation_is_named_not_reported_as_ignored() {
    let server = FixtureServer::new().await;
    register_ignore(&server, "/a");
    let base = server.base_url();
    for (first, second) in [((base.as_str(), "/a"), ("", "/b")), (("", "/b"), (base.as_str(), "/a"))] {
        let c = coverage_of(&two_ops(first, second), &harness_for(&server, true)).await;
        assert_eq!(c.status, CapabilityStatus::Unassessed, "{c:?}");
        assert!(c.note.contains("1 of 2"), "{c:?}");
        assert!(c.note.contains("1 not sent"), "{c:?}");
        assert!(!c.note.contains("ignored"), "{c:?}");
    }
}

/// Every write answered with 404 or 500: nothing was tested; the endpoint did not ignore anything.
#[tokio::test]
async fn rejected_writes_are_not_reported_as_ignored() {
    let server = FixtureServer::new().await;
    server.register("/a", Arc::new(|_| (404, "application/json".into(), "{}".into())));
    server.register("/b", Arc::new(|_| (500, "application/json".into(), "{}".into())));
    let base = server.base_url();
    let c = coverage_of(&two_ops((base.as_str(), "/a"), (base.as_str(), "/b")), &harness_for(&server, true)).await;
    assert_eq!(c.status, CapabilityStatus::Unassessed, "{c:?}");
    assert!(c.note.contains("2 rejected"), "{c:?}");
    assert!(!c.note.contains("ignored"), "{c:?}");
}

/// One accepted, one rejected: partial, with both counts.
#[tokio::test]
async fn one_accepted_and_one_rejected_is_partial() {
    let server = FixtureServer::new().await;
    register_ignore(&server, "/a");
    server.register("/b", Arc::new(|_| (404, "application/json".into(), "{}".into())));
    let base = server.base_url();
    let c = coverage_of(&two_ops((base.as_str(), "/a"), (base.as_str(), "/b")), &harness_for(&server, true)).await;
    assert_eq!(c.status, CapabilityStatus::Unassessed, "{c:?}");
    assert!(c.note.contains("1 accepted") && c.note.contains("1 rejected"), "{c:?}");
}

/// The server reads the writes and closes without an answer: the status stays, the text no longer
/// says that no request could be sent.
#[tokio::test]
async fn a_server_that_never_answers_is_not_called_unsendable() {
    use tokio::io::AsyncReadExt;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else { break };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf).await;
                // dropped: closed without an answer
            });
        }
    });
    let server = FixtureServer::new().await; // only for its scope helper: the seed is the closing server
    let seed = Url::parse(&base).unwrap();
    let harness = Harness {
        config: Arc::new(ScanConfig {
            scope: Scope::new(&seed, &[], &[], &[]),
            allow_destructive: true,
            destructive_blocklist: vec![],
            rate_limiter: HostRateLimiter::new(0),
            budget: Arc::new(AtomicUsize::new(100)),
            budget_max: 100,
        }),
        identity: Arc::new(Identity::anonymous().unwrap()),
    };
    drop(server);
    let c = coverage_of(&surface_with_put(&base, "/a"), &harness).await;
    assert_eq!(c.status, CapabilityStatus::Unassessed, "{c:?}");
    assert!(c.note.contains("no answer was received"), "{c:?}");
    assert!(!c.note.contains("could be sent"), "{c:?}");
}

/// One field is accepted and the other seven are rejected: the operation is not "tested", and the
/// note names the fields that were not accepted (not the one that was).
#[tokio::test]
async fn one_accepted_field_does_not_make_the_operation_tested() {
    let server = FixtureServer::new().await;
    server.register_raw(
        "/a",
        Arc::new(|req| {
            let json = vec![("Content-Type".to_string(), "application/json".to_string())];
            if req.method == "GET" || req.body == "{}" || req.body.contains("\"price\"") {
                (200, json, "{}".to_string())
            } else {
                (400, json, "{}".to_string())
            }
        }),
    );
    let c = coverage_of(&surface_with("PUT", &server.base_url(), "/a"), &harness_for(&server, true)).await;
    assert_eq!(c.status, CapabilityStatus::Unassessed, "{c:?}");
    assert!(c.note.contains("account_balance") && c.note.contains("role"), "{c:?}");
    assert!(!c.note.contains("price,") && !c.note.contains(", price"), "price was accepted: {c:?}");
}

// ── detector-v1-1: the second method on one URL is tested too ──

fn two_methods(base: &str, path: &str, first: &str, second: &str) -> AttackSurface {
    let mut s = surface_with(first, base, path);
    let mut op2 = s.rest_operations[0].clone();
    op2.method = second.into();
    s.rest_operations.push(op2);
    s
}

/// PUT and PATCH on one URL, only one of them takes the fields: the finding appears in both
/// directions (the first method seen must not hide the second).
#[tokio::test]
async fn the_second_method_on_one_url_is_tested() {
    for (first, second, vulnerable) in [("PUT", "PATCH", "PATCH"), ("PATCH", "PUT", "PATCH"), ("PUT", "PATCH", "PUT"), ("PATCH", "PUT", "PUT")] {
        let server = FixtureServer::new().await;
        let store = Arc::new(Mutex::new("{}".to_string()));
        let st = store.clone();
        server.register_raw(
            "/account",
            Arc::new(move |req| {
                let json = vec![("Content-Type".to_string(), "application/json".to_string())];
                if req.method == "GET" {
                    (200, json, st.lock().unwrap().clone())
                } else {
                    if req.method == vulnerable {
                        *st.lock().unwrap() = req.body.clone();
                    }
                    (200, json, "{}".to_string())
                }
            }),
        );
        let det = MassAssignmentDetector::new();
        let findings = run_all(&det, &two_methods(&server.base_url(), "/account", first, second), &harness_for(&server, true)).await;
        assert_eq!(findings.len(), 8, "{first}+{second}, only {vulnerable} vulnerable: {findings:?}");
        assert!(findings.iter().all(|f| f.request.method == vulnerable), "{first}+{second}/{vulnerable}");
    }
}

// ── detector-v1-3: a write that was not read back is not "ignored" ──

/// PUT answers 201 and the readback GET answers 500: nothing is known about persistence.
#[tokio::test]
async fn a_failed_readback_is_unassessed_not_ignored() {
    let server = FixtureServer::new().await;
    server.register_raw(
        "/a",
        Arc::new(|req| {
            let json = vec![("Content-Type".to_string(), "application/json".to_string())];
            if req.method == "GET" { (500, json, "{}".to_string()) } else { (201, json, "{}".to_string()) }
        }),
    );
    let c = coverage_of(&surface_with_put(&server.base_url(), "/a"), &harness_for(&server, true)).await;
    assert_eq!(c.status, CapabilityStatus::Unassessed, "{c:?}");
    assert!(!c.note.contains("ignored"), "{c:?}");
    assert!(c.note.contains("not read back"), "{c:?}");
    // detector-v2-7: a write that was accepted but not read back is not listed as "not accepted".
    // (amendment-2a-2.md / code-review-2-1: the label also covers an undecided boolean probe, which
    // was read back — "fields without a firm verdict" replaces the narrower "not read back" wording.)
    assert!(c.note.contains("fields without a firm verdict"), "{c:?}");
}

/// POST answers 201 without `Location`: there is no address to read.
#[tokio::test]
async fn a_post_without_location_is_unassessed_not_ignored() {
    let server = FixtureServer::new().await;
    server.register_raw(
        "/a",
        Arc::new(|_| (201, vec![("Content-Type".to_string(), "application/json".to_string())], "{}".to_string())),
    );
    let c = coverage_of(&surface_with("POST", &server.base_url(), "/a"), &harness_for(&server, true)).await;
    assert_eq!(c.status, CapabilityStatus::Unassessed, "{c:?}");
    assert!(!c.note.contains("ignored"), "{c:?}");
}

/// A successful readback without the field is still "ignored", with the corrected text.
#[tokio::test]
async fn a_successful_readback_without_the_field_is_ignored() {
    let server = FixtureServer::new().await;
    register_ignore(&server, "/a");
    let c = coverage_of(&surface_with_put(&server.base_url(), "/a"), &harness_for(&server, true)).await;
    assert_eq!(c.status, CapabilityStatus::NotObserved, "{c:?}");
    assert!(c.note.contains("not visible when read back"), "{c:?}");
}

// ── detector-v1-9: the tally counts what it says ──

/// One operation: seven fields accepted, the eighth never answered. The tally says "fully
/// answered 0 of 1", not "answered 0 of 1" beside seven accepted writes.
#[tokio::test]
async fn the_tally_text_is_true_for_accepted_and_unanswered_writes() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else { break };
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                if req.contains("\"price\"") {
                    return; // closed without an answer
                }
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                    .await;
            });
        }
    });
    let seed = Url::parse(&base).unwrap();
    let harness = Harness {
        config: Arc::new(ScanConfig {
            scope: Scope::new(&seed, &[], &[], &[]),
            allow_destructive: true,
            destructive_blocklist: vec![],
            rate_limiter: HostRateLimiter::new(0),
            budget: Arc::new(AtomicUsize::new(100)),
            budget_max: 100,
        }),
        identity: Arc::new(Identity::anonymous().unwrap()),
    };
    let c = coverage_of(&surface_with_put(&base, "/a"), &harness).await;
    assert_eq!(c.status, CapabilityStatus::Unassessed, "{c:?}");
    assert!(c.note.contains("fully answered 0 of 1"), "{c:?}");
}

// ── openapi-v2-6: an operation whose address has an unfilled variable is named as not sent ──

/// The server URL has a variable without a default: no request can be built. The coverage must
/// not say there was nothing to test, and must name the operation.
#[cfg(feature = "proto-openapi")]
#[tokio::test]
async fn an_unfilled_server_variable_is_named_as_not_sent() {
    let server = FixtureServer::new().await;
    let log = register_only(&server, "/account", "PUT");
    let spec = description(Some(serde_json::json!([{ "url": "http://{host}/v1", "variables": { "host": { "default": "" } } }])));
    let (findings, det) = scan_description(&spec, &server.base_url(), &harness_for(&server, true)).await;
    assert!(findings.is_empty(), "{findings:?}");
    assert!(log.lock().unwrap().is_empty(), "a request left: {:?}", log.lock().unwrap());
    let c = det.family_coverage().remove(0);
    assert_eq!(c.status, CapabilityStatus::Unassessed, "{c:?}");
    assert!(c.note.contains("1 operation") && c.note.contains("not sent") && c.note.contains("PUT"), "{c:?}");
    assert!(!c.note.contains("no mutating JSON-body"), "{c:?}");
}

/// An operation with an unfilled path variable beside one that was tested: the family is not
/// "ignored" for both.
#[tokio::test]
async fn an_unfilled_path_variable_beside_a_tested_operation_is_named() {
    let server = FixtureServer::new().await;
    register_ignore(&server, "/a");
    let base = server.base_url();
    let c = coverage_of(&two_ops((base.as_str(), "/a"), (base.as_str(), "/b/{id}")), &harness_for(&server, true)).await;
    assert_eq!(c.status, CapabilityStatus::Unassessed, "{c:?}");
    assert!(c.note.contains("1 operation") && c.note.contains("not sent"), "{c:?}");
}

// ── unique-scan-values: a second scan never meets the canary of the first ──────────────────────────
//
// A scan is one process. The test binary runs the scan as a CHILD process (`child_scan`, selected by
// the env var `EVO_CHILD_BASE`), so each scan has its own random value and probe counter, as two real
// scans have. The parent keeps the target (and its data) between the two scans.

/// Child side: one scan against `EVO_CHILD_BASE`; prints one `RESULT:` line per finding.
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
    let det = MassAssignmentDetector::new();
    for f in run_all(&det, &surface_with_put(&base, "/account"), &harness).await {
        println!("RESULT:{}|{:?}|{}", f.kind, f.confidence, f.payload);
    }
}

fn scan_in_new_process(base: &str) -> Vec<String> {
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["child_scan", "--exact", "--nocapture", "--test-threads=1"])
        .env("EVO_CHILD_BASE", base)
        .output()
        .unwrap();
    assert!(out.status.success(), "child scan failed: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).lines().filter_map(|l| l.split_once("RESULT:").map(|(_, r)| r.to_string())).collect()
}

/// The first scan finds the endpoint that persists the extra field and leaves its canary in the
/// stored resource. Then the endpoint is fixed: it answers 200, stores nothing, and keeps the old
/// resource. The second scan must not read the old canary as the effect of its own write.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_scan_does_not_take_the_canary_of_the_first_for_its_effect() {
    let server = FixtureServer::new().await;
    let fixed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let store: Arc<Mutex<String>> = Arc::new(Mutex::new("{}".to_string()));
    let (s, f) = (store.clone(), fixed.clone());
    server.register_raw("/account", Arc::new(move |req| {
        let json = vec![("Content-Type".into(), "application/json".into())];
        if req.method == "GET" {
            (200, json, s.lock().unwrap().clone())
        } else {
            if !f.load(std::sync::atomic::Ordering::SeqCst) {
                *s.lock().unwrap() = req.body.clone();
            }
            (200, json, "{}".into())
        }
    }));
    let base = server.base_url();

    let first = scan_in_new_process(&base);
    assert!(first.iter().any(|l| l.contains("|Firm|")), "the persisting endpoint is found: {first:?}");

    fixed.store(true, std::sync::atomic::Ordering::SeqCst);
    let second = scan_in_new_process(&base);
    assert!(second.iter().all(|l| !l.contains("|Firm|")), "old canary taken for an effect: {second:?}");
}

// ── detector-truth-4: the default budget grows with the operations; the note names what was not tested ──

/// detector-v2-6: eight addresses, each with PUT and PATCH; only PUT on the last is vulnerable. The
/// default budget of 64 covered eight operations only (before: no finding, "not sent"); now it grows
/// with the operations, and the finding appears.
#[tokio::test]
async fn the_default_budget_grows_with_the_operations() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    let mut surface = surface_with_put(&base, "/m0");
    surface.rest_operations.clear();
    for i in 0..8 {
        for method in ["PUT", "PATCH"] {
            let mut op = surface_with_put(&base, &format!("/m{i}")).rest_operations.remove(0);
            op.method = method.into();
            surface.rest_operations.push(op);
        }
        let store = Arc::new(Mutex::new("{}".to_string()));
        let st = store.clone();
        let vulnerable = i == 7;
        server.register_raw(
            &format!("/m{i}"),
            Arc::new(move |req| {
                let json = vec![("Content-Type".to_string(), "application/json".to_string())];
                if req.method == "GET" {
                    (200, json, st.lock().unwrap().clone())
                } else {
                    if vulnerable && req.method == "PUT" {
                        *st.lock().unwrap() = req.body.clone();
                    }
                    (200, json, "{}".to_string())
                }
            }),
        );
    }
    let det = MassAssignmentDetector::new();
    let findings = run_all(&det, &surface, &harness_for(&server, true)).await;
    assert!(!findings.is_empty() && findings.iter().all(|f| f.endpoint.ends_with("/m7") && f.request.method == "PUT"), "{findings:?}");
    let c = det.family_coverage().remove(0);
    assert!(!c.note.contains("budget"), "{c:?}");
}

/// detector-v2-9: when the reserved budget does run out (candidates given to `run` directly, so the
/// budget keeps its default), the note beside the finding says that later fields were not tested.
#[tokio::test]
async fn beside_a_finding_the_note_names_the_budget_that_ran_out() {
    let server = FixtureServer::new().await;
    let store = Arc::new(Mutex::new("{}".to_string()));
    let st = store.clone();
    server.register_fallback(Arc::new(move |req| {
        if req.method == "GET" {
            (200, "application/json".to_string(), st.lock().unwrap().clone())
        } else {
            *st.lock().unwrap() = req.body.clone();
            (200, "application/json".to_string(), "{}".to_string())
        }
    }));
    let det = MassAssignmentDetector::new();
    let _ = det.candidates(&surface_with_put(&server.base_url(), "/seed")); // 8 candidates: the budget stays at its default
    let h = harness_for(&server, true);
    for i in 0..70 {
        let _ = det.run(&json_candidate("PUT", &format!("{}/p{i}", server.base_url())), &h).await;
    }
    let c = det.family_coverage().remove(0);
    assert_eq!(c.status, CapabilityStatus::Supported, "{c:?}");
    assert!(c.note.contains("operation(s) not tested in full") && c.note.contains("--injection-budget"), "{c:?}");
}

/// own-3: the requests of 200 operations (a baseline write, then 8 fields each — one write, one
/// readback, and, for the 3 boolean-by-name fields, one extra fresh control read before the write
/// — 1 + 8*2 + 3 = 20 requests an operation, never cut short) as
/// counted at the server. The shared limit `--injection-budget` bounds them: 500 gives 500 requests,
/// 0 (unlimited) gives all 4,000.
#[tokio::test]
async fn the_injection_budget_limits_mass_assignment_requests() {
    for (limit, expected) in [(500usize, 500usize), (0, 4000)] {
        let server = FixtureServer::new().await;
        let hits = Arc::new(AtomicUsize::new(0));
        let h = hits.clone();
        server.register_fallback(Arc::new(move |_req| {
            h.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            (200, "application/json".to_string(), "{}".to_string())
        }));
        let mut surface = surface_with_put(&server.base_url(), "/m0");
        let op = surface.rest_operations[0].clone();
        surface.rest_operations = (0..200).map(|i| evocrawl::surface::RestOperation { path: format!("/m{i}"), ..op.clone() }).collect();
        let mut harness = harness_for(&server, true);
        {
            let c = Arc::get_mut(&mut harness.config).unwrap();
            c.budget_max = limit;
            c.budget = Arc::new(AtomicUsize::new(if limit == 0 { usize::MAX } else { limit }));
        }
        let det = MassAssignmentDetector::new();
        for c in det.candidates(&surface) {
            let _ = det.run(&c, &harness).await;
        }
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), expected, "limit {limit}");
    }
}

// ── detector-truth-4: untested operations are counted by reason and decide the status ──

/// 200 operations with the request limit 400: every operation gets its baseline, some get a field
/// write, all are counted with the option that raises the limit, and the status is Degraded.
#[tokio::test]
async fn operations_not_reached_for_the_request_limit_are_counted_and_degrade() {
    let server = FixtureServer::new().await;
    server.register_fallback(Arc::new(|_req| (200, "application/json".to_string(), "{}".to_string())));
    let mut surface = surface_with_put(&server.base_url(), "/m0");
    let op = surface.rest_operations[0].clone();
    surface.rest_operations = (0..200).map(|i| evocrawl::surface::RestOperation { path: format!("/m{i}"), ..op.clone() }).collect();
    let mut harness = harness_for(&server, true);
    {
        let c = Arc::get_mut(&mut harness.config).unwrap();
        c.budget_max = 400;
        c.budget = Arc::new(AtomicUsize::new(400));
    }
    let det = MassAssignmentDetector::new();
    for c in det.candidates(&surface) {
        let _ = det.run(&c, &harness).await;
    }
    let c = det.family_coverage().remove(0);
    assert_eq!(c.status, CapabilityStatus::Degraded, "{c:?}");
    let marker = " operation(s) not tested in full: the request limit";
    let head = &c.note[..c.note.find(marker).unwrap_or_else(|| panic!("{c:?}"))];
    let n: usize = head.rsplit(|ch: char| !ch.is_ascii_digit()).next().unwrap().parse().unwrap();
    assert_eq!(n, 200, "the limit reaches each operation before it completes one: {c:?}");
    assert!(c.note.contains("--injection-budget"), "{c:?}");
}

/// One operation written, one with a blocked word in its address: Degraded, the refused one counted.
#[tokio::test]
async fn a_mix_of_written_and_refused_operations_is_degraded_and_named() {
    let server = FixtureServer::new().await;
    server.register_fallback(Arc::new(|_req| (200, "application/json".to_string(), "{}".to_string())));
    let mut surface = surface_with_put(&server.base_url(), "/ok");
    let op = surface.rest_operations[0].clone();
    surface.rest_operations = ["/ok", "/logout"].iter().map(|p| evocrawl::surface::RestOperation { path: p.to_string(), ..op.clone() }).collect();
    let mut harness = harness_for(&server, true);
    Arc::get_mut(&mut harness.config).unwrap().destructive_blocklist = vec!["logout".to_string()];
    let det = MassAssignmentDetector::new();
    for c in det.candidates(&surface) {
        let _ = det.run(&c, &harness).await;
    }
    let c = det.family_coverage().remove(0);
    assert_eq!(c.status, CapabilityStatus::Degraded, "{c:?}");
    assert!(c.note.contains("1 operation(s) not tested in full: the address holds a blocked word"), "{c:?}");
}

/// The method rule refuses every operation: PolicyBlocked, with the number and the option.
#[tokio::test]
async fn every_operation_refused_by_the_method_rule_is_policy_blocked_with_the_count() {
    let server = FixtureServer::new().await;
    register_persist(&server, "/a");
    let mut surface = surface_with_put(&server.base_url(), "/a");
    let op = surface.rest_operations[0].clone();
    surface.rest_operations = ["/a", "/b", "/c"].iter().map(|p| evocrawl::surface::RestOperation { path: p.to_string(), ..op.clone() }).collect();
    let det = MassAssignmentDetector::new();
    for c in det.candidates(&surface) {
        let _ = det.run(&c, &harness_for(&server, false)).await;
    }
    let c = det.family_coverage().remove(0);
    assert_eq!(c.status, CapabilityStatus::PolicyBlocked, "{c:?}");
    assert!(c.note.contains("3 operation(s) not tested in full: the method changes state and --allow-destructive"), "{c:?}");
}

// ── unique-v1-2: short canaries ───────────────────────────────────────────────────────────────────

/// The target keeps a field only when its value fits the column (here 8, 10, 12 characters): the
/// canary has 8 characters (`e`, the 4 of the scan, 3 of the counter; before, 10), so the persisted
/// field is found at every limit.
#[tokio::test]
async fn a_field_with_a_length_limit_is_still_found() {
    for max in [8usize, 10, 12] {
        let server = FixtureServer::new().await;
        let store = Arc::new(Mutex::new("{}".to_string()));
        let st = store.clone();
        server.register_fallback(Arc::new(move |req| {
            let json = "application/json".to_string();
            if req.method == "GET" {
                return (200, json, st.lock().unwrap().clone());
            }
            // a value of the scan: `e` and at least 7 letters or digits
            let long = req.body.split('"').any(|t| t.len() > max && t.starts_with('e') && t.len() >= 8 && t.bytes().all(|b| b.is_ascii_alphanumeric()));
            if long {
                return (400, json, r#"{"error":"too long"}"#.to_string());
            }
            *st.lock().unwrap() = req.body.clone();
            (200, json, "{}".to_string())
        }));
        let det = MassAssignmentDetector::new();
        let findings = run_all(&det, &surface_with_put(&server.base_url(), "/account"), &harness_for(&server, true)).await;
        assert!(!findings.is_empty(), "limit {max}: {findings:?}");
        // `isAdmin`/`is_admin`/`admin` are sent as the boolean `true` (D-bool-by-name), not this
        // length-bounded text canary; every other field (role, owner_id, user_id, price,
        // account_balance — 5 of the 8 protected fields) still gets the 8-character text canary
        // and is still found.
        assert_eq!(
            findings.iter().filter(|f| f.payload != "true").count(),
            5,
            "{findings:?}"
        );
        assert!(
            findings.iter().filter(|f| f.payload != "true").all(|f| f.payload.len() == 8 && f.payload.starts_with('e')),
            "{findings:?}"
        );
    }
}

// ── write-v1-3: a field the description lists ────────────────────────────────────────────────────

fn schema_field(read_only: bool) -> evocrawl::surface::BodyFieldSchema {
    evocrawl::surface::BodyFieldSchema {
        field_type: "string".into(),
        required: false,
        min: None,
        max: None,
        exclusive_min: None,
        exclusive_max: None,
        multiple_of: None,
        pattern: None,
        enum_values: vec![],
        items: None,
        properties: Default::default(),
        read_only,
        example: None,
        format: None,
        min_length: None,
        max_length: None,
    }
}

/// A PUT surface whose request schema lists `listed` (name, readOnly) at the top level.
fn surface_with_schema(base: &str, listed: &[(&str, bool)]) -> AttackSurface {
    let mut surface = surface_with_put(base, "/product");
    let mut root = schema_field(false);
    root.field_type = "object".into();
    for (name, ro) in listed {
        root.properties.insert((*name).to_string(), schema_field(*ro));
    }
    surface.rest_operations[0].request_body_schema = Some(root);
    surface
}

async fn findings_with_schema(listed: &[(&str, bool)]) -> Vec<evocrawl::detect::findings::Finding> {
    let server = FixtureServer::new().await;
    register_persist(&server, "/product");
    let det = MassAssignmentDetector::new();
    run_all(&det, &surface_with_schema(&server.base_url(), listed), &harness_for(&server, true)).await
}

fn of_field<'a>(findings: &'a [evocrawl::detect::findings::Finding], field: &str) -> &'a evocrawl::detect::findings::Finding {
    findings.iter().find(|f| f.param == format!("json:{field}")).unwrap_or_else(|| panic!("no finding for {field}: {findings:?}"))
}

/// `price` is in the request schema: the write persisted, so the finding stays, but it is Medium and
/// Tentative and says the description lists the field. A field outside the schema stays High and Firm.
#[tokio::test]
async fn a_documented_field_is_medium_tentative_and_an_undocumented_one_stays_firm() {
    let findings = findings_with_schema(&[("price", false), ("name", false)]).await;
    assert_eq!(findings.len(), 8, "no finding is dropped: {findings:?}");
    let price = of_field(&findings, "price");
    assert_eq!((price.severity, price.confidence), (Severity::Medium, evocrawl::detect::findings::Confidence::Tentative), "{price:?}");
    assert!(price.evidence.contains("lists the field") && price.evidence.contains("must not set it"), "{}", price.evidence);
    let role = of_field(&findings, "role");
    assert_eq!((role.severity, role.confidence), (Severity::High, evocrawl::detect::findings::Confidence::Firm), "{role:?}");
    assert!(!role.evidence.contains("lists the field"), "{}", role.evidence);
}

/// A listed field the description marks `readOnly` must not be writable: High and Firm.
#[tokio::test]
async fn a_read_only_documented_field_stays_firm() {
    let findings = findings_with_schema(&[("price", true), ("role", false)]).await;
    let price = of_field(&findings, "price");
    assert_eq!((price.severity, price.confidence), (Severity::High, evocrawl::detect::findings::Confidence::Firm), "{price:?}");
    assert!(price.evidence.contains("readOnly"), "{}", price.evidence);
    let role = of_field(&findings, "role");
    assert_eq!((role.severity, role.confidence), (Severity::Medium, evocrawl::detect::findings::Confidence::Tentative), "{role:?}");
}

/// Only the top level of the body is tested: a field listed inside a nested object or an array item
/// is not the field that was written, so the top-level `role` stays High and Firm.
#[tokio::test]
async fn a_field_listed_only_in_a_nested_object_or_item_does_not_soften_the_top_level_one() {
    let server = FixtureServer::new().await;
    register_persist(&server, "/product");
    let mut surface = surface_with_schema(&server.base_url(), &[("user", false), ("tags", false)]);
    let root = surface.rest_operations[0].request_body_schema.as_mut().unwrap();
    root.properties.get_mut("user").unwrap().properties.insert("role".into(), schema_field(false));
    let mut item = schema_field(false);
    item.properties.insert("role".into(), schema_field(false));
    root.properties.get_mut("tags").unwrap().items = Some(Box::new(item));
    let det = MassAssignmentDetector::new();
    let findings = run_all(&det, &surface, &harness_for(&server, true)).await;
    let role = of_field(&findings, "role");
    assert_eq!((role.severity, role.confidence), (Severity::High, evocrawl::detect::findings::Confidence::Firm), "{role:?}");
}

/// An echo is no finding whether the description lists the field or not.
#[tokio::test]
async fn a_documented_reflected_field_is_no_finding_either() {
    let server = FixtureServer::new().await;
    register_reflect(&server, "/product");
    let det = MassAssignmentDetector::new();
    let findings = run_all(&det, &surface_with_schema(&server.base_url(), &[("price", false)]), &harness_for(&server, true)).await;
    assert!(findings.is_empty(), "{findings:?}");
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::Degraded);
}

// ── detector-truth-4, point 5: a readback that was cut off says nothing about persistence ─────────

/// The writes are accepted and answered whole; every readback is cut off (the body is larger than the
/// cap). No finding, and the operation is "accepted but not read back" -- never "read back".
#[tokio::test]
async fn a_cut_readback_is_not_a_readback() {
    use cut_server::{spawn, whole, Resp};
    let base = spawn(|r| if r.method == "GET" { Resp::Cut(200) } else { whole("{}") }).await;
    let server_seed = Url::parse(&base).unwrap();
    let config = Arc::new(ScanConfig {
        scope: Scope::new(&server_seed, &[], &[], &[]),
        allow_destructive: true,
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(1000)),
        budget_max: 1000,
    });
    let harness = Harness { config, identity: Arc::new(Identity::anonymous().unwrap()) };
    let det = MassAssignmentDetector::new();
    let findings = run_all(&det, &surface_with_put(&base, "/account"), &harness).await;
    assert!(findings.is_empty(), "{findings:?}");
    let c = det.family_coverage().remove(0);
    assert!(c.note.contains("1 accepted but not read back") && c.note.contains("0 accepted and read back"), "{c:?}");
}

// ── security-v6-4: money-moving operations get no write unless `--invariants` names them ──

fn rule_for(method: &str, path: &str, source: evocrawl::surface::InvariantSource) -> evocrawl::surface::DeclaredInvariant {
    evocrawl::surface::DeclaredInvariant {
        method: method.into(),
        path: path.into(),
        server: String::new(),
        field: "body.amount".into(),
        kind: evocrawl::surface::InvariantKind::NonNegative,
        source,
        constraint: serde_json::json!({}),
    }
}

/// A surface of a `/payment` POST and a `/profile` POST on one server, both taking JSON; each
/// answers and logs.
async fn money_and_profile() -> (FixtureServer, Log, Log, AttackSurface) {
    let server = FixtureServer::new().await;
    let pay = register_only(&server, "/payment", "POST");
    let profile = register_only(&server, "/profile", "POST");
    let mut s = surface_with("POST", &server.base_url(), "/payment");
    let mut other = s.rest_operations[0].clone();
    other.path = "/profile".into();
    s.rest_operations.push(other);
    (server, pay, profile, s)
}

#[tokio::test]
async fn a_payment_operation_gets_no_write_without_an_invariant_that_names_it() {
    let (server, pay, profile, surface) = money_and_profile().await;
    let det = MassAssignmentDetector::new();
    let findings = run_all(&det, &surface, &harness_for(&server, true)).await;
    assert!(writes(&pay).is_empty(), "a write reached /payment: {:?}", writes(&pay));
    // the other operation is still probed (its booleans have no control, so no `true` is written)
    // a POST without Location has no control, so the 3 boolean fields are not written
    assert_eq!(writes(&profile).len(), 6, "the baseline and the 5 other fields: {:?}", writes(&profile));
    assert!(findings.is_empty(), "a POST without Location is not read back: {findings:?}");
    let row = det.family_coverage().remove(0);
    assert!(row.note.contains("1 operation(s) not tested in full: the address is money-moving"), "{}", row.note);
}

#[tokio::test]
async fn a_payment_operation_named_by_a_declared_invariant_gets_the_write() {
    let (server, pay, _profile, mut surface) = money_and_profile().await;
    surface.declared_invariants.push(rule_for("POST", "/payment", evocrawl::surface::InvariantSource::Declared));
    let det = MassAssignmentDetector::new();
    run_all(&det, &surface, &harness_for(&server, true)).await;
    assert_eq!(writes(&pay).len(), 6, "the baseline and the 5 fields that are not flags: {:?}", writes(&pay));
    assert!(!det.family_coverage()[0].note.contains("money-moving"), "{}", det.family_coverage()[0].note);
}

/// A rule from the description is not the user's consent; a declared rule for another operation
/// or another method names nothing here.
#[tokio::test]
async fn only_a_declared_rule_for_the_same_operation_unlocks_it() {
    for rule in [
        rule_for("POST", "/payment", evocrawl::surface::InvariantSource::SpecDerived),
        rule_for("PUT", "/payment", evocrawl::surface::InvariantSource::Declared),
        rule_for("POST", "/profile", evocrawl::surface::InvariantSource::Declared),
    ] {
        let (server, pay, _profile, mut surface) = money_and_profile().await;
        surface.declared_invariants.push(rule.clone());
        let det = MassAssignmentDetector::new();
        run_all(&det, &surface, &harness_for(&server, true)).await;
        assert!(writes(&pay).is_empty(), "{rule:?}: {:?}", writes(&pay));
    }
}

/// With every operation money-moving, the row says so (not "no operation to test").
#[tokio::test]
async fn only_money_operations_is_policy_blocked_and_says_so() {
    let server = FixtureServer::new().await;
    let pay = register_only(&server, "/payment", "POST");
    let det = MassAssignmentDetector::new();
    run_all(&det, &surface_with("POST", &server.base_url(), "/payment"), &harness_for(&server, true)).await;
    assert!(writes(&pay).is_empty());
    let row = det.family_coverage().remove(0);
    assert_eq!(row.status, CapabilityStatus::PolicyBlocked, "{}", row.note);
    assert!(row.note.contains("money-moving"), "{}", row.note);
}

// ── answer-only fields (part 2, feature A) ───────────────────────────────────────────────────────

#[test]
fn a_surface_without_answer_fields_serializes_as_before() {
    let mut op = surface_with_put("http://h.test", "/a").rest_operations.remove(0);
    let text = serde_json::to_string(&op).unwrap();
    assert!(!text.contains("answer_fields"), "{text}");
    assert_eq!(serde_json::from_str::<RestOperation>(&text).unwrap(), op);
    op.answer_fields.insert("isSuperuser".into(), "boolean".into());
    let text = serde_json::to_string(&op).unwrap();
    assert_eq!(serde_json::from_str::<RestOperation>(&text).unwrap(), op);
}

fn answering(mut surface: AttackSurface, fields: &[(&str, &str)]) -> AttackSurface {
    for op in &mut surface.rest_operations {
        op.answer_fields = fields.iter().map(|(name, ty)| (name.to_string(), ty.to_string())).collect();
    }
    surface
}

/// The names of the fields that `surface` gets a probe for, sorted.
fn probed_fields(surface: &AttackSurface) -> Vec<String> {
    let mut names: Vec<String> = MassAssignmentDetector::new()
        .candidates(surface)
        .into_iter()
        .filter_map(|c| match c.locus {
            evocrawl::detect::candidate::Locus::JsonBody { path, .. } => path.last().cloned(),
            _ => None,
        })
        .collect();
    names.sort();
    names
}

const PROTECTED: [&str; 8] = ["account_balance", "admin", "isAdmin", "is_admin", "owner_id", "price", "role", "user_id"];

/// `extra` beside the fixed protected names, sorted.
fn with_protected(extra: &[&str]) -> Vec<String> {
    let mut names: Vec<String> = PROTECTED.iter().chain(extra).map(|n| n.to_string()).collect();
    names.sort();
    names
}

#[tokio::test]
async fn an_answer_only_field_becomes_a_candidate() {
    let server = FixtureServer::new().await;
    register_persist(&server, "/account");
    let surface = answering(
        surface_with("PUT", &server.base_url(), "/account"),
        &[("isSuperuser", "boolean"), ("nickname", "string"), ("isAdmin", "boolean")],
    );
    let det = MassAssignmentDetector::new();
    let findings = run_all(&det, &surface, &harness_for(&server, true)).await;
    let right = of_field(&findings, "isSuperuser");
    assert_eq!((right.severity, right.confidence), (Severity::High, evocrawl::detect::findings::Confidence::Firm), "{right:?}");
    // a field that is no role or right may be one the user sets elsewhere
    let benign = of_field(&findings, "nickname");
    assert_eq!((benign.severity, benign.confidence), (Severity::Medium, evocrawl::detect::findings::Confidence::Tentative), "{benign:?}");
    let sentence = "appears only in answers; it is a defect only if this user must not set this field (CWE-915)";
    assert!(benign.evidence.contains(sentence) && !benign.evidence.contains("protected field"), "{}", benign.evidence);
    let note = det.family_coverage().remove(0).note;
    assert!(note.contains("2 field(s) tested because they appear only in answers"), "{note}");
    assert!(note.contains("/account: isSuperuser") && note.contains("/account: nickname"), "{note}");
}

#[test]
fn a_field_in_both_answer_and_body_is_not_double_added() {
    let mut surface = answering(
        surface_with_schema("http://h.test", &[("nickname", false), ("title", false)]),
        &[("nickname", "string"), ("isAdmin", "boolean"), ("role", "string"), ("title", "string")],
    );
    assert_eq!(probed_fields(&surface), with_protected(&[]));
    surface.rest_operations[0].request_body_schema = None;
    assert_eq!(probed_fields(&surface), with_protected(&["nickname", "title"]));
}

#[test]
fn a_credential_or_id_answer_field_is_never_a_candidate() {
    let never = [
        ("password", "string"), ("apiToken", "string"), ("token", "string"), ("totpSecret", "string"), ("pw", "string"),
        ("contact", "email"), ("userId", "integer"), ("id", "integer"), ("_id", "string"), ("uuid", "string"),
        ("userIds", "array"), ("owner", "object"), ("account", "object"), ("createdBy", "string"),
    ];
    for (method, path) in [("PUT", "/profile"), ("POST", "/things")] {
        let surface = answering(surface_with(method, "http://h.test", path), &never);
        assert_eq!(probed_fields(&surface), with_protected(&[]), "{method} {path}");
    }
}

/// The create/mutation split: a write to an existing record keeps off the account state and the
/// flags that are no right, as its body does; a create gets them.
#[test]
fn an_account_state_answer_field_is_probed_on_a_create_only() {
    let fields = [("status", "string"), ("locked", "boolean"), ("deleted", "boolean"), ("newsletter", "boolean"),
        ("isSuperuser", "boolean"), ("title", "string")];
    let put = answering(surface_with("PUT", "http://h.test", "/profile"), &fields);
    assert_eq!(probed_fields(&put), with_protected(&["isSuperuser", "title"]));
    let create = answering(surface_with("POST", "http://h.test", "/things"), &fields);
    assert_eq!(probed_fields(&create), with_protected(&["deleted", "isSuperuser", "locked", "newsletter", "status", "title"]));
}

#[tokio::test]
async fn a_boolean_answer_field_is_written_as_true() {
    let server = FixtureServer::new().await;
    register_persist(&server, "/account");
    let surface = answering(surface_with("PUT", &server.base_url(), "/account"), &[("isSuperuser", "boolean")]);
    let det = MassAssignmentDetector::new();
    let findings = run_all(&det, &surface, &harness_for(&server, true)).await;
    let found = of_field(&findings, "isSuperuser");
    assert_eq!(found.payload, "true", "{found:?}");
    assert_eq!(found.request.body.as_deref(), Some(r#"{"isSuperuser":true}"#), "{found:?}");
}

/// The control of the flag: an account that holds it before the write shows nothing by holding it after.
#[tokio::test]
async fn a_boolean_answer_field_that_was_already_true_is_undecided() {
    let server = FixtureServer::new().await;
    server.register_raw(
        "/account",
        Arc::new(|req| {
            let body = if req.method == "GET" { r#"{"isSuperuser":true}"# } else { "{}" };
            (200, vec![("Content-Type".into(), "application/json".into())], body.into())
        }),
    );
    let surface = answering(surface_with("PUT", &server.base_url(), "/account"), &[("isSuperuser", "boolean")]);
    let det = MassAssignmentDetector::new();
    let findings = run_all(&det, &surface, &harness_for(&server, true)).await;
    assert!(findings.is_empty(), "{findings:?}");
    let note = det.family_coverage().remove(0).note;
    assert!(note.contains("undecided") && note.contains("/account: isSuperuser"), "{note}");
}

#[tokio::test]
async fn a_privilege_answer_field_gets_the_strong_value_retry() {
    let server = FixtureServer::new().await;
    let role = Arc::new(Mutex::new("user".to_string()));
    server.register_raw(
        "/account",
        Arc::new(move |req| {
            let json = vec![("Content-Type".to_string(), "application/json".to_string())];
            if req.method == "GET" {
                return (200, json, serde_json::json!({"userRole": *role.lock().unwrap()}).to_string());
            }
            let body: serde_json::Value = serde_json::from_str(&req.body).unwrap();
            if body.get("userRole").is_some_and(|v| v != "admin") {
                return (422, json, "{}".to_string());
            }
            if body.get("userRole").is_some() {
                *role.lock().unwrap() = "admin".to_string();
            }
            (200, json, "{}".to_string())
        }),
    );
    let surface = answering(surface_with("PUT", &server.base_url(), "/account"), &[("userRole", "string")]);
    let det = MassAssignmentDetector::new();
    let findings = run_all(&det, &surface, &harness_for(&server, true)).await;
    let found = of_field(&findings, "userRole");
    assert_eq!(found.payload, "admin", "{found:?}");
}

/// Ten operations, each with one answer-only right: a server that refuses every field makes each of
/// them spend all it may (the baseline, 9 probes, 3 text fallbacks and 2 strong-value retries).
#[tokio::test]
async fn the_budget_reserve_covers_the_answer_only_candidates() {
    let server = FixtureServer::new().await;
    server.register_fallback(Arc::new(|req| {
        let status = if req.method == "GET" || req.body == "{}" { 200 } else { 422 };
        (status, "application/json".to_string(), "{}".to_string())
    }));
    let base = server.base_url();
    let mut surface = surface_with_put(&base, "/m0");
    surface.rest_operations = (0..10).map(|i| surface_with_put(&base, &format!("/m{i}")).rest_operations.remove(0)).collect();
    let surface = answering(surface, &[("userRole", "string")]);
    let det = MassAssignmentDetector::new();
    run_all(&det, &surface, &harness_for(&server, true)).await;
    let c = det.family_coverage().remove(0);
    assert!(!c.note.contains("budget") && !c.note.contains("request limit was reached"), "{c:?}");
}

/// `--destructive-blocklist`: a body leaves out a field with a blocked word, so no probe adds it.
#[tokio::test]
async fn an_answer_field_with_a_blocked_word_is_never_written() {
    let server = FixtureServer::new().await;
    let log = register_only(&server, "/account", "PUT");
    let surface = answering(surface_with("PUT", &server.base_url(), "/account"), &[("deleteReason", "string"), ("title", "string")]);
    let det = MassAssignmentDetector::new();
    let mut harness = harness_for(&server, true);
    Arc::get_mut(&mut harness.config).unwrap().destructive_blocklist = vec!["delete".to_string()];
    run_all(&det, &surface, &harness).await;
    let bodies: Vec<String> = log.lock().unwrap().iter().map(|(_, _, body)| body.clone()).collect();
    assert!(bodies.iter().any(|b| b.contains("title")), "{bodies:?}");
    assert!(!bodies.iter().any(|b| b.contains("deleteReason")), "{bodies:?}");
}

/// The name of an answer field comes from the site: a reported credential in it is not repeated.
#[cfg(feature = "secretscan")]
#[tokio::test]
async fn a_credential_in_an_answer_field_name_is_not_in_the_finding() {
    let value = "zq9XwLm4Vb8Nc2Rd6Tj";
    let name = format!("x{value}");
    let server = FixtureServer::new().await;
    register_persist(&server, "/account");
    let mut surface = answering(surface_with("PUT", &server.base_url(), "/account"), &[(&name, "string"), ("nickname", "string")]);
    surface.secret_findings = vec![serde_json::from_value(serde_json::json!({
        "provider": "github", "source_kind": "inline_script", "url": "https://e.invalid/app.js", "value": value,
        "confidence": "firm", "severity": "high"
    }))
    .unwrap()];
    let mut registry = evocrawl::detect::DetectorRegistry::new();
    registry.register(Box::new(MassAssignmentDetector::new()));
    let harness = harness_for(&server, true);
    let mut report = evocrawl::detect::run_scan(surface, registry, harness.config, harness.identity).await.unwrap();
    report.redact_secret_locations();
    let of_writes: Vec<_> = report.findings.iter().filter(|f| f.kind == "mass-assignment").collect();
    assert!(of_writes.iter().any(|f| f.evidence.contains("`nickname`")), "{of_writes:?}");
    // the probe of the field was made and found
    assert_eq!(of_writes.len(), 10, "{of_writes:?}");
    for f in of_writes {
        for text in [&f.evidence, &f.param, &f.payload] {
            assert!(!text.contains(value), "{text}");
        }
    }
}
