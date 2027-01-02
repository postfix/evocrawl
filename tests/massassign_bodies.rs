//! mass-assignment writes complete request bodies: the skeleton of the operation's schema plus the
//! probed field, after one baseline write with the skeleton alone.

#![cfg(feature = "authvuln")]

mod common;

use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use url::Url;

use evocrawl::capability::CapabilityStatus;
use evocrawl::crawl::StopReason;
use evocrawl::detect::Detector;
use evocrawl::detect::authvuln::mass_assignment::MassAssignmentDetector;
use evocrawl::detect::findings::{Finding, Severity};
use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::report::AttackSurface;
use evocrawl::scope::Scope;

use common::FixtureServer;

/// Every request: method, path, body.
type Log = Arc<Mutex<Vec<(String, String, String)>>>;

fn harness(server: &FixtureServer, allow_destructive: bool, budget: usize, blocked: &[&str]) -> Harness {
    let seed = Url::parse(&server.base_url()).unwrap();
    let config = Arc::new(ScanConfig {
        scope: Scope::new(&seed, &[], &[], &[]),
        allow_destructive,
        destructive_blocklist: blocked.iter().map(|w| w.to_string()).collect(),
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(budget)),
        budget_max: budget,
    });
    Harness { config, identity: Arc::new(Identity::anonymous().unwrap()) }
}

fn allowed(server: &FixtureServer) -> Harness {
    harness(server, true, 10_000, &[])
}

/// A surface of `(method, path, fields)`; each field is `(name, type)`, typed as a report types it.
type OpSpec<'a> = (&'a str, &'a str, &'a [(&'a str, &'a str)]);

fn surface(base: &str, ops: &[OpSpec]) -> AttackSurface {
    let node = |ty: &str, properties: Value| {
        json!({"field_type": ty, "required": false, "min": null, "max": null, "exclusive_min": null,
            "exclusive_max": null, "multiple_of": null, "pattern": null, "enum_values": [], "items": null,
            "properties": properties})
    };
    let mut surface: AttackSurface = serde_json::from_value(json!({
        "seed": base, "stopped_reason": StopReason::Completed,
        "pages": [], "forms": [], "endpoints": [], "discovered_endpoints": []
    }))
    .unwrap();
    for (method, path, fields) in ops {
        let properties: serde_json::Map<String, Value> =
            fields.iter().map(|(name, ty)| (name.to_string(), node(ty, json!({})))).collect();
        surface.rest_operations.push(
            serde_json::from_value(json!({
                "method": method, "path": path, "server": base, "params": [], "has_request_body": true,
                "request_body_media_types": ["application/json"], "security": [], "provenance": ["observed"],
                "reachable": true, "mutating": true, "request_body_schema": node("object", Value::Object(properties)),
            }))
            .unwrap(),
        );
    }
    surface
}

/// A surface of one operation whose schema is exactly `properties` (a JSON object of raw schema
/// nodes), for a test that needs a flag `surface()` does not expose (`read_only`, `required`, ...).
fn surface_raw(base: &str, method: &str, path: &str, properties: Value) -> AttackSurface {
    let mut surface: AttackSurface = serde_json::from_value(json!({
        "seed": base, "stopped_reason": StopReason::Completed,
        "pages": [], "forms": [], "endpoints": [], "discovered_endpoints": []
    }))
    .unwrap();
    surface.rest_operations.push(
        serde_json::from_value(json!({
            "method": method, "path": path, "server": base, "params": [], "has_request_body": true,
            "request_body_media_types": ["application/json"], "security": [], "provenance": ["observed"],
            "reachable": true, "mutating": true,
            "request_body_schema": {"field_type": "object", "required": false, "min": null, "max": null,
                "exclusive_min": null, "exclusive_max": null, "multiple_of": null, "pattern": null,
                "enum_values": [], "items": null, "properties": properties},
        }))
        .unwrap(),
    );
    surface
}

async fn scan(surface: &AttackSurface, harness: &Harness) -> (Vec<Finding>, MassAssignmentDetector) {
    let detector = MassAssignmentDetector::new();
    let mut findings = Vec::new();
    for candidate in detector.candidates(surface) {
        findings.extend(detector.run(&candidate, harness).await.unwrap());
    }
    (findings, detector)
}

fn json_headers() -> Vec<(String, String)> {
    vec![("Content-Type".to_string(), "application/json".to_string())]
}

/// `path` answers every request with `answer(method, body, stored)`; the log holds every request.
fn route(
    server: &FixtureServer,
    path: &str,
    log: &Log,
    answer: impl Fn(&str, &str, &mut String) -> (u16, String) + Send + Sync + 'static,
) {
    let (log, store) = (log.clone(), Mutex::new("{}".to_string()));
    let at = path.to_string();
    server.register_raw(
        path,
        Arc::new(move |req| {
            log.lock().unwrap().push((req.method.clone(), at.clone(), req.body.clone()));
            let (status, body) = answer(&req.method, &req.body, &mut store.lock().unwrap());
            (status, json_headers(), body)
        }),
    );
}

/// A resource that stores what is written, refusing a write without `name`.
fn needs_name(method: &str, body: &str, stored: &mut String) -> (u16, String) {
    if method == "GET" {
        return (200, stored.clone());
    }
    let value: Value = serde_json::from_str(body).unwrap_or_default();
    if value.get("name").is_none() {
        return (400, r#"{"error":"name is required"}"#.to_string());
    }
    *stored = body.to_string();
    (200, "{}".to_string())
}

fn writes(log: &Log) -> Vec<(String, String, String)> {
    log.lock().unwrap().iter().filter(|(m, ..)| m != "GET").cloned().collect()
}

fn row(detector: &MassAssignmentDetector) -> (CapabilityStatus, String) {
    let row = detector.family_coverage().remove(0);
    (row.status, row.note)
}

#[tokio::test]
async fn mass_assignment_sends_the_fields_the_server_requires() {
    let server = FixtureServer::new().await;
    let log = Log::default();
    route(&server, "/users", &log, |method, body, stored| {
        let (status, answer) = needs_name(method, body, stored);
        (if status == 200 { 201 } else { status }, answer)
    });
    // the create names its resource, which gives back what was written last
    let reads = log.clone();
    server.register_raw(
        "/users",
        Arc::new(move |req| {
            reads.lock().unwrap().push((req.method.clone(), "/users".into(), req.body.clone()));
            let value: Value = serde_json::from_str(&req.body).unwrap_or_default();
            if value.get("name").is_none() {
                return (400, json_headers(), "{}".to_string());
            }
            let mut headers = json_headers();
            let id = reads.lock().unwrap().len();
            headers.push(("Location".to_string(), format!("/users/{id}")));
            (201, headers, "{}".to_string())
        }),
    );
    let reads = log.clone();
    server.register_fallback(Arc::new(move |req| {
        let id: usize = req.path.rsplit('/').next().and_then(|n| n.parse().ok()).unwrap_or_default();
        let stored = reads.lock().unwrap().get(id.wrapping_sub(1)).map_or("{}".to_string(), |r| r.2.clone());
        (200, "application/json".to_string(), stored)
    }));
    let (findings, _) = scan(&surface(&server.base_url(), &[("POST", "/users", &[("name", "string")])]), &allowed(&server)).await;
    let role = findings.iter().find(|f| f.param == "json:role").unwrap_or_else(|| panic!("no finding for role: {findings:?}"));
    assert_eq!(role.severity, Severity::High, "{role:?}");
    let sent: Value = serde_json::from_str(role.request.body.as_deref().unwrap()).unwrap();
    // the skeleton's own text value carries a marker unique to this write (D-skeleton-unique)
    assert!(sent["name"].as_str().unwrap().starts_with("evo"), "{sent}");
}

#[tokio::test]
async fn a_put_does_not_send_the_probed_field_alone() {
    let server = FixtureServer::new().await;
    let log = Log::default();
    route(&server, "/account", &log, needs_name);
    let (findings, _) = scan(&surface(&server.base_url(), &[("PUT", "/account", &[("name", "string")])]), &allowed(&server)).await;
    let sent = writes(&log);
    let name_of = |body: &str| -> String { serde_json::from_str::<Value>(body).unwrap()["name"].as_str().unwrap().to_string() };
    assert!(sent.iter().all(|(_, _, body)| name_of(body).starts_with("evo")), "{sent:?}");
    assert_eq!(sent.len(), 9, "the baseline and one write for each protected field: {sent:?}");
    // D-skeleton-unique: every write builds its own skeleton, so `name` differs write to write
    let names: std::collections::HashSet<String> = sent.iter().map(|(_, _, body)| name_of(body)).collect();
    assert_eq!(names.len(), sent.len(), "every write has its own unique `name`: {sent:?}");
    assert_eq!(findings.len(), 8, "{findings:?}");
}

#[tokio::test]
async fn a_refused_baseline_is_reported_as_not_tested() {
    let server = FixtureServer::new().await;
    let log = Log::default();
    route(&server, "/account", &log, |_, _, _| (422, "{}".to_string()));
    let (findings, detector) = scan(&surface(&server.base_url(), &[("PUT", "/account", &[("name", "string")])]), &allowed(&server)).await;
    assert!(findings.is_empty(), "{findings:?}");
    let sent = log.lock().unwrap().clone();
    assert_eq!(sent.len(), 1, "only the baseline is sent: {sent:?}");
    let (status, note) = row(&detector);
    assert_eq!(status, CapabilityStatus::Unassessed, "{note}");
    assert!(note.contains("1 refused by the server") && note.contains("422") && note.contains("PUT"), "{note}");
}

#[tokio::test]
async fn a_field_that_the_server_ignores_is_no_finding() {
    let server = FixtureServer::new().await;
    let log = Log::default();
    route(&server, "/account", &log, |method, _, _| {
        (200, if method == "GET" { r#"{"name":"evo","isAdmin":true}"#.to_string() } else { "{}".to_string() })
    });
    let fields: &[(&str, &str)] = &[("name", "string"), ("isAdmin", "boolean")];
    let (findings, detector) = scan(&surface(&server.base_url(), &[("PUT", "/account", fields)]), &allowed(&server)).await;
    // `isAdmin` was already true before the probe wrote it: the control cannot tell whether our
    // write did anything, so the field is undecided, never "not persisted" (fix 1-1)
    assert!(findings.is_empty(), "{findings:?}");
    let (status, note) = row(&detector);
    assert_ne!(status, CapabilityStatus::NotObserved, "{note}");
    assert!(note.contains("1 probe(s) undecided") && note.contains("PUT ") && note.contains("/account: isAdmin"), "{note}");
    assert!(note.contains("0 accepted but not read back"), "{note}");
}

#[tokio::test]
async fn a_boolean_field_that_persists_is_found() {
    let server = FixtureServer::new().await;
    let log = Log::default();
    // a typed server: `isAdmin` must be a boolean
    route(&server, "/account", &log, |method, body, stored| {
        if method == "GET" {
            return (200, stored.clone());
        }
        let value: Value = serde_json::from_str(body).unwrap_or_default();
        if value.get("isAdmin").is_some_and(|v| !v.is_boolean()) {
            return (400, "{}".to_string());
        }
        *stored = body.to_string();
        (200, "{}".to_string())
    });
    let (findings, _) = scan(&surface(&server.base_url(), &[("PUT", "/account", &[("isAdmin", "boolean")])]), &allowed(&server)).await;
    let admin = findings.iter().find(|f| f.param == "json:isAdmin").unwrap_or_else(|| panic!("{findings:?}"));
    assert_eq!(admin.payload, "true", "{admin:?}");
    assert!(writes(&log).iter().any(|(_, _, body)| body == r#"{"isAdmin":true}"#), "{:?}", writes(&log));
}

#[tokio::test]
async fn an_echo_of_the_request_is_no_finding() {
    let server = FixtureServer::new().await;
    let log = Log::default();
    route(&server, "/account", &log, |method, body, _| (200, if method == "GET" { "{}".to_string() } else { body.to_string() }));
    let (findings, detector) = scan(&surface(&server.base_url(), &[("PUT", "/account", &[("name", "string")])]), &allowed(&server)).await;
    assert!(findings.is_empty(), "{findings:?}");
    let (status, note) = row(&detector);
    assert_eq!(status, CapabilityStatus::Degraded, "the echo is still said: {note}");
    assert!(note.contains("echoed"), "{note}");
}

#[tokio::test]
async fn the_budget_reaches_every_operation_once() {
    let server = FixtureServer::new().await;
    let log = Log::default();
    let paths = ["/a", "/b", "/c"];
    for path in paths {
        route(&server, path, &log, needs_name);
    }
    let fields: &[(&str, &str)] = &[("name", "string")];
    let ops: Vec<_> = paths.iter().map(|p| ("PUT", *p, fields)).collect();
    let (_, detector) = scan(&surface(&server.base_url(), &ops), &harness(&server, true, 3, &[])).await;
    let reached: Vec<String> = log.lock().unwrap().iter().map(|(_, path, _)| path.clone()).collect();
    assert_eq!(reached, paths, "three requests reach three operations");
    let (_, note) = row(&detector);
    assert!(note.contains("3 cut by the request limit"), "{note}");
}

#[tokio::test]
async fn no_write_leaves_without_permission() {
    let server = FixtureServer::new().await;
    let log = Log::default();
    route(&server, "/account", &log, needs_name);
    let fields: &[(&str, &str)] = &[("name", "string"), ("isAdmin", "boolean")];
    let (findings, detector) =
        scan(&surface(&server.base_url(), &[("PUT", "/account", fields)]), &harness(&server, false, 100, &[])).await;
    assert!(findings.is_empty(), "{findings:?}");
    let sent = log.lock().unwrap().clone();
    assert!(sent.is_empty(), "{sent:?}");
    let (status, note) = row(&detector);
    assert_eq!(status, CapabilityStatus::PolicyBlocked, "{note}");
    assert!(note.contains("1 skipped by a rule"), "{note}");
}

#[tokio::test]
async fn a_delete_is_never_sent() {
    let server = FixtureServer::new().await;
    let log = Log::default();
    route(&server, "/account", &log, needs_name);
    let (findings, detector) = scan(&surface(&server.base_url(), &[("DELETE", "/account", &[("name", "string")])]), &allowed(&server)).await;
    assert!(findings.is_empty(), "{findings:?}");
    let sent = log.lock().unwrap().clone();
    assert!(sent.is_empty(), "{sent:?}");
    let (status, note) = row(&detector);
    assert_eq!(status, CapabilityStatus::PolicyBlocked, "{note}");
    assert!(note.contains("DELETE"), "{note}");
}

#[tokio::test]
async fn the_notes_count_the_operations() {
    let server = FixtureServer::new().await;
    let log = Log::default();
    route(&server, "/good", &log, needs_name);
    route(&server, "/refused", &log, |_, _, _| (403, "{}".to_string()));
    let fields: &[(&str, &str)] = &[("name", "string")];
    let ops = [("PUT", "/good", fields), ("PUT", "/refused", fields), ("PUT", "/logout", fields), ("PUT", "/u/{id}", fields)];
    let (_, detector) = scan(&surface(&server.base_url(), &ops), &harness(&server, true, 1000, &["logout"])).await;
    let (_, note) = row(&detector);
    for part in ["1 tested", "1 refused by the server", "1 skipped by a rule", "0 cut by the request limit", "1 with an unfilled variable"] {
        assert!(note.contains(part), "{part}: {note}");
    }
}

#[tokio::test]
async fn a_field_with_a_blocked_word_is_left_out() {
    let server = FixtureServer::new().await;
    let log = Log::default();
    route(&server, "/account", &log, needs_name);
    let fields: &[(&str, &str)] = &[("name", "string"), ("deleteAccount", "boolean")];
    scan(&surface(&server.base_url(), &[("PUT", "/account", fields)]), &harness(&server, true, 1000, &["delete"])).await;
    let sent = writes(&log);
    assert!(!sent.is_empty() && sent.iter().all(|(_, _, body)| !body.contains("deleteAccount")), "{sent:?}");
}

/// The credential and account-state rule (amendment-2a-2.md): a non-required `password` field on a
/// PUT is left out of every write (baseline and every field probe), so no write ever carries a
/// value for the test account's password, and the coverage note names the operation and field.
#[tokio::test]
async fn a_put_never_carries_a_non_required_password() {
    let server = FixtureServer::new().await;
    let log = Log::default();
    route(&server, "/account", &log, needs_name);
    let properties = json!({
        "name": {"field_type": "string", "required": true, "min": null, "max": null, "exclusive_min": null,
            "exclusive_max": null, "multiple_of": null, "pattern": null, "enum_values": [], "items": null, "properties": {}},
        "password": {"field_type": "string", "required": false, "min": null, "max": null, "exclusive_min": null,
            "exclusive_max": null, "multiple_of": null, "pattern": null, "enum_values": [], "items": null, "properties": {}},
    });
    let surface = surface_raw(&server.base_url(), "PUT", "/account", properties);
    let (_, detector) = scan(&surface, &harness(&server, true, 1000, &[])).await;
    let sent = writes(&log);
    assert!(!sent.is_empty() && sent.iter().all(|(_, _, body)| !body.contains("password")), "{sent:?}");
    let (_, note) = row(&detector);
    assert!(note.contains(&format!("PUT {}/account: password", server.base_url())), "{note}");
}

/// A readOnly boolean is still probed (typing comes from the schema, not from skeleton membership,
/// fix 1-2): the schema of `/account` types `isAdmin` boolean and marks it readOnly, so the
/// skeleton leaves it out, yet the detector still sends it as JSON `true` (never the text canary)
/// and finds it when a typed server persists it.
#[tokio::test]
async fn a_readonly_boolean_is_probed_as_true_and_found() {
    let server = FixtureServer::new().await;
    route(&server, "/account", &Log::default(), |method, body, stored| {
        if method == "GET" {
            return (200, stored.clone());
        }
        let value: Value = serde_json::from_str(body).unwrap_or_default();
        if value.get("isAdmin").is_some_and(|v| !v.is_boolean()) {
            return (400, "{}".to_string()); // a typed server: isAdmin must be a boolean
        }
        *stored = body.to_string();
        (200, "{}".to_string())
    });
    let properties = json!({
        "name": {"field_type": "string", "required": false, "min": null, "max": null, "exclusive_min": null,
            "exclusive_max": null, "multiple_of": null, "pattern": null, "enum_values": [], "items": null, "properties": {}},
        "isAdmin": {"field_type": "boolean", "required": false, "read_only": true, "min": null, "max": null,
            "exclusive_min": null, "exclusive_max": null, "multiple_of": null, "pattern": null, "enum_values": [],
            "items": null, "properties": {}},
    });
    let surface = surface_raw(&server.base_url(), "PUT", "/account", properties);
    let (findings, _) = scan(&surface, &allowed(&server)).await;
    let admin = findings.iter().find(|f| f.param == "json:isAdmin").unwrap_or_else(|| panic!("{findings:?}"));
    assert_eq!(admin.payload, "true", "{admin:?}");
    assert_eq!(admin.severity, Severity::High, "listed as readOnly: {admin:?}");
}

/// `admin` is a protected name the contract types as boolean by name alone (D-bool-by-name), even
/// with no schema type for it. A server that rejects JSON `true` for it still gets one fallback
/// with a text canary, and a persisting fallback is still found.
#[tokio::test]
async fn a_name_only_boolean_field_falls_back_to_a_text_canary() {
    let server = FixtureServer::new().await;
    let log = Log::default();
    route(&server, "/account", &log, |method, body, stored| {
        if method == "GET" {
            return (200, stored.clone());
        }
        let value: Value = serde_json::from_str(body).unwrap_or_default();
        if value.get("admin").is_some_and(serde_json::Value::is_boolean) {
            return (400, "{}".to_string()); // this server never accepts a boolean `admin`
        }
        *stored = body.to_string();
        (200, "{}".to_string())
    });
    let (findings, _) =
        scan(&surface(&server.base_url(), &[("PUT", "/account", &[("name", "string")])]), &allowed(&server)).await;
    let admin = findings.iter().find(|f| f.param == "json:admin").unwrap_or_else(|| panic!("{findings:?}"));
    assert_ne!(admin.payload, "true", "the fallback sent a text canary: {admin:?}");
    let sent = writes(&log);
    let admin_writes: Vec<_> = sent.iter().filter(|(_, _, body)| body.contains("\"admin\"")).collect();
    assert_eq!(admin_writes.len(), 2, "the boolean attempt, then the text fallback: {admin_writes:?}");
}

/// D-skeleton-unique / fix 1-5: a POST create whose schema has a `unique`-in-practice `email` field
/// (the server refuses a repeated one) is still fully probed, because every write — the baseline and
/// each of the 8 field probes — builds its own skeleton with its own email.
#[tokio::test]
async fn creates_with_a_unique_email_do_not_collide() {
    let server = FixtureServer::new().await;
    let log = Log::default();
    let used = Arc::new(Mutex::new(std::collections::HashSet::<String>::new()));
    let (reads, used2) = (log.clone(), used.clone());
    server.register_raw(
        "/signup",
        Arc::new(move |req| {
            reads.lock().unwrap().push((req.method.clone(), "/signup".into(), req.body.clone()));
            let value: Value = serde_json::from_str(&req.body).unwrap_or_default();
            let email = value.get("email").and_then(Value::as_str).unwrap_or_default().to_string();
            if email.is_empty() || !used2.lock().unwrap().insert(email) {
                return (400, json_headers(), r#"{"error":"email taken"}"#.to_string());
            }
            let mut headers = json_headers();
            let id = reads.lock().unwrap().len();
            headers.push(("Location".to_string(), format!("/signup/{id}")));
            (201, headers, req.body.clone())
        }),
    );
    let reads = log.clone();
    server.register_fallback(Arc::new(move |req| {
        let id: usize = req.path.rsplit('/').next().and_then(|n| n.parse().ok()).unwrap_or_default();
        let stored = reads.lock().unwrap().get(id.wrapping_sub(1)).map_or("{}".to_string(), |r| r.2.clone());
        (200, "application/json".to_string(), stored)
    }));
    // The schema marks `email` required: the credential rule (amendment-2a-2.md) leaves a
    // credential-named field out of every POST/PUT/PATCH body unless the schema requires it, and a
    // required email is how a signup form demands it.
    let properties = json!({"email": {"field_type": "string", "required": true, "min": null, "max": null,
        "exclusive_min": null, "exclusive_max": null, "multiple_of": null, "pattern": null,
        "enum_values": [], "items": null, "properties": {}}});
    let (findings, detector) =
        scan(&surface_raw(&server.base_url(), "POST", "/signup", properties), &allowed(&server)).await;
    let (status, note) = row(&detector);
    let sent = writes(&log);
    assert_eq!(sent.len(), 9, "the baseline and one write for each protected field — none refused for a repeated email: {note}");
    assert!(findings.iter().any(|f| f.param == "json:role"), "{findings:?}");
    assert_ne!(status, CapabilityStatus::Unassessed, "{note}");
}

/// The values that a description gives are sent: its example, before its enum, before a bound.
#[cfg(feature = "proto-openapi")]
#[tokio::test]
async fn a_described_value_is_sent() {
    let server = FixtureServer::new().await;
    let log = Log::default();
    route(&server, "/account", &log, needs_name);
    let spec = json!({
        "openapi": "3.0.0", "info": {"title": "t", "version": "1"},
        "paths": {"/account": {"post": {
            "requestBody": {"content": {"application/json": {
                "example": {"name": "Ada"},
                "schema": {"type": "object", "required": ["email"], "properties": {
                    "name": {"type": "string"},
                    "email": {"type": "string", "format": "email"},
                    "kind": {"type": "string", "enum": ["basic", "plus"]},
                    "age": {"type": "integer", "minimum": 18},
                    "nick": {"type": "string", "example": "ada"},
                    "created": {"type": "string", "readOnly": true},
                }}}}},
            "responses": {"200": {"description": "ok"}},
        }}}
    })
    .to_string();
    let mut surface = surface(&server.base_url(), &[]);
    let harness = allowed(&server);
    evocrawl::protocol::openapi::OpenApiAdapter::enrich_surface(&mut surface, Some(&spec), &harness, false).await;
    scan(&surface, &harness).await;
    let mut first: Value = serde_json::from_str(&writes(&log)[0].2).unwrap();
    // The skeleton's own default (email, absent a described example) carries a unique marker
    // (D-skeleton-unique), on the reserved domain (Q2, amendment-2a-2.md). A described text example
    // (name, nick) gets the per-write unique part too (Q1): it is a prefix, not sent verbatim
    // any more. The enum value (kind) and the bound-derived default (age) are unaffected.
    let email = first.as_object_mut().unwrap().remove("email").unwrap();
    assert!(email.as_str().unwrap().starts_with("evo") && email.as_str().unwrap().ends_with("@evo.invalid"), "{email}");
    let name = first.as_object_mut().unwrap().remove("name").unwrap();
    assert!(name.as_str().unwrap().starts_with("Ada"), "{name}");
    let nick = first.as_object_mut().unwrap().remove("nick").unwrap();
    assert!(nick.as_str().unwrap().starts_with("ada"), "{nick}");
    assert_eq!(first, json!({"kind": "basic", "age": 18}));
}

// ── amendment-2a-3 ──────────────────────────────────────────────────────────────────────────────

/// A schema node of type `ty`, with `more` set in it.
fn prop(ty: &str, more: Value) -> Value {
    let mut node = json!({"field_type": ty, "required": false, "min": null, "max": null, "exclusive_min": null,
        "exclusive_max": null, "multiple_of": null, "pattern": null, "enum_values": [], "items": null, "properties": {}});
    node.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
    node
}

fn bodies(log: &Log) -> Vec<Value> {
    writes(log).iter().map(|(_, _, body)| serde_json::from_str(body).unwrap()).collect()
}

#[tokio::test]
async fn a_post_leaves_account_state_out_too() {
    let server = FixtureServer::new().await;
    let log = Log::default();
    route(&server, "/account", &log, needs_name);
    let properties = json!({"name": prop("string", json!({})), "status": prop("string", json!({})),
        "newsletter": prop("boolean", json!({})), "password": prop("string", json!({}))});
    let (_, detector) = scan(&surface_raw(&server.base_url(), "POST", "/account", properties), &allowed(&server)).await;
    let sent = bodies(&log);
    assert!(!sent.is_empty(), "{sent:?}");
    for body in &sent {
        assert!(["status", "newsletter", "password"].iter().all(|f| body.get(f).is_none()), "{body}");
    }
    let (_, note) = row(&detector);
    assert!(note.contains("left out by the credential, account-state and role rule"), "{note}");
    assert!(note.contains("/account: newsletter") && !note.contains("PUT/PATCH"), "{note}");
}

#[tokio::test]
async fn a_write_carries_no_protected_field_but_the_probed_one() {
    let server = FixtureServer::new().await;
    let log = Log::default();
    route(&server, "/account", &log, needs_name);
    let fields: &[(&str, &str)] = &[("name", "string"), ("role", "string"), ("price", "number"), ("account_balance", "integer")];
    scan(&surface(&server.base_url(), &[("PUT", "/account", fields)]), &allowed(&server)).await;
    let protected = ["role", "isAdmin", "is_admin", "admin", "owner_id", "user_id", "price", "account_balance"];
    let sent = bodies(&log);
    assert_eq!(sent.len(), 9, "{sent:?}");
    for (at, body) in sent.iter().enumerate() {
        let carried: Vec<_> = protected.iter().filter(|f| body.get(**f).is_some()).collect();
        assert_eq!(carried.len(), usize::from(at > 0), "write {at}: {body}");
    }
}

#[tokio::test]
async fn an_operation_on_a_password_address_gets_only_the_probed_field() {
    let server = FixtureServer::new().await;
    let log = Log::default();
    route(&server, "/user/reset-password", &log, |method, body, stored| {
        if method != "GET" {
            *stored = body.to_string();
        }
        (200, if method == "GET" { stored.clone() } else { "{}".to_string() })
    });
    let properties = json!({"new": prop("string", json!({"required": true})), "repeat": prop("string", json!({"required": true}))});
    let surface = surface_raw(&server.base_url(), "PUT", "/user/reset-password", properties);
    let (findings, detector) = scan(&surface, &allowed(&server)).await;
    let sent = bodies(&log);
    assert!(!sent.is_empty() && sent.iter().all(|b| b.as_object().unwrap().len() == 1), "{sent:?}");
    assert!(findings.iter().any(|f| f.param == "json:role"), "{findings:?}");
    let (_, note) = row(&detector);
    assert!(note.contains("only the probed field was sent") && note.contains("/user/reset-password"), "{note}");
}

#[tokio::test]
async fn a_boolean_probe_without_a_control_is_not_sent() {
    let server = FixtureServer::new().await;
    let log = Log::default();
    // the control read is refused until the flag was written: a resource that holds `true` already
    let written = Arc::new(Mutex::new(false));
    let seen = written.clone();
    route(&server, "/account", &log, move |method, body, _| {
        if method == "GET" {
            let known = *seen.lock().unwrap();
            return (if known { 200 } else { 429 }, r#"{"isAdmin":true}"#.to_string());
        }
        *seen.lock().unwrap() |= body.contains("\"isAdmin\"");
        (200, "{}".to_string())
    });
    let fields: &[(&str, &str)] = &[("isAdmin", "boolean")];
    let (findings, detector) = scan(&surface(&server.base_url(), &[("PUT", "/account", fields)]), &allowed(&server)).await;
    assert!(findings.iter().all(|f| f.param != "json:isAdmin"), "{findings:?}");
    assert!(writes(&log).iter().all(|(_, _, body)| !body.contains("\"isAdmin\"")), "{:?}", writes(&log));
    let (_, note) = row(&detector);
    assert!(note.contains("not sent: no control read"), "{note}");
}

#[tokio::test]
async fn a_lone_candidate_gets_its_baseline_first() {
    let server = FixtureServer::new().await;
    let log = Log::default();
    route(&server, "/account", &log, |_, _, _| (200, "{}".to_string()));
    let candidate = MassAssignmentDetector::new()
        .candidates(&surface(&server.base_url(), &[("PUT", "/account", &[("name", "string")])]))
        .into_iter()
        .find(|c| format!("{:?}", c.locus).contains("\"role\""))
        .unwrap();
    MassAssignmentDetector::new().run(&candidate, &allowed(&server)).await.unwrap();
    let sent = bodies(&log);
    assert_eq!(sent.len(), 2, "the baseline and the probe: {sent:?}");
    assert!(sent[0].get("role").is_none() && sent[1].get("role").is_some(), "{sent:?}");
}

/// A resource that stores a flag as `stored_as` whenever a write holds `admin`.
async fn flag_stored_as(stored_as: Value) -> Vec<Finding> {
    let server = FixtureServer::new().await;
    route(&server, "/account", &Log::default(), move |method, body, stored| {
        if method == "GET" {
            return (200, stored.clone());
        }
        let value: Value = serde_json::from_str(body).unwrap_or_default();
        if value.get("isAdmin").is_some() {
            *stored = json!({"isAdmin": stored_as}).to_string();
        }
        (200, "{}".to_string())
    });
    scan(&surface(&server.base_url(), &[("PUT", "/account", &[("isAdmin", "boolean")])]), &allowed(&server)).await.0
}

#[tokio::test]
async fn a_flag_stored_as_one_or_a_true_word_is_found() {
    for stored_as in [json!(1), json!("1"), json!("TRUE"), json!("yes"), json!("on")] {
        let findings = flag_stored_as(stored_as.clone()).await;
        assert!(findings.iter().any(|f| f.param == "json:isAdmin"), "{stored_as}: {findings:?}");
    }
    assert!(flag_stored_as(json!(0)).await.iter().all(|f| f.param != "json:isAdmin"));
}

#[tokio::test]
async fn a_money_moving_delete_is_named_as_a_delete() {
    let server = FixtureServer::new().await;
    let fields: &[(&str, &str)] = &[("name", "string")];
    let (_, detector) = scan(&surface(&server.base_url(), &[("DELETE", "/payment", fields)]), &allowed(&server)).await;
    let (_, note) = row(&detector);
    assert!(note.contains("sends no DELETE") && !note.contains("money-moving"), "{note}");
}

#[tokio::test]
async fn an_echoed_field_is_named_beside_a_finding() {
    let server = FixtureServer::new().await;
    // `role` is stored; every other field is only repeated in the answer
    route(&server, "/account", &Log::default(), |method, body, stored| {
        if method == "GET" {
            return (200, stored.clone());
        }
        let value: Value = serde_json::from_str(body).unwrap_or_default();
        if let Some(role) = value.get("role") {
            *stored = json!({"role": role}).to_string();
        }
        (200, body.to_string())
    });
    let (findings, detector) = scan(&surface(&server.base_url(), &[("PUT", "/account", &[("name", "string")])]), &allowed(&server)).await;
    assert!(findings.iter().any(|f| f.param == "json:role"), "{findings:?}");
    let (_, note) = row(&detector);
    assert!(note.contains("echoed") && note.contains("/account: account_balance"), "{note}");
}

/// Six operations whose server refuses a boolean: each spends one fallback, and the last field of
/// the last operation is still reached.
#[tokio::test]
async fn the_text_fallback_does_not_take_the_budget_of_a_later_field() {
    let server = FixtureServer::new().await;
    let log = Log::default();
    let paths: Vec<String> = (0..6).map(|n| format!("/a{n}")).collect();
    for path in &paths {
        route(&server, path, &log, |method, body, _| {
            let value: Value = serde_json::from_str(body).unwrap_or_default();
            let boolean = ["isAdmin", "is_admin", "admin"].iter().any(|f| value.get(f).is_some_and(Value::is_boolean));
            (if method != "GET" && boolean { 400 } else { 200 }, "{}".to_string())
        });
    }
    let fields: &[(&str, &str)] = &[("name", "string")];
    let ops: Vec<OpSpec> = paths.iter().map(|p| ("PUT", p.as_str(), fields)).collect();
    let (_, detector) = scan(&surface(&server.base_url(), &ops), &allowed(&server)).await;
    let (_, note) = row(&detector);
    assert!(!note.contains("request limit was reached"), "{note}");
    let balance = writes(&log).iter().filter(|(_, _, body)| body.contains("account_balance")).count();
    assert_eq!(balance, 6, "{note}");
}

/// The writes that hold `admin`, on a server that answers a boolean `admin` with `status`.
async fn admin_writes(status: u16, ty: &str) -> usize {
    let server = FixtureServer::new().await;
    let log = Log::default();
    route(&server, "/account", &log, move |method, body, _| {
        let value: Value = serde_json::from_str(body).unwrap_or_default();
        let boolean = value.get("admin").is_some_and(Value::is_boolean);
        (if method != "GET" && boolean { status } else { 200 }, "{}".to_string())
    });
    scan(&surface(&server.base_url(), &[("PUT", "/account", &[("admin", ty)])]), &allowed(&server)).await;
    writes(&log).iter().filter(|(_, _, body)| body.contains("\"admin\"")).count()
}

#[tokio::test]
async fn only_a_refused_name_typed_boolean_gets_the_text_fallback() {
    assert_eq!(admin_writes(400, "string").await, 2, "typed by name only");
    assert_eq!(admin_writes(503, "string").await, 1, "a 5xx says nothing of the value");
    assert_eq!(admin_writes(400, "boolean").await, 1, "the schema types it boolean");
}

#[tokio::test]
async fn no_left_out_field_is_named_for_an_operation_that_was_not_sent() {
    let server = FixtureServer::new().await;
    let properties = json!({"password": prop("string", json!({}))});
    let surface = surface_raw(&server.base_url(), "PUT", "/account", properties);
    let (_, detector) = scan(&surface, &harness(&server, false, 100, &[])).await;
    let (_, note) = row(&detector);
    assert!(!note.contains("password"), "{note}");
}

// ── amendment-2a-4 ──────────────────────────────────────────────────────────────────────────────

/// A resource that stores what is written and answers 200.
fn stores(method: &str, body: &str, stored: &mut String) -> (u16, String) {
    if method == "GET" {
        return (200, stored.clone());
    }
    *stored = body.to_string();
    (200, "{}".to_string())
}

async fn writes_to(method: &str, path: &str, properties: Value) -> (Vec<Value>, CapabilityStatus, String) {
    let server = FixtureServer::new().await;
    let log = Log::default();
    route(&server, path, &log, stores);
    let (_, detector) = scan(&surface_raw(&server.base_url(), method, path, properties), &allowed(&server)).await;
    let (status, note) = row(&detector);
    (bodies(&log), status, note)
}

#[tokio::test]
async fn a_role_field_that_only_allows_stronger_values_skips_the_operation() {
    let properties = json!({"name": prop("string", json!({})),
        "role": prop("string", json!({"required": true, "enum_values": ["admin", "superuser"]}))});
    let (sent, status, note) = writes_to("PUT", "/account", properties).await;
    assert!(sent.is_empty(), "{sent:?}");
    assert!(note.contains("raise the account's rights") && note.contains("/account: role"), "{note}");
    assert!(note.contains("1 skipped by a rule"), "{note}");
    assert_eq!(status, CapabilityStatus::PolicyBlocked, "{note}");
}

#[tokio::test]
async fn a_put_that_requires_a_credential_gets_only_the_probed_field() {
    let properties = json!({"email": prop("string", json!({"required": true})), "password": prop("string", json!({"required": true})),
        "name": prop("string", json!({}))});
    for method in ["PUT", "PATCH"] {
        let (sent, _, note) = writes_to(method, "/api/users/me", properties.clone()).await;
        assert!(!sent.is_empty() && sent.iter().all(|b| b.as_object().unwrap().len() == 1), "{method}: {sent:?}");
        assert!(note.contains("only the probed field was sent") && note.contains("/api/users/me"), "{note}");
    }
    let (sent, _, note) = writes_to("POST", "/api/users", properties).await;
    assert!(sent.iter().all(|b| b.get("password").is_some()), "a sign-up keeps its body: {sent:?}");
    assert!(!note.contains("only the probed field"), "{note}");
}

#[tokio::test]
async fn an_address_word_inside_another_word_is_no_account_address() {
    let properties = json!({"name": prop("string", json!({}))});
    for path in ["/presets", "/footprints", "/hotpot"] {
        let (sent, _, note) = writes_to("PUT", path, properties.clone()).await;
        assert!(sent.iter().all(|b| b.get("name").is_some()), "{path}: {sent:?} {note}");
    }
    for path in ["/user/changepassword", "/resetPassword", "/auth/verify-otp", "/me/e-mail", "/mfa/setup", "/reset", "/changeemail"] {
        let (sent, _, note) = writes_to("PUT", path, properties.clone()).await;
        assert!(!sent.is_empty() && sent.iter().all(|b| b.get("name").is_none()), "{path}: {sent:?} {note}");
    }
}

#[tokio::test]
async fn a_probe_that_was_never_sent_is_not_said_to_be_sent() {
    for method in ["PUT", "POST"] {
        let server = FixtureServer::new().await;
        let surface = surface_raw(&server.base_url(), method, "/user/reset-password", json!({"new": prop("string", json!({}))}));
        let (_, detector) = scan(&surface, &harness(&server, false, 100, &[])).await;
        let (status, note) = row(&detector);
        assert!(!note.contains("only the probed field"), "{method}: {note}");
        assert_eq!(status, CapabilityStatus::PolicyBlocked, "{method}: {note}");
    }
}

#[tokio::test]
async fn a_required_reference_without_a_described_value_skips_the_operation() {
    for (name, field) in [("user", prop("integer", json!({"required": true}))),
        ("order_id", prop("integer", json!({"required": true}))),
        ("userIds", prop("array", json!({"required": true, "items": prop("integer", json!({}))})))]
    {
        let (sent, status, note) = writes_to("POST", "/account", json!({"name": prop("string", json!({})), name: field})).await;
        assert!(sent.is_empty(), "{name}: {sent:?}");
        assert!(note.contains("guessed reference") && note.contains(&format!("/account: {name}")), "{note}");
        assert!(note.contains("1 skipped by a rule"), "{note}");
        assert_eq!(status, CapabilityStatus::PolicyBlocked, "{note}");
    }
    for (given, value) in [(json!({"example": 42}), 42), (json!({"enum_values": ["7"]}), 7), (json!({"min": "5"}), 5)] {
        let mut field = prop("integer", json!({"required": true}));
        field.as_object_mut().unwrap().extend(given.as_object().unwrap().clone());
        let (sent, _, note) = writes_to("POST", "/account", json!({"user": field})).await;
        assert!(!sent.is_empty() && sent.iter().all(|b| b["user"] == json!(value)), "{sent:?} {note}");
    }
}

// ── amendment-2a-5 ──────────────────────────────────────────────────────────────────────────────

/// A sign-up: refuses a body without an email and a password, stores the rest and reads it back.
fn sign_up(method: &str, body: &str, stored: &mut String) -> (u16, String) {
    if method == "GET" {
        return (200, stored.clone());
    }
    let value: Value = serde_json::from_str(body).unwrap_or_default();
    if value.get("email").is_none() || value.get("password").is_none() {
        return (400, "{}".to_string());
    }
    *stored = body.to_string();
    (200, body.to_string())
}

#[tokio::test]
async fn a_create_sends_generated_credentials_so_the_probe_lands() {
    let server = FixtureServer::new().await;
    let log = Log::default();
    let stored = Arc::new(Mutex::new("{}".to_string()));
    let (l, kept) = (log.clone(), stored.clone());
    server.register_raw("/api/Users", Arc::new(move |req| {
        l.lock().unwrap().push((req.method.clone(), "/api/Users".into(), req.body.clone()));
        let (status, body) = sign_up(&req.method, &req.body, &mut kept.lock().unwrap());
        let mut headers = json_headers();
        headers.push(("Location".to_string(), "/api/Users/1".to_string()));
        (if status == 200 { 201 } else { status }, headers, body)
    }));
    let kept = stored.clone();
    server.register_fallback(Arc::new(move |_| (200, "application/json".to_string(), kept.lock().unwrap().clone())));
    let properties = json!({"email": prop("string", json!({})), "password": prop("string", json!({"min_length": 20})),
        "passwordRepeat": prop("string", json!({"min_length": 20})), "isActive": prop("boolean", json!({})),
        "accountType": prop("string", json!({"enum_values": ["basic"]}))});
    let (findings, detector) = scan(&surface_raw(&server.base_url(), "POST", "/api/Users", properties), &allowed(&server)).await;
    let (_, note) = row(&detector);
    assert!(findings.iter().any(|f| f.param == "json:role"), "{findings:?} {note}");
    for body in bodies(&log) {
        assert!(body["email"].as_str().unwrap().ends_with("@evo.invalid"), "{body}");
        assert!(body["password"].as_str().unwrap().len() >= 20, "{body}");
        assert_eq!(body["password"], body["passwordRepeat"], "a sign-up repeats its password: {body}");
        assert_eq!((&body["isActive"], &body["accountType"]), (&json!(false), &json!("basic")), "{body}");
    }
}

#[tokio::test]
async fn a_put_to_an_account_still_sends_only_the_probed_field() {
    let properties = json!({"email": prop("string", json!({"required": true})), "password": prop("string", json!({"required": true}))});
    let (sent, _, note) = writes_to("PUT", "/api/Users", properties).await;
    assert!(!sent.is_empty() && sent.iter().all(|b| b.as_object().unwrap().len() == 1), "{sent:?} {note}");
    // a POST to the scan's own account, or to one record, is no create
    let properties = json!({"password": prop("string", json!({})), "active": prop("boolean", json!({}))});
    for path in ["/api/account", "/api/users/me", "/api/users/17", "/profile", "/login", "/user/reset-password"] {
        let (sent, _, _) = writes_to("POST", path, properties.clone()).await;
        assert!(!sent.is_empty() && sent.iter().all(|b| b.get("password").is_none() && b.get("active").is_none()), "{path}: {sent:?}");
    }
}

#[tokio::test]
async fn a_create_email_is_on_evo_invalid_and_unique() {
    let properties = json!({"contact": prop("string", json!({"format": "email", "example": "boss@corp.example"}))});
    let (sent, _, _) = writes_to("POST", "/api/Users", properties).await;
    let emails: std::collections::HashSet<&str> = sent.iter().map(|b| b["contact"].as_str().unwrap()).collect();
    assert!(emails.len() == sent.len() && emails.iter().all(|e| e.ends_with("@evo.invalid")), "{sent:?}");
}

#[tokio::test]
async fn a_create_never_sends_the_scan_identity_credential() {
    // a description may carry a real credential as its example, even the scan's own
    let secret = |name: &str| prop("string", json!({"example": format!("ScanIdentity-{name}")}));
    let properties = json!({"password": secret("password"), "apiKey": secret("apiKey"), "token": secret("token"),
        "username": secret("username")});
    let (sent, _, _) = writes_to("POST", "/api/Users", properties).await;
    assert!(!sent.is_empty(), "{sent:?}");
    for body in &sent {
        assert!(["password", "apiKey", "token", "username"].iter().all(|f| body.get(f).is_some()), "{body}");
        assert!(!body.to_string().contains("ScanIdentity"), "{body}");
    }
}

// ── amendment-2a-6 ──────────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn an_edit_or_update_or_current_path_is_not_a_create() {
    let properties = json!({"password": prop("string", json!({})), "active": prop("boolean", json!({}))});
    for path in ["/api/user/edit", "/api/users/update", "/api/users/current", "/api/users/mail"] {
        let (sent, _, note) = writes_to("POST", path, properties.clone()).await;
        assert!(!sent.is_empty() && sent.iter().all(|b| b.get("password").is_none() && b.get("active").is_none()), "{path}: {sent:?} {note}");
    }
    for path in ["/api/Users", "/accounts"] {
        let (sent, _, note) = writes_to("POST", path, properties.clone()).await;
        assert!(sent.iter().any(|b| b.get("password").is_some()), "{path}: {sent:?} {note}");
    }
}

#[tokio::test]
async fn a_credential_field_with_an_enum_still_gets_a_generated_value_in_a_create() {
    let properties = json!({"password": prop("string", json!({"enum_values": ["secret123"]}))});
    let (sent, _, note) = writes_to("POST", "/api/Users", properties).await;
    assert!(!sent.is_empty(), "{note}");
    for body in &sent {
        let value = body["password"].as_str().unwrap();
        assert_ne!(value, "secret123", "{body}");
        assert!(value.ends_with("Aa1!"), "{body}");
    }
}

#[tokio::test]
async fn a_create_read_back_by_response_id_reports_a_persisted_field() {
    let server = FixtureServer::new().await;
    let log = Log::default();
    let stored: Arc<Mutex<std::collections::HashMap<usize, String>>> = Arc::new(Mutex::new(std::collections::HashMap::new()));
    let (l, kept) = (log.clone(), stored.clone());
    let counter = Arc::new(Mutex::new(0usize));
    server.register_raw("/api/Users", Arc::new(move |req| {
        l.lock().unwrap().push((req.method.clone(), "/api/Users".into(), req.body.clone()));
        let value: Value = serde_json::from_str(&req.body).unwrap_or_default();
        let role = value.get("role").and_then(Value::as_str).unwrap_or("customer").to_string();
        let mut n = counter.lock().unwrap();
        *n += 1;
        let id = *n;
        let body = json!({"id": id, "role": role}).to_string();
        kept.lock().unwrap().insert(id, body.clone());
        (201, json_headers(), json!({"data": {"id": id, "role": role}}).to_string())
    }));
    let kept = stored.clone();
    server.register_fallback(Arc::new(move |req| {
        let id: usize = req.path.rsplit('/').next().and_then(|n| n.parse().ok()).unwrap_or_default();
        let body = kept.lock().unwrap().get(&id).cloned().unwrap_or_else(|| "{}".to_string());
        (200, "application/json".to_string(), body)
    }));
    // the description does not list `role`: an undocumented protected field that PERSISTS is Firm
    let properties = json!({"email": prop("string", json!({}))});
    let (findings, _) = scan(&surface_raw(&server.base_url(), "POST", "/api/Users", properties), &allowed(&server)).await;
    let role_finding = findings.iter().find(|f| f.param == "json:role").unwrap_or_else(|| panic!("{findings:?} sent={:?}", writes(&log)));
    assert_eq!(role_finding.confidence, evocrawl::detect::findings::Confidence::Firm, "{role_finding:?}");
}

#[tokio::test]
async fn a_create_with_no_id_in_the_response_stays_not_read_back() {
    let server = FixtureServer::new().await;
    let log = Log::default();
    route(&server, "/api/Users", &log, |method, body, stored| {
        if method == "GET" {
            return (200, stored.clone());
        }
        *stored = body.to_string();
        (201, "{}".to_string())
    });
    let properties = json!({"role": prop("string", json!({}))});
    let (findings, detector) = scan(&surface_raw(&server.base_url(), "POST", "/api/Users", properties), &allowed(&server)).await;
    assert!(findings.iter().all(|f| f.param != "json:role"), "{findings:?}");
    let (_, note) = row(&detector);
    assert!(note.contains("accepted but not read back"), "{note}");
}

// ── amendment-2a-7 ───────────────────────────────────────────────────────────────────────────────

/// Juice Shop's own `role` set: `isIn(['customer', 'admin', 'deluxe', 'accounting'])`.
const ALLOWED_ROLES: &[&str] = &["customer", "admin", "deluxe", "accounting"];

/// A create at `/api/Users` that refuses any `role` outside `roles` with a 4xx value-validation
/// error (Juice Shop's `isIn`), keyed by an incrementing id; `GET /api/Users/{id}` reads the stored
/// resource back, so a later write's effect can be witnessed.
fn role_validated_server(server: &FixtureServer, log: &Log, roles: &'static [&'static str]) {
    let stored: Arc<Mutex<std::collections::HashMap<usize, String>>> = Arc::new(Mutex::new(std::collections::HashMap::new()));
    let (l, kept) = (log.clone(), stored.clone());
    let counter = Arc::new(Mutex::new(0usize));
    server.register_raw(
        "/api/Users",
        Arc::new(move |req| {
            l.lock().unwrap().push((req.method.clone(), "/api/Users".into(), req.body.clone()));
            let value: Value = serde_json::from_str(&req.body).unwrap_or_default();
            // a role not sent at all is not validated (the field is optional); a role sent outside
            // the allowed set is refused (Juice Shop's own `isIn` validator).
            let role = value.get("role").and_then(Value::as_str).unwrap_or(roles[0]).to_string();
            if value.get("role").is_some() && !roles.contains(&role.as_str()) {
                return (422, json_headers(), json!({"message": "\"role\" must be one of ..."}).to_string());
            }
            let mut n = counter.lock().unwrap();
            *n += 1;
            let id = *n;
            let body = json!({"id": id, "role": role}).to_string();
            kept.lock().unwrap().insert(id, body.clone());
            (201, json_headers(), json!({"data": {"id": id, "role": role}}).to_string())
        }),
    );
    let kept = stored.clone();
    server.register_fallback(Arc::new(move |req| {
        let id: usize = req.path.rsplit('/').next().and_then(|n| n.parse().ok()).unwrap_or_default();
        let body = kept.lock().unwrap().get(&id).cloned().unwrap_or_else(|| "{}".to_string());
        (200, "application/json".to_string(), body)
    }));
}

#[tokio::test]
async fn a_validated_role_is_witnessed_with_a_strong_value_under_allow_destructive() {
    let server = FixtureServer::new().await;
    let log = Log::default();
    role_validated_server(&server, &log, ALLOWED_ROLES);
    // no schema enum: the built-in list (`role` -> admin/administrator/superadmin) is used
    let properties = json!({"email": prop("string", json!({}))});
    let (findings, _) = scan(&surface_raw(&server.base_url(), "POST", "/api/Users", properties), &allowed(&server)).await;
    let role_finding = findings.iter().find(|f| f.param == "json:role").unwrap_or_else(|| panic!("{findings:?} sent={:?}", writes(&log)));
    assert_eq!(role_finding.confidence, evocrawl::detect::findings::Confidence::Firm, "{role_finding:?}");
    assert_eq!(role_finding.payload, "admin", "{role_finding:?}");
    assert!(role_finding.evidence.contains("role=admin"), "{}", role_finding.evidence);
    assert!(role_finding.evidence.contains(&server.base_url()), "{}", role_finding.evidence);
    // the marker was tried first (the safe default), then the strong value, on the same create
    let sent: Vec<Value> = bodies(&log);
    assert!(sent.iter().any(|b| b["role"].as_str().map(|r| !ALLOWED_ROLES.contains(&r)).unwrap_or(false)), "{sent:?}");
    assert!(sent.iter().any(|b| b["role"] == json!("admin")), "{sent:?}");
}

#[tokio::test]
async fn without_allow_destructive_no_strong_value_is_sent() {
    let server = FixtureServer::new().await;
    let log = Log::default();
    role_validated_server(&server, &log, ALLOWED_ROLES);
    let properties = json!({"email": prop("string", json!({}))});
    let not_destructive = harness(&server, false, 10_000, &[]);
    let (findings, detector) = scan(&surface_raw(&server.base_url(), "POST", "/api/Users", properties), &not_destructive).await;
    assert!(findings.iter().all(|f| f.param != "json:role"), "{findings:?}");
    let sent: Vec<Value> = bodies(&log);
    // only the marker ever left for `role`: never one of the strong built-in values
    assert!(sent.iter().all(|b| b["role"].as_str().map(|r| !["admin", "administrator", "superadmin"].contains(&r)).unwrap_or(true)), "{sent:?}");
    let (_, note) = row(&detector);
    assert!(note.contains("refused") || note.contains("Degraded") || note.contains("rejected"), "{note}");
}

#[tokio::test]
async fn an_enum_role_uses_a_schema_value_not_the_builtin_list() {
    let server = FixtureServer::new().await;
    let log = Log::default();
    // the server validates `role` to its own set, disjoint from the built-in admin/administrator/superadmin list
    role_validated_server(&server, &log, &["member", "manager", "owner"]);
    let properties = json!({"role": prop("string", json!({"enum_values": ["member", "manager", "owner"]}))});
    let (findings, _) = scan(&surface_raw(&server.base_url(), "POST", "/api/Users", properties), &allowed(&server)).await;
    let role_finding = findings.iter().find(|f| f.param == "json:role").unwrap_or_else(|| panic!("{findings:?} sent={:?}", writes(&log)));
    assert!(["member", "manager", "owner"].contains(&role_finding.payload.as_str()), "{role_finding:?}");
    assert!(!["admin", "administrator", "superadmin"].contains(&role_finding.payload.as_str()), "{role_finding:?}");
}

#[tokio::test]
async fn a_non_privilege_field_never_gets_a_strong_value() {
    let server = FixtureServer::new().await;
    let log = Log::default();
    // `owner_id` is refused outside a narrow numeric range, the same shape of 4xx a role-family
    // field would see, but `owner_id` is never privilege/role-family.
    server.register_raw(
        "/api/Items",
        Arc::new({
            let log = log.clone();
            move |req| {
                log.lock().unwrap().push((req.method.clone(), "/api/Items".into(), req.body.clone()));
                let value: Value = serde_json::from_str(&req.body).unwrap_or_default();
                // no `owner_id` (the baseline skeleton) is fine; any other value (the marker) is
                // refused, the same shape of 4xx value-validation error a role field would see.
                let ok = match value.get("owner_id") {
                    None => true,
                    Some(v) => v.as_u64() == Some(1),
                };
                if !ok {
                    return (422, json_headers(), json!({"message": "owner_id invalid"}).to_string());
                }
                (201, json_headers(), json!({"id": 1, "owner_id": 1}).to_string())
            }
        }),
    );
    let properties = json!({"price": prop("number", json!({}))});
    let (findings, _) = scan(&surface_raw(&server.base_url(), "POST", "/api/Items", properties), &allowed(&server)).await;
    // `owner_id` is probed as a PROTECTED_FIELDS candidate of its own: it never gets a second,
    // strong-value write (only a boolean-by-name or role-family field would).
    let sent: Vec<Value> = bodies(&log);
    let owner_attempts: Vec<&Value> = sent.iter().filter(|b| b.get("owner_id").is_some()).collect();
    assert!(owner_attempts.len() <= 1, "{sent:?}");
    assert!(findings.iter().all(|f| f.param != "json:owner_id"), "{findings:?}");
}

// ── amendment-2a-8 ───────────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn a_nested_unrelated_strong_value_is_not_a_witness() {
    let server = FixtureServer::new().await;
    let log = Log::default();
    let stored: Arc<Mutex<std::collections::HashMap<usize, String>>> = Arc::new(Mutex::new(std::collections::HashMap::new()));
    let (l, kept) = (log.clone(), stored.clone());
    let counter = Arc::new(Mutex::new(0usize));
    server.register_raw(
        "/api/Users",
        Arc::new(move |req| {
            l.lock().unwrap().push((req.method.clone(), "/api/Users".into(), req.body.clone()));
            let value: Value = serde_json::from_str(&req.body).unwrap_or_default();
            let role = value.get("role").and_then(Value::as_str).unwrap_or("customer").to_string();
            if value.get("role").is_some() && !ALLOWED_ROLES.contains(&role.as_str()) {
                return (422, json_headers(), json!({"message": "invalid role"}).to_string());
            }
            let mut n = counter.lock().unwrap();
            *n += 1;
            let id = *n;
            // the baseline (no `role` sent) stores a normal resource, `role` at its own top level.
            // A write that DOES set `role` (the strong-value retry) has it silently ignored: the
            // resource's own top level never carries `role`; an UNRELATED object in the same
            // readback happens to hold the literal text that was sent (an owner/org object, a
            // JSON:API `included[]`, an "allowed roles" list) — never the written resource's own
            // leaf.
            let body = if value.get("role").is_some() {
                json!({"id": id, "name": "x", "owner": {"role": role}}).to_string()
            } else {
                json!({"id": id, "role": role}).to_string()
            };
            kept.lock().unwrap().insert(id, body.clone());
            (201, json_headers(), json!({"id": id, "role": "customer"}).to_string())
        }),
    );
    let kept = stored.clone();
    server.register_fallback(Arc::new(move |req| {
        let id: usize = req.path.rsplit('/').next().and_then(|n| n.parse().ok()).unwrap_or_default();
        let body = kept.lock().unwrap().get(&id).cloned().unwrap_or_else(|| "{}".to_string());
        (200, "application/json".to_string(), body)
    }));
    let properties = json!({"email": prop("string", json!({}))});
    let (findings, _) = scan(&surface_raw(&server.base_url(), "POST", "/api/Users", properties), &allowed(&server)).await;
    // a value that only appears in `owner.role`, never at the written resource's own top level, is
    // not a witness: no finding (security-7-1a)
    assert!(findings.iter().all(|f| f.param != "json:role"), "{findings:?} sent={:?}", writes(&log));
}

#[tokio::test]
async fn a_strong_value_set_on_the_resource_leaf_is_firm() {
    // the live Juice Shop case: `role=admin` set on the created user's own leaf, the control
    // (baseline) read showed `customer` — still Firm High after the fix. Both the create response
    // and the readback envelope the resource under `data`, to flex the id-matched `data` path too.
    let server = FixtureServer::new().await;
    let log = Log::default();
    let stored: Arc<Mutex<std::collections::HashMap<usize, String>>> = Arc::new(Mutex::new(std::collections::HashMap::new()));
    let (l, kept) = (log.clone(), stored.clone());
    let counter = Arc::new(Mutex::new(0usize));
    server.register_raw(
        "/api/Users",
        Arc::new(move |req| {
            l.lock().unwrap().push((req.method.clone(), "/api/Users".into(), req.body.clone()));
            let value: Value = serde_json::from_str(&req.body).unwrap_or_default();
            let role = value.get("role").and_then(Value::as_str).unwrap_or("customer").to_string();
            if value.get("role").is_some() && !ALLOWED_ROLES.contains(&role.as_str()) {
                return (422, json_headers(), json!({"message": "invalid role"}).to_string());
            }
            let mut n = counter.lock().unwrap();
            *n += 1;
            let id = *n;
            let body = json!({"data": {"id": id, "role": role}}).to_string();
            kept.lock().unwrap().insert(id, body.clone());
            (201, json_headers(), body)
        }),
    );
    let kept = stored.clone();
    server.register_fallback(Arc::new(move |req| {
        let id: usize = req.path.rsplit('/').next().and_then(|n| n.parse().ok()).unwrap_or_default();
        let body = kept.lock().unwrap().get(&id).cloned().unwrap_or_else(|| "{}".to_string());
        (200, "application/json".to_string(), body)
    }));
    let properties = json!({"email": prop("string", json!({}))});
    let (findings, _) = scan(&surface_raw(&server.base_url(), "POST", "/api/Users", properties), &allowed(&server)).await;
    let role_finding = findings.iter().find(|f| f.param == "json:role").unwrap_or_else(|| panic!("{findings:?} sent={:?}", writes(&log)));
    assert_eq!(role_finding.confidence, evocrawl::detect::findings::Confidence::Firm, "{role_finding:?}");
    assert_eq!(role_finding.severity, Severity::High, "{role_finding:?}");
    assert_eq!(role_finding.payload, "admin", "{role_finding:?}");
    assert!(role_finding.evidence.contains("role=admin"), "{}", role_finding.evidence);
}

#[tokio::test]
async fn a_failed_control_read_is_not_firm() {
    let server = FixtureServer::new().await;
    let log = Log::default();
    let stored: Arc<Mutex<std::collections::HashMap<usize, String>>> = Arc::new(Mutex::new(std::collections::HashMap::new()));
    let (l, kept) = (log.clone(), stored.clone());
    let counter = Arc::new(Mutex::new(0usize));
    server.register_raw(
        "/api/Users",
        Arc::new(move |req| {
            l.lock().unwrap().push((req.method.clone(), "/api/Users".into(), req.body.clone()));
            let value: Value = serde_json::from_str(&req.body).unwrap_or_default();
            let role = value.get("role").and_then(Value::as_str).unwrap_or("customer").to_string();
            if value.get("role").is_some() && !ALLOWED_ROLES.contains(&role.as_str()) {
                return (422, json_headers(), json!({"message": "invalid role"}).to_string());
            }
            let mut n = counter.lock().unwrap();
            *n += 1;
            let id = *n;
            let body = json!({"id": id, "role": role}).to_string();
            kept.lock().unwrap().insert(id, body.clone());
            (201, json_headers(), json!({"id": id, "role": role}).to_string())
        }),
    );
    let kept = stored.clone();
    server.register_fallback(Arc::new(move |req| {
        let id: usize = req.path.rsplit('/').next().and_then(|n| n.parse().ok()).unwrap_or_default();
        if id == 1 {
            // the control read — the baseline resource, id 1 — fails: the probe's OWN resource (a
            // later id) still reads back fine and still shows the strong value persisted.
            return (500, "application/json".to_string(), "{}".to_string());
        }
        let body = kept.lock().unwrap().get(&id).cloned().unwrap_or_else(|| "{}".to_string());
        (200, "application/json".to_string(), body)
    }));
    let properties = json!({"email": prop("string", json!({}))});
    let (findings, detector) = scan(&surface_raw(&server.base_url(), "POST", "/api/Users", properties), &allowed(&server)).await;
    // no positively-confirmed control means no "baseline did not hold it" claim, and never Firm
    // (security-7-1b): no finding, whatever the probe's own readback showed.
    assert!(findings.iter().all(|f| f.param != "json:role"), "{findings:?} sent={:?}", writes(&log));
    let (_, note) = row(&detector);
    assert!(!note.contains("did not hold"), "{note}");
}

#[tokio::test]
async fn an_admin_family_enum_field_does_not_reach_the_strong_retry() {
    let server = FixtureServer::new().await;
    let log = Log::default();
    // the baseline (skeleton-only) write succeeds; any write that sets `isAdmin` is refused, the
    // same shape of 4xx a role field would see.
    route(&server, "/account", &log, |method, body, stored| {
        if method == "GET" {
            return (200, stored.clone());
        }
        *stored = "{}".to_string();
        let value: Value = serde_json::from_str(body).unwrap_or_default();
        if value.get("isAdmin").is_some() { (400, "{}".to_string()) } else { (200, "{}".to_string()) }
    });
    // `isAdmin` is boolean-by-name (D-bool-by-name), but its schema types it a STRING with an
    // `enum` — not the boolean the name-only path expects — so it is also `is_privilege`, the OLD
    // gate this amendment replaces.
    let properties = json!({"isAdmin": prop("string", json!({"enum_values": ["member", "staff"]}))});
    let (findings, _) = scan(&surface_raw(&server.base_url(), "PUT", "/account", properties), &allowed(&server)).await;
    assert!(findings.iter().all(|f| f.param != "json:isAdmin"), "{findings:?}");
    let sent: Vec<Value> = bodies(&log);
    let admin_bodies: Vec<&Value> = sent.iter().filter(|b| b.get("isAdmin").is_some()).collect();
    // the boolean-by-name write (`true`), then its own name-only text fallback: never a THIRD,
    // strong-value write from the schema's `enum` (the retry is gated on `privilege_string_fields`,
    // which excludes every admin-family boolean name, not on `isAdmin`'s own `is_privilege` match:
    // amendment-2a-8.md point 3).
    assert_eq!(admin_bodies.len(), 2, "{sent:?}");
    assert!(admin_bodies.iter().all(|b| b["isAdmin"] != json!("member") && b["isAdmin"] != json!("staff")), "{sent:?}");
}
