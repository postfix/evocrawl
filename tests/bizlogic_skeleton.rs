//! `--invariants` probes send the other fields of the body that the operation takes.

#![cfg(feature = "bizlogic")]

mod common;

use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use url::Url;

use evocrawl::detect::Detector;
use evocrawl::detect::bizlogic::{CrossFieldDetector, EnumRoleDetector, NonNegativeDetector, NumericBoundsDetector};
use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::report::AttackSurface;
use evocrawl::scope::Scope;
use evocrawl::surface::{InvariantKind, InvariantSource, DeclaredInvariant};

use common::FixtureServer;

fn surface(base: &str, kind: InvariantKind, field: &str, constraint: Value) -> AttackSurface {
    let node = |ty: &str, properties: Value| {
        json!({"field_type": ty, "required": false, "min": null, "max": null, "exclusive_min": null,
            "exclusive_max": null, "multiple_of": null, "pattern": null, "enum_values": [], "items": null,
            "properties": properties})
    };
    let properties = json!({"currency": node("string", json!({})), "deleteAll": node("boolean", json!({})),
        "total": node("integer", json!({})), "quantity": node("integer", json!({})), "status": node("string", json!({})),
        "password": node("string", json!({}))});
    let mut surface: AttackSurface = serde_json::from_value(json!({
        "seed": base, "stopped_reason": "completed",
        "pages": [], "forms": [], "endpoints": [], "discovered_endpoints": []
    }))
    .unwrap();
    surface.rest_operations = vec![
        serde_json::from_value(json!({
            "method": "POST", "path": "/order", "server": base, "params": [], "has_request_body": true,
            "request_body_media_types": ["application/json"], "security": [], "provenance": ["observed"],
            "reachable": true, "mutating": true, "request_body_schema": node("object", properties),
        }))
        .unwrap(),
    ];
    surface.declared_invariants = vec![DeclaredInvariant {
        method: "POST".into(),
        path: "/order".into(),
        server: String::new(),
        field: field.into(),
        kind,
        source: InvariantSource::Declared,
        constraint,
    }];
    surface
}

/// The first body that reaches a server which refuses every write.
async fn first_body(detector: &dyn Detector, kind: InvariantKind, field: &str, constraint: Value) -> Value {
    first_body_and_note(detector, kind, field, constraint).await.0
}

async fn first_body_and_note(detector: &dyn Detector, kind: InvariantKind, field: &str, constraint: Value) -> (Value, String) {
    let server = FixtureServer::new().await;
    let log = Arc::new(Mutex::new(Vec::<String>::new()));
    let l = log.clone();
    server.register("/order", Arc::new(move |req| {
        l.lock().unwrap().push(req.body.clone());
        (400, "application/json".into(), "{}".into())
    }));
    let seed = Url::parse(&server.base_url()).unwrap();
    let harness = Harness {
        config: Arc::new(ScanConfig {
            scope: Scope::new(&seed, &[], &[], &[]),
            allow_destructive: true,
            destructive_blocklist: vec!["delete".into()],
            rate_limiter: HostRateLimiter::new(0),
            budget: Arc::new(AtomicUsize::new(100)),
            budget_max: 100,
        }),
        identity: Arc::new(Identity::anonymous().unwrap()),
    };
    for candidate in detector.candidates(&surface(&server.base_url(), kind, field, constraint)) {
        detector.run(&candidate, &harness).await.unwrap();
    }
    let first = log.lock().unwrap().first().cloned().expect("a probe was sent");
    (serde_json::from_str(&first).unwrap(), detector.family_coverage()[0].note.clone())
}

#[tokio::test]
async fn non_negative_takes_the_other_fields_from_the_skeleton() {
    let body = first_body(&NonNegativeDetector::new(), InvariantKind::NonNegative, "body.total", Value::Null).await;
    assert_eq!(body, json!({"currency": "evo", "quantity": 1, "total": 0}));
}

#[tokio::test]
async fn numeric_bounds_take_the_other_fields_from_the_skeleton() {
    let body = first_body(&NumericBoundsDetector::new(), InvariantKind::NumericBounds, "body.total", json!({"max": "100"})).await;
    assert_eq!((body["currency"].clone(), body["quantity"].clone()), (json!("evo"), json!(1)), "{body}");
    assert!(body.get("deleteAll").is_none() && body["total"].is_number(), "{body}");
}

#[tokio::test]
async fn enum_rules_take_the_other_fields_from_the_skeleton() {
    let constraint = json!({"allowed": ["open", "paid"]});
    let body = first_body(&EnumRoleDetector::new(Default::default()), InvariantKind::EnumOrRole, "body.status", constraint).await;
    assert_eq!(body, json!({"currency": "evo", "quantity": 1, "status": "open", "total": 1}));
}

#[tokio::test]
async fn cross_field_rules_take_the_other_fields_from_the_skeleton() {
    let constraint = json!({"relation": "total >= quantity"});
    let body = first_body(&CrossFieldDetector::new(), InvariantKind::CrossField, "body.total", constraint).await;
    assert_eq!((body["currency"].clone(), body.get("status")), (json!("evo"), None), "{body}");
    assert!(body.get("deleteAll").is_none(), "{body}");
}

/// The credential and account-state rule (amendment-2a-2.md) applies to a bizlogic write too: a
/// non-required `password` field is left out of the skeleton the probe sends, on every method, not
/// only PUT/PATCH.
#[tokio::test]
async fn a_bizlogic_write_never_carries_a_non_required_password() {
    let body = first_body(&NonNegativeDetector::new(), InvariantKind::NonNegative, "body.total", Value::Null).await;
    assert!(body.get("password").is_none(), "{body}");
}

// ── amendment-2a-3 ──────────────────────────────────────────────────────────────────────────────

/// One POST `/order` (or `path`) with the string fields `names` (`required`: which of them are) and
/// a rule on `total`; the bodies that reach a server which refuses every write, and the note.
async fn probe(method: &str, path: &str, detector: &dyn Detector, names: &[&str], required: &[&str]) -> (Vec<Value>, String) {
    let server = FixtureServer::new().await;
    let log = Arc::new(Mutex::new(Vec::<String>::new()));
    let l = log.clone();
    server.register(path, Arc::new(move |req| {
        l.lock().unwrap().push(req.body.clone());
        (400, "application/json".into(), "{}".into())
    }));
    let seed = Url::parse(&server.base_url()).unwrap();
    let harness = Harness {
        config: Arc::new(ScanConfig {
            scope: Scope::new(&seed, &[], &[], &[]),
            allow_destructive: true,
            destructive_blocklist: Vec::new(),
            rate_limiter: HostRateLimiter::new(0),
            budget: Arc::new(AtomicUsize::new(100)),
            budget_max: 100,
        }),
        identity: Arc::new(Identity::anonymous().unwrap()),
    };
    let constraint = match detector.name() {
        name if name.contains("enum") => json!({"allowed": ["open", "paid"]}),
        name if name.contains("bounds") => json!({"max": "100"}),
        _ => Value::Null,
    };
    let kind = match detector.name() {
        name if name.contains("enum") => InvariantKind::EnumOrRole,
        name if name.contains("bounds") => InvariantKind::NumericBounds,
        _ => InvariantKind::NonNegative,
    };
    let mut surface = surface(&server.base_url(), kind, "body.total", constraint);
    let schema = surface.rest_operations[0].request_body_schema.as_mut().unwrap();
    let mut text = schema.properties["currency"].clone();
    schema.properties.retain(|name, _| name == "total");
    for name in names {
        text.required = required.contains(name);
        schema.properties.insert(name.to_string(), text.clone());
    }
    surface.rest_operations[0].method = method.into();
    surface.rest_operations[0].path = path.into();
    surface.declared_invariants[0].method = method.into();
    surface.declared_invariants[0].path = path.into();
    if path == "/payment" {
        surface.declared_invariants[0].source = InvariantSource::SpecDerived;
    }
    for candidate in detector.candidates(&surface) {
        detector.run(&candidate, &harness).await.unwrap();
    }
    let bodies = log.lock().unwrap().iter().map(|b| serde_json::from_str(b).unwrap()).collect();
    (bodies, detector.family_coverage()[0].note.clone())
}

#[tokio::test]
async fn a_bizlogic_post_leaves_account_state_out_and_names_it() {
    let (bodies, note) = probe("POST", "/order", &NonNegativeDetector::new(), &["status", "memo", "password"], &[]).await;
    assert!(!bodies.is_empty() && bodies.iter().all(|b| b.get("status").is_none() && b.get("memo").is_some()), "{bodies:?}");
    assert!(note.contains("left out by the credential, account-state and role rule") && note.contains("/order: password"), "{note}");
    assert!(note.contains("/order: status"), "{note}");
}

#[tokio::test]
async fn a_bizlogic_body_gives_each_text_field_its_own_value() {
    let (bodies, _) = probe("POST", "/order", &NonNegativeDetector::new(), &["new", "repeat"], &["new", "repeat"]).await;
    assert!(!bodies.is_empty() && bodies.iter().all(|b| b["new"] != b["repeat"]), "{bodies:?}");
}

#[tokio::test]
async fn no_bizlogic_family_sends_a_delete() {
    let detectors: [Box<dyn Detector>; 3] = [
        Box::new(NonNegativeDetector::new()),
        Box::new(NumericBoundsDetector::new()),
        Box::new(EnumRoleDetector::new(Default::default())),
    ];
    for detector in detectors {
        let (bodies, note) = probe("DELETE", "/order", detector.as_ref(), &[], &[]).await;
        assert!(bodies.is_empty() && note.contains("EvoCrawl sends no DELETE"), "{}: {bodies:?} {note}", detector.name());
    }
}

#[tokio::test]
async fn a_money_moving_delete_rule_is_named_as_a_delete() {
    let detectors: [Box<dyn Detector>; 3] = [
        Box::new(NonNegativeDetector::new()),
        Box::new(NumericBoundsDetector::new()),
        Box::new(EnumRoleDetector::new(Default::default())),
    ];
    for detector in detectors {
        let (_, note) = probe("DELETE", "/payment", detector.as_ref(), &[], &[]).await;
        assert!(note.contains("sends no DELETE") && !note.contains("money"), "{}: {note}", detector.name());
    }
}

#[tokio::test]
async fn every_family_names_the_fields_it_left_out() {
    let cases: [(Box<dyn Detector>, InvariantKind, &str, Value); 4] = [
        (Box::new(NonNegativeDetector::new()), InvariantKind::NonNegative, "body.total", Value::Null),
        (Box::new(NumericBoundsDetector::new()), InvariantKind::NumericBounds, "body.total", json!({"max": "100"})),
        (Box::new(EnumRoleDetector::new(Default::default())), InvariantKind::EnumOrRole, "body.status", json!({"allowed": ["open"]})),
        (Box::new(CrossFieldDetector::new()), InvariantKind::CrossField, "body.total", json!({"relation": "total >= quantity"})),
    ];
    for (detector, kind, field, constraint) in cases {
        let (_, note) = first_body_and_note(detector.as_ref(), kind, field, constraint).await;
        assert!(note.contains("/order: password"), "{}: {note}", detector.name());
        assert!(!note.contains(&format!("/order: {}", field.trim_start_matches("body."))), "the rule's own field is sent: {note}");
    }
}

// ── amendment-2a-4 ──────────────────────────────────────────────────────────────────────────────

/// A non-negative rule on `body.total` of `method path`, whose body has `properties` besides it.
/// `learned_unread`: the scripts of the site call the operation and could not be read in full.
async fn rule_on(method: &str, path: &str, properties: Value, allow: bool, budget: usize, learned_unread: bool) -> (Vec<Value>, String) {
    let server = FixtureServer::new().await;
    let log = Arc::new(Mutex::new(Vec::<String>::new()));
    let l = log.clone();
    server.register(path, Arc::new(move |req| {
        l.lock().unwrap().push(req.body.clone());
        (200, "application/json".into(), "{}".into())
    }));
    let seed = Url::parse(&server.base_url()).unwrap();
    let harness = Harness {
        config: Arc::new(ScanConfig {
            scope: Scope::new(&seed, &[], &[], &[]),
            allow_destructive: allow,
            destructive_blocklist: Vec::new(),
            rate_limiter: HostRateLimiter::new(0),
            budget: Arc::new(AtomicUsize::new(budget)),
            budget_max: budget,
        }),
        identity: Arc::new(Identity::anonymous().unwrap()),
    };
    let mut surface = surface(&server.base_url(), InvariantKind::NonNegative, "body.total", Value::Null);
    let schema = surface.rest_operations[0].request_body_schema.as_mut().unwrap();
    let total = schema.properties["total"].clone();
    schema.properties.clear();
    schema.properties.insert("total".into(), total.clone());
    for (name, given) in properties.as_object().unwrap() {
        let mut node = serde_json::to_value(&total).unwrap();
        node.as_object_mut().unwrap().extend(given.as_object().unwrap().clone());
        schema.properties.insert(name.clone(), serde_json::from_value(node).unwrap());
    }
    surface.rest_operations[0].method = method.into();
    surface.rest_operations[0].path = path.into();
    surface.declared_invariants[0].method = method.into();
    surface.declared_invariants[0].path = path.into();
    #[cfg(feature = "discover")]
    if learned_unread {
        surface.rest_operations[0].provenance = vec!["js-callsite".into()];
        let origin = seed.origin().ascii_serialization();
        let key = evocrawl::evo::api_model::OpKey { origin, path: path.into(), method: method.into() };
        let operation = serde_json::from_value(json!({"sources": ["js-callsite"], "calls": 1, "answers": 0, "status": "Unconfirmed",
            "body": {"media": "json", "shape": {"types": [], "seen": 1}}, "body_unread": true}))
        .unwrap();
        surface.evo.api.operations.insert(key, operation);
    }
    #[cfg(not(feature = "discover"))]
    let _ = learned_unread;
    let detector = NonNegativeDetector::new();
    for candidate in detector.candidates(&surface) {
        detector.run(&candidate, &harness).await.unwrap();
    }
    let bodies = log.lock().unwrap().iter().map(|b| serde_json::from_str(b).unwrap()).collect();
    (bodies, detector.family_coverage()[0].note.clone())
}

#[tokio::test]
async fn a_rule_on_an_operation_with_a_required_role_that_raises_rights_sends_nothing() {
    let properties = json!({"role": {"field_type": "string", "required": true, "enum_values": ["admin"]}});
    let (bodies, note) = rule_on("POST", "/order", properties, true, 100, false).await;
    assert!(bodies.is_empty(), "{bodies:?}");
    assert!(note.contains("raise the account's rights"), "{note}");
}

#[tokio::test]
async fn a_bizlogic_put_that_requires_a_credential_sends_the_rule_field_alone() {
    let properties = json!({"password": {"field_type": "string", "required": true}, "name": {"field_type": "string"}});
    let (bodies, note) = rule_on("PUT", "/order", properties, true, 100, false).await;
    assert!(!bodies.is_empty() && bodies.iter().all(|b| b.as_object().unwrap().len() == 1), "{bodies:?}");
    assert!(note.contains("only the rule's fields were sent") && note.contains("/order"), "{note}");
}

#[tokio::test]
async fn a_bizlogic_write_to_a_password_address_sends_the_rule_field_alone() {
    let properties = json!({"name": {"field_type": "string"}});
    let (bodies, note) = rule_on("POST", "/password/reset", properties.clone(), true, 100, false).await;
    assert!(!bodies.is_empty() && bodies.iter().all(|b| b.as_object().unwrap().len() == 1), "{bodies:?}");
    assert!(note.contains("only the rule's fields were sent"), "{note}");
    let (bodies, note) = rule_on("POST", "/password/reset", properties, false, 100, false).await;
    assert!(bodies.is_empty() && !note.contains("only the rule's fields"), "{note}");
}

#[tokio::test]
async fn a_left_out_field_is_named_when_the_request_limit_stops_after_the_first_body() {
    let properties = json!({"password": {"field_type": "string"}});
    let (bodies, note) = rule_on("POST", "/order", properties, true, 1, false).await;
    assert_eq!(bodies.len(), 1, "{bodies:?}");
    assert!(note.contains("/order: password"), "{note}");
}

#[cfg(feature = "discover")]
#[tokio::test]
async fn a_body_that_the_scripts_were_partly_read_from_is_named_incomplete() {
    let properties = json!({"name": {"field_type": "string"}});
    let (_, note) = rule_on("POST", "/order", properties, true, 100, true).await;
    assert!(note.contains("incomplete body") && note.contains("/order"), "{note}");
}

#[tokio::test]
async fn a_rule_on_an_operation_with_a_required_guessed_reference_sends_nothing() {
    let properties = json!({"user": {"field_type": "integer", "required": true}});
    let (bodies, note) = rule_on("POST", "/order", properties, true, 100, false).await;
    assert!(bodies.is_empty(), "{bodies:?}");
    assert!(note.contains("guessed reference") && note.contains("/order: user"), "{note}");
    let properties = json!({"user": {"field_type": "integer", "required": true, "example": 42}});
    let (bodies, _) = rule_on("POST", "/order", properties, true, 100, false).await;
    assert!(!bodies.is_empty() && bodies.iter().all(|b| b["user"] == json!(42)), "{bodies:?}");
}
