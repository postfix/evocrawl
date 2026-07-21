//! v13.0 Phase 75 — Discovery engine tests (DISCOVER-01 normalize + DISCOVER-02 correlate +
//! DISCOVER-04 schema-aware synthesize; RT-06 type-conflict policy).
//!
//! All tests are `#[cfg(feature = "discover")]`-gated: they compile ONLY under
//! `--features discover`. Net-free: every fixture feeds canned `ProtocolObservation`s (no live
//! HTTP / WS). The correlate sentinel discipline uses `TaintGen`-minted run-scoped sentinels.

#![cfg(feature = "discover")]

use evocrawl::evo::default_executor::TaintGen;
use evocrawl::evo::{
    InferredSchema, InferredType, correlate_observations, detect_type, freeze_schema,
    merge_observation, parse_schema, resolve_conflict, schema_derived_bindings,
    SchemaAccumulator,
};
use evocrawl::evo::gene::{Action, ElementRef, Gene};
use evocrawl::protocol::{
    DiscoveryEvidence, DiscoveryProvenance, EffectLink, ExecutableMessage, ProtocolAdapter, ProtocolObservation,
    RecoveredOperation,
};
use evocrawl::protocol::{graphql::GraphQlAdapter, openapi::OpenApiAdapter, ws::WsAdapter};

// ── helpers ────────────────────────────────────────────────────────────────────

fn obs(endpoint: &str, body: &str) -> ProtocolObservation {
    ProtocolObservation {
        endpoint: endpoint.to_string(),
        status: 200,
        body: body.to_string(),
    }
}

fn schema_of(op: &RecoveredOperation) -> InferredSchema {
    parse_schema(op.inferred_schema.as_deref().expect("op carries a schema")).expect("valid schema")
}

/// Look up a field in an inferred schema by name.
fn field<'a>(schema: &'a InferredSchema, name: &str) -> &'a evocrawl::evo::InferredParam {
    schema
        .fields
        .iter()
        .find(|f| f.name == name)
        .unwrap_or_else(|| panic!("field `{name}` not in schema: {:?}", schema.fields))
}

// ══ DISCOVER-01: pure engine (detect_type + RT-06 conflict) ════════════════════

#[test]
fn detect_type_uuid() {
    let v = serde_json::json!("550e8400-e29b-41d4-a716-446655440000");
    assert_eq!(detect_type(&v), InferredType::Uuid);
}

#[test]
fn detect_type_email() {
    assert_eq!(detect_type(&serde_json::json!("alice@example.net")), InferredType::Email);
    // no dot in domain ⇒ not an email ⇒ string
    assert_eq!(detect_type(&serde_json::json!("alice@example")), InferredType::String);
}

#[test]
fn detect_type_ipv4() {
    assert_eq!(detect_type(&serde_json::json!("192.168.1.1")), InferredType::Ipv4);
    assert_eq!(detect_type(&serde_json::json!("999.1.1.1")), InferredType::String);
}

#[test]
fn detect_type_int() {
    assert_eq!(detect_type(&serde_json::json!(42)), InferredType::Int);
    assert_eq!(detect_type(&serde_json::json!(0)), InferredType::Int);
    // a float is NOT an int ⇒ string catch-all
    assert_eq!(detect_type(&serde_json::json!(1.5)), InferredType::String);
}

#[test]
fn detect_type_string_catchall() {
    assert_eq!(detect_type(&serde_json::json!("esm")), InferredType::String);
    assert_eq!(detect_type(&serde_json::json!(true)), InferredType::String);
    assert_eq!(detect_type(&serde_json::json!(null)), InferredType::String);
}

#[test]
fn rt06_resolve_conflict_identical_no_conflict() {
    assert_eq!(resolve_conflict(InferredType::Uuid, InferredType::Uuid), (InferredType::Uuid, false));
    assert_eq!(resolve_conflict(InferredType::String, InferredType::String), (InferredType::String, false));
}

#[test]
fn rt06_resolve_conflict_stricter_wins() {
    // uuid (rank 0) vs email (rank 1) ⇒ uuid wins, conflicted
    assert_eq!(resolve_conflict(InferredType::Uuid, InferredType::Email), (InferredType::Uuid, true));
    // uuid vs string ⇒ uuid wins, conflicted (string is catch-all but still a conflict)
    assert_eq!(resolve_conflict(InferredType::Uuid, InferredType::String), (InferredType::Uuid, true));
    // email vs ipv4 ⇒ email wins (rank 1 < 2)
    assert_eq!(resolve_conflict(InferredType::Email, InferredType::Ipv4), (InferredType::Email, true));
    // ipv4 vs int ⇒ ipv4 wins (rank 2 < 3)
    assert_eq!(resolve_conflict(InferredType::Ipv4, InferredType::Int), (InferredType::Ipv4, true));
    // int vs string ⇒ int wins (rank 3 < 4)
    assert_eq!(resolve_conflict(InferredType::Int, InferredType::String), (InferredType::Int, true));
    // order-independence: stricter wins regardless of argument order
    assert_eq!(resolve_conflict(InferredType::String, InferredType::Uuid), (InferredType::Uuid, true));
}

#[test]
fn merge_freeze_required_vs_optional_ghost_param() {
    // Two observations of one endpoint; field `opt` appears only once ⇒ optional (ghost, retained).
    let mut acc = SchemaAccumulator::default();
    merge_observation(&mut acc, &serde_json::json!({"id": "550e8400-e29b-41d4-a716-446655440000", "opt": "x"}));
    merge_observation(&mut acc, &serde_json::json!({"id": "11111111-1111-4111-8111-111111111111"}));
    let schema = freeze_schema(&acc);
    assert_eq!(schema.fields.len(), 2, "ghost param retained, not dropped");
    assert!(field(&schema, "id").required, "id present in both ⇒ required");
    assert!(!field(&schema, "opt").required, "opt present once ⇒ optional (ghost)");
    assert_eq!(field(&schema, "id").inferred_type, InferredType::Uuid);
    assert!(!field(&schema, "id").conflicted, "id consistent across obs ⇒ not conflicted");
}

#[test]
fn merge_conflict_marks_field_conflicted_with_stricter_type() {
    let mut acc = SchemaAccumulator::default();
    // obs1: id is a uuid; obs2: id is a plain string ⇒ conflict, uuid wins (stricter).
    merge_observation(&mut acc, &serde_json::json!({"id": "550e8400-e29b-41d4-a716-446655440000"}));
    merge_observation(&mut acc, &serde_json::json!({"id": "not-a-uuid"}));
    let schema = freeze_schema(&acc);
    let id = field(&schema, "id");
    assert_eq!(id.inferred_type, InferredType::Uuid, "stricter type (uuid) wins");
    assert!(id.conflicted, "conflict marked");
    assert!(id.required, "present in both ⇒ required");
}

#[test]
fn schema_derived_bindings_fills_missing_required_only() {
    let mut acc = SchemaAccumulator::default();
    // Two observations: `opt` appears only once ⇒ optional; `id`/`name` in both ⇒ required.
    merge_observation(&mut acc, &serde_json::json!({"id": "550e8400-e29b-41d4-a716-446655440000", "name": "esm", "opt": "x"}));
    merge_observation(&mut acc, &serde_json::json!({"id": "11111111-1111-4111-8111-111111111111", "name": "bob"}));
    let schema = freeze_schema(&acc);
    // explicit binds `name`; `id` (required) is filled; `opt` (optional) is NOT auto-filled.
    let bindings = schema_derived_bindings(&schema, &[("name".to_string(), "alice".to_string())]);
    let names: Vec<&str> = bindings.iter().map(|(k, _)| k.as_str()).collect();
    assert!(names.contains(&"name"));
    assert!(names.contains(&"id"), "missing required field filled from schema");
    assert!(!names.contains(&"opt"), "optional field NOT auto-filled");
    // the id placeholder is the uuid default
    let id_val = bindings.iter().find(|(k, _)| k == "id").unwrap().1.as_str();
    assert!(id_val.contains('-'), "uuid placeholder");
}

#[test]
fn inferred_schema_round_trips_through_json() {
    let mut acc = SchemaAccumulator::default();
    merge_observation(&mut acc, &serde_json::json!({"id": "550e8400-e29b-41d4-a716-446655440000"}));
    let schema = freeze_schema(&acc);
    let json = schema.to_json();
    let back = parse_schema(&json).expect("round-trip");
    assert_eq!(back, schema);
}

// ══ DISCOVER-01: openapi normalize (diff/merge + RT-06 + ghost) ════════════════

#[test]
fn openapi_normalize_infers_schema_across_observations() {
    let adapter = OpenApiAdapter::new();
    adapter.normalize(&obs(
        "GET /users/42",
        r#"{"id":"550e8400-e29b-41d4-a716-446655440000","email":"a@b.com","opt":"x"}"#,
    ));
    let ops = adapter.normalize(&obs(
        "GET /users/43",
        r#"{"id":"11111111-1111-4111-8111-111111111111","email":"c@d.com"}"#,
    ));
    assert_eq!(ops.len(), 1);
    let op = &ops[0];
    assert_eq!(op.id, "GET /users/{id}", "concrete id normalized to template");
    assert_eq!(op.provenance, DiscoveryProvenance::Observed);
    let schema = schema_of(op);
    assert!(field(&schema, "id").required);
    assert!(field(&schema, "email").required);
    assert!(!field(&schema, "opt").required, "opt seen once ⇒ optional ghost");
    assert_eq!(field(&schema, "id").inferred_type, InferredType::Uuid);
    assert_eq!(field(&schema, "email").inferred_type, InferredType::Email);
}

#[test]
fn openapi_normalize_conflict_pair_applies_rt06() {
    let adapter = OpenApiAdapter::new();
    adapter.normalize(&obs("GET /items/1", r#"{"k":"550e8400-e29b-41d4-a716-446655440000"}"#));
    let ops = adapter.normalize(&obs("GET /items/2", r#"{"k":"plain-string"}"#));
    let schema = schema_of(&ops[0]);
    let k = field(&schema, "k");
    assert_eq!(k.inferred_type, InferredType::Uuid, "uuid stricter than string ⇒ wins");
    assert!(k.conflicted, "RT-06 conflict marker set");
}

#[test]
fn openapi_normalize_negative_control_empty_body_no_schema_fields() {
    let adapter = OpenApiAdapter::new();
    let ops = adapter.normalize(&obs("GET /empty", ""));
    assert_eq!(ops.len(), 1);
    let schema = schema_of(&ops[0]);
    assert!(schema.fields.is_empty(), "empty/non-JSON body ⇒ no inferred fields");
}

#[test]
fn openapi_normalize_negative_control_mismatched_endpoint_separate_schemas() {
    // Two DIFFERENT endpoints ⇒ two separate accumulator entries (no cross-contamination).
    let adapter = OpenApiAdapter::new();
    adapter.normalize(&obs("GET /a", r#"{"x":"550e8400-e29b-41d4-a716-446655440000"}"#));
    let ops = adapter.normalize(&obs("GET /b", r#"{"y":1}"#));
    let schema = schema_of(&ops[0]);
    // /b's schema has only `y`, NOT `x` (different endpoint ⇒ separate accumulator).
    assert!(schema.fields.iter().any(|f| f.name == "y"));
    assert!(!schema.fields.iter().any(|f| f.name == "x"));
}

// ══ DISCOVER-01: graphql normalize ═════════════════════════════════════════════

#[test]
fn graphql_normalize_infers_schema_from_data_entity() {
    let adapter = GraphQlAdapter::new();
    let ops = adapter.normalize(&obs(
        "/graphql",
        r#"{"data":{"user":{"id":"550e8400-e29b-41d4-a716-446655440000","name":"esm"}}}"#,
    ));
    assert_eq!(ops.len(), 1);
    let op = &ops[0];
    assert_eq!(op.id, "query user");
    assert_eq!(op.method, "query");
    assert_eq!(op.provenance, DiscoveryProvenance::Observed);
    let schema = schema_of(op);
    assert_eq!(field(&schema, "id").inferred_type, InferredType::Uuid);
    assert!(field(&schema, "id").required);
}

#[test]
fn graphql_normalize_infers_from_array_entity() {
    let adapter = GraphQlAdapter::new();
    let ops = adapter.normalize(&obs(
        "/graphql",
        r#"{"data":{"users":[{"id":"550e8400-e29b-41d4-a716-446655440000","name":"esm"}]}}"#,
    ));
    let schema = schema_of(&ops[0]);
    assert_eq!(ops[0].id, "query users");
    assert_eq!(field(&schema, "id").inferred_type, InferredType::Uuid);
}

#[test]
fn graphql_normalize_negative_control_no_data() {
    let adapter = GraphQlAdapter::new();
    let ops = adapter.normalize(&obs("/graphql", r#"{"errors":[{"message":"nope"}]}"#));
    assert!(ops.is_empty(), "no `data` ⇒ not a GraphQL data response ⇒ no op");
}

// ══ DISCOVER-01: ws normalize ══════════════════════════════════════════════════

#[test]
fn ws_normalize_infers_schema_from_frame() {
    let adapter = WsAdapter::new();
    let ops = adapter.normalize(&obs(
        "ws://x/live",
        r#"{"id":"550e8400-e29b-41d4-a716-446655440000","msg":"hello"}"#,
    ));
    assert_eq!(ops.len(), 1);
    let op = &ops[0];
    assert_eq!(op.id, "ws ws://x/live");
    assert_eq!(op.method, "WS");
    assert_eq!(op.provenance, DiscoveryProvenance::Observed);
    let schema = schema_of(op);
    assert_eq!(field(&schema, "id").inferred_type, InferredType::Uuid);
}

#[test]
fn ws_normalize_negative_control_non_object_frame() {
    let adapter = WsAdapter::new();
    let ops = adapter.normalize(&obs("ws://x/live", r#""just a string""#));
    let schema = schema_of(&ops[0]);
    assert!(schema.fields.is_empty(), "non-object frame ⇒ no fields");
}

// ══ DISCOVER-02: correlate (run-scoped sentinel discipline) ════════════════════

#[test]
fn correlate_post_then_get_with_sentinel_yields_effect_link() {
    // Mint a run-scoped unguessable sentinel; embed in the producer response + consumer path.
    let mut tg = TaintGen::new(2024);
    let sentinel = tg.next_marker("id");
    let producer = obs("POST /users", &format!(r#"{{"id":"{sentinel}","name":"esm"}}"#));
    let consumer = obs(&format!("GET /users/{sentinel}"), r#"{"ok":true}"#);
    let links = correlate_observations(&[producer, consumer]);
    assert_eq!(links.len(), 1, "exactly one create→consume edge");
    let link = &links[0];
    assert_eq!(link.producer, "POST /users");
    assert_eq!(link.consumer, "GET /users/{id}", "consumer normalized to op-template");
    assert_eq!(link.identifier, "id");
}

#[test]
fn correlate_stale_sentinel_no_false_edge() {
    // A DIFFERENT-seed sentinel (stale) in the producer cannot match the consumer ⇒ no edge.
    let fresh = TaintGen::new(2024).next_marker("id");
    let stale = TaintGen::new(9999).next_marker("id");
    assert_ne!(fresh, stale, "different seed ⇒ different unguessable marker");
    let producer = obs("POST /users", &format!(r#"{{"id":"{stale}"}}"#));
    let consumer = obs(&format!("GET /users/{fresh}"), r#"{"ok":true}"#);
    let links = correlate_observations(&[producer, consumer]);
    assert!(links.is_empty(), "stale marker must NOT produce a false EffectLink (FP mode #2)");
}

#[test]
fn correlate_empty_batch_no_edges() {
    assert!(correlate_observations(&[]).is_empty());
}

#[test]
fn correlate_no_overlap_no_edges() {
    let producer = obs("POST /users", r#"{"id":"abc"}"#);
    let consumer = obs("GET /users/zzz", r#"{"ok":true}"#);
    let links = correlate_observations(&[producer, consumer]);
    assert!(links.is_empty(), "no value overlap ⇒ no edge");
}

#[test]
fn openapi_correlate_delegate_matches_engine() {
    let adapter = OpenApiAdapter::new();
    let sentinel = TaintGen::new(7).next_marker("id");
    let links: Vec<EffectLink> = adapter.correlate(&[
        obs("POST /users", &format!(r#"{{"id":"{sentinel}"}}"#)),
        obs(&format!("GET /users/{sentinel}"), "{}"),
    ]);
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].identifier, "id");
}

// ══ DISCOVER-04: schema-aware synthesize (RT-04) ═══════════════════════════════

#[test]
fn openapi_synthesize_fills_schema_derived_bindings() {
    let adapter = OpenApiAdapter::new();
    let op = &adapter.normalize(&obs(
        "GET /users/1",
        r#"{"id":"550e8400-e29b-41d4-a716-446655440000","name":"esm"}"#,
    ))[0];
    // Caller supplies ONLY name; id (required) is filled from the schema.
    let msg: ExecutableMessage = adapter
        .synthesize(op, &[("name".to_string(), "alice".to_string())])
        .expect("synthesizes");
    let body = msg.body.as_ref().unwrap();
    assert!(body.contains("alice"), "explicit binding carried");
    assert!(
        body.contains("00000000-0000-4000-8000-000000000000"),
        "required `id` filled with the uuid schema placeholder"
    );
    assert_eq!(msg.method, "GET");
}

#[test]
fn openapi_synthesize_schema_aware_via_invoke_realization() {
    // The RT-04 end-to-end: an Invoke gene for a discovered op → synthesize draws schema
    // bindings → a valid ExecutableMessage. Mirrors realize_invoke's synthesize step.
    let adapter = OpenApiAdapter::new();
    let op = &adapter.normalize(&obs(
        "POST /users",
        r#"{"id":"550e8400-e29b-41d4-a716-446655440000","name":"esm"}"#,
    ))[0];
    // The gene carries no explicit bindings; synthesize fills BOTH required fields from schema.
    let empty: Vec<(String, String)> = Vec::new();
    let msg = adapter.synthesize(op, &empty).expect("synthesizes with schema-derived bindings");
    let body = msg.body.as_ref().unwrap();
    assert!(body.contains("id"), "schema-derived id present");
    assert!(body.contains("name"), "schema-derived name present");
    // sanity: the body is a valid JSON object
    let parsed: serde_json::Value = serde_json::from_str(body).expect("valid JSON body");
    assert!(parsed.is_object());
}

#[test]
fn openapi_synthesize_schema_blind_when_no_schema() {
    // An op with NO inferred_schema (P74 schema-blind behavior) ⇒ uses explicit bindings only.
    let adapter = OpenApiAdapter::new();
    let op = RecoveredOperation {
        adapter: "openapi".to_string(),
        id: "GET /x".to_string(),
        method: "GET".to_string(),
        endpoint: "GET /x".to_string(),
        evidence: vec![],
        reachable: false,
        provenance: DiscoveryProvenance::Observed,
        evidence_status: DiscoveryEvidence::Unconfirmed,
        inferred_schema: None,
    };
    let msg = adapter
        .synthesize(&op, &[("k".to_string(), "v".to_string())])
        .expect("synthesizes");
    let body = msg.body.as_ref().unwrap();
    assert!(body.contains(r#""k":"v""#), "explicit binding used; no schema augmentation");
}

#[test]
fn graphql_synthesize_builds_query_document() {
    let adapter = GraphQlAdapter::new();
    let op = &adapter.normalize(&obs(
        "/graphql",
        r#"{"data":{"user":{"id":"550e8400-e29b-41d4-a716-446655440000","name":"esm"}}}"#,
    ))[0];
    let msg = adapter.synthesize(op, &[]).expect("synthesizes");
    let body = msg.body.as_ref().unwrap();
    assert!(body.contains("query"), "GraphQL request document");
    assert!(body.contains("user"), "op field named");
    assert!(body.contains("id") && body.contains("name"), "schema-derived selection");
}

#[test]
fn ws_synthesize_builds_frame_body() {
    let adapter = WsAdapter::new();
    let op = &adapter.normalize(&obs(
        "ws://x/live",
        r#"{"id":"550e8400-e29b-41d4-a716-446655440000","msg":"hi"}"#,
    ))[0];
    let msg = adapter.synthesize(op, &[]).expect("synthesizes");
    let body = msg.body.as_ref().unwrap();
    assert!(body.contains("id"));
    assert!(body.contains("msg"));
    let parsed: serde_json::Value = serde_json::from_str(body).expect("valid JSON frame");
    assert!(parsed.is_object());
}

// ── determinism: same canned input ⇒ same schema state (EVO-03) ════════════════

#[test]
fn normalize_is_deterministic_across_runs() {
    let run = || {
        let a = OpenApiAdapter::new();
        a.normalize(&obs("GET /u/1", r#"{"id":"550e8400-e29b-41d4-a716-446655440000","x":"a"}"#));
        a.normalize(&obs("GET /u/2", r#"{"id":"11111111-1111-4111-8111-111111111111","y":5}"#));
        schema_of(&a.normalize(&obs("GET /u/3", r#"{"id":"22222222-2222-4222-8222-222222222222}"#))[0]).to_json()
    };
    assert_eq!(run(), run(), "fixed canned input ⇒ byte-identical schema state");
}

// ── RecoveredOperation inferred_schema serde neutrality (RT-03) ═════════════════

#[test]
fn recovered_operation_default_has_no_inferred_schema_field() {
    let op = RecoveredOperation::default();
    let json = serde_json::to_string(&op).unwrap();
    assert!(
        !json.contains("inferred_schema"),
        "default op must NOT serialize inferred_schema (skip_serializing_if; byte-neutral)"
    );
    assert!(op.inferred_schema.is_none());
}

#[test]
fn recovered_operation_inferred_schema_round_trips() {
    let op = RecoveredOperation {
        adapter: "openapi".into(),
        id: "GET /x".into(),
        method: "GET".into(),
        endpoint: "GET /x".into(),
        evidence: vec![],
        reachable: false,
        provenance: DiscoveryProvenance::Observed,
        evidence_status: DiscoveryEvidence::Inferred,
        inferred_schema: Some(InferredSchema::default().to_json()),
    };
    let json = serde_json::to_string(&op).unwrap();
    assert!(json.contains("inferred_schema"));
    let de: RecoveredOperation = serde_json::from_str(&json).unwrap();
    assert!(de.inferred_schema.is_some());
}

// ── Invoke gene → schema-aware synthesize path sanity ══════════════════════════

#[test]
fn invoke_gene_for_discovered_op_uses_schema_via_realize_path() {
    // Demonstrates the RT-04 layering: normalize recovers the op+schema; the Invoke gene's
    // element_ref names the op; synthesize uses the schema. (realize_invoke itself is async +
    // needs a harness; here we exercise the pure synthesize half it delegates to.)
    let adapter = OpenApiAdapter::new();
    let op = &adapter.normalize(&obs(
        "GET /users/9",
        r#"{"id":"550e8400-e29b-41d4-a716-446655440000","name":"esm"}"#,
    ))[0];
    let gene = Gene::new(
        ElementRef::new(format!("op:openapi:{}", op.id)),
        Action::Invoke,
        None,
    );
    // The gene's element_ref names the op; the realization would call synthesize(op, []).
    let msg = adapter.synthesize(op, &[]).expect("schema-aware synthesize");
    assert!(gene.action == Action::Invoke);
    assert!(msg.body.as_ref().unwrap().contains("id"));
}
