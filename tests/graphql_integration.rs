//! Phase 36 (GRAPHQL-01..03, §9.5) — end-to-end GraphQL recovery integration.
//!
//! Gated on `proto-graphql`; deterministic + in-process (`FixtureServer`).
//!   cargo test --features proto-graphql --test graphql_integration
#![cfg(feature = "proto-graphql")]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use url::Url;

use evocrawl::detect::harness::{EnumBudget, Harness, Identity, ScanConfig};
use evocrawl::protocol::graphql::{GraphQlAdapter, IntrospectionOutcome};
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::scope::Scope;

use common::{FixtureRequest, FixtureServer};

fn harness_for(server: &FixtureServer, budget: usize) -> Harness {
    let seed = Url::parse(&server.base_url()).unwrap();
    let scope = Scope::new(&seed, &[], &[], &[]);
    let config = Arc::new(ScanConfig {
        scope,
        allow_destructive: false, // GraphQL reads must work WITHOUT allow_destructive (read door)
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(budget)),
        budget_max: budget,
    });
    let identity = Arc::new(Identity::anonymous().unwrap());
    Harness { config, identity }
}

/// A small valid introspection response: Query.user(id: ID!): User, Query.search(q: String): Result,
/// Mutation.createUser(name: String): User.
const INTROSPECTION_JSON: &str = r#"{"data":{"__schema":{
  "queryType":{"name":"Query"},
  "mutationType":{"name":"Mutation"},
  "types":[
    {"kind":"OBJECT","name":"Query","fields":[
      {"name":"user","args":[{"name":"id","type":{"kind":"NON_NULL","name":null,"ofType":{"kind":"SCALAR","name":"ID"}}}],"type":{"kind":"OBJECT","name":"User"}},
      {"name":"search","args":[{"name":"q","type":{"kind":"SCALAR","name":"String"}}],"type":{"kind":"OBJECT","name":"Result"}}
    ]},
    {"kind":"OBJECT","name":"Mutation","fields":[
      {"name":"createUser","args":[{"name":"name","type":{"kind":"SCALAR","name":"String"}}],"type":{"kind":"OBJECT","name":"User"}}
    ]}
  ]
}}}"#;

/// SC1: against an introspection-open fixture, the canonical introspection recovers operation +
/// field + arg facts into the surface (schema_existence, NOT reachability).
#[tokio::test]
async fn introspection_open_recovers_operation_facts() {
    let server = FixtureServer::new().await;
    server.register(
        "/graphql",
        Arc::new(|req: &FixtureRequest| {
            if req.body.contains("__schema") {
                (
                    200,
                    "application/json".to_string(),
                    INTROSPECTION_JSON.to_string(),
                )
            } else {
                (
                    200,
                    "application/json".to_string(),
                    r#"{"data":{}}"#.to_string(),
                )
            }
        }),
    );
    let harness = harness_for(&server, 100);
    let ep = format!("{}/graphql", server.base_url());
    let outcome = GraphQlAdapter::introspect(&ep, &harness).await;
    let ops = match outcome {
        IntrospectionOutcome::Open(ops) => ops,
        IntrospectionOutcome::Disabled => panic!("introspection should be open"),
    };
    let user = ops
        .iter()
        .find(|o| o.name == "user" && o.op_type == "query")
        .expect("user query");
    assert!(user.schema_existence, "recovered from schema");
    assert!(
        !user.operation_reachable,
        "schema existence is NOT reachability (§9.5/SC5)"
    );
    assert!(
        user.args.iter().any(|a| a.name == "id" && a.required),
        "id: ID! recovered as required"
    );
    let create = ops
        .iter()
        .find(|o| o.name == "createUser")
        .expect("mutation");
    assert!(create.mutating && create.op_type == "mutation");
}

/// SC2/SC3: introspection-disabled ⇒ Disabled; the fallback ladder recovers via validation-error
/// probing bounded by a RESERVED EnumBudget that never touches the detect budget; a server rejection
/// is signal, not error.
#[tokio::test]
async fn introspection_disabled_degrades_to_bounded_fallback_ladder() {
    let server = FixtureServer::new().await;
    let hits = Arc::new(AtomicUsize::new(0));
    {
        let hits = hits.clone();
        server.register(
            "/graphql",
            Arc::new(move |req: &FixtureRequest| {
                hits.fetch_add(1, Ordering::SeqCst);
                if req.body.contains("__schema") {
                    // Introspection disabled in prod.
                    (400, "application/json".to_string(),
                     r#"{"errors":[{"message":"introspection is disabled"}]}"#.to_string())
                } else if req.body.contains("evocrawl_probe_nonexistent_field") {
                    // Validation error with a field suggestion (§9.5 ladder rung).
                    (400, "application/json".to_string(),
                     r#"{"errors":[{"message":"Cannot query field \"evocrawl_probe_nonexistent_field_zzz\" on type \"Query\". Did you mean \"user\"?"}]}"#.to_string())
                } else {
                    (200, "application/json".to_string(), r#"{"data":{"__typename":"Query"}}"#.to_string())
                }
            }),
        );
    }
    let harness = harness_for(&server, 100);
    let ep = format!("{}/graphql", server.base_url());

    // Introspection is Disabled (400).
    assert_eq!(
        GraphQlAdapter::introspect(&ep, &harness).await,
        IntrospectionOutcome::Disabled
    );

    // Fallback ladder under a reserved budget of 5; detect budget must be untouched.
    let detect_before = harness.config.budget.load(Ordering::SeqCst);
    let probe_budget = EnumBudget::new(5);
    let recovered = GraphQlAdapter::probe_fallback(&ep, &harness, &probe_budget).await;
    assert!(
        recovered
            .iter()
            .any(|o| o.name == "user" && o.recovery == "validation-error"),
        "validation-error field suggestion recovered a field: {recovered:?}"
    );
    assert!(
        recovered.iter().all(|o| !o.operation_reachable),
        "ladder recoveries are not reachable"
    );
    assert_eq!(
        harness.config.budget.load(Ordering::SeqCst),
        detect_before,
        "reserved probe budget must NEVER decrement the detect budget (SC3 non-starvation)"
    );
    assert!(
        probe_budget.remaining() < 5,
        "the reserved budget was spent by probing"
    );
}

/// SC3: bounded probing is deterministic and treats a server rejection as signal (no amplification):
/// a tiny reserved budget stops the pass early without error.
#[tokio::test]
async fn bounded_probe_stops_on_exhausted_reserved_budget() {
    let server = FixtureServer::new().await;
    let hits = Arc::new(AtomicUsize::new(0));
    {
        let hits = hits.clone();
        server.register(
            "/graphql",
            Arc::new(move |_req: &FixtureRequest| {
                hits.fetch_add(1, Ordering::SeqCst);
                (
                    400,
                    "application/json".to_string(),
                    r#"{"errors":[{"message":"nope"}]}"#.to_string(),
                )
            }),
        );
    }
    let harness = harness_for(&server, 100);
    let ep = format!("{}/graphql", server.base_url());
    let probe_budget = EnumBudget::new(1); // only ONE probe permitted
    let _ = GraphQlAdapter::probe_fallback(&ep, &harness, &probe_budget).await;
    assert!(
        hits.load(Ordering::SeqCst) <= 1,
        "bounded: at most the reserved budget of probes sent"
    );
}

/// SC4: a recovered query op with a string arg is exercised via the P34 JSON door; the payload is
/// reflected — the XSS oracle substrate — proving exercise flows through the harness read door.
#[tokio::test]
async fn recovered_query_exercised_via_json_door_reflects_payload() {
    let server = FixtureServer::new().await;
    server.register(
        "/graphql",
        Arc::new(|req: &FixtureRequest| {
            // Reflect the request body (which carries the synthesized query + the payload).
            (
                200,
                "application/json".to_string(),
                format!(
                    r#"{{"data":{{"echo":{}}}}}"#,
                    serde_json::to_string(&req.body).unwrap()
                ),
            )
        }),
    );
    let harness = harness_for(&server, 100);
    let ep = format!("{}/graphql", server.base_url());
    // Recover via introspection then exercise the `search(q: String)` query.
    server.register(
        "/graphql",
        Arc::new(|req: &FixtureRequest| {
            if req.body.contains("__schema") {
                (
                    200,
                    "application/json".to_string(),
                    INTROSPECTION_JSON.to_string(),
                )
            } else {
                (
                    200,
                    "application/json".to_string(),
                    format!("<reflected>{}</reflected>", req.body),
                )
            }
        }),
    );
    let ops = match GraphQlAdapter::introspect(&ep, &harness).await {
        IntrospectionOutcome::Open(ops) => ops,
        IntrospectionOutcome::Disabled => panic!("open"),
    };
    let search = ops
        .iter()
        .find(|o| o.name == "search")
        .expect("search query");
    let payload = "<script>alert(1)</script>";
    let res = GraphQlAdapter::exercise(search, "q", payload, &harness)
        .await
        .expect("exercised");
    assert!(
        res.body.contains(payload),
        "payload reflected through the GraphQL JSON door"
    );

    // A mutation is NEVER exercised (read-only, POLICY_BLOCKED).
    let create = ops.iter().find(|o| o.name == "createUser").unwrap();
    assert!(
        GraphQlAdapter::exercise(create, "name", payload, &harness)
            .await
            .is_none(),
        "mutations are never sent"
    );
}

/// SC5: the four-way distinction is preserved — recovering a field (schema-existence) and observing
/// it reachable for the owner does NOT by itself emit any authorization finding/verdict.
#[tokio::test]
async fn four_way_distinction_no_fabricated_authz_finding() {
    use evocrawl::protocol::ProtocolAdapter;
    use evocrawl::protocol::capability::CapabilityStatus;
    let ops = GraphQlAdapter::import_introspection("http://x/graphql", INTROSPECTION_JSON).unwrap();
    // Layer 1 (schema existence) is set; layer 2 (reachability) is NOT — they are distinct.
    let user = ops.iter().find(|o| o.name == "user").unwrap();
    assert!(user.schema_existence);
    assert!(
        !user.operation_reachable,
        "recovering a field is not reaching it (no collapse)"
    );
    // The adapter emits NO authz status — field/resource authz is the IDOR/BOLA detectors' job.
    let caps = GraphQlAdapter::new().report_capability();
    assert!(
        caps.iter().all(|c| c.capability != "authz"),
        "adapter emits no authz verdict"
    );
    assert!(
        caps.iter()
            .any(|c| c.capability == "mutate" && c.status == CapabilityStatus::PolicyBlocked)
    );
}
