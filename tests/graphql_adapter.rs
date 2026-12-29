//! P36 (GRAPHQL-01..03, §9.5): the GraphQL recovery engine — introspection import, TypeRef
//! rendering, endpoint discovery, the validation-error field-suggestion parser, and the read-only
//! (query-only) exercise guard. Gated on `proto-graphql` (the adapter only exists then); a default
//! `cargo test` sees zero tests here. Run with:
//!   cargo test --features proto-graphql --test graphql_adapter
#![cfg(feature = "proto-graphql")]

use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use evocrawl::crawl::StopReason;
use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
use evocrawl::protocol::graphql::{GraphQlAdapter, parse_field_suggestions};
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::report::{AttackSurface, PageEntry};
use evocrawl::scope::Scope;
use evocrawl::surface::{GraphQlArg, GraphQlOperation};
use url::Url;

/// A minimal introspection response: Query root with `user(id: ID!): User` + `search(q: String):
/// [Result]`; Mutation root with `createUser: User`.
const INTROSPECTION_JSON: &str = r#"{
  "data": {
    "__schema": {
      "queryType": { "name": "Query" },
      "mutationType": { "name": "Mutation" },
      "subscriptionType": null,
      "types": [
        {
          "kind": "OBJECT",
          "name": "Query",
          "fields": [
            {
              "name": "user",
              "args": [
                { "name": "id", "type": { "kind": "NON_NULL", "name": null, "ofType": { "kind": "SCALAR", "name": "ID", "ofType": null } } }
              ],
              "type": { "kind": "OBJECT", "name": "User", "ofType": null }
            },
            {
              "name": "search",
              "args": [
                { "name": "q", "type": { "kind": "SCALAR", "name": "String", "ofType": null } }
              ],
              "type": { "kind": "LIST", "name": null, "ofType": { "kind": "OBJECT", "name": "Result", "ofType": null } }
            }
          ],
          "inputFields": null
        },
        {
          "kind": "OBJECT",
          "name": "Mutation",
          "fields": [
            {
              "name": "createUser",
              "args": [],
              "type": { "kind": "OBJECT", "name": "User", "ofType": null }
            }
          ],
          "inputFields": null
        }
      ]
    }
  }
}"#;

fn find<'a>(ops: &'a [GraphQlOperation], name: &str) -> &'a GraphQlOperation {
    ops.iter()
        .find(|o| o.name == name)
        .unwrap_or_else(|| panic!("missing op {name} in {ops:?}"))
}

fn arg<'a>(op: &'a GraphQlOperation, name: &str) -> &'a GraphQlArg {
    op.args
        .iter()
        .find(|a| a.name == name)
        .unwrap_or_else(|| panic!("missing arg {name} on {op:?}"))
}

fn surface_with_pages(pages: Vec<PageEntry>) -> AttackSurface {
    AttackSurface {
        seed: "https://api.example.com/".to_string(),
        stopped_reason: StopReason::Completed,
        pages,
        forms: Vec::new(),
        endpoints: Vec::new(),
        discovered_endpoints: Vec::new(),
        evo: Default::default(),
        evo_fidelity: None,
        target_revision: Default::default(),
        rest_operations: Vec::new(),
        graphql_operations: Vec::new(),
        ws_endpoints: Vec::new(),
        soap_operations: Vec::new(),
        grpcweb_endpoints: Vec::new(),
        asyncapi_channels: Vec::new(),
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

fn page(url: &str) -> PageEntry {
    PageEntry {
        url: url.to_string(),
        status: 200,
        auth_state: "unauthenticated".to_string(),
    }
}

// (a) Introspection import recovers query + mutation ops with the four-way distinction honoured.
#[test]
fn imports_introspection_with_ops_args_and_honest_layers() {
    let ops =
        GraphQlAdapter::import_introspection("https://api.example.com/graphql", INTROSPECTION_JSON)
            .expect("introspection fixture must parse");
    assert_eq!(ops.len(), 3, "three root operations recovered: {ops:?}");

    let user = find(&ops, "user");
    assert_eq!(user.op_type, "query");
    assert!(!user.mutating, "a query is not mutating");
    assert_eq!(user.endpoint, "https://api.example.com/graphql");

    let search = find(&ops, "search");
    assert_eq!(search.op_type, "query");
    assert!(!search.mutating);

    let create = find(&ops, "createUser");
    assert_eq!(create.op_type, "mutation");
    assert!(
        create.mutating,
        "a mutation is mutating (POLICY_BLOCKED, never sent)"
    );

    // SC5 four-way distinction: EVERY op exists in the schema (layer 1) but NONE is reachable
    // (layer 2) — schema existence is never collapsed into reachability.
    for op in &ops {
        assert!(op.schema_existence, "schema existence is layer 1: {op:?}");
        assert!(
            !op.operation_reachable,
            "introspection proves existence, NOT reachability: {op:?}"
        );
        assert_eq!(op.recovery, "introspection");
    }
}

// (b) TypeRef rendering: NON_NULL → `!` + required; LIST → `[…]`.
#[test]
fn renders_typerefs_with_bang_and_list() {
    let ops = GraphQlAdapter::import_introspection("g", INTROSPECTION_JSON).unwrap();

    let id = arg(find(&ops, "user"), "id");
    assert_eq!(id.type_name, "ID!", "NON_NULL wraps the leaf with `!`");
    assert!(id.required, "a NON_NULL arg is required");

    let q = arg(find(&ops, "search"), "q");
    assert_eq!(q.type_name, "String", "a bare scalar renders its name");
    assert!(!q.required, "a nullable arg is not required");

    let search = find(&ops, "search");
    assert_eq!(
        search.return_type, "[Result]",
        "LIST wraps its inner type in `[…]`"
    );
}

// import errors when there is no `data.__schema` (introspection disabled → `{"errors":[…]}`).
#[test]
fn import_errors_without_schema() {
    let disabled = r#"{"errors":[{"message":"GraphQL introspection is not allowed"}]}"#;
    assert!(GraphQlAdapter::import_introspection("g", disabled).is_err());
}

// (c) discover_endpoints finds a `/graphql` page and ignores unrelated ones.
#[test]
fn discovers_graphql_endpoint_from_pages() {
    let surface = surface_with_pages(vec![
        page("https://api.example.com/"),
        page("https://api.example.com/graphql"),
        page("https://api.example.com/health"),
    ]);
    let found = GraphQlAdapter::discover_endpoints(&surface);
    assert_eq!(found, vec!["https://api.example.com/graphql".to_string()]);
}

// (d) The validation-error field-suggestion parser recovers the suggested field name(s).
#[test]
fn parses_did_you_mean_field_suggestion() {
    let body = r#"{"errors":[{"message":"Cannot query field \"usr\" on type \"Query\". Did you mean \"user\"?"}]}"#;
    let names = parse_field_suggestions(body);
    assert_eq!(names, vec!["user".to_string()]);

    // Multiple suggestions, preserved in order and deduplicated.
    let multi = r#"{"errors":[{"message":"Did you mean \"user\" or \"users\"?"}]}"#;
    assert_eq!(
        parse_field_suggestions(multi),
        vec!["user".to_string(), "users".to_string()]
    );

    // No suggestion clause → nothing recovered (a rejection is signal, not a fabricated field).
    let none = r#"{"errors":[{"message":"Query complexity exceeds maximum"}]}"#;
    assert!(parse_field_suggestions(none).is_empty());
}

fn test_harness() -> Harness {
    let seed = Url::parse("https://api.example.com/").unwrap();
    let config = Arc::new(ScanConfig {
        scope: Scope::new(&seed, &[], &[], &[]),
        allow_destructive: false,
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(1000)),
        budget_max: 1000,
    });
    Harness {
        config,
        identity: Arc::new(Identity::anonymous().unwrap()),
    }
}

// (e) exercise refuses to send a mutation — read-only monopoly (§9.5), returns None before any I/O.
#[tokio::test]
async fn exercise_never_sends_a_mutation() {
    let harness = test_harness();
    let mutation = GraphQlOperation {
        name: "createUser".to_string(),
        op_type: "mutation".to_string(),
        endpoint: "https://api.example.com/graphql".to_string(),
        args: Vec::new(),
        return_type: "User".to_string(),
        recovery: "introspection".to_string(),
        schema_existence: true,
        operation_reachable: false,
        mutating: true,
    };
    let out = GraphQlAdapter::exercise(&mutation, "name", "attacker", &harness).await;
    assert!(out.is_none(), "a mutation is POLICY_BLOCKED and never sent");
}
