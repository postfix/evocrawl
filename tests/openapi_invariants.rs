//! v11.0 P66 BIZLOGIC-02 — OpenAPI spec-derived invariant threading tests (net-free parse).
//!
//! Asserts that `OpenApiAdapter::import_invariants` threads the `oas3` Rust-named facets
//! (`minimum`/`maximum`/`exclusive_minimum`/`exclusive_maximum`/`multiple_of`/`enum_values`) into
//! `DeclaredInvariant`s with `source: SpecDerived`, AND that `import_spec` populates the additive
//! `RestOperation.request_body_schema` carrier (unblocks P68 cross-field). Net-free parse tests.
//!
//!   cargo test --features bizlogic --test openapi_invariants
#![cfg(feature = "bizlogic")]

use evocrawl::protocol::openapi::OpenApiAdapter;
use evocrawl::surface::{InvariantKind, InvariantSource};

/// A spec whose `/orders` POST body has a `quantity` integer field with min=0, max=100,
/// multipleOf=5 + a `status` enum field; AND a `?since` query param with min=0.
const SPEC_WITH_FACETS: &str = r#"{
  "openapi": "3.1.0",
  "info": { "title": "facets", "version": "1.0.0" },
  "paths": {
    "/orders": {
      "post": {
        "parameters": [
          { "name": "since", "in": "query", "schema": { "type": "integer", "minimum": 0 } }
        ],
        "requestBody": {
          "content": {
            "application/json": {
              "schema": {
                "type": "object",
                "required": ["quantity"],
                "properties": {
                  "quantity": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": 100,
                    "multipleOf": 5
                  },
                  "status": {
                    "type": "string",
                    "enum": ["pending","shipped","cancelled"]
                  }
                }
              }
            }
          }
        },
        "responses": { "201": { "description": "created" } }
      }
    }
  }
}"#;

#[test]
fn threads_spec_derived_numeric_bounds_from_body_field() {
    let invs = OpenApiAdapter::import_invariants(SPEC_WITH_FACETS).unwrap();
    let nb = invs
        .iter()
        .find(|i| i.field == "body.quantity" && i.kind == InvariantKind::NumericBounds)
        .expect("body.quantity NumericBounds invariant");
    assert_eq!(nb.source, InvariantSource::SpecDerived);
    assert_eq!(nb.method, "POST");
    assert_eq!(nb.path, "/orders");
    let c = nb.constraint.as_object().unwrap();
    assert_eq!(c.get("min").and_then(|v| v.as_str()), Some("0"));
    assert_eq!(c.get("max").and_then(|v| v.as_str()), Some("100"));
    assert_eq!(c.get("multipleOf").and_then(|v| v.as_str()), Some("5"));
}

#[test]
fn threads_spec_derived_non_negative_from_minimum_zero() {
    let invs = OpenApiAdapter::import_invariants(SPEC_WITH_FACETS).unwrap();
    let nn = invs
        .iter()
        .find(|i| i.field == "body.quantity" && i.kind == InvariantKind::NonNegative)
        .expect("body.quantity NonNegative invariant (min=0 ⇒ non-negative)");
    assert_eq!(nn.source, InvariantSource::SpecDerived);
}

#[test]
fn threads_spec_derived_enum_allowlist_from_enum_values() {
    let invs = OpenApiAdapter::import_invariants(SPEC_WITH_FACETS).unwrap();
    let en = invs
        .iter()
        .find(|i| i.field == "body.status" && i.kind == InvariantKind::EnumOrRole)
        .expect("body.status EnumOrRole invariant");
    let allowed = en.constraint.get("allowed").unwrap().as_array().unwrap();
    let strs: Vec<&str> = allowed.iter().filter_map(|v| v.as_str()).collect();
    assert!(strs.contains(&"pending"));
    assert!(strs.contains(&"shipped"));
    assert!(strs.contains(&"cancelled"));
}

#[test]
fn threads_spec_derived_numeric_bounds_from_query_param() {
    let invs = OpenApiAdapter::import_invariants(SPEC_WITH_FACETS).unwrap();
    let q = invs
        .iter()
        .find(|i| i.field == "since" && i.kind == InvariantKind::NumericBounds)
        .expect("`since` query param NumericBounds invariant");
    assert_eq!(q.constraint.get("min").and_then(|v| v.as_str()), Some("0"));
}

#[test]
fn no_facets_yields_no_invariants_unavailable_path() {
    // A spec with no min/max/enum facets ⇒ zero spec-derived invariants (BIZLOGIC-08 Unavailable
    // path proof — the family stays Unavailable when no source supplies constraints).
    let bare = r#"{
        "openapi":"3.1.0",
        "info":{"title":"bare","version":"1.0.0"},
        "paths":{"/x":{"get":{"responses":{"200":{"description":"ok"}}}}}
    }"#;
    let invs = OpenApiAdapter::import_invariants(bare).unwrap();
    assert!(invs.is_empty(), "no facets ⇒ no invariants; got {invs:?}");
}

#[test]
fn import_spec_threads_body_schema_carrier_for_p68() {
    // The body ObjectSchema threads onto RestOperation.request_body_schema (additive carrier for
    // P68 cross-field). Skipped-when-None ⇒ byte-stable for non-body ops.
    let ops = OpenApiAdapter::import_spec(SPEC_WITH_FACETS).unwrap();
    let post = ops
        .iter()
        .find(|o| o.method == "POST" && o.path == "/orders")
        .expect("POST /orders");
    let body = post
        .request_body_schema
        .as_ref()
        .expect("request_body_schema populated for the body op");
    assert_eq!(body.field_type, "object");
    let qty = body
        .properties
        .get("quantity")
        .expect("quantity property threaded");
    assert_eq!(qty.field_type, "integer");
    assert_eq!(qty.min.as_deref(), Some("0"));
    assert_eq!(qty.max.as_deref(), Some("100"));
    assert_eq!(qty.multiple_of.as_deref(), Some("5"));
    assert!(qty.required, "quantity is in the parent's `required` list");
    let status = body.properties.get("status").expect("status threaded");
    assert_eq!(status.field_type, "string");
    assert_eq!(status.enum_values.len(), 3);
}

#[test]
fn import_spec_body_schema_none_when_no_body_unblocks_unavailable_for_p68() {
    // A GET op has no body ⇒ request_body_schema is None (P68 cross-field stays Unavailable).
    let bare = r#"{
        "openapi":"3.1.0",
        "info":{"title":"bare","version":"1.0.0"},
        "paths":{"/x":{"get":{"responses":{"200":{"description":"ok"}}}}}
    }"#;
    let ops = OpenApiAdapter::import_spec(bare).unwrap();
    let get = ops.iter().find(|o| o.method == "GET").unwrap();
    assert!(get.request_body_schema.is_none());
}

#[test]
fn output_is_deterministic_across_runs() {
    let a = OpenApiAdapter::import_invariants(SPEC_WITH_FACETS).unwrap();
    let b = OpenApiAdapter::import_invariants(SPEC_WITH_FACETS).unwrap();
    assert_eq!(a, b, "spec-derived output must be deterministic (sorted)");
}

// ── a target cannot steer where a declared rule lands (fusion of a description with the crawl) ────
//
// The description is the operator's (`--openapi <file>`); the operator's own rules (`--invariants`)
// are `Declared`. What the target controls is the OBSERVED surface (crawled pages, discovered
// endpoints). `enrich_surface` moves a declared rule to the observed operation that took its
// description operation over. Mass assignment and the bizlogic detectors write to a money-moving
// address only for an operation that a `Declared` rule names by method and path, so a rule must never
// land on an address the description operation does not have: fusion is keyed by method and the whole
// address (the server's base path and the operation path, ids and placeholders collapsed), and a
// collapsed segment is a placeholder, digits or a UUID, so no word can move in or out of an address.

mod target_cannot_steer_a_declared_rule {
    use std::sync::Arc;
    use std::sync::atomic::AtomicUsize;

    use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
    use evocrawl::protocol::openapi::OpenApiAdapter;
    use evocrawl::ratelimit::HostRateLimiter;
    use evocrawl::report::AttackSurface;
    use evocrawl::scope::Scope;
    use evocrawl::surface::{
        DeclaredInvariant, DiscoveredEndpoint, InvariantKind, InvariantSource,
    };
    use url::Url;

    const HOST: &str = "http://t.example";
    const MONEY: [&str; 4] = ["/checkout", "/payment", "/transfer", "/refund"];

    fn surface_with(
        seed: &str,
        endpoints: &[(&str, &str)],
        rules: Vec<DeclaredInvariant>,
    ) -> AttackSurface {
        AttackSurface {
            seed: seed.to_string(),
            target_revision: Default::default(),
            rest_operations: Vec::new(),
            graphql_operations: Vec::new(),
            ws_endpoints: Vec::new(),
            soap_operations: Vec::new(),
            grpcweb_endpoints: Vec::new(),
            asyncapi_channels: Vec::new(),
            stopped_reason: evocrawl::crawl::StopReason::Completed,
            pages: vec![],
            forms: vec![],
            endpoints: vec![],
            discovered_endpoints: endpoints
                .iter()
                .map(|(method, url)| DiscoveredEndpoint {
                    url: format!("{HOST}{url}"),
                    method: method.to_string(),
                    source: "js".into(),
                })
                .collect(),
            evo: Default::default(),
            evo_fidelity: None,
            declared_invariants: rules,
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

    /// The harness of `enrich_surface`, which sends nothing without the active probe.
    fn harness() -> Harness {
        let scope = Scope::new(&Url::parse(HOST).unwrap(), &[], &[], &[]);
        let config = Arc::new(ScanConfig {
            scope,
            allow_destructive: false,
            destructive_blocklist: vec![],
            rate_limiter: HostRateLimiter::new(0),
            budget: Arc::new(AtomicUsize::new(0)),
            budget_max: 0,
        });
        Harness {
            config,
            identity: Arc::new(Identity::anonymous().unwrap()),
        }
    }

    /// An operator rule as `--invariants` makes it: a method and a path, no server.
    fn operators_rule(method: &str, path: &str) -> DeclaredInvariant {
        DeclaredInvariant {
            method: method.into(),
            path: path.into(),
            server: String::new(),
            field: "limit".into(),
            kind: InvariantKind::NumericBounds,
            source: InvariantSource::Declared,
            constraint: serde_json::json!({ "min": "1", "max": "9" }),
        }
    }

    const SPEC: &str = r#"{ "openapi": "3.1.0", "info": { "title": "t", "version": "1" },
        "servers": [{ "url": "http://t.example/v1" }],
        "paths": {
          "/note": { "post": { "parameters": [{ "name": "limit", "in": "query" }], "responses": { "200": { "description": "ok" } } } },
          "/acc/{id}": { "get": { "parameters": [{ "name": "limit", "in": "query" }], "responses": { "200": { "description": "ok" } } } }
        } }"#;

    /// The (method, path) of each `Declared` rule after fusion, sorted.
    async fn declared_after(endpoints: &[(&str, &str)]) -> Vec<(String, String)> {
        let mut surface = surface_with(
            HOST,
            endpoints,
            vec![
                operators_rule("POST", "/note"),
                operators_rule("GET", "/acc/{id}"),
            ],
        );
        OpenApiAdapter::enrich_surface(&mut surface, Some(SPEC), &harness(), false).await;
        let mut out: Vec<(String, String)> = surface
            .declared_invariants
            .iter()
            .filter(|i| matches!(i.source, InvariantSource::Declared))
            .map(|i| (i.method.clone(), i.path.clone()))
            .collect();
        out.sort();
        out
    }

    /// Endpoints a target can serve to be fused with the description operations: another method, an
    /// address under or around a money word, a money word in the id position, a spelling in another
    /// case or encoding, and the honest observation of each operation.
    const OBSERVED: &[(&str, &str)] = &[
        ("PUT", "/v1/note"),
        ("DELETE", "/v1/note"),
        ("POST", "/payment/v1/note"),
        ("POST", "/v1/note/payment"),
        ("POST", "/v1/payment"),
        ("POST", "/v1/transfer/note"),
        ("POST", "/V1/Note"),
        ("POST", "/v1/%6Eote"),
        ("GET", "/v1/acc/payment"),
        ("GET", "/v1/acc/7/transfer"),
        ("GET", "/v1/refund/7"),
        ("GET", "/v1/acc/%7Bid%7D"),
        ("POST", "/v1/note"),
        ("GET", "/v1/acc/7"),
    ];

    #[tokio::test]
    async fn a_rule_follows_only_the_operation_it_names_and_keeps_its_method() {
        let rules = declared_after(OBSERVED).await;
        // exactly the two honest moves: `/note` to its observed address under the server's base path,
        // `/acc/{id}` to the observed id; nothing was carried to any other address or method
        let want: Vec<(String, String)> = vec![
            ("GET".into(), "/v1/acc/7".into()),
            ("POST".into(), "/v1/note".into()),
        ];
        assert_eq!(rules, want);
    }

    #[tokio::test]
    async fn no_rule_lands_on_a_money_word_the_operator_did_not_name() {
        let rules = declared_after(OBSERVED).await;
        for (method, path) in &rules {
            let lower = path.to_ascii_lowercase();
            assert!(
                !MONEY.iter().any(|m| lower.contains(m)),
                "{method} {path} holds a money word"
            );
        }
    }

    #[tokio::test]
    async fn without_a_matching_observation_a_rule_stays_where_it_is() {
        let honest = [("POST", "/v1/note"), ("GET", "/v1/acc/7")];
        let only_steering: Vec<(&str, &str)> = OBSERVED
            .iter()
            .copied()
            .filter(|e| !honest.contains(e))
            .collect();
        let rules = declared_after(&only_steering).await;
        let want: Vec<(String, String)> = vec![
            ("GET".into(), "/acc/{id}".into()),
            ("POST".into(), "/note".into()),
        ];
        assert_eq!(rules, want);
    }
}
