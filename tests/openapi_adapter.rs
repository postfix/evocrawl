//! P35 (OPENAPI-01..04, DEPS-01): the REST/OpenAPI recovery engine — spec import (JSON + YAML),
//! description-free surface recovery, §9.1 evidence fusion, DEPS-01 id correlation, and the concrete
//! GET-endpoint fold. Gated on `proto-openapi` (the adapter only exists then); a default
//! `cargo test` sees zero tests here. Run with:
//!   cargo test --features proto-openapi --test openapi_adapter
#![cfg(feature = "proto-openapi")]

use evocrawl::crawl::StopReason;
use evocrawl::protocol::openapi::OpenApiAdapter;
use evocrawl::report::{AttackSurface, PageEntry};
use evocrawl::surface::{RestOperation, RestParam};

/// A minimal OpenAPI 3.1 spec (JSON): `/users` GET (collection), `/users/{id}` GET (by-id, one path
/// param), `/orders` POST (mutating, JSON request body).
const SPEC_JSON: &str = r#"{
  "openapi": "3.1.0",
  "info": { "title": "fixture", "version": "1.0.0" },
  "servers": [ { "url": "https://api.example.com" } ],
  "paths": {
    "/users": {
      "get": { "responses": { "200": { "description": "ok" } } }
    },
    "/users/{id}": {
      "get": {
        "parameters": [
          { "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }
        ],
        "responses": { "200": { "description": "ok" } }
      }
    },
    "/orders": {
      "post": {
        "requestBody": {
          "content": { "application/json": { "schema": { "type": "object" } } }
        },
        "responses": { "201": { "description": "created" } }
      }
    }
  }
}"#;

/// The SAME fixture as YAML — proves the `from_yaml` backend recovers identical operations.
const SPEC_YAML: &str = r#"
openapi: "3.1.0"
info:
  title: fixture
  version: "1.0.0"
servers:
  - url: "https://api.example.com"
paths:
  /users:
    get:
      responses:
        "200":
          description: ok
  /users/{id}:
    get:
      parameters:
        - name: id
          in: path
          required: true
          schema:
            type: string
      responses:
        "200":
          description: ok
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema:
              type: object
      responses:
        "201":
          description: created
"#;

fn find<'a>(ops: &'a [RestOperation], method: &str, path: &str) -> &'a RestOperation {
    ops.iter()
        .find(|o| o.method == method && o.path == path)
        .unwrap_or_else(|| panic!("missing {method} {path} in {ops:?}"))
}

fn base_op(method: &str, path: &str, reachable: bool, provenance: &[&str]) -> RestOperation {
    RestOperation {
        method: method.to_string(),
        path: path.to_string(),
        server: String::new(),
        params: Vec::new(),
        has_request_body: false,
        request_body_media_types: Vec::new(),
        security: Vec::new(),
        provenance: provenance.iter().map(|s| s.to_string()).collect(),
        reachable,
        mutating: !matches!(method, "GET" | "HEAD" | "OPTIONS" | "TRACE"),
        #[cfg(feature = "proto")]
        request_body_schema: None,
        #[cfg(feature = "proto")]
        answer_fields: Default::default(),
    }
}

fn surface_with(pages: Vec<PageEntry>) -> AttackSurface {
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
        #[cfg(feature = "proto")]
        rest_operations: Vec::new(),
        #[cfg(feature = "proto")]
        graphql_operations: Vec::new(),
        #[cfg(feature = "proto")]
        ws_endpoints: Vec::new(),
        #[cfg(feature = "proto")]
        soap_operations: Vec::new(),
        #[cfg(feature = "proto")]
        grpcweb_endpoints: Vec::new(),
        #[cfg(feature = "proto")]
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

// (a) JSON import: correct method/path/params/server; spec ops reachable==false; POST mutating==true.
#[test]
fn imports_json_spec_with_correct_shape_and_honest_reachability() {
    let ops = OpenApiAdapter::import_spec(SPEC_JSON).expect("json spec must parse");
    assert_eq!(ops.len(), 3, "three operations recovered: {ops:?}");

    // Every spec-only op is unconfirmed (§9.1/H3 — never trust a stale spec).
    assert!(
        ops.iter().all(|o| !o.reachable),
        "spec ops must all be reachable=false"
    );
    // Provenance is the spec tag on every op.
    assert!(
        ops.iter()
            .all(|o| o.provenance == vec!["openapi-spec".to_string()])
    );
    // Server carried from spec `servers[0]`.
    assert!(ops.iter().all(|o| o.server == "https://api.example.com"));

    let users = find(&ops, "GET", "/users");
    assert!(!users.mutating);
    assert!(users.params.is_empty());

    let by_id = find(&ops, "GET", "/users/{id}");
    assert_eq!(
        by_id.params,
        vec![RestParam {
            name: "id".to_string(),
            location: "path".to_string(),
            required: true,
        }],
        "by-id op carries the resolved path param"
    );

    let orders = find(&ops, "POST", "/orders");
    assert!(orders.mutating, "POST is mutating");
    assert!(orders.has_request_body, "POST declares a request body");
    assert!(
        orders
            .request_body_media_types
            .contains(&"application/json".to_string()),
        "request-body media type recovered: {:?}",
        orders.request_body_media_types
    );
}

// (b) YAML import of the SAME spec → the same operations (proves the yaml-spec backend).
#[test]
fn imports_yaml_spec_matching_json_import() {
    let json_ops = OpenApiAdapter::import_spec(SPEC_JSON).expect("json parse");
    let yaml_ops = OpenApiAdapter::import_spec(SPEC_YAML).expect("yaml parse");
    assert_eq!(
        json_ops, yaml_ops,
        "YAML and JSON of the same spec must recover identical operations"
    );
}

// (c) recover_from_surface: an observed page → a live GET op, reachable==true, provenance ["observed"].
#[test]
fn recovers_observed_pages_as_reachable_get_ops() {
    let surface = surface_with(vec![PageEntry {
        url: "https://api.example.com/users?active=1".to_string(),
        status: 200,
        auth_state: "unauthenticated".to_string(),
    }]);
    let ops = OpenApiAdapter::recover_from_surface(&surface);
    assert_eq!(ops.len(), 1, "one observed op: {ops:?}");
    let op = &ops[0];
    assert_eq!(op.method, "GET");
    assert_eq!(op.path, "/users");
    assert!(
        op.reachable,
        "an observed page was fetched live → reachable"
    );
    assert_eq!(op.provenance, vec!["observed".to_string()]);
    assert_eq!(op.server, "https://api.example.com");
    assert_eq!(
        op.params,
        vec![RestParam {
            name: "active".to_string(),
            location: "query".to_string(),
            required: false,
        }],
        "query keys become query params"
    );
}

// (d) fuse: spec `/users/{id}` (reachable=false) + observed `/users/42` → one merged op,
//     reachable==true, provenance contains BOTH tags, concrete observed path kept.
#[test]
fn fuse_flips_reachable_and_unions_provenance_on_match() {
    let spec = vec![base_op("GET", "/users/{id}", false, &["openapi-spec"])];
    let observed = vec![base_op("GET", "/users/42", true, &["observed"])];
    let fused = OpenApiAdapter::fuse(spec, observed);
    assert_eq!(
        fused.len(),
        1,
        "spec + observed collapse to one op: {fused:?}"
    );
    let op = &fused[0];
    assert!(op.reachable, "observed match flips reachable=true");
    assert!(op.provenance.contains(&"openapi-spec".to_string()));
    assert!(op.provenance.contains(&"observed".to_string()));
    assert_eq!(op.path, "/users/42", "the concrete observed path is kept");
}

// (d2) fuse: a spec-only op with no observed match stays reachable=false (never trusted).
#[test]
fn fuse_keeps_spec_only_op_unconfirmed() {
    let spec = vec![base_op("GET", "/admin", false, &["openapi-spec"])];
    let fused = OpenApiAdapter::fuse(spec, Vec::new());
    assert_eq!(fused.len(), 1);
    assert!(!fused[0].reachable, "spec-only op stays reachable=false");
}

// (e) correlate: POST /orders + GET /orders/{id} → exactly one producer-consumer EffectLink.
#[test]
fn correlates_create_to_by_id_read() {
    let ops = vec![
        base_op("POST", "/orders", false, &["openapi-spec"]),
        base_op("GET", "/orders/{id}", false, &["openapi-spec"]),
    ];
    let links = OpenApiAdapter::correlate(&ops);
    assert_eq!(links.len(), 1, "one create→by-id link: {links:?}");
    let link = &links[0];
    assert_eq!(link.producer, "POST /orders");
    assert_eq!(link.consumer, "GET /orders/{id}");
    assert_eq!(link.identifier, "id");
}

// (f) concrete_get_endpoints: excludes `{`-templated and mutating ops; keeps the concrete GET.
#[test]
fn concrete_get_endpoints_excludes_templated_and_mutating() {
    let ops = vec![
        base_op("GET", "/users", true, &["observed"]).with_server("https://api.example.com"),
        base_op("GET", "/users/{id}", true, &["observed"]).with_server("https://api.example.com"),
        base_op("POST", "/orders", true, &["observed"]).with_server("https://api.example.com"),
    ];
    let eps = OpenApiAdapter::concrete_get_endpoints(&ops);
    assert_eq!(eps.len(), 1, "only the concrete non-mutating GET: {eps:?}");
    let ep = &eps[0];
    assert_eq!(ep.url, "https://api.example.com/users");
    assert_eq!(ep.method, "GET");
    assert_eq!(ep.source, "openapi:observed");
}

// Test-local builder extension so (f) can set a server on the base op.
trait WithServer {
    fn with_server(self, server: &str) -> Self;
}
impl WithServer for RestOperation {
    fn with_server(mut self, server: &str) -> Self {
        self.server = server.to_string();
        self
    }
}

/// The same path on a second host is its own operation: deduplication is by method, origin and path.
#[test]
fn recovers_the_same_path_on_two_hosts_as_two_ops() {
    let page = |url: &str| PageEntry { url: url.to_string(), status: 200, auth_state: "unauthenticated".to_string() };
    let mut surface = surface_with(vec![
        page("https://a.example.com/users"),
        page("https://b.example.com/users"),
        page("https://a.example.com/users?again=1"),
    ]);
    surface.discovered_endpoints = ["https://c.example.com/users", "http://a.example.com/users", "https://a.example.com:8443/users"]
        .map(|url| evocrawl::surface::DiscoveredEndpoint { url: url.to_string(), method: "GET".to_string(), source: "js".to_string() })
        .to_vec();
    let ops = OpenApiAdapter::recover_from_surface(&surface);
    let servers: Vec<&str> = ops.iter().map(|op| op.server.as_str()).collect();
    assert_eq!(
        servers,
        [
            "https://a.example.com",
            "https://b.example.com",
            "https://c.example.com",
            "http://a.example.com",
            "https://a.example.com:8443"
        ]
    );
}

/// Hosts are chosen by the target. A described operation is handed to a bounded number of them, the
/// fetched ones first; the others stay operations of their own without the description.
#[test]
fn a_description_is_taken_over_by_a_bounded_number_of_hosts() {
    let spec = OpenApiAdapter::import_spec(SPEC_JSON).expect("spec");
    let mut surface = surface_with(vec![PageEntry {
        url: "https://zz-seen.example.net/users".to_string(),
        status: 200,
        auth_state: "unauthenticated".to_string(),
    }]);
    surface.discovered_endpoints = (0..40)
        .map(|n| evocrawl::surface::DiscoveredEndpoint {
            url: format!("https://h{n:02}.example.net/users"),
            method: "GET".to_string(),
            source: "js".to_string(),
        })
        .collect();
    let ops = OpenApiAdapter::fuse(spec, OpenApiAdapter::recover_from_surface(&surface));
    let took: Vec<&str> = ops
        .iter()
        .filter(|op| op.provenance.iter().any(|p| p == "openapi-spec-other-host"))
        .map(|op| op.server.as_str())
        .collect();
    assert_eq!(took.len(), 8, "{took:?}");
    assert!(took.contains(&"https://zz-seen.example.net"), "the fetched page comes first: {took:?}");
    assert_eq!(ops.iter().filter(|op| op.method == "GET" && op.path == "/users").count(), 42, "no operation is dropped");
}
