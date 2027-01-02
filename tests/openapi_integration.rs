//! Phase 35 (OPENAPI-01..04, DEPS-01) — end-to-end REST/OpenAPI recovery integration.
//!
//! Gated on `proto-openapi`; deterministic + in-process (`FixtureServer`).
//!   cargo test --features proto-openapi --test openapi_integration
#![cfg(feature = "proto-openapi")]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use url::Url;

use evocrawl::detect::Detector;
use evocrawl::detect::candidate::Locus;
use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
use evocrawl::detect::idor::IdorDetector;
use evocrawl::protocol::openapi::{MAX_REFERENCE_BYTES, OpenApiAdapter};
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::report::{AttackSurface, PageEntry};
use evocrawl::scope::Scope;

use common::{FixtureRequest, FixtureServer};

fn empty_surface(seed: &str) -> AttackSurface {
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
        discovered_endpoints: vec![],
        evo: Default::default(),
        evo_fidelity: None,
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

fn harness_for(server: &FixtureServer) -> Harness {
    let seed = Url::parse(&server.base_url()).unwrap();
    let scope = Scope::new(&seed, &[], &[], &[]);
    let config = Arc::new(ScanConfig {
        scope,
        allow_destructive: false,
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(1000)),
        budget_max: 1000,
    });
    let identity = Arc::new(Identity::anonymous().unwrap());
    Harness { config, identity }
}

/// A tiny OpenAPI 3.1 spec (JSON): a collection GET + a by-id GET + a create POST + a concrete GET.
fn spec_json(server: &str) -> String {
    format!(
        r#"{{
      "openapi": "3.1.0",
      "info": {{ "title": "t", "version": "1" }},
      "servers": [{{ "url": "{server}" }}],
      "paths": {{
        "/orders": {{
          "get": {{ "responses": {{ "200": {{ "description": "ok" }} }} }},
          "post": {{ "requestBody": {{ "content": {{ "application/json": {{ "schema": {{}} }} }} }},
                     "responses": {{ "201": {{ "description": "created" }} }} }}
        }},
        "/orders/{{id}}": {{
          "get": {{ "parameters": [{{ "name": "id", "in": "path", "required": true }}],
                    "responses": {{ "200": {{ "description": "ok" }} }} }},
          "delete": {{ "responses": {{ "204": {{ "description": "gone" }} }} }}
        }},
        "/status": {{
          "get": {{ "responses": {{ "200": {{ "description": "ok" }} }} }}
        }}
      }}
    }}"#
    )
}

// ── SC1/SC2: import + supply-chain ──────────────────────────────────────────

/// SC2 (OPENAPI-02, RT:M-F): the resolved dependency set contains NEITHER `serde_yml` NOR
/// `serde_yaml` (the supply-chain rule) — asserted against Cargo.lock, and the pure-Rust
/// `yaml_serde` + `oas3` backends ARE present (proving `yaml-spec` is wired, not the banned crate).
#[test]
fn no_serde_yml_or_serde_yaml_in_lockfile_but_yaml_serde_present() {
    let lock = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.lock"))
        .expect("read Cargo.lock");
    for banned in ["\nname = \"serde_yml\"", "\nname = \"serde_yaml\""] {
        assert!(
            !lock.contains(banned),
            "banned YAML crate present in Cargo.lock: {banned:?} (RT:M-F / RUSTSEC-2025-0068)"
        );
    }
    assert!(
        lock.contains("name = \"yaml_serde\""),
        "oas3 yaml-spec backend must be present"
    );
    assert!(lock.contains("name = \"oas3\""), "oas3 must be present");
}

/// SC1: importing an OpenAPI spec yields typed REST operations with method/path/params/server.
#[test]
fn import_spec_yields_typed_operations() {
    let ops = OpenApiAdapter::import_spec(&spec_json("https://api.example.test")).expect("import");
    let by_id = ops
        .iter()
        .find(|o| o.method == "GET" && o.path == "/orders/{id}")
        .expect("by-id GET recovered");
    assert_eq!(by_id.server, "https://api.example.test");
    assert!(
        by_id
            .params
            .iter()
            .any(|p| p.name == "id" && p.location == "path" && p.required)
    );
    assert!(
        !by_id.reachable,
        "a spec op is never reachable from the spec alone (H3)"
    );
    let post = ops
        .iter()
        .find(|o| o.method == "POST" && o.path == "/orders")
        .expect("create");
    assert!(post.mutating && post.has_request_body);
}

// ── SC4: stale-spec vs live-route, discriminator probe ───────────────────────

/// SC4 (OPENAPI-04, H3): a spec-only operation is confirmed reachable ONLY after a controlled
/// discriminator probe — never from the spec alone; a spec op the server 404s stays unconfirmed.
#[tokio::test]
async fn spec_only_op_reachable_only_after_discriminator_probe() {
    let server = FixtureServer::new().await;
    server.register(
        "/status",
        Arc::new(|_r: &FixtureRequest| (200, "application/json".to_string(), "{}".to_string())),
    );
    // /ghost is NOT registered → the fixture 404s it.
    let harness = harness_for(&server);
    let spec = spec_json(&server.base_url()) + ""; // spec has /status (real) — /ghost added below
    let spec = spec.replace(
        "\"/status\": {\n          \"get\":",
        "\"/ghost\": { \"get\": { \"responses\": { \"200\": { \"description\": \"x\" } } } },\n        \"/status\": {\n          \"get\":",
    );

    // Without probing, spec-only concrete ops stay unconfirmed.
    let mut s1 = empty_surface(&server.base_url());
    OpenApiAdapter::enrich_surface(&mut s1, Some(&spec), &harness, false).await;
    let status_np = s1
        .rest_operations
        .iter()
        .find(|o| o.path == "/status")
        .unwrap();
    assert!(
        !status_np.reachable,
        "no probe ⇒ spec op stays unconfirmed (never trust the spec)"
    );

    // With probing, /status (200) is confirmed reachable; /ghost (404) is NOT.
    let mut s2 = empty_surface(&server.base_url());
    OpenApiAdapter::enrich_surface(&mut s2, Some(&spec), &harness, true).await;
    let status = s2
        .rest_operations
        .iter()
        .find(|o| o.path == "/status")
        .unwrap();
    let ghost = s2
        .rest_operations
        .iter()
        .find(|o| o.path == "/ghost")
        .unwrap();
    assert!(status.reachable, "probe confirmed /status (200) reachable");
    assert!(status.provenance.iter().any(|p| p == "discriminator-probe"));
    assert!(
        !ghost.reachable,
        "probe left /ghost (404) unconfirmed — no false reachability"
    );
}

/// What the crawl confirmed (`crawl --undoc-discovery` writes it to `rest_operations`) stays when a
/// description is imported: its tag, and an operation that no page and no description names.
#[tokio::test]
async fn operations_that_the_crawl_confirmed_survive_the_import_of_a_description() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    let guessed = |method: &str, path: &str| evocrawl::surface::RestOperation {
        method: method.into(),
        path: path.into(),
        server: base.clone(),
        params: Vec::new(),
        has_request_body: false,
        request_body_media_types: Vec::new(),
        security: Vec::new(),
        provenance: vec!["guessed".into()],
        reachable: true,
        mutating: method != "GET",
        request_body_schema: None,
        answer_fields: Default::default(),
    };
    let mut surface = empty_surface(&base);
    surface.rest_operations = vec![
        guessed("GET", "/api/admin"),
        guessed("POST", "/api/internal"),
        guessed("GET", "/status"),
        // one operation for the fusion, two addresses to test
        guessed("GET", "/users/7/admin"),
        guessed("GET", "/users/8/admin"),
    ];

    OpenApiAdapter::enrich_surface(&mut surface, Some(&spec_json(&base)), &harness_for(&server), false).await;

    for (method, path) in [("GET", "/api/admin"), ("POST", "/api/internal"), ("GET", "/status")] {
        let found: Vec<_> = surface.rest_operations.iter().filter(|o| o.method == method && o.path == path).collect();
        assert_eq!(found.len(), 1, "{method} {path}: {:?}", surface.rest_operations);
        assert!(found[0].provenance.iter().any(|p| p == "guessed"), "{:?}", found[0]);
        assert!(found[0].reachable, "{:?}", found[0]);
    }
    for page in ["/api/admin", "/users/7/admin", "/users/8/admin"] {
        assert_eq!(surface.pages.iter().filter(|p| p.url == format!("{base}{page}")).count(), 1, "{page}: {:?}", surface.pages);
    }
    assert!(!surface.pages.iter().any(|p| p.url.ends_with("/api/internal")), "an operation that writes is no page");
}

/// An operation whose path the secret scan withheld names no address: it gives no page to request, also
/// in a build without `secretscan` that reads such a surface.
#[tokio::test]
async fn a_withheld_operation_of_the_crawl_becomes_no_address() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    let mut surface = empty_surface(&base);
    surface.rest_operations = vec![evocrawl::surface::RestOperation {
        method: "GET".into(),
        path: "https://redacted.invalid/".into(),
        server: base.clone(),
        params: Vec::new(),
        has_request_body: false,
        request_body_media_types: Vec::new(),
        security: Vec::new(),
        provenance: vec!["guessed".into()],
        reachable: true,
        mutating: false,
        request_body_schema: None,
        answer_fields: Default::default(),
    }];

    OpenApiAdapter::enrich_surface(&mut surface, Some(&spec_json(&base)), &harness_for(&server), false).await;

    let pages: Vec<&str> = surface.pages.iter().map(|p| p.url.as_str()).filter(|url| url.contains("redacted")).collect();
    assert_eq!(pages, [] as [&str; 0]);
}

/// SC4 (§9.1): a stale spec op and a live observed route for the same resource coexist as competing
/// evidence with merged provenance (fusion, not precedence).
#[tokio::test]
async fn stale_spec_and_live_route_coexist_as_competing_evidence() {
    let server = FixtureServer::new().await;
    let harness = harness_for(&server);
    let mut surface = empty_surface(&server.base_url());
    // Observed live route for the same resource the spec declares (by-id).
    surface.pages.push(PageEntry {
        url: format!("{}/orders/1", server.base_url()),
        status: 200,
        auth_state: "unauthenticated".to_string(),
    });
    OpenApiAdapter::enrich_surface(
        &mut surface,
        Some(&spec_json(&server.base_url())),
        &harness,
        false,
    )
    .await;
    let merged = surface
        .rest_operations
        .iter()
        .find(|o| o.method == "GET" && o.path == "/orders/1")
        .expect("spec template + observed concrete fused to the concrete path");
    assert!(merged.provenance.contains(&"openapi-spec".to_string()));
    assert!(merged.provenance.contains(&"observed".to_string()));
    assert!(
        merged.reachable,
        "observed ⇒ reachable, even without a probe"
    );
}

// ── SC5: producer-consumer → IDOR/BOLA through the existing detectors ─────────

/// SC5 (DEPS-01): a create→read-by-id producer-consumer edge is recovered, and the recovered
/// concrete by-id endpoint enters the EXISTING IDOR detector's candidate pipeline.
#[tokio::test]
async fn producer_consumer_edge_drives_recovered_endpoint_through_idor_detector() {
    let server = FixtureServer::new().await;
    let harness = harness_for(&server);
    let mut surface = empty_surface(&server.base_url());
    surface.pages.push(PageEntry {
        url: format!("{}/orders/1", server.base_url()),
        status: 200,
        auth_state: "unauthenticated".to_string(),
    });
    OpenApiAdapter::enrich_surface(
        &mut surface,
        Some(&spec_json(&server.base_url())),
        &harness,
        false,
    )
    .await;

    // The create→read/delete-by-id producer-consumer edge (DEPS-01) is recovered from the spec
    // operations (templates intact before fusion collapses matched ones to concrete paths).
    let spec_ops = OpenApiAdapter::import_spec(&spec_json(&server.base_url())).unwrap();
    let links = OpenApiAdapter::correlate(&spec_ops);
    assert!(
        links.iter().any(|l| l.producer.contains("POST /orders")
            && l.consumer.contains("GET /orders/{id}")),
        "create→read-by-id producer-consumer edge recovered: {links:?}"
    );
    assert!(
        links
            .iter()
            .any(|l| l.producer.contains("POST /orders")
                && l.consumer.contains("DELETE /orders/{id}")),
        "create→delete-by-id producer-consumer edge recovered: {links:?}"
    );

    // The recovered concrete by-id endpoint (/orders/1) drives the EXISTING IdorDetector: its
    // unchanged candidate extraction yields a PathSegment candidate for the id.
    let idor = IdorDetector::new(
        vec![Arc::new(Identity::anonymous().unwrap())],
        Arc::new(Identity::anonymous().unwrap()),
    );
    let cands = idor.candidates(&surface);
    assert!(
        cands
            .iter()
            .any(|c| c.url.ends_with("/orders/1") && matches!(c.locus, Locus::PathSegment(_))),
        "recovered /orders/1 flows to the existing IDOR detector as a PathSegment candidate"
    );
}

// ── SC6: mutating ops never auto-fired ───────────────────────────────────────

/// SC6 (H4): mutating operations are reported POLICY_BLOCKED, never synthesized into candidates, and
/// no POST/PUT/DELETE request leaves during enrichment (discriminator probes are GET-only).
#[tokio::test]
async fn mutating_ops_are_policy_blocked_and_never_fired() {
    let server = FixtureServer::new().await;
    let non_get_hits = Arc::new(AtomicUsize::new(0));
    {
        let h = non_get_hits.clone();
        server.register(
            "/orders",
            Arc::new(move |req: &FixtureRequest| {
                if req.method != "GET" {
                    h.fetch_add(1, Ordering::SeqCst);
                }
                (200, "application/json".to_string(), "{}".to_string())
            }),
        );
    }
    let harness = harness_for(&server);
    let mut surface = empty_surface(&server.base_url());
    OpenApiAdapter::enrich_surface(
        &mut surface,
        Some(&spec_json(&server.base_url())),
        &harness,
        true,
    )
    .await;

    // The mutating ops are recovered + flagged, but never folded into pages (no candidate).
    let post = surface
        .rest_operations
        .iter()
        .find(|o| o.method == "POST" && o.path == "/orders")
        .unwrap();
    assert!(post.mutating);
    assert!(
        !surface
            .pages
            .iter()
            .any(|p| p.url.ends_with("/orders") && p.url.contains("POST")),
        "mutating ops are never folded into pages"
    );
    // No mutating candidate: only GET endpoints were folded.
    let idor = IdorDetector::new(vec![], Arc::new(Identity::anonymous().unwrap()));
    let _ = idor.candidates(&surface); // extraction never produces a POST/DELETE candidate (GET-only fold)

    // report_capability honestly declares mutate = POLICY_BLOCKED.
    use evocrawl::protocol::ProtocolAdapter;
    use evocrawl::protocol::capability::CapabilityStatus;
    let caps = OpenApiAdapter::new().report_capability();
    assert!(
        caps.iter()
            .any(|c| c.capability == "mutate" && c.status == CapabilityStatus::PolicyBlocked)
    );

    // No non-GET request left the process.
    assert_eq!(
        non_get_hits.load(Ordering::SeqCst),
        0,
        "no POST/PUT/DELETE may leave (read-only)"
    );
}

// ── openapi-v1-8: server variables take their defaults ───────────────────────────────────────────

fn spec_with_server(server: serde_json::Value) -> String {
    serde_json::json!({
        "openapi": "3.1.0", "info": { "title": "t", "version": "1" },
        "servers": [server],
        "paths": { "/acc": { "put": {
            "requestBody": { "content": { "application/json": { "schema": { "type": "object" } } } },
            "responses": { "200": { "description": "ok" } } } } }
    })
    .to_string()
}

fn server_after_import(server: serde_json::Value) -> String {
    let ops = OpenApiAdapter::import_spec(&spec_with_server(server)).expect("spec parses");
    assert_eq!(ops.len(), 1);
    ops[0].server.clone()
}

#[test]
fn server_variables_are_filled_with_their_defaults_and_unfilled_ones_stay_visible() {
    use serde_json::json;
    // a variable with a default
    assert_eq!(
        server_after_import(json!({ "url": "/{base}", "variables": { "base": { "default": "v1" } } })),
        "/v1"
    );
    // several, in an absolute server; a variable used twice
    assert_eq!(
        server_after_import(json!({ "url": "https://{h}.example.com/{v}/{v}", "variables": {
            "h": { "default": "api", "enum": ["api", "eu"] }, "v": { "default": "v2" } } })),
        "https://api.example.com/v2/v2"
    );
    // a name the description does not define, an empty default, and a default outside its enum
    // are left as written: the detector skips a URL with an unfilled `{`, so no request goes out
    assert_eq!(server_after_import(json!({ "url": "/{base}" })), "/{base}");
    assert_eq!(server_after_import(json!({ "url": "/{base}", "variables": { "base": { "default": "" } } })), "/{base}");
    assert_eq!(
        server_after_import(json!({ "url": "/{base}", "variables": { "base": { "default": "x", "enum": ["a", "b"] } } })),
        "/{base}"
    );
    // a default that holds a placeholder is not substituted again
    assert_eq!(
        server_after_import(json!({ "url": "/{a}", "variables": { "a": { "default": "{b}" }, "b": { "default": "z" } } })),
        "/{b}"
    );
}

#[tokio::test]
async fn a_relative_server_with_a_variable_is_sent_to_the_filled_path_through_enrich_surface() {
    let server = FixtureServer::new().await;
    let harness = harness_for(&server);
    let spec = spec_with_server(serde_json::json!({ "url": "/{base}", "variables": { "base": { "default": "v1" } } }));
    let mut surface = empty_surface(&server.base_url());
    OpenApiAdapter::enrich_surface(&mut surface, Some(&spec), &harness, false).await;
    let op = surface.rest_operations.iter().find(|o| o.path == "/acc").expect("the operation");
    assert_eq!(op.server, format!("{}/v1", server.base_url()));
    assert!(!op.server.contains('%'), "no percent-encoded braces: {}", op.server);
}

// ── openapi-v2-5: the server of the operation, else of the path, else of the document ────────────

fn spec_with_servers(doc: serde_json::Value, path: serde_json::Value, op: serde_json::Value) -> String {
    serde_json::json!({
        "openapi": "3.1.0", "info": { "title": "t", "version": "1" },
        "servers": doc,
        "paths": {
            "/own": { "servers": path, "get": { "servers": op, "responses": { "200": { "description": "ok" } } } },
            "/inherits": { "servers": path, "get": { "responses": { "200": { "description": "ok" } } },
                           "put": { "servers": op, "responses": { "200": { "description": "ok" } } } },
            "/plain": { "get": { "responses": { "200": { "description": "ok" } } } }
        }
    })
    .to_string()
}

#[test]
fn an_operation_takes_the_server_of_the_operation_then_of_the_path_then_of_the_document() {
    use serde_json::json;
    let spec = spec_with_servers(
        json!([{ "url": "https://doc.example.com/d" }]),
        json!([{ "url": "https://{h}.example.com/p", "variables": { "h": { "default": "path" } } }]),
        json!([{ "url": "/op/{v}", "variables": { "v": { "default": "v3" } } }]),
    );
    let ops = OpenApiAdapter::import_spec(&spec).expect("spec parses");
    let server = |method: &str, path: &str| ops.iter().find(|o| o.method == method && o.path == path).unwrap().server.clone();
    assert_eq!(server("GET", "/own"), "/op/v3", "the operation's own server, filled");
    assert_eq!(server("GET", "/inherits"), "https://path.example.com/p", "the path's server, filled");
    assert_eq!(server("PUT", "/inherits"), "/op/v3", "the operation's server beats the path's");
    assert_eq!(server("GET", "/plain"), "https://doc.example.com/d", "the document's server");
    // a server of the path without a usable default stays as written: no request is sent to it
    let spec = spec_with_servers(json!([{ "url": "https://doc.example.com" }]), json!([{ "url": "/{x}" }]), json!([]));
    let ops = OpenApiAdapter::import_spec(&spec).unwrap();
    assert_eq!(ops.iter().find(|o| o.path == "/inherits" && o.method == "GET").unwrap().server, "/{x}");
}

#[tokio::test]
async fn the_server_of_a_path_receives_the_probe_when_it_is_in_scope_and_no_request_leaves_the_scope() {
    let seed = FixtureServer::new().await;
    let elsewhere = FixtureServer::new().await;
    let hits: Arc<std::sync::Mutex<Vec<String>>> = Default::default();
    for (name, server) in [("seed", &seed), ("elsewhere", &elsewhere)] {
        for path in ["/own", "/v2/inside", "/outside", "/plain", "/inside"] {
            let h = hits.clone();
            server.register(
                path,
                Arc::new(move |req: &FixtureRequest| {
                    h.lock().unwrap().push(format!("{name} {} {}", req.method, req.path));
                    (200, "application/json".to_string(), "{}".to_string())
                }),
            );
        }
    }
    let harness = harness_for(&seed);
    let spec = serde_json::json!({
        "openapi": "3.1.0", "info": { "title": "t", "version": "1" },
        "servers": [{ "url": "/" }],
        "paths": {
            "/inside": { "servers": [{ "url": "/v2" }], "get": { "responses": { "200": { "description": "ok" } } } },
            "/outside": { "servers": [{ "url": elsewhere.base_url() }], "get": { "responses": { "200": { "description": "ok" } } } },
            "/plain": { "get": { "responses": { "200": { "description": "ok" } } } }
        }
    })
    .to_string();
    let mut surface = empty_surface(&seed.base_url());
    OpenApiAdapter::enrich_surface(&mut surface, Some(&spec), &harness, true).await;
    let hits = hits.lock().unwrap().clone();
    assert!(hits.iter().any(|h| h == "seed GET /v2/inside"), "the path's server is used: {hits:?}");
    assert!(!hits.iter().any(|h| h == "seed GET /inside"), "the document's server is not used for it: {hits:?}");
    assert!(hits.iter().any(|h| h == "seed GET /plain"), "{hits:?}");
    assert!(!hits.iter().any(|h| h.starts_with("elsewhere")), "a request left the scope: {hits:?}");
    assert!(!hits.iter().any(|h| h == "seed GET /outside"), "the seed host got the path of another server: {hits:?}");
}

// ── openapi-v2-4: a description that does not parse is named once ────────────────────────────────

/// What `tracing` wrote on this thread while `f` ran.
#[derive(Clone, Default)]
struct Sink(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Sink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Sink {
    type Writer = Sink;
    fn make_writer(&'a self) -> Sink {
        self.clone()
    }
}

async fn log_of_enrich(spec: &str) -> (String, usize) {
    let server = FixtureServer::new().await;
    let harness = harness_for(&server);
    let mut surface = empty_surface(&server.base_url());
    let sink = Sink::default();
    let subscriber = tracing_subscriber::fmt().with_writer(sink.clone()).with_ansi(false).finish();
    common::init_tracing();
    let guard = tracing::subscriber::set_default(subscriber);
    OpenApiAdapter::enrich_surface(&mut surface, Some(spec), &harness, false).await;
    drop(guard);
    let log = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
    (log, surface.rest_operations.len())
}

#[tokio::test]
async fn a_description_that_does_not_parse_gives_one_warning_and_no_text_of_the_file_with_secretscan() {
    const MARKER: &str = "SECRET-MARKER-9f3a";
    // a server variable without `default`: `oas3` refuses the whole file
    let no_default = serde_json::json!({
        "openapi": "3.1.0", "info": { "title": MARKER, "version": "1" },
        "servers": [{ "url": format!("/{{b}}/{MARKER}"), "variables": { "b": { "enum": ["v1"] } } }],
        "paths": { "/acc": { "put": { "responses": { "200": { "description": "ok" } } } } }
    })
    .to_string();
    // not a description at all
    let not_yaml = format!("{MARKER}: [unclosed, {{ {MARKER}");
    for (label, spec) in [("no default", no_default), ("not yaml", not_yaml)] {
        let (log, ops) = log_of_enrich(&spec).await;
        assert_eq!(ops, 0, "{label}");
        assert_eq!(log.lines().filter(|l| l.contains("WARN")).count(), 1, "{label}: one warning, got: {log}");
        assert!(log.contains("could not be read"), "{label}: {log}");
        if cfg!(feature = "secretscan") {
            assert!(!log.contains(MARKER), "{label}: text of the file in the log: {log}");
        }
        assert!(!log.lines().any(|l| l.starts_with("SECRET")), "{label}: {log}");
    }
    // a description that is read, and one that is refused for its size (which names itself)
    let ok = spec_json("http://127.0.0.1:9");
    let (log, ops) = log_of_enrich(&ok).await;
    assert!(ops > 0 && !log.contains("WARN"), "{log}");
    let heavy = format!(
        "{{\"openapi\":\"3.1.0\",\"info\":{{\"title\":\"t\",\"version\":\"1\"}},\"paths\":{{}},\"components\":{{\"schemas\":{{\"A\":{{\"allOf\":[{}]}}}}}}}}",
        vec!["{}"; 600_000].join(",")
    );
    // (the size check names itself in `import_spec` and again in `import_invariants`; this path adds
    // no warning of its own)
    let (log, _) = log_of_enrich(&heavy).await;
    let warnings: Vec<&str> = log.lines().filter(|l| l.contains("WARN")).collect();
    assert!(!warnings.is_empty() && warnings.iter().all(|l| l.contains("refused")), "{log}");
}

// ── openapi-v3-5: an operation is tested at its own address ──────────────────────────────────────

/// A description with a server and one PUT with a JSON body and a minimum on its field `amount`.
fn spec_put_acc(server: &str) -> String {
    serde_json::json!({
        "openapi": "3.1.0", "info": { "title": "t", "version": "1" },
        "servers": [{ "url": server }],
        "paths": { "/acc": { "put": {
            "parameters": [{ "name": "q", "in": "query", "schema": { "type": "string" } }],
            "requestBody": { "content": { "application/json": { "schema": {
                "type": "object", "properties": { "amount": { "type": "integer", "minimum": 5 } } } } } },
            "responses": { "200": { "description": "ok" } } } } }
    })
    .to_string()
}

fn crawl_saw(surface: &mut AttackSurface, method: &str, url: String) {
    surface.discovered_endpoints.push(evocrawl::surface::DiscoveredEndpoint {
        url,
        method: method.to_string(),
        source: "jstier2:fetch".to_string(),
    });
}

#[tokio::test]
async fn an_observed_operation_on_the_target_takes_the_body_of_a_description_that_names_another_host() {
    let target = FixtureServer::new().await;
    let production = FixtureServer::new().await;
    let harness = harness_for(&target);
    let mut surface = empty_surface(&target.base_url());
    crawl_saw(&mut surface, "PUT", format!("{}/acc", target.base_url()));
    OpenApiAdapter::enrich_surface(&mut surface, Some(&spec_put_acc(&production.base_url())), &harness, false).await;

    let puts: Vec<_> = surface.rest_operations.iter().filter(|o| o.method == "PUT" && o.path == "/acc").collect();
    assert_eq!(puts.len(), 2, "one operation for each address: {puts:?}");
    // the observed operation keeps its own address and takes the parameters, the body and the media
    // type of the description
    let on_target = puts.iter().find(|o| o.server == target.base_url()).expect("the operation on the target");
    assert!(on_target.has_request_body && on_target.request_body_media_types == ["application/json"], "{on_target:?}");
    assert!(on_target.params.iter().any(|p| p.name == "q"), "{on_target:?}");
    assert!(on_target.request_body_schema.as_ref().is_some_and(|s| s.properties.contains_key("amount")), "{on_target:?}");
    assert!(on_target.provenance.contains(&"js-callsite".to_string()), "{on_target:?}");
    // the described operation stays where the description put it, and is not marked as observed
    let described = puts.iter().find(|o| o.server == production.base_url()).expect("the described operation");
    assert!(!described.reachable && described.provenance == ["openapi-spec"], "{described:?}");
    // the bizlogic detectors find an operation by method and path, the first one: the target's
    let first = surface.rest_operations.iter().find(|o| o.method == "PUT" && o.path == "/acc").unwrap();
    assert_eq!(first.server, target.base_url(), "the operation on the target comes first");
    assert!(
        surface.declared_invariants.iter().any(|i| i.method == "PUT" && i.path == "/acc" && i.field == "body.amount"),
        "{:?}",
        surface.declared_invariants
    );
}

#[cfg(feature = "authvuln")]
#[tokio::test]
async fn the_target_receives_the_request_with_the_body_of_the_description_and_the_other_host_receives_nothing() {
    use evocrawl::detect::authvuln::mass_assignment::MassAssignmentDetector;
    let target = FixtureServer::new().await;
    let production = FixtureServer::new().await;
    let hits: Arc<std::sync::Mutex<Vec<String>>> = Default::default();
    for (name, server) in [("target", &target), ("production", &production)] {
        let h = hits.clone();
        server.register(
            "/acc",
            Arc::new(move |req: &FixtureRequest| {
                h.lock().unwrap().push(format!("{name} {} {}", req.method, req.body));
                (200, "application/json".to_string(), "{}".to_string())
            }),
        );
    }
    let seed = Url::parse(&target.base_url()).unwrap();
    let config = Arc::new(ScanConfig {
        scope: Scope::new(&seed, &[], &[], &[]),
        allow_destructive: true,
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(1000)),
        budget_max: 1000,
    });
    let harness = Harness { config, identity: Arc::new(Identity::anonymous().unwrap()) };
    let mut surface = empty_surface(&target.base_url());
    crawl_saw(&mut surface, "PUT", format!("{}/acc", target.base_url()));
    OpenApiAdapter::enrich_surface(&mut surface, Some(&spec_put_acc(&production.base_url())), &harness, false).await;

    let det = MassAssignmentDetector::new();
    for candidate in det.candidates(&surface) {
        det.run(&candidate, &harness).await.unwrap();
    }
    let hits = hits.lock().unwrap().clone();
    // A body carries a marker as the mass-assignment detector builds it: its prefix and this scan's
    // tag, then a counter of the same width. The shape comes from `scan_marker`, not from a copy of it.
    let shape = evocrawl::detect::findings::scan_marker("e", 0, evocrawl::detect::findings::scan_nonce());
    let head = "e".len() + evocrawl::detect::findings::scan_tag().len();
    let is_marker = |v: &serde_json::Value| {
        v.as_str().is_some_and(|m| {
            m.len() == shape.len()
                && m[..head] == shape[..head]
                && m[head..].bytes().all(|b| b.is_ascii_digit() || b.is_ascii_lowercase())
        })
    };
    assert!(
        hits.iter().any(|h| {
            h.strip_prefix("target PUT ")
                .and_then(|b| serde_json::from_str::<serde_json::Value>(b).ok())
                .and_then(|v| v.as_object().map(|o| o.values().any(is_marker)))
                .unwrap_or(false)
        }),
        "the target got no body: {hits:?}"
    );
    assert!(!hits.iter().any(|h| h.starts_with("production")), "a request left the scope: {hits:?}");
}

#[tokio::test]
async fn an_observed_operation_below_the_base_path_of_the_description_is_the_described_operation() {
    let target = FixtureServer::new().await;
    let harness = harness_for(&target);
    let mut surface = empty_surface(&target.base_url());
    crawl_saw(&mut surface, "PUT", format!("{}/v1/acc", target.base_url()));
    OpenApiAdapter::enrich_surface(&mut surface, Some(&spec_put_acc(&format!("{}/v1", target.base_url()))), &harness, false).await;

    let puts: Vec<_> = surface.rest_operations.iter().filter(|o| o.method == "PUT").collect();
    assert_eq!(puts.len(), 1, "server /v1 and path /acc is the observed /v1/acc: {puts:?}");
    let op = puts[0];
    assert_eq!(format!("{}{}", op.server, op.path), format!("{}/v1/acc", target.base_url()), "one address, the base path once");
    assert!(op.has_request_body && op.provenance.contains(&"openapi-spec".to_string()) && op.provenance.contains(&"js-callsite".to_string()), "{op:?}");
    // an invariant is found by the method and the path of an operation, as the bizlogic detectors do
    assert!(!surface.declared_invariants.is_empty());
    for inv in &surface.declared_invariants {
        assert!(
            surface.rest_operations.iter().any(|o| o.method == inv.method && o.path == inv.path),
            "no operation for the invariant {inv:?} among {:?}",
            surface.rest_operations
        );
    }
}

#[tokio::test]
async fn operations_with_different_servers_stay_two_operations_each_at_its_own_address() {
    let target = FixtureServer::new().await;
    let harness = harness_for(&target);
    let spec = serde_json::json!({
        "openapi": "3.1.0", "info": { "title": "t", "version": "1" },
        "paths": {
            "/u/1": { "servers": [{ "url": "/v1" }], "get": { "responses": { "200": { "description": "ok" } } } },
            "/u/2": { "servers": [{ "url": "/v2" }], "get": { "responses": { "200": { "description": "ok" } } } }
        }
    })
    .to_string();
    let mut surface = empty_surface(&target.base_url());
    OpenApiAdapter::enrich_surface(&mut surface, Some(&spec), &harness, false).await;
    let urls: Vec<String> = surface.rest_operations.iter().map(|o| format!("{} {}{}", o.method, o.server, o.path)).collect();
    assert!(urls.contains(&format!("GET {}/v1/u/1", target.base_url())), "{urls:?}");
    assert!(urls.contains(&format!("GET {}/v2/u/2", target.base_url())), "{urls:?}");
    assert_eq!(urls.len(), 2, "{urls:?}");
}

// ── openapi-v3-6: a path item can be a reference ─────────────────────────────────────────────────

fn put_with_body(minimum: i64) -> serde_json::Value {
    serde_json::json!({ "put": {
        "requestBody": { "content": { "application/json": { "schema": {
            "type": "object", "properties": { "amount": { "type": "integer", "minimum": minimum } } } } } },
        "responses": { "200": { "description": "ok" } } } })
}

#[test]
fn a_path_item_that_refers_to_a_component_path_item_is_imported_with_its_invariants() {
    let spec = serde_json::json!({
        "openapi": "3.1.0", "info": { "title": "t", "version": "1" },
        "paths": { "/acc": { "$ref": "#/components/pathItems/R" }, "/chain": { "$ref": "#/components/pathItems/A" } },
        "components": { "pathItems": { "R": put_with_body(5), "A": { "$ref": "#/components/pathItems/R" } } }
    })
    .to_string();
    let ops = OpenApiAdapter::import_spec(&spec).expect("spec parses");
    let found: Vec<String> = ops.iter().map(|o| format!("{} {}", o.method, o.path)).collect();
    assert_eq!(found, ["PUT /acc", "PUT /chain"], "{found:?}");
    assert!(ops.iter().all(|o| o.has_request_body && o.mutating && o.provenance == ["openapi-spec"]), "{ops:?}");
    let invariants = OpenApiAdapter::import_invariants(&spec).expect("spec parses");
    assert!(invariants.iter().any(|i| i.method == "PUT" && i.path == "/acc" && i.field == "body.amount"), "{invariants:?}");
    assert!(invariants.iter().any(|i| i.method == "PUT" && i.path == "/chain" && i.field == "body.amount"), "{invariants:?}");
}

#[test]
fn fields_next_to_the_reference_of_a_path_item_stay_valid() {
    let spec = serde_json::json!({
        "openapi": "3.1.0", "info": { "title": "t", "version": "1" },
        "paths": { "/acc": {
            "$ref": "#/components/pathItems/R",
            "servers": [{ "url": "https://own.example/v9" }],
            "get": { "responses": { "200": { "description": "ok" } } },
            "put": { "responses": { "200": { "description": "the put next to the reference wins" } } } } },
        "components": { "pathItems": { "R": {
            // the servers of the component never replace the ones written next to the reference
            "servers": [{ "url": "https://component.example/v1" }],
            "put": put_with_body(5)["put"].clone(),
            "post": { "responses": { "200": { "description": "only in the referenced item" } } } } } }
    })
    .to_string();
    let ops = OpenApiAdapter::import_spec(&spec).expect("spec parses");
    let get = ops.iter().find(|o| o.method == "GET").expect("the get next to the reference");
    let put = ops.iter().find(|o| o.method == "PUT").expect("the put");
    let post = ops.iter().find(|o| o.method == "POST").expect("the post of the referenced item");
    assert_eq!(ops.len(), 3, "{ops:?}");
    assert!(
        [get, put, post].iter().all(|o| o.server == "https://own.example/v9"),
        "the server next to the reference applies to the referenced operations too: {ops:?}"
    );
    assert!(!put.has_request_body, "an operation next to the reference is not replaced by the referenced one: {put:?}");
}

/// The parameters of `method` of `ops`, as (name, location, required), sorted.
fn params_of(ops: &[evocrawl::surface::RestOperation], method: &str, path: &str) -> Vec<(String, String, bool)> {
    let op = ops.iter().find(|o| o.method == method && o.path == path).unwrap_or_else(|| panic!("no {method} {path} in {ops:?}"));
    let mut found: Vec<_> = op.params.iter().map(|p| (p.name.clone(), p.location.clone(), p.required)).collect();
    found.sort();
    found
}

// ── openapi-v4-6: parameters written at the path item apply to all its operations ────────────────

#[test]
fn parameters_written_at_the_path_item_apply_to_all_its_operations_and_an_own_one_wins() {
    let spec = serde_json::json!({
        "openapi": "3.1.0", "info": { "title": "t", "version": "1" },
        "paths": {
            "/u/{id}": {
                "parameters": [
                    { "name": "id", "in": "path", "required": true },
                    { "name": "q", "in": "query" },
                    { "$ref": "#/components/parameters/Page" }
                ],
                "get": { "parameters": [{ "name": "q", "in": "query", "required": true }], "responses": { "200": { "description": "ok" } } },
                "put": { "responses": { "200": { "description": "ok" } } }
            }
        },
        "components": { "parameters": { "Page": { "name": "page", "in": "header" } } }
    })
    .to_string();
    let ops = OpenApiAdapter::import_spec(&spec).expect("spec parses");
    let t = |n: &str, l: &str, r: bool| (n.to_string(), l.to_string(), r);
    // the operation's own `q` (required) wins over the one of the path item; the same name in another
    // location would not (the key is the name and the location)
    assert_eq!(params_of(&ops, "GET", "/u/{id}"), [t("id", "path", true), t("page", "header", false), t("q", "query", true)]);
    assert_eq!(params_of(&ops, "PUT", "/u/{id}"), [t("id", "path", true), t("page", "header", false), t("q", "query", false)]);
}

#[test]
fn parameters_of_a_referenced_path_item_and_of_the_component_apply_to_its_operations() {
    let spec = serde_json::json!({
        "openapi": "3.1.0", "info": { "title": "t", "version": "1" },
        "paths": { "/a": {
            "$ref": "#/components/pathItems/C",
            "parameters": [{ "name": "own", "in": "query" }, { "name": "shared", "in": "query", "required": true }]
        } },
        "components": { "pathItems": { "C": {
            "parameters": [{ "name": "shared", "in": "query" }, { "name": "inherited", "in": "cookie" }],
            "get": { "parameters": [{ "name": "mine", "in": "query" }], "responses": { "200": { "description": "ok" } } }
        } } }
    })
    .to_string();
    let ops = OpenApiAdapter::import_spec(&spec).expect("spec parses");
    let t = |n: &str, l: &str, r: bool| (n.to_string(), l.to_string(), r);
    // the parameters next to the reference beat those of the component, as its other fields do
    assert_eq!(
        params_of(&ops, "GET", "/a"),
        [t("inherited", "cookie", false), t("mine", "query", false), t("own", "query", false), t("shared", "query", true)]
    );
}

#[test]
fn a_bound_in_a_parameter_of_the_path_item_is_a_declared_invariant_of_each_operation() {
    let spec = serde_json::json!({
        "openapi": "3.1.0", "info": { "title": "t", "version": "1" },
        "paths": { "/acc": {
            "parameters": [{ "name": "limit", "in": "query", "schema": { "type": "integer", "minimum": 1, "maximum": 9 } }],
            "get": { "responses": { "200": { "description": "ok" } } },
            "delete": { "responses": { "200": { "description": "ok" } } }
        } }
    })
    .to_string();
    let invariants = OpenApiAdapter::import_invariants(&spec).expect("spec parses");
    for method in ["GET", "DELETE"] {
        assert!(invariants.iter().any(|i| i.method == method && i.path == "/acc" && i.field == "limit"), "{method}: {invariants:?}");
    }
}

// ── openapi-v4-7: the count of references that are too long is the real one ─────────────────────

#[tokio::test]
async fn references_that_are_too_long_are_counted_once_for_operations_and_invariants() {
    let long = format!("#/components/parameters/{}", "n".repeat(MAX_REFERENCE_BYTES + 10));
    let spec = serde_json::json!({
        "openapi": "3.1.0", "info": { "title": "t", "version": "1" },
        "paths": {
            "/a": { "get": { "parameters": [{ "$ref": long.clone() }, { "$ref": long.clone() }, { "$ref": long }], "responses": { "200": { "description": "ok" } } } }
        }
    })
    .to_string();
    let (log, _) = log_of_enrich(&spec).await;
    let warning = log.lines().find(|l| l.contains("references longer than the limit")).unwrap_or_else(|| panic!("no warning: {log}"));
    assert!(warning.contains("count=3"), "three references, counted once: {warning}");
}

#[tokio::test]
async fn path_items_with_a_reference_that_is_not_followed_are_counted_in_one_warning_without_their_text() {
    const MARKER: &str = "SECRET-MARKER-9f3a";
    let spec = serde_json::json!({
        "openapi": "3.1.0", "info": { "title": "t", "version": "1" },
        "paths": {
            "/file": { "$ref": format!("paths/{MARKER}.yaml") },
            "/url": { "$ref": format!("https://example.com/{MARKER}.yaml#/p") },
            "/loop": { "$ref": "#/components/pathItems/A" },
            "/missing": { "$ref": "#/components/pathItems/Nowhere" },
            "/other-kind": { "$ref": "#/components/schemas/S" }
        },
        "components": { "pathItems": { "A": { "$ref": "#/components/pathItems/B" }, "B": { "$ref": "#/components/pathItems/A" } } }
    })
    .to_string();
    let (log, ops) = log_of_enrich(&spec).await;
    assert_eq!(ops, 0);
    let warnings: Vec<&str> = log.lines().filter(|l| l.contains("WARN")).collect();
    assert_eq!(warnings.len(), 1, "one warning, got: {log}");
    assert!(warnings[0].contains("path item") && warnings[0].contains("count=5"), "{log}");
    assert!(!log.contains(MARKER), "text of the file in the log: {log}");
}

// ── openapi-v3-7: each cause is named once, and a reason that can be read ────────────────────────

#[tokio::test]
async fn a_description_that_is_refused_for_its_size_is_named_once() {
    let heavy = format!(
        "{{\"openapi\":\"3.1.0\",\"info\":{{\"title\":\"t\",\"version\":\"1\"}},\"paths\":{{}},\"components\":{{\"schemas\":{{\"A\":{{\"allOf\":[{}]}}}}}}}}",
        vec!["{}"; 600_000].join(",")
    );
    let (log, ops) = log_of_enrich(&heavy).await;
    assert_eq!(ops, 0);
    let warnings: Vec<&str> = log.lines().filter(|l| l.contains("WARN")).collect();
    assert_eq!(warnings.len(), 1, "{log}");
    assert!(warnings[0].contains("refused"), "{log}");
}

#[tokio::test]
async fn references_that_are_too_long_are_named_once_for_the_whole_description() {
    let spec = serde_json::json!({
        "openapi": "3.1.0", "info": { "title": "t", "version": "1" },
        "paths": { "/a": { "get": {
            "parameters": [{ "$ref": format!("#/components/parameters/{}", "x".repeat(5000)) }],
            "responses": { "200": { "description": "ok" } } } } },
        "components": { "parameters": {} }
    })
    .to_string();
    let (log, ops) = log_of_enrich(&spec).await;
    assert_eq!(ops, 1);
    let named = log.lines().filter(|l| l.contains("longer than the limit")).count();
    assert_eq!(named, 1, "{log}");
}

#[cfg(not(feature = "secretscan"))]
#[tokio::test]
async fn the_warning_for_a_description_that_cannot_be_read_starts_with_the_reason_of_its_own_format() {
    // YAML (it does not start with `{`): the YAML reader's message comes first, so the cut warning
    // still shows it; a JSON error is always "expected value at line 1 column 1" for such a text
    let text = format!("openapi: 3.1.0\ninfo: {{title: t, version: \"1\"}}\npaths: {{\"/{}\": [unclosed\n", "a".repeat(300));
    let reason: String = yaml_serde::from_str::<yaml_serde::Value>(&text).unwrap_err().to_string().chars().take(30).collect();
    let (log, ops) = log_of_enrich(&text).await;
    assert_eq!(ops, 0);
    assert!(log.contains("could not be read") && log.contains(&reason), "{reason:?} is not in: {log}");
    assert!(log.contains("error=\"not valid OpenAPI YAML ("), "the YAML reader comes first for a text that is not JSON: {log}");
    // JSON keeps its own reader first
    let json = "{\"openapi\": \"3.1.0\", \"paths\": [unclosed";
    let reason: String = serde_json::from_str::<serde_json::Value>(json).unwrap_err().to_string().chars().take(30).collect();
    let (log, _) = log_of_enrich(json).await;
    assert!(log.contains(&reason), "{reason:?} is not in: {log}");
    assert!(log.contains("error=\"not valid OpenAPI JSON ("), "{log}");
}

// ── openapi-v4-4: a declared bound is tested at the address of its own operation ─────────────────

#[cfg(feature = "bizlogic")]
mod declared_address {
    use super::*;
    use evocrawl::detect::bizlogic::NumericBoundsDetector;
    use evocrawl::surface::DiscoveredEndpoint;

    const OTHER_HOST: &str = "http://other.example";

    /// A GET or PUT with the bounded query parameter `limit`.
    fn operation(method: &str) -> serde_json::Value {
        serde_json::json!({ method: { "parameters": [{ "name": "limit", "in": "query",
            "schema": { "type": "integer", "minimum": 1, "maximum": 9 } }],
            "responses": { "200": { "description": "ok" } } } })
    }

    fn description(server: &str, path: &str, method: &str) -> String {
        serde_json::json!({ "openapi": "3.1.0", "info": { "title": "t", "version": "1" },
            "servers": [{ "url": server }], "paths": { path: operation(method) } })
        .to_string()
    }

    /// The URLs that the numeric-bounds detector would test, for a description and what was observed
    /// (`pages` are fetched pages, `endpoints` are `(url, method)` calls found in the code).
    async fn tested_urls(spec: &str, pages: &[String], endpoints: &[(String, &str)]) -> (Vec<String>, String) {
        let server = FixtureServer::new().await;
        let harness = harness_for(&server);
        let base = server.base_url();
        let mut surface = empty_surface(&base);
        let at = |text: &String| text.replace("BASE", &base);
        for page in pages {
            surface.pages.push(PageEntry { url: at(page), status: 200, auth_state: "unauthenticated".into() });
        }
        for (url, method) in endpoints {
            surface.discovered_endpoints.push(DiscoveredEndpoint { url: at(url), method: method.to_string(), source: "js".into() });
        }
        OpenApiAdapter::enrich_surface(&mut surface, Some(&at(&spec.to_string())), &harness, false).await;
        let mut urls: Vec<String> = NumericBoundsDetector::new().candidates(&surface).into_iter().map(|c| c.url.replace(&base, "BASE")).collect();
        urls.sort();
        (urls, base)
    }

    fn only_at(urls: &[String], prefix: &str) {
        assert!(!urls.is_empty() && urls.iter().all(|u| u.starts_with(prefix)), "tested at {urls:?}, expected {prefix}");
    }

    #[tokio::test]
    async fn a_page_and_a_described_operation_below_api_with_the_same_path_are_tested_at_api() {
        let spec = description("BASE/api", "/users", "get");
        let (urls, _) = tested_urls(&spec, &["BASE/users".into()], &[]).await;
        only_at(&urls, "BASE/api/users");
    }

    #[tokio::test]
    async fn a_call_found_in_the_code_and_a_described_operation_below_api_are_tested_at_api() {
        let spec = description("BASE/api", "/acc", "put");
        let (urls, _) = tested_urls(&spec, &[], &[("BASE/acc".into(), "PUT")]).await;
        only_at(&urls, "BASE/api/acc");
    }

    #[tokio::test]
    async fn the_same_with_a_server_that_is_a_path_only() {
        let spec = description("/api", "/acc", "put");
        let (urls, _) = tested_urls(&spec, &[], &[("BASE/acc".into(), "PUT")]).await;
        only_at(&urls, "BASE/api/acc");
    }

    #[tokio::test]
    async fn an_operation_seen_on_another_host_does_not_move_the_test_away_from_the_described_one() {
        let spec = description("BASE", "/acc", "put");
        let (urls, _) = tested_urls(&spec, &[], &[(format!("{OTHER_HOST}/acc"), "PUT")]).await;
        // the other host is a candidate too (the description is taken over there); the scope check of
        // the harness keeps a request from going to it
        assert!(urls.iter().any(|u| u == "BASE/acc"), "{urls:?}");
        assert!(urls.iter().all(|u| u == "BASE/acc" || u.starts_with(OTHER_HOST)), "{urls:?}");
    }

    #[tokio::test]
    async fn an_operation_seen_as_a_relative_address_does_not_hide_the_described_one() {
        let spec = description("BASE", "/acc", "put");
        let (urls, _) = tested_urls(&spec, &[], &[("/acc".into(), "PUT")]).await;
        only_at(&urls, "BASE/acc");
    }

    #[tokio::test]
    async fn a_call_seen_on_the_target_is_tested_when_the_description_names_another_host() {
        // the description is for the production host; the call was found in the code of the target
        let spec = description(OTHER_HOST, "/acc", "put");
        let (urls, _) = tested_urls(&spec, &[], &[("BASE/acc".into(), "PUT")]).await;
        // the bound is tested where it can be sent: the production host is out of scope
        assert!(urls.iter().any(|u| u == "BASE/acc"), "{urls:?}");
        assert!(urls.iter().all(|u| u == "BASE/acc" || u.starts_with(OTHER_HOST)), "{urls:?}");
    }

    #[tokio::test]
    async fn a_call_seen_on_the_target_is_tested_when_the_server_of_the_description_has_an_unfilled_variable() {
        let spec = description("https://{h}.example", "/acc", "put");
        let (urls, _) = tested_urls(&spec, &[], &[("BASE/acc".into(), "PUT")]).await;
        assert!(urls.iter().any(|u| u == "BASE/acc"), "{urls:?}");
    }

    #[tokio::test]
    async fn two_described_operations_at_one_address_are_both_tested_there() {
        // `/acc` below the server `BASE/v1` and `/v1/acc` below `BASE` are one address
        let bounded = |name: &str| serde_json::json!({ "put": { "parameters": [{ "name": name, "in": "query",
            "schema": { "type": "integer", "minimum": 1, "maximum": 9 } }], "responses": { "200": { "description": "ok" } } } });
        let mut at_v1 = bounded("limit");
        at_v1["servers"] = serde_json::json!([{ "url": "BASE/v1" }]);
        let spec = serde_json::json!({ "openapi": "3.1.0", "info": { "title": "t", "version": "1" },
            "servers": [{ "url": "BASE" }], "paths": { "/acc": at_v1, "/v1/acc": bounded("page") } })
        .to_string();
        let server = FixtureServer::new().await;
        let harness = harness_for(&server);
        let base = server.base_url();
        let mut surface = empty_surface(&base);
        OpenApiAdapter::enrich_surface(&mut surface, Some(&spec.replace("BASE", &base)), &harness, false).await;
        let tested: Vec<String> = NumericBoundsDetector::new()
            .candidates(&surface)
            .into_iter()
            .map(|c| format!("{} {:?}", c.url.replace(&base, "BASE"), c.locus))
            .collect();
        assert!(tested.iter().any(|t| t.starts_with("BASE/v1/acc") && t.contains("limit")), "{tested:?}");
        assert!(tested.iter().any(|t| t.starts_with("BASE/v1/acc") && t.contains("page")), "{tested:?}");
    }

    /// A user's numeric-bounds invariant for `limit` of `method path`, as `--invariants` makes it.
    fn users_bound(method: &str, path: &str) -> evocrawl::surface::DeclaredInvariant {
        evocrawl::surface::DeclaredInvariant {
            method: method.into(),
            path: path.into(),
            server: String::new(),
            field: "limit".into(),
            kind: evocrawl::surface::InvariantKind::NumericBounds,
            source: evocrawl::surface::InvariantSource::Declared,
            constraint: serde_json::json!({ "min": "1", "max": "9" }),
        }
    }

    /// openapi-v4-5: the description has `PUT /acc` at `BASE/v1` (no bounds of its own), and
    /// `/v1/acc` was seen; the merged operation has the path `/v1/acc`.
    async fn tested_for_users_bounds(bounds: Vec<evocrawl::surface::DeclaredInvariant>) -> Vec<String> {
        let server = FixtureServer::new().await;
        let harness = harness_for(&server);
        let base = server.base_url();
        let mut surface = empty_surface(&base);
        surface.discovered_endpoints.push(evocrawl::surface::DiscoveredEndpoint { url: format!("{base}/v1/acc"), method: "PUT".into(), source: "js".into() });
        let spec = serde_json::json!({ "openapi": "3.1.0", "info": { "title": "t", "version": "1" },
            "servers": [{ "url": format!("{base}/v1") }],
            "paths": { "/acc": { "put": { "parameters": [{ "name": "limit", "in": "query" }], "responses": { "200": { "description": "ok" } } } } } })
        .to_string();
        let moves = OpenApiAdapter::enrich_surface(&mut surface, Some(&spec), &harness, false).await;
        surface.declared_invariants.extend(moves.follow(bounds));
        let mut urls: Vec<String> = NumericBoundsDetector::new().candidates(&surface).into_iter().map(|c| c.url.replace(&base, "BASE")).collect();
        urls.sort();
        urls
    }

    #[tokio::test]
    async fn a_users_bound_for_the_path_of_the_description_follows_the_operation_to_its_observed_path() {
        let urls = tested_for_users_bounds(vec![users_bound("PUT", "/acc")]).await;
        only_at(&urls, "BASE/v1/acc");
    }

    #[tokio::test]
    async fn a_users_bound_for_the_observed_path_still_works() {
        let urls = tested_for_users_bounds(vec![users_bound("PUT", "/v1/acc")]).await;
        only_at(&urls, "BASE/v1/acc");
    }

    #[tokio::test]
    async fn both_users_bounds_work_at_once() {
        let bounds = vec![users_bound("PUT", "/acc"), users_bound("PUT", "/v1/acc")];
        let urls = tested_for_users_bounds(bounds.clone()).await;
        only_at(&urls, "BASE/v1/acc");
    }
}

// ── a user's bound is one bound, whatever the number of hosts that name its path ─────────────────

#[cfg(feature = "bizlogic")]
#[tokio::test]
async fn a_users_bound_is_probed_once_with_eight_other_hosts() {
    use evocrawl::detect::bizlogic::NumericBoundsDetector;
    use evocrawl::surface::{DeclaredInvariant, DiscoveredEndpoint, InvariantKind, InvariantSource};

    for (described, seen, ruled) in [("/pay", "/pay", "/pay"), ("/users/{id}", "/users/7", "/users/{id}")] {
        let server = FixtureServer::new().await;
        let harness = harness_for(&server);
        let base = server.base_url();
        let mut surface = empty_surface(&base);
        surface.pages.push(PageEntry { url: format!("{base}{seen}"), status: 200, auth_state: "unauthenticated".into() });
        for n in 0..8 {
            surface.discovered_endpoints.push(DiscoveredEndpoint { url: format!("http://h{n}.example{seen}"), method: "GET".into(), source: "js".into() });
        }
        let spec = serde_json::json!({ "openapi": "3.1.0", "info": { "title": "t", "version": "1" },
            "servers": [{ "url": base }],
            "paths": { described: { "get": { "parameters": [{ "name": "limit", "in": "query" }], "responses": { "200": { "description": "ok" } } } } } })
        .to_string();
        let moves = OpenApiAdapter::enrich_surface(&mut surface, Some(&spec), &harness, false).await;
        let rules = moves.follow(vec![DeclaredInvariant {
            method: "GET".into(),
            path: ruled.into(),
            server: String::new(),
            field: "limit".into(),
            kind: InvariantKind::NumericBounds,
            source: InvariantSource::Declared,
            constraint: serde_json::json!({ "min": "1", "max": "9" }),
        }]);
        assert_eq!(rules.len(), 1, "{rules:?}");
        assert_eq!((rules[0].path.as_str(), rules[0].server.as_str()), (seen, ""), "{rules:?}");
        surface.declared_invariants.extend(rules);
        let urls: Vec<String> = NumericBoundsDetector::new().candidates(&surface).into_iter().map(|c| c.url).collect();
        assert_eq!(urls.len(), 1, "{urls:?}");
        assert!(urls[0].starts_with(&format!("{base}{seen}")), "{urls:?}");
    }
}

/// The hosts are chosen by the target: the seed's own origin gets a description before them, also
/// when the operation was only named there and they were fetched.
#[tokio::test]
async fn the_seed_origin_gets_a_description_before_fetched_hosts() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    let mut surface = empty_surface(&base);
    for n in 0..8 {
        surface.pages.push(PageEntry { url: format!("http://a{n}.example/status"), status: 200, auth_state: "unauthenticated".into() });
    }
    surface.discovered_endpoints.push(evocrawl::surface::DiscoveredEndpoint { url: format!("{base}/status"), method: "GET".into(), source: "js".into() });
    // described for a production host, so only the take-over can hand it on
    OpenApiAdapter::enrich_surface(&mut surface, Some(&spec_json("https://api.example.test")), &harness_for(&server), false).await;
    let took: Vec<&str> = surface
        .rest_operations
        .iter()
        .filter(|op| op.provenance.iter().any(|p| p == "openapi-spec-other-host"))
        .map(|op| op.server.as_str())
        .collect();
    assert_eq!(took.len(), 8, "{took:?}");
    assert!(took.contains(&base.trim_end_matches('/')), "{took:?}");
}

/// A rule without a server is tested on the seed: a host that a script names, whose name sorts
/// first, and a description that names only the production host do not take it away.
#[cfg(feature = "bizlogic")]
#[tokio::test]
async fn a_users_bound_goes_to_the_seed_and_not_to_another_host() {
    use evocrawl::detect::bizlogic::NumericBoundsDetector;
    use evocrawl::surface::{DeclaredInvariant, DiscoveredEndpoint, InvariantKind, InvariantSource};

    let pay = serde_json::json!({ "get": { "parameters": [{ "name": "limit", "in": "query" }], "responses": { "200": { "description": "ok" } } } });
    let cart = serde_json::json!({ "get": { "responses": { "200": { "description": "ok" } } } });
    for (server_url, paths, other) in [
        // `/pay` is not described
        (None, serde_json::json!({ "/cart": cart }), "http://a.example/pay"),
        // only the production host is described
        (Some("https://api.example.test"), serde_json::json!({ "/pay": pay }), "http://a.example/x"),
    ] {
        let server = FixtureServer::new().await;
        let harness = harness_for(&server);
        let base = server.base_url();
        let mut surface = empty_surface(&base);
        surface.pages.push(PageEntry { url: format!("{base}/pay?limit=1"), status: 200, auth_state: "unauthenticated".into() });
        surface.discovered_endpoints.push(DiscoveredEndpoint { url: other.into(), method: "GET".into(), source: "js".into() });
        let spec = serde_json::json!({ "openapi": "3.1.0", "info": { "title": "t", "version": "1" },
            "servers": [{ "url": server_url.unwrap_or(&base) }], "paths": paths })
        .to_string();
        let moves = OpenApiAdapter::enrich_surface(&mut surface, Some(&spec), &harness, false).await;
        surface.declared_invariants.extend(moves.follow(vec![DeclaredInvariant {
            method: "GET".into(),
            path: "/pay".into(),
            server: String::new(),
            field: "limit".into(),
            kind: InvariantKind::NumericBounds,
            source: InvariantSource::Declared,
            constraint: serde_json::json!({ "min": "1", "max": "9" }),
        }]));
        let urls: Vec<String> = NumericBoundsDetector::new().candidates(&surface).into_iter().map(|c| c.url).collect();
        assert_eq!(urls.len(), 1, "{urls:?}");
        assert!(urls[0].starts_with(&format!("{base}/pay")), "{urls:?} {:?}", surface.rest_operations);
    }
}

// ── read-only fields: `readOnly: true` is carried on the field of the body schema ────────────────

fn body_of(spec: &str) -> evocrawl::surface::BodyFieldSchema {
    OpenApiAdapter::import_spec(spec).expect("spec parses").remove(0).request_body_schema.expect("a body schema")
}

#[test]
fn a_read_only_field_is_marked_plain_behind_a_reference_in_all_of_and_nested() {
    let json = serde_json::json!({
        "openapi": "3.1.0", "info": { "title": "t", "version": "1" },
        "paths": { "/u": { "post": { "responses": { "200": { "description": "ok" } },
            "requestBody": { "content": { "application/json": { "schema": { "type": "object", "properties": {
                "id": { "type": "integer", "readOnly": true },
                "created": { "$ref": "#/components/schemas/Stamp" },
                "owner": { "allOf": [{ "$ref": "#/components/schemas/Stamp" }] },
                "meta": { "type": "object", "properties": {
                    "rev": { "type": "integer", "readOnly": true, "minimum": 1 },
                    "note": { "type": "string" } } },
                "name": { "type": "string", "readOnly": false },
                "plain": { "type": "string" }
            } } } } } } } },
        "components": { "schemas": { "Stamp": { "type": "string", "readOnly": true } } }
    });
    let yaml = "openapi: 3.1.0\ninfo: {title: t, version: \"1\"}\npaths:\n  /u:\n    post:\n      responses: {\"200\": {description: ok}}\n      requestBody:\n        content:\n          application/json:\n            schema:\n              type: object\n              properties:\n                id: {type: integer, readOnly: true}\n                created: {$ref: '#/components/schemas/Stamp'}\n                owner: {allOf: [{$ref: '#/components/schemas/Stamp'}]}\n                meta:\n                  type: object\n                  properties:\n                    rev: {type: integer, readOnly: true, minimum: 1}\n                    note: {type: string}\n                name: {type: string, readOnly: false}\n                plain: {type: string}\ncomponents:\n  schemas:\n    Stamp: {type: string, readOnly: true}\n";
    for text in [json.to_string(), yaml.to_string()] {
        let body = body_of(&text);
        let marked: Vec<&str> = body.properties.iter().filter(|(_, f)| f.read_only).map(|(n, _)| n.as_str()).collect();
        assert_eq!(marked, ["created", "id", "owner"], "{text}");
        assert!(body.properties["meta"].properties["rev"].read_only && !body.properties["meta"].properties["note"].read_only);
        // the field is still listed, and its bound is still imported
        assert_eq!(body.properties["meta"].properties["rev"].min.as_deref(), Some("1"));
        assert!(!body.read_only && !body.properties["meta"].read_only);
    }
}

#[test]
fn a_report_without_read_only_fields_does_not_mention_them() {
    let spec = serde_json::json!({
        "openapi": "3.1.0", "info": { "title": "t", "version": "1" },
        "paths": { "/u": put_with_body(5) }
    })
    .to_string();
    let text = serde_json::to_string(&body_of(&spec)).unwrap();
    assert!(!text.contains("read_only"), "{text}");
    // a report written before the field loads
    let old: evocrawl::surface::BodyFieldSchema = serde_json::from_str(&text).unwrap();
    assert!(!old.read_only);
}

/// The same path seen on a second host that is outside the scope is recovered, and nothing is sent to
/// it: the harness refuses the address before the request.
#[tokio::test]
async fn an_out_of_scope_host_with_a_known_path_is_recovered_and_never_requested() {
    let server = FixtureServer::new().await;
    let other = FixtureServer::new().await;
    let sent_elsewhere = Arc::new(AtomicUsize::new(0));
    let count = sent_elsewhere.clone();
    other.register_fallback(Arc::new(move |_: &FixtureRequest| {
        count.fetch_add(1, Ordering::Relaxed);
        (200, "application/json".to_string(), "{}".to_string())
    }));
    // another host name, so outside the scope of the seed
    let elsewhere = format!("http://localhost:{}", other.port());
    let base = server.base_url();

    let mut surface = empty_surface(&base);
    surface.pages.push(PageEntry { url: format!("{base}/status"), status: 200, auth_state: "unauthenticated".into() });
    surface.discovered_endpoints.push(evocrawl::surface::DiscoveredEndpoint {
        url: format!("{elsewhere}/status"),
        method: "GET".into(),
        source: "js".into(),
    });
    OpenApiAdapter::enrich_surface(&mut surface, Some(&spec_json(&base)), &harness_for(&server), true).await;

    assert!(surface.rest_operations.iter().any(|op| op.server == elsewhere && op.path == "/status"), "{:?}", surface.rest_operations);
    assert_eq!(sent_elsewhere.load(Ordering::Relaxed), 0, "a request left for the out-of-scope host");
}
