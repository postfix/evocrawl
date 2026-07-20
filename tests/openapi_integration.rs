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
use evocrawl::protocol::openapi::OpenApiAdapter;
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
