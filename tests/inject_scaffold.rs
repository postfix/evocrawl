//! v7.0 injection foundation — net-free integration scaffold (P40, INJ-01/02/05, BUILD-14).
//!
//! Gated on `inject` (a default `cargo test` sees zero tests here → default build untouched). Runs:
//!   cargo test --features inject --test inject_scaffold
//!   cargo test --features inject,proto --test inject_scaffold
//!
//! Provides the reusable, network-free fixture harness families 41–44 compose (in-process
//! `FixtureServer` + a scoped `Harness`), and proves the P40 foundation end-to-end: a probe injected
//! into a NAMED REQUEST HEADER via `Locus::Header` flows through the SAME gated `send()` door as every
//! other locus and is observed reflected (INJ-02 / SC2). Under `proto` it also proves the
//! protocol-plane synthesis + OpenAPI-page reachability (INJ-05 / SC6).

#![cfg(feature = "inject")]

mod common;

use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use url::Url;

use evocrawl::detect::candidate::{Candidate, Locus};
use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::scope::Scope;

use common::FixtureServer;

/// Reusable scoped ScanConfig for injection family tests (net-free). Families 41–44 call this.
pub fn inject_scan_config(scope: Scope, budget: usize) -> Arc<ScanConfig> {
    Arc::new(ScanConfig {
        scope,
        allow_destructive: false,
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(budget)),
        budget_max: budget,
    })
}

/// SC2 (INJ-02): a probe injected into a named request header via `Locus::Header` rides the existing
/// `send()` door (no new harness method) and is observed reflected by the fixture. Proves the whole
/// gated path: build_request header arm → gate chain → `identity.auth_ctx.send()`.
#[tokio::test]
async fn header_locus_injects_through_the_gated_send_door() {
    let server = FixtureServer::new().await;
    // /echo reflects all received request headers into <pre id="recv-headers">.
    let url = format!("{}/echo?q=x", server.base_url());

    let seed = Url::parse(&server.base_url()).unwrap();
    let scope = Scope::new(&seed, &[], &[], &[]);
    let config = inject_scan_config(scope, 10);
    let identity = Arc::new(Identity::anonymous().unwrap());
    let harness = Harness { config, identity };

    let candidate = Candidate {
        method: "GET".to_string(),
        url: url.clone(),
        locus: Locus::Header {
            name: "X-Evo-Inject".to_string(),
        },
        endpoint_template: url.clone(),
    };

    let payload = "EVOHDR-canary-4242";
    let result = harness
        .inject(&candidate, payload)
        .await
        .expect("gated header inject succeeds through send()");

    assert_eq!(result.status, 200);
    assert!(
        result.body.contains(&format!("x-evo-inject: {payload}"))
            || result.body.contains(&format!("X-Evo-Inject: {payload}")),
        "the injected header value must be reflected by the fixture, body: {}",
        result.body
    );
}

/// The `Locus::Header` key is stable + distinct from other loci (dedup discipline).
#[test]
fn header_locus_key_is_stable() {
    let loc = Locus::Header {
        name: "Host".to_string(),
    };
    assert_eq!(loc.key(), "h:Host");
}

/// SC6 (INJ-05, [RT:M5]): under `proto`, the synthesis helper turns recovered GraphQL query
/// operations into JSON-body candidates, and OpenAPI-recovered GETs (folded into surface.pages) are
/// reachable. Compiles+runs only in the dual-feature build.
#[cfg(feature = "proto")]
#[tokio::test]
async fn proto_synthesis_yields_candidates_and_openapi_pages_reachable() {
    use evocrawl::crawl::StopReason;
    use evocrawl::detect::inject::synth::{
        openapi_pages_reachable, synthesize_protocol_candidates,
    };
    use evocrawl::report::{AttackSurface, PageEntry};
    use evocrawl::surface::GraphQlOperation;

    let mut surface = AttackSurface {
        seed: "http://t.example".to_string(),
        target_revision: Default::default(),
        rest_operations: Vec::new(),
        graphql_operations: vec![GraphQlOperation {
            name: "me".to_string(),
            op_type: "query".to_string(),
            endpoint: "http://t.example/graphql".to_string(),
            args: vec![evocrawl::surface::GraphQlArg {
                name: "q".to_string(),
                type_name: "String".to_string(),
                required: false,
            }],
            return_type: "User".to_string(),
            recovery: "introspection".to_string(),
            schema_existence: true,
            operation_reachable: true,
            mutating: false,
        }],
        ws_endpoints: Vec::new(),
        soap_operations: Vec::new(),
        grpcweb_endpoints: Vec::new(),
        asyncapi_channels: Vec::new(),
        stopped_reason: StopReason::MaxPages,
        pages: vec![PageEntry {
            url: "http://t.example/api/orders?id=1".to_string(),
            status: 200,
            auth_state: "unauthenticated".to_string(),
        }],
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
    };

    // GraphQL query → one JSON-body candidate for its free-text argument, targeting the variable
    // that the query declares and binds.
    let cands = synthesize_protocol_candidates(&surface);
    assert_eq!(cands.len(), 1, "one candidate per free-text argument of a recovered query op");
    assert!(matches!(cands[0].locus, Locus::JsonBody { .. }));

    // A query with no argument has nothing to inject into: no candidate.
    let args = std::mem::take(&mut surface.graphql_operations[0].args);
    assert!(synthesize_protocol_candidates(&surface).is_empty(), "no argument, nothing to inject");
    surface.graphql_operations[0].args = args;

    // A mutation must NOT be synthesized (read-safe only).
    surface.graphql_operations[0].op_type = "mutation".to_string();
    surface.graphql_operations[0].mutating = true;
    assert!(
        synthesize_protocol_candidates(&surface).is_empty(),
        "mutations are never synthesized (read-only §9.5)"
    );

    // OpenAPI-recovered GET folded into surface.pages is reachable for free.
    assert_eq!(openapi_pages_reachable(&surface), 1);
}
