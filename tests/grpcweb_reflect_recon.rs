//! v17.0 P97 (GRPCWEB-05/06/07/08, SEC-18) — the PRODUCTION read-safe reflection recon path +
//! schema-aware discovery, net-controlled (in-process `FixtureServer`), net-free.
//!
//!   cargo test --features discover,proto-grpcweb-reflect --test grpcweb_reflect_recon
//!
//! FORK 1 Option A (co-driver-ratified): schema recovery + capability lift for grpc-go-class
//! permissive reflection targets ONLY; Envoy/grpcwebproxy/traefik-fronted and reflection-off targets
//! stay `Degraded` BY CONSTRUCTION (honest, not a gap). All egress rides the SINGLE existing gated
//! read door `Harness::inject_proto_read`.
//!
//! Legs:
//!   (SC1) `GrpcWebAdapter::reflect_service` — grpc-go permissive ⇒ real `DescriptorPool`;
//!         Envoy/grpcwebproxy walls ⇒ `None`; v1→v1alpha fallback on UNIMPLEMENTED; recon firing
//!         control (ON⇒pool, UNIMPLEMENTED-no-v1alpha/reflection-off/gate-deny⇒None).
//!   (SC2) seed==production parity: the P96 fixture still decodes identically.
//!   (SC3) schema-aware discovery: `enrich_surface_reflect` lifts a covered grpc-go endpoint's
//!         `schema_coverage` degraded→supported (runtime axis); a spec-compliant/reflection-off
//!         endpoint stays `degraded`; `normalize` populates `inferred_schema` (field NAMES+TYPES);
//!         the STATIC `import` row stays `Degraded`.
//!   (SC4/SEC-18) reflect_service works in DEFAULT read-only mode (not PolicyBlocked); decoded field
//!         VALUES never enter `inferred_schema` (value-redaction).
#![cfg(all(feature = "discover", feature = "proto-grpcweb-reflect"))]

mod common;

use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use url::Url;

use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
use evocrawl::protocol::grpcweb::GrpcWebAdapter;
use evocrawl::protocol::grpcweb_reflect::{self, ReflectedService};
use evocrawl::protocol::{CapabilityStatus, ProtocolAdapter, ProtocolObservation};
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::report::{AttackSurface, PageEntry};
use evocrawl::scope::Scope;

use prost_reflect::prost::Message;
use prost_reflect::prost_types::{
    field_descriptor_proto::{Label, Type},
    DescriptorProto, FieldDescriptorProto, FileDescriptorProto, MethodDescriptorProto,
    ServiceDescriptorProto,
};

use common::{FixtureRequest, FixtureServer};

const V1_PATH: &str = "/grpc.reflection.v1.ServerReflection/ServerReflectionInfo";
const V1ALPHA_PATH: &str = "/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo";

// ── fixture schema (prost-types → FileDescriptorProto wire bytes) ────────────────────

/// `package echo; message EchoRequest{string message=1;} message EchoReply{string reply=1;}
/// service EchoService{rpc Echo(EchoRequest) returns (EchoReply);}` — the wire bytes a real
/// reflection server returns.
fn echo_file_descriptor_proto_bytes() -> Vec<u8> {
    let string_field = |name: &str| FieldDescriptorProto {
        name: Some(name.to_string()),
        number: Some(1),
        label: Some(Label::Optional as i32),
        r#type: Some(Type::String as i32),
        ..Default::default()
    };
    let fdp = FileDescriptorProto {
        name: Some("echo.proto".to_string()),
        package: Some("echo".to_string()),
        message_type: vec![
            DescriptorProto {
                name: Some("EchoRequest".to_string()),
                field: vec![string_field("message")],
                ..Default::default()
            },
            DescriptorProto {
                name: Some("EchoReply".to_string()),
                field: vec![string_field("reply")],
                ..Default::default()
            },
        ],
        service: vec![ServiceDescriptorProto {
            name: Some("EchoService".to_string()),
            method: vec![MethodDescriptorProto {
                name: Some("Echo".to_string()),
                input_type: Some(".echo.EchoRequest".to_string()),
                output_type: Some(".echo.EchoReply".to_string()),
                ..Default::default()
            }],
            ..Default::default()
        }],
        syntax: Some("proto3".to_string()),
        ..Default::default()
    };
    fdp.encode_to_vec()
}

/// A protobuf-encoded `EchoReply { reply = <value> }` message body (field 1, string).
fn echo_reply_body(value: &str) -> Vec<u8> {
    let mut v = vec![0x0A];
    v.push(value.len() as u8);
    v.extend_from_slice(value.as_bytes());
    v
}

// ── response-side wire helpers ──────────────────────────────────────────────────────

fn put_varint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let byte = (value & 0x7F) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            break;
        }
        out.push(byte | 0x80);
    }
}

fn put_len_field(out: &mut Vec<u8>, tag: u8, bytes: &[u8]) {
    out.push(tag);
    put_varint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

/// `ServerReflectionResponse { file_descriptor_response { file_descriptor_proto = [..] } }`.
fn encode_server_reflection_response_with_fds(fdps: &[Vec<u8>]) -> Vec<u8> {
    let mut fdr = Vec::new();
    for fdp in fdps {
        put_len_field(&mut fdr, 0x0A, fdp);
    }
    let mut resp = Vec::new();
    put_len_field(&mut resp, 0x22, &fdr); // ServerReflectionResponse.file_descriptor_response = 4
    resp
}

/// A grpc-go-style `-text` reply: one DATA frame + one TRAILER frame with `grpc-status`, base64.
fn grpc_web_text_reply(data_payload: &[u8], grpc_status: i64) -> String {
    let mut framed = Vec::new();
    framed.push(0x00);
    framed.extend_from_slice(&(data_payload.len() as u32).to_be_bytes());
    framed.extend_from_slice(data_payload);
    let trailer = format!("grpc-status:{grpc_status}\r\ngrpc-message:\r\n");
    framed.push(0x80);
    framed.extend_from_slice(&(trailer.len() as u32).to_be_bytes());
    framed.extend_from_slice(trailer.as_bytes());
    B64.encode(framed)
}

/// A trailers-only `-text` body: NO data frame, only a trailer frame with a non-zero grpc-status.
fn grpc_web_text_trailers_only(grpc_status: i64, message: &str) -> String {
    let trailer = format!("grpc-status:{grpc_status}\r\ngrpc-message:{message}\r\n");
    let mut framed = vec![0x80];
    framed.extend_from_slice(&(trailer.len() as u32).to_be_bytes());
    framed.extend_from_slice(trailer.as_bytes());
    B64.encode(framed)
}

// ── harness + surface builders ───────────────────────────────────────────────────────

fn harness_for(base: &str, allow_destructive: bool) -> Harness {
    let seed = Url::parse(base).unwrap();
    let config = Arc::new(ScanConfig {
        scope: Scope::new(&seed, &[], &[], &[]),
        allow_destructive,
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

/// A surface carrying exactly one discovered gRPC-Web endpoint at `<base>/echo.EchoService/Echo`.
fn surface_with_echo_endpoint(base: &str) -> AttackSurface {
    let mut surface = empty_surface(base);
    surface.pages.push(PageEntry {
        url: format!("{base}/echo.EchoService/Echo"),
        status: 200,
        auth_state: "unauthenticated".to_string(),
    });
    GrpcWebAdapter::enrich_surface(&mut surface); // schema-free discovery (schema_coverage=degraded)
    surface
}

/// A pool covering `echo.EchoService` (built from the fixture FDP bytes — NO codegen).
fn echo_pool() -> prost_reflect::DescriptorPool {
    let fdp = echo_file_descriptor_proto_bytes();
    grpcweb_reflect::descriptor_pool_from_files(&[fdp]).expect("pool builds from echo FDP")
}

// ── grpc-go fixture registration ───────────────────────────────────────────────────

/// Register a grpc-go permissive reflection handler on `path` that verifies the single-frame client
/// stream + half-close and returns a framed `FileDescriptorResponse` (echo schema) + grpc-status:0.
fn register_grpc_go(server: &FixtureServer, path: &str) {
    let reply = grpc_web_text_reply(
        &encode_server_reflection_response_with_fds(&[echo_file_descriptor_proto_bytes()]),
        0,
    );
    server.register(
        path,
        Arc::new(move |req: &FixtureRequest| {
            let accepted = B64
                .decode(req.body.trim())
                .ok()
                .map(|raw| GrpcWebAdapter::parse_frames(&raw).0)
                .is_some_and(|frames| {
                    frames.len() == 1 && frames[0].flag & 0x80 == 0 && !frames[0].data.is_empty()
                });
            if accepted {
                (200, "application/grpc-web-text".to_string(), reply.clone())
            } else {
                (
                    200,
                    "application/grpc-web-text".to_string(),
                    grpc_web_text_trailers_only(3, "bad request"),
                )
            }
        }),
    );
}

// ══ SC1: reflect_service transport (grpc-go viable / walls infeasible) ══════════════

#[tokio::test]
async fn reflect_service_viable_against_grpc_go() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let server = FixtureServer::new().await;
    register_grpc_go(&server, V1_PATH);
    let harness = harness_for(&server.base_url(), false);
    let adapter = GrpcWebAdapter::new();
    let pool = adapter
        .reflect_service(
            &harness,
            &format!("{}/echo.EchoService/Echo", server.base_url()),
            "echo.EchoService",
        )
        .await
        .expect("grpc-go permissive wrapper yields a real DescriptorPool");
    assert!(
        pool.get_service_by_name("echo.EchoService").is_some(),
        "the recovered pool resolves the reflected service — VIABLE against grpc-go"
    );
}

#[tokio::test]
async fn reflect_service_envoy_wall_is_none() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let server = FixtureServer::new().await;
    // Envoy grpc-web filter: trailers-only grpc-status:12 (UNIMPLEMENTED) via HTTP headers, on BOTH
    // v1 and v1alpha ⇒ the v1→v1alpha fallback still bottoms out at None.
    let envoy = Arc::new(|_r: &FixtureRequest| {
        (
            200u16,
            vec![
                ("Content-Type".to_string(), "application/grpc-web-text".to_string()),
                ("grpc-status".to_string(), "12".to_string()),
                ("grpc-message".to_string(), "bidi reflection not invocable".to_string()),
            ],
            String::new(),
        )
    });
    server.register_raw(V1_PATH, envoy.clone());
    server.register_raw(V1ALPHA_PATH, envoy);
    let harness = harness_for(&server.base_url(), false);
    let adapter = GrpcWebAdapter::new();
    assert!(
        adapter
            .reflect_service(
                &harness,
                &format!("{}/echo.EchoService/Echo", server.base_url()),
                "echo.EchoService"
            )
            .await
            .is_none(),
        "spec-compliant Envoy grpc-web filter walls bidi reflection ⇒ None, stays Degraded"
    );
}

#[tokio::test]
async fn reflect_service_grpcwebproxy_wall_is_none() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let server = FixtureServer::new().await;
    // grpcwebproxy/traefik: framed non-zero grpc-status:13 (INTERNAL), NO data frame — NOT
    // UNIMPLEMENTED ⇒ no v1alpha fallback, honest None.
    let body = grpc_web_text_trailers_only(13, "bidi streaming not supported over grpc-web");
    server.register(
        V1_PATH,
        Arc::new(move |_r: &FixtureRequest| {
            (200, "application/grpc-web-text".to_string(), body.clone())
        }),
    );
    let harness = harness_for(&server.base_url(), false);
    let adapter = GrpcWebAdapter::new();
    assert!(
        adapter
            .reflect_service(
                &harness,
                &format!("{}/echo.EchoService/Echo", server.base_url()),
                "echo.EchoService"
            )
            .await
            .is_none(),
        "spec-compliant grpcwebproxy returns a non-zero status + no data frame ⇒ None, stays Degraded"
    );
}

#[tokio::test]
async fn reflect_service_v1_to_v1alpha_fallback() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let server = FixtureServer::new().await;
    // v1: UNIMPLEMENTED (the reflection service is registered only under v1alpha, as some grpc-go
    // servers do). v1alpha: the real FileDescriptorResponse.
    let unimpl = grpc_web_text_trailers_only(12, "unknown service grpc.reflection.v1.ServerReflection");
    server.register(
        V1_PATH,
        Arc::new(move |_r: &FixtureRequest| {
            (200, "application/grpc-web-text".to_string(), unimpl.clone())
        }),
    );
    register_grpc_go(&server, V1ALPHA_PATH);
    let harness = harness_for(&server.base_url(), false);
    let adapter = GrpcWebAdapter::new();
    let pool = adapter
        .reflect_service(
            &harness,
            &format!("{}/echo.EchoService/Echo", server.base_url()),
            "echo.EchoService",
        )
        .await
        .expect("v1 UNIMPLEMENTED ⇒ retry v1alpha ⇒ real pool");
    assert!(pool.get_service_by_name("echo.EchoService").is_some());
}

// ══ SC1: recon firing control — ON⇒pool; OFF/UNIMPLEMENTED-no-v1alpha/gate-deny⇒None ═══

#[tokio::test]
async fn recon_firing_control_never_fabricates() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let adapter = GrpcWebAdapter::new();

    // ON — a real FileDescriptorResponse ⇒ a real pool (positive path is not vacuous).
    {
        let server = FixtureServer::new().await;
        register_grpc_go(&server, V1_PATH);
        let harness = harness_for(&server.base_url(), false);
        assert!(
            adapter
                .reflect_service(
                    &harness,
                    &format!("{}/echo.EchoService/Echo", server.base_url()),
                    "echo.EchoService"
                )
                .await
                .is_some(),
            "reflection-ON ⇒ a real DescriptorPool"
        );
    }

    // UNIMPLEMENTED with NO v1alpha registered (v1alpha ⇒ 404) ⇒ None.
    {
        let server = FixtureServer::new().await;
        let unimpl = grpc_web_text_trailers_only(12, "unimplemented");
        server.register(
            V1_PATH,
            Arc::new(move |_r: &FixtureRequest| {
                (200, "application/grpc-web-text".to_string(), unimpl.clone())
            }),
        );
        let harness = harness_for(&server.base_url(), false);
        assert!(
            adapter
                .reflect_service(
                    &harness,
                    &format!("{}/echo.EchoService/Echo", server.base_url()),
                    "echo.EchoService"
                )
                .await
                .is_none(),
            "UNIMPLEMENTED without a v1alpha fallback ⇒ None, never a fabricated descriptor"
        );
    }

    // reflection-OFF — a non-grpc HTML error body (not base64 frames) ⇒ None.
    {
        let server = FixtureServer::new().await;
        server.register(
            V1_PATH,
            Arc::new(|_r: &FixtureRequest| {
                (404, "text/html".to_string(), "<html>not found</html>".to_string())
            }),
        );
        let harness = harness_for(&server.base_url(), false);
        assert!(
            adapter
                .reflect_service(
                    &harness,
                    &format!("{}/echo.EchoService/Echo", server.base_url()),
                    "echo.EchoService"
                )
                .await
                .is_none(),
            "reflection-OFF (non-grpc error body) ⇒ None"
        );
    }

    // gate-deny — an out-of-scope authority is blocked by gate 1 (scope); the send never leaves.
    {
        let server = FixtureServer::new().await;
        register_grpc_go(&server, V1_PATH);
        let harness = harness_for(&server.base_url(), false); // scope = the fixture host
        assert!(
            adapter
                .reflect_service(&harness, "http://10.255.255.1/echo.EchoService/Echo", "echo.EchoService")
                .await
                .is_none(),
            "an out-of-scope URL is gate-denied (scope) ⇒ None, no send"
        );
    }
}

// ══ SC4 / SEC-18: reflect_service works in DEFAULT read-only mode (not PolicyBlocked) ═══

#[tokio::test]
async fn reflect_service_works_in_default_read_only_mode() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let server = FixtureServer::new().await;
    register_grpc_go(&server, V1_PATH);
    // DEFAULT read-only harness: allow_destructive = false, no --allow-destructive.
    let harness = harness_for(&server.base_url(), false);
    assert!(
        !harness.config.allow_destructive,
        "precondition: the harness is in DEFAULT read-only mode"
    );
    let adapter = GrpcWebAdapter::new();
    assert!(
        adapter
            .reflect_service(
                &harness,
                &format!("{}/echo.EchoService/Echo", server.base_url()),
                "echo.EchoService"
            )
            .await
            .is_some(),
        "reflection recon is a READ (inject_proto_read, gate 2 skipped) — it succeeds WITHOUT \
         allow_destructive (NOT PolicyBlocked)"
    );
}

// ══ SC2: seed==production parity (the P96 fixture decodes identically) ═══════════════

#[test]
fn p96_fixture_decodes_identically_seed_is_production() {
    let fdp = echo_file_descriptor_proto_bytes();
    let wire = encode_server_reflection_response_with_fds(std::slice::from_ref(&fdp));
    let decoded = grpcweb_reflect::decode_server_reflection_response(&wire)
        .expect("well-formed ServerReflectionResponse decodes");
    assert_eq!(
        decoded.file_descriptor_protos,
        vec![fdp],
        "the P96 seed codec is the production codec — the fixture round-trips identically"
    );
    let pool = grpcweb_reflect::descriptor_pool_from_files(&decoded.file_descriptor_protos)
        .expect("pool builds (no codegen)");
    assert!(grpcweb_reflect::resolve_message(&pool, "echo.EchoReply").is_some());
}

/// v18.0 P106 (SEC-19 determinism suite) — the reflection RECON path is deterministic: encoding the
/// same `ServerReflectionInfo` query yields byte-identical wire (payload + `-text` frame) across
/// calls, and the two query variants + the v1→v1alpha fallback are RNG-free. Net-free, pure-codec.
/// Same input ⇒ same output — the recon companion to the seeded-mutation determinism proof.
#[test]
fn reflection_recon_encode_is_deterministic() {
    use grpcweb_reflect::ReflectionQuery;
    for query in [
        ReflectionQuery::ListServices,
        ReflectionQuery::FileContainingSymbol("echo.EchoService"),
    ] {
        let a_bytes = grpcweb_reflect::encode_server_reflection_request_bytes(&query);
        let b_bytes = grpcweb_reflect::encode_server_reflection_request_bytes(&query);
        assert_eq!(a_bytes, b_bytes, "recon payload encode is deterministic ({query:?})");
        let a_frame = grpcweb_reflect::encode_server_reflection_request(&query);
        let b_frame = grpcweb_reflect::encode_server_reflection_request(&query);
        assert_eq!(a_frame, b_frame, "recon -text frame encode is deterministic ({query:?})");
        assert!(!a_frame.is_empty(), "a real recon frame is emitted");
    }
}

// ══ SC3: schema-aware discovery — lift covered, keep others Degraded ════════════════

#[tokio::test]
async fn schema_aware_discovery_lifts_covered_grpc_go_endpoint() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let server = FixtureServer::new().await;
    register_grpc_go(&server, V1_PATH);
    let mut surface = surface_with_echo_endpoint(&server.base_url());
    assert_eq!(
        surface.grpcweb_endpoints[0].schema_coverage, "degraded",
        "pre-reflection: schema-free discovery is honestly Degraded"
    );
    let harness = harness_for(&server.base_url(), false);
    let adapter = GrpcWebAdapter::enrich_surface_reflect(&mut surface, &harness).await;

    // RUNTIME per-endpoint axis lifts to supported for the descriptor-covered service.
    assert_eq!(
        surface.grpcweb_endpoints[0].schema_coverage, "supported",
        "a descriptor-covered grpc-go endpoint lifts degraded→supported (runtime axis)"
    );

    // normalize now enriches inferred_schema with method I/O field NAMES + TYPES.
    let ok_body = grpc_web_text_reply(&[], 0);
    let obs = ProtocolObservation {
        endpoint: format!("{}/echo.EchoService/Echo", server.base_url()),
        status: 200,
        body: ok_body,
    };
    let ops = adapter.normalize(&obs);
    assert_eq!(ops.len(), 1, "one Observed op");
    let schema = ops[0]
        .inferred_schema
        .as_deref()
        .expect("inferred_schema populated for a descriptor-covered op");
    assert!(schema.contains("\"message\""), "input field NAME present");
    assert!(schema.contains("\"reply\""), "output field NAME present");
    assert!(schema.contains("\"string\""), "field TYPE present");
}

#[tokio::test]
async fn spec_compliant_reflection_off_endpoint_stays_degraded() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let server = FixtureServer::new().await;
    // Reflection-off: the reflection path 404s (no grpc-web at all).
    server.register(
        V1_PATH,
        Arc::new(|_r: &FixtureRequest| {
            (404, "text/plain".to_string(), "not found".to_string())
        }),
    );
    let mut surface = surface_with_echo_endpoint(&server.base_url());
    let harness = harness_for(&server.base_url(), false);
    let _ = GrpcWebAdapter::enrich_surface_reflect(&mut surface, &harness).await;
    assert_eq!(
        surface.grpcweb_endpoints[0].schema_coverage, "degraded",
        "reflection-off / non-grpc-go endpoint stays Degraded by construction (FORK 1 Option A)"
    );
}

// ══ SC3: STATIC import row stays Degraded (static/runtime split) ════════════════════

#[test]
fn static_import_row_stays_degraded_under_reflect() {
    let caps = GrpcWebAdapter::new().report_capability();
    let import = caps
        .iter()
        .find(|c| c.capability == "import")
        .expect("import row present");
    assert_eq!(
        import.status,
        CapabilityStatus::Degraded,
        "the STATIC import capability row stays Degraded even under proto-grpcweb-reflect — only the \
         RUNTIME per-endpoint schema_coverage axis lifts"
    );
}

// ══ SC4 / SEC-02: decoded field VALUES never enter the schema / op ══════════════════

#[test]
fn decoded_field_value_never_enters_inferred_schema() {
    const SECRET: &str = "hunter2-super-secret-token@example.com";
    let pool = echo_pool();

    // A real decoded message body carrying the planted secret in the `reply` field — proves the
    // decoder CAN read it, so redaction is a real property, not a vacuous one.
    let reply_desc =
        grpcweb_reflect::resolve_message(&pool, "echo.EchoReply").expect("EchoReply resolves");
    let msg = grpcweb_reflect::decode_message(&reply_desc, &echo_reply_body(SECRET))
        .expect("EchoReply body decodes");
    assert_eq!(
        msg.get_field_by_name("reply").and_then(|v| v.as_str().map(str::to_string)),
        Some(SECRET.to_string()),
        "control: the secret IS decodable from the message body"
    );

    // method_io_schema is built from the DESCRIPTOR only — it can never carry a value.
    let schema = grpcweb_reflect::method_io_schema(&pool, "echo.EchoService", "Echo")
        .expect("schema resolves");
    assert!(
        !schema.contains(SECRET) && !schema.contains("hunter2"),
        "SEC-02: the planted secret VALUE must NOT appear in the inferred schema"
    );
    assert!(schema.contains("\"reply\"") && schema.contains("\"string\""), "only NAMES + TYPES");

    // The full normalize path: an op enriched from the pool carries NO decoded value.
    let adapter = GrpcWebAdapter::with_reflect_pools(vec![ReflectedService {
        service: "echo.EchoService".to_string(),
        pool,
    }]);
    let obs = ProtocolObservation {
        endpoint: "http://t.example/echo.EchoService/Echo".to_string(),
        // The response body carries the secret in a DATA frame — normalize never decodes it.
        body: {
            let mut framed = Vec::new();
            let data = echo_reply_body(SECRET);
            framed.push(0x00);
            framed.extend_from_slice(&(data.len() as u32).to_be_bytes());
            framed.extend_from_slice(&data);
            let trailer = b"grpc-status:0\r\ngrpc-message:\r\n";
            framed.push(0x80);
            framed.extend_from_slice(&(trailer.len() as u32).to_be_bytes());
            framed.extend_from_slice(trailer);
            B64.encode(framed)
        },
        status: 200,
    };
    let ops = adapter.normalize(&obs);
    assert_eq!(ops.len(), 1);
    let schema = ops[0].inferred_schema.as_deref().expect("schema populated");
    assert!(
        !schema.contains(SECRET) && !schema.contains("hunter2"),
        "SEC-02: even with the secret in the observed body, inferred_schema carries only NAMES+TYPES"
    );
    for ev in &ops[0].evidence {
        assert!(!ev.contains(SECRET), "SEC-02: no decoded value leaks into evidence");
    }
}
