//! v17.0 P96 (GRPCWEB-05/06/07) — gRPC-Web server-reflection feasibility spike, net-free.
//!
//! Gated on `proto-grpcweb-reflect`; deterministic + in-process (`common::FixtureServer`), net-free.
//!   cargo test --features proto-grpcweb-reflect --test grpcweb_reflect_transport
//!
//! Three legs:
//!   (SC2 / GRPCWEB-06+07) the hand-rolled `ServerReflectionResponse` wire decode → prost-reflect
//!       `DescriptorPool` (NO codegen) → `DynamicMessage` field read, end-to-end on a synthesized
//!       fixture (`codec_and_prost_reflect_decode_end_to_end`);
//!   (SC3 / GRPCWEB-05) the TRANSPORT matrix — a `ServerReflectionRequest` driven through the gated
//!       read door `Harness::inject_proto_read` against three net-controlled server surfaces:
//!         · grpc-go native grpc-web (permissive single-frame client stream + half-close) ⇒ VIABLE;
//!         · Envoy grpc-web filter (spec-compliant, unary + server-streaming only)          ⇒ INFEASIBLE;
//!         · grpcwebproxy/traefik (spec-compliant)                                           ⇒ INFEASIBLE;
//!   (Step 6) a recon firing control: reflection-ON ⇒ real FDS; UNIMPLEMENTED / reflection-OFF /
//!       gate-denied ⇒ `None` (the recon NEVER fabricates a descriptor).
//!
//! The infeasibility of the two spec-compliant surfaces is the protocol WALL: `ServerReflectionInfo`
//! is a bidi-streaming RPC and gRPC-Web supports only unary + server-streaming (no client/bidi, no
//! HTTP/2 trailer semantics), so a spec-compliant grpc-web front-end cannot invoke it. The fixtures
//! demonstrate the HONEST negative (our door completes the HTTP round-trip but the decoder returns
//! `None`), never a fabricated `viable`.
#![cfg(feature = "proto-grpcweb-reflect")]

mod common;

use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use url::Url;

use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
use evocrawl::protocol::grpcweb::GrpcWebAdapter;
use evocrawl::protocol::grpcweb_reflect::{self, ReflectionQuery};
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::scope::Scope;

use prost_reflect::prost::Message;
use prost_reflect::prost_types::{
    field_descriptor_proto::{Label, Type},
    DescriptorProto, FieldDescriptorProto, FileDescriptorProto, MethodDescriptorProto,
    ServiceDescriptorProto,
};

use common::{FixtureRequest, FixtureServer};

// ── fixture schema (built with prost-types, encoded to FileDescriptorProto bytes) ──

/// A minimal proto3 file: `package echo; message EchoRequest{string message=1;}
/// message EchoReply{string reply=1;} service EchoService{rpc Echo(EchoRequest) returns (EchoReply);}`.
/// Encoded to the wire `FileDescriptorProto` bytes a real reflection server would return.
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

/// A protobuf-encoded `EchoReply { reply = "hello" }` message body (field 1, string).
fn echo_reply_body() -> Vec<u8> {
    let mut v = vec![0x0A, 0x05]; // tag (field 1, LEN) + len 5
    v.extend_from_slice(b"hello");
    v
}

// ── response-side wire helpers (fixture builds a ServerReflectionResponse) ──────────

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

/// Encode a `ServerReflectionResponse { file_descriptor_response { file_descriptor_proto = [..] } }`.
fn encode_server_reflection_response_with_fds(fdps: &[Vec<u8>]) -> Vec<u8> {
    // FileDescriptorResponse: repeated bytes file_descriptor_proto = 1 (tag 0x0A).
    let mut fdr = Vec::new();
    for fdp in fdps {
        put_len_field(&mut fdr, 0x0A, fdp);
    }
    // ServerReflectionResponse: file_descriptor_response = 4 (tag 0x22).
    let mut resp = Vec::new();
    put_len_field(&mut resp, 0x22, &fdr);
    resp
}

/// A gRPC-Web `-text` body: one DATA frame (`0x00`) + one TRAILER frame (`0x80`) carrying grpc-status,
/// base64-encoded — exactly what grpc-go's permissive grpc-web wrapper returns for a single-shot RPC.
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

/// A trailers-only `-text` body: NO data frame, only a trailer frame with a non-zero grpc-status —
/// a grpc-web front-end reporting an error with no message payload.
fn grpc_web_text_trailers_only(grpc_status: i64, message: &str) -> String {
    let trailer = format!("grpc-status:{grpc_status}\r\ngrpc-message:{message}\r\n");
    let mut framed = vec![0x80];
    framed.extend_from_slice(&(trailer.len() as u32).to_be_bytes());
    framed.extend_from_slice(trailer.as_bytes());
    B64.encode(framed)
}

// ── harness + recon composition ────────────────────────────────────────────────────

fn harness_for(base: &str) -> Harness {
    let seed = Url::parse(base).unwrap();
    let config = Arc::new(ScanConfig {
        scope: Scope::new(&seed, &[], &[], &[]),
        allow_destructive: false, // read door: reflection is a read, gate 2 skipped, NOT allow_destructive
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

/// Mirror of the P97 recon: drive a `ServerReflectionRequest` through the gated read door, read back
/// the response, and recover the `FileDescriptorProto` bytes. A gate-deny (Err), a non-base64 / no-
/// data-frame body, or an error/empty `ServerReflectionResponse` ⇒ `None` — NEVER a fabricated
/// descriptor. This is the honest fail-safe the whole spike hangs on.
async fn recover_fds(harness: &Harness, url: &str) -> Option<Vec<Vec<u8>>> {
    let body = grpcweb_reflect::encode_server_reflection_request(&ReflectionQuery::ListServices);
    let headers = vec![("x-grpc-web".to_string(), "1".to_string())];
    let res = harness
        .inject_proto_read(harness.owner(), url, "application/grpc-web-text", &headers, &body)
        .await
        .ok()?; // gate-deny / transport error ⇒ None
    let raw = B64.decode(res.body.trim()).ok()?; // non-base64 (reflection-off / HTML error) ⇒ None
    let (frames, _truncated) = GrpcWebAdapter::parse_frames(&raw);
    // The DATA frame (flag 0x00) carries the ServerReflectionResponse; a trailers-only error has none.
    let data = frames.iter().find(|f| f.flag & 0x80 == 0)?;
    let resp = grpcweb_reflect::decode_server_reflection_response(&data.data)?;
    if resp.file_descriptor_protos.is_empty() {
        return None; // error_response / list-only / empty ⇒ no schema, honest None
    }
    Some(resp.file_descriptor_protos)
}

// ── SC2: codec + prost-reflect decode, end-to-end (net-free, no server) ─────────────

/// The hand-rolled `ServerReflectionResponse` decoder extracts the `FileDescriptorProto` bytes; those
/// build a prost-reflect `DescriptorPool` with NO codegen; a service/method/`MessageDescriptor`
/// resolves; and a grpc-web-text response body decodes to a `DynamicMessage` whose field reads back.
#[test]
fn codec_and_prost_reflect_decode_end_to_end() {
    // (1) encode a reflection response carrying the echo schema, then DECODE it with our hand-rolled,
    //     bounds-checked, skip-unknown wire walk.
    let fdp = echo_file_descriptor_proto_bytes();
    let wire = encode_server_reflection_response_with_fds(std::slice::from_ref(&fdp));
    let decoded = grpcweb_reflect::decode_server_reflection_response(&wire)
        .expect("well-formed ServerReflectionResponse decodes");
    assert_eq!(
        decoded.file_descriptor_protos,
        vec![fdp],
        "the repeated FileDescriptorProto bytes round-trip exactly"
    );

    // (2) build a DescriptorPool from the extracted bytes — NO protoc / prost-build.
    let pool = grpcweb_reflect::descriptor_pool_from_files(&decoded.file_descriptor_protos)
        .expect("prost-reflect builds a DescriptorPool from the FileDescriptorProto bytes");

    // (3) a service/method/MessageDescriptor resolves.
    let service = pool
        .services()
        .find(|s| s.full_name() == "echo.EchoService")
        .expect("EchoService resolves");
    let method = service.methods().next().expect("Echo method resolves");
    assert_eq!(method.output().full_name(), "echo.EchoReply");
    let reply_desc = grpcweb_reflect::resolve_message(&pool, "echo.EchoReply")
        .expect("EchoReply message resolves");

    // (4) a grpc-web-text response body decodes to a DynamicMessage and a field reads back.
    let msg = grpcweb_reflect::decode_message(&reply_desc, &echo_reply_body())
        .expect("EchoReply body decodes against the resolved descriptor");
    let reply = msg
        .get_field_by_name("reply")
        .expect("reply field present");
    assert_eq!(
        reply.as_str(),
        Some("hello"),
        "the schema-recovered decode reads the real field value — the Degraded ceiling is lifted"
    );
}

/// The decoder is bounds-checked + panic-free + fail-safe on hostile / malformed input.
#[test]
fn decoder_is_panic_free_and_fail_safe_on_malformed_input() {
    // declared length past the buffer, dangling tag, truncated varint, empty — all ⇒ None or empty.
    assert!(grpcweb_reflect::decode_server_reflection_response(&[0x22, 0xFF]).is_none());
    assert!(grpcweb_reflect::decode_server_reflection_response(&[0x08]).is_none()); // varint field, no value
    let empty = grpcweb_reflect::decode_server_reflection_response(&[])
        .expect("empty message decodes to an empty response");
    assert!(empty.is_empty());
    // an ErrorResponse (field 7) yields an honest error, no fabricated schema.
    let mut err = Vec::new();
    let mut inner = Vec::new();
    inner.push(0x08); // error_code = 12 (UNIMPLEMENTED)
    put_varint(&mut inner, 12);
    put_len_field(&mut err, 0x3A, &inner); // ServerReflectionResponse.error_response = 7
    let decoded = grpcweb_reflect::decode_server_reflection_response(&err).expect("decodes");
    assert!(decoded.file_descriptor_protos.is_empty());
    assert_eq!(decoded.error, Some((12, String::new())));
    assert!(grpcweb_reflect::descriptor_pool_from_files(&[]).is_none());
}

// ── SC3: transport matrix (net-controlled fixtures) ────────────────────────────────

/// ROW 1 — grpc-go native grpc-web: **VIABLE**. A fixture faithfully emulating grpc-go's permissive
/// grpc-web wrapper — it ACCEPTS the single-frame client stream + half-close (verifies the request
/// body is exactly one DATA frame carrying a ServerReflectionRequest) and returns a framed
/// `FileDescriptorResponse` + `grpc-status:0`. The full round-trip through `inject_proto_read`
/// recovers a real FileDescriptorSet that decodes (Steps 3–4) ⇒ the door + wire + decode work when
/// the server allows the single-shot bidi invocation.
#[tokio::test]
async fn grpc_go_permissive_single_frame_reflection_is_viable() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let server = FixtureServer::new().await;
    let fdp = echo_file_descriptor_proto_bytes();
    let reply = grpc_web_text_reply(&encode_server_reflection_response_with_fds(&[fdp]), 0);
    server.register(
        "/grpc.reflection.v1.ServerReflection/ServerReflectionInfo",
        Arc::new(move |req: &FixtureRequest| {
            // grpc-go's permissive acceptance: the client sent one grpc-web-text DATA frame and the
            // request body ended (half-close). Verify that faithfully before answering.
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
                (200, "application/grpc-web-text".to_string(), grpc_web_text_trailers_only(3, "bad request"))
            }
        }),
    );

    let harness = harness_for(&server.base_url());
    let url = format!(
        "{}/grpc.reflection.v1.ServerReflection/ServerReflectionInfo",
        server.base_url()
    );
    let fds = recover_fds(&harness, &url)
        .await
        .expect("grpc-go permissive wrapper yields a real FileDescriptorSet");
    let pool = grpcweb_reflect::descriptor_pool_from_files(&fds).expect("pool builds from recovered FDS");
    assert!(
        grpcweb_reflect::resolve_message(&pool, "echo.EchoReply").is_some(),
        "the recovered schema resolves the message — VIABLE against grpc-go"
    );
}

/// ROW 2 — Envoy grpc-web filter: **INFEASIBLE** (protocol WALL). `ServerReflectionInfo` is bidi-
/// streaming; the spec-compliant grpc-web filter (unary + server-streaming only) cannot invoke it, so
/// it answers with a trailers-only `grpc-status: 12` (UNIMPLEMENTED) and NO FileDescriptorResponse.
/// Our door completes the HTTP round-trip, but the recon reads back `None` — the honest negative,
/// never a fabricated descriptor.
#[tokio::test]
async fn envoy_grpcweb_filter_walls_bidi_reflection_infeasible() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let server = FixtureServer::new().await;
    server.register_raw(
        "/grpc.reflection.v1.ServerReflection/ServerReflectionInfo",
        Arc::new(|_req: &FixtureRequest| {
            // Envoy's grpc-web filter surfaces the error as trailers-only HTTP headers under 200.
            (
                200,
                vec![
                    ("Content-Type".to_string(), "application/grpc-web-text".to_string()),
                    ("grpc-status".to_string(), "12".to_string()),
                    (
                        "grpc-message".to_string(),
                        "ServerReflectionInfo is bidi-streaming; not invocable over grpc-web".to_string(),
                    ),
                ],
                String::new(),
            )
        }),
    );

    let harness = harness_for(&server.base_url());
    let url = format!(
        "{}/grpc.reflection.v1.ServerReflection/ServerReflectionInfo",
        server.base_url()
    );
    assert!(
        recover_fds(&harness, &url).await.is_none(),
        "spec-compliant Envoy grpc-web filter cannot invoke bidi reflection ⇒ no FDS, honest None"
    );
}

/// ROW 3 — grpcwebproxy/traefik: **INFEASIBLE** (same protocol WALL). The spec-compliant proxy
/// returns a framed non-zero `grpc-status` (INTERNAL) with NO data frame. The recon reads back `None`.
#[tokio::test]
async fn grpcwebproxy_walls_bidi_reflection_infeasible() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let server = FixtureServer::new().await;
    let body = grpc_web_text_trailers_only(13, "bidi streaming not supported over grpc-web");
    server.register(
        "/grpc.reflection.v1.ServerReflection/ServerReflectionInfo",
        Arc::new(move |_req: &FixtureRequest| {
            (200, "application/grpc-web-text".to_string(), body.clone())
        }),
    );

    let harness = harness_for(&server.base_url());
    let url = format!(
        "{}/grpc.reflection.v1.ServerReflection/ServerReflectionInfo",
        server.base_url()
    );
    assert!(
        recover_fds(&harness, &url).await.is_none(),
        "spec-compliant grpcwebproxy returns a non-zero status + no data frame ⇒ no FDS, honest None"
    );
}

// ── Step 6: recon firing control (never fabricates a descriptor) ────────────────────

/// The recon FIRES a real descriptor ONLY when reflection is on and yields a FileDescriptorResponse;
/// UNIMPLEMENTED (no v1alpha fallback), reflection-off (non-grpc HTML error), and a gate-deny
/// (out-of-scope URL) each yield `None`. Proves the positive path is not vacuous AND the fail-safe
/// never fabricates.
#[tokio::test]
async fn recon_fires_on_reflection_and_never_fabricates() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let server = FixtureServer::new().await;

    // reflection-ON — a real FileDescriptorResponse.
    let fdp = echo_file_descriptor_proto_bytes();
    let ok = grpc_web_text_reply(&encode_server_reflection_response_with_fds(&[fdp]), 0);
    server.register(
        "/on/ServerReflectionInfo",
        Arc::new(move |_r: &FixtureRequest| (200, "application/grpc-web-text".to_string(), ok.clone())),
    );
    // UNIMPLEMENTED — v1 with no v1alpha fallback (trailers-only status 12, no descriptor).
    let unimpl = grpc_web_text_trailers_only(12, "unknown service grpc.reflection.v1.ServerReflection");
    server.register(
        "/unimpl/ServerReflectionInfo",
        Arc::new(move |_r: &FixtureRequest| (200, "application/grpc-web-text".to_string(), unimpl.clone())),
    );
    // reflection-OFF — a plain (non-grpc) HTML 404-style error body: not base64 frames.
    server.register(
        "/off/ServerReflectionInfo",
        Arc::new(|_r: &FixtureRequest| (404, "text/html".to_string(), "<html>not found</html>".to_string())),
    );

    let harness = harness_for(&server.base_url());
    let base = server.base_url();

    assert!(
        recover_fds(&harness, &format!("{base}/on/ServerReflectionInfo"))
            .await
            .is_some_and(|f| !f.is_empty()),
        "reflection-ON ⇒ a real FileDescriptorSet (the positive path is not vacuous)"
    );
    assert!(
        recover_fds(&harness, &format!("{base}/unimpl/ServerReflectionInfo"))
            .await
            .is_none(),
        "UNIMPLEMENTED (no v1alpha) ⇒ None, never a fabricated descriptor"
    );
    assert!(
        recover_fds(&harness, &format!("{base}/off/ServerReflectionInfo"))
            .await
            .is_none(),
        "reflection-OFF (non-grpc error body) ⇒ None"
    );
    // gate-deny: an out-of-scope host is blocked by gate 1 (scope) — the send never leaves ⇒ None.
    assert!(
        recover_fds(&harness, "http://10.255.255.1/off/ServerReflectionInfo")
            .await
            .is_none(),
        "an out-of-scope URL is gate-denied (scope) ⇒ None, no send"
    );
}
