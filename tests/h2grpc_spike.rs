//! v18.0 P104 (Leg 1, H2GRPC-01) — native-h2 gRPC server-reflection **P0 FEASIBILITY SPIKE**,
//! END-TO-END, NET-FREE. NO production transport code (`src/transport/h2grpc.rs` stays a reserved
//! skeleton): the entire tonic-free `h2 0.4` client lives HERE, in the test harness, and reuses the
//! shipped v17 reflection codec (`src/protocol/grpcweb_reflect.rs`) + `prost-reflect` BYTE-FOR-BYTE —
//! only the transport wrapper differs (native `application/grpc` 5-byte length-prefixed frame over
//! h2, vs the v17 grpc-web-text base64 frame).
//!
//!   cargo test --no-default-features --features proto-h2-reflect --test h2grpc_spike
//!
//! ## What this spike PROVES (net-free, 127.0.0.1 loopback TLS — never external network)
//! A tonic-free `h2 0.4` client, over TLS negotiated to ALPN `h2` with the ring-backed rustls
//! provider (the exact recipe `fetch::rustls_config` / the v16 `h2probe` fixture use), performs a
//! **single-request-then-half-close** `ServerReflectionInfo` round-trip over native
//! `application/grpc` and decodes a `FileDescriptorProto` set with the reused v17 codec — in a
//! scenario where the grpc-web-text path (same query, same codec) is **bidi-blocked / UNIMPLEMENTED**
//! and recovers NO schema. The **v1 → v1alpha** `ServerReflection` fallback is exercised: the fixture
//! answers `grpc.reflection.v1` with `grpc-status = 12 (UNIMPLEMENTED)` and serves the descriptors
//! only on `grpc.reflection.v1alpha`.
//!
//! ## What this spike DELIBERATELY does NOT prove — REACHABILITY.
//! A self-authored loopback fixture CANNOT settle whether a REAL Envoy `grpc_web` listener passes
//! native `application/grpc` through to a reflection upstream. Reachability is a RUNTIME per-target
//! observation (H2GRPC-04); the spike NEVER asserts "Envoy fronts are reachable". The typed
//! `gate_result` in `.planning/phases/104/SUMMARY.md` splits `protocol_viable` (proven here) from
//! `reachability` (= UNSETTLED-BY-SPIKE).
#![cfg(feature = "proto-h2-reflect")]

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use bytes::Bytes;
use http::{HeaderMap, Method, Request, Response};
use tokio::net::{TcpListener, TcpStream};

use evocrawl::protocol::grpcweb::GrpcWebAdapter;
use evocrawl::protocol::grpcweb_reflect::{
    ReflectionQuery, decode_server_reflection_response, descriptor_pool_from_files,
    encode_server_reflection_request_bytes, resolve_message,
};

use prost_reflect::prost::Message;
use prost_reflect::prost_types::{
    DescriptorProto, FieldDescriptorProto, FileDescriptorProto, MethodDescriptorProto,
    ServiceDescriptorProto,
    field_descriptor_proto::{Label, Type},
};

// ── canonical reflection paths (v1 tried first, v1alpha fallback) ─────────────────────────────────
const PATH_V1: &str = "/grpc.reflection.v1.ServerReflection/ServerReflectionInfo";
const PATH_V1ALPHA: &str = "/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo";
const SPIKE_SYMBOL: &str = "reflectionspike.EchoService";

// ── minimal protobuf wire encoders (the module's put_varint/put_len_field are pub(crate)) ─────────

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

/// `[tag][varint len][bytes]` — a wire-type-2 (length-delimited) field.
fn put_len_field(out: &mut Vec<u8>, tag: u8, bytes: &[u8]) {
    out.push(tag);
    put_varint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

// ── native gRPC framing: `[compressed:u8=0][len:BE u32][protobuf]` (ONE data frame) ───────────────

fn grpc_frame(msg: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(5 + msg.len());
    f.push(0x00); // uncompressed
    f.extend_from_slice(&(msg.len() as u32).to_be_bytes());
    f.extend_from_slice(msg);
    f
}

/// Strip the 5-byte gRPC length prefix, returning the message body. `None` if malformed / truncated.
fn grpc_unframe(buf: &[u8]) -> Option<Vec<u8>> {
    if buf.len() < 5 || buf[0] != 0x00 {
        return None;
    }
    let len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
    buf.get(5..5 + len).map(|s| s.to_vec())
}

// ── net-free fixture descriptor: package reflectionspike; EchoService/Echo(EchoRequest)->EchoReply ─

fn echo_file_descriptor_proto() -> Vec<u8> {
    let str_field = |name: &str| FieldDescriptorProto {
        name: Some(name.to_string()),
        number: Some(1),
        label: Some(Label::Optional as i32),
        r#type: Some(Type::String as i32),
        ..Default::default()
    };
    FileDescriptorProto {
        name: Some("reflectionspike.proto".to_string()),
        package: Some("reflectionspike".to_string()),
        message_type: vec![
            DescriptorProto {
                name: Some("EchoRequest".to_string()),
                field: vec![str_field("text")],
                ..Default::default()
            },
            DescriptorProto {
                name: Some("EchoReply".to_string()),
                field: vec![str_field("text")],
                ..Default::default()
            },
        ],
        service: vec![ServiceDescriptorProto {
            name: Some("EchoService".to_string()),
            method: vec![MethodDescriptorProto {
                name: Some("Echo".to_string()),
                input_type: Some(".reflectionspike.EchoRequest".to_string()),
                output_type: Some(".reflectionspike.EchoReply".to_string()),
                ..Default::default()
            }],
            ..Default::default()
        }],
        syntax: Some("proto3".to_string()),
        ..Default::default()
    }
    .encode_to_vec()
}

/// `ServerReflectionResponse { file_descriptor_response { repeated bytes file_descriptor_proto } }` —
/// the schema-bearing reply the fixture serves on the v1alpha path.
fn reflection_response_with_descriptors(fdps: &[Vec<u8>]) -> Vec<u8> {
    let mut fdr = Vec::new(); // FileDescriptorResponse
    for fdp in fdps {
        put_len_field(&mut fdr, 0x0A, fdp); // field 1 = file_descriptor_proto (repeated bytes)
    }
    let mut resp = Vec::new(); // ServerReflectionResponse
    put_len_field(&mut resp, 0x22, &fdr); // field 4 = file_descriptor_response
    resp
}

/// `ServerReflectionResponse { error_response { int32 error_code; string error_message } }` — the
/// honest negative the grpc-web-text bidi-block returns.
fn reflection_response_error(code: i32, message: &str) -> Vec<u8> {
    let mut err = Vec::new(); // ErrorResponse
    err.push(0x08); // field 1 = error_code (varint)
    put_varint(&mut err, code as u64);
    put_len_field(&mut err, 0x12, message.as_bytes()); // field 2 = error_message (string)
    let mut resp = Vec::new(); // ServerReflectionResponse
    put_len_field(&mut resp, 0x3A, &err); // field 7 = error_response
    resp
}

// ── loopback TLS (rustls + ring, ALPN h2) — mirrors tests/h2probe_transport.rs:245 ────────────────
// Self-signed EC P-256 cert (SAN localhost + 127.0.0.1), generated offline; net-free fixture only.
const FIXTURE_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBijCCATCgAwIBAgIUGZyrlLZQjoqM4sQyq+wYYN8DU5cwCgYIKoZIzj0EAwIw
FDESMBAGA1UEAwwJbG9jYWxob3N0MCAXDTI2MDcyMjE5MDczNVoYDzIxMjYwNjI4
MTkwNzM1WjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIBBggqhkjO
PQMBBwNCAAT41Cy6QYwnIqqC4ZuVcQHjtU+iaYgx+hjbnXMsn5sHl3CZ7WENamNL
GZL1lUyeml7dIL7MymvE3I3ES4coMOsco14wXDAPBgNVHRMBAf8EBTADAQH/MBoG
A1UdEQQTMBGCCWxvY2FsaG9zdIcEfwAAATAOBgNVHQ8BAf8EBAMCAoQwHQYDVR0O
BBYEFCgEtbXSVn1iHcbdaCeT8ydXvSwIMAoGCCqGSM49BAMCA0gAMEUCIA88rKNR
RiyqAy5Lgo+3e0Bg3TW12fXGs8revgQSXX1qAiEA1ST5mMBq1Fi4PUqXq5KJCOYF
K/FF7e0JWdNMNEfYKj4=
-----END CERTIFICATE-----
";
const FIXTURE_KEY_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgKi7YzzTUS3WCnBzR
/vn2O4OUATKOWZIKGLatlSuoRiKhRANCAAT41Cy6QYwnIqqC4ZuVcQHjtU+iaYgx
+hjbnXMsn5sHl3CZ7WENamNLGZL1lUyeml7dIL7MymvE3I3ES4coMOsc
-----END PRIVATE KEY-----
";

/// Loopback-only "accept any server cert" verifier — SOUND ONLY for a net-free fixture (the point is
/// to prove ALPN negotiates `h2`, not to validate a real chain). Mirrors h2probe_transport.rs.
#[derive(Debug)]
struct AcceptAnyServerCert(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for AcceptAnyServerCert {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// A NET-FREE rustls+ring TLS loopback gRPC ServerReflection fixture, ALPN `h2`. Behaviour:
///   * `grpc.reflection.v1`      → trailers-only `grpc-status: 12` (UNIMPLEMENTED) — forces fallback.
///   * `grpc.reflection.v1alpha` → the descriptor set + `grpc-status: 0`, but ONLY if it actually
///     received a well-framed single `ServerReflectionRequest` DATA frame with `END_STREAM`
///     (the half-close). A malformed / missing request ⇒ `grpc-status: 13` and no descriptors, so
///     the client's success is load-bearing proof the round-trip completed.
///
/// Returns the bound port (`127.0.0.1:0` ⇒ ephemeral).
async fn spawn_reflection_server() -> u16 {
    let certs: Vec<rustls::pki_types::CertificateDer<'static>> =
        rustls_pemfile::certs(&mut FIXTURE_CERT_PEM.as_bytes())
            .collect::<Result<_, _>>()
            .unwrap();
    let key = rustls_pemfile::private_key(&mut FIXTURE_KEY_PEM.as_bytes())
        .unwrap()
        .unwrap();
    let mut server_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .unwrap();
    server_cfg.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));

    let descriptors = reflection_response_with_descriptors(&[echo_file_descriptor_proto()]);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let descriptors = descriptors.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(sock).await else {
                    return;
                };
                let Ok(mut conn) = h2::server::handshake(tls).await else {
                    return;
                };
                while let Some(Ok((req, mut respond))) = conn.accept().await {
                    let path = req.uri().path().to_string();
                    // Drain (and reassemble) the client's half-closed request DATA.
                    let mut body = req.into_body();
                    let mut received = Vec::new();
                    while let Some(chunk) = body.data().await {
                        let Ok(chunk) = chunk else { break };
                        let _ = body.flow_control().release_capacity(chunk.len());
                        received.extend_from_slice(&chunk);
                    }
                    let resp = Response::builder()
                        .status(200)
                        .header("content-type", "application/grpc")
                        .body(())
                        .unwrap();

                    if path.contains("v1alpha") {
                        // Only serve descriptors if a well-framed single request actually arrived.
                        let request_ok = grpc_unframe(&received)
                            .map(|m| !m.is_empty())
                            .unwrap_or(false);
                        let Ok(mut stream) = respond.send_response(resp, false) else {
                            continue;
                        };
                        let mut trailers = HeaderMap::new();
                        if request_ok {
                            let _ = stream.send_data(Bytes::from(grpc_frame(&descriptors)), false);
                            trailers.insert("grpc-status", "0".parse().unwrap());
                        } else {
                            trailers.insert("grpc-status", "13".parse().unwrap());
                        }
                        let _ = stream.send_trailers(trailers);
                    } else {
                        // grpc.reflection.v1 not implemented on this fixture ⇒ UNIMPLEMENTED.
                        let Ok(mut stream) = respond.send_response(resp, false) else {
                            continue;
                        };
                        let mut trailers = HeaderMap::new();
                        trailers.insert("grpc-status", "12".parse().unwrap());
                        let _ = stream.send_trailers(trailers);
                    }
                }
            });
        }
    });
    port
}

// ── the tonic-free native-h2 reflection client (LIVES IN THE TEST, not in shipped src) ────────────

/// One single-request-then-half-close `ServerReflectionInfo` attempt against `path`. Connects a fresh
/// TLS(ALPN h2) socket, sends exactly ONE 5-byte-prefixed `ServerReflectionRequest` DATA frame with
/// `END_STREAM` (the half-close grpc-web structurally cannot express), drains the response, and reads
/// the trailers-only `grpc-status`. Returns `(alpn_was_h2, grpc_status, response_message_body)`.
async fn h2_reflect_attempt(port: u16, path: &str, symbol: &str) -> (bool, i64, Vec<u8>) {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut client_cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyServerCert(provider)))
        .with_no_client_auth();
    client_cfg.alpn_protocols = vec![b"h2".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));

    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let tls = connector.connect(server_name, tcp).await.unwrap();
    // Ground-truth: ALPN negotiated `h2` (proves the ring-backed rustls native-h2 recipe works).
    let alpn_was_h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2".as_ref());

    let (send_req, connection) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let mut send_req = send_req.ready().await.unwrap();

    let request = Request::builder()
        .method(Method::POST)
        .uri(format!("https://localhost:{port}{path}"))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .header("grpc-accept-encoding", "identity")
        .body(())
        .unwrap();
    // Open the stream WITHOUT end_of_stream; the single DATA frame carries the half-close.
    let (response_fut, mut send_stream) = send_req.send_request(request, false).unwrap();

    let payload = encode_server_reflection_request_bytes(&ReflectionQuery::FileContainingSymbol(symbol));
    send_stream
        .send_data(Bytes::from(grpc_frame(&payload)), true) // end_of_stream = true ⇒ half-close
        .unwrap();

    let response = response_fut.await.unwrap();
    let (_head, mut recv) = response.into_parts();
    let mut buf = Vec::new();
    while let Some(chunk) = recv.data().await {
        let chunk = chunk.unwrap();
        let _ = recv.flow_control().release_capacity(chunk.len());
        buf.extend_from_slice(&chunk);
    }
    let trailers = recv.trailers().await.unwrap();
    let status = trailers
        .as_ref()
        .and_then(|t| t.get("grpc-status"))
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(0);

    let msg = grpc_unframe(&buf).unwrap_or_default();
    (alpn_was_h2, status, msg)
}

/// v1 → v1alpha fallback driver. Tries `grpc.reflection.v1` first; on `grpc-status = 12
/// (UNIMPLEMENTED)` falls back to `grpc.reflection.v1alpha`. Returns
/// `(alpn_h2, fallback_used, final_status, response_body)`.
async fn h2_reflect_with_fallback(port: u16, symbol: &str) -> (bool, bool, i64, Vec<u8>) {
    let (alpn1, status1, body1) = h2_reflect_attempt(port, PATH_V1, symbol).await;
    if status1 == 12 {
        let (alpn2, status2, body2) = h2_reflect_attempt(port, PATH_V1ALPHA, symbol).await;
        (alpn1 && alpn2, true, status2, body2)
    } else {
        (alpn1, false, status1, body1)
    }
}

// ── THE SPIKE ─────────────────────────────────────────────────────────────────────────────────────

/// H2GRPC-01 net-free protocol proof (the whole spike in one scenario):
///   1. Native-h2 reflection over `application/grpc` (ALPN h2, rustls+ring) round-trips
///      single-request-then-half-close, exercises the v1→v1alpha fallback, and DECODES a
///      `FileDescriptorProto` set with the reused v17 codec + prost-reflect.
///   2. The grpc-web-text path (same query, same codec) is bidi-blocked / UNIMPLEMENTED and recovers
///      NO schema — the exact gap native-h2 closes.
#[tokio::test]
async fn native_h2_reflection_round_trip_where_grpc_web_text_is_blocked() {
    // ── (1) NATIVE-H2: single-request-then-half-close round-trip, v1→v1alpha fallback ────────────
    let port = spawn_reflection_server().await;
    let (alpn_h2, fallback_used, status, body) = h2_reflect_with_fallback(port, SPIKE_SYMBOL).await;

    assert!(alpn_h2, "TLS must negotiate ALPN `h2` (ring-backed rustls native-h2 recipe)");
    assert!(
        fallback_used,
        "v1 returned UNIMPLEMENTED (12) ⇒ the v1→v1alpha ServerReflection fallback MUST fire"
    );
    assert_eq!(status, 0, "v1alpha reflection RPC completes with grpc-status OK");

    // Decode with the SHIPPED v17 codec — byte-for-byte reuse, only the transport wrapper changed.
    let decoded =
        decode_server_reflection_response(&body).expect("v17 codec decodes the native-h2 reply");
    assert!(
        !decoded.file_descriptor_protos.is_empty(),
        "native-h2 recovered a FileDescriptorProto set"
    );
    assert!(decoded.error.is_none(), "no error on the successful native-h2 path");

    // prost-reflect DescriptorPool (NO codegen) resolves the recovered schema to real messages.
    let pool = descriptor_pool_from_files(&decoded.file_descriptor_protos)
        .expect("prost-reflect builds a DescriptorPool from the reflected descriptors");
    let echo_req = resolve_message(&pool, "reflectionspike.EchoRequest")
        .expect("recovered schema resolves reflectionspike.EchoRequest");
    assert!(
        echo_req.get_field_by_name("text").is_some(),
        "the decoded descriptor carries the real field NAME (schema, never a value — SEC-02)"
    );
    assert!(
        resolve_message(&pool, "reflectionspike.EchoReply").is_some(),
        "the recovered schema also resolves the output message"
    );

    // ── (2) GRPC-WEB-TEXT: same query, same codec — bidi-blocked / UNIMPLEMENTED, NO schema ──────
    // A spec-compliant grpc-web bridge (Envoy grpc_web filter / grpcwebproxy / traefik) cannot invoke
    // the bidi-streaming ServerReflectionInfo over grpc-web framing (PROTOCOL-WEB.md: bidi-streaming
    // unsupported). It returns UNIMPLEMENTED (12). We model that reply as a grpc-web-text body and
    // decode it with the IDENTICAL shipped codec: an ErrorResponse, and NO descriptors.
    let blocked = reflection_response_error(12, "bidi reflection not invocable over grpc-web");
    let text_body = GrpcWebAdapter::encode_text_frame(&blocked);
    let raw = B64.decode(text_body.as_bytes()).unwrap();
    let (frames, truncated) = GrpcWebAdapter::parse_frames(&raw);
    assert!(!truncated && !frames.is_empty(), "grpc-web-text frame parses cleanly");
    let web_decoded = decode_server_reflection_response(&frames[0].data)
        .expect("the shared codec decodes the grpc-web-text reply too");
    assert_eq!(
        web_decoded.error,
        Some((12, "bidi reflection not invocable over grpc-web".to_string())),
        "grpc-web-text ServerReflectionInfo is UNIMPLEMENTED (bidi-blocked)"
    );
    assert!(
        web_decoded.is_empty(),
        "grpc-web-text recovered NO schema — the exact gap native-h2 closes"
    );

    // The decisive contrast in ONE scenario: native-h2 recovered a schema the grpc-web-text path
    // structurally could not.
    assert!(
        !decoded.is_empty() && web_decoded.is_empty(),
        "protocol_viable: native-h2 lifts reflection where grpc-web-text is bidi-blocked"
    );
}

/// The half-close is load-bearing, not incidental: the fixture serves descriptors ONLY when it
/// actually received a well-framed single request DATA frame terminated by `END_STREAM`. This test
/// re-asserts the receipt independently (the server answers grpc-status 13, no schema, otherwise).
#[tokio::test]
async fn native_h2_half_close_delivers_the_single_request() {
    let port = spawn_reflection_server().await;
    let (_alpn, _fallback, status, body) = h2_reflect_with_fallback(port, SPIKE_SYMBOL).await;
    assert_eq!(status, 0, "the single half-closed request was received and answered OK");
    let decoded = decode_server_reflection_response(&body).unwrap();
    assert!(
        !decoded.file_descriptor_protos.is_empty(),
        "descriptors served ⇒ the server received the framed single request (round-trip closed)"
    );
}
