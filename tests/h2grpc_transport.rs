//! v18.0 P105 (Leg 1, H2GRPC-02/03/04) — the walled native-h2 gRPC server-reflection transport +
//! gated door + the runtime reach lift, PROVEN NET-FREE against a 127.0.0.1 loopback native-h2
//! fixture (NEVER a live Envoy — that conflicts with the net-free discipline).
//!
//!   cargo test --no-default-features --features proto-h2-reflect --test h2grpc_transport
//!
//! What these tests prove:
//!  · **H2GRPC-02 transport (`transport::h2grpc::reflect_with_config`)** — the PRODUCTION client
//!    (the exact code `reflect()` runs, only the rustls config is injected so a self-signed loopback
//!    is reachable net-free) performs a single-request-then-half-close `ServerReflectionInfo`
//!    round-trip over native `application/grpc` (ALPN `h2`, ring-backed rustls), exercises the
//!    v1→v1alpha fallback, and decodes a `FileDescriptorProto` set with the reused v17 codec.
//!  · **H2GRPC-04 lift MECHANISM (`GrpcWebAdapter::lift_native_h2`)** — a reflecting native-grpc
//!    origin lifts a covered endpoint's `schema_coverage` degraded→supported and records
//!    `reflect_transport = "native-h2"`; reflection-off / grpc-web-only-proxy(unreachable) /
//!    reflection-behind-auth origins recover nothing ⇒ stay `degraded` (firing controls). The lift is
//!    OR-merged with the v17 grpc-web-text lift (a grpc-web-text-tagged endpoint keeps its tag).
//!  · **H2GRPC-03 door (`Harness::inject_h2_reflect`)** — the gate chain (scope → skip-method →
//!    destructive-URL → budget → rate) BLOCKS without approval (out-of-scope / budget-exhausted /
//!    destructive-URL each return `Err` with NO socket opened — firing controls); when the gates PASS
//!    the door DELEGATES to the walled transport, which uses REAL webpki TLS and honestly fails on the
//!    self-signed loopback (Err, never a fabricated success — production cert verification is intact).
//!
//! **NET-FREE, NOT real-Envoy reachability.** A self-authored loopback fixture proves the LIFT
//! MECHANISM (the protocol + wiring), NEVER that a real Envoy grpc_web front passes native
//! `application/grpc` through — that is the RUNTIME per-target observation H2GRPC-01 deferred here and
//! this suite does not settle.
#![cfg(feature = "proto-h2-reflect")]

use std::sync::Arc;

use bytes::Bytes;
use http::{HeaderMap, Response};
use tokio::net::TcpListener;

use evocrawl::crawl::StopReason;
use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
use evocrawl::protocol::grpcweb::GrpcWebAdapter;
use evocrawl::protocol::grpcweb_reflect::descriptor_pool_from_files;
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::report::AttackSurface;
use evocrawl::scope::Scope;
use evocrawl::surface::GrpcWebEndpoint;
use prost_reflect::prost::Message;
use prost_reflect::prost_types::{
    DescriptorProto, FieldDescriptorProto, FileDescriptorProto, MethodDescriptorProto,
    ServiceDescriptorProto,
    field_descriptor_proto::{Label, Type},
};

use std::sync::atomic::AtomicUsize;

const SPIKE_SERVICE: &str = "reflectionspike.EchoService";

// ── the fixture's reflection behaviour ────────────────────────────────────────────────────────────

#[derive(Clone, Copy)]
enum FixtureMode {
    /// A reflecting native-grpc origin: v1 → UNIMPLEMENTED(12), v1alpha → the descriptor set + OK(0).
    Reflecting,
    /// Native h2 answers, but NO reflection service is registered: v1 AND v1alpha → UNIMPLEMENTED(12).
    ReflectionOff,
    /// Reflection is behind auth; the anonymous client is rejected: UNAUTHENTICATED(16), no schema.
    AuthGated,
    /// MED-01: a hostile origin that streams a response FAR past the client's
    /// `MAX_REFLECT_RESPONSE_BYTES` (10 MiB) cap — proves the drain aborts with a bounded error
    /// instead of OOM-ing.
    Oversized,
    /// MED-01: a slow-loris origin that answers headers then never sends DATA or trailers, holding
    /// the stream open forever — proves the round-trip timeout fires instead of hanging the scan.
    Hang,
}

// ── minimal protobuf wire encoders (response side) ──────────────────────────────────────────────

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

fn grpc_frame(msg: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(5 + msg.len());
    f.push(0x00);
    f.extend_from_slice(&(msg.len() as u32).to_be_bytes());
    f.extend_from_slice(msg);
    f
}

fn grpc_unframe(buf: &[u8]) -> Option<Vec<u8>> {
    if buf.len() < 5 || buf[0] != 0x00 {
        return None;
    }
    let len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
    buf.get(5..5 + len).map(|s| s.to_vec())
}

/// `package reflectionspike; message EchoRequest{string text=1;} message EchoReply{string text=1;}
/// service EchoService{rpc Echo(EchoRequest) returns (EchoReply);}` → FileDescriptorProto wire bytes.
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

/// `ServerReflectionResponse { file_descriptor_response { repeated bytes file_descriptor_proto } }`.
fn reflection_response_with_descriptors(fdps: &[Vec<u8>]) -> Vec<u8> {
    let mut fdr = Vec::new();
    for fdp in fdps {
        put_len_field(&mut fdr, 0x0A, fdp); // field 1 = file_descriptor_proto
    }
    let mut resp = Vec::new();
    put_len_field(&mut resp, 0x22, &fdr); // field 4 = file_descriptor_response
    resp
}

// ── loopback TLS (rustls + ring, ALPN h2) — self-signed EC P-256 (SAN localhost + 127.0.0.1) ───────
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

/// Loopback-only accept-any-cert verifier — SOUND ONLY for a net-free fixture (the point is to prove
/// ALPN negotiates `h2` + the transport round-trip, not to validate a real chain). Mirrors
/// `tests/h2probe_transport.rs` / `tests/h2grpc_spike.rs`.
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

/// An accept-any-cert, ALPN-`h2` client rustls config — the seam `reflect_with_config` uses to reach
/// the self-signed loopback net-free.
fn loopback_client_config() -> rustls::ClientConfig {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyServerCert(provider)))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    cfg
}

/// A NET-FREE rustls+ring TLS loopback gRPC ServerReflection fixture (ALPN `h2`) with the given
/// [`FixtureMode`]. Descriptors are served ONLY when a well-framed single request DATA frame with
/// `END_STREAM` actually arrived (so the client's success is load-bearing proof the half-close
/// completed). Returns the bound ephemeral port.
async fn spawn_reflection_server(mode: FixtureMode) -> u16 {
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
                    let Ok(mut stream) = respond.send_response(resp, false) else {
                        continue;
                    };
                    let mut trailers = HeaderMap::new();
                    let request_ok = grpc_unframe(&received)
                        .map(|m| !m.is_empty())
                        .unwrap_or(false);
                    match mode {
                        FixtureMode::Reflecting if path.contains("v1alpha") && request_ok => {
                            let _ = stream.send_data(Bytes::from(grpc_frame(&descriptors)), false);
                            trailers.insert("grpc-status", "0".parse().unwrap());
                        }
                        FixtureMode::Reflecting => {
                            // v1 (or a malformed request) ⇒ UNIMPLEMENTED, forcing v1→v1alpha fallback.
                            trailers.insert("grpc-status", "12".parse().unwrap());
                        }
                        FixtureMode::ReflectionOff => {
                            // Native h2 answers, but no reflection service on either package.
                            trailers.insert("grpc-status", "12".parse().unwrap());
                        }
                        FixtureMode::AuthGated => {
                            // Reflection behind auth: the anonymous client is rejected, no schema.
                            trailers.insert("grpc-status", "16".parse().unwrap());
                        }
                        FixtureMode::Oversized => {
                            // Stream 11 MiB (> the 10 MiB client cap) in one buffered send_data,
                            // no trailers — the client must abort the drain with a bounded error.
                            let blob = Bytes::from(vec![0u8; 11 * 1024 * 1024]);
                            let _ = stream.send_data(blob, false);
                            trailers.insert("grpc-status", "0".parse().unwrap());
                        }
                        FixtureMode::Hang => {
                            // Never send DATA or trailers; hold the stream (and the whole task) open
                            // forever so the client's round-trip timeout is the only escape.
                            std::future::pending::<()>().await;
                        }
                    }
                    let _ = stream.send_trailers(trailers);
                }
            });
        }
    });
    port
}

fn empty_surface() -> AttackSurface {
    AttackSurface {
        seed: "https://target.test/".to_string(),
        target_revision: Default::default(),
        rest_operations: Vec::new(),
        graphql_operations: Vec::new(),
        ws_endpoints: Vec::new(),
        soap_operations: Vec::new(),
        grpcweb_endpoints: Vec::new(),
        asyncapi_channels: Vec::new(),
        stopped_reason: StopReason::Completed,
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

fn endpoint(service: &str, coverage: &str, transport: &str) -> GrpcWebEndpoint {
    GrpcWebEndpoint {
        service: service.to_string(),
        method: "Echo".to_string(),
        endpoint: format!("https://target.test/{service}/Echo"),
        content_subtype: "grpc".to_string(),
        schema_coverage: coverage.to_string(),
        reachable: false,
        reflect_transport: transport.to_string(),
    }
}

// ── H2GRPC-02: the production transport round-trip (net-free, via the injectable-config seam) ──────

#[tokio::test]
async fn native_h2_transport_recovers_descriptors_via_v1alpha_fallback() {
    let port = spawn_reflection_server(FixtureMode::Reflecting).await;
    let authority = url::Url::parse(&format!("https://127.0.0.1:{port}")).unwrap();

    let resp = evocrawl::transport::h2grpc::reflect_with_config(
        &authority,
        SPIKE_SERVICE,
        loopback_client_config(),
        &HostRateLimiter::new(0),
    )
    .await
    .expect("the production native-h2 transport round-trips against the reflecting loopback");

    assert!(
        !resp.file_descriptor_protos.is_empty(),
        "native-h2 recovered a FileDescriptorProto set (v1→v1alpha fallback fired: v1 was UNIMPLEMENTED)"
    );
    assert!(resp.error.is_none(), "no error on the successful native-h2 path");

    // The reused v17 codec + prost-reflect resolve the recovered schema (NO codegen).
    let pool = descriptor_pool_from_files(&resp.file_descriptor_protos)
        .expect("prost-reflect builds a DescriptorPool from the reflected descriptors");
    assert!(
        pool.get_service_by_name(SPIKE_SERVICE).is_some(),
        "the recovered pool covers the reflected service"
    );
}

// ── MED-01: the anti-exhaustion invariant — the drain is capped, the round-trip is timed out ──────

#[tokio::test]
async fn oversized_response_aborts_with_bounded_error_not_oom() {
    // A hostile origin streams 11 MiB (past the 10 MiB MAX_REFLECT_RESPONSE_BYTES cap). The drain
    // MUST stop and return a bounded error (honest Degraded at the caller), NEVER OOM.
    let port = spawn_reflection_server(FixtureMode::Oversized).await;
    let authority = url::Url::parse(&format!("https://127.0.0.1:{port}")).unwrap();

    let err = evocrawl::transport::h2grpc::reflect_with_config(
        &authority,
        SPIKE_SERVICE,
        loopback_client_config(),
        &HostRateLimiter::new(0),
    )
    .await
    .expect_err("an oversized reflection response must be a bounded error, not a success/OOM");

    assert!(
        err.to_string().contains("cap"),
        "the error names the byte cap, proving the drain aborted on exhaustion (got: {err})"
    );
}

#[tokio::test(start_paused = true)]
async fn slow_loris_response_times_out_instead_of_hanging() {
    // A slow-loris origin answers headers then never sends DATA/trailers. With the tokio test clock
    // paused, the runtime auto-advances to the round-trip timeout deadline; the call MUST return a
    // timeout error rather than hanging the scan forever.
    let port = spawn_reflection_server(FixtureMode::Hang).await;
    let authority = url::Url::parse(&format!("https://127.0.0.1:{port}")).unwrap();

    let err = evocrawl::transport::h2grpc::reflect_with_config(
        &authority,
        SPIKE_SERVICE,
        loopback_client_config(),
        &HostRateLimiter::new(0),
    )
    .await
    .expect_err("a slow-loris reflection endpoint must time out, not hang");

    assert!(
        err.to_string().contains("timed out"),
        "the error is a round-trip timeout, proving the transport bounds a hung endpoint (got: {err})"
    );
}

// ── H2GRPC-04: the lift MECHANISM — reflecting origin lifts; the rest stay Degraded (firing) ──────

#[tokio::test]
async fn reflecting_origin_lifts_covered_endpoint_and_records_native_h2_transport() {
    let port = spawn_reflection_server(FixtureMode::Reflecting).await;
    let authority = url::Url::parse(&format!("https://127.0.0.1:{port}")).unwrap();
    let resp = evocrawl::transport::h2grpc::reflect_with_config(
        &authority,
        SPIKE_SERVICE,
        loopback_client_config(),
        &HostRateLimiter::new(0),
    )
    .await
    .unwrap();
    let pool = descriptor_pool_from_files(&resp.file_descriptor_protos).unwrap();

    let mut surface = empty_surface();
    surface.grpcweb_endpoints.push(endpoint(SPIKE_SERVICE, "degraded", "")); // covered
    surface
        .grpcweb_endpoints
        .push(endpoint("other.UncoveredService", "degraded", "")); // NOT in the pool (firing control)

    let lifted = GrpcWebAdapter::lift_native_h2(&mut surface, &pool);

    assert_eq!(lifted, 1, "exactly the covered endpoint is newly lifted");
    assert_eq!(
        surface.grpcweb_endpoints[0].schema_coverage, "supported",
        "the reflecting-covered endpoint lifts degraded→supported (runtime axis)"
    );
    assert_eq!(
        surface.grpcweb_endpoints[0].reflect_transport, "native-h2",
        "second-socket auditability: the achieving transport is recorded as native-h2"
    );
    assert_eq!(
        surface.grpcweb_endpoints[1].schema_coverage, "degraded",
        "an uncovered endpoint stays Degraded by construction (firing control)"
    );
    assert!(
        surface.grpcweb_endpoints[1].reflect_transport.is_empty(),
        "an unlifted endpoint records NO transport"
    );
}

#[tokio::test]
async fn reflection_off_origin_recovers_nothing_and_stays_degraded() {
    let port = spawn_reflection_server(FixtureMode::ReflectionOff).await;
    let authority = url::Url::parse(&format!("https://127.0.0.1:{port}")).unwrap();
    let resp = evocrawl::transport::h2grpc::reflect_with_config(
        &authority,
        SPIKE_SERVICE,
        loopback_client_config(),
        &HostRateLimiter::new(0),
    )
    .await
    .expect("native h2 answered (connection succeeded) but reflection is off");
    assert!(
        resp.file_descriptor_protos.is_empty(),
        "a reflection-off origin (UNIMPLEMENTED on v1 AND v1alpha) recovers NO schema"
    );
    // No pool ⇒ no lift; the endpoint stays Degraded (the honest fail-safe, never fabricated).
    assert!(
        descriptor_pool_from_files(&resp.file_descriptor_protos).is_none()
            || descriptor_pool_from_files(&resp.file_descriptor_protos)
                .unwrap()
                .get_service_by_name(SPIKE_SERVICE)
                .is_none()
    );
}

#[tokio::test]
async fn reflection_behind_auth_recovers_nothing_and_stays_degraded() {
    let port = spawn_reflection_server(FixtureMode::AuthGated).await;
    let authority = url::Url::parse(&format!("https://127.0.0.1:{port}")).unwrap();
    let resp = evocrawl::transport::h2grpc::reflect_with_config(
        &authority,
        SPIKE_SERVICE,
        loopback_client_config(),
        &HostRateLimiter::new(0),
    )
    .await
    .expect("native h2 answered but the anonymous client is rejected (UNAUTHENTICATED)");
    assert!(
        resp.file_descriptor_protos.is_empty(),
        "reflection-behind-auth: the anonymous recon recovers NO schema ⇒ Degraded"
    );
}

#[tokio::test]
async fn unreachable_origin_errors_and_stays_degraded() {
    // Bind then drop → a port that refuses connections (models grpc-web-only-proxy / unreachable).
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let authority = url::Url::parse(&format!("https://127.0.0.1:{port}")).unwrap();

    let result = evocrawl::transport::h2grpc::reflect_with_config(
        &authority,
        SPIKE_SERVICE,
        loopback_client_config(),
        &HostRateLimiter::new(0),
    )
    .await;
    assert!(
        result.is_err(),
        "an unreachable origin is a transport error ⇒ honest Degraded (never a fabricated lift)"
    );
}

#[tokio::test]
async fn or_merge_preserves_the_grpc_web_text_transport_tag() {
    // An endpoint the v17 grpc-web-text pass ALREADY lifted (supported + tagged grpc-web-text).
    let port = spawn_reflection_server(FixtureMode::Reflecting).await;
    let authority = url::Url::parse(&format!("https://127.0.0.1:{port}")).unwrap();
    let resp = evocrawl::transport::h2grpc::reflect_with_config(
        &authority,
        SPIKE_SERVICE,
        loopback_client_config(),
        &HostRateLimiter::new(0),
    )
    .await
    .unwrap();
    let pool = descriptor_pool_from_files(&resp.file_descriptor_protos).unwrap();

    let mut surface = empty_surface();
    surface
        .grpcweb_endpoints
        .push(endpoint(SPIKE_SERVICE, "supported", "grpc-web-text"));

    let lifted = GrpcWebAdapter::lift_native_h2(&mut surface, &pool);

    assert_eq!(lifted, 0, "an already-supported endpoint is not counted as newly lifted");
    assert_eq!(
        surface.grpcweb_endpoints[0].reflect_transport, "grpc-web-text",
        "OR-merge auditability: native-h2 does NOT overwrite the transport that lifted it first"
    );
}

// ── H2GRPC-03: the gated door — blocks without approval, delegates when the gates pass ─────────────

fn harness_for(seed: &str, blocklist: Vec<String>, budget_initial: usize, budget_max: usize) -> Harness {
    let seed_url = url::Url::parse(seed).unwrap();
    let config = Arc::new(ScanConfig {
        scope: Scope::new(&seed_url, &[], &[], &[]),
        allow_destructive: false,
        destructive_blocklist: blocklist,
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(budget_initial)),
        budget_max,
    });
    Harness {
        config,
        identity: Arc::new(Identity::anonymous().unwrap()),
    }
}

#[tokio::test]
async fn door_denies_out_of_scope_authority_with_no_socket() {
    // Scope is target.test; the h2-reflect authority is a different host ⇒ gate 1 denies.
    let harness = harness_for("https://target.test/", vec![], 1000, 1000);
    let result = harness
        .inject_h2_reflect("https://evil.example:443", SPIKE_SERVICE)
        .await;
    assert!(
        matches!(result, Err(evocrawl::detect::harness::HarnessError::OutOfScope(_))),
        "an out-of-scope authority is blocked at gate 1 (no socket opened): {result:?}"
    );
    // The budget was NOT spent (denial precedes gate 4).
    assert_eq!(harness.config.budget.load(std::sync::atomic::Ordering::Acquire), 1000);
}

#[tokio::test]
async fn door_denies_budget_exhausted_with_no_socket() {
    // budget already 0 (ceiling 1) ⇒ gate 4 denies before any connection.
    let harness = harness_for("https://target.test/", vec![], 0, 1);
    let result = harness
        .inject_h2_reflect("https://target.test:443", SPIKE_SERVICE)
        .await;
    assert!(
        matches!(result, Err(evocrawl::detect::harness::HarnessError::BudgetExhausted)),
        "an exhausted budget is blocked at gate 4 (no socket opened): {result:?}"
    );
}

#[tokio::test]
async fn door_denies_destructive_url_with_no_socket() {
    // A destructive-blocklisted token in the authority path ⇒ gate 3 denies even for a read.
    let harness = harness_for("https://target.test/", vec!["logout".to_string()], 1000, 1000);
    let result = harness
        .inject_h2_reflect("https://target.test/logout", SPIKE_SERVICE)
        .await;
    assert!(
        matches!(result, Err(evocrawl::detect::harness::HarnessError::DestructiveUrl(_))),
        "a destructive-URL authority is blocked at gate 3 (no socket opened): {result:?}"
    );
}

#[tokio::test]
async fn door_delegates_to_transport_when_gates_pass_and_webpki_rejects_self_signed() {
    // Gates PASS (in-scope, budget OK) ⇒ the door DELEGATES to the walled transport, which uses REAL
    // webpki TLS (production `fetch::rustls_config`). The self-signed loopback cert is untrusted ⇒ the
    // TLS handshake fails ⇒ Err(Request) (honest Degraded), NEVER a fabricated success. This proves
    // (a) the gates passed (no OutOfScope/Budget denial) and (b) production cert verification is intact.
    let port = spawn_reflection_server(FixtureMode::Reflecting).await;
    let seed = format!("http://127.0.0.1:{port}/");
    let harness = harness_for(&seed, vec![], 1000, 1000);
    let result = harness
        .inject_h2_reflect(&format!("https://127.0.0.1:{port}"), SPIKE_SERVICE)
        .await;
    assert!(
        matches!(result, Err(evocrawl::detect::harness::HarnessError::Request(_))),
        "gates passed → transport invoked → webpki rejects the self-signed loopback ⇒ Err(Request): {result:?}"
    );
    // The budget WAS spent (the gate chain reached gate 4 before delegating).
    assert_eq!(harness.config.budget.load(std::sync::atomic::Ordering::Acquire), 999);
}

// ── scanopt-v1-9: `--exclude` and the blocked words hold for the service and the reflection path ──

/// A TCP listener that counts the connections it accepts (any protocol): what reaches the target.
async fn spawn_connection_counter() -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let count = Arc::new(AtomicUsize::new(0));
    let counted = count.clone();
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            drop(sock);
        }
    });
    (port, count)
}

fn harness_scoped(seed: &str, excludes: &[&str], blocklist: &[&str]) -> Harness {
    let seed_url = url::Url::parse(seed).unwrap();
    let excludes: Vec<String> = excludes.iter().map(|s| s.to_string()).collect();
    let config = Arc::new(ScanConfig {
        scope: Scope::new(&seed_url, &[], &[], &excludes),
        allow_destructive: false,
        destructive_blocklist: blocklist.iter().map(|s| s.to_string()).collect(),
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(1000)),
        budget_max: 1000,
    });
    Harness { config, identity: Arc::new(Identity::anonymous().unwrap()) }
}

/// What the door does for `excludes`/`blocklist` against a listener that counts connections:
/// (the result, the connections that arrived, the budget left).
async fn door_with(excludes: &[&str], blocklist: &[&str]) -> (Result<(), evocrawl::detect::harness::HarnessError>, usize, usize) {
    let (port, count) = spawn_connection_counter().await;
    let origin = format!("https://127.0.0.1:{port}");
    let harness = harness_scoped(&format!("{origin}/"), excludes, blocklist);
    let result = harness.inject_h2_reflect(&origin, "pkg.Svc").await.map(|_| ());
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let budget = harness.config.budget.load(std::sync::atomic::Ordering::Acquire);
    (result, count.load(std::sync::atomic::Ordering::SeqCst), budget)
}

#[tokio::test]
async fn an_excluded_service_and_reflection_path_get_no_connection() {
    use evocrawl::detect::harness::HarnessError;
    for excludes in [&["pkg.Svc", "grpc.reflection"][..], &["pkg.Svc"], &["grpc.reflection"], &["ServerReflectionInfo"], &["reflection.v1alpha"]] {
        let (result, connections, budget) = door_with(excludes, &[]).await;
        assert!(matches!(result, Err(HarnessError::OutOfScope(_))), "{excludes:?}: {result:?}");
        assert_eq!(connections, 0, "{excludes:?}: no connection");
        assert_eq!(budget, 1000, "{excludes:?}: a refusal spends no budget");
    }
}

/// The host exclude still stops it (the origin was always judged), and a blocked word in the service
/// name or the reflection path is refused as a destructive address.
#[tokio::test]
async fn an_excluded_host_and_a_blocked_word_get_no_connection() {
    use evocrawl::detect::harness::HarnessError;
    let (result, connections, _) = door_with(&["127.0.0.1"], &[]).await;
    assert!(matches!(result, Err(HarnessError::OutOfScope(_))), "{result:?}");
    assert_eq!(connections, 0);
    for word in ["Svc", "ServerReflection"] {
        let (result, connections, budget) = door_with(&[], &[word]).await;
        assert!(matches!(result, Err(HarnessError::DestructiveUrl(_))), "{word}: {result:?}");
        assert_eq!((connections, budget), (0, 1000), "{word}");
    }
}

/// The control: with nothing excluded the door connects (a connection arrives).
#[tokio::test]
async fn without_an_exclude_the_door_connects() {
    let (result, connections, budget) = door_with(&["unrelated.pattern"], &[]).await;
    assert!(result.is_err(), "the counter does not speak TLS");
    assert!(connections >= 1, "a connection arrived");
    assert_eq!(budget, 999);
}

/// The `v1` → `v1alpha` fallback is a second connection on the same address: it waits for the rate
/// limiter as the first one did (the door waits for that one). At 1 request a second, the fallback
/// is held about a second after the first slot was taken.
#[tokio::test]
async fn the_v1alpha_fallback_waits_for_the_rate_limiter() {
    let port = spawn_reflection_server(FixtureMode::Reflecting).await;
    let authority = url::Url::parse(&format!("https://127.0.0.1:{port}")).unwrap();
    let limiter = HostRateLimiter::new(1);
    // the slot the door takes before it delegates
    limiter.wait(&evocrawl::scope::authority(&authority).unwrap()).await;
    let waited_before = limiter.waited();
    let started = std::time::Instant::now();
    let resp = evocrawl::transport::h2grpc::reflect_with_config(&authority, SPIKE_SERVICE, loopback_client_config(), &limiter)
        .await
        .expect("the fallback still recovers the descriptors");
    assert!(!resp.file_descriptor_protos.is_empty());
    assert!(
        limiter.waited() - waited_before >= std::time::Duration::from_millis(800) && started.elapsed() >= std::time::Duration::from_millis(800),
        "the fallback connection waited for its slot: waited {:?}, elapsed {:?}",
        limiter.waited() - waited_before,
        started.elapsed()
    );
}

/// With no fallback (v1 answers) the transport waits for nothing: the door's one slot is the only one.
#[tokio::test]
async fn a_first_answer_takes_no_second_slot() {
    let port = spawn_reflection_server(FixtureMode::AuthGated).await;
    let authority = url::Url::parse(&format!("https://127.0.0.1:{port}")).unwrap();
    let limiter = HostRateLimiter::new(1);
    limiter.wait(&evocrawl::scope::authority(&authority).unwrap()).await;
    let waited_before = limiter.waited();
    let _ = evocrawl::transport::h2grpc::reflect_with_config(&authority, SPIKE_SERVICE, loopback_client_config(), &limiter).await;
    assert_eq!(limiter.waited(), waited_before, "no second slot was taken");
}
