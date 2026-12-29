//! Phase 62 (GRPCWEB-01, GRPCWEB-02) — gRPC-Web discovery + panic-free framing + honest coverage.
//!
//! Gated on `proto-grpcweb`; deterministic + in-process (`FixtureServer`), net-free.
//!   cargo test --features proto-grpcweb --test grpcweb_integration
#![cfg(feature = "proto-grpcweb")]

mod common;

use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use url::Url;

use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
use evocrawl::protocol::grpcweb::GrpcWebAdapter;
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

fn harness_for(server: &FixtureServer, allow_destructive: bool) -> Harness {
    let seed = Url::parse(&server.base_url()).unwrap();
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

/// Build a base64 `application/grpc-web-text` body: one empty data frame + a trailer frame carrying
/// `grpc-status`.
fn grpc_web_text_body(grpc_status: i64) -> String {
    let mut framed = vec![0x00, 0, 0, 0, 0]; // empty uncompressed data frame
    let trailer = format!("grpc-status:{grpc_status}\r\ngrpc-message:\r\n");
    framed.push(0x80); // trailer frame flag
    framed.extend_from_slice(&(trailer.len() as u32).to_be_bytes());
    framed.extend_from_slice(trailer.as_bytes());
    B64.encode(framed)
}

// ── GRPCWEB-01: schema-free discovery ─────────────────────────────────────────

#[test]
fn discovers_service_method_paths() {
    let mut surface = empty_surface("http://t.example");
    for u in [
        "http://t.example/pkg.svc.Greeter/SayHello", // gRPC-Web shape
        "http://t.example/api/users?id=1",           // NOT gRPC-Web (no dotted service)
        "http://t.example/health",                   // NOT gRPC-Web
    ] {
        surface.pages.push(PageEntry {
            url: u.to_string(),
            status: 200,
            auth_state: "unauthenticated".to_string(),
        });
    }
    let eps = GrpcWebAdapter::discover_from_surface(&surface);
    assert_eq!(eps.len(), 1, "only the /pkg.svc.Greeter/SayHello path");
    assert_eq!(eps[0].service, "pkg.svc.Greeter");
    assert_eq!(eps[0].method, "SayHello");
    assert_eq!(eps[0].schema_coverage, "degraded", "no descriptor ⇒ honest Degraded");
    assert!(!eps[0].reachable);
}

// ── GRPCWEB-02: frame codec (round-trip + panic-free on hostile input) ─────────

#[test]
fn frame_codec_round_trips() {
    let text = GrpcWebAdapter::encode_text_frame(b"hello");
    let raw = B64.decode(text.trim()).expect("valid base64");
    let (frames, truncated) = GrpcWebAdapter::parse_frames(&raw);
    assert!(!truncated);
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].flag, 0x00);
    assert_eq!(frames[0].data, b"hello");
    assert!(!frames[0].is_trailer());
}

#[test]
fn parse_frames_is_panic_free_on_oversized_length() {
    // Declared length 0xFFFFFFFF but only 3 payload bytes ⇒ must bail (truncated), never slice past end.
    let raw = vec![0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0x01, 0x02, 0x03];
    let (frames, truncated) = GrpcWebAdapter::parse_frames(&raw);
    assert!(truncated, "oversized declared length ⇒ truncated");
    assert!(frames.is_empty(), "no frame emitted for an unsatisfiable length");
}

#[test]
fn parse_frames_handles_trailing_partial_header() {
    // A valid frame followed by 3 stray bytes (< a 5-byte header) ⇒ truncated, first frame intact.
    let mut raw = vec![0x00, 0, 0, 0, 2, b'h', b'i'];
    raw.extend_from_slice(&[0x80, 0x00]); // partial header
    let (frames, truncated) = GrpcWebAdapter::parse_frames(&raw);
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].data, b"hi");
    assert!(truncated);
}

// ── GRPCWEB-02: normalize (base64 / binary / trailer / header status) ──────────

#[test]
fn normalize_reads_trailer_grpc_status() {
    let body = grpc_web_text_body(0);
    let out = GrpcWebAdapter::normalize_response(&body, &[]);
    assert_eq!(out.grpc_status, Some(0));
    assert!(!out.degraded, "OK status from the trailer frame");
}

/// [RT:grpcweb-binary]: a binary (non-base64) body to a `-text` request ⇒ Degraded, never parsed as a
/// frame, never a panic.
#[test]
fn normalize_binary_body_is_degraded_not_parsed() {
    let out = GrpcWebAdapter::normalize_response("\u{0}\u{1}\u{2}not base64!", &[]);
    assert!(out.degraded, "binary/non-base64 body ⇒ Degraded");
}

/// [RT:grpcweb-status]: a trailers-only error (empty body, `grpc-status` in an HTTP header under 200)
/// is read from the retained header.
#[test]
fn normalize_reads_trailers_only_header_status() {
    let headers = vec![
        ("grpc-status".to_string(), "16".to_string()),
        ("grpc-message".to_string(), "unauthenticated".to_string()),
    ];
    let out = GrpcWebAdapter::normalize_response("", &headers);
    assert_eq!(out.grpc_status, Some(16));
}

// ── GRPCWEB-02: gated execute round-trip ──────────────────────────────────────

#[tokio::test]
async fn execute_is_destructive_gated_and_normalizes() {
    let server = FixtureServer::new().await;
    let endpoint = format!("{}/pkg.Echo/Ping", server.base_url());
    server.register(
        "/pkg.Echo/Ping",
        Arc::new(|_req: &FixtureRequest| {
            (200, "application/grpc-web-text".to_string(), grpc_web_text_body(0))
        }),
    );

    // Read-only harness: a gRPC-Web POST is destructive-gated ⇒ no send.
    let ro = harness_for(&server, false);
    assert!(
        GrpcWebAdapter::exercise(&endpoint, &ro).await.is_empty(),
        "gRPC-Web POST without allow_destructive is denied neutrally"
    );

    // Destructive harness: the send goes through; the trailer grpc-status:0 normalizes to OK.
    let rw = harness_for(&server, true);
    let obs = GrpcWebAdapter::exercise(&endpoint, &rw).await;
    assert_eq!(obs.len(), 1);
    assert_eq!(obs[0].status, 200);
    let out = GrpcWebAdapter::normalize_response(&obs[0].body, &[]);
    assert_eq!(out.grpc_status, Some(0));
}

// ── §9.3: honest coverage (firing negative control on schema opacity) ─────────

#[test]
fn report_capability_import_is_degraded() {
    use evocrawl::capability::CapabilityStatus;
    use evocrawl::protocol::ProtocolAdapter;
    let caps = GrpcWebAdapter::new().report_capability();
    let import = caps.iter().find(|c| c.capability == "import").expect("import row");
    assert_eq!(
        import.status,
        CapabilityStatus::Degraded,
        "no protobuf descriptor decode in v10 ⇒ import is honestly Degraded (never a guessed field)"
    );
    let mutate = caps.iter().find(|c| c.capability == "mutate").expect("mutate row");
    assert_eq!(mutate.status, CapabilityStatus::PolicyBlocked);
}
