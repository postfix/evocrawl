//! v15.0 Phase 89 — gRPC-Web observe-only Degraded parity.
//!
//! gRPC-Web reaches its HONEST ceiling (FORK:grpcweb-ceiling): with NO message descriptor and the
//! protobuf crate class BANNED, no valid protobuf body can be synthesized ⇒ synthesis + active-probe
//! reachability are honestly `Degraded`. Discovery = service/method/path observation + `normalize`
//! of INCIDENTALLY-observed grpc-web frames + a HONESTLY-EMPTY `correlate` (opaque bodies).
//!   - GRPCWEB-03: TRAIT `normalize` folds an observed grpc-web-text frame (`grpc-status:0` ⇒ one
//!     `Observed` op; non-zero / malformed / non-base64 ⇒ NONE, panic-free) + TRAIT `correlate`
//!     honestly empty. Tested on the TRAIT methods (not the inherent `normalize_response@131`, whose
//!     signature takes HTTP headers — F3).
//!   - GRPCWEB-04: NO trait `synthesize` override ⇒ the op-loop gets `None` ⇒ no gRPC-Web message is
//!     built or sent. A source-scoped assertion pins the observe-only ceiling.
//!   - OUT-18 / SC3: the gRPC-Web `discovery_coverage_table` row renders `Degraded` (synth/active).
//!   - BUILD-30 / SC3: a firing negative control (positive fires on a discoverable frame, control
//!     does not).
//!
//! Net-free: base64 `-text` frame fixtures embedded as consts (decoded layout documented; computed
//! offline). NO live server, NO protobuf decode.

#![cfg(feature = "discover")]

use evocrawl::capability::CapabilityStatus;
use evocrawl::evo::discover::discovery_coverage_table;
use evocrawl::protocol::grpcweb::GrpcWebAdapter;
use evocrawl::protocol::{
    DiscoveryProvenance, ProtocolAdapter, ProtocolObservation, RecoveredOperation,
};

// ── net-free base64 `application/grpc-web-text` frame fixtures ────────────────────
// A frame is [flag u8][BE u32 len][payload]; the flag MSB 0x80 marks the trailer frame carrying
// `grpc-status`. Message-data frames are protobuf-opaque and NEVER field-decoded.

/// OK: an opaque data frame `[0x08 0x01]` + a trailer frame `grpc-status:0\r\n`.
/// raw = 00 00000002 08 01  80 0000000f "grpc-status:0\r\n"
const GRPCWEB_OK: &str = "AAAAAAIIAYAAAAAPZ3JwYy1zdGF0dXM6MA0K";
/// ERR: a trailer frame `grpc-status:5\r\n` (a non-zero status ⇒ NOT Observed).
/// raw = 80 0000000f "grpc-status:5\r\n"
const GRPCWEB_ERR: &str = "gAAAAA9ncnBjLXN0YXR1czo1DQo=";
/// MALFORMED: a frame declaring a length (0xFFFFFFFF) far past the buffer ⇒ truncated, panic-free.
/// raw = 00 ffffffff
const GRPCWEB_MALFORMED: &str = "AP////8=";
/// A binary (non-base64) body to a `-text` request ⇒ opaque/Degraded, never parsed as a frame.
const GRPCWEB_BINARY: &str = "!!! not base64 at all !!!";

/// A gRPC-Web `/pkg.Service/Method` endpoint (recognized by `grpcweb_path_parts`).
const GRPCWEB_EP: &str = "https://api.test/svc.pkg.Greeter/SayHello";
/// A non-gRPC-Web endpoint (no `/pkg.Service/Method` shape).
const PLAIN_EP: &str = "https://api.test/health";

fn obs(endpoint: &str, status: u16, body: &str) -> ProtocolObservation {
    ProtocolObservation {
        endpoint: endpoint.to_string(),
        status,
        body: body.to_string(),
    }
}

// ══ GRPCWEB-03: TRAIT normalize ═══════════════════════════════════════════════════

#[test]
fn grpcweb_normalize_status0_frame_is_observed() {
    let a = GrpcWebAdapter::new();
    let ops = a.normalize(&obs(GRPCWEB_EP, 200, GRPCWEB_OK));
    assert_eq!(ops.len(), 1, "a grpc-status:0 frame folds into exactly one op");
    let op = &ops[0];
    assert_eq!(op.adapter, "grpcweb");
    assert_eq!(op.method, "POST");
    assert_eq!(op.endpoint, GRPCWEB_EP);
    assert!(
        op.id.contains("pkg.Greeter") && op.id.contains("SayHello"),
        "op-id carries service/method: {}",
        op.id
    );
    assert_eq!(
        op.provenance,
        DiscoveryProvenance::Observed,
        "a directly-observed grpc-web frame is Observed (GRPCWEB-03)"
    );
    assert!(
        !op.reachable,
        "recovery is never reachability — gRPC-Web has NO active probe (Degraded ceiling)"
    );
}

#[test]
fn grpcweb_normalize_nonzero_status_yields_no_op() {
    let a = GrpcWebAdapter::new();
    assert!(
        a.normalize(&obs(GRPCWEB_EP, 200, GRPCWEB_ERR)).is_empty(),
        "a non-zero grpc-status is NOT a discovered op (GRPCWEB-03)"
    );
}

#[test]
fn grpcweb_normalize_malformed_framing_is_panic_free() {
    let a = GrpcWebAdapter::new();
    // Truncated framing (declared length past the buffer) ⇒ no status ⇒ no op, no panic.
    assert!(
        a.normalize(&obs(GRPCWEB_EP, 200, GRPCWEB_MALFORMED)).is_empty(),
        "malformed (truncated) framing yields no op (panic-free)"
    );
    // A binary (non-base64) body to a -text request ⇒ Degraded, never parsed as a frame ⇒ no op.
    assert!(
        a.normalize(&obs(GRPCWEB_EP, 200, GRPCWEB_BINARY)).is_empty(),
        "a non-base64 body yields no op (Degraded, panic-free)"
    );
    // An empty body ⇒ trailers-only with no header on the trait seam ⇒ no status ⇒ no op.
    assert!(
        a.normalize(&obs(GRPCWEB_EP, 200, "")).is_empty(),
        "an empty body yields no op (no observable grpc-status on the trait seam)"
    );
}

#[test]
fn grpcweb_normalize_non_grpcweb_path_yields_no_op() {
    let a = GrpcWebAdapter::new();
    // Even a perfectly valid grpc-status:0 frame at a non-/pkg.Service/Method endpoint ⇒ no op.
    assert!(
        a.normalize(&obs(PLAIN_EP, 200, GRPCWEB_OK)).is_empty(),
        "a non-gRPC-Web path is not a discovered gRPC-Web op"
    );
}

// ══ GRPCWEB-03: TRAIT correlate (honestly empty — opaque bodies) ══════════════════

#[test]
fn grpcweb_correlate_is_honestly_empty() {
    let a = GrpcWebAdapter::new();
    // Two observed frames — even byte-identical opaque bodies expose NO id binding without a
    // descriptor ⇒ no producer-consumer EffectLink (never field-guessing).
    let links = a.correlate(&[
        obs(GRPCWEB_EP, 200, GRPCWEB_OK),
        obs(GRPCWEB_EP, 200, GRPCWEB_OK),
    ]);
    assert!(
        links.is_empty(),
        "gRPC-Web correlate is honestly empty — opaque protobuf bodies expose no id binding (GRPCWEB-03)"
    );
}

// ══ GRPCWEB-04: observe-only ceiling — synthesize returns None (no override) ══════

#[test]
fn grpcweb_synthesize_returns_none_observe_only_ceiling() {
    let a = GrpcWebAdapter::new();
    // A recovered gRPC-Web op — the DEFAULT trait synthesize (NOT overridden) returns None ⇒ the
    // op-loop's `adapter.synthesize(...)?` short-circuits ⇒ no message body is ever built or sent.
    let op = RecoveredOperation {
        adapter: "grpcweb".to_string(),
        id: "grpcweb pkg.Greeter/SayHello".to_string(),
        method: "POST".to_string(),
        endpoint: GRPCWEB_EP.to_string(),
        ..Default::default()
    };
    assert!(
        a.synthesize(&op, &[]).is_none(),
        "GRPCWEB-04: gRPC-Web synthesize MUST be None (no descriptor + protobuf banned ⇒ no body)"
    );
    // Also None on a bare op (defensive — never a fabricated message).
    assert!(
        a.synthesize(&RecoveredOperation::default(), &[]).is_none(),
        "GRPCWEB-04: synthesize is None for any op — the observe-only ceiling"
    );
}

// ══ GRPCWEB-04: SOURCE-SCOPED no-proto-body assertion ═════════════════════════════

#[test]
fn grpcweb_no_proto_body_on_discovery_path() {
    let src = include_str!("../src/protocol/grpcweb.rs");
    // Isolate the TRAIT impl block (what the discovery op-loop actually calls) — from the trait-impl
    // header to the next top-level item (the free `grpcweb_path_parts` fn).
    let start = src
        .find("impl ProtocolAdapter for GrpcWebAdapter")
        .expect("trait impl present");
    let after = &src[start..];
    let end = after
        .find("\nfn grpcweb_path_parts")
        .expect("trait impl end marker");
    let trait_impl = &after[..end];
    // GRPCWEB-04: NO synthesize / execute / execute_for_discovery override ⇒ the op-loop gets None ⇒
    // no gRPC-Web message is ever built or sent on the discovery path.
    assert!(
        !trait_impl.contains("fn synthesize"),
        "GRPCWEB-04: gRPC-Web must NOT override synthesize (observe-only ceiling)"
    );
    assert!(
        !trait_impl.contains("fn execute"),
        "GRPCWEB-04: gRPC-Web must NOT override execute/execute_for_discovery on the discovery path"
    );
    // The TRAIT surface never CALLS a gRPC-Web body builder/sender (call-syntax, so the
    // `report_capability` description string "Harness::inject_proto" is not a false positive).
    for forbidden in ["encode_text_frame(", ".inject_proto(", ".exercise("] {
        assert!(
            !trait_impl.contains(forbidden),
            "GRPCWEB-04: the trait surface must not call `{forbidden}` (build/send a gRPC-Web body)"
        );
    }
    // The discovery-path helpers (normalize/correlate — at the tail of the file) build no body.
    let helpers = &src[src.find("fn grpcweb_normalize").expect("normalize helper present")..];
    for forbidden in ["encode_text_frame(", ".inject_proto(", ".exercise("] {
        assert!(
            !helpers.contains(forbidden),
            "GRPCWEB-04: the discovery-path helpers must not call `{forbidden}` (observe-only)"
        );
    }
}

// ══ SC3 / OUT-18: gRPC-Web coverage row renders Degraded ══════════════════════════

#[test]
fn grpcweb_discovery_coverage_row_renders_degraded() {
    let table = discovery_coverage_table();
    let grpcweb: Vec<_> = table.iter().filter(|c| c.adapter == "grpcweb").collect();
    let status_of = |cap: &str| {
        grpcweb
            .iter()
            .find(|c| c.capability == cap)
            .map(|c| c.status)
            .unwrap_or_else(|| panic!("grpcweb × {cap} row must be present"))
    };
    // Observe-only static capability: normalize Supported, discover DiscoveryOnly.
    assert_eq!(status_of("normalize"), CapabilityStatus::Supported);
    assert_eq!(status_of("discover"), CapabilityStatus::DiscoveryOnly);
    // The HONEST ceiling: synthesize + active-probe are Degraded (no descriptor + protobuf banned),
    // correlate Degraded (opaque bodies). NOT PolicyBlocked (gRPC-Web CANNOT synthesize at all).
    assert_eq!(
        status_of("synthesize"),
        CapabilityStatus::Degraded,
        "GRPCWEB-04: synthesis is Degraded (no descriptor + protobuf crate banned)"
    );
    assert_eq!(
        status_of("active-probe"),
        CapabilityStatus::Degraded,
        "GRPCWEB-04: active-probe is Degraded (no message to send — never an active probe)"
    );
    assert_eq!(status_of("correlate"), CapabilityStatus::Degraded);
    // gRPC-Web is no longer the not-yet-implemented Unavailable stub.
    assert!(
        !grpcweb.iter().any(|c| c.status == CapabilityStatus::Unavailable),
        "gRPC-Web is no longer Unavailable — it reaches its observe-only Degraded ceiling (P89)"
    );
    // NEGATIVE CONTROL: the synth/active-probe axes NEVER render Supported/… (the observe-only
    // ceiling — mirrors the AsyncAPI F2 control). No gRPC-Web row may falsely claim Supported synth.
    assert!(
        !grpcweb.iter().any(|c| {
            (c.capability == "synthesize" || c.capability == "active-probe")
                && c.status == CapabilityStatus::Supported
        }),
        "gRPC-Web synth/active-probe must NEVER render Supported (observe-only Degraded ceiling)"
    );
}

// ══ SC3 / BUILD-30: firing negative control ═══════════════════════════════════════

#[test]
fn grpcweb_firing_control_positive_fires_negative_does_not() {
    let a = GrpcWebAdapter::new();

    // POSITIVE — fires on a discoverable/observable gRPC-Web frame fixture.
    assert_eq!(
        a.normalize(&obs(GRPCWEB_EP, 200, GRPCWEB_OK)).len(),
        1,
        "positive: a grpc-status:0 frame at a /pkg.Service/Method endpoint is normalized into an op"
    );

    // NEGATIVE CONTROLS — do NOT fire on structurally-undiscoverable / non-observable input.
    assert!(
        a.normalize(&obs(GRPCWEB_EP, 200, GRPCWEB_ERR)).is_empty(),
        "control: a non-zero grpc-status is NOT a discovered op"
    );
    assert!(
        a.normalize(&obs(GRPCWEB_EP, 200, GRPCWEB_MALFORMED)).is_empty(),
        "control: malformed framing yields no op"
    );
    assert!(
        a.normalize(&obs(PLAIN_EP, 200, GRPCWEB_OK)).is_empty(),
        "control: a non-gRPC-Web path yields no op"
    );
    // The observe-only ceiling holds either way: no message is ever synthesized.
    let op = RecoveredOperation {
        adapter: "grpcweb".to_string(),
        id: "grpcweb pkg.Greeter/SayHello".to_string(),
        method: "POST".to_string(),
        endpoint: GRPCWEB_EP.to_string(),
        ..Default::default()
    };
    assert!(
        a.synthesize(&op, &[]).is_none(),
        "control: gRPC-Web synthesize is None — nothing is ever built or sent"
    );
}
