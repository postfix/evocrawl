//! gRPC-Web adapter (GRPCWEB-01, GRPCWEB-02) — v10.0 P60 scaffold; the HTTP/1.1 length-prefixed
//! frame codec + honest schema coverage land in P62.
//!
//! gRPC-Web is HTTP/1.1 with the gRPC framing carried *in the body* (5-byte prefix = 1 flag + 4-byte
//! big-endian length; the `0x80` trailer frame carries `grpc-status`). We hand-roll the frame codec
//! and carry the wire body as base64 `application/grpc-web-text` so `ExecutableMessage.body` stays a
//! `String` — **forced**, not a convenience: the harness read path is `from_utf8_lossy`, so a binary
//! `application/grpc-web` body is unrecoverable ([RT:grpcweb-binary]). Message-field DECODE is only
//! meaningful with a real FileDescriptorSet; without one the payload is opaque ⇒ honest `Degraded`
//! (no guessed field). The protobuf-decode crate is the P62 design-fork call ([FORK:grpcweb-crate]).
//!
//! **Send monopoly (§9.2):** recovery/framing/synthesis are PURE; the ONE place a byte leaves is
//! [`ProtocolAdapter::execute`] calling the shared gated POST-body door
//! [`crate::detect::harness::Harness::inject_proto`] (P60, [RT:door]) with `x-grpc-web` (no
//! `te:trailers`). This file constructs no client; the `#[cfg(feature = "test-bypass")]`
//! [`_bypass_direct_send`] control makes the source-scan FIRE on a deliberate bypass.

use super::capability::{AdapterCapability, CapabilityStatus};
use super::{ProtocolAdapter, RecoveredOperation};

/// The gRPC-Web protocol adapter.
#[derive(Debug, Default)]
pub struct GrpcWebAdapter;

impl GrpcWebAdapter {
    /// The adapter identity used across the capability table + operation provenance.
    pub const CAPABILITY_ID: &'static str = "grpcweb";

    /// Construct the adapter.
    pub fn new() -> Self {
        Self
    }
}

impl ProtocolAdapter for GrpcWebAdapter {
    fn capability_id(&self) -> &str {
        Self::CAPABILITY_ID
    }

    fn report_capability(&self) -> Vec<AdapterCapability> {
        // §9.3 honest report — present, never omitted. P60 scaffolds the adapter + the shared door;
        // the frame codec + descriptor import + honest reflection coverage land in P62 (which replaces
        // this stub). Until then the capability is not yet implemented ⇒ `Unavailable` + explicit note.
        vec![AdapterCapability::new(
            Self::CAPABILITY_ID,
            "adapter",
            CapabilityStatus::Unavailable,
            "gRPC-Web adapter scaffolded (P60); frame codec + descriptor import + honest reflection coverage land in P62",
        )]
    }

    fn discover(
        &self,
        _surface: &crate::report::AttackSurface,
        _policy: &super::DiscoveryPolicy,
    ) -> Vec<RecoveredOperation> {
        // Endpoint discovery (content-type + /pkg.Service/Method paths) lands in P62. Honest empty.
        Vec::new()
    }
}

/// NEGATIVE CONTROL — proves the `src/protocol/**` send-monopoly source-scan FIRES on a DIRECT HTTP
/// egress placed inside this adapter (bypassing the gated Harness door). Compiled ONLY under
/// `--features test-bypass`; never in production or ordinary test builds (§9.2 / SEC-12).
#[cfg(feature = "test-bypass")]
pub async fn _bypass_direct_send(url: &str) -> anyhow::Result<reqwest::Response> {
    Ok(reqwest::get(url).await?)
}
