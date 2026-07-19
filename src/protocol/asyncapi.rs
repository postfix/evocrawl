//! AsyncAPI adapter (ASYNCAPI-01, ASYNCAPI-02) — v10.0 P60 scaffold; 2.6/3.0 doc recovery + the
//! reused WS-door exercise + honest broker coverage land in P63.
//!
//! AsyncAPI is doc-recoverable (JSON via `serde_json`, YAML via `serde_norway` — never
//! `serde_yaml`/`serde_yml`, [RT:asyncapi-yaml]) but half its transports are out of a black-box
//! HTTP/WS crawler's reach: `ws`/`wss` channels reuse the shipped
//! [`crate::detect::harness::Harness::ws_send`] door (⇒ `proto-asyncapi` activates `proto-ws`), an
//! `http` channel uses `inject_json`, and kafka/mqtt/amqp/nats bindings are first-class `Unavailable`
//! (never a faked broker reach). Recovery is PURE; only `execute` touches the network, through the
//! sanctioned doors.
//!
//! **Send monopoly (§9.2):** this file constructs no client. The `#[cfg(feature = "test-bypass")]`
//! [`_bypass_direct_send`] control makes the `src/protocol/**` source-scan FIRE on a deliberate bypass.

use super::capability::{AdapterCapability, CapabilityStatus};
use super::{ProtocolAdapter, RecoveredOperation};

/// The AsyncAPI protocol adapter.
#[derive(Debug, Default)]
pub struct AsyncApiAdapter;

impl AsyncApiAdapter {
    /// The adapter identity used across the capability table + operation provenance.
    pub const CAPABILITY_ID: &'static str = "asyncapi";

    /// Construct the adapter.
    pub fn new() -> Self {
        Self
    }
}

impl ProtocolAdapter for AsyncApiAdapter {
    fn capability_id(&self) -> &str {
        Self::CAPABILITY_ID
    }

    fn report_capability(&self) -> Vec<AdapterCapability> {
        // §9.3 honest report — present, never omitted. P60 scaffolds the adapter (reusing the WS door,
        // hence proto-ws); the 2.6/3.0 doc recovery + ws execute + honest broker coverage land in P63
        // (which replaces this stub). Until then the capability is not yet implemented ⇒ `Unavailable`.
        vec![AdapterCapability::new(
            Self::CAPABILITY_ID,
            "adapter",
            CapabilityStatus::Unavailable,
            "AsyncAPI adapter scaffolded (P60); 2.6/3.0 doc recovery + WS-door exercise + honest broker coverage land in P63",
        )]
    }

    fn discover(
        &self,
        _surface: &crate::report::AttackSurface,
        _policy: &super::DiscoveryPolicy,
    ) -> Vec<RecoveredOperation> {
        // Doc + ws:// channel discovery lands in P63. Honest empty until then.
        Vec::new()
    }
}

/// NEGATIVE CONTROL — proves the `src/protocol/**` send-monopoly source-scan FIRES on a DIRECT HTTP
/// egress placed inside this adapter (bypassing the gated Harness/WS door). Compiled ONLY under
/// `--features test-bypass`; never in production or ordinary test builds (§9.2 / SEC-12).
#[cfg(feature = "test-bypass")]
pub async fn _bypass_direct_send(url: &str) -> anyhow::Result<reqwest::Response> {
    Ok(reqwest::get(url).await?)
}
