//! SOAP/WSDL adapter (SOAP-01, SOAP-02, SEC-11) — v10.0 P60 scaffold; WSDL recovery + SOAP
//! synth/execute + the XXE-safe parse land in P61.
//!
//! SOAP is plain XML-over-HTTP/1.1 POST — the most black-box-reachable of the v10 families. Recovery
//! (`import` a WSDL / `discover` from observed `?wsdl`/`text/xml`/envelope signals) and envelope
//! `synthesize`/`normalize` are PURE (no I/O); the ONE place a byte leaves the process is
//! [`ProtocolAdapter::execute`] calling the shared gated POST-body door
//! [`crate::detect::harness::Harness::inject_proto`] (P60, [RT:door]) — never a direct client.
//!
//! **Send monopoly (§9.2):** this file constructs no HTTP client and reaches no `reqwest` token on a
//! live line. Enforced by the `src/protocol/**` source-scan in `tests/sec_regression.rs`; the
//! `#[cfg(feature = "test-bypass")]` [`_bypass_direct_send`] control (bottom) makes that scan FIRE on
//! a deliberate bypass.
//!
//! **Parse safety (SEC-11):** the scanner's own WSDL/SOAP XML parse (P61) is XXE-safe by construction
//! (`quick-xml`, no external-entity/DTD resolution), bounded by the 10 MiB body cap.

use super::capability::{AdapterCapability, CapabilityStatus};
use super::{ProtocolAdapter, RecoveredOperation};

/// The SOAP/WSDL protocol adapter.
#[derive(Debug, Default)]
pub struct SoapAdapter;

impl SoapAdapter {
    /// The adapter identity used across the capability table + operation provenance.
    pub const CAPABILITY_ID: &'static str = "soap";

    /// Construct the adapter.
    pub fn new() -> Self {
        Self
    }
}

impl ProtocolAdapter for SoapAdapter {
    fn capability_id(&self) -> &str {
        Self::CAPABILITY_ID
    }

    fn report_capability(&self) -> Vec<AdapterCapability> {
        // §9.3 honest report — the row is present, never omitted. P60 scaffolds the adapter + the
        // shared POST-body door; the real WSDL recovery + SOAP synth/execute + XXE-safe parse land in
        // P61, which replaces this stub with per-capability rows. Until then the capability is not yet
        // implemented ⇒ `Unavailable` with an explicit note (never a false `Supported`).
        vec![AdapterCapability::new(
            Self::CAPABILITY_ID,
            "adapter",
            CapabilityStatus::Unavailable,
            "SOAP/WSDL adapter scaffolded (P60); WSDL recovery + SOAP synth/execute + XXE-safe parse land in P61",
        )]
    }

    fn discover(
        &self,
        _surface: &crate::report::AttackSurface,
        _policy: &super::DiscoveryPolicy,
    ) -> Vec<RecoveredOperation> {
        // Recovery lands in P61 (WSDL import + description-free discover). Honest empty until then.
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
