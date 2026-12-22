//! v8.0 OAST foundation — the out-of-band collaborator seam + deferred confirmation spine
//! (OAST-01, OAST-04, OAST-05, BUILD-15).
//!
//! Everything here is `oast`-gated (`lib.rs`: `#[cfg(feature="oast")] pub mod oast`), so the default
//! single-static-musl binary neither compiles nor links any of it. This phase (P46) lands ONLY the
//! shared foundation — no family oracle logic and NO crypto (the [`mock::MockCollaborator`] test
//! double carries every test):
//!
//! - [`Collaborator`]  — the object-safe out-of-band collaborator trait (register/mint/poll/
//!   deregister/status); [`mock::MockCollaborator`] is the net-free in-memory double.
//! - [`pending`]       — the deferred plant→harvest infra: [`pending::PendingRegistry`] +
//!   [`pending::PendingProbe`] + [`pending::ConfidenceRule`].
//! - [`drain`]         — [`drain::drain_and_correlate`] (invoked AFTER `run_scan` in `main.rs`,
//!   keeping `run_scan` byte-identical — the P38 post-scan-attach precedent).
//! - [`clock`]         — the injectable [`clock::Clock`]/RTT seam for the P47 time-based oracles.
//!
//! ## Send-monopoly carve-out (`[RT:B1]`, `[RT:sec]`)
//!
//! Every **probe** still funnels through `src/detect/harness.rs`. The collaborator's OWN
//! register/poll/deregister outbound is the ONE audited extension to the send monopoly, confined to
//! this module (`src/oast/interactsh.rs`, P48) and origin-locked to the configured collaborator
//! server. `tests/oast_send_monopoly.rs` asserts `src/oast/` holds NO HTTP-client token outside the
//! sanctioned `interactsh.rs`, with the [`_oast_bypass_direct_send`] firing negative control.

pub mod clock;
pub mod drain;
pub mod mock;
pub mod pending;
pub mod timing;

/// External interactsh-compatible collaborator client (`oast-interactsh`, P48) — the ONE audited
/// send-monopoly carve-out (origin-locked `reqwest`; crypto only here).
#[cfg(feature = "oast-interactsh")]
pub mod interactsh;
/// Opt-in self-hosted capture-only listener (`oast-listener`, P48) — hand-rolled DNS/HTTP, no outbound.
#[cfg(feature = "oast-listener")]
pub mod listener;

pub use clock::{Clock, MockClock, SystemClock};
pub use drain::{drain_and_correlate, PollConfig};
pub use mock::MockCollaborator;
pub use pending::{ConfidenceRule, PendingProbe, PendingRegistry};
#[cfg(feature = "oast-interactsh")]
pub use interactsh::InteractshClient;
#[cfg(feature = "oast-listener")]
pub use listener::LocalCollaborator;

use std::future::Future;
use std::pin::Pin;

use crate::capability::CapabilityStatus;

/// A freshly minted, run-scoped out-of-band correlation token plus the full callback host a probe
/// embeds. The `token` is the exact correlation key; the `host` is `<token>.<collaborator-domain>`.
///
/// Minting is SYNC + deterministic (seeded) and does NO network — a detector mints a token, embeds
/// `host` in its payload, sends the probe through the harness, and records a [`PendingProbe`] under
/// `token`. Tokens are globally unique + unguessable + run-scoped so a stale prior-run interaction
/// never correlates (`[RT:H1]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MintedToken {
    /// The exact correlation key (also the leftmost DNS label of `host`).
    pub token: String,
    /// The full callback host a probe embeds: `<token>.<collaborator-domain>`.
    pub host: String,
}

/// The protocol an out-of-band interaction arrived over. Governs SSRF confidence at correlation time
/// (`[RT:m3]`): an HTTP hit is stronger evidence than a DNS-only lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InteractionProtocol {
    /// A DNS resolution of the callback host (the target's resolver looked it up).
    Dns,
    /// An HTTP(S) request to the callback host (the target actually fetched it).
    Http,
}

impl InteractionProtocol {
    /// Stable lowercase label for evidence/output.
    pub fn as_str(&self) -> &'static str {
        match self {
            InteractionProtocol::Dns => "dns",
            InteractionProtocol::Http => "http",
        }
    }
}

/// One out-of-band interaction the collaborator observed and attributed to a minted token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Interaction {
    /// The correlation token extracted from the callback (the leftmost DNS label / URL token).
    pub token: String,
    /// How the interaction arrived.
    pub protocol: InteractionProtocol,
    /// The observed remote source (best-effort; the client/listener may not know it).
    pub source: Option<String>,
    /// A short raw record of the interaction (for evidence; bounded by the collaborator).
    pub raw: String,
}

/// An out-of-band application-security-testing collaborator: the attacker-controlled host a target
/// contacts out of band, letting a blind/OOB oracle confirm injection by an exact-key-correlated
/// interaction (OAST-01).
///
/// Object-safe (used as `Box<dyn Collaborator>` / `&dyn Collaborator`). The async methods return a
/// boxed future, mirroring the `Detector` async convention (async in a trait body on stable Rust
/// without `async-trait`). `mint` is deliberately SYNC + deterministic + net-free.
pub trait Collaborator: Send + Sync {
    /// The collaborator's base domain (e.g. `oast.example`); callback hosts are `<token>.<domain>`.
    fn domain(&self) -> &str;

    /// Mint a fresh, run-scoped, unguessable correlation token + its full callback host. SYNC +
    /// deterministic (seeded) + net-free — safe to call inside a detector's synchronous probe loop.
    fn mint(&self) -> MintedToken;

    /// Register with the collaborator server (network for real impls; a no-op for the mock/listener).
    fn register<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<()>> + Send + 'a>>;

    /// Poll for interactions observed since the last poll (network for real impls; the scripted inbox
    /// for the mock). Correlation is by exact token key downstream.
    fn poll<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<Vec<Interaction>>> + Send + 'a>>;

    /// Deregister / tear down the collaborator session (network for real impls; a no-op otherwise).
    fn deregister<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<()>> + Send + 'a>>;

    /// How many entries of the answers to `poll` could not be read, or (for a listener) connections and
    /// packets were turned away or failed, so a callback may have been missed; counted over the
    /// life of the collaborator (cumulative; a listener's count may fall, when a connection counted
    /// while it was open ends without being a miss). The drain compares the count before and after
    /// its own polls and names the difference in the coverage note, so a callback that was delivered but
    /// not understood is never reported as "nothing observed". Collaborators that decode nothing keep
    /// the default of 0.
    fn undecodable(&self) -> usize {
        0
    }

    /// What the count of [`Collaborator::undecodable`] counts, for the coverage note ("`N` <this>"): the
    /// causes that fit this collaborator. The default is the interactsh client's.
    fn undecodable_cause(&self) -> &str {
        "entries of the collaborator's answers could not be read and were skipped, so a callback may \
         have been missed (an older interactsh server, up to v1.2.4, encrypts with another cipher)"
    }

    /// A limit of this collaborator that every callback family's coverage note names (for example a
    /// listener without a public address can only see DNS callbacks). `None`: no such limit.
    fn limits_note(&self) -> Option<&str> {
        None
    }

    /// Nothing shows that a callback could arrive at all: the collaborator's DNS port could not be bound
    /// (so queries come only through a forward) and no query has been received. A family with sent
    /// probes and no hit is then `Degraded`, not `NotObserved`.
    fn callbacks_may_be_unreachable(&self) -> bool {
        false
    }

    /// Honest availability: [`CapabilityStatus::Supported`] when usable, [`CapabilityStatus::Unavailable`]
    /// otherwise. The drain maps an unavailable collaborator to `Unavailable` OOB coverage rows
    /// (`[RT:M5]`), never `PolicyBlocked`, never a silent clean.
    fn status(&self) -> CapabilityStatus;
}

/// NEGATIVE CONTROL — exists only to prove the `src/oast/` send-monopoly source-scan fires on a rogue
/// HTTP client inside this module.
///
/// Compiled only under `--features oast,test-bypass` (never in production/regular test builds), which
/// should happen only when running `tests/oast_send_monopoly.rs` to verify the carve-out gate catches
/// a direct-reqwest bypass outside the sanctioned `interactsh.rs`.
#[cfg(feature = "test-bypass")]
pub async fn _oast_bypass_direct_send(url: &str) -> anyhow::Result<()> {
    let _client = reqwest::Client::new();
    let _ = url;
    Ok(())
}
