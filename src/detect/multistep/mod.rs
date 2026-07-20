//! v12.0 multi-step business-logic detection families — shared substrate (BUILD-23).
//!
//! Everything here is `multistep`-gated (the parent `pub mod multistep` in `detect/mod.rs` is
//! `#[cfg(feature = "multistep")]`), so the default single-static-musl binary neither compiles nor
//! links any of it. `multistep` = `["bizlogic", "authvuln"]` (composition only — zero new dep
//! declarations; the multistep graph is the UNION of bizlogic + authvuln, both already shipped).
//! P70 lands the shared foundation; P71 (MULTISTEP-01/03/04/07) lands the workflow-bypass oracle:
//!
//! - [`budget`]   — the per-family reserved-partition budget model (probes + the
//!   [RT:observe-budget-free] option-2 reserved `witnesses` partition); mirrors `bizlogic::budget`.
//! - [`coverage`] — re-exports the shipped [`FamilyCoverage`] row + the shared `honest_status`
//!   decision (delegated to [`crate::capability::honest_status`]; multistep does NOT pull
//!   `authvuln`/`bizlogic` for the coverage decision).
//! - [`reserved`] — the family detectors. P70 reserved ALL 6; P71 replaces `workflow-bypass`
//!   with a real oracle, leaving 5 `chain-*` reserved for P72. Also hosts the
//!   [`reserved::TaintChainRegistry`] + [`reserved::drain_and_correlate_chains`] (the synchronous
//!   source-to-sink correlation sibling to `oast/pending.rs`) + [`reserved::ChainToken`].
//! - [`flows`]    — the `--flows <path>` JSON parser (MULTISTEP-01): typed
//!   `WorkflowFlow`/`Step`/`FlowVariant` model, Declared-only, invalid-rejected.
//! - [`workflow`] — the workflow-bypass oracle (MULTISTEP-03/04/07): effect-witnessed step
//!   SKIP (CWE-841) / REPLAY (CWE-837) / REORDER (CWE-841) via the EXISTING `inject`/`observe`
//!   doors.
//!
//! Because `multistep` PULLS `bizlogic` (inject+proto+proto-openapi+proto-soap) + `authvuln`
//! (inject+proto+base64+cookie+sha2+ring), `Locus::JsonBody`/`inject_json` (proto),
//! `Locus::Header` (inject), `Locus::FormField`, and the SOAP body-probe door (`inject_proto`,
//! proto-soap/proto-grpcweb) are already active — no exhaustive-match widening, no new `Locus`, no
//! new Harness door except the `replay_flow` orchestrator method (which routes two EXISTING-door
//! calls through `inject_as_gated`). The oracles live INSIDE the `detect::` send-monopoly
//! scope, so the shipped recursive `sec_regression.rs` source-scan covers `multistep/**` by
//! construction; the [`_multistep_bypass_direct_send`] control below proves it empirically.

pub mod budget;
pub mod chain;
pub mod coverage;
pub mod flows;
pub mod reserved;
pub mod workflow;

pub use chain::{ChainClass, ChainDetector};
pub use flows::parse_flows;
pub use reserved::{reserved_detectors, ReservedMultistepDetector, TaintChainRegistry, ChainToken};
pub use workflow::WorkflowBypassDetector;


// ── Negative control (test-bypass feature only) ────────────────────────────────

/// NEGATIVE CONTROL ([RT:sec-verified], SEC-13 grandchild proof) — exists only to prove the shipped
/// `sec_regression.rs` send-monopoly source-scan (which recurses `src/detect/**` via
/// `collect_rs_files`) catches a rogue direct-send inside a `detect::` GRANDCHILD directory
/// (`src/detect/multistep/`), not just a top-level detect file.
///
/// Compiled only under `--features multistep,test-bypass` (never in production/regular test builds).
/// The attribute line is EXACTLY `#[cfg(feature = "test-bypass")]` so the source-scanner recognizes
/// it as a control (not a real violation) on the default `cargo test`. Mirrors
/// `bizlogic::_bizlogic_bypass_direct_send`.
#[cfg(feature = "test-bypass")]
pub async fn _multistep_bypass_direct_send(url: &str) -> anyhow::Result<()> {
    let _client = reqwest::Client::new();
    let _ = url;
    Ok(())
}
