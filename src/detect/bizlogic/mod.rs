//! v11.0 typed-invariant business-logic detection families — shared substrate (BUILD-21).
//!
//! Everything here is `bizlogic`-gated (the parent `pub mod bizlogic` in `detect/mod.rs` is
//! `#[cfg(feature="bizlogic")]`), so the default single-static-musl binary neither compiles nor links
//! any of it. P65 lands ONLY the shared foundation — no family oracle detection logic:
//!
//! - [`budget`]   — the per-family reserved-partition budget model (probes + the [RT:observe-budget-free]
//!   option-2 reserved `witnesses` partition); mirrors `inject::budget` / `authvuln::budget`.
//! - [`coverage`] — re-exports the shipped [`FamilyCoverage`] row + the shared `honest_status`
//!   decision (delegated to [`crate::capability::honest_status`]; bizlogic does NOT pull `authvuln`).
//! - [`reserved`] — the four reserved family detectors, `--scan`-selectable; family phases P67/P68
//!   replace each with a real oracle. Until then each reports honest `Unavailable`.
//!
//! Because `bizlogic` PULLS `inject` + `proto` (+ `proto-openapi` + `proto-soap`),
//! `Locus::JsonBody`/`inject_json` (proto), `Locus::Header` (inject), and the SOAP body-probe door
//! (`inject_proto`, proto-soap/proto-grpcweb) are already active — no exhaustive-match widening, no
//! new `Locus`, no new Harness door. The four oracles live INSIDE the `detect::` send-monopoly scope,
//! so the shipped recursive `review03` source-scan covers `bizlogic/**` by construction
//! ([RT:sec-verified]); the [`_bizlogic_bypass_direct_send`] control below proves it empirically.

pub mod budget;
pub mod coverage;
pub mod cross_field;
pub mod dec;
pub mod enum_role;
pub mod invariants;
pub mod non_negative;
mod op_index;
pub mod numeric_bounds;
pub mod probe;
pub mod reserved;

pub use cross_field::CrossFieldDetector;
pub use enum_role::EnumRoleDetector;
pub use invariants::parse_declarations;
pub use non_negative::NonNegativeDetector;
pub use numeric_bounds::NumericBoundsDetector;
pub use reserved::{reserved_detectors, ReservedBizlogicDetector};


// ── Negative control (test-bypass feature only) ────────────────────────────────

/// NEGATIVE CONTROL ([RT:sec-verified], SEC-13 grandchild proof) — exists only to prove the shipped
/// `review03` send-monopoly source-scan (which recurses `src/detect/**` via `collect_rs_files`) catches
/// a rogue direct-send inside a `detect::` GRANDCHILD directory (`src/detect/bizlogic/`), not just a
/// top-level detect file.
///
/// Compiled only under `--features bizlogic,test-bypass` (never in production/regular test builds). The
/// attribute line is EXACTLY `#[cfg(feature = "test-bypass")]` so the source-scanner recognizes it as a
/// control (not a real violation) on the default `cargo test`. Mirrors `authvuln::_authvuln_bypass_direct_send`.
#[cfg(feature = "test-bypass")]
pub async fn _bizlogic_bypass_direct_send(url: &str) -> anyhow::Result<()> {
    let _client = reqwest::Client::new();
    let _ = url;
    Ok(())
}
