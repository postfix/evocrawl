//! v16.0 HTTP/2 safe-detection family (`h2desync`) — module skeleton + honesty spine (H2-03,
//! H2DESYNC-01, OUT-19 per-family rows, SEC-18).
//!
//! Everything here is `h2probe`-gated (the parent `pub mod h2desync` in `detect/mod.rs` is
//! `#[cfg(feature = "h2probe")]`), so the default single-static-musl binary neither compiles nor links
//! any of it (nm cfg-coverage gate + no-source-diff guard prove it). Ships the two well-formed
//! read-safe discovery oracles that survive the P91 wall + the reserved honest-`Unavailable` detector
//! for every remaining family name:
//!
//! - [`hidden`]     — [`HiddenH2Detector`] (H2-03): a benign prior-knowledge h2 GET through the ONE
//!   gated door surfaces an origin speaking h2 without advertising it ⇒ `DiscoveryOnly` (MINOR-3).
//! - [`downgrade`]  — [`DowngradeDetector`] (H2DESYNC-01): a well-formed h2-vs-h1 differential via the
//!   P91 version-pinned client PAIR ⇒ `DiscoveryOnly`/`Degraded` (never "smuggleable").
//! - [`reserved`]   — [`H2desyncReservedDetector`], the reserved-name honest-`Unavailable` detector for
//!   the eight families whose real oracle has not landed (raw-frame-control wall / P91 infeasible
//!   verdict) — so EVERY h2desync family is `--scan`-selectable + renders in §9.3 from the first file.
//! - [`coverage`]   — the shipped [`coverage::FamilyCoverage`] row + shared `honest_status` + the two
//!   direct-status mappers ([`coverage::hidden_h2_status`] / [`coverage::downgrade_status`]).
//!
//! Every send an oracle causes rides the ONE gated door `Harness::inject_as` → the private
//! `inject_as_gated` gate chain (the version-pinned clients are built in `src/fetch.rs`, OUTSIDE the
//! `detect::` send-monopoly scope). Because `h2desync/**` lives INSIDE the `detect::` send-monopoly
//! scope, the shipped recursive `sec_regression.rs` source-scan covers it path-aware; the
//! [`_h2desync_bypass_direct_send`] grandchild control below proves it empirically under `test-bypass`.

pub mod coverage;
pub mod downgrade;
pub mod hidden;
pub mod reserved;

pub use coverage::{downgrade_status, hidden_h2_status, FamilyCoverage};
pub use downgrade::{downgrade_verdict, DowngradeDetector, DowngradeSignals, DowngradeVerdict, FAMILY_DOWNGRADE};
pub use hidden::{hidden_h2_verdict, HiddenH2Detector, FAMILY_HIDDEN_H2};
pub use reserved::{
    reserved_detectors, H2desyncReservedDetector, H2DESYNC_FAMILY_CWES, RESERVED_H2DESYNC_FAMILIES,
};

// ── Negative control (test-bypass feature only) ────────────────────────────────

/// NEGATIVE CONTROL (SEC-18 grandchild proof) — exists only to prove the shipped
/// `sec_regression.rs` send-monopoly source-scan (which recurses `src/detect/**` via
/// `collect_rs_files`) catches a rogue direct-send inside the `detect::` GRANDCHILD directory
/// `src/detect/h2desync/`, not just a top-level detect file.
///
/// Compiled only under `--features h2probe,test-bypass` (never in production/regular test builds).
/// The attribute line is EXACTLY `#[cfg(feature = "test-bypass")]` so the source-scanner recognises it
/// as a control (not a real violation) on the default `cargo test`. Mirrors
/// `race::_race_bypass_direct_send`.
#[cfg(feature = "test-bypass")]
pub async fn _h2desync_bypass_direct_send(url: &str) -> anyhow::Result<()> {
    let _client = reqwest::Client::new();
    let _ = url;
    Ok(())
}
