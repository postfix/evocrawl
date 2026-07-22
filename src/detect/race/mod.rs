//! v14.0 race / TOCTOU business-logic detection family — shared substrate + honesty spine (RACE-01,
//! RACE-02, RACE-05).
//!
//! Everything here is `race`-gated (the parent `pub mod race` in `detect/mod.rs` is
//! `#[cfg(feature = "race")]`), so the default single-static-musl binary neither compiles nor links
//! any of it (nm cfg-coverage gate + no-always-compiled-source-diff guard prove it). `race =
//! ["inject"]` (FORK 3, composition-only — zero new crates; `futures::future::join_all` for the
//! concurrent burst is already a direct+default dep).
//!
//! - [`budget`]   — the reserved per-family BURST partition ([`budget::RaceBudgets`] /
//!   [`budget::RaceFamilyPartition`]); `Harness::race_burst` meters it, NEVER the shared detect
//!   budget (non-starvation, red-team MI-4). Mirrors `multistep::budget`.
//! - [`contract`] — the PURE [`contract::RaceContract::verdict`] → [`contract::RaceVerdict`]
//!   (distinct enum, MI-5; mirrors `oast::timing`) — the statistical differential decision, tested
//!   on synthetic outcome vectors (RACE-02, BUILD-28 determinism spine).
//! - [`candidate`] — the RACE-05 candidate-exclusion FP spine
//!   ([`candidate::is_race_candidate`]): drops read-only/idempotent/append-only/distinct-record
//!   endpoints (constraint 5(a)).
//! - [`coverage`] — the shipped [`coverage::FamilyCoverage`] row + shared `honest_status` +
//!   [`coverage::race_burst_degraded`] (observable-proxy `Degraded`, MA-2).
//! - [`reserved`] — [`reserved::RaceDetector`], the reserved-name honest-`Unavailable` detector for
//!   both family names (P81/P82 land the real oracles).
//!
//! The concurrent burst primitive itself — `Harness::race_burst` — lives in the sanctioned sender
//! `src/detect/harness.rs` (`#[cfg(feature = "race")]`), driving K borrows of `&self` through the
//! EXISTING private `inject_as_gated` gate chain via `futures::future::join_all` (NO new egress door,
//! NO new send-class). Because `race/**` lives INSIDE the `detect::` send-monopoly scope, the shipped
//! recursive `sec_regression.rs` source-scan covers it path-aware; the [`_race_bypass_direct_send`]
//! control below proves it empirically, and a NEW `race_burst`-body-scoped assertion guards the
//! `harness.rs`-exempt method (red-team MA-1).

pub mod budget;
pub mod candidate;
pub mod contract;
pub mod coverage;
pub mod duplicate_resource;
pub mod knobs;
pub mod limit_overrun;
pub mod redact;
pub mod reserved;

pub use budget::{RaceBudgets, RaceFamilyPartition, RACE_FAMILIES};
pub use candidate::{is_race_candidate, EndpointTraits};
pub use contract::{accepted_count, duplicate_verdict, Outcome, RaceContract, RaceVerdict};
pub use coverage::{race_burst_degraded, FamilyCoverage};
pub use duplicate_resource::RaceDuplicateResourceDetector;
pub use knobs::RaceKnobs;
pub use limit_overrun::RaceLimitOverrunDetector;
pub use redact::redact_evidence;
pub use reserved::{reserved_detectors, RaceDetector, RACE_FAMILY_CWES};

// ── Negative control (test-bypass feature only) ────────────────────────────────

/// NEGATIVE CONTROL (SEC-16 grandchild proof) — exists only to prove the shipped
/// `sec_regression.rs` send-monopoly source-scan (which recurses `src/detect/**` via
/// `collect_rs_files`) catches a rogue direct-send inside the `detect::` GRANDCHILD directory
/// `src/detect/race/`, not just a top-level detect file.
///
/// Compiled only under `--features race,test-bypass` (never in production/regular test builds). The
/// attribute line is EXACTLY `#[cfg(feature = "test-bypass")]` so the source-scanner recognises it as
/// a control (not a real violation) on the default `cargo test`. Mirrors
/// `multistep::_multistep_bypass_direct_send`.
#[cfg(feature = "test-bypass")]
pub async fn _race_bypass_direct_send(url: &str) -> anyhow::Result<()> {
    let _client = reqwest::Client::new();
    let _ = url;
    Ok(())
}
