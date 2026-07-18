//! v7.0 injection oracle suite — shared substrate (INJ-01..05, BUILD-13).
//!
//! Everything here is `inject`-gated (the parent `pub mod inject` in `detect/mod.rs` is
//! `#[cfg(feature="inject")]`), so the default single-static-musl binary neither compiles nor links
//! any of it. This phase (P40) lands ONLY the shared foundation — no family oracle detection logic:
//!
//! - [`budget`]   — the v7 per-family reserved-partition budget model ([RT:M1]).
//! - [`coverage`] — the per-family [`coverage::FamilyCoverage`] honest-status row + wire label ([RT:m6]).
//! - [`differential`] — the stability-baseline + three-way differential helper, wrapping
//!   `idor::{normalize,similarity}` ([RT:m5]); P43 composes it.
//! - [`synth`]    — the `all(inject,proto)` protocol-candidate synthesis + honest per-plane coverage
//!   (`Unavailable` without proto) ([RT:M5]).
//! - [`reserved`] — the seven reserved family detectors, `--scan`-selectable; family phases replace
//!   each with a real oracle ([RT:m3]).

pub mod budget;
pub mod coverage;
pub mod differential;
pub mod reserved;
pub mod synth;

pub use coverage::FamilyCoverage;
pub use reserved::{reserved_detectors, ReservedInjectDetector};
