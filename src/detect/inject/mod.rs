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

/// Human-readable parameter name for a candidate locus (shared by the family oracles' finding
/// output). Mirrors the private `XssDetector::param_name` mapping so the injection families label
/// their findings identically to the shipped XSS detector.
pub(crate) fn param_name(candidate: &crate::detect::candidate::Candidate) -> String {
    use crate::detect::candidate::Locus;
    match &candidate.locus {
        Locus::QueryParam(name) => name.clone(),
        Locus::PathSegment(idx) => format!("seg{idx}"),
        Locus::FormField { field, .. } => field.clone(),
        #[cfg(feature = "proto")]
        Locus::JsonBody { path, .. } => path.join("."),
        Locus::Header { name } => format!("header:{name}"),
        #[cfg(feature = "oast")]
        Locus::XmlBody { .. } => "xml_body".to_string(),
        #[cfg(any(feature = "proto-soap", feature = "proto-grpcweb"))]
        Locus::ProtoBody { .. } => "proto_body".to_string(),
    }
}
