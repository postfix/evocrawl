//! Reserved typed-invariant family detectors (BUILD-21, v11.0 P65; P67 lands numeric-bounds +
//! non-negative).
//!
//! P65 RESERVES the four family `name()`s so they are `--scan`-selectable and each family appears in
//! the honest coverage table immediately (`Unavailable` — never omitted, never "clean"). Each family
//! phase REPLACES its reserved registration with the real `Detector` (real `candidates()`/`run()` +
//! a fired-or-honest `family_coverage()` status). P67 landed the `numeric-bounds` + `non-negative`
//! oracles (`numeric_bounds.rs`/`non_negative.rs`); `enum-role` + `cross-field` remain reserved here
//! until P68. A reserved detector honestly reports its family as `Unavailable` — there are no sourced
//! invariants yet (no user `--invariants` declarations, no spec-derived threading), so the
//! precondition is absent and the family is `Unavailable`, **never a false clean** (REQUIREMENTS
//! constraint 4). Mirrors `authvuln::reserved::ReservedAuthvulnDetector`.

/// The four v11 family `name()`s (their `--scan` selectors), as stable constants the real oracles
/// AND the reserved detectors both reference. P67 lands [`FAMILY_NUMERIC_BOUNDS`] +
/// [`FAMILY_NON_NEGATIVE`]; P68 lands the other two.
pub const FAMILY_NUMERIC_BOUNDS: &str = "numeric-bounds";
pub const FAMILY_NON_NEGATIVE: &str = "non-negative";
pub const FAMILY_ENUM_ROLE: &str = "enum-role";
pub const FAMILY_CROSS_FIELD: &str = "cross-field";

use std::pin::Pin;

use super::coverage::FamilyCoverage;
use crate::capability::{honest_status, CapabilityStatus};
use crate::detect::candidate::Candidate;
use crate::detect::findings::Finding;
use crate::detect::harness::Harness;
use crate::detect::Detector;

/// Future-implantation phase for each still-reserved bizlogic family (used in the coverage note).
/// P67 landed `numeric-bounds` + `non-negative`; only `enum-role` + `cross-field` remain reserved.
const FAMILY_PHASE_NOTES: &[(&str, &str)] = &[
    ("enum-role", "P68"),
    ("cross-field", "P68"),
];

fn phase_note(name: &str) -> &'static str {
    FAMILY_PHASE_NOTES
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, p)| *p)
        .unwrap_or("a later v11 phase")
}

/// A reserved-name detector: honest no-op that reports its family `Unavailable` until the family phase
/// replaces it with a real oracle. Extracts no candidates and emits no findings. The `Unavailable`
/// status is the honest-spine decision (`honest_status(precondition_absent=true, …)`): with no sourced
/// invariants the family precondition is absent, so the family is `Unavailable`, never silently clean.
pub struct ReservedBizlogicDetector {
    name: &'static str,
    cwe: u32,
}

impl ReservedBizlogicDetector {
    /// Construct a reserved detector for `name` (its future `--scan` selector) with its CWE.
    pub fn new(name: &'static str, cwe: u32) -> Self {
        Self { name, cwe }
    }
}

impl Detector for ReservedBizlogicDetector {
    fn name(&self) -> &str {
        self.name
    }

    fn candidates(&self, _surface: &crate::report::AttackSurface) -> Vec<Candidate> {
        // Reserved: the family phase supplies real candidate extraction. No probes in P65.
        Vec::new()
    }

    fn run<'a>(
        &'a self,
        _candidate: &'a Candidate,
        _harness: &'a Harness,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<Vec<Finding>>> + Send + 'a>> {
        // Never invoked (no candidates). Reserved until the family oracle lands.
        Box::pin(async { Ok(Vec::new()) })
    }

    fn family_coverage(&self) -> Vec<FamilyCoverage> {
        // No sourced invariants in P65 ⇒ precondition absent ⇒ Unavailable (honest, never clean).
        // Uses the ONE shared honest_status impl in capability.rs (bizlogic does NOT pull authvuln).
        let status = honest_status(true, false, false, false);
        debug_assert_eq!(
            status,
            CapabilityStatus::Unavailable,
            "reserved bizlogic family must be Unavailable"
        );
        vec![FamilyCoverage::new(
            self.name,
            status,
            format!(
                "no sourced invariants (no --invariants declarations, no spec-derived facets) — \
                 family Unavailable; CWE-{} oracle lands in {}",
                self.cwe,
                phase_note(self.name),
            ),
        )]
    }
}

/// The CWE + reservation record for each STILL-RESERVED family. P67 landed `numeric-bounds` +
/// `non-negative` (CWE-1284, in `numeric_bounds.rs`/`non_negative.rs`); only `enum-role` +
/// `cross-field` (CWE-20) remain reserved here until P68. CWEs are bound to CWE-20/1284/681 ONLY
/// (REQUIREMENTS: **never CWE-840** — mapping-prohibited for black-box).
pub const RESERVED_FAMILY_CWES: &[(&str, u32)] = &[
    ("enum-role", 20),
    ("cross-field", 20),
];

/// Build the reserved family detectors for every family whose real oracle has NOT yet landed
/// (`enum-role` + `cross-field` after P67). `main.rs` registers the P67 real oracles
/// (`NumericBoundsDetector` + `NonNegativeDetector`) PLUS these reserved ones under
/// `#[cfg(feature="bizlogic")]`.
pub fn reserved_detectors() -> Vec<Box<dyn Detector>> {
    RESERVED_FAMILY_CWES
        .iter()
        .map(|&(name, cwe)| Box::new(ReservedBizlogicDetector::new(name, cwe)) as Box<dyn Detector>)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// After P67, only TWO families remain reserved (enum-role + cross-field); numeric-bounds +
    /// non-negative landed as real oracles in P67.
    #[test]
    fn two_reserved_detectors_after_p67() {
        let dets = reserved_detectors();
        assert_eq!(dets.len(), 2, "two reserved bizlogic families remain after P67");
        let names: Vec<&str> = dets.iter().map(|d| d.name()).collect();
        assert_eq!(names, ["enum-role", "cross-field"]);
    }

    /// A reserved detector honestly reports its family `Unavailable` (never clean, never omitted) and
    /// emits no candidates/findings.
    #[test]
    fn reserved_detector_reports_unavailable() {
        let d = ReservedBizlogicDetector::new("numeric-bounds", 1284);
        assert_eq!(d.name(), "numeric-bounds");
        let cov = d.family_coverage();
        assert_eq!(cov.len(), 1);
        assert_eq!(cov[0].status, CapabilityStatus::Unavailable);
        assert_eq!(cov[0].family, "numeric-bounds");
        // The note must NOT present the family as clean/finished.
        assert!(cov[0].note.contains("Unavailable"));
        // Empty surface ⇒ no candidates (no probes fire in P65).
        let surface = crate::report::AttackSurface {
            seed: String::new(),
            stopped_reason: crate::crawl::StopReason::Completed,
            pages: Vec::new(),
            forms: Vec::new(),
            endpoints: Vec::new(),
            discovered_endpoints: Vec::new(),
            evo: Default::default(),
            evo_fidelity: None,
            target_revision: Default::default(),
            #[cfg(feature = "proto")]
            rest_operations: Vec::new(),
            #[cfg(feature = "proto")]
            graphql_operations: Vec::new(),
            #[cfg(feature = "proto")]
            ws_endpoints: Vec::new(),
            #[cfg(feature = "proto")]
            soap_operations: Vec::new(),
            #[cfg(feature = "proto")]
            grpcweb_endpoints: Vec::new(),
            #[cfg(feature = "proto")]
            asyncapi_channels: Vec::new(),
            #[cfg(feature = "proto")]
            declared_invariants: Vec::new(),
        };
        assert!(d.candidates(&surface).is_empty());
    }

    /// CWE discipline: every bound CWE is in {20, 1284, 681}; NEVER CWE-840 (mapping-prohibited).
    #[test]
    fn cwes_never_include_forbidden_840() {
        for &(_, cwe) in RESERVED_FAMILY_CWES {
            assert!(matches!(cwe, 20 | 1284 | 681), "CWE-{cwe} not in the allowed v11 set");
            assert_ne!(cwe, 840, "CWE-840 (business-logic) is mapping-prohibited for black-box");
        }
    }
}
