//! Reserved typed-invariant family detectors (BUILD-21, v11.0 P65).
//!
//! P65 RESERVES the four family `name()`s so they are `--scan`-selectable and each family appears in
//! the honest coverage table immediately (`Unavailable` — never omitted, never "clean"). These are
//! **not** stubs presented as finished oracles: they carry no detection logic because the oracle for
//! each family lands in its own phase (P67 numeric-bounds/non-negative; P68 enum-role/cross-field).
//! Each family phase REPLACES its reserved registration with the real `Detector` (real
//! `candidates()`/`run()` + a fired-or-honest `family_coverage()` status). Until then, a reserved
//! detector honestly reports its family as `Unavailable` — there are no sourced invariants yet (no
//! user `--invariants` declarations, no spec-derived threading), so the precondition is absent and the
//! family is `Unavailable`, **never a false clean** (REQUIREMENTS constraint 4). Mirrors
//! `authvuln::reserved::ReservedAuthvulnDetector` (which reports `NotObserved`; bizlogic reports the
//! stronger `Unavailable` because its precondition — a sourced invariant — is provably absent in P65).

use std::pin::Pin;

use super::coverage::FamilyCoverage;
use crate::capability::{honest_status, CapabilityStatus};
use crate::detect::candidate::Candidate;
use crate::detect::findings::Finding;
use crate::detect::harness::Harness;
use crate::detect::Detector;

/// Future-implantation phase for each reserved bizlogic family (used in the honest-coverage note).
const FAMILY_PHASE_NOTES: &[(&str, &str)] = &[
    ("numeric-bounds", "P67"),
    ("non-negative", "P67"),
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

/// The CWE + reservation record for each of the four families. CWEs are bound to CWE-20/1284/681 ONLY
/// (REQUIREMENTS: **never CWE-840** — mapping-prohibited for black-box). All four are reserved in P65
/// (none implemented); each family phase removes its entry as its real oracle lands.
///
/// - `numeric-bounds` → CWE-1284 (improper validation of specified quantity)
/// - `non-negative`   → CWE-1284 (money/quantity)
/// - `enum-role`      → CWE-20   (improper input validation)
/// - `cross-field`    → CWE-20   (improper input validation)
pub const RESERVED_FAMILY_CWES: &[(&str, u32)] = &[
    ("numeric-bounds", 1284),
    ("non-negative", 1284),
    ("enum-role", 20),
    ("cross-field", 20),
];

/// Build the reserved family detectors for every family whose real oracle has NOT yet landed (all four
/// in P65). `main.rs` registers these under `#[cfg(feature="bizlogic")]`.
pub fn reserved_detectors() -> Vec<Box<dyn Detector>> {
    RESERVED_FAMILY_CWES
        .iter()
        .map(|&(name, cwe)| Box::new(ReservedBizlogicDetector::new(name, cwe)) as Box<dyn Detector>)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// All four families are reserved in P65 (none implemented yet).
    #[test]
    fn four_reserved_detectors_one_per_family() {
        let dets = reserved_detectors();
        assert_eq!(dets.len(), 4, "four reserved bizlogic families in P65");
        let names: Vec<&str> = dets.iter().map(|d| d.name()).collect();
        assert_eq!(
            names,
            ["numeric-bounds", "non-negative", "enum-role", "cross-field"],
        );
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
