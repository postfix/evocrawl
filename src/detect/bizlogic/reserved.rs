//! Reserved typed-invariant family detectors (BUILD-21, v11.0 P65).
//!
//! P65 reserved the four family `name()`s; P67 landed `numeric-bounds` + `non-negative`;
//! P68 landed `enum-role` + `cross-field`. After P68 ALL four families are real oracles and
//! [`reserved_detectors`] returns an EMPTY vec — the reserved scaffold remains for the
//! family-name constants + the CWE discipline test + as the registration seam. A reserved
//! detector honestly reports its family `Unavailable` until the family phase replaces it
//! with a real oracle; there are none left after P68.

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

/// Future-implantation phase for each STILL-RESERVED family. After P68 NONE remain — all
/// four families shipped real oracles. Kept (empty) for the phase_note API stability.
const FAMILY_PHASE_NOTES: &[(&str, &str)] = &[];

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

/// The CWE + reservation record for each STILL-RESERVED family. After P68 ALL four families
/// are real oracles — this is EMPTY. The family-name constants ([`FAMILY_NUMERIC_BOUNDS`] /
/// [`FAMILY_NON_NEGATIVE`] / [`FAMILY_ENUM_ROLE`] / [`FAMILY_CROSS_FIELD`]) stay — the real
/// oracles reference them. CWEs are bound to CWE-20/1284/681 ONLY (REQUIREMENTS: **never
/// CWE-840** — mapping-prohibited for black-box).
pub const RESERVED_FAMILY_CWES: &[(&str, u32)] = &[];

/// Build the reserved family detectors for every family whose real oracle has NOT yet landed.
/// After P68 ALL four families (`numeric-bounds`/`non-negative`/`enum-role`/`cross-field`)
/// are real oracles, so this returns an EMPTY vec. `main.rs` registers the four real oracles
/// (`NumericBoundsDetector` + `NonNegativeDetector` + `EnumRoleDetector` +
/// `CrossFieldDetector`) under `#[cfg(feature="bizlogic")]` PLUS this (empty) reserved loop.
pub fn reserved_detectors() -> Vec<Box<dyn Detector>> {
    RESERVED_FAMILY_CWES
        .iter()
        .map(|&(name, cwe)| Box::new(ReservedBizlogicDetector::new(name, cwe)) as Box<dyn Detector>)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// After P68, ZERO families remain reserved — all four (`numeric-bounds`,
    /// `non-negative`, `enum-role`, `cross-field`) are real oracles.
    #[test]
    fn zero_reserved_detectors_after_p68() {
        let dets = reserved_detectors();
        assert!(dets.is_empty(), "no reserved bizlogic families remain after P68");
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
            #[cfg(feature = "multistep")]
            declared_flows: Vec::new(),
            #[cfg(feature = "secretscan")]
            secret_findings: Vec::new(),
            #[cfg(feature = "secretscan")]
            secret_coverage: Default::default(),
            #[cfg(feature = "secretscan")]
            secret_scanned_bodies: 0,
            #[cfg(feature = "secretscan")]
            secret_literal_scripts: 0,
            #[cfg(feature = "secretscan")]
            secret_literal_incomplete: false,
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
