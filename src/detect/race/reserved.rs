//! v14.0 reserved race-family detectors (RACE substrate, honesty spine).
//!
//! P80 reserves BOTH family `name()`s with an honest no-op [`RaceDetector`] reporting the family
//! `Unavailable` (the exact P70→P71 multistep progression): the names are `--scan`-selectable and
//! each family renders in the honest §9.3 coverage table from the first file, never a silent clean.
//! P81 replaced `race-limit-overrun` (CWE-367) with the real limit-overrun oracle; P82 replaced
//! `race-duplicate-resource` (CWE-362) with the real duplicate-resource oracle — so NO race family
//! remains reserved ([`RESERVED_RACE_FAMILIES`] is empty). The [`RaceDetector`] primitive is retained
//! as the honest-`Unavailable` reserved-name detector for any future race family.
//!
//! The oracles live INSIDE the `detect::` send-monopoly scope, so the shipped recursive
//! `sec_regression.rs` source-scan covers `race/**` by construction; the
//! [`super::_race_bypass_direct_send`] grandchild control proves it empirically under `test-bypass`.

use std::future::Future;
use std::pin::Pin;

use super::coverage::{honest_status, FamilyCoverage};
use crate::capability::CapabilityStatus;
use crate::detect::candidate::Candidate;
use crate::detect::findings::Finding;
use crate::detect::harness::Harness;
use crate::detect::Detector;

/// The CWE record for each reserved race family. **NEVER CWE-840** (MITRE PROHIBITED category).
/// `race-limit-overrun` = CWE-367 (TOCTOU check-then-use); `race-duplicate-resource` = CWE-362
/// (concurrent execution using a shared resource with improper synchronization).
pub const RACE_FAMILY_CWES: &[(&str, u32)] = &[
    ("race-limit-overrun", 367),
    ("race-duplicate-resource", 362),
];

/// The race families whose real oracle has NOT yet landed and are therefore still served by the
/// reserved honest-`Unavailable` [`RaceDetector`]. After P82 BOTH v14 families are real oracles
/// (`race-limit-overrun` → [`super::limit_overrun::RaceLimitOverrunDetector`], `race-duplicate-resource`
/// → [`super::duplicate_resource::RaceDuplicateResourceDetector`]), so this is **empty** — no family
/// renders via the reserved no-op. The [`RaceDetector`] primitive stays for any future reserved family.
pub const RESERVED_RACE_FAMILIES: &[&str] = &[];

/// A reserved-name race detector: an honest no-op that reports its family `Unavailable` until the
/// family phase replaces it with a real oracle. Extracts no candidates and emits no findings. The
/// `Unavailable` status is the honest-spine decision (`honest_status(precondition_absent=true, …)`):
/// with no race-able candidate the family precondition is absent, so the family is `Unavailable`,
/// never silently clean. Distinctive symbol name so the nm cfg-coverage gate matches a race-only
/// symbol absent from the default rlib.
pub struct RaceDetector {
    name: &'static str,
    cwe: u32,
}

impl RaceDetector {
    /// Construct a reserved race detector for `name` (its `--scan` selector) with its CWE.
    pub fn new(name: &'static str, cwe: u32) -> Self {
        Self { name, cwe }
    }
}

impl Detector for RaceDetector {
    fn name(&self) -> &str {
        self.name
    }

    fn candidates(&self, _surface: &crate::report::AttackSurface) -> Vec<Candidate> {
        // Reserved: the family phase (P81/P82) supplies real candidate extraction (gated by the
        // RACE-05 `is_race_candidate` exclusion spine). No burst candidates in P80.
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
        // No race-able candidate sourced in P80 ⇒ precondition absent ⇒ Unavailable (honest).
        let status = honest_status(true, false, false, false);
        debug_assert_eq!(
            status,
            CapabilityStatus::Unavailable,
            "reserved race family must be Unavailable"
        );
        vec![FamilyCoverage::new(
            self.name,
            status,
            format!(
                "no race-able candidate (burst oracle lands in a later v14 phase) — \
                 family Unavailable; CWE-{} race oracle pending",
                self.cwe,
            ),
        )]
    }
}

/// Build the reserved race family detectors for every family whose real oracle has NOT yet landed
/// ([`RESERVED_RACE_FAMILIES`]). After P82 BOTH v14 families are real oracles, so this yields an
/// EMPTY vec — `main.rs` registers the two real oracles directly and no reserved no-op renders.
pub fn reserved_detectors() -> Vec<Box<dyn Detector>> {
    RESERVED_RACE_FAMILIES
        .iter()
        .filter_map(|&name| {
            RACE_FAMILY_CWES
                .iter()
                .find(|&&(n, _)| n == name)
                .map(|&(n, cwe)| Box::new(RaceDetector::new(n, cwe)) as Box<dyn Detector>)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserved_detectors_is_empty_after_both_oracles_landed() {
        // P81 built race-limit-overrun and P82 built race-duplicate-resource as REAL oracles ⇒ no
        // family remains reserved ⇒ reserved_detectors yields nothing (never a silent no-op family).
        let ds = reserved_detectors();
        assert!(ds.is_empty(), "no race family is reserved after P82");
        assert!(RESERVED_RACE_FAMILIES.is_empty());
    }

    #[test]
    fn reserved_family_reports_unavailable_never_clean() {
        let d = RaceDetector::new("race-limit-overrun", 367);
        let cov = d.family_coverage();
        assert_eq!(cov.len(), 1);
        let v = serde_json::to_value(&cov[0]).unwrap();
        assert_eq!(v["status"], "unavailable");
        assert_ne!(v["status"], "not_present");
    }

    #[test]
    fn cwe_never_840() {
        for &(_, cwe) in RACE_FAMILY_CWES {
            assert_ne!(cwe, 840, "CWE-840 is a PROHIBITED MITRE category");
        }
    }
}
