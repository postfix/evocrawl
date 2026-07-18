//! Reserved injection family detectors (INJ-01, [RT:m3], v7.0).
//!
//! P40 RESERVES the seven family `name()`s so they are `--scan`-selectable and each family appears in
//! the honest coverage table immediately (`NotObserved` — never omitted, never "clean"). These are
//! **not** stubs presented as finished oracles: they carry no detection logic because the oracle for
//! each family lands in its own phase (P41 SSTI+cmdi, P42 open-redirect+path-traversal, P43 SQLi+
//! NoSQLi, P44 header/host). Each family phase REPLACES its reserved registration with the real
//! `Detector` (real `candidates()`/`run()` + a fired-or-honest `family_coverage()` status). Until
//! then, a reserved detector honestly reports its family as `NotObserved`.

use std::pin::Pin;

use super::coverage::FamilyCoverage;
use crate::capability::CapabilityStatus;
use crate::detect::candidate::Candidate;
use crate::detect::findings::Finding;
use crate::detect::harness::Harness;
use crate::detect::Detector;

/// A reserved-name detector: honest no-op that reports its family `NotObserved` until the family
/// phase replaces it with a real oracle. Extracts no candidates and emits no findings.
pub struct ReservedInjectDetector {
    name: &'static str,
    cwe: u32,
}

impl ReservedInjectDetector {
    /// Construct a reserved detector for `name` (its future `--scan` selector) with its CWE.
    pub fn new(name: &'static str, cwe: u32) -> Self {
        Self { name, cwe }
    }
}

impl Detector for ReservedInjectDetector {
    fn name(&self) -> &str {
        self.name
    }

    fn candidates(&self, _surface: &crate::report::AttackSurface) -> Vec<Candidate> {
        // Reserved: the family phase supplies real candidate extraction. No probes in P40.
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
        vec![FamilyCoverage::new(
            self.name,
            CapabilityStatus::NotObserved,
            format!(
                "family reserved (CWE-{}); in-band oracle lands in its v7 family phase — no probe fired",
                self.cwe
            ),
        )]
    }
}

/// The CWE for each reserved family (SARIF `rule_for` auto-derives the rule from `kind`+`cwe`).
pub const RESERVED_FAMILY_CWES: &[(&str, u32)] = &[
    ("ssti", 1336),
    ("cmdi", 78),
    ("open-redirect", 601),
    ("path-traversal", 22),
    ("sqli", 89),
    ("nosqli", 943),
    ("host-injection", 644),
];

/// Build the seven reserved family detectors for registration (default-on-`inject`; `--scan`
/// narrows). Deterministic order matches [`super::budget::INJECT_FAMILIES`].
pub fn reserved_detectors() -> Vec<Box<dyn Detector>> {
    RESERVED_FAMILY_CWES
        .iter()
        .map(|&(name, cwe)| Box::new(ReservedInjectDetector::new(name, cwe)) as Box<dyn Detector>)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::inject::budget::INJECT_FAMILIES;

    /// All seven families are reserved, in the same order as the budget model, and `--scan`-namable.
    #[test]
    fn seven_families_reserved_in_order() {
        let dets = reserved_detectors();
        assert_eq!(dets.len(), 7);
        let names: Vec<&str> = dets.iter().map(|d| d.name()).collect();
        assert_eq!(names, INJECT_FAMILIES);
    }

    /// A reserved detector reports its family `NotObserved` (present in the table, never omitted).
    #[test]
    fn reserved_detector_reports_not_observed() {
        let d = ReservedInjectDetector::new("sqli", 89);
        let cov = d.family_coverage();
        assert_eq!(cov.len(), 1);
        assert_eq!(cov[0].family, "sqli");
        assert_eq!(cov[0].status, CapabilityStatus::NotObserved);
    }
}
