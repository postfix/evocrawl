//! Reserved auth/session family detectors (AUTHVULN-01, v9.0).
//!
//! P53 RESERVES the six family `name()`s so they are `--scan`-selectable and each family appears in the
//! honest coverage table immediately (`NotObserved` — never omitted, never "clean"). These are **not**
//! stubs presented as finished oracles: they carry no detection logic because the oracle for each family
//! lands in its own phase (P54 CORS+CSRF, P55 session-fixation, P56 OAuth, P57 JWT, P58 mass-assignment).
//! Each family phase REPLACES its reserved registration with the real `Detector` (real
//! `candidates()`/`run()` + a fired-or-honest `family_coverage()` status). Until then, a reserved detector
//! honestly reports its family as `NotObserved`. Mirrors `inject::reserved::ReservedInjectDetector`.

use std::pin::Pin;

use super::coverage::FamilyCoverage;
use crate::capability::CapabilityStatus;
use crate::detect::candidate::Candidate;
use crate::detect::findings::Finding;
use crate::detect::harness::Harness;
use crate::detect::Detector;

/// A reserved-name detector: honest no-op that reports its family `NotObserved` until the family phase
/// replaces it with a real oracle. Extracts no candidates and emits no findings.
pub struct ReservedAuthvulnDetector {
    name: &'static str,
    cwe: u32,
}

impl ReservedAuthvulnDetector {
    /// Construct a reserved detector for `name` (its future `--scan` selector) with its CWE.
    pub fn new(name: &'static str, cwe: u32) -> Self {
        Self { name, cwe }
    }
}

impl Detector for ReservedAuthvulnDetector {
    fn name(&self) -> &str {
        self.name
    }

    fn candidates(&self, _surface: &crate::report::AttackSurface) -> Vec<Candidate> {
        // Reserved: the family phase supplies real candidate extraction. No probes in P53.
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
                "family reserved (CWE-{}); black-box oracle lands in its v9 family phase — no probe fired",
                self.cwe
            ),
        )]
    }
}

/// The CWE for each **not-yet-implemented** reserved family (SARIF `rule_for` auto-derives the rule
/// from `kind`+`cwe`). As each family phase lands its real oracle it is removed from this list (P54
/// filled `cors`+`csrf`); the per-family budget partitions in [`super::budget::AUTHVULN_FAMILIES`] stay
/// all six. Order matches `AUTHVULN_FAMILIES` (minus the implemented families).
pub const RESERVED_FAMILY_CWES: &[(&str, u32)] = &[
    ("jwt", 347),
    ("oauth", 601),
    ("session-fixation", 384),
    ("mass-assignment", 915),
];

/// Build the reserved family detectors for the families whose real oracle has NOT yet landed
/// (default-on-`authvuln`; `--scan` narrows). `main.rs` registers the real `cors`/`csrf` detectors
/// (P54) alongside these.
pub fn reserved_detectors() -> Vec<Box<dyn Detector>> {
    RESERVED_FAMILY_CWES
        .iter()
        .map(|&(name, cwe)| Box::new(ReservedAuthvulnDetector::new(name, cwe)) as Box<dyn Detector>)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The not-yet-implemented families are reserved, each honestly `NotObserved` with its CWE; the
    /// implemented families (`cors`/`csrf`, P54) are NOT reserved (real detectors register instead).
    #[test]
    fn reserved_families_not_observed() {
        let dets = reserved_detectors();
        let names: Vec<&str> = dets.iter().map(|d| d.name()).collect();
        assert_eq!(names, vec!["jwt", "oauth", "session-fixation", "mass-assignment"]);
        assert!(!names.contains(&"cors"), "cors has a real oracle (P54)");
        assert!(!names.contains(&"csrf"), "csrf has a real oracle (P54)");
        for d in &dets {
            let cov = d.family_coverage();
            assert_eq!(cov.len(), 1, "one coverage row per reserved family");
            assert_eq!(
                cov[0].status,
                CapabilityStatus::NotObserved,
                "reserved family {} is honestly NotObserved (never clean)",
                d.name()
            );
        }
    }

    /// Every reserved family is a known budget partition (reserved ⊆ AUTHVULN_FAMILIES); one budget
    /// per family stays for all six regardless of which oracles have landed.
    #[test]
    fn reserved_families_are_known_budget_partitions() {
        for &(name, _) in RESERVED_FAMILY_CWES {
            assert!(
                super::super::budget::AUTHVULN_FAMILIES.contains(&name),
                "reserved family {name} must be a known budget partition"
            );
        }
        assert_eq!(super::super::budget::AUTHVULN_FAMILIES.len(), 6, "six partitions total");
    }
}
