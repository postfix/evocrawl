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

/// The CWE for each reserved family (SARIF `rule_for` auto-derives the rule from `kind`+`cwe`). The
/// primary CWE per family; families that carry a second sub-kind (OAuth flow-integrity CWE-1275, JWT
/// alg-confusion CWE-347) add it in their own phase. Order matches [`super::budget::AUTHVULN_FAMILIES`].
pub const RESERVED_FAMILY_CWES: &[(&str, u32)] = &[
    ("jwt", 347),
    ("oauth", 601),
    ("session-fixation", 384),
    ("csrf", 352),
    ("cors", 942),
    ("mass-assignment", 915),
];

/// Build the six reserved family detectors for registration (default-on-`authvuln`; `--scan` narrows).
/// Deterministic order matches [`super::budget::AUTHVULN_FAMILIES`].
pub fn reserved_detectors() -> Vec<Box<dyn Detector>> {
    RESERVED_FAMILY_CWES
        .iter()
        .map(|&(name, cwe)| Box::new(ReservedAuthvulnDetector::new(name, cwe)) as Box<dyn Detector>)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The six families are reserved in the fixed order, each honestly `NotObserved` with its CWE.
    #[test]
    fn six_families_reserved_not_observed() {
        let dets = reserved_detectors();
        assert_eq!(dets.len(), 6, "exactly six auth/session families");
        let names: Vec<&str> = dets.iter().map(|d| d.name()).collect();
        assert_eq!(
            names,
            vec!["jwt", "oauth", "session-fixation", "csrf", "cors", "mass-assignment"]
        );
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

    /// The reserved family set matches the budget partition family set exactly (one budget per family).
    #[test]
    fn reserved_families_match_budget_partitions() {
        let reserved: Vec<&str> = RESERVED_FAMILY_CWES.iter().map(|&(n, _)| n).collect();
        assert_eq!(reserved, super::super::budget::AUTHVULN_FAMILIES.to_vec());
    }
}
