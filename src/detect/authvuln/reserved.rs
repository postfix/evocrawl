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

/// The CWE for each **not-yet-implemented** reserved family. As each family phase landed its real
/// oracle it was removed (P54 `cors`+`csrf`, P55 `session-fixation`, P56 `oauth`, P57 `jwt`, P58
/// `mass-assignment`) — **all six families are now implemented, so this list is empty**. The
/// [`ReservedAuthvulnDetector`] infrastructure stays as the honest-`NotObserved` pattern any FUTURE
/// v9.x family reuses; the per-family budget partitions in [`super::budget::AUTHVULN_FAMILIES`] stay all
/// six. Order matches `AUTHVULN_FAMILIES`.
pub const RESERVED_FAMILY_CWES: &[(&str, u32)] = &[];

/// Build the reserved family detectors for any family whose real oracle has NOT yet landed (empty now
/// that all six ship real oracles; `main.rs` still calls this — it registers nothing extra).
pub fn reserved_detectors() -> Vec<Box<dyn Detector>> {
    RESERVED_FAMILY_CWES
        .iter()
        .map(|&(name, cwe)| Box::new(ReservedAuthvulnDetector::new(name, cwe)) as Box<dyn Detector>)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// All six families ship a real oracle ⇒ the reserved list is empty.
    #[test]
    fn all_families_implemented_no_reserved() {
        assert!(reserved_detectors().is_empty(), "all v9 families have real oracles");
        assert!(RESERVED_FAMILY_CWES.is_empty());
    }

    /// The `ReservedAuthvulnDetector` honesty pattern still works (regression guard for future
    /// families): it reports its family `NotObserved` (never clean) and emits no candidates/findings.
    #[test]
    fn reserved_detector_reports_not_observed() {
        let d = ReservedAuthvulnDetector::new("future-family", 0);
        assert_eq!(d.name(), "future-family");
        let cov = d.family_coverage();
        assert_eq!(cov.len(), 1);
        assert_eq!(cov[0].status, CapabilityStatus::NotObserved);
    }

    /// The budget partitions cover all six families regardless of which oracles have landed.
    #[test]
    fn six_budget_partitions_remain() {
        assert_eq!(super::super::budget::AUTHVULN_FAMILIES.len(), 6, "six partitions total");
    }
}
