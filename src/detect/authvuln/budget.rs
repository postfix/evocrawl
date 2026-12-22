//! v9.0 authvuln budget model (AUTHVULN-01).
//!
//! Mirrors `inject::budget` (the shipped reserved-partition discipline, `harness.rs`'s [`EnumBudget`]):
//! each family draws probes from its OWN atomic partition, so exhausting one family's partition can never
//! decrement another's nor the shared detect budget (`ScanConfig::budget`). The non-starving guarantee is
//! therefore a **mechanism**, not a naming convention. Kept in a SEPARATE [`FamilyBudgets`] from the
//! `inject`/`oast` one so those partition lists stay byte-unchanged (AUTHVULN-01).

use crate::detect::harness::EnumBudget;

/// The six v9 auth/session family names (their detector `name()`s), in a fixed, documented order
/// (ROADMAP P53 SC-2). `--scan`-selectable; reserved in P53, filled with real oracles in P54–P58.
pub const AUTHVULN_FAMILIES: &[&str] = &[
    "jwt",
    "oauth",
    "session-fixation",
    "csrf",
    "cors",
    "mass-assignment",
];

/// Sized default probe cap PER FAMILY (AUTHVULN-01). Bounds each family's per-scan probe count to a
/// deterministic ceiling; a family that exhausts its partition stops honestly, never eating into another
/// family or the shared XSS/IDOR/v7/v8 budget. Chosen to comfortably cover a family's canonical
/// high-signal probe set (payload/origin/token corpus × loci) without a large surface amplifying egress.
pub const DEFAULT_PER_FAMILY_PROBES: usize = 64;

/// Reserved per-family budget partitions (AUTHVULN-01).
///
/// One [`EnumBudget`] per [`AUTHVULN_FAMILIES`] entry, each a separate atomic. A family spends via
/// [`EnumBudget::try_spend_one`]; spends are isolated by construction.
pub struct FamilyBudgets {
    partitions: Vec<(&'static str, EnumBudget)>,
}

impl FamilyBudgets {
    /// Build one reserved partition per family, each with ceiling `per_family` (`0` ⇒ unlimited).
    pub fn new(per_family: usize) -> Self {
        let partitions: Vec<(&'static str, EnumBudget)> = AUTHVULN_FAMILIES
            .iter()
            .map(|&name| (name, EnumBudget::new(per_family)))
            .collect();
        Self { partitions }
    }

    /// Build with the [`DEFAULT_PER_FAMILY_PROBES`] sized default.
    pub fn with_defaults() -> Self {
        Self::new(DEFAULT_PER_FAMILY_PROBES)
    }

    /// Sized for `operations` probes per family: the default ceiling, or more when the operations
    /// need more, so that a long surface is not left untested by the default alone.
    pub fn for_operations(operations: usize) -> Self {
        Self::new(DEFAULT_PER_FAMILY_PROBES.max(operations))
    }

    /// The reserved partition for `family`, or `None` if the name is not a known authvuln family.
    pub fn for_family(&self, family: &str) -> Option<&EnumBudget> {
        self.partitions
            .iter()
            .find(|(n, _)| *n == family)
            .map(|(_, b)| b)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A partition exists for every family, sized to the requested ceiling; deterministic + bounded.
    #[test]
    fn every_family_gets_a_bounded_partition() {
        let b = FamilyBudgets::new(16);
        for &fam in AUTHVULN_FAMILIES {
            let eb = b.for_family(fam).expect("partition for known family");
            assert_eq!(eb.remaining(), 16, "family {fam} partition sized to the ceiling");
        }
        assert!(b.for_family("xss").is_none(), "not an authvuln family");
        assert!(b.for_family("ssti").is_none(), "inject family is a separate partition set");
    }

    /// No cross-family starvation: spending one family's partition to zero leaves EVERY other family's
    /// partition untouched (independent atomics). Net-free + deterministic.
    #[test]
    fn exhausting_one_family_does_not_starve_others() {
        let b = FamilyBudgets::new(4);
        let jwt = b.for_family("jwt").unwrap();
        for _ in 0..4 {
            jwt.try_spend_one().expect("within ceiling");
        }
        assert!(jwt.try_spend_one().is_err(), "jwt bounded at the ceiling");
        assert_eq!(jwt.remaining(), 0);
        for &fam in AUTHVULN_FAMILIES.iter().filter(|&&f| f != "jwt") {
            assert_eq!(
                b.for_family(fam).unwrap().remaining(),
                4,
                "family {fam} not starved by jwt's exhaustion"
            );
        }
    }

    /// Deterministic, bounded probe counts across a "large surface": the ceiling caps spends regardless
    /// of how many candidates a family is offered.
    #[test]
    fn spends_are_deterministic_and_bounded() {
        let b = FamilyBudgets::new(8);
        let cors = b.for_family("cors").unwrap();
        let mut spent = 0usize;
        for _ in 0..10_000 {
            if cors.try_spend_one().is_ok() {
                spent += 1;
            }
        }
        assert_eq!(spent, 8, "bounded to the per-family ceiling regardless of surface size");
    }

    /// `0` ceiling means unlimited (never decremented) — the documented escape hatch.
    #[test]
    fn zero_ceiling_is_unlimited() {
        let b = FamilyBudgets::new(0);
        let cors = b.for_family("cors").unwrap();
        for _ in 0..1000 {
            cors.try_spend_one().expect("unlimited never rejects");
        }
    }
}
