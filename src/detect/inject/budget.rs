//! v7.0 injection budget model (INJ-01, [RT:M1]).
//!
//! The seven injection detectors must neither starve each other nor the shipped XSS/same-object-IDOR
//! detection. This adopts the shipped **reserved-partition** discipline ([`EnumBudget`],
//! `harness.rs:257`, as `main.rs:649` reserves a partition for the BOLA enumeration pass): each family
//! draws probes from its OWN [`EnumBudget`] atomic, so exhausting one family's partition can never
//! decrement another family's counter nor the shared detect budget (`ScanConfig::budget`). The
//! non-starving guarantee is therefore a **mechanism**, not a naming convention.

use crate::detect::harness::EnumBudget;

/// The seven v7 injection family names (their detector `name()`s), in a fixed, documented order
/// ([RT:m3]). `--scan`-selectable; reserved/registered in P40, filled with real oracles in P41–P44.
pub const INJECT_FAMILIES: &[&str] = &[
    "ssti",
    "cmdi",
    "open-redirect",
    "path-traversal",
    "sqli",
    "nosqli",
    "host-injection",
];

/// The seven v8.0 OOB/blind injection family names (their detector `name()`s), in fixed order
/// ([RT:M2], [RT:m5]). Added to the reserved budget partitions ONLY under `oast`, so the
/// `inject`-only build's partition list stays byte-unchanged. `--scan`-selectable; oracles land in
/// P47 (time-based) → P51 (OOB XXE/RFI).
#[cfg(feature = "oast")]
pub const OAST_FAMILIES: &[&str] = &[
    "sqli-blind-time",
    "cmdi-blind-time",
    "sqli-blind-oob",
    "cmdi-blind-oob",
    "ssrf",
    "xxe-oob",
    "rfi",
];

/// Sized default probe cap PER FAMILY (INJ-01). Bounds each family's per-scan probe count to a
/// deterministic ceiling; a family that exhausts its partition stops (honest `Unassessed`), never
/// eating into another family or the shared XSS/IDOR budget. Chosen to comfortably cover a family's
/// canonical high-signal probe set (payload corpus × loci) without a large surface amplifying egress.
pub const DEFAULT_PER_FAMILY_PROBES: usize = 64;

/// Reserved per-family budget partitions (INJ-01, [RT:M1]).
///
/// One [`EnumBudget`] per [`INJECT_FAMILIES`] entry, each a separate atomic. A family spends via
/// [`EnumBudget::try_spend_one`]; spends are isolated by construction.
pub struct FamilyBudgets {
    partitions: Vec<(&'static str, EnumBudget)>,
}

impl FamilyBudgets {
    /// Build one reserved partition per family, each with ceiling `per_family` (`0` ⇒ unlimited).
    pub fn new(per_family: usize) -> Self {
        #[cfg_attr(not(feature = "oast"), allow(unused_mut))]
        let mut partitions: Vec<(&'static str, EnumBudget)> = INJECT_FAMILIES
            .iter()
            .map(|&name| (name, EnumBudget::new(per_family)))
            .collect();
        // v8.0 [RT:M2]: extend with the OOB family partitions ONLY under `oast`; the `inject`-only
        // build's partition list stays byte-unchanged (exactly the 7 v7 names), so no family can
        // starve another or the shared XSS/IDOR budget.
        #[cfg(feature = "oast")]
        partitions.extend(
            OAST_FAMILIES
                .iter()
                .map(|&name| (name, EnumBudget::new(per_family))),
        );
        Self { partitions }
    }

    /// Build with the [`DEFAULT_PER_FAMILY_PROBES`] sized default.
    pub fn with_defaults() -> Self {
        Self::new(DEFAULT_PER_FAMILY_PROBES)
    }

    /// The reserved partition for `family`, or `None` if the name is not a known injection family.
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
        for &fam in INJECT_FAMILIES {
            let eb = b.for_family(fam).expect("partition for known family");
            assert_eq!(eb.remaining(), 16, "family {fam} partition sized to the ceiling");
        }
        assert!(b.for_family("xss").is_none(), "not an injection family");
    }

    /// [RT:M1] No cross-family starvation: spending one family's partition to zero leaves EVERY other
    /// family's partition untouched (independent atomics). Net-free + deterministic.
    #[test]
    fn exhausting_one_family_does_not_starve_others() {
        let b = FamilyBudgets::new(4);
        let ssti = b.for_family("ssti").unwrap();
        // Drain ssti fully.
        for _ in 0..4 {
            ssti.try_spend_one().expect("within ceiling");
        }
        // 5th spend on ssti is rejected (bounded) — neutral BudgetExhausted, no send.
        assert!(ssti.try_spend_one().is_err(), "ssti bounded at the ceiling");
        assert_eq!(ssti.remaining(), 0);
        // Every OTHER family is intact — no starvation.
        for &fam in INJECT_FAMILIES.iter().filter(|&&f| f != "ssti") {
            assert_eq!(
                b.for_family(fam).unwrap().remaining(),
                4,
                "family {fam} not starved by ssti's exhaustion"
            );
        }
    }

    /// Deterministic, bounded probe counts across a "large surface": the ceiling caps spends
    /// regardless of how many candidates a family is offered.
    #[test]
    fn spends_are_deterministic_and_bounded() {
        let b = FamilyBudgets::new(8);
        let sqli = b.for_family("sqli").unwrap();
        let mut spent = 0usize;
        // Offer 10_000 candidates; the partition admits exactly the ceiling, then stops.
        for _ in 0..10_000 {
            if sqli.try_spend_one().is_ok() {
                spent += 1;
            }
        }
        assert_eq!(spent, 8, "bounded to the per-family ceiling regardless of surface size");
    }

    /// `0` ceiling means unlimited (never decremented) — the documented escape hatch.
    #[test]
    fn zero_ceiling_is_unlimited() {
        let b = FamilyBudgets::new(0);
        let cmdi = b.for_family("cmdi").unwrap();
        for _ in 0..1000 {
            cmdi.try_spend_one().expect("unlimited never rejects");
        }
    }
}
