//! v12.0 multi-step business-logic budget model (BUILD-23).
//!
//! Mirrors `bizlogic::budget` (the shipped reserved-partition discipline, `harness.rs`'s
//! [`EnumBudget`]): each family draws probes from its OWN atomic partition, so exhausting one
//! family's partition can never decrement another's nor the shared detect budget
//! (`ScanConfig::budget`). The non-starving guarantee is therefore a **mechanism**, not a naming
//! convention. Kept in a SEPARATE [`FamilyBudgets`] from the `inject`/`oast`/`authvuln`/`bizlogic`
//! ones so those partition lists stay byte-unchanged (BUILD-23).
//!
//! **[RT:observe-budget-free] option 2:** `Harness::observe` is NOT budget-free (`harness.rs:1028`
//! draws from the shared detect budget). To keep multistep witness readbacks from starving the
//! shipped XSS/IDOR/injection/authvuln/bizlogic budget, each family ALSO carries a reserved
//! [`EnumBudget`] `witnesses` partition. A multistep detector spends its `witnesses` partition at
//! the CALL SITE before calling the EXISTING `Harness::observe` — **no new Harness door** (the
//! "no new door" invariant is preserved). Exhausting `witnesses` ⇒ the family caps its readbacks at
//! honest `Unassessed` (P71/P72 land the many-candidates exhaustion fixture; P70 ships the partition
//! + accessors only).
//!
//! **[RT:p71-p72-not-fully-disjoint]:** ALL 6 family partitions are pre-registered here in P70 so
//! P71 (workflow-bypass) and P72 (chain-sqli/cmdi/ssrf/redirect/authz) are genuinely disjoint — each
//! phase only replaces its reserved detector with a real oracle, never edits this budget list.

use crate::detect::harness::EnumBudget;

/// The six v12 family names (their detector `name()`s), in a fixed, documented order (ROADMAP P70
/// SC-2). `--scan`-selectable; reserved in P70 (honest `Unavailable`), filled with real oracles in
/// P71 (`workflow-bypass`) and P72 (`chain-*`). **`chain-xss` is DROPPED** per
/// [RT:storedxss-double-report-real] — the v2 `xss` detector owns stored-XSS.
pub const MULTISTEP_FAMILIES: &[&str] = &[
    "workflow-bypass",
    "chain-sqli",
    "chain-cmdi",
    "chain-ssrf",
    "chain-redirect",
    "chain-authz",
];

/// Sized default PROBE cap PER FAMILY (BUILD-23). Bounds each family's per-scan probe count to a
/// deterministic ceiling; a family that exhausts its partition stops honestly, never eating into
/// another family or the shared XSS/IDOR/v7/v8/v9/v11 budget.
pub const DEFAULT_PER_FAMILY_PROBES: usize = 64;

/// Sized default WITNESS-READBACK cap PER FAMILY ([RT:observe-budget-free] option 2). Bounds the
/// number of `Harness::observe` readbacks a family may spend (each readback draws the SHARED detect
/// budget); the family rate-limits itself through this reserved partition BEFORE calling observe.
pub const DEFAULT_PER_FAMILY_WITNESSES: usize = 64;

/// One family's two reserved partitions: probes (the differential probe cap) + witnesses (the
/// reserved `Harness::observe` readback cap, [RT:observe-budget-free] option 2).
///
/// Distinctive name (`MultistepFamilyPartition`) so the nm cfg-coverage gate can match a
/// multistep-only symbol (bizlogic/authvuln also have a `FamilyPartition`; the per-family record
/// name is unique to multistep).
pub struct MultistepFamilyPartition {
    probes: EnumBudget,
    witnesses: EnumBudget,
}

impl MultistepFamilyPartition {
    /// The reserved PROBE partition for this family.
    pub fn probe_budget(&self) -> &EnumBudget {
        &self.probes
    }

    /// The reserved WITNESS-readback partition for this family ([RT:observe-budget-free] option 2).
    pub fn witness_budget(&self) -> &EnumBudget {
        &self.witnesses
    }
}

/// Reserved per-family budget partitions (BUILD-23).
///
/// One [`MultistepFamilyPartition`] (probes + witnesses) per [`MULTISTEP_FAMILIES`] entry, each pair
/// a separate atomic. A family spends probes via [`EnumBudget::try_spend_one`] and rate-limits its
/// `Harness::observe` witness readbacks through the witnesses partition; spends are isolated by
/// construction and the v7/v8/v9/authvuln/bizlogic budget lists are untouched (separate struct).
pub struct FamilyBudgets {
    partitions: Vec<(&'static str, MultistepFamilyPartition)>,
}

impl FamilyBudgets {
    /// Build one probe+witness partition per family, each with ceiling `per_family_probes` /
    /// `per_family_witnesses` (`0` ⇒ unlimited).
    pub fn new(per_family_probes: usize, per_family_witnesses: usize) -> Self {
        let partitions: Vec<(&'static str, MultistepFamilyPartition)> = MULTISTEP_FAMILIES
            .iter()
            .map(|&name| {
                (
                    name,
                    MultistepFamilyPartition {
                        probes: EnumBudget::new(per_family_probes),
                        witnesses: EnumBudget::new(per_family_witnesses),
                    },
                )
            })
            .collect();
        Self { partitions }
    }

    /// Build with the [`DEFAULT_PER_FAMILY_PROBES`] / [`DEFAULT_PER_FAMILY_WITNESSES`] sized defaults.
    pub fn with_defaults() -> Self {
        Self::new(DEFAULT_PER_FAMILY_PROBES, DEFAULT_PER_FAMILY_WITNESSES)
    }

    /// The reserved partition pair (probes + witnesses) for `family`, or `None` if the name is not a
    /// known multistep family.
    pub fn for_family(&self, family: &str) -> Option<&MultistepFamilyPartition> {
        self.partitions
            .iter()
            .find(|(n, _)| *n == family)
            .map(|(_, p)| p)
    }

    /// Convenience: the reserved PROBE partition for `family`.
    pub fn probe_budget(&self, family: &str) -> Option<&EnumBudget> {
        self.for_family(family).map(|p| p.probe_budget())
    }

    /// Convenience: the reserved WITNESS-readback partition for `family` ([RT:observe-budget-free]).
    pub fn witness_budget(&self, family: &str) -> Option<&EnumBudget> {
        self.for_family(family).map(|p| p.witness_budget())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn six_partitions_one_per_family() {
        let fb = FamilyBudgets::with_defaults();
        for &name in MULTISTEP_FAMILIES {
            assert!(fb.for_family(name).is_some(), "missing partition for {name}");
            assert!(fb.probe_budget(name).is_some());
            assert!(fb.witness_budget(name).is_some());
        }
    }

    #[test]
    fn unknown_family_has_no_partition() {
        let fb = FamilyBudgets::with_defaults();
        assert!(fb.for_family("chain-xss").is_none(), "chain-xss dropped per RT");
        assert!(fb.for_family("numeric-bounds").is_none(), "bizlogic family not here");
    }

    #[test]
    fn families_are_six_in_documented_order() {
        assert_eq!(
            MULTISTEP_FAMILIES,
            &[
                "workflow-bypass",
                "chain-sqli",
                "chain-cmdi",
                "chain-ssrf",
                "chain-redirect",
                "chain-authz",
            ]
        );
        assert_eq!(MULTISTEP_FAMILIES.len(), 6);
    }

    #[test]
    fn witness_partition_is_isolated_from_probe_partition() {
        let fb = FamilyBudgets::new(1, 1);
        let workflow = fb.probe_budget("workflow-bypass").unwrap();
        // Spend the one probe unit for workflow-bypass.
        workflow.try_spend_one().unwrap();
        // Probe partition now exhausted.
        assert!(workflow.try_spend_one().is_err());
        // But its OWN witness partition is untouched.
        let witness = fb.witness_budget("workflow-bypass").unwrap();
        assert_eq!(witness.remaining(), 1);
        // And ANOTHER family's probe partition is untouched.
        let chain = fb.probe_budget("chain-sqli").unwrap();
        assert_eq!(chain.remaining(), 1);
    }
}
