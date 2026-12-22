//! v11.0 typed-invariant business-logic budget model (BUILD-21).
//!
//! Mirrors `authvuln::budget` (the shipped reserved-partition discipline, `harness.rs`'s
//! [`EnumBudget`]): each family draws probes from its OWN atomic partition, so exhausting one family's
//! partition can never decrement another's nor the shared detect budget (`ScanConfig::budget`). The
//! non-starving guarantee is therefore a **mechanism**, not a naming convention. Kept in a SEPARATE
//! [`FamilyBudgets`] from the `inject`/`oast`/`authvuln` ones so those partition lists stay
//! byte-unchanged (BUILD-21).
//!
//! **[RT:observe-budget-free] option 2:** `Harness::observe` is NOT budget-free (`harness.rs:1028`
//! draws from the shared detect budget). To keep bizlogic witness readbacks from starving the shipped
//! XSS/IDOR/injection/authvuln budget, each family ALSO carries a reserved [`EnumBudget`]
//! `witnesses` partition. A bizlogic detector spends its `witnesses` partition at the CALL SITE before
//! calling the EXISTING `Harness::observe` — **no new Harness door** (the "no new door" invariant is
//! preserved). Exhausting `witnesses` ⇒ the family caps its readbacks at honest `Unassessed` (P67
//! lands the many-candidates exhaustion fixture; P65 ships the partition + accessors only).

use crate::detect::harness::EnumBudget;

/// The four v11 typed-invariant family names (their detector `name()`s), in a fixed, documented order
/// (ROADMAP P65 SC-2). `--scan`-selectable; reserved in P65 (honest `Unavailable`), filled with real
/// oracles in P67 (numeric-bounds/non-negative) and P68 (enum-role/cross-field).
pub const BIZLOGIC_FAMILIES: &[&str] = &["numeric-bounds", "non-negative", "enum-role", "cross-field"];

/// Sized default PROBE cap PER FAMILY (BUILD-21 / BIZLOGIC-04..07). Bounds each family's per-scan
/// probe count to a deterministic ceiling; a family that exhausts its partition stops honestly, never
/// eating into another family or the shared XSS/IDOR/v7/v8/v9 budget. Chosen to comfortably cover a
/// family's canonical high-signal boundary probe set without a large surface amplifying egress.
pub const DEFAULT_PER_FAMILY_PROBES: usize = 64;

/// Sized default WITNESS-READBACK cap PER FAMILY ([RT:observe-budget-free] option 2). Bounds the
/// number of `Harness::observe` readbacks a family may spend (each readback draws the SHARED detect
/// budget); the family rate-limits itself through this reserved partition BEFORE calling observe, so
/// bizlogic can never silently starve the shipped oracles into `Unassessed`.
pub const DEFAULT_PER_FAMILY_WITNESSES: usize = 64;

/// One family's two reserved partitions: probes (the differential probe cap) + witnesses (the reserved
/// `Harness::observe` readback cap, [RT:observe-budget-free] option 2 — call-site rate-limiting, no
/// new Harness door).
///
/// Distinctive name so the nm cfg-coverage gate can match a bizlogic-only symbol (authvuln also has a
/// `FamilyBudgets`; the per-family record name is unique to bizlogic).
/// The most probes one candidate sends: the baseline as a number (refused), the baseline as text, the
/// second baseline, two breaches, and one whole negative number when the second breach, a fraction, is
/// refused by a field of whole numbers. Six, counted from the probe sequence in `probe.rs`.
pub const PROBES_PER_CANDIDATE: usize = 6;

/// The most readbacks one candidate sends (one before the write, one after).
pub const WITNESSES_PER_CANDIDATE: usize = 2;

pub struct FamilyPartition {
    probes: EnumBudget,
    witnesses: EnumBudget,
}

impl FamilyPartition {
    /// The reserved PROBE partition for this family.
    pub fn probe_budget(&self) -> &EnumBudget {
        &self.probes
    }

    /// The reserved WITNESS-readback partition for this family ([RT:observe-budget-free] option 2).
    pub fn witness_budget(&self) -> &EnumBudget {
        &self.witnesses
    }
}

/// Reserved per-family budget partitions (BUILD-21).
///
/// One [`FamilyPartition`] (probes + witnesses) per [`BIZLOGIC_FAMILIES`] entry, each pair a separate
/// atomic. A family spends probes via [`EnumBudget::try_spend_one`] and rate-limits its
/// `Harness::observe` witness readbacks through the witnesses partition; spends are isolated by
/// construction and the v7/v8/v9/authvuln budget lists are untouched (separate struct).
pub struct FamilyBudgets {
    partitions: Vec<(&'static str, FamilyPartition)>,
}

impl FamilyBudgets {
    /// Build one probe+witness partition per family, each with ceiling `per_family_probes` /
    /// `per_family_witnesses` (`0` ⇒ unlimited).
    pub fn new(per_family_probes: usize, per_family_witnesses: usize) -> Self {
        let partitions: Vec<(&'static str, FamilyPartition)> = BIZLOGIC_FAMILIES
            .iter()
            .map(|&name| {
                (
                    name,
                    FamilyPartition {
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

    /// Sized for `operations` candidates: the default ceilings, or more when the operations need
    /// more (a candidate sends up to [`PROBES_PER_CANDIDATE`] probes and [`WITNESSES_PER_CANDIDATE`]
    /// readbacks), so that a long surface is not left untested by the default alone.
    pub fn for_operations(operations: usize) -> Self {
        Self::new(
            DEFAULT_PER_FAMILY_PROBES.max(operations.saturating_mul(PROBES_PER_CANDIDATE)),
            DEFAULT_PER_FAMILY_WITNESSES.max(operations.saturating_mul(WITNESSES_PER_CANDIDATE)),
        )
    }

    /// The reserved partition pair (probes + witnesses) for `family`, or `None` if the name is not a
    /// known bizlogic family.
    pub fn for_family(&self, family: &str) -> Option<&FamilyPartition> {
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

    /// Four families ⇒ four partitions, each independent (BUILD-21).
    #[test]
    fn four_partitions_one_per_family() {
        let fb = FamilyBudgets::with_defaults();
        for &name in BIZLOGIC_FAMILIES {
            assert!(fb.for_family(name).is_some(), "missing partition for {name}");
            assert!(fb.probe_budget(name).is_some());
            assert!(fb.witness_budget(name).is_some());
        }
        assert_eq!(BIZLOGIC_FAMILIES.len(), 4);
        // An unknown family name resolves to None (never silently reuses another family's partition).
        assert!(fb.for_family("not-a-bizlogic-family").is_none());
    }

    /// Exhausting one family's PROBE partition does NOT decrement another family's probes nor any
    /// witnesses partition (the non-starving mechanism, BUILD-21 / BIZLOGIC-04..07).
    #[test]
    fn probe_partitions_are_independent() {
        let fb = FamilyBudgets::new(2, 2);
        let a = fb.probe_budget("numeric-bounds").unwrap();
        assert!(a.try_spend_one().is_ok());
        assert!(a.try_spend_one().is_ok());
        assert!(a.try_spend_one().is_err(), "numeric-bounds probes exhausted after 2");
        // A different family's probe partition is untouched.
        let b = fb.probe_budget("cross-field").unwrap();
        assert!(b.try_spend_one().is_ok());
        assert!(b.try_spend_one().is_ok());
        // The witnesses partition of the exhausted family is ALSO untouched (separate atomics).
        let aw = fb.witness_budget("numeric-bounds").unwrap();
        assert!(aw.try_spend_one().is_ok());
        assert!(aw.try_spend_one().is_ok());
    }

    /// The witness partition is DISTINCT from the probe partition ([RT:observe-budget-free] option 2).
    #[test]
    fn witness_partition_distinct_from_probe_partition() {
        let fb = FamilyBudgets::new(1, 3);
        let probes = fb.probe_budget("enum-role").unwrap();
        let witnesses = fb.witness_budget("enum-role").unwrap();
        // Exhaust probes (1); witnesses still has all 3.
        assert!(probes.try_spend_one().is_ok());
        assert!(probes.try_spend_one().is_err());
        assert!(witnesses.try_spend_one().is_ok());
        assert!(witnesses.try_spend_one().is_ok());
        assert!(witnesses.try_spend_one().is_ok());
        assert!(witnesses.try_spend_one().is_err());
    }

    /// The bizlogic budget struct is SEPARATE from the authvuln/inject/oast ones — the shipped
    /// partition lists stay byte-unchanged (BUILD-21). Proven by construction: `BIZLOGIC_FAMILIES`
    /// is a distinct const in a distinct module; bizlogic references neither `authvuln::budget` nor
    /// `inject::budget` (bizlogic must NOT pull authvuln — [FORK:honest-status-shared]).
    #[test]
    fn bizlogic_budgets_are_a_separate_struct() {
        // Four bizlogic families, a distinct const list; the v7/v9 budget lists are untouched.
        assert_eq!(BIZLOGIC_FAMILIES, &["numeric-bounds", "non-negative", "enum-role", "cross-field"]);
        let fb = FamilyBudgets::with_defaults();
        for &name in BIZLOGIC_FAMILIES {
            assert!(fb.for_family(name).is_some());
        }
    }
}
