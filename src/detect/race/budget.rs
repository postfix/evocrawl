//! v14.0 race-family reserved-budget model (RACE-01 non-starvation, red-team MI-4).
//!
//! Mirrors `multistep::budget` / `bizlogic::budget` (the shipped reserved-partition discipline built
//! on `harness.rs`'s [`EnumBudget`]): each race family draws its burst + connection-warming units
//! from its OWN atomic partition, so a burst can NEVER decrement the shared detect budget
//! (`ScanConfig::budget`) that the XSS/IDOR/injection/authvuln/bizlogic oracles spend. The
//! non-starving guarantee is therefore a **mechanism**, not a naming convention: `Harness::race_burst`
//! is handed `&EnumBudget` (this partition), never `self.config.budget`. Kept in a SEPARATE
//! [`RaceBudgets`] so those shipped partition lists stay byte-unchanged.
//!
//! Distinctive symbol names ([`RaceFamilyPartition`] / [`RaceBudgets`]) so the `nm` cfg-coverage gate
//! (`tests/race_cfg_coverage.rs`) can match a race-only symbol that is absent from the default rlib.

use crate::detect::harness::EnumBudget;

/// The v14 race family names (their detector `name()`s), in a fixed, documented order.
/// `--scan`-selectable; reserved in P80 (honest `Unavailable`), filled with real oracles in P81
/// (`race-limit-overrun`, CWE-367) and P82 (`race-duplicate-resource`, CWE-362).
pub const RACE_FAMILIES: &[&str] = &["race-limit-overrun", "race-duplicate-resource"];

/// Sized default BURST cap per family: bounds the concurrent-burst + connection-warming units a
/// family may spend per scan to a deterministic ceiling, so a family that exhausts its partition
/// stops honestly (`Unassessed`), never eating into another family or the shared detect budget.
/// Sized to comfortably cover `--race-k` (hard cap 30, P81) × `--race-rounds` + a few warm-ups.
pub const DEFAULT_PER_FAMILY_BURST: usize = 256;

/// One family's reserved BURST partition (the `race_burst` + connection-warming counter, MI-4).
///
/// A single reserved [`EnumBudget`] — the burst and its warming reads both meter it, and nothing
/// else can (the harness `race_burst` takes it by reference and passes it to gate 4 as the `metered`
/// partition). Distinctive name so the nm gate matches a race-only symbol.
pub struct RaceFamilyPartition {
    burst: EnumBudget,
}

impl RaceFamilyPartition {
    /// The reserved BURST partition for this family (metered by `Harness::race_burst`).
    pub fn burst_budget(&self) -> &EnumBudget {
        &self.burst
    }
}

/// Reserved per-family race budget partitions (RACE-01 / MI-4).
///
/// One [`RaceFamilyPartition`] per [`RACE_FAMILIES`] entry, each a separate atomic. Spends are
/// isolated by construction; the shipped inject/oast/authvuln/bizlogic/multistep budget lists are
/// untouched (separate struct).
pub struct RaceBudgets {
    partitions: Vec<(&'static str, RaceFamilyPartition)>,
}

impl RaceBudgets {
    /// Build one burst partition per family, each with ceiling `per_family_burst` (`0` ⇒ unlimited).
    pub fn new(per_family_burst: usize) -> Self {
        let partitions = RACE_FAMILIES
            .iter()
            .map(|&name| {
                (
                    name,
                    RaceFamilyPartition {
                        burst: EnumBudget::new(per_family_burst),
                    },
                )
            })
            .collect();
        Self { partitions }
    }

    /// Build with the [`DEFAULT_PER_FAMILY_BURST`] sized default.
    pub fn with_defaults() -> Self {
        Self::new(DEFAULT_PER_FAMILY_BURST)
    }

    /// Sized for `operations` candidates that each send `per_operation` requests: the default
    /// ceiling, or more when the operations need more; but never above `limit` (`--injection-budget`,
    /// `0` = no limit), so the operator's request limit also bounds the race burst. The partition
    /// stays separate from the shared budget: a race test takes nothing from other detectors.
    pub fn for_operations(operations: usize, per_operation: usize, limit: usize) -> Self {
        let size = DEFAULT_PER_FAMILY_BURST.max(operations.saturating_mul(per_operation));
        Self::new(if limit > 0 { size.min(limit) } else { size })
    }

    /// The reserved burst partition for `family`, or `None` if the name is not a known race family.
    pub fn for_family(&self, family: &str) -> Option<&RaceFamilyPartition> {
        self.partitions
            .iter()
            .find(|(n, _)| *n == family)
            .map(|(_, p)| p)
    }

    /// Convenience: the reserved BURST partition for `family`.
    pub fn burst_budget(&self, family: &str) -> Option<&EnumBudget> {
        self.for_family(family).map(|p| p.burst_budget())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_partition_per_family() {
        let b = RaceBudgets::with_defaults();
        for &f in RACE_FAMILIES {
            assert!(b.for_family(f).is_some(), "missing partition for {f}");
        }
        assert!(b.for_family("nope").is_none());
    }

    #[test]
    fn family_partitions_are_disjoint_atomics() {
        // Spending one family's burst partition must not decrement another's (isolation mechanism).
        let b = RaceBudgets::new(4);
        let a = b.burst_budget("race-limit-overrun").unwrap();
        let c = b.burst_budget("race-duplicate-resource").unwrap();
        a.try_spend_one().unwrap();
        a.try_spend_one().unwrap();
        assert_eq!(a.remaining(), 2);
        assert_eq!(c.remaining(), 4, "sibling family partition must be untouched");
    }
}
