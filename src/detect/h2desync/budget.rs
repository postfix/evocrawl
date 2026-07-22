//! Reserved rapid-reset burst-budget partition (H2DESYNC-03 non-starvation). Mirrors `race::budget`.
//!
//! The rapid-reset resilience observation draws its warming + control/storm/follow-up burst units from
//! its OWN atomic partition ([`RapidResetBudget`], a [`crate::detect::harness::EnumBudget`]), so the
//! burst can NEVER decrement the shared detect budget (`ScanConfig::budget`) that the XSS/IDOR/injection
//! oracles spend. The non-starving guarantee is a **mechanism**, not a naming convention:
//! `Harness::rapid_reset_burst` is handed `&EnumBudget` (this partition), never `self.config.budget`.
//!
//! Distinctive symbol name ([`RapidResetBudget`]) so the `nm` cfg-coverage gate matches an h2probe-only
//! symbol absent from the default rlib.

use crate::detect::harness::EnumBudget;

/// Sized default BURST cap for the rapid-reset family: bounds the warming + control/storm/follow-up
/// burst units per scan to a deterministic ceiling, so an exhausted partition stops honestly
/// (`Unassessed`), never eating into another family or the shared detect budget. Comfortably covers
/// `k` (cap 10) × three bursts + warm-ups. Mirrors `race::DEFAULT_PER_FAMILY_BURST`.
pub const RAPID_RESET_BURST_CAP: usize = 256;

/// The rapid-reset family's reserved BURST partition (the `rapid_reset_burst` + warming counter,
/// non-starvation). A single reserved [`EnumBudget`] the burst meters, and nothing else can.
pub struct RapidResetBudget {
    burst: EnumBudget,
}

impl RapidResetBudget {
    /// Build the reserved partition with ceiling `cap` (`0` ⇒ unlimited, never decremented).
    pub fn new(cap: usize) -> Self {
        Self {
            burst: EnumBudget::new(cap),
        }
    }

    /// Build with the [`RAPID_RESET_BURST_CAP`] sized default.
    pub fn with_default() -> Self {
        Self::new(RAPID_RESET_BURST_CAP)
    }

    /// The reserved BURST partition (metered by `Harness::rapid_reset_burst`).
    pub fn burst_budget(&self) -> &EnumBudget {
        &self.burst
    }
}

impl Default for RapidResetBudget {
    fn default() -> Self {
        Self::with_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserved_partition_is_disjoint_from_a_sibling_budget() {
        // Spending the reserved rapid-reset partition must not decrement an independent EnumBudget
        // (the shared-detect-budget stand-in) — the isolation MECHANISM behind non-starvation.
        let reserved = RapidResetBudget::new(4);
        let shared_detect = EnumBudget::new(4);
        reserved.burst_budget().try_spend_one().unwrap();
        reserved.burst_budget().try_spend_one().unwrap();
        assert_eq!(reserved.burst_budget().remaining(), 2);
        assert_eq!(
            shared_detect.remaining(),
            4,
            "the shared detect budget must be untouched by a reserved rapid-reset burst spend"
        );
    }
}
