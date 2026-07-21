//! Operator knobs for the race burst family (RACE-06 — the destructive-safety contract's tunables).
//!
//! Pinned defaults (`--race-k` 8, `--race-rounds` 3, `--race-margin` 1) with the honesty CLAMPS
//! applied at construction ([`RaceKnobs::clamped`]): `k` is HARD-CAPPED at 30 (a bounded burst,
//! constraint 3), `rounds` has a FLOOR of 2 (a single anomalous batch is never Firm — constraint 4),
//! and `margin` has a floor of 1 (a single borderline extra never fires on noise). `warm` is the
//! connection-warming count (FP-mode c; not a CLI knob — fixed small).
//!
//! Distinctive symbol name ([`RaceKnobs`]) so the `nm` cfg-coverage gate matches a race-only symbol
//! that is absent from the default rlib.

/// The hard cap on the concurrent-burst width `--race-k` (constraint 3: a bounded burst).
pub const RACE_K_CAP: usize = 30;
/// The floor on `--race-rounds` (constraint 4: `min_rounds ≥ 2` — a single batch is Tentative).
pub const RACE_ROUNDS_FLOOR: usize = 2;
/// Pinned default burst width.
pub const DEFAULT_RACE_K: usize = 8;
/// Pinned default number of burst rounds.
pub const DEFAULT_RACE_ROUNDS: usize = 3;
/// Pinned default over-limit margin.
pub const DEFAULT_RACE_MARGIN: usize = 1;
/// Fixed connection-warming request count (FP-mode c). Not a CLI knob.
pub const DEFAULT_RACE_WARM: usize = 2;

/// Resolved, clamped operator knobs for the `race-limit-overrun` oracle (RACE-06).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RaceKnobs {
    /// Concurrent burst width (1..=30, clamped).
    pub k: usize,
    /// Number of burst rounds run (≥ 2, floored).
    pub rounds: usize,
    /// Over-limit margin fed to [`crate::detect::race::RaceContract`] (≥ 1).
    pub margin: usize,
    /// Connection-warming request count preceding the burst.
    pub warm: usize,
}

impl RaceKnobs {
    /// Build the knobs from raw CLI values, applying the RACE-06 honesty clamps: `k` capped at
    /// [`RACE_K_CAP`], `rounds` floored at [`RACE_ROUNDS_FLOOR`], `margin` floored at 1. `warm` is
    /// the fixed [`DEFAULT_RACE_WARM`].
    pub fn clamped(k: usize, rounds: usize, margin: usize) -> Self {
        Self {
            k: k.clamp(1, RACE_K_CAP),
            rounds: rounds.max(RACE_ROUNDS_FLOOR),
            margin: margin.max(1),
            warm: DEFAULT_RACE_WARM,
        }
    }
}

impl Default for RaceKnobs {
    fn default() -> Self {
        Self::clamped(DEFAULT_RACE_K, DEFAULT_RACE_ROUNDS, DEFAULT_RACE_MARGIN)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_pinned_and_valid() {
        let d = RaceKnobs::default();
        assert_eq!(d.k, 8);
        assert_eq!(d.rounds, 3);
        assert_eq!(d.margin, 1);
        assert_eq!(d.warm, DEFAULT_RACE_WARM);
    }

    #[test]
    fn k_is_hard_capped_at_30() {
        assert_eq!(RaceKnobs::clamped(99, 3, 1).k, 30);
        assert_eq!(RaceKnobs::clamped(31, 3, 1).k, 30);
        assert_eq!(RaceKnobs::clamped(8, 3, 1).k, 8);
        // A zero/absurd-low k is floored to 1 (a burst must issue at least one send).
        assert_eq!(RaceKnobs::clamped(0, 3, 1).k, 1);
    }

    #[test]
    fn rounds_floor_is_two() {
        assert_eq!(RaceKnobs::clamped(8, 1, 1).rounds, 2);
        assert_eq!(RaceKnobs::clamped(8, 0, 1).rounds, 2);
        assert_eq!(RaceKnobs::clamped(8, 5, 1).rounds, 5);
    }

    #[test]
    fn margin_floor_is_one() {
        assert_eq!(RaceKnobs::clamped(8, 3, 0).margin, 1);
        assert_eq!(RaceKnobs::clamped(8, 3, 2).margin, 2);
    }
}
