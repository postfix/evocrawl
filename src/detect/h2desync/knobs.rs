//! Operator knobs for the rapid-reset resilience observation (H2DESYNC-03, the destructive-safety
//! contract's tunables). Mirrors `race::knobs`.
//!
//! Pinned default (`k` 8) with the honesty CLAMP applied at construction ([`RapidResetKnobs::clamped`]):
//! `k` is HARD-CAPPED at [`RAPID_RESET_K_CAP`] (~5-10 concurrent, a BOUNDED single-connection burst,
//! constraint 3 — NEVER a flood) and floored at 1 (a burst must issue at least one send). `warm` is the
//! connection-warming count (FP-mode c; not a CLI knob — fixed small).
//!
//! Distinctive symbol name ([`RapidResetKnobs`]) so the `nm` cfg-coverage gate matches an h2probe-only
//! symbol that is absent from the default rlib.

/// The HARD cap on the concurrent rapid-reset burst width (constraint 3: a bounded burst, ~5-10
/// concurrent streams over a SINGLE connection — never a flood).
pub const RAPID_RESET_K_CAP: usize = 10;
/// Pinned default burst width.
pub const DEFAULT_RAPID_RESET_K: usize = 8;
/// Fixed connection-warming request count (FP-mode c). Not a CLI knob.
pub const DEFAULT_RAPID_RESET_WARM: usize = 2;

/// Resolved, clamped operator knobs for the `rapid-reset` resilience observation (H2DESYNC-03).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RapidResetKnobs {
    /// Concurrent burst width (1..=[`RAPID_RESET_K_CAP`], clamped).
    pub k: usize,
    /// Connection-warming request count preceding the measurement bursts.
    pub warm: usize,
}

impl RapidResetKnobs {
    /// Build the knobs from a raw burst width, applying the H2DESYNC-03 honesty clamp: `k` capped at
    /// [`RAPID_RESET_K_CAP`] and floored at 1. `warm` is the fixed [`DEFAULT_RAPID_RESET_WARM`].
    pub fn clamped(k: usize) -> Self {
        Self {
            k: k.clamp(1, RAPID_RESET_K_CAP),
            warm: DEFAULT_RAPID_RESET_WARM,
        }
    }
}

impl Default for RapidResetKnobs {
    fn default() -> Self {
        Self::clamped(DEFAULT_RAPID_RESET_K)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_is_pinned_and_valid() {
        let d = RapidResetKnobs::default();
        assert_eq!(d.k, 8);
        assert_eq!(d.warm, DEFAULT_RAPID_RESET_WARM);
    }

    #[test]
    fn k_is_hard_capped_at_ten() {
        assert_eq!(RapidResetKnobs::clamped(99).k, 10);
        assert_eq!(RapidResetKnobs::clamped(11).k, 10);
        assert_eq!(RapidResetKnobs::clamped(8).k, 8);
        // A zero/absurd-low k is floored to 1 (a burst must issue at least one send).
        assert_eq!(RapidResetKnobs::clamped(0).k, 1);
    }
}
