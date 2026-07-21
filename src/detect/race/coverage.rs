//! v14.0 race honest-coverage substrate (SEC-16 spine / OUT-17 groundwork).
//!
//! Reuses the shipped [`crate::detect::inject::coverage::FamilyCoverage`] row + the §9.3
//! [`crate::capability::CapabilityStatus`] lattice VERBATIM (no new status — mirrors
//! `multistep::coverage`). The canonical honest-status decision lives in ONE shared impl at
//! [`crate::capability::honest_status`]; race uses it directly.
//!
//! ## Observable-proxy `Degraded` (red-team MA-2 — load-bearing honesty constraint)
//!
//! A widened / weakened burst reports `Degraded` keyed ONLY on OBSERVABLE proxies:
//! - `< K` supplied identities (a shared-identity burst risks a PHP-style per-session serialization
//!   false-negative — FORK 2 Option A), and/or
//! - a non-trivial `--rate-limit` (GCRA spaces the burst, widening the window).
//!
//! The ACTUAL distinct-connection count is declared **NON-observable** (reqwest exposes no
//! connection-reuse introspection, MA-2) and is therefore NEVER a status trigger — keying `Degraded`
//! on it would tempt a socket-introspection second egress. [`race_burst_degraded`] takes only the
//! observable inputs.

pub use crate::capability::honest_status;
pub use crate::detect::inject::coverage::FamilyCoverage;

/// Decide whether a race burst is `Degraded` from the ONLY observable proxies (MA-2): too few
/// supplied identities for K distinct sessions, or a live per-host rate limit spacing the burst.
///
/// `identity_count < k` ⇒ shared-identity burst (session-lock false-negative risk). `rate_limited`
/// ⇒ the GCRA widens the race window. Either ⇒ `Degraded` (honest, never a silent no-op). The
/// distinct-connection count is intentionally NOT a parameter (non-observable, MA-2).
pub fn race_burst_degraded(identity_count: usize, k: usize, rate_limited: bool) -> bool {
    identity_count < k || rate_limited
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::CapabilityStatus;

    #[test]
    fn reserved_family_status_is_unavailable() {
        // No race-able candidate / feature-off precondition absent ⇒ Unavailable, never a false clean.
        let status = honest_status(true, false, false, false);
        assert_eq!(status, CapabilityStatus::Unavailable);
        let row = FamilyCoverage::new("race-limit-overrun", status, "no race-able candidate");
        let v = serde_json::to_value(&row).unwrap();
        assert_eq!(v["status"], "unavailable");
        assert_ne!(v["status"], "not_present");
    }

    #[test]
    fn single_identity_burst_is_degraded() {
        // FORK 2 Option A: fewer than K identities ⇒ shared-identity burst ⇒ Degraded (observable).
        assert!(race_burst_degraded(1, 4, false));
        assert!(race_burst_degraded(3, 4, false));
    }

    #[test]
    fn rate_limited_burst_is_degraded() {
        // A non-trivial --rate-limit spaces the burst ⇒ Degraded (observable proxy).
        assert!(race_burst_degraded(4, 4, true));
    }

    #[test]
    fn enough_identities_no_rate_limit_not_degraded() {
        // ≥K distinct identities + no rate limit ⇒ the burst is NOT Degraded on observable grounds.
        assert!(!race_burst_degraded(4, 4, false));
        assert!(!race_burst_degraded(8, 4, false));
    }

    #[test]
    fn race_uses_shared_honest_status_impl() {
        for (pa, dg, ob, fh) in [
            (true, false, false, false),
            (false, true, false, false),
            (false, false, true, false),
            (false, false, false, true),
            (false, false, false, false),
        ] {
            assert_eq!(
                honest_status(pa, dg, ob, fh),
                crate::capability::honest_status(pa, dg, ob, fh),
            );
        }
    }
}
