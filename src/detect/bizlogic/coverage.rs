//! v11.0 typed-invariant honest-coverage substrate (BUILD-21).
//!
//! Reuses the shipped [`crate::detect::inject::coverage::FamilyCoverage`] row + the §9.3
//! [`crate::capability::CapabilityStatus`] lattice VERBATIM (no new enum — mirrors
//! `authvuln::coverage`). The canonical honest-status decision lives in ONE shared impl at
//! [`crate::capability::honest_status`] (ADD + DELEGATE per [FORK:honest-status-shared]); bizlogic uses
//! it directly via `crate::capability::honest_status` so bizlogic does NOT pull `authvuln`.

pub use crate::detect::inject::coverage::FamilyCoverage;

// Re-export the shared honest_status so bizlogic detectors can reach it through the family-local path
// (`super::coverage::honest_status`) exactly like the v9 authvuln families do. The single
// implementation is `crate::capability::honest_status`.
pub use crate::capability::honest_status;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::CapabilityStatus;

    /// The reserved bizlogic families report `Unavailable` (no sourced invariants ⇒ precondition
    /// absent ⇒ Unavailable, never a false clean). This is the honest-spine decision in action.
    #[test]
    fn reserved_family_status_is_unavailable() {
        let status = honest_status(true, false, false, false);
        assert_eq!(status, CapabilityStatus::Unavailable);
        let row = FamilyCoverage::new("numeric-bounds", status, "no sourced invariants");
        let v = serde_json::to_value(&row).unwrap();
        assert_eq!(v["status"], "unavailable");
        assert_ne!(v["status"], "not_present");
    }

    /// The bizlogic coverage path uses the SAME shared impl as authvuln (ONE impl, no duplication).
    #[test]
    fn bizlogic_uses_shared_honest_status_impl() {
        for (pa, dg, ob, fh) in [
            (true, true, true, true),
            (false, true, true, true),
            (false, false, true, true),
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
