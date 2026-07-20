//! v12.0 multi-step honest-coverage substrate (BUILD-23).
//!
//! Reuses the shipped [`crate::detect::inject::coverage::FamilyCoverage`] row + the §9.3
//! [`crate::capability::CapabilityStatus`] lattice VERBATIM (no new enum — mirrors
//! `bizlogic::coverage`). The canonical honest-status decision lives in ONE shared impl at
//! [`crate::capability::honest_status`] (ADD + DELEGATE per [FORK:honest-status-shared]); multistep
//! uses it directly via `crate::capability::honest_status` so multistep does NOT pull `authvuln` nor
//! `bizlogic` for the coverage decision (though the feature composes them).

pub use crate::detect::inject::coverage::FamilyCoverage;

// Re-export the shared honest_status so multistep detectors can reach it through the family-local
// path (`super::coverage::honest_status`) exactly like the v9 authvuln + v11 bizlogic families do.
// The single implementation is `crate::capability::honest_status`.
pub use crate::capability::honest_status;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::CapabilityStatus;

    /// The reserved multistep families report `Unavailable` (no sourced flows ⇒ precondition
    /// absent ⇒ Unavailable, never a false clean). This is the honest-spine decision in action.
    #[test]
    fn reserved_family_status_is_unavailable() {
        let status = honest_status(true, false, false, false);
        assert_eq!(status, CapabilityStatus::Unavailable);
        let row = FamilyCoverage::new("workflow-bypass", status, "no sourced flows");
        let v = serde_json::to_value(&row).unwrap();
        assert_eq!(v["status"], "unavailable");
        assert_ne!(v["status"], "not_present");
    }

    /// The multistep coverage path uses the SAME shared impl as authvuln/bizlogic (ONE impl).
    #[test]
    fn multistep_uses_shared_honest_status_impl() {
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
