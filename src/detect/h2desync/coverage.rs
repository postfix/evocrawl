//! v16.0 h2desync honest-coverage substrate (OUT-19 per-family ROWS / §9.3 honesty spine).
//!
//! Reuses the shipped [`crate::detect::inject::coverage::FamilyCoverage`] row + the §9.3
//! [`crate::capability::CapabilityStatus`] 7-status lattice VERBATIM (no new status — mirrors
//! `race::coverage`). The canonical honest-status decision lives in ONE shared impl at
//! [`crate::capability::honest_status`]; the reserved h2desync families use it directly.
//!
//! ## Why the two shipped families map status DIRECTLY (not via `honest_status`)
//!
//! `honest_status` yields only `Unavailable`/`PolicyBlocked`/`Degraded`/`Supported`/`NotObserved`.
//! The two well-formed read-safe discovery families are **identified but not execute/mutate-exercised**
//! — the honest §9.3 status is [`CapabilityStatus::DiscoveryOnly`] (red-team MINOR-3 pins the SINGLE
//! status for hidden-h2). `honest_status` cannot express that, so [`hidden_h2_status`] /
//! [`downgrade_status`] map the oracle outcome to `DiscoveryOnly` (surfaced) / `Degraded`
//! (inconclusive / legs-unobtained) / `NotObserved` (applicable, nothing surfaced — NEVER a false
//! clean, NEVER `not_present`).

pub use crate::capability::{honest_status, CapabilityStatus};
pub use crate::detect::inject::coverage::FamilyCoverage;

use super::downgrade::DowngradeVerdict;

/// The honest §9.3 status for the hidden-h2 discovery family (H2-03). A benign prior-knowledge probe
/// that surfaced an origin speaking h2 without advertising it is **identified, not
/// execute/mutate-exercised** ⇒ [`CapabilityStatus::DiscoveryOnly`] (MINOR-3 pins the single status).
/// Applicable but nothing surfaced (h1-only / no h2) ⇒ [`CapabilityStatus::NotObserved`] — never a
/// false clean, never `not_present`.
pub fn hidden_h2_status(surfaced: bool) -> CapabilityStatus {
    if surfaced {
        CapabilityStatus::DiscoveryOnly
    } else {
        CapabilityStatus::NotObserved
    }
}

/// The honest §9.3 status for the h2→h1 downgrade fingerprint family (H2DESYNC-01), from the pure
/// [`DowngradeVerdict`]. A clean h2-vs-h1 divergence surviving benign normalization is a
/// **fingerprint** (identified, not exercised) ⇒ [`CapabilityStatus::DiscoveryOnly`]. A divergence
/// only within benign-normalization / cross-backend noise, OR a pair whose two protocol legs could
/// not both be obtained, is honestly [`CapabilityStatus::Degraded`] (never a false clean). Both legs
/// obtained + no divergence ⇒ [`CapabilityStatus::NotObserved`].
pub fn downgrade_status(verdict: &DowngradeVerdict) -> CapabilityStatus {
    match verdict {
        DowngradeVerdict::Diverges => CapabilityStatus::DiscoveryOnly,
        DowngradeVerdict::Inconclusive | DowngradeVerdict::LegsUnobtained => {
            CapabilityStatus::Degraded
        }
        DowngradeVerdict::NotObserved => CapabilityStatus::NotObserved,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hidden_h2_surfaced_is_discovery_only() {
        assert_eq!(hidden_h2_status(true), CapabilityStatus::DiscoveryOnly);
        assert_eq!(hidden_h2_status(false), CapabilityStatus::NotObserved);
    }

    #[test]
    fn downgrade_verdict_maps_to_honest_status() {
        assert_eq!(
            downgrade_status(&DowngradeVerdict::Diverges),
            CapabilityStatus::DiscoveryOnly
        );
        assert_eq!(
            downgrade_status(&DowngradeVerdict::Inconclusive),
            CapabilityStatus::Degraded
        );
        assert_eq!(
            downgrade_status(&DowngradeVerdict::LegsUnobtained),
            CapabilityStatus::Degraded
        );
        assert_eq!(
            downgrade_status(&DowngradeVerdict::NotObserved),
            CapabilityStatus::NotObserved
        );
    }

    #[test]
    fn shipped_family_rows_never_render_not_present() {
        // The two well-formed families render an honest status that is present in the §9.3 table.
        for status in [hidden_h2_status(true), downgrade_status(&DowngradeVerdict::Diverges)] {
            let row = FamilyCoverage::new("hidden-h2", status, "surfaced");
            let v = serde_json::to_value(&row).unwrap();
            assert_eq!(v["status"], "discovery_only");
            assert_ne!(v["status"], "not_present");
        }
    }

    #[test]
    fn reserved_family_uses_shared_honest_status_unavailable() {
        // No sourced oracle for a reserved family ⇒ precondition absent ⇒ Unavailable (never clean).
        assert_eq!(
            honest_status(true, false, false, false),
            CapabilityStatus::Unavailable
        );
    }
}
