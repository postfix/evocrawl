//! v9.0 canonical honest-coverage mapping (AUTHVULN-03, [RT:M5]).
//!
//! Reuses the shipped [`crate::detect::inject::coverage::FamilyCoverage`] row + the §9.3
//! [`CapabilityStatus`] lattice VERBATIM (no new enum, [RT:path]). This module owns the ONE canonical
//! status decision every v9 family threads, so "silence about a family" is never mistaken for "clean"
//! (§9.3: absence-of-evidence is a first-class status, never `NOT_PRESENT`).

pub use crate::detect::inject::coverage::FamilyCoverage;

use crate::capability::CapabilityStatus;

/// The canonical AUTHVULN-03 honest-status decision — identical across every v9 family AND OUT-12.
///
/// Precedence, most-informative gate first (test-enforced):
/// - `precondition_absent` (no configured auth flow for session-fixation; no reachable baseline token for
///   JWT forge; no JWKS for alg-confusion; no CORS-reflecting / state-changing surface) ⇒ `Unavailable`.
/// - `destructive_gated_off` (a confirm that would mutate state — active CSRF replay, mass-assignment
///   write, completed OAuth grant — blocked by the method+destructive gate) ⇒ `PolicyBlocked`.
/// - `observational` (partial / config-only signal: OAuth `state`/PKCE, reflection-only mass-assignment,
///   privilege-elevation session-fixation, CORS reflected-without-credentials) ⇒ `Degraded`.
/// - `fired_hit` (a probe fired and the oracle confirmed) ⇒ `Supported`.
/// - otherwise (applicable + fired, no hit) ⇒ `NotObserved` — NEVER conflated with "not present".
///
/// Never returns a status omitted from the table; never a false-clean.
pub fn honest_status(
    precondition_absent: bool,
    destructive_gated_off: bool,
    observational: bool,
    fired_hit: bool,
) -> CapabilityStatus {
    if precondition_absent {
        CapabilityStatus::Unavailable
    } else if destructive_gated_off {
        CapabilityStatus::PolicyBlocked
    } else if observational {
        CapabilityStatus::Degraded
    } else if fired_hit {
        CapabilityStatus::Supported
    } else {
        CapabilityStatus::NotObserved
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The canonical mapping honors the documented precedence exactly (AUTHVULN-03).
    #[test]
    fn canonical_mapping_precedence() {
        // precondition-absent dominates everything.
        assert_eq!(honest_status(true, true, true, true), CapabilityStatus::Unavailable);
        // destructive-gated-off next.
        assert_eq!(honest_status(false, true, true, true), CapabilityStatus::PolicyBlocked);
        // observational ceilings a "fired hit" at Degraded (config-only families never claim Supported).
        assert_eq!(honest_status(false, false, true, true), CapabilityStatus::Degraded);
        // a real confirmed hit.
        assert_eq!(honest_status(false, false, false, true), CapabilityStatus::Supported);
        // applicable + fired, no hit ⇒ NotObserved (never "not present").
        assert_eq!(honest_status(false, false, false, false), CapabilityStatus::NotObserved);
    }

    /// String discipline: NotObserved is DISTINCT from any "not present" string (§9.3 honesty).
    #[test]
    fn not_observed_never_reads_as_not_present() {
        let row = FamilyCoverage::new("cors", honest_status(false, false, false, false), "fired, no hit");
        let v = serde_json::to_value(&row).unwrap();
        assert_eq!(v["status"], "not_observed");
        assert_ne!(v["status"], "not_present");
        assert_ne!(v["status"], "notpresent");
        assert_eq!(v["family"], "cors");
    }

    /// Precondition-absent renders `unavailable` (a status IN the table), never an omitted/clean row.
    #[test]
    fn precondition_absent_renders_unavailable() {
        let row = FamilyCoverage::new(
            "session-fixation",
            honest_status(true, false, false, false),
            "no configured auth flow",
        );
        let v = serde_json::to_value(&row).unwrap();
        assert_eq!(v["status"], "unavailable");
    }
}
