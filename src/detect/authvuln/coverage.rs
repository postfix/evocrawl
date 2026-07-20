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
/// Thin delegate to the ONE shared impl [`crate::capability::honest_status`] (ADD + DELEGATE per
/// [FORK:honest-status-shared] / [RT:honest-status-not-in-capability]). Kept here so every existing
/// v9 call site (`super::coverage::honest_status`, the six families) resolves unchanged; the body
/// lives in `capability.rs` so v11 `bizlogic` can reuse it WITHOUT pulling `authvuln`.
pub fn honest_status(
    precondition_absent: bool,
    destructive_gated_off: bool,
    observational: bool,
    fired_hit: bool,
) -> CapabilityStatus {
    crate::capability::honest_status(
        precondition_absent,
        destructive_gated_off,
        observational,
        fired_hit,
    )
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

    /// [FORK:honest-status-shared] golden-output: the authvuln coverage rows are BYTE-IDENTICAL
    /// before/after the delegate to `capability::honest_status`. The serialized wire form of every
    /// canonical-status row is pinned here; if the delegate ever changed a status ⇒ wire label, this
    /// fails. (The status determines `as_str` ⇒ the JSON `status` field, so byte-identity of the row
    /// reduces to byte-identity of the status mapping, which the delegate preserves verbatim.)
    #[test]
    fn golden_honest_status_rows_byte_identical_after_delegate() {
        // (precondition_absent, destructive_gated_off, observational, fired_hit) → expected wire label.
        let cases: &[(bool, bool, bool, bool, &str)] = &[
            (true, true, true, true, "unavailable"),
            (false, true, true, true, "policy_blocked"),
            (false, false, true, true, "degraded"),
            (false, false, false, true, "supported"),
            (false, false, false, false, "not_observed"),
        ];
        for &(pa, dg, ob, fh, expected) in cases {
            let row = FamilyCoverage::new(
                "authvuln-family",
                honest_status(pa, dg, ob, fh),
                "golden pin",
            );
            let v = serde_json::to_value(&row).unwrap();
            assert_eq!(
                v["status"], expected,
                "delegate changed the wire label for ({pa},{dg},{ob},{fh}): got {} expected {expected}",
                v["status"],
            );
            // The shared impl MUST agree with the delegate (one impl, two call paths).
            assert_eq!(
                crate::capability::honest_status(pa, dg, ob, fh),
                honest_status(pa, dg, ob, fh),
                "delegate diverged from the shared capability::honest_status impl",
            );
        }
    }
}
