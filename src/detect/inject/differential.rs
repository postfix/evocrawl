//! Shared stability-baseline + three-way differential helper (INJ foundation, [RT:m5], v7.0).
//!
//! The FP-honest core the differential families (SQLi-boolean, NoSQLi — P43) compose. It wraps the
//! shipped IDOR machinery **verbatim** ([`crate::detect::idor::normalize`] +
//! [`crate::detect::idor::similarity`], the P16 UUID/epoch/csrf-normalizer + Jaccard) — no second
//! normalizer — so the noise-stripping contract is identical to the shipped same-object IDOR oracle.
//!
//! ## The contract (pitfall C2 — non-deterministic-baseline FP)
//!
//! A response differential is only trustworthy if the endpoint is STABLE. So:
//! 1. [`is_stable`]: the same request issued twice must be self-similar `≥ θ`. An endpoint whose two
//!    baselines already diverge (CSRF/nonce/timestamp/A-B noise the normalizer cannot strip) yields
//!    NO finding — the differential is meaningless there.
//! 2. [`three_way_differential`]: given a stable endpoint, a TRUE and a FALSE probe fire only when
//!    `sim(TRUE, FALSE) < θ` (the two branches genuinely differ) AND `sim(TRUE, baseline) ≥ θ` (the
//!    TRUE branch matches the benign baseline — i.e. TRUE is the "normal" response and FALSE is the
//!    perturbed one, the signature of a boolean-controllable query).

use crate::detect::idor::{normalize, similarity};

/// Default similarity threshold θ for the differential contract. Matches the IDOR same-object
/// confidence discipline: near-identical (post-normalization) responses score `≥ 0.9`.
pub const DEFAULT_THRESHOLD: f64 = 0.9;

/// Is the endpoint STABLE? The same request issued twice must be self-similar `≥ threshold` after
/// noise normalization. An unstable endpoint (`false`) must yield no differential finding (C2).
pub fn is_stable(baseline_a: &str, baseline_b: &str, threshold: f64) -> bool {
    similarity(baseline_a, baseline_b) >= threshold
}

/// The three-way differential test (C2-safe). Returns `true` only when the endpoint is stable AND the
/// TRUE/FALSE branches diverge AND the TRUE branch matches the benign baseline:
///
/// `is_stable(baseline_a, baseline_b) ∧ sim(TRUE, FALSE) < θ ∧ sim(TRUE, baseline_a) ≥ θ`.
///
/// The caller supplies the two stability baselines (same request twice) plus the TRUE/FALSE probe
/// responses. Composes [`is_stable`] so a noisy endpoint can never produce a differential.
pub fn three_way_differential(
    baseline_a: &str,
    baseline_b: &str,
    true_resp: &str,
    false_resp: &str,
    threshold: f64,
) -> bool {
    if !is_stable(baseline_a, baseline_b, threshold) {
        return false;
    }
    similarity(true_resp, false_resp) < threshold
        && similarity(true_resp, baseline_a) >= threshold
}

/// Convenience: the normalized form of a response (exposes the shared normalizer for callers that
/// want to compare/evidence the stripped body). Thin re-export of [`crate::detect::idor::normalize`].
pub fn normalized(s: &str) -> String {
    normalize(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(rows: &str) -> String {
        format!("<html><body><table>{rows}</table></body></html>")
    }

    /// A stable endpoint (identical bodies, or only nonce/epoch noise) is detected stable.
    #[test]
    fn stable_endpoint_is_stable() {
        let a = "user bob csrf=abc123 ts=1712345678901 balance 500";
        let b = "user bob csrf=zzz999 ts=1799999999999 balance 500";
        assert!(is_stable(a, b, DEFAULT_THRESHOLD), "nonce/epoch noise normalizes away");
    }

    /// A non-deterministic endpoint (genuinely different content each hit) is NOT stable → no finding.
    #[test]
    fn non_deterministic_endpoint_is_not_stable() {
        let a = page("<tr>alpha</tr><tr>bravo</tr><tr>charlie</tr>");
        let b = page("<tr>delta</tr><tr>echo</tr><tr>foxtrot</tr><tr>golf</tr><tr>hotel</tr>");
        assert!(!is_stable(&a, &b, DEFAULT_THRESHOLD));
        // And the three-way test refuses to fire on it, even with a divergent TRUE/FALSE.
        let t = page("<tr>alpha</tr>");
        let f = page("");
        assert!(
            !three_way_differential(&a, &b, &t, &f, DEFAULT_THRESHOLD),
            "unstable endpoint must never yield a differential (C2)"
        );
    }

    /// The signature of a boolean-controllable query: stable endpoint, TRUE ≈ baseline, FALSE differs.
    #[test]
    fn boolean_controllable_fires() {
        let baseline_a = page("<tr>id 1 alice</tr><tr>id 2 bob</tr><tr>id 3 carol</tr>");
        let baseline_b = page("<tr>id 1 alice</tr><tr>id 2 bob</tr><tr>id 3 carol</tr>");
        // AND 1=1 → same as baseline; AND 1=2 → empty result set.
        let true_resp = page("<tr>id 1 alice</tr><tr>id 2 bob</tr><tr>id 3 carol</tr>");
        let false_resp = page("");
        assert!(three_way_differential(
            &baseline_a,
            &baseline_b,
            &true_resp,
            &false_resp,
            DEFAULT_THRESHOLD
        ));
    }

    /// TRUE and FALSE both match the baseline (no boolean control) → no finding.
    #[test]
    fn no_control_does_not_fire() {
        let b = page("<tr>id 1 alice</tr><tr>id 2 bob</tr>");
        assert!(!three_way_differential(&b, &b, &b, &b, DEFAULT_THRESHOLD));
    }

    /// `normalized` exposes the SAME normalizer the shipped IDOR oracle uses (nonce/epoch stripped).
    #[test]
    fn normalized_reuses_idor_normalizer() {
        let n = normalized("csrf=abc123 ts=1712345678901");
        assert!(n.contains("TOKEN") && n.contains("TS"), "reuses idor::normalize: {n}");
    }
}
