//! Pure rapid-reset resilience contract (H2DESYNC-03, red-team MINOR-2). Mirrors `race::contract`:
//! the family's soundness risk (a resilience proxy is inherently FP-prone — LB fan-out, warm-up skew,
//! generic backpressure) is contained HERE as a PURE function unit-tested on hand-built outcome
//! vectors. The [`super::rapid_reset::RapidResetResilienceDetector`] only wires the harness burst +
//! baseline to [`rapid_reset_verdict`]; the contract SHAPE is fixed, the constants tunable.
//!
//! ## The contract (net-free, deterministic)
//! GOAWAY is NOT a directly-readable signal through reqwest (red-team MINOR-2) — it manifests only as
//! follow-up connection errors / latency climb. So the oracle keys ONLY on observable proxies:
//!
//! 1. **control** — an identical burst of *completed* requests (NO preceding reset storm). The
//!    discriminating negative control: a healthy origin behaves the same before and after a storm.
//! 2. **follow-up** — a completed burst issued AFTER the bounded reset storm.
//! 3. **fire** — [`RapidResetVerdict::Degraded`] iff the follow-up burst shows an ELEVATED connection
//!    error-rate over the control (`≥ error_rate_margin`) OR a latency climb (median `≥ control ×
//!    latency_ratio`). A noisy control (error-rate `> max_control_error_rate`) is inconclusive ⇒
//!    [`RapidResetVerdict::NotObserved`] (never a false positive on an already-flaky target). An empty
//!    burst ⇒ `NotObserved`.
//!
//! `Degraded` is the CEILING (an OBSERVATION, never a vuln confirmation): a bounded probe cannot
//! distinguish "vulnerable" from "healthy, under-pushed" — that is `Unavailable` (H2DESYNC-04).

/// One measured burst response reduced to the oracle signal. The detector maps a
/// `Result<HarnessResult, HarnessError>` + wall-clock elapsed to this AFTER the round-trip, so the
/// verdict is pure. The latency magnitude is compared as a RATIO (never asserted as absolute timing —
/// MI-3), so a fixed synthetic vector reproduces the verdict byte-identically.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbeOutcome {
    /// The completed send errored (transport failure / connection reset) — the rapid-reset proxy.
    pub errored: bool,
    /// Round-trip latency in milliseconds (a relative magnitude, never absolute-asserted).
    pub latency_ms: u64,
}

impl ProbeOutcome {
    /// Build a reduced burst outcome.
    pub fn new(errored: bool, latency_ms: u64) -> Self {
        Self { errored, latency_ms }
    }
}

/// The rapid-reset resilience verdict — a **distinct** enum (NEVER [`crate::detect::findings::
/// Confidence`]). `Degraded` is an OBSERVATION (the honest ceiling); `NotObserved` maps to "no finding
/// emitted" and is never conflated with "clean/healthy".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RapidResetVerdict {
    /// The follow-up burst degraded (elevated error-rate / latency climb) vs the control — an
    /// observational rapid-reset sensitivity signal. NEVER escalates to Supported.
    Degraded,
    /// No degradation observed (or inconclusive on a noisy baseline). `≠` clean.
    NotObserved,
}

/// The pinned rapid-reset contract parameters (H2DESYNC-03). Shape fixed; values tunable.
#[derive(Debug, Clone, Copy)]
pub struct RapidResetContract {
    /// Minimum ABSOLUTE increase in the follow-up error-rate over the control to count as elevated.
    pub error_rate_margin: f64,
    /// Minimum follow-up/control median-latency RATIO to count as a latency climb.
    pub latency_ratio: f64,
    /// A control error-rate above this is too noisy to discriminate ⇒ inconclusive (never a FP).
    pub max_control_error_rate: f64,
}

impl Default for RapidResetContract {
    fn default() -> Self {
        Self {
            // A follow-up burst must fail at ~a third more of its requests than the control to fire.
            error_rate_margin: 0.34,
            // …or its median latency must at least double the control's.
            latency_ratio: 2.0,
            // A control already failing more than a third of its requests can't discriminate.
            max_control_error_rate: 0.34,
        }
    }
}

/// The connection error-rate over a burst (`errored / total`). Empty ⇒ `0.0`.
fn error_rate(burst: &[ProbeOutcome]) -> f64 {
    if burst.is_empty() {
        return 0.0;
    }
    let errored = burst.iter().filter(|o| o.errored).count();
    errored as f64 / burst.len() as f64
}

/// The median latency over a burst (deterministic on a fixed vector). Empty ⇒ `0`.
fn median_latency(burst: &[ProbeOutcome]) -> u64 {
    if burst.is_empty() {
        return 0;
    }
    let mut lats: Vec<u64> = burst.iter().map(|o| o.latency_ms).collect();
    lats.sort_unstable();
    lats[lats.len() / 2]
}

impl RapidResetContract {
    /// The pure verdict over the follow-up vs control bursts (net-free, deterministic).
    pub fn verdict(
        &self,
        follow_up: &[ProbeOutcome],
        control: &[ProbeOutcome],
    ) -> RapidResetVerdict {
        if follow_up.is_empty() || control.is_empty() {
            return RapidResetVerdict::NotObserved;
        }
        let control_err = error_rate(control);
        // A noisy/unhealthy baseline cannot discriminate a rapid-reset effect ⇒ inconclusive, never FP.
        if control_err > self.max_control_error_rate {
            return RapidResetVerdict::NotObserved;
        }
        let follow_up_err = error_rate(follow_up);
        let err_elevated = follow_up_err - control_err >= self.error_rate_margin;

        let control_med = median_latency(control);
        let follow_up_med = median_latency(follow_up);
        let latency_climbed =
            control_med > 0 && follow_up_med as f64 >= control_med as f64 * self.latency_ratio;

        if err_elevated || latency_climbed {
            RapidResetVerdict::Degraded
        } else {
            RapidResetVerdict::NotObserved
        }
    }
}

/// The pure rapid-reset resilience verdict under the default contract (H2DESYNC-03). The detector
/// feeds the reduced follow-up + control burst outcomes here; module tests flip `Degraded`↔
/// `NotObserved` on synthetic vectors (the per-family firing negative control). Distinctive symbol name
/// so the nm cfg-coverage gate matches an h2probe-only symbol absent from the default rlib.
pub fn rapid_reset_verdict(
    follow_up: &[ProbeOutcome],
    control: &[ProbeOutcome],
) -> RapidResetVerdict {
    RapidResetContract::default().verdict(follow_up, control)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(latency_ms: u64) -> ProbeOutcome {
        ProbeOutcome::new(false, latency_ms)
    }
    fn err() -> ProbeOutcome {
        ProbeOutcome::new(true, 5)
    }

    #[test]
    fn elevated_follow_up_error_rate_fires_degraded() {
        // The follow-up burst errors on most streams; the control is clean ⇒ observational Degraded.
        let control = vec![ok(5), ok(5), ok(5), ok(5)];
        let follow_up = vec![err(), err(), err(), ok(5)];
        assert_eq!(
            rapid_reset_verdict(&follow_up, &control),
            RapidResetVerdict::Degraded
        );
    }

    #[test]
    fn latency_climb_fires_degraded() {
        // No new errors, but the follow-up median latency more than doubles the control ⇒ Degraded.
        let control = vec![ok(10), ok(10), ok(10)];
        let follow_up = vec![ok(30), ok(30), ok(30)];
        assert_eq!(
            rapid_reset_verdict(&follow_up, &control),
            RapidResetVerdict::Degraded
        );
    }

    #[test]
    fn identical_healthy_bursts_do_not_fire() {
        // The DISCRIMINATING negative control: an identical completed burst before and after the storm
        // ⇒ no elevation ⇒ NotObserved (proves the oracle does not false-fire on a healthy origin).
        let control = vec![ok(8), ok(8), ok(8), ok(8)];
        let follow_up = vec![ok(8), ok(9), ok(8), ok(7)];
        assert_eq!(
            rapid_reset_verdict(&follow_up, &control),
            RapidResetVerdict::NotObserved
        );
    }

    #[test]
    fn noisy_control_is_inconclusive_never_a_false_positive() {
        // The control itself already errors heavily (a flaky target) ⇒ inconclusive, NEVER a FP even
        // though the follow-up also errors heavily.
        let control = vec![err(), err(), err(), ok(5)];
        let follow_up = vec![err(), err(), err(), err()];
        assert_eq!(
            rapid_reset_verdict(&follow_up, &control),
            RapidResetVerdict::NotObserved
        );
    }

    #[test]
    fn empty_burst_is_not_observed() {
        assert_eq!(
            rapid_reset_verdict(&[], &[ok(5)]),
            RapidResetVerdict::NotObserved
        );
        assert_eq!(
            rapid_reset_verdict(&[ok(5)], &[]),
            RapidResetVerdict::NotObserved
        );
    }
}
