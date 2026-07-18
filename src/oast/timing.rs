//! Pinned time-based dose-response statistical contract (SQLI-02, CMDI-02, `[RT:M6]`).
//!
//! The milestone's #1 soundness risk (time-based oracles are FP-prone: network jitter, load) is
//! contained HERE as pure functions unit-tested on hand-built samples — the detector
//! (`src/detect/blind_time.rs`) only wires the harness + the injectable [`super::clock::Clock`] to
//! these. The contract SHAPE is fixed; the constants in [`TimingContract`] are tunable.
//!
//! ## The contract
//! 1. **jitter gate** — a baseline of ≥`min_baseline` round-trips establishes `j` = a robust upper
//!    quantile (p95). If `j` exceeds `max_jitter`, the target is too erratic ⇒ `Degraded` (never a
//!    default-Degraded; a quiet target is Firm-capable).
//! 2. **dose ladder** — `N1 = max(base_delay, jitter_mult·j)`, `N2 = 2·N1` (≥2 doses).
//! 3. **fire** iff, over **median-of-k** samples: both doses track their injected delay within
//!    `tolerance`, the response is **monotonic** (N2 measurably slower than N1), the **false control**
//!    stays at baseline (well below N1), and the doses sit above `j`.

use std::time::Duration;

/// The pinned time-based contract parameters (`[RT:M6]`). Shape fixed; values tunable.
#[derive(Debug, Clone, Copy)]
pub struct TimingContract {
    /// Minimum baseline samples to establish jitter (≥5).
    pub min_baseline: usize,
    /// Median-of-k sample count per dose (≥5).
    pub k: usize,
    /// N1 must exceed this multiple of measured jitter (dose ≫ jitter).
    pub jitter_mult: f64,
    /// Absolute floor for N1 (so a near-zero-jitter target still uses a meaningful delay).
    pub base_delay: Duration,
    /// Above this baseline jitter the target is too erratic to trust ⇒ `Degraded`.
    pub max_jitter: Duration,
    /// A measured dose "tracks" its injected delay if median ≥ `(1 - tolerance)·N`.
    pub tolerance: f64,
}

impl Default for TimingContract {
    fn default() -> Self {
        Self {
            min_baseline: 5,
            k: 5,
            jitter_mult: 8.0,
            base_delay: Duration::from_secs(2),
            max_jitter: Duration::from_secs(1),
            tolerance: 0.5,
        }
    }
}

/// The outcome of planning the dose ladder from a baseline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DosePlan {
    /// Baseline too small to establish jitter (should not happen in practice; honest guard).
    Unavailable,
    /// Baseline jitter above `max_jitter` — the target is too erratic to separate doses.
    Degraded,
    /// A usable ladder: measured `jitter`, and the two injected delays `n1` < `n2`.
    Ready {
        jitter: Duration,
        n1: Duration,
        n2: Duration,
    },
}

/// The verdict for one engine's dose measurements.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimingVerdict {
    /// Confirmed time-based injection (Firm).
    Fire,
    /// No time-based signal for this engine.
    NoFire,
}

/// The p-th percentile of `samples` (p in [0,100]), nearest-rank. Empty ⇒ zero.
pub fn percentile(samples: &[Duration], p: u32) -> Duration {
    if samples.is_empty() {
        return Duration::ZERO;
    }
    let mut s: Vec<Duration> = samples.to_vec();
    s.sort_unstable();
    let rank = ((p as usize * s.len()).div_ceil(100)).max(1); // 1-based nearest-rank
    s[rank.min(s.len()) - 1]
}

/// The median of `samples` (lower-median for even counts). Empty ⇒ zero.
pub fn median(samples: &[Duration]) -> Duration {
    if samples.is_empty() {
        return Duration::ZERO;
    }
    let mut s: Vec<Duration> = samples.to_vec();
    s.sort_unstable();
    s[(s.len() - 1) / 2]
}

/// Plan the dose ladder from a baseline (`[RT:M6]` steps 1–2).
pub fn plan_doses(baseline: &[Duration], c: &TimingContract) -> DosePlan {
    if baseline.len() < c.min_baseline {
        return DosePlan::Unavailable;
    }
    let jitter = percentile(baseline, 95);
    if jitter > c.max_jitter {
        return DosePlan::Degraded;
    }
    let jitter_based = jitter.mul_f64(c.jitter_mult);
    let n1 = jitter_based.max(c.base_delay);
    let n2 = n1 * 2;
    DosePlan::Ready { jitter, n1, n2 }
}

/// Decide FIRE/NoFire for one engine's dose + false-control measurements (`[RT:M6]` step 3).
///
/// FIRE iff (all): median(dose1) ≥ (1-tol)·n1 AND median(dose2) ≥ (1-tol)·n2 (tracks injected delay),
/// median(dose2) ≥ median(dose1) + n1/2 (monotonic dose-response), median(false) < n1/2 (the false
/// control does NOT delay — the injection controls the timing), and median(dose1) > jitter.
pub fn verdict(
    jitter: Duration,
    n1: Duration,
    n2: Duration,
    dose1: &[Duration],
    dose2: &[Duration],
    false_ctrl: &[Duration],
    c: &TimingContract,
) -> TimingVerdict {
    if dose1.len() < c.k || dose2.len() < c.k || false_ctrl.len() < c.k {
        return TimingVerdict::NoFire;
    }
    let m1 = median(dose1);
    let m2 = median(dose2);
    let mf = median(false_ctrl);

    let tracks1 = m1 >= n1.mul_f64(1.0 - c.tolerance);
    let tracks2 = m2 >= n2.mul_f64(1.0 - c.tolerance);
    let monotonic = m2 >= m1 + n1.mul_f64(0.5);
    let false_at_baseline = mf < n1.mul_f64(0.5);
    let above_jitter = m1 > jitter;

    if tracks1 && tracks2 && monotonic && false_at_baseline && above_jitter {
        TimingVerdict::Fire
    } else {
        TimingVerdict::NoFire
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ms(v: u64) -> Duration {
        Duration::from_millis(v)
    }
    fn secs(v: u64) -> Duration {
        Duration::from_secs(v)
    }

    #[test]
    fn percentile_and_median() {
        let s = [ms(10), ms(20), ms(30), ms(40), ms(100)];
        assert_eq!(median(&s), ms(30));
        assert_eq!(percentile(&s, 95), ms(100));
        assert_eq!(percentile(&s, 50), ms(30));
    }

    #[test]
    fn plan_unavailable_on_short_baseline() {
        let c = TimingContract::default();
        assert_eq!(plan_doses(&[ms(50); 3], &c), DosePlan::Unavailable);
    }

    #[test]
    fn plan_degraded_on_erratic_target() {
        let c = TimingContract::default();
        // p95 baseline ~2s > max_jitter 1s ⇒ Degraded.
        let noisy = [secs(2); 6];
        assert_eq!(plan_doses(&noisy, &c), DosePlan::Degraded);
    }

    #[test]
    fn plan_ready_on_quiet_target() {
        let c = TimingContract::default();
        let quiet = [ms(50); 6];
        match plan_doses(&quiet, &c) {
            DosePlan::Ready { n1, n2, .. } => {
                // jitter 50ms * 8 = 400ms < base_delay 2s ⇒ floor to 2s; n2 = 4s.
                assert_eq!(n1, secs(2));
                assert_eq!(n2, secs(4));
            }
            other => panic!("expected Ready, got {other:?}"),
        }
    }

    #[test]
    fn verdict_fires_on_clean_dose_response() {
        let c = TimingContract::default();
        let (j, n1, n2) = (ms(50), secs(2), secs(4));
        let dose1 = [secs(2); 5];
        let dose2 = [secs(4); 5];
        let false_ctrl = [ms(55); 5];
        assert_eq!(
            verdict(j, n1, n2, &dose1, &dose2, &false_ctrl, &c),
            TimingVerdict::Fire
        );
    }

    #[test]
    fn verdict_no_fire_on_uniform_latency() {
        let c = TimingContract::default();
        let (j, n1, n2) = (ms(50), secs(2), secs(4));
        // uniform-latency endpoint: every measurement ~baseline (the firing negative control).
        let flat = [ms(55); 5];
        assert_eq!(
            verdict(j, n1, n2, &flat, &flat, &flat, &c),
            TimingVerdict::NoFire
        );
    }

    #[test]
    fn verdict_no_fire_when_false_control_also_delays() {
        // A constant lag that affects the false control too is NOT injection-controlled ⇒ NoFire.
        let c = TimingContract::default();
        let (j, n1, n2) = (ms(50), secs(2), secs(4));
        let dose1 = [secs(2); 5];
        let dose2 = [secs(4); 5];
        let false_ctrl = [secs(2); 5]; // false control ALSO delays ⇒ not conditional
        assert_eq!(
            verdict(j, n1, n2, &dose1, &dose2, &false_ctrl, &c),
            TimingVerdict::NoFire
        );
    }

    #[test]
    fn verdict_no_fire_without_monotonic_response() {
        // Both doses delay the SAME amount (no dose-response) ⇒ NoFire (a fixed delay, not N-scaled).
        let c = TimingContract::default();
        let (j, n1, n2) = (ms(50), secs(2), secs(4));
        let flat_delay = [secs(2); 5];
        let false_ctrl = [ms(55); 5];
        assert_eq!(
            verdict(j, n1, n2, &flat_delay, &flat_delay, &false_ctrl, &c),
            TimingVerdict::NoFire
        );
    }
}
