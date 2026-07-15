//! Fitness skeleton — a seeded, tunable weight table over a [`SequenceOutcome`] (EVO-01).
//!
//! The paper's fitness is a linear sum `f = Σ oᵢ·wᵢ` (Eq. 1, §III-B-4). Phase 14 ships that
//! *shape* over the stub outcome's counts — **no real black-box proxy signals yet**; the five
//! proxies (`R_submit`/`R_fill`/`R_surface`/`R_state`/`P_invalid`) land in Phase 16.
//!
//! Two decisions are recorded now so they are fixed before proxies exist:
//! - The weight table is **config-carried and tunable** (seeded engine config threads it).
//! - The default weights **down-weight the noisy submission signal** relative to the surface
//!   signal (`w_submit` < `w_surface`), per the roadmap red-team (RT:MAJOR-5) — the defaults
//!   do NOT blindly mirror the paper's `w1 = 40`.

use serde::{Deserialize, Serialize};

use super::execute::SequenceOutcome;

/// Tunable objective weights for the linear fitness sum (paper Eq. 1 shape).
///
/// Phase-14 placeholders mapped onto the stub outcome; Phase 16 re-maps them onto the real
/// proxies. Defaults intentionally set `w_submit < w_surface` (RT:MAJOR-5).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Weights {
    /// Reward for an inferred submission (paper w1; down-weighted here as the noisiest proxy).
    pub w_submit: f64,
    /// Reward per applied gene / filled input (paper w2).
    pub w_fill: f64,
    /// Reward per revealed element / new surface (paper's exploration goal; the primary driver).
    pub w_surface: f64,
    /// Penalty per invalid interaction (paper w5, negative).
    pub p_invalid: f64,
}

impl Default for Weights {
    fn default() -> Self {
        // form(submit) ratio is DELIBERATELY not the paper's dominant 40: our submission
        // proxy is the noisiest black-box signal, so surface exploration leads (RT:MAJOR-5).
        Self {
            w_submit: 10.0,
            w_fill: 5.0,
            w_surface: 20.0,
            p_invalid: -2.0,
        }
    }
}

/// Scores a [`SequenceOutcome`] into a scalar fitness. A trait so Phase 16 can swap in the
/// real proxy-based scorer without touching the GA core.
pub trait Fitness {
    /// The scalar fitness of an executed sequence's outcome.
    fn score(&self, outcome: &SequenceOutcome) -> f64;
}

/// The Phase-14 weight-table fitness: the paper's linear sum over the stub outcome's counts.
#[derive(Debug, Clone, Copy, Default)]
pub struct WeightedFitness {
    /// The active weight table.
    pub weights: Weights,
}

impl WeightedFitness {
    /// Build a scorer from a weight table.
    pub fn new(weights: Weights) -> Self {
        Self { weights }
    }
}

impl Fitness for WeightedFitness {
    fn score(&self, o: &SequenceOutcome) -> f64 {
        let w = &self.weights;
        let submit = if o.submitted { w.w_submit } else { 0.0 };
        submit
            + (o.applied_genes as f64) * w.w_fill
            + (o.revealed.len() as f64) * w.w_surface
            + (o.invalid_genes as f64) * w.p_invalid
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evo::gene::ElementRef;

    #[test]
    fn linear_sum_matches_weights() {
        let f = WeightedFitness::new(Weights {
            w_submit: 10.0,
            w_fill: 5.0,
            w_surface: 20.0,
            p_invalid: -2.0,
        });
        let out = SequenceOutcome {
            applied_genes: 3,
            submitted: true,
            revealed: vec![ElementRef::new("x"), ElementRef::new("y")],
            invalid_genes: 1,
        };
        // 10 (submit) + 3*5 (fill) + 2*20 (surface) - 1*2 (invalid) = 63
        assert_eq!(f.score(&out), 63.0);
    }

    #[test]
    fn default_weights_downweight_submission_vs_surface() {
        let w = Weights::default();
        assert!(
            w.w_submit < w.w_surface,
            "RT:MAJOR-5 — submission proxy must be down-weighted vs surface"
        );
    }

    #[test]
    fn no_signal_scores_zero() {
        let f = WeightedFitness::default();
        assert_eq!(f.score(&SequenceOutcome::default()), 0.0);
    }
}
