//! Five-proxy weighted fitness — the paper's linear sum `f = Σ oᵢ·wᵢ` over the black-box
//! observation vector [`SequenceOutcome`] (EVO-05, paper Eq. 1 §III-B-4).
//!
//! The five proxies (research §2c): `R_submit` (inferred — canary-echo primary), `R_fill`,
//! `R_surface`, `R_state`, and the `P_invalid` penalty. This module weights the RAW observations
//! the executor produces; it never reads the target DB/coverage (black-box only).
//!
//! Two load-bearing decisions:
//! - The weight table is **config-carried and tunable** (seeded [`super::EngineConfig`] threads it).
//! - The default weights **DOWN-WEIGHT the noisy submission proxy** below BOTH `w_surface` and
//!   `w_state` (RT:MAJOR-5): our `R_submit` is *inferred* and the noisiest signal, so surface +
//!   state exploration lead the search. The defaults do NOT mirror the paper's dominant `w1 = 40`.

use serde::{Deserialize, Serialize};

use super::execute::SequenceOutcome;

/// Tunable objective weights for the linear fitness sum (paper Eq. 1 shape).
///
/// Maps one weight onto each of the five proxies. Defaults intentionally set
/// `w_submit < w_surface` **and** `w_submit < w_state` (RT:MAJOR-5) — the inferred submission
/// proxy is the noisiest, so it never dominates the honest surface/state signals.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Weights {
    /// Reward for an **inferred** submission (R_submit; down-weighted here as the noisiest proxy).
    pub w_submit: f64,
    /// Reward per filled input (R_fill, paper w2).
    pub w_fill: f64,
    /// Reward per unit of new surface (R_surface — novel URLs/forms/endpoints; a primary driver).
    pub w_surface: f64,
    /// Reward for a novel response state (R_state — normalized-body novelty; a primary driver).
    pub w_state: f64,
    /// Penalty per invalid interaction (P_invalid, negative).
    pub p_invalid: f64,
    /// Reward per CALIBRATED discovery — a NEW isolatable dimension (FIT-01, RT-14; NOT a
    /// tightening of `w_surface`/`w_state`). Rewards only canary-echo-witnessed discovery
    /// (the calibration primary); a discovery claim without a witness ships Degraded (zero
    /// reward). Absent under `default` ⇒ the default `Weights` is byte-identical (5 fields).
    #[cfg(feature = "discover")]
    pub w_discover: f64,
    /// v19.0 UNDOC-02: reward per CONFIRMED undocumented operation/param/field — a NEW isolatable
    /// dimension steering the GA toward undocumented surface, consuming the P108/P109 oracle
    /// witnesses. Rewards ONLY `SequenceOutcome::confirmed_undoc_ops` (the FP-guarded oracle subset);
    /// an unconfirmed guessed probe (quarantined) contributes zero. Default 12.0 is BELOW
    /// `w_surface`(20) — the noisy-discovery fallback (surface exploration still leads) — and ABOVE
    /// `w_submit`(10) since a confirmed undocumented op is a high-value signal. Absent under `default`
    /// ⇒ the default `Weights` is byte-identical (5 fields).
    #[cfg(feature = "discover")]
    pub w_novel_ops: f64,
    /// v20.0 DOMFIT-02: reward per NEW `Firm`-tier client-side taint flow (flow + real JS execution on
    /// the SAME run) this eval surfaced — the flagship detection↔fitness loop closure. Honest steering
    /// intent: `w_dom` **reinforces execution-confirmed client-side-injectable lineages** so the GA
    /// revisits and elaborates them. Because v4 Firm-tiering is per-RUN (one executing XSS marks all
    /// co-occurring flows `Firm` — `sidecar_executor.rs:279-298`), run-level attribution is a DOCUMENTED
    /// CEILING. Rewards ONLY `SequenceOutcome::taint_flow_count` (the Firm-only delta; `Tentative`
    /// flow-alone contributes zero). v20.0 P116 (DOMFIT-01 completion, ✎RT-B1) additionally wires `w_dom`
    /// to the client-side GADGET families (DOM-clobbering P115 + prototype-pollution P116) via a SEPARATE
    /// `SequenceOutcome::gadget_flow_count` sub-term that rewards ONLY per-candidate-confirmed gadget
    /// executions — decoupled from this base `taint_flow_count` delta and from the per-run `xss_execution`.
    /// Absent under `default` ⇒ the default `Weights` is byte-identical (5 fields).
    #[cfg(feature = "dom-xss")]
    pub w_dom: f64,
}

impl Default for Weights {
    fn default() -> Self {
        // R_submit (10) is DELIBERATELY below BOTH w_surface (20) and w_state (15): our submission
        // proxy is *inferred* and the noisiest black-box signal, so surface + state exploration
        // lead the search (RT:MAJOR-5). NOT the paper's dominant w1 = 40.
        Self {
            w_submit: 10.0,
            w_fill: 5.0,
            w_surface: 20.0,
            w_state: 15.0,
            p_invalid: -2.0,
            // FIT-01 / RT-14: w_discover rewards calibrated discovery. Default 12.0 is BELOW
            // w_surface(20) — the calibration fallback: if discovery is uncalibrated/noisy,
            // surface exploration still leads (mirrors the v3 R_submit down-weighting). It is
            // ABOVE w_submit(10) since a calibrated new operation is a high-value signal.
            #[cfg(feature = "discover")]
            w_discover: 12.0,
            // UNDOC-02: w_novel_ops rewards CONFIRMED undocumented surface (the P108/P109 oracle
            // witnesses). 12.0 mirrors w_discover — below w_surface(20) so surface leads if noisy,
            // above w_submit(10) as a confirmed undocumented op is high-value.
            #[cfg(feature = "discover")]
            w_novel_ops: 12.0,
            // DOMFIT-02: w_dom rewards NEW Firm-tier client-side taint flows. Default 15.0 mirrors
            // w_state — a flow confirmed by real JS execution on the same run is a high-value
            // client-side signal. Absent under `default` ⇒ the default `Weights` is byte-identical.
            #[cfg(feature = "dom-xss")]
            w_dom: 15.0,
        }
    }
}

/// Scores a [`SequenceOutcome`] into a scalar fitness. A trait so Phase 16 can swap in the
/// real proxy-based scorer without touching the GA core. `Sync` so `&dyn Fitness` can be held
/// across an await inside a `Send` ESM task spawned on the coordinator's JoinSet (P17).
pub trait Fitness: Sync {
    /// The scalar fitness of an executed sequence's outcome.
    fn score(&self, outcome: &SequenceOutcome) -> f64;
}

/// The five-proxy weighted fitness: the paper's linear sum over the black-box observation vector.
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
    /// `f = w_submit·[R_submit?1] + w_fill·(filled+uploaded) + w_surface·new_surface +
    /// w_state·[state_novel?1] + p_invalid·invalid`, where `R_submit` is INFERRED from the
    /// submit-signal bag (canary-echo primary). The `R_fill` term folds the paper's w2 (filled)
    /// and w3 (uploaded files) under a single `w_fill` (paper w2≈w3; UPLOAD-03). `p_invalid` is
    /// negative, so its term subtracts. Under `discover`, a sixth term `w_discover·calibrated_ops`
    /// rewards CALIBRATED discovery (FIT-01, RT-14 — a canary-echo-witnessed new operation);
    /// a ghost-op (recovered but unwitnessed) ships Degraded: zero reward, no false Firm.
    fn score(&self, o: &SequenceOutcome) -> f64 {
        let w = &self.weights;
        let r_submit = if o.submit_signals.any() {
            w.w_submit
        } else {
            0.0
        };
        let r_state = if o.state_novel { w.w_state } else { 0.0 };
        let f = r_submit
            + ((o.filled + o.uploaded) as f64) * w.w_fill
            + (o.new_surface as f64) * w.w_surface
            + r_state
            + (o.invalid as f64) * w.p_invalid;
        // FIT-01 / RT-14: the isolatable discovery dimension. Rewards ONLY calibrated
        // discovery (calibrated_ops — the canary-echo-witnessed Firm subset of recovered_ops).
        // A ghost-op (recovered but unwitnessed) ships Degraded: calibrated_ops=0 ⇒ no reward.
        // The shadow line compiles to nothing under `default` ⇒ the v3 score is byte-identical
        // (no `mut`, no extra op — `let f = expr; f` is a trivial binding under `default`).
        #[cfg(feature = "discover")]
        let f = f + (o.calibrated_ops as f64) * w.w_discover;
        // UNDOC-02: the novel-undocumented-surface dimension, appended at the END of the let-f
        // rebind chain (✎I-M2/H2 — never `let mut f`). Rewards ONLY confirmed_undoc_ops (the
        // FP-guarded P108/P109 oracle subset); an unconfirmed guessed probe is quarantined
        // (confirmed_undoc_ops=0 ⇒ zero reward). Dead under `default` ⇒ shipped fitness unchanged.
        #[cfg(feature = "discover")]
        let f = f + (o.confirmed_undoc_ops as f64) * w.w_novel_ops;
        // v20.0 DOMFIT-02: the client-side DOM-XSS steering dimension, appended at the END of the
        // let-f rebind chain (v19-P110 pattern — never `let mut f`). Rewards ONLY taint_flow_count (the
        // Firm-only per-eval delta; a Tentative flow-alone contributes zero — ✎I-M1). Dead under
        // `default` ⇒ the shipped fitness is byte-identical.
        #[cfg(feature = "dom-xss")]
        let f = f + (o.taint_flow_count as f64) * w.w_dom;
        // v20.0 P116 (DOMFIT-01 completion, ✎RT-B1): the SEPARATE gadget sub-term, appended as its OWN
        // let-f rebind AFTER the base term. Rewards ONLY `gadget_flow_count` — the per-eval delta of
        // NEW per-candidate-confirmed gadget executions (clobbering P115 + prototype-pollution P116) —
        // on a path decoupled from `taint_flow_count`. A Tentative (reachability-only) gadget chain
        // never increments `gadget_flow_count`, so it earns zero here. Dead under `default` ⇒ the
        // shipped fitness is byte-identical.
        #[cfg(feature = "dom-xss")]
        let f = f + (o.gadget_flow_count as f64) * w.w_dom;
        f
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evo::execute::SubmitSignals;
    use crate::evo::gene::ElementRef;

    fn outcome(
        filled: usize,
        signals: SubmitSignals,
        new_surface: usize,
        state_novel: bool,
        invalid: usize,
    ) -> SequenceOutcome {
        SequenceOutcome {
            filled,
            uploaded: 0,
            submitted: signals.any(),
            submit_signals: signals,
            new_surface,
            state_novel,
            invalid,
            revealed: vec![ElementRef::new("x")],
            #[cfg(feature = "discover")]
            recovered_ops: 0,
            #[cfg(feature = "discover")]
            inferred_schemas: 0,
            #[cfg(feature = "discover")]
            correlated_links: Vec::new(),
            #[cfg(feature = "discover")]
            calibrated_ops: 0,
            #[cfg(feature = "discover")]
            novel_undoc_ops: 0,
            #[cfg(feature = "discover")]
            confirmed_undoc_ops: 0,
            #[cfg(feature = "dom-xss")]
            taint_flow_count: 0,
            #[cfg(feature = "dom-xss")]
            gadget_flow_count: 0,
        }
    }

    #[test]
    fn linear_sum_matches_weights() {
        let f = WeightedFitness::new(Weights {
            w_submit: 10.0,
            w_fill: 5.0,
            w_surface: 20.0,
            w_state: 15.0,
            p_invalid: -2.0,
            #[cfg(feature = "discover")]
            w_discover: 0.0,
            #[cfg(feature = "discover")]
            w_novel_ops: 0.0,
            #[cfg(feature = "dom-xss")]
            w_dom: 0.0,
        });
        let out = outcome(
            3,
            SubmitSignals {
                canary_echo: true,
                ..Default::default()
            }, // R_submit inferred
            2,
            true,
            1,
        );
        // 10 (submit) + 3*5 (fill) + 2*20 (surface) + 15 (state) - 1*2 (invalid) = 78
        assert_eq!(f.score(&out), 78.0);
    }

    #[test]
    fn default_weights_downweight_submission_vs_surface_and_state() {
        let w = Weights::default();
        assert!(
            w.w_submit < w.w_surface,
            "RT:MAJOR-5 — inferred submission proxy must be down-weighted vs surface"
        );
        assert!(
            w.w_submit < w.w_state,
            "RT:MAJOR-5 — inferred submission proxy must be down-weighted vs state"
        );
    }

    #[test]
    fn canary_echo_alone_fires_r_submit() {
        let f = WeightedFitness::new(Weights {
            w_submit: 10.0,
            w_fill: 0.0,
            w_surface: 0.0,
            w_state: 0.0,
            p_invalid: 0.0,
            #[cfg(feature = "discover")]
            w_discover: 0.0,
            #[cfg(feature = "discover")]
            w_novel_ops: 0.0,
            #[cfg(feature = "dom-xss")]
            w_dom: 0.0,
        });
        // Only the PRIMARY signal set → R_submit fires → exactly w_submit.
        let out = outcome(
            0,
            SubmitSignals {
                canary_echo: true,
                ..Default::default()
            },
            0,
            false,
            0,
        );
        assert_eq!(f.score(&out), 10.0);
        // No signal at all → R_submit does not fire.
        let none = outcome(0, SubmitSignals::default(), 0, false, 0);
        assert_eq!(f.score(&none), 0.0);
    }

    #[test]
    fn no_signal_scores_zero() {
        let f = WeightedFitness::default();
        assert_eq!(f.score(&SequenceOutcome::default()), 0.0);
    }

    #[test]
    fn uploaded_folds_into_r_fill_reusing_w_fill() {
        // Paper w3 (uploaded files) shares `w_fill` with w2 (filled) — no divergent constant.
        let f = WeightedFitness::new(Weights {
            w_submit: 0.0,
            w_fill: 5.0,
            w_surface: 0.0,
            w_state: 0.0,
            p_invalid: 0.0,
            #[cfg(feature = "discover")]
            w_discover: 0.0,
            #[cfg(feature = "discover")]
            w_novel_ops: 0.0,
            #[cfg(feature = "dom-xss")]
            w_dom: 0.0,
        });
        let both = SequenceOutcome {
            filled: 2,
            uploaded: 3,
            ..Default::default()
        };
        // (filled + uploaded) * w_fill = (2 + 3) * 5 = 25.
        assert_eq!(f.score(&both), 25.0);
        // Uploaded alone is still rewarded — w3 is genuinely restored, not a no-op.
        let up_only = SequenceOutcome {
            uploaded: 4,
            ..Default::default()
        };
        assert_eq!(f.score(&up_only), 20.0);
    }
}
