//! v20.0 Phase 112 — `w_dom` DOM-XSS fitness-loop-closure tests (DOMFIT-02). All
//! `#[cfg(feature = "dom-xss")]`-gated; NET-FREE and DETERMINISTIC (pure fitness math over synthetic
//! `SequenceOutcome{taint_flow_count:k}` — NO GA engine, NO RNG draw, NO network). This is the
//! byte-stable-default centerpiece proof (criterion 3), cloning the shape of `discover_fitness.rs`.
//!
//! `w_dom` is a NEW isolatable dimension appended at the END of `score()`'s let-`f` chain. It rewards
//! ONLY `SequenceOutcome::taint_flow_count` — the per-eval delta of NEW `Firm`-tier flows (flow +
//! execution on the same run). A `Tentative` flow-alone contributes zero because it never increments
//! the Firm delta upstream (`sidecar_executor::absorb`), so at the fitness layer the reward is a pure
//! linear function of the already-Firm-filtered count.

#![cfg(feature = "dom-xss")]

use evocrawl::evo::{Fitness, SequenceOutcome, WeightedFitness, Weights};

// ── Isolation helpers (RT-14 style: zero all other proxies to isolate w_dom) ─────────────────────

/// A `Weights` with only `w_dom` set (all other proxies zero) ⇒ the score is PURELY the DOM-XSS term.
/// Isolates `w_dom`. The `discover`-gated fields are cfg-attributed so this compiles under `dom-xss`
/// ALONE and under `dom-xss,discover`.
fn dom_only(w_dom: f64) -> Weights {
    Weights {
        w_submit: 0.0,
        w_fill: 0.0,
        w_surface: 0.0,
        w_state: 0.0,
        p_invalid: 0.0,
        #[cfg(feature = "discover")]
        w_discover: 0.0,
        #[cfg(feature = "discover")]
        w_novel_ops: 0.0,
        w_dom,
    }
}

/// The full v5-proxy weight table with an explicit `w_dom`, for the additive/ablation tests.
fn v5_plus_dom(w_dom: f64) -> Weights {
    Weights {
        w_submit: 10.0,
        w_fill: 5.0,
        w_surface: 20.0,
        w_state: 15.0,
        p_invalid: -2.0,
        #[cfg(feature = "discover")]
        w_discover: 0.0,
        #[cfg(feature = "discover")]
        w_novel_ops: 0.0,
        w_dom,
    }
}

// ── SC3a: w_dom rewards the Firm-flow delta, isolatable and exact ────────────────────────────────

/// A sequence surfacing `k` NEW Firm-tier flows scores exactly `k * w_dom` more than one that
/// surfaced none (identical other proxies, differing only in `taint_flow_count`). Swept over a panel
/// of `k` so the identity is not a single-point coincidence.
#[test]
fn w_dom_rewards_firm_flow_delta_exactly() {
    let w = 15.0;
    let f = WeightedFitness::new(dom_only(w));
    let none = SequenceOutcome::default();
    assert_eq!(f.score(&none), 0.0, "no Firm flows ⇒ zero DOM-XSS reward");
    for k in [0usize, 1, 2, 3, 5, 8] {
        let o = SequenceOutcome {
            taint_flow_count: k,
            ..Default::default()
        };
        assert_eq!(
            f.score(&o),
            (k as f64) * w,
            "score of k={k} Firm flows must be exactly k*w_dom"
        );
        assert_eq!(
            f.score(&o) - f.score(&none),
            (k as f64) * w,
            "delta over baseline must be exactly k*w_dom (k={k})"
        );
    }
}

/// SC3b (blind control): with `w_dom = 0` the `taint_flow_count` field contributes NOTHING, no matter
/// how many Firm flows — the isolatability property that makes the ablation delta attributable.
#[test]
fn w_dom_zero_is_blind_control() {
    let f = WeightedFitness::new(dom_only(0.0));
    let baseline = f.score(&SequenceOutcome::default());
    for k in [0usize, 1, 4, 9] {
        let o = SequenceOutcome {
            taint_flow_count: k,
            ..Default::default()
        };
        assert_eq!(
            f.score(&o),
            baseline,
            "w_dom=0 blind control: k={k} Firm flows must earn ZERO reward"
        );
    }
}

/// SC3c (additivity): with the full v5 proxy table, turning `w_dom` ON adds EXACTLY
/// `taint_flow_count * w_dom`, additive to and independent of the v5 proxies.
#[test]
fn w_dom_is_additive_to_v5_proxies() {
    let off = WeightedFitness::new(v5_plus_dom(0.0));
    let on = WeightedFitness::new(v5_plus_dom(15.0));
    let mixed = SequenceOutcome {
        filled: 2,
        new_surface: 1,
        state_novel: true,
        taint_flow_count: 3,
        ..Default::default()
    };
    // v5 score = 0(submit) + 2*5(fill) + 1*20(surface) + 15(state) + 0(invalid) = 45; w_dom OFF = 0.
    assert_eq!(off.score(&mixed), 45.0);
    // Turning w_dom ON adds exactly taint_flow_count * w_dom = 3 * 15 = 45.
    assert_eq!(on.score(&mixed) - off.score(&mixed), 3.0 * 15.0);
    assert_eq!(on.score(&mixed), 45.0 + 45.0);
}

// ── SC2 (P116): the SEPARATE gadget sub-term rewards gadget_flow_count, attributable + additive ────

/// v20.0 P116 (DOMFIT-01 completion, ✎RT-B1): a sequence surfacing `k` NEW per-candidate-confirmed
/// gadget executions scores exactly `k * w_dom` more than one that surfaced none — the gadget path
/// alone, over `SequenceOutcome{gadget_flow_count:k}` (identical other proxies). The SEPARATE
/// `gadget_flow_count` field carries the reward on its own let-f sub-term.
#[test]
fn w_dom_rewards_gadget_flow_delta_exactly() {
    let w = 15.0;
    let f = WeightedFitness::new(dom_only(w));
    let none = SequenceOutcome::default();
    assert_eq!(f.score(&none), 0.0, "no gadget executions ⇒ zero DOM-XSS reward");
    for k in [0usize, 1, 2, 3, 5, 8] {
        let o = SequenceOutcome {
            gadget_flow_count: k,
            ..Default::default()
        };
        assert_eq!(
            f.score(&o),
            (k as f64) * w,
            "score of k={k} gadget executions must be exactly k*w_dom (the gadget sub-term)"
        );
        assert_eq!(
            f.score(&o) - f.score(&none),
            (k as f64) * w,
            "gadget-path delta over baseline must be exactly k*w_dom (k={k})"
        );
    }
}

/// v20.0 P116 (✎RT-B1): the base (`taint_flow_count`) and gadget (`gadget_flow_count`) paths are
/// INDEPENDENT and additive — the total DOM contribution is `(j+k)*w_dom`, and zeroing EITHER field
/// removes EXACTLY its share. This is the attributability that keeps the gadget reward SEPARATE from
/// the coarse per-run base delta: the two are distinct fields feeding the same weight on distinct terms.
#[test]
fn w_dom_base_and_gadget_are_independent_and_additive() {
    let w = 15.0;
    let f = WeightedFitness::new(dom_only(w));
    for (j, k) in [(0usize, 0usize), (2, 0), (0, 3), (4, 5), (7, 1)] {
        let both = SequenceOutcome { taint_flow_count: j, gadget_flow_count: k, ..Default::default() };
        let base_only = SequenceOutcome { taint_flow_count: j, ..Default::default() };
        let gadget_only = SequenceOutcome { gadget_flow_count: k, ..Default::default() };
        assert_eq!(f.score(&both), ((j + k) as f64) * w, "total DOM contribution == (j+k)*w_dom");
        // Zeroing the gadget field removes exactly the gadget share (k*w_dom).
        assert_eq!(f.score(&both) - f.score(&base_only), (k as f64) * w, "gadget share is exactly k*w_dom (j={j},k={k})");
        // Zeroing the base field removes exactly the base share (j*w_dom).
        assert_eq!(f.score(&both) - f.score(&gadget_only), (j as f64) * w, "base share is exactly j*w_dom (j={j},k={k})");
    }
}

// ── SC3 (THE PRE-REGISTERED ABLATION, multi-reading gate) ─────────────────────────────────────────
//
// Protocol (PRE-REGISTERED here, BEFORE the assertion logic — ✎I-M6 / the byte-stable-default gate):
//   Population = a FIXED 8-seed panel. Each seed deterministically derives a synthetic
//   `SequenceOutcome` via PURE ARITHMETIC (NO RNG, NO network, NO GA engine): k := seed % 7 base
//   `Firm` marker flows (`taint_flow_count`) AND g := seed % 5 per-candidate-confirmed gadget
//   executions (`gadget_flow_count`, the SEPARATE P116 path), plus varied v5 proxies
//   (filled/new_surface/state_novel) so the outcome is non-trivial and distinct per seed. The ON
//   scorer uses the full v5 table with w_dom = W_DOM_ON; the OFF scorer (blind control) is IDENTICAL
//   but w_dom = 0. THRESHOLD 1 (total): for EVERY seed, on.score - off.score == (k+g) * W_DOM_ON
//   EXACTLY. THRESHOLD 2 (ATTRIBUTABILITY, ✎RT-B1): the gadget-only delta (base zeroed) == g*W_DOM_ON
//   and the base-only delta (gadget zeroed) == k*W_DOM_ON EXACTLY — the two paths are separately
//   attributable. Equality gates (closed-form identities: w_dom is a pure linear term over each
//   independently-counted field). Determinism: the same seed yields byte-identical scores across two
//   independent constructions. Above ⇒ PASS; any inequality on any seed ⇒ FAILS (w_dom not isolatable
//   / gadget reward not separable / default fitness perturbed).

const ABLATION_SEED_PANEL: [u64; 8] = [42, 7, 13, 99, 123, 256, 1000, 2024];
const W_DOM_ON: f64 = 15.0;

/// Pure, deterministic synthetic outcome for a seed (NO RNG). Returns `(outcome, k_base, g_gadget)`.
fn synthetic_outcome(seed: u64) -> (SequenceOutcome, usize, usize) {
    let k = (seed % 7) as usize;
    let g = (seed % 5) as usize;
    let o = SequenceOutcome {
        filled: (seed % 3) as usize,
        new_surface: (seed % 4) as usize,
        state_novel: seed.is_multiple_of(2),
        invalid: (seed % 2) as usize,
        taint_flow_count: k,
        gadget_flow_count: g,
        ..Default::default()
    };
    (o, k, g)
}

#[test]
fn ablation_on_minus_off_equals_k_plus_g_w_dom_multi_seed() {
    let on = WeightedFitness::new(v5_plus_dom(W_DOM_ON));
    let off = WeightedFitness::new(v5_plus_dom(0.0)); // blind control (w_dom = 0)
    for seed in ABLATION_SEED_PANEL {
        let (o, k, g) = synthetic_outcome(seed);
        let delta = on.score(&o) - off.score(&o);
        // The single reading per seed (printed for the pre-registered gate).
        eprintln!("[dom-ablation] seed={seed} k={k} g={g} on-off delta={delta} expected={}", ((k + g) as f64) * W_DOM_ON);
        assert_eq!(
            delta,
            ((k + g) as f64) * W_DOM_ON,
            "seed {seed}: ON-OFF delta must equal (k+g)*w_dom EXACTLY (base k={k} + gadget g={g})"
        );
    }
}

/// v20.0 P116 (✎RT-B1): the gadget contribution stays ATTRIBUTABLE — per seed, the gadget-only delta
/// (base `taint_flow_count` zeroed) == g*w_dom and the base-only delta (gadget zeroed) == k*w_dom
/// EXACTLY. Proves the gadget reward is on a path SEPARATE from the coarse `taint_flow_count` delta.
#[test]
fn ablation_gadget_contribution_is_attributable_per_seed() {
    let on = WeightedFitness::new(v5_plus_dom(W_DOM_ON));
    let off = WeightedFitness::new(v5_plus_dom(0.0));
    for seed in ABLATION_SEED_PANEL {
        let (o, k, g) = synthetic_outcome(seed);
        let gadget_only = SequenceOutcome { gadget_flow_count: g, ..o.clone() };
        let gadget_only = SequenceOutcome { taint_flow_count: 0, ..gadget_only };
        let base_only = SequenceOutcome { taint_flow_count: k, ..o.clone() };
        let base_only = SequenceOutcome { gadget_flow_count: 0, ..base_only };
        let gadget_delta = on.score(&gadget_only) - off.score(&gadget_only);
        let base_delta = on.score(&base_only) - off.score(&base_only);
        eprintln!("[dom-ablation-attr] seed={seed} gadget_delta={gadget_delta} (g={g}) base_delta={base_delta} (k={k})");
        assert_eq!(gadget_delta, (g as f64) * W_DOM_ON, "seed {seed}: gadget-only delta must equal g*w_dom EXACTLY (g={g})");
        assert_eq!(base_delta, (k as f64) * W_DOM_ON, "seed {seed}: base-only delta must equal k*w_dom EXACTLY (k={k})");
    }
}

/// The ablation is DETERMINISTIC: the same seed ⇒ byte-identical scores across two constructions.
#[test]
fn ablation_is_deterministic_per_seed() {
    for seed in ABLATION_SEED_PANEL {
        let (o1, _, _) = synthetic_outcome(seed);
        let (o2, _, _) = synthetic_outcome(seed);
        let f = WeightedFitness::new(v5_plus_dom(W_DOM_ON));
        assert_eq!(
            f.score(&o1),
            f.score(&o2),
            "seed {seed}: synthetic outcome + score must be deterministic"
        );
        assert_eq!(o1, o2, "seed {seed}: synthetic outcome must be byte-identical");
    }
}
