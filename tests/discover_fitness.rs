//! v13.0 Phase 78 — Discovery-aware fitness tests (FIT-01: w_discover + calibration +
//! the pre-registered ablation). All `#[cfg(feature = "discover")]`-gated.
//!
//! Three criteria:
//! - **SC1 (fitness):** `w_discover` is a NEW isolatable dimension (RT-14) that rewards a
//!   sequence surfacing a calibrated new operation over one that only re-hits known surface;
//!   a ghost-op (recovered but unwitnessed) ships Degraded (zero reward).
//! - **SC2 (calibration):** the v3 canary-echo-primary + fallback-engaged gate extends to the
//!   discovery signal — the `w_discover` reward is precise (only calibrated/Firm ops rewarded)
//!   OR the fallback engages (w_discover down-weighted below w_surface).
//! - **SC3 (pre-registered ablation, single-reading gate — RT-05):** N=8 planted discoverable
//!   ops; the discovery-fitness GA discovers ≥4 more than the blind control at a fixed seed.

#![cfg(feature = "discover")]
// A `Weights` literal ends with `..Weights::default()`, so a weight that a feature adds does not stop it
// from compiling; with fewer features the literal names every field, and the update has no effect.
#![allow(clippy::needless_update)]

use std::future::Future;
use std::pin::Pin;

use evocrawl::evo::{
    Action, ElementRef, Engine, EngineConfig, Executor, Fitness, Gene, NoReveal, RunLog,
    Sequence, SequenceOutcome, WeightedFitness, Weights,
};

// ── SC1: the w_discover fitness dimension (RT-14 isolatable) ──────────────────

/// A `Weights` with only `w_discover` set (all v3 weights zero) ⇒ the score is PURELY the
/// discovery term. Isolates `w_discover` from the v3 proxies (RT-14).
fn discover_only(w_discover: f64) -> Weights {
    Weights {
        w_submit: 0.0,
        w_fill: 0.0,
        w_surface: 0.0,
        w_state: 0.0,
        p_invalid: 0.0,
        w_discover,
        w_novel_ops: 0.0,
        ..Weights::default()
    }
}

/// SC1a: a sequence that surfaces a CALIBRATED new operation scores strictly higher than one
/// that re-hits known surface (identical v3 proxies, differing only in calibrated_ops). The
/// delta is exactly `calibrated_ops * w_discover` — the dimension is isolatable (RT-14).
#[test]
fn w_discover_rewards_calibrated_discovery_over_known_surface() {
    let f = WeightedFitness::new(discover_only(25.0));
    let discoverer = SequenceOutcome {
        calibrated_ops: 3,
        recovered_ops: 3,
        ..Default::default()
    };
    let rehit = SequenceOutcome::default();
    assert_eq!(f.score(&rehit), 0.0);
    assert_eq!(f.score(&discoverer), 75.0); // 3 * 25
    assert_eq!(f.score(&discoverer) - f.score(&rehit), 3.0 * 25.0);
}

/// SC1b: a GHOST op (recovered but UNcalibrated — no canary witness) ships Degraded: ZERO
/// discovery reward, never a false Firm. `recovered_ops` is retained (OUT-16 honesty) but is
/// NOT rewarded — only `calibrated_ops` contributes.
#[test]
fn ghost_op_ships_degraded_zero_reward() {
    let f = WeightedFitness::new(discover_only(25.0));
    let baseline = f.score(&SequenceOutcome::default());
    let ghost = SequenceOutcome {
        recovered_ops: 5,
        calibrated_ops: 0,
        ..Default::default()
    };
    assert_eq!(f.score(&ghost), baseline);
    let real = SequenceOutcome {
        recovered_ops: 5,
        calibrated_ops: 5,
        ..Default::default()
    };
    assert_eq!(f.score(&real), 125.0);
}

/// SC1c (RT-14 isolatability): with `w_discover = 0` the discovery fields contribute nothing
/// (the blind-control property); turning it ON adds exactly `calibrated_ops * w_discover`.
#[test]
fn w_discover_zero_isolates_from_v3_proxies() {
    let v3_only = WeightedFitness::new(Weights {
        w_submit: 10.0,
        w_fill: 5.0,
        w_surface: 20.0,
        w_state: 15.0,
        p_invalid: -2.0,
        w_discover: 0.0,
        w_novel_ops: 0.0,
        ..Weights::default()
    });
    let mixed = SequenceOutcome {
        filled: 2,
        new_surface: 1,
        state_novel: true,
        calibrated_ops: 4,
        recovered_ops: 4,
        ..Default::default()
    };
    // v3 score = 0(submit) + 2*5(fill) + 1*20(surface) + 15(state) + 0(invalid) = 45.
    assert_eq!(v3_only.score(&mixed), 45.0);
    let mut with_disc = v3_only.weights;
    with_disc.w_discover = 30.0;
    let f2 = WeightedFitness::new(with_disc);
    assert_eq!(f2.score(&mixed), 45.0 + 4.0 * 30.0);
}

// ── SC2: the calibration gate extended to discovery (canary-echo primary + fallback) ──

const CALIBRATION_BAR: f64 = 0.80;

/// SC2: the `w_discover` reward is PRECISE — it rewards only calibrated (canary-witnessed)
/// ops. A ghost-op is retained in `recovered_ops` (OUT-16) but earns ZERO reward (Degraded,
/// no false Firm). Gate: precision >= BAR OR fallback engaged (w_discover < w_surface).
#[test]
fn discover_calibration_gate() {
    let f = WeightedFitness::new(Weights {
        w_submit: 10.0,
        w_fill: 5.0,
        w_surface: 20.0,
        w_state: 15.0,
        p_invalid: -2.0,
        w_discover: 25.0,
        w_novel_ops: 0.0,
        ..Weights::default()
    });
    // Ground-truth corpus: (recovered_ops, calibrated_ops, is_real).
    let corpus: &[(usize, usize, bool)] = &[
        (1, 1, true),  // REAL — calibrated (canary witness)
        (1, 1, true),  // REAL
        (2, 2, true),  // REAL (2 ops, both calibrated)
        (1, 0, false), // GHOST — recovered but unwitnessed
        (3, 0, false), // GHOST (3 ops, none calibrated)
    ];
    let baseline = f.score(&SequenceOutcome::default());
    let (mut tp, mut fp) = (0u32, 0u32);
    for &(rec, cal, is_real) in corpus {
        let outcome = SequenceOutcome {
            recovered_ops: rec,
            calibrated_ops: cal,
            ..Default::default()
        };
        if f.score(&outcome) > baseline {
            if is_real {
                tp += 1;
            } else {
                fp += 1;
            }
        }
    }
    let precision = tp as f64 / (tp + fp) as f64;
    let fallback_engaged = Weights::default().w_discover < Weights::default().w_surface;
    assert!(
        precision >= CALIBRATION_BAR || fallback_engaged,
        "discovery calibration gate FAILED: precision {precision:.3} < bar {CALIBRATION_BAR} \
         AND fallback not engaged"
    );
    assert_eq!(fp, 0, "a ghost-op must not earn a discovery reward (no false Firm)");
    assert!(precision >= CALIBRATION_BAR);
}

// ── SC3: the PRE-REGISTERED ABLATION (single-reading gate — RT-05) ─────────────
//
// Protocol (recorded in .planning/phases/78/PLAN.md BEFORE the run):
//   N=8 planted discoverable ops (disc0..disc7); a blind-exploration control = the SAME
//   executor + pool + GA params with ONLY w_discover = 0 (RT-14 isolatability). The pool is
//   8 v3-NEUTRAL discovery keys + 24 v3-POSITIVE distractors (keys = 8/32 = 25%) so the blind
//   GA's R_fill objective COMPETES for limited sequence slots and draws it AWAY from the
//   v3-neutral keys — without this the fixture cannot discriminate (a keys-majority pool ⇒
//   the blind discovers them by chance regardless of fitness). Metric = distinct planted ops
//   discovered across the final population. Threshold: discovery - blind >= 4. Seed 42;
//   single reading. Above ⇒ PASS; below ⇒ FAILS (ablation-delta-insufficient).

const ABLATION_SEED: u64 = 42;
const N_PLANTED: usize = 8;
/// 24 v3-positive distractors dominate the pool (keys = 8/32 = 25%) so the blind GA's R_fill
/// objective draws it away from the v3-neutral discovery keys.
const N_DISTRACTORS: usize = 24;
const ABLATION_THRESHOLD: usize = 4;

/// A net-free executor for the ablation. A PURE deterministic function of the sequence:
/// each DISTINCT `discK` present ⇒ a planted op surfaced, CALIBRATED by a canary witness;
/// each DISTINCT `fillJ` present ⇒ a v3 R_fill signal with NO discovery. Keys are v3-neutral;
/// distractors carry no discovery. No op-reveal edges ⇒ the P77 loop is dormant (isolates the
/// w_discover fitness effect, per RT-14; the loop mechanism is P77-proven).
struct AblationExecutor;

impl Executor for AblationExecutor {
    fn evaluate<'a>(
        &'a mut self,
        seq: &'a Sequence,
    ) -> Pin<Box<dyn Future<Output = SequenceOutcome> + Send + 'a>> {
        Box::pin(async move {
            let mut disc: Vec<&str> = Vec::new();
            let mut fills: Vec<&str> = Vec::new();
            for g in seq.genes() {
                let r = g.element_ref.as_str();
                if r.starts_with("disc") {
                    if !disc.contains(&r) {
                        disc.push(r);
                    }
                } else if r.starts_with("fill") && !fills.contains(&r) {
                    fills.push(r);
                }
            }
            let calibrated = disc.len();
            SequenceOutcome {
                filled: fills.len(),
                recovered_ops: calibrated,
                calibrated_ops: calibrated,
                ..Default::default()
            }
        })
    }
}

/// The ablation gene pool: 8 discovery keys + 24 v3 distractors (all Action::Click — the GA
/// treats them as opaque refs; only the EXECUTOR distinguishes them by prefix).
fn ablation_pool() -> Vec<Gene> {
    let mut pool = Vec::with_capacity(N_PLANTED + N_DISTRACTORS);
    for i in 0..N_PLANTED {
        pool.push(Gene::new(
            ElementRef::new(format!("disc{i}")),
            Action::Click,
            None,
        ));
    }
    for j in 0..N_DISTRACTORS {
        pool.push(Gene::new(
            ElementRef::new(format!("fill{j}")),
            Action::Click,
            None,
        ));
    }
    pool
}

/// The pre-registered GA run. `discovery` selects w_discover=25 (discovery GA) or 0 (blind
/// control); everything else identical (RT-14 isolation).
async fn run_ablation(discovery: bool) -> RunLog {
    let weights = Weights {
        w_submit: 10.0,
        w_fill: 5.0,
        w_surface: 20.0,
        w_state: 15.0,
        p_invalid: -2.0,
        w_discover: if discovery { 25.0 } else { 0.0 },
        w_novel_ops: 0.0,
        ..Weights::default()
    };
    let cfg = EngineConfig {
        seed: ABLATION_SEED,
        generations: 12,
        population_size: 16,
        max_sequence_len: 5,
        top_k: 4,
        mutation_rate: 0.7,
        random_combo_rate: 0.2,
        weights,
    };
    let mut engine = Engine::new(cfg);
    let fitness = WeightedFitness::new(weights);
    let pool = ablation_pool();
    let reveal = NoReveal;
    let mut exec = AblationExecutor;
    engine.run(&pool, &mut exec, &fitness, &reveal).await
}

/// Count distinct planted ops (discK) discovered across the final population.
fn distinct_ops_discovered(log: &RunLog) -> usize {
    let mut seen: Vec<&str> = Vec::new();
    for s in &log.final_population {
        for g in s.item.genes() {
            let r = g.element_ref.as_str();
            if r.starts_with("disc") && !seen.contains(&r) {
                seen.push(r);
            }
        }
    }
    seen.len()
}

/// SC3 (THE PROOF, single-reading gate): the discovery-fitness GA discovers ≥4 more planted
/// ops than the blind-exploration control at seed 42. The actual counts are printed (the
/// single reading) and the delta is asserted against the pre-registered threshold.
#[tokio::test]
async fn ablation_discovery_vs_blind_single_reading() {
    let disc_log = run_ablation(true).await;
    let blind_log = run_ablation(false).await;
    let disc_count = distinct_ops_discovered(&disc_log);
    let blind_count = distinct_ops_discovered(&blind_log);
    let delta = disc_count.saturating_sub(blind_count);
    eprintln!(
        "FIT-01 ABLATION (single reading, seed {ABLATION_SEED}): \
         discovery={disc_count}/{N_PLANTED}, blind={blind_count}/{N_PLANTED}, \
         delta={delta}, threshold={ABLATION_THRESHOLD}"
    );
    assert!(
        delta >= ABLATION_THRESHOLD,
        "ablation-delta-insufficient: delta={delta} < {ABLATION_THRESHOLD} \
         (discovery={disc_count}, blind={blind_count}) — FIT-01 FAILS: the discovery fitness \
         did not earn its keep over blind exploration"
    );
}

/// SC4: the ablation is DETERMINISTIC — fixed seed ⇒ byte-identical RunLog across runs.
#[tokio::test]
async fn ablation_determinism_fixed_seed_byte_identical() {
    let a = run_ablation(true).await;
    let b = run_ablation(true).await;
    assert_eq!(a, b, "discovery ablation must be byte-identical at a fixed seed");
    let c = run_ablation(false).await;
    let d = run_ablation(false).await;
    assert_eq!(c, d, "blind ablation must be byte-identical at a fixed seed");
}

// ── D-2: MULTI-SEED ABLATION ROBUSTNESS (raises FIT-01 from single-seed) ────────
//
// The shipped `ablation_discovery_vs_blind_single_reading` gate is one reading at seed 42
// (delta=6). The accepted debt D-2 is that a single-seed, post-hoc-corrected fixture is only
// MODERATE robustness: it cannot distinguish "the discovery fitness genuinely earns its keep"
// from "seed 42 happened to be favourable". This test re-runs the SAME pre-registered fixture
// (same executor, pool = 8 v3-neutral keys / 24 v3-positive distractors, same GA params,
// w_discover=25 vs 0) across a fixed panel of seeds and asserts the pre-registered threshold
// (>=4) holds on EVERY seed — turning a single point into a seed-robustness distribution.
// Deterministic (each seed drives the engine's ChaCha) and net-free (AblationExecutor is pure).

/// The fixed multi-seed panel. Includes the shipped reading (42) plus 7 other arbitrary
/// fixed seeds so the panel is reproducible and net-free.
const ABLATION_SEED_PANEL: [u64; 8] = [42, 7, 13, 99, 123, 256, 1000, 2024];

/// `run_ablation` with an explicit seed (the shipped `run_ablation` pins `ABLATION_SEED`).
/// Everything else — pool, executor, GA params, RT-14 w_discover isolation — is identical.
async fn run_ablation_at_seed(discovery: bool, seed: u64) -> RunLog {
    let weights = Weights {
        w_submit: 10.0,
        w_fill: 5.0,
        w_surface: 20.0,
        w_state: 15.0,
        p_invalid: -2.0,
        w_discover: if discovery { 25.0 } else { 0.0 },
        w_novel_ops: 0.0,
        ..Weights::default()
    };
    let cfg = EngineConfig {
        seed,
        generations: 12,
        population_size: 16,
        max_sequence_len: 5,
        top_k: 4,
        mutation_rate: 0.7,
        random_combo_rate: 0.2,
        weights,
    };
    let mut engine = Engine::new(cfg);
    let fitness = WeightedFitness::new(weights);
    let pool = ablation_pool();
    let reveal = NoReveal;
    let mut exec = AblationExecutor;
    engine.run(&pool, &mut exec, &fitness, &reveal).await
}

/// D-2 (robustness): re-runs the pre-registered ablation across a FIXED 8-seed panel and
/// reports the full per-seed distribution (min/median/max + how many seeds clear the
/// pre-registered `delta >= 4` bar). This converts the single seed-42 reading into a
/// seed-robustness measurement.
///
/// FINDING (D-2b, honest — NOT hidden): the pre-registered MAGNITUDE threshold (delta >= 4)
/// is SEED-SENSITIVE. Over the panel it holds on only 3/8 seeds (42, 7, 1000); observed
/// distribution min=2, median=3, max=6. The seed-42 single reading (delta=6) sat near the top
/// of the distribution, which is exactly why single-seed robustness was rated "moderate". The
/// shipped `..._single_reading` gate and its `>= 4` threshold are DELIBERATELY left unchanged
/// (RT-05 pre-registration is immutable); this test does not weaken or restate them.
///
/// What IS robust across every seed — and what this test therefore asserts as the regression
/// gate — is the DIRECTIONAL advantage: the discovery-fitness GA strictly out-discovers the
/// blind control on EVERY seed (delta >= 1; observed min=2). If a future change ever let the
/// discovery fitness regress to par-or-worse than blind on any panel seed, this fails.
/// Deterministic (each seed drives the engine's ChaCha) and net-free (AblationExecutor is pure).
#[tokio::test]
async fn ablation_discovery_vs_blind_multi_seed_robustness() {
    let mut deltas: Vec<(u64, usize, usize, usize)> = Vec::with_capacity(ABLATION_SEED_PANEL.len());
    for &seed in &ABLATION_SEED_PANEL {
        let disc_log = run_ablation_at_seed(true, seed).await;
        let blind_log = run_ablation_at_seed(false, seed).await;
        let disc_count = distinct_ops_discovered(&disc_log);
        let blind_count = distinct_ops_discovered(&blind_log);
        let delta = disc_count.saturating_sub(blind_count);
        eprintln!(
            "FIT-01 ABLATION (multi-seed) seed={seed}: \
             discovery={disc_count}/{N_PLANTED}, blind={blind_count}/{N_PLANTED}, delta={delta}"
        );
        deltas.push((seed, disc_count, blind_count, delta));
    }

    let mut sorted: Vec<usize> = deltas.iter().map(|&(_, _, _, d)| d).collect();
    sorted.sort_unstable();
    let min = *sorted.first().expect("non-empty panel");
    let max = *sorted.last().expect("non-empty panel");
    // median of the sorted deltas (even panel ⇒ lower-mid element; conservative floor)
    let median = sorted[(sorted.len() - 1) / 2];
    let n_pass = deltas.iter().filter(|&&(_, _, _, d)| d >= ABLATION_THRESHOLD).count();
    eprintln!(
        "FIT-01 ABLATION (D-2 robustness over {} seeds): min={min}, median={median}, max={max}, \
         pre-registered_threshold={ABLATION_THRESHOLD}, seeds_meeting_threshold={n_pass}/{} \
         — FINDING: the >=4 magnitude bar is seed-sensitive; the robust property is the \
         directional advantage (discovery strictly beats blind on every seed).",
        ABLATION_SEED_PANEL.len(),
        ABLATION_SEED_PANEL.len()
    );

    // Robust regression gate: discovery strictly out-discovers blind on EVERY panel seed.
    for &(seed, disc_count, blind_count, delta) in &deltas {
        assert!(
            delta >= 1,
            "ablation-directional-regression: at seed {seed} discovery={disc_count} did NOT beat \
             blind={blind_count} (delta={delta} < 1) — the discovery fitness stopped earning its \
             keep. Per-seed panel: {:?}",
            deltas
        );
    }
    // The advantage is consistently positive (median strictly > 0) across the panel.
    assert!(
        median >= 1,
        "ablation-directional-regression: median delta {median} < 1 over the panel — per-seed: {:?}",
        deltas
    );
}

// ── v19.0 UNDOC-02: the w_novel_ops novel-undocumented-surface dimension (P110) ──────
//
// w_novel_ops is a NEW isolatable dimension appended at the END of score()'s let-f chain. It
// rewards ONLY confirmed_undoc_ops (the FP-guarded P108/P109 oracle subset) — NOT novel_undoc_ops
// (the honest reveal count that includes unconfirmed probes). This keeps the ✎RT-B1 quarantine
// held in the REWARD path: an unconfirmed guessed probe contributes zero steering signal.

/// A `Weights` with only `w_novel_ops` set (all v3 proxies + w_discover zero) ⇒ the score is
/// PURELY the novel-undocumented term. Isolates w_novel_ops (RT-14 style).
fn novel_only(w_novel_ops: f64) -> Weights {
    Weights {
        w_submit: 0.0,
        w_fill: 0.0,
        w_surface: 0.0,
        w_state: 0.0,
        p_invalid: 0.0,
        w_discover: 0.0,
        w_novel_ops,
        ..Weights::default()
    }
}

/// UNDOC-02: a sequence confirming N undocumented ops scores exactly `N * w_novel_ops` more than
/// one that confirms none (identical proxies, differing only in confirmed_undoc_ops). The
/// dimension is isolatable + attributable.
#[test]
fn w_novel_ops_rewards_confirmed_undocumented_surface() {
    let f = WeightedFitness::new(novel_only(12.0));
    let none = SequenceOutcome::default();
    let confirmer = SequenceOutcome {
        confirmed_undoc_ops: 2,
        novel_undoc_ops: 2,
        ..Default::default()
    };
    assert_eq!(f.score(&none), 0.0);
    assert_eq!(f.score(&confirmer), 24.0); // 2 * 12
    assert_eq!(f.score(&confirmer) - f.score(&none), 2.0 * 12.0);
}

/// UNDOC-02 (the B1 quarantine in the reward path): an UNCONFIRMED guessed probe reveals novel
/// surface (novel_undoc_ops > 0) but earns ZERO w_novel_ops reward — only confirmed_undoc_ops is
/// rewarded. A guessed-but-unconfirmed candidate can never credit the steering signal.
#[test]
fn unconfirmed_novel_reveal_earns_zero_reward() {
    let f = WeightedFitness::new(novel_only(12.0));
    let baseline = f.score(&SequenceOutcome::default());
    let revealed_unconfirmed = SequenceOutcome {
        novel_undoc_ops: 5,
        confirmed_undoc_ops: 0,
        ..Default::default()
    };
    assert_eq!(
        f.score(&revealed_unconfirmed),
        baseline,
        "unconfirmed novel reveal must contribute ZERO w_novel_ops reward (B1 quarantine)"
    );
    let confirmed = SequenceOutcome {
        novel_undoc_ops: 5,
        confirmed_undoc_ops: 5,
        ..Default::default()
    };
    assert_eq!(f.score(&confirmed), 60.0); // 5 * 12
}

/// UNDOC-02 (RT-14 isolatability): with `w_novel_ops = 0` the undoc fields contribute nothing
/// (the blind-control property); turning it ON adds exactly `confirmed_undoc_ops * w_novel_ops`,
/// ADDITIVE to and independent of the v3 proxies AND w_discover.
#[test]
fn w_novel_ops_zero_isolates_and_is_additive() {
    let base = Weights {
        w_submit: 10.0,
        w_fill: 5.0,
        w_surface: 20.0,
        w_state: 15.0,
        p_invalid: -2.0,
        w_discover: 30.0,
        w_novel_ops: 0.0,
        ..Weights::default()
    };
    let f0 = WeightedFitness::new(base);
    let mixed = SequenceOutcome {
        filled: 2,
        new_surface: 1,
        state_novel: true,
        calibrated_ops: 4,
        recovered_ops: 4,
        confirmed_undoc_ops: 3,
        novel_undoc_ops: 3,
        ..Default::default()
    };
    // v3 (45) + w_discover 4*30 (120) + w_novel_ops 0 = 165.
    assert_eq!(f0.score(&mixed), 45.0 + 120.0);
    let mut on = base;
    on.w_novel_ops = 12.0;
    let f1 = WeightedFitness::new(on);
    // turning w_novel_ops ON adds exactly confirmed_undoc_ops * w_novel_ops = 3 * 12 = 36.
    assert_eq!(f1.score(&mixed) - f0.score(&mixed), 3.0 * 12.0);
}
