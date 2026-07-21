# Phase 78 — CONTEXT (the verifiable contract)

```yaml
author: Phase78Runner
responsible: engineer
phase: 78
parent_artifacts:
  - .planning/ROADMAP.md           # Phase 78 entry (FIT-01; 4 success criteria)
  - .planning/REQUIREMENTS.md      # FIT-01 (w_discover + calibration + pre-registered ablation), locked #1/#7
  - .planning/phases/77/SUMMARY.md # the op-level loop FIRES (P77 ObservedOpRevealMap + Engine::run pass)
  - .planning/phases/77/VERIFICATION.md
phase_type: implementation
hard_bar: true
security_relevant: false
design_fork: false
```

## Goal (one sentence)

Make the GA **explore to discover** — not only to fuzz known surface — by adding a NEW
isolatable `w_discover` fitness dimension (RT-14) that rewards *calibrated* discovery, extending
the v3 calibration gate to the discovery signals, and proving the loop earns its keep with a
**pre-registered, single-reading ablation** (N=8 planted ops, ≥4 delta vs a blind control) —
all `#[cfg(feature="discover")]`-gated so the default build stays byte-unchanged.

## Resolved fork (do not relitigate)

**RT-14 — `w_discover` is a NEW Weights dimension, NOT a tightening of `w_surface`/`w_state`.**
The ablation's discriminating power depends on the dimension being isolatable: setting
`w_discover = 0` (the blind control) removes ONLY the discovery reward, leaving surface/state
exploration untouched. This is realized as a cfg-gated FIELD on `Weights`, absent under
`default` (byte-identical) and present under `discover`.

## What is ALREADY shipped (do not re-build)

- **P74** (`src/evo/execute.rs`): `SequenceOutcome` cfg-gated discovery fields — `recovered_ops`,
  `inferred_schemas`, `correlated_links` (`#[serde(default, skip_serializing_if)]`, RT-03).
- **P75** (`src/evo/discover.rs`): `normalize`/`correlate`/schema-aware `synthesize`.
- **P76** (`src/evo/discover.rs`): `discover_active` reachability (≥2-of-3 canary discriminator
  ⇒ `Confirmed`/`Probed`/`Unconfirmed`); `mint_discriminator_token` (run-scoped unguessable).
- **P77** (`src/evo/mod.rs` + `discover.rs`): the op-level loop FIRES — `ObservedOpRevealMap`
  + the cfg-gated `dependency_ordered_op` pass in `Engine::run` breeds consumer `Invoke` genes.
- **v3 calibration gate** (`tests/evo_calibration.rs::r_submit_calibration_gate`, EVO-05 /
  RT:MAJOR-4): runs the R_submit oracle across a 6-form ground-truth corpus, computes
  precision, asserts `precision >= BAR(0.80)` **OR** the fallback engages (R_submit
  down-weighted below w_surface + w_state — which the default `Weights` already provide).
  Canary-echo is the PRIMARY calibrated signal; `success_2xx` is the noisy Degraded signal.
- **v3 fitness** (`src/evo/fitness.rs`): `Weights { w_submit, w_fill, w_surface, w_state,
  p_invalid }`, `trait Fitness`, `WeightedFitness` (the linear sum `f = Σ oᵢ·wᵢ`).
- **§9.3 honest lattice** (`src/capability.rs`): `CapabilityStatus::{Supported,
  DiscoveryOnly, Degraded, PolicyBlocked, Unavailable, NotObserved, Unassessed}` — reused
  verbatim; "Firm" = `Supported`/a canary-witnessed claim; "Degraded" = a claim that cannot
  be calibrated (ships down-weighted/zero, never a false Firm).

## What P78 REALIZES (three additive, `#[cfg(feature="discover")]`-gated changes)

The default-build `Weights` / `WeightedFitness` / `Engine::run` are byte-unchanged (the cfg
blocks compile to nothing under `default`; the new field is absent ⇒ the struct is identical).

### Change 1 — `w_discover` (cfg-gated `Weights` field) + the calibrated-discovery fitness term

In `src/evo/fitness.rs`:

- Add a cfg-gated field to `Weights`:
  ```rust
  /// Reward per CALIBRATED discovery (FIT-01, RT-14 — a NEW dimension, NOT a tightening of
  /// w_surface/w_state). Rewards only canary-echo-witnessed ops (the calibration primary);
  /// a discovery claim without a witness ships Degraded (zero reward — no false Firm).
  #[cfg(feature = "discover")]
  pub w_discover: f64,
  ```
  The field is ABSENT under `default` ⇒ the default `Weights` struct is byte-identical (5
  fields, same derives). The `Default` impl adds `#[cfg(feature="discover")] w_discover: 12.0`
  (below `w_surface`(20) so surface exploration still leads if discovery is uncalibrated —
  the calibration fallback; above `w_submit`(10) since a calibrated new op is high-value).

- Add the fitness term inside `WeightedFitness::score`, in a `#[cfg(feature="discover")]`
  block (the default-build `score` computation is unchanged — the block compiles to nothing):
  ```rust
  #[cfg(feature = "discover")]
  {
      // FIT-01 / RT-14: w_discover rewards CALIBRATED discovery (canary-echo-witnessed ops).
      // A ghost-op (recovered_ops>0 but calibrated_ops=0) ships Degraded: zero reward.
      f += (o.calibrated_ops as f64) * w.w_discover;
  }
  ```
  Under `default` this block is absent ⇒ `score` returns the identical 5-proxy sum ⇒ the v3
  determinism corpus (RunLog) is byte-identical.

### Change 2 — `calibrated_ops` (cfg-gated `SequenceOutcome` field — the calibration primary)

In `src/evo/execute.rs`, add a cfg-gated field alongside the P74 discovery fields:
```rust
/// Count of discovery claims CALIBRATED by a canary-echo witness (FIT-01 calibration primary;
/// the Firm subset of `recovered_ops`). A ghost-op is counted in `recovered_ops` (retained
/// Unconfirmed for OUT-16) but NOT here ⇒ zero `w_discover` reward (Degraded, no false Firm).
#[cfg(feature = "discover")]
#[serde(default, skip_serializing_if = "usize_is_default")]
pub calibrated_ops: usize,
```
This is the calibration primary: the count of ops whose recovery is witnessed by a run-scoped
canary echo (the DISCOVER-03 ≥2-of-3 discriminator concept). `recovered_ops` stays the RAW
count (includes retained ghost-ops for honest OUT-16 reporting); `calibrated_ops` is the
fitness-relevant Firm count. The field is serde-skipped (RT-03) ⇒ absent under `default`.

### Change 3 — the v3 calibration gate EXTENDED to discovery signals (a test, RT-05)

A new calibration test (the discovery analog of `r_submit_calibration_gate`) that:
- Runs the discovery-fitness oracle across a ground-truth corpus of planted ops: REAL ops
  (calibrated_ops = recovered_ops — a canary witness confirms them) and GHOST ops
  (calibrated_ops = 0 despite recovered_ops > 0 — no witness, a false positive).
- Computes the **precision** of the discovery reward: of the ops the fitness rewards at full
  `w_discover`, how many are REAL (TP) vs GHOST (FP). A ghost-op rewarded at full weight
  would be a false Firm.
- Asserts EITHER `precision >= BAR` (only calibrated/Firm ops rewarded) **OR** the fallback
  engages (`w_discover` down-weighted below `w_surface` + `w_state`, which the default
  `Weights` provide). A discovery claim that CANNOT be calibrated ships Degraded (zero
  reward) — never a false Firm. This is the canary-echo-primary + fallback-engaged shape,
  extended from R_submit to the discovery signal.

## Success criteria (observable, falsifiable) — copied from ROADMAP

1. **FIT-01 (fitness):** `w_discover` is a NEW cfg-gated `Weights` dimension (RT-14 isolatable;
   NOT a tightening of w_surface/w_state); config-carried, tunable, seeded-deterministic
   (EVO-03). The fitness demonstrably rewards a sequence that surfaces a new operation over
   one that only re-hits known surface (a unit test: equal v3 proxies, one with
   calibrated_ops>0 ⇒ strictly higher fitness).
2. **FIT-01 (calibration):** the v3 calibration gate extends to discovery — a discovery claim
   that cannot be calibrated (calibrated_ops=0 despite recovered_ops>0) ships Degraded (zero
   `w_discover` reward, no false Firm). The calibration test measures precision + asserts the
   bar-or-fallback.
3. **FIT-01 (pre-registered ablation, single-reading gate — RT-05):** on a deterministic
   fixture with **N=8** planted discoverable operations, the discovery-fitness GA discovers
   **≥4 more** than the blind-exploration control at a fixed seed. **Above ⇒ PASS; below ⇒
   FAILS** with a typed `ablation-delta-insufficient` gap. Single reading.
4. **Determinism** over the new fitness path (fixed seed ⇒ byte-identical RunLog).

## Locked constraints (verified this phase)

1. **Byte-unchanged default (NON-NEGOTIABLE):** the `Weights` struct edit is cfg-gated so the
   default-build `Weights` is byte-identical (5 fields, same derives). The `calibrated_ops`
   field + the `w_discover` term are `#[cfg(feature="discover")]`-gated. `cargo tree -e no-dev`
   default sha256 stays `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34`;
   nm cfg-coverage 2/2 (markers +1 P78 symbol); default `cargo test` stays 369; the v3
   determinism corpus stays byte-identical.
2. **Determinism:** seeded ChaCha; the ablation is deterministic (fixed seed ⇒ reproducible
   delta). The fitness term is a pure function of the outcome ⇒ no RNG advance.
3. **Single-reading gate:** the ablation threshold (≥4) is pre-registered BEFORE the official
   run; the result is pass OR fail, not a "documented finding".

## Block condition

If the fitness math is unsound (the term perturbs the default codegen / breaks the v3
determinism corpus), or the ablation fixture cannot be built deterministically (the delta is
non-reproducible across runs at the same seed), return `verdict: blocked` with the specific
obstacle + what was tried. A sub-threshold delta is NOT a block — it is `gaps_found`.

## Recorded decisions

- **None new** beyond RT-14 (w_discover NEW dimension, already resolved at milestone-intent).
  The calibration design reuses the shipped v3 canary-echo-primary + fallback-engaged shape,
  extended to the discovery signal — no new honesty machinery.
