# Phase 78 — Code Review Gate

Independent code review of **discovery-aware fitness** (FIT-01, RT-14): the `w_discover` weight
dimension + `calibrated_ops` calibration primary. Reviewer role: `anvil-code-reviewer`.

## Scope reviewed

- `src/evo/fitness.rs` — `Weights.w_discover` (cfg-gated field + Default), `WeightedFitness::score`.
- `src/evo/execute.rs:64-76` — `SequenceOutcome.calibrated_ops` (cfg-gated field + serde skip).

## Findings

- **cfg-gating correct; default byte-identical.** `w_discover` and `calibrated_ops` are both
  `#[cfg(feature="discover")]`; the default `Weights` stays 5 fields. `score` uses the shadow
  binding `let f = <5-term expr>; … #[cfg(discover)] let f = f + o.calibrated_ops * w.w_discover; f`
  — under `default` this is a trivial `let f = expr; f` binding (no `mut`, no extra op), so the v3
  score is byte-identical. Verified `cargo check` (default) EXIT=0. The SUMMARY records the byte
  sha `a7753795…` / cfg-coverage 2/2.
- **Calibration honesty is real, not cosmetic.** The fitness term reads ONLY `calibrated_ops`
  (the canary-echo-witnessed Firm subset), NOT `recovered_ops`. A ghost-op is counted in
  `recovered_ops` (retained for OUT-16) but contributes `calibrated_ops=0` ⇒ zero `w_discover`
  reward ⇒ no false Firm. This correctly wires the honesty axis into selection pressure.
- **Weight ordering is defensible.** Default `w_discover=12.0` sits below `w_surface(20)` (so
  uncalibrated/noisy discovery cannot dominate surface exploration — the calibration fallback)
  and above `w_submit(10)` (a calibrated new op is high-value). Matches the pre-registered
  ablation delta=6 (disc 8/8 vs blind 2/8) ≥ 4 in the SUMMARY.
- **No panics / arithmetic hazards.** All casts are `usize as f64` (widening, lossless for
  realistic counts); no division, no unwrap. Test helpers set `w_discover:0.0` so the pre-existing
  v3 score assertions are unaffected. `cargo check --features discover` EXIT=0.

No material defects. The discovery fitness dimension is isolatable, honest, and default-neutral.

## Records

```yaml
gate_result:
  record_author: anvil-code-reviewer
  accountable_owner: engineer
  id: p78-codereview-v13
  kind: implementation_gate
  gates_subject: phase-78
  evaluator: anvil-code-reviewer
  verdict: pass
  status: accepted
  no_material_findings: true
  method:
    - "read src/evo/fitness.rs (Weights.w_discover cfg-gated field/Default; WeightedFitness::score shadow-binding)"
    - "confirmed score reads ONLY calibrated_ops (Firm subset), not recovered_ops => ghost-op = 0 reward (no false Firm)"
    - "verified default Weights stays 5 fields; shadow `let f = expr; f` byte-identical under default (SUMMARY sha a7753795, cfg-cov 2/2)"
    - "read src/evo/execute.rs:64-76 SequenceOutcome.calibrated_ops (cfg-gated + serde skip_serializing_if)"
    - "cargo check (default) EXIT=0; cargo check --features discover EXIT=0"
```
