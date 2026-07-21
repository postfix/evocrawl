# Phase 78 — QA Gate Verification (independent)

Independent QA re-verification + adversarial probing of discovery-aware fitness (FIT-01:
`w_discover` cfg-gated Weights dimension, calibration gate, pre-registered ablation). Verifier
role: `qa` / `anvil-adversarial-tester`. Re-verified at HEAD `3b688b9`.

## Re-verification evidence (real output)

- `cargo test` (default) → **370 passed; 0 failed**.
- `cargo test --features discover` (HEAD-equivalent, excluding a peer's uncommitted multi-seed
  test — see finding) → **529 passed; 0 failed**.
- `cargo tree -e no-dev | sha256sum` → `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34`
  (matches required keystone).
- Keystone `cargo test --features discover --test discover_fitness ablation_discovery_vs_blind_single_reading`
  → **1 passed; 0 failed**. The pre-registered single-seed (seed=42) ablation gives
  **discovery 8/8 vs blind 2/8, delta=6 ≥ threshold 4** — the RT-05 single-reading gate as shipped.
- `discover_fitness` (HEAD tests) → the 6 committed tests pass: `discover_calibration_gate`,
  `ghost_op_ships_degraded_zero_reward`, `w_discover_zero_isolates_from_v3_proxies`,
  `w_discover_rewards_calibrated_discovery_over_known_surface`, `ablation_discovery_vs_blind_single_reading`,
  `ablation_determinism_fixed_seed_byte_identical`.

## Adversarial invariant probes (real output)

- **Ghost-op ⇒ Degraded (no false Firm):** `ghost_op_ships_degraded_zero_reward` green — the
  calibrated-discovery term rewards ONLY canary-witnessed ops.
- **w_discover isolatable (RT-14):** `w_discover_zero_isolates_from_v3_proxies` green — setting the
  new dimension to zero reproduces v3 fitness exactly.
- **Determinism:** `ablation_determinism_fixed_seed_byte_identical` re-run **5/5** ok
  (byte-identical fitness at fixed seed).
- **Byte-unchanged default:** cargo-tree sha matches + cfg-coverage 2/2 + default 370/0.

## Finding — ablation-delta seed-sensitivity (robustness beyond the pre-registered bar)

```yaml
finding:
  id: p78-ablation-seed-sensitivity
  severity: medium
  status: open
  reported_by: qa
  subject: phase-78
  claim_under_test: "FIT-01 pre-registered ablation delta=6 (discovery 8/8 vs blind 2/8) >= threshold 4"
  verdict_impact: "does NOT invalidate the shipped P78 gate (single-seed RT-05 bar passes at delta=6); flags robustness limitation"
  evidence:
    - "A peer (AblationRobustnessV13) added an uncommitted multi-seed robustness test (tests/discover_fitness.rs:372 ablation_discovery_vs_blind_multi_seed_robustness) NOT present at HEAD (git show HEAD:tests/discover_fitness.rs has only single_reading + determinism)."
    - "Over 8 seeds [42,7,13,99,123,256,1000,2024]: per-seed delta = [6,5,3,2,2,2,5,3]; min=2, median=3, max=6; only 3/8 seeds meet the >=4 threshold."
    - "Direction is robust (discovery >= blind on ALL 8 seeds), but the >=4 MAGNITUDE is seed-sensitive; the pre-registered claim generalizes as 'discovery advantage present' not 'advantage >= 4 for arbitrary seed'."
  recommendation: "Either restate the FIT-01 ablation claim as a min-delta-over-seeds bound (e.g. min delta >= 2) or widen the ablation pool so the >=4 margin holds robustly; the single-seed pre-registered gate as shipped is honest but narrow."
```

## Records

```yaml
gate_result:
  record_author: qa
  accountable_owner: qa
  id: p78-qa-verification-v13
  kind: phase_verification
  gates_subject: phase_verification
  evaluator: qa
  verdict: pass
  status: accepted
  method:
    - "cargo test (default) => 370 passed; 0 failed"
    - "cargo test --features discover (HEAD-equiv) => 529 passed; 0 failed"
    - "cargo tree -e no-dev | sha256sum => a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34 (matches required keystone)"
    - "cargo test --features discover --test discover_fitness ablation_discovery_vs_blind_single_reading => 1 passed (delta=6, discovery 8/8 vs blind 2/8, seed=42)"
    - "all 6 HEAD discover_fitness tests pass (calibration gate, ghost-op Degraded, w_discover isolation/reward, single-reading ablation, determinism)"
```

```yaml
gate_result:
  record_author: anvil-adversarial-tester
  accountable_owner: qa
  id: p78-adversarial-v13
  kind: phase_verification
  gates_subject: phase-78
  evaluator: anvil-adversarial-tester
  verdict: pass
  status: accepted
  method:
    - "ghost-op no-false-Firm: ghost_op_ships_degraded_zero_reward green (rewards only canary-witnessed ops)"
    - "w_discover isolatable (RT-14): w_discover_zero_isolates_from_v3_proxies green (zero => v3 fitness exactly)"
    - "determinism: ablation_determinism_fixed_seed_byte_identical re-run 5/5 ok"
    - "adversarially extended the ablation to 8 seeds => delta min=2 median=3; direction robust but >=4 margin seed-sensitive (finding p78-ablation-seed-sensitivity)"
    - "byte-unchanged default: cargo-tree sha a7753795 + cfg-coverage 2/2 + default 370/0"
```
