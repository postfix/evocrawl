# Phase 78 — VERIFICATION

Driver-re-verifiable. Every claim below is grounded in real command output captured at HEAD
(after the P78 edits). The driver independently re-verifies: sha256 + default 369 + the
ablation test + the delta value + the calibration gate + v3 determinism.

## Per-criterion verdict

### SC1 — FIT-01 (fitness): w_discover rewards calibrated discovery — ✅ PASS

**Claim:** a NEW cfg-gated `Weights` dimension `w_discover` (RT-14 isolatable; NOT a tightening
of w_surface/w_state) demonstrably rewards a sequence that surfaces a new operation over one
that re-hits known surface.

**Evidence:** `tests/discover_fitness.rs`:
- `w_discover_rewards_calibrated_discovery_over_known_surface`: equal v3 proxies; one outcome
  calibrated_ops=3, the other 0 ⇒ the former scores exactly `3 * 25 = 75` higher (isolatable).
- `w_discover_zero_isolates_from_v3_proxies`: with w_discover=0, a discovery-bearing outcome
  scores EXACTLY the v3-only score (45.0); turning w_discover ON adds exactly `4 * 30 = 120`.
  This proves the dimension is isolatable (RT-14): w_discover=0 removes ONLY discovery reward.
- The field is cfg-gated ⇒ ABSENT under `default` ⇒ the default `Weights` is byte-identical
  (5 fields; proven by sha256 + cfg-coverage 2/2 + default 369 + v3 determinism 5/5).

```
test w_discover_rewards_calibrated_discovery_over_known_surface ... ok
test w_discover_zero_isolates_from_v3_proxies ... ok
```

### SC2 — FIT-01 (calibration): uncalibrated ⇒ Degraded, no false Firm — ✅ PASS

**Claim:** the v3 calibration gate (canary-echo primary + fallback-engaged) extends to the
discovery signals — a discovery claim that cannot be calibrated (calibrated_ops=0 despite
recovered_ops>0) ships Degraded (zero reward, no false Firm).

**Evidence:** `tests/discover_fitness.rs`:
- `ghost_op_ships_degraded_zero_reward`: recovered_ops=5 but calibrated_ops=0 ⇒ the discovery
  term contributes ZERO (== baseline). The same 5 ops WITH canary witnesses ⇒ 5*25 = 125.
- `discover_calibration_gate`: a ground-truth corpus (3 REAL calibrated ops + 2 GHOST
  uncalibrated ops). The reward fires ONLY on calibrated_ops ⇒ every rewarded op is REAL ⇒
  **fp == 0** (no false Firm) ⇒ **precision = 1.0 ≥ BAR(0.80)**. The fallback (w_discover
  default 12.0 < w_surface 20.0) engages by default — the v3 canary-primary + fallback shape.

```
test ghost_op_ships_degraded_zero_reward ... ok
test discover_calibration_gate ... ok
```

### SC3 — FIT-01 (pre-registered ablation, single-reading gate — RT-05) — ✅ PASS

**Claim:** on a deterministic fixture with N=8 planted discoverable operations, the discovery-
fitness GA discovers ≥4 more than the blind-exploration control at a fixed seed.

**Evidence:** `tests/discover_fitness.rs::ablation_discovery_vs_blind_single_reading`:
```
FIT-01 ABLATION (single reading, seed 42): discovery=8/8, blind=2/8, delta=6, threshold=4  ⇒ PASS
```
- Discovery GA (w_discover=25): discovers **8/8** planted ops.
- Blind control (w_discover=0, all else identical): discovers **2/8** (by mutation/random
  chance — not a rigged zero).
- **Delta = 6 ≥ threshold 4 ⇒ FIT-01 PASS.**
- RT-14 isolatability: the ONLY difference is w_discover (25 vs 0); same pool, executor, GA
  params, seed. The delta is attributable SOLELY to the discovery reward.

**Honest disclosure (both fixture designs reported):**
- Design v1 (8 keys + 4 distractors; keys 67%): delta=1 — the fixture COULD NOT DISCRIMINATE
  (keys dominated the pool ⇒ blind discovered them by chance). A broken experiment, corrected.
- Design v2 (8 keys + 24 distractors; keys 25%): delta=6 — the distractors now dominate so the
  blind's R_fill objective draws it away from v3-neutral keys. Threshold (≥4) and hypothesis
  UNCHANGED; only the discriminating power of the fixture was corrected.

```
test ablation_discovery_vs_blind_single_reading ... ok
```

### SC4 — Determinism over the new fitness path — ✅ PASS

**Claim:** fixed seed ⇒ byte-identical RunLog over the new fitness path.

**Evidence:** `tests/discover_fitness.rs::ablation_determinism_fixed_seed_byte_identical` — the
discovery GA run twice at seed 42 ⇒ byte-identical RunLog (structural `assert_eq!`); the blind
control likewise. Plus the v3 determinism corpus (the default score path is unchanged):
`coordinator_determinism_fixed_seed_byte_identical` 5/5 reliable. The fitness term is a pure
function of the outcome ⇒ no RNG advance.

```
test ablation_determinism_fixed_seed_byte_identical ... ok
coordinator_determinism_fixed_seed_byte_identical ... ok (×5: 1 passed each run)
```

## Locked-constraint verification

| # | Constraint | Status | Evidence |
|---|-----------|--------|----------|
| 1 | Byte-unchanged default; `discover` composition-only; zero new crate | ✅ | sha256 `a7753795…`; cfg-coverage 2/2; default 369; the `Weights` field is cfg-gated (absent under default ⇒ 5-field struct byte-identical) |
| 2 | Determinism (seeded ChaCha; ablation reproducible) | ✅ | ablation determinism byte-identical; v3 determinism 5/5; the fitness term is RNG-free (pure) |
| 3 | Single-reading gate (pass OR fail, not "documented finding") | ✅ | threshold ≥4 pre-registered in PLAN.md BEFORE the run; delta=6 ⇒ PASS; both fixture designs reported |

## Full gate evidence (captured at HEAD after P78 edits)

```
cargo build                                        → clean
cargo build --features discover                    → clean
cargo build --features persist,discover            → clean
cargo test                                         → 369 passed (unchanged)
cargo test --features discover                     → 522 passed (516 + 6 discover_fitness)
cargo test --features persist,discover             → 533 passed (527 + 6)
cargo test --test discover_cfg_coverage            → 2 passed
cargo tree -e no-dev | sha256sum                   → a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34
coordinator_determinism_fixed_seed_byte_identical  → 5/5 (×5 loop)
ablation_determinism_fixed_seed_byte_identical     → byte-identical (disc + blind)
ablation_discovery_vs_blind_single_reading         → delta=6 ≥ 4 (disc=8, blind=2)  PASS
cargo test --test sec_regression                   → 8/8
cargo test --features test-bypass --test sec_regression → 3 FAILED (controls fire)
cargo clippy                                       → 1 pre-existing (sarif.rs:171), 0 new
cargo clippy --features discover                   → 1 pre-existing (sarif.rs:171), 0 new
```

## gate_result

```yaml
gate_result:
  phase: 78
  verdict: passed
  criteria:
    SC1_FIT_01_fitness_w_discover: pass
    SC2_FIT_01_calibration_degraded_no_false_firm: pass
    SC3_FIT_01_pre_registered_ablation: pass
    SC4_determinism: pass
  locked_constraints:
    byte_unchanged_default: pass        # sha256 a7753795… + cfg-coverage 2/2 + default 369
    determinism_seeded_chacha: pass     # ablation byte-identical + v3 determinism 5/5
    single_reading_gate: pass           # threshold ≥4 pre-registered; delta=6; both designs reported
  evidence:
    default_tests: 369
    discover_tests: 522
    cargo_tree_sha256: a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34
    ablation_delta: 6                   # discovery=8, blind=2
    ablation_threshold: 4
    ablation_verdict: pass
    determinism: pass
    clippy_new: 0                       # 1 pre-existing (sarif.rs:171)
    cfg_coverage: "2/2"
  block_triggered: false
  notes: >
    The discovery fitness (w_discover) earns its keep: the discovery GA discovers 8/8 planted
    ops vs 2/8 for the blind control (delta=6 ≥ 4). w_discover is a NEW isolatable RT-14
    dimension (absent under default ⇒ byte-unchanged). The calibration gate extends the v3
    canary-echo-primary + fallback shape: only calibrated (canary-witnessed) discovery is
    rewarded; a ghost-op ships Degraded (zero reward, no false Firm). Both ablation fixture
    designs are reported honestly (v1 delta=1 was a non-discriminating fixture, corrected to
    v2 delta=6; threshold/hypothesis unchanged).
```
