# Phase 67 — VERIFICATION

**Phase:** 67 — Numeric oracles (bounds + non-negative). **Verdict:** PASS.
Every acceptance criterion exercised; every gate green. All commands run from the work dir
`~/go/src/github.com/postfix/evocrawl` at HEAD after the P67 commits.

## Acceptance criteria (BIZLOGIC-04 + BIZLOGIC-05)

### BIZLOGIC-04 — numeric-bounds differential oracle ✓
- **Real differential oracle** (`src/detect/bizlogic/numeric_bounds.rs`): `candidates()` reads
  `surface.declared_invariants` (NumericBounds), matches to `RestOperation`s, resolves the field
  locus, computes the exact-integer boundary corpus; `run()` drives `differential_probe` (4 sends:
  2 stability baselines + 2 distinct breaches) through the EXISTING `Harness::inject` door.
- **4-way acceptance matrix + sentinel-asymmetry guard** (`probe.rs::differential_probe`): fire iff
  baseline behaves ∧ both breaches accepted ∧ distinct normalized responses; silence on
  rejected-both / error-both / coerced (accepted-both-identical) / unstable / asymmetric.
- **Exact-integer comparator** (i128 — exact for i64/u64; textual boundary probes; never f64).
- **Firing negative controls** (`tests/bizlogic_numeric_bounds.rs`, 5 tests):
  - `violating_endpoint_fires_tentative` — out-of-bounds accepted + sentinel-asymmetry ⇒ 1 Tentative
    finding (CWE-1284); **asserts exactly 4 probes sent** (2 baselines + 2 distinct breaches) ⇒ the
    4-way matrix was exercised, not just silence; coverage = Supported.
  - `enforcing_endpoint_is_silence_notobserved` — breach rejected ⇒ silence; **asserts ≥3 probes
    sent** (detector provably live); coverage = NotObserved.
  - `coercing_endpoint_is_silence_fp_guard` — both breaches accepted but identical ⇒ silence (the FP
    guard); coverage = NotObserved.
  - `no_sourced_invariant_is_unavailable` — empty surface ⇒ Unavailable.
  - `budget_exhaustion_caps_at_degraded` — 30 enforcing candidates exhaust the 64-probe partition ⇒
    Degraded/NotObserved (never silently dropped).

### BIZLOGIC-05 — non-negative exact-decimal oracle ✓
- **Real oracle** (`src/detect/bizlogic/non_negative.rs`): negative breach corpus compared via the
  hand-rolled `dec` module (sign/digits/scale; **never f64** — `0.1+0.2==0.3` exact in the property
  suite).
- **`dec` module + property suite** (`src/detect/bizlogic/dec.rs`, 14 tests): boundary values, scale
  mismatches, sign/digits/scale compare, hostile-input-never-panics, i64/u64-boundary strings.
- **Money-moving PolicyBlocked** (`[FLAG:money-blocked-by-default]`): money-MUTATING endpoint +
  SpecDerived ⇒ PolicyBlocked (no consent); declared = consent; GET fires read-safely.
- **Firing negative controls** (`tests/bizlogic_non_negative.rs`, 7 tests):
  - `get_violating_fires_tentative` — negative accepted on a GET non-negative field ⇒ Tentative;
    asserts 4 probes; Supported.
  - `get_enforcing_is_silence_notobserved` — negatives rejected ⇒ silence; NotObserved.
  - `money_moving_specderived_post_is_policy_blocked` — POST `/payment` + SpecDerived ⇒ PolicyBlocked
    (even with `--allow-destructive`); no probe; note names the consent rule.
  - `money_moving_declared_post_with_destructive_fires_degraded` — POST `/payment` + Declared +
    `--allow-destructive` ⇒ fires; persisting readback ⇒ Degraded (Low; effect witness; Firm deferred).
  - `money_moving_post_without_destructive_is_policy_blocked` — POST without `--allow-destructive` ⇒
    method-gated PolicyBlocked.
  - `get_on_money_path_fires_regardless` — GET `/payment` (read-safe) fires regardless of money-path.
  - `no_sourced_invariant_is_unavailable` — empty surface ⇒ Unavailable.
- **Net-free in-process fixtures** — all tests use `common::FixtureServer` (raw tokio TcpListener);
  zero real network.

### Witness ladder (`[FLAG:read-only-firm-bar]` resolved) ✓
- GET query-param probes ⇒ Tentative (acceptance-only; response-differential is the witness; no
  observe). POST body-field (declared + `--allow-destructive`) ⇒ `witness_budget`-rate-limited
  `observe` readback ⇒ Degraded (effect witness). **No Firm findings ship this phase** (Firm needs the
  destructive-gated persistence readback, v11.x). Recorded as a typed `gate_result` in CONTEXT.md.

## Gate results

| # | Gate | Command | Result |
|---|------|---------|--------|
| 1 | default cargo test | `cargo test` | **362 passed, 0 failed** (UNCHANGED from P66 — all P67 code is `#[cfg(feature="bizlogic")]`-gated) |
| 2 | bizlogic cargo test | `cargo test --features bizlogic` | **558 passed, 0 failed** (532 P66 + 26 delta: 14 dec + 5 numeric-bounds + 7 non-negative) |
| 3 | nm cfg-coverage 2/2 | `cargo test --test bizlogic_cfg_coverage` | **2/2 PASS** — default rlib has NONE of `["ReservedBizlogicDetector","FamilyPartition","NumericBoundsDetector","NonNegativeDetector"]`; `--features bizlogic` rlib contains all 4 |
| 4 | cargo-tree byte-identical | `cargo tree -e no-dev \| sha256sum` | **`a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34`** — byte-identical to P65/P66 HEAD (P67 adds no crate) |
| 5 | clippy == HEAD | `cargo clippy --features bizlogic` | **2 lints, both pre-existing** (`inject/budget.rs:56` mut, `sarif.rs:171` contains); **zero from P67 files** (`dec.rs`/`probe.rs`/`numeric_bounds.rs`/`non_negative.rs`) |
| 6 | sec_regression tripwire | `cargo test --features bizlogic --test sec_regression` (no test-bypass) | **8 passed, 0 failed** — `review03_send_monopoly_no_direct_reqwest_in_detect` scans `src/detect/**` (incl. `bizlogic/**`) and finds NO direct reqwest/.send outside `harness.rs` (the only token is the `_bizlogic_bypass_direct_send` negative control). Under `--features bizlogic,test-bypass` the tripwire FIRES (the control is detected) — proving the scanner is non-vacuous. |

## Send-monopoly invariants (re-verified)
- `grep -rnE 'reqwest|\.send\(|\.execute\(|\.upgrade\(|into_websocket' src/detect/bizlogic/` ⇒ only
  `mod.rs:48` (`_bizlogic_bypass_direct_send`, the test-bypass-gated negative control). **Zero real
  send tokens** in `dec.rs`/`probe.rs`/`numeric_bounds.rs`/`non_negative.rs`. Probes are value
  substitutions through the EXISTING `Harness::inject` door; witness readbacks through the EXISTING
  `Harness::observe` door.
- The bizlogic budget struct is SEPARATE from authvuln/inject/oast (P65 invariant holds); the probe +
  witness partitions are per-family (64 each), rate-limited at the call site.

## Honesty spine (re-verified)
- **Sourcing honesty (BIZLOGIC-08):** both oracles read ONLY from `surface.declared_invariants`
  (populated by P66's Declared|SpecDerived parser). No inferred invariants are probed (the
  `InvariantSource` enum has no inferred variant — type-level guard, unchanged).
- **Effect-witness honesty:** no Firm without a witness; acceptance-only ⇒ Tentative/Degraded; the
  sentinel-asymmetry guard kills the coerced/clamped FP; CWE-1284 only (**never CWE-840**).
- **Honest coverage:** every §9.3 status is reachable (Unavailable / PolicyBlocked / Degraded /
  Supported / NotObserved) and exercised by a test; never a false clean.

## Cleanup
- `target/cfg-cov-*` dirs removed post-gate (bloat prevention).
