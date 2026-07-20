# Phase 67 — SUMMARY (Numeric oracles — bounds + non-negative)

**Requirements:** BIZLOGIC-04, BIZLOGIC-05. **Verdict:** PASS — both oracles delivered with REAL
differential code + firing negative controls (probe counts + 4-way matrix asserted); every gate green.

## What shipped

### A. `dec` exact-decimal module (`src/detect/bizlogic/dec.rs`, BIZLOGIC-05) — NEVER f64
- `Dec { neg, digits: Vec<u8> (BE), scale: u32 }` — the exact value `(-1)^neg × digits × 10^(-scale)`.
  `parse` (handles `-0`/`.5`/`5.`/trailing-zero stripping; rejects hostile input without panic),
  `cmp_exact` (sign → aligned-magnitude compare), `add` (grade-school, scale-aligned),
  `is_negative`/`is_zero`/`to_canonical_string`/`from_i64`. **Zero f64** anywhere. 14-test property
  suite: `0.1+0.2==0.3` (exact, the canonical f64 failure), i64/u64-boundary strings, scale
  mismatches, sign/zero, hostile-input-never-panics. `[RT:dec-precision-bridge]`: declared invariants
  exact to authoring text; spec-derived f64-floor documented (handled by the oracle, not here).

### B. Probe engine (`src/detect/bizlogic/probe.rs`) — the 4-way matrix + sentinel-asymmetry guard
- `differential_probe(harness, candidate, spec, spend_probe)` — the FP-guarded differential: two
  stability baselines (`inject/differential.rs::is_stable` — the v7 C2 noise guard) + two DISTINCT
  out-of-bounds breach sentinels, classified by the **4-way acceptance matrix + sentinel-asymmetry**:
  - **Fire iff** baseline behaves (accepted + stable) ∧ breach-A accepted ∧ breach-B accepted ∧
    `normalized(breach_A) != normalized(breach_B)` (the field is effective, not coerced/clamped).
  - **Silence** on rejected-both / error-both / accepted-both-without-sentinel-asymmetry (coerced) /
    unstable baseline / asymmetric breach acceptance — the classic business-logic FP guard.
- `ProbeOutcome { Violation(Box<…>), Silence, PolicyBlocked, BudgetExhausted, Error }`. Probes are
  value substitutions through the EXISTING `Harness::inject` door — **NO new send token** (verified
  by sec_regression). `LocusKind::{Query, Body}` — Query is type-correct; Body is consistent-string-
  encoding (strict servers reject both ⇒ honest silence). `ProbeSpec` carried via a detector-side
  `Mutex<HashMap>` side-channel (mass-assignment's `seen`-set precedent; the surface is not in `run`).

### C. BIZLOGIC-04 — `numeric_bounds.rs` (CWE-1284, exact-integer)
- `NumericBoundsDetector`: `candidates()` reads `surface.declared_invariants` (NumericBounds),
  matches each to a `RestOperation`, resolves the field locus (query param → Query; body field →
  Body), computes the **exact-integer boundary corpus** (i128 arithmetic — exact for any i64/u64
  bound; serialized to text; never f64): in-bounds = midpoint/min/max; breach-A = `max+1`/`min-1`;
  breach-B = `max+1000`/`min-1000`. `run()` calls `differential_probe` → Tentative finding on Violation
  (acceptance-only; Firm deferred — `[FLAG:read-only-firm-bar]`). `family_coverage()`: honest_status
  (Unavailable / PolicyBlocked / Degraded-budget-cap / Supported / NotObserved).

### D. BIZLOGIC-05 — `non_negative.rs` (CWE-1284, exact-decimal `dec` + money-moving PolicyBlocked)
- `NonNegativeDetector`: `candidates()` reads NonNegative invariants; **`[FLAG:money-blocked-by-
  default]`** — a SPEC-DERIVED non-negative on a money-MUTATING endpoint (`/checkout`/`/payment`/
  `/transfer`/`/refund` + POST/PUT/PATCH/DELETE) ⇒ PolicyBlocked (no consent; a declaration IS the
  opt-in); a GET (read-safe) fires unconditionally (GET is not a money-movement). Boundary corpus is
  `dec`-verified negatives (`-1` + DISTINCT `-0.01`; zero-decimal-currency-honest `0` baseline).
- `run()`: `differential_probe` → GET ⇒ Tentative; POST (declared + `--allow-destructive`) ⇒ spend
  `witness_budget` + `Harness::observe` readback ⇒ Degraded (effect witness; Firm deferred). Mutating
  without `--allow-destructive` ⇒ method-gate `PolicyBlocked`.

### E. Reserved pruning + registration + nm markers
- `reserved.rs`: dropped `numeric-bounds` + `non-negative` from the reserved set (now real oracles);
  added `FAMILY_NUMERIC_BOUNDS`/`FAMILY_NON_NEGATIVE`/`FAMILY_ENUM_ROLE`/`FAMILY_CROSS_FIELD` consts;
  `reserved_detectors()` now returns only `enum-role` + `cross-field` (P68). Updated tests (2 reserved).
- `main.rs`: registers `NumericBoundsDetector` + `NonNegativeDetector` BEFORE the reserved loop
  (4 families total: 2 real + 2 reserved).
- `tests/bizlogic_cfg_coverage.rs`: `BIZLOGIC_MARKERS` extended to `["ReservedBizlogicDetector",
  "FamilyPartition", "NumericBoundsDetector", "NonNegativeDetector"]` — the nm gate proves the new
  symbols are bizlogic-only (absent in the default rlib, present under `--features bizlogic`).

## Verification (every gate exercised — see VERIFICATION.md)

| # | Gate | Result |
|---|------|--------|
| 1 | `cargo test` (default) green @ 362 baseline | **PASS** — 362 (UNCHANGED; all P67 code is bizlogic-gated) |
| 2 | `cargo test --features bizlogic` green | **PASS** — 558 (532 P66 + 26 delta: 14 dec + 5 numeric-bounds + 7 non-negative) |
| 3 | nm cfg-coverage 2/2 (default clean; `--features bizlogic` non-vacuous) | **PASS** — 4 markers, default rlib clean, bizlogic rlib present |
| 4 | `cargo tree -e no-dev` before==after sha256 | **PASS** — `a7753795…` byte-identical to P66 HEAD |
| 5 | clippy == HEAD baseline (zero new) | **PASS** — 2 lints, both pre-existing (inject/budget.rs:56, sarif.rs:171); zero from P67 files |
| 6 | sec_regression path-aware tripwire | **PASS** — `review03_send_monopoly_…` passes WITHOUT test-bypass (no direct reqwest in `bizlogic/**` outside the `_bizlogic_bypass_direct_send` control); FIRES under test-bypass (the control is detected) |

## Notes / residuals
- **No new crate, no new Harness door, no new reqwest/.send token** — all re-verified (sec_regression
  scan of `src/detect/bizlogic/**` finds only the negative control; probes ride the EXISTING
  `inject` door).
- **Firm findings deferred to v11.x** — every numeric-bounds/non-negative finding is Tentative (GET,
  acceptance-only) or Degraded (POST + observe readback). The `witness_budget` partition is spent on
  the POST readback path; GET spends only the probe partition (response-differential is the witness).
- **String-encoding caveat** (body-field probes): `inject_json` stringifies the leaf; for numeric body
  fields this is consistent across baseline+breach (the differential holds; strict servers reject both
  ⇒ honest silence). The query-param locus is type-correct and is the primary demonstrator.
- **`multipleOf` is parsed on the constraint but not probed** (a `multipleOf`-violation oracle is out
  of P67 scope; the exact-integer boundary corpus probes min/max only). Documented for a future phase.
- `target/cfg-cov-*` dirs cleaned post-gate.
