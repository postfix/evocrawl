# Phase 65 — SUMMARY (Foundation, honesty spine & module scaffold)

**Requirement:** BUILD-21. **Verdict:** PASS — all 7 phase-close gates green.

## What shipped

### A. Feature + module + budgets + honesty spine + carrier
- **`bizlogic = ["inject","proto","proto-openapi","proto-soap"]`** (`Cargo.toml`) — feature-COMPOSITION
  only, **zero new crates** (oas3/quick-xml already optional under proto-openapi/proto-soap; per
  [RT:bizlogic-proto-soap-dep]). `default = ["jstier2"]` untouched.
- **`src/detect/bizlogic/{budget,coverage,reserved,mod}.rs`** — the four-part module mirroring
  `src/detect/authvuln/`:
  - `budget.rs`: `BIZLOGIC_FAMILIES` (4), `FamilyBudgets` with per-family `FamilyPartition { probes,
    witnesses }` — the `witnesses` partition is the **[RT:observe-budget-free] option-2 reserved
    witness budget** (call-site rate-limiting through the EXISTING `Harness::observe`, **no new door**).
    Separate struct ⇒ v7/v8/v9/authvuln budget lists byte-unchanged.
  - `coverage.rs`: re-exports `FamilyCoverage` + the shared `honest_status`.
  - `reserved.rs`: four `ReservedBizlogicDetector`s (`numeric-bounds`/`non-negative`/`enum-role`/
    `cross-field`) reporting honest **`Unavailable`** (no sourced invariants ⇒ precondition absent ⇒
    Unavailable, never a false clean). CWE-1284/1284/20/20 (**never CWE-840**).
  - `mod.rs`: re-exports + the `#[cfg(feature="test-bypass")] _bizlogic_bypass_direct_send` grandchild
    negative control.
- **`src/capability.rs`**: ADD `pub fn honest_status(...)` — the ONE shared impl
  ([FORK:honest-status-shared]). `src/detect/authvuln/coverage.rs` now DELEGATES to it (thin re-export);
  all six authvuln families resolve unchanged. bizlogic uses `crate::capability::honest_status` ⇒
  **bizlogic does NOT pull authvuln**.
- **`src/surface.rs` + `src/report.rs`**: additive proto-gated `declared_invariants:
  Vec<DeclaredInvariant>` field ([FORK:surface-carrier]); `DeclaredInvariant` + `InvariantSource`
  (Declared|SpecDerived — NO trace-inferred variant; the type-level anti-inference spine for BIZLOGIC-08)
  + `InvariantKind` (the four families). Eq-only fields ⇒ `AttackSurface: Eq` holds. P65 ships the empty
  carrier; P66 populates it.

### B. PATH-AWARE sec_regression tripwire ([RT:send-monopoly-coverage-tripwire])
- `tests/sec_regression.rs::review03` coverage assertion now matches **relative paths**
  (`p.strip_prefix(detect_dir)` ⇒ `bizlogic/mod.rs`), not basenames — uniquely matches the bizlogic tree.
- Per-module control-existence check: asserts `_bizlogic_bypass_direct_send` appears in the scanned
  bizlogic tree (not just the global `_bypass_direct_send`).

### C. Gates + the ~33 AttackSurface literal-construction update
- **`tests/bizlogic_cfg_coverage.rs`** — the nm cfg-coverage gate (2/2). `BIZLOGIC_MARKERS =
  ["ReservedBizlogicDetector","FamilyPartition"]` (both distinctive, no authvuln collision).
- **~33 `AttackSurface { … }` literal sites** updated with the gated `declared_invariants: Vec::new(),`
  init (`src/report.rs` ×2 + 32 test files; [RT:attacksurface-literal-construction]).

## Verification (every gate exercised — see VERIFICATION.md)

| # | Gate | Result |
|---|------|--------|
| 1 | `cargo test` (default) green @ 360 baseline + documented delta | **PASS** — 362 (360 + 2 bizlogic_cfg_coverage), 0 failed |
| 2 | `cargo test --features bizlogic` green | **PASS** — 489, 0 failed (9 bizlogic unit tests) |
| 3 | nm cfg-coverage 2/2 (default clean; `--features bizlogic` non-vacuous) | **PASS** — bizlogic_cfg_coverage 2/2 |
| 4 | `cargo tree -e no-dev` before==after sha256 | **PASS** — `a7753795…` byte-identical |
| 5 | clippy == HEAD baseline (zero new) | **PASS** — only pre-existing (inject/budget, sarif, sec_regression:127/711) |
| 6 | sec_regression path-aware tripwire fires under test-bypass | **PASS** — bizlogic control detected at `bizlogic/mod.rs:40` |
| 7 | honest_status golden-output byte-identical (authvuln) | **PASS** — `golden_honest_status_rows_byte_identical_after_delegate` + authvuln_cfg_coverage 2/2 |

## Notes / residuals
- **Evo determinism flake** (pre-existing, NOT a P65 regression): `coordinator_determinism_fixed_seed_
  byte_identical` (evo_value_gate.rs:297) compares two same-seed runs; it intermittently flakes under
  heavy parallel test load (passes 3× in isolation under both proto-openapi,proto-soap and bizlogic).
  P65 adds no crawl-path logic; `declared_invariants` is empty in both runs ⇒ cannot cause a
  byte-difference. Reproduces independent of bizlogic. Out of P65 scope (evo determinism discipline).
- **No new crates, no new Harness door, bizlogic must not pull authvuln** — all verified.
- `target/cfg-cov-*` dirs cleaned post-gate (bloat prevention).
