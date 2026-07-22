---
phase: 82
title: "Duplicate-resource oracle (CWE-362) — RACE-04 firing detector + Declared-only balance-TOCTOU leg"
author: engineer
responsible: engineer
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
verdict: passed
---

# Phase 82 — SUMMARY

**Phase:** Duplicate-resource uniqueness-violation family (CWE-362) — the SECOND firing race family +
the Declared-only balance-TOCTOU leg.
**Requirements:** RACE-04.
**Verdict:** ✅ PASSED — both success criteria green. Default byte-unchanged (cargo-tree sha256
`a7753795…`, nm cfg-coverage 2/2 incl. the new `RaceDuplicateResourceDetector` marker,
no-always-compiled-source-diff guard over `main.rs`, Cargo.lock diff vs HEAD empty); default
`cargo test` **375** (unchanged — NO race logic in default); `--features race` **517** (0 fail, +15
vs P81's 502 = 4 duplicate_resource integration + 4 duplicate_resource lib unit + 7 contract unit);
`--features race,proto --test race_duplicate_resource` **6/6** (adds the 2 balance-leg tests);
`--features race,test-bypass` FIRES (`race_burst_body` + `review03` + evo/protocol controls); clippy
`--features race` **0 new** (2 pre-existing: `inject/budget.rs:56`, `sarif.rs:171`).

**Scope note:** this is the duplicate-resource firing family + the Declared-only balance leg only.
OUT-17 serialization + §9.3 coverage-row round-trip (P83), `banned-dep-gate.sh` + release/musl
reproducible-hash + docs (P83), and the independent security review + MILESTONE-AUDIT (driver,
post-83) are NOT done here. After P82 **NO** race family is reserved (`RESERVED_RACE_FAMILIES = &[]`).

## What landed (every always-compiled edit `#[cfg(feature="race")]`-gated → default byte-identical)

### 1. RACE-04 — the `race-duplicate-resource` firing detector (`src/detect/race/duplicate_resource.rs`)

- `RaceDuplicateResourceDetector` implements `Detector` (`name()` = `"race-duplicate-resource"`,
  CWE-362). `candidates()` extracts one candidate per non-excluded state-changing single-endpoint
  create action from `surface.forms`, filtered through the P80 RACE-05 `is_race_candidate` spine
  (templated/unresolvable skipped, deduped); the create token rides a **`Locus::FormField`** body
  (a genuine POST, not a query param which `build_request` downgrades to GET).
- `run()` mirrors the P81 wiring through `Harness::race_burst`: warm (2 GET reads on the reserved
  budget) → **spaced baseline** (k sequential width-1 creates → collect the fresh id each yields) →
  **N burst rounds** (k CONCURRENT creates → collect per-round ids AND accepted count from the SAME
  burst). The pure `duplicate_verdict` decides Firm (duplicate ids recur ≥2 rounds) / Tentative (one
  round) / NotObserved. Firm ⇒ `Finding{High, Firm, cwe:Some(362)}`; Tentative ⇒ `Medium`. Response
  bodies are REDACTED (`redact_evidence`) before entering evidence.
- The resource id is parsed from the create response body (`{"id": …}` — string or number).
- `family_coverage()` renders the honest §9.3 row (Unavailable / PolicyBlocked / Degraded / Supported
  / NotObserved / Unassessed).
- Replaces the P80 reserved `race-duplicate-resource` detector; `RESERVED_RACE_FAMILIES` is now `&[]`
  (both v14 families are real oracles), so `reserved_detectors()` yields nothing.

### 2. RACE-04 — the Declared-only balance-TOCTOU leg (Tentative; anti-inference)

- The detector reuses the v11 `--invariants` carrier VERBATIM: `candidates()` (in a
  `#[cfg(feature="proto")]` block) reads `surface.declared_invariants` and captures each
  `InvariantSource::Declared` numeric-bounds record with a `max` as a `BalanceDecl { method, path,
  allowed = start/delta }` (`max` = start value; `multipleOf` = per-op delta, default 1). NO parallel
  flag — the existing `--invariants` flag (bizlogic path in `main.rs`) is what populates the carrier.
- In `run()`, `matching_balance(candidate)` returns the declared ceiling ONLY if a captured
  `BalanceDecl` matches the endpoint; a concurrent over-draw (`accepted > allowed`) then emits a
  **`Tentative`** `race-duplicate-resource` finding (CWE-362) — never Firm (the ceiling is declared,
  not black-box observed). `balance_decls` empty (no Declared source) ⇒ `matching_balance` is `None`
  ⇒ NO emission (**the anti-inference guard**).
- **Feature-gating decision (recorded — forced, NOT a design fork):** the locked fork
  `race = ["inject"]` does not pull `proto`, and the `declared_invariants` carrier is `proto`-gated
  (the `--invariants` flag + `parse_declarations` are `bizlogic`-gated, `bizlogic ⊇ proto`). So the
  balance-leg READING is `#[cfg(feature="proto")]`, matching the documented `race` / `race,proto`
  compositions (ROADMAP/BUILD-27 name exactly these two). Under `race` alone the leg is dormant (the
  carrier does not exist) ⇒ anti-inference holds trivially; the FULL balance behavior (Tentative +
  strong empty-carrier guard) runs under `race,proto`. Same class as P81's `Locus::FormField` note.

### 3. Pure verdict (`src/detect/race/contract.rs`)

- `round_has_duplicate(ids)` — a round collides iff two accepted creates returned the same id.
- `duplicate_verdict(baseline_ids, burst_rounds, min_rounds) -> RaceVerdict` (mirrors
  `RaceContract::verdict`, MI-5): baseline must be collision-free (else NotObserved — inherently
  non-unique, not a *race*); Firm iff collisions recur in ≥ min_rounds (≥2 floor); Tentative iff one;
  else NotObserved. Deterministic (byte-identical under fixed vectors — BUILD-28 spine). 7 unit tests.

## Gate results (every claim a real cargo run at HEAD `c1e2d75` after the P82 edits; TMPDIR on disk)

| Gate | Command | Result |
|------|---------|--------|
| default build | `cargo build` | ✅ clean |
| race build | `cargo build --features race` | ✅ clean (1 pre-existing warn) |
| default `cargo test` | `cargo test` | ✅ **375** / 0 fail (unchanged vs P81 — no race logic) |
| race `cargo test` | `cargo test --features race` | ✅ **517** / 0 fail (+15 vs P81 502) |
| duplicate-resource oracle (race) | `cargo test --features race --test race_duplicate_resource` | ✅ **4/4** (Firm / unique-no-fire / PolicyBlocked / race-level anti-inference) |
| duplicate-resource + balance (race,proto) | `cargo test --features race,proto --test race_duplicate_resource` | ✅ **6/6** (adds balance Tentative + strong anti-inference guard) |
| race lib unit tests | `cargo test --lib --features race race::` | ✅ **46/46** (P81 35 + contract dup 7 + duplicate_resource 4) |
| nm cfg-coverage + byte-proofs | `cargo test --test race_cfg_coverage` | ✅ **4/4** (nm 2/2 incl. RaceDuplicateResourceDetector, cargo-tree sha, source-diff guard over main.rs) |
| cargo-tree sha | `cargo tree -e no-dev \| sha256sum` | ✅ `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34` |
| Cargo.lock | `git diff --stat HEAD -- Cargo.lock` | ✅ empty (no new crate) |
| sec_regression (green) | `cargo test --features race --test sec_regression` | ✅ 9/9 pass (review03 covers race/duplicate_resource.rs) |
| sec_regression FIRES | `cargo test --features race,test-bypass --test sec_regression` | ✅ FAILED — race_burst_body + review03 + evo/protocol controls |
| clippy race | `cargo clippy --features race` | ✅ **0 new** (2 pre-existing: inject/budget.rs:56, sarif.rs:171) |

## Locked-constraint verification

| # | Constraint | Status | Evidence |
|---|-----------|--------|----------|
| 1 | Byte-unchanged default; race composition-only; zero new crate | ✅ | cargo-tree sha `a7753795…`; nm 2/2; source-diff guard (main.rs); default 375 unchanged; Cargo.lock empty diff |
| 2 | Send-monopoly (one chokepoint; guarded inside harness.rs) | ✅ | detector rides `race_burst`→`inject_as_gated` only; race/** scan (incl. new file) + body-scan fire under test-bypass |
| 3 | Black-box; destructive opt-in | ✅ | create burst `PolicyBlocked` without `--allow-destructive`, no request leaves |
| 4 | Race honesty (Firm needs reproducible ≥2-of-N + discriminating control) | ✅ | duplicate_verdict min_rounds floor 2; unique-per-request no-fire; baseline collision-free required |
| 5 | FP spine (predict collisions; distinct token; warming; observable Degraded) | ✅ | is_race_candidate exclusion; round-robin identities; warming precedes burst; race_burst_degraded observable-only |
| 6 | Determinism (verdict + concurrency-proof pure/logical) | ✅ | two-phase logical rendezvous (arrive/check counts, no wall-clock); pure duplicate_verdict byte-identical |
| 7 | Coverage lattice reuse (no new status) | ✅ | honest_status → Supported/PolicyBlocked/Degraded/NotObserved/Unavailable; no family reserved after P82 |
| — | Anti-inference (balance Declared-only) | ✅ | balance leg emits ONLY behind `InvariantSource::Declared`; empty carrier ⇒ no emit (strong guard test); race-level over-draw-without-decl guard |

## No new design forks

RACE-04 realized as designed against the three resolved forks (naive-burst through the existing
chokepoint; reuse-supplied-identities-else-Degraded; `race = ["inject"]`). One implementation decision
worth recording (NOT a fork): the balance-leg reading is `#[cfg(feature="proto")]` because the reused
`--invariants` carrier (`declared_invariants`) is proto-gated and `race` does not pull `proto` — so
the Declared balance behavior is exercised under `race,proto` (the documented composition) while the
anti-inference guarantee holds under `race` alone (dormant leg). This does not re-litigate the locked
`race = ["inject"]` fork.

## Files

### New (source — all `race`-gated)
- `src/detect/race/duplicate_resource.rs` — `RaceDuplicateResourceDetector` (RACE-04 / CWE-362 firing
  uniqueness oracle + Declared-only balance-TOCTOU leg).

### Modified (source — all v14 hunks `#[cfg(feature="race")]`-gated)
- `src/detect/race/contract.rs` — `round_has_duplicate` + pure `duplicate_verdict` + 7 unit tests.
- `src/detect/race/mod.rs` — new `pub mod duplicate_resource` + re-exports (`RaceDuplicateResourceDetector`, `duplicate_verdict`).
- `src/detect/race/reserved.rs` — `RESERVED_RACE_FAMILIES = &[]` (both oracles landed); docs + test updated; `RaceDetector` primitive retained.
- `src/main.rs` — race-gated registration of the real `RaceDuplicateResourceDetector` (identities cloned; reserved_detectors now empty).

### New (tests)
- `tests/race_duplicate_resource.rs` — the 4 race-level + 2 proto-gated balance tests + the two-phase rendezvous create fixture.

### Modified (tests)
- `tests/race_cfg_coverage.rs` — `RaceDuplicateResourceDetector` added to `RACE_MARKERS`.
- `tests/sec_regression.rs` — `race/duplicate_resource.rs` added to the review03 path-aware required-files tripwire.

### Planning
- `.planning/phases/82/{CONTEXT,PLAN,SUMMARY}.md`.

## gate_result

```yaml
gate_result:
  phase: 82
  verdict: passed
  criteria:
    SC1_RACE04_duplicate_resource_firm_and_unique_control: pass
    SC2_RACE04_declared_only_balance_toctou_tentative_anti_inference: pass
  requirements_status:
    RACE-04: pass
  locked_constraints:
    byte_unchanged_default: pass
    send_monopoly: pass
    black_box_destructive_optin: pass
    race_honesty_firm_reproducible: pass
    fp_mode_spine: pass
    determinism_pure_logical: pass
    coverage_lattice_no_new_status: pass
    anti_inference_balance_declared_only: pass
  evidence:
    default_tests: 375           # unchanged vs P81 (no race logic in default)
    race_tests: 517              # P81 502 + 4 duplicate_resource integration + 4 duplicate_resource unit + 7 contract unit
    race_lib_unit_tests: 46      # P81 35 + duplicate_verdict 7 + duplicate_resource 4
    race_duplicate_resource_race: "4/4"        # cargo test --features race
    race_duplicate_resource_race_proto: "6/6"  # cargo test --features race,proto (adds balance leg)
    race_cfg_coverage: "4/4 (nm 2/2 incl RaceDuplicateResourceDetector + cargo-tree sha + source-diff guard main.rs)"
    sec_regression_green: pass
    sec_regression_fires: "race_burst_body + review03(race/**) + evo/protocol controls under race,test-bypass"
    cargo_tree_sha256: a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34
    cargo_lock_diff_vs_head: empty
    clippy_new: 0                # 2 pre-existing (inject/budget.rs:56, sarif.rs:171)
    determinism: two-phase-logical-rendezvous  # no wall-clock; pure duplicate_verdict byte-identical
  block_triggered: false
  notes: >
    P82 lands the second firing race family: race-duplicate-resource (CWE-362). The detector rides the
    P80 Harness::race_burst (warm → spaced baseline → N burst rounds → the pure duplicate_verdict).
    Firm on reproducible DUPLICATE resource ids from a deterministic two-phase-rendezvous create
    fixture; a unique-per-request (atomic-id) endpoint does NOT fire (NotObserved). The Declared-only
    balance-TOCTOU leg reuses the v11 --invariants carrier (surface.declared_invariants): a Declared
    numeric-bounds balance ceiling on the endpoint + a concurrent over-draw ⇒ a Tentative finding;
    WITHOUT a Declared source it is never emitted (anti-inference — the strong empty-carrier guard runs
    under race,proto; a race-level over-draw-without-decl guard runs under race alone). Balance-leg
    reading is #[cfg(feature="proto")] because the reused carrier is proto-gated and race=["inject"]
    (a forced consequence of the locked fork, NOT a new fork — the documented race/race,proto
    compositions). RESERVED_RACE_FAMILIES is now empty (both v14 oracles real). Default binary
    byte-unchanged (nm 2/2 + source guard over main.rs + cargo-tree sha + Cargo.lock empty diff).
```
