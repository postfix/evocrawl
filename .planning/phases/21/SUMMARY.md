---
author: Phase21BOLA
phase: 21
phase_type: implementation
status: complete
verdict: passed
---

# Phase 21 Summary — Cross-object IDOR / object-enumeration BOLA

## What changed (files + symbols)

### `src/detect/candidate.rs`
- Extended `is_id_like` to recognize **tight numeric-suffixed composites** and added
  `is_numeric_composite` — `word[-_]digits` (`order-1042`) and `digits.ext` (`1042.json`); pure
  numeric and UUID still recognized; `v1`/`api2`/`s3`-style version segments deliberately rejected so
  the shared extractor's candidate set does not regress. Unit tests added (`is_id_like`/composite).

### `src/detect/harness.rs`
- Added `EnumBudget` (a reserved `(budget, budget_max)` partition mirroring `ScanConfig`, like
  `EvoEgressConfig::budget_max`) with `new`/`remaining`.
- Extracted the gate-4 decrement into `try_spend(budget, budget_max)` and routed all four existing
  budget blocks through it (single convention).
- Added `Harness::replay_as_metered(identity, candidate, &EnumBudget)` — GET-only verbatim replay
  with the identical five-gate chain, but gate 4 spends the RESERVED partition, so cross-object reads
  never deduct from the shared detect budget. Every send still originates in `harness.rs`.

### `src/detect/idor.rs`
- `IdorDetector` gained `user_c`, `firm_threshold`, `enum_window`, `enum_max`, `enum_budget`; `new`
  keeps its signature (defaults), plus a `with_cross_object(user_c, window, max_per_locus,
  reserved_budget)` builder.
- `run` split into `same_object_pass` (v2 logic, unchanged behavior, runs first so its dedup keys
  suppress a redundant cross-object finding) and `cross_object_pass`.
- `cross_object_pass` + helpers: `IdShape`/`parse_id` (single-digit-run → Numeric incl. composites;
  UUID/opaque/multi-run → NonEnumerable), `enum_window_ids` (pure `W(base)=base±k ∪ {1,2}`, sorted,
  capped), `locus_value`/`rebuild_sibling_url`, `is_enforcement_signal`/`body_denies` (401/403 +
  built-in `ACCESS_DENIED_KEYWORDS`), `all_mutually_similar`, `enum_replay` (metered), `looks_absent`
  (soft-404 template). Guards (a) public / (b) soft-404 / (c) generic-template / (d)
  enforcement-exists; owner-evidence match reusing `normalize`/`similarity`/0.85/0.98. Honesty
  contract: **High/Firm only when the userC triad confirmed the leak (userC ≉ reader) AND an
  enforcement witness fired; otherwise Medium/Tentative**. Findings reuse the `seen` dedup
  (endpoint × identity-pair), one finding listing all leaked ids. Unit tests for `parse_id`,
  `enum_window_ids`, `is_enforcement_signal`.

### `src/cli.rs` / `src/main.rs`
- Scan flags: `--idor-enum-window` (default 5), `--idor-enum-max` (default 10), and the
  `--idor-userc-*` third-identity set (bearer/basic/api-key/cookies/cookies-json/headers-file).
- main.rs builds the `userC` identity (`build_scan_identity("userC", …)`) when any userc flag is set
  and wires `with_cross_object(userc, window, max, budget_max)` — the reserved partition mirrors the
  shared `injection_budget` as a SEPARATE atomic. Warns when a second identity is present without
  userC (cross-object capped).

### `tests/bola_integration.rs` (new)
13 deterministic, network-free tests (in-process `FixtureServer`) covering every success criterion +
each FP guard + send-monopoly. `tests/common/mod.rs` NOT edited.

## Decisions (design forks — all resolved per ROADMAP "Plan note")
1. **userC = first-class CLI identity** (recommended by RT:BLOCKER-2). High/Firm is unlocked only by
   supplying `--idor-userc-*`; without it the detector caps cross-object findings at Medium/Tentative
   and self-labels the evidence ("no userC — personalization NOT excluded").
2. **Built-in access-denied keyword set** complements 401/403 for the enforcement witness.
3. **No index/list sibling-id harvesting** in v4 (deferred).
4. **Reserved partition ceiling mirrors `injection_budget`** as a separate atomic (the
   `EvoEgressConfig::budget_max` pattern) — the non-starving guarantee is structural (a distinct
   counter), not naming.
5. **Dedup shared across passes**: same-object runs first; a fired same-object finding claims the
   `(endpoint, owner, other)` key, so cross-object reports at most once per endpoint × identity-pair
   (leaked ids listed in evidence).

## Verification evidence (pasted)

`cargo build` (default): `Finished dev profile ... in 2.20s` — clean.
`cargo build --all-features`: `Finished dev profile ... in 5.93s` — clean.

Full suite (baseline 221 + 20 new = 241):
```
AGGREGATE: 241 passed, 0 failed across all binaries
```
New tests: `bola_integration` 13 passed; idor.rs unit +4; candidate.rs unit +3.

Send-monopoly (fireable enforcement):
```
test review03_send_monopoly_no_direct_reqwest_in_detect ... ok
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 6 filtered out
test bola_pass_holds_send_monopoly ... ok
```

Dependency-class invariant (default graph) — no banned classes / no new dep:
```
$ cargo tree -p evocrawl -e no-dev | grep -iE 'openssl-sys|native-tls|chromiumoxide|[a-z]-sys v|redb'
(no output)
```
(`openssl-probe` — pure-Rust cert-location probe, no C/OpenSSL linkage — is pre-existing and not a
banned class.) idor.rs adds no `reqwest`/`.send()` token; the cross-object pass added NO dependency
(uses only `std`, `parking_lot`, `regex`, `url`, all already present).

## Records
```yaml
gate_result:
  record_author: engineer
  accountable_owner: engineer
  id: G21-verify
  kind: phase_verification
  gates_subject: phase-21
  evaluator: Phase21BOLA
  verdict: pass
  status: accepted
  method:
    - >
      cargo build + --all-features clean; cargo test 241 passed / 0 failed (baseline 221 + 20 new);
      review03_send_monopoly_no_direct_reqwest_in_detect + bola_pass_holds_send_monopoly ok;
      cargo tree default graph shows no banned dep class and no new dependency; every BOLA-01..04
      success criterion mapped to a passing test in VERIFICATION.md incl. SC3 (no-High-without-userC)
      and SC4 (reserved-budget non-starving + inject-still-succeeds).
    - >
      caveat (1): `cargo clippy --all-targets -- -D warnings` reports 3 PRE-EXISTING baseline lints under the
      current toolchain (Rust 1.96.0): `field_reassign_with_default` in src/config.rs (test helper),
      `manual_contains` in src/detect/sarif.rs, and `large_size_difference_between_variants` on the
      cli::Command enum (dominated by the pre-existing Crawl variant). All THREE fire on the untouched
      baseline (verified by stashing this phase's diff) and lie outside the phase blast radius; the
      cli enum-size lint is unfixable without boxing Command variants (an unrelated refactor the task
      forbids). This phase's touched code adds ZERO new clippy findings.
    - >
      caveat (2): The musl static-link `ldd` check could not run: `x86_64-linux-musl-gcc` (needed by `ring`) is
      absent from this environment. The dependency-class invariant is instead verified via `cargo tree`
      (no banned deps added); this phase adds no dependency affecting static linkage.
```
