---
phase: 80
title: "Race substrate & honesty spine — RACE-01/02/05 + SEC-16 spine + BUILD-27 nm/source byte-proof"
author: engineer
responsible: engineer
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
verdict: passed
---

# Phase 80 — SUMMARY

**Phase:** Race / TOCTOU substrate & honesty spine — the v14.0 foundation phase.
**Requirements:** RACE-01, RACE-02, RACE-05, SEC-16 (spine + body-scan), BUILD-27 (nm + source byte-proof).
**Verdict:** ✅ PASSED — all 4 success criteria green. Default byte-unchanged (cargo-tree sha256
`a7753795…`, nm cfg-coverage 2/2, no-always-compiled-source-diff guard); default `cargo test` **375**
(v13 370 + 5, all dependency/cfg/source assertions — no race logic in default); `--features race`
**479** (0 fail); `--features race,test-bypass` FIRES (`race_burst`-body control + `race/mod.rs:57`
`_race_bypass_direct_send` + detect/evo/protocol controls); clippy `--features race` 0 new (2
pre-existing: `inject/budget.rs:56`, `sarif.rs:171`).

**Scope note:** this is the SUBSTRATE + honesty spine only. The firing oracles (RACE-03 limit-overrun
P81, RACE-04 duplicate-resource P82), the destructive knobs + redaction firing test (RACE-06 P81),
OUT-17 serialization + §9.3 coverage row + `banned-dep-gate.sh` + release/musl + docs (P83), and the
independent security review + MILESTONE-AUDIT (driver, post-83) are NOT done here. `RaceDetector`
lands as a RESERVED detector (honest `Unavailable`) — the exact P70→P71 multistep progression; P81
replaces it with the real oracle.

## What landed (every always-compiled edit `#[cfg(feature="race")]`-gated → default byte-identical)

### 1. RACE-01 — `Harness::race_burst` + the rendezvous concurrency spike

- **`Harness::race_burst`** (`src/detect/harness.rs`, `#[cfg(feature="race")]`) issues K concurrent
  sends by driving K borrows of `&self` through `futures::future::join_all`, EACH routing through the
  EXISTING private `inject_as_gated` 7-gate chain — **no new egress door, no new send-class** (the
  concurrent sibling of `replay_flow`). K sends distribute round-robin over a supplied
  `&[Arc<Identity>]` (FORK 2 Option A: ≥2 ⇒ distinct `auth_ctx`/cookie jars; empty ⇒ single-identity
  fallback). Both the burst AND the `warm` connection-warming GET reads meter a RESERVED `EnumBudget`
  (`RaceBudgets`), NEVER `ScanConfig::budget` (non-starvation, MI-4). Returns `Vec<RaceResponse>`
  (`started: Instant` = runtime evidence only, MI-3).
- **Net-free rendezvous concurrency spike** (`tests/race_burst.rs`, red-team BL-1/BL-2): an
  in-process TCP fixture whose handlers park on a `watch` release flag + `AtomicUsize` arrival
  counter, releasing only when ≥2 requests are simultaneously parked (a LOGICAL arrival count, never
  `Instant`). A truly-concurrent `race_burst` releases → 4×`200` deterministically; a SERIALIZED
  issuance leaves 1 arrival ⇒ deadlock ⇒ generous `timeout` elapses = FAIL. The deadlock IS the
  concurrency proof.
- `distinct_identity_round_robin` proves the K branches carry `[alpha,beta,alpha,beta]` (distinct
  auth contexts, MA-3); a single identity ⇒ all same label + `race_burst_degraded==true`.
- `burst_and_warming_meter_reserved_budget_not_detect` (net-free dead-port): the shared detect budget
  is untouched; the reserved `RaceBudget` is debited exactly `k + warm` units.
- `destructive_post_blocked_without_allow_destructive`: a POST burst without `--allow-destructive`
  is every-branch `MethodDenied` (PolicyBlocked, MI-2), reserved budget intact (gate-2 precedes
  gate-4). Never a false clean.

### 2. RACE-02 — pure `RaceContract::verdict` → `RaceVerdict`

`src/detect/race/contract.rs` (mirrors `oast/timing.rs`): `RaceVerdict{Firm,Tentative,NotObserved}`
is a **distinct enum** (NOT `Confidence`, MI-5; `NotObserved` = "no finding emitted", ≠ clean).
`RaceContract{margin,min_rounds}::verdict(baseline, burst_rounds)` — an over-limit round is
`accepted_count ≥ baseline_limit + margin`; Firm iff over-runs recur in ≥`min_rounds` (≥2-of-N, floor
enforced), Tentative on one, else NotObserved. 7 synthetic-vector unit tests incl. a byte-identical
determinism check (BUILD-28 spine) and a firing NotObserved negative control.

### 3. RACE-05 — candidate-exclusion FP spine

`src/detect/race/candidate.rs`: pure `is_race_candidate(&EndpointTraits)` drops read-only/idempotent
(GET/HEAD/OPTIONS/TRACE), append-only, and distinct-record-keyed endpoints. An idempotent GET yields
no candidate; a plain state-changing POST does (4 unit tests).

### 4. BUILD-27 (nm + source) + SEC-16 spine — the two byte-proofs + send-monopoly

- **`tests/race_cfg_coverage.rs`** (UNGATED — default `cargo test`): (a) nm 2/2 — default rlib carries
  NONE of `race_burst`/`RaceDetector`/`RaceContract`/`RaceFamilyPartition`/`RaceBudgets`; the
  `--features race` rlib carries ALL (non-vacuous). (b) cargo-tree `-e no-dev` sha256 == `a7753795…`
  (pinned; self-contained SHA-256, no dev-dep). (c) the **no-always-compiled-source-diff guard**:
  after stripping every `#[cfg(feature="race")]` region (incl. leading doc/attr block) from
  `src/detect/mod.rs`, `src/detect/harness.rs`, `src/main.rs`, NO race marker survives (durable) AND
  the stripped text equals `git show HEAD:<file>` stripped (meaningful vs v13 HEAD).
- **`tests/sec_regression.rs`** extended: the path-aware `review03` required-files list + a per-module
  control assertion now cover `src/detect/race/**` (`_race_bypass_direct_send` fires under
  `test-bypass`); a NEW `race_burst_body_no_direct_egress` test extracts the `race_burst` fn body and
  asserts no `reqwest::Client`/`TcpStream`/`.connect(`/`.send(`/`.execute(` beyond delegating to
  `inject_as_gated` — genuinely fireable via an in-body `#[cfg(feature="test-bypass")]`
  `reqwest::Client` control (closes the `harness.rs`-exempt-scan gap, red-team MA-1).
- **`race = ["inject"]`** added to `Cargo.toml` (FORK 3; composition-only, zero new crates —
  `futures` is already direct+default). Reserved-`RaceDetector` family layout under
  `src/detect/race/{mod,budget,candidate,contract,coverage,reserved}.rs`; registered in `main.rs`
  under a `#[cfg(feature="race")]` block (real runtime presence, honest `Unavailable`).
- Observable-proxy `Degraded` (`src/detect/race/coverage.rs::race_burst_degraded`): keyed on `<K
  identities` OR rate-limit ONLY; distinct-connection count declared NON-observable (MA-2).

## Gate results (every claim a real cargo run at HEAD `d42f197` after the P80 edits)

| Gate | Command | Result |
|------|---------|--------|
| default build | `cargo build` | ✅ clean |
| race build | `cargo build --features race` | ✅ clean |
| default `cargo test` | `cargo test` | ✅ **375** (v13 370 + 4×race_cfg_coverage + 1×race_burst_body; all dep/cfg/source assertions) |
| race `cargo test` | `cargo test --features race` | ✅ **479** / 0 fail |
| race lib unit tests | `cargo test --features race --lib race::` | ✅ **21/21** (contract 7, candidate 4, budget 2, coverage 5, reserved 3) |
| race_burst substrate | `cargo test --features race --test race_burst` | ✅ **5/5** (concurrent releases / serialized deadlocks / round-robin / reserved-budget / destructive-gate) |
| nm cfg-coverage + byte-proofs | `cargo test --test race_cfg_coverage` | ✅ **4/4** (nm default-clean, nm neg-control, cargo-tree sha, source-diff guard) |
| cargo-tree sha | `cargo tree -e no-dev \| sha256sum` | ✅ `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34` |
| sec_regression (green) | `cargo test --features race --test sec_regression` | ✅ **9/9** (incl. review03 covers race/**, race_burst_body) |
| sec_regression FIRES | `cargo test --features race,test-bypass --test sec_regression` | ✅ FAILED — `race_burst_body` (in-body reqwest::Client) + `review03` lists `src/detect/race/mod.rs:57` + evo/protocol controls |
| clippy race | `cargo clippy --features race` | ✅ 0 new (2 pre-existing: `inject/budget.rs:56`, `sarif.rs:171`) |

## Locked-constraint verification

| # | Constraint | Status | Evidence |
|---|-----------|--------|----------|
| 1 | Byte-unchanged default; `race`=["inject"] composition-only; zero new crate | ✅ | cargo-tree sha `a7753795…`; nm 2/2; source-diff guard; default 375 (no race logic) |
| 2 | Send-monopoly (one chokepoint; guarded even inside harness.rs) | ✅ | race_burst routes only through `inject_as_gated`; body-scan + race/** scan fire under test-bypass |
| 3 | Black-box; destructive opt-in | ✅ | destructive POST burst `MethodDenied` without `--allow-destructive`, budget intact |
| 4 | Race honesty (Firm needs reproducible ≥2-of-N + discriminating control) | ✅ | RaceContract firm-on-≥2, tentative-on-1, NotObserved firing control; min_rounds floor 2 |
| 5 | FP spine (predict collisions; distinct token; warming; observable Degraded) | ✅ | is_race_candidate exclusion; round-robin distinct identities; warming metered; race_burst_degraded observable-only |
| 6 | Determinism (verdict + concurrency-proof pure/logical) | ✅ | verdict byte-identical over fixed vectors; rendezvous release = logical arrival count, no wall-clock assertion |
| 7 | Coverage lattice reuse (no new status) | ✅ | reserved RaceDetector → honest_status → Unavailable; race_burst_degraded → Degraded (observable proxies) |

## No new design forks

RACE-01/02/05 realized as designed against the three resolved forks (naive-burst through the existing
chokepoint; reuse-supplied-identities-else-Degraded; `race = ["inject"]`). No new fork encountered.

## Files

### New (source — all `race`-gated)
- `src/detect/race/mod.rs` — module doc + re-exports + `_race_bypass_direct_send` control.
- `src/detect/race/budget.rs` — `RaceBudgets` / `RaceFamilyPartition` reserved burst partitions.
- `src/detect/race/contract.rs` — `Outcome` / `RaceVerdict` / `RaceContract::verdict` (pure).
- `src/detect/race/candidate.rs` — `EndpointTraits` / `is_race_candidate` (RACE-05 exclusion).
- `src/detect/race/coverage.rs` — `FamilyCoverage` + `honest_status` re-export + `race_burst_degraded`.
- `src/detect/race/reserved.rs` — reserved `RaceDetector` + `RACE_FAMILY_CWES` (367/362, never 840).

### Modified (source — all v14 hunks `#[cfg(feature="race")]`-gated)
- `Cargo.toml` — `race = ["inject"]` feature (zero new crate).
- `src/detect/mod.rs` — `#[cfg(feature="race")] pub mod race;`.
- `src/detect/harness.rs` — `RaceResponse` struct + `Harness::race_burst` method.
- `src/main.rs` — `#[cfg(feature="race")]` registry block (reserved race detectors).

### New (tests)
- `tests/race_cfg_coverage.rs` — nm 2/2 + cargo-tree sha + no-always-compiled-source-diff guard.
- `tests/race_burst.rs` — rendezvous concurrency spike + round-robin identity + reserved-budget + destructive-gate.

### Modified (tests)
- `tests/sec_regression.rs` — race/** path-aware coverage + per-module control + `race_burst_body_no_direct_egress`.

## gate_result

```yaml
gate_result:
  phase: 80
  verdict: passed
  criteria:
    SC1_RACE01_rendezvous_concurrency_spike: pass
    SC2_RACE01_race_burst_distinct_auth_reserved_budget: pass
    SC3_RACE02_pure_verdict_and_RACE05_candidate_exclusion: pass
    SC4_BUILD27_nm_source_byteproof_and_SEC16_sendmonopoly: pass
  requirements_status:
    RACE-01: pass
    RACE-02: pass
    RACE-05: pass
    SEC-16: pass    # spine only (body-scan + race/** path-scan); redaction leg is P81, final is P83
    BUILD-27: pass  # nm + source byte-proof leg only; banned-dep-gate.sh leg is P83
  locked_constraints:
    byte_unchanged_default: pass
    send_monopoly: pass
    black_box_destructive_optin: pass
    race_honesty_firm_reproducible: pass
    fp_mode_spine: pass
    determinism_pure_logical: pass
    coverage_lattice_no_new_status: pass
  evidence:
    default_tests: 375           # v13 370 + 4 race_cfg_coverage + 1 race_burst_body (dep/cfg/source only)
    race_tests: 479
    race_lib_unit_tests: 21
    race_burst_substrate_tests: "5/5"
    race_cfg_coverage: "4/4 (nm 2/2 + cargo-tree sha + source-diff guard)"
    sec_regression_green: "9/9 (--features race)"
    sec_regression_fires: "race_burst_body + review03(src/detect/race/mod.rs:57) + evo/protocol controls under race,test-bypass"
    cargo_tree_sha256: a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34
    clippy_new: 0                # 2 pre-existing (inject/budget.rs:56, sarif.rs:171)
    determinism: byte-identical  # RaceContract::verdict over fixed synthetic vectors
  block_triggered: false
  notes: >
    Race substrate + honesty spine. race_burst issues K concurrent sends through the EXISTING
    inject_as_gated via futures::future::join_all — no new egress door — metered by a reserved
    RaceBudget (non-starvation). A net-free rendezvous fixture (logical arrival-count release, no
    wall-clock) proves the burst genuinely overlaps: concurrent releases + passes, serialized
    deadlocks to a generous-timeout FAIL. The pure RaceContract::verdict → distinct RaceVerdict enum
    (Firm/Tentative/NotObserved) is deterministic over synthetic vectors. RACE-05 candidate
    exclusion drops idempotent/append-only/distinct-record endpoints. Two independent byte-proofs
    (nm 2/2 + no-always-compiled-source-diff guard) + cargo-tree sha prove the default binary is
    byte-unchanged; SEC-16 spine extends the send-monopoly scan to race/** and adds the harness.rs-
    exempt race_burst-body-scoped assertion (both fire under test-bypass). RaceDetector is a reserved
    honest-Unavailable detector (P70→P71 pattern); P81 lands the real limit-overrun oracle.
```
