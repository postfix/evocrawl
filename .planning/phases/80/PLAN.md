---
phase: 80
title: "Race substrate & honesty spine — implementation plan (RACE-01/02/05 + SEC-16 spine + BUILD-27 nm/source)"
author: engineer
responsible: engineer
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
---

# Phase 80 — PLAN

§-seated, grounded at HEAD `d42f197`. Every edit to an ALWAYS-COMPILED file is
`#[cfg(feature="race")]`-gated so the default binary is byte-identical (nm 2/2 + source guard +
cargo-tree sha256 `a7753795…`). `race = ["inject"]` (FORK 3) — zero new crates.

## §A — feature gate + module tree

**§A1 — `Cargo.toml`.** Add `race = ["inject"]` in `[features]` (composition-only; `inject` already
exists, off-by-default). Default `cargo tree -e no-dev` graph unchanged (verify sha256 unchanged).

**§A2 — `src/detect/mod.rs`.** Add (exactly, no doc line above the cfg):
```
#[cfg(feature = "race")]
pub mod race;
```

**§A3 — new tree `src/detect/race/`** (all `race`-gated via the parent mod):
- `mod.rs` — module doc; `pub mod {budget,candidate,contract,coverage,reserved};`
  `pub use` the public surface; the `#[cfg(feature="test-bypass")]` `_race_bypass_direct_send`
  grandchild send-monopoly control (mirrors `multistep/mod.rs:57`).
- `budget.rs` — `RaceFamilyPartition` (one reserved `EnumBudget` burst partition per family) +
  `RaceBudgets` (per-`RACE_FAMILIES` partitions) — nm markers `RaceFamilyPartition`/`RaceBudgets`;
  mirrors `multistep/budget.rs`. `RACE_FAMILIES = ["race-limit-overrun","race-duplicate-resource"]`.
- `contract.rs` — `Outcome{accepted:bool}`, `RaceVerdict{Firm,Tentative,NotObserved}`,
  `RaceContract{margin,min_rounds}` + `Default` + `verdict(&self,&[Outcome],&[&[Outcome]])`;
  `#[cfg(test)]` synthetic-vector tests (mirror `oast/timing.rs`).
- `candidate.rs` — `EndpointTraits{method,append_only,distinct_record_keyed}` +
  `is_race_candidate(&EndpointTraits)->bool` (RACE-05 exclusion) + `#[cfg(test)]` tests.
- `coverage.rs` — `pub use FamilyCoverage; pub use honest_status;` + `race_burst_degraded(
  identity_count,k,rate_limited)->bool` (observable-proxy Degraded: `<K identities` OR rate-limit;
  distinct-connection count declared NON-observable — MA-2) + tests.
- `reserved.rs` — `RaceDetector` (reserved-name honest-`Unavailable` `Detector`, mirrors
  `ReservedMultistepDetector`) + `RACE_FAMILY_CWES` (`race-limit-overrun`→367,
  `race-duplicate-resource`→362; NEVER 840) + `reserved_detectors()`. nm marker `RaceDetector`.

## §B — `Harness::race_burst` (`harness.rs`, `#[cfg(feature="race")]`)

`#[cfg(feature="race")]` first, then doc, then the item (so the source guard strips the whole
region). Add a cfg-gated `RaceResponse{ started: std::time::Instant, identity_label: String,
result: Result<HarnessResult, HarnessError> }`.

```
pub async fn race_burst(&self,
    identities: &[Arc<Identity>], candidate: &Candidate, payload: &str,
    k: usize, warm: usize, race_budget: &EnumBudget) -> Vec<RaceResponse>
```
- Round-robin identity picker `identities[i % identities.len()]` (empty ⇒ `self.identity`).
- **Warming** (`warm` sequential GET reads through `inject_as_gated`, metered `Some(race_budget)`,
  results discarded) precedes the burst — a non-destructive `Locus::QueryParam("_evo_warm")` GET to
  the candidate URL. Budget-exhaust ⇒ stop warming (neutral).
- **Burst:** build K futures, each records `Instant::now()`, picks its round-robin identity, calls
  `self.inject_as_gated(identity, candidate, payload, /*enforce_method_gate=*/true,
  Some(race_budget))`. `futures::future::join_all` (imported inside the fn body). No new egress.
- **In-body firing control** (fireable body-scan): `#[cfg(feature="test-bypass")] let
  _race_burst_bypass = reqwest::Client::new();` — a NEGATIVE CONTROL the body-scan counts only under
  `test-bypass` (proves the body-scoped assertion fires). Whole method is race-gated ⇒ source guard
  neutral.

## §C — main.rs registry (`#[cfg(feature="race")]` block, byte-neutral)

After the multistep block, add a self-contained `#[cfg(feature="race")] { for d in
crate::detect::race::reserved_detectors() { registry.register(d); } }` (real runtime presence of the
two family names; honest `Unavailable`). All added lines race-gated.

## §D — tests

**§D1 — `tests/race_cfg_coverage.rs`** (NEW, UNGATED — runs on default `cargo test`; mirrors
`tests/multistep_cfg_coverage.rs`):
- `default_rlib_has_no_race_only_symbols` — build default `--lib` rlib, `nm`, assert NONE of
  `RACE_MARKERS = [race_burst, RaceDetector, RaceContract, RaceFamilyPartition, RaceBudgets]`.
- `negative_control_race_rlib_contains_race_symbols` — `--features race` rlib, assert ALL appear.
- `cargo_tree_default_graph_byte_unchanged` — `cargo tree -e no-dev | sha256sum` ==
  `a7753795…` (pinned).
- `no_always_compiled_source_diff_under_race_cfg` — for each always-compiled edited file
  (`src/detect/mod.rs`, `src/detect/harness.rs`, `src/main.rs`): `strip_race_cfg(current)` contains
  NO race marker (durable) AND equals `strip_race_cfg(git show HEAD:file)` (meaningful vs v13 HEAD).

**§D2 — `tests/race_burst.rs`** (NEW, `#![cfg(feature="race")]`):
- `concurrent_burst_releases_rendezvous_and_passes` — net-free in-process rendezvous server
  (watch-flag + AtomicUsize arrival counter, release on ≥2 parked); `race_burst(k=4)` ⇒ all Ok(200)
  within a generous timeout. Logical release, no wall-clock assertion.
- `serialized_burst_deadlocks_rendezvous` — same server; issue K sends SEQUENTIALLY (await each);
  wrap in `tokio::time::timeout(generous)` ⇒ assert it ELAPSES (deadlock = concurrency proof).
- `distinct_identity_round_robin` — 2 labelled identities, `k=4` at a dead port ⇒ returned
  `identity_label`s are the round-robin `[a,b,a,b]` (distinct auth contexts, MA-3); 1 identity ⇒ all
  same label + `race_burst_degraded(1,4,false)==true`.
- `burst_and_warming_meter_reserved_race_budget_not_detect` — dead-port sends (deny at gate-7, but
  gate-4 already spent); assert `config.budget` UNCHANGED and `race_budget.remaining()` dropped by
  `warm + k` (non-starvation, MI-4).
- `destructive_post_blocked_without_allow_destructive` — POST candidate, `allow_destructive=false`
  ⇒ every `RaceResponse.result` is `Err(MethodDenied)` (PolicyBlocked path, MI-2), budget untouched.

**§D3 — `tests/sec_regression.rs`** (extend):
- Extend the `review03` required-files list with `race/mod.rs`, `race/budget.rs`,
  `race/candidate.rs`, `race/contract.rs`, `race/coverage.rs`, `race/reserved.rs`; add the
  per-module control assertion (`_race_bypass_direct_send` present under `src/detect/race/**`).
- NEW test `race_burst_body_no_direct_egress` — extract the `race_burst` fn body from `harness.rs`,
  assert no `reqwest::Client`/`TcpStream`/`.connect(`/`.send(`/`.execute(` on non-control lines;
  the in-body `#[cfg(feature="test-bypass")]` control counts only under `cfg!(feature="test-bypass")`
  (fireable). `inject_as_gated` calls are allowed.

## §E — gate battery (every claim a real cargo run at HEAD after the P80 edits)

| Gate | Command |
|------|---------|
| default build | `cargo build` |
| race build | `cargo build --features race` |
| default tests (byte-unchanged + count delta) | `cargo test` |
| race tests | `cargo test --features race` |
| send-monopoly FIRES | `cargo test --features race,test-bypass --test sec_regression` |
| nm cfg-coverage 2/2 | `cargo test --test race_cfg_coverage` (+ `--features race` neg-control) |
| cargo-tree sha == a7753795… | `cargo tree -e no-dev \| sha256sum` |
| clippy race (0 new) | `cargo clippy --features race` |

## §F — artifacts

Write `SUMMARY.md` with typed §5 records (gate_result / claim / evidence). Do NOT commit; do NOT run
project-wide formatters; do NOT sweep untracked files. Return the structured typed summary.

## Risk register
- **Byte-unchanged:** every always-compiled edit is `#[cfg(feature="race")]`-gated; the nm gate +
  source guard + cargo-tree sha are the three independent proofs. Re-run all three after edits.
- **Rendezvous determinism:** the release condition is a LOGICAL arrival count via a `watch` flag
  (no lost-wakeup: `borrow_and_update` + `changed()` version compare); the serialized FAIL is a real
  deadlock detected by a generous timeout, never a timing-margin assertion.
- **Send-monopoly blindness (MA-1):** the recursive scan exempts `harness.rs`, so the NEW
  race_burst-body-scoped assertion is the only guard on the new method — it must be genuinely
  fireable (in-body test-bypass control).
