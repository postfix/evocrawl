---
author: architect
responsible: architect
phase: 47
milestone: v8.0
status: complete
parent_artifacts:
  - .planning/phases/47/CONTEXT.md
---

# Phase 47 — PLAN (Time-based blind SQLi + cmdi)

## Sub-plan A — pinned statistical contract (`src/oast/timing.rs`) [RT:M6]
Pure functions: `TimingContract` (min_baseline 5, k 5, jitter_mult 8, base_delay 2s, max_jitter 1s,
tolerance 0.5), `percentile`/`median`, `plan_doses → DosePlan{Unavailable,Degraded,Ready{jitter,n1,n2}}`,
`verdict → {Fire,NoFire}` (tracks both doses ∧ monotonic ∧ false-at-baseline ∧ above-jitter). Exhaustive
unit tests. `MockClock::from_elapsed` added to `clock.rs` for net-free per-probe timing scripts.

## Sub-plan B — generic detector (`src/detect/blind_time.rs`, oast-gated)
`BlindTimeDetector{name,cwe,severity,primitives,clock:Arc<dyn Clock>,budgets,contract,seen,obs}` +
`sqli()`/`cmdi()`/`with_clock()`. `measure_k` times k harness.inject probes via the clock; `run()`
= baseline→plan_doses→per-primitive dose1/dose2/false→verdict→emit Firm finding. Per-engine
`TimingPrimitive` corpus (mysql/postgres/mssql; posix-sep/subst/ping) with conditional-pair false
controls. Reserved `TIME_PROBE_BUDGET=320` partition. `family_coverage` = Supported/Degraded/NotObserved.

## Sub-plan C — wiring + tests
`detect/mod.rs` module decl; `main.rs` registers `sqli()`+`cmdi()` under `#[cfg(oast)]`.
`tests/blind_time.rs` (net-free): fires on scripted dose-response (sqli+cmdi), uniform-latency negative
control, erratic-baseline Degraded. `BlindTimeDetector` added to `oast_cfg_coverage` markers.

## Verification
Contract unit tests (timing 8); detector integration (blind_time 4); cfg-coverage; default byte-unchanged;
`--features oast` green; clippy clean; send-monopoly (blind_time uses only harness.inject, no new token).
