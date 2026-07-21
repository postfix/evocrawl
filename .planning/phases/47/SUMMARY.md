---
author: architect
responsible: architect
phase: 47
milestone: v8.0
status: complete
parent_artifacts:
  - .planning/phases/47/CONTEXT.md
  - .planning/phases/47/PLAN.md
---

# Phase 47 — SUMMARY (Time-based blind SQLi + cmdi)

## What shipped

- `src/oast/timing.rs` — the pinned [RT:M6] contract as pure functions (`TimingContract`,
  `percentile`/`median`, `plan_doses`, `verdict`), 8 unit tests covering Fire/NoFire/Degraded/
  Unavailable, monotonic-response, conditional-pair, uniform-latency negative control.
- `src/oast/clock.rs` — `MockClock::from_elapsed` (per-probe elapsed → absolute before/after script).
- `src/detect/blind_time.rs` (oast-gated) — generic `BlindTimeDetector` with `sqli()`
  (`sqli-blind-time`, CWE-89, High) + `cmdi()` (`cmdi-blind-time`, CWE-78, Critical); injectable
  `Arc<dyn Clock>`; `measure_k` times harness.inject probes; baseline→dose-ladder→verdict→Firm finding;
  reserved `TIME_PROBE_BUDGET=320` partition; honest `family_coverage` (Supported/Degraded/NotObserved).
- Per-engine `TimingPrimitive` corpus with conditional-pair false controls: SQLi mysql/postgres/mssql;
  cmdi posix-sep/subst/ping.
- `detect/mod.rs` module decl; `main.rs` registers both under `#[cfg(oast)]` (default-on-oast,
  `--scan`-selectable).
- `tests/blind_time.rs` — net-free: sqli+cmdi fire on scripted dose-response, uniform-latency negative
  control, erratic-baseline Degraded. `BlindTimeDetector` added to `oast_cfg_coverage` markers.

## Deviations

- SQLi uses 3 engine primitives (mysql/postgres/mssql) rather than enumerating every context;
  numeric-context + other engines are an honest coverage limitation (Firm-capable, not guaranteed).
  Documented in the module; consistent with black-box scope.

## Records

```yaml
handoff:
  record_author: engineer
  accountable_owner: engineer
  id: p47-to-qa
  from: architect
  to: qa
  artifact: .planning/phases/47/SUMMARY.md
  intent: "P47 time-based blind SQLi+cmdi complete. Contract pinned as pure functions (timing.rs, 8 units). Detector fires on scripted dose-response, not on uniform latency (net-free MockClock). Default 351/0 unchanged; oast 457/0."
  status: completed
```
