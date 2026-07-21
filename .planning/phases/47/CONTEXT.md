---
author: architect
responsible: architect
phase: 47
milestone: v8.0
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
parent_artifacts:
  - .planning/ROADMAP.md
  - .planning/REQUIREMENTS.md
  - .planning/phases/46/SUMMARY.md
---

# Phase 47 — CONTEXT (Time-based blind SQLi + cmdi)

## Phase contract

Two calibrated timing-oracle `Detector`s over the P46 `Clock` seam, validating the dose-response
FP + determinism contract on the **collaborator-free** path before the crypto/listener risk (P48).
`kind:"sqli-blind-time"` (CWE-89) + `kind:"cmdi-blind-time"` (CWE-78). Net-free deterministic via
`MockClock` (synthetic timings, no real sleeps); every probe through the harness; reserved budget.

## Pinned statistical contract `[RT:M6]` (the milestone's #1 soundness risk — NOT plan discretion)

- baseline ≥5 samples ⇒ jitter `j` = robust upper quantile (p95) of round-trip.
- delay ladder ≥2 doses `{N1 ≥ max(2s, mult·j), N2 ≈ 2·N1}`.
- FIRE requires ALL of: median-of-k (k≥5) elapsed tracks the injected delay within tolerance for BOTH
  doses; **monotonic dose-response** (N2 measurably slower than N1); the false/negative control stays
  at baseline (well below N1); measured doses above `j`.
- **Firm-capable** — `Degraded` ONLY when jitter is too high to separate doses (`j` above an absolute
  cap), never `Degraded`-by-default. SQLite (no time primitive) ⇒ `Unavailable`.
- Firing negative control: a uniform-latency endpoint MUST NOT fire.

## Locked design decisions (derived)

- **Pure contract in `src/oast/timing.rs`** (`plan_doses` + `verdict` + `median`/`p95` + `MockClock::
  from_elapsed`), unit-tested exhaustively on hand-built `Duration` vecs — this is where the [RT:M6]
  soundness lives.
- **One generic `src/detect/blind_time.rs::BlindTimeDetector`** (oast-gated) parameterized by
  `name`/`cwe`/a per-engine `TimingPrimitive` corpus + an injectable `Arc<dyn Clock>`; two
  constructors `sqli()` / `cmdi()`. Mirrors the v7 one-detector-per-family registration; registered in
  `main.rs` under `oast` alongside the (future) OOB families. Reuses `FamilyBudgets` (the P46
  `sqli-blind-time`/`cmdi-blind-time` partitions), `param_name`, `harness.inject`.
- **Conditional pair:** dose = a delay payload at N seconds; false-control = a boolean-false-guarded
  variant that must NOT delay — proving the injection point controls the timing, not a constant lag.

## Success criteria (from ROADMAP, verifiable)

1. time-based SQLi `Detector` (per-DBMS SLEEP/pg_sleep/WAITFOR; SQLite⇒Unavailable) — monotonic ≥2-dose
   + conditional pair + median-of-k over the injectable `Clock`; `kind:"sqli-blind-time"` CWE-89.
2. time-based cmdi `Detector` (`sleep N`/`ping -c` via shell metacharacters); `kind:"cmdi-blind-time"`
   CWE-78.
3. `[RT:M6]` statistical contract pinned (shape fixed; constants tunable) — Firm-capable, Degraded only
   when jitter blocks separation.
4. honest status (`Degraded` on erratic target); firing negative control (uniform latency MUST NOT
   fire) — deterministic synthetic timings via `Clock`, no real sleeps.
5. runs over HTTP query/form loci (+ `all(oast,proto)` protocol surface); every probe through the
   harness (send-monopoly green, no new token); reserved budget respected.
6. default binary byte-unchanged (cfg-coverage green); `--features oast` builds; family tests net-free
   + deterministic.

## Grounded seams (HEAD)

- `src/oast/clock.rs` Clock/MockClock (P46); `src/detect/inject/budget.rs` OAST_FAMILIES partitions.
- `src/detect/cmdi.rs` (detector template: struct+seen+budgets+obs, run() spend→inject→emit,
  family_coverage); `src/detect/inject/mod.rs::param_name`.
- `src/detect/harness.rs:326` inject; `src/detect/candidate.rs` Candidate/Locus; `findings.rs` Finding.
- `src/main.rs:687-706` inject/oast registration block (add the two detectors under `oast`).

## Records

```yaml
gate_result:
  record_author: architect
  accountable_owner: architect
  id: G47-context
  kind: design_gate
  gates_subject: phase-47
  evaluator: architect
  verdict: pass
  status: accepted
  method:
    - "CONTEXT locked; no design fork; [RT:M6] contract pinned as pure functions in src/oast/timing.rs; one generic BlindTimeDetector (sqli/cmdi) over the P46 Clock seam."
```
