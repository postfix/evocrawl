---
author: architect
responsible: architect
phase: 47
milestone: v8.0
status: complete
verdict: passed
parent_artifacts:
  - .planning/phases/47/SUMMARY.md
---

# Phase 47 — VERIFICATION (Time-based blind SQLi + cmdi)

Verdict: **passed**. All 6 SCs met (cargo-grounded).

| SC | Evidence |
|----|----------|
| 1 time-based SQLi (per-DBMS; SQLite⇒none) monotonic ≥2-dose + conditional pair + median-of-k over Clock | `sqli_fires_on_scripted_dose_response` green (`kind:"sqli-blind-time"`, CWE-89, Supported); `sqli_primitives` = mysql/postgres/mssql; contract in `timing.rs` |
| 2 time-based cmdi (shell metacharacters) | `cmdi_fires_on_scripted_dose_response` green (`kind:"cmdi-blind-time"`, CWE-78) |
| 3 [RT:M6] contract pinned; Firm-capable; Degraded only when jitter blocks separation | `timing::tests` (8): plan Unavailable/Degraded/Ready, verdict Fire + 3 NoFire cases (uniform, false-control-also-delays, no-monotonic-response); `plan_degraded_on_erratic_target` |
| 4 honest status + firing negative control (uniform MUST NOT fire) via synthetic timings | `uniform_latency_does_not_fire` (NotObserved, 0 findings); `erratic_baseline_is_degraded` (Degraded); `MockClock`, no real sleeps |
| 5 HTTP loci; every probe through harness; reserved budget | detector `candidates()` = CandidateExtractor(+proto synth); `measure_k` uses `harness.inject` only (send-monopoly source-scan green); `TIME_PROBE_BUDGET` reserved partition |
| 6 default byte-unchanged; `--features oast` builds; net-free deterministic | default 351/0 (unchanged from P46 — blind_time/timing oast-gated); oast 457/0; `oast_cfg_coverage` green (BlindTimeDetector marker absent from default rlib, present under oast) |

## Test evidence (cargo, authoritative)
- Default suite: **351 passed / 0 failed** (unchanged — no default-visible tests added).
- `--features oast`: **457 passed / 0 failed** (was 445 at P46 + 12: timing 8, blind_time 4).
- `cargo clippy --features oast --lib`: no new warnings (only the pre-existing v7 `sarif.rs:171`
  `manual_contains`, out of scope).
- Send-monopoly: `blind_time.rs` reaches the client only via `harness.inject` (zero new
  `reqwest`/`.send(`/`.execute(` token) — `review03_send_monopoly_no_direct_reqwest_in_detect` green.

## Records

```yaml
gate_result:
  record_author: architect
  accountable_owner: qa
  id: G47-verify
  kind: phase_verification
  gates_subject: phase-47
  evaluator: architect
  verdict: pass
  status: accepted
  method:
    - "6/6 SCs. Contract pinned+unit-tested (timing.rs 8). Detector fires on scripted dose-response (sqli+cmdi), not on uniform latency; Degraded on erratic baseline. Default 351/0 unchanged; oast 457/0. Send-monopoly green (harness.inject only)."
```
