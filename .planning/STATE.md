---
gsd_state_version: 1.0
status: v12.0 — CLOSED (SHIPPED 2026-07-21). 12/12 requirements validated (MULTISTEP-01..08, OUT-15, SEC-14, BUILD-23/24). Independent security review PASSED (0 findings). MILESTONE-AUDIT = PASS (HIGH grounding). debt=0.
stopped_at: "v12.0 milestone close complete. All phase artifacts (CONTEXT, PLAN, SUMMARY, VERIFICATION), SECURITY-REVIEW-v12.md, MILESTONE-AUDIT-v12.md, and rotation (MILESTONES.md, PROJECT.md, STATE.md) committed."
last_updated: "2026-07-21T00:00:00.000Z"
last_activity: 2026-07-21 - v12.0 phase 73 close (OUT-15/SEC-14/BUILD-24 + docs + security review + audit + rotation). Default 367/0; multistep 702/0; combined 702/0.
progress:
  total_phases: 4
  completed_phases: 4
  total_plans: 4
  completed_plans: 4
  percent: 100
---

# Project State

## Project Reference

See: .planning/PROJECT.md (updated 2026-07-21)

**Core value:** Reach the surface other crawlers can't — authenticated + JS-derived — as one fast static Rust binary.
**Current focus:** v12.0 CLOSED — Multi-step business-logic: workflow bypass + source-to-sink chains.
**Status:** CLOSED (SHIPPED 2026-07-21).

## Current Position

Phase: **v12.0 phase 73 CLOSED**
Plan: Honest output, safety, determinism & close (OUT-15/SEC-14/BUILD-24 + docs + security review + MILESTONE-AUDIT + rotation) — complete.
Milestone: **v12.0 Multi-step business-logic** — workflow bypass (step skip/replay/reorder via `Harness::replay_flow` + `WorkflowBypassDetector`) + source-to-sink chains (`ChainDetector` over 5 sink classes via `TaintChainRegistry`) over the shipped HTTP + v6/v10/v11 surface, through the one gated `Harness`; feature-gated, zero new default-graph crates, default byte-unchanged; honest coverage + firing negative control; CWE-841/837/89/78/918/601/639 only (CWE-840 PROHIBITED); race/TOCTOU OUT.
Status: **CLOSED** — all gates green, 0 findings, 0 refusals, 0 debt.
Last activity: 2026-07-21 - v12.0 phase 73 close.

Total Phases: v1.0=8 (1-8), v2.0=5 (9-13), v3.0=7 (14-20), v4.0=6 (21-26), v5.0=6 (27-32), v6.0=7 (33-39), v7.0=6 (40-45), v8.0=7 (46-52), v9.0=7 (53-59), v10.0=5 (60-64), v11.0=5 (65-69), v12.0=4 (70-73).
Completed Phases (all milestones): 1-73. NEXT: TBD (see PROJECT.md deferred list).

Progress (v12.0): [##########] 100% — CLOSED (4/4 phases + security review + audit + docs + rotation)

## Performance Metrics

- v1.0-v11.0: see prior STATE.md entries / MILESTONES.md.
- v12.0 close: 12/12 requirements met; **default `cargo test` 367/0** (byte-unchanged; +4 over v11's 363: +2 P70 default gates, +1 P70 workflow_phase invariant, +1 P73 `multistep_send_monopoly`); **`--features multistep` 702/0** (+6 over P72's 696 from `multistep_output.rs`); **`--features multistep,bizlogic,authvuln` 702/0** (feature unification); `multistep_cfg_coverage` 2/2 (default rlib has no multistep-only symbols); `cargo tree -e no-dev` default sha256 == `a7753795…` (byte-identical to v10/v11); `clippy` default 1 pre-existing warning, `--features multistep` 3 pre-existing warnings (zero new). Send-monopoly: `review03` fires under `test-bypass` naming `multistep/mod.rs:58`; dedicated `multistep_send_monopoly` 1/1 default + FIRES; recursive source-scan covers `multistep/**`. Banned-dep-gate includes `--features multistep` block and passes. Honest coverage (every §9.3 status renders, never silently omitted); CWE-841/837/89/78/918/601/639 only (never CWE-840). Credential-clean (SEC-14): no captured secret/PII in findings/logs (dedicated hygiene test). Independent **security review PASSED** (`SECURITY-REVIEW-v12.md`; 0 Critical/High/Medium/Low/Info); **MILESTONE-AUDIT = PASS** (HIGH grounding, system re-read at HEAD). debt=0. Autonomous run (4 phases, 0 escalations). CI-only: musl static-link/ldd/reproducible-artifact legs.

## Accumulated Context

### Decisions

Full log in PROJECT.md. v1.0–v11.0 as before. **v12.0:** workflow bypass + source-to-sink chains complete the business-logic cluster scoped at v11.0 kickoff; race/TOCTOU explicitly OUT; CWE-840 PROHIBITED (MITRE category), so v12 binds CWE-841/837 for workflow bypass and CWE-89/78/918/601/639 for source-to-sink chains; `multistep` = `bizlogic` + `authvuln` feature-composition only; `TaintChainRegistry` is a synchronous sibling to `oast/pending.rs` (not a reuse of `MintedToken`); `Harness::replay_flow` is auth-transition-only and routes through the existing `inject_as_gated` chokepoint; state-changing probes default to `PolicyBlocked` unless `--allow-destructive`.

### Subsystem extension points (v12 shipped; future reuse)

- **Send harness (`src/detect/harness.rs`):** the one send chokepoint (scope → method → destructive → budget → rate) remains unchanged. The `replay_flow` orchestrator extends it, never bypasses it.
- **Detectors (`src/detect/multistep/**`):** the two new business-logic families register into the pluggable `Detector` registry under `#[cfg(feature="multistep")]`.
- **Taint/correlation (`src/detect/multistep/reserved.rs`):** the `TaintChainRegistry` + `drain_and_correlate_chains` pattern is available for future synchronous source-to-sink families.
- **Capability/coverage (`src/capability.rs`):** honest per-family coverage lattice remains the single shared impl.
- **Feature-gating precedent (`multistep`):** v12 adds an off-by-default feature that composes already-shipped features, keeping the default graph byte-unchanged.

### Pending Todos

None. v12.0 is CLOSED. All deferred items (race/TOCTOU, evolutionary API/schema discovery, etc.) live in PROJECT.md "Out of Scope for v12.0" / MILESTONES.md.

### Blockers/Concerns

None. SMTC LSP warm; cargo authoritative. No untracked work remains.

## Session Continuity

Last session: 2026-07-21 (v12.0 milestone CLOSED — P73 close shipped+committed+green).
Stopped at: v12.0 CLOSED. All 4 phases (70-73) + security review (PASS, 0 findings) + MILESTONE-AUDIT (PASS) + rotation done. Nothing uncommitted that belongs to v12.0.

---
*Project state — v12.0 CLOSED. Last updated: 2026-07-21.*
