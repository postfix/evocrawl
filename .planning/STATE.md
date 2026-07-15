---
gsd_state_version: 1.0
status: in_progress
stopped_at: PAUSED at Phase 19 design fork (sidecar engine choice) for co-driver decision. Phase 18 complete (committed 6df3a47). Default no-browser path is feature-complete through P18. Chrome+chromium installed; podman vx-juiceshop present. Recommended engine chromiumoxide 0.9.1 (separate crate, JSON-over-stdio). Remaining: P19 (sidecar, may slip) + P20 (release/audit). SMTC LSP DOWN — cargo authoritative.
last_updated: "2026-07-15T18:40:00.000Z"
last_activity: 2026-07-15 - Phase 18 complete (detector wiring + honest output, committed 6df3a47).
progress:
  total_phases: 0
  completed_phases: 0
  total_plans: 0
  completed_plans: 0
  percent: 0
---

# Project State

## Project Reference

See: .planning/PROJECT.md (updated 2026-07-15)

**Core value:** Reach the surface other crawlers can't — authenticated + JS-derived — as one fast static Rust binary.
**Current focus:** v3.0 Evolutionary Crawl — paper-grounded evolutionary search. Hybrid substrate (single-static default + opt-in Tier-5 sidecar), black-box fitness only. Phase 14 done; Phase 15 next.

## Current Position

Phase: 18 of 20 (v3.0) COMPLETE → next is Phase 19 (Opt-in Tier-5 browser sidecar) — PAUSED for co-driver design-fork decision (sidecar engine)
Plan: -
Status: Autonomous build PAUSED at Phase 19 design fork. Roadmap 14-20 locked; 5/7 v3 phases done (14-18). Default path (no-browser) is FEATURE-COMPLETE through P18.
Last activity: 2026-07-15 - Phase 18 complete (detector wiring + honest output, committed 6df3a47).

Total Phases: v1.0 = 8 (shipped), v2.0 = 5 (9-13), v3.0 = 7 (14-20). v3.0: 5/7 complete (Phases 14-18).
Completed Phases (all milestones): 14, 15, 16, 17, 18.

Progress (v3.0): [█████     ] 71% (5/7 phases)

## Performance Metrics

- v1.0: 8/8 first-time-pass. v2.0: 5/5 shipped (MILESTONE-AUDIT PASS). v3.0 kickoff: 4-dim research + synthesis; roadmap red-team SHIP-WITH-CHANGES (3B/12M/4m all folded).
- v3.0 Phase 14: passed first-time; 160 tests (137 baseline + 23 new evo), 0 regressions; ldd-clean static musl; zero new dependency graph growth.

## Accumulated Context

### Decisions

Full log in PROJECT.md. v1.0/v2.0 as before. **v3.0: paper-grounded evolutionary crawl (NDSS 2025 EvoCrawl). HYBRID substrate (single-static default over HTTP + Tier-4 QuickJS interaction sequences; opt-in Tier-5 browser sidecar as a SEPARATE crate for faithful DOM genes + execution XSS) + BLACK-BOX fitness proxies only (canary-echo primary for inferred submission; never read target DB/coverage). Deferred to v4: grey-box lab-mode fitness, cross-object IDOR, redb frontier, file-upload/multipart, non-Linux, full live-DOM XSS taint. Red-team folds: harness extensions (HarnessResult headers+final-URL, multi-field-submit method) in P15; gate-denied submission = NEUTRAL fitness; R_submit is a calibration GATE; determinism scoped to canned responses + coordinator barrier + fixture reset; sidecar = separate crate + CI negative control; value gate + nodt ablation in P17.**

- **Phase 14 decisions:** Executor trait kept SYNCHRONOUS for P14 (no egress); default fitness Weights down-weight submission vs surface (RT:MAJOR-5). Phase-15 follow-ups (from P14 SUMMARY): decide Executor sync-vs-async for real HTTP; enrich SequenceOutcome with retained headers/final-URL; populate real RevealMap + gene elimination (P16); input-value heuristics are P15/EVO-04.

### Pending Todos

None (v3 build todos tracked in the autonomous loop; next = Phase 15).

### Blockers/Concerns

- **REPO HYGIENE (needs co-driver decision):** the entire v2.0 scanner source — `src/detect/`, `tests/{common,detect_integration,idor_*}`, `.planning/phases/10-13/`, `.planning/codebase/`, `.smtc/memories/`, and modified `src/{auth,cli,main,report}.rs` + docs — is UNCOMMITTED/untracked in git. v2 was shipped on disk but its commits only captured planning docs. Not lost by a context clear (files persist on disk), but git history does not contain the v2 scanner. Decide whether to commit it (recommended) before/after resuming v3.
- **SMTC LSP DOWN this session:** semantic layer fails init (service stopped); rust-analyzer is installed but SMTC can't hold it. Cap SMTC-derived claims at Structural tier; rely on cargo build/test/clippy (authoritative for Rust). Re-probe at next session start.
- Permanent fidelity tension: default (no-browser) path is paper-grounded (faithful GA, approximated black-box signals); full fidelity only in the opt-in sidecar. Value risk surfaced early (P17 quantified value gate + nodt ablation).

## Session Continuity

Last session: 2026-07-15
Stopped at: PAUSED after Phase 14 (context-clear requested). Phase 14 committed d239785. Resume the autonomous build at Phase 15 — `anvil-autonomous --from 15` (discovers phases 15-20 from ROADMAP) or `anvil-discuss-phase 15`. Stand up the standing team at phase-execution start; re-probe SMTC LSP (cap tiers if still cold); consider committing the uncommitted v2 source first.
Resume file: None
