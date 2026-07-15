---
gsd_state_version: 1.0
status: in-progress
stopped_at: "v3.0 kickoff complete — PROJECT/REQUIREMENTS/ROADMAP + 4-dimension research + folded red-team committed. Next is Phase 14 (Evo foundation & GA core): `anvil-discuss-phase 14` then `anvil-plan-phase 14`. Stand up the standing team at phase-execution start; warm-check SMTC LSP on a real Rust symbol early (cap cert tiers if cold)."
last_updated: "2026-07-15T15:02:41.740Z"
last_activity: 2026-07-15 - v3.0 kickoff complete; roadmap + red-team done.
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
**Current focus:** v3.0 Evolutionary Crawl — bring the EvoCrawl paper's evolutionary/coverage-feedback search into the product. Hybrid substrate (single-static default + opt-in Tier-5 sidecar), black-box fitness only. Roadmap complete; ready to build Phase 14.

## Current Position

Phase: 14 of 20 (v3.0) — Not started (ready to discuss/plan)
Plan: -
Status: v3.0 roadmap complete (phases 14-20) + red-team folded. Ready to begin Phase 14 (Evo foundation & GA core).
Last activity: 2026-07-15 - v3.0 kickoff complete; roadmap + red-team done.

Total Phases: v1.0 = 8 (shipped), v2.0 = 5 (shipped, 9-13), v3.0 = 7 (14-20, not started).
Completed Phases: 13 (all v1.0 + v2.0 shipped).

Progress (v3.0): [          ] 0% (0/7 phases)

## Performance Metrics

- v1.0: 8/8 first-time-pass. v2.0: 5/5 shipped; independent v1 security review (1 High F13-01 remediated); 137/148 tests, static musl (ldd-clean), send-monopoly + sec02 SMTC specs 0 findings, MILESTONE-AUDIT PASS. debt=0.
- v3.0 kickoff: 4-dimension research + synthesis; independent roadmap red-team SHIP-WITH-CHANGES (3 blockers + 12 majors + 4 minors, all folded).

## Accumulated Context

### Decisions

Full log in PROJECT.md. v1.0: greenfield Rust; tiered ladder (HTML→static-JS→handlers→bounded QuickJS); single static musl (rustls) standing invariant; auth stateless/stateful; OAuth2. v2.0: independent v1 security review first (gating) + active reflected/stored XSS + IDOR; single-static held. **v3.0: paper-grounded evolutionary crawl (NDSS 2025 EvoCrawl). HYBRID substrate (single-static default over HTTP + Tier-4 QuickJS interaction sequences; opt-in Tier-5 browser sidecar as a SEPARATE crate for faithful DOM genes + execution XSS) + BLACK-BOX fitness proxies only (canary-echo primary for inferred submission; never read target DB/coverage). Deferred to v4: grey-box lab-mode fitness, cross-object IDOR, redb frontier, file-upload/multipart, non-Linux, full live-DOM XSS taint. Red-team folded: harness must extend HarnessResult (headers+final-URL) + a multi-field-submit method (both P15); gate-denied submission = NEUTRAL fitness; R_submit is a calibration GATE not a measurement; determinism scoped to canned responses + coordinator barrier + fixture-state reset.**

### Pending Todos

None.

### Blockers/Concerns

- Permanent fidelity tension: default (no-browser) path is "inspired by" the paper (FAITHFUL GA algorithm, APPROXIMATED black-box signals); full fidelity lives only in the opt-in Tier-5 sidecar. The dominant reward (form submission) is inferred black-box in both paths — honestly labelled, never claimed as confirmed.
- Value risk (surfaced early by design): if default-path evo ≈ BFS (Tier-4 stubs the DOM, so dependency tracking is weakest there), Phase 17's quantified value gate + mini nodt ablation redirects effort to the sidecar rather than discovering it at release.
- Deferred to v4 (tracked): grey-box/instrumented lab-mode fitness + coverage-benchmark parity, cross-object IDOR, file-upload/multipart, redb resumable frontier, non-Linux, full live-DOM XSS taint / blind XSS.

## Session Continuity

Last session: 2026-07-15
Stopped at: v3.0 kickoff complete — PROJECT/REQUIREMENTS/ROADMAP + 4-dimension research + folded red-team committed. Next is Phase 14 (Evo foundation & GA core): `anvil-discuss-phase 14` then `anvil-plan-phase 14`. Stand up the standing team at phase-execution start; warm-check SMTC LSP on a real Rust symbol early (cap cert tiers if cold).
Resume file: None
