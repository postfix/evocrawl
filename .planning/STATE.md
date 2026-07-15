---
gsd_state_version: 1.0
status: in-progress
stopped_at: "v3.0 Evolutionary Crawl kickoff IN PROGRESS. Scope grounded in the NDSS 2025 EvoCrawl paper (.planning/reference/paper/). Co-driver resolved the load-bearing design fork: the paper is intrinsically browser-driven + grey-box (TestCafe/rrweb/DB-binlog/coverage-agent), which collides with the locked single-static-binary/no-browser/black-box constraints. Resolution: HYBRID substrate (single-static default: evo over HTTP + Tier-4 QuickJS interaction sequences; opt-in Tier-5 browser sidecar for faithful DOM-interaction search + execution XSS) + BLACK-BOX fitness proxies only (no target instrumentation). PROJECT.md updated. Next: parallel domain research (paper-anchored) -> REQUIREMENTS.md -> ROADMAP.md (phases 14+) -> red-team gate."
last_updated: "2026-07-15T14:30:00.000Z"
last_activity: "2026-07-15 - v3.0 kickoff: paper read + checked twice, design fork resolved (hybrid + black-box fitness), PROJECT.md updated; defining requirements next."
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
**Current focus:** v3.0 Evolutionary Crawl — bring the EvoCrawl paper's evolutionary/coverage-feedback search into the product. Hybrid substrate (single-static default + opt-in Tier-5 sidecar), black-box fitness only. Defining requirements.

## Current Position

Phase: Not started (defining v3.0 requirements)
Plan: -
Status: v3.0 kickoff — design fork resolved (hybrid + black-box fitness); running paper-anchored research, then requirements + roadmap (phases 14+).
Last activity: 2026-07-15 - v3.0 kickoff, PROJECT.md updated for paper-grounded hybrid scope.

Total Phases: v1.0 = 8 (shipped), v2.0 = 5 (shipped, phases 9–13). v3.0 roadmap not yet created.
Completed Phases: 13 (all v1.0 + v2.0 shipped).

Progress (v3.0): [          ] 0% (roadmap pending)

## Performance Metrics

- v1.0: 8/8 phases first-time-pass. v2.0: 5/5 phases shipped; independent v1 security review (1 High F13-01 remediated); 137/148 tests, static musl (ldd-clean), send-monopoly + sec02 SMTC specs 0 findings, MILESTONE-AUDIT PASS. debt=0.

## Accumulated Context

### Decisions

Full log in PROJECT.md. v1.0-shaping: greenfield Rust product (POC = idea reference); tiered analysis ladder (HTML→static-JS(oxc)→handlers→bounded QuickJS(rquickjs)); single static musl (rustls-ring) standing invariant; auth split stateless/stateful; OAuth2 via closure over reqwest. v1 close: shipped with security review deferred. v2.0: independent v1 security review first (gating) + active reflected/stored XSS + IDOR on the existing surface; single-static held (no browser). **v3.0: paper-grounded evolutionary crawl (NDSS 2025 EvoCrawl). Design fork resolved by co-driver — the paper is browser-driven + grey-box, so: HYBRID substrate (single-static default over HTTP + Tier-4 QuickJS interaction sequences; opt-in Tier-5 browser sidecar for faithful DOM genes + execution XSS) and BLACK-BOX fitness proxies only (never require target DB-binlog/coverage instrumentation). Tier-5 becomes opt-in this milestone (not deferred); grey-box lab-mode fitness, cross-object IDOR, redb frontier, non-Linux remain deferred.**

### Pending Todos

None.

### Blockers/Concerns

- Fidelity-vs-constraint tension is real and permanent: the default (no-browser) path is "inspired by" the paper, not a faithful reproduction; full paper fidelity lives only in the opt-in Tier-5 sidecar path. The dominant fitness reward (form-submission via DB binlog) is approximated black-box in both paths — a known, honestly-labeled fidelity gap.
- Deferred to later milestones (tracked): grey-box/instrumented lab-mode fitness + code-coverage benchmark parity, cross-object IDOR, redb resumable frontier, non-Linux targets, full live-DOM XSS taint beyond the sidecar execution oracle.

## Session Continuity

Last session: 2026-07-15
Stopped at: v3.0 kickoff in progress — PROJECT.md updated for the paper-grounded hybrid scope; next is paper-anchored parallel research, then REQUIREMENTS.md, then ROADMAP.md (phases 14+) with a red-team gate. Stand up the standing team (engineer, qa, security-engineer, codebase-archaeologist) at phase-execution start; warm-check SMTC LSP on a real Rust symbol early.
Resume file: None
