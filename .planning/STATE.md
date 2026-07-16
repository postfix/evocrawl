---
gsd_state_version: 1.0
status: milestone_shipped
stopped_at: "v4.0 Durability & Deep Detection SHIPPED (6/6 phases 21-26; all committed, HEAD 1b89f6c). 276 default / 283 persist tests green; banned-dep-class gate + firing negative control; send-monopoly source-scan + firing bypass; independent security review PASSED (no High/Critical, 2 Info closed with tests); MILESTONE-AUDIT PASS. debt=0. ENV CAVEAT (co-driver ratify before tagging): the static-musl-link + ldd + reproducible-release legs (BUILD-07/08 hardware half) could NOT run — x86_64-linux-musl-gcc absent, no sudo; deferred to CI. banned-dep-CLASS verified via cargo tree + runnable scripts/banned-dep-gate.sh. NEXT: run the ldd/reproducibility legs in a musl-gcc CI env, then anvil-new-milestone for v5+."
last_updated: "2026-07-16T12:00:00.000Z"
last_activity: 2026-07-16 - v4.0 milestone SHIPPED (phases 21-26; security review PASSED; MILESTONE-AUDIT PASS)
progress:
  total_phases: 6
  completed_phases: 6
  total_plans: 6
  completed_plans: 6
  percent: 100
---

# Project State

## Project Reference

See: .planning/PROJECT.md (updated 2026-07-16)

**Core value:** Reach the surface other crawlers can't — authenticated + JS-derived — as one fast static Rust binary.
**Current focus:** v4.0 Durability & Deep Detection — redb resumable frontier (opt-in) + cross-object IDOR (object-enumeration BOLA) + file-upload/multipart interaction + full live-DOM XSS taint (sidecar). Single-static-musl default + black-box discipline held.

## Current Position

Phase: v4.0 SHIPPED (all 6 phases 21-26 complete)
Plan: -
Status: v4.0 Durability & Deep Detection SHIPPED — 276 default / 283 persist tests green; security review PASSED; MILESTONE-AUDIT PASS. debt=0.
Last activity: 2026-07-16 - v4.0 milestone shipped + closed

Total Phases: v1.0 = 8 (1-8), v2.0 = 5 (9-13), v3.0 = 7 (14-20), v4.0 = 6 (21-26) — all shipped.
Completed Phases (all milestones): 1-26.

Progress (v4.0): [==========] 100% (6/6 phases) — SHIPPED

## Performance Metrics

- v1.0: 8/8 first-time-pass. v2.0: 5/5 shipped (MILESTONE-AUDIT PASS). v3.0: 7/7 shipped (MILESTONE-AUDIT PASS; security review DONE, no High/Critical).
- v3.0 close: 221 (default) / 233 (jstier4_qjs) tests green; static musl binary ~5.75 MB (ldd-clean); debt=0.
- v4.0 kickoff: 4-dim research (redb/BOLA/multipart/DOM-taint, all HIGH-confidence, cited); roadmap red-team SHIP-WITH-CHANGES (2 blockers / 7 majors / 5 minors — ALL folded). Substrate claims independently verified TRUE (inject_as gating, HarnessResult headers/final_url, sequential run_scan, proto serde-only, redb MSRV met by 1.96.0 pin).

## Accumulated Context

### Decisions

Full log in PROJECT.md. v1.0/v2.0/v3.0 as before. **v4.0: burn down the v4 backlog — (1) redb resumable frontier (opt-in persistence flag, off by default; redb is pure-Rust so single-static-musl default holds); (2) cross-object IDOR / object-enumeration BOLA (enumerate sibling objects at the id locus, feed the existing `replay_as` + `normalize` + `similarity` differential-replay core — v2 is same-object only); (3) file-upload/multipart interaction (new multipart send path through the v2 send-monopoly gates; restores the paper's w3 fill reward to the evo harness); (4) full live-DOM XSS taint in the opt-in Tier-5 sidecar (sidecar-only). Constraints held: single-static-musl default, multipart obeys send-monopoly gates, black-box fitness only. Deferred beyond v4: grey-box lab fitness (DB-binlog/coverage), non-Linux release engineering.**

### v4 subsystem extension points (grounded)

- **IDOR (`src/detect/idor.rs`):** v2 = same-object cross-identity differential replay. Reusable core for cross-object: `Harness::replay_as` (gated GET-only), `normalize()` (UUID/epoch/CSRF stripping), `similarity()` (normalized-eq + Jaccard, thresholds 0.85 / 0.98 Firm). Cross-object adds an id-enumeration step at `Locus::PathSegment`/id-like `QueryParam` before the same decision procedure.
- **Send harness (`src/detect/harness.rs`):** send monopoly via `inject`/`inject_as`/`replay_as`; gate order scope→method→destructive→budget→rate. Multipart send path must extend this, not bypass it.
- **Evo executor (`src/evo/default_executor.rs`):** black-box fitness reuses `idor::normalize` for R_state novelty; w3 fill reward was dropped in v3 for lack of a send path — multipart restores it.
- **Tier-5 sidecar:** chromiumoxide `SidecarExecutor` (v3 P19) with execution XSS + MutationObserver deps — the substrate for full live-DOM taint.

### Pending Todos

None (v4 build todos tracked once the roadmap lands; next = requirements → roadmap).

### Blockers/Concerns

- **SMTC LSP was cold through v3:** semantic layer failed init; rust-analyzer installed but SMTC couldn't hold it. Cap SMTC-derived claims at Structural tier; cargo build/test/clippy is authoritative for Rust. Re-probe at phase-execution start.
- Permanent fidelity tension carried from v3: default (no-browser) path is black-box-approximate; full fidelity only in the opt-in sidecar. v4 live-DOM taint deepens the sidecar side only.

## Session Continuity

Last session: 2026-07-16
Stopped at: v4.0 ROADMAP created (6 phases 21-26; red-team folded) + unified DAST architecture adopted as north-star (review + 3 red-team passes; committed eef9e47). Next: `anvil-discuss-phase 21` (cross-object BOLA) or `anvil-plan-phase 21`. Stand up the standing team + re-probe SMTC LSP at phase-execution start. North-star: docs/ideal_modern_dast_architecture_unified_evolutionary_v3.md + docs/ideal_modern_dast_architecture_REVIEW.md (8 guardrails) + .planning/architecture-review/.
Resume file: None
