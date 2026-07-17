---
gsd_state_version: 1.0
status: in_progress
stopped_at: "Phase 29 (Control-state vs actor-overlay — the one new primitive, highest design risk) SHIPPED + verified (commits a991b74/8aaa784). ControlState (src/state.rs; collapse-by-structure_signature-EQUALITY RT:MAJOR-5, τ untouched) + ActorStateOverlay over a SHARED state_id (owner+peer share one state_id — BOLA differential invariant proven); deterministic HashMap<state_id,ControlState> index at the apply_esm_batch barrier; persist SCHEMA_VERSION 1→2, default-graph serde-edge-free (cfg_attr persist). All 8 load-bearing invariant tests pass. 315 default / 326 persist tests green (driver-confirmed: state_model 8/8, persist 8/8). NEXT: Phase 30 (Widened relational-authz matrix — dominant FP risk)."
last_updated: "2026-07-17T03:00:00.000Z"
last_activity: 2026-07-17 - Phase 29 shipped (autonomous run)
progress:
  total_phases: 0
  completed_phases: 0
  total_plans: 0
  completed_plans: 0
  percent: 0
---

# Project State

## Project Reference

See: .planning/PROJECT.md (updated 2026-07-16)

**Core value:** Reach the surface other crawlers can't — authenticated + JS-derived — as one fast static Rust binary.
**Current focus:** v5.0 State-aware model — the one new semantic primitive (actor-independent control-state vs per-actor actor-overlay), target-revision pinning, and a widened relational-authz matrix (cross-tenant/role/lifecycle) on v4's BOLA engine. Single-static-musl default + one gated send chokepoint + black-box discipline held; over-engineering cluster deferred per the 8 guardrails.

## Current Position

Phase: 30 — Widened relational-authz matrix (next; autonomous run in flight; DOMINANT FP risk)
Plan: -
Status: Phases 27-29 SHIPPED + verified (315/326 tests green). Autonomous v5.0 run driving 27-32. NEXT: Phase 30 (cross-tenant + read-only BFLA + operator-gated lifecycle, generalized honesty contract).
Last activity: 2026-07-17 - Phase 29 shipped

Total Phases: v1.0 = 8 (1-8), v2.0 = 5 (9-13), v3.0 = 7 (14-20), v4.0 = 6 (21-26) — all shipped.
Completed Phases (all milestones): 1-29.

Progress (v4.0): [==========] 100% (6/6 phases) — SHIPPED

## Performance Metrics

- v1.0: 8/8 first-time-pass. v2.0: 5/5 shipped (MILESTONE-AUDIT PASS). v3.0: 7/7 shipped (MILESTONE-AUDIT PASS; security review DONE, no High/Critical).
- v3.0 close: 221 (default) / 233 (jstier4_qjs) tests green; static musl binary ~5.75 MB (ldd-clean); debt=0.
- v4.0 kickoff: 4-dim research (redb/BOLA/multipart/DOM-taint, all HIGH-confidence, cited); roadmap red-team SHIP-WITH-CHANGES (2 blockers / 7 majors / 5 minors — ALL folded). Substrate claims independently verified TRUE (inject_as gating, HarnessResult headers/final_url, sequential run_scan, proto serde-only, redb MSRV met by 1.96.0 pin).
- v4.0 close: 22/22 reqs; 276 (default) / 283 (persist) tests green; default+persist static-PIE musl release binaries ldd-clean; sidecar built; isolation-gate PASS + banned-dep-class gate + firing negative controls; security review PASSED (2 Info closed); MILESTONE-AUDIT PASS. debt=0. Env fixed mid-session: musl-tools + rust-analyzer component installed → BUILD-07/08 hardware legs verified locally + SMTC LSP warm.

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

- **SMTC LSP: RESOLVED (v4 close).** Cold through v3 + most of v4 because `~/.cargo/bin/rust-analyzer` was a rustup proxy with no installed component; `rustup component add rust-analyzer` + daemon restart → LSP warm (references/type `lsp_verified`, Decision-tier available). The `.smtc` send-monopoly spec's `find_sinks` still yields 0 (a spec/smtc Rust-sink-detection limit, NOT LSP coldness) — cargo source-scan tests remain the load-bearing send-monopoly gate.
- Permanent fidelity tension carried from v3: default (no-browser) path is black-box-approximate; full fidelity only in the opt-in sidecar. v4 live-DOM taint deepens the sidecar side only.

## Session Continuity

Last session: 2026-07-17
Stopped at: Phase 27 (Principal & relation model) CONTEXT gathered + committed (60b4538); 8 decisions locked, ledger-clean. NEXT: anvil-plan-phase 27.
Resume file: .planning/phases/27/CONTEXT.md
