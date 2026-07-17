---
gsd_state_version: 1.0
status: milestone_active
stopped_at: "v6.0 Protocol reconstruction kicked off 2026-07-17. Defining requirements -> roadmap. Prior: v5.0 SHIPPED+CLOSED (phases 27-32; 341/352 tests green; security review PASSED 68d0728; MILESTONE-AUDIT PASS f41c48a; debt=0)."
last_updated: "2026-07-17T12:00:00.000Z"
last_activity: 2026-07-17 - v6.0 (Protocol reconstruction) kicked off
progress:
  total_phases: 0
  completed_phases: 0
  total_plans: 0
  completed_plans: 0
  percent: 0
---

# Project State

## Project Reference

See: .planning/PROJECT.md (updated 2026-07-17)

**Core value:** Reach the surface other crawlers can't — authenticated + JS-derived — as one fast static Rust binary.
**Current focus:** v6.0 Protocol reconstruction — protocol-aware reach via a uniform `ProtocolAdapter` contract (§9.2, no adapter bypasses the gated send chokepoint), OpenAPI/REST recovery (§9.4), GraphQL recovery (§9.5), a WebSocket adapter, and an honest capability registry (§9.3); typed dependency edges grown from `evo/deps.rs` finding-gated. All adapters feature-gated so the single-static-musl default is byte-unchanged; 8 guardrails held.

## Current Position

Phase: Not started (roadmap approved; discuss phase 33 next)
Plan: -
Status: v6.0 Protocol reconstruction — roadmap APPROVED (7 phases, 33-39; 20 reqs; red-team SHIP-WITH-CHANGES folded). Ready to build. NEXT: /anvil-discuss-phase 33.
Last activity: 2026-07-17 - Milestone v6.0 started

Total Phases: v1.0 = 8 (1-8), v2.0 = 5 (9-13), v3.0 = 7 (14-20), v4.0 = 6 (21-26), v5.0 = 6 (27-32) — all shipped. v6.0 = 7 (33-39).
Completed Phases (all milestones): 1-32.

Progress (v6.0): [          ] 0% (0/7 phases) — roadmap approved, build not started

## Performance Metrics

- v1.0: 8/8 first-time-pass. v2.0: 5/5 shipped (MILESTONE-AUDIT PASS). v3.0: 7/7 shipped (MILESTONE-AUDIT PASS; security review DONE, no High/Critical).
- v3.0 close: 221 (default) / 233 (jstier4_qjs) tests green; static musl binary ~5.75 MB (ldd-clean); debt=0.
- v4.0 close: 22/22 reqs; 276 (default) / 283 (persist) tests green; default+persist static-PIE musl release binaries ldd-clean; sidecar built; isolation-gate PASS + banned-dep-class gate + firing negative controls; security review PASSED (2 Info closed); MILESTONE-AUDIT PASS. debt=0.
- v5.0 close: 19/19 reqs; 341 (default) / 352 (persist) tests green; no new crate (Cargo.lock byte-unchanged); send-monopoly + banned-dep-class gates held with firing negative controls; independent security review PASSED (no High/Critical; 3 Info tracked); MILESTONE-AUDIT PASS; debt=0. Autonomous run (6 phases, 0 design-fork/blocker escalations). CI-only: musl static-link/ldd/reproducible-artifact legs.

## Accumulated Context

### Decisions

Full log in PROJECT.md. v1.0–v3.0 as before. **v4.0:** redb resumable frontier (opt-in) + cross-object IDOR/BOLA + file-upload/multipart + full live-DOM XSS taint (sidecar). **v5.0:** the one new primitive (actor-independent control-state vs per-actor actor-overlay) + target-revision pinning + widened relational-authz matrix (cross-tenant/role/lifecycle) under a generalized honesty contract; no new crate. **v6.0:** protocol reconstruction — a uniform `ProtocolAdapter` contract (§9.2) + OpenAPI/REST recovery (§9.4) + GraphQL recovery (§9.5) + WebSocket adapter + honest capability registry (§9.3); typed dependency edges grown finding-gated. Every send stays behind the one harness chokepoint; adapters feature-gated so the single-static-musl default is byte-unchanged; black-box + no-new-vuln-family-without-oracle held.

### v6 subsystem extension points (to ground fully at phase-discuss time)

- **Send harness (`src/detect/harness.rs`):** the one send chokepoint (gate order scope→method→destructive→budget→rate). §9.2's "no adapter may bypass the universal execution service" MUST fold into this — GraphQL/REST/WS synthesized messages execute through the harness, not a parallel client.
- **Crawl surface / frontier + extraction:** recovered operations (OpenAPI/GraphQL/WS) fold into the existing frontier + attack-surface inventory; reuse the extraction/output plumbing.
- **Detectors (`src/detect/`):** v6 recovers + exercises surface and reuses the existing XSS/IDOR/BOLA detectors — no new vuln family (that's v7).
- **Evo deps (`src/evo/deps.rs`):** current untyped reveal-map (`RevealMap`/`ObservedRevealMap`); v6 grows typed §6.8 edges only where a recovered operation needs an ordering the untyped map can't express.
- (SMTC/archaeologist grounding pass at phase-discuss time; codebase MAP.md refreshed 2026-07-17.)

### Pending Todos

Roadmap approved (phases 33-39). NEXT = /anvil-discuss-phase 33 (Adapter contract, capability registry & guardrail extension). Per-phase build todos land at execute time.

### Blockers/Concerns

- **SMTC LSP: RESOLVED (v4 close).** `rustup component add rust-analyzer` + daemon restart → LSP warm (references/type `lsp_verified`, Decision-tier available). Re-probe at phase-execution start. The `.smtc` send-monopoly spec's `find_sinks` still yields 0 (an smtc Rust-sink-detection limit, NOT LSP coldness) — cargo source-scan tests remain the load-bearing send-monopoly gate.
- Permanent fidelity tension from v3: default (no-browser) path is black-box-approximate; full fidelity only in the opt-in sidecar. v6 protocol adapters are feature-gated the same way — the default binary stays single-static.
- **New for v6:** WS/GraphQL/OpenAPI adapters MUST NOT pull a C/`*-sys`/OpenSSL dependency into the default graph — client crates feature-gated + the banned-dep-class gate must stay green. Confirm pure-Rust/rustls options at research time.

## Session Continuity

Last session: 2026-07-17
Stopped at: v6.0 Protocol reconstruction kicked off — PROJECT.md + STATE.md updated, defining requirements next. Prior: v5.0 SHIPPED+closed (security PASSED, MILESTONE-AUDIT PASS, debt=0).
Resume file: None
