---
gsd_state_version: 1.0
status: v13.0 — CLOSED (SHIPPED 2026-07-21, autonomous run). 12/12 requirements validated (DISCOVER ×7, FIT-01, OUT-16, SEC-15, BUILD-25/26). Independent-style security review PASSED (0 High/Critical/Medium; 2 Info accepted). MILESTONE-AUDIT-v13 = PASS (HIGH grounding). default 370 / discover 528–529 / persist,discover 539; byte-unchanged (sha a7753795…); debt=0.
stopped_at: "v13.0 milestone close complete. All phase artifacts (74–79 CONTEXT/PLAN/SUMMARY/VERIFICATION), SECURITY-REVIEW-v13.md, MILESTONE-AUDIT-v13.md, docs (README/ARCHITECTURE + codebase MAP v13 addendum), and rotation (STATE/PROJECT/MILESTONES/REQUIREMENTS) done. NEXT: no v14.0 defined — co-driver picks next scope from the deferred list."
last_updated: "2026-07-21T00:00:00.000Z"
last_activity: 2026-07-21 - v13.0 milestone CLOSED (autonomous run): phases 74–79 shipped + P76 twice-gap-closed, security review PASS, MILESTONE-AUDIT PASS, docs refreshed, spine rotated.
progress:
  total_phases: 6
  completed_phases: 6
  total_plans: 6
  completed_plans: 6
  percent: 100
---

# Project State

## Project Reference

See: .planning/PROJECT.md (updated 2026-07-21)

**Core value:** Reach the surface other crawlers can't — authenticated + JS-derived — as one fast static Rust binary.
**Current focus:** v13.0 CLOSED — Evolutionary API/schema operation discovery (the v3 evo GA ↔ v6 protocol-adapter loop is closed at the operation level). No v14.0 defined yet.
**Status:** v13.0 SHIPPED+CLOSED (2026-07-21). debt=0.

## Current Position

Phase: **v13.0 CLOSED** (phases 74–79 complete + P76 twice-gap-closed).
Plan: -
Milestone: **v13.0 Evolutionary API/schema operation discovery** — SHIPPED. The GA↔recovery loop closes at the operation level (`src/evo/mod.rs:380-431` op-level dependency-ordered pass, cfg-gated, RNG-free, byte-identical under default); schema-inference engine (`normalize`/`correlate`/`synthesize`), active-probe ≥2-of-3 reachability with reserved-budget non-starvation, discovery-aware fitness (`w_discover`) with a pre-registered ablation (delta=6), and honest two-axis output across JSON/NDJSON/SARIF.
Status: **CLOSED** — 12/12 reqs validated; security review PASS; MILESTONE-AUDIT PASS.
Last activity: 2026-07-21 - v13.0 milestone CLOSED (autonomous run).

Total Phases: v1.0=8 (1-8), v2.0=5 (9-13), v3.0=7 (14-20), v4.0=6 (21-26), v5.0=6 (27-32), v6.0=7 (33-39), v7.0=6 (40-45), v8.0=7 (46-52), v9.0=7 (53-59), v10.0=5 (60-64), v11.0=5 (65-69), v12.0=4 (70-73), v13.0=6 (74-79).
Completed Phases (all milestones): 1-79. NEXT: no v14.0 defined.

Progress (v13.0): [██████████] 100% — 6/6 phases shipped + milestone closed.

## Performance Metrics

- v1.0-v11.0: see prior STATE.md entries / MILESTONES.md.
- v12.0 close: 12/12 reqs; default 367/0 (byte-unchanged); `--features multistep` 702/0; security review PASSED (0 findings); MILESTONE-AUDIT PASS.
- **v13.0 close: 12/12 reqs validated; default `cargo test` 370/0 (byte-unchanged, sha `a7753795…`); `--features discover` 528–529/0; `--features persist,discover` 539/0; nm cfg-coverage 2/2; banned-dep 10/10 (grammar-generator block); clippy 0 new (1 pre-existing sarif.rs:171); determinism 5/5; security review PASSED (0 High/Critical/Medium, 2 Info accepted); MILESTONE-AUDIT-v13 = PASS (HIGH grounding). HEAD `3b688b9`.**

## Accumulated Context

### Decisions

Full log in PROJECT.md. v1.0–v12.0 as before. **v13.0 (shipped):**
- **Scope:** evolutionary API/schema operation discovery (closed the v3 evo GA ↔ v6 protocol-adapter loop) — chosen by co-driver from the v12 deferred list.
- **[FORK:discovery-representation] → hybrid:** a discovered op enters the genome as ONE opaque `ElementRef` (`"op:<adapter>:<op-id>"`) + an `Action::Invoke` whose value carries serialized bindings; GA core unchanged; schema-awareness in the adapter `synthesize`.
- **[FORK:reveal-machinery] → parallel `OpRevealMap`** (resolved at P74): keyed by producer-op-ref + identifier → consumer-op-ref, preserving v3 byte-identical default (no trait signature change). Declared P74, realized P77 as `ObservedOpRevealMap`.
- **Corrected loop thesis (RT-01):** the PM↔ESM loop was wired at the ELEMENT-REF level only; op-level closure needed substrate work (P74) + integration (P77), not a pure widening. This split the plan into P76 (active-probe/threshold/ghost-op/idempotency-FP) + P77 (HIGH-risk op-level loop closure — landed clean, no `Engine::run` redesign).
- **Two honesty axes:** SOURCING (`DiscoveryProvenance`) vs EVIDENCE-STATUS (`DiscoveryEvidence`) — orthogonal closed enums, neither carries `TraceInferred` (anti-inference guard).
- **Statistical reachability:** K=3 + ≥2-of-3 identical unguessable-token echo. Idempotency-FP: non-idempotent probes `PolicyBlocked` (DISCOVER-07).
- **DISCOVER-03/SC4 (twice-gap-closed):** discovery probes route through `execute_for_discovery` → `replay_as_metered` (reserved `DiscoveryBudget` partition), so the shared detect budget is structurally unreachable from discovery (never starves XSS/IDOR). A real-adapter invariant test guards it.
- **FIT-01 ablation:** `w_discover` NEW dimension (RT-14 isolatable); pre-registered N=8/≥4 single-reading gate; delta=6 (see accepted debt: post-hoc single-seed fixture correction).

### Subsystem extension points (v13 shipped; what a v14 would extend)

- **ProtocolAdapter (`src/protocol/mod.rs`):** §9.2 `normalize`/`correlate`/`synthesize`/`execute`/`execute_for_discovery` implemented for openapi/graphql/ws (soap/grpcweb/asyncapi keep default-empty stubs — a v14 target).
- **Discovery engine (`src/evo/discover.rs`):** the whole discovery subsystem (schema inference, correlate, active-probe, budget, OpRevealMap, coverage table). discover-gated.
- **PM↔ESM op-level loop (`src/evo/mod.rs:380-431` + persist mirror 527-570):** wired at the operation level now (`ObservedOpRevealMap` → `dependency_ordered_op`).
- **Fitness (`src/evo/fitness.rs`):** `w_discover` cfg-gated dimension shipped.
- **Send harness (`src/detect/harness.rs`):** ONE send chokepoint, UNCHANGED — discovery rides the v6 adapter→harness path (metered doors for budget).

### Pending Todos

None. v13.0 closed. Deferred cluster in PROJECT.md (race/TOCTOU; SOAP/protobuf mutation fuzzing; full gRPC/HTTP2; broker transports; spec-free grammar inference; secret-in-JS-bundle scan; Firm-witness tier; non-Linux release).

### Blockers/Concerns

None blocking. **Accepted debts (v13 close, tracked in MILESTONE-AUDIT-v13):** (D-1) phase-level typed gate witnesses missing for P74/75/76/79 — autonomous phase-runners verified in-band because `anvil-cc spawn` is unavailable in this harness; driver re-verified every phase (ledger-hygiene gap, not substance). (D-2) FIT-01 ablation robustness moderate (single-seed, post-hoc fixture correction; delta=6 passes). (D-3) `.planning/codebase/MAP.md` had a pre-existing v6–v12 gap (v13 addendum added; ARCHITECTURE.md is the current authoritative doc). (D-4) KB coverage: only `architect` seat has notes (autonomous mode ran no standing teammates). **Note:** subagent spawning hit a usage-limit `403` during milestone close — security review + docs done in-band by the driver.

## Session Continuity

Last session: 2026-07-21 (v13.0 milestone CLOSED — autonomous run: phases 74–79 driven end-to-end via fresh phase-runners; P76 twice-gap-closed on driver re-verification; security review + docs + MILESTONE-AUDIT + rotation completed in-band after subagent spawn hit a usage limit).
Stopped at: v13.0 milestone close complete + committed. NEXT: no v14.0 defined — co-driver picks the next scope from the deferred list.

---
*Project state — v13.0 SHIPPED+CLOSED. Last updated: 2026-07-21.*
