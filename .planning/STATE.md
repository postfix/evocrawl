---
gsd_state_version: 1.0
status: v13.0 — STARTED (MILESTONE DEFINED 2026-07-20, autonomous run). 12 requirements drafted (DISCOVER ×7, FIT ×1, OUT ×1, SEC ×1, BUILD ×2), 6 phases (74–79). REQUIREMENTS.md + ROADMAP.md co-driver-approved after both independence gates fired + folded. v12.0 CLOSED prior. debt=0.
stopped_at: "v13.0 milestone scaffolding complete. REQUIREMENTS.md + ROADMAP.md committed (folded: requirements-interrogator 3B+2M, roadmap-red-team 2B+4M). PROJECT.md + STATE.md rotated to v13. NEXT: phase 74 (discovery substrate)."
last_updated: "2026-07-20T00:00:00.000Z"
last_activity: 2026-07-20 - v13.0 milestone defined (autonomous): scope chosen by co-driver; scout seam-map + librarian prior-art; requirements-interrogator + roadmap-red-team gates folded; PROJECT/STATE/REQUIREMENTS/ROADMAP rotated.
progress:
  total_phases: 6
  completed_phases: 0
  total_plans: 0
  completed_plans: 0
  percent: 0
---

# Project State

## Project Reference

See: .planning/PROJECT.md (updated 2026-07-20)

**Core value:** Reach the surface other crawlers can't — authenticated + JS-derived — as one fast static Rust binary.
**Current focus:** v13.0 ACTIVE — Evolutionary API/schema operation discovery (close the v3 evo GA ↔ v6 protocol-adapter loop).
**Status:** MILESTONE DEFINED (2026-07-20) — phases not yet started.

## Current Position

Phase: **v13.0 phase 74 NOT STARTED** (discovery substrate)
Plan: -
Milestone: **v13.0 Evolutionary API/schema operation discovery** — implement the shipped-but-stub `ProtocolAdapter::normalize`/`correlate`/`discover` so the crawler infers operations + parameter schemas + producer-consumer dependencies from observed traffic; add an `Action::Invoke` submit-class gene + extend `SequenceOutcome` + the PM↔ESM reveal machinery so the v3 GA discovers operations (not just form elements) and feeds them back into the frontier; `discover` feature-gated, zero new default-graph crates, default byte-unchanged; honest two-axis coverage (SOURCING + EVIDENCE-STATUS) + firing negative controls; anti-inference hard rule carries (ops/schema/deps allowed; state-machine probing NOT); race/TOCTOU + trace-inferred state machines OUT.
Status: **DEFINED** — REQUIREMENTS + ROADMAP co-driver-approved; both independence gates folded (RT-01 corrected the "loop is already wired" thesis).
Last activity: 2026-07-20 - v13.0 milestone defined (autonomous run).

Total Phases: v1.0=8 (1-8), v2.0=5 (9-13), v3.0=7 (14-20), v4.0=6 (21-26), v5.0=6 (27-32), v6.0=7 (33-39), v7.0=6 (40-45), v8.0=7 (46-52), v9.0=7 (53-59), v10.0=5 (60-64), v11.0=5 (65-69), v12.0=4 (70-73), v13.0=6 (74-79, planned).
Completed Phases (all milestones): 1-73. NEXT: phase 74.

Progress (v13.0): [          ] 0% — milestone defined, 0/6 phases started.

## Performance Metrics

- v1.0-v11.0: see prior STATE.md entries / MILESTONES.md.
- v12.0 close (prior milestone): 12/12 reqs; default `cargo test` 367/0 (byte-unchanged); `--features multistep` 702/0; security review PASSED (0 findings); MILESTONE-AUDIT PASS. See MILESTONES.md / MILESTONE-AUDIT-v12.md.
- v13.0: no phase metrics yet (milestone defined, not executed).

## Accumulated Context

### Decisions

Full log in PROJECT.md. v1.0–v12.0 as before. **v13.0 (milestone-start):**
- **Scope:** evolutionary API/schema operation discovery (close the v3 evo GA ↔ v6 protocol-adapter loop) — chosen by co-driver at the autonomous pause from the v12 deferred list.
- **[FORK:discovery-representation] → hybrid:** a discovered op enters the genome as ONE opaque `ElementRef` (`"op:<adapter>:<op-id>"`) + an `Action::Invoke` whose value carries serialized bindings; the GA core stays unchanged; schema-awareness lives in the adapter `synthesize`/`mutate`. (Resolved at milestone-intent; interrogator B1 / red-team RT-09.)
- **[FORK:reveal-machinery] → deferred to P74 discuss:** parallel `OpRevealMap` (keyed by producer-op-ref + identifier → consumer-op-ref) vs generalized `RevealMap::revealed_by → Vec<Reveal{element, action, binding_source}>`. Either is viable; does NOT change DISCOVER-04/05's contract.
- **Corrected loop thesis (RT-01):** the PM↔ESM loop is wired at the ELEMENT-REF level only (`dependency_ordered` hardcodes `Action::TypeText`; `RevealMap` is 1-D while `EffectLink` is 3-D). Op-level closure needs substrate work (P74) + integration (P77) — NOT a pure widening. This split P76 → P76 (active-probe/threshold/ghost-op/idempotency-FP) + P77 (op-level loop closure, the one HIGH-risk phase).
- **Two honesty axes:** SOURCING (`Declared`/`SpecDerived`/`Observed`) vs EVIDENCE-STATUS (`Confirmed`/`Probed`/`Inferred`/`Unconfirmed`) — orthogonal, do not conflate (interrogator M4 / RT-07).
- **Anti-inference type guard:** closed `DiscoveryProvenance` enum (NO `TraceInferred` variant) as the discovery tree's analog of v12's `FlowSource`. Operation/schema/dependency inference ALLOWED; state-machine probing NOT.
- **Statistical reachability:** K=3 discriminator probes + ≥2-of-3 identical unguessable-token echo (interrogator B2). Idempotency-FP prevention: non-idempotent confirmation probes `PolicyBlocked` (DISCOVER-07, interrogator B3).
- **FIT-01 ablation:** pre-registered — N=8 planted ops, ≥4 delta vs blind exploration, single-reading gate (interrogator M6 / RT-05); `w_discover` as a NEW dimension for isolatability (RT-14).

### Subsystem extension points (v13 will extend; v12 shipped)

- **ProtocolAdapter (`src/protocol/mod.rs:199`):** the §9.2 contract already declares discover/import/normalize/synthesize/mutate/correlate as default-empty stubs + `RecoveredOperation`/`EffectLink`/`DiscoveryPolicy`. v13 implements the stubs for openapi/graphql/ws.
- **GA core (`src/evo/gene.rs`):** `ElementRef` opaque, `Action` minimal (TypeText/Click/Select/Upload/Submit). v13 adds `Action::Invoke` (submit-class) + a producer-before-consumer sub-invariant within the submit tier.
- **PM↔ESM loop (`src/evo/mod.rs:133` `dependency_ordered` + `src/evo/deps.rs` `RevealMap`):** wired at element-ref level. v13 extends the reveal machinery (P74 fork) + emits `Invoke` consumer genes (P77).
- **Fitness (`src/evo/fitness.rs` `Weights`):** config-carried, tunable. v13 adds `w_discover`.
- **Send harness (`src/detect/harness.rs`):** the ONE send chokepoint. UNCHANGED — `Action::Invoke` rides the v6 adapter→harness path (no new send-class/door).
- **Capability/coverage (`src/capability.rs`):** honest 7-status lattice. UNCHANGED — covers the new discovery capability with no new status.
- **Feature-gating precedent:** v13 adds an off-by-default `discover` feature (composition over `proto-*` + evo graph, zero new crate), keeping the default graph byte-unchanged (carries the v10/v11/v12 precedent).

### Pending Todos

v13.0 phase loop (74–79) not yet started. See ROADMAP.md.

### Blockers/Concerns

None at milestone-start. **Flagged phase-level risk:** P77 (op-level loop closure) is the one HIGH-risk phase — the RT-01 reveal-machinery integration touches `Engine::run`'s dependency-ordered mutation; the v3 element-ref-level regression guard is non-negotiable. The `[FORK:reveal-machinery]` resolves at P74 discuss (both options named). SMTC LSP may be cold (rustup component add rust-analyzer; cap at Structural, cargo authoritative — carries from prior sessions).

## Session Continuity

Last session: 2026-07-20 (v13.0 milestone DEFINED — autonomous run: scope chosen, scout + librarian grounding, both independence gates fired + folded, PROJECT/STATE/REQUIREMENTS/ROADMAP rotated, co-driver-approved).
Stopped at: v13.0 milestone scaffolding complete + committed. NEXT: phase 74 (discovery substrate) via the autonomous phase loop.

---
*Project state — v13.0 STARTED (milestone defined). Last updated: 2026-07-20.*
