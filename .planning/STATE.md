---
gsd_state_version: 1.0
status: in_progress
stopped_at: "v19.0 KICKOFF IN PROGRESS. Scope + reuse mandate LOCKED (FORK 0). Intake research + requirements-interrogation + roadmap-red-team pending, then REQUIREMENTS.md + ROADMAP.md (phases from 107)."
last_updated: "2026-07-23T00:00:00.000Z"
progress:
  total_phases: 0
  completed_phases: 0
  total_plans: 0
  completed_plans: 0
  percent: 0
---

# Project State

## Project Reference

See: .planning/PROJECT.md (updated 2026-07-23)

**Core value:** Reach the surface other crawlers can't — authenticated + JS-derived — as one fast static Rust binary.
**Current focus:** v19.0 — evolutionary undocumented-operation discovery. REUSE the shipped GA engine (`src/evo/*` + v13/v15 runtime discovery loop) to actively SEARCH for undocumented operations/parameters/schema-fields on the recovered OpenAPI/REST + GraphQL surface — a new candidate/gene-source + `w_discover`-class fitness term + a Confirmed-only-on-differential-witness oracle steering the EXISTING populations; NOT a second search engine. Default binary byte-unchanged; ONE gated send chokepoint on the reserved DiscoveryBudget; black-box/read-safe; honest two-axis coverage.
**Status:** v19.0 KICKOFF IN PROGRESS (2026-07-23). Scope + reuse mandate LOCKED. Next artifacts: intake research → requirements-interrogation → REQUIREMENTS.md → ROADMAP.md (phases from 107) → roadmap-red-team → approval.

## Current Position

Phase: **Not started (defining v19.0 requirements).**
Plan: —
Milestone: **v19.0 — evolutionary undocumented-operation discovery.** Co-driver scope LOCK (FORK 0, 2026-07-23): GA-driven undocumented-op/param/schema search over OpenAPI/REST + GraphQL, reusing the shipped evolutionary engine (reuse-not-rebuild).
Status: **Defining requirements (kickoff).**

Total Phases: v1.0=8 (1-8), v2.0=5 (9-13), v3.0=7 (14-20), v4.0=6 (21-26), v5.0=6 (27-32), v6.0=7 (33-39), v7.0=6 (40-45), v8.0=7 (46-52), v9.0=7 (53-59), v10.0=5 (60-64), v11.0=5 (65-69), v12.0=4 (70-73), v13.0=6 (74-79), v14.0=4 (80-83), v15.0=7 (84-90), v16.0=5 (91-95), v17.0=5 (96-100), v18.0=6 (101-106). **v19.0 numbers from 107.**
Completed Phases (all milestones): 1-106. **v1.0-v18.0 SHIPPED+CLOSED.**

## Accumulated Context

### Decisions

Full log in PROJECT.md. v1.0-v18.0 as before. **v19.0 (kickoff, 2026-07-23):**

- **Scope [FORK 0, co-driver]:** GA-driven undocumented-operation/parameter/schema-field discovery over the recovered **OpenAPI/REST + GraphQL** surface — the evolutionary SEARCH for surface NOT in the spec/introspection, which v6's deterministic evidence-fusion recovery structurally cannot do and v15's dispatch loop (over KNOWN ops) did not attempt. North-star §8 GA ↔ protocol-recovery cooperative op-discovery.
- **Reuse mandate [co-driver, load-bearing]:** REUSE the shipped evolutionary engine — `src/evo/{gene,fitness,discover,default_executor,execute,deps}.rs` (v3 GA core + v13/v15 runtime discovery loop `realize_invoke_metered` on the reserved `DiscoveryBudget`) over the production `OpenApiAdapter`/`GraphQlAdapter`. v19.0 adds a new candidate/gene-source + a fitness dimension + a Confirmed-witness oracle; it does NOT introduce a second search engine.
- **Honest ceiling:** a discovered op/param/field earns `Confirmed` ONLY on an executed differential witness (behavioral/reflection/status delta vs a benign baseline, FP-guarded); else `Unconfirmed`/`Degraded`. Existence ≠ reachability; per-family firing negative controls.
- **GraphQL field-name binding** — the reason v15 dropped GraphQL to `Unconfirmed` — is explicitly in-scope to revisit.

### Locked invariants (carried, all milestones)

- Single-static-musl **default binary byte-unchanged** (sha `a7753795…`); feature-gate everything (under/beside off-by-default `discover`); **zero new default-graph crate** (nm cfg-coverage + cargo-tree gates).
- **ONE gated send chokepoint** `src/detect/harness.rs` (scope→method→destructive→budget→rate); extend never bypass; fires under `test-bypass`. All v19 probes ride the reserved `DiscoveryBudget` partition (detect budget untouched).
- Black-box / read-safe; mutating ops stay `PolicyBlocked` without `--allow-destructive`.
- Deterministic (seeded ChaCha) net-free tests; honest coverage (`NotObserved`≠`NotPresent`); every family ships with a real oracle + a firing negative control.

### Subsystem reuse points (v19 touches — verify against `.planning/codebase/MAP.md` + intake research)

- `src/evo/gene.rs` — gene/sequence types; new undocumented-op candidate/gene-source folds here.
- `src/evo/fitness.rs` — `w_discover`-class fitness term for novel-surface reveal (extend, don't destabilize the shipped contract).
- `src/evo/discover.rs` + `src/evo/default_executor.rs` (`realize_invoke_metered`) + `src/evo/execute.rs` — the v13/v15 runtime discovery loop + reserved `DiscoveryBudget` dispatch.
- `src/protocol/openapi.rs` (`OpenApiAdapter`) + `src/protocol/graphql.rs` (`GraphQlAdapter`) — adapter `synthesize`/`normalize`/`correlate`; candidate widening for undocumented paths/params/fields.
- `src/detect/harness.rs` — the ONE gated door (`inject_*_metered` on `DiscoveryBudget`).
- Gates to extend (never bypass): `tests/sec_regression.rs` (send-monopoly), the nm cfg-coverage gate, banned-dep gate, per-family firing controls, discover-graph membership gate.

### Pending Todos

None blocking. NEXT: run intake research (4-dim) → requirements-interrogation gate → author REQUIREMENTS.md → draft ROADMAP.md (phases from 107) → roadmap-red-team gate → `anvil-cc state reconcile` → approval + commit.

### Blockers/Concerns

- **FP risk is the central hazard** — "undocumented op exists" is easy to overclaim; the Confirmed-witness oracle + firing negative controls are the load-bearing discipline (intake research + requirements-interrogation must stress this).
- **Fitness-contract stability** — the new `w_discover`-class term must not destabilize the shipped GA fitness / determinism (v15 ablation discipline).
- **Byte-unchanged default** — all new search/oracle code must be feature-gated; nm cfg-coverage + cargo-tree gates re-verified.
- Substrate note: SMTC LSP may be cold — cap cert tiers at Structural; cargo authoritative for Rust. OMP `agents_installed:false` ⇒ machine-typed `gate_result` records partial (VERIFICATION.md verdicts on disk); subagents via OMP `task`, not `anvil-cc spawn`.
- Untracked SMTC memory notes (`.smtc/memories/architect-*`) from prior closes remain untracked (do not sweep).

## Session Continuity

Last session: 2026-07-23 (v19.0 kickoff — scope + reuse mandate locked with co-driver; PROJECT.md updated).
Stopped at: v19.0 KICKOFF IN PROGRESS. NEXT: intake research → requirements-interrogation → REQUIREMENTS.md → ROADMAP.md.

---
*Project state — v19.0 evolutionary undocumented-operation discovery KICKOFF IN PROGRESS (2026-07-23). Scope + reuse mandate LOCKED (FORK 0); intake research + both independence gates pending. Phases number from 107. Last updated: 2026-07-23.*
