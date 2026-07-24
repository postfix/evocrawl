---
gsd_state_version: 1.0
status: executing
stopped_at: "v19.0 KICKOFF COMPLETE. Scope + reuse mandate LOCKED; both independence gates ran + folded; ROADMAP (5 phases 107-111) approved. NEXT: `/anvil-discuss-phase 107`."
last_updated: "2026-07-24T09:13:37.439Z"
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
**Current focus:** v19.0 — evolutionary undocumented-operation discovery. REUSE the shipped GA engine (`src/evo/*` + v13/v15 runtime discovery loop) to actively SEARCH for undocumented operations/parameters/schema-fields on the recovered OpenAPI/REST + GraphQL surface — a new candidate/gene-source + `w_novel_ops` fitness term + a Confirmed-only-on-differential-witness oracle steering the EXISTING populations; NOT a second search engine. DEFAULT dependency-graph sha unchanged + nm cfg-coverage (no binary-byte gate); ONE gated send chokepoint on the reserved DiscoveryBudget; black-box/read-safe; honest two-axis coverage; guessed candidates quarantined from the legacy confirm path until the calibrated oracle.
**Status:** v19.0 KICKOFF COMPLETE (2026-07-23). Scope + reuse mandate LOCKED; 4-agent intake research done; requirements-interrogation (RESHAPE-NEEDED; 1B+6M+4m) + roadmap-red-team (RESHAPE-NEEDED; 1B+3M+5m, 10/10 reuse anchors verified) both RAN + folded; REQUIREMENTS.md (10 reqs) + ROADMAP.md (5 phases 107-111) approved. **NEXT: `/anvil-discuss-phase 107`.**

## Current Position

Phase: **Not started (defining v19.0 requirements).**
Plan: —
Milestone: **v19.0 — evolutionary undocumented-operation discovery.** Co-driver scope LOCK (FORK 0, 2026-07-23): GA-driven undocumented-op/param/schema search over OpenAPI/REST + GraphQL, reusing the shipped evolutionary engine (reuse-not-rebuild).
Status: **KICKOFF COMPLETE — requirements + roadmap LOCKED. NEXT: `/anvil-discuss-phase 107`.**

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

- Single-static-musl DEFAULT **dependency-graph sha `a7753795…` unchanged + nm cfg-coverage** (zero discover-only symbols in the default rlib — NOT compiled-binary byte-identity; no binary-byte gate exists — ✎RT-refuted); feature-gate everything under off-by-default `discover`; **zero new default-graph crate** (cargo-tree gate).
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

None blocking. v19.0 requirements + roadmap LOCKED; both independence gates folded. Guessed candidates are QUARANTINED from the legacy `canary_echo`→`calibrated_ops`→`w_discover` confirm/reward path until the P108/P109 oracle (✎RT-B1). NEXT: `/anvil-discuss-phase 107`.

### Blockers/Concerns

- **FP risk is the central hazard** — "undocumented op exists" is easy to overclaim; the Confirmed-witness oracle + firing negative controls are the load-bearing discipline (intake research + requirements-interrogation must stress this).
- **Fitness-contract stability** — the new `w_discover`-class term must not destabilize the shipped GA fitness / determinism (v15 ablation discipline).
- **Dep-graph-unchanged default** — all new search/oracle code feature-gated under `discover`; the wordlist corpus ships as a NAMED gated symbol in `DISCOVER_MARKERS` (a bare `const &[&str]` is invisible to the cfg-coverage gate — ✎RT-M4); dep-graph sha + nm cfg-coverage re-verified.
- Substrate note: SMTC LSP may be cold — cap cert tiers at Structural; cargo authoritative for Rust. OMP `agents_installed:false` ⇒ machine-typed `gate_result` records partial (VERIFICATION.md verdicts on disk); subagents via OMP `task`, not `anvil-cc spawn`.
- Untracked SMTC memory notes (`.smtc/memories/architect-*`) from prior closes remain untracked (do not sweep).

## Session Continuity

Last session: 2026-07-23 (v19.0 kickoff COMPLETE — 4-agent intake research + requirements-interrogation + roadmap-red-team all authored + folded into PROJECT/REQUIREMENTS/ROADMAP; roadmap approved by co-driver).
Stopped at: v19.0 KICKOFF COMPLETE. NEXT: `/anvil-discuss-phase 107`.

---
*Project state — v19.0 evolutionary undocumented-operation discovery KICKOFF COMPLETE (2026-07-23). Scope + reuse mandate LOCKED (FORK 0); 4-agent intake research + both independence gates (RESHAPE-NEEDED, folded) done; 10 requirements / 5 phases (107-111) approved. Guessed candidates quarantined from the legacy confirm path until the calibrated oracle (✎RT-B1). Phases number from 107. Last updated: 2026-07-23.*
