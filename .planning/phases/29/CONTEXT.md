# Phase 29: Control-state vs actor-overlay — Context

**Gathered:** 2026-07-17
**Status:** Ready for planning
**Requirements:** STATE-01, STATE-02, STATE-03, STATE-04

<domain>
## Phase Boundary

Ship the milestone's ONE new semantic primitive: an **actor-independent `ControlState`**
separated from a per-actor **`ActorStateOverlay`**, with the demonstrated collapse/split rule,
preserving the v4 BOLA differential invariant. This is the highest design risk in v5 — over-splitting
control state on an actor-visible difference is CATASTROPHIC to the BOLA differential (owner and peer
MUST share one control state so the only free variable is the actor).

In scope: the two types + `RelationClass` serde extension; the pure `structure_signature` builder
(the collapse key, equality-only); `route_class`/`client_class` derivations from shipped signals;
`state_id` hash; the deterministic crawl-side control-state index at the `apply_esm_batch` barrier;
persist round-trip with a `SCHEMA_VERSION` bump 1→2; the 8 load-bearing invariant tests.

Out of scope (DEFER, `STATE-MODEL.md §7`): `workflow_phase` transition inference (always `None` in
v5), belief-state IR, resource lineage, `SessionGeneration` struct, the widened authz matrix (P30),
output surfacing (P31).
</domain>

<decisions>
## Implementation Decisions (LOCKED — from the shared contract, REQUIREMENTS STATE-01..04, ROADMAP P29, research)

### Module placement — `src/state.rs` (top-level)
The new primitive is a top-level semantic model, mirroring P28's `src/revision.rs`. Placing it at
`src/state.rs` (not `src/detect/state.rs`) matches the revision precedent, keeps it importable by
both `crawl.rs` (the index) and `detect` (overlays, P30), and avoids implying it is a detect-only
concern. `ActorStateOverlay.relation` uses P27's `crate::detect::relation::RelationClass`.

### Types (STATE-01, RT:MINOR-6)
- `ControlState { state_id: u64, target_revision: String, route_class: String,
  structure_signature: String, client_class: u8, workflow_phase: Option<String>, confidence: f64 }`.
  Derives `Debug, Clone, PartialEq`; serde via `#[cfg_attr(feature = "persist", derive(Serialize,
  Deserialize))]` (NO default-graph serde-edge). `target_revision` is a `String` = P28's
  `TargetRevision::revision_id` (16-hex) — NOT a u64 (reconciled from the research sketch to the
  SHIPPED P28 type). No `Eq`/`Hash` derive (the `confidence: f64` field precludes it, and the index
  is keyed on the `u64 state_id`, not the struct).
- `ActorStateOverlay { state_id: u64, principal: String, relation: RelationClass, role:
  Option<String>, tenant: Option<String>, visible_actions: Vec<String>, visible_fields: Vec<String>,
  observation_evidence: Option<String> }`. Derives `Debug, Clone, PartialEq, Eq`; same gated serde.
- `RelationClass` (P27) gains `#[cfg_attr(feature = "persist", derive(serde::Serialize,
  serde::Deserialize))]` — a minimal, gated extension (P27 shipped it without serde). Required so
  `ActorStateOverlay` can round-trip under persist; default graph stays serde-free for it.

### `state_id` (STATE-01)
`state_id = hash(target_revision, route_class, structure_signature, client_class)` via
`std::collections::hash_map::DefaultHasher` (SipHash, fixed keys ⇒ cross-process stable — the SAME
machinery as `persist::config_hash` / P28 `revision_digest`; NO new crate). Domain-separated field
tags to avoid concatenation collisions.

### `structure_signature` — the COLLAPSE key (STATE-01/STATE-02, RT:MAJOR-5, RT:MINOR-1)
Pure fn over a page's links + forms. Each interaction key = the normalized link-href / form-action
**template** + sorted form input names, joined `action|name1,name2`; keys sorted lexicographically,
deduped, joined with `\n`; empty interaction set ⇒ `""`. Each href/action is run through
`idor::normalize` (strip UUID/epoch/CSRF cosmetic value variation) THEN `surface::canonical` (drop
query values, template dynamic path segments to `{id}`). **Collapse is by EQUALITY only** — two
observations collapse iff their normalized `structure_signature` strings are EQUAL ⇒ equal
`state_id`. τ (`idor::SIMILARITY_THRESHOLD = 0.85`) is for CONTENT similarity in the BOLA
differential and NEVER touches structure-signature collapse. The index is a `HashMap<state_id, …>`
giving equality collapse only — NO fuzzy clustering.

### Collapse / split rule (STATE-02)
- Content differences are IGNORED (only templates + input names enter the signature).
- Actor-visible differences are IGNORED for collapse — they land in an `ActorStateOverlay` field,
  never in `state_id`. **Over-splitting is impossible BY CONSTRUCTION:** `ActorStateOverlay::observe`
  takes the shared `ControlState`'s `state_id` directly; no code path lets `visible_actions`/
  `visible_fields` feed a `state_id`.
- A SPLIT occurs ONLY when a FIXED-ACTOR replay yields a divergent `structure_signature` ⇒ a
  different `state_id`.

### `workflow_phase` (RT:MINOR-2)
ALWAYS `None` in v5. A test asserts `workflow_phase == None` for every v5 `ControlState`.

### `route_class` / `client_class`
- `route_class(url) = surface::canonical(url).0` (the shipped route template; `pub(crate)`).
- `client_class(&ladder::Signals) -> u8` — pack the 6 boolean tier flags (is_javascript,
  has_scripts, spa_markers, route_manifest, data_endpoints, unresolved_routes) into a bitset
  (`script_bytes` is a count, excluded).

### Control-state index (STATE-04)
A coordinator-level `HashMap<u64, ControlState>` created in `crawl::crawl_core` alongside `evo_seen`,
threaded into `apply_esm_batch` (crawl.rs:605) and assigned AFTER the existing `sort_by(page_url)`
barrier ⇒ deterministic assignment order. Novelty = a NEW `state_id` (the promoted R_state-novelty
semantics at the coordinator). Round-trips through the persist `Checkpoint`.

**Interpretation (documented):** the evo executor's `seen_bodies: HashSet<String>` R_state-novelty
set is the intra-evo FITNESS signal (`default_executor.rs:373`, used ~631); it is left INTACT
(touching it would perturb evo fitness/determinism). STATE-04's "promotion" is realized as a
first-class `ControlState` index at the `apply_esm_batch` coordinator barrier — the persistent,
formalized successor of the R_state-novelty concept. This is the honest, non-destabilizing reading.

**client_class at the barrier:** the ESM plane is a form/link surface and does not carry the page's
ladder tier `Signals`; the crawl-index ControlState therefore uses `client_class = 0` at the barrier
(documented caveat). The full four-signal `ControlState` (incl. a non-default `client_class`) is
constructed + exercised by the pure builders in the unit/integration tests, where the golden +
collapse/split/overlay invariants live.

### Persist (STATE-04)
- `Checkpoint` gains `control_states: Vec<ControlState>` under `#[cfg(feature = "persist")]`;
  `ResumeState` gains the same; `CheckpointDriver::{on_page, checkpoint_now, write}` thread a
  `&HashMap<u64, ControlState>` (serialized sorted by `state_id` for stable output).
- `SCHEMA_VERSION` bumps 1→2 (persist.rs:41). It is validated on load (persist.rs:298) AND folded
  into `config_hash` (persist.rs:222) ⇒ a v1 checkpoint fails open (fresh crawl + warning) two ways.
- P28's `TargetRevision` derives serde UNCONDITIONALLY (it rides `AttackSurface`/`CrawlReport`,
  serde in the default graph). That is NOT changed — the RT:MINOR-6 gated-serde rule is scoped to the
  NEW control-state types (`ControlState`, `ActorStateOverlay`, `RelationClass`). `TargetRevision` is
  NOT persisted in the `Checkpoint` (only its `revision_id` String is embedded in each ControlState).

### the agent's Discretion
- `confidence`: first observation = 0.5; each confirming re-observation (collapse) applies gap-halving
  `c += (1 - c) * 0.5` (monotone toward 1.0, deterministic, no count field, exact across round-trip).
- `structure_signature` orders keys lexicographically after normalize+canonical; a golden fixture
  pins the exact string + `state_id`.
</decisions>

<canonical_refs>
## Canonical References

### Requirements / roadmap / research
- `.planning/REQUIREMENTS.md` — STATE-01..04 (lines 83-118) + locked constraints (13-31).
- `.planning/ROADMAP.md` — Phase 29 (120-148) + standing invariants (40-63).
- `.planning/research/v5/STATE-MODEL.md` — §2 collapse/split rule, §3 overlay + over-split-is-fatal,
  §5 data model, §6 integration seam. `SUMMARY.md` — the two load-bearing rules (26-30), seams (42-48).
- `.planning/phases/27/SUMMARY.md`, `.planning/phases/28/SUMMARY.md` — shipped RelationClass /
  TargetRevision (types + `revision_id: String`).

### Code seams (grounded)
- `src/detect/relation.rs` — `RelationClass` (P27). `src/revision.rs` — `TargetRevision.revision_id`
  (P28, String).
- `src/surface.rs:145` `canonical` (`pub(crate)`), `Form`/`Input`. `src/extract.rs:55/60`
  `extract_links`/`extract_forms`. `src/normalize.rs:39` `Normalized`. `src/detect/idor.rs:786`
  `normalize` (`pub(crate)`), `:51` `SIMILARITY_THRESHOLD`. `src/ladder.rs:87` `Signals`.
- `src/crawl.rs:605` `apply_esm_batch` (barrier, `sort_by(page_url)`; called 1039/1071/1132 with
  `evo_seen`); `:938` `evo_seen` create; `:961` restore; `:1107/1155` checkpoint.
- `src/persist.rs:41` `SCHEMA_VERSION`, `:57` `Checkpoint`, `:262` `ResumeState`, `:288`
  `CheckpointDriver`, `:222` config_hash hashes SCHEMA_VERSION + revision_id.
</canonical_refs>

<deferred>
## Deferred Ideas
`workflow_phase` transition inference (v10), `latent_predicate_set`/`BeliefState`,
`resource_lifecycle_classes` full type, `SessionGeneration` struct, continuous mid-run
re-fingerprinting, the widened authz matrix (P30), output surfacing of ControlState/overlays (P31).
</deferred>

---
*Phase: 29-control-state-actor-overlay*
