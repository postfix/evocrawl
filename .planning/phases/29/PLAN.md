# Phase 29: Control-state vs actor-overlay — PLAN

**Requirements:** STATE-01, STATE-02, STATE-03, STATE-04
**Approach:** single sequential build (one new module + surgical seam edits); no parallel waves.

<objective>
Land the actor-independent `ControlState` + per-actor `ActorStateOverlay` primitive with the
equality-only collapse rule, the deterministic crawl-side index at the `apply_esm_batch` barrier, a
persist round-trip (SCHEMA_VERSION 1→2), and the 8 load-bearing invariant tests — WITHOUT any
default-graph serde-edge growth, new crate, or send-path change, and WITHOUT ever letting an
actor-visible difference alter a `state_id`.
</objective>

## Tasks

### T1 — New module `src/state.rs` + `lib.rs` wiring
- `ControlState` / `ActorStateOverlay` structs (gated serde per RT:MINOR-6).
- `compute_state_id`, `structure_signature`, `signature_for_page`, `route_class`, `client_class`.
- `ControlState::new` (workflow_phase=None, confidence=0.5) + `confirm` (gap-halving).
- `ActorStateOverlay::observe(state, …)` — takes the shared `state_id` from the ControlState; no
  actor-visible input can reach `state_id`.
- In-module unit tests: golden signature+state_id, empty-set `""`, content-collapse, uuid/value
  collapse via normalize, split on structural change, workflow_phase==None, client_class bitset,
  overlay shares state_id, over-split-impossible (overlay ctor ignores visible_actions for state_id).
- `pub mod state;` in `lib.rs`.

### T2 — `RelationClass` gated serde (`src/detect/relation.rs`)
Add `#[cfg_attr(feature = "persist", derive(serde::Serialize, serde::Deserialize))]` to
`RelationClass` only. No behavior change; default graph unchanged.

### T3 — Crawl-side control-state index (`src/crawl.rs`)
- `apply_esm_batch` gains `control_states: &mut HashMap<u64, ControlState>` + builds one ControlState
  per ESM output (AFTER the sort barrier) from `report.target_revision.revision_id`, `route_class`
  of `page_url`, and `structure_signature` of `esm.seed_urls` (links) + `esm.discovered_forms`;
  insert-or-`confirm` (novelty = new state_id).
- `crawl_core`: create the map (like `evo_seen`); restore from persist; thread into all 3
  `apply_esm_batch` callsites and both checkpoint calls.

### T4 — Persist round-trip (`src/persist.rs`)
- `SCHEMA_VERSION` 1→2.
- `Checkpoint.control_states: Vec<ControlState>`; `ResumeState.control_states`; `take_resume`
  populates it; `on_page`/`checkpoint_now`/`write` take `&HashMap<u64, ControlState>` and serialize
  sorted by `state_id`.
- Import `crate::state::ControlState`.

### T5 — Tests
- `tests/state_model.rs` (new, default-feature): the collapse-by-equality, actor-view-collapses,
  split-on-structural-transition, owner+peer-share-state_id, golden fixture, workflow_phase==None,
  determinism, and default-graph-serde-edge (persist-gated static assert + default construct-without-
  serde) invariants.
- `tests/persist.rs` (extend, persist-gated): control-state index survives save/restore;
  SCHEMA_VERSION-1 checkpoint fails open (fresh + warning); determinism across round-trip.
- Fixture literal updates for the new `Checkpoint`/`ResumeState` fields.

### T6 — Verify + commit
`cargo build`, `cargo test`, `cargo test --features persist`, `cargo tree` diff, banned-dep-gate,
clippy diff. Write SUMMARY + VERIFICATION. Commit feat/test/docs(29).

## Acceptance
Per the shared contract's Acceptance block — all real `test result:` lines, tree diff empty, zero new
clippy, the 8 invariant tests present and green, SCHEMA_VERSION bump confirmed, no-actor-split proven.

---
*Phase: 29-control-state-actor-overlay*
