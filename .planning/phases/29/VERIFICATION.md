# Phase 29 — VERIFICATION (Control-state vs actor-overlay)

**Verdict:** PASS · **Requirements:** STATE-01, STATE-02, STATE-03, STATE-04 (all MET) ·
**Date:** 2026-07-17

Goal-backward verification against the milestone's ONE new primitive: an actor-independent
`ControlState` separated from a per-actor `ActorStateOverlay`, with the equality-only collapse rule,
the deterministic crawl-side index, and the persist round-trip — WITHOUT breaking the v4 BOLA
differential invariant.

## Acceptance evidence (real output)

### `cargo test` (default) — GREEN, 0 failed
```
DEFAULT TOTAL PASSED: 315   (HEAD 295; +12 in-module state unit tests, +8 tests/state_model.rs)
lib unittests:            test result: ok. 155 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
tests/state_model.rs:     test result: ok. 8 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
```
0 failed across all 32 default test binaries.

### `cargo test --features persist` — GREEN, 0 failed
```
PERSIST TOTAL PASSED: 326   (HEAD 304; +22 = +12 state unit +8 state_model +2 tests/persist.rs)
tests/persist.rs:         test result: ok. 8 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
tests/revision_drift.rs:  test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
```
0 failed across all persist test binaries.

### The 8 load-bearing invariant tests (all present + PASS)
| # | Invariant (req) | Test | Result |
|---|---|---|---|
| 1 | COLLAPSE by equality, content differs (STATE-02/RT:MAJOR-5) | `collapse_by_equality_content_differs` (+ `state::tests::same_structure_different_content_collapses`, `cosmetic_value_variation_collapses`) | ok |
| 2 | actor-view COLLAPSES, never splits (STATE-02/03) | `actor_view_collapses_never_splits` (+ `state::tests::actor_view_difference_never_splits`, `overlay_ctor_ignores_actor_view_for_state_id`) | ok |
| 3 | SPLIT only on fixed-actor structural transition (STATE-02) | `split_only_on_fixed_actor_structural_transition` (+ `state::tests::structural_transition_splits`) | ok |
| 4 | owner+peer share one state_id (STATE-03) | `owner_and_peer_share_one_state_id` (+ `state::tests::owner_and_peer_overlays_share_one_state_id`) | ok |
| 5 | structure_signature golden fixture (STATE-01/RT:MINOR-1) | `structure_signature_golden_fixture` (default + in-module) | ok |
| 6 | workflow_phase==None (RT:MINOR-2) | `workflow_phase_is_always_none` (default + in-module) | ok |
| 7 | determinism (STATE-04) | `assignment_is_deterministic` (+ `state::tests::state_id_is_deterministic`) | ok |
| 8 | persist round-trip + default-graph serde-edge (STATE-04/RT:MINOR-6) | `control_state_index_survives_checkpoint_roundtrip`, `schema_v1_checkpoint_fails_open` (persist) + `default_graph_has_no_serde_edge_for_new_types` (default) | ok |

### No new crate — `cargo tree -p evocrawl -e no-dev` unchanged vs HEAD
```
=== default tree diff (HEAD vs now) === IDENTICAL
=== persist  tree diff (HEAD vs now) === IDENTICAL
```

### banned-dep gate — PASS
```
tests/banned_dep_gate.rs: test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
```
(musl-link / `ldd` leg is CI-only; not run locally, per the standing convention.)

### Send-monopoly source-scan — GREEN (no new send path)
```
test review03_send_monopoly_no_direct_reqwest_in_detect ... ok
test evo_send_monopoly_no_direct_reqwest_in_evo ... ok
tests/sec_regression.rs: test result: ok. 7 passed; 0 failed
```

### Default-graph serde-edge growth for the new types — NONE
- `ControlState` / `ActorStateOverlay` serde derives are `#[cfg_attr(feature = "persist",
  derive(Serialize, Deserialize))]`; `RelationClass` gained the same gated derive. Structurally the
  default build cannot link serde impls for them (the derive is behind the cfg).
- Corroboration: the `cargo tree -e no-dev` default graph is byte-identical to HEAD (above); the
  default `default_graph_has_no_serde_edge_for_new_types` test exercises the types with NO serde call.
- The persist-gated compile-time assertion in `src/state.rs` proves the derives DO exist under
  `--features persist` (build passes) — so the round-trip works while the default build stays clean.

### clippy — ZERO new findings vs the pre-existing HEAD baseline
```
=== DEFAULT diff === NO DIFF — zero new   (head=17, new=17)
=== PERSIST diff === NO DIFF — zero new   (head=17, new=17)
```
(The 17 baseline warnings are pre-existing in `cli.rs`/`config.rs`/`sarif.rs`/etc. — untouched.)

## Requirement → evidence

- **STATE-01** — MET. `ControlState { state_id, target_revision, route_class, structure_signature,
  client_class, workflow_phase, confidence }`; `state_id = hash(target_revision, route_class,
  structure_signature, client_class)` via `DefaultHasher`. `route_class` = `surface::canonical`;
  `structure_signature` = normalized interaction keys via the shipped extractors + `idor::normalize`
  (canonical `template|name1,name2` encoding, RT:MINOR-1, golden-pinned); `client_class` =
  `ladder::Signals` bitset; `workflow_phase` always `None` (RT:MINOR-2).
- **STATE-02** — MET. Collapse is by `structure_signature` EQUALITY (RT:MAJOR-5) — a
  `HashMap<state_id, ControlState>`, no fuzzy clustering; τ untouched. Content + actor-visible
  differences collapse; a fixed-actor structural transition splits (tests 1–3).
- **STATE-03** — MET. `ActorStateOverlay` layers over a SHARED `state_id`; over-split is impossible
  by construction (`observe` takes the ControlState's `state_id`; no actor-visible input can reach
  it). owner+peer share one `state_id` (tests 2, 4).
- **STATE-04** — MET. Deterministic control-state index assigned at the `crawl::apply_esm_batch`
  barrier AFTER `sort_by(page_url)`; novelty = new `state_id`; round-trips through the `persist`
  `Checkpoint` with `SCHEMA_VERSION` 1→2 (a v1 checkpoint fails open); no default-graph serde-edge
  growth (tests 7, 8).

## SC1–SC4 (ROADMAP P29)
- **SC1** — MET (ControlState assigned from shipped signals, keyed under P28 `revision_id`).
- **SC2** — MET (collapse-by-equality proven; over-split impossible by construction).
- **SC3** — MET (owner+peer overlays share one state_id).
- **SC4** — MET (deterministic index + persist round-trip; SCHEMA_VERSION bump).

## Caveats (honest)
- **`client_class` at the crawl-index barrier is 0**: the ESM form/link plane does not carry the
  page's ladder tier `Signals`; the crawl-index ControlState uses the signals genuinely present at
  that barrier (target_revision + route_class + structure_signature). The full four-signal
  ControlState (incl. a non-default `client_class`) is constructed + exercised by the pure builders in
  the unit/integration tests. Documented in CONTEXT.
- **The executor's `seen_bodies` R_state fitness set is left intact** — STATE-04's "promotion" is
  realized as the first-class coordinator-level ControlState index; touching the intra-evo fitness set
  would perturb evo determinism. Documented in CONTEXT.
- **`TargetRevision` serde is unconditional** (P28; it rides serde-in-default `AttackSurface`) — NOT
  changed; the gated-serde rule is scoped to the NEW control-state types. `TargetRevision` is not
  persisted in the Checkpoint (only its `revision_id` String is embedded per ControlState).

## Records

```yaml
gate_result:
  record_author: qa
  accountable_owner: qa
  id: gate_result/phase-29-verification
  kind: phase_verification
  gates_subject: .planning/phases/29
  evaluator: Phase29Runner
  verdict: pass
  status: accepted
```
