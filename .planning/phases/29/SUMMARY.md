# Phase 29 — SUMMARY (Control-state vs actor-overlay)

**Status:** Complete · **Verdict:** PASS · **Requirements:** STATE-01, STATE-02, STATE-03, STATE-04

## What shipped

The milestone's ONE new semantic primitive: an **actor-independent `ControlState`** separated from a
per-actor **`ActorStateOverlay`**, with the **equality-only** collapse rule (RT:MAJOR-5), a
deterministic crawl-side control-state index at the `apply_esm_batch` barrier, and a persist
round-trip (`SCHEMA_VERSION` 1→2) — with **no new crate**, **no default-graph serde-edge growth** for
the new types, **no send-path change**, and over-splitting made **impossible by construction**.

- **Types** (`src/state.rs`, new — top-level module, mirroring P28's `src/revision.rs`):
  - `ControlState { state_id: u64, target_revision: String, route_class: String,
    structure_signature: String, client_class: u8, workflow_phase: Option<String>, confidence: f64 }`
    — `Debug, Clone, PartialEq`; serde via `#[cfg_attr(feature = "persist", …)]`. `target_revision`
    is P28's `revision_id` (String). `workflow_phase` is ALWAYS `None` (RT:MINOR-2). `state_id =
    hash(target_revision, route_class, structure_signature, client_class)` via `DefaultHasher` (the
    same std machinery as `persist::config_hash`/`revision`; no new crate).
  - `ActorStateOverlay { state_id, principal, relation: RelationClass, role, tenant, visible_actions,
    visible_fields, observation_evidence }` — layers over a SHARED `state_id`.
    `ActorStateOverlay::observe(state, …)` takes the ControlState's `state_id` directly — no
    actor-visible input can reach `state_id` (over-split impossible by construction).
  - Pure builders: `structure_signature(link_hrefs, forms)` (the COLLAPSE key — `idor::normalize` →
    `surface::canonical` → `template|name1,name2` keys, sorted/deduped/`\n`-joined, empty ⇒ `""`),
    `signature_for_page(html, base)` (reuses `extract_links`/`extract_forms`), `route_class(url)` =
    `canonical(url).0`, `client_class(&Signals)` (6 tier flags → u8 bitset), `compute_state_id(..)`.
- **`RelationClass` gated serde** (`src/detect/relation.rs`): added
  `#[cfg_attr(feature = "persist", derive(serde::Serialize, serde::Deserialize))]` (P27 shipped it
  without serde) so `ActorStateOverlay` round-trips under persist; default graph unchanged.
- **Crawl-side index** (`src/crawl.rs`): a coordinator-level `HashMap<u64, ControlState>` created next
  to `evo_seen`, threaded into `apply_esm_batch` and assigned AFTER the existing `sort_by(page_url)`
  barrier (deterministic order). Each ESM output ⇒ one ControlState from `report.target_revision
  .revision_id` + `route_class(page_url)` + `structure_signature(esm.seed_urls, esm.discovered_forms)`;
  insert-or-`confirm` (novelty = a NEW `state_id`). Restored from + checkpointed to persist.
- **Persist** (`src/persist.rs`): `SCHEMA_VERSION` **1→2**; `Checkpoint.control_states:
  Vec<ControlState>` + `ResumeState.control_states`; `on_page`/`checkpoint_now`/`write` thread a
  `&HashMap<u64, ControlState>` and serialize it sorted by `state_id`. A v1 checkpoint fails open two
  ways (the load-time `schema_version` check + the `config_hash` fold). Seed/stream/word_pos
  determinism preserved.

## Files touched
- `src/state.rs` — **new** (types + pure builders + `compute_state_id` + a persist-gated serde static
  assert + 12 in-module unit tests).
- `src/lib.rs` — `pub mod state;`.
- `src/detect/relation.rs` — gated serde on `RelationClass`.
- `src/crawl.rs` — `use state::{ControlState, route_class, structure_signature}`; `control_states`
  map; barrier assignment in `apply_esm_batch`; restore + thread through 3 callsites + 2 checkpoints.
- `src/persist.rs` — `SCHEMA_VERSION=2`; `Checkpoint`/`ResumeState` `control_states`; driver
  write/take_resume threading; `HashMap`/`ControlState` imports.
- `tests/state_model.rs` — **new** (default): the 8 named load-bearing invariant tests.
- `tests/persist.rs` — extended (persist): `control_state_index_survives_checkpoint_roundtrip`,
  `schema_v1_checkpoint_fails_open`; 4 `Checkpoint {…}` literals gain `control_states: Vec::new()`.
- `.planning/phases/29/{CONTEXT,PLAN,SUMMARY,VERIFICATION}.md`.

## Invariants
- **No new crate** — `cargo tree -p evocrawl -e no-dev` byte-identical vs HEAD (default + persist);
  banned-dep-gate PASS (musl/ldd leg CI-only).
- **Default-graph no serde-edge (new types)** — gated `cfg_attr` derives; default tree unchanged;
  persist-gated static assert proves the derives exist under `--features persist`.
- **Send-monopoly untouched** — no new send path; source-scan tests green.
- **Collapse by equality** — `HashMap<state_id, …>`, no τ-fuzzy clustering; τ untouched.
- **No actor-split (owner+peer share state_id)** — over-split impossible by construction.
- **Determinism** — pure/RNG-free assignment at the sorted barrier; golden + determinism tests.
- **SCHEMA_VERSION bump 1→2** — v1 checkpoints fail open.

## Tests
- `cargo test` (default): **315 passed, 0 failed** (HEAD 295; +20).
- `cargo test --features persist`: **326 passed, 0 failed** (HEAD 304; +22).
- clippy: **zero new findings** vs the 17-warning HEAD baseline (default + persist).

## Honest caveats
- **`client_class` = 0 at the crawl-index barrier** — the ESM form/link plane doesn't carry the page's
  ladder tier `Signals`; the index uses the signals genuinely present at that barrier (route_class +
  structure_signature + target_revision). The full four-signal ControlState is exercised by the pure
  builders in the unit/integration tests. (CONTEXT documents this.)
- **Executor `seen_bodies` R_state fitness set left intact** — STATE-04's "promotion" is the
  first-class coordinator-level index; the intra-evo fitness set stays untouched to avoid perturbing
  evo determinism. (CONTEXT documents this reading.)
- **`TargetRevision` serde unconditional** (P28) — NOT changed; the gated-serde rule is scoped to the
  new control-state types. `TargetRevision` is not persisted in the Checkpoint (only `revision_id`).
- **clippy baseline** — the repo already fails strict `-D warnings` (pre-existing findings in
  `cli.rs`/`config.rs`/`sarif.rs`); this phase adds none.

## Records

```yaml
decision:
  record_author: engineer
  accountable_owner: engineer
  id: decision/phase-29-control-state-model
  subject_ref: .planning/phases/29/SUMMARY.md
  statement: "Ship control-state vs actor-overlay as a top-level src/state.rs primitive with equality-only collapse and a crawl-side index."
  author: engineer
  status: locked
  dependency_scope: local_only
  chosen: "ControlState/ActorStateOverlay in a new top-level src/state.rs (mirroring src/revision.rs); structure_signature (idor::normalize -> surface::canonical, template|names keys) is the EQUALITY-ONLY collapse key; state_id = DefaultHasher(target_revision, route_class, structure_signature, client_class); ActorStateOverlay::observe takes the shared state_id so an actor-visible difference can never split; a coordinator-level HashMap<state_id, ControlState> index is assigned at the apply_esm_batch barrier and round-trips through the persist Checkpoint with SCHEMA_VERSION 1->2; serde derives on the new types are #[cfg_attr(feature=persist,...)]-gated (no default-graph serde edge)."
  why: "The overlay sharing one state_id is what keeps the v4 BOLA differential sound; equality-only collapse (not tau-fuzzy) makes over-splitting impossible and keeps the shared baseline; reusing shipped signals (canonical/normalize/extractors/Signals) adds no new crate; the apply_esm_batch barrier already sorts by page_url so assignment is deterministic; the gated-serde pattern keeps the single-static-musl default byte-identical."
  rejected_alternatives:
    - alternative: "tau-fuzzy structure-signature clustering (reuse idor::SIMILARITY_THRESHOLD for collapse)"
      reason: "RT:MAJOR-5 forbids it — fuzzy collapse could merge or split states unpredictably and destroy the BOLA differential baseline; tau is for CONTENT similarity only."
    - alternative: "Split control state on actor-visible differences (per-actor states)"
      reason: "Catastrophic to the BOLA differential — owner and peer must share one control state so the only free variable is the actor."
    - alternative: "Replace the evo executor's seen_bodies R_state fitness set with the index"
      reason: "Would perturb intra-evo fitness/determinism; the promotion is realized as the coordinator-level index instead."
```
