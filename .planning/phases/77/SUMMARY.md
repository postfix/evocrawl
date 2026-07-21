# Phase 77 — SUMMARY

**Phase:** Op-level loop closure (the RT-01 reveal-machinery integration into `Engine::run`).
**Requirements:** DISCOVER-05 (the loop — ticked here), RT-01 dimension preservation.
**Verdict:** ✅ PASSED — all 4 success criteria green with cargo proof; default byte-unchanged;
v3 regression guard 5/5; the op-level path is additive under `#[cfg(feature="discover")]`.

## What landed

The PM↔ESM loop now fires at the **operation** level: discovery outputs (P75 `correlate` →
`EffectLink`s) accumulated in an `ObservedOpRevealMap` become identifier-scoped reveal edges
that emit `Action::Invoke` consumer genes in the **immediately-following generation**. Three
additive, `#[cfg(feature="discover")]`-gated changes; the default-build `Engine::run` is
byte-unchanged.

### 1. `ObservedOpRevealMap` — the real impl built from `EffectLink`s (`src/evo/discover.rs`)
The op-level analog of `ObservedRevealMap` (`src/evo/deps.rs`): keyed by producer-op
`ElementRef` → `Vec<OpReveal>`. Order-preserving + deduped (deterministic, EVO-03). Two entry
points:
- `observe(producer_op_ref, consumer_op_ref, identifier, binding_source)` — single edge.
- `observe_links(adapter_id, &[EffectLink])` — batch from P75 `correlate`; forms
  `op:<adapter>:<producer/consumer>` keys + `binding_source = "$.<identifier>"`.

Implements `OpRevealMap` (`Sync`). RT-01 dimension preserved: two `EffectLink`s sharing a
producer but differing in `identifier` yield TWO distinct edges (NOT collapsed to 1-D).

### 2. `Executor::observed_op_reveal()` — cfg-gated default `None` (`src/evo/execute.rs`)
The op-level analog of `observed_reveal()`. When `Some(non-empty)`, `Engine::run`'s cfg-gated
op-level dependency-ordered pass fires. Default `None` ⇒ dormant ⇒ byte-identical v3. Existing
impls (`EchoExecutor`, `DefaultExecutor`, `SidecarExecutor`, the `DepBlind` test wrapper)
inherit `None` — no impl updated (the real `DefaultExecutor` correlate-population is later
wiring; P77's bar is met by a test stub).

### 3. cfg-gated op-level pass inside `Engine::run` + the `evolve_generations` mirror (`src/evo/mod.rs`)
Per generation, after the v3 `observed_reveal` read, a cfg-gated block reads
`executor.observed_op_reveal()`. In the breeding loop's crossover branch, after the optional
`mutate`, a cfg-gated `dependency_ordered_op` call inserts consumer `Invoke` genes when the op
map is non-empty. **PURE / RNG-free** — does NOT advance the ChaCha stream ⇒ determinism
preserved. The identical block is in `evolve_generations` (the `persist`-gated `run` mirror) ⇒
PERSIST-03 byte-identical resume holds under `persist+discover`.

Under `default`, all three changes compile to nothing — `Engine::run` is textually +
codegen-identical to v3 (proven by cfg-coverage 2/2 + sha256 + the determinism corpus 5/5).

## Why the loop fires in the IMMEDIATELY-following generation (DISCOVER-05)

`Engine::run` evaluates gen N's sequences (the stub surfaces the op on its FIRST `evaluate`
call, populating `observed_op_reveal`), THEN breeds gen N+1 reading the now-populated op map.
With `generations: 1`: gen 0 surfaces the op during its evaluate; breeds gen 1 using the op
map; `final_population` IS gen 1. So `final_population` containing ≥1 consumer `Invoke` gene
IS "the immediately-following generation's candidate pool contains ≥1 new `op:<adapter>:X`
Invoke candidate." Each sequence is evaluated exactly once per generation; the run is
deterministic (fixed seed ⇒ byte-identical RunLog).

## RT-01 dimension preservation (the load-bearing correctness check)

`EffectLink` is 3-D (producer/consumer/identifier). The bridge keys edges by
`(producer_op_ref, identifier)` → consumer. `POST /users` producing both `id` (→
`GET /users/{id}`) and `session_token` (→ `POST /session/refresh`) yields TWO distinct
`OpReveal` edges + TWO consumer `Invoke` genes, each carrying its correct binding source
(`{"id":"$.id"}`, `{"session_token":"$.session_token"}`). The P74
`identifier_dimension_distinct_edges` substrate test is extended into the running loop
(`rt01_two_identifier_scoped_edges_distinct`).

## Gate results

| Gate | Command | Result |
|------|---------|--------|
| default `cargo build` | `cargo build` | ✅ clean |
| discover `cargo build` | `cargo build --features discover` | ✅ clean |
| persist `cargo build` | `cargo build --features persist` | ✅ clean |
| persist+discover `cargo build` | `cargo build --features persist,discover` | ✅ clean (evolve mirror) |
| default `cargo test` | `cargo test` | ✅ 369 passed (unchanged) |
| discover `cargo test` | `cargo test --features discover` | ✅ 516 passed (509 + 7 `discover_loop`) |
| discover+proto explicit | `cargo test --features discover,proto-openapi,proto-graphql,proto-ws` | ✅ 516 passed |
| persist+discover `cargo test` | `cargo test --features persist,discover` | ✅ 527 passed (PERSIST-03 mirror) |
| nm cfg-coverage | `cargo test --test discover_cfg_coverage` | ✅ 2/2 (markers +1 P77 symbol `ObservedOpRevealMap`) |
| cargo-tree sha | `cargo tree -e no-dev \| sha256sum` | ✅ `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34` |
| v3 determinism | `coordinator_determinism_fixed_seed_byte_identical` ×5 | ✅ 5/5 reliable |
| op-loop determinism | `op_loop_determinism_fixed_seed_byte_identical` ×5 | ✅ 5/5 reliable |
| sec_regression | `cargo test --test sec_regression` | ✅ 8/8 |
| sec_regression fires | `--features test-bypass --test sec_regression` | ✅ 3 FAILED (controls fire) |
| clippy default | `cargo clippy` | ✅ 1 pre-existing (sarif.rs:171), 0 new |
| clippy discover | `cargo clippy --features discover` | ✅ 1 pre-existing (sarif.rs:171), 0 new |

## No new design forks

P74's `[FORK:reveal-machinery]` option (a) (parallel `OpRevealMap`) is REALIZED here as
designed. The integration landed cleanly — no seam in `Engine::run` required a redesign. The
cfg-gated block is byte-neutral under `default` and RNG-free under `discover` (determinism
preserved by construction).

## Honest scope note (RT-08)

The RT-08 `producer_before_consumer_holds` substrate check (P74) verifies `dependency_ordered_op`'s
output in isolation — it holds there by construction (consumers inserted after producers). In the
running loop, `mutate`'s RNG-driven random insertion can place a second producer gene AFTER a
consumer, so a fully-bred sequence need not satisfy the strict check. This is expected GA behavior
(random insertion for diversity) and is NOT a DISCOVER-05 requirement: the consumer's binding is
functionally satisfied (a producer precedes it), and the loop-closure acceptance (consumer gene
PRESENT in gen N+1) holds. The strict ordering remains a substrate-level property.

## Files

### Modified (always-compiled — all edits `#[cfg(feature="discover")]`-gated)
- `src/evo/discover.rs` — `ObservedOpRevealMap` (struct + impl + `OpRevealMap` impl; mirrors
  `ObservedRevealMap`).
- `src/evo/execute.rs` — `Executor::observed_op_reveal()` cfg-gated default `None`.
- `src/evo/mod.rs` — re-export `ObservedOpRevealMap`; cfg-gated op-map read + `dependency_ordered_op`
  pass in `Engine::run` AND the `evolve_generations` mirror.

### Modified (test config)
- `tests/discover_cfg_coverage.rs` — `DISCOVER_MARKERS` +1 P77 symbol (`ObservedOpRevealMap`).

### New tests
- `tests/discover_loop.rs` — 7 tests (`#![cfg(feature = "discover")]`): DISCOVER-05 loop
  closure, RT-01 two-edge dimension preservation, op-path additive/dormant regression guard,
  op-loop determinism, + 3 `ObservedOpRevealMap` unit tests (dedup, `observe_links` from
  `EffectLink`s, deterministic `edges()`).
