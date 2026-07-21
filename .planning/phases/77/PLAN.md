# Phase 77 — PLAN

Grounded at HEAD `b966de1`. Integration point verified by reading `Engine::run`
(`src/evo/mod.rs:348-420`), `dependency_ordered` (`:149-167`), `mutate` (`:171-185`),
`Executor::observed_reveal` (`src/evo/execute.rs:106-123`), the v3 `ObservedRevealMap`
(`src/evo/deps.rs:76-128`), and the P74 substrate (`src/evo/discover.rs`).

## §1. The integration point (read-verified)

`Engine::run` (`src/evo/mod.rs:348`) per-generation body:

1. `evaluate(&sequences, executor, fitness)` (`:367`) — sequential, deterministic.
2. `sort_population` (`:368`).
3. `let observed = executor.observed_reveal();` (`:373`) — **THE PM↔ESM HOOK** (v3,
   element-ref-level `Option<ObservedRevealMap>`).
4. `let gen_reveal: &dyn RevealMap = match &observed { Some(m) if !m.is_empty() => m, _ =>
   reveal };` (`:374-377`).
5. Breeding loop (`:391-409`): elitism carry + `while next.len() < population_size`. Each
   child is either `random_combination` (no dep-ordering) or `crossover` + optional
   `mutate(&child, pool, gen_reveal, &mut self.rng)` (`:402`). `mutate` calls
   `dependency_ordered` (the HARDCODED `TypeText` pass).

**The op-level analog lands at steps 3-4 (read the op map) and inside step 5's crossover
branch (apply `dependency_ordered_op`).** All additive under `#[cfg(feature="discover")]`.

The `evolve_generations` mirror (`src/evo/mod.rs:478-533`, `persist`-gated) has the SAME
shape (`observed_reveal` at `:493`, breeding loop `:509-527`) and gets the identical block.

## §2. Change 1 — `ObservedOpRevealMap` in `src/evo/discover.rs`

Insert AFTER `StaticOpRevealMap` (after `:129`), BEFORE the op-ref parsing section (`:131`).
Mirror `ObservedRevealMap` (`src/evo/deps.rs:76-128`):

```rust
/// Op-level reveal map BUILT UP FROM OBSERVED EffectLinks (P77, DISCOVER-05).
/// The op-level analog of [`super::deps::ObservedRevealMap`]: keyed by producer-op
/// ElementRef → Vec<OpReveal>. Order-preserving + deduped (EVO-03). Implements
/// [`OpRevealMap`]; populated by the executor from P75 correlate output and read by
/// `Engine::run`'s cfg-gated op-level dependency-ordered pass.
pub struct ObservedOpRevealMap { table: HashMap<ElementRef, Vec<OpReveal>> }

impl ObservedOpRevealMap {
    pub fn new() -> Self
    pub fn is_empty(&self) -> bool
    pub fn len(&self) -> usize              // observability
    /// Single edge (raw "op:…" op-refs).
    pub fn observe(&mut self, producer_op_ref, consumer_op_ref, identifier, binding_source)
    /// Batch from P75 correlate: forms "op:<adapter>:<producer/consumer>" keys,
    /// binding_source = "$.<identifier>". Dedup + order-preserving.
    pub fn observe_links(&mut self, adapter_id: &str, links: &[EffectLink])
    pub fn edges(&self) -> Vec<(ElementRef, Vec<OpReveal>)>  // sorted (deterministic enum)
}
impl OpRevealMap for ObservedOpRevealMap {
    fn revealed_ops_by(&self, producer: &Gene) -> Vec<OpReveal>
}
```

`observe` / `observe_links` dedup on `(consumer_op_ref, identifier, binding_source)`
(mirror `StaticOpRevealMap::reveal` dedup `:114-120`).

## §3. Change 2 — `Executor::observed_op_reveal` in `src/evo/execute.rs`

Add to the `Executor` trait (after `observed_reveal`, `:120-122`):

```rust
/// The op-level reveal map accumulated from observed EffectLinks (P77, DISCOVER-05).
/// When Some(non-empty), `Engine::run`'s cfg-gated op-level dependency-ordered pass emits
/// consumer Invoke genes in the next generation. Default None ⇒ byte-identical v3.
#[cfg(feature = "discover")]
fn observed_op_reveal(&self) -> Option<super::discover::ObservedOpRevealMap> { None }
```

Existing impls inherit None. **No impl updated** (EchoExecutor/DefaultExecutor/
SidecarExecutor/DepBlind) — the real DefaultExecutor correlate-population is later wiring;
P77's bar is met by a test stub.

## §4. Change 3 — cfg-gated op-level pass in `src/evo/mod.rs`

### 4a. `Engine::run` (`src/evo/mod.rs`)

After `:377` (the v3 `gen_reveal` match), insert the cfg-gated op-map read:

```rust
#[cfg(feature = "discover")]
let observed_op = executor.observed_op_reveal();
#[cfg(feature = "discover")]
let gen_op_reveal: Option<&ObservedOpRevealMap> = match &observed_op {
    Some(m) if !m.is_empty() => Some(m),
    _ => None,
};
```

In the breeding loop crossover branch, after the `mutate` if-block (`:401-404`) and BEFORE
`glog.decisions.push(decision)` (`:405`), insert:

```rust
#[cfg(feature = "discover")]
if let Some(op_map) = gen_op_reveal {
    let before = child.len();
    let dyn_map: &dyn OpRevealMap = op_map;
    child = dependency_ordered_op(&child, dyn_map);
    if child.len() > before { decision.push_str("+dep_op"); }
}
```

### 4b. `evolve_generations` mirror (`src/evo/mod.rs:478`)

IDENTICAL block after `:497` (the v3 gen_reveal match) and inside the breeding loop after
the mutate if-block (`:519-522`). Keeps PERSIST-03 byte-identical resume under
`persist+discover`.

### 4c. Re-export `ObservedOpRevealMap`

Add to the `pub use discover::{…}` block (`src/evo/mod.rs:50-58`).

## §5. Why this is byte-neutral under `default` + deterministic under `discover`

- **Byte-neutral under `default`:** every addition is `#[cfg(feature="discover")]`. Under
  `default`, `observed_op_reveal` doesn't exist in the trait, the op-map read + breeding
  block compile to nothing, `Engine::run` is textually + codegen-identical to v3. Proven by
  cfg-coverage (default rlib has no new symbol) + sha256 + the determinism corpus 5/5.
- **Deterministic under `discover`:** `dependency_ordered_op` is PURE (no `rng` calls —
  verified in `src/evo/discover.rs:261-288`). Adding it does NOT advance the ChaCha stream.
  The only RunLog delta is the `+dep_op` decision suffix (a deterministic string append when
  genes are inserted) and the inserted genes themselves — all deterministic functions of
  (seed + op map). Fixed seed ⇒ byte-identical RunLog.

## §6. Tests (new file `tests/discover_loop.rs`, `#![cfg(feature="discover")]`)

Mirror the `discover_active.rs` shape. A test stub executor `LoopExecutor` holding an
`ObservedOpRevealMap` that surfaces edges on its first `evaluate` call.

1. **`discover05_loop_closure_immediate_generation`** — DISCOVER-05. Pool = [producer
   `op:openapi:POST /users` Invoke]. `EngineConfig{generations:1, population_size:4,
   top_k:1, random_combo_rate:0.0, mutation_rate:1.0, seed:7}`. Stub surfaces
   `POST /users → GET /users/{id}` (id) on first eval. Assert `final_population` has ≥1
   sequence whose genes include `op:openapi:GET /users/{id}` Invoke. (gen 0 surfaces during
   its evaluate; breeds gen 1 with the op map; final_population == gen 1.)
2. **`rt01_two_identifier_scoped_edges_distinct`** — RT-01. Stub surfaces TWO edges:
   `POST /users → GET /users/{id}` (id) and `POST /users → POST /session/refresh`
   (session_token). Assert gen 1 contains BOTH consumer Invoke genes, each with the correct
   value (`{"id":"$.id"}`, `{"session_token":"$.session_token"}`).
3. **`op_level_path_additive_dormant_without_observations`** — v3-additive guard (under
   discover). Stub returns `observed_op_reveal() = None` (EchoExecutor). Run Engine; assert
   NO decision contains `+dep_op` and NO sequence contains an `op:` Invoke not in the pool.
   Proves the op path is dormant without op observations ⇒ v3 behavior preserved.
4. **`op_loop_determinism_fixed_seed_byte_identical`** — determinism. Run the loop-closure
   scenario twice at seed=7; assert byte-identical RunLog (scores + decisions +
   final_population gene vectors).
5. **`observed_op_reveal_map_unit`** — unit: `observe` dedup, `observe_links` from
   `EffectLink`s, `is_empty`/`len`/`edges` deterministic, `OpRevealMap::revealed_ops_by`.
6. **`v3_regression_default_path_unchanged`** — runs the loop-closure scenario and asserts
   that with `NoOpRevealMap` semantics (None op map) the RunLog's per-generation decision
   set is a subset of v3 decisions (no `+dep_op`). (The full v3 byte-identity is proven by
   the default-feature `coordinator_determinism_fixed_seed_byte_identical` 5/5 + sha256.)

## §7. Build sequence (execute order)

1. Add `ObservedOpRevealMap` to `src/evo/discover.rs` + re-export in `src/evo/mod.rs`.
2. Add `Executor::observed_op_reveal` cfg-gated default to `src/evo/execute.rs`.
3. Add the cfg-gated op-map read + breeding block to `Engine::run` + the `evolve_generations`
   mirror in `src/evo/mod.rs`.
4. Add `"ObservedOpRevealMap"` to `tests/discover_cfg_coverage.rs` DISCOVER_MARKERS.
5. Write `tests/discover_loop.rs`.
6. `cargo build` (default clean) → `cargo build --features discover` (clean).
7. `cargo tree -e no-dev | sha256sum` == `a7753795…`.
8. `cargo test` (default 369) → `cargo test --features discover` (509 + new loop tests).
9. Determinism: `coordinator_determinism_fixed_seed_byte_identical` ×5 in a loop (default);
   the new op-loop determinism test ×5 under discover.
10. cfg-coverage 2/2; clippy default + discover (0 new).

## §8. Risk + block triggers

- **Mechanical risk:** the cfg-gated borrow of `observed_op` across the breeding loop. If
  the borrow checker rejects it, fall back to cloning the map into the loop (cheap; the map
  is small). NOT a block.
- **Block trigger:** if making the block byte-neutral under `default` proves impossible
  (it won't — `#[cfg]` on a statement/block is standard), OR if the op-level pass unavoidably
  perturbs the ChaCha stream (it can't — `dependency_ordered_op` is pure). Otherwise PASSED.
