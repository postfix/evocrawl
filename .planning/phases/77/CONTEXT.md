# Phase 77 — CONTEXT (the verifiable contract)

```yaml
author: Phase77Runner
responsible: engineer
phase: 77
parent_artifacts:
  - .planning/ROADMAP.md           # Phase 77 entry (4 success criteria + DISCOVER-05)
  - .planning/REQUIREMENTS.md      # DISCOVER-05, locked constraints #1/#2/#5/#7
  - .planning/phases/74/SUMMARY.md # OpRevealMap decision (option a) + dependency_ordered_op + stubs
  - .planning/phases/74/VERIFICATION.md
  - .planning/phases/75/SUMMARY.md # normalize → RecoveredOperation, correlate → EffectLink
  - .planning/phases/76/SUMMARY.md # discover_active reachability (sets reachable/evidence_status)
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
```

## Goal (one sentence)

Close the GA ↔ recovery feedback loop at the **operation** level by realizing the P74
`OpRevealMap` decision inside `Engine::run`: discovery outputs (P75 `correlate` →
`EffectLink`s) become identifier-scoped reveal edges that emit `Invoke` consumer genes in
the **immediately-following generation**, additively under `#[cfg(feature="discover")]`
with the default-build v3 path **byte-unchanged**.

## What is ALREADY shipped (do not re-build)

- **P74** (`src/evo/discover.rs`): the `OpRevealMap` trait, `OpReveal { consumer_op_ref,
  identifier, binding_source }`, `NoOpRevealMap`, `StaticOpRevealMap`,
  `dependency_ordered_op(seq, &dyn OpRevealMap) -> Sequence` (emits `Invoke` consumer genes
  after producer genes, carrying `{"<identifier>":"<binding_source>"}` as the gene value),
  `producer_before_consumer_holds`, `parse_op_ref`, `realize_invoke`.
- **P75** (`src/evo/discover.rs`): `correlate_observations(&[ProtocolObservation]) ->
  Vec<EffectLink>` (the loop's INPUT), `normalize`, schema-aware `synthesize`.
- **P76** (`src/evo/discover.rs`): `discover_active` (sets `reachable`/`evidence_status`).
- **v3 PM↔ESM loop** (`src/evo/mod.rs:348-420`): `Engine::run` reads
  `executor.observed_reveal()` (element-ref-level `ObservedRevealMap`) each generation and
  feeds it to `dependency_ordered` (which emits a HARDCODED `TypeText` gene per revealed
  element). `mutate` is RNG-driven; `dependency_ordered` + `dependency_ordered_op` are pure
  (RNG-free).

## What P77 REALIZES (the integration)

Three additive, `#[cfg(feature="discover")]`-gated changes. The default-build
`Engine::run` is byte-unchanged (the cfg blocks compile to nothing under `default`).

### Change 1 — `ObservedOpRevealMap` (the real impl, built from `EffectLink`s)

In `src/evo/discover.rs`, mirror `ObservedRevealMap` (`src/evo/deps.rs`) at the op level:
keyed by producer-op `ElementRef` → `Vec<OpReveal>`. Order-preserving + deduped
(deterministic, EVO-03). Two entry points:

- `observe(producer_op_ref, consumer_op_ref, identifier, binding_source)` — single edge
  (raw `"op:…"` strings).
- `observe_links(adapter_id, &[EffectLink])` — batch from P75 `correlate` output; forms
  `op:<adapter_id>:<producer>` / `op:<adapter_id>:<consumer>` keys and
  `binding_source = "$.<identifier>"`.

Implements `OpRevealMap` (`Sync` — `HashMap<ElementRef, Vec<OpReveal>>` is `Send+Sync`).

### Change 2 — `Executor::observed_op_reveal()` (cfg-gated default `None`)

In `src/evo/execute.rs`, add to the `Executor` trait:

```rust
#[cfg(feature = "discover")]
fn observed_op_reveal(&self) -> Option<super::discover::ObservedOpRevealMap> { None }
```

Existing impls (`EchoExecutor`, `DefaultExecutor`, `SidecarExecutor`, the
`DepBlind` test wrapper) inherit `None` ⇒ byte-identical behavior; the real
`DefaultExecutor` override (populated from correlate) is a LATER wiring concern, not a P77
bar — P77's acceptance is observable via a test stub executor.

### Change 3 — op-level dependency-ordered pass inside `Engine::run` (+ `evolve_generations` mirror)

In `src/evo/mod.rs`, cfg-gated block per generation (mirrors the v3 `observed_reveal` read
shape, placed right after it):

```rust
#[cfg(feature = "discover")]
let observed_op = executor.observed_op_reveal();
#[cfg(feature = "discover")]
let gen_op_reveal: Option<&ObservedOpRevealMap> = match &observed_op {
    Some(m) if !m.is_empty() => Some(m),
    _ => None,
};
```

And in the breeding loop's **crossover branch**, after the optional `mutate` (pure, RNG-free
— does NOT touch the ChaCha stream ⇒ determinism preserved; mirrors the v3
`dependency_ordered` being in the crossover branch):

```rust
#[cfg(feature = "discover")]
if let Some(op_map) = gen_op_reveal {
    let before = child.len();
    let dyn_map: &dyn OpRevealMap = op_map;
    child = dependency_ordered_op(&child, dyn_map);
    if child.len() > before { decision.push_str("+dep_op"); }
}
```

The identical block is added to `evolve_generations` (the `persist`-gated `run` mirror) so
PERSIST-03 byte-identical resume holds under `persist+discover`.

## RT-01 dimension preservation (the load-bearing correctness check)

`EffectLink` is 3-D (producer/consumer/identifier). The bridge keys edges by
`(producer_op_ref, identifier)` → consumer. One producer with TWO identifiers yields TWO
distinct `OpReveal` edges (two different `consumer_op_ref` OR same consumer + different
identifier). `dependency_ordered_op` emits TWO distinct consumer `Invoke` genes, each
carrying its own `{"<identifier>":"$.<identifier>"}` value. The P74
`identifier_dimension_distinct_edges` substrate test is EXTENDED into the running loop:
a fixture where `POST /users` produces both `id` (→ `GET /users/{id}`) and `session_token`
(→ `POST /session/refresh`) yields TWO consumer genes in gen N+1, each with the correct
binding source.

## Loop-closure timing (why "immediately-following generation" holds)

`Engine::run` evaluates gen N's sequences (the stub surfaces the op on its FIRST `evaluate`
call, populating `observed_op_reveal`), THEN breeds gen N+1 reading the now-populated op
map. With `generations=1`: gen 0 surfaces the op during its evaluate; breeds gen 1 using the
op map; the final population IS gen 1 (evaluated). So `final_population` containing ≥1
consumer `Invoke` gene IS "the immediately-following generation's candidate pool contains
≥1 new `op:<adapter>:X` Invoke candidate."

## Success criteria (observable, falsifiable) — copied from ROADMAP

1. **DISCOVER-05 (bounded loop closure):** a test asserts that after one fixture sequence
   surfaces a new operation X, the **immediately-following generation's** candidate pool
   contains **≥1 new `op:<adapter>:X` Invoke candidate**, evaluated exactly once under a
   fixed seed. Determinism test: fixed seed ⇒ byte-identical RunLog across runs.
2. **RT-01 dimension preservation:** `POST /users` → (`id`, `session_token`) yields TWO
   distinct identifier-scoped reveal edges + TWO consumer `Invoke` genes with correct
   binding sources (asserts both, not one).
3. **v3 regression guard (NON-NEGOTIABLE):** default-build `Engine::run` byte-unchanged —
   `coordinator_determinism_fixed_seed_byte_identical` 5/5 in a loop; sha256 stays
   `a7753795…`; default test count stays 369. Op-level path is additive under `discover`.
4. **Determinism** over the new loop path (fixed seed ⇒ byte-identical).

## Locked constraints (verified this phase)

1. Byte-unchanged default: all new code behind `discover`; `cargo tree -e no-dev` default
   sha256 == `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34`; default
   `Engine::run` path UNCHANGED.
2. Send-monopoly ONE chokepoint: the loop emits `Invoke` genes (data); their realization
   rides `realize_invoke` → adapter `execute` → harness (NO new send-class). P77 adds NO
   send path — it only inserts genes.
3. Anti-inference: the loop discovers operations/schema/deps; it does NOT learn + probe a
   state machine.
4. Determinism: seeded ChaCha; the op-level pass is RNG-free (pure) ⇒ the ChaCha stream is
   identical whether or not the op map is populated.
5. v3 default behavior byte-identical (regression guard).

## Block condition

If the integration hits a fundamental seam in `Engine::run` that cannot be resolved without
redesigning the v3 loop machinery (e.g. the cfg-gated block cannot be made byte-neutral
under `default`, or the op-level pass unavoidably perturbs the ChaCha stream), return
`verdict: blocked` with the specific seam + what was tried. Do NOT force a hack that
disturbs the default v3 path.

## Recorded decisions

- **None new.** P74's `[FORK:reveal-machinery]` option (a) (parallel `OpRevealMap`) is
  REALIZED here as designed. No relitigation.
