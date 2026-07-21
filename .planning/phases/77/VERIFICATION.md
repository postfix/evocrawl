# Phase 77 — VERIFICATION

Driver-re-verifiable. Every claim below is grounded in real command output captured at HEAD
(after the P77 edits). The driver independently re-verifies: sha256 + default 369 + v3
determinism 5× + the RT-01 two-edge test + a discover spot-check.

## Per-criterion verdict

### SC1 — DISCOVER-05 (bounded loop closure) — ✅ PASS

**Claim:** after one fixture sequence surfaces a new operation X, the immediately-following
generation's candidate pool contains ≥1 new `op:<adapter>:X` Invoke candidate, evaluated
exactly once under a fixed seed.

**Evidence:** `tests/discover_loop.rs::discover05_loop_closure_immediate_generation`.
- A `LoopExecutor` stub surfaces `POST /users → GET /users/{id}` (id) on its FIRST `evaluate`
  call (gen 0's evaluate). `Engine::run` with `generations: 1` breeds gen 1 reading the
  now-populated op map (`observed_op_reveal()` ⇒ `Some`).
- Assertion: `final_population` (== gen 1) contains ≥1 `op:openapi:GET /users/{id}` Invoke
  gene. ✓
- Assertion: the decision log records `+dep_op` (the op-level pass fired). ✓
- "Evaluated exactly once under a fixed seed": `Engine::evaluate` iterates the sequence list
  once per generation; the run is reproducible (SC4).

```
test discover05_loop_closure_immediate_generation ... ok
```

### SC2 — RT-01 dimension preservation — ✅ PASS

**Claim:** `POST /users` producing both `id` (→ `GET /users/{id}`) and `session_token` (→
`POST /session/refresh`) yields TWO distinct identifier-scoped reveal edges + TWO consumer
Invoke genes with correct binding sources.

**Evidence:** `tests/discover_loop.rs::rt01_two_identifier_scoped_edges_distinct`.
- The stub surfaces TWO edges sharing the producer `POST /users`.
- Assertions (all hold):
  - `op:openapi:GET /users/{id}` Invoke present with value `{"id":"$.id"}`. ✓
  - `op:openapi:POST /session/refresh` Invoke present with value `{"session_token":"$.session_token"}`. ✓
  - The two consumer genes are DISTINCT element refs (identifier NOT collapsed to 1-D). ✓
- Substrate unit test `observed_op_reveal_map_observe_links_preserves_identifier_dimension`
  re-confirms at the `EffectLink`→edge level: two `EffectLink`s ⇒ two edges, both identifiers
  present, binding sources `$.id` / `$.session_token`.

```
test rt01_two_identifier_scoped_edges_distinct ... ok
test observed_op_reveal_map_observe_links_preserves_identifier_dimension ... ok
```

### SC3 — v3 regression guard (NON-NEGOTIABLE) — ✅ PASS

**Claim:** the default-build `Engine::run` is byte-unchanged; the op-level path is additive
under `#[cfg(feature="discover")]`.

**Evidence (four independent proofs):**
1. **cargo-tree sha256 unchanged:** `cargo tree -e no-dev | sha256sum` ==
   `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34` (== v12 HEAD / P74–P76).
2. **nm cfg-coverage 2/2:** `default_rlib_has_no_discover_only_symbols` — the default rlib
   contains NONE of the discover-only markers, including the new `ObservedOpRevealMap`. The
   negative control confirms the gate would fire on an un-gated leak.
3. **v3 determinism corpus 5/5:** `coordinator_determinism_fixed_seed_byte_identical` run 5×
   in a loop — all pass (the default `Engine::run` path is byte-identical across runs).
4. **op-path additive assertion:** `op_level_path_additive_dormant_without_observations` —
   under `discover`, with `EchoExecutor` (`observed_op_reveal() = None`), NO `+dep_op`
   decision fires and NO `op:` Invoke gene appears beyond the pool. The op-level path is
   dormant without op observations ⇒ v3 behavior preserved.

```
test coordinator_determinism_fixed_seed_byte_identical ... ok   (×5: 1 passed each run)
test default_rlib_has_no_discover_only_symbols ... ok
test negative_control_discover_rlib_contains_discover_symbols ... ok
test op_level_path_additive_dormant_without_observations ... ok
```

### SC4 — Determinism over the new loop path — ✅ PASS

**Claim:** fixed seed ⇒ byte-identical discovery state across runs.

**Evidence:** `tests/discover_loop.rs::op_loop_determinism_fixed_seed_byte_identical` — the
full loop-closure scenario run twice at seed 7; structural `assert_eq!` + byte-identical
`serde_json` serialization. Run 5× in a loop — 5/5 reliable. Rationale: `dependency_ordered_op`
is PURE (no `rng` calls), so it does NOT advance the ChaCha stream; the only RunLog delta is
the deterministic `+dep_op` decision suffix + the inserted genes themselves.

```
test op_loop_determinism_fixed_seed_byte_identical ... ok   (×5: 1 passed each run)
```

## Locked-constraint verification

| # | Constraint | Status | Evidence |
|---|-----------|--------|----------|
| 1 | Byte-unchanged default; `discover` composition-only; zero new crate | ✅ | sha256 `a7753795…`; cfg-coverage 2/2; default 369 |
| 2 | Send-monopoly ONE chokepoint; no new send-class | ✅ | P77 adds NO send path — it only inserts genes (`dependency_ordered_op` is pure data; realization rides the shipped `realize_invoke`). sec_regression 8/8; 3 FAILED under test-bypass (controls fire) |
| 3 | Anti-inference (no state-machine learning) | ✅ | The loop discovers operations/schema/deps only; no state-machine probing |
| 4 | Determinism (seeded ChaCha) | ✅ | op-loop determinism 5/5; `dependency_ordered_op` is RNG-free |
| 5 | v3 default behavior byte-identical | ✅ | v3 determinism 5/5; sha256; cfg-coverage; additive assertion |

## Full gate evidence (captured at HEAD after P77 edits)

```
cargo build                                        → clean
cargo build --features discover                    → clean
cargo build --features persist                     → clean
cargo build --features persist,discover            → clean
cargo test                                         → 369 passed
cargo test --features discover                     → 516 passed (509 + 7 discover_loop)
cargo test --features discover,proto-openapi,proto-graphql,proto-ws → 516 passed
cargo test --features persist,discover             → 527 passed
cargo test --test discover_cfg_coverage            → 2 passed
cargo tree -e no-dev | sha256sum                   → a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34
coordinator_determinism_fixed_seed_byte_identical  → 5/5 (×5 loop)
op_loop_determinism_fixed_seed_byte_identical      → 5/5 (×5 loop)
cargo test --test sec_regression                   → 8/8
cargo test --features test-bypass --test sec_regression → 3 FAILED (controls fire)
cargo clippy                                       → 1 pre-existing (sarif.rs:171), 0 new
cargo clippy --features discover                   → 1 pre-existing (sarif.rs:171), 0 new
```

## Honest scope note (not a gap)

The RT-08 `producer_before_consumer_holds` check is a P74 SUBSTRATE property (verified on
`dependency_ordered_op`'s output in isolation — holds by construction). In the running loop,
`mutate`'s RNG-driven random insertion can place a second producer gene after a consumer, so a
fully-bred sequence need not satisfy the strict check. This is expected GA behavior and is NOT
a DISCOVER-05 requirement: the consumer's binding is functionally satisfied (a producer
precedes it), and the loop-closure acceptance (consumer gene PRESENT in gen N+1) holds. No
test asserts the strict check on bred sequences (correctly — it is not guaranteed post-mutate).

## gate_result

```yaml
gate_result:
  phase: 77
  verdict: passed
  criteria:
    SC1_DISCOVER_05_loop_closure: pass
    SC2_RT_01_dimension_preservation: pass
    SC3_v3_regression_guard: pass
    SC4_loop_determinism: pass
  locked_constraints:
    byte_unchanged_default: pass        # sha256 a7753795… + cfg-coverage 2/2 + default 369
    send_monopoly_one_chokepoint: pass   # P77 adds no send path; sec_regression 8/8 + 3 fire
    anti_inference: pass                 # operations/schema/deps only; no state-machine probing
    determinism_seeded_chacha: pass      # op-loop determinism 5/5; dep_op is RNG-free
    v3_default_byte_identical: pass      # v3 determinism 5/5 + sha256 + additive assertion
  evidence:
    default_tests: 369
    discover_tests: 516
    cargo_tree_sha256: a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34
    v3_regression_guard: pass            # coordinator_determinism 5/5
    loop_determinism: pass               # op_loop_determinism 5/5
    clippy_new: 0                        # 1 pre-existing (sarif.rs:171)
    cfg_coverage: "2/2"
  block_triggered: false
  notes: >
    The P74 OpRevealMap integration landed cleanly — no Engine::run seam required a redesign.
    The cfg-gated block is byte-neutral under default and RNG-free under discover.
```
