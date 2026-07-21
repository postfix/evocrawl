# Phase 74 — Plan (Discovery substrate)

**Goal:** Land the type-level foundation for operation-level discovery WITHOUT any real
discovery logic — `Action::Invoke` + `SequenceOutcome` extension + `DiscoveryProvenance` +
`OpRevealMap` + `discover` feature gate + send-monopoly scan extension. Compiles green under
`default` (byte-unchanged) and `--features discover`.

## Requirements → tasks

| Req | Task |
|-----|------|
| DISCOVER-04 (gene) | `Action::Invoke` cfg-gated submit-class variant; `is_submit()` extended; `ElementRef` op-ref convention `"op:<adapter>:<op-id>"`; producer-before-consumer reject test on `Sequence`. |
| DISCOVER-04 (realization) | `realize_invoke(gene, adapter, harness)` → `synthesize` → `execute` → Harness; net-free stub-adapter fixture asserts the message path; no `reqwest` on a live line. |
| DISCOVER-05 (substrate) | `SequenceOutcome` +3 cfg-gated fields (`recovered_ops`, `inferred_schemas`, `correlated_links`); `#[serde(default, skip_serializing_if)]`; `Default for EffectLink`; default byte-identical. |
| DISCOVER-06 (guard) | `DiscoveryProvenance` closed enum (5 variants, NO `TraceInferred`); carried on `RecoveredOperation.provenance`; firing test asserts no `TraceInferred`. |
| BUILD-25 | `discover` feature (composition-only); nm cfg-coverage 2/2; cargo-tree sha == v12; sec_regression PATH-AWARE + `_discover_bypass_direct_send` fires; default test delta documented. |

## Fork resolution (RT-01)

```yaml
decision:
  id: FORK:reveal-machinery
  resolved_to: option_a_parallel_OpRevealMap
  evaluator: self
  chosen: a
  basis: |
    Preserves v3 byte-identical (no RevealMap signature change); matches EffectLink's 3-D
    shape (producer/consumer/identifier); cleanly additive; identifier-preserving by
    construction. Option (b) rejected: changes the trait return type for every impl + the
    v3 caller, higher drift risk, identifier doesn't fit the Reveal struct.
```

Declared in P74 (trait + stub impls + `dependency_ordered_op` + `realize_invoke`); realized
in P77 (Engine::run wiring).

## Files

### New (all `#[cfg(feature = "discover")]`-gated)

- **`src/evo/discover.rs`** — the discovery substrate:
  - `OpRevealMap` trait: `revealed_ops_by(&Gene) -> Vec<OpReveal>` where `OpReveal {
    consumer_op_ref, identifier, binding_source }` — the 3-D edge (consumer + identifier +
    where the binding value comes from).
  - `NoOpRevealMap` stub (reveals nothing).
  - `StaticOpRevealMap` (canned table for tests).
  - `dependency_ordered_op(seq, &OpRevealMap)` — emits Invoke consumer genes after producer
    genes (mirrors `dependency_ordered` but for the op level).
  - `realize_invoke(gene, &dyn ProtocolAdapter, &Harness)` — schema-blind synthesize→execute.
  - `parse_op_ref(&ElementRef) -> Option<(adapter_id, op_id)>` — parses `"op:<adapter>:<op>"`.
  - `parse_bindings(&Gene) -> Vec<(String, String)>` — parses the JSON bindings from `value`.
  - `_discover_bypass_direct_send` test-bypass control (send-monopoly negative control).

### Modified (always-compiled files — ALL edits `#[cfg]`-gated)

- **`src/evo/gene.rs`**:
  - `Action` enum: add `#[cfg(feature = "discover")] Invoke` variant (with doc).
  - `Action::is_submit()`: extend `matches!` under cfg.
  - `Sequence::submit_producer_before_consumer_holds(&OpRevealMap)` — RT-08 reject test (cfg-gated).

- **`src/evo/execute.rs`**:
  - `SequenceOutcome`: +3 cfg-gated fields with `#[serde(default, skip_serializing_if)]`.
  - `usize_is_default` helper (cfg-gated).
  - Import `EffectLink` under cfg.
  - `EchoExecutor::evaluate`: add Invoke match arm (cfg-gated; counts as submitted + no fill).

- **`src/evo/default_executor.rs`**:
  - `evaluate` match: add Invoke arm (cfg-gated; the default executor never generates Invoke
    genes, but the match must be exhaustive under discover).

- **`src/evo/sidecar_executor.rs`**:
  - `action_wire` match: add Invoke arm (cfg-gated; returns a sentinel `"invoke"` — the
    sidecar never receives an Invoke gene; the wire name exists for serde round-trip safety).

- **`src/evo/mod.rs`**:
  - `pub mod discover;` under `#[cfg(feature = "discover")]`.
  - Re-export `OpRevealMap`, `NoOpRevealMap`, `StaticOpRevealMap`, `dependency_ordered_op`,
    `realize_invoke`.

### Modified (proto-gated — edits are additive under `discover`)

- **`src/protocol/mod.rs`**:
  - `Default for EffectLink` impl (hygiene, RT-03).
  - `DiscoveryProvenance` enum under `#[cfg(feature = "discover")]` (5 variants, NO TraceInferred).
  - `RecoveredOperation`: add `#[cfg(feature="discover")] provenance: DiscoveryProvenance`
    field with `#[serde(default)]`.

### Modified (config + tests)

- **`Cargo.toml`**: add `discover = ["proto-openapi", "proto-graphql", "proto-ws"]`.
- **`tests/sec_regression.rs`**: add `"discover.rs"` to evo required-files; add per-module
  control assertion for `_discover_bypass_direct_send`.

### New test files

- **`tests/discover_substrate.rs`** — substrate unit + integration tests (cfg-gated on discover):
  - Invoke is_submit true; enforce_submit_last holds with Invoke.
  - Producer-before-consumer reject test (RT-08).
  - SequenceOutcome default byte-identical (no-feature serde == v12 shape).
  - SequenceOutcome discover fields round-trip + skip_serializing_if default.
  - DiscoveryProvenance has exactly 5 variants, NO TraceInferred (compile-time + runtime).
  - RecoveredOperation.provenance round-trip.
  - OpRevealMap stub + StaticOpRevealMap.
  - dependency_ordered_op emits Invoke genes.
  - realize_invoke: stub adapter synthesize→execute→harness message-path assertion (net-free).
  - parse_op_ref / parse_bindings helpers.

- **`tests/discover_cfg_coverage.rs`** — nm cfg-coverage gate (2/2 form, NOT feature-gated):
  - `default_rlib_has_no_discover_only_symbols` — default rlib has none of the discover markers.
  - `negative_control_discover_rlib_contains_discover_symbols` — discover rlib has them.

## Action match-arm audit (RT-10)

Every `match`/`matches!` on `Action` in the always-compiled tree:

| Site | File | Arm added | Gating |
|------|------|-----------|--------|
| `is_submit()` | gene.rs:57 | `Action::Invoke` in `matches!` | `#[cfg(feature="discover")]` |
| `EchoExecutor::evaluate` | execute.rs:130 | `Action::Invoke => { submitted = true; }` | `#[cfg(feature="discover")]` |
| `DefaultExecutor::evaluate` | default_executor.rs:560 | `Action::Invoke => {}` | `#[cfg(feature="discover")]` |
| `action_wire` | sidecar_executor.rs:359 | `Action::Invoke => "invoke"` | `#[cfg(feature="discover")]` |
| `canonical_key` | mod.rs:185 | N/A — uses `{:?}` (Debug) | no change needed |

Under `default`: the enum has 5 variants (no Invoke) → all existing matches are exhaustive →
compiles unchanged. Under `discover`: the enum has 6 variants → each cfg-gated Invoke arm
satisfies exhaustiveness.

## Gate proof (to capture at execute)

| Gate | Command | Expected |
|------|---------|----------|
| default build | `cargo build` | clean, 0 warnings |
| discover build | `cargo build --features discover` | clean |
| default tests | `cargo test` | 367 + delta (substrate tests are discover-gated ⇒ default unchanged unless cfg-coverage/sec test counts shift) |
| discover tests | `cargo test --features discover` | all green |
| nm cfg-coverage | `cargo test --test discover_cfg_coverage` | 2/2 |
| cargo-tree sha | `cargo tree -e no-dev \| sha256sum` | `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34` |
| sec_regression | `cargo test --test sec_regression` | PASS (required-files + control assertions) |
| sec_regression fires | `cargo test --features test-bypass --test sec_regression` | FAILS (control compiles in, scan catches) |
| clippy | `cargo clippy --features discover` | zero new vs HEAD |

## Build sequence (dependency-ordered)

1. `Cargo.toml` — declare `discover` feature (composition-only). No code yet.
2. `src/evo/gene.rs` — `Action::Invoke` variant + `is_submit` + RT-08 reject test stub.
3. `src/evo/execute.rs` — SequenceOutcome fields + EffectLink import + EchoExecutor Invoke arm.
4. `src/evo/default_executor.rs` — Invoke match arm.
5. `src/evo/sidecar_executor.rs` — Invoke match arm.
6. `src/evo/discover.rs` — OpRevealMap trait + stubs + dependency_ordered_op + realize_invoke + control.
7. `src/evo/mod.rs` — module decl + re-exports.
8. `src/protocol/mod.rs` — Default for EffectLink + DiscoveryProvenance + RecoveredOperation field.
9. `tests/sec_regression.rs` — required-files + control assertion.
10. `tests/discover_substrate.rs` — substrate tests.
11. `tests/discover_cfg_coverage.rs` — nm gate.
12. Verify all gates; capture evidence.
