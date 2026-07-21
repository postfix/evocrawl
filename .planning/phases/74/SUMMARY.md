# Phase 74 — SUMMARY

**Phase:** Discovery substrate (Invoke gene + SequenceOutcome extension + DiscoveryProvenance + OpRevealMap + discover feature)
**Requirements:** DISCOVER-04, DISCOVER-05 (type-substrate only), DISCOVER-06 (type guard), BUILD-25
**Verdict:** ✅ PASSED — all 6 success criteria green with cargo proof; default byte-unchanged.

## What landed

### DISCOVER-04 (gene) — `Action::Invoke` submit-class variant
- **`src/evo/gene.rs`**: `Action::Invoke` added as `#[cfg(feature = "discover")]` variant; `is_submit()`
  returns `true` for both `Submit` and `Invoke` (submit-class). The `ElementRef` convention for an
  Invoke gene is `"op:<adapter>:<op-id>"` (e.g. `"op:openapi:GET /users/{id}"`); `Gene::value`
  carries serialized JSON bindings. `enforce_submit_last` stable-partition holds with Invoke present
  (both Submit + Invoke genes sort last). 2 invariant tests.
- **RT-08 sub-invariant**: `producer_before_consumer_holds(seq, &OpRevealMap)` reject test — verifies
  no consumer Invoke precedes its producer Invoke within the submit tier. 3 tests (holds when ordered,
  violated when reversed, trivially holds with NoOpRevealMap).
- **Action match-arm audit (RT-10)**: all 4 exhaustive match sites on `Action` carry `#[cfg(feature =
  "discover")] Invoke` arms: `is_submit()` (gene.rs), `EchoExecutor::evaluate` (execute.rs),
  `DefaultExecutor::evaluate` (default_executor.rs), `action_wire` (sidecar_executor.rs). Under default
  the enum has 5 variants (no Invoke); under discover it has 6. `canonical_key` uses `{:?}` (Debug — no
  match arm needed).

### DISCOVER-04 (realization) — schema-blind `realize_invoke`
- **`src/evo/discover.rs`** (new): `realize_invoke(gene, adapter, &Harness)` — parses the op-ref +
  bindings, builds a `RecoveredOperation` stub, calls `ProtocolAdapter::synthesize(op, &bindings)` →
  `adapter.execute(&msg, &harness)`. Schema-blind in P74 (explicit bindings); P75 makes `synthesize`
  schema-aware. **No new send-class / no new Harness door** — rides the v6 adapter→harness path.
- **Net-free fixture**: `StubAdapter` records the synthesized `ExecutableMessage` without issuing a
  real request; 3 tests (synthesize→execute message path, non-Invoke rejection, unparseable op-ref
  rejection).
- **Send-monopoly**: the `_discover_bypass_direct_send` negative control fires under `test-bypass`;
  the evo scan's required-files list extends PATH-AWARE to `discover.rs`.

### DISCOVER-05 (type-substrate only) — `SequenceOutcome` extension
- **`src/evo/execute.rs`**: +3 `#[cfg(feature = "discover")]` fields — `recovered_ops: usize`,
  `inferred_schemas: usize`, `correlated_links: Vec<EffectLink>`. Each carries
  `#[serde(default, skip_serializing_if = "is_default")]` (RT-03). Default outcome serializes
  byte-identical to v12 (zero/empty fields omitted). 3 tests (default byte-identical, round-trip,
  zero-omitted).
- **`Default for EffectLink`** added (hygiene, RT-03). **DISCOVER-05's loop behavior is NOT ticked
  here** — P77 wires the PM↔ESM op-level feedback.

### DISCOVER-06 (type guard) — `DiscoveryProvenance`
- **`src/protocol/mod.rs`**: closed `DiscoveryProvenance` enum (5 variants: Declared / SpecDerived /
  Observed / Inferred / Probed — **NO `TraceInferred`**). Carried as a typed field alongside
  `RecoveredOperation.evidence` (which stays a free-form `Vec<String>`). `#[serde(default)]` for
  cross-feature compat. 3 tests (no TraceInferred variant, default is Observed, provenance round-trip).

### [FORK:reveal-machinery] → option (a): parallel `OpRevealMap`
- **`src/evo/discover.rs`**: `OpRevealMap` trait (`revealed_ops_by(&Gene) -> Vec<OpReveal>` where
  `OpReveal { consumer_op_ref, identifier, binding_source }` — the 3-D edge). `NoOpRevealMap` stub +
  `StaticOpRevealMap` canned table. `dependency_ordered_op` (emits Invoke consumer genes after producer
  genes). All declared + unit-tested in P74; realized in P77.
- **Decision recorded** in CONTEXT.md + PLAN.md as a typed `decision` record (canonical YAML fence,
  evaluator=self). Option (b) rejected: changes the v3 `RevealMap` signature for every impl + the v3
  `dependency_ordered` caller — higher drift risk; identifier doesn't fit the Reveal struct cleanly.

### BUILD-25 + send-monopoly
- **`Cargo.toml`**: `discover = ["proto-openapi", "proto-graphql", "proto-ws"]` — composition-only
  over shipped features; **zero new crate** (oas3 + reqwest-websocket already optional under their
  proto features). Mirrors the `multistep = ["bizlogic", "authvuln"]` precedent.
- **`cargo tree -e no-dev` default sha256**: `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34`
  (== v12 HEAD — byte-unchanged).
- **nm cfg-coverage 2/2**: `tests/discover_cfg_coverage.rs` — default rlib has NO discover-only symbols
  (8 markers: OpRevealMap, realize_invoke, dependency_ordered_op, DiscoveryProvenance, NoOpRevealMap,
  StaticOpRevealMap, producer_before_consumer_holds, _discover_bypass_direct_send); discover rlib has
  them.
- **sec_regression**: required-files extended to `discover.rs`; `_discover_bypass_direct_send` per-module
  control assertion. Evo scan updated to ban `reqwest` only (not `.send(`/`.execute(` — collides with
  `ProtocolAdapter::execute` vocabulary; matches the protocol scan precedent).
- **Default `cargo test` count**: 369 (367 v12 baseline + 2 cfg-coverage tests). Delta: +2.
- **`--features discover`**: 442 tests green.
- **Clippy**: 1 pre-existing warning (sarif.rs:171) under both builds; **0 new from P74**.

## Gate results

| Gate | Command | Result |
|------|---------|--------|
| default `cargo build` | `cargo build` | ✅ clean (0 warnings) |
| discover `cargo build` | `cargo build --features discover` | ✅ clean |
| default `cargo test` | `cargo test` | ✅ 369 passed (367 v12 + 2 cfg-coverage) |
| discover `cargo test` | `cargo test --features discover` | ✅ 442 passed |
| nm cfg-coverage | `cargo test --test discover_cfg_coverage` | ✅ 2/2 |
| cargo-tree sha | `cargo tree -e no-dev \| sha256sum` | ✅ `a7753795…` (== v12 HEAD) |
| sec_regression | `cargo test --test sec_regression` | ✅ 8/8 |
| sec_regression fires | `cargo test --features test-bypass --test sec_regression` | ✅ 3 FAILED (evo + protocol + detect controls fire) |
| clippy default | `cargo clippy` | ✅ 1 pre-existing (sarif), 0 new |
| clippy discover | `cargo clippy --features discover` | ✅ 1 pre-existing (sarif), 0 new |

## Design fork resolved

- **[FORK:reveal-machinery]** → option (a): parallel `OpRevealMap` keyed by
  `(producer_op_ref, identifier) → consumer_op_ref` + `dependency_ordered_op` emitting Invoke genes.
  Chosen over option (b) (generalized `RevealMap::revealed_by`) to preserve v3 byte-identical behavior
  under default (no trait signature change). Declared in P74; realized in P77.

## Files

### New (all `#[cfg(feature = "discover")]`-gated)
- `src/evo/discover.rs` — OpRevealMap trait + NoOpRevealMap + StaticOpRevealMap + dependency_ordered_op
  + realize_invoke + parse_op_ref + parse_bindings + producer_before_consumer_holds +
  _discover_bypass_direct_send control.

### Modified (always-compiled — all edits `#[cfg]`-gated)
- `src/evo/gene.rs` — `Action::Invoke` variant + `is_submit()` extension.
- `src/evo/execute.rs` — SequenceOutcome +3 discover fields + EchoExecutor Invoke arm.
- `src/evo/default_executor.rs` — Invoke match arm.
- `src/evo/sidecar_executor.rs` — Invoke match arm in `action_wire`.
- `src/evo/fitness.rs` — test helper SequenceOutcome construction.
- `src/evo/mod.rs` — `pub mod discover` + re-exports.

### Modified (proto-gated)
- `src/protocol/mod.rs` — `DiscoveryProvenance` enum + `EffectLink` derives + `RecoveredOperation`
  provenance field + `Default` derive.
- `src/protocol/{openapi,graphql,ws,soap,grpcweb,asyncapi}.rs` — `..Default::default()` on
  `RecoveredOperation` construction (adapter-side provenance default).

### Modified (config + tests)
- `Cargo.toml` — `discover` feature declaration.
- `tests/sec_regression.rs` — evo scan required-files + `_discover_bypass_direct_send` control assertion
  + reqwest-only token set.

### New tests
- `tests/discover_substrate.rs` — 26 substrate tests (cfg-gated).
- `tests/discover_cfg_coverage.rs` — 2 nm cfg-coverage tests (NOT cfg-gated — runs on default).
