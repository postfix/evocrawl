# Phase 75 — SUMMARY

**Phase:** Schema inference (`normalize`) + producer-consumer `correlate` + schema-aware
`synthesize` (the discovery ENGINE).
**Requirements:** DISCOVER-01, DISCOVER-02, completes DISCOVER-04's schema-aware realization.
**Verdict:** ✅ PASSED — all 5 success criteria green with cargo proof; default byte-unchanged.

## What landed

### DISCOVER-01 (`normalize`) — schema-inference engine + adapter overrides
- **`src/evo/discover.rs`** (new engine, discover-gated): the pure schema-inference surface —
  `InferredType` (the RT-06 lattice: Uuid/Email/Ipv4/Int/String), `InferredParam`,
  `InferredSchema`, `SchemaAccumulator` + `FieldAcc`, and the pure functions:
  - `detect_type(&Value) -> InferredType` — hand-rolled (uuid/email/ipv4 shape checks + integer
    detection; everything else falls to String catch-all; NO grammar crate).
  - `extract_fields` / `merge_observation` / `freeze_schema` — diff/merge: common keys ⇒
    required, rare ⇒ optional (ghost-param RETAINED, not dropped); order-preserving (serde_json
    `Map` = BTreeMap ⇒ sorted ⇒ deterministic).
  - `resolve_conflict` — **RT-06 policy**: on conflict prefer the stricter type (rank uuid<email
    <ipv4<int<string) and mark `conflicted: true`; identical ⇒ no conflict.
  - `parse_schema` / `schema_derived_bindings` / `placeholder_for` — schema-aware synthesis
    helpers.
- **`RecoveredOperation` gains a cfg-gated `inferred_schema: Option<String>`** (the JSON
  `InferredSchema` carrier; `#[serde(default, skip_serializing_if="Option::is_none")]` ⇒ default
  `None` serializes byte-neutrally; RT-03 cross-feature compat).
- **openapi/graphql/ws `normalize` overrides** (under `#[cfg(feature="discover")]`):
  - **openapi**: parses `"METHOD path"` (id-like segments → `{id}`), infers + accumulates per-op,
    returns the op with the merged schema + provenance `Observed`.
  - **graphql**: navigates `{"data": {<field>: <entity|[entity,…]>}}`, op `query <field>`,
    infers from the entity.
  - **ws**: infers from the JSON frame body, op `ws <endpoint>`.

### DISCOVER-02 (`correlate`) — RESTler-style producer-consumer inference
- **`correlate_observations(&[ProtocolObservation]) -> Vec<EffectLink>`** (pure, in
  `src/evo/discover.rs`): for each observation body scalar V at field F, and each other
  observation whose endpoint path contains V as a segment, emit
  `EffectLink { producer, consumer, identifier: F }`. The consumer endpoint is normalized (V →
  `{F}`) so the edge names the op-template (`GET /users/{id}`), not the concrete run.
- **Run-scoped sentinel discipline (FP mode #2):** match is by exact value; the caller plants a
  `TaintGen`-minted run-scoped unguessable sentinel. A stale/different-seed sentinel cannot
  match ⇒ no false edge (negative control). All three adapters delegate to the shared engine.

### DISCOVER-04 schema-aware `synthesize` (RT-04 layering)
- **openapi/graphql/ws `synthesize` overrides** (discover-gated): build a protocol-correct
  `ExecutableMessage` drawing missing required bindings from the op's inferred schema
  (`schema_derived_bindings` fills required fields with type-appropriate placeholders; optional
  fields are NOT auto-filled). graphql builds a query document; openapi/ws build JSON bodies.
  An op with `inferred_schema: None` ⇒ schema-blind (P74 behavior preserved).

### SC4 — soap/grpcweb/asyncapi
- Keep the default-empty trait stubs (NOT a v13 req — untouched).

### SC5 — per-adapter firing negative controls
- normalize: empty/non-JSON body ⇒ no inferred fields; mismatched endpoint ⇒ separate schemas
  (no cross-contamination); graphql with no `data` ⇒ no op.
- correlate: stale-sentinel ⇒ NO edge; empty batch ⇒ no edges; no value overlap ⇒ no edges.

### BUILD-25 (carries) + send-monopoly
- `cargo tree -e no-dev` default sha256: `a7753795…` (== P74 / v12 HEAD — byte-unchanged).
- **nm cfg-coverage 2/2** (`tests/discover_cfg_coverage.rs`): `DISCOVER_MARKERS` extended with
  the P75 engine symbols (`InferredSchema`, `InferredType`, `SchemaAccumulator`,
  `correlate_observations`, `detect_type`, `schema_derived_bindings`); default rlib has NONE;
  discover rlib has them.
- **sec_regression**: required-files already PATH-AWARE (P74); `_discover_bypass_direct_send`
  + the three adapter `_bypass_direct_send` controls fire under `--features test-bypass`
  (3 FAILED — evo + protocol + detect). `normalize`/`correlate`/`synthesize` are PURE (no I/O —
  no `reqwest`/client token anywhere in the new code).
- **Default `cargo test` count**: 369 (unchanged from P74 — all new tests under `--features
  discover`).
- **`--features discover`**: 476 passed (442 P74 + 34 new `discover_engine`).
- **Clippy**: 1 pre-existing (sarif.rs:171), **0 new from P75** (both default + discover).

## Gate results

| Gate | Command | Result |
|------|---------|--------|
| default `cargo build` | `cargo build` | ✅ clean (0 warnings) |
| discover `cargo build` | `cargo build --features discover` | ✅ clean |
| default `cargo test` | `cargo test` | ✅ 369 passed (unchanged) |
| discover `cargo test` | `cargo test --features discover` | ✅ 476 passed (442 + 34 new) |
| discover+proto explicit | `cargo test --features discover,proto-openapi,proto-graphql,proto-ws` | ✅ 476 passed |
| nm cfg-coverage | `cargo test --test discover_cfg_coverage` | ✅ 2/2 |
| cargo-tree sha | `cargo tree -e no-dev \| sha256sum` | ✅ `a7753795…` (byte-unchanged) |
| sec_regression | `cargo test --test sec_regression` | ✅ 8/8 |
| sec_regression fires | `cargo test --features test-bypass --test sec_regression` | ✅ 3 FAILED (controls fire) |
| clippy default | `cargo clippy` | ✅ 1 pre-existing (sarif), 0 new |
| clippy discover | `cargo clippy --features discover` | ✅ 1 pre-existing (sarif), 0 new |

## Recorded decision

- **RT-06 type-conflict policy** (CONTEXT.md §type-conflict-policy, PLAN.md): on a per-field
  type conflict across observations, prefer the STRICTER inference confidence in the lattice
  uuid > email > ipv4 > int > string (string = catch-all) AND set `conflicted: true`. This is a
  documented decision (REQUIREMENTS.md DISCOVER-01), not a fork. Lattice rank:
  `{uuid:0, email:1, ipv4:2, int:3, string:4}`.

## Files

### Modified (discover-gated additions; always-compiled edits are `#[cfg]`-gated)
- `src/evo/discover.rs` — the schema-inference engine (types + pure functions: detect_type,
  extract_fields, merge_observation, freeze_schema, resolve_conflict, parse_schema,
  schema_derived_bindings, placeholder_for, correlate_observations + shape helpers).
- `src/evo/mod.rs` — re-export the engine symbols.
- `src/protocol/mod.rs` — `RecoveredOperation.inferred_schema: Option<String>` (cfg-gated).
- `src/protocol/openapi.rs` — accumulator field + `new()` cfg-aware + normalize/correlate/
  synthesize overrides + `openapi_normalize`/`openapi_synthesize`/`split_method_path` helpers.
- `src/protocol/graphql.rs` — accumulator field + `new()` cfg-aware + normalize/correlate/
  synthesize overrides + `graphql_normalize`/`graphql_synthesize` helpers.
- `src/protocol/ws.rs` — accumulator field + `new()` cfg-aware + normalize/correlate/synthesize
  overrides + `ws_normalize`/`ws_synthesize` helpers.
- `tests/discover_substrate.rs` — added `inferred_schema: None` to one explicit construction.
- `tests/discover_cfg_coverage.rs` — extended `DISCOVER_MARKERS` (+6 P75 symbols).

### New tests
- `tests/discover_engine.rs` — 34 tests (`#![cfg(feature = "discover")]`): pure engine
  (detect_type, RT-06 conflict, merge/freeze, schema-derived bindings, round-trip), per-adapter
  normalize (positive + conflict + negative controls), correlate (sentinel + stale-sentinel +
  empty + no-overlap + delegate), schema-aware synthesize (openapi/graphql/ws + schema-blind
  fallback + Invoke-gene path), determinism, RT-03 serde neutrality.
