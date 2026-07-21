# Phase 75 — Plan (Schema inference + correlate + schema-aware synthesize)

**Goal:** Implement the discovery ENGINE — the two pure synchronous adapter methods
(`normalize`, `correlate`) that turn observed traffic into operation/schema/dependency facts,
plus the schema-aware upgrade of `synthesize` (RT-04). All `#[cfg(feature="discover")]`-gated;
default byte-unchanged.

## Requirements → tasks

| Req | Task |
|-----|------|
| DISCOVER-01 (normalize) | Shared schema-inference engine in `src/evo/discover.rs` (pure); openapi/graphql/ws `normalize` overrides call it + stamp adapter identity. Type detection hand-rolled (uuid/email/ipv4/int/string). RT-06 conflict policy. diff/merge across N observations (adapter-held accumulator). Ghost-param retention. Provenance `Observed`/`Inferred`. |
| DISCOVER-02 (correlate) | Shared correlate engine in `src/evo/discover.rs` (pure, RESTler-style). openapi/graphql/ws `correlate` overrides delegate. Run-scoped sentinel discipline via `TaintGen` in the fixtures. |
| DISCOVER-04 (schema-aware synthesize, RT-04) | openapi/graphql/ws `synthesize` overrides build a protocol-correct `ExecutableMessage` drawing missing required bindings from the op's inferred schema. |
| SC4 (coverage) | soap/grpcweb/asyncapi keep default-empty stubs (NOT a v13 req). |
| SC5 (negative controls) | Per-adapter firing negative controls: schema/edge ABSENT under mismatched/empty fixture + conflict-policy-applied assertion. |
| BUILD-25 (carries) | `cargo tree -e no-dev` default sha256 == `a7753795…`; default test count stays 369 (no new default tests); `--features discover` green; clippy zero-new; nm cfg-coverage markers extended for any new top-level symbol. |

## The RT-06 type-conflict policy (recorded decision — CONTEXT.md §type-conflict-policy)

```yaml
decision:
  id: RT-06-type-conflict-policy
  resolved_to: stricter-confidence-wins-plus-conflicted-marker
  lattice_rank: { uuid: 0, email: 1, ipv4: 2, int: 3, string: 4 }
  rule: |
    resolve_conflict(a, b):
      if a == b: (a, false)
      else:      (stricter(a, b), true)   # stricter = lower rank
```

## Grounded signatures + construction sites (verified at HEAD)

### `src/protocol/mod.rs` — the trait stubs P75 overrides (lines 215-256, proto-gated)

```rust
fn normalize(&self, _observation: &ProtocolObservation) -> Vec<RecoveredOperation> { Vec::new() }
fn synthesize(&self, _operation: &RecoveredOperation, _bindings: &[(String, String)])
    -> Option<ExecutableMessage> { None }
fn correlate(&self, _observations: &[ProtocolObservation]) -> Vec<EffectLink> { Vec::new() }
```

All three are `&self` (interior mutability OK for the accumulator — adapters stay `Send+Sync`).
`normalize` takes ONE observation ⇒ the per-endpoint schema accumulator lives in `&self`.

### `src/protocol/mod.rs` — `RecoveredOperation` gains a cfg-gated schema field

```rust
#[cfg(feature = "discover")]
#[serde(default, skip_serializing_if = "Option::is_none")]
pub inferred_schema: Option<String>,   // JSON of InferredSchema; None ⇒ omitted (byte-neutral)
```

Rationale: the inferred schema is a first-class recovered fact (honest, visible in OUT-16);
`synthesize` reads it from the operation (no hidden adapter state for the schema the op
carries). `#[serde(default, skip_serializing_if)]` ⇒ default `None` serializes nothing (RT-03
cross-feature compat; default `RecoveredOperation` byte-identical). Existing construction sites
use `..Default::default()` ⇒ unaffected.

### `src/evo/discover.rs` — new pure engine types + functions (discover-gated)

```rust
// The inference lattice (RT-06). string is the catch-all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum InferredType { Uuid, Email, Ipv4, Int, String }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InferredParam { pub name: String, pub inferred_type: InferredType,
                          pub required: bool, pub conflicted: bool }

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InferredSchema { pub fields: Vec<InferredParam> }  // order-preserving

// Per-endpoint accumulator (interior-mutable, held in the adapter under a parking_lot::Mutex).
#[derive(Debug, Clone, Default)]
pub struct SchemaAccumulator { pub total: usize, pub fields: Vec<FieldAcc> }
#[derive(Debug, Clone)]
pub struct FieldAcc { pub name: String, pub present: usize,
                      pub inferred_type: InferredType, pub conflicted: bool }

// Pure engine functions:
pub fn detect_type(v: &serde_json::Value) -> InferredType;            // uuid/email/ipv4/int/string
pub fn extract_fields(body: &serde_json::Value) -> Vec<(String, InferredType)>; // top-level object fields
pub fn merge_observation(acc: &mut SchemaAccumulator, body: &serde_json::Value); // diff/merge + RT-06
pub fn freeze_schema(acc: &SchemaAccumulator) -> InferredSchema;      // required = present==total
pub fn parse_schema(s: &str) -> Option<InferredSchema>;               // JSON ↔ InferredSchema
pub fn schema_derived_bindings(schema: &InferredSchema,
    explicit: &[(String, String)]) -> Vec<(String, String)>;          // fill missing required
pub fn resolve_conflict(a: InferredType, b: InferredType) -> (InferredType, bool); // RT-06
pub fn placeholder_for(t: InferredType) -> &'static str;              // synthesis default value
pub fn correlate_observations(obs: &[ProtocolObservation]) -> Vec<EffectLink>; // RESTler-style
```

### Adapter overrides (under `#[cfg(feature="discover")]` in each adapter file)

- **openapi**: `normalize` parses `endpoint` as `"METHOD path"`, infers the schema via the
  engine, accumulates in `self.schemas` (`Mutex<HashMap<String, SchemaAccumulator>>`), returns
  the op (id = `"METHOD normalized_path"`, provenance `Observed`; `Inferred` when the schema
  has any `conflicted` field). `correlate` delegates to the engine. `synthesize` builds a JSON
  body from explicit bindings + schema-derived required defaults.
- **graphql**: `normalize` parses the response `{"data": {<field>: …}}`, infers schema, op-id
  `"query <field>"`. `correlate`/`synthesize` delegate (synthesize builds a GraphQL doc).
- **ws**: `normalize` parses the frame body (reusing `classify_envelope` is NOT required — the
  trait normalize infers schema from the JSON body), op-id `"ws <endpoint>"`. `correlate`/
  `synthesize` delegate.

Each adapter gains ONE interior-mutable field `schemas: parking_lot::Mutex<HashMap<String,
SchemaAccumulator>>` (Default-derivable ⇒ `#[derive(Default)]` preserved). `OpenApiAdapter` etc.
are constructed via `Default` in shipped code — adding a Default field is safe.

### Tests — `tests/discover_engine.rs` (new, `#![cfg(feature = "discover")]`)

- **normalize**: (a) N observations ⇒ required vs optional + types; (b) conflict-pair ⇒ RT-06
  resolution + `conflicted: true`; (c) ghost-param retained as optional; (d) per-adapter
  firing negative control (empty/mismatched fixture ⇒ no schema).
- **correlate**: `POST /users` (body carries a `TaintGen`-minted sentinel id) → `GET
  /users/{sentinel}` ⇒ `EffectLink { producer: "POST /users", consumer: "GET /users/{id}",
  identifier: "id" }`; negative control: a DIFFERENT-seed sentinel (stale) ⇒ NO edge.
- **synthesize**: an `Invoke` gene for a discovered op ⇒ `ExecutableMessage` with schema-
  derived bindings (missing required fields filled by type-appropriate placeholders).

### `tests/discover_cfg_coverage.rs` — extend `DISCOVER_MARKERS`

Add new top-level discover-only symbols so the nm gate stays non-vacuous:
`InferredSchema`, `InferredType`, `SchemaAccumulator`, `correlate_observations`,
`detect_type` (the public engine entry points). (Internal fns need not be markers.)

## Determinism contract (EVO-03 carries)

- Field extraction is order-preserving (JSON object iteration order via `serde_json` preserves
  insertion order under `preserve_order` — but `serde_json` default does NOT; so I iterate
  `serde_json::Map` which is a `BTreeMap` by default ⇒ sorted by key ⇒ deterministic). The
  accumulator dedupes by name (first-seen order within one observation's sorted keys ⇒ fully
  deterministic across runs).
- `correlate_observations` iterates observations in input order; emits `EffectLink`s in
  producer-then-identifier first-seen order (deterministic for canned input).
- The `TaintGen` sentinel is a pure function of `(seed, index)` ⇒ byte-identical for a fixed
  seed.

## Build sequence (dependency-ordered)

1. Add `InferredType`/`InferredParam`/`InferredSchema`/`SchemaAccumulator`/`FieldAcc` types +
   the pure engine functions to `src/evo/discover.rs`; re-export from `src/evo/mod.rs`.
2. Add the cfg-gated `inferred_schema: Option<String>` field to `RecoveredOperation`
   (`src/protocol/mod.rs`).
3. Add the `schemas` accumulator field to `OpenApiAdapter`/`GraphQlAdapter`/`WsAdapter`; add
   the `normalize`/`correlate`/`synthesize` overrides under `#[cfg(feature="discover")]`.
4. Write `tests/discover_engine.rs` (positive + RT-06 conflict + correlate + synthesize +
   per-adapter negative controls).
5. Extend `DISCOVER_MARKERS` in `tests/discover_cfg_coverage.rs`.
6. Prove: `cargo build` + `cargo build --features discover`; `cargo test` (== 369) +
   `cargo test --features discover` (green); `cargo tree -e no-dev | sha256sum` ==
   `a7753795…`; clippy zero-new.
7. Write `SUMMARY.md` + `VERIFICATION.md`; commit each artifact.

## Risk + mitigation

- **`serde_json::Map` iteration order**: default `serde_json` uses `BTreeMap` (sorted) ⇒
  deterministic. Verify no `preserve_order` feature is on (it is NOT in Cargo.toml). ✓
- **Adapter `Default` derive**: adding a `Mutex<HashMap>` field — both are `Default` ⇒ derive
  holds. The adapters are `Send+Sync` (Mutex is Sync). ✓
- **nm cfg-coverage**: new public types are symbols ⇒ add to markers (else the negative-
  control test still passes but the default-rlib test could miss a leak — keep the gate tight).
- **byte-unchanged**: every edit to an always-compiled file (`RecoveredOperation`) is
  cfg-gated; the `discover.rs` additions are in the already-discover-gated module; adapter
  overrides are `#[cfg(feature="discover")]`. The `cargo tree` graph is untouched (no new dep).
