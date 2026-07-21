# Phase 75 — VERIFICATION

**Verdict:** ✅ ALL 5 SUCCESS CRITERIA MET. Real engine code, no stubs; pure (no I/O); default
byte-unchanged.

## Success criteria (observable) — each PASS/FAIL + evidence

### SC1 — DISCOVER-01 (normalize): schema inference + RT-06 + ghost-param ✅

- **Type detection (hand-rolled, NO grammar crate)**: `detect_type` classifies
  uuid/email/ipv4/int/string over `serde_json::Value`; floats/bools/null/objects/arrays fall to
  String (catch-all). Tests: `detect_type_uuid`, `detect_type_email`, `detect_type_ipv4`,
  `detect_type_int`, `detect_type_string_catchall`. ✅
- **diff/merge (common ⇒ required; rare ⇒ optional RETAINED)**:
  `merge_freeze_required_vs_optional_ghost_param` asserts `opt` (seen once) is `required=false`
  + RETAINED (schema has 2 fields, not 1). ✅
- **RT-06 type-conflict policy (stricter wins + conflicted marker)**:
  `rt06_resolve_conflict_stricter_wins` asserts the full lattice (uuid>email>ipv4>int>string,
  order-independent); `merge_conflict_marks_field_conflicted_with_stricter_type` asserts a
  uuid-vs-string field resolves to Uuid + `conflicted: true`; `openapi_normalize_conflict_pair
  _applies_rt06` asserts it end-to-end through the adapter. ✅
- **openapi normalize across N observations**: `openapi_normalize_infers_schema_across_
  observations` feeds 2 responses of `GET /users/{id}`, asserts id=Uuid+required,
  email=Email+required, opt=optional, op-id `GET /users/{id}`, provenance `Observed`. ✅
- **graphql normalize**: `graphql_normalize_infers_schema_from_data_entity` +
  `graphql_normalize_infers_from_array_entity`. ✅
- **ws normalize**: `ws_normalize_infers_schema_from_frame`. ✅
- **Provenance `Observed`/`Inferred`**: every normalize-emitted op carries
  `DiscoveryProvenance::Observed` (asserted in the openapi/graphql/ws normalize tests). ✅

**Evidence**: `cargo test --features discover --test discover_engine detect_type rt06 merge
  freeze openapi_normalize graphql_normalize ws_normalize` → all pass (subset of 34/34).

### SC2 — DISCOVER-02 (correlate): producer-consumer EffectLink + sentinel ✅

- **create-then-consume ⇒ EffectLink**: `correlate_post_then_get_with_sentinel_yields_effect
  _link` mints a `TaintGen` sentinel, embeds it in `POST /users` body + `GET /users/{sentinel}`
  path, asserts `EffectLink { producer: "POST /users", consumer: "GET /users/{id}",
  identifier: "id" }` (consumer normalized to op-template). ✅
- **Run-scoped unguessable sentinel (kills order-dependency FP, mode #2)**:
  `correlate_stale_sentinel_no_false_edge` mints a fresh-seed sentinel for the consumer + a
  DIFFERENT-seed (stale) sentinel for the producer ⇒ asserts NO edge (a stale marker cannot
  produce a false edge). ✅
- **openapi delegate matches the shared engine**: `openapi_correlate_delegate_matches_engine`. ✅

**Evidence**: `cargo test --features discover --test discover_engine correlate` → 5/5 pass.

### SC3 — DISCOVER-04 schema-aware synthesize (RT-04 layering) ✅

- **schema-derived bindings**: `openapi_synthesize_fills_schema_derived_bindings` calls
  normalize → synthesize with explicit `[("name","alice")]`, asserts the required `id` field is
  filled with the uuid schema placeholder AND `alice` is carried. ✅
- **schema-blind fallback (P74 preserved)**: `openapi_synthesize_schema_blind_when_no_schema`
  asserts an op with `inferred_schema: None` uses explicit bindings only (no augmentation). ✅
- **graphql synthesize**: `graphql_synthesize_builds_query_document` asserts a query document
  with schema-derived selection. ✅
- **ws synthesize**: `ws_synthesize_builds_frame_body` asserts a valid JSON frame with
  schema-derived fields. ✅
- **Invoke-gene path (RT-04 end-to-end)**: `openapi_synthesize_schema_aware_via_invoke
  _realization` + `invoke_gene_for_discovered_op_uses_schema_via_realize_path` assert an Invoke
  gene for a discovered op synthesizes a valid `ExecutableMessage` with schema-derived bindings
  (the pure synthesize half `realize_invoke` delegates to). ✅

**Evidence**: `cargo test --features discover --test discover_engine synthesize invoke` → all pass.

### SC4 — coverage (soap/grpcweb/asyncapi keep default-empty stubs) ✅

- soap/grpcweb/asyncapi were NOT touched; they keep the trait's default-empty
  `normalize`/`correlate`/`synthesize` stubs (NOT a v13 req). Verified: the only protocol files
  modified are `mod.rs` (the cfg-gated field) + `openapi.rs`/`graphql.rs`/`ws.rs` (overrides).
  `cargo build --features discover` (which enables only proto-openapi/graphql/ws) compiles clean.

### SC5 — per-adapter firing negative controls ✅

- **normalize negative controls**: `openapi_normalize_negative_control_empty_body_no_schema
  _fields` (empty body ⇒ no fields); `openapi_normalize_negative_control_mismatched_endpoint
  _separate_schemas` (different endpoints ⇒ separate accumulators, no cross-contamination);
  `graphql_normalize_negative_control_no_data` (no `data` ⇒ no op);
  `ws_normalize_negative_control_non_object_frame` (non-object ⇒ no fields). ✅
- **correlate negative controls**: `correlate_stale_sentinel_no_false_edge` (stale ⇒ no edge);
  `correlate_empty_batch_no_edges`; `correlate_no_overlap_no_edges`. ✅
- **conflict policy applied**: `openapi_normalize_conflict_pair_applies_rt06` (end-to-end
  conflict ⇒ stricter type + conflicted marker). ✅

**Evidence**: `cargo test --features discover --test discover_engine negative_control stale
  empty no_overlap conflict_pair` → all pass.

## Gate evidence summary

| Gate | Command | Result |
|------|---------|--------|
| default build | `cargo build` | ✅ 0 warnings |
| discover build | `cargo build --features discover` | ✅ 0 warnings |
| default tests | `cargo test` | ✅ 369 passed (unchanged from P74) |
| discover tests | `cargo test --features discover` | ✅ 476 passed (442 P74 + 34 new) |
| discover+proto explicit | `cargo test --features discover,proto-openapi,proto-graphql,proto-ws` | ✅ 476 passed |
| nm cfg-coverage | `cargo test --test discover_cfg_coverage` | ✅ 2/2 (markers +6 P75 symbols) |
| cargo-tree sha | `cargo tree -e no-dev \| sha256sum` | ✅ `a7753795b130fcedf4d01ed4c55d0acccba70f739669c5faa04910406e0c6f34` |
| sec_regression | `cargo test --test sec_regression` | ✅ 8/8 |
| sec_regression fires | `cargo test --features test-bypass --test sec_regression` | ✅ 3 FAILED (evo+protocol+detect controls fire) |
| clippy default | `cargo clippy` | ✅ 1 pre-existing (sarif.rs:171), 0 new |
| clippy discover | `cargo clippy --features discover` | ✅ 1 pre-existing (sarif.rs:171), 0 new |

## Locked-constraint self-check

1. **Byte-unchanged default** — ✅ sha256 == `a7753795…` (== P74 / v12 HEAD); all new code is
   `#[cfg(feature="discover")]`-gated; the `inferred_schema` field on the always-compiled
   `RecoveredOperation` is cfg-gated + `skip_serializing_if="Option::is_none"` (default `None`
   serializes nothing). nm cfg-coverage 2/2 confirms no discover-only symbol leaks into the
   default rlib.
2. **Send-monopoly ONE chokepoint** — ✅ `normalize`/`correlate`/`synthesize` are PURE: no
   `reqwest`/client/socket token anywhere in the new code (sec_regression source-scan passes;
   the only `reqwest` reference in the tree is the `_bypass_direct_send` controls under
   `test-bypass`). They never call the harness; only `execute` does I/O (unchanged).
3. **Black-box/read-safe** — ✅ the new methods are passive (infer from observed bodies); no
   probes (P76 does active-probe).
4. **Discovery honesty (two axes)** — ✅ inferred schema provenance `Observed` (the op was
   directly observed); evidence-status `Inferred` is the P76 axis; no op ships `Confirmed`
   (P75 never sets `reachable=true`).
5. **Anti-inference type guard carries** — ✅ `DiscoveryProvenance` closed enum unchanged (no
   `TraceInferred`); P75 uses only `Observed`.
6. **State-pollution isolation** — ✅ correlate uses run-scoped `TaintGen` sentinels (a stale
   marker cannot match — `correlate_stale_sentinel_no_false_edge`); the normalize accumulator is
   per-adapter-instance (run-scoped).
7. **Determinism** — ✅ `normalize_is_deterministic_across_runs` asserts fixed canned input ⇒
   byte-identical schema state; field order is serde_json `BTreeMap`-sorted; correlate is
   input-order + first-seen deterministic.
8. **Cross-feature serde compat** — ✅ `inferred_schema` carries
   `#[serde(default, skip_serializing_if="Option::is_none")]`; `recovered_operation_default_has
   _no_inferred_schema_field` asserts the default op serializes byte-neutrally;
   `recovered_operation_inferred_schema_round_trips` asserts round-trip.

## Honesty note

- DISCOVER-03 (active-probe ≥2-of-3 reachability), DISCOVER-05 (loop closure), DISCOVER-06
  (full honesty matrix — Confirmed needs a witness), DISCOVER-07 (idempotency-FP) are NOT
  ticked here — they are P76/P77. P75 ships inferred schema with provenance `Observed` and
  `reachable=false` (never `Confirmed`); the schema is honestly labeled as inferred (the
  `conflicted` marker surfaces type inconsistency).

## gate_result

```yaml
gate_result:
  phase: 75
  verdict: passed
  success_criteria:
    sc1_discover_01_normalize: pass
    sc2_discover_02_correlate: pass
    sc3_discover_04_schema_aware_synthesize: pass
    sc4_coverage_soap_grpcweb_asyncapi_default_empty: pass
    sc5_per_adapter_firing_negative_controls: pass
  evidence:
    default_tests: 369
    discover_tests: 476
    discover_engine_tests: 34
    cargo_tree_sha256: a7753795b130fcedf4d01ed4c55d0acccba70f739669c5faa04910406e0c6f34
    nm_cfg_coverage: "2/2"
    sec_regression: pass
    sec_regression_fires: true
    clippy_new: 0
  decisions_recorded:
    - id: RT-06-type-conflict-policy
      resolved_to: stricter-confidence-wins-plus-conflicted-marker
```
