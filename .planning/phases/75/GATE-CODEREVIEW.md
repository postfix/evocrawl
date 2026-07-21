# Phase 75 — Code Review Gate

Independent code review of the discovery **engine**: schema inference (`normalize`),
producer-consumer `correlate`, schema-aware `synthesize`. Reviewer role: `anvil-code-reviewer`.

## Scope reviewed

- `src/evo/discover.rs:480-824` — `InferredType` lattice, `SchemaAccumulator`/`FieldAcc`,
  `detect_type`, `extract_fields`, `merge_observation`, `freeze_schema`, `resolve_conflict`,
  `parse_schema`, `placeholder_for`, `schema_derived_bindings`, `correlate_observations` +
  `scalar_string`/`endpoint_with_identifier`/`is_uuid_canonical`/`is_email`/`is_ipv4`.
- `src/protocol/{openapi,graphql,ws}.rs` — `normalize`/`correlate`/`synthesize` adapter overrides.

## Findings

- **No grammar/parser crate.** Type detection is hand-rolled (`is_uuid_canonical`, `is_email`,
  `is_ipv4`, integer-shape) per the anti-dependency invariant; `detect_type` is conservative
  (non-matching values fall to the `String` catch-all — lower FP than an over-eager grammar).
- **`correlate_observations` is robust to malformed input.** Bodies that fail
  `serde_json::from_str` or are non-objects are skipped via `let-else` (discover.rs:703-708), not
  unwrapped. Whole-path-segment matching (`endpoint_with_identifier`, split on `/`) prevents a
  sentinel substring false-matching inside a longer segment. Dedupe is order-preserving.
- **RT-06 conflict policy honest.** `resolve_conflict` prefers the stricter type and marks
  `conflicted:true`; `freeze_schema` marks `required = present == total`, so a ghost-param
  (seen in some observations) is RETAINED as `required:false`, never dropped.
- **Determinism.** `serde_json::Map` defaults to `BTreeMap` ⇒ sorted field iteration ⇒
  byte-identical inference for canned input; all accumulation order-preserving + deduped.
- **Send monopoly / budget.** `synthesize` returns an `ExecutableMessage` intent only; no I/O
  in the inference path (the §9.2 pure contract). `cargo check --features discover` EXIT=0.

No material defects. Inference engine is pure, deterministic, and dependency-clean.

## Records

```yaml
gate_result:
  record_author: anvil-code-reviewer
  accountable_owner: engineer
  id: p75-codereview-v13
  kind: implementation_gate
  gates_subject: phase-75
  evaluator: anvil-code-reviewer
  verdict: pass
  status: accepted
  no_material_findings: true
  method:
    - "read src/evo/discover.rs:480-824 (InferredType lattice, merge_observation, freeze_schema, resolve_conflict, correlate_observations + helpers)"
    - "verified correlate_observations skips malformed JSON via let-else (703-708); whole-segment match in endpoint_with_identifier (760-778)"
    - "confirmed hand-rolled type detection (is_uuid_canonical/is_email/is_ipv4) — no grammar crate"
    - "confirmed RT-06: resolve_conflict prefers stricter + conflicted flag; freeze_schema retains ghost-params (required=false)"
    - "cargo check --features discover EXIT=0"
```
