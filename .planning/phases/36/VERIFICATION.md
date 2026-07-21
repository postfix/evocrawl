---
author: architect
responsible: architect
phase: 36
milestone: v6.0
status: complete
verdict: passed
parent_artifacts:
  - .planning/phases/36/SUMMARY.md
---

# Phase 36 — VERIFICATION

Verdict: **passed**. Each SC checked against real command output.

| SC | Criterion | Evidence | Result |
|----|-----------|----------|--------|
| 1 | Introspection-open → op/field/input/output facts in surface (owned String) | `introspection_open_recovers_operation_facts` (user query, id: ID! required, createUser mutation) | PASS |
| 2 | Introspection-disabled → DEGRADED + fallback ladder; reserved EnumBudget never decrements detect budget | `introspection_disabled_degrades_to_bounded_fallback_ladder` (Disabled; validation-error recovers `user`; detect budget unchanged; reserved budget spent) | PASS |
| 3 | Bounded probing; rejection = signal not error; no DoS amplification; deterministic | `bounded_probe_stops_on_exhausted_reserved_budget` (budget 1 ⇒ ≤1 probe); fixed 2-probe set; 400⇒signal | PASS |
| 4 | Recovered op with string arg exercised via P34 JSON door through existing detectors; no new vuln family | `recovered_query_exercised_via_json_door_reflects_payload` (payload reflected; mutation exercise ⇒ None) | PASS |
| 5 | Four authz layers distinct; a recovered/reachable field is NOT a fabricated authz finding | `four_way_distinction_no_fabricated_authz_finding` (schema_existence set, operation_reachable false; adapter emits no authz row) | PASS |

## Cross-cutting

- **Byte-unchanged default (RT:B2):** default `cargo test` → 342/0; `cargo tree -e no-dev` == `a7753795…`
  (no new crate — GraphQL uses in-tree reqwest+serde_json + roll-your-own model).
- **Full proto-graphql suite:** 362 passed / 0 failed. Combined `proto-graphql,proto-openapi` builds.
- **Send-monopoly (§9.2):** `graphql.rs` never imports `reqwest` (only the test-bypass control); all
  sends via `inject_json_read`/`inject_json_read_metered`; `protocol_send_monopoly` scan covers it.
- **Banned-dep:** proto-graphql + combined graphs clean.
- **Clippy:** only the pre-existing v5 `sarif.rs:171` warning.

## Security-relevant note (route to P39 review)

`Harness::inject_json_read` intentionally skips the destructive-METHOD gate for caller-classified
GraphQL queries (a query is side-effect-free; the protocol overloads POST). Mutations/subscriptions
are POLICY_BLOCKED and never reach it (`exercise` returns None for non-queries). The P39 security
review MUST confirm no mutation path reaches this door.

## Records

```yaml
gate_result:
  record_author: architect
  accountable_owner: architect
  id: G-p36-verify
  kind: phase_verification
  gates_subject: .planning/phases/36/SUMMARY.md
  evaluator: architect
  verdict: pass
  status: accepted
  method:
    - "5/5 SCs checked against real test output (graphql_adapter 6/6 + graphql_integration 5/5)."
    - "H2 honesty: introspection-disabled ⇒ Disabled ⇒ DEGRADED fallback (never 'clean')."
    - "SC3 non-starvation proven: reserved EnumBudget spent, detect budget unchanged (assertion)."
    - "Read-only: exercise returns None for mutations (never sent); inject_json_read skips ONLY the method gate, keeps scope/destructive-URL/budget/rate."
    - "Byte-unchanged default: 342/0 + cargo tree == a7753795… (no new crate)."
    - "Delegated engine independently verified (build+tests+send-monopoly+honesty audit)."
    - "Deferred obligation → P39 security review: confirm no mutation path reaches Harness::inject_json_read (method-gate exemption)."
```
