---
author: architect
responsible: architect
phase: 36
milestone: v6.0
status: active
parent_artifacts:
  - .planning/phases/36/CONTEXT.md
---

# Phase 36 — PLAN

## Locked contract (architect-owned; done)

- `src/surface.rs`: `GraphQlOperation` + `GraphQlArg` (gated `proto`, owned-String; four-way
  `schema_existence`/`operation_reachable` distinct). ✓
- `src/report.rs`: gated `AttackSurface.graphql_operations` + all 13 construction sites. ✓
- `src/detect/harness.rs`: gated `Harness::inject_json_read` (read-classified JSON POST — skips the
  destructive-method gate ONLY; keeps scope/destructive-URL/budget/rate + sole send). ✓
- `crate::detect::harness::EnumBudget` (reserved budget partition, reuse for bounded probing).

## Engine public API (subagent implements `src/protocol/graphql.rs` to this)

- `const INTROSPECTION_QUERY: &str` (canonical graphql-js getIntrospectionQuery, descriptions-on).
- `fn discover_endpoints(surface: &AttackSurface) -> Vec<String>` — candidate GraphQL endpoint URLs.
- `fn import_introspection(endpoint: &str, json: &str) -> Result<Vec<GraphQlOperation>, String>` —
  parse the introspection document (roll-your-own serde) → operations (schema_existence=true,
  operation_reachable=false, recovery="introspection").
- `fn recover_from_surface(endpoint: &str, surface: &AttackSurface) -> Vec<GraphQlOperation>` —
  observed `{query}` POST bodies + embedded documents (recovery="observed"/"embedded").
- `async fn introspect(endpoint: &str, harness: &Harness) -> IntrospectionOutcome` — POST
  INTROSPECTION_QUERY via `inject_json_read`; `Open(ops)` | `Disabled` (400/403/empty ⇒ Disabled).
- `async fn probe_fallback(endpoint, seed, harness, budget: &EnumBudget) -> Vec<GraphQlOperation>` —
  validation-error field-suggestion + `__typename` probing, bounded by `budget` (never the detect
  budget); a rejection (400/429/complexity) is SIGNAL not error; fixed/deterministic probe set.
- `async fn exercise(op: &GraphQlOperation, arg: &str, payload: &str, harness: &Harness) ->
  Option<HarnessResult>` — synthesize `{query,variables}` for a query op, send via
  `inject_json_read`; mutations return None (never sent).
- `impl ProtocolAdapter` (report_capability: introspection/discover/execute SUPPORTED, mutate
  POLICY_BLOCKED; the runtime introspection-off DEGRADED status is surfaced via recovery tags).

## Architect-owned (after engine lands)

- Enrichment glue (main.rs, gated `proto-graphql`): `--graphql-endpoint`/auto-discover → introspect
  (or fallback) → set `surface.graphql_operations` + fold exercised query ops for the detectors.
- Integration tests `tests/graphql_integration.rs`: introspection-open (SC1), introspection-disabled
  DEGRADED + ladder + EnumBudget non-starvation (SC2), rejection-as-signal + deterministic (SC3),
  exercise via JSON door through XSS oracle (SC4), four-way distinction no-fabricated-authz (SC5).

## Verification (5 SCs)

- Fixture GraphQL servers (in-process): introspection-open, introspection-disabled (400 on
  `__schema`), a query endpoint that reflects a string arg. Deterministic, net-free.
- Cross: default 342/0 + graph `a7753795…`; full proto-graphql suite green; send-monopoly covers
  `src/protocol/graphql.rs` (no `reqwest`); clippy clean.
