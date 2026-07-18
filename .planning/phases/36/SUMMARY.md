---
author: architect
responsible: architect
phase: 36
milestone: v6.0
status: complete
parent_artifacts:
  - .planning/phases/36/PLAN.md
---

# Phase 36 — SUMMARY (GraphQL adapter, risk peak)

## What shipped

- **`src/surface.rs`** (gated `proto`): `GraphQlOperation` + `GraphQlArg` (owned-String; four-way
  `schema_existence` vs `operation_reachable` DISTINCT).
- **`src/report.rs`**: gated `AttackSurface.graphql_operations` field + init at all 13 construction
  sites.
- **`src/detect/harness.rs`** (architect-authored, invariant-critical):
  - `inject_as` refactored to delegate to a private `inject_as_gated(…, enforce_method_gate, metered)`
    (no behavior change for existing callers).
  - `inject_json_read` — read-classified JSON POST: skips ONLY the destructive-METHOD gate (a
    GraphQL query is a read overloaded onto POST); keeps scope/destructive-URL/budget/rate + sole send.
  - `inject_json_read_metered` — same, but gate-4 spends a RESERVED `EnumBudget` partition (never the
    detect budget) — the SC3 non-starvation guarantee for bounded fallback probing.
- **`src/protocol/graphql.rs`** (recovery engine, delegated + architect-verified): `INTROSPECTION_QUERY`
  const + roll-your-own introspection serde model (no new crate); `import_introspection`,
  `discover_endpoints`, `recover_from_surface` (observed/embedded), `introspect`
  (Open/Disabled), `probe_fallback` (fixed 2-probe set via the metered door; rejection-as-signal;
  BudgetExhausted⇒stop; no amplification), `exercise` (queries only via the read door; mutations
  return None), `parse_field_suggestions`; honest `report_capability` (discover/introspection/execute
  SUPPORTED, mutate POLICY_BLOCKED).
- **`src/main.rs` + `src/cli.rs`** (gated `proto-graphql`): `--graphql-endpoint` + pre-scan
  enrichment (introspect → Open ops, else DEGRADED fallback under a reserved `EnumBudget::new(16)`) →
  `surface.graphql_operations`.
- **Tests**: `tests/graphql_adapter.rs` (6 engine unit) + `tests/graphql_integration.rs` (5 e2e:
  introspection-open facts, disabled→DEGRADED+ladder+budget non-starvation, bounded/exhaust stop,
  exercise-via-JSON-door reflection + mutation-never-sent, four-way distinction no-authz).

## Key decisions / findings

- **GraphQL-read-over-POST tension (from P34) RESOLVED:** GraphQL introspection + queries are reads
  the protocol overloads onto POST; `inject_json_read` exempts caller-classified queries from the
  destructive-METHOD gate while preserving the gate's INTENT (mutations/subscriptions are
  POLICY_BLOCKED and never reach the door). **Flagged for the P39 security review.**
- **Budget API gap** surfaced by the engine mid-build (SC3): `inject_json_read` spent the detect
  budget and `EnumBudget` had no public spend. Resolved by adding `inject_json_read_metered` (I own
  harness.rs) — the reserved partition spends internally.
- Delegated engine independently verified (build + 6/6 + send-monopoly + honesty/H2/SC5 audit).
- Pre-existing v5 clippy `manual_contains` at `src/detect/sarif.rs:171` still present (untouched).
