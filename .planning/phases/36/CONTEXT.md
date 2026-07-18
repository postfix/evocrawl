---
author: architect
responsible: architect
phase: 36
milestone: v6.0
status: active
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
parent_artifacts:
  - .planning/ROADMAP.md
  - .planning/research/v6/{SUMMARY,STACK,FEATURES,PITFALLS}.md
  - docs/ideal_modern_dast_architecture_unified_evolutionary_v3.md (§9.5)
---

# Phase 36 — GraphQL adapter (risk peak — multi-plan)

## Goal (Hoare frame)

`{P}`: P33 seam + P34 JSON door + P35 REST adapter shipped. No GraphQL support. `reqwest` +
`serde_json` in-tree; NO new crate needed (roll-your-own introspection serde model, STACK.md).

`S`: discover a GraphQL endpoint, recover the schema (introspection OR the §9.5 fallback ladder when
introspection is disabled), and exercise recovered operations through the existing detectors —
preserving the four-way authz distinction.

`{Q}` (5 SCs): introspection-open → op/field/input-type/output-type facts in the surface (owned
`String`, RT:B1); introspection-disabled → `DEGRADED` + fallback ladder (observed ops, embedded
docs, persisted-query manifests, validation-error field-suggestion, `__typename`) bounded by a
reserved `EnumBudget` (never decrements the detect budget); bounded probing treats a server rejection
(400/429/complexity) as SIGNAL not error, deterministic + no DoS-shaped amplification; a recovered op
with a string arg is exercised as a `Candidate` via the P34 JSON door through the existing
XSS/IDOR/BOLA detectors (no new vuln family); the four authz layers (schema-existence /
operation-reachability / field-authz / resource-authz) are tracked as DISTINCT evidence — a field
present-for-owner / forbidden-for-peer does NOT by itself emit a fabricated authz finding.

## Design decisions (locked)

- **No new crate:** `INTROSPECTION_QUERY` is a `const &str` (canonical graphql-js
  `getIntrospectionQuery`, descriptions-on); roll-your-own `#[derive(Deserialize)]` model
  (`__Schema/__Type/__Field/__InputValue/TypeRef`); recovered SDL/variables stored as owned `String`
  (RT:B1 — keeps `AttackSurface: Eq`).
- **GraphQL-read-over-POST (resolves the P34 tension):** GraphQL introspection + QUERY operations
  are semantically reads that the protocol overloads onto POST. A new gated
  `Harness::inject_json_read` applies `scope → budget → rate` + the sole `send()` but SKIPS the
  destructive **method** gate — used ONLY for operations the adapter has classified `op_type=query`.
  This preserves the destructive gate's INTENT (block state changes): GraphQL **mutations** and
  **subscriptions** are `POLICY_BLOCKED`, never sent. Flagged for the P39 security review as an
  intentional, semantically-justified read path (a GraphQL query changes no state).
- **Four-way distinction (M1, non-negotiable):** schema-existence, operation-reachability,
  field-authz, resource-authz are separate evidence classes on the `GraphQlOperation`/field records.
  A field observed-for-owner but 4xx-for-peer is recorded as field-authz EVIDENCE, never auto-promoted
  to an authz finding (that requires the existing IDOR/BOLA differential + controls).
- **Bounded probing (M1/SC3):** a reserved `EnumBudget` partition (never the detect budget); a
  server rejection (400/429/complexity) is recorded as signal (`UNASSESSED`/`DEGRADED`), never an
  error; probe sets are fixed + deterministically ordered; no batching/aliasing amplification.
- **Fallback ladder (H2/SC2):** introspection-disabled ⇒ `DEGRADED` (never "clean"); recover via
  observed ops, embedded documents (reuse `jstier2` oxc where available), persisted-query manifests,
  validation-error field suggestions, `__typename`.

## Invariants (verified)

- **Byte-unchanged default (RT:B2):** all edits (surface types, `AttackSurface.graphql_operations`
  gated field + construction sites, `harness.rs::inject_json_read`, `src/protocol/graphql.rs`,
  main/cli) `#[cfg(feature="proto")]`/`proto-graphql`-gated. No new dep — default graph == `a7753795…`.
- **Send-monopoly (§9.2):** `src/protocol/graphql.rs` never imports `reqwest`; all sends route
  through the harness (`inject_json`/`inject_json_read`). Source-scan covers `src/protocol/**`.
- **Honesty (§9.3/§9.5):** introspection-off ⇒ DEGRADED; mutations POLICY_BLOCKED; four-way
  distinction never collapsed into a fabricated authz finding.

## Sub-plans (M-E: risk peak, ≥2)

- **36a — introspection import + exercise:** discover + `INTROSPECTION_QUERY` + serde model → op/field
  facts; the gated read-JSON door; exercise a recovered op via the JSON door through XSS/IDOR/BOLA.
- **36b — the DEGRADED fallback ladder:** introspection-disabled path + bounded probing under the
  reserved `EnumBudget` + the four-way authz evidence tracking.

## Requirements

GRAPHQL-01 (discover + introspection import), GRAPHQL-02 (fallback ladder + bounded probing),
GRAPHQL-03 (exercise via JSON door + four-way distinction).
