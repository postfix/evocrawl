---
author: architect
responsible: architect
phase: 38
milestone: v6.0
status: pending
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
parent_artifacts:
  - .planning/ROADMAP.md
---

# Phase 38 — Honest output & isolation

## Goal (Hoare frame)

`{P}`: adapters 33–37 recover REST/GraphQL/WS surface + report capabilities, but the recovered
surface + the per-adapter §9.3 capability table are NOT yet rendered across the output formats, and
the cross-adapter isolation invariant is not consolidated. `{S}`: render + verify. `{Q}` (4 SCs):

1. GraphQL/REST operations + WS endpoints appear in JSON/NDJSON surface output; the per-adapter
   capability table renders ALL §9.3 status rows (incl. `NOT_OBSERVED`/`UNAVAILABLE`) — none
   silently omitted — mirroring v5's coverage-table pattern.
2. v6 findings + the capability table serialize into valid SARIF 2.1.0 (schema-validated).
3. `NOT_OBSERVED` never renders as `NOT_PRESENT`; a feature-disabled adapter renders `UNAVAILABLE` —
   a test asserts the string discipline across all three formats.
4. SEC-07: an isolation test proves no protocol identity/connection leaks credentials cross-origin,
   with a firing negative control; all protocol egress confirmed to route through the harness
   (source-scan).

## Design decisions (LOCKED — P38 plan)

- **Capability table (option b, feature-complete honesty):** a gated
  `protocol::adapter_capability_table() -> Vec<AdapterCapability>` returns the COMPLETE §9.3 table for
  the three known adapters regardless of feature combo — a compiled adapter contributes its real
  `report_capability()`; a feature-disabled adapter (proto on, that adapter off) contributes a single
  `UNAVAILABLE` row (present, never omitted). `main` sets `ScanReport.adapter_capabilities` (new gated
  field) from it after `run_scan`. All wholly `#[cfg(feature="proto")]`-gated (RT:B2).
- **Surface rendering:** `rest_operations`/`graphql_operations`/`ws_endpoints` are already gated
  `AttackSurface` fields → JSON free (serde flatten + skip-if-empty); add gated `kind:"rest_operation"`
  / `"graphql_operation"` / `"ws_endpoint"` records to `write_ndjson`. SARIF: the capability table
  rides `runs[0].properties["evocrawl/adapter_capabilities"]` (mirror the v5 `evocrawl/coverage` bag).
- **Honesty string discipline (§9.3):** a test asserts `not_observed` ≠ any `not_present`/`clean`
  string across JSON/NDJSON/SARIF; a feature-disabled adapter row renders `unavailable`, present.

## Invariants

- Byte-unchanged default (RT:B2): all rendering additions gated; default output byte-identical.
- Send-monopoly (§9.2/SEC-07): source-scan covers all adapter egress; isolation negative control fires.

## Requirements

OUT-09 (recovered surface + capability table across formats), SEC-07 (cross-origin credential
isolation across all protocol egress).
