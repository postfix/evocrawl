---
author: architect
responsible: architect
phase: 38
milestone: v6.0
status: complete
parent_artifacts:
  - .planning/phases/38/PLAN.md
  - .planning/phases/38/CONTEXT.md
---

# Phase 38 — SUMMARY (honest output & isolation)

The recovered v6 protocol surface + the §9.3 per-adapter capability table now render across all three
output formats (JSON / NDJSON / SARIF), honestly and completely; the cross-origin isolation invariant
is consolidated by citation to the existing firing tests. All 4 SCs pass.

## Built (all `#[cfg(feature="proto")]`-gated → default output byte-identical)

- **`src/protocol/mod.rs` — `adapter_capability_table()`**: the COMPLETE §9.3 table for the three
  known adapters. A compiled adapter contributes its real `report_capability()`; a feature-disabled
  adapter (proto on, that adapter's feature off) contributes a single `Unavailable` row — present,
  never silently omitted (§9.3: absence is a status). Deterministic order openapi/graphql/websocket.
- **`src/detect/mod.rs`** — gated `ScanReport.adapter_capabilities: Vec<AdapterCapability>`
  (`skip_serializing_if`, mirrors `coverage`); `write_ndjson` emits one `kind:"adapter_capability"`
  record per row; `run_scan` inits it empty.
- **`src/report.rs`** — `AttackSurface::write_ndjson` emits `kind:"rest_operation"` /
  `"graphql_operation"` / `"ws_endpoint"` records (JSON already free via serde flatten + skip-if-empty).
- **`src/detect/sarif.rs`** — `to_sarif` run-level PropertyBag now carries both
  `evocrawl/coverage` (v5) and `evocrawl/adapter_capabilities` (v6); each key added only when
  non-empty, so a pre-v6 run's SARIF is byte-identical.
- **`src/main.rs`** — sets `report.adapter_capabilities = protocol::adapter_capability_table()`
  after `run_scan`, before render.
- **`tests/protocol_output.rs`** (new): the capability table lists every adapter honestly (real vs
  `Unavailable`) across feature combos; operations + capability table render in JSON/NDJSON/SARIF;
  §9.3 honesty string discipline (no `not_present`, no misleading `clean`) across all three formats.
- **`tests/sarif_export.rs`** — two existing `ScanReport` literals gained the gated field init.

## Honest scope notes

- **SEC-07 (SC4)** is satisfied by EXISTING firing tests, cited not duplicated: `ws_integration::sc3`
  (cross-origin WS upgrade carries no credential + same-origin firing control), `sec06_isolation`
  (origin-scoped jar + auth-context never leak cross-origin), and `protocol_send_monopoly` (all
  `src/protocol/**` egress routes through the harness; fires under `test-bypass`). GraphQL/REST egress
  goes through the harness's origin-scoped `inject_json_read`/`replay_as`, same guarantee.
- The capability table is feature-complete by construction: a build with only `proto-ws` renders
  websocket's real rows + openapi/graphql as `unavailable` — proven by `protocol_output` under both
  the `proto-ws` and full-`proto` suites.

## Files touched

`src/protocol/mod.rs`, `src/detect/mod.rs`, `src/report.rs`, `src/detect/sarif.rs`, `src/main.rs`,
`tests/protocol_output.rs` (new), `tests/sarif_export.rs`.
