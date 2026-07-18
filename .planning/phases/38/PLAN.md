---
author: architect
responsible: architect
phase: 38
milestone: v6.0
status: active
parent_artifacts:
  - .planning/phases/38/CONTEXT.md
---

# Phase 38 — PLAN (honest output & isolation)

## Steps (all `#[cfg(feature="proto")]`-gated; default output byte-identical)

1. **`src/protocol/mod.rs`** — `pub fn adapter_capability_table() -> Vec<AdapterCapability>`: the
   complete §9.3 table for the 3 known adapters. Per adapter: `#[cfg(feature="proto-X")]` →
   `XAdapter::new().report_capability()`; `#[cfg(not)]` → one `UNAVAILABLE` row (present, honest).
   Deterministic order: openapi, graphql, websocket.
2. **`src/detect/mod.rs`** — gated `ScanReport.adapter_capabilities: Vec<AdapterCapability>`
   (`#[serde(default, skip_serializing_if="Vec::is_empty")]`, mirrors `coverage`); init empty in
   `run_scan`'s `ScanReport{…}`; in `write_ndjson`, after coverage, emit one
   `kind:"adapter_capability"` record per row.
3. **`src/report.rs`** — `AttackSurface::write_ndjson`: gated emission of `kind:"rest_operation"`,
   `"graphql_operation"`, `"ws_endpoint"` records (JSON already free via flatten).
4. **`src/detect/sarif.rs`** — `to_sarif`: gated `run["properties"]["evocrawl/adapter_capabilities"]`
   (coexist with `evocrawl/coverage`; build a properties object holding whichever are non-empty).
5. **`src/main.rs`** — `let mut report = run_scan(…)`; gated
   `report.adapter_capabilities = protocol::adapter_capability_table();` before render.
6. **`tests/protocol_output.rs`** (new, gated `proto`): capability table appears in JSON + NDJSON
   (`kind:"adapter_capability"`) + SARIF (`evocrawl/adapter_capabilities`); honesty discipline
   (`not_observed`/`unavailable` present, never `not_present`/`clean`); rest/graphql/ws operation
   records appear in NDJSON. SEC-07 cross-origin isolation is covered by `ws_integration::sc3` +
   `sec06_isolation` + the `protocol_send_monopoly` scan (cite, no dup).

## Verification (4 SCs)

- SC1 operations+capability table in JSON/NDJSON, no row omitted; SC2 valid SARIF 2.1.0 carrying the
  table; SC3 honesty strings; SC4 SEC-07 isolation (ws_integration sc3 firing control) + all egress
  via harness (source-scan).
- Cross: default 342/0 + graph `a7753795…`; proto-ws / full-proto suites green; banned-dep; clippy.
