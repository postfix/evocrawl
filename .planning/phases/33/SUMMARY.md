---
author: architect
responsible: architect
phase: 33
milestone: v6.0
status: complete
parent_artifacts:
  - .planning/phases/33/PLAN.md
---

# Phase 33 — SUMMARY (Adapter contract, capability registry & guardrail extension)

## What shipped

- **`src/protocol/` (new, fully `#[cfg(any(proto-*))]`-gated via `lib.rs`):**
  - `mod.rs` — the `ProtocolAdapter` trait: `capability_id` + the 8 §9.2 methods
    (`discover`/`import`/`normalize`/`synthesize`/`execute`/`mutate`/`correlate`/`report_capability`).
    Recovery/transform methods are sync with default-empty bodies (the `Detector::coverage`
    convention); only `execute` is async (boxed future) and takes `&Harness` — the ONLY I/O method,
    routed through the sanctioned sender. Minimal owned-String payload records (`RecoveredOperation`,
    `ExecutableMessage`, `ProtocolObservation`, `EffectLink`, `DiscoveryPolicy`) — RT:B1.
  - `capability.rs` — a **new** 7-status `CapabilityStatus` (`Supported`/`DiscoveryOnly`/`Degraded`/
    `PolicyBlocked`/`Unavailable`/`NotObserved`/`Unassessed`) + `AdapterCapability` record, with
    manual `Serialize`/`Deserialize` (stable snake_case labels) mirroring `RelationCoverage`. No
    `NotPresent` variant — the §9.3 honesty contract by construction.
  - `graphql.rs`/`openapi.rs`/`ws.rs` — one feature-gated stub adapter each, `report_capability()`
    reporting the honest `UNAVAILABLE` baseline (impl absent), plus a `#[cfg(feature="test-bypass")]`
    `_bypass_direct_send` negative control.
- **`Cargo.toml`** — `proto-graphql = []`, `proto-openapi = []`, `proto-ws = []` (empty, OFF by
  default; adapter deps land in P35/P37).
- **`tests/sec_regression.rs`** — `scan_protocol_file` + `protocol_send_monopoly_no_direct_reqwest_in_protocol`:
  recurses `src/protocol/**`, `reqwest`-tuned tokens (WS-client tokens deferred to P37 per SC4),
  coverage assertion over the 5 files, firing `test-bypass` control.
- **`scripts/banned-dep-gate.sh`** — scans each `--features proto-*` graph + the combined graph;
  an always-run synthetic firing control (fabricated `aws-lc-sys`/`native-tls`/`*-sys` line detected,
  benign `oas3`/`reqwest-websocket` names clean); `--synthetic-control` flag added.

## Deviations from research (folded)

- Research SUMMARY line 33 suggested reusing v5 `CoverageStatus`; ROADMAP SC2 (RT:m3) overrode to a
  **new** 7-status enum reusing only the *rendering plumbing*. Followed the ROADMAP.
- Protocol source-scan bans `reqwest` only (not `.send(`/`.execute(`): those collide with the §9.2
  `execute` method name and cannot egress without a reqwest/WS client the `reqwest` token already
  catches. Documented in the test; P37 adds the WS-client connect token.

## Notes for later phases

- P34: add `Harness::inject_json` + `Locus::JsonBody`; adapters' `execute()` will call it.
- P38: thread `AdapterCapability` into `ScanReport` (new gated `Detector::adapter_capabilities()`
  default-empty method + collection loop, both `#[cfg(any(proto-*))]`-gated per RT:B2) and render the
  capability table across JSON/NDJSON/SARIF (mirror the v5 coverage-table path).
- Pre-existing (v5) clippy `manual_contains` warning at `src/detect/sarif.rs:171` — orthogonal to v6,
  left untouched (out of P33 scope; appears on the default build too).
