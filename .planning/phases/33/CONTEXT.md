---
author: architect
responsible: architect
phase: 33
milestone: v6.0
status: active
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
parent_artifacts:
  - .planning/ROADMAP.md
  - .planning/research/v6/SUMMARY.md
  - docs/ideal_modern_dast_architecture_unified_evolutionary_v3.md (§9.2, §9.3)
---

# Phase 33 — Adapter contract, capability registry & guardrail extension

## Goal (Hoare frame)

`{P}`: shipped v5 crawler/scanner; one gated send chokepoint (`src/detect/harness.rs`);
send-monopoly source-scan covers `src/detect/**` + `src/evo/**`; banned-dep-class gate covers the
default + `persist` graphs. Default single-static-musl binary byte-hashed at v5.

`S`: introduce the `ProtocolAdapter` seam (§9.2) + the §9.3 honest capability registry + the
feature scaffolding, and **extend the send-monopoly + banned-dep discipline to reach the adapter
module tree** — before any real adapter (esp. the WS non-reqwest egress in P37) exists.

`{Q}`:
- A `ProtocolAdapter` trait exposes `capability_id` + the 8 §9.2 methods and compiles with 3
  feature-gated stub adapters reporting `UNAVAILABLE`/`NOT_OBSERVED`.
- A **new** 7-status `CapabilityStatus` enum + `AdapterCapability` record exist, reusing the v5
  `RelationCoverage` manual-serde/rendering pattern (NOT the 5-variant `CoverageStatus`);
  `report_capability()` is exercised by a test; `NOT_OBSERVED` is provably distinct from any
  "not present" rendering.
- The banned-dep-class gate scans the `--features proto-*` graphs and PASSES (vacuously — no
  adapter deps yet) with a **synthetic firing negative control**.
- The cargo source-scan (`tests/sec_regression.rs`) recurses `src/protocol/**` with a
  `#[cfg(feature="test-bypass")]` negative control that **fires** on a direct reqwest/WS send
  placed in an adapter module + a coverage assertion.
- Every shared-file touch is wholly `#[cfg(any(proto-*))]`-gated; default `cargo tree -e no-dev`
  graph == v5 HEAD; default build byte-behavior unchanged.

## Invariants this phase must preserve (verified)

- **Byte-unchanged default (RT:B2):** all three `proto-*` features OFF by default; `src/protocol`
  module declaration in `lib.rs` is `#[cfg(any(proto-*))]`-gated with zero un-gated lines. No new
  trait method on shipped types (`Detector`, `AttackSurface`) added this phase — capability
  rendering/threading is deferred to P38 (OUT-09), so shared shipped files are untouched.
- **Send-monopoly (§9.2, RT:M-A):** the load-bearing enforcement is the cargo source-scan; extended
  here to `src/protocol/**` with a firing control. No adapter send path exists yet.
- **Owned-String surface (RT:B1):** capability records store owned `String`, never
  `serde_json::Value` — so any future `AttackSurface` field keeps `derive(Eq)`.
- **Honesty (§9.3):** `NOT_OBSERVED` ≠ `NOT_PRESENT`; a feature-disabled adapter reports
  `UNAVAILABLE` (present in the table), never omitted.

## Scope decisions (taste calls, non-forks)

- **Trait shape:** the 8 §9.2 recovery/execute methods get **default implementations** returning
  empty (the established `Detector::coverage()` convention), so a stub adapter only implements
  `capability_id` + `report_capability`. Real adapters (P35/36/37) override. Payload types kept
  minimal owned-String records; adapters extend as findings earn it (guardrail 4, no speculative
  hypergraph).
- **Module home:** recovery/parse logic lives under `src/protocol/**` (outside `detect/`, no
  reqwest); adapter→harness execution in P35+ funnels through `harness.rs`. Both trees are
  source-scanned.
- **No P33 main.rs registration:** stubs are constructed directly in tests; adapters register in
  their own phases. Keeps the default binary provably untouched.

## Requirements

ADAPTER-01 (uniform §9.2 contract), ADAPTER-02 (§9.3 honest registry), SEND-04 (send-monopoly
discipline extended to the adapter tree before WS).
