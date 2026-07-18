---
author: architect
responsible: architect
phase: 33
milestone: v6.0
status: active
phase_type: implementation
parent_artifacts:
  - .planning/phases/33/CONTEXT.md
---

# Phase 33 — PLAN

## Centerpiece symbols (SMTC-grounded against v5 HEAD)

- `src/detect/relation.rs::CoverageStatus` / `RelationCoverage` — the manual-serde stable-label
  rendering pattern the new `CapabilityStatus`/`AdapterCapability` mirror (NOT reuse the type).
- `src/detect/harness.rs` — the sole sanctioned sender; adapters never send outside it.
- `tests/sec_regression.rs::{scan_evo_file, collect_rs_files, review03_send_monopoly_*}` — the
  source-scan to extend to `src/protocol/**`.
- `scripts/banned-dep-gate.sh` — the banned-dep-class gate to extend to `--features proto-*`.
- `src/lib.rs` — module tree; add gated `pub mod protocol`.

## Build steps

1. **`Cargo.toml`** — add `[features]` `proto-graphql = []`, `proto-openapi = []`, `proto-ws = []`
   (empty — no adapter deps until P35/P37), OFF by default (not in `default`).
2. **`src/protocol/mod.rs`** (`#[cfg(any(proto-*))]` via lib.rs gate) — the `ProtocolAdapter` trait:
   `capability_id(&self) -> &str`, `report_capability(&self) -> Vec<AdapterCapability>`, and the 8
   §9.2 methods (`discover`/`import`/`normalize`/`synthesize`/`execute`/`mutate`/`correlate` +
   `report_capability`) with default-empty bodies over minimal owned-String protocol records
   (`RecoveredOperation`, `ExecutableMessage`, `ProtocolObservation`, `EffectLink`,
   `DiscoveryPolicy`). Submodule decls for the 3 adapters gated per-feature.
3. **`src/protocol/capability.rs`** — `CapabilityStatus` (7 §9.3 statuses: `Supported`,
   `DiscoveryOnly`, `Degraded`, `PolicyBlocked`, `Unavailable`, `NotObserved`, `Unassessed`) +
   `AdapterCapability { adapter, capability, status, note }` (owned String), manual
   `Serialize`/`Deserialize` with stable snake_case labels (mirrors `RelationCoverage`); a
   `status.label()` + `as_note()` helper; explicit `NOT_OBSERVED` ≠ `NOT_PRESENT` (there is no
   `NotPresent` variant — absence-of-evidence is a status, never a silent omission).
4. **`src/protocol/{graphql,openapi,ws}.rs`** — one stub adapter each (feature-gated), each
   `report_capability()` returning its honest baseline: `UNAVAILABLE` when the dep/impl is absent,
   `NOT_OBSERVED` for capabilities whose evidence has not been seen. + `#[cfg(feature="test-bypass")]`
   negative-control fn per adapter tree that does a direct reqwest/WS send (fires the scan).
5. **`src/lib.rs`** — `#[cfg(any(feature="proto-graphql",feature="proto-openapi",feature="proto-ws"))]
   pub mod protocol;`
6. **`tests/sec_regression.rs`** — generalize the evo scan (`scan_evo_file` → shared) to also recurse
   `src/protocol/**`; new test `send_monopoly_no_direct_reqwest_in_protocol` with a coverage
   assertion + the firing `test-bypass` control (asserts a control exists so `--features test-bypass`
   FAILS).
7. **`scripts/banned-dep-gate.sh`** — extend to also run `cargo tree -e no-dev --features
   proto-graphql,proto-openapi,proto-ws` and grep for banned classes; add a synthetic firing control
   (a deliberately-bad wiring detected) — asserted vacuously-clean at P33.
8. **`tests/`** — a capability test: construct each stub adapter, call `report_capability()`, assert
   the 7-status lattice renders, `NOT_OBSERVED` serializes distinctly from any "not present" string,
   and a feature-disabled adapter yields `UNAVAILABLE`.

## Verification (observable, maps to the 6 SCs)

- SC1: `cargo build --features proto-graphql,proto-openapi,proto-ws` compiles; stubs report
  `UNAVAILABLE`/`NOT_OBSERVED`.
- SC2: capability test passes; `NOT_OBSERVED` ≠ any "not present" rendering.
- SC3: `scripts/banned-dep-gate.sh` PASSES on the proto-* graphs; synthetic control fires.
- SC4: `cargo test review03…protocol` PASSES; `--features test-bypass` FAILS (control fires);
  coverage assertion holds.
- SC5/SC6: `cargo tree -e no-dev` default == v5; default `cargo test` (341) still green.
