---
author: Phase40Runner
responsible: Phase40Runner
phase: 40
milestone: v7.0
status: active
parent_artifacts:
  - .planning/phases/40/CONTEXT.md
---

# Phase 40 — PLAN (Injection foundation & honesty spine)

Risk peak → **7 sub-plans**. Sub-plans A–B are prerequisites (shared substrate); C–G are additive on
top and largely independent. All new inject logic lives in a new `src/detect/inject/` module tree
(inject-gated), keeping always-compiled-file edits minimal and fully `#[cfg]`-gated.

## Sub-plan A — feature scaffold + `Locus::Header` + build_request arm  (SC1, SC2)

- `Cargo.toml`: add `inject = []` (dep-free umbrella, OFF by default; mirrors `proto`).
- `src/lib.rs`: add `#[cfg(feature="inject")] pub mod ...` wiring is inside `detect` (no top-level
  module). Add `#[cfg(any(feature="proto",feature="inject"))] pub mod capability;` (sub-plan B).
- `src/detect/candidate.rs`: add `#[cfg(feature="inject")] Locus::Header { name: String }` +
  `#[cfg(feature="inject")] Locus::Header{name} => format!("h:{name}")` in `key()`. (Centerpiece:
  `Locus` enum `candidate.rs:16-46`.)
- `src/detect/harness.rs`: add `#[cfg(feature="inject")] Locus::Header { name } => { let url =
  base_url.clone(); let rb = identity.client.get(url.as_str()).header(name, payload); Ok((url, rb,
  None)) }` to `build_request` (`harness.rs:1014` match). Reuses the existing `send()` door — NO new
  method/token. (Centerpiece: `build_request` GET arm `harness.rs:1015-1042`.)
- `src/detect/mod.rs`: `pub mod inject;` gated `#[cfg(feature="inject")]`.

## Sub-plan B — `CapabilityStatus` relocate under `any(proto,inject)`  (SC3, [RT:M2])

- Move `src/protocol/capability.rs` → `src/capability.rs` **verbatim** (content identical).
- `src/lib.rs`: `#[cfg(any(feature="proto",feature="inject"))] pub mod capability;`
- `src/protocol/mod.rs:31`: replace `pub mod capability;` with `pub use crate::capability;` (so
  `protocol::capability` and the adapters' `super::capability::` paths keep resolving — zero adapter
  edits). Line 40 `pub use capability::{AdapterCapability, CapabilityStatus};` unchanged (re-export
  from `protocol` preserved).
- Tests: (a) neutral-move proven by default tree md5 + 342 tests unchanged + cfg-coverage gate;
  (b) proto golden-output test — serialize `AdapterCapability` rows, assert exact snake_case wire
  bytes; (c) `not_observed` ≠ any "not present" string discipline test.

## Sub-plan C — v7 budget model  (SC4, INJ-01, [RT:M1])

- `src/detect/harness.rs`: add `#[cfg(feature="inject")] pub fn try_spend_one(&self) ->
  Result<(),HarnessError>` on `EnumBudget` (calls existing `try_spend(&self.budget, self.budget_max)`).
- `src/detect/inject/budget.rs` (inject-gated): `INJECT_FAMILIES: &[&str]` (7 names),
  `DEFAULT_PER_FAMILY_PROBES` sized const, `FamilyBudgets` = one reserved `EnumBudget` per family;
  `for_family(name) -> Option<&EnumBudget>`. (Centerpiece: `EnumBudget` `harness.rs:257-276`.)
- Net-free test: build `FamilyBudgets::new(N)`; spend `ssti` to 0 via `try_spend_one`; assert
  `sqli` remaining == N (independent) and `ssti` remaining == 0; bounded/deterministic.

## Sub-plan D — family-coverage Detector hook + row type  (SC5, INJ-04, [RT:m6])

- `src/detect/inject/coverage.rs` (inject-gated): `FamilyCoverage { family, status:
  CapabilityStatus, note }` + manual snake_case serde (`family`/`status`/`note`), mirroring
  `RelationCoverage` (`relation.rs:210-240`). `CapabilityStatus` from `crate::capability`.
- `src/detect/mod.rs`: `#[cfg(feature="inject")] fn family_coverage(&self) -> Vec<FamilyCoverage>
  { Vec::new() }` on the `Detector` trait (default-empty). `ScanReport`:
  `#[cfg(feature="inject")] #[serde(default, skip_serializing_if="Vec::is_empty")] pub
  family_coverage: Vec<FamilyCoverage>`. `run_scan`: `#[cfg(feature="inject")]` flat_map collection +
  field init. `write_ndjson`: `#[cfg(feature="inject")]` block tagging `kind:"family_coverage"`.
- Test: a fixture inject detector returns a `FamilyCoverage` row → threads onto ScanReport + serializes;
  XSS/IDOR return empty (342 default tests unchanged).

## Sub-plan E — proto-gated synthesis helper + cross-feature gating  (SC6, INJ-05, [RT:M5])

- `src/detect/inject/synth.rs`:
  - `#[cfg(all(feature="inject",feature="proto"))] pub fn synthesize_protocol_candidates(surface:
    &AttackSurface) -> Vec<Candidate>` — one `Locus::JsonBody` candidate per `query`
    `graphql_operations` entry (base `{"variables":{}}`, path into a var); WS plane returns a
    `PolicyBlocked` coverage row (no `Candidate` variant for WS).
  - `#[cfg(feature="inject")] pub fn protocol_plane_coverage() -> Vec<FamilyCoverage>` — under proto:
    json_body/rest/graphql planes reachable + ws `PolicyBlocked`; under `not(proto)`: all four planes
    `Unavailable` ("proto feature absent"). (Centerpieces: `graphql_operations` `report.rs:305`,
    `ws_endpoints:310`, `inject_json` `harness.rs:435`, `ws_send:535`.)
- Test: `all(inject,proto)` — synth yields JsonBody candidates from a fixture surface; OpenAPI-recovered
  page yields a QueryParam candidate. Inject-only build — `protocol_plane_coverage()` returns 4
  `Unavailable` rows; compiles with no missing symbol.

## Sub-plan F — stability-baseline + three-way differential helper  (SC7, [RT:m5])

- `src/detect/idor.rs:1545`: widen `fn similarity` → `pub(crate) fn similarity` (visibility only, no
  codegen change).
- `src/detect/inject/differential.rs` (inject-gated): `is_stable(a,b,θ) -> bool` (same-request-twice
  ≥ θ via `idor::similarity`); `three_way_differential(t,f,base,θ) -> bool`
  (`sim(t,f)<θ ∧ sim(t,base)≥θ`). Reuses `idor::{normalize,similarity}`.
- Fixture tests in isolation: stable pair; TRUE/FALSE/baseline differential fires; noisy
  (non-deterministic) endpoint does not fire; ready for P43 to compose.

## Sub-plan G — cfg-coverage gate + fixture scaffold + names + banned-dep matrix  (SC8, SC9, BUILD-13)

- `src/detect/inject/mod.rs`: `pub mod {budget,coverage,synth,differential,reserved};` + re-exports.
  `reserved.rs`: `ReservedInjectDetector { name, cwe }` (inject-gated) — `candidates()`→empty,
  `run()`→empty, `family_coverage()`→one `NotObserved` "reserved; oracle lands in v7 family phase" row;
  `reserved_detectors() -> Vec<Box<dyn Detector>>` for the 7 names.
- `src/main.rs`: `#[cfg(feature="inject")]` register the 7 reserved detectors after XSS/IDOR (before the
  `--scan` filter at `main.rs:678`) so `--scan ssti,…` selects them (default-on-inject).
- `tests/inject_cfg_coverage.rs`: builds the default rlib + `nm`s it → asserts inject-only symbol
  markers absent; negative control builds `--features inject` (temp target-dir) + asserts markers
  present (gate non-vacuous, net-free).
- `tests/inject_scaffold.rs`: in-process HTTP echo fixture + a header-inject end-to-end smoke test
  (SC2) — the reusable net-free scaffold for 41–44.
- `tests/banned_dep_gate.rs`: add `build13_inject_graph_carries_no_banned_dependency_class` +
  `…inject_proto…` asserting the class detector is clean on `--features inject` and
  `--features inject,proto`.

## Verification (maps to the 9 SCs)

SC1 Cargo.toml + 3 builds + tree md5/line diff; SC2 Locus::Header + build_request arm + header-inject
scaffold test; SC3 relocate compiles inject-only + golden wire-label test + not_observed discipline;
SC4 FamilyBudgets no-starvation test; SC5 family_coverage hook + ScanReport thread + XSS/IDOR empty;
SC6 synth helper + plane-Unavailable inject-only; SC7 differential helper fixture tests; SC8
cfg-coverage gate (nm) + fixture scaffold; SC9 reserved names --scan-selectable + banned-dep matrix.
All: default 342 tests unchanged; `--features inject` + `--features inject,proto` build+test green;
`cargo clippy` clean on changes; send-monopoly source-scan green (no new token).
