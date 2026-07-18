---
author: Phase40Runner
responsible: Phase40Runner
phase: 40
milestone: v7.0
status: complete
verdict: passed
parent_artifacts:
  - .planning/phases/40/CONTEXT.md
  - .planning/phases/40/PLAN.md
---

# Phase 40 — SUMMARY (Injection foundation & honesty spine)

## What shipped

All shared oracle substrate for v7.0, behind ONE OFF-by-default `inject` feature. Families 41–44 are
now pure additive `Detector` impls. **No family oracle detection logic** — foundation only. Default
single-static-musl binary provably (locally) byte-unchanged.

### Always-compiled files (every edit fully `#[cfg]`-gated, zero un-gated lines)
- `Cargo.toml` — `inject = []` (dep-free umbrella, OFF by default; zero new crates).
- `src/lib.rs` — `#[cfg(any(feature="proto",feature="inject"))] pub mod capability;` (relocate).
- `src/capability.rs` — **relocated verbatim** from `src/protocol/capability.rs` (INJ-03/[RT:M2]);
  `CapabilityStatus` 7-status lattice + `AdapterCapability` + manual snake_case serde, now compiling
  under `any(proto,inject)`.
- `src/protocol/mod.rs` — `pub use crate::capability;` re-export (so `protocol::{CapabilityStatus,
  AdapterCapability}` AND the adapters' `super::capability::…` paths keep resolving — zero adapter edits).
- `src/detect/candidate.rs` — `#[cfg(feature="inject")] Locus::Header { name }` + `key()` arm (`h:{name}`).
- `src/detect/harness.rs` — `#[cfg(feature="inject")]` `build_request` `Locus::Header` arm (GET +
  `.header(name,payload)`, reuses the existing `send()` door — no new method/token) +
  `EnumBudget::try_spend_one` (inject-gated).
- `src/detect/mod.rs` — `#[cfg(feature="inject")] pub mod inject;` + `Detector::family_coverage()`
  default-empty trait method + `ScanReport.family_coverage` field + `run_scan` flat_map + NDJSON
  `kind:"family_coverage"` block.
- `src/detect/{idor,xss,test_detector}.rs` — inject-gated `Locus::Header` arms in the 5 exhaustive
  `match &locus` sites (param-name / locus-value / rebuild-sibling). `idor::similarity` widened to
  `pub(crate)` (visibility only, no codegen change).
- `src/main.rs` — `#[cfg(feature="inject")]` registers the 7 reserved family detectors before the
  `--scan` filter (default-on-`inject`).

### New inject-gated module tree `src/detect/inject/`
- `budget.rs` — `FamilyBudgets` (reserved per-family `EnumBudget` partitions), `INJECT_FAMILIES` (7),
  `DEFAULT_PER_FAMILY_PROBES = 64`.
- `coverage.rs` — `FamilyCoverage { family, status: CapabilityStatus, note }` + manual snake_case serde.
- `differential.rs` — `is_stable` + `three_way_differential` wrapping `idor::{normalize,similarity}`.
- `synth.rs` — `all(inject,proto)` `synthesize_protocol_candidates` (GraphQL query → JsonBody) +
  `openapi_pages_reachable` + `protocol_plane_coverage` (Unavailable planes without proto).
- `reserved.rs` — `ReservedInjectDetector` + `reserved_detectors()` (7 names, `NotObserved`).

### Tests
- `tests/inject_scaffold.rs` (inject) — header-inject e2e through the gated send door (SC2); reusable
  net-free fixture scaffold for 41–44; proto synth + OpenAPI-page reachability (SC6).
- `tests/inject_cfg_coverage.rs` (ungated, runs on default) — the LOCAL cfg-coverage gate (nm symbol
  diff): default rlib has no inject-only symbols + non-vacuous negative control (SC8).
- `tests/protocol_capability.rs` — added post-relocate byte-exact golden wire-label test (SC3).
- `tests/banned_dep_gate.rs` — added `--features inject` and `--features inject,proto` banned-class
  assertions + no-new-crate check (SC9/BUILD-13).
- Test-only exhaustiveness/init fixes in `detect_integration.rs`, `sarif_export.rs`,
  `protocol_output.rs`; `sec_regression.rs` protocol required-files list drops the relocated
  `capability.rs`.

## Decisions locked (typed records)

- `decision{id: v7-family-coverage-row-type}`: **small v7 `FamilyCoverage` struct** (reuses
  `CapabilityStatus` verbatim; wire labels `family`/`status`/`note`; NDJSON `kind:"family_coverage"`).
  NOT `AdapterCapability` (its `adapter` field is authz/adapter-specific), NEVER the authz
  `relation::CoverageStatus`.
- `decision{id: v7-budget-model}`: **reserved per-family `EnumBudget` partition** (`FamilyBudgets`,
  `DEFAULT_PER_FAMILY_PROBES=64`). Each family spends its OWN atomic → no cross-family/XSS/IDOR
  starvation, proven net-free.
- `decision{id: v7-scan-policy}`: **default-on-`inject`** — compiling the OFF-by-default `inject`
  feature IS the opt-in; the 7 detectors register alongside XSS/IDOR; `--scan ssti,sqli,…` narrows.
- `decision{id: v7-capability-relocate}`: move `protocol/capability.rs` → `capability.rs` under
  `any(proto,inject)`; `protocol` re-exports the whole module (`pub use crate::capability;`) — zero
  adapter edits, wire encoding byte-identical (golden-tested).

## Test results
- default: **346 passed / 0 failed** (342 pre-existing + 4 new default-runnable gates).
- `--features inject`: **362 passed / 0 failed**.
- `--features inject,proto-graphql,proto-openapi,proto-ws` (realistic dual-feature): **408 passed / 0 failed**.
- `--features inject,proto` (bare umbrella) BUILDS; one pre-existing test
  (`honesty_string_discipline_across_all_formats`) fails identically under bare `--features proto`
  WITHOUT any v7 code (the bare umbrella compiles no adapter → all-`Unavailable` table, no "supported"
  row). Not a v7 regression; the realistic adapter build is green.

## Byte-unchanged-default proof (local)
- default `cargo tree -e no-dev` md5 `473da4e3eacea911ae8d970986a31743` (694 lines) — identical to HEAD.
- `--features inject` adds ZERO crates (268 == 268 unique).
- cfg-coverage gate green: default rlib has no inject-only symbols; negative control fires.
- CI-only (carried caveat): musl binary-hash / `ldd` / reproducible-release.

## Handoff to 41–45
- Families 41–44: add a real `Detector` (real `candidates()`/`run()` + fired-or-honest
  `family_coverage()` status) and REPLACE that family's `ReservedInjectDetector` registration in
  `main.rs` (reserved order = `budget::INJECT_FAMILIES`). Compose `differential::three_way_differential`
  (P43), `synth::synthesize_protocol_candidates` (proto planes), `FamilyBudgets` per-family partitions.
- P45: render `FamilyCoverage` + `protocol_plane_coverage` across JSON/NDJSON/SARIF (OUT-10); the
  `kind:"family_coverage"` NDJSON tag + wire labels are already emitted by `run_scan`/`write_ndjson`.
- Risk note: the header/host family (P44) `retain_headers`-widening decision is still open (P44 scope).
