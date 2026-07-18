---
author: Phase40Runner
responsible: Phase40Runner
phase: 40
milestone: v7.0
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
parent_artifacts:
  - .planning/ROADMAP.md
  - .planning/REQUIREMENTS.md
  - .planning/research/v7/SUMMARY.md
---

# Phase 40 — CONTEXT (Injection foundation & honesty spine)

## Phase contract — what this phase establishes

Phase 40 lands **all shared oracle substrate** so families 41–44 become **pure additive `Detector`
impls**, byte-neutral to the default binary. It ships the `inject` feature gate, the one new
`Locus::Header` variant + `build_request` arm, the honesty-enum relocate, the per-family coverage
hook + row type, the v7 budget model, the proto-gated protocol-synthesis helper, the shared
stability/differential helper, the local cfg-coverage gate, the net-free fixture scaffold, and the 7
reserved detector names. **No family oracle detection logic** (no SSTI/SQLi/etc. probes) — foundation
only.

## The {P}{Q} bar (precondition → postcondition)

- **{P}** (HEAD, verified): default `cargo build`/`cargo test` green (342 default tests); default
  `cargo tree -p evocrawl --target x86_64-unknown-linux-musl -e no-dev` md5 `473da4e3eacea911ae8d970986a31743`
  (694 lines). `protocol` module is wholly `#[cfg(feature="proto")]`-gated (`lib.rs:48`);
  `CapabilityStatus`/`AdapterCapability` live in `src/protocol/capability.rs` (transitively proto-gated).
  `Locus` has 4 variants (`JsonBody` proto-gated). `Detector` = `name`/`candidates`/`run`/`coverage()`.
- **{Q}** (after this phase): with the OFF-by-default `inject` feature, `cargo build --features inject`
  and `cargo build --features inject,proto` compile; the default graph md5 + line count are **unchanged**
  and no new crate is added; a **local cfg-coverage gate** proves the default rlib carries no inject-only
  symbols; the default 342-test suite still passes unchanged; the honesty enum compiles in an inject-only
  build; the 7 injection detector names are `--scan`-selectable; the banned-dep gate is green on both
  inject graphs. Families 41–44 need only add real `Detector` impls (`candidates`/`run` + a real
  `family_coverage` status) — no further foundation edits.

## Locked constraints (this phase's bar — verify EVERY one)

1. **Default single-static-musl binary BYTE-UNCHANGED.** All oracle substrate sits behind ONE
   OFF-by-default feature `inject`. ZERO new crates (reuse in-tree `regex`/`serde_json`/`url`/
   `scraper`/`reqwest`). No C/`*-sys`/OpenSSL/aws-lc-rs/native-tls. Every edit to an always-compiled
   file (`candidate.rs` `Locus`, `harness.rs` build_request arm + `EnumBudget` method, `detect/mod.rs`
   trait method + `ScanReport` field + `run_scan` loop + NDJSON, `lib.rs`) is wholly
   `#[cfg(feature="inject")]`- or `cfg(any(proto,inject))`-gated with **ZERO un-gated lines**
   (the v6-B2 failure mode).
2. **Send-monopoly.** Every future probe flows through `src/detect/harness.rs`; ZERO new
   `reqwest`/`.send(`/`.execute(` tokens outside `harness.rs`. The `Locus::Header` arm reuses the
   existing `send()` door via `build_request`→`inject`→`identity.auth_ctx.send()` (no new send method).
3. **Honesty.** Reuse the §9.3 `CapabilityStatus` 7-status lattice verbatim; `NotObserved` is never
   `NotPresent`; a feature-absent plane / never-exercised family is present in the table, never omitted.
4. **Local proof caveat.** No local musl toolchain → binary-hash/`ldd`/reproducible-release are CI-only.
   The LOCAL byte-unchanged proof = cfg-coverage gate (default rlib has no inject-only symbols) +
   `cargo tree -e no-dev` default-graph-unchanged + unchanged 342-test default behavior. `cargo build`/
   `cargo test`/`cargo clippy` are authoritative for Rust.

## Locked design decisions (derived, not forked)

- **Family-coverage row type:** a **small v7 row struct** `FamilyCoverage { family, status, note }`
  (manual snake_case serde: `family`/`status`/`note`; NDJSON `kind:"family_coverage"`), reusing
  `CapabilityStatus` verbatim. NOT `AdapterCapability` (its `adapter` field is semantically wrong for an
  injection family) and NEVER the authz `relation.rs::CoverageStatus` 5-variant enum.
- **Budget model:** a reserved **per-family `EnumBudget` partition** (`FamilyBudgets`, sized default
  probe cap per family), mirroring the shipped `EnumBudget` reserved-partition discipline
  (`harness.rs:251`, `main.rs:649`). Each family draws from its OWN atomic → no family starves another
  or the shared detect budget XSS/IDOR consume.
- **Scan policy:** **default-on-`inject`** — when the `inject` feature is compiled (already the explicit
  off-by-default opt-in), the 7 injection detectors register alongside XSS/IDOR and are narrowable via
  `--scan ssti,sqli,…`. Matches the shipped XSS/IDOR always-register + `--scan`-filter pattern.
- **CapabilityStatus relocate:** move `src/protocol/capability.rs` → `src/capability.rs` gated
  `#[cfg(any(feature="proto",feature="inject"))]`; `protocol/mod.rs` does `pub use crate::capability;`
  so `protocol::{AdapterCapability,CapabilityStatus}` AND the adapters' `super::capability::` paths keep
  resolving unchanged (zero adapter edits).

## The 9 success criteria — restated as verifiable checks

1. **`inject` feature OFF by default; default links no oracle modules; both feature builds compile;
   default graph identical.** CHECK: `Cargo.toml` has `inject = []`; `cargo build` (default),
   `cargo build --features inject`, `cargo build --features inject,proto` all exit 0; default
   `cargo tree -e no-dev` md5 == `473da4e3…` and line count == 694; no new crate.
2. **`Locus::Header{name}` + build_request request-header arm reusing `send()`; header-inject test;
   default surface JSON unchanged.** CHECK: `Locus::Header` (inject-gated) + `key()` arm; build_request
   header arm (inject-gated) building a GET with the injected header via the existing `send()` door; a
   net-free fixture test injects into a named header and observes it echoed; no new send token; default
   342-test suite unchanged.
3. **`CapabilityStatus`+`AdapterCapability` relocated under `any(proto,inject)`, re-exported from
   `protocol` unchanged, compiling inject-only.** CHECK: `cargo build --features inject` compiles the
   enum; (a) default build byte/behavior-unchanged (tree md5 + 342 tests); (b) proto-build golden-output
   test asserts the manual snake_case wire labels byte-identical post-move; (c) `not_observed` renders
   distinctly from any "not present".
4. **v7 budget model; net-free no-starvation test.** CHECK: `FamilyBudgets` reserved per-family
   partitions with a sized default; a net-free test asserts deterministic, bounded probe counts and that
   exhausting one family's partition leaves the others (and the shared budget) intact.
5. **default-empty inject-gated `Detector` coverage hook threads a per-family `CapabilityStatus` row
   onto `ScanReport`; row type + wire label decided here; shipped detectors empty + untouched.** CHECK:
   `Detector::family_coverage()` default-empty (inject-gated); `ScanReport.family_coverage` (inject-gated,
   skip-if-empty); `run_scan` flat_maps it; NDJSON `kind:"family_coverage"`; XSS/IDOR return empty (342
   tests unchanged).
6. **`cfg(all(inject,proto))` synthesis helper (GraphQL/WS via `inject_json`/`ws_send`, WS
   `PolicyBlocked`); OpenAPI GETs reachable; inject-only build compiles + treats planes `Unavailable`.**
   CHECK: `synthesize_protocol_candidates` (all(inject,proto)) yields JsonBody candidates from
   `graphql_operations` + a WS plane marker (`PolicyBlocked`); a fixture test proves OpenAPI-recovered
   pages yield candidates; `protocol_plane_coverage()` returns `Unavailable` rows in an inject-only build;
   `cargo build --features inject` (no proto) compiles (no missing symbol).
7. **shared stability-baseline + three-way differential helper wrapping `idor::{normalize,similarity}`,
   fixture-tested in isolation.** CHECK: `differential::{is_stable, three_way_differential}` reuse
   `idor::normalize`/`idor::similarity` (widened to `pub(crate)`); fixture tests: stable endpoint,
   TRUE≠FALSE ∧ TRUE≈baseline fires, non-deterministic endpoint does not.
8. **local cfg-coverage gate passes (default rlib no inject-only symbols) + net-free fixture scaffold.**
   CHECK: a test builds the default rlib + `nm`s it, asserting inject-only symbols absent; a negative
   control builds `--features inject` and asserts they ARE present (gate non-vacuous); a net-free fixture
   scaffold (in-process HTTP echo server) is available for 41–44.
9. **7 detector `name()`s reserved/registered inject-gated + `--scan`-selectable; scan policy documented;
   BUILD-13 banned-dep matrix extended to inject graphs, PASS.** CHECK: reserved detectors for
   `ssti,cmdi,open-redirect,path-traversal,sqli,nosqli,host-injection` register under `inject` in
   `main.rs` and filter via `--scan`; banned_dep_gate asserts `*-sys`/`native-tls`/`aws-lc-sys` absent in
   `--features inject` and `--features inject,proto` graphs.

## Grounded seams (HEAD, verified)

- `src/detect/mod.rs:44-68` Detector trait; `:119-144` ScanReport; `:234-293` run_scan.
- `src/detect/candidate.rs:14-46` Locus + key(); `CandidateExtractor::{extract,is_id_like}` — DO NOT EDIT.
- `src/detect/harness.rs:257-293` EnumBudget/try_spend; `:1006-1094` build_request arms; `:1216`
  retain_headers; `:399-407` sole send().
- `src/protocol/capability.rs` (relocate target); `src/protocol/mod.rs:31,40` re-exports;
  `src/lib.rs:48` protocol gate.
- `src/detect/relation.rs:139-240` RelationCoverage manual-serde pattern (mirror for FamilyCoverage).
- `src/detect/idor.rs:1526` normalize (pub(crate)); `:1545` similarity (widen to pub(crate)).
- `src/detect/sarif.rs:64-77` rule_for (rule auto-derives from kind+cwe).
- `src/main.rs:665-681` registry + `--scan` filter.
- `tests/banned_dep_gate.rs`, `tests/sec_regression.rs:271` send-monopoly source-scan.
