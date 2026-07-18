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
  - .planning/phases/40/SUMMARY.md
---

# Phase 40 — VERIFICATION (all 9 success criteria)

Rust authoritative via `cargo build`/`test`/`clippy` (SMTC LSP not required here). Baseline HEAD:
default tree md5 `473da4e3eacea911ae8d970986a31743` (694 lines), 342 default tests.

## SC1 — OFF-by-default `inject`; default links no oracles; both feature builds compile; default graph identical  — PASS
- `Cargo.toml`: `inject = []` (dep-free umbrella, OFF by default).
- `cargo build` (default) → exit 0; `cargo build --features inject` → exit 0; `cargo build
  --features inject,proto` → exit 0.
- `cargo tree -p evocrawl --target x86_64-unknown-linux-musl -e no-dev | md5sum` →
  `473da4e3eacea911ae8d970986a31743`, 694 lines — **identical to HEAD**.
- inject vs default crate sets: 268 == 268, `comm -13` empty → **`inject` adds NO crate**.
- Oracle modules are `#[cfg(feature="inject")]`-gated (`src/detect/mod.rs: pub mod inject`), so the
  default build compiles/links none of them (cfg-coverage gate, SC8, proves it at the symbol level).

## SC2 — `Locus::Header{name}` + build_request arm reusing `send()`; header-inject test; default surface JSON unchanged  — PASS
- `candidate.rs`: `#[cfg(feature="inject")] Locus::Header{name}` + `key()` → `h:{name}`.
- `harness.rs` build_request `Locus::Header` arm: `identity.client.get(url).header(name,payload)` →
  flows through the SAME gate chain + `identity.auth_ctx.send()` (Gate 7). No new send method, no new
  `reqwest`/`.send(`/`.execute(` token.
- `tests/inject_scaffold.rs::header_locus_injects_through_the_gated_send_door` — injects
  `EVOHDR-canary-4242` into `X-Evo-Inject` and asserts the fixture reflects it (status 200). PASS.
- send-monopoly source-scan (`sec_regression::review03_send_monopoly_no_direct_reqwest_in_detect`) →
  PASS under default AND `--features inject` (no new token). `Locus`/`Candidate` are not serialized
  into `AttackSurface` JSON → default surface JSON unchanged (346 default tests green).

## SC3 — `CapabilityStatus`/`AdapterCapability` relocated under any(proto,inject); re-exported unchanged; compiles inject-only; golden + not_present  — PASS
- Moved `src/protocol/capability.rs` → `src/capability.rs` gated `#[cfg(any(feature="proto",
  feature="inject"))]`; `protocol/mod.rs` `pub use crate::capability;` (re-export intact; adapters'
  `super::capability::…` unchanged).
- Compiles in an inject-only build: `cargo build --features inject` (no proto) → exit 0, and the
  `FamilyCoverage` row uses `crate::capability::CapabilityStatus`.
- (a) neither-feature move-neutral: default tree md5 unchanged + 342 pre-existing tests still pass +
  cfg-coverage gate green.
- (b) golden-output (`tests/protocol_capability.rs::adapter_capability_wire_encoding_is_byte_identical_post_move`):
  asserts exact bytes
  `{"adapter":"openapi","capability":"execute","status":"policy_blocked","note":"read-only default"}`
  via BOTH the historical `protocol::capability::…` path and the new `crate::capability` path. PASS.
- (c) `not_observed` distinct from "not present":
  `protocol_capability::not_observed_is_never_conflated_with_not_present` +
  `inject::coverage::tests::not_observed_renders_distinctly_from_not_present`. PASS.

## SC4 — v7 budget model; net-free no-starvation test  — PASS
- `src/detect/inject/budget.rs`: `FamilyBudgets` = one reserved `EnumBudget` per family
  (`DEFAULT_PER_FAMILY_PROBES = 64`); spends via inject-gated `EnumBudget::try_spend_one`.
- `budget::tests::exhausting_one_family_does_not_starve_others` — drains `ssti` to 0, asserts every
  other family + partition intact; `spends_are_deterministic_and_bounded` — 10 000 offers → exactly
  the ceiling admitted; `every_family_gets_a_bounded_partition`; `zero_ceiling_is_unlimited`. All
  net-free, deterministic. PASS (`--features inject`).

## SC5 — default-empty inject-gated coverage hook threads a per-family CapabilityStatus row onto ScanReport; row type/wire label decided; shipped detectors empty  — PASS
- `Detector::family_coverage()` default-empty (inject-gated); `ScanReport.family_coverage`
  (inject-gated, skip-if-empty); `run_scan` flat_maps it; `write_ndjson` tags `kind:"family_coverage"`.
- Row type = small v7 `FamilyCoverage` (reuses `CapabilityStatus`; wire `family`/`status`/`note`) —
  NOT an authz label (`decision{v7-family-coverage-row-type}`).
- Shipped XSS/IDOR return the default empty → 342 default tests unchanged; `coverage.rs` round-trip
  test PASS.

## SC6 — all(inject,proto) synthesis helper (GraphQL/WS); OpenAPI GETs reachable; inject-only compiles + planes Unavailable  — PASS
- `synth::synthesize_protocol_candidates` (all(inject,proto)) → JsonBody candidate per GraphQL
  **query** (mutations skipped, read-safe); WS reported `PolicyBlocked` via `protocol_plane_coverage`.
- `tests/inject_scaffold.rs::proto_synthesis_yields_candidates_and_openapi_pages_reachable` (dual
  feature): 1 candidate for a query op, 0 for a mutation, OpenAPI-recovered page reachable. PASS
  (408-test dual-feature run).
- Inject-only (no proto): `synth::tests::planes_are_unavailable_without_proto` — all 4 planes
  `Unavailable`, present, never omitted (OUT-10). `cargo build --features inject` → no missing symbol.

## SC7 — shared stability-baseline + three-way differential helper wrapping idor::{normalize,similarity}, fixture-tested  — PASS
- `differential::{is_stable, three_way_differential, normalized}` reuse `idor::normalize` +
  `idor::similarity` (widened `pub(crate)`).
- `differential::tests`: `stable_endpoint_is_stable`, `non_deterministic_endpoint_is_not_stable` (C2:
  unstable → no differential), `boolean_controllable_fires`, `no_control_does_not_fire`,
  `normalized_reuses_idor_normalizer`. All PASS. Ready for P43 to compose.

## SC8 — local cfg-coverage gate passes + net-free fixture scaffold  — PASS
- `tests/inject_cfg_coverage.rs` (ungated → runs on default `cargo test`):
  `default_rlib_has_no_inject_only_symbols` builds the default rlib + `nm`s it, asserting the
  distinctive inject-only symbols (`FamilyCoverage`/`FamilyBudgets`/`ReservedInjectDetector`/
  `reserved_detectors`/`three_way_differential`/`family_coverage`) are ABSENT; sanity-checks
  `run_scan` IS present (non-vacuous). `negative_control_inject_rlib_contains_inject_symbols` builds
  `--features inject` and asserts they ARE present (proves the gate fires on a leak). Both PASS.
- Net-free fixture scaffold: `tests/inject_scaffold.rs` (`inject_scan_config` + in-process
  `FixtureServer`) — reusable by 41–44.

## SC9 — 7 reserved detector names inject-gated + --scan-selectable; scan policy documented; banned-dep matrix on inject graphs PASS  — PASS
- `reserved::reserved_detectors()` → 7 `ReservedInjectDetector`s (`ssti,cmdi,open-redirect,
  path-traversal,sqli,nosqli,host-injection`); registered in `main.rs` under `#[cfg(feature="inject")]`
  before `filter_by_names` → `--scan ssti,…` selectable. `reserved::tests::seven_families_reserved_in_order`
  PASS. Scan policy = **default-on-`inject`** (documented, `decision{v7-scan-policy}`).
- BUILD-13: `banned_dep_gate::build13_inject_graph_carries_no_banned_dependency_class` +
  `…inject_proto…` — `*-sys`/`native-tls`/`aws-lc-sys`/`openssl-sys`/redb/browser ABSENT in both
  `--features inject` and `--features inject,proto` graphs; inject adds no crate. `--test
  banned_dep_gate` → **5 passed / 0 failed** (incl. the redb-via-persist non-vacuous negative control).

## Cross-cutting
- Tests: default **346/0**, `--features inject` **362/0**, `--features inject,proto-graphql,
  proto-openapi,proto-ws` **408/0**. `--features inject,proto` bare umbrella BUILDS; the single
  failing test there (`honesty_string_discipline_across_all_formats`) fails IDENTICALLY under
  `--features proto` with ZERO v7 code (bare umbrella → no adapter → all-`Unavailable` table) — a
  pre-existing test-config artifact, not a v7 regression.
- clippy: my v7 code is clean. The two warnings under `--features inject,proto` (`sarif.rs:171`
  manual_contains; `adapter_capability_table` vec_init_then_push) are BOTH pre-existing (fire under
  bare `--features proto` without inject).
- Byte-unchanged default (local): tree md5 identical + inject adds no crate + cfg-coverage gate green
  + 342 pre-existing default tests still pass. CI-only: binary-hash/`ldd`/reproducible-release.
