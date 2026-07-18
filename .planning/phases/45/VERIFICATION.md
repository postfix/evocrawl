---
author: Phase45Runner
responsible: Phase45Runner
phase: 45
milestone: v7.0
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
verdict: passed
parent_artifacts:
  - .planning/phases/45/CONTEXT.md
  - .planning/phases/45/PLAN.md
---

# Phase 45 — VERIFICATION (Honest output, determinism & close — BUILD deliverables)

## Success criteria → evidence

| SC | Criterion | Evidence | Verdict |
|---|---|---|---|
| **1** | OUT-10: v7 findings + per-family coverage across JSON/NDJSON/SARIF; never-fired family present; `NotObserved`/`Unavailable` never omitted; BOTH host/644 + header/113 rules render | `tests/inject_output.rs::family_coverage_table_renders_in_every_format` + `::sarif_auto_derives_a_rule_per_family_kind_including_host_and_header` PASS (`--features inject` + `inject,proto`). SARIF now renders `runs[0].properties["evocrawl/family_coverage"]` (`src/detect/sarif.rs`, inject-gated skip-if-empty); JSON via serde-flatten; NDJSON `kind:"family_coverage"`. `not_observed` (nosqli never-fired) present in all 3 formats; no `not_present`/`clean` leak. host-injection→644 + header-injection→113 helpUris asserted explicitly | PASS |
| **2** | [RT:M5]: no-`proto` build renders JSON-body/REST/GraphQL/WS planes `Unavailable`, never `NotObserved`, never omitted | `tests/inject_output.rs::run_scan_threads_protocol_planes_rendered_in_every_format` PASS. `run_scan` appends `synth::protocol_plane_coverage()` (inject-gated); under `not(proto)` the 4 planes are `Unavailable` (asserted per-plane + `"unavailable"` label in NDJSON), rendered in JSON/NDJSON/SARIF; under `proto` reachable (not Unavailable) — the `#[cfg]` branches assert both | PASS |
| **3** | SEC-08: oracle egress read-safe + origin-scoped + send-monopoly-gated; firing negative control on a direct-send/destructive probe | `review03_send_monopoly_no_direct_reqwest_in_detect` PASS on `--features inject`; **FAILS** (control fires) under `--features inject,test-bypass` (recursive over `src/detect/**` incl. all 7 oracles; `harness.rs::_bypass_direct_send`). Oracles introduce zero new `reqwest`/`.send(` tokens (P41–44). Read-safe: no destructive/mutating payloads (writes stay destructive-gated); NoSQLi JSON arm rides method-gated `inject_json` | PASS |
| **4** | [RT:B1]: local byte-unchanged — `cargo tree -e no-dev` unchanged + 0 crates + cfg-coverage gate + unchanged-default behavior | in-env `cargo tree -e no-dev -p evocrawl` md5 **`b10746852d4a4d78f6d0b3c129c0757c`** (692 lines) IDENTICAL before==after v7 edits; `--features inject` adds 0 crates; `tests/inject_cfg_coverage.rs` 2/2 PASS (default rlib has no inject-only symbols, control fires); default `cargo test` **346/0** (unchanged from HEAD). All v7 output edits (`sarif.rs`/`mod.rs`) `#[cfg(feature="inject")]`-gated + skip-if-empty. Binary-hash/`ldd`/reproducible-release = CI-only (carried caveat) | PASS |
| **5** | BUILD-14: banned-dep matrix `*-sys`/`native-tls`/`aws-lc-sys` absent in BOTH `--features inject` and `inject,proto`; net-free deterministic suite + per-family firing negative control green | `build13_inject_graph_carries_no_banned_dependency_class` + `build13_inject_proto_graph_carries_no_banned_dependency_class` PASS (both graphs clean; inject adds 0 crates). Net-free deterministic suites green: `inject_reflection` (SSTI/cmdi neg-controls), `inject_traversal_redirect`, `inject_differential` (H2/C2 neg-controls), `inject_header_host`, `inject_output` — all seeded/in-process, no network | PASS |
| **6** | [RT:m4]: docs refreshed — `inject` flag, 7 `--scan` names, new kinds/CWEs | `README.md` (features bullet + `## Injection oracles (v7, inject)` section w/ 7-name/kind/CWE table + `inject` in feature-flags block), `docs/BUILD.md` (feature-matrix row + `## v7 surface` section), `docs/ARCHITECTURE.md` (`## v7.0` section + feature-flags row). `tests/docs_guard.rs` 2/2 PASS (no banned grey-box figures) | PASS |
| bare-proto honesty | resolve the pre-existing `honesty_string_discipline_across_all_formats` failure; all builds green | **Fixed** (D45-1): the over-strict `json.contains("supported")` → "any of the 7 §9.3 wire labels renders" (forbidden-label checks kept). `cargo test --features proto` **359/0**; `--features inject,proto` **437/0** (was 1 failing). | PASS |

## Test results (authoritative — `cargo test`)

| Build | Result |
|---|---|
| default (`cargo test`) | **346 passed / 0 failed** (unchanged from HEAD `0a1963b`) |
| `--features inject` | **422 passed / 0 failed** (+3 new `inject_output` tests over P44's 419) |
| `--features inject,proto` (bare umbrella) | **437 passed / 0 failed** (bare-proto honesty test now green) |
| `--features proto` (bare) | **359 passed / 0 failed** (honesty fix) |
| `--features inject,proto-graphql,proto-openapi,proto-ws` (realistic) | **469 passed / 0 failed** |
| `--features inject,test-bypass --test sec_regression review03_send_monopoly` | **FAILS** (SEC-08 control fires — expected/fireable) |
| clippy `--features inject` (lib) | clean on v7 code (only the pre-existing `sarif.rs:171` warning remains; `inject_output` clean) |

## Byte-unchanged-default proof (local)
- in-env `cargo tree -e no-dev -p evocrawl` md5 `b10746852d4a4d78f6d0b3c129c0757c` (692 lines) — identical before/after (invariant = in-env before==after; absolute hash is toolchain-dependent).
- `--features inject` adds ZERO crates.
- cfg-coverage gate green (2/2): default rlib has no inject-only symbols; negative control fires.
- default suite 346/0 + default output byte-identical (every v7 field serde-default/skip-if-empty + `#[cfg(feature="inject")]`-gated).
- CI-only (carried caveat): musl binary-hash / `ldd` / reproducible-release.

## Notes for the milestone close (driver: SC7)
- **Security review (security-engineer):** SEC-08 egress model unchanged — one gated chokepoint, no
  new send tokens, read-safe only, no blind/OOB. The firing negative control (`review03` under
  `test-bypass`) is the SEC-08 evidence. Output edits (`sarif.rs`/`mod.rs`) are pure serialization,
  no egress.
- **MILESTONE-AUDIT (architect):** seven honest in-band oracles ship; byte-unchanged default proven
  locally; no blind/OOB; no destructive payloads. Two records locked here (D45-1 honesty fix, D45-2
  plane wiring). `./anvil ledger validate` was NOT runnable in this repo (the planning sidecar is
  absent; the `anvil` on PATH is Foundry/Ethereum) — records were authored to the RECORDS.md schema;
  validate at close if the sidecar is provisioned.
