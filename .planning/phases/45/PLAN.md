---
author: Phase45Runner
responsible: Phase45Runner
phase: 45
milestone: v7.0
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
parent_artifacts:
  - .planning/phases/45/CONTEXT.md
---

# Phase 45 — PLAN (Honest output, determinism & close — BUILD deliverables)

## Grounded centerpiece symbols (read at HEAD)

- `src/detect/mod.rs` — `ScanReport{ #[cfg(inject)] family_coverage: Vec<FamilyCoverage> }`
  (serde-default/skip-if-empty), `run_scan` builds `family_coverage` from
  `registry.detectors.flat_map(|d| d.family_coverage())`; `write_ndjson` emits `kind:"family_coverage"`
  (inject-gated).
- `src/detect/sarif.rs` — `to_sarif` builds `runs[0].properties` from `coverage` + (proto)
  `adapter_capabilities`; `rule_for(f)` auto-derives a rule from `f.kind` + `cwe_help_uri(f.cwe)`.
  **No `family_coverage` rendering** → the SC1 gap.
- `src/detect/inject/synth.rs` — `protocol_plane_coverage() -> Vec<FamilyCoverage>`
  (`proto` ⇒ NotObserved/PolicyBlocked planes; `not(proto)` ⇒ 4 `Unavailable` planes). Unwired.
- `src/detect/inject/coverage.rs` — `FamilyCoverage{family,status,note}` + manual snake_case serde.
- `src/capability.rs` — `CapabilityStatus` 7-status lattice + `as_str` wire labels.
- `tests/banned_dep_gate.rs` — `build13_inject_*` assert no banned class in both inject graphs.
- `tests/protocol_output.rs` — `honesty_string_discipline_across_all_formats` (the bare-proto fix).

## Steps

### 1. SC1 — SARIF renders the family-coverage table
`to_sarif`: after the `#[cfg(proto)] adapter_capabilities` property block, add an
`#[cfg(feature="inject")]` block inserting `props["evocrawl/family_coverage"] = json!(report.family_coverage)`
when non-empty. Skip-if-empty ⇒ SARIF for a non-inject/empty report is byte-identical. JSON
(serde-flatten) + NDJSON (`kind:"family_coverage"`) already render.

### 2. SC2 — thread the protocol planes into output
`run_scan`: make the `#[cfg(inject)] family_coverage` a block — collect the detector rows, then
`fc.extend(self::inject::synth::protocol_plane_coverage())`. Under `not(proto)` the 4 planes are
`Unavailable`; under `proto` they are NotObserved/PolicyBlocked. Detector-level `family_coverage()`
tests (single-detector) are unaffected (they never read the ScanReport field).

### 3. bare-proto honesty fix
`tests/protocol_output.rs::honesty_string_discipline_across_all_formats`: replace the
`json.contains("supported")` assertion with "any honest §9.3 wire label renders" (the 7 lattice
labels). Keeps the `not_present`/`clean` forbidden-label checks; passes bare `proto` (all-Unavailable)
AND adapter builds.

### 4. SC1/SC2 format-rendering test — `tests/inject_output.rs` (new, `#![cfg(feature="inject")]`)
- `family_coverage_table_renders_in_every_format`: a synthetic `ScanReport` with all 7 family rows
  (varied honest statuses incl. a `NotObserved` never-fired family) → assert the table renders in
  JSON / NDJSON (7 `kind:"family_coverage"` records) / SARIF (`evocrawl/family_coverage` array), the
  `not_observed` row present in every format, and no format leaks `not_present`/`clean`.
- `sarif_auto_derives_a_rule_per_family_kind_including_host_and_header`: findings for all 8 v7 kinds
  → assert `rule_for` emits a rule per kind with its CWE `helpUri`, and BOTH host-injection/644 +
  header-injection/113 explicitly.
- `run_scan_threads_protocol_planes_rendered_in_every_format` (tokio): register the 7 real detectors,
  `run_scan` over an empty surface → all 7 families present (NotObserved) + the 4 planes; under
  `not(proto)` each plane `Unavailable` (never NotObserved), rendered in every format; under `proto`
  the planes are reachable (not Unavailable).

### 5. SC3/SC4/SC5 — verify (no new code beyond the above)
- SC3: `cargo test --features inject,test-bypass --test sec_regression review03_send_monopoly` MUST
  FAIL (control fires); MUST PASS on plain `--features inject`.
- SC4: in-env `cargo tree -e no-dev` before==after; `--features inject` 0 new crates; cfg-coverage
  gate green (`tests/inject_cfg_coverage.rs`, runs on default); default `cargo test` == 346/0.
- SC5: `build13_inject_*` green (both graphs, no banned class); net-free determinism suites
  (`inject_reflection`/`inject_traversal_redirect`/`inject_differential`/`inject_header_host` — each
  a per-family firing negative control) green.

### 6. SC6 — docs refresh
- `README.md`: features bullet + `## Injection oracles (v7, inject)` section (7 `--scan` names, kinds,
  CWEs, honest coverage) + `inject` in the feature-flags block.
- `docs/BUILD.md`: `inject` feature-matrix row + `## v7 surface` section (build/test commands, kinds,
  determinism, byte-unchanged proof).
- `docs/ARCHITECTURE.md`: `## v7.0 — Injection oracle suite` section + `inject` feature-flags row.
- `tests/docs_guard.rs` MUST stay green (no banned grey-box figures).

### 7. Gate + commit
Run default / inject / inject,proto / bare-proto full suites + clippy; `./anvil ledger validate
.planning/`; `git add -A && git commit -m "feat(45): honest v7 output, determinism, banned-dep matrix + docs"`.

## Records

```yaml
decision:
  record_author: engineer
  accountable_owner: architect
  id: D45-1
  subject_ref: tests/protocol_output.rs::honesty_string_discipline_across_all_formats
  statement: resolve the pre-existing bare-`--features proto` honesty test by fixing the over-strict assertion
  author: engineer
  chosen: replace `json.contains("supported")` with "any of the 7 §9.3 CapabilityStatus wire labels renders"; keep the not_present/clean forbidden-label checks
  why: the bare `proto` umbrella compiles no adapter, so its all-`Unavailable` capability table is honest but has no `supported` row; the discipline under test is "honest labels present, forbidden labels absent" — asserting a SPECIFIC label over-constrains. Fix is small + default-neutral (test is proto-gated) and makes default/inject/inject,proto/proto all green
  status: locked
  dependency_scope: local_only
  rejected_alternatives:
    - alternative: document it as a known pre-existing bare-umbrella artifact, leave failing
      reason: P45 is the output-honesty phase; a 1-assertion fix that preserves the test's intent is strictly better than a carried red test
    - alternative: gate the `supported` assertion behind any(proto-openapi,proto-graphql,proto-ws)
      reason: works but is narrower and less honest than asserting the general "honest label renders" property
```

```yaml
decision:
  record_author: engineer
  accountable_owner: architect
  id: D45-2
  subject_ref: src/detect/mod.rs::run_scan
  statement: the protocol injection planes are appended to family_coverage in run_scan (inject-gated), not in main.rs
  author: engineer
  chosen: run_scan extends family_coverage with synth::protocol_plane_coverage() so every inject scan (binary AND tests) renders the planes consistently
  why: protocol_plane_coverage() is a pure arg-free fn; threading it in run_scan makes the no-proto Unavailable planes directly testable end-to-end (unlike adapter_capabilities, which needs the protocol registry and is set in main). Skip-if-empty + inject-gating keeps default output byte-identical
  status: locked
  dependency_scope: local_only
```
