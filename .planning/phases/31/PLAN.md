# Phase 31 — PLAN (Honest output, safety spec & determinism)

## Design decisions (settled by the LOCKED contract)

- **D1 — coverage threading:** add `coverage: Vec<RelationCoverage>` to `ScanReport`
  (`#[serde(default, skip_serializing_if = "Vec::is_empty")]` — back-compat: xss-only / pre-v5 output
  byte-identical). `run_scan` collects `registry.detectors.iter().flat_map(|d| d.coverage())`. A new
  `Detector::coverage(&self) -> Vec<RelationCoverage>` trait method **defaults to empty**; `IdorDetector`
  overrides → `self.coverage_status()`. So the 8 rows appear whenever the IDOR detector runs; a
  `--scan xss` run honestly omits them.
- **D2 — output serde without perturbing persist:** implement `Serialize`/`Deserialize` for
  `RelationCoverage` **manually**, mapping `class`/`status` through stable snake_case labels
  (`RelationClass::as_str`/`from_wire`, `CoverageStatus::as_str`/`from_wire`). This keeps
  `RelationClass`'s `#[cfg_attr(feature="persist", …)]` serde exactly as shipped (RT:MINOR-6 / STATE-04
  default-graph invariant untouched) while giving output clean, machine-stable labels
  (`cross_tenant`/`v5_not_assessed`) consistent with `finding.kind` casing.
- **D3 — SARIF encoding:** coverage as a run-level property bag `runs[0].properties["evocrawl/coverage"]`
  = `[{relation,status,note}, …]`. A `properties` member on any SARIF object is a freeform PropertyBag —
  2.1.0-valid (existing `sarif_valid_structure`/`$schema` test path still holds). Findings render
  unchanged via kind-keyed `rule_for`/`result_for`.
- **D4 — NDJSON:** `ScanReport::write_ndjson` = surface records (existing) + `kind:"finding"` records
  (moved out of main.rs) + one `kind:"coverage"` record per row `{relation,status,note}`. main.rs scan
  NDJSON path calls this one method (single source of truth, testable).
- **D5 — send-monopoly fireable detect scan:** rewrite `review03_send_monopoly_no_direct_reqwest_in_detect`
  to recurse `src/detect/**`; for `harness.rs` extract ONLY the `#[cfg(feature="test-bypass")]`
  `_bypass_direct_send` control lines (all other harness reqwest is the sanctioned sender → ignored);
  for every other detect file any reqwest/`.send(`/`.execute(` = real violation. `violations = real`;
  under `cfg!(feature="test-bypass")` also count the control ⇒ FAIL (fires). Assert the control exists
  (so the test can fire). Mirrors `evo_send_monopoly_*`.
- **D6 — isolation:** net-free API-level tests. For each new relation identity (built with a tenant-B
  seed origin), assert `id.auth_ctx.state_for(&foreign_url) == "unauthenticated"` and
  `id.auth_ctx.state_for(&same_origin_url)` is the mechanism label; and directly assert
  `OriginScopedJar::new(jar, AuthScope::new(&tenantB)).cookies(&tenantA_url).is_none()`.
- **D7 — determinism:** existing suite already covers control-state / revision / drift / each oracle.
  Only NEW ordered path = coverage rendering; add a determinism assertion (two renders byte-identical,
  8 rows in fixed order) in the OUT-08 test file. No duplicate `determinism_v5.rs`.

## Build sequence

1. `src/detect/relation.rs` — `RelationClass::as_str`/`from_wire`, `CoverageStatus::as_str`/`from_wire`,
   manual `Serialize`/`Deserialize` for `RelationCoverage`. In-module unit test for label round-trip.
2. `src/detect/mod.rs` — `use relation::RelationCoverage`; add `coverage` field to `ScanReport`;
   `Detector::coverage` default; `run_scan` collects coverage; `ScanReport::write_ndjson<W>`.
3. `src/detect/idor.rs` — `impl Detector for IdorDetector { fn coverage(&self) { self.coverage_status() } }`
   (add to the existing impl).
4. `src/detect/sarif.rs` — coverage property bag on the run; helper `coverage_bag`.
5. `src/main.rs` — NDJSON scan path → `report.write_ndjson(&mut out)`.
6. Tests:
   - `tests/sarif_export.rs` — update 2 helper struct-literals (+`coverage`); SARIF coverage-bag tests
     (8 rows, labels, Privileged/Delegated=v5-not-assessed, capability-unavailable present) + new
     finding-kind rendering (security_boundary_violation_validated High CWE-639; BFLA
     suspicious_access_differential CWE-285).
   - `tests/output_coverage.rs` **new** — JSON + NDJSON coverage rendering (exactly 8 rows, labels,
     capability-unavailable not omitted, deterministic order) end-to-end through a real IDOR-registered
     `run_scan` on a net-free fixture.
   - `tests/sec_regression.rs` — rewrite `review03` to fireable+recursive; add SEC-06 isolation tests
     (state_for off-origin + OriginScopedJar cookie leak impossible) for the 5 new identities.
7. Verify: `cargo build`; `cargo test`; `cargo test --features persist`; `cargo test --features
   test-bypass sec_regression` (neg control FIRES); `cargo tree` diff; banned-dep-gate; clippy delta;
   SARIF 2.1.0 validity via existing test path.

## Acceptance
Every item in the ticket's Acceptance block; real `test result:` lines pasted into VERIFICATION.md;
BUILD-10 coverage matrix + honest smtc-spec note in VERIFICATION.md.
