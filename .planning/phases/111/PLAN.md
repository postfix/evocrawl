---
author: architect
responsible: engineer
phase: 111
status: ready_for_execution
requirements: [OUT-21, SEC-20, BUILD-35, BUILD-36]
---

# Phase 111 — Plan (Honest output, determinism, comprehensive E2E witness, release)

Grounded against REAL code (file:line confirmed before editing). No new capability code — P111 adds
the per-family ceiling rows, the OUT-21 round-trip + BUILD-36 comprehensive E2E tests, the docs, and
the release build. All new lines are `#[cfg(feature="discover")]` (or in `#![cfg(feature="discover")]`
test files) ⇒ default build byte-unchanged.

## Real seams (confirmed)

- **Output path.** `src/detect/mod.rs` `ScanReport` carries `#[cfg(discover)] discovered_operations:
  Vec<RecoveredOperation>` + `discovery_coverage: Vec<AdapterCapability>` (both `#[serde(default,
  skip_serializing_if="Vec::is_empty")]`). `write_ndjson` emits `kind:"discovered_operation"` /
  `"discovery_coverage"` records (mod.rs:381-413). `to_sarif` emits
  `runs[0].properties["evocrawl/discovered_operations"]` / `"…/discovery_coverage"` PropertyBags,
  discover-gated, added only when non-empty (sarif.rs:252-272). Discovered ops NEVER enter the SARIF
  `results` array (results = findings + taint only). `main.rs:1271` sets
  `report.discovery_coverage = evo::discovery_coverage_table()`.
- **Lattice (frozen).** `src/capability.rs` `CapabilityStatus` = {Supported, DiscoveryOnly, Degraded,
  PolicyBlocked, Unavailable, NotObserved, Unassessed} with `as_str`/`from_wire`. `src/protocol/mod.rs`
  `DiscoveryEvidence` = {Confirmed, Probed, Inferred, Unconfirmed, PolicyBlocked, Unavailable};
  `DiscoveryProvenance::Guessed` (a `#[cfg(discover)]` VALUE) added at P107. RecoveredOperation carries
  `provenance` + `evidence_status` (mod.rs:219-256).
- **Ceiling seam.** `src/evo/discover.rs::discovery_coverage_table()` (~2019) builds the
  `AdapterCapability` vec (openapi/graphql/websocket/soap/asyncapi/grpcweb rows). This is where the
  undocumented ceiling rows go.
- **E2E infra.** `tests/common/mod.rs` `FixtureServer` (raw-tokio, `register`/`register_fallback`);
  `tests/discover_novel_fitness.rs` is the shipped template (production `OpenApiAdapter` +
  `GraphQlAdapter` on `DefaultExecutor`, reserved `DiscoveryBudget`, `evaluate` →
  `SequenceOutcome{confirmed_undoc_ops, novel_undoc_ops, calibrated_ops}`, `recovered_operations()`,
  `fold_ops_into_surface`). `tests/discover_output.rs` is the shipped OUT-16 round-trip home.
- **Gates.** `tests/discover_cfg_coverage.rs` (nm), `tests/sec_regression.rs` (send-monopoly, fires
  under `test-bypass`), `tests/banned_dep_gate.rs`, `banned_dep_gate.rs:397` pins the DEFAULT
  `cargo tree -e no-dev` sha `a7753795…`.

## Steps

1. **OUT-21 ceiling rows** — `src/evo/discover.rs::discovery_coverage_table()`: append 8 `Cap::new(
   "undoc", …)` rows using existing `CapabilityStatus` variants only. `rest-op`/`rest-param`
   (`DiscoveryOnly`) carry the calibration-GUARDED-not-FP-immune / selectively-reflecting-WAF caveat
   (✎RT-m4). `rest-method` (`DiscoveryOnly`) states the 405-vs-404 STATUS differential + explicitly
   NOT an Allow-header enumeration (retain_headers excludes Allow — D108-METHOD). `graphql-field`
   (`DiscoveryOnly`) cites 04a. `graphql-arg` (`Degraded`) the 04b thin honesty. `graphql-mutation-
   subscription` (`PolicyBlocked`) by construction. `provenance` (`DiscoveryOnly`) the Guessed
   fold-back non-collision. `unconfirmed` (`NotObserved`, never NotPresent).
2. **OUT-21 round-trip tests** — `tests/discover_output.rs`: `undoc_discovery_report()` builds a
   `Guessed`-provenance surface (evidence-status Confirmed/Unconfirmed/PolicyBlocked) + the coverage
   table. Tests: (a) full JSON/NDJSON/SARIF round-trip preserving Guessed + statuses, SARIF results
   empty; (b) the undoc ceiling statement present + honest (D108-METHOD, ✎RT-m4, 04a, 04b Degraded,
   mutation/subscription PolicyBlocked) in all three formats; (c) zero-new-lattice assertion. Import
   `GUESSED_EVIDENCE_TAG`.
3. **BUILD-36 comprehensive E2E** — NEW `tests/discover_undocumented.rs` (`#![cfg(feature="discover")]`),
   modeled on `discover_novel_fitness.rs`: production adapters over real metered doors; fixture serving
   spec {/api/a,/api/b} + undoc C(/api/secret) + undoc GraphQL field(adminUsers). Tests:
   ON-reaches-C+field / OFF-does-not; w_novel_ops ablation isolating D110-DOUBLE-CREDIT; the four
   firing controls (soft-404-everything, blanket-echo param, known-absent field, suggestions-disabled);
   reserved-budget-bounds + detect-budget-untouched; fixed-seed byte-identical; produced-surface
   OUT-21 round-trip.
4. **Re-run gates** (cargo authoritative) — dep-graph sha, git clean, both builds, cfg-coverage,
   sec_regression (GREEN) + `discover,test-bypass` (controls FIRE), banned-dep, prior phases, clippy,
   full suites.
5. **Release + docs** — `cargo build --release --target x86_64-unknown-linux-musl` default +
   `--features discover`; `file`/`ldd` ldd-clean check. README + docs/ARCHITECTURE v19 section.
6. **Independent verification** — a separate OMP `task` reviewer re-runs every gate, confirms the E2E
   drives production adapters over real doors (not a mock), the ceiling is honest, zero new lattice
   variant; author VERIFICATION.md.

## Risks / mitigations

- **Ceiling dishonesty** — the load-bearing risk. Mitigation: the ceiling text is asserted honest by a
  dedicated test (`undoc_per_family_ceiling_statement_is_present_and_honest`) + the independent
  verifier's adversarial hunt.
- **Default drift** — all new lines discover-gated / in discover-only test files. Mitigation:
  dep-graph sha + cfg-coverage gates.
- **Vacuous E2E (mock)** — mitigation: the E2E registers the PRODUCTION adapters + asserts on
  executor-produced `recovered_operations()`, and the verifier hunts for stubs.
- **musl absent** — the target IS installed here; if a future host lacks it, the reproducible-hash leg
  is the documented CI-only carried caveat.
