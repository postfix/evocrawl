---
author: architect
responsible: architect
phase: 111
status: ready_for_planning
parent_artifacts: [.planning/ROADMAP.md, .planning/REQUIREMENTS.md, .planning/STATE.md, .planning/phases/107/CONTEXT.md, .planning/phases/107/SUMMARY.md, .planning/phases/108/CONTEXT.md, .planning/phases/108/SUMMARY.md, .planning/phases/109/CONTEXT.md, .planning/phases/109/SUMMARY.md, .planning/phases/110/CONTEXT.md, .planning/phases/110/SUMMARY.md, .planning/research/v19-oracle.md, .planning/research/v19-pitfalls.md, .planning/research/v19-technique.md]
requirements: [OUT-21, SEC-20, BUILD-35, BUILD-36]
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
---

# Phase 111 — Context (Honest output, determinism, comprehensive E2E witness, release)

## Phase boundary

The final v19.0 phase. P107 laid the opt-in quarantined gene-source + `Guessed` carrier + gates;
P108 shipped the REST calibrated-differential oracle (quarantine LIFTS on a Confirmed witness); P109
lifted GraphQL field discovery to `Confirmed` (04a) + built the missing arg-rendering (04b); P110
closed the cooperative loop (`w_novel_ops` rewards `confirmed_undoc_ops`; confirmed ops fold back
`Guessed`-tagged). P111 makes the whole capability **honest, provable end-to-end, and shippable**:

- **OUT-21 (output honesty):** the discovered undocumented surface + its evidence-status +
  `Guessed` provenance round-trip across JSON / NDJSON / SARIF 2.1.0 (surface facts, never SARIF
  results), and the `discovery_coverage` table carries an EXPLICIT per-family ceiling statement that
  reflects the HONEST shipped ceilings (not the aspirational roadmap text).
- **BUILD-36 (comprehensive E2E witness):** a NEW `tests/discover_undocumented.rs` drives the WHOLE
  loop through the PRODUCTION adapters over the real `*_metered` doors — discovery-ON reaches an
  undocumented op C + an undocumented GraphQL field `Confirmed`, discovery-OFF does not (attributable
  ablation), the FULL firing-control set stays honest, budget is bounded, and a fixed seed re-runs
  byte-identically.
- **SEC-20 / BUILD-35 final:** re-assert send-monopoly + no-new-egress + scope/SSRF (firing under
  `test-bypass`), the DEFAULT dep-graph sha, nm cfg-coverage, and the banned-dep gate.
- **Release:** musl static-PIE (default + `discover`) ldd-clean; clippy 0 new; README +
  docs/ARCHITECTURE refreshed.

**OUT of this phase (non-goals):** the independent SECURITY-REVIEW-v19.md and the MILESTONE-AUDIT-v19.md
are milestone-CLOSE steps owned by the driver, NOT this phase. No new capability code (the oracles +
fitness + fold-back are done P108-110); P111 adds only the ceiling-statement rows, the round-trip +
comprehensive-E2E tests, the docs, and the release build.

## The Hoare {P}{S}{Q} contract

- **{P} Precondition (holds on disk — verified).**
  - All four capability phases SHIPPED: the REST oracle (`undoc_oracle_confirm`), the GraphQL oracle
    (`undoc_graphql_oracle_confirm`), the `w_novel_ops` reward, and the `Guessed`-tagged fold-back are
    live and gated `#[cfg(feature="discover")]`. A Confirmed guessed op is minted by the oracle as
    `RecoveredOperation{ provenance: Guessed, evidence: [GUESSED_EVIDENCE_TAG, …], evidence_status:
    Confirmed }` and folds into `recovered_ops_detail` → `report.discovered_operations`.
  - The output path already round-trips discovery surface: `RecoveredOperation` carries
    `#[cfg(discover)] provenance` + `evidence_status` (both `#[serde(default)]`);
    `report.discovered_operations` / `report.discovery_coverage` render in JSON (serde), NDJSON
    (`ScanReport::write_ndjson`, `kind:"discovered_operation"` / `"discovery_coverage"`), and SARIF
    (`to_sarif` → `runs[0].properties["evocrawl/discovered_operations"]` / `"…/discovery_coverage"`).
    Discovered ops are SURFACE facts — they never enter the SARIF `results` array.
  - `evo::discovery_coverage_table()` (attached to `report.discovery_coverage` by `main` after
    `run_scan`) is the seam for the per-family ceiling statement — it did NOT yet carry undocumented
    rows.
  - DEFAULT dep-graph sha == `a7753795…`; `Cargo.lock`/`Cargo.toml` clean; the musl target
    `x86_64-unknown-linux-musl` IS installed on this host.

- **{S} Step (the P111 change).**
  1. **OUT-21 ceiling rows:** append undocumented per-family rows (`adapter == "undoc"`) to
     `discovery_coverage_table()` — `rest-op` / `rest-param` (`DiscoveryOnly`, calibration-GUARDED not
     FP-immune / selectively-reflecting-WAF caveat, ✎RT-m4), `rest-method` (`DiscoveryOnly`,
     405-vs-404 STATUS differential, honestly NOT an Allow-header enumeration — D108-METHOD),
     `graphql-field` (`DiscoveryOnly`, 04a type-error differential), `graphql-arg` (`Degraded`, 04b
     thin honesty), `graphql-mutation-subscription` (`PolicyBlocked` by construction), `provenance`
     (`DiscoveryOnly`, `Guessed` fold-back non-collision), `unconfirmed` (`NotObserved`, never
     `NotPresent`). All reuse the frozen §9.3 7-status lattice — ZERO new variant.
  2. **OUT-21 round-trip tests** (`tests/discover_output.rs`): a `Guessed`-provenance surface spanning
     evidence-status {Confirmed, Unconfirmed, PolicyBlocked} + the coverage table round-trip across
     the three formats; the ceiling statement is present + honest in all three; discovered ops are
     surface facts (SARIF `results` empty); zero-new-lattice assertion.
  3. **BUILD-36 comprehensive E2E** (`tests/discover_undocumented.rs`, NEW): production adapters over
     real metered doors; spec {A,B} + undoc C + undoc GraphQL field; ON vs OFF attributable ablation
     (isolating `w_novel_ops` from D110-DOUBLE-CREDIT); the full firing-control set; reserved-budget
     bounds + detect-budget-untouched; fixed-seed byte-identical re-run; the REAL produced surface
     round-trips (OUT-21 over executor output).
  4. **Re-assert gates** (SEC-20/BUILD-35 final): dep-graph sha, Cargo clean, both builds,
     cfg-coverage, sec_regression GREEN + FIRING under `test-bypass`, banned-dep, prior phases,
     clippy, full suites.
  5. **Release + docs:** musl static-PIE (default + `discover`) ldd-clean; README + docs/ARCHITECTURE
     v19 undocumented-discovery section (opt-in, scope, consent/RoE, honest per-family ceiling).

- **{Q} Postcondition (the acceptance the verifier checks against code REALITY).**
  1. **OUT-21:** the Guessed surface + its `Confirmed`/`Unconfirmed`(→`NotObserved`)/`Degraded`/
     `PolicyBlocked` status round-trip JSON/NDJSON/SARIF; discovered ops are never SARIF results; the
     per-family ceiling statement is present + HONEST (D108-METHOD status-diff not Allow-header;
     calibration-guarded-not-immune WAF caveat); ZERO new lattice variant.
  2. **BUILD-36:** `tests/discover_undocumented.rs` GREEN — production adapters over real metered
     doors; ON reaches C + field Confirmed, OFF does not (attributable ablation, w_novel_ops isolated
     from the double-credit); full firing controls all `Unconfirmed`/`Degraded`; reserved-budget +
     detect-budget-untouched asserted; fixed-seed byte-identical.
  3. **SEC-20/BUILD-35 final:** send-monopoly GREEN + FIRING under `test-bypass`; dep-graph sha ==
     `a7753795…`; nm cfg-coverage zero leak; banned-dep PASS default + discover.
  4. **Release:** musl static-PIE (default + discover) ldd-clean; clippy 0 new; README +
     docs/ARCHITECTURE refreshed.
  5. All invariant gates GREEN; both full suites 0 failures; prior phases unregressed.

## The honesty-ceiling obligation (load-bearing — the whole point of OUT-21)

The per-family ceiling statement MUST state the SHIPPED ceiling, not the roadmap's aspirational text:

- **D108-METHOD (driver-accepted deviation, carried from P108).** The roadmap P108-crit-2 / P111-crit-1
  text says "method via 405/`Allow`". The SHIPPED witness is the **405-vs-404 STATUS differential**,
  NOT an `Allow`-header enumeration — the shipped observation retains no headers (`retain_headers`
  excludes `Allow`); the metered doors are GET-only. The ceiling row states the STATUS differential
  truthfully and honestly defers the Allow-header alternative. Claiming Allow-header would be a
  fabrication.
- **✎RT-m4 (calibration-GUARDED, not FP-immune).** The REST op/param ceiling is guarded by the
  calibrated differential but is NOT immune to an adversarial *selectively-reflecting WAF*, which can
  force a low-probability false `Confirmed` — inherent to any black-box oracle. The ceiling row
  carries this residual caveat.
- **D110-DOUBLE-CREDIT (carried from P110).** A confirmed undocumented op additively credits BOTH
  `w_discover` (via `calibrated_ops`) AND `w_novel_ops` (via `confirmed_undoc_ops`). The BUILD-36
  ablation MUST isolate the `w_novel_ops` marginal contribution (= `confirmed_undoc_ops *
  w_novel_ops`) rather than attributing the full run advantage to it.

## Records

- **D111-CEILING-CARRIER:** the per-family ceiling statement rides `discovery_coverage_table()` as
  `AdapterCapability` rows (`adapter == "undoc"`), reusing the frozen §9.3 `CapabilityStatus`
  7-lattice verbatim (`DiscoveryOnly`/`Degraded`/`PolicyBlocked`/`NotObserved`) — ZERO new variant.
  They render across JSON/NDJSON/SARIF via the existing `report.discovery_coverage` plumbing (no new
  output field, no new NAMED discover-gated symbol ⇒ no new `DISCOVER_MARKERS`, cfg-coverage stays
  non-vacuous + GREEN).
- **D111-E2E-INPUT:** the BUILD-36 E2E drives hand-crafted guessed genes at KNOWN target paths
  (like the shipped P110 witness) so the assertions are deterministic; the ADAPTERS
  (`OpenApiAdapter`/`GraphQlAdapter`), the reserved metered DOORS, and the ORACLE are all PRODUCTION —
  the gene is only the input. This is the faithful reading of "driven through the production adapters
  over the real `*_metered` doors" and mirrors the shipped `discover_witness`/`discover_novel_fitness`
  pattern.
- **CARRY-FORWARD to milestone-close (driver):** D108-METHOD (405-vs-404 status, not Allow) + the
  calibration-guarded-not-immune WAF residual are now stated in output + docs; the driver's
  SECURITY-REVIEW-v19 / MILESTONE-AUDIT-v19 should confirm them.

## Fork check

NO unresolved design fork. The ceiling carrier, the E2E input shape, and the honesty carries are
derived from the shipped seams + the locked ✎RT-m4 / D108-METHOD / D110-DOUBLE-CREDIT decisions.
`design_fork: false`.
