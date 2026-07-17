# Phase 31 — VERIFICATION (Honest output, safety spec & determinism)

**Verdict:** PASS · **Requirements:** OUT-08, SEC-06, BUILD-10 (all MET) · **SC:** 1–4 (all MET)

## Acceptance evidence (REAL output)

### Build + full suites
```
$ cargo build -p evocrawl                      → Finished (clean)
$ cargo build -p evocrawl --features persist   → Finished (clean)

$ cargo test            → 341 passed; 0 failed   (HEAD 329; +12)
$ cargo test --features persist → 352 passed; 0 failed   (HEAD 340; +12)
```
(+12 = output_coverage 6, sec06_isolation 3, sarif_export 3 new.)

### SEC-06 send-monopoly negative control FIRES (fireable gate)
```
# normal build — PASS (no bypass compiled):
$ cargo test --test sec_regression review03_send_monopoly
  test review03_send_monopoly_no_direct_reqwest_in_detect ... ok
  test result: ok. 1 passed; 0 failed

# --features test-bypass — the neg control _bypass_direct_send is compiled in, the scan CATCHES it:
$ cargo test --features test-bypass --test sec_regression
  test review03_send_monopoly_no_direct_reqwest_in_detect ... FAILED   (fires — detects the bypass)
  test evo_send_monopoly_no_direct_reqwest_in_evo ... FAILED           (evo control also fires)
  panicked: "send-monopoly violated — detect:: code outside harness.rs reaches reqwest"
  test result: FAILED. 5 passed; 2 failed
```
The two FAILs under `test-bypass` ARE the pass condition: the source-scan gate genuinely fires on a
compiled-in direct-send bypass. On a normal build both are dead code (PASS).

### No-new-crate / banned deps
```
$ git diff --quiet HEAD -- Cargo.lock  → Cargo.lock UNCHANGED (no new crate)
$ cargo tree -p evocrawl -e no-dev     → byte-identical graph (hash 319937dd…)
$ bash scripts/banned-dep-gate.sh      → PASS: default binary graph carries no banned dependency class
                                         (musl static-link + ldd + reproducibility = CI-ONLY, skipped locally)
```

### clippy (zero new findings)
```
$ cargo clippy -p evocrawl --all-targets                    → 17 warnings  (== HEAD baseline)
$ cargo clippy -p evocrawl --all-targets --features persist → 17 warnings  (== HEAD baseline)
```

### SARIF 2.1.0 validity
`tests/sarif_export.rs::sarif_valid_structure` (+ `sarif_cli_smoke`) pass with the coverage property
bag present: `sarif["version"] == "2.1.0"`, `$schema = json.schemastore.org/sarif-2.1.0.json`, and
`runs[0].properties["evocrawl/coverage"]` is a freeform PropertyBag (2.1.0-valid). Coverage = exactly
8 rows in every format.

### smtc spec (honest note — NOT the load-bearing gate)
```
$ smtc spec run --spec-file .smtc/analyzers/send-monopoly.yaml --root <repo>
  ● spec [ok]  spec `send-monopoly`: 0 finding(s)   (trace_paths matched: 0)
```
smtc reports **0 findings AND 0 matched sources** — its Rust-sink detection still yields 0 (the known
v4 limitation, carried forward). Because smtc matches nothing, it is NOT the load-bearing gate; the
**cargo source-scan `review03_send_monopoly_no_direct_reqwest_in_detect` (now fireable) IS**. Stated
honestly here per the contract.

## OUT-08 — coverage rendering (RT:BLOCKER-2)

- `run_scan` threads `coverage: Vec<RelationCoverage>` onto `ScanReport` (serde-default,
  skip-if-empty) via the new `Detector::coverage()` (IdorDetector → `coverage_status()`). `RelationCoverage`
  serializes with stable snake_case labels via a MANUAL `Serialize`/`Deserialize` — `RelationClass`'s
  persist-gated serde is untouched (RT:MINOR-6 held; persist suite 352 green).
- Formats: JSON (nested `coverage` array), NDJSON (`kind:"coverage"` record per row), SARIF
  (`runs[0].properties["evocrawl/coverage"]`).
- Tests (all ok): `json_carries_exactly_8_rows_with_default_labels`,
  `json_reflects_assessed_labels_when_trials_configured`, `default_report_without_idor_detector_omits_coverage`,
  `ndjson_emits_8_coverage_records`, `sarif_carries_coverage_property_bag`,
  `coverage_rendering_is_deterministic` (output_coverage.rs); `sarif_v5_boundary_violation_renders_high_cwe639`,
  `sarif_v5_suspicious_access_differential_renders_cwe285`, `sarif_no_coverage_adds_no_properties` (sarif_export.rs).
- **EXACTLY 8 rows** asserted in JSON, NDJSON, SARIF; Privileged + Delegated = `v5_not_assessed`; a
  non-exercised applicable relation (CrossTenant/LowerRole/PeerSameTenant with no principal) is present
  as `capability_unavailable`, never omitted. New finding kinds render with correct kind/level/CWE
  (`security_boundary_violation_validated` High/error CWE-639; `suspicious_access_differential`
  Medium/warning CWE-285).

## SEC-06 — send-monopoly + isolation

- `review03` hardened to a **recursive, control-aware, fireable** detect scan (mirrors the evo pattern):
  non-harness detect files (idor.rs incl. the widened matrix) must have zero direct reqwest; harness.rs's
  `#[cfg(feature="test-bypass")]` `_bypass_direct_send` is the negative control that fires under
  `--features test-bypass`. Coverage assertion requires idor.rs + harness.rs + xss.rs + sarif.rs scanned.
- Isolation (`tests/sec06_isolation.rs`, all ok): each new identity (trialB/ctrlB2/trialLow/ctrlLow2/
  revoked) attaches credentials ONLY to its authenticated seed origin (`state_for(foreign) ==
  "unauthenticated"`, incl. same-host different-port); its `OriginScopedJar` serves a stored cookie to
  the seed origin but returns `None` off-origin (no cross-origin cookie leak); anonymous authenticates
  nothing.

## BUILD-10 — determinism coverage matrix

Every new stochastic/ordered path has a net-free, fixture-reset determinism test. AUDIT found existing
coverage complete; the ONE new ordered path (coverage rendering) added.

| Path (new stochastic/ordered) | Proving test | File | Feature |
|---|---|---|---|
| Control-state assignment (identical inputs ⇒ identical state_id) | `assignment_is_deterministic` | state_model.rs | default |
| Collapse by structure-signature equality | `collapse_by_equality_content_differs` | state_model.rs | default |
| Actor-view collapses, never splits | `actor_view_collapses_never_splits` | state_model.rs | default |
| Fixed-actor structural transition splits | `split_only_on_fixed_actor_structural_transition` | state_model.rs | default |
| Owner+peer share one state_id (BOLA invariant) | `owner_and_peer_share_one_state_id` | state_model.rs | default |
| structure_signature canonical golden encoding | `structure_signature_golden_fixture` | state_model.rs | default |
| ControlState index persist round-trip (db scoped/reset per run) | `control_state_index_survives_checkpoint_roundtrip` | persist.rs | persist |
| Stale-schema checkpoint fail-open | `schema_v1_checkpoint_fails_open` | persist.rs | persist |
| Revision fingerprint determinism (same seed ⇒ same revision_id) | `revision_id_is_deterministic_across_crawls` | revision.rs | default |
| --deployment-id dominates deterministically | `deployment_id_dominates_across_targets` | revision.rs | default |
| Drift-triggered checkpoint invalidation (+ no-drift control) | `drift_on_resume_reinvestigates_from_seed`, `same_revision_resume_still_resumes` | revision_drift.rs | persist |
| Cross-tenant leak → VALIDATED | `xtenant_leak_validated_high_firm` | authz_matrix.rs | default |
| Cross-tenant globally-shared → suppressed | `xtenant_globally_shared_suppressed` | authz_matrix.rs | default |
| Cross-tenant ctrlB2-absent → capped Medium | `xtenant_ctrlb2_absent_capped_medium` | authz_matrix.rs | default |
| BFLA witness needs trialLow's OWN denial | `bfla_witness_needs_triallow_own_denial` | authz_matrix.rs | default |
| BFLA trialLow own-denial fires finding | `bfla_triallow_own_denial_fires_finding` | authz_matrix.rs | default |
| Lifecycle not-assessed / took-effect / inconclusive | `lifecycle_no_revoked_credential_not_assessed`, `lifecycle_took_effect_and_stale_access_fires`, `lifecycle_missing_took_effect_is_inconclusive` | authz_matrix.rs | default |
| Honesty-cap 8-row coverage | `coverage_status_all_8_rows_with_trials` | authz_matrix.rs | default |
| Finding order deterministic (no HashMap-order leak) | `findings_and_ordering_are_deterministic` | authz_matrix.rs | default |
| **NEW: coverage rendering order + byte-stability (JSON/SARIF)** | `coverage_rendering_is_deterministic` | output_coverage.rs | default |

All net-free (in-process fixtures / empty-surface `run_scan`); persisted-state tests use a per-test
`tmp_path` (db scoped/reset per run). No gap found; the coverage-rendering test is the only genuinely
new ordered path.

## Files touched
- `src/detect/relation.rs` — `RelationClass::{as_str,from_wire}`, `CoverageStatus::{as_str,from_wire}`,
  manual `Serialize`/`Deserialize` for `RelationCoverage` (stable snake_case labels).
- `src/detect/mod.rs` — `coverage` field on `ScanReport` (serde-default, skip-if-empty);
  `Detector::coverage()` default; `run_scan` collects it; `ScanReport::write_ndjson`.
- `src/detect/idor.rs` — `Detector::coverage` override → `coverage_status()`.
- `src/detect/sarif.rs` — coverage run-level property bag.
- `src/main.rs` — NDJSON scan path → `ScanReport::write_ndjson`.
- `tests/sec_regression.rs` — fireable recursive control-aware `review03` + `scan_detect_file`.
- `tests/sarif_export.rs` — 2 helper struct-literals updated (+`coverage`); 3 new tests.
- `tests/output_coverage.rs` — NEW (OUT-08 JSON/NDJSON/SARIF end-to-end + determinism).
- `tests/sec06_isolation.rs` — NEW (SEC-06 origin-scoping isolation).
- `.planning/phases/31/{CONTEXT,PLAN,SUMMARY,VERIFICATION}.md`.

## Golden-output note
No golden JSON/NDJSON/SARIF snapshot changed shape for a pre-v5 / default run — `coverage` is
skip-if-empty, so xss-only and no-relation output is byte-identical. The only intentional test edits are
the two `tests/sarif_export.rs` `ScanReport` struct-literals gaining `coverage: Vec::new()` (a
constructor change, not an output-shape change).
