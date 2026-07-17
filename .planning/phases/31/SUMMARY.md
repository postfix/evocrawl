# Phase 31 — SUMMARY (Honest output, safety spec & determinism)

**Status:** Complete · **Verdict:** PASS · **Requirements:** OUT-08, SEC-06, BUILD-10 (all MET) ·
**SC:** 1–4 (all MET)

## What shipped

The v5 hardening phase: it RENDERS + PROVES what P27–30 built — no new detection capability, no new
crate, send-monopoly untouched (output is read-only over shipped data).

- **OUT-08 — honest coverage rendering.** `IdorDetector::coverage_status()` (the 8-row §13.3 data from
  P30) is threaded onto `ScanReport` as a serde-default `coverage: Vec<RelationCoverage>` field via a new
  `Detector::coverage()` trait method (default empty; IdorDetector overrides). `run_scan` collects it.
  Rendered in JSON (nested array), NDJSON (`kind:"coverage"` record per row), and SARIF 2.1.0
  (`runs[0].properties["evocrawl/coverage"]` property bag — pure `serde_json`). `RelationCoverage` gets a
  MANUAL `Serialize`/`Deserialize` mapping class/status to stable snake_case labels, leaving
  `RelationClass`'s persist-gated serde untouched (RT:MINOR-6 held). **Exactly the 8 rows** appear in
  every format; Privileged + Delegated = `v5_not_assessed`; a non-exercised applicable relation is
  reported as `capability_unavailable`, never omitted (RT:BLOCKER-2). New finding kinds
  (`security_boundary_violation_validated` High/CWE-639, `suspicious_access_differential` CWE-285/613)
  render with correct kind/level/CWE. Default (no v5 identities / xss-only) output stays byte-identical
  (skip-if-empty).
- **SEC-06 — fireable send-monopoly + isolation.** `review03_send_monopoly_no_direct_reqwest_in_detect`
  rewritten to a recursive, control-aware, **genuinely fireable** detect scan (mirrors the evo pattern):
  non-harness detect files (incl. idor.rs's widened matrix) must have zero direct reqwest; harness.rs's
  `#[cfg(feature="test-bypass")]` `_bypass_direct_send` is the negative control that FIRES under
  `--features test-bypass`. New `tests/sec06_isolation.rs` proves each new identity
  (trialB/ctrlB2/trialLow/ctrlLow2/revoked) is origin-scoped: credentials attach only to the seed origin
  (`state_for(foreign) == "unauthenticated"`), and its `OriginScopedJar` never serves cookies
  cross-origin. smtc spec run recorded honestly (0 findings / 0 matches — Rust-sink=0 limitation; the
  source-scan test is load-bearing).
- **BUILD-10 — determinism.** AUDIT of the existing suite (state_model, revision, revision_drift,
  persist, authz_matrix) confirms every new stochastic/ordered path — control-state assignment, revision
  fingerprint + drift-invalidation, each oracle's leak/suppress/witness/honesty-cap — already has a
  net-free, fixture-reset determinism test; persisted-state tests scope their db per run. The ONE new
  ordered path (coverage rendering) gained `coverage_rendering_is_deterministic`. Full matrix in
  VERIFICATION.md.

## Files touched
- `src/detect/relation.rs`, `src/detect/mod.rs`, `src/detect/idor.rs`, `src/detect/sarif.rs`,
  `src/main.rs`.
- `tests/sec_regression.rs` (fireable review03 + `scan_detect_file`), `tests/sarif_export.rs` (+3 tests,
  2 helper updates), `tests/output_coverage.rs` (new), `tests/sec06_isolation.rs` (new).
- `.planning/phases/31/{CONTEXT,PLAN,SUMMARY,VERIFICATION}.md`.

## Invariants
- **No new crate** — Cargo.lock UNCHANGED; `cargo tree -p evocrawl -e no-dev` byte-identical;
  banned-dep-gate PASS (musl/ldd CI-only, not run).
- **Send-monopoly + firing negative control** — hardened review03 covers the widened matrix; FIRES under
  test-bypass; every read still via `replay_as_metered`; no new send path.
- **New identities origin-scoped** — sec06_isolation proves no cross-origin cookie/header leak.
- **8 rows in all formats** — asserted in JSON/NDJSON/SARIF (RT:BLOCKER-2).
- **Determinism coverage complete** — full matrix; coverage-rendering determinism added.
- **Default output back-compat** — `coverage` serde-default/skip-if-empty; no golden output shape change.

## Tests
- `cargo test` (default): **341 passed, 0 failed** (HEAD 329; +12).
- `cargo test --features persist`: **352 passed, 0 failed** (HEAD 340; +12).
- `cargo test --features test-bypass --test sec_regression`: review03 + evo monopoly FIRE (neg controls).
- clippy: **17 warnings** (== HEAD baseline; zero new), default + persist.

## Honest caveats
- smtc Rust-sink detection yields 0 (0 findings AND 0 matches) — carried v4 limitation; the fireable
  cargo source-scan is the load-bearing send-monopoly gate. Stated in VERIFICATION.md.
- `RelationCoverage` output uses snake_case labels (`cross_tenant`, `v5_not_assessed`) matching
  `finding.kind` casing — a machine-stable output vocabulary distinct from the persist-checkpoint enum
  encoding (deliberate, to avoid perturbing the persist serde graph / RT:MINOR-6).
- musl static-link + ldd + reproducibility remain CI-only (toolchain absent locally); not claimed as
  locally verified.

## Records

```yaml
decision:
  record_author: engineer
  accountable_owner: engineer
  id: decision/phase-31-honest-output-safety-determinism
  subject_ref: .planning/phases/31/SUMMARY.md
  statement: "Render the P30 8-row §13.3 coverage table + v5 finding classes honestly across JSON/NDJSON/SARIF by threading IdorDetector::coverage_status() onto ScanReport via a serde-default coverage field and a Detector::coverage() trait method; make the detect send-monopoly source-scan genuinely fireable via the test-bypass _bypass_direct_send negative control; prove new-identity origin-scoping and consolidate the deterministic net-free suite."
  author: engineer
  status: locked
  dependency_scope: local_only
  chosen: "coverage: Vec<RelationCoverage> on ScanReport (serde-default, skip_serializing_if) collected in run_scan from Detector::coverage() (IdorDetector overrides -> coverage_status()); RelationCoverage gets a MANUAL Serialize/Deserialize to stable snake_case labels so RelationClass's persist-gated serde stays untouched; SARIF encodes coverage as runs[0].properties['evocrawl/coverage']; NDJSON via ScanReport::write_ndjson (kind:'coverage' per row); review03 rewritten recursive + control-aware + fireable mirroring the evo scan; sec06_isolation proves state_for(foreign)=='unauthenticated' + OriginScopedJar off-origin cookies None for all 5 new identities; determinism audit + coverage-rendering determinism test."
  why: "Threading coverage through a default trait method keeps run_scan detector-agnostic and the 8-row RT:BLOCKER-2 table present whenever the IDOR detector runs while staying skip-if-empty for back-compat; the manual RelationCoverage serde gives a clean machine-stable output vocabulary without perturbing the persist serde graph (RT:MINOR-6); a SARIF property bag is 2.1.0-valid and pure serde_json (no new crate); making review03 fireable closes the SEC-06 negative-control gap the detect scan had (its control lived in the one excluded file) so the load-bearing source-scan gate now genuinely fires on a bypass; API-level isolation tests prove origin-scoping net-free."
  rejected_alternatives:
    - alternative: "Make RelationClass unconditionally derive Serialize/Deserialize with rename_all"
      reason: "Would change the persist-checkpoint enum encoding and grow the default serde graph for the persist types, violating RT:MINOR-6 / STATE-04; a manual RelationCoverage serde keeps RelationClass's serde persist-gated and untouched."
    - alternative: "Add a separate detect negative-control file instead of reusing harness._bypass_direct_send"
      reason: "The contract names _bypass_direct_send as THE negative control; a control-aware scan that extracts it from harness.rs (while ignoring harness's sanctioned reqwest) reuses the shipped control and mirrors the proven evo pattern."
    - alternative: "Add a dedicated tests/determinism_v5.rs consolidating all determinism tests"
      reason: "Would duplicate the comprehensive existing coverage (state_model/revision/authz_matrix/persist); only the new coverage-rendering path lacked a test, so it was added in output_coverage.rs — no duplication."
gate_result:
  record_author: engineer
  accountable_owner: engineer
  id: gate_result/phase-31-verification
  kind: phase_verification
  gates_subject: .planning/phases/31/
  evaluator: engineer
  verdict: pass
  status: accepted
  summary: "OUT-08/SEC-06/BUILD-10 all MET; SC1-4 MET. default 341/0, persist 352/0, test-bypass neg controls fire, no new crate, banned-dep-gate PASS, clippy 17==baseline, SARIF 2.1.0 valid, 8 rows in all formats."
```
