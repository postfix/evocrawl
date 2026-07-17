# Phase 31 — CONTEXT (Honest output, safety spec & determinism)

**Requirements:** OUT-08, SEC-06, BUILD-10 · **SC:** 1–4 · **Risk:** low (mechanical hardening + output)

This phase RENDERS + PROVES what P27–30 built. It adds **no new detection capability** and **no new
crate**. The three deliverables are independent read-only overlays on shipped data.

## What already exists (grounded)

- **Coverage DATA model** — `src/detect/relation.rs`: `CoverageStatus` (5 variants), `RelationCoverage
  { class, status, note }`, `RelationClass` (8 §13.3 rows). `IdorDetector::coverage_status()`
  (`src/detect/idor.rs:200`) already returns the **complete 8-row Vec in fixed §13.3 order** with honest
  labels (Owner/Peer/Anon assessed; CrossTenant/LowerRole assessed|control-absent|capability-unavailable;
  Revoked not-assessed|assessed; **Privileged + Delegated = v5-not-assessed**). RT:BLOCKER-2 is already
  satisfied at the DATA layer — P31 only RENDERS it.
- **New finding kinds** already emitted through the normal `Finding` pipeline (P30, idor.rs):
  `security_boundary_violation_validated` (High, CWE-639), `suspicious_access_differential`
  (cross-tenant CWE-639 Medium; BFLA CWE-285; lifecycle CWE-613). They already serialize in default JSON
  and render in SARIF via `rule_for`/`result_for` (kind-keyed).
- **Output seam** — `src/detect/mod.rs`: `ScanReport { surface (#[serde(flatten)]), findings,
  finding_fidelity (serde-default, skip-if-empty) }`, built by `run_scan`. `Detector` trait
  (`candidates`/`run`/`name`). `src/report.rs`: `ReportFormat {Json,Ndjson,Sarif}`; `AttackSurface::
  write_ndjson` (tagged records). `src/detect/sarif.rs::to_sarif` → SARIF 2.1.0 (`serde_json::json!`
  only, no reqwest). `src/main.rs` scan path (560-643) builds the registry, runs, and serializes per
  format.
- **Send-monopoly** — `tests/sec_regression.rs::review03_send_monopoly_no_direct_reqwest_in_detect`
  scans `src/detect/` (all files except `harness.rs`) for direct `reqwest`/`.send().await`/
  `.execute().await`. It ALREADY covers `idor.rs` (the widened matrix lives there). **Gap:** it is NOT
  feature-aware — no firing negative control (the evo scan at :337 IS fireable via
  `_evo_bypass_direct_send`). The detect negative control `_bypass_direct_send` lives in `harness.rs`
  (harness.rs:937, `#[cfg(feature="test-bypass")]`) — the ONE file the scan excludes, so the detect scan
  can never fire on it today. `.smtc/analyzers/send-monopoly.yaml` (`detect`+`evo` scopes → `send`/
  `execute` sinks); `smtc` Rust-sink detection yields 0 (known v4 limitation) — the cargo source-scan is
  load-bearing.
- **Isolation** — `src/auth.rs`: `AuthScope::{new,none,allows}` (seed-origin authority only),
  `OriginScopedJar` (`cookies(url)` returns `None` off-scope), `AuthContext::{apply,send,state_for}`
  (credentials attached ONLY when `scope.allows(url)`). Every `Identity` (incl. trialB/ctrlB2/trialLow/
  ctrlLow2/revoked, built via `authenticated_with_jar` with `AuthScope::new(&seed)`) gets its own
  `OriginScopedJar` + gated `AuthContext`. `state_for(url) == "unauthenticated"` off-origin — the
  black-box, net-free API surface to prove origin-scoping.
- **Determinism** — already broad: `tests/state_model.rs` (8 tests: collapse/split/overlay/golden-sig/
  workflow-none/assignment-determinism), `tests/revision.rs` (fingerprint determinism + deployment-id),
  `tests/revision_drift.rs` (drift-invalidation + no-drift control, persist-gated), `tests/persist.rs`
  (control-state index checkpoint round-trip + schema fail-open, per-test `tmp_path`), `tests/
  authz_matrix.rs` (13 tests: cross-tenant leak/suppress/cap, BFLA witness, lifecycle took-effect/
  inconclusive, coverage 8-row, budget, findings-ordering determinism).

## Baselines

- HEAD clean; default `cargo test` = **329 passed / 0 failed**; `--features persist` = **340 / 0**.
- clippy (all-targets) baseline = **17 warnings** (3 complex-type, 3 manual-ascii-cmp, 2 contains-vs-any,
  1 useless-format, 1 large-Err, 1 field-assignment, + per-target rollups). P31 must add **zero** new.
- `cargo tree -p evocrawl -e no-dev` must be byte-identical (no new crate). banned-dep-gate PASS.

## The three deliverables (settled by the LOCKED contract — no fork)

1. **OUT-08:** thread `coverage: Vec<RelationCoverage>` onto `ScanReport` (serde-default,
   skip-if-empty); `run_scan` collects it via a new `Detector::coverage()` default method
   (IdorDetector overrides → `coverage_status()`). Render in JSON (nested array), NDJSON (one
   `kind:"coverage"` tagged record per row), SARIF (`runs[0].properties["evocrawl/coverage"]` bag —
   2.1.0-valid). `RelationCoverage` gets a manual `Serialize`/`Deserialize` mapping class/status to
   stable snake_case labels — leaving `RelationClass`'s persist-gated serde UNTOUCHED (RT:MINOR-6 held).
2. **SEC-06:** harden `review03` into a fireable, recursive, control-aware detect scan (mirror the evo
   pattern) — non-harness detect files must have zero direct reqwest (covers idor.rs); the harness's
   `#[cfg(feature="test-bypass")]` `_bypass_direct_send` is the negative control that fires under
   `--features test-bypass`. Add net-free isolation tests: each new identity's `AuthContext.state_for`
   is `"unauthenticated"` off-origin and its `OriginScopedJar.cookies` is `None` off-origin.
3. **BUILD-10:** AUDIT (matrix in VERIFICATION.md) confirms existing determinism coverage is complete;
   add a determinism assertion for the NEW coverage-rendering order (the only new ordered path).

## Constraints held
NO new crate · send-monopoly untouched (output is read-only) · default output back-compat (serde-default
/ skip-if-empty; two `tests/sarif_export.rs` helper struct-literals updated intentionally) · black-box +
net-free + fixture-reset determinism.
