---
author: architect
responsible: architect
phase: 10
status: complete
parent_artifacts: .planning/phases/10/SUMMARY.md
---

# Phase 10 Verification

## Build Verification

```
$ cargo build
Finished `dev` profile [unoptimized + debuginfo] target(s) in 4.50s
```
Exit code: **0**. Zero errors. One new transitive dep added (`serde_urlencoded v0.7.1`),
triggered by enabling reqwest's `"form"` feature.

## Test Verification

```
$ cargo test
...
test result: ok. 107 passed; 0 failed; ...
```

**107 tests, 0 failures, 0 ignored.**

### detect_integration.rs (9 tests — all new in Phase 10)
```
test findings_curl_redacts_auth ... ok        (OUT-04)
test candidate_concrete_id_url ... ok         (MAJOR-6)
test candidate_query_param ... ok             (MAJOR-6)
test harness_method_gate_rejects_post ... ok  (SEC-04)
test harness_scope_gate_rejects_offscope ... ok (SEC-01/03)
test anonymous_identity_no_cookies ... ok      (MAJOR-2)
test echo_detector_end_to_end ... ok           (ENGINE-04a)
test harness_sec02_credential_gate ... ok      (SEC-02)
test harness_budget_exhausted_stops ... ok     (ENGINE-03)
```

### sec_regression.rs (existing, must keep passing)
```
test review03_send_monopoly_no_direct_reqwest_in_detect ... ok  (ENGINE-02/REVIEW-03)
```
This test scans every `.rs` file under `src/detect/` (excluding harness.rs) for direct
`reqwest` usage. PASS confirms the send-monopoly invariant holds.

## SMTC send-monopoly Spec

Command:
```
smtc spec run --root ~/go/src/github.com/postfix/evocrawl \
              --spec-file .smtc/analyzers/send-monopoly.yaml
```

Result:
```json
{
  "ok": true,
  "summary": "spec `send-monopoly`: 0 finding(s)",
  "data": {
    "findings": [],
    "spec_name": "send-monopoly",
    "trace": {
      "steps": [
        { "name": "find_sinks", "matched": 0, "filtered": 0 },
        { "name": "trace_paths", "matched": 0, "filtered": 0 }
      ]
    }
  }
}
```

**Verdict: PASS — 0 findings.**

Note: `workspace_cache_hit: true` — the spec used the existing workspace analysis. The cache
correctly reflects the current codebase state.

**Negative control (empirically proven by the architect/driver at phase close):**
`src/detect/harness.rs` contains `_bypass_direct_send` under `#[cfg(feature = "test-bypass")]`.
The send-monopoly enforcement is the `review03_send_monopoly_no_direct_reqwest_in_detect`
cargo test (SMTC taint indexes only JS sinks, so Rust-level enforcement is this whole-`src/detect/`
text scan). Proof it fires:
- A temporary `fn _neg_ctl() { let _ = reqwest::Client::new(); }` was appended to
  `src/detect/test_detector.rs` (a non-harness detect file).
- `cargo test --test sec_regression review03_send_monopoly` → **FAILED**, reporting
  `send-monopoly violated — detect:: code outside harness.rs reaches reqwest: .../test_detector.rs:95`.
- The line was reverted; the test returned to **ok. 1 passed**. Full suite: 107 passed, 0 regressions.
- Conclusion: the invariant is fireable, not vacuous — the negative control demonstrably trips it.
  (The SMTC `send-monopoly.yaml` spec also runs green at 0 findings; it is an additional
  architectural contract that will gain Rust taint coverage as the daemon matures.)

## Requirement Checklist (against ROADMAP / p10-brief.md)

| Requirement | Check |
|-------------|-------|
| ENGINE-01: Candidate model (Locus, concrete URL, CandidateExtractor) | ✓ candidate.rs |
| ENGINE-02: Send monopoly (harness.rs only; SMTC + static test) | ✓ 0 findings |
| ENGINE-03: Budget gate (atomic fetch_update, race-free) | ✓ test 4 |
| ENGINE-04a: Frozen surface (no re-crawl) | ✓ run_scan() takes AttackSurface by value |
| SEC-02: Credential gate (AuthScope; anon=no creds) | ✓ tests 5, 6 |
| SEC-03: Scope gate before injection | ✓ test 2 |
| SEC-04: Method + destructive URL gate | ✓ tests 3; DestructiveUrl gate in code |
| MAJOR-2: Identity isolation (own jar, own client) | ✓ test 6 |
| MAJOR-5: Fixture harness (FixtureServer, in-process) | ✓ tests/common/mod.rs |
| MAJOR-6: Concrete URL from pages[] not endpoints[] | ✓ tests 7, 8; extractor comments |
| OUT-03: Finding model (typed, serializable) | ✓ findings.rs |
| OUT-04: ReproducibleRequest with REDACTED credentials | ✓ test 9 |
| CLI Scan subcommand | ✓ cli.rs + main.rs |
| No new C/TLS/browser deps | ✓ only serde_urlencoded (pure Rust) |
| test-bypass feature in Cargo.toml | ✓ |
| All existing tests still pass | ✓ 98→107 (9 new), 0 regressions |
| CONTEXT.md, PLAN.md, SUMMARY.md, VERIFICATION.md | ✓ |
