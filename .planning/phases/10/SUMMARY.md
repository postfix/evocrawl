---
author: architect
responsible: architect
phase: 10
status: complete
parent_artifacts: .planning/phases/10/PLAN.md
---

# Phase 10 Summary: Detection Engine, Injection Harness & Findings

## What Was Built

### Module Structure

```
src/detect/
  mod.rs           — Detector trait, DetectorRegistry, ScanReport, run_scan()
  candidate.rs     — Candidate, Locus, CandidateExtractor
  findings.rs      — Finding, Severity, Confidence, ReproducibleRequest (with redaction)
  harness.rs       — Harness, Identity, HarnessResult, HarnessError, ScanConfig
  test_detector.rs — EchoDetector (public test utility, no reqwest)
```

### Supporting Files
- `tests/common/mod.rs` — `FixtureServer` (parking_lot::Mutex routing, header echo for SEC-02 tests)
- `tests/detect_integration.rs` — 9 integration tests (all passing)

### Library Changes
- `src/auth.rs` — `AuthScope::none()` (3 lines; enables zero-credential anonymous identity)
- `src/lib.rs` — `pub mod detect;`
- `src/cli.rs` — `Command::Scan` subcommand
- `src/main.rs` — Scan command wired end-to-end
- `Cargo.toml` — `test-bypass = []` feature; `"form"` feature added to reqwest (pure Rust only)

## Test Count

| Suite | Tests | Pass |
|-------|-------|------|
| lib unit tests | 58 | 58 |
| tests/auth.rs | 11 | 11 |
| tests/crawl.rs | 11 | 11 |
| tests/detect_integration.rs | 9 | 9 |
| tests/ladder.rs | 5 | 5 |
| tests/sec_regression.rs | 4 | 4 |
| tests/smoke.rs | 5 | 5 |
| tests/surface.rs | 4 | 4 |
| **Total** | **107** | **107** |

All 9 new detect integration tests pass:
1. `echo_detector_end_to_end` ✓
2. `harness_scope_gate_rejects_offscope` ✓
3. `harness_method_gate_rejects_post` ✓
4. `harness_budget_exhausted_stops` ✓
5. `harness_sec02_credential_gate` ✓
6. `anonymous_identity_no_cookies` ✓
7. `candidate_concrete_id_url` ✓
8. `candidate_query_param` ✓
9. `findings_curl_redacts_auth` ✓

The `review03_send_monopoly_no_direct_reqwest_in_detect` test (existing, Phase 9) also passes,
confirming no file outside `harness.rs` touches reqwest.

## SMTC send-monopoly Spec

```
smtc spec run --root ~/go/src/github.com/postfix/evocrawl --spec-file .smtc/analyzers/send-monopoly.yaml
```

Result: **PASS — 0 findings**. The taint query finds no path from `detect::` sources to
`send`/`execute` sinks outside the expected harness path. The workspace_cache was hit; the spec
correctly reports clean.

**Negative control**: `_bypass_direct_send` under `#[cfg(feature = "test-bypass")]` in harness.rs
compiles cleanly with `cargo check --features test-bypass`. Moving such a function to any OTHER
file in `src/detect/` would immediately fail the `review03_send_monopoly_no_direct_reqwest_in_detect`
static scan test (which would pick up `reqwest` appearing in a non-harness file).

## New Dependencies

Only `serde_urlencoded v0.7.1` (pulled in by `reqwest`'s `"form"` feature). This is:
- Pure Rust (no C, no OpenSSL, no browser)
- Already indirectly present (reqwest uses it internally for form-encoded responses)
- musl-static invariant preserved — the binary remains fully static

## Caveats

- **Phase 12 deferred**: `Command::Scan` uses `Identity::anonymous()` — real auth credential
  wiring (Bearer/Basic/OAuth2 from surface file) is out of scope for Phase 10 per the brief.
- **Sequential scan**: `run_scan()` processes candidates sequentially. Parallelization across
  identities/detectors is a Phase 12+ concern.
- **No production detectors**: Phase 10 ships the substrate only. Concrete XSS/IDOR detectors
  register against the `Detector` trait in future phases.
