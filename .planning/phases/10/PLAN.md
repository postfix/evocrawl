---
author: architect
responsible: architect
phase: 10
status: complete
parent_artifacts: .planning/phases/10/CONTEXT.md
---

# Phase 10 Plan

## Slice A — detect module skeleton + harness + fixture harness + tests

### Files Created
- `src/detect/findings.rs` — `Finding`, `Severity`, `Confidence`, `ReproducibleRequest`
  - `ReproducibleRequest::build()` redacts sensitive headers before storage
  - `ReproducibleRequest::from_redacted()` for pre-redacted paths
- `src/detect/candidate.rs` — `Locus`, `Candidate`, `CandidateExtractor`
  - Extracts from `pages[]` (QueryParam + PathSegment) and `forms[]` (FormField)
  - Deduplicates by (method, url, locus.key())
  - `template_for_url()` normalizes id segments to `{id}` for endpoint_template
- `src/detect/harness.rs` — `Identity`, `HarnessError`, `HarnessResult`, `ScanConfig`, `Harness`
  - `Identity::anonymous()` uses `AuthScope::none()` — zero credentials provably
  - `Identity::authenticated()` builds isolated client + scoped jar
  - `Harness::inject()` enforces 7 gates in order before any request
  - `_bypass_direct_send` under `#[cfg(feature = "test-bypass")]` as negative control
- `src/detect/test_detector.rs` — `EchoDetector` (public test utility)
  - Filters to QueryParam candidates; injects EVOCRAWL-PROBE-{hex} markers
  - Emits `Finding { kind: "test-echo", severity: Informational, confidence: Firm }` on reflection
- `src/detect/mod.rs` — `Detector` trait, `DetectorRegistry`, `ScanReport`, `run_scan()`
  - Boxed-future return (`Pin<Box<dyn Future<...>>>`) — stable Rust, no async-trait dep
- `src/auth.rs` — added `AuthScope::none()` constructor (origin = None → allows() = always false)
- `src/lib.rs` — added `pub mod detect;`
- `Cargo.toml` — added `test-bypass = []` feature; added `"form"` to reqwest features (pure Rust)

### tests/common/mod.rs (FixtureServer)
- Raw tokio TcpListener on random port; no external deps
- `parking_lot::Mutex` routing table (no .unwrap() on lock)
- Handler: `Fn(&FixtureRequest) -> (u16, String, String)`
- Pre-registered `/echo` (reflects q + echoes received headers for SEC-02 assertions)
- Pre-registered `/safe` (static, no reflection)
- `register(path, handler)` for test-specific routes

### Slice A Tests (in detect_integration.rs)
- `candidate_concrete_id_url` — /items/42 → PathSegment(1), url contains "42", template has {id}
- `candidate_query_param` — ?foo=bar&baz=qux → QueryParam("foo") + QueryParam("baz")
- `harness_scope_gate_rejects_offscope` — inject to offscope.example.com → OutOfScope
- `harness_method_gate_rejects_post` — POST candidate, allow_destructive=false → MethodDenied
- `harness_budget_exhausted_stops` — budget=1; first ok, second BudgetExhausted
- `harness_sec02_credential_gate` — Bearer for server_a, inject to server_b → no Authorization
- `anonymous_identity_no_cookies` — anon inject to /set-and-echo → recv-cookie empty

---

## Slice B — CLI Scan subcommand + output serialization + end-to-end integration

### Files Updated
- `src/cli.rs` — added `Command::Scan` variant with:
  - `surface: PathBuf` (positional), `--scan`, `--allow-destructive`, `--injection-budget`,
    `--format`, `-o/--output`
- `src/main.rs` — wired `Command::Scan`:
  - Reads surface JSON from file
  - Builds `ScanConfig` (scope from seed, default blocklist)
  - Builds anonymous `Identity` (Phase 12 wires real auth)
  - Optionally filters registry by `--scan` names
  - Calls `detect::run_scan()`
  - Serializes to JSON (pretty) or NDJSON (surface lines + finding lines)

### Slice B Tests
- `echo_detector_end_to_end` — EchoDetector via run_scan finds reflection on /echo; Finding has
  kind="test-echo", confidence=Firm, no Authorization in curl (anonymous)
- `findings_curl_redacts_auth` — `ReproducibleRequest::build()` with Bearer header → curl shows
  REDACTED, real token never exposed

---

## Acceptance Criteria (All Met)

| Criterion | Result |
|-----------|--------|
| `cargo build` exits 0 | ✓ clean, 0 errors |
| `cargo test` exits 0, all tests pass | ✓ 107/107 pass |
| `src/detect/` with 5 .rs files | ✓ |
| `tests/common/mod.rs` FixtureServer | ✓ |
| `tests/detect_integration.rs` ≥9 tests | ✓ (exactly 9) |
| No new C/TLS/browser deps | ✓ (only serde_urlencoded, pure Rust) |
| send-monopoly spec passes | ✓ (0 findings) |
| `test-bypass` feature in Cargo.toml | ✓ |
| Planning artifacts written | ✓ |
