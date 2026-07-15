# Codebase Map — `src/detect/` (v2.0 active scanner)

The compounding map for the next milestone. It covers the **detection subsystem** shipped in phases
10–13. For the v1 crawler/auth/extraction/ladder modules, see the full module map in
[`docs/ARCHITECTURE.md`](../../docs/ARCHITECTURE.md) — this file assumes that surface and only maps
`src/detect/`.

## One-paragraph orientation

`src/detect/` is a **second, offline pass** over a frozen `AttackSurface` (the JSON `crawl` writes).
`run_scan` (in `mod.rs`) asks each registered `Detector` for `Candidate`s (concrete, re-issuable
injection targets from `pages[]`/`forms[]`), then runs each candidate through a shared `Harness` that
enforces the safety gates and is the **only** place HTTP requests leave the process. Detectors turn
harness responses into `Finding`s; the `ScanReport` (surface + findings) serializes to JSON / NDJSON /
SARIF 2.1.0.

## Files & public surface

| File | Key public types / fns | Role |
|---|---|---|
| `mod.rs` | `trait Detector` (`name`, `candidates`, `run`); `DetectorRegistry` (`new`, `register`, `filter_by_names`); `ScanReport{surface, findings}`; `async fn run_scan(surface, registry, config, identity)` | Engine core + orchestration (ENGINE-01/04a). Per-candidate fault tolerance: a run error is logged and skipped. |
| `candidate.rs` | `Candidate{method,url,locus,endpoint_template}`; `Locus::{QueryParam,PathSegment,FormField}` (+ `key()`); `CandidateExtractor::extract(&surface)` | Concrete-request model (MAJOR-6). Extracts from `pages[]`+`forms[]` (real ids preserved), **never** from normalized `endpoints[]`. |
| `harness.rs` | `Identity::{anonymous,authenticated,authenticated_with_jar}`; `ScanConfig`; `Harness{config,identity}` with `inject`, `inject_as`, `replay_as`, `observe`, `owner`; `HarnessResult`; `HarnessError` | **Send monopoly** — the ONLY reqwest-touching detect file. All gates live here. |
| `findings.rs` | `Finding`; `Severity`; `Confidence`; `ReproducibleRequest` (redacted headers + curl) | Output model + credential redaction (OUT-03/04). |
| `xss.rs` | `XssDetector::new`, `stored_pass` | Reflected + stored XSS (XSS-01..04, CWE-79). Structural DOM-materialization oracle via `scraper`. |
| `idor.rs` | `IdorDetector::new(others, anonymous)` | IDOR/BOLA via cross-identity differential replay (IDOR-01..04, CWE-639). |
| `sarif.rs` | `to_sarif(&ScanReport) -> serde_json::Value` | SARIF 2.1.0 export (OUT-05); pure `serde_json`, no deps. |
| `test_detector.rs` | `EchoDetector` | Public test-only reflection probe; exercises the substrate. |

## Key types at a glance

- **`Candidate`** — a concrete request: upper-cased `method`, concrete `url` (real ids intact),
  `locus` (where the payload goes), `endpoint_template` (for dedup/reporting).
- **`Identity`** — an isolated actor: own `reqwest::Client` (redirects off), own `OriginScopedJar`,
  own `AuthContext` gated on an `AuthScope`. `anonymous()` uses `AuthScope::none()` → sends no
  cookie/auth ever (MAJOR-2 / SEC-02).
- **`ScanConfig`** — immutable per-scan knobs: `scope`, `allow_destructive`, `destructive_blocklist`,
  `rate_limiter` (per-host GCRA), atomic `budget` + `budget_max`.
- **`Finding`** — `kind`, `severity`, `confidence`, `cwe`, `endpoint`, `param`, `payload`,
  `evidence`, and a fully-redacted `ReproducibleRequest`.

## The send-monopoly invariant (load-bearing)

Only `harness.rs` may import `reqwest` or call `.send()` / `.execute()` (ENGINE-02 / REVIEW-03).
Detectors reach the network exclusively through:

- `Harness::inject(candidate, payload)` — payload-substituted request (default identity).
- `Harness::inject_as(identity, candidate, payload)` — same, explicit identity (multi-identity).
- `Harness::replay_as(identity, candidate)` — verbatim **GET-only** replay (IDOR cross-identity).
- `Harness::observe(url)` — gated read-only GET (stored-XSS re-observation, ENGINE-04b).

Every one enforces the same gate order **before any send**:

```
scope (SEC-01/03) → method (SEC-04) → destructive-URL (SEC-04) → budget (ENGINE-03) → rate (CRAWL-05)
```

Enforcement is checked two ways: the `review03_send_monopoly_no_direct_reqwest_in_detect` static-scan
test and `.smtc/analyzers/send-monopoly.yaml` (both expect 0 findings). The `test-bypass` feature
compiles `harness.rs::_bypass_direct_send` as a negative control to prove the spec fires on a bypass.

## How a detector plugs in

1. Implement `Detector`: `name()` (used by `--scan`), `candidates(&surface)` (usually filter
   `CandidateExtractor::extract`), and `run(candidate, harness)` returning `Vec<Finding>`.
2. Only call `harness.inject/…` — never `reqwest` directly (keeps send-monopoly + gates intact).
3. Register in `main.rs` `Command::Scan` step 5 (`registry.register(Box::new(MyDetector::new()))`);
   `--scan name` filtering works automatically via `filter_by_names`.
4. Emit `Finding`s with a `ReproducibleRequest` from the `HarnessResult` (redaction is automatic).

## Wiring beyond `src/detect/`

- `src/cli.rs` — `Command::Scan` (surface path, `--scan`, `--allow-destructive`,
  `--injection-budget`, `--format`, `-o`, owner-identity + `--idor-*` second-identity flags).
- `src/main.rs` — `build_scan_identity(...)` + `Command::Scan` arm: load surface → `ScanConfig` →
  owner/second identities → registry → `run_scan` → JSON/NDJSON/SARIF (diagnostics to stderr).
- `src/report.rs` — `ReportFormat::{Json,Ndjson,Sarif}` (`parse`); SARIF rejected for crawl surfaces.
- `src/auth.rs` — `AuthScope::none()` (zero-credential anonymous identity, MAJOR-2 isolation leg).
