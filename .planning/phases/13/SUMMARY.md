---
author: architect
responsible: architect
phase: 13
phase_type: implementation
status: complete
parent_artifacts: .planning/phases/13/PLAN.md
hard_bar: true
security_relevant: true
design_fork: false
---

# Phase 13 Summary — SARIF export, release & hardening (v2.0)

**Verdict: passed.** Requirements OUT-05 ✓, BUILD-04 ✓ (ran `ldd` on a real static musl
binary), BUILD-05 ✓, REVIEW-03 carry-forward ✓.

## What shipped

- **`src/detect/sarif.rs`** (new) — `pub fn to_sarif(report: &ScanReport) -> serde_json::Value`
  producing a valid **SARIF 2.1.0** log via `serde_json::json!` (no new deps, no `reqwest` — so
  the send-monopoly / REVIEW-03 invariant holds):
  - `$schema` = `https://json.schemastore.org/sarif-2.1.0.json`, `version` = `2.1.0`.
  - `runs[0].tool.driver` = name/informationUri/`version` (`env!(CARGO_PKG_VERSION)`)/rules.
  - `rules[]` deduped by `finding.kind` (first-seen order): id, name, `shortDescription.text`,
    `properties.security-severity`, and `helpUri` = CWE MITRE URL when the kind has a CWE.
  - `results[]` per finding: `ruleId`, `level` (Critical/High→`error`, Medium→`warning`,
    Low/Informational→`note`), `message.text`, `locations[].physicalLocation.artifactLocation.uri`
    = `request.url`, `properties {security-severity (string), cwe "CWE-n", confidence}`,
    `partialFingerprints {"evocrawl/v1": <FNV-1a hex of kind|endpoint|param>}`.
  - `security-severity`: Critical `9.0`, High `7.0`, Medium `5.0`, Low `3.0`, Informational `1.0`.
- **Wiring**:
  - `src/report.rs` — `ReportFormat::Sarif` + `parse("sarif")`; `write_to` rejects Sarif for the
    crawl surface (SARIF is scan-only) with a clear error.
  - `src/detect/mod.rs` — `pub mod sarif;`.
  - `src/main.rs` — `ReportFormat::Sarif` arm pretty-prints `to_sarif(&report)`.
  - `src/cli.rs` — `--format` help now `json`/`ndjson`/`sarif`.
- **Hardening fix** (`src/main.rs::init_logging`) — tracing now writes to **stderr** (was stdout),
  so `scan --format sarif | jq` gets clean machine output. Without this, log lines corrupted
  piped SARIF/JSON. Diagnostics→stderr, data→stdout.
- **`tests/sarif_export.rs`** (new, 6 tests) — `sarif_valid_structure`, `sarif_level_mapping`,
  `sarif_security_severity`, `sarif_cwe_present`, `sarif_fingerprint_stable`, and `sarif_cli_smoke`
  (real binary via `env!(CARGO_BIN_EXE_evocrawl)` → stdout parses as SARIF 2.1.0).
- **README.md** — new `## Scanning` section (crawl→scan flow; `--scan`, `--allow-destructive`,
  `--injection-budget`, `--format json|ndjson|sarif`, `-o/--output`, owner-identity and `--idor-*`
  second-identity flags — accurate to Phase 12's actual CLI); v1.0→v2.0 framing, detection + SARIF
  bullets, `scan` in the CLI overview, and Testing note.

## Verification (see VERIFICATION.md for full evidence)

- `cargo build` exit 0.
- `cargo test` (default) = **135** (129 baseline + 6 SARIF), zero failures, zero regressions.
- `cargo test --features jstier4_qjs` = **146**, all pass.
- `cargo test --test sarif_export` = 6/6.
- **BUILD-04**: `cargo zigbuild --release --target x86_64-unknown-linux-musl` built
  `target/x86_64-unknown-linux-musl/release/evocrawl` (5.4 MB); `ldd` → **"not a dynamic
  executable"**; `file` → "ELF 64-bit … statically linked, stripped". Dep audit: no
  native-tls/openssl-sys/aws-lc; only pure-Rust `openssl-probe` (transitive via
  rustls-native-certs, pre-existing, not real OpenSSL). **No new dependencies added.**
- **REVIEW-03**: `send-monopoly` = 0 findings; `sec02-credential-origin` = 0 findings;
  `cargo test --test sec_regression` = 4/4 (review03 green). `sarif.rs` contains no `reqwest`.
- Real-binary smoke: `./target/…/evocrawl scan surface.json --format sarif` emits valid SARIF 2.1.0.

## Standing invariants preserved
- Single static musl binary (ldd-clean, stripped, 5.4 MB).
- No new C/TLS/browser dep; TLS = rustls+ring only.
- Deterministic, network-free tests (in-process fixtures).
- Send-monopoly: all detect I/O still routes through the harness; sarif.rs sends nothing.
