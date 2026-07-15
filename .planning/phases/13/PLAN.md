---
author: architect
responsible: architect
phase: 13
phase_type: implementation
status: complete
parent_artifacts: .planning/phases/13/CONTEXT.md
hard_bar: true
security_relevant: true
design_fork: false
---

# Phase 13 Plan — SARIF export, release & hardening

## Steps

1. **Baseline** — confirm `cargo test` = 129 (done).
2. **`src/detect/sarif.rs`** — `pub fn to_sarif(report: &ScanReport) -> serde_json::Value`
   producing valid SARIF 2.1.0:
   - `$schema`, `version="2.1.0"`, `runs[0].tool.driver` (name/informationUri/version/rules).
   - `rules[]` deduped by kind (id, name, shortDescription.text, properties.security-severity,
     helpUri from CWE).
   - `results[]` per finding: ruleId, level, message.text, locations[].physicalLocation.
     artifactLocation.uri = `request.url`, properties {security-severity, cwe, confidence},
     partialFingerprints {evocrawl/v1: FNV-1a hex of kind|endpoint|param}.
   - Helpers: `sarif_level`, `security_severity`, `confidence_str`, `fingerprint`, `cwe_help_uri`.
3. **Wire**:
   - `src/report.rs`: `ReportFormat::Sarif` + `parse("sarif")` + help string.
   - `src/detect/mod.rs`: `pub mod sarif;`.
   - `src/main.rs`: `ReportFormat::Sarif` arm → pretty-print `to_sarif(&report)`.
   - `src/cli.rs`: `--format` help → `json|ndjson|sarif`.
4. **`tests/sarif_export.rs`** — sarif_valid_structure, sarif_level_mapping,
   sarif_security_severity, sarif_cwe_present, sarif_fingerprint_stable, sarif_cli_smoke
   (real binary via `env!(CARGO_BIN_EXE_evocrawl)`).
5. **BUILD-04** — check musl target; build/ldd/file if available, else document exact commands
   + `cargo tree` C/TLS/browser-dep audit + honest limitation.
6. **BUILD-05** — `cargo test` and `cargo test --features jstier4_qjs`; report counts; confirm
   deterministic + network-free.
7. **REVIEW-03** — `smtc spec run` for send-monopoly + sec02; `cargo test --test sec_regression`.
8. **Docs** — README `## Scanning` section (crawl→scan flow, --scan/--allow-destructive/
   --injection-budget/--format/-o + owner and --idor-* identity flags); docs/ if relevant.
9. **Verify** — build, full suite (>129), sarif_export, real-binary SARIF smoke.
10. **SUMMARY.md + VERIFICATION.md**; return typed JSON.

## Acceptance
- cargo build exit 0; cargo test > 129, zero regressions.
- Valid SARIF 2.1.0; `--format sarif` end-to-end via real binary.
- tests/sarif_export.rs passes.
- BUILD-04 honestly reported; send-monopoly + sec02 re-run; review03 green.
- README updated; no new deps.
