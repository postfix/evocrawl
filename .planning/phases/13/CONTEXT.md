---
author: architect
responsible: architect
phase: 13
phase_type: implementation
status: complete
hard_bar: true
security_relevant: true
design_fork: false
---

# Phase 13 Context — SARIF export, release & hardening

## Requirements
OUT-05 (SARIF 2.1.0 export), BUILD-04 (single static musl binary, no new C/TLS/browser
dep), BUILD-05 (deterministic network-free suite), REVIEW-03 carry-forward (Phase-9
whole-crate specs re-run against the final scanner code).

## Baseline (entering Phase 13)
- Phases 10/11/12 (+ IDOR CLI gap-closure) complete and green: `cargo test` = **129** tests.
- Scan pipeline: `crawl` → `surface.json` → `scan surface.json --scan xss,idor` → `ScanReport
  { surface, findings }`; serialized as `json` or `ndjson` (`src/report.rs::ReportFormat`).
- `Finding { kind, severity: Severity, confidence: Confidence, cwe: Option<u32>, endpoint,
  param, payload, evidence, request: ReproducibleRequest }` — all fields public.
- `Severity::{Critical,High,Medium,Low,Informational}`, `Confidence::{Firm,Tentative}`
  (serde lowercase).
- `[profile.release]`: `opt-level="z"`, `lto="fat"`, `codegen-units=1`, `panic="abort"`,
  `strip="symbols"`.

## Decisions
- **SARIF via `serde_json::json!`** — no new dependency; serde_json already present.
- **Level mapping**: Critical/High → `error`, Medium → `warning`, Low/Informational → `note`
  (SARIF enum is exactly `none|note|warning|error`).
- **security-severity** (GitHub code-scanning convention, STRING): Critical `9.0`, High `7.0`,
  Medium `5.0`, Low `3.0`, Informational `1.0`.
- **Rules** deduped by `finding.kind`, first-seen order; each carries id/name/shortDescription/
  properties.security-severity and (when the kind has a CWE) `helpUri` = CWE MITRE URL.
- **partialFingerprints** key `evocrawl/v1` = stable 64-bit FNV-1a hex of `kind|endpoint|param`
  so CI de-dupes across re-runs.
- **`version`** = `env!("CARGO_PKG_VERSION")` (crate version).
- **sarif.rs sends no requests** (no `reqwest`) → send-monopoly / REVIEW-03 stays green.

## Constraints
- No new dependencies in Cargo.toml.
- Deterministic in-process tests only; no external network.
- Do not regress the 129-test baseline.
