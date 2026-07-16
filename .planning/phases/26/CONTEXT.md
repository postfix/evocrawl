---
author: Phase26Output
phase: 26
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
---

# Phase 26 — Honest output, reproducible release & CI gate (IMPLEMENTATION half)

## Scope of THIS record
The **build/output/docs half** of Phase 26: OUT-07 (new v4 findings in JSON/NDJSON/SARIF with honest
labels) + BUILD-07 (CI banned-dependency-CLASS gate + negative control) + SC3 user/contributor docs
for the new v4 surface. **SC4 — the milestone close (independent security review + MILESTONE-AUDIT +
archaeologist codebase-map refresh) is the ARCHITECT's job and is OUT OF SCOPE here.**

## What this half delivers
- **OUT-07**: cross-object BOLA already renders as an `idor` finding (CWE-639) carrying the
  reader/owner-evidence/leaked-id triple, and flows through `to_sarif` unchanged. DOM taint is now
  first-class in the serialized output: `EvoProvenance.taint_flows` renders as a **distinct
  `xss: taint` label** in JSON (nested), NDJSON (tagged record), and SARIF (a dedicated `xss: taint`
  rule + one result per source→sink flow, CWE-79, Firm/Tentative). A schema-checked SARIF output
  test validates the new rule/result kinds. No proxy signal is presented as server-truth.
- **BUILD-07**: a real, runnable **banned-dep-CLASS** gate (`scripts/banned-dep-gate.sh`) asserting
  redb + browser/OpenSSL/native-tls/`*-sys` are ABSENT from the default `cargo tree` graph, with
  `mime`/`mime_guess`/`base64` on an explicit allowlist (never a crate-count diff), plus a runnable
  **negative control** proving the gate FIRES on redb via `--features persist`. Wired into
  `cargo test` (`tests/banned_dep_gate.rs`).
- **SC3 docs**: README.md + docs/BUILD.md updated for `--persist`/`--resume`, `--idor-enum-*` + userC,
  multipart uploads behind `--evo-submit-forms`, the `xss: taint` tier, and the honest-fidelity notes
  (marker-taint ceiling; black-box proxy vs server-truth; ldd/repro CI-only).

## The verifiable bar (Q it establishes)
- **OUT-07** — new v4 findings appear in JSON/NDJSON/SARIF with correct kind/CWE/confidence + honest
  labels, proven by `tests/sarif_export.rs` (BOLA→idor/639 triad; distinct `xss: taint` rule/CWE-79)
  and `src/report.rs` (NDJSON `xss: taint` record; JSON taint flow).
- **BUILD-07** — the default graph carries no banned dependency class; the negative control FIRES on
  redb. Proven by `tests/banned_dep_gate.rs` + `scripts/banned-dep-gate.sh`.

## P it assumes (inherited, verified on disk)
- BOLA cross-object finding: `src/detect/idor.rs` emits `Finding{ kind:"idor", cwe:Some(639), … }`
  with the triad evidence string (P21). `to_sarif` maps every `ScanReport.findings` entry (P?/OUT-05).
- `TaintFlowRecord` on `EvoProvenance.taint_flows` (P24); `TaintFinding::KIND = "xss: taint"` in the
  sidecar (`src/evo/sidecar_executor.rs`).
- Baseline: 269 default / 275 persist tests green, git clean at HEAD (P25).

## Substrate caveats (honest)
- `x86_64-linux-musl-gcc` is **MISSING**; the on-disk musl binary is **STALE** (pre-v4). The
  banned-dependency-CLASS invariant is verified via `cargo tree` (live lockfile — the musl `--target`
  only selects the triple, it does not need the toolchain). The musl static-LINK + `ldd` +
  reproducible-artifact leg is **CI-only** and is NOT faked here (documented in the gate + docs).
- SMTC LSP is COLD; the authoritative Rust verification is `cargo test` / `cargo clippy`.
