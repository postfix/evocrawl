---
author: Phase25Gates
phase: 25
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
---

# Phase 25 — Safety spec & determinism suite (mechanical gates)

## What this phase delivers
The objective, testable safety + determinism gates over the v4 egress (multipart upload, BOLA
enumeration) and stochastic paths (BOLA order, `UploadGen` + semantic repr, taint markers, resumed
RNG), re-run against the **final integrated** P21–P24 code. This is a **consolidation + hardening**
phase: it adds no product features. It audits what P21–P24 already prove, cites those tests, and
fills only the genuine cross-cutting gaps.

## The verifiable bar (Q it establishes)
- **SEC-05** — the module-scoped send-monopoly enforcement covers the new v4 egress; the text-scan
  gate passes on real code, the negative control (`--features test-bypass`) FIRES, and a NEW
  **high-throughput** guard test proves scope/method/destructive/budget/rate hold under many
  concurrent multipart uploads + BOLA enumeration reads (the phase's signature artifact).
- **BUILD-08** — the deterministic, network-free suite covers **all** new stochastic paths with
  byte/decision-log identity across two runs at a fixed seed; write-egress fixtures reset per run or
  drive off canned responses; redb-backed tests scope their db per run.

## P it assumes (inherited, verified on disk)
- Send-monopoly gate chain in `src/detect/harness.rs`; `submit_form_multipart` lives INSIDE
  `harness.rs` (auto-covered by the module-scoped spec); BOLA enumeration reuses
  `replay_as_metered`/`inject_as` in `harness.rs`. The `#[cfg(feature="test-bypass")]`
  `_evo_bypass_direct_send` control exists in `src/evo/execute.rs` (fireable negative control).
- Baseline: 263 default tests green, 269 under `--features persist`, git clean at HEAD (P24).

## Substrate caveats (honest)
- SMTC LSP is **COLD** (`lsp_available:false`). The `smtc spec run` of `send-monopoly.yaml` returns 0
  findings but `find_sinks` matches 0 call sites → the result is **vacuous, not authoritative**. The
  AUTHORITATIVE send-monopoly gate is the text-scan tests + the fireable `--features test-bypass`
  negative control (per MAP.md).
- `x86_64-linux-musl-gcc` is **MISSING** and the on-disk musl binary
  (`target/x86_64-unknown-linux-musl/release/evocrawl`) is **STALE** (pre-integration). The
  banned-dependency-CLASS invariant is verified via `cargo tree` (live manifest/lockfile); a
  stale-binary `ldd` pass is NOT counted as proof.
