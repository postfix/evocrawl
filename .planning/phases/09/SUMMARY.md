# Phase 9 — Summary: Independent Security Review of v1 & Remediation

**Status:** COMPLETE
**Date:** 2026-07-15
**Requirements:** REVIEW-01 ✓, REVIEW-02 ✓, REVIEW-03 ✓

## Phase Goal

An independent, adversarial security review of the shipped v1.0 Rust binary covering five
target areas, remediation of every High finding, and whole-crate re-runnable SMTC specs that
will gate the Phase 10–13 detection code.

## Five Audit Targets

| Target | Verdict | Tier | Finding |
|--------|---------|------|---------|
| SEC-02: Credential-origin gate | **PASS** | Manual-read | None |
| SEC-01 / SSRF: Redirect scope | **PASS** | Manual-read | DNS-rebinding noted (design choice, risk-accepted) |
| QuickJS Tier-4 sandbox | **PASS** | Manual-read | None |
| Secret non-leak | **PASS** | Manual-read | Secret.Serialize informational note (not a finding) |
| Parser / resource exhaustion | **gaps_found → FIXED** | Manual-read | F09-01 (High) — remediated |

## Finding

**F09-01 (High): Unbounded HTTP response body reads**
- Root cause: `resp.text().await` at `crawl.rs:787` and `resp.bytes().await` at `robots.rs:66`
  had no body-size cap; a hostile server returning a large body forces unbounded allocation.
- Fix: Added `const MAX_BODY_BYTES = 10 MiB` guard (content-length + actual-bytes) to
  `src/crawl.rs`; `const MAX_ROBOTS_BYTES = 512 KiB` guard to `src/robots.rs`.
- Regression tests: `tests/sec_regression.rs` — 3 F09-01 tests, all passing.

## SMTC Specs (REVIEW-03)

| Spec | File | Kind | Phase 9 run |
|------|------|------|-------------|
| `sec02-credential-origin` | `.smtc/analyzers/sec02-credential-origin.yaml` | taint_query | PASS (0 findings) |
| `send-monopoly` | `.smtc/analyzers/send-monopoly.yaml` | taint_query | PASS (baseline, no detect/ yet) |

**Send-monopoly fireable enforcement:** `tests/sec_regression.rs::review03_send_monopoly_no_direct_reqwest_in_detect`
— PASS (Phase 9 baseline), FAIL on deliberate bypass (proven by negative control).

**SMTC limitation:** Taint analysis indexes JS call sites (33 sinks, all JS). Rust-level
enforcement is via Manual-read audit (SEC-02) and cargo test (send-monopoly). SMTC specs serve
as architectural contracts and will gain Rust taint coverage as the daemon matures.

## Test Suite

| Suite | Count | Status |
|-------|-------|--------|
| `cargo test` (default) | 98 | All pass ✓ |
| `cargo test --features jstier4_qjs` | 109 | All pass ✓ |
| `cargo test --test sec_regression` | 4 | All pass ✓ |

## Standing Invariants

- **Single static binary:** build was not touched; existing musl binary unaffected.
- **No new C/TLS dep:** only `src/crawl.rs` and `src/robots.rs` modified (no new dependencies).
- **Deterministic tests:** all 4 new tests use in-process fixtures; no external network.
- **Send-monopoly spec:** PASS baseline (no detect/ module exists).

## Phase Verdict

**PASS** — REVIEW-01, REVIEW-02, and REVIEW-03 all satisfied. One High finding remediated.
Detection work (Phases 10–13) is unblocked.

## Artifacts

- `.planning/phases/09/AUDIT.md` — full threat model + taint audit with evidence citations
- `.planning/phases/09/PLAN.md` — execution plan
- `.planning/phases/09/CONTEXT.md` — phase context and decisions
- `src/crawl.rs` — F09-01 fix: MAX_BODY_BYTES guard
- `src/robots.rs` — F09-01 fix: MAX_ROBOTS_BYTES guard
- `tests/sec_regression.rs` — 4 regression tests (3 exhaustion + 1 send-monopoly)
- `.smtc/analyzers/sec02-credential-origin.yaml` — REVIEW-03 SEC-02 spec
- `.smtc/analyzers/send-monopoly.yaml` — REVIEW-03 send-monopoly spec
