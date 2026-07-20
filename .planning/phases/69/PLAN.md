---
author: architect
responsible: architect
phase: 69
plan_version: 1
hard_bar: true
---

# Phase 69 — PLAN (Honest output, safety, determinism & close)

**Goal:** OUT-14 + SEC-13 + BUILD-22 delivered + docs + independent security review + MILESTONE-AUDIT
+ artifact rotation. The milestone-close phase. **No forks** (resolved in CONTEXT); the security
review is the load-bearing gate.

## Sub-plans

### A. OUT-14 — finding-kind rendering + coverage table (CWE-681 re-bind + output test)

**A1. CWE-681 re-bind** (`src/detect/bizlogic/non_negative.rs`, 3 lines):
- Line 7 doc comment: `CWE-1284` → `CWE-681` + rationale.
- Line 236: `cwe: Some(1284)` → `cwe: Some(681)`.
- Line 248 evidence: `CWE-1284` → `CWE-681`.
- `tests/bizlogic_non_negative.rs:213,216`: comment + assertion `1284` → `681`.

Result: the four kinds bind {1284, 681, 20, 20} = the full OUT-14 CWE set.

**A2. `tests/bizlogic_output.rs`** (new, `#![cfg(feature = "bizlogic")]`, mirrors `authvuln_output.rs`):
- `KIND_CWE` table: the 4 bizlogic kinds + their CWEs.
- `FAMILIES`: the 4 family names (`numeric-bounds`/`non-negative`/`enum-role`/`cross-field`).
- `family_table()`: exercises the FULL honest lattice incl. `PolicyBlocked` (money-moving) +
  `Unassessed` (budget cap) + `Unavailable`/`Degraded`/`Supported`/`NotObserved` — every §9.3
  status present, none omitted.
- `bizlogic_kinds_and_coverage_render_in_every_format`: JSON + NDJSON + SARIF — every family +
  every status renders; never `not_present`/`clean`/CWE-840; every kind auto-derives a SARIF
  rule with the correct CWE helpUri (shipped `rule_for`, zero SARIF edits).

**Acceptance:** `cargo test --features bizlogic --test bizlogic_output` green; the CWE set is
exactly {20, 1284, 681}; SARIF derives generically (no `sarif.rs` diff).

### B. SEC-13 — hygiene + send-monopoly grandchild control

**B1. `tests/bizlogic_output.rs` (SEC-13 hygiene section):**
- `sec13_sentinel_never_reaches_output`: feed the real `NumericBoundsDetector` a fixture that
  accepts out-of-bounds values; assert the distinctive probe sentinels + the probe-counter id
  NEVER appear as a raw secret in JSON/NDJSON/SARIF (sentinels ARE in evidence by design —
  they're self-identifying boundary markers, NOT captured secrets; the test asserts no
  CAPTURED credential/PII leaks, mirroring SEC-02).
- `sec13_money_moving_policy_blocked_in_coverage`: a `SpecDerived` non-negative invariant on a
  `/checkout`-class endpoint stays `PolicyBlocked` in the coverage row (money-moving blocked
  unless user-declared; [FLAG:money-blocked-by-default]).

**B2. `tests/bizlogic_send_monopoly.rs`** (new, default `cargo test`, mirrors
`authvuln_send_monopoly.rs`): reads SOURCE text of `src/detect/bizlogic/**`; asserts (1) every
required file is scanned; (2) the `_bizlogic_bypass_direct_send` control exists; (3) zero real
violations by default; (4) the control counts as a violation under `--features test-bypass`
(genuinely fireable grandchild proof).

**B3. Sentinel determinism** (in `bizlogic_output.rs` or inline): the `PROBE_COUNTER` is an
`AtomicUsize` (deterministic); breach sentinels are fixed exact values (not RNG-derived). A
test asserts two runs over the same fixture produce the same probe set (sentinel stability).

**Acceptance:** `cargo test --test bizlogic_send_monopoly` green (default); FIRES under
`--features test-bypass`; hygiene tests green under `--features bizlogic`.

### C. BUILD-22 — determinism + byte-unchanged re-verify

**C1. Determinism verification** (observational, no new code): all bizlogic tests are net-free
(in-process `FixtureServer`); `PROBE_COUNTER` is `AtomicUsize`; breach sentinels are fixed
literals. Verify `cargo test --features bizlogic` is green + deterministic (same count on
re-run). Document the default count delta vs v10 (360) — expected +2 (the two new default-running
test files' cfg-gated bodies compile to zero default tests, but the send-monopoly source-scan
runs on default; net delta documented at close).

**C2. BUILD-21 re-verify at close:**
- `cargo test --test bizlogic_cfg_coverage` → 2/2 (nm cfg-coverage; default rlib clean).
- `cargo tree -e no-dev` default graph sha256 == P68 HEAD (`a7753795…`).
- clippy (default + `--features bizlogic`) == HEAD baseline (zero new).
- `cargo test --features bizlogic,inject,proto` regression green.
- `rm -rf target/cfg-cov-* target/inject-nm` after.

**Acceptance:** nm 2/2; cargo-tree byte-identical; clippy == HEAD; combined regression green.

### D. Docs — README + ARCHITECTURE

**D1. README.md:** new "Typed-invariant business-logic families (v11, `bizlogic`)" section —
the four families, `--invariants` flag, the sourcing honesty (Declared | SpecDerived only),
the acceptance-only Tentative/Degraded ladder (Firm deferred), CWE-20/1284/681, the
money-moving PolicyBlocked default (declaration-as-consent), scope/consent/RoE. Feature block
+ prose (mirror the v9/v10 section shape).

**D2. docs/ARCHITECTURE.md:** new "v11.0 — Typed-invariant business-logic families" section —
the four-part `src/detect/bizlogic/` module, the probe engine (4-way matrix + sentinel-
asymmetry), the exact-decimal `dec` module, the `FamilyBudgets` separation, the
`honest_status` ADD+DELEGATE, the byte-unchanged proof. Feature table row.

### E. Independent security review → `.planning/SECURITY-REVIEW-v11.md`

Real review (in-band, security-engineer role): enumerate sources/sinks/sanitizers; taint paths
(probe values → findings/output); send-monopoly (`bizlogic/**` recursive scan + grandchild
control); honesty (claims match code — Tentative/Degraded/PolicyBlocked); credential hygiene
(no captured secret/PII in findings/logs); parse-safety (`--invariants` JSON parse, `dec`
hostile-input, cross-field relation parser). Grade by severity. **0 High/Critical expected.**

### F. MILESTONE-AUDIT → `.planning/MILESTONE-AUDIT-v11.md`

Re-read the BUILT system at HEAD (not the SUMMARYs): does it satisfy the v11 intent + every req?
PASS, HIGH grounding. Mirror the v10 audit shape.

### G. Rotation (final close step)

- `MILESTONES.md`: add v11.0 entry (shipped phases 65–69, 12 reqs, evidence, close decision).
- `PROJECT.md`: v11.0 → Validated section + footer.
- `STATE.md`: v11.0 CLOSED.

## Execution order

A (CWE re-bind) → B (tests) → run targeted → C (gates) → D (docs) → E (security review) →
F (audit) → G (rotation) → SUMMARY + VERIFICATION → commit each artifact.

## Risk

Low — standard close shape. The CWE-681 re-bind is a 3-line change with a firing test. The
security review is the load-bearing gate (0 High/Critical expected — the bizlogic tree adds NO
egress, NO new crate, NO new door).
