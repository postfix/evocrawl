---
author: architect
responsible: architect
phase: 69
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
parent_artifacts: [.planning/ROADMAP.md, .planning/REQUIREMENTS.md, .planning/phases/68/SUMMARY.md]
---

# Phase 69 — CONTEXT (Honest output, safety, determinism & close)

**Requirements:** OUT-14, SEC-13, BUILD-22. **Role:** the milestone-close phase (the shipped
v7-P45 / v9-P59 / v10-P64 shape). Findings, coverage, safety gates, determinism, docs,
independent security review, milestone audit + artifact rotation.

## System re-read at HEAD (grounding, NOT the SUMMARYs)

P65–P68 shipped + committed (`d77d688`→`7274f47`). The four bizlogic families are REAL oracles
with REAL differential code — verified by re-reading the source, not the phase notes:

| Family | File | Finding kind | CWE (HEAD) | Confidence |
|--------|------|--------------|------------|------------|
| numeric-bounds | `numeric_bounds.rs` | `numeric-bounds-violation` | 1284 | Tentative |
| non-negative | `non_negative.rs` | `non-negative-violation` | 1284 | Tentative/Degraded |
| enum-role | `enum_role.rs` | `enum-or-role-violation` | 20 | Tentative |
| cross-field | `cross_field.rs` | `cross-field-violation` | 20 | Tentative |

**The probe engine (`probe.rs`):** the 4-way acceptance matrix + sentinel-asymmetry guard,
composed over the EXISTING `Harness::inject` door. Each oracle builds a `ProbeSpec`
(in-bounds baseline + two DISTINCT breach sentinels); `differential_probe` runs 2 stability
baselines + 2 breaches, classifies Violation/Silence/PolicyBlocked/BudgetExhausted.
Sentinels are **deterministic self-identifying markers** (fixed exact values `-1`/`-0.01`/
`hi+1`; a `static PROBE_COUNTER: AtomicUsize` suffix `[probe#{id:x}]`) — never captured
secrets/PII (SEC-13).

**Output plumbing (OUT-14):** SARIF `rule_for` (`detect/sarif.rs:64`) **auto-derives** the rule
from `Finding.kind` + `Finding.cwe` (zero SARIF changes — verified). Each detector implements
`family_coverage() -> Vec<FamilyCoverage>` (honest §9.3 statuses). `ScanReport` serializes
across JSON / NDJSON / SARIF. `honest_status` lives in ONE shared impl at `capability.rs:169`.

**Safety (SEC-13):** the path-aware `sec_regression.rs` tripwire (P65, `[RT:send-monopoly-coverage-tripwire]`)
covers `bizlogic/**` by relative path + asserts the per-module `_bizlogic_bypass_direct_send`
control exists; the control FIRES under `--features test-bypass`. `FamilyBudgets` is a SEPARATE
struct (v7/v9 budget lists byte-unchanged).

## Design forks — resolved in-band (none escalated)

- **[FORK:cwe-681-binding]** — OUT-14 requires CWE-20/1284/681 across the four kinds (never
  CWE-840). HEAD binds only {20, 1284} — CWE-681 is unused. **RESOLVED: re-bind
  `non-negative-violation` → CWE-681** ("Improper Conversion between Numeric Types"): a
  negative value accepted where non-negative is required is the textbook sign-conversion /
  signed↔unsigned wraparound failure (the oracle sends exact-negative sentinels `-1`/`-0.01` —
  the sign boundary IS CWE-681's domain). `numeric-bounds` keeps CWE-1284 (quantity out of
  declared min/max). This completes {20, 1284, 681}, each semantically defensible. A 3-line code
  change (doc comment + `cwe:` value + evidence string) + 1 test-assertion update. NOT a fork —
  an OUT-14 output-honesty correction.

- **No other forks.** The close shape is proven (v7/v9/v10 precedent); the security review is
  the load-bearing gate.

## Scope (the P69 deliverables)

1. **OUT-14** — the CWE-681 re-bind + a comprehensive output test (`tests/bizlogic_output.rs`):
   4 kinds + CWEs render across JSON/NDJSON/SARIF (auto-derived `rule_for`); every §9.3 status
   incl. `PolicyBlocked` + `Unassessed` renders (never silently omitted); never `not_present`/
   `clean`/CWE-840.
2. **SEC-13** — credential/value hygiene test (no sentinel/secret/PII leaks into any output —
   SEC-02 precedent); money-moving/blocked classes shown in coverage rows; the
   `bizlogic_send_monopoly.rs` grandchild control proof (covers `bizlogic/**` + fires under
   test-bypass); sentinel determinism verification.
3. **BUILD-22** — determinism verification (net-free fixtures; `AtomicUsize` counters; fixed
   sentinel values); per-family `FamilyBudgets` separate; default cargo-test count delta vs v10
   (360) documented; `--features bizlogic` + `--features bizlogic,inject,proto` green.
4. **Docs** — README + ARCHITECTURE refreshed with the four families + scope/consent/RoE.
5. **Security review** → `.planning/SECURITY-REVIEW-v11.md` (real review: sources/sinks/
   sanitizers, taint, send-monopoly, honesty, credential hygiene, parse-safety; graded;
   0 High/Critical expected).
6. **MILESTONE-AUDIT** → `.planning/MILESTONE-AUDIT-v11.md` (re-read the BUILT system at HEAD;
   PASS, HIGH grounding).

## Non-goals

- No new finding kind, no new CWE beyond {20,1284,681}, no SARIF edits, no new Harness door,
  no new crate, no new `Locus`. The CWE-681 re-bind is the ONLY code change to a shipped oracle.
- Firm-witness readback stays deferred (v11.x, `--allow-destructive`).
