# Phase 30 — VERIFICATION (Widened relational-authz matrix)

**Verdict:** PASS · **Requirements:** AUTHZ-01..05 (all MET) · **SC:** 1–5 (all MET) ·
**Date:** 2026-07-17

Goal-backward verification against the milestone DIFFERENTIATOR + DOMINANT-FP phase (paper §V-C): the
widened cross-tenant + read-only BFLA + operator-gated lifecycle oracles reuse the v4 differential
machinery VERBATIM, every new finding is EARNED (matched control + witness else capped/suppressed), no
fabricated policy, send-monopoly + budget partition + determinism preserved.

## Acceptance evidence (real output)

### `cargo build -p evocrawl` — clean
```
Finished `dev` profile [unoptimized + debuginfo] target(s)
```

### `cargo test` (default) — GREEN, 0 failed
```
DEFAULT TOTAL PASSED: 329   (HEAD 315; +14 = +12 tests/authz_matrix.rs +2 in-module idor unit)
lib unittests:          test result: ok. 157 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
tests/authz_matrix.rs:  test result: ok. 12 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
```
0 failed across all default test binaries.

### `cargo test --features persist` — GREEN, 0 failed
```
PERSIST TOTAL PASSED: 340   (HEAD 326; +14)
lib unittests:          test result: ok. 158 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
tests/authz_matrix.rs:  test result: ok. 12 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
```
0 failed across all persist test binaries.

### The FP-defeating fixtures (all present + PASS)
| # | Property (req) | Test | Result |
|---|---|---|---|
| 1 | cross-tenant leak (positive) → VALIDATED High/Firm (AUTHZ-01/RT:MAJOR-2) | `xtenant_leak_validated_high_firm` | ok |
| 2 | globally-shared (ctrlB2 also sees) → suppressed, no High/Firm (AUTHZ-01) | `xtenant_globally_shared_suppressed` | ok |
| 3 | ctrlB2 absent → capped Medium/Tentative + coverage note (RT:MAJOR-3) | `xtenant_ctrlb2_absent_capped_medium` | ok |
| 4 | BFLA witness scoping: owner+anon 403 + trialLow 2xx ⇒ NO finding (RT:MAJOR-1) | `bfla_witness_needs_triallow_own_denial` | ok |
| 5 | BFLA trialLow OWN denial fires witness → SUSPICIOUS_ACCESS_DIFFERENTIAL | `bfla_triallow_own_denial_fires_finding` | ok |
| 6 | lifecycle no revoked cred → "not assessed" (never clean) (AUTHZ-03) | `lifecycle_no_revoked_credential_not_assessed` | ok |
| 7 | lifecycle took-effect + stale → finding (CWE-613) | `lifecycle_took_effect_and_stale_access_fires` | ok |
| 8 | lifecycle missing took-effect → INCONCLUSIVE (no finding) | `lifecycle_missing_took_effect_is_inconclusive` | ok |
| 9 | honesty contract: all 8 §13.3 rows present + labels (AUTHZ-04/RT:BLOCKER-2) | `coverage_status_all_8_rows_with_trials` (+ `idor::tests::coverage_status_default_has_all_8_rows_with_labels`) | ok |
| 10 | budget: partition NOT starved over 10 candidates (AUTHZ-05a) | `budget_partition_not_starved_over_ten_candidates` | ok |
| 11 | budget: shared detect pool never decremented by enumeration (AUTHZ-05b) | `shared_detect_pool_never_decremented_by_enumeration` | ok |
| 12 | determinism: identical fixtures ⇒ identical findings + ordering | `findings_and_ordering_are_deterministic` | ok |
| 13 | tenant-namespace ≥2 detection (RT:MAJOR-2 clause ii) | `idor::tests::tenant_namespaces_counts_distinct_markers` | ok |

### No new crate — `cargo tree -p evocrawl -e no-dev` unchanged vs HEAD
```
=== default tree diff (HEAD vs now) === IDENTICAL
=== persist  tree diff (HEAD vs now) === IDENTICAL
```

### banned-dep gate — PASS
```
== BUILD-07 banned-dep-class gate: default evocrawl graph (x86_64-unknown-linux-musl, no-dev) ==
  OK: no redb/browser/OpenSSL/native-tls/*-sys in the default graph.
PASS: default binary graph carries no banned dependency class (BUILD-07).
```
`tests/banned_dep_gate.rs: build07_default_graph_carries_no_banned_dependency_class ... ok`
(musl static-link / `ldd` leg is CI-only — SKIPPED locally, per the standing convention. NO musl leg run.)

### Send-monopoly — source-scan GREEN (all new reads via `replay_as_metered`)
```
test review03_send_monopoly_no_direct_reqwest_in_detect ... ok
test evo_send_monopoly_no_direct_reqwest_in_evo ... ok
tests/sec_regression.rs: test result: ok. 7 passed; 0 failed
```
Every new relation read lives in `src/detect/idor.rs` and funnels through
`Harness::replay_as_metered` (the reserved `EnumBudget` partition). The cargo source-scan test is the
LOAD-BEARING gate. `smtc spec run .smtc/analyzers/send-monopoly.yaml` returns UNKNOWN
(`analysis_failed`) — the documented known Rust-sink=0 smtc limitation; the spec text is unchanged and
P31 re-runs it.

### clippy — ZERO new findings vs the pre-existing HEAD baseline
```
HEAD default: 17    now default: 17   (NO DIFF)
HEAD persist: 17    now persist: 17   (NO DIFF)
```
(HEAD baseline confirmed by `git stash` — same `cargo clippy --all-targets` metric. The P30 CLI-flag
expansion newly tripped `clippy::large_enum_variant` on the `Command` enum; a scoped, documented
`#[allow]` — a parse-time-only ergonomics lint, NOT a guard/witness/soundness lint — restores the
baseline. The 17 baseline warnings are pre-existing in `cli.rs`/`config.rs`/`sarif.rs`/etc., untouched.)

## Requirement → evidence

- **AUTHZ-01** — MET. Cross-tenant oracle in `classify_cross_tenant`: owner(A) positive-control
  fingerprint vs same-role `trialB` with `ctrlB2` tenant-noise subtraction; globally-shared suppressed
  (test 2); `SECURITY_BOUNDARY_VIOLATION_VALIDATED` only on the full RT:MAJOR-2 conjunction — control
  set + ≥2 tenant namespaces (`tenant_namespaces`/`TENANT_RE`) + trialB-sees/ctrlB2-doesn't (test 1);
  ctrlB2 absent ⇒ capped Medium/Tentative, no High/Firm (RT:MAJOR-3, test 3).
- **AUTHZ-02** — MET. Read-only BFLA in `classify_bfla`: role-restriction witness is a SEPARATE bool
  fired ONLY by trialLow's own in-window denials (RT:MAJOR-1) — owner/anon 403 never satisfies it
  (test 4); trialLow's own denial fires it (test 5); emits `SUSPICIOUS_ACCESS_DIFFERENTIAL`; never
  admin-always/same-role-denied.
- **AUTHZ-03** — MET. Lifecycle in `classify_lifecycle`: default not-assessed (no revoked cred ⇒ no
  pass + coverage "requires revoked-actor credential / not assessed", test 6); runs only with a
  revoked identity + took-effect control (revoked denied on a known-protected endpoint), else
  INCONCLUSIVE (test 8); took-effect + stale access ⇒ CWE-613 finding (test 7).
- **AUTHZ-04** — MET. `coverage_status()` returns the complete §13.3 8-row set in fixed order with
  honest labels (tests 9, `coverage_status_default_*`); the uniform honesty cap (High/Firm only with
  matched control + witness) is applied per relation (tests 1/3/5).
- **AUTHZ-05** — MET. All relation reads draw from the single `EnumBudget` partition via
  `replay_as_metered`; window enumerated once/identity, classified against all relations; trial-actor
  set capped at one representative + one control per class; default reserved partition 2× budget_max
  when relations configured (RT:MAJOR-4). Partition not starved over 10 candidates (test 10); shared
  detect pool never decremented by an enumeration read (test 11).

## SC1–SC5 (ROADMAP P30)
- **SC1** cross-tenant — MET (tests 1–3). **SC2** read-only BFLA — MET (tests 4–5).
- **SC3** lifecycle — MET (tests 6–8). **SC4** honesty contract leak/suppress/cap — MET (tests
  1/2/3/5/9). **SC5** budget — MET (tests 10–11).

## Caveats (honest)
- The 8-row coverage set is exposed as `IdorDetector::coverage_status()` (the DATA source P31 renders);
  it is NOT yet serialized into `ScanReport` — full multi-format rendering (JSON/NDJSON/SARIF) is P31
  (OUT-08). The finding CLASSES DO appear in default JSON now (via `Finding.kind` +
  `Finding: Serialize`). Wiring coverage into the report serde graph now would grow the default serde
  graph for output-only types before P31 needs it.
- `TENANT_RE` ≥2-namespace detection is a conservative black-box heuristic; a target that surfaces no
  tenant marker never reaches `SECURITY_BOUNDARY_VIOLATION_VALIDATED` (caps at
  `SUSPICIOUS_ACCESS_DIFFERENTIAL`) — never a false VALIDATED.
- The SMTC send-monopoly spec run returns UNKNOWN (Rust-sink=0 known limitation); the cargo
  source-scan test is the load-bearing enforcement and is green.

## Records

```yaml
gate_result:
  record_author: qa
  accountable_owner: qa
  id: gate_result/phase-30-verification
  kind: phase_verification
  gates_subject: .planning/phases/30
  evaluator: Phase30Runner
  verdict: pass
  status: accepted
```
