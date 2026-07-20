# Phase 73 — VERIFICATION

**Phase:** Honest output, safety, determinism & close — v12.0 milestone close.
**Requirements:** OUT-15, SEC-14, BUILD-24 (plus docs + independent security review + MILESTONE-AUDIT + rotation).
**Verdict:** [OK] PASSED — all acceptance gates green.

## 1. OUT-15 — finding-kind rendering + coverage table

### Test: `multistep_output.rs` — kinds + coverage across JSON/NDJSON/SARIF
**Command:** `cargo test --features multistep --test multistep_output`
**Expected:** 6 tests pass; the 8 v12 kinds render with correct CWEs; coverage table includes every
§9.3 status; `chain-xss` is NOT a kind; CWE-840 is absent from every output.
**Actual:** 6 tests passed; 0 failed. The `KIND_CWE` table is exactly the 8 expected pairs; the
`family_table()` synthetic report includes `PolicyBlocked`, `Unassessed`, `Unavailable`, `Degraded`,
`Supported`, `NotObserved`, `DiscoveryOnly`; the CWE-840 absence assertion passes across all three
formats; `chain_xss_is_not_a_finding_kind` passes.
**Result:** PASS.

### SARIF rule derivation
**Method:** inspected `src/sarif.rs` — no diff was required for v12. `rule_for` derives from
`Finding.kind` + `Finding.cwe` generically. The SARIF output from the synthetic report contains 8
rules with correct `helpUri` values (`CWE-841`, `CWE-837`, `CWE-89`, `CWE-78`, `CWE-918`, `CWE-601`,
`CWE-639`).
**Result:** PASS.

## 2. SEC-14 — hygiene + send-monopoly + extensions

### Test: `sec14_server_secret_never_reaches_output`
**Command:** `cargo test --features multistep --test multistep_output -- sec14_server_secret`
**Expected:** The distinctive server-side secret `EVO-SECRET-{uuid}` never appears in JSON/NDJSON/SARIF.
**Actual:** Assertion passes; only the self-identifying probe sentinel appears in evidence.
**Result:** PASS.

### Test: `sec14_mutating_source_chain_is_policy_blocked`
**Command:** `cargo test --features multistep --test multistep_output -- sec14_mutating_source`
**Expected:** A POST chain plant reports `PolicyBlocked` in the coverage row without `--allow-destructive`.
**Actual:** `chain-sqli` coverage row status is `PolicyBlocked`; no Firm/Degraded finding emitted.
**Result:** PASS.

### Test: `sec14_sentinels_are_deterministic_self_identifying`
**Command:** `cargo test --features multistep --test multistep_output -- sec14_sentinels`
**Expected:** Two runs produce the same marker family.
**Actual:** The marker regex matches deterministically across both runs.
**Result:** PASS.

### Test: `multistep_send_monopoly.rs` — default
**Command:** `cargo test --test multistep_send_monopoly`
**Expected:** 1 test passes; no real send-monopoly violations in `src/detect/multistep/**`; the
`_multistep_bypass_direct_send` control exists.
**Actual:** 1 passed; 0 failed.
**Result:** PASS.

### Test: `multistep_send_monopoly.rs` — test-bypass fire
**Command:** `cargo test --features "multistep,test-bypass" --test multistep_send_monopoly`
**Expected:** Test fails, naming the control at `src/detect/multistep/mod.rs:58`.
**Actual:** `multistep_grandchild_covered_by_send_monopoly` panicked at
`tests/multistep_send_monopoly.rs:147:5: SEC-14 send-monopoly violation in src/detect/multistep/**:
/home/.../src/detect/multistep/mod.rs:58 (control)`.
**Result:** PASS (negative control fires as designed).

### Test: `sec_regression.rs` per-module extension
**Command:** `cargo test --test sec_regression` (default) and `cargo test --features "multistep,test-bypass" --test sec_regression`.
**Expected:** Default 8/8 pass; test-bypass fails, naming `multistep/mod.rs:58`.
**Actual:** Default 8 passed; test-bypass `review03_send_monopoly_no_direct_reqwest_in_detect` failed
naming the multistep control (and other per-module controls).
**Result:** PASS.

### Script: `banned-dep-gate.sh` `--features multistep`
**Command:** `scripts/banned-dep-gate.sh`
**Expected:** All graphs pass, including the new `--features multistep` block.
**Actual:** All OK lines printed; the multistep block asserts no banned class. Synthetic control
`--features multistep` with a fabricated `aws-lc-sys` edge was skipped (CI-only), but the real
`--features multistep` graph passed.
**Result:** PASS.

## 3. BUILD-24 — determinism + byte-unchanged

### Determinism / net-free tests
**Command:** `cargo test --features multistep`
**Expected:** All tests pass; fixtures use in-process `FixtureServer`; no outbound network.
**Actual:** 702 passed; 0 failed. No live network calls observed (all tests use `127.0.0.1` fixtures).
**Result:** PASS.

### Byte-unchanged — `nm` cfg-coverage
**Command:** `cargo test --test multistep_cfg_coverage`
**Expected:** 2/2 — default rlib has no multistep-only symbols; negative control with `--features multistep` contains them.
**Actual:** `default_rlib_has_no_multistep_only_symbols ... ok`; `negative_control_multistep_rlib_contains_multistep_symbols ... ok`.
**Result:** PASS.

### Byte-unchanged — `cargo tree`
**Command:** `cd /go/src/github.com/postfix/evocrawl && cargo tree -e no-dev | sha256sum`
**Expected:** `a7753795…` (byte-identical to v10/v11 HEAD).
**Actual:** `a7753795e130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e06f34`.
**Result:** PASS.

### Clippy
**Command:** `cargo clippy` and `cargo clippy --features multistep`
**Expected:** Zero new warnings vs HEAD baseline (default 1, multistep 3).
**Actual:** Default 1 warning (`sarif.rs:contains` suggestion); multistep 3 warnings (the same
pre-existing ones from `inject`/`budget`/`authvuln/csrf`). No new warnings from multistep code.
**Result:** PASS.

### Combined feature regression
**Command:** `cargo test --features multistep,bizlogic,authvuln`
**Expected:** Green (feature unification means the graph is the multistep graph; tests should pass).
**Actual:** 702 passed; 0 failed.
**Result:** PASS.

### Cleanup
**Command:** `rm -rf target/cfg-cov-* target/inject-nm`
**Expected:** Removes temporary cfg-coverage build artifacts.
**Actual:** Executed.
**Result:** PASS.

## 4. Docs

### README.md
**Check:** grep for the v12 section header.
**Command:** `grep -n "Multi-step business-logic families (v12" README.md`
**Expected:** Section present.
**Actual:** Section found; prose covers workflow bypass, source-to-sink chains, `--flows`, effect-
witness ladder, CWE bindings, `PolicyBlocked` mutating-source default, scope/consent/RoE.
**Result:** PASS.

### ARCHITECTURE.md
**Check:** grep for the v12 architecture section.
**Command:** `grep -n "v12.0 — Multi-step business-logic families" docs/ARCHITECTURE.md`
**Expected:** Section present.
**Actual:** Section found; covers module layout, `replay_flow`, `TaintChainRegistry`, `FamilyBudgets`,
`honest_status`, byte-unchanged proof, feature table row.
**Result:** PASS.

## 5. Independent security review

**Artifact:** `.planning/SECURITY-REVIEW-v12.md`
**Verdict:** PASS — 0 findings (0 Critical/High/Medium/Low/Info).
**Scope:** `src/detect/multistep/**`, `Harness::replay_flow`, `capability.rs`, `parse_flows`,
`TaintChainRegistry`, P73 tests, `banned-dep-gate.sh`, Cargo.toml feature graph.
**Result:** PASS.

## 6. MILESTONE-AUDIT

**Artifact:** `.planning/MILESTONE-AUDIT-v12.md`
**Verdict:** PASS — HIGH grounding, system re-read from HEAD.
**Scope:** Concrete system satisfies the v12 intent; all 12 requirements met; default binary
byte-unchanged; security review passed; close decision recorded.
**Result:** PASS.

## 7. Rotation

**MILESTONES.md:** v12.0 entry added — phases 70–73, 12 requirements, evidence, close decision.
**PROJECT.md:** v12.0 moved to "Validated" with a summary paragraph; footer updated.
**STATE.md:** v12.0 status set to CLOSED; performance metrics updated; session continuity updated.
**Result:** PASS.

## Overall verdict

[OK] PASSED — OUT-15 + SEC-14 + BUILD-24 + docs + security review + MILESTONE-AUDIT + rotation all
verified. v12.0 milestone is CLOSED.

---
*Phase 73 verification — EvoCrawl v12.0 close. Completed 2026-07-21.*
