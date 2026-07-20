# Phase 72 — VERIFICATION

**Verdict:** ✅ ALL ACCEPTANCE CRITERIA MET. Real oracles, no stubs.

## Requirements delivery

### MULTISTEP-05 — chain plant→observe→correlate ✅
- `src/detect/multistep/chain.rs`: `ChainDetector` plants a `TaintGen`-minted sentinel at a
  source endpoint via the EXISTING `Harness::inject` door, records a `PendingChain` in the P70
  `TaintChainRegistry`, observes the sink via `Harness::observe`, and correlates via
  `drain_and_correlate_chains`.
- Run-scoped unguessable token: `TaintGen::next_marker(family)` — 32-hex splitmix64 tail.
  Different seeds → different markers → stale-taint FP killed.
  **Verified**: `taintgen_markers_are_run_scoped_and_unguessable` — different seeds produce
  different markers; markers exceed `MIN_ENTROPY_HEX`.
- Reflection-only ⇒ Degraded (Tentative, `cwe: None`).
  **Verified**: `reflection_only_is_degraded_no_cwe` — marker surfaces but no execution witness
  ⇒ Tentative, cwe: None.
- NOT `MintedToken`, NOT `drain_and_correlate` (per [RT:taintchainregistry-mintedtoken-mismatch]):
  uses `ChainToken { marker }` + `drain_and_correlate_chains` (synchronous).
  **Verified**: `registry_record_take_on_correlation` — registry empty after correlation.

### MULTISTEP-06 — 5 sink-class oracles ✅
Each with a per-sink execution witness for Firm (generalizes v8 `ConfidenceRule::ByProtocol`):
- **SQLi (CWE-89)**: `sqli_chain_fires_firm_on_dbms_error` — Firm on MySQL syntax error.
- **cmdi (CWE-78)**: `cmdi_chain_fires_firm_on_arithmetic_canary` — Firm on arithmetic canary
  product (shell computed `$((a*b))`).
- **SSRF (CWE-918)**: `ssrf_chain_fires_firm_on_http_callback` — Firm on HTTP callback log
  (v8 OAST callback, net-free mock).
- **open-redirect (CWE-601)**: `redirect_chain_fires_firm_on_off_origin_location` — Firm on
  `Location` header host matching canary (v7 `retain_headers`).
- **authz (CWE-639)**: `authz_chain_fires_firm_on_privilege_boundary` — Firm on marker surfacing
  in privileged admin context (v5+v2 IDOR privilege boundary).

### [FORK:chain-plant-destructive] ✅
- `policy_blocked_without_allow_destructive` — POST plant at mutating source gated off (gate 2)
  without `--allow-destructive` ⇒ `PolicyBlocked` coverage status, no findings. Never a false
  clean.

### Firing negative controls ✅
- `marker_not_surfaced_no_finding` — marker did NOT reach the sink ⇒ no finding, `NotObserved`
  coverage. The negative control: a broken chain produces no finding.
- `acceptance_matrix_cwe_only_on_firm` — every Firm finding HAS a CWE; every Degraded finding
  does NOT. The honesty matrix holds.
- `no_flows_reports_unavailable` — no declared flows ⇒ `Unavailable` (never false clean).
- `no_matching_sink_class_reports_not_observed` — a flow with `sink_class="ssrf"` does not
  match the SQLi detector ⇒ no candidates extracted.

## Gate evidence

| Gate | Command | Result |
|------|---------|--------|
| default `cargo build` | `cargo build` | ✅ 0 warnings |
| `cargo build --features multistep` | `cargo build --features multistep` | ✅ 1 pre-existing warning (inject/budget `unused_mut`) |
| default `cargo test` | `cargo test` | ✅ **366** passed, 0 failed (== P71 baseline; byte-unchanged default) |
| `cargo test --features multistep` | `cargo test --features multistep` | ✅ **696** passed, 0 failed (683 + 13 delta) |
| nm cfg-coverage | `cargo test --features multistep --test multistep_cfg_coverage` | ✅ **2/2** (default rlib has no `ChainDetector`/`ChainClass`; multistep rlib has them) |
| cargo-tree default sha256 | `cargo tree -e no-dev \| sha256sum` | ✅ `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34` (byte-identical) |
| clippy `--features multistep` | `cargo clippy --features multistep` | ✅ **3 pre-existing** (inject/budget, sarif, authvuln/csrf), **0 new** from P72 |
| sec_regression required-files | `cargo test --features multistep --test sec_regression` | ✅ **8/8** pass; `multistep/chain.rs` in required-files list |
| sec_regression fires (test-bypass) | `cargo test --features "multistep,test-bypass" --test sec_regression` | ✅ fires (detect_negative controls detect the `_bypass_direct_send` functions) |

## Test inventory (tests/multistep_chain.rs — 13 tests)

| Test | Class | What it proves |
|------|-------|----------------|
| `sqli_chain_fires_firm_on_dbms_error` | SQLi 89 | Firm finding with CWE-89 on DBMS error witness |
| `cmdi_chain_fires_firm_on_arithmetic_canary` | cmdi 78 | Firm finding with CWE-78 on arithmetic canary |
| `ssrf_chain_fires_firm_on_http_callback` | SSRF 918 | Firm finding with CWE-918 on HTTP callback |
| `redirect_chain_fires_firm_on_off_origin_location` | redirect 601 | Firm finding with CWE-601 on off-origin Location |
| `authz_chain_fires_firm_on_privilege_boundary` | authz 639 | Firm finding with CWE-639 on privilege boundary |
| `reflection_only_is_degraded_no_cwe` | SQLi | Degraded (Tentative, cwe: None) — reflection-only |
| `marker_not_surfaced_no_finding` | SQLi | No finding — marker did not reach sink (negative control) |
| `taintgen_markers_are_run_scoped_and_unguessable` | — | TaintGen markers are high-entropy + run-scoped |
| `policy_blocked_without_allow_destructive` | SQLi | PolicyBlocked — mutating source gated off |
| `registry_record_take_on_correlation` | authz | Registry empty after take-on-correlate dedup |
| `no_matching_sink_class_reports_not_observed` | — | No candidates when sink_class doesn't match |
| `no_flows_reports_unavailable` | — | Unavailable when no declared flows |
| `acceptance_matrix_cwe_only_on_firm` | all | Firm⇒has-CWE; Degraded⇒no-CWE honesty matrix |
