# Phase 71 — VERIFICATION

**Verdict:** ✅ ALL ACCEPTANCE CRITERIA MET. Real oracles, no stubs.

## Requirements delivery

### MULTISTEP-01 — `--flows <path>` JSON declaration ✅
- `src/detect/multistep/flows.rs`: `parse_flows()` parses JSON into `DeclaredFlow`/`Step`/
  `FlowVariant`/`WitnessSpec` (ordered steps, auth transitions, privileged-action marker).
- Declared-only (anti-inference): `source` stamped `Declared` regardless of user input; 18 unit
  tests + 12 rejection-path tests prove invalid declarations NEVER silently drop.
- `--flows` CLI flag wired (`cli.rs` + `main.rs`); fail-fast on invalid with clear error.
- **Verified**: `cargo test --features multistep --lib multistep::flows` → 18/18 pass.

### MULTISTEP-03 — step-SKIP oracle (CWE-841) ✅
- `WorkflowBypassDetector::probe_skip`: attempts privileged step without prerequisite via
  `Harness::inject` (the EXISTING door — NOT `replay_flow`).
- Effect-witnessed: `Harness::observe` on `witness.readback_url` checks for probe marker.
- CWE-841 on Firm only (marker surfaced); Tentative (cwe: None) on acceptance-only.
- **Verified**: `skip_probe_fires_firm_on_vulnerable_target` — Firm finding with CWE-841 on
  vulnerable fixture (checkout without cart → marker in /orders).

### MULTISTEP-04 — step-REPLAY (CWE-837) + step-REORDER (CWE-841) ✅
- **REPLAY**: `probe_replay` injects twice (marker_a, marker_b); both accepted ⇒ CWE-837.
  `replay_probe_fires_firm_on_vulnerable_target` — Firm with CWE-837.
- **REORDER**: `probe_reorder` attempts step before prerequisite; accepted ⇒ CWE-841.
  `reorder_probe_fires_firm_on_vulnerable_target` — Firm with CWE-841.
- Both effect-witnessed (readback marker surfacing ⇒ Firm).

### MULTISTEP-07 — effect-witness honesty ✅
- `readback_without_effect_is_tentative_no_cwe` — accepts step but marker absent in readback ⇒
  Tentative, cwe: None (Degraded). CWE-841 NOT emitted.
- `acceptance_matrix_cwe_only_on_firm` — every Firm finding HAS a CWE; every Tentative does NOT.
- `secure_target_no_findings_negative_control` — SECURE fixture (403/409 on all probes) ⇒ zero
  findings; coverage NOT Supported.
- `no_flows_reports_unavailable` — no declared flows ⇒ Unavailable (never false clean).
- `policy_blocked_without_allow_destructive` — destructive POST gated ⇒ PolicyBlocked.

## Gate evidence

| Gate | Command | Result |
|---|---|---|
| default cargo test | `cargo test` | ✅ 366 passed, 0 failed |
| multistep cargo test | `cargo test --features multistep` | ✅ 683 passed, 0 failed |
| nm cfg-coverage | `cargo test --test multistep_cfg_coverage` | ✅ 2/2 (default: no `WorkflowBypassDetector`/`parse_flows`; multistep: present) |
| cargo-tree byte-identical | `cargo tree -e no-dev \| sha256sum` | ✅ `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34` |
| clippy == HEAD | `cargo clippy --features multistep` | ✅ 3 pre-existing (inject/budget, sarif, csrf); 0 new from P71 |
| sec_regression | `cargo test --test sec_regression` | ✅ 8/8 pass; required-files include `multistep/flows.rs` + `multistep/workflow.rs` |
| sec_regression fires | `cargo test --features multistep,test-bypass --test sec_regression` | ✅ FAILS (genuinely fireable — controls compile + scanner catches) |
| default build clean | `cargo build` | ✅ 0 warnings |

## Test delta

- P70 baseline: default 366, multistep 656.
- P71: default 366 (unchanged), multistep 683 (+27: 18 flows parser unit tests + 9 workflow oracle
  integration tests).

## Net-free fixture

`tests/multistep_workflow.rs` uses the in-process `FixtureServer` (login→cart→checkout→confirm):
- **VULNERABLE mode**: POST /checkout without cart → 200 + marker in /orders; re-submit → 200.
- **SECURE mode** (negative control): 403 on missing prerequisite; 409 on replay.
- **Accepts-but-no-effect mode**: 200 but /orders empty (marker never surfaces).
All probes route through `Harness::inject` + `Harness::observe` — zero direct HTTP client calls.
