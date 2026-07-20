# Phase 73 - SUMMARY

**Phase:** Honest output, safety, determinism & close — v12.0 milestone close.
**Requirements:** OUT-15, SEC-14, BUILD-24 (plus docs + independent security review + MILESTONE-AUDIT + rotation).
**Verdict:** [OK] PASSED — all gates green, real code, no stubs, 0 security findings.

## What landed

### OUT-15 — honest output for v12 finding kinds + coverage table
- **`tests/multistep_output.rs`** (new, `#![cfg(feature = "multistep")]`, mirrors
  `bizlogic_output.rs`): asserts the 8 v12 finding kinds serialize across JSON/NDJSON/SARIF with
  their correct CWEs — `workflow-step-skip` (841), `workflow-step-replay` (837),
  `workflow-step-reorder` (841), `chain-sqli` (89), `chain-cmdi` (78), `chain-ssrf` (918),
  `chain-redirect` (601), `chain-authz` (639).
- Per-family coverage table exercises the full honest lattice including `PolicyBlocked`
  (mutating-source chain plant), `Unassessed` (budget cap), `Unavailable`, `Degraded`, `Supported`,
  `NotObserved`, `DiscoveryOnly` — every §9.3 status renders, none omitted.
- `chain_xss_is_not_a_finding_kind`: asserts `chain-xss` does NOT appear as a serialized kind
  (the v2 stored-XSS detector owns that space — [RT:storedxss-double-report-real]).
- CWE-840 is PROHIBITED and never emitted (test-enforced across all formats).
- SARIF rule IDs are derived generically from `Finding.kind` + `cwe` via the shipped `rule_for`
  (zero `sarif.rs` edits).

### SEC-14 — state-pollution + credential hygiene + send-monopoly extensions
- **`tests/multistep_output.rs`** hygiene section:
  - `sec14_server_secret_never_reaches_output`: a target-supplied secret echoed by the server
    never appears in JSON/NDJSON/SARIF.
  - `sec14_mutating_source_chain_is_policy_blocked`: a POST plant at a mutating source reports
    `PolicyBlocked` without `--allow-destructive`.
  - `sec14_sentinels_are_deterministic_self_identifying`: two runs over the same fixture produce
    the same marker family (seeded `ChaCha8Rng` + `AtomicUsize`).
- **`tests/multistep_send_monopoly.rs`** (new, default `cargo test`): mirrors
  `bizlogic_send_monopoly.rs`; asserts the recursive source-scan covers `src/detect/multistep/**`,
  the `_multistep_bypass_direct_send` control exists, zero real violations by default, and the
  control fires under `--features multistep,test-bypass`.
- **`tests/sec_regression.rs`**: extended the per-module control existence assertion to ALSO
  require `_multistep_bypass_direct_send` in the scanned multistep tree (mirrors the bizlogic
  assertion verbatim).
- **`scripts/banned-dep-gate.sh`**: added a `--features multistep` block asserting the multistep
  graph carries no banned pure-Rust crate (`serde_yaml`/`serde_yml`/`libxml`) and no banned class
  (`redb`/`*-sys`/`aws-lc-sys`/`native-tls`/`openssl-sys`).

### BUILD-24 — determinism + byte-unchanged re-verify
- All multistep tests are net-free (in-process `FixtureServer`).
- `PROBE_COUNTER` is `AtomicUsize`; chain markers are `TaintGen` (seeded `ChaCha8Rng`); workflow
  markers are `evoWF{id:X}` from `AtomicUsize`.
- `multistep::FamilyBudgets` is a separate struct; v7/v9/v11 budget lists byte-unchanged.
- Witness readbacks rate-limited through the reserved `witnesses` partition.
- Re-verified at close:
  - `cargo test --features multistep --test multistep_cfg_coverage` → 2/2 (default rlib clean).
  - `cargo tree -e no-dev` default graph sha256 == `a7753795…` (byte-identical to v10/v11).
  - `cargo clippy` (default) == HEAD baseline (1 pre-existing warning); `cargo clippy --features
    multistep` == HEAD baseline (3 pre-existing warnings) — zero new.
  - `cargo test --features multistep,bizlogic,authvuln` regression green.
  - `rm -rf target/cfg-cov-* target/inject-nm` after close.

### Docs
- **`README.md`**: new "Multi-step business-logic families (v12, `multistep`)" section — the two
  families (workflow bypass + source-to-sink chains), `--flows` flag, sourcing honesty, effect-
  witness ladder, CWE bindings, mutating-source `PolicyBlocked` default, scope/consent/RoE.
- **`docs/ARCHITECTURE.md`**: new "v12.0 — Multi-step business-logic families" section — the
  four-part `src/detect/multistep/` module, the `Harness::replay_flow` orchestrator door, the
  `TaintChainRegistry` + `drain_and_correlate_chains`, `FamilyBudgets` separation, the
  `honest_status` delegate, and the byte-unchanged proof.

### Independent security review → `.planning/SECURITY-REVIEW-v12.md`
Real source-grounded review of the multistep tree + the new `Harness::replay_flow` orchestrator
+ state-pollution surface. Enumerated sources/sinks/sanitizers, taint paths, send-monopoly,
honesty, credential hygiene, parse-safety. **0 findings** (0 Critical/High/Medium/Low/Info).

### MILESTONE-AUDIT → `.planning/MILESTONE-AUDIT-v12.md`
Re-read the BUILT system at HEAD (not the SUMMARYs): the multistep module, the `replay_flow`
orchestrator, the chain registry, the feature graph, the output gates, and the P73 tests.
**PASS**, HIGH grounding, driver-verified counts.

### Rotation
- `MILESTONES.md`: v12.0 entry added.
- `PROJECT.md`: v12.0 moved to Validated + footer updated.
- `STATE.md`: v12.0 CLOSED.

## Verification snapshot

| Gate | Command | Result |
|------|---------|--------|
| Default tests | `cargo test` | 367 passed; 0 failed |
| Multistep tests | `cargo test --features multistep` | 702 passed; 0 failed |
| Combined regression | `cargo test --features multistep,bizlogic,authvuln` | 702 passed; 0 failed |
| cfg-coverage | `cargo test --test multistep_cfg_coverage` | 2/2 |
| Send-monopoly default | `cargo test --test multistep_send_monopoly` | 1/1 passed |
| Send-monopoly fire | `cargo test --features multistep,test-bypass --test multistep_send_monopoly` | FAILED as expected (grandchild control fires) |
| sec_regression default | `cargo test --test sec_regression` | 8/8 passed |
| sec_regression fire | `cargo test --features multistep,test-bypass --test sec_regression` | FAILED as expected (review03 names multistep/mod.rs:58) |
| clippy default | `cargo clippy` | 1 pre-existing warning |
| clippy multistep | `cargo clippy --features multistep` | 3 pre-existing warnings |
| cargo-tree | `cargo tree -e no-dev` | sha256 `a7753795…` (byte-identical) |
| banned-dep-gate | `scripts/banned-dep-gate.sh` | PASS, including `--features multistep` |
| nm cfg-coverage | `nm` assertion in `multistep_cfg_coverage` | default rlib has no multistep-only symbols |

## Notes

- Default test count is **367** (not 366). The delta vs v11.0's 363 is **+4**: +2 P70
  cfg-coverage + 1 P70 workflow_phase invariant + 1 P73 `multistep_send_monopoly` default test.
  The PLAN's expected +3 did not account for the new default-running grandchild-control test.
- Multistep test count is **702** (not 696). The delta vs P72's 696 is +6 from the new
  `multistep_output.rs` tests. The acceptance criterion "≥696" is satisfied.
- Combined `multistep,bizlogic,authvuln` is 702 because `multistep` already composes `bizlogic` +
  `authvuln` (feature unification yields the same graph).

## Verdict

[OK] PASSED — OUT-15 + SEC-14 + BUILD-24 + docs + security review + MILESTONE-AUDIT + rotation all
delivered. v12.0 milestone CLOSED.

---
*Phase 73 — EvoCrawl v12.0 close. Completed 2026-07-21.*
