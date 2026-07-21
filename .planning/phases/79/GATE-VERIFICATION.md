# Phase 79 — QA Gate Verification (independent)

Independent QA re-verification + adversarial probing of honest discovery output (OUT-16: two
honesty axes — SOURCING provenance + EVIDENCE-STATUS — across JSON/NDJSON/SARIF), SEC-15 final,
BUILD-26/25 re-verify. Verifier role: `qa` / `anvil-adversarial-tester`. Re-verified at HEAD `3b688b9`.

## Re-verification evidence (real output)

- `cargo test` (default) → **370 passed; 0 failed**.
- `cargo test --features discover` (HEAD-equivalent) → **529 passed; 0 failed**.
- `cargo tree -e no-dev | sha256sum` → `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34`
  (matches required keystone; default graph byte-unchanged — BUILD-25/26).
- Keystone `cargo test --features discover --test discover_output` → **6 passed; 0 failed**
  (ScanReport discovery carriers render across JSON/NDJSON/SARIF; two honesty axes separate;
  ghost-op retained Unconfirmed; per-family discovery_coverage_table; honesty-lattice negative control).
- `cargo test --test discover_cfg_coverage` → **2 passed; 0 failed**.

## Adversarial invariant probes (real output)

- **Two-axis honesty rendering:** SOURCING (`DiscoveryProvenance`) and EVIDENCE-STATUS
  (`evidence_status`/`DiscoveryEvidence`) render as SEPARATE fields (not collapsed) — verified in the
  6-test keystone incl. the firing honesty-lattice negative control and `conflicted:true` cases.
- **Ghost-op retained Unconfirmed in output:** discovered but unwitnessed ops render with
  `evidence_status: Unconfirmed` (never dropped, never upgraded) — the honesty invariant survives
  serialization.
- **Send-monopoly (SEC-15 final):** `sec_regression` → 8/8; `--features test-bypass` → 3 controls
  FIRE; `--features discover,test-bypass` → discover control fires at `src/evo/discover.rs:1215`
  (`_discover_bypass_direct_send`) — the latent compile bug P79 fixed so the discover door is
  actually monitored.
- **Byte-unchanged default (BUILD-26/25):** cargo-tree sha matches + cfg-coverage 2/2 + default 370/0.

## Records

```yaml
gate_result:
  record_author: qa
  accountable_owner: qa
  id: p79-qa-verification-v13
  kind: phase_verification
  gates_subject: phase_verification
  evaluator: qa
  verdict: pass
  status: accepted
  method:
    - "cargo test (default) => 370 passed; 0 failed"
    - "cargo test --features discover (HEAD-equiv) => 529 passed; 0 failed"
    - "cargo tree -e no-dev | sha256sum => a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34 (matches required keystone; BUILD-25/26 byte-unchanged)"
    - "cargo test --features discover --test discover_output => 6 passed; 0 failed (keystone: two-axis honesty across JSON/NDJSON/SARIF + negative control)"
    - "cargo test --test discover_cfg_coverage => 2 passed; 0 failed"
```

```yaml
gate_result:
  record_author: anvil-adversarial-tester
  accountable_owner: qa
  id: p79-adversarial-v13
  kind: phase_verification
  gates_subject: phase-79
  evaluator: anvil-adversarial-tester
  verdict: pass
  status: accepted
  method:
    - "two-axis honesty: SOURCING (provenance) + EVIDENCE-STATUS render as separate output fields incl. conflicted:true and honesty-lattice negative control (discover_output 6/6)"
    - "ghost-op retained Unconfirmed survives JSON/NDJSON/SARIF serialization (never dropped/upgraded)"
    - "SEC-15 send-monopoly: sec_regression 8/8; test-bypass => 3 controls FIRE; discover,test-bypass => discover.rs:1215 _discover_bypass_direct_send fires (P79 latent-compile-bug fix confirmed)"
    - "BUILD-26/25 byte-unchanged default: cargo-tree sha a7753795 + cfg-coverage 2/2 + default 370/0"
```
