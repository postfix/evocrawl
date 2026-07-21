# Phase 75 — QA Gate Verification (independent)

Independent QA re-verification + adversarial probing of the discovery **engine** (`normalize`
schema inference + producer-consumer `correlate` + schema-aware `synthesize`). Verifier role:
`qa` / `anvil-adversarial-tester`. Re-verified at HEAD `3b688b9`.

## Re-verification evidence (real output)

- `cargo test` (default) → **370 passed; 0 failed**.
- `cargo test --features discover` (HEAD-equivalent) → **529 passed; 0 failed**.
- `cargo tree -e no-dev | sha256sum` → `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34`
  (matches required keystone; default graph byte-unchanged).
- Keystone `cargo test --features discover --test discover_engine` → **34 passed; 0 failed**
  — includes `openapi_normalize_infers_schema_across_observations`,
  `openapi_correlate_delegate_matches_engine`, `normalize_is_deterministic_across_runs`,
  and the negative controls (`..._empty_body_no_schema_fields`, `..._mismatched_endpoint_separate_schemas`).
- `cargo test --test discover_cfg_coverage` → **2 passed; 0 failed**.

## Adversarial invariant probes (real output)

- **Byte-unchanged default:** cargo-tree sha matches + cfg-coverage 2/2.
- **Anti-inference honesty:** the negative-control tests (`normalize_negative_control_*`) confirm
  `normalize` emits NO schema field when observations are empty/mismatched — no fabricated schema.
- **Determinism:** `normalize_is_deterministic_across_runs` green; coordinator determinism 5/5
  (`coordinator_determinism_fixed_seed_byte_identical` re-run 5×, all ok).
- **Send-monopoly:** engine `synthesize`/`correlate` are pure (no Harness); sec_regression 8/8 and
  test-bypass controls fire (see cross-phase adversarial battery).

## Records

```yaml
gate_result:
  record_author: qa
  accountable_owner: qa
  id: p75-qa-verification-v13
  kind: phase_verification
  gates_subject: phase_verification
  evaluator: qa
  verdict: pass
  status: accepted
  method:
    - "cargo test (default) => 370 passed; 0 failed"
    - "cargo test --features discover (HEAD-equiv) => 529 passed; 0 failed"
    - "cargo tree -e no-dev | sha256sum => a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34 (matches required keystone)"
    - "cargo test --features discover --test discover_engine => 34 passed; 0 failed (keystone: normalize/correlate/synthesize + negative controls)"
    - "cargo test --test discover_cfg_coverage => 2 passed; 0 failed"
```

```yaml
gate_result:
  record_author: anvil-adversarial-tester
  accountable_owner: qa
  id: p75-adversarial-v13
  kind: phase_verification
  gates_subject: phase-75
  evaluator: anvil-adversarial-tester
  verdict: pass
  status: accepted
  method:
    - "anti-inference: openapi/ws normalize negative controls emit NO schema on empty/mismatched observations (no fabricated schema)"
    - "determinism: normalize_is_deterministic_across_runs ok; coordinator_determinism_fixed_seed_byte_identical re-run 5/5 ok"
    - "byte-unchanged default: cargo-tree sha a7753795 + discover_cfg_coverage 2/2"
    - "engine purity: synthesize/correlate carry no Harness; sec_regression 8/8, controls fire under test-bypass"
```
