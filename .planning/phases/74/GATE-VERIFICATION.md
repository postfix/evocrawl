# Phase 74 — QA Gate Verification (independent)

Independent QA re-verification + adversarial probing of the v13.0 discovery **substrate**
(Invoke gene, SequenceOutcome extension, DiscoveryProvenance, OpRevealMap, `discover` feature).
Verifier role: `qa` / `anvil-adversarial-tester` / `anvil-design-options`. Re-verified at HEAD
`3b688b9` (+ milestone-close `c0b2242`); working tree byte-identical for all `src/` (only a peer's
uncommitted `tests/discover_fitness.rs` multi-seed test present — excluded from HEAD count).

## Re-verification evidence (real output)

- `cargo test` (default) → **370 passed; 0 failed** (summed over all `test result:` lines).
- `cargo test --features discover` (HEAD-equivalent, `--skip` the peer's uncommitted multi-seed
  test) → **529 passed; 0 failed**.
- `cargo tree -e no-dev | sha256sum` → `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34`
  — **matches** the required keystone sha (== v12 HEAD; default graph byte-unchanged).
- Keystone `cargo test --features discover --test discover_substrate` → **26 passed; 0 failed**.
- `cargo test --test discover_cfg_coverage` → **2 passed; 0 failed** (default rlib has NO
  discover-only symbols; discover rlib has them — the byte-unchanged mechanism).

## Adversarial invariant probes (real output)

- **Byte-unchanged default:** cargo-tree sha matches AND nm cfg-coverage 2/2 — the two independent
  mechanisms both hold.
- **Send-monopoly:** `cargo test --test sec_regression` → 8/8; `--features test-bypass` → 3 controls
  FIRE (evo + protocol + detect); `--features discover,test-bypass` → discover control fires
  (`src/evo/discover.rs:1215 _discover_bypass_direct_send`) — the discover door is monitored.
- **Design fork:** `[FORK:reveal-machinery]` resolved to **option (a)** parallel `OpRevealMap`
  (`revealed_ops_by` + `dependency_ordered_op`, no v3 `RevealMap` signature change) — recorded as a
  typed `decision` in P74 CONTEXT/PLAN and SUMMARY §"Design fork resolved" (lines 50-57, 91-96).
  Confirmed the chosen path preserves default byte-identity (option b rejected for drift risk).

## Records

```yaml
gate_result:
  record_author: qa
  accountable_owner: qa
  id: p74-qa-verification-v13
  kind: phase_verification
  gates_subject: phase_verification
  evaluator: qa
  verdict: pass
  status: accepted
  method:
    - "cargo test (default) => 370 passed; 0 failed"
    - "cargo test --features discover (HEAD-equiv, skip peer uncommitted multi-seed test) => 529 passed; 0 failed"
    - "cargo tree -e no-dev | sha256sum => a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34 (matches required keystone)"
    - "cargo test --features discover --test discover_substrate => 26 passed; 0 failed (keystone)"
    - "cargo test --test discover_cfg_coverage => 2 passed; 0 failed"
```

```yaml
gate_result:
  record_author: anvil-adversarial-tester
  accountable_owner: qa
  id: p74-adversarial-v13
  kind: phase_verification
  gates_subject: phase-74
  evaluator: anvil-adversarial-tester
  verdict: pass
  status: accepted
  method:
    - "byte-unchanged default probed two ways: cargo-tree sha a7753795 matches AND discover_cfg_coverage 2/2 (no discover symbols in default rlib)"
    - "send-monopoly: sec_regression 8/8; --features test-bypass => 3 controls FIRE; --features discover,test-bypass => discover.rs:1215 _discover_bypass_direct_send control fires"
    - "provenance honesty: DiscoveryProvenance closed enum has NO TraceInferred variant (compile-time guard)"
    - "Action match-arm exhaustiveness holds under both default (5 variants) and discover (6 variants); default cargo test 370/0 confirms no default regression"
```

```yaml
gate_result:
  record_author: anvil-design-options
  accountable_owner: architect
  id: p74-design-fork-v13
  kind: design_gate
  gates_subject: phase-74
  evaluator: anvil-design-options
  verdict: pass
  status: accepted
  method:
    - "[FORK:reveal-machinery] resolved to option (a): parallel OpRevealMap (revealed_ops_by + dependency_ordered_op) recorded as typed decision in P74 CONTEXT.md/PLAN.md and SUMMARY.md lines 50-57,91-96"
    - "verified option (a) preserves v3 RevealMap trait signature => default byte-identity holds (cargo-tree sha unchanged, cfg-coverage 2/2)"
    - "option (b) (generalized RevealMap::revealed_by) rejected: changes every v3 impl + dependency_ordered caller (higher drift), identifier does not fit the Reveal struct"
```
