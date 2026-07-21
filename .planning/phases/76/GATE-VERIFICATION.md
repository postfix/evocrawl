# Phase 76 — QA Gate Verification (independent)

Independent QA re-verification + adversarial probing of active-probe discrimination (≥2-of-3
statistical reachability, ghost-op prevention, idempotency-FP prevention, reserved
`DiscoveryBudget` non-starvation). Verifier role: `qa` / `anvil-adversarial-tester`. Re-verified
at HEAD `3b688b9` (P76 twice gap-closed: `5946ffa`, `b966de1` — SC4 metered-door routing).

## Re-verification evidence (real output)

- `cargo test` (default) → **370 passed; 0 failed**.
- `cargo test --features discover` (HEAD-equivalent) → **529 passed; 0 failed**.
- `cargo tree -e no-dev | sha256sum` → `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34`
  (matches required keystone).
- Keystone `cargo test --features discover --test discover_active` → **33 passed; 0 failed**.
- **SC4 non-starvation (the driver-caught stub-hiding gap):**
  `cargo test --features discover --test discover_active discover_active_never_charges_detect_budget`
  → **1 passed; 0 failed**. This is the real-path invariant (via `MeteredTrackingAdapter` calling
  `replay_as_metered`) that FAILS if `probe_with_token` reverts to `adapter.execute` — it replaces
  the trivially-passing StubAdapter assertion the two prior closures relied on.

## Adversarial invariant probes (real output)

- **Budget non-starvation:** confirmed `discover_active_never_charges_detect_budget` asserts BOTH
  reserved-spent (K_TRIALS) AND shared detect budget untouched, through the REAL metered door —
  discovery probing cannot starve XSS/IDOR detection.
- **Ghost-op honesty:** `discover_active` retains all ops; ghost/unwitnessed ops stay `Unconfirmed`
  (never dropped, never falsely `Confirmed`) — verified within the 33-test keystone suite
  (`ghost-op retained`, `single-obs never confirms`, honesty-matrix negative control).
- **Idempotency FP:** non-idempotent (POST/Unknown) candidates are `PolicyBlocked` BEFORE any probe
  (execute called 0 times) — no false `Confirmed`/`EffectLink` from a K=3 replay against a mutating op.
- **Send-monopoly:** sec_regression 8/8; test-bypass → 3 controls fire; discover,test-bypass →
  discover.rs:1215 control fires.

## Records

```yaml
gate_result:
  record_author: qa
  accountable_owner: qa
  id: p76-qa-verification-v13
  kind: phase_verification
  gates_subject: phase_verification
  evaluator: qa
  verdict: pass
  status: accepted
  method:
    - "cargo test (default) => 370 passed; 0 failed"
    - "cargo test --features discover (HEAD-equiv) => 529 passed; 0 failed"
    - "cargo tree -e no-dev | sha256sum => a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34 (matches required keystone)"
    - "cargo test --features discover --test discover_active => 33 passed; 0 failed (keystone)"
    - "SC4: discover_active_never_charges_detect_budget => 1 passed; 0 failed (real metered-door path, replaces stub-hidden trivial pass)"
```

```yaml
gate_result:
  record_author: anvil-adversarial-tester
  accountable_owner: qa
  id: p76-adversarial-v13
  kind: phase_verification
  gates_subject: phase-76
  evaluator: anvil-adversarial-tester
  verdict: pass
  status: accepted
  method:
    - "budget non-starvation via REAL metered door: discover_active_never_charges_detect_budget asserts reserved-spent AND detect-untouched (MeteredTrackingAdapter -> replay_as_metered); fails if reverted to adapter.execute"
    - "ghost-op retained Unconfirmed + single-observation never Confirmed (>=2-of-3 bar) verified in 33-test keystone"
    - "idempotency FP prevention: mutating/unknown ops PolicyBlocked pre-probe (execute called 0x); no false Confirmed against non-idempotent op"
    - "send-monopoly: sec_regression 8/8; test-bypass 3 controls fire; discover,test-bypass discover.rs:1215 fires"
```
