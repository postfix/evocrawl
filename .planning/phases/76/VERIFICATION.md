# Phase 76 — VERIFICATION

**Verdict:** ✅ ALL 4 SUCCESS CRITERIA MET. Real active-probe engine, no stubs; byte-unchanged
default; no `Engine::run` touch; independently verifiable.

## Success criteria (observable) — each PASS/FAIL + evidence

### SC1 — DISCOVER-03 (statistical reachability): K=3 ≥2-of-3 + budget + ghost-op ✅

- **K=3 discriminator probes issued**: `active_3_of_3_echo_confirms_reachable` asserts
  `adapter.exec_calls() == K_TRIALS (3)`. ✅
- **≥2-of-3 identical non-empty echo ⇒ Confirmed**: `verdict_3_of_3_echo_is_confirmed`,
  `verdict_2_of_3_echo_is_confirmed`, `active_2_of_3_echo_confirms_reachable` (exactly 2 ⇒
  Confirmed — the threshold). ✅
- **Run-scoped unguessable token (TaintGen reuse)**: `token_is_deterministic_per_seed_and_op_index`
  (pure function of (seed, op_index) ⇒ byte-identical), `token_differs_per_op_index_and_seed`
  (distinct per op + per seed), `token_is_high_entropy_long` (32+ hex tail, `esmtaintdisc`
  prefix), `verdict_wrong_token_does_not_match` (a different op's token ⇒ NOT a hit — kills
  spoofing/coincidence). ✅
- **Single-observation NEVER confirms (ghost-op prevention, FP mode #1)**:
  `verdict_single_observation_never_confirms` (1-of-1 < CONFIRM_THRESHOLD=2 ⇒ `Probed`, never
  `Confirmed`); `active_1_of_3_echo_is_probed_not_confirmed` (1-of-3 ⇒ `Probed`,
  `reachable=false`). ✅
- **Ghost-op retained `Unconfirmed`**: `active_0_of_3_echo_is_unconfirmed_ghost_op_retained`
  (0-of-3 ⇒ `Unconfirmed`, `ops.len()==1` — RETAINED, never dropped). ✅
- **DiscoveryBudget reserved (RT-13) — never draws from detect budget**:
  `detect_budget_untouched_by_discovery_probing` asserts the harness's detect budget is
  UNCHANGED after K=3 probes (the reserved partition spent 3/100 instead). `budget_spends_one_per_call`
  + `budget_overdraw_is_policy_blocked` (overdraw ⇒ `PolicyBlocked`). ✅

**Evidence**: `cargo test --features discover --test discover_active verdict active budget token
  detect_budget` → all pass (subset of 32/32).

### SC2 — DISCOVER-07 (idempotency-FP prevention): non-idempotent ⇒ PolicyBlocked ✅

- **RFC 7231 §4.2.2 classification**: `classify_get_head_options_trace_are_idempotent`,
  `classify_post_put_patch_delete_are_mutating`, `classify_graphql_query_idempotent_mutation_mutating`,
  `classify_ws_is_mutating`, `classify_unknown_method_is_unknown_treated_as_mutating`,
  `classify_spec_declared_idempotent_overrides_mutating`. ✅
- **Non-idempotent confirmation probe ⇒ PolicyBlocked, NEVER probed**:
  `active_non_idempotent_post_is_policy_blocked_never_probed` (POST ⇒ `PolicyBlocked`,
  `adapter.exec_calls()==0` — execute was NOT called, no K=3 sends against a mutating op);
  `active_ws_and_graphql_mutation_are_policy_blocked` (WS + GraphQL mutation ⇒ `PolicyBlocked`,
  `exec_calls()==0`). ✅
- **Net-free fixture: no false Confirmed/EffectLink from a mutating endpoint**: the POST/WS/mutation
  candidates stay `reachable=false` + `PolicyBlocked` (the stub's `always_echo` policy is ignored —
  the op is never probed). ✅

**Evidence**: `cargo test --features discover --test discover_active classify active_non_idempotent
  active_ws_and_graphql` → all pass.

### SC3 — DISCOVER-06 (full honesty matrix) ✅

- **`reachable=true` only post-≥2-of-3 threshold**: `active_3_of_3_echo_confirms_reachable`
  (`reachable=true` + `Confirmed` + `provenance=Probed`); the `<2` cases assert `reachable=false`. ✅
- **Inferred schema evidence-status `Inferred`**: P75 normalize stamps `evidence_status = Inferred`
  (openapi/graphql/ws `*_normalize`); `active_passive_only_keeps_unconfirmed_no_probe` keeps
  `Inferred` under passive-only (the schema WAS inferred; reachability unconfirmed). ✅
- **Ghost-ops retained `Unconfirmed` (never dropped)**: `active_0_of_3_echo_is_unconfirmed_ghost_op_retained`
  (`ops.len()==1`). ✅
- **Anti-inference `DiscoveryProvenance` guard carries (no TraceInferred)**:
  `discovery_evidence_has_no_trace_inferred_variant` asserts the 6 honesty-matrix statuses +
  no `TraceInferred` variant + default `Unconfirmed` + serde round-trip. ✅
- **`Unavailable` when no discovery source**: `honesty_matrix_renders_every_status` (an adapter
  whose `discover` returns nothing ⇒ empty inventory — absence IS the status, §9.3). ✅
- **Firing negative control asserting the matrix**: `honesty_matrix_renders_every_status`
  exercises Confirmed/Probed/Unconfirmed/PolicyBlocked/Unavailable in one fixture. ✅

**Evidence**: `cargo test --features discover --test discover_active honesty_matrix discovery_evidence
  active_passive` → all pass.

### SC4 — SEC-15 (destructive-gate + state-pollution isolation + hygiene) ✅

- **Destructive-gate for non-idempotent probes**: SC2's `PolicyBlocked` path IS the gate
  (`classify_probe != Idempotent` ⇒ never probed). ✅
- **Reserved budget (no detect-budget starvation)**: `detect_budget_untouched_by_discovery_probing`
  (RT-13). ✅
- **No captured token/secret/PII in findings**: `no_discriminator_token_leaks_into_findings`
  (the discriminator token is transient — no op field contains it). ✅
- **No cross-sequence contamination (fresh cookie jar analogue)**:
  `no_cross_sequence_contamination_fresh_budget_and_token` (fresh `DiscoveryBudget` per call +
  fresh seed ⇒ fresh token ⇒ byte-identical at same seed; different seed ⇒ different token ⇒ a
  prior-sequence token cannot match). The fresh-cookie-jar-per-sequence is a harness/identity
  concern P77 wires; P76's isolation contribution is the reserved budget + run-scoped token. ✅
- **Send-monopoly (send chokepoint extend-never-bypass)**: the discriminator probe rides
  `adapter.synthesize` → `adapter.execute` → `Harness` (the `realize_invoke` path). NO new
  send-class, NO new Harness door. `sec_regression` 8/8 (the `src/evo/**` + `src/protocol/**`
  recursive source-scan passes; the `_discover_bypass_direct_send` + per-adapter
  `_bypass_direct_send` controls fire under `--features test-bypass` ⇒ 3 FAILED). ✅

**Evidence**: `cargo test --features discover --test discover_active detect_budget no_discriminator
  no_cross_sequence` + `cargo test --test sec_regression` (8/8) +
  `cargo test --features test-bypass --test sec_regression` (3 FAILED — controls fire).

## Gate evidence summary

| Gate | Command | Result |
|------|---------|--------|
| default build | `cargo build` | ✅ 0 warnings |
| discover build | `cargo build --features discover` | ✅ 0 warnings |
| default tests | `cargo test` | ✅ 369 passed (unchanged from P75) |
| discover tests | `cargo test --features discover` | ✅ 508 passed (476 P75 + 32 new) |
| discover+proto explicit | `cargo test --features discover,proto-openapi,proto-graphql,proto-ws` | ✅ 508 passed |
| nm cfg-coverage | `cargo test --test discover_cfg_coverage` | ✅ 2/2 (markers +7 P76 symbols) |
| cargo-tree sha | `cargo tree -e no-dev \| sha256sum` | ✅ `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34` |
| sec_regression | `cargo test --test sec_regression` | ✅ 8/8 |
| sec_regression fires | `cargo test --features test-bypass --test sec_regression` | ✅ 3 FAILED (evo+protocol+detect controls fire) |
| clippy default | `cargo clippy` | ✅ 1 pre-existing (sarif.rs:171), 0 new |
| clippy discover | `cargo clippy --features discover` | ✅ 1 pre-existing (sarif.rs:171), 0 new |

## Locked-constraint self-check

1. **Byte-unchanged default** — ✅ sha256 == `a7753795…` (== P74/P75 / v12 HEAD); all new code
   is `#[cfg(feature="discover")]`-gated; the `evidence_status` field on the always-compiled
   `RecoveredOperation` is cfg-gated + `#[serde(default)]` (RT-03 — a proto-only reader
   tolerates it; default `Unconfirmed`). nm cfg-coverage 2/2 confirms no discover-only symbol
   leaks into the default rlib.
2. **Send-monopoly ONE chokepoint extend-never-bypass** — ✅ `probe_with_token` calls
   `adapter.synthesize` + `adapter.execute` (same as `realize_invoke`); the adapter `execute`
   overrides call the sanctioned harness doors (`replay_as`/`inject_json_read`/`ws_send`). NO
   `reqwest`/client/socket token in the new code (sec_regression source-scan 8/8; the only
   `reqwest` reference in the tree is the `_bypass_direct_send` controls under `test-bypass`).
3. **Black-box/read-safe; destructive opt-in** — ✅ the K=3 discriminator runs ONLY against
   idempotent read ops; non-idempotent probes are `PolicyBlocked` (DISCOVER-07).
4. **Statistical bar** — ✅ K=3, ≥2-of-3 identical non-empty echo of a run-scoped unguessable
   token; single-observation never confirms (`verdict_single_observation_never_confirms`).
5. **Two honesty axes (SOURCING + EVIDENCE-STATUS)** — ✅ `DiscoveryProvenance` (SOURCING) +
   `DiscoveryEvidence` (EVIDENCE-STATUS), orthogonal; `Confirmed` needs the ≥2-of-3 witness.
6. **State-pollution isolation** — ✅ fresh `DiscoveryBudget` per `discover_active` call +
   run-scoped unguessable discriminator token (`no_cross_sequence_contamination_fresh_budget_and_token`).
7. **Determinism** — ✅ `mint_discriminator_token` is pure `(seed, op_index)`; the verdict is
   pure `(token, echoes)`; `discover_active` iterates in `adapter.discover` order ⇒ fixed seed
   + canned echoes ⇒ byte-identical reachability state.
8. **Cross-feature serde compat** — ✅ `evidence_status` carries `#[serde(default)]`; the 6
   variants round-trip (`discovery_evidence_has_no_trace_inferred_variant`).

## Honesty note

- DISCOVER-03/06/07 + SEC-15-destructive-gate are TICKED here (full behavior delivered).
- DISCOVER-05 (loop closure) is NOT ticked — P77 (no `Engine::run` touch here).
- OUT-16 (rendering the two axes) is NOT ticked — P79 (P76 adds the typed field; P79 renders).
- SEC-15 final (close-phase review) is NOT ticked — P79.
- The K=3 ≥2-of-3 bar is the load-bearing honesty decision: the implementation confirms ONLY
  on ≥2-of-3 identical echoes; 1 echo ⇒ `Probed` (not Confirmed); 0 ⇒ `Unconfirmed`. A single
  observation can NEVER produce `reachable=true`. Verified by `verdict_single_observation_never_confirms`.
- The discriminator-token placement for REAL adapters: openapi GET threads `_disc` onto the URL
  query (a reflecting endpoint echoes it); graphql/ws send the body (reflection-dependent). The
  stub adapter is the load-bearing proof of the K=3 ≥2-of-3 logic; real-token-echo depends on
  the target reflecting the discriminator (no echo ⇒ `Unconfirmed` — honest, no false confirm).

## gate_result

```yaml
gate_result:
  phase: 76
  verdict: passed
  success_criteria:
    sc1_discover_03_statistical_reachability: pass
    sc2_discover_07_idempotency_fp_prevention: pass
    sc3_discover_06_full_honesty_matrix: pass
    sc4_sec_15_destructive_gate_isolation_hygiene: pass
  evidence:
    default_tests: 369
    discover_tests: 508
    discover_active_tests: 32
    cargo_tree_sha256: a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34
    nm_cfg_coverage: "2/2"
    sec_regression: pass
    sec_regression_fires: true
    clippy_new: 0
  decisions_recorded:
    - id: P76-statistical-bar
      resolved_to: K-3-trials-ge2-of-3-identical-echo
    - id: P76-idempotency-classification
      resolved_to: RFC-7231-4.2.2-safe-methods-only
    - id: P76-discovery-budget
      resolved_to: reserved-partition-mirroring-EnumBudget
  not_ticked:
    - DISCOVER-05 (loop closure — P77)
    - OUT-16 (rendering — P79)
    - SEC-15-final (close-phase review — P79)
```
