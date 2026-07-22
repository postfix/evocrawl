---
phase: 86
title: "End-to-end trio witness + fitness + runtime honesty — DISCOVER-10 (witness), DISCOVER-11, FIT-02"
author: architect
responsible: architect
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
verdict: passed
---

# Phase 86 — SUMMARY

**Phase:** the acceptance proof — prove NET-FREE, on the openapi/graphql/ws trio, that v13's
active-discovery loop (P84 executor/engine realization + P85 coordinator dispatch) is **no longer
dormant**, with honest two-axis reachability and an effective `w_discover` term.
**Requirements:** DISCOVER-10 (end-to-end witness), DISCOVER-11 (two-axis runtime honesty), FIT-02
(w_discover ablation).
**Verdict:** ✅ PASSED — all 3 success criteria green. Default byte-unchanged (cargo-tree sha
`a7753795…`, Cargo.lock diff empty, nm cfg-coverage 2/2 — all edits `#[cfg(feature="discover")]`);
default `cargo test` **375/0**; `--features discover` **548/0** (+4 = the P86 witness tests);
send-monopoly green (`discover`) / FIRES (`discover,test-bypass`); clippy **0 new** (1 pre-existing:
`src/detect/sarif.rs:171`). Code commit `b544d37`.

> **Provenance (honest):** the build agent completed the code (openapi fix + witness) and reported
> the witness/FIT-02/gate runs passing, but its run errored (exit 1) *after* the tests passed and
> *before* it authored these artifacts or committed. The lead (architect) then **independently
> re-ran the full gate battery** — every result below is a command the lead ran at HEAD `302f015`
> with the P86 edits, all green — and authored these artifacts + the commit.

## What landed

### 1. DISCOVER-10 witness — the acceptance proof (openapi Confirmed + calibrated)
- `tests/discover_witness.rs` (NEW, `#![cfg(feature="discover")]`): a net-free raw-tokio
  `FixtureServer` with a reflecting `/api` route that echoes the `_disc` token. The **PRODUCTION
  `OpenApiAdapter`** drives `discover_active` + the real `DefaultExecutor` realize path
  (`realize_invoke_metered` → `OpenApiAdapter::synthesize` → `execute_for_discovery` →
  `Harness::replay_as_metered`) over the real gated door — **no stub** (red-team m8).
- `witness_openapi_confirmed_reachability_and_calibrated_ops`: reaches `Confirmed` via an
  actually-executed ≥2-of-3 discriminator probe and yields `calibrated_ops > 0`. The openapi GET
  leg is read-classified (`classify_probe → Idempotent`) so the witness runs net-free in the
  DEFAULT gate (no `--allow-destructive`).
- `witness_paired_non_reflecting_endpoint_stays_unconfirmed`: the paired control — a non-reflecting
  endpoint is PROBED (K=3 real sends) but never echoes ⇒ stays `Unconfirmed`, `reachable=false` (no
  fixture short-circuit; same production adapter + real door, only the endpoint differs).

### 2. Production fix — `openapi_synthesize` op-id fallback (FIT-02 root cause)
- `src/protocol/openapi.rs` `openapi_synthesize`: when `operation.endpoint.is_empty()` (the P84
  schema-blind `realize_invoke_metered` stub, which carries the op only as its op-id `"METHOD url"`),
  recover `(method, endpoint)` from `operation.id` via the existing `split_method_path`; else use
  `operation.{method,endpoint}` **unchanged** (byte-identical `discover_active` path). Before the fix,
  the production executor-realize path synthesized an **empty-endpoint** (gate-denied) message ⇒
  `calibrated_ops` structurally 0 — the residual moot-fitness gap. `#[cfg(feature="discover")]`,
  +16/-2, one function, guarded.

### 3. FIT-02 — pre-registered `w_discover` ablation over the REAL realize path
- `fit02_w_discover_ablation_delta_attributable_to_realized_discovery`: discovery-ON (adapter
  registered ⇒ op realized + canary-echoed ⇒ `calibrated_ops=1`) vs discovery-OFF (no adapter ⇒
  `calibrated_ops=0`), all other v3 fitness proxies held identical across arms; `w_discover=25`.
  Observed **`calibrated_ops on=1 off=0, delta=25`** — the fitness delta == `calibrated_ops(ON) ×
  w_discover`, attributable ONLY to the realized discovery (not fixture noise). Single reading,
  seed-free (Invoke-only evaluate is RNG-free). Closes v13's moot-fitness gap.

### 4. DISCOVER-11 — two-axis reachability honesty at runtime
- `discover11_two_axis_reachability_honesty`: reachability reaches `Confirmed` ONLY via the executed
  ≥2-of-3 probe; an UNPROBED op renders `Unconfirmed` (never surface-inferred, never a fixture
  short-circuit); SOURCING (`DiscoveryProvenance`) renders SEPARATELY from EVIDENCE-STATUS
  (`DiscoveryEvidence`) — the two axes are independent; both closed enums carry NO `TraceInferred`.

## Honest trio scoping (red-team m7 — stated up front, not discovered late)
Only the **openapi** leg reaches `Confirmed` + calibrated. GraphQL's `synthesize` embeds the `_disc`
binding as a selection-set FIELD NAME (`query { <field> { _disc } }`), NOT the token VALUE — a
reflecting fixture cannot echo the run-scoped token ⇒ `reachability_verdict` sees 0 hits ⇒ never
`Confirmed`; DROPPED. WebSocket send is write-ish egress ⇒ `classify_probe → Mutating → PolicyBlocked`
in the net-free default gate ⇒ never probed; DROPPED. openapi-alone satisfies the witness
(`calibrated_ops > 0`); the graphql/ws drops are documented, not fudged.

## Key decisions (all derivable — NO co-driver fork)
- **Witness = net-free integration test over the production adapter** (ROADMAP build table line 59 +
  red-team line 33), NOT a `run_esm` rewiring — avoids widening P85's `!forms.is_empty()` ESM spawn
  guard (which would add a new per-page egress surface, out of scope). The real production adapter +
  real metered door are exercised; only the *driver* is a test harness, not the sent probes.
- **op-id fallback is guarded** (`endpoint.is_empty()`) so the normal `discover_active` path is
  byte-unchanged; only the empty-stub executor-realize path is lit.

## Files
### Modified (`#[cfg(feature="discover")]`-gated)
- `src/protocol/openapi.rs` — `openapi_synthesize` guarded op-id fallback (reuses existing `split_method_path`).
### New
- `tests/discover_witness.rs` — 4 tests (witness Confirmed+calibrated, paired non-reflecting Unconfirmed, FIT-02 ablation, DISCOVER-11 two-axis honesty).
- `.planning/phases/86/{CONTEXT,PLAN,SUMMARY,VERIFICATION}.md`.

## gate_result

```yaml
gate_result:
  phase: 86
  verdict: passed
  criteria:
    SC1_end_to_end_trio_witness_openapi_confirmed_calibrated: pass
    SC2_fit02_w_discover_ablation_delta_attributable: pass
    SC3_discover11_two_axis_runtime_honesty: pass
  requirements_status:
    DISCOVER-10-witness: pass   # production OpenApiAdapter over real door, net-free loopback, Confirmed via executed >=2-of-3, calibrated_ops>0; paired non-reflecting stays Unconfirmed
    DISCOVER-11: pass           # Confirmed only via executed probe; unprobed -> Unconfirmed; provenance separate from evidence-status; no TraceInferred
    FIT-02: pass                # ablation delta=25 == calibrated_ops(1) x w_discover(25), attributable
  locked_constraints:
    byte_unchanged_default: pass          # cargo-tree sha a7753795…, Cargo.lock empty, nm 2/2, default 375/0
    send_monopoly_one_metered_chokepoint: pass  # realization rides the metered door; green + fires under test-bypass
    black_box_net_free: pass              # loopback raw-tokio FixtureServer; no live server
    honest_no_overclaim: pass             # only openapi leg Confirmed; graphql/ws dropped with stated reason (red-team m7); production adapter, no stub (m8)
    determinism: pass                     # Invoke-only evaluate RNG-free; single-reading ablation
  evidence:
    default_tests: "375/0"
    discover_tests: "548/0"       # +4 P86 witness tests
    discover_witness_tests: "4/4"
    discover_cfg_coverage: "2/2"
    cargo_tree_sha256: a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34
    cargo_lock_diff_vs_head: empty
    sec_regression_green: "9/9 (--features discover)"
    sec_regression_fires: "4 FAILED under discover,test-bypass (evo_send_monopoly + protocol + review03 + race_burst_body)"
    clippy_new: 0                 # 1 pre-existing (src/detect/sarif.rs:171)
    fit02_ablation: "calibrated_ops on=1 off=0, delta=25 (== 1 x w_discover=25)"
    new_tests:
      - "witness_openapi_confirmed_reachability_and_calibrated_ops: pass"
      - "witness_paired_non_reflecting_endpoint_stays_unconfirmed: pass"
      - "fit02_w_discover_ablation_delta_attributable_to_realized_discovery: pass"
      - "discover11_two_axis_reachability_honesty: pass"
  block_triggered: false
  commits: [b544d37]
  notes: >
    Build agent completed the code + tests (all green) but errored before authoring artifacts/committing;
    lead independently re-ran the full gate battery (all green) and authored these artifacts + the commit.
    Honest trio scoping: openapi-alone reaches Confirmed+calibrated; graphql (field-name binding) and ws
    (Mutating->PolicyBlocked) dropped with stated reasons. openapi_synthesize op-id fallback (guarded on
    empty-endpoint) closes the residual moot-fitness gap so the production realize path calibrates.
```
