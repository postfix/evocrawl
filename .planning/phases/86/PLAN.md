---
author: architect
responsible: architect
phase: 86
requirement_ids: [DISCOVER-10, DISCOVER-11, FIT-02]
---

# Phase 86 — PLAN

**Goal:** land the end-to-end trio witness (acceptance proof the loop is no longer dormant), the
FIT-02 `w_discover` ablation, and DISCOVER-11 two-axis runtime honesty — all net-free.

## Tasks

### T1 — production fix: `openapi_synthesize` op-id fallback (FIT-02 root cause)
- `src/protocol/openapi.rs` `openapi_synthesize`: when `operation.endpoint.is_empty()` (the P84
  schema-blind realize stub), recover `(method, endpoint)` from `operation.id` via the existing
  `split_method_path`; else use `operation.{method,endpoint}` unchanged (byte-identical
  `discover_active` path). `#[cfg(feature="discover")]`.
- **truth:** the fallback fires ONLY on empty-endpoint stubs; the populated-endpoint path is unchanged.

### T2 — DISCOVER-10 witness (the acceptance proof)
- `tests/discover_witness.rs` (NEW, `#![cfg(feature="discover")]`): a net-free loopback `FixtureServer`
  with a reflecting `/api` route echoing `_disc`; drive the PRODUCTION `OpenApiAdapter` + `discover_active`
  over the real gated door (`Harness::replay_as_metered`).
- `witness_openapi_confirmed_reachability_and_calibrated_ops`: reaches `Confirmed` via an executed
  ≥2-of-3 probe + `calibrated_ops > 0`; openapi GET read-classified (`classify_probe → Idempotent`,
  no `--allow-destructive`, net-free default gate).
- `witness_paired_non_reflecting_endpoint_stays_unconfirmed`: same adapter + real door, non-reflecting
  endpoint is PROBED (K=3 real sends) but never echoes ⇒ stays `Unconfirmed`, `reachable=false` (no
  fixture short-circuit).

### T3 — FIT-02 pre-registered ablation
- `fit02_w_discover_ablation_delta_attributable_to_realized_discovery`: ON (adapter registered) vs
  OFF (no adapter); w_discover=25, all other v3 proxies held identical; delta == calibrated_ops(ON) ×
  w_discover; single reading; seed-free (Invoke-only evaluate RNG-free).

### T4 — DISCOVER-11 two-axis honesty
- `discover11_two_axis_reachability_honesty`: reachability reaches `Confirmed` ONLY via the executed
  ≥2-of-3 probe; an unprobed op renders `Unconfirmed` (never surface-inferred); SOURCING
  (`DiscoveryProvenance`) renders SEPARATELY from EVIDENCE-STATUS (`DiscoveryEvidence`); closed enums,
  NO `TraceInferred`.

## Must-haves (truths)
- Default dep-graph sha == `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34`; default `cargo test` 375/0.
- All new code `#[cfg(feature="discover")]`; nm cfg-coverage 2/2.
- The witness exercises the REAL production adapter + metered door — no stub, no fixture short-circuit.
- Honest trio scoping: only legs that actually echo the token count as Confirmed; graphql/ws dropped with a stated reason.
- clippy 0 new; send-monopoly green + fires under test-bypass.

## Test plan
`cargo build`/`test` (default 375/0); `--features discover` build/test (≥548/0); `cargo tree -e no-dev | sha256sum`;
cfg-coverage 2/2; clippy default+discover 0 new; sec_regression green + fires under `discover,test-bypass`;
the 4 witness tests.
