---
author: architect
responsible: architect
phase: 108
verdict: passed
requirements: [UNDOC-03]
---

# Phase 108 — Verification (REST Confirmed-witness oracle: calibrated differential)

Independent pass: each of the 4 ROADMAP success criteria checked against CODE REALITY (not the
SUMMARY), every gate re-run. An independent read-only reviewer (`P108Verify`) re-checked all four
criteria against source (file:line) + RE-RAN every gate + confirmed the discrimination, returning
**correct / passed** (confidence 0.95) — no stub/placeholder, real metered probes, read-safe GET
only, the P107 quarantine unregressed. cargo is authoritative for all build/test verdicts.

## Gate results (all GREEN)

```
$ cargo tree -e no-dev | sha256sum
a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34  -   ← == pinned baseline ✓

$ git status --short Cargo.lock Cargo.toml
(empty)                                                              ← no lockfile/manifest churn ✓

$ cargo build                    → Finished (default compiles clean) ✓
$ cargo build --features discover → Finished (discover compiles clean) ✓

$ cargo test --features discover --test discover_undoc_oracle
  positive_op_confirms_credits_and_folds_guessed_surface ... ok
  positive_param_confirms_on_reflection_with_control ... ok
  positive_method_confirms_on_405 ... ok
  negative_soft404_everything_unconfirmed ... ok
  negative_waf_constant_200_unconfirmed ... ok
  negative_blanket_echo_param_unconfirmed ... ok
  discrimination_always_unconfirmed_fails_positive ... ok
  test result: ok. 7 passed; 0 failed                                ← paired positive + firing negatives + discrimination ✓

$ cargo test --features discover --test discover_undoc_quarantine
  test result: ok. 5 passed; 0 failed                                ← P107 STILL GREEN (unconfirmed guessed ⇒ zero) ✓

$ cargo test --features discover --test discover_witness
  test result: ok. 4 passed; 0 failed                                ← shipped confirm path unregressed ✓

$ cargo test --features discover --test discover_cfg_coverage
  test result: ok. 2 passed; 0 failed                                ← new P108 symbols absent from default rlib ✓

$ cargo test --features discover --test sec_regression
  test result: ok. 17 passed; 0 failed                               ← send-monopoly (evo/protocol recursive) ✓

$ cargo test --features discover --test banned_dep_gate
  test result: ok. 16 passed; 0 failed                               ← zero banned-dep delta ✓

$ cargo clippy --features discover
  warning: src/detect/sarif.rs:171 (manual_contains)                 ← the ONE warning is UNTOUCHED,
  → `evocrawl` (lib) generated 1 warning                                pre-existing. 0 NEW ✓

$ cargo test              (full DEFAULT suite)   → 0 failures ✓
$ cargo test --features discover (full suite)    → 655 passed; 0 failures ✓
```

## Per-criterion verdicts (code reality, file:line)

### Criterion 1 — NEW runtime calibrated status/body-shape differential + quarantine LIFT — PASS
`src/evo/discover.rs`: `ResponseFingerprint`/`MissProfile` (owned `String` only, NO
`serde_json::Value`); `op_differential_confirmed` requires ≥`CONFIRM_THRESHOLD`(2)-of-3 trials that
DIFFER from the miss baseline AND share the SAME status (stable). `undoc_oracle_confirm` fingerprints
`UNDOC_CALIBRATION_K=3` known-absent controls FIRST, then probes the candidate `K_TRIALS=3` — NOT the
single-shot `canary_echo`, NOT `status != 404`. The quarantine LIFT is in
`src/evo/default_executor.rs::realize_invokes`: the `gene_is_guessed` branch routes to
`undoc_oracle_confirm`; `Confirmed` ⇒ `calibrated_ops += 1` + push into `recovered_ops_detail`;
otherwise `continue` (the exact P107 zero-credit path). Verified independently (P108Verify).

### Criterion 2 — param reflection + non-param control; method-widening minted here + 405 witness — PASS
`param_reflection_confirmed` = `reachability_verdict(token, param_echoes)==Confirmed &&
reachability_verdict(token, control_echoes)!=Confirmed` (≥2-of-3 FULL-token reflection PAIRED with a
random-non-param-key control that must NOT reflect). Method-widening genes are MINTED HERE (the new
`seed_undoc_op_genes` `GUESSED_METHOD_KEY` leg — one GET candidate per known openapi endpoint, absent
in P107); `method_widening_confirmed` requires ≥2 GET-405 trials AND 405 ∉ the miss set. The positive
oracle test Confirms all three (op/param/method); the negatives keep all Unconfirmed.

### Criterion 3 — status!=404 never a discovery witness; confirm_reachable untouched + not reused — PASS
`OpenApiAdapter::confirm_reachable` (`src/protocol/openapi.rs:338`) is UNCHANGED (still `res.status !=
404`); its SOLE caller is `openapi.rs:379` (spec-recovery `enrich_surface`), NOT the discovery/oracle
path (grep confirms no other callers). The oracle keys exclusively on the CALIBRATED fingerprint
differential — a soft-404-everything fixture (200s every path) is correctly `Unconfirmed`, which a
naive `status != 404` heuristic would falsely Confirm. Verified independently.

### Criterion 4 — in-phase discriminating controls (✎RT-M1) — PASS
`tests/discover_undoc_oracle.rs` (7 tests): the PAIRED POSITIVE credits `calibrated_ops` + folds the
op into `recovered_operations()` with `DiscoveryProvenance::Guessed` + the `GUESSED_EVIDENCE_TAG`
evidence-string; the FIRING negatives (soft-404-everything / WAF-constant-200 / blanket-echo) all
yield `calibrated_ops == 0` + empty `recovered_operations()`; `discrimination_always_unconfirmed_fails_positive`
proves `op_differential_confirmed(&[], &miss) == false` while the real distinct 200-vs-404 confirms —
so an always-`Unconfirmed` oracle FAILS the positive fixture (the negative control provably
DISCRIMINATES). The P107 `discover_undoc_quarantine` fixture was strengthened to a TRUE
soft-404-everything (`register_fallback`) and still proves UNCONFIRMED guessed ⇒ zero (5 green).

## Adversarial / invariant checks

- **No stub / no-op:** `undoc_oracle_confirm` issues real metered GET probes via
  `harness.replay_as_metered(harness.owner(), &candidate, budget.as_enum_budget())`; no
  `TODO`/`unimplemented`. Confirmed by P108Verify.
- **Read-safe / reserved budget:** `undoc_probe` builds `method: "GET"` only; no new door / send-class;
  the positive op test asserts the shared detect budget is UNCHANGED and the reserved partition was
  spent (`reserved.remaining() < 100`).
- **dep-graph-unchanged + cfg-coverage:** sha unchanged (no new `[dependencies]`, no new feature);
  `discover_cfg_coverage` proves all 10 new named symbols absent from the default rlib / present under
  discover; every new symbol lives in the wholly `#[cfg(feature="discover")]` `discover` module.
- **Zero new lattice variant / untouched surface:** confirm reuses `DiscoveryEvidence::Confirmed` +
  `DiscoveryProvenance::Guessed`; `retain_headers` + `ProtocolObservation` untouched.

## Verdict: passed

All 4 UNDOC-03 success criteria met in real code; all invariant gates GREEN (dep-graph sha unchanged,
Cargo.lock clean, both builds compile, oracle/quarantine/witness/cfg-coverage/sec_regression/banned-dep
green, clippy 0 new); the calibrated differential Confirms the paired positive (op/param/method) +
lifts the REST quarantine, while soft-404/WAF-200/blanket-echo stay Unconfirmed and the discrimination
test proves an always-Unconfirmed oracle would fail the positive; `status != 404`/`confirm_reachable`
untouched + not reused; all four .planning/phases/108/*.md on disk with envelope frontmatter. No stubs,
no un-gated leak into the default build. Independent reviewer P108Verify: correct/passed (0.95).
