---
phase: 99
title: Correlate (Scan-path, names-only) + honesty matrix — SUMMARY [FORK 1 = Option A]
requirements: [GRPCWEB-11, GRPCWEB-12]
status: complete
verdict: passed
---

# Phase 99 — SUMMARY

P98 shipped the honest `Supported` (the schema-aware BOLA/IDOR oracle). P99 hardens the honesty
surface: a **Scan-path, NAMES-ONLY `correlate`** (reachable where the reflection pools live,
surfaced in output), honest provenance/evidence (single observation ⇒ `Unconfirmed`, never
`Confirmed`), and the **full §9.3 runtime status matrix** rendering across JSON/NDJSON/SARIF —
distinct from the static axis. Everything reflect/discover-gated ⇒ default binary byte-unchanged.

## Scope ruling honored (co-driver Option A)

`GRPCWEB-11`'s "feed the v13/v15 op-reveal loop" is **out-of-reach under FORK-1 Option A**: the
op-reveal loop (`observe_links` → `ObservedOpRevealMap` → `Engine::run`,
`default_executor.rs:658-661`) is **Command::Crawl-only**, while the gRPC-Web reflection pools live
in **Command::Scan** (the same disjoint-flow reality that moved the P98 oracle into Scan). P99
therefore delivers the Scan-path names-only correlate + the honesty matrix; **feeding the Crawl
op-reveal loop is DEFERRED (Option B / future Crawl-path reflect recon) — documented here, NOT
faked.** No grpc-web registration in the Crawl op-loop; nothing relocated into the coordinator.

## What shipped (all gated ⇒ default byte-unchanged)

- **GRPCWEB-11 non-empty `correlate` (gated `all(proto-grpcweb-reflect, discover)`)** —
  `src/protocol/grpcweb.rs`. The trait `correlate` override now branches: the non-reflect build
  keeps the honestly-EMPTY `grpcweb_correlate` (re-gated `all(discover, not(proto-grpcweb-reflect))`);
  the reflect build calls `grpcweb_correlate_with_pools(observations, &self.reflect_pools)`. For each
  observed op resolvable to a reflection-covered `<service>/<method>`, the PRODUCER identifier set is
  the response (OUTPUT) field NAMES the op emits — refined to the fields actually PRESENT in a
  decoded response body when one is available (`decoded_present_output_names`; the decoded VALUE is
  read ONLY to test presence, NEVER emitted — SEC-02), else the full OUTPUT-schema field NAMES (the
  Scan-path schema-only default). The CONSUMER set is the request (INPUT) field NAMES. An
  `EffectLink { producer, consumer, identifier }` is emitted when a PRODUCER name of op A equals a
  CONSUMER name of op B (A != B); `identifier` is the shared field NAME ONLY. Deduped +
  deterministically sorted (BTreeSet) for the P100 determinism leg. An op no cached pool covers
  contributes nothing (the honest observe-only ceiling).
- **GRPCWEB-11 reachability in the Scan path (not dead code)** — `src/main.rs` `Command::Scan`:
  after the P98 oracle runs (where `grpcweb_reflect_adapter` + the pools exist), invoke
  `grpcweb_reflect_adapter.correlate(&observations)` (observations built from the discovered
  `grpcweb_endpoints`) and, after `run_scan`, fold the produced `EffectLink`s onto
  `report.discovery_links` (the existing OUT-16 carrier that already renders in JSON/NDJSON/SARIF).
  Gated ⇒ default + non-reflect output unchanged.
- **GRPCWEB-11 provenance/evidence honesty** — the recovered-op path (`grpcweb_normalize`) already
  uses the closed `DiscoveryProvenance::Observed` + `DiscoveryEvidence::Unconfirmed`; no
  `TraceInferred` variant exists (RT-07 closed enum). A test pins that a single observation renders
  `Unconfirmed` and never `Confirmed`.
- **GRPCWEB-12 honesty matrix** — `src/detect/sarif.rs`: the RUNTIME per-endpoint gRPC-Web status
  axis (§9.3) now rides its OWN SARIF run-level PropertyBag `evocrawl/grpcweb_runtime_status`
  (per-endpoint `schema_coverage`), DISTINCT from the STATIC `evocrawl/adapter_capabilities` bag,
  added only when the gRPC-Web surface is non-empty ⇒ byte-identical SARIF for a run with no
  gRPC-Web surface. This is the minimal rendering needed to make the honesty matrix format-complete;
  full serialization polish remains P100. The STATIC `report_capability` rows (`discover`/`execute`
  Supported, `import` Degraded, `mutate` PolicyBlocked) and the static `discovery_coverage_table`
  rows are UNCHANGED — only the runtime axis moves.

## Tests

- `tests/grpcweb_correlate.rs` (NEW, reflect+discover): `correlate_emits_names_only_producer_consumer_link`
  (real `CreateItem →(id)→ GetItem` link over a net-free `descriptor_pool_from_files` fixture, through
  the SAME trait entry `main.rs` uses), `correlate_is_deterministic_and_deduped`,
  `correlate_never_leaks_a_decoded_value` (SEC-02 value-redaction control — the planted `owner`
  secret reaches none of producer/consumer/identifier; NON-VACUOUS: the same body decodes to that
  secret), `correlate_yields_nothing_for_uncovered_service`.
- `tests/discover_grpcweb.rs`: `grpcweb_single_observation_is_unconfirmed_never_confirmed`,
  `grpcweb_report_capability_static_rows_unchanged` (+ never-Supported control on static `import`);
  the existing `grpcweb_correlate_is_honestly_empty` is the non-reflect-empty leg (runs on BOTH the
  plain `discover` graph — the empty fn — and the reflect graph — a pool-less adapter ⇒ empty).
- `tests/protocol_output.rs`: `grpcweb_runtime_status_matrix_renders_across_json_ndjson_sarif`
  (Supported / PolicyBlocked / NotObserved / Degraded each render in JSON, NDJSON, and SARIF; runtime
  axis distinct from the static `adapter_capabilities` axis).

## Gate evidence

```yaml
gate_result:
  phase: 99
  verdict: passed
  default_cargo_tree_sha256: "a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34 (== pinned; unchanged)"
  cargo_lock_diff: empty
  builds_green: [default, proto-grpcweb-reflect, discover, "discover,proto-grpcweb-reflect"]
  cargo_test_discover_proto_grpcweb_reflect: "660 passed / 0 failed (was 653 at P98; +7 P99 tests)"
  cargo_test_default: "388 passed / 0 failed (unchanged — P99 tests are reflect/discover/proto-gated)"
  banned_dep_gate: "exit 0 (PASS; default graph carries no banned dependency class)"
  sec_regression: "14 passed / 0 failed (discover,proto-grpcweb-reflect); 10 passed / 0 failed (default)"
  sec_regression_test_bypass_firing: "FIRES (review03_send_monopoly_no_direct_reqwest_in_detect FAILS under --features test-bypass — non-vacuity proven)"
  no_smuggle: "1 passed / 0 failed (h2desync_no_smuggle)"
  nm_cfg_coverage: "grpcweb_reflect_cfg_coverage 5/5 (reflect symbols present in reflect rlib, absent from default)"
  clippy_new_warnings: 0
  key_tests:
    - "correlate_emits_names_only_producer_consumer_link (real names-only link via the Scan-path trait entry) — PASS"
    - "correlate_never_leaks_a_decoded_value (+ non-vacuity decode control) — PASS"
    - "correlate_is_deterministic_and_deduped — PASS"
    - "correlate_yields_nothing_for_uncovered_service (observe-only ceiling) — PASS"
    - "grpcweb_correlate_is_honestly_empty (non-reflect-empty; runs both graphs) — PASS"
    - "grpcweb_single_observation_is_unconfirmed_never_confirmed — PASS"
    - "grpcweb_report_capability_static_rows_unchanged (+ never-Supported control on static import) — PASS"
    - "grpcweb_discovery_coverage_row_renders_degraded (STATIC discovery-coverage golden, existing) — PASS"
    - "grpcweb_runtime_status_matrix_renders_across_json_ndjson_sarif (4 runtime statuses × 3 formats, runtime axis distinct from static) — PASS"
  invariants:
    - "NAMES-ONLY EffectLink (SEC-02): identifier carries a decoded field NAME, never a value (value-in-EffectLink control proves no leak, non-vacuous)"
    - "closed provenance/evidence (no TraceInferred); a single observation is Unconfirmed, never Confirmed"
    - "correlate reachable in the Scan path (main.rs invokes it; surfaced on report.discovery_links) — NOT dead code"
    - "STATIC report_capability + discovery_coverage_table rows unchanged; only the runtime per-endpoint axis moves"
    - "default binary byte-unchanged (sha == a7753795…, Cargo.lock diff empty, nm cfg-coverage holds); everything reflect/discover-gated; no new egress/client"
```

## Non-goals honored (deferred)

- **Feeding the Crawl op-reveal loop** (`observe_links`/`Engine::run`) — out-of-reach under Option A;
  deferred to a future Crawl-path reflect-recon expansion. Documented, NOT faked.
- Final output serialization polish + release + docs — P100 (OUT-19/BUILD-32). P99 does the
  honesty-matrix TEST across formats (with the minimal SARIF runtime-status bag it requires); P100
  does the full serialization + gates + determinism release leg.
- Any new egress / native-h2 / oracle changes.
