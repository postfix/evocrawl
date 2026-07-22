---
author: architect
responsible: architect
phase: 87
requirement_ids: [SOAP-03, SOAP-04, OUT-18, SEC-17, BUILD-30]
---

# Phase 87 — PLAN

**Goal:** bring SOAP to full discovery parity on the real loop — TRAIT
`normalize`/`correlate`/`synthesize` + the reserved-budget SOAP metered door
(`inject_proto_metered`) + the destructive-gated active leg + its two-axis coverage row + a firing
control. All new code `discover`/`proto-soap`-gated; net-free tests.

## Tasks

### T1 — extend `discover` to add `proto-soap` (SC3 / BUILD-29-partial)
- `Cargo.toml`: `discover = ["proto-openapi","proto-graphql","proto-ws","proto-soap"]`; update the
  comment (honesty distinction — the `discover` graph now pulls quick-xml/base64, already v10 optional
  deps; ZERO new crate declaration; default byte-unchanged).
- `scripts/banned-dep-gate.sh`: add a `--features discover` graph banned-class-clean check block
  (the discover graph is now a superset pulling quick-xml/base64). Firing controls already inline.

### T2 — `Harness::inject_proto_metered` (SC2 / SEC-17 / FORK 3)
- `src/detect/harness.rs`, after `inject_proto`: NEW `#[cfg(feature="discover")]`
  `inject_proto_metered(identity, url, content_type, headers, body, enum_budget)` — builds the SAME
  `Locus::ProtoBody` candidate as `inject_proto`, calls `inject_as_gated(identity, &cand, body, true,
  Some(enum_budget))`. In-body `#[cfg(feature="test-bypass")]` reqwest control (mirrors race_burst) so
  the door-body assertion fires.
- **truth:** keeps gate 2 (POST destructive-gated) + draws gate 4 from the reserved partition; NO new egress token.

### T3 — SOAP TRAIT overrides (SC1 + SC2 / SOAP-03 + SOAP-04)
- `src/protocol/soap.rs`, in `impl ProtocolAdapter for SoapAdapter` (all `#[cfg(feature="discover")]`):
  - `normalize(&obs)` → `soap_normalize`: `Observed` op on a SUCCESS response, empty on a fault
    (reuse `classify_response` + a Fault-guard in op-name extraction). Pure, XXE-safe.
  - `correlate(&obs)` → `soap_correlate`: producer→consumer `EffectLink` (downstream = LATER
    observation carrying the same id leaf). Pure, XXE-safe, deterministic by vector order.
  - `synthesize(&op, &_bindings)` → `soap_synthesize`: reconstruct `(name, endpoint, version)` from
    the RecoveredOperation (populated fields, else parse the schema-blind op-id), BRIDGE to the
    inherent `SoapAdapter::synthesize(&SoapOperation)@211` envelope builder. `None` on no endpoint/name.
  - `execute(&msg, harness)` → inject_proto (unmetered; library-helper parity, zero runtime callers).
  - `execute_for_discovery(&msg, harness, budget)` → derive content-type from the envelope ns, send
    via `inject_proto_metered` (the metered door).
- New pure helpers `soap_op_parts`, `soap_extract_op_name`, `soap_extract_leaves` (quick-xml, XXE-safe, bounded).

### T4 — SOAP coverage row (SC3 / OUT-18, red-team M4)
- `src/evo/discover.rs` `discovery_coverage_table`: replace the trio-hardcoded soap `Unavailable` row
  with soap `normalize`/`correlate` `Supported`, `discover` `DiscoveryOnly`, `active-probe`
  `PolicyBlocked` (two-axis). grpcweb/asyncapi stay `Unavailable`.

### T5 — nm marker (SC3 / BUILD-29 local gate)
- `tests/discover_cfg_coverage.rs`: add `inject_proto_metered` to `DISCOVER_MARKERS` (discover-only symbol).

### T6 — tests (SC1/SC2/SC3 / SOAP-03/04, SEC-17, OUT-18, BUILD-30)
- `tests/discover_soap.rs` (NEW, `#![cfg(feature="discover")]`, net-free loopback SOAP fixture):
  - `soap_normalize_success_response_is_observed` (SOAP-03) / `soap_normalize_fault_response_yields_no_op` (SOAP-03).
  - `soap_correlate_returned_id_yields_one_effectlink` (SOAP-03).
  - `soap_synthesize_builds_envelope_from_recovered_op` (SOAP-04 — trait, not inherent).
  - `soap_op_classify_probe_is_mutating` (SC2 — POST → Mutating).
  - `soap_realization_spends_only_reserved_partition` (SOAP-04 real-path non-starvation, `--allow-destructive`).
  - `soap_active_leg_policyblocked_without_destructive` (SOAP-04 — gate-denied neutral).
  - `soap_discovery_coverage_row_renders_two_axis` (SC3 / OUT-18).
  - `soap_firing_control_positive_fires_negative_does_not` (SC3 / BUILD-30).
- `tests/sec_regression.rs`: `inject_proto_metered_body_no_direct_egress` (SEC-17 door-body, mirrors race_burst; fires under test-bypass).

## Must-haves (truths)
- Default dep-graph sha == `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34`; Cargo.lock diff empty; default `cargo test` 375/0.
- All new code `#[cfg(feature="discover")]`/`proto-soap`-gated; nm cfg-coverage 2/2.
- SOAP active leg routes through `inject_proto_metered` (reserved partition; detect budget untouched); PolicyBlocked without `--allow-destructive`.
- normalize `Observed` on success, NOT on a fault; correlate deterministic; synthesize bridges to the inherent builder.
- clippy 0 new (only pre-existing sarif.rs:171); send-monopoly green + fires under `discover,test-bypass`; door-body no-new-egress passes + fires.

## Test plan
`cargo build`/`test` (default 375/0); `--features discover` build/test (≥548/0, count/0); `cargo tree -e no-dev | sha256sum`;
`git diff Cargo.lock` (empty); cfg-coverage 2/2; clippy default+discover 0 new; `scripts/banned-dep-gate.sh` (incl. discover graph);
sec_regression green + fires under `discover,test-bypass`; the new SOAP tests + door-body assertion.
