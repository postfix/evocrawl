---
phase: 87
title: "SOAP discovery parity on the real loop — SOAP-03, SOAP-04, OUT-18 (SOAP row), SEC-17 (inject_proto_metered door-body), BUILD-30 (SOAP control)"
author: architect
responsible: architect
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
verdict: passed
---

# Phase 87 — SUMMARY

**Phase:** bring **SOAP** to full discovery parity on the now-proven active-discovery loop (P84
executor realize → P85 coordinator dispatch → P86 end-to-end trio witness) — TRAIT
`normalize`/`correlate`/`synthesize`, a NEW reserved-budget SOAP metered door, a destructive-gated
active leg, a two-axis coverage row, and a firing negative control.
**Requirements:** SOAP-03, SOAP-04, OUT-18 (SOAP row), SEC-17 (inject_proto_metered door-body),
BUILD-30 (SOAP control).
**Verdict:** ✅ PASSED — all 3 success criteria green. Default byte-unchanged (cargo-tree sha
`a7753795…`, Cargo.lock diff empty, nm cfg-coverage 2/2 — all new src edits `#[cfg(feature=
"discover")]`/`proto-soap`-gated); default `cargo test` **375/0**; `--features discover` **567/0**
(+9 `discover_soap` + the discover-gated door-body assertion + updated coverage/dep tests);
send-monopoly green (`discover`) / FIRES (`discover,test-bypass`, incl. the NEW door); clippy **0
new** (1 pre-existing: `src/detect/sarif.rs:171`). Commits `3a0d4c2` (code) → `a46bde5` (tests),
artifacts `6b44e1e` (CONTEXT/PLAN) + this.

## What landed

### 1. SOAP-03 — TRAIT `normalize` + `correlate` (the op-loop calls the trait, not the inherent method — F3)
- `src/protocol/soap.rs`, `impl ProtocolAdapter for SoapAdapter` (all `#[cfg(feature="discover")]`):
  - **`normalize(&obs)` → `soap_normalize`:** an `Observed` op (`DiscoveryProvenance::Observed`,
    method `POST`, id `"soap <Op> <endpoint>"`, `evidence_status = Unconfirmed` — a single
    observation never confirms; SOAP reachability needs a destructive ≥2-of-3 probe) on a SUCCESSFUL
    SOAP response; the **empty vec on a fault** (reuses the inherent `classify_response` for the 500
    case + a `<…:Fault>`-first-child guard in `soap_extract_op_name` for the 2xx+Fault case). XXE-safe
    (quick-xml never resolves entities/DTDs; bounded by `MAX_WSDL_ELEMENTS`), pure.
  - **`correlate(&obs)` → `soap_correlate`:** producer-consumer `EffectLink`s — an id leaf returned
    by one op's response appearing in a DOWNSTREAM op's response (LATER in the observation vector ⇒
    deterministic direction, no double edge) yields one edge `{producer, consumer, identifier}`.
    Faults excluded; deduped; pure.
  - Helpers `soap_extract_op_name` / `soap_extract_leaves` (XXE-safe quick-xml event loops, reusing
    the existing `local_name`; text decoded via `BytesText::decode` + `quick_xml::escape::unescape`,
    which expands ONLY the 5 predefined entities — never external).

### 2. SOAP-04 — TRAIT `synthesize` bridging to the envelope builder + the metered active leg
- **`synthesize(&op, &_bindings)` → `soap_synthesize`:** reconstruct `(name, endpoint, version)`
  from the RecoveredOperation via `soap_op_parts` (populated `endpoint`/`id` for a discover-recovered
  op; else parse the schema-blind realize-stub op-id `"soap <name> <endpoint>"`), then BRIDGE to the
  inherent `SoapAdapter::synthesize(&SoapOperation)@211` envelope builder. `None` on no endpoint/name
  (a bare-endpoint recovery has no operation element to build). Read-only body (the inherent builder
  emits a bare operation element; a SOAP POST is destructive-gated regardless).
- **`execute` / `execute_for_discovery`:** derive the SOAP content-type + header set from the
  envelope namespace (`soap_send_headers`: 1.1 → `text/xml` + empty `SOAPAction`; 1.2 →
  `application/soap+xml`), then send — `execute` via the unmetered `Harness::inject_proto`
  (library-helper parity, zero runtime callers), `execute_for_discovery` via the NEW metered door.
- **`src/detect/harness.rs` — `Harness::inject_proto_metered` (NEW, `#[cfg(feature="discover")]`,
  FORK 3):** the reserved-budget sibling of `inject_proto`. Builds the IDENTICAL `Locus::ProtoBody`
  candidate (same allowlisted headers/content-type) but routes through `inject_as_gated(identity,
  &cand, body, /*enforce_method_gate*/ true, Some(enum_budget))` — keeping gate 2 (a SOAP POST is
  destructive ⇒ denied without `allow_destructive`) AND drawing gate 4 from the RESERVED partition.
  NOT a one-arg swap (`inject_proto` calls `inject_as`, not `inject_as_gated` — interrogator F6). NO
  new egress / send-class / client. Carries an in-body `#[cfg(feature="test-bypass")]` reqwest control
  so the door-body assertion FIRES.
- `classify_probe` needs NO change: SOAP ops carry method `POST` ⇒ already `ProbeClass::Mutating`.

### 3. OUT-18 (SOAP row) + BUILD-30 (SOAP control) + byte-unchanged default
- **`src/evo/discover.rs` `discovery_coverage_table`:** replaced the trio-hardcoded soap `discover →
  Unavailable` row with SOAP's two-axis status — `normalize`/`correlate` `Supported`, `discover`
  `DiscoveryOnly`, `active-probe` `PolicyBlocked` (the destructive gate). grpcweb/asyncapi remain
  `Unavailable` (their own phases — red-team M4).
- **`Cargo.toml`:** `discover = [..., "proto-soap"]` — the `discover` graph now composes proto-soap
  (pulling `quick-xml`/`base64`, already v10 optional deps; ZERO new crate DECLARATION; default sha
  byte-unchanged). Honesty distinction (constraint 1) documented inline.
- **`scripts/banned-dep-gate.sh`:** added a `--features discover` graph banned-class-clean check block
  (the discover graph is now a superset). Firing controls already inline.
- **`tests/discover_cfg_coverage.rs`:** `inject_proto_metered` added to `DISCOVER_MARKERS` (proves the
  new metered symbol is absent from the default rlib / present under discover).

## Key decisions (all derivable — NO co-driver fork)
- **TRAIT overrides bridge to the retained inherent SOAP-02 surface** (F3) — the inherent
  `synthesize@211`/`exercise`/`classify_response` are unchanged; the trait methods reuse them. No
  duplicated envelope logic.
- **`inject_proto_metered` = new metered door delegating to `inject_as_gated`** (FORK 3 / F6) — keeps
  the destructive-method gate AND meters the reserved partition; NO new egress. Rejected: mutating
  `inject_proto` (breaks its proto-soap/proto-grpcweb callers + is not a one-arg swap).
- **`normalize` evidence_status = `Unconfirmed`** (not openapi's `Inferred`) — SOAP infers no schema;
  a single observed response is honestly not-confirmed (reachability needs the destructive probe).
- **`correlate` direction = LATER-observation-is-downstream** — deterministic by vector order, yields
  exactly one edge per producer→consumer id flow (no ambiguous double edge).
- **Coverage two-axis = static capability (Supported/DiscoveryOnly) + runtime gate (PolicyBlocked)** —
  the honest rendering of SOAP's destructive ceiling.

## Deviations / notes
- **Default test count held at 375/0** by gating the door-body assertion
  (`inject_proto_metered_body_no_direct_egress`) on `#[cfg(feature="discover")]` — it guards a
  discover-only door, so it belongs to the discover gate (mirrors where `inject_proto_metered` lives).
- **Two existing tests updated (not new contracts — the SOAP-parity consequence):**
  `tests/banned_dep_gate.rs::build25_…` now compares the discover graph against a proto composition
  that INCLUDES proto-soap (the v13 "zero crate in ANY graph" invariant is superseded by v15
  constraint 1 — "zero new crate DECLARATION"); `tests/discover_output.rs::discovery_coverage_table_…`
  now expects soap to render its parity rows (no `unavailable` soap row) while grpcweb/asyncapi stay
  `unavailable`.
- **Nothing from P88+ touched:** no gRPC-Web / AsyncAPI TRAIT surfaces, no `ws_send_metered`, no
  cross-format serialization / release hardening / full BUILD-29 membership gate (P90). The discover
  feature was extended to add ONLY proto-soap.

## Files
### Modified (`#[cfg(feature="discover")]`/`proto-soap`-gated where in always-compiled files)
- `Cargo.toml` — `discover` extended with `proto-soap`.
- `src/detect/harness.rs` — `inject_proto_metered` (discover-gated) + in-body test-bypass control.
- `src/protocol/soap.rs` — TRAIT `normalize`/`correlate`/`synthesize`/`execute`/`execute_for_discovery`
  overrides + pure helpers (`soap_normalize`/`soap_correlate`/`soap_synthesize`/`soap_op_parts`/
  `soap_send_headers`/`soap_extract_op_name`/`soap_extract_leaves`).
- `src/evo/discover.rs` — `discovery_coverage_table` SOAP two-axis rows.
- `scripts/banned-dep-gate.sh` — discover-graph banned-class-clean block.
- `tests/discover_cfg_coverage.rs` — `inject_proto_metered` nm marker.
- `tests/sec_regression.rs` — `inject_proto_metered_body_no_direct_egress` (discover-gated).
- `tests/banned_dep_gate.rs` — `build25` composition baseline includes proto-soap.
- `tests/discover_output.rs` — coverage-format test expects SOAP parity rows.
### New
- `tests/discover_soap.rs` — 9 tests (net-free).
- `.planning/phases/87/{CONTEXT,PLAN,SUMMARY,VERIFICATION}.md`.

## gate_result

```yaml
gate_result:
  phase: 87
  verdict: passed
  criteria:
    SC1_SOAP03_trait_normalize_observed_not_fault_and_correlate_effectlinks: pass
    SC2_SOAP04_trait_synthesize_metered_door_destructive_gate_nonstarvation_doorbody: pass
    SC3_OUT18_soap_two_axis_coverage_row_firing_control_byte_unchanged: pass
  requirements_status:
    SOAP-03: pass   # TRAIT normalize Observed on success / empty on fault; correlate yields producer-consumer EffectLink; pure XXE-safe; tested on the trait methods
    SOAP-04: pass   # TRAIT synthesize bridges to the inherent envelope builder; execute_for_discovery -> inject_proto_metered (reserved budget); POST Mutating -> PolicyBlocked without --allow-destructive; real-path non-starvation
    OUT-18-soap-row: pass   # discovery_coverage_table soap two-axis row (normalize/correlate Supported, discover DiscoveryOnly, active-probe PolicyBlocked)
    SEC-17-door-body: pass  # inject_proto_metered routes through inject_as_gated; door-body no-new-egress assertion passes + FIRES under test-bypass
    BUILD-30-soap-control: pass  # firing negative control: positive fires on a discoverable SOAP fixture, control does not
  locked_constraints:
    byte_unchanged_default: pass          # cargo-tree sha a7753795…, Cargo.lock empty, nm 2/2, default 375/0; ZERO new crate declaration
    send_monopoly_one_metered_chokepoint: pass  # inject_proto_metered delegates to inject_as_gated; green(discover)/FIRES(discover,test-bypass) incl. the new door
    black_box_net_free: pass              # loopback raw-tokio SOAP fixture; no live server
    destructive_gate_honesty: pass        # SOAP POST Mutating -> PolicyBlocked (neutral gate-denied realization) without --allow-destructive; never a false clean
    non_starvation_real_executor_path: pass  # realized SOAP discovery spends ONLY the reserved partition; shared detect budget untouched
    determinism: pass                     # pure normalize/correlate/synthesize byte-identical under fixed observation vectors
    honest_two_axis_no_overclaim: pass    # normalize Observed(single-obs Unconfirmed); soap coverage renders static capability + destructive gate
  evidence:
    default_tests: "375/0"
    discover_tests: "567/0"       # +9 discover_soap + discover-gated door-body + updated coverage/dep tests
    discover_soap_tests: "9/9"
    discover_cfg_coverage: "2/2 (+ inject_proto_metered marker)"
    cargo_tree_sha256: a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34
    cargo_lock_diff_vs_head: empty
    sec_regression_green: "10/10 (--features discover)"
    sec_regression_fires: "5 FAILED under discover,test-bypass (inject_proto_metered_body + protocol + evo_send_monopoly + review03 + race_burst_body)"
    banned_dep_gate: "clean (incl. --features discover graph: no banned class, no serde_yaml/serde_yml/libxml)"
    clippy_new: 0                 # 1 pre-existing (src/detect/sarif.rs:171 — not a P87 file)
    new_tests:
      - "soap_normalize_success_response_is_observed: pass"
      - "soap_normalize_fault_response_yields_no_op: pass"
      - "soap_correlate_returned_id_yields_one_effectlink: pass"
      - "soap_synthesize_builds_envelope_from_recovered_op: pass"
      - "soap_op_classify_probe_is_mutating: pass"
      - "soap_realization_spends_only_reserved_partition: pass"
      - "soap_active_leg_policyblocked_without_destructive: pass"
      - "soap_discovery_coverage_row_renders_two_axis: pass"
      - "soap_firing_control_positive_fires_negative_does_not: pass"
      - "inject_proto_metered_body_no_direct_egress: pass (fires under discover,test-bypass)"
  block_triggered: false
  commits: [6b44e1e, 3a0d4c2, a46bde5]
  notes: >
    SOAP reaches discovery parity on the real loop. TRAIT normalize/correlate/synthesize (bridging to
    the retained inherent SOAP-02 builder — F3); a NEW reserved-budget door Harness::inject_proto_metered
    (FORK 3, delegating to inject_as_gated — no new egress; a door-body assertion fires under test-bypass);
    a destructive-gated active leg (SOAP POST Mutating -> PolicyBlocked without --allow-destructive, a
    neutral gate-denied realization; real-path non-starvation spends ONLY the reserved partition). The
    discovery_coverage_table renders SOAP's two-axis status; a firing negative control discriminates a
    discoverable SOAP fixture from a fault/no-endpoint/unlinked control. discover extended to add
    proto-soap (quick-xml/base64 already v10 optional deps; ZERO new crate declaration; default byte-
    unchanged sha a7753795…). grpcweb/asyncapi remain Unavailable (P88+).
```
