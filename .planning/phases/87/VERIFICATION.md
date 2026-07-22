# Phase 87 — VERIFICATION

**Provenance:** the phase-runner authored the code + tests and ran every gate below at baseline HEAD
`7c2f57f` (P86 close) with the P87 edits (code `3a0d4c2`, tests `a46bde5`, artifacts `6b44e1e` +
this). Output tails are the runner's own gate runs. The milestone-close security review + audit
remain the separate P90 step.

## Gate runs

| Gate | Command | Result |
|------|---------|--------|
| default build | `cargo build` | ✅ clean |
| default tests | `cargo test` | ✅ **375 / 0** (awk-summed; unchanged vs P86 baseline) |
| discover build | `cargo build --features discover` | ✅ clean |
| discover tests | `cargo test --features discover` | ✅ **567 / 0** (awk-summed; ≥548 required) |
| SOAP suite | `cargo test --features discover --test discover_soap` | ✅ **9 / 0** |
| door-body assertion | `cargo test --features discover --test sec_regression inject_proto_metered_body_no_direct_egress` | ✅ **1 / 0** |
| nm cfg-coverage | `cargo test --features discover --test discover_cfg_coverage` | ✅ **2 / 0** (default rlib has NO discover-only symbol, incl. `inject_proto_metered`) |
| cargo-tree default sha | `cargo tree -e no-dev \| sha256sum` | ✅ `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34` (MATCH) |
| Cargo.lock diff vs baseline | `git diff --stat Cargo.lock` | ✅ **empty** → zero new crate declarations |
| banned-dep gate | `sh scripts/banned-dep-gate.sh` | ✅ PASS (incl. NEW `--features discover` graph block: no banned class, no serde_yaml/serde_yml/libxml — quick-xml + base64) |
| banned-dep tests | `cargo test --test banned_dep_gate` | ✅ **10 / 0** (build25 composition baseline includes proto-soap) |
| sec_regression (green) | `cargo test --features discover --test sec_regression` | ✅ **10 / 0** |
| sec_regression FIRES | `cargo test --features discover,test-bypass --test sec_regression` | ✅ **5 FAILED**: `inject_proto_metered_body_no_direct_egress` + `protocol_send_monopoly…` + `evo_send_monopoly…` + `review03…` + `race_burst_body…` |
| clippy default | `cargo clippy` | ✅ **0 new** (1 pre-existing: `src/detect/sarif.rs:171`) |
| clippy discover | `cargo clippy --features discover` | ✅ **0 new** (same pre-existing) |

### SOAP suite tail (9/9)
```
test soap_discovery_coverage_row_renders_two_axis ... ok
test soap_correlate_returned_id_yields_one_effectlink ... ok
test soap_normalize_fault_response_yields_no_op ... ok
test soap_op_classify_probe_is_mutating ... ok
test soap_normalize_success_response_is_observed ... ok
test soap_firing_control_positive_fires_negative_does_not ... ok
test soap_synthesize_builds_envelope_from_recovered_op ... ok
test soap_active_leg_policyblocked_without_destructive ... ok
test soap_realization_spends_only_reserved_partition ... ok
test result: ok. 9 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
```

## Per-criterion verdict

### SC1 — SOAP-03 TRAIT `normalize` (Observed on success, not on a fault) + `correlate` — ✅ PASS
`soap_normalize_success_response_is_observed`: a 200 SOAP `PingResponse` folds into exactly one op —
`adapter=soap`, `method=POST`, id carries the operation name, `DiscoveryProvenance::Observed`,
`reachable=false`. `soap_normalize_fault_response_yields_no_op`: a 500 `<soap:Fault>` AND a 200-with-
Fault both yield the empty vec (NOT Observed). `soap_correlate_returned_id_yields_one_effectlink`: a
returned `orderId` in `CreateOrderResponse` appearing in the downstream `GetOrderResponse` yields
exactly one `EffectLink{producer=soap CreateOrder …, consumer=soap GetOrder …, identifier=orderId}`.
All tested on the TRAIT methods (`SoapAdapter` via `dyn ProtocolAdapter`), NOT the inherent
`synthesize@211` (F3). Pure, XXE-safe, deterministic.

### SC2 — SOAP-04 TRAIT `synthesize` + metered door + destructive gate + non-starvation + door-body — ✅ PASS
`soap_synthesize_builds_envelope_from_recovered_op`: the TRAIT `synthesize` builds a `soap:Envelope`
POST message (with the `<Ping/>` operation element) from BOTH a populated RecoveredOperation AND a
schema-blind realize-stub op-id; a nameless bare-endpoint op ⇒ `None`.
`soap_op_classify_probe_is_mutating`: a SOAP POST ⇒ `ProbeClass::Mutating`.
`soap_realization_spends_only_reserved_partition` (net-free, `--allow-destructive`): the real
executor realizes a seeded SOAP `Action::Invoke` through `realize_invoke_metered` → TRAIT synthesize →
`execute_for_discovery` → NEW `Harness::inject_proto_metered` against a loopback SOAP fixture; the
RESERVED partition decrements by exactly 1, the shared detect budget is UNTOUCHED, and the success
response is normalized (`recovered_ops ≥ 1`). `soap_active_leg_policyblocked_without_destructive`
(same, no flag): gate 2 (destructive-method) denies ⇒ empty observations ⇒ neutral (`recovered_ops=0`,
`calibrated_ops=0`), BOTH budgets untouched (gate 2 precedes gate 4). `inject_proto_metered_body_no_
direct_egress`: the door body reaches no HTTP client directly (delegates to `inject_as_gated` only) and
FIRES under `discover,test-bypass` (the in-body control).

### SC3 — OUT-18 SOAP two-axis coverage row + BUILD-30 firing control + byte-unchanged default — ✅ PASS
`soap_discovery_coverage_row_renders_two_axis`: the `discovery_coverage_table` soap rows render
`normalize`/`correlate` `Supported`, `discover` `DiscoveryOnly`, and `active-probe` `PolicyBlocked`
(the destructive gate) — no `Unavailable` soap row remains.
`discovery_coverage_table_renders_every_9_3_status_in_every_format` re-confirms all 7 §9.3 statuses
render across JSON/NDJSON/SARIF with SOAP's parity rows (grpcweb/asyncapi stay `unavailable`).
`soap_firing_control_positive_fires_negative_does_not`: the positive path fires on a discoverable SOAP
fixture (success→normalize op; linked responses→1 EffectLink; recovered op→synthesized envelope); the
negative control (fault response / unlinked responses / no-endpoint op) does NOT fire. Default byte-
unchanged: cargo-tree sha `a7753795…` (MATCH), Cargo.lock diff empty (`discover` extended with
proto-soap pulls only already-shipped quick-xml/base64 — ZERO new crate declaration), nm 2/2.

## Requirement status

| REQ | Status | Basis |
|-----|--------|-------|
| SOAP-03 | ✅ pass | TRAIT normalize Observed-on-success / empty-on-fault + correlate producer-consumer EffectLink; pure, XXE-safe; tested on the trait methods (F3) |
| SOAP-04 | ✅ pass | TRAIT synthesize bridges to the inherent envelope builder; execute_for_discovery → inject_proto_metered (reserved budget); POST Mutating → PolicyBlocked without --allow-destructive; real-path non-starvation |
| OUT-18 (SOAP row) | ✅ pass | discovery_coverage_table soap two-axis rows (normalize/correlate Supported, discover DiscoveryOnly, active-probe PolicyBlocked); renders across JSON/NDJSON/SARIF |
| SEC-17 (inject_proto_metered door-body) | ✅ pass | door routes through inject_as_gated; door-body no-new-egress assertion passes + FIRES under test-bypass |
| BUILD-30 (SOAP control) | ✅ pass | firing negative control discriminates a discoverable SOAP fixture from fault/no-endpoint/unlinked |

## Locked-invariant verification

| Invariant | Status | Evidence |
|-----------|--------|----------|
| Default binary byte-unchanged; discover off-by-default; ZERO new crate declaration | ✅ | cargo-tree sha `a7753795…`; Cargo.lock diff empty; nm 2/2; default 375/0; all src edits discover/proto-soap-gated. Honesty distinction (constraint 1): the discover GRAPH now pulls quick-xml/base64 (already v10 optional deps) — documented in Cargo.toml + build25 test |
| ONE gated metered send chokepoint; realization never unmetered | ✅ | inject_proto_metered delegates to inject_as_gated (metered partition, gate 2 kept); door-body assertion + send-monopoly green(discover)/FIRES(discover,test-bypass) |
| Black-box / net-free; destructive opt-in | ✅ | loopback raw-tokio SOAP fixture; SOAP POST PolicyBlocked without --allow-destructive (neutral gate-denied realization) |
| Honest — two axes, no false clean/Firm | ✅ | normalize Observed(single-obs Unconfirmed); soap coverage renders static capability + destructive gate; firing control discriminates |
| Determinism | ✅ | pure normalize/correlate/synthesize byte-identical under fixed observation vectors; correlate direction fixed by vector order |
| Non-starvation (real executor path) | ✅ | soap_realization_spends_only_reserved_partition: reserved −1, detect budget untouched |
| Scope discipline — no P88+ leakage | ✅ | discover extended to add ONLY proto-soap; no gRPC-Web/AsyncAPI TRAIT surfaces, no ws_send_metered, no serialization/release/BUILD-29-membership work |

## Records

```yaml
- kind: gate_result
  gate: default_build_test
  command: "cargo build && cargo test"
  result: "375/0 (unchanged)"
  verdict: pass
- kind: gate_result
  gate: discover_build_test
  command: "cargo build --features discover && cargo test --features discover"
  result: "567/0 (+9 discover_soap + discover-gated door-body + updated coverage/dep tests)"
  verdict: pass
- kind: gate_result
  gate: cargo_tree_sha
  command: "cargo tree -e no-dev | sha256sum"
  result: "a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34 (MATCH)"
  verdict: pass
- kind: gate_result
  gate: cargo_lock_diff
  command: "git diff --stat Cargo.lock"
  result: "empty (zero new crate declaration; discover pulls already-shipped quick-xml/base64)"
  verdict: pass
- kind: gate_result
  gate: nm_cfg_coverage
  command: "cargo test --features discover --test discover_cfg_coverage"
  result: "2/2 (+ inject_proto_metered marker)"
  verdict: pass
- kind: gate_result
  gate: banned_dep_gate
  command: "sh scripts/banned-dep-gate.sh && cargo test --test banned_dep_gate"
  result: "script PASS incl. --features discover graph block; tests 10/0"
  verdict: pass
- kind: gate_result
  gate: send_monopoly
  command: "cargo test --features discover --test sec_regression (green) / --features discover,test-bypass (fires)"
  result: "green 10/10; FIRES 5 FAILED under test-bypass (incl. inject_proto_metered_body_no_direct_egress)"
  verdict: pass
- kind: gate_result
  gate: door_body_no_new_egress
  command: "cargo test --features discover --test sec_regression inject_proto_metered_body_no_direct_egress"
  result: "1/0 (delegates to inject_as_gated; fires under test-bypass)"
  verdict: pass
- kind: gate_result
  gate: clippy
  command: "cargo clippy (default + --features discover)"
  result: "0 new (1 pre-existing src/detect/sarif.rs:171)"
  verdict: pass
- kind: gate_result
  gate: soap_suite
  command: "cargo test --features discover --test discover_soap"
  result: "9/9 — normalize(Observed/fault), correlate(1 EffectLink), synthesize(trait), classify_probe(Mutating), non-starvation, PolicyBlocked, coverage two-axis, firing control"
  verdict: pass
- kind: finding
  severity: info
  summary: >
    Honest SOAP two-axis status: normalize/correlate Supported + discover DiscoveryOnly (static
    capability) AND active-probe PolicyBlocked (a SOAP POST is Mutating -> destructive-gated; active
    reachability requires --allow-destructive). normalize marks a single-observation op Observed
    (provenance) / Unconfirmed (evidence-status) — never confirmed without a >=2-of-3 probe. NOT a gap
    — the ROADMAP SC anticipates exactly the destructive-gated ceiling.
- kind: finding
  severity: info
  summary: >
    Honesty distinction (v15 constraint 1): discover EXTENDED to add proto-soap ⇒ the discover GRAPH
    now pulls quick-xml/base64 (already v10 optional deps). "Zero new crate in ANY graph" (v13) no
    longer holds; "ZERO new crate DECLARATION + default byte-unchanged sha a7753795… + extended
    discover graph banned-class-clean" DOES. Two existing tests updated to reflect this (build25
    composition baseline includes proto-soap; discovery_coverage_table format test expects SOAP parity
    rows, grpcweb/asyncapi stay unavailable) — the SOAP-parity consequence, not a contract weakening.
```
