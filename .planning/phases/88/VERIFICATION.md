# Phase 88 — VERIFICATION

**Provenance:** the phase-runner authored the code + tests and ran every gate below at baseline HEAD
`484b090` (P87 close) with the P88 edits (artifacts `f4a2aa7`, code `72c8c92`, tests `8d62c96` +
this). Output tails are the runner's own gate runs. The milestone-close security review + audit
remain the separate P90 step.

## Gate runs

| Gate | Command | Result |
|------|---------|--------|
| default build | `cargo build` | ✅ clean |
| default tests | `cargo test` | ✅ **375 / 0** (awk-summed; unchanged vs P87 baseline) |
| discover build | `cargo build --features discover` | ✅ clean |
| discover tests | `cargo test --features discover` | ✅ **590 / 0** (awk-summed; ≥567 required) |
| AsyncAPI suite | `cargo test --features discover --test discover_asyncapi` | ✅ **12 / 0** |
| ws door-body assertion | `cargo test --features discover --test sec_regression ws_send_metered_body_no_direct_egress` | ✅ **1 / 0** |
| nm cfg-coverage | `cargo test --features discover --test discover_cfg_coverage` | ✅ **2 / 0** (default rlib has NO discover-only symbol, incl. `ws_send_metered`) |
| cargo-tree default sha | `cargo tree -e no-dev \| sha256sum` | ✅ `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34` (MATCH) |
| Cargo.lock diff vs baseline | `git diff --stat Cargo.lock` | ✅ **empty** → zero new crate declarations |
| banned-dep gate | `sh scripts/banned-dep-gate.sh` | ✅ PASS (incl. the `--features discover` graph block: no banned class, no serde_yaml/serde_yml/libxml — proto-asyncapi pulls serde_norway, not banned) |
| banned-dep tests | `cargo test --features discover --test banned_dep_gate` | ✅ **10 / 0** (build25 composition baseline includes proto-asyncapi) |
| sec_regression (green) | `cargo test --features discover --test sec_regression` | ✅ **11 / 0** |
| sec_regression FIRES | `cargo test --features discover,test-bypass --test sec_regression` | ✅ **6 FAILED**: `ws_send_metered_body_no_direct_egress` + `inject_proto_metered_body_no_direct_egress` + `race_burst_body_no_direct_egress` + `protocol_send_monopoly…` + `evo_send_monopoly…` + `review03…` |
| clippy default | `cargo clippy` | ✅ **0 new** (1 pre-existing: `src/detect/sarif.rs:171`) |
| clippy discover | `cargo clippy --features discover` | ✅ **0 new** (same pre-existing) |

### AsyncAPI suite tail (12/12)
```
test asyncapi_correlate_bidirectional_id_yields_effectlink ... ok
test asyncapi_firing_control_positive_fires_negative_does_not ... ok
test asyncapi_http_op_classify_probe_is_idempotent ... ok
test asyncapi_normalize_broker_endpoint_yields_no_op ... ok
test asyncapi_discovery_coverage_rows_render ... ok
test asyncapi_normalize_http_observation_is_observed ... ok
test asyncapi_ws_op_classify_probe_is_mutating ... ok
test asyncapi_synthesize_builds_message_from_recovered_op ... ok
test asyncapi_ws_publish_never_confirmed_even_under_destructive ... ok
test asyncapi_http_active_leg_denied_without_destructive ... ok
test asyncapi_http_realization_spends_only_reserved_partition ... ok
test asyncapi_http_leg_reaches_confirmed_under_destructive ... ok
test result: ok. 12 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
```

## Per-criterion verdict

### SC1 — ASYNCAPI-03 TRAIT `normalize` (Observed on ws/http, no op on broker/empty) + real `correlate` — ✅ PASS
`asyncapi_normalize_http_observation_is_observed`: a 200 http-channel message folds into exactly one
op — `adapter=asyncapi`, `method=http`, `DiscoveryProvenance::Observed`, `DiscoveryEvidence::
Unconfirmed`, `reachable=false`; a ws frame observation also folds into one op.
`asyncapi_normalize_broker_endpoint_yields_no_op`: a `kafka://`/`mqtt://` endpoint AND an empty body
both yield the empty vec (Unavailable, not faked). `asyncapi_correlate_bidirectional_id_yields_
effectlink`: a shared `orderId` value across two observed channel messages yields exactly one
`EffectLink{producer, consumer, identifier=orderId}` — REPLACING the empty stub at `asyncapi.rs:396`.
All tested on the TRAIT methods (`AsyncApiAdapter` via `dyn ProtocolAdapter`), NOT the inherent
`exercise@190`/`correlate(&[AsyncApiChannel])@228` (F3). Pure, deterministic.

### SC2 — ASYNCAPI-04 leg split + `ws_send_metered` + destructive gate + non-starvation + door-body — ✅ PASS
`asyncapi_http_leg_reaches_confirmed_under_destructive` (net-free, `--allow-destructive`): the
production `AsyncApiAdapter` + production `discover_active` + the real metered door
(`execute_for_discovery` → `inject_proto_metered`) + a loopback fixture reflecting `_disc` reaches
≥2-of-3 ⇒ `op.reachable=true`, `evidence_status=Confirmed`, `provenance=Probed`; the reserved
partition spent, the shared detect budget UNTOUCHED. **`asyncapi_ws_publish_never_confirmed_even_
under_destructive` (THE F2 CONTROL):** under a harness with `allow_destructive=true` AND
`allow_active_probe=true` — the most permissive posture — a ws-publish op renders `PolicyBlocked`,
`reachable=false`, NEVER `Confirmed` (guarantee #1: `classify_probe` WS ⇒ Mutating); and
`reachability_verdict` on a fire-and-forget non-echo is `Unconfirmed` (guarantee #2). `asyncapi_http_
active_leg_denied_without_destructive` (realize path, no flag): gate 2 (destructive-method) denies ⇒
empty observations ⇒ `recovered_ops=0`, `calibrated_ops=0`, BOTH budgets untouched. `asyncapi_http_
realization_spends_only_reserved_partition`: the realized http Invoke spends exactly 1 RESERVED unit,
the detect budget UNTOUCHED, `recovered_ops≥1`. `ws_send_metered_body_no_direct_egress`: the door
body reaches no HTTP client directly (delegates to `ws_send_gated` only) and FIRES under
`discover,test-bypass` (the in-body control). `asyncapi_http_op_classify_probe_is_idempotent` /
`asyncapi_ws_op_classify_probe_is_mutating`: the leg-split at `classify_probe`.

### SC3 — OUT-18 AsyncAPI leg-split coverage rows + BUILD-30 firing control + byte-unchanged default — ✅ PASS
`asyncapi_discovery_coverage_rows_render`: the `discovery_coverage_table` asyncapi rows render
`normalize`/`correlate` `Supported`, `discover` `DiscoveryOnly`, `active-probe-http` `PolicyBlocked`,
`ws-publish` `Unavailable`, `broker-binding` `Unavailable` — and NO ws-publish row EVER renders
`Supported` (the F2 negative control). `discovery_coverage_table_renders_every_9_3_status_in_every_
format` (in `discover_output.rs`) re-confirms all 7 §9.3 statuses render across JSON/NDJSON/SARIF
with AsyncAPI's leg-split rows (grpcweb stays `unavailable`) + an explicit F2 assertion (ws-publish
never Confirmed/Supported). `asyncapi_firing_control_positive_fires_negative_does_not`: the positive
path fires on a discoverable AsyncAPI fixture (http observation→op; shared id→1 EffectLink; recovered
op→synthesized message); the control (broker channel / unlinked messages / broker op) does NOT.
Default byte-unchanged: cargo-tree sha `a7753795…` (MATCH), Cargo.lock diff empty (`discover` extended
with proto-asyncapi pulls only the already-composed proto-ws + the already-shipped serde_norway —
ZERO new crate declaration), nm 2/2.

## Requirement status

| REQ | Status | Basis |
|-----|--------|-------|
| ASYNCAPI-03 | ✅ pass | TRAIT normalize Observed-on-ws/http / empty-on-broker-or-empty + real correlate producer-consumer EffectLink (replaces the stub); pure; tested on the trait methods (F3) |
| ASYNCAPI-04 | ✅ pass | http leg reaches ≥2-of-3 Confirmed under --allow-destructive (classify_probe http arm); ws-publish NEVER Confirmed/Supported (F2, double structural guarantee); ws sends via NEW ws_send_metered (reserved budget); PolicyBlocked without the flag; real-path non-starvation |
| OUT-18 (AsyncAPI rows) | ✅ pass | discovery_coverage_table asyncapi leg-split rows (normalize/correlate Supported, discover DiscoveryOnly, active-probe-http PolicyBlocked, ws-publish + broker Unavailable); renders across JSON/NDJSON/SARIF |
| SEC-17 (ws_send_metered door-body) | ✅ pass | ws_send_metered threads the reserved partition into ws_send's existing gate chain via the shared ws_send_gated core; door-body no-new-egress assertion passes + FIRES under test-bypass |
| BUILD-30 (AsyncAPI control) | ✅ pass | firing negative control discriminates a discoverable AsyncAPI fixture from broker/empty/unlinked |

## Locked-invariant verification

| Invariant | Status | Evidence |
|-----------|--------|----------|
| Default binary byte-unchanged; discover off-by-default; ZERO new crate declaration | ✅ | cargo-tree sha `a7753795…`; Cargo.lock diff empty; nm 2/2; default 375/0; all src edits discover/proto-asyncapi-gated. Honesty distinction (constraint 1): the discover GRAPH now pulls serde_norway (already a v10 optional dep under proto-asyncapi) — documented in Cargo.toml + build25 test |
| ONE gated metered send chokepoint; realization never unmetered | ✅ | ws_send_metered delegates to the single ws_send_gated hand-rolled chain (reserved partition, gate 2 kept); door-body assertion + send-monopoly green(discover)/FIRES(discover,test-bypass) incl. the new door |
| Black-box / net-free; destructive opt-in | ✅ | loopback raw-tokio echo fixture; http POST PolicyBlocked without --allow-destructive (neutral gate-denied); ws frame gated |
| ws-publish NEVER Confirmed (BLOCKER F2) | ✅ | classify_probe WS ⇒ Mutating ⇒ PolicyBlocked (never probed); reachability_verdict Unconfirmed on fire-and-forget; coverage ws-publish Unavailable, never Supported/Confirmed — the discriminating negative control |
| Honest — leg split, no false clean/Confirmed | ✅ | http reaches its Confirmed ceiling under the flag; ws structurally cannot; broker Unavailable; firing control discriminates |
| Determinism | ✅ | pure normalize/correlate/synthesize byte-identical under fixed observation vectors; correlate direction fixed by vector order |
| Non-starvation (real executor path) | ✅ | asyncapi_http_realization_spends_only_reserved_partition: reserved −1, detect budget untouched |
| Scope discipline — no P89+ leakage | ✅ | discover extended to add ONLY proto-asyncapi; no gRPC-Web TRAIT surface, no serialization/release/BUILD-29-membership work |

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
  result: "590/0 (+12 discover_asyncapi + discover-gated door-body + updated coverage/dep tests)"
  verdict: pass
- kind: gate_result
  gate: cargo_tree_sha
  command: "cargo tree -e no-dev | sha256sum"
  result: "a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34 (MATCH)"
  verdict: pass
- kind: gate_result
  gate: cargo_lock_diff
  command: "git diff --stat Cargo.lock"
  result: "empty (zero new crate declaration; discover pulls already-shipped proto-ws + serde_norway)"
  verdict: pass
- kind: gate_result
  gate: nm_cfg_coverage
  command: "cargo test --features discover --test discover_cfg_coverage"
  result: "2/2 (+ ws_send_metered marker)"
  verdict: pass
- kind: gate_result
  gate: banned_dep_gate
  command: "sh scripts/banned-dep-gate.sh && cargo test --features discover --test banned_dep_gate"
  result: "script PASS incl. --features discover graph block; tests 10/0"
  verdict: pass
- kind: gate_result
  gate: send_monopoly
  command: "cargo test --features discover --test sec_regression (green) / --features discover,test-bypass (fires)"
  result: "green 11/11; FIRES 6 FAILED under test-bypass (incl. ws_send_metered_body_no_direct_egress)"
  verdict: pass
- kind: gate_result
  gate: ws_send_metered_no_new_egress
  command: "cargo test --features discover --test sec_regression ws_send_metered_body_no_direct_egress"
  result: "1/0 (delegates to ws_send_gated; fires under discover,test-bypass)"
  verdict: pass
- kind: gate_result
  gate: clippy
  command: "cargo clippy (default + --features discover)"
  result: "0 new (1 pre-existing src/detect/sarif.rs:171)"
  verdict: pass
- kind: gate_result
  gate: asyncapi_suite
  command: "cargo test --features discover --test discover_asyncapi"
  result: "12/12 — normalize(Observed/broker-no-op), correlate(1 EffectLink), synthesize(trait), classify_probe(http Idempotent / ws Mutating), http-leg Confirmed under destructive, ws-publish NEVER Confirmed (F2), http PolicyBlocked without flag, non-starvation, coverage rows, firing control"
  verdict: pass
- kind: finding
  severity: info
  summary: >
    THE STRUCTURAL HONESTY SPLIT (BLOCKER F2): AsyncAPI's ws-publish leg can NEVER render
    Confirmed/Supported even under --allow-destructive. DOUBLE guarantee — (1) classify_probe("ws")
    == Mutating ⇒ discover_active PolicyBlocks it before any send; (2) a fire-and-forget publish has
    no same-socket echo ⇒ reachability_verdict == Unconfirmed even if probed. The http/https leg IS
    echo-observable (classify_probe("http") == Idempotent) ⇒ reaches ≥2-of-3 Confirmed under
    --allow-destructive; the destructive-METHOD gate at the door still requires the flag (PolicyBlocked
    without it). Broker channels are first-class Unavailable (no op faked). NOT a gap — the ROADMAP SC
    anticipates exactly this leg split.
- kind: finding
  severity: info
  summary: >
    Honesty distinction (v15 constraint 1): discover EXTENDED to add proto-asyncapi ⇒ the discover
    GRAPH now pulls serde_norway (already a v10 optional dep; proto-ws already composed). "Zero new
    crate in ANY graph" (v13) no longer holds; "ZERO new crate DECLARATION + default byte-unchanged
    sha a7753795… + extended discover graph banned-class-clean" DOES. Three existing tests evolved to
    reflect this (build25 composition baseline includes proto-asyncapi; discovery_coverage_table format
    test expects AsyncAPI leg-split parity rows + the F2 negative control; banned-dep-gate.sh comment)
    — the AsyncAPI-parity consequence, not a contract weakening.
```
