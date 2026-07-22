---
phase: 88
title: "AsyncAPI discovery parity (leg-split) — ASYNCAPI-03, ASYNCAPI-04, OUT-18 (AsyncAPI rows), SEC-17 (ws_send_metered door-body), BUILD-30 (AsyncAPI control)"
author: architect
responsible: architect
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
verdict: passed
---

# Phase 88 — SUMMARY

**Phase:** bring **AsyncAPI** to HONEST discovery parity on the now-real active-discovery loop
(P84 realize → P85 dispatch → P86 trio witness → P87 SOAP parity) with the STRUCTURALLY-FORCED
honesty leg split (interrogator BLOCKER F2) — TRAIT `normalize`/`correlate`/`synthesize`, a NEW
reserved-budget ws-publish metered door, a destructive-gated http active leg that reaches
`Confirmed`, a ws-publish leg that can NEVER be `Confirmed`, first-class broker `Unavailable`, its
own coverage rows, and a firing negative control.
**Requirements:** ASYNCAPI-03, ASYNCAPI-04, OUT-18 (AsyncAPI rows), SEC-17 (ws_send_metered
door-body), BUILD-30 (AsyncAPI control).
**Verdict:** ✅ PASSED — all 3 success criteria green. Default byte-unchanged (cargo-tree sha
`a7753795…`, Cargo.lock diff empty, nm cfg-coverage 2/2 — all new src edits `#[cfg(feature=
"discover")]`/`proto-asyncapi`-gated); default `cargo test` **375/0**; `--features discover`
**590/0** (+12 `discover_asyncapi` + the discover-gated ws_send_metered door-body assertion +
updated coverage/dep tests); send-monopoly green (`discover`) / FIRES (`discover,test-bypass`, incl.
the NEW `ws_send_metered` door); clippy **0 new** (1 pre-existing: `src/detect/sarif.rs:171`).
Commits `f4a2aa7` (CONTEXT/PLAN) → `72c8c92` (code) → `8d62c96` (tests) + this.

## The leg split (BLOCKER F2 — the point of this phase)
AsyncAPI has TWO active legs with DIFFERENT structural ceilings, plus a broker floor:
- **http/https leg** — echo-observable request/response ⇒ CAN reach ≥2-of-3 `Confirmed` under
  `--allow-destructive`. Reaches it in a net-free witness (`asyncapi_http_leg_reaches_confirmed_
  under_destructive`).
- **ws-publish leg** — fire-and-forget, NO same-socket echo ⇒ ≥2-of-3 is STRUCTURALLY unconfirmable
  ⇒ NEVER `Confirmed`/`Supported`, even under `--allow-destructive`. DOUBLE structural guarantee:
  (1) `classify_probe("ws") == Mutating` ⇒ `discover_active` PolicyBlocks it before any send;
  (2) even if probed, a fire-and-forget publish returns no token echo ⇒ `reachability_verdict ==
  Unconfirmed`. Proven by `asyncapi_ws_publish_never_confirmed_even_under_destructive`.
- **broker-bound channels** (kafka/mqtt/amqp/nats) — no black-box transport ⇒ first-class
  `Unavailable`; `normalize`/`synthesize` yield NO op (never faked).

## What landed

### 1. ASYNCAPI-03 — TRAIT `normalize` + REAL `correlate` (op-loop calls the trait — F3)
- `src/protocol/asyncapi.rs`, `impl ProtocolAdapter for AsyncApiAdapter` (all `#[cfg(feature=
  "discover")]`):
  - **`normalize(&obs)` → `asyncapi_normalize`:** a `ws`/`wss`/`http`/`https` endpoint with a
    non-empty observed body ⇒ ONE `Observed` op (`DiscoveryProvenance::Observed` +
    `DiscoveryEvidence::Unconfirmed` — a single observation never confirms). A broker-scheme
    endpoint OR an empty body ⇒ the empty vec (Unavailable, not faked). Pure.
  - **`correlate(&obs)` → `asyncapi_correlate`:** REPLACES the empty stub (`asyncapi.rs:396`). Lifts
    the static bidirectional-channel edge (`correlate(&[AsyncApiChannel])@228`) to OBSERVATIONS: a
    scalar id value in an EARLIER observed message reappearing in a LATER one (deterministic by
    vector order) ⇒ one `EffectLink { producer, consumer, identifier }`. Deduped, pure.
  - A `#[cfg(not(feature="discover"))]` `correlate` retains the empty stub (no observation-based
    inference without the discovery substrate).
  - Helpers `json_scalar_leaves` (top-level JSON scalar fields), `extract_disc`.

### 2. ASYNCAPI-04 — TRAIT `synthesize` + the leg-split active loop + `ws_send_metered`
- **`synthesize(&op,&bindings)` → `asyncapi_synthesize`:** build an `ExecutableMessage` (JSON body
  from the bindings, incl. the `_disc` discriminator) for a `ws`/`wss`/`http`/`https` op. Recovers
  `(endpoint, scheme)` via `asyncapi_op_parts` (populated endpoint, else the schema-blind
  realize-stub op-id `"asyncapi <scheme> <endpoint>"` — mirrors `soap_op_parts`). `None` on a
  broker-scheme / empty-endpoint op (Unavailable).
- **`execute` (library parity, unmetered):** ws → `Harness::ws_send`; http → `Harness::inject_json`.
- **`execute_for_discovery` (metered, FORK 3):** split by leg —
  - ws/wss → NEW `Harness::ws_send_metered`;
  - http/https → thread `_disc` onto the URL query (reflecting channel echoes it) + send via the
    destructive-gated `Harness::inject_proto_metered` (content-type `application/json`);
  - broker/unknown → empty (Unavailable).
- **`src/detect/harness.rs` — `Harness::ws_send_metered` (NEW, `#[cfg(feature="discover")]`, FORK
  3):** the reserved-budget sibling of `ws_send`. Because `ws_send` HAND-ROLLS its gate chain with
  NO budget param (interrogator F6 — NOT a one-arg swap), the chain was extracted into a private
  `ws_send_gated(.., metered: Option<&EnumBudget>)` (gate 4 chooses partition); `ws_send` delegates
  with `None` (byte-identical), `ws_send_metered` with `Some(enum_budget)` + an in-body
  `#[cfg(feature="test-bypass")]` reqwest control so the door-body assertion FIRES. NO new egress /
  send-class / client (mirrors `inject_as`/`inject_as_gated`).
- **`src/evo/discover.rs` `classify_probe`:** NEW `"http" | "https" => ProbeClass::Idempotent` arm
  (today `Unknown`→`PolicyBlocked`) — the echo-observable http leg is eligible for the K=3
  discriminator; the destructive-METHOD gate at the DOOR (the publish is a POST) still requires
  `--allow-destructive`. `"ws"` stays `Mutating` (the F2 structural guarantee).
- **`AsyncApiAdapter::discover`** extended to ALSO emit `http`/`https` channel ops from
  `surface.asyncapi_channels` (absolute-URL only) so the http leg is a probeable candidate; broker
  channels yield no op.

### 3. OUT-18 (AsyncAPI rows) + BUILD-30 (control) + byte-unchanged default
- **`discovery_coverage_table`:** replaced the trio `grpcweb/asyncapi` Unavailable loop with
  grpcweb-only Unavailable + AsyncAPI parity rows: `normalize`/`correlate` `Supported`, `discover`
  `DiscoveryOnly`, `active-probe-http` `PolicyBlocked` (http POST destructive gate), `ws-publish`
  `Unavailable` (fire-and-forget, unconfirmable — F2), `broker-binding` `Unavailable`.
- **`Cargo.toml`:** `discover = [..., "proto-asyncapi"]` — the discover graph now composes
  proto-asyncapi (pulling `proto-ws` — already in discover — + `serde_norway`, an already-shipped
  v10 optional dep; ZERO new crate DECLARATION; default sha byte-unchanged).
- **`tests/discover_cfg_coverage.rs`:** `ws_send_metered` added to `DISCOVER_MARKERS`.

## Key decisions (all derivable — NO co-driver fork)
- **The leg split is RESOLVED in REQUIREMENTS (F2), not a fork.** http reaches Confirmed; ws never
  does. Enforced structurally at `classify_probe` (ws→Mutating→PolicyBlocked) AND semantically at
  `reachability_verdict` (no echo → Unconfirmed).
- **`classify_probe("http") = Idempotent`** — the http channel is an echo-observable request/response
  (roadmap-sanctioned "eligible for ≥2-of-3"); the destructive-method gate at the door still forces
  `--allow-destructive`. The "PolicyBlocked without the flag" ceiling manifests as (a) the
  coverage-table `active-probe-http` axis = PolicyBlocked and (b) the door (gate 2) DENYING the POST
  without the flag (a neutral gate-denied realization — `asyncapi_http_active_leg_denied_without_
  destructive`) — exactly the SOAP precedent.
- **`ws_send_metered` = extract-a-shared-`ws_send_gated`-core** (FORK 3 / F6) — the one hand-rolled
  WS gate chain is reused; gate 4's budget source is the ONLY difference. NO new egress.
- **http leg routes through the EXISTING `inject_proto_metered`** (JSON body, method gate) — extend
  never bypass; no new JSON-POST-metered door invented. The NEW door is only `ws_send_metered`.
- **`normalize` evidence_status = `Unconfirmed`** — a single observation never confirms.

## Deviations / notes
- **Default test count held at 375/0** by gating the new door-body assertion
  (`ws_send_metered_body_no_direct_egress`) on `#[cfg(feature="discover")]` — it guards a
  discover-only door (mirrors P87's inject_proto_metered assertion).
- **Three existing tests updated (contract EVOLUTION, never a weakening — the AsyncAPI-parity
  consequence):**
  1. `tests/banned_dep_gate.rs::build25_…` — the discover-composition baseline gains `proto-asyncapi`
     (the v13 "zero crate in ANY graph" is superseded by v15 constraint 1 — "zero new crate
     DECLARATION"; `serde_norway` is an already-shipped v10 optional dep). Still asserts discover
     adds ZERO crate over its proto composition.
  2. `tests/discover_output.rs::discovery_coverage_table_…` — asyncapi now renders its leg-split
     parity rows (Supported normalize/correlate + destructive-gated http active-probe + F2
     `ws-publish` Unavailable + broker Unavailable) instead of a single not-yet-implemented
     Unavailable row; a NEW assertion enforces the F2 negative control (ws-publish NEVER
     Supported/Confirmed). grpcweb stays Unavailable (P89).
  3. `scripts/banned-dep-gate.sh` — the discover-graph block comment updated to note proto-asyncapi
     is now composed (the script already re-checks the resolved `--features discover` graph for
     banned classes + serde_yaml/serde_yml/libxml; serde_norway is not banned — no logic change).
- **Nothing from P89+ touched:** no gRPC-Web TRAIT surface, no cross-format serialization / release
  hardening / BUILD-29 full membership gate (P90). `discover` extended to add ONLY proto-asyncapi.

## Files
### Modified (`#[cfg(feature="discover")]`/`proto-asyncapi`-gated where in always-compiled files)
- `Cargo.toml` — `discover` extended with `proto-asyncapi`.
- `src/detect/harness.rs` — `ws_send` refactored to delegate to private `ws_send_gated`;
  `ws_send_metered` (discover-gated) + in-body test-bypass control.
- `src/protocol/asyncapi.rs` — TRAIT `normalize`/`correlate`/`synthesize`/`execute`/
  `execute_for_discovery` overrides + `discover()` http-leg extension + pure helpers
  (`asyncapi_normalize`/`asyncapi_correlate`/`asyncapi_synthesize`/`asyncapi_op_parts`/
  `json_scalar_leaves`/`extract_disc`).
- `src/evo/discover.rs` — `classify_probe` http/https arm; `discovery_coverage_table` AsyncAPI rows.
- `scripts/banned-dep-gate.sh` — discover-graph block comment (proto-asyncapi now composed).
- `tests/discover_cfg_coverage.rs` — `ws_send_metered` nm marker.
- `tests/sec_regression.rs` — `ws_send_metered_body_no_direct_egress` (discover-gated).
- `tests/banned_dep_gate.rs` — `build25` composition baseline includes proto-asyncapi.
- `tests/discover_output.rs` — coverage-format test expects AsyncAPI leg-split parity rows + F2 control.
### New
- `tests/discover_asyncapi.rs` — 12 tests (net-free).
- `.planning/phases/88/{CONTEXT,PLAN,SUMMARY,VERIFICATION}.md`.

## gate_result

```yaml
gate_result:
  phase: 88
  verdict: passed
  criteria:
    SC1_ASYNCAPI03_trait_normalize_observed_broker_no_op_and_real_correlate: pass
    SC2_ASYNCAPI04_http_leg_confirmed_ws_never_confirmed_ws_send_metered_doorbody_policyblocked_nonstarvation: pass
    SC3_OUT18_asyncapi_leg_split_coverage_rows_firing_control_byte_unchanged: pass
  requirements_status:
    ASYNCAPI-03: pass   # TRAIT normalize Observed on ws/http, NO op on broker/empty; real correlate producer-consumer EffectLink; pure; tested on the trait methods (F3)
    ASYNCAPI-04: pass   # http leg reaches >=2-of-3 Confirmed under --allow-destructive (classify_probe http arm); ws-publish NEVER Confirmed/Supported (F2); ws sends via NEW ws_send_metered; PolicyBlocked without flag; real-path non-starvation
    OUT-18-asyncapi-rows: pass   # discovery_coverage_table renders http (PolicyBlocked) + ws-publish (Unavailable) + broker (Unavailable) + normalize/correlate Supported
    SEC-17-door-body: pass  # ws_send_metered threads the reserved partition into ws_send's existing gate chain (via ws_send_gated); door-body no-new-egress assertion passes + FIRES under test-bypass
    BUILD-30-asyncapi-control: pass  # firing negative control: positive fires on a discoverable AsyncAPI fixture; broker/empty/unlinked control does not
  locked_constraints:
    byte_unchanged_default: pass          # cargo-tree sha a7753795…, Cargo.lock empty, nm 2/2, default 375/0; ZERO new crate declaration (proto-asyncapi pulls already-shipped proto-ws + serde_norway)
    send_monopoly_one_metered_chokepoint: pass  # ws_send_metered delegates to the shared ws_send_gated chain; green(discover)/FIRES(discover,test-bypass) incl. the new door
    black_box_net_free: pass              # loopback raw-tokio echo fixture; ws-publish/http leg destructive-gated
    destructive_gate_honesty: pass        # http POST PolicyBlocked without --allow-destructive (neutral gate-denied realization); ws frame gated; never a false clean
    ws_publish_never_confirmed: pass      # BLOCKER F2 — classify_probe ws Mutating -> PolicyBlocked -> never probed; reachability_verdict Unconfirmed on fire-and-forget; coverage ws-publish Unavailable, never Supported/Confirmed
    non_starvation_real_executor_path: pass  # realized http discovery spends ONLY the reserved partition; shared detect budget untouched
    determinism: pass                     # pure normalize/correlate/synthesize byte-identical under fixed observation vectors
    honest_leg_split_no_overclaim: pass   # http reaches its ceiling (Confirmed under flag); ws structurally cannot; broker Unavailable
  evidence:
    default_tests: "375/0"
    discover_tests: "590/0"       # +12 discover_asyncapi + discover-gated door-body + updated coverage/dep tests
    discover_asyncapi_tests: "12/12"
    discover_cfg_coverage: "2/2 (+ ws_send_metered marker)"
    cargo_tree_sha256: a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34
    cargo_lock_diff_vs_head: empty
    sec_regression_green: "11/11 (--features discover)"
    sec_regression_fires: "6 FAILED under discover,test-bypass (ws_send_metered_body + inject_proto_metered_body + race_burst_body + protocol + evo_send_monopoly + review03)"
    banned_dep_gate: "script PASS (incl. --features discover graph block); test 10/0"
    clippy_new: 0                 # 1 pre-existing (src/detect/sarif.rs:171 — not a P88 file)
    new_tests:
      - "asyncapi_normalize_http_observation_is_observed: pass"
      - "asyncapi_normalize_broker_endpoint_yields_no_op: pass"
      - "asyncapi_correlate_bidirectional_id_yields_effectlink: pass"
      - "asyncapi_synthesize_builds_message_from_recovered_op: pass"
      - "asyncapi_http_op_classify_probe_is_idempotent: pass"
      - "asyncapi_ws_op_classify_probe_is_mutating: pass"
      - "asyncapi_http_leg_reaches_confirmed_under_destructive: pass"
      - "asyncapi_ws_publish_never_confirmed_even_under_destructive: pass (THE F2 CONTROL)"
      - "asyncapi_http_active_leg_denied_without_destructive: pass"
      - "asyncapi_http_realization_spends_only_reserved_partition: pass"
      - "asyncapi_discovery_coverage_rows_render: pass"
      - "asyncapi_firing_control_positive_fires_negative_does_not: pass"
      - "ws_send_metered_body_no_direct_egress: pass (fires under discover,test-bypass)"
  block_triggered: false
  commits: [f4a2aa7, 72c8c92, 8d62c96]
  notes: >
    AsyncAPI reaches HONEST discovery parity with the structurally-forced leg split (F2). TRAIT
    normalize/correlate/synthesize (bridging the retained inherent ASYNCAPI-02 surface — F3); a NEW
    reserved-budget door Harness::ws_send_metered (FORK 3, reusing the single ws_send_gated hand-rolled
    gate chain — no new egress; a door-body assertion fires under test-bypass). The http leg reaches
    Confirmed under --allow-destructive (classify_probe http arm added); the ws-publish leg can NEVER
    be Confirmed/Supported (double structural guarantee — classify_probe Mutating + fire-and-forget
    no-echo Unconfirmed — the discriminating F2 control); broker channels are first-class Unavailable.
    discovery_coverage_table renders the leg split; a firing negative control discriminates. discover
    extended to add proto-asyncapi (proto-ws already composed + serde_norway an already-shipped v10
    optional dep; ZERO new crate declaration; default byte-unchanged sha a7753795…). grpcweb remains
    Unavailable (P89).
```
