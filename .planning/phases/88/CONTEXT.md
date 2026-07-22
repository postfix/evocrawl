---
phase: 88
title: "AsyncAPI discovery parity (leg-split) — ASYNCAPI-03, ASYNCAPI-04, OUT-18 (AsyncAPI rows), SEC-17 (ws_send_metered door-body), BUILD-30 (AsyncAPI control)"
author: architect
responsible: architect
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
---

# Phase 88 — CONTEXT

## Goal (verbatim, ROADMAP 155-170)
Bring **AsyncAPI** to HONEST discovery parity on the now-real active-discovery loop (P84 executor
realize → P85 coordinator dispatch → P86 trio witness → P87 SOAP parity). AsyncAPI has a
**structurally-forced honesty split** (interrogator BLOCKER F2) — two active legs with DIFFERENT
ceilings, plus a first-class broker `Unavailable`:

- **http/https channel leg** (`inject_json`, request/response): echo-observable ⇒ CAN reach ≥2-of-3 ⇒
  `Confirmed` under `--allow-destructive`. Needs a `classify_probe` `"http"` arm (today
  `Unknown`→`PolicyBlocked`, `discover.rs:977`).
- **ws-publish leg**: fire-and-forget, NO same-socket echo ⇒ ≥2-of-3 is UNCONFIRMABLE ⇒ **MUST NEVER
  render `Confirmed`/`Supported`** even under `--allow-destructive`. The discriminating negative
  control — STRUCTURALLY forced (classify_probe `"ws"` → `Mutating` → `PolicyBlocked`; and even if
  probed, a fire-and-forget publish returns no token echo ⇒ `reachability_verdict` = `Unconfirmed`).
- **broker-bound channels** (kafka/mqtt/amqp/nats): first-class `Unavailable` (no black-box transport;
  no op faked).

## Success criteria (ROADMAP 159-170)
1. **ASYNCAPI-03:** TRAIT `AsyncApiAdapter::normalize` folds an observed ws/http message into
   channel/op facts + a REAL `correlate` REPLACES the empty stub (`asyncapi.rs:396`); broker-bound
   channels yield NO op (`Unavailable`, not faked) — tested on the TRAIT methods (F3).
2. **ASYNCAPI-04 + SEC-17 door-body:** the http/https leg reaches ≥2-of-3 under `--allow-destructive`
   (ADD the `classify_probe` `"http"` arm); the ws-publish leg NEVER renders `Confirmed`/`Supported`
   even under `--allow-destructive` (F2 control); active sends route through NEW
   `Harness::ws_send_metered` (door-body no-new-egress); `PolicyBlocked` without the flag; real-path
   non-starvation.
3. **OUT-18 rows + BUILD-30 control:** the AsyncAPI `discovery_coverage_table` rows render (http leg +
   ws-publish + broker `Unavailable`); a FIRING negative control; byte-unchanged default held
   (`discover` extended with `proto-asyncapi`, pulling `proto-ws` + `serde_norway`).

## Invariants (violation = failure)
1. Default dep graph byte-unchanged: `cargo tree -e no-dev` sha256 ==
   `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34`. ZERO new crate DECLARATIONS
   (serde_norway + reqwest-websocket already v10 optional deps; `discover` composing `proto-asyncapi`
   pulls `proto-ws` + `serde_norway` into the discover graph — ALLOWED per locked-constraint 1).
2. Feature-gate ALL new code behind `discover`/`proto-asyncapi`; default rlib has no discover-only
   symbols (nm cfg-coverage 2/2); default `cargo test` 375/0.
3. ONE gated metered send chokepoint = `src/detect/harness.rs`. The ws send routes through NEW
   `Harness::ws_send_metered` (threads reserved `DiscoveryBudget` into `ws_send`'s EXISTING gate
   chain — F6: `ws_send` hand-rolls its chain, NOT a one-arg swap). NO new egress/send-class token.
   A door-body no-new-egress assertion mirrors P87's `inject_proto_metered` test.
4. Black-box / net-free tests. Active legs DESTRUCTIVE-GATED. Determinism.
5. Honest capability statuses. clippy: 0 NEW vs HEAD (baseline: 1 pre-existing `src/detect/sarif.rs:171`).

## Landmines (mapped from source read)
- **F3 (trait-vs-inherent):** the op-loop calls the TRAIT (`ProtocolAdapter`) methods, NOT the inherent
  `AsyncApiAdapter::correlate(&[AsyncApiChannel])@228`/`exercise@190`. Trait `normalize`/`correlate`/
  `synthesize`/`execute`/`execute_for_discovery` must be OVERRIDDEN (default trait impls return empty).
- **F6 (ws_send hand-rolls its gate chain):** `ws_send:676` inlines gates 1-5 + spends
  `self.config.budget` at gate 4. `ws_send_metered` cannot swap one arg — it must reuse the SAME chain
  and thread the reserved partition into gate 4. Resolution: extract a private `ws_send_gated(...,
  metered: Option<&EnumBudget>)`; `ws_send` delegates (None), `ws_send_metered` delegates (Some) —
  mirrors `inject_as`/`inject_as_gated`.
- **F2 (ws-publish unconfirmable):** `classify_probe("ws")` is already `Mutating` (discover.rs:990) ⇒
  `PolicyBlocked` in `discover_active` ⇒ never probed ⇒ NEVER `Confirmed`. Plus fire-and-forget ⇒ no
  echo ⇒ `reachability_verdict` = `Unconfirmed`. DOUBLE structural guarantee.
- **classify_probe `"http"` arm:** must be `Idempotent` so the K=3 discriminator CAN fire (echo-
  observable request/response). The destructive-method gate at the DOOR (POST) still requires
  `--allow-destructive` — the leg-split: eligible for ≥2-of-3, gated by `--allow-destructive`.
- **http leg discoverability:** `AsyncApiAdapter::discover()` today emits only ws ops
  (`discover_from_surface`). It must ALSO emit http/https channel ops from `surface.asyncapi_channels`
  so the http leg is a probeable candidate in `discover_active` (broker channels yield no op).
- Pre-existing tests that will legitimately evolve (documented, never weakened):
  `tests/banned_dep_gate.rs::build25_…` baseline gains `proto-asyncapi`;
  `tests/discover_output.rs` asyncapi assertion → parity rows (was `unavailable`).

## Sources read
ROADMAP 138-185; REQUIREMENTS 119-163 (locked constraints), 285-357 (ASYNCAPI-03/04, OUT-18, SEC-17,
BUILD-29/30); P87 SUMMARY/VERIFICATION; `src/protocol/asyncapi.rs`, `soap.rs`, `mod.rs` (trait);
`src/detect/harness.rs` (ws_send/inject_json/inject_proto/inject_proto_metered/inject_as_gated);
`src/evo/discover.rs` (classify_probe/discover_active/probe_with_token/coverage table);
`src/protocol/openapi.rs`/`ws.rs` (synthesize/execute/execute_for_discovery + _disc threading);
`Cargo.toml`, `scripts/banned-dep-gate.sh`, `tests/{discover_soap,discover_witness,discover_runtime,
sec_regression,discover_cfg_coverage,banned_dep_gate,discover_output}.rs`.
