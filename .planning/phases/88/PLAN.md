---
phase: 88
title: "AsyncAPI discovery parity (leg-split) — implementation plan"
author: architect
responsible: architect
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
---

# Phase 88 — PLAN

## Change set (all new code `#[cfg(feature="discover")]`/`proto-asyncapi`-gated)

### 1. `Cargo.toml` — extend `discover`
`discover = ["proto-openapi","proto-graphql","proto-ws","proto-soap","proto-asyncapi"]`. Composition
only: `proto-asyncapi` pulls `proto-ws` (already in discover) + `serde_norway` (v10 optional dep).
ZERO new crate declaration; default sha byte-unchanged. Update the inline honesty comment.

### 2. `src/detect/harness.rs` — `ws_send_metered` (FORK 3, SEC-17)
- Refactor `ws_send` body into a private `ws_send_gated(&self, identity, ws_url, message, metered:
  Option<&EnumBudget>)` (`#[cfg(feature="proto-ws")]`); gate 4 = `match metered { Some(eb) =>
  try_spend(&eb.budget, eb.budget_max)?, None => try_spend(&self.config.budget, self.config.budget_max)? }`.
  `ws_send` delegates with `None` (byte-identical behavior).
- NEW `pub async fn ws_send_metered(&self, identity, ws_url, message, enum_budget: &EnumBudget)`
  (`#[cfg(feature="discover")]`) delegates to `ws_send_gated(.., Some(enum_budget))` + an in-body
  `#[cfg(feature="test-bypass")] let _bypass = reqwest::Client::new();` control so the door-body scan
  FIRES. NO new egress/send-class.

### 3. `src/protocol/asyncapi.rs` — TRAIT overrides + discover() http ops
- `#[cfg(feature="discover")]` imports: `EffectLink`, `Future`, `Pin`, harness `EnumBudget`.
- TRAIT `normalize` → `asyncapi_normalize`: an observed ws/http endpoint + non-empty body ⇒ ONE
  `Observed` op (method = scheme, id `"asyncapi <scheme> <endpoint>"`, provenance `Observed`,
  evidence_status `Unconfirmed`, reachable false); a broker-scheme endpoint OR empty body ⇒ empty
  (Unavailable, not faked). Pure.
- TRAIT `correlate` → `asyncapi_correlate`: JSON body-leaf producer→consumer over observations
  (a scalar id value in an EARLIER observation appearing in a LATER one ⇒ one `EffectLink`;
  deterministic by vector order; deduped). Replaces the empty stub at :396.
- TRAIT `synthesize` → `asyncapi_synthesize`: build `ExecutableMessage` (method = op.method,
  endpoint = op.endpoint, body = JSON of bindings incl `_disc`). `None` on a broker/unknown scheme or
  empty endpoint.
- TRAIT `execute` (library parity, unmetered): http → `inject_json`; ws → `ws_send`.
- TRAIT `execute_for_discovery` (metered): http/https → thread `_disc` onto the URL query + send via
  `inject_proto_metered` (content-type `application/json`, method gate ⇒ destructive-gated); ws/wss →
  `ws_send_metered`; broker/unknown → empty.
- Extend `discover()` to ALSO emit http/https channel ops from `surface.asyncapi_channels` (method =
  protocol, id `"asyncapi <proto> <address>"`) in addition to the existing ws ops. Broker channels →
  no op.

### 4. `src/evo/discover.rs`
- `classify_probe`: add `"http" | "https" => ProbeClass::Idempotent` (echo-observable request/response;
  eligible for the K=3 discriminator — the destructive-method gate at the door still requires
  `--allow-destructive`).
- `discovery_coverage_table`: replace the trio `for fam in ["grpcweb","asyncapi"]` Unavailable loop
  with grpcweb-only Unavailable + explicit AsyncAPI parity rows:
  - `asyncapi normalize` Supported, `asyncapi correlate` Supported, `asyncapi discover` DiscoveryOnly,
  - `asyncapi active-probe-http` PolicyBlocked (http POST destructive ⇒ ≥2-of-3 needs --allow-destructive),
  - `asyncapi ws-publish` Unavailable (fire-and-forget, no echo ⇒ ≥2-of-3 structurally unconfirmable —
    NEVER Confirmed/Supported — F2),
  - `asyncapi broker-binding` Unavailable (no black-box transport).

### 5. Tests
- `tests/discover_cfg_coverage.rs`: add `"ws_send_metered"` to `DISCOVER_MARKERS`.
- `tests/sec_regression.rs`: NEW `ws_send_metered_body_no_direct_egress` (mirror
  `inject_proto_metered_body_no_direct_egress`; whitelist the `ws_send_gated` delegation; in-body
  control fires under test-bypass).
- `tests/banned_dep_gate.rs`: `build25` baseline → `proto-openapi,proto-graphql,proto-ws,proto-soap,proto-asyncapi`.
- `tests/discover_output.rs`: asyncapi coverage assertion → parity (normalize/correlate Supported +
  an Unavailable ws-publish/broker row present; grpcweb stays Unavailable).
- NEW `tests/discover_asyncapi.rs` (net-free, `#![cfg(feature="discover")]`):
  1. `asyncapi_normalize_http_observation_is_observed`
  2. `asyncapi_normalize_broker_endpoint_yields_no_op`
  3. `asyncapi_correlate_bidirectional_id_yields_effectlink`
  4. `asyncapi_synthesize_builds_message_from_recovered_op`
  5. `asyncapi_http_op_classify_probe_is_idempotent` + `asyncapi_ws_op_classify_probe_is_mutating`
  6. `asyncapi_http_leg_reaches_confirmed_under_destructive` (discover_active + reflecting fixture)
  7. `asyncapi_ws_publish_never_confirmed_even_under_destructive` (THE F2 CONTROL — discover_active
     with allow_destructive + allow_active_probe ⇒ ws op PolicyBlocked, never Confirmed/reachable;
     + reachability_verdict on fire-and-forget echoes = Unconfirmed)
  8. `asyncapi_http_active_leg_denied_without_destructive` (realize path, no flag ⇒ recovered_ops=0,
     budgets untouched)
  9. `asyncapi_http_realization_spends_only_reserved_partition` (non-starvation)
  10. `asyncapi_discovery_coverage_rows_render`
  11. `asyncapi_firing_control_positive_fires_negative_does_not`

## Gates to capture
default build/test 375/0; discover build/test (≥567, N/0); cargo-tree sha == a7753795…; Cargo.lock
diff empty; clippy default+discover 0 new (only sarif.rs:171); nm cfg-coverage 2/2;
`scripts/banned-dep-gate.sh` + `cargo test --test banned_dep_gate`; sec_regression green(discover) /
FIRES(discover,test-bypass) incl. `ws_send_metered_body_no_direct_egress`; the new discover_asyncapi
suite named + pass.

## Commit sequence
1. CONTEXT+PLAN (artifacts). 2. Code (Cargo.toml + harness + asyncapi + discover). 3. Tests.
4. SUMMARY+VERIFICATION (final, committed immediately).
