---
author: architect
responsible: architect
phase: 37
milestone: v6.0
status: complete
parent_artifacts:
  - .planning/phases/37/PLAN.md
  - .planning/phases/37/CONTEXT.md
---

# Phase 37 — SUMMARY (WebSocket adapter)

The real WS adapter (WS-01, WS-02, SEND-03) — the first non-reqwest-shaped egress — is complete:
discovery, normalization, and a gated one-shot execute, all under the send-monopoly + origin-scoping
+ byte-unchanged-default invariants. All 6 SCs pass; a latent scope-gate bug (never exercised because
the delegated integration test had not landed) was found and fixed.

## Built

- **`src/protocol/ws.rs` — real `WsAdapter`** (replaces the P33 stub):
  - `discover_from_surface(&AttackSurface) -> Vec<WsEndpoint>` — recovers `ws://`/`wss://` from the
    typed `surface.ws_endpoints` channel (jstier2/qjs, below) + a defensive `discovered_endpoints`/
    `pages` filter; deduped by URL (first-seen provenance wins); http(s) never mistaken for WS.
  - `normalize(direction, frame) -> WsMessage` — pure envelope classification
    (`json`/`socketio`/`stomp`/`raw`) + correlation-id extraction (top-level or array-member
    `id`/`correlationId`/`correlation_id`).
  - `exercise(endpoint, message, harness) -> Vec<WsMessage>` — sends through the SOLE gated egress
    `Harness::ws_send` (owner identity, origin-scoped); a gate-denied/failed send yields an empty
    vec (neutral, no fabricated observation).
  - `report_capability()` — §9.3 honest: discover/normalize/execute SUPPORTED, mutate POLICY_BLOCKED
    (message-mutation campaigns / subscription fuzzing = anti-features, → v7). No `NotPresent`.
  - `ProtocolAdapter` impl (`capability_id`/`report_capability`/`discover`).
  - `#[cfg(feature="test-bypass")] _bypass_direct_send` NEGATIVE CONTROL — a DIRECT WS connect
    (`client.get(url).upgrade().send().await` + `.into_websocket()`) so the `src/protocol/**`
    WS-client scan tokens FIRE (SC4).

- **Real WS discovery wiring** (the honest fix for SC1 — the PLAN's "filter the surface" was
  insufficient: `normalize.rs` drops non-http(s) schemes and nothing populated `ws_endpoints`, so
  the adapter would have had no live source). A dedicated `proto`-gated `ws` channel that bypasses
  the http-only normalize:
  - `src/ladder.rs`: `Discovered.ws: Vec<WsEndpoint>` + `push_ws` (deduped), `proto`-gated.
  - `src/jsanalyze.rs` (jstier2, always-on under `proto-ws`): `UrlVisitor` captures `new WebSocket(…)`
    callsites (`jstier2:new-websocket`) + bare `ws://`/`wss://` string/template literals
    (`jstier2:literal`) → `acc.ws`.
  - `src/qjs.rs` (dynamic, `proto-ws` + `jstier4_qjs`): the recorder's `websocket` captures →
    `acc.ws` (`qjs:recorder`); SSE/eventsource + everything else record unchanged.
  - `src/crawl.rs`: `Discovered.ws` → `WorkerOutput::Fetched.ws` → `CrawlReport.ws_endpoints`
    (deduped), all `proto`-gated; `AttackSurface::from_report` now carries `ws_endpoints` across.

- **Bug fix — `Harness::ws_send` scope gate (SEC-01/SEC-03):** gate 1 called `Scope::in_scope` on the
  `ws://` URL, but `in_scope` admits only `http`/`https` → **every** WS send was rejected OutOfScope.
  Fixed by scope-checking the scheme-mapped equivalent (ws→http, wss→https, host+port preserved).
  This is the origin-preserving, minimal fix; SC2's echo round-trip now exercises the real send path
  that had never been run.

- **Tests:** `tests/protocol_capability.rs` ws row rewritten (real SUPPORTED/POLICY_BLOCKED, no
  UNAVAILABLE); `tests/ws_integration.rs` — a net-free in-process `tokio-tungstenite` echo server
  (dev-dep, plain `ws://`, captures upgrade `Authorization`) driving SC1/SC2/SC3.

## Invariants held

- **Byte-unchanged default (RT:B2):** all edits `#[cfg(feature="proto"|"proto-ws")]`-gated; default
  `cargo tree -e no-dev` sha256 == `a7753795…`; default `cargo test` == 342/0.
- **Send-monopoly (§9.2):** `ws.rs` reaches no client (only `Harness::ws_send`); scan covers it +
  FIRES under `--features test-bypass` on the ws.rs control's `.upgrade(`/`into_websocket`.
- **Crypto (H1):** WS TLS reuses reqwest's ring provider (reqwest-websocket upgrade); no 2nd provider;
  proto-ws graph banned-class-clean (no aws-lc-sys, no `*-sys`).
- **Honesty (§9.3):** discover reports SUPPORTED only because it now has a real live feed
  (jstier2/qjs); execute honestly destructive-gated; NOT_OBSERVED≠NOT_PRESENT.

## Delegated-work status

The P33-era delegation (adapter + fixture + tests) had NOT landed on disk at resume; all of it was
built + independently verified here (not rubber-stamped). The jstier2/qjs discovery wiring + the
scope-gate fix are additions beyond the original PLAN's delegated scope, made to satisfy SC1 honestly
(a WS adapter with no live discovery source is theater).

## Files touched

`src/protocol/ws.rs` (rewrite), `src/jsanalyze.rs`, `src/ladder.rs`, `src/qjs.rs`, `src/crawl.rs`,
`src/report.rs`, `src/detect/harness.rs` (scope-gate fix), `tests/protocol_capability.rs`,
`tests/ws_integration.rs` (new).
