---
author: architect
responsible: architect
phase: 37
milestone: v6.0
status: active
parent_artifacts:
  - .planning/phases/37/CONTEXT.md
---

# Phase 37 — PLAN

## Locked contract (architect-owned; DONE + verified)

- `Cargo.toml`: `reqwest-websocket 0.6` (`default-features=false`, optional) under
  `proto-ws = ["proto","dep:reqwest-websocket"]`. **No reqwest feature passthrough needed** —
  `upgrade()` compiles under the base set (verified). proto-ws graph banned-dep-clean (ring, no
  aws-lc, webpki-roots dedup'd); default graph == `a7753795…`. `tokio-tungstenite 0.30` added as a
  **dev-dependency** (fixture WS server; not in the release graph).
- `src/detect/harness.rs::Harness::ws_send(identity, ws_url, message) -> Result<Vec<String>, HarnessError>`
  — the SOLE gated WS egress: scope→destructive(needs `allow_destructive`)→destructive-URL→budget→
  rate, connect via `identity.client.get(url) + auth_ctx.decorate_for_upgrade + .upgrade()` (ring TLS,
  origin-scoped jar), bounded read window (8 frames × 500ms), clean close. VERIFIED compiles.
- `src/auth.rs::AuthContext::decorate_for_upgrade` (gated `proto-ws`) — scoped credential decoration.
- `src/surface.rs`: `WsEndpoint` + `WsMessage` (gated `proto`); `AttackSurface.ws_endpoints` field +
  all 15 construction sites.
- `tests/sec_regression.rs`: protocol source-scan extended with WS-client tokens (`.upgrade(`,
  `into_websocket`, `connect_async`, `tungstenite`).

## Delegated (subagent) — `src/protocol/ws.rs` + fixture + tests

- `WsAdapter`: `discover_from_surface(surface) -> Vec<WsEndpoint>` (filter `ws://`/`wss://` URLs from
  `pages` + `discovered_endpoints`; discovery tag), `normalize(direction, frame) -> WsMessage`
  (classify frame_type/envelope=json|stomp|socketio|raw/correlation_id), `async exercise(endpoint,
  message, harness) -> Vec<WsMessage>` via `harness.ws_send`, honest `report_capability`
  (discover/normalize SUPPORTED or DISCOVERY_ONLY, execute SUPPORTED-gated, mutate/subprotocol honest).
  **Rewrite the `test-bypass` control to a DIRECT WS connect** (`client.get(url).upgrade().send()…
  .into_websocket()`) so the WS scan tokens FIRE (SC4).
- Fixture WS echo server (tokio-tungstenite dev-dep, plain `ws://` localhost) for SC2/SC3.
- `tests/ws_integration.rs`: SC1 (discover ws:// from surface + normalize), SC2 (ws_send echo
  round-trip; a gate-denied send without allow_destructive is neutral), SC3 (origin-scoped: a
  cross-origin ws endpoint receives no seed cookies — isolation + firing negative control).

## Verification (6 SCs)

- SC1 discover+normalize; SC2 gated WS send exercised vs fixture; SC3 origin-scoped isolation +
  control; SC4 proto-ws banned-dep clean (done) + WS source-scan token fires on a direct connect;
  SC5 design-fork gate_result (CONTEXT); SC6 default byte-unchanged (`a7753795…`, done).
- Cross: default 342/0; full proto-ws suite green; send-monopoly scan covers `src/protocol/ws.rs`;
  clippy clean.
