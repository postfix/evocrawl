---
author: architect
responsible: architect
phase: 37
milestone: v6.0
status: pending
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: true
parent_artifacts:
  - .planning/ROADMAP.md
  - .planning/research/v6/{STACK,PITFALLS}.md
---

# Phase 37 — WebSocket adapter (highest transport risk)

## Goal (Hoare frame)

`{P}`: P33–36 shipped. The harness sends only via reqwest (GET/form/multipart/JSON). WS is the FIRST
true non-reqwest-shaped egress. `reqwest-websocket` upgrades the EXISTING reqwest client (no parallel
plane).

`S`: discover + normalize WebSocket surfaces and add the gated one-shot WS send door under the
send-monopoly discipline extended in P33, origin-scoped.

`{Q}` (6 SCs): WS upgrade endpoints discovered from HTML/JS via always-on `jstier2` oxc (static
`ws://|wss://` + `new WebSocket(...)`, a `proto-ws`-only path); dynamic `qjs.rs` recorder additionally
under `proto-ws,jstier4_qjs`; observed messages normalized (direction/frame-type/envelope/subprotocol/
correlation-id). A new gated `Harness` WS send: bounded one-shot connect→send→receive→close through
the identity's client, re-applying `scope → destructive → budget → rate`, WS TLS on the process ring
provider (no 2nd crypto provider); the base reqwest feature set (default graph) unchanged;
`RequestBuilder::upgrade()` compiles under the unchanged base set; exercised against an in-process
fixture WS server. WS credentials origin-scoped (cross-origin WS gets no seed cookies/tokens);
cookie+header auth via the reqwest-client upgrade; `?access_token=` + first-message auth handled or
honestly `DEGRADED`/`DISCOVERY_ONLY`. `proto-ws` graph banned-dep-clean; send-monopoly negative
control extended to the WS client's connect/send surface + FIRES on a direct WS connect in the
adapter. Default binary byte-unchanged; `proto-ws` off ⇒ WS types/fields absent.

## Design-fork RESOLVED (SC5, gate_result below)

`reqwest-websocket` 0.6 (`default-features=false`) over `tokio-tungstenite`: it upgrades the EXISTING
reqwest 0.13 client via `RequestBuilder::upgrade()` → inherits rustls+**ring**, cookies, auth,
proxy → **no parallel client (§9.2-clean), no 2nd webpki-roots, no aws-lc-rs** (pitfall C1/H1
avoided). `tokio-tungstenite` would be a standalone parallel client needing the scan-token +
duplicate-roots handling. Finalized in the v6 ROADMAP decision record (co-driver-confirmed).

## Invariants (verified)

- **Byte-unchanged default (RT:B2):** `reqwest-websocket` OFF by default (`dep:reqwest-websocket`
  under `proto-ws`); the reqwest feature PASSTHROUGH (`proto-ws = ["proto","dep:reqwest-websocket",
  "reqwest/<feat-if-needed>"]`) must NOT change the base (default) reqwest feature set — verify
  `cargo tree -e no-dev` default == `a7753795…` still holds. All WS code `proto-ws`-gated.
- **Send-monopoly (§9.2, C3):** the WS handshake+frame send funnels through ONE gated `harness.rs`
  door; the `src/protocol/**` source-scan gains WS-client-specific tokens (e.g. `.upgrade(`,
  `connect_async`, `reqwest_websocket`) so a direct WS connect in an adapter FIRES the negative
  control. `src/protocol/ws.rs` never opens its own socket.
- **Crypto (H1):** WS TLS reuses reqwest's preconfigured ring `ClientConfig` — NEVER
  `install_default` a second provider.
- **Origin-scoping (SC3, M2):** the upgrade request is built from the `Identity`'s OriginScopedJar +
  AuthContext under the same `AuthScope` — cross-origin WS gets no seed credentials.

## Scope (honest minimal — FEATURES.md)

WS discover + observed-message normalize = table-stakes (SUPPORTED/DISCOVERY_ONLY). The gated
one-shot execute = the differentiator. Message-mutation campaigns, subscription fuzzing, binary/
protobuf frames = anti-features (→v7). Bounded connection lifetime + deterministic read window +
deterministic close (M3, net-free in-process fixture WS server).

## Requirements

WS-01 (discover + normalize), WS-02 (origin-scoped identity), SEND-03 (gated one-shot WS send door).

## Records

```yaml
gate_result:
  record_author: architect
  accountable_owner: architect
  id: G-p37-ws-client-fork
  kind: design_gate
  gates_subject: .planning/phases/37/CONTEXT.md
  evaluator: anvil-design-options
  verdict: pass
  status: accepted
  chosen: "reqwest-websocket 0.6 (upgrades the existing reqwest client; send-monopoly-clean, ring-reuse, no parallel plane)"
  rejected_alternatives:
    - alternative: "tokio-tungstenite 0.30 (standalone client)"
      reason: "parallel send plane (§9.2 tension) + 2nd webpki-roots + needs scan-token/duplicate-roots handling; reqwest-websocket reuses the reqwest client and avoids all of it (C1/H1)."
  method:
    - "STACK.md verified both musl-clean; reqwest-websocket avoids a 2nd TLS stack + parallel client. Finalized in the v6 ROADMAP decision record (co-driver-confirmed)."
```
