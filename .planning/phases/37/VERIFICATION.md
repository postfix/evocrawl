---
author: architect
responsible: architect
phase: 37
milestone: v6.0
status: complete
verdict: passed
parent_artifacts:
  - .planning/phases/37/SUMMARY.md
---

# Phase 37 — VERIFICATION

Verdict: **passed**. Each SC checked against real command output.

| SC | Criterion | Evidence | Result |
|----|-----------|----------|--------|
| 1 | Discover `ws://`/`wss://` (jstier2 `new WebSocket()`/literals + surface) + normalize (frame-type/envelope/correlation-id) | `sc1_jstier2_recovers_ws_endpoints_from_js` (new-websocket + literal tags; no ws:// leaks into http endpoints), `sc1a_discover_from_surface_dedups_and_ignores_http`, `sc1_normalize_classifies_envelope_and_correlation` (json/socketio/stomp/raw + cid) | PASS |
| 2 | Gated one-shot WS send exercised vs an in-process fixture; a send without `allow_destructive` is NEUTRALLY denied | `sc2_gated_ws_send_echo_and_neutral_denial` (echo round-trip via `ws_send`; `exercise` → recv json cid=c1; no allow_destructive ⇒ `MethodDenied{WS}` + empty exercise) | PASS |
| 3 | WS credentials origin-scoped: cross-origin upgrade carries no seed creds; firing control on same-origin | `sc3_ws_credentials_are_origin_scoped` (same-origin upgrade → Authorization present; cross-origin (diff port) → absent) | PASS |
| 4 | proto-ws banned-dep clean + WS source-scan token FIRES on a direct connect in an adapter | `banned-dep-gate.sh` PASS on proto-ws (ring, no aws-lc-sys/*-sys) + negative control fires; `protocol_send_monopoly` under `--features proto-ws,test-bypass` FAILS on `ws.rs:273 .upgrade(` / `ws.rs:274 into_websocket` | PASS |
| 5 | Design-fork resolved with a typed gate_result | `.planning/phases/37/CONTEXT.md` `G-p37-ws-client-fork` (reqwest-websocket over tokio-tungstenite) | PASS |
| 6 | Default binary byte-unchanged | default `cargo tree -e no-dev` sha256 == `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34`; default `cargo test` == 342/0 | PASS |

## Cross-cutting

- **Byte-unchanged default (RT:B2):** default `cargo test` → **342/0**; `cargo tree -e no-dev` sha256 unchanged (`a7753795…`). reqwest-websocket is `dep:`-optional (proto-ws only); tokio-tungstenite is a dev-dep (not in `-e no-dev`).
- **Suites:** proto-ws → **356/0**; combined `proto-graphql,proto-openapi,proto-ws` → **382/0**; `--features proto-ws,jstier4_qjs` compiles (dynamic WS capture path).
- **Send-monopoly (§9.2):** `ws.rs` never reaches a WS/HTTP client (only `Harness::ws_send`); `protocol_send_monopoly` covers `ws.rs`, PASSES on the normal build, and FIRES under `test-bypass`.
- **Banned-dep:** proto-ws graph clean; negative control (persist⇒redb, plus synthetic aws-lc-sys/*-sys) fires.
- **Clippy:** lib carries ONLY the pre-existing v5 `src/detect/sarif.rs:171` warning (out of v6 scope).

## Bug found + fixed (regression evidence)

`Harness::ws_send` gate-1 scope check rejected every `ws://` URL (Scope admits only http(s)) — the WS
door compiled at pause but had never been exercised (delegated test never landed). Fixed by mapping
ws→http / wss→https (origin-preserving) for the scope check. SC2's echo round-trip is the regression
test: it exercises the real gated send end-to-end (would fail on the un-fixed door).

## Security-relevant note (route to P39 review)

`Harness::ws_send` is destructive-gated: a WS frame is write-ish egress ⇒ requires `allow_destructive`
(gate 2, neutral on deny). The WS adapter's `exercise` never bypasses this. P39's security review
should confirm the WS egress cannot leave a frame without `allow_destructive` and that origin-scoping
holds for `wss://` (SEC-07) — alongside the existing `inject_json_read` method-gate obligation.

## Records

```yaml
gate_result:
  record_author: architect
  accountable_owner: architect
  id: G-p37-verify
  kind: phase_verification
  gates_subject: .planning/phases/37/SUMMARY.md
  evaluator: architect
  verdict: pass
  status: accepted
  method:
    - "6/6 SCs checked against real test output (protocol_capability + ws_integration 5/5)."
    - "Byte-unchanged default: 342/0 + cargo tree == a7753795… (reqwest-websocket dep:-optional; tokio-tungstenite dev-dep)."
    - "Send-monopoly: ws.rs uses only Harness::ws_send; scan FIRES under test-bypass on ws.rs .upgrade()/into_websocket."
    - "Origin-scoping proven with a firing same-origin control (SC3)."
    - "Honest discover: jstier2 (new WebSocket + ws:// literals) + qjs recorder wired to surface.ws_endpoints — real live feed, not a dead filter."
    - "Latent scope-gate bug (ws:// always OutOfScope) found + fixed; SC2 is its regression test."
    - "Delegated engine independently built + verified (not rubber-stamped)."
    - "Deferred obligation → P39 security review: confirm Harness::ws_send cannot egress a frame without allow_destructive, and wss:// origin-scoping (SEC-07)."
```
