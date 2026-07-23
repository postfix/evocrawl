---
author: architect
phase: 104
verdict: passed
requirement: H2GRPC-01
---

# Phase 104 — Summary

**Leg 1 P0 feasibility spike PASSED: native-h2 gRPC server-reflection PROTOCOL mechanics are
net-free-provable ⇒ `protocol_viable = true`.** A tonic-free `h2 0.4` client, over a 127.0.0.1
loopback TLS connection negotiated to **ALPN `h2` with the ring-backed rustls provider**, performs a
**single-request-then-half-close** `ServerReflectionInfo` round-trip over native `application/grpc`,
exercises the **v1 → v1alpha** fallback, and DECODES a `FileDescriptorProto` set with the v17
reflection codec (`src/protocol/grpcweb_reflect.rs`) + `prost-reflect` **reused byte-for-byte** — in
the SAME scenario where the grpc-web-text path (same query, same codec) is bidi-blocked / UNIMPLEMENTED
and recovers NO schema. **No production transport code was added** (`src/transport/h2grpc.rs` stays
the P101 reserved skeleton); the whole spike lives in a net-free `#[test]` harness gated behind
`proto-h2-reflect`. Default single-static-musl binary byte-unchanged (sha `a7753795…` held; Cargo.lock
default diff empty — `h2` was already lock-present via reqwest's http2 / dev fixtures).

## FORK at P104-CLOSE — RESOLVED (auto, per co-driver LOCK)

`protocol_viable = true` ⇒ **P105 BUILDS the walled native-h2 transport + gated door**
(H2GRPC-02/03/04). NOT Branch-B. No UNFORESEEN invariant cost surfaced: the second-physical-egress-
socket cost and its `no_smuggle`/send-monopoly/caller-scope machine-enforcement were already
anticipated by the co-driver pre-ruling and landed as the P101 spine (all green here). So this is
`verdict: passed`, NOT `design_fork`. **Reachability remains UNSETTLED-BY-SPIKE** — a runtime
per-target observation deferred to H2GRPC-04; the spike NEVER asserts Envoy fronts are reachable.

## What was built

- `tests/h2grpc_spike.rs` (NEW, gated `#![cfg(feature = "proto-h2-reflect")]`, net-free):
  1. **`spawn_reflection_server`** — a rustls+ring, ALPN-`h2`, `127.0.0.1:0` loopback gRPC
     ServerReflection fixture (mirrors `tests/h2probe_transport.rs::spawn_tls_h2`). `v1` →
     trailers-only `grpc-status: 12` (UNIMPLEMENTED, forces fallback); `v1alpha` → the framed
     descriptor set + `grpc-status: 0`, but ONLY if it received a well-framed single request DATA
     frame with `END_STREAM` (else `grpc-status: 13` — so the client's success is load-bearing proof
     the round-trip closed).
  2. **`h2_reflect_attempt` / `h2_reflect_with_fallback`** — the tonic-free `h2 0.4` client:
     `client::handshake` → `send_request(req, end=false)` (`:path`, `content-type: application/grpc`,
     `te: trailers`, `grpc-accept-encoding: identity`) → ONE `SendStream::send_data(frame, end=true)`
     (the half-close) → drain response DATA + read trailers `grpc-status`; v1→v1alpha on status 12.
  3. Reuses the v17 codec byte-for-byte (`encode_server_reflection_request_bytes`,
     `decode_server_reflection_response`, `descriptor_pool_from_files`, `resolve_message`) + the
     native 5-byte gRPC length prefix (`[0x00][BE u32 len][protobuf]`) as the only transport delta.
  4. Two `#[tokio::test]`s: `native_h2_reflection_round_trip_where_grpc_web_text_is_blocked`
     (the full contrast) + `native_h2_half_close_delivers_the_single_request` (receipt is
     load-bearing).

## Files touched

New: `tests/h2grpc_spike.rs`.
UNTOUCHED (deliberate): `src/transport/h2grpc.rs` + `src/transport/mod.rs` (reserved skeleton — NO
production transport code); `Cargo.toml` (h2 already declared optional at P101; zero dep change);
all `src/**`; all gate tests. The lib is byte-identical to HEAD `dbc2a82`.

## Key decisions

- **TLS ALPN-`h2` (not h2c) for the spike.** SC-1 names "ALPN `h2`, rustls+ring"; the spike runs the
  full native-h2 TLS recipe over loopback and asserts `alpn_protocol() == h2`, so the ring-backed
  rustls native-h2 path is genuinely exercised, not just an h2c-cleartext shortcut.
- **The half-close is proven, not assumed.** The fixture gates its descriptor reply on receiving a
  well-framed single request DATA frame with `END_STREAM`; the client's grpc-status-0 + decoded
  descriptors is therefore evidence the single-request-then-half-close actually completed.
- **Contrast in ONE scenario.** The same reflection query + the same shipped codec are run down both
  transports: native-h2 recovers the schema; grpc-web-text returns UNIMPLEMENTED (bidi-blocked) and
  recovers nothing — the precise, honest reach gap native-h2 closes (and no more).
- **No production code by design.** This is a spike: the client logic is disposable test scaffolding.
  P105 lands the real walled `src/transport/h2grpc.rs` + `Harness::inject_h2_reflect` door under the
  already-in-place P101 machine-enforcement (no_smuggle companion, send-monopoly coverage,
  caller-scope scan).

## Gate results

- default_sha_held: **y** (`a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34`);
  cargo_lock_default_empty: **y**.
- `cargo build --no-default-features --features proto-h2-reflect`: **green**.
- spike test (`--test h2grpc_spike`): **2/2 pass** (round-trip + FileDescriptorProto decode;
  grpc-web-text bidi-blocked; v1→v1alpha fallback fired).
- banned_dep_gate: **15/15** (proto-h2-reflect = the exact 9-crate union; no drift).
- v18_cfg_coverage: **6/6** (default rlib has NO v18-only symbols; default-graph sha byte-unchanged;
  source-diff green) — no new nm symbol added (spike is test-only).
- sec_regression: **12/12** (transport send-monopoly + `h2grpc` caller-scope still green — no
  production transport code added).
- h2desync_no_smuggle: **2/2** (`no_abuse_primitive_in_h2grpc_transport` green — h2grpc.rs still the
  reserved stub).
- clippy 0 new on the proto-h2-reflect feature: **y** (the spike file is clippy-clean; the 2 lib
  warnings — `src/detect/sarif.rs:171`, `src/protocol/grpcweb.rs:660` — are PRE-EXISTING: the lib is
  byte-identical to HEAD `dbc2a82`, only `tests/h2grpc_spike.rs` is new).

Full observed output in VERIFICATION.md.

## Records

```yaml
gate_result:
  id: H2GRPC-01-spike
  phase: 104
  requirement: H2GRPC-01
  evaluator: "the P104 net-free spike (tests/h2grpc_spike.rs, --features proto-h2-reflect)"
  protocol_viable: true          # net-free-PROVEN HERE: tonic-free h2 0.4 client, ALPN h2
                                 # (rustls+ring), single-request-then-half-close ServerReflectionInfo
                                 # over native application/grpc, v1->v1alpha fallback, decodes a
                                 # FileDescriptorProto set with the reused v17 codec + prost-reflect,
                                 # where the grpc-web-text path is bidi-blocked / UNIMPLEMENTED.
  reachability: UNSETTLED-BY-SPIKE  # a self-authored loopback fixture CANNOT settle whether a REAL
                                 # Envoy grpc_web listener passes native application/grpc through to a
                                 # reflection upstream. This is a RUNTIME per-target observation,
                                 # deferred to H2GRPC-04. The spike NEVER asserts "Envoy fronts are
                                 # reachable"; "viable" == "protocol works; reach is runtime-contingent".
  net_free: true                 # 127.0.0.1 loopback TLS only; NO external network.
  production_transport_code_added: false  # src/transport/h2grpc.rs stays the reserved P101 skeleton.
  verdict: pass
```

```yaml
decision:
  id: H2GRPC-01-fork
  phase: 104
  fork: "P104-CLOSE: P105 builds the native-h2 transport vs P105 = Branch-B (proven-Degraded)"
  choice: "P105 BUILDS the transport + gated door (H2GRPC-02/03/04)"
  evaluator: architect
  rationale: >
    Auto-resolves from the co-driver LOCK (FORK 0, spike-gated with Branch-B fallback): the spike
    proved protocol_viable = true net-free, so P105 lands the walled src/transport/h2grpc.rs client +
    Harness::inject_h2_reflect door. No UNFORESEEN invariant cost surfaced — the second-physical-
    egress-socket delta and its machine-enforcement (no_smuggle companion, src/transport/** send-
    monopoly coverage, bare-h2grpc caller-scope scan) were anticipated by the pre-ruling and already
    landed + green as the P101 spine. Hence verdict=passed, not design_fork. Reachability stays a
    runtime per-target observation (H2GRPC-04); the build NEVER fakes Envoy reach — grpc-web-only-
    proxy / reflection-off / reflection-behind-auth / transport-unreachable stay Degraded by
    construction.
  verdict: resolved
```

## Handoff to P105 (Leg 1 build — the VIABLE branch)

- Fill `src/transport/h2grpc.rs` with the spike's proven client shape (TCP → rustls/ring ALPN-`h2`
  TLS → `h2::client::handshake` → `send_request(end=false)` → one `send_data(frame, end=true)` →
  drain DATA + read trailers `grpc-status` → v1→v1alpha fallback), reusing the v17 codec + the native
  5-byte frame. The reference implementation is `tests/h2grpc_spike.rs` (proven net-free).
- Finalize `Harness::inject_h2_reflect` (NON-transport return type) running the `inject_proto_read`
  gate chain (scope → skip-method → destructive-URL → budget → rate); the P101 no_smuggle companion +
  `src/transport/**` send-monopoly coverage + bare-`h2grpc` caller-scope scan already constrain it.
- Extend `H2_REFLECT_MARKERS` in `tests/v18_cfg_coverage.rs` with the real transport symbol(s).
- H2GRPC-04: the per-endpoint runtime `schema_coverage` lift is native-h2-OR-grpc-web-text, recording
  WHICH transport achieved it (second-socket auditability); verified on a net-free loopback native-h2
  fixture (like this spike's), NEVER a live Envoy. Reachability stays runtime-contingent.
