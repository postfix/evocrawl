---
author: architect
phase: 104
requirement: H2GRPC-01
kind: P0 feasibility spike (gates P105)
---

# Phase 104 — Context

## Phase boundary

Leg 1 (native-h2 gRPC server-reflection) begins with a **P0 feasibility spike**: prove the PROTOCOL
mechanics NET-FREE before any production transport code, and record the typed `gate_result` that
gates P105 (build vs Branch-B). Mirrors the v16-P91 spike→Branch-B precedent. This phase ships **no
production transport code** — `src/transport/h2grpc.rs` stays the P101 reserved skeleton; the entire
spike (the tonic-free `h2 0.4` client + the loopback gRPC ServerReflection fixture) lives in a
NET-FREE `#[test]` harness (`tests/h2grpc_spike.rs`), gated behind `proto-h2-reflect`.

## Canonical references

- ROADMAP.md → Phase 104 (success criteria 1–3; the FORK at P104-CLOSE).
- REQUIREMENTS.md → **H2GRPC-01** (split verdict: `protocol_viable` vs `reachability`; the spike
  NEVER asserts "Envoy fronts are reachable").
- research/v18-native-h2-reflection.md (HIGH-grounded): the tonic-free recipe (h2 0.4 client +
  rustls/ring ALPN `h2` + reuse the v17 hand-rolled codec + prost-reflect), single-request-then-
  half-close (NOT true bidi), v1→v1alpha fallback, and the reach crux (reachability is deployment-
  dependent INFERENCE — a spike CANNOT settle it).
- Co-driver scope LOCK (FORK 0): native-h2 is spike-gated with an honest-Degraded Branch-B fallback,
  so the P104-CLOSE fork auto-resolves from `protocol_viable`.

## Code context (real symbols reused BYTE-FOR-BYTE)

- `src/protocol/grpcweb_reflect.rs`:
  - `encode_server_reflection_request_bytes(&ReflectionQuery) -> Vec<u8>` (:118) — raw protobuf, no
    frame. The spike wraps its output in the native 5-byte gRPC length prefix
    (`[0x00][BE u32 len][protobuf]`) instead of the grpc-web-text base64 frame.
  - `decode_server_reflection_response(&[u8]) -> Option<ServerReflectionResponse>` (:224) — bounds-
    checked, panic-free, skip-unknown; extracts `file_descriptor_protos` / `services` / `error`.
  - `descriptor_pool_from_files(&[Vec<u8>]) -> Option<DescriptorPool>` (:326) — prost-reflect
    `DescriptorPool::decode`, NO codegen.
  - `resolve_message(&DescriptorPool, name)` (:340).
- `src/protocol/grpcweb.rs`: `GrpcWebAdapter::encode_text_frame` (:100) / `parse_frames` (:112) —
  the v17 grpc-web-text framing, used to model the bidi-blocked contrast path.
- Precedent: `tests/h2probe_transport.rs:245` (`spawn_tls_h2`) — the exact rustls+ring, ALPN-`h2`,
  `tls12` loopback server + `AcceptAnyServerCert` + self-signed fixture PEM the spike mirrors.
- `Cargo.toml`: `h2 = { version = "0.4", optional = true }` under `[dependencies]` (P101); the
  `[dev-dependencies]` `h2`/`tokio-rustls`/`bytes`/`rustls-pemfile` (h2probe fixtures) are KEPT.

## Decisions entering the phase

- **TLS ALPN-`h2`, not h2c.** Success criterion 1 names "ALPN `h2`, rustls+ring". The spike runs the
  full recipe over a loopback rustls+ring TLS fixture (127.0.0.1:0), asserting `alpn_protocol() ==
  h2` — genuinely exercising the native-h2 TLS path, not just h2c cleartext.
- **Half-close is load-bearing.** The fixture serves descriptors ONLY when it received a well-framed
  single request DATA frame terminated by `END_STREAM`; otherwise `grpc-status 13`. So the client's
  success is proof the single-request-then-half-close round-trip closed.
- **Reachability is out of scope by construction.** A self-authored fixture cannot prove a real
  Envoy grpc_web listener passes native `application/grpc` through — deferred to H2GRPC-04 (runtime).
