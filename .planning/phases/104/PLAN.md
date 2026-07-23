---
author: architect
phase: 104
requirement: H2GRPC-01
---

# Phase 104 — Plan

A single net-free spike task; no production code. Acceptance = the ROADMAP P104 success criteria.

## Task 1 — the net-free protocol proof (`tests/h2grpc_spike.rs`, gated `proto-h2-reflect`)

Build, in the test harness only:

1. A loopback rustls+ring (ALPN `h2`, `tls12`+`tls13`) TLS gRPC **ServerReflection fixture** bound to
   `127.0.0.1:0` (mirrors `tests/h2probe_transport.rs::spawn_tls_h2`):
   - `grpc.reflection.v1.ServerReflection/ServerReflectionInfo` → trailers-only `grpc-status: 12`
     (UNIMPLEMENTED) — to force the v1→v1alpha fallback.
   - `grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo` → a
     `ServerReflectionResponse{file_descriptor_response{file_descriptor_proto: [...]}}` framed with
     the native 5-byte gRPC prefix + `grpc-status: 0` — but ONLY if it actually received a well-framed
     single request DATA frame (else `grpc-status: 13`, no descriptors).
2. A tonic-free **`h2 0.4` client** (in-test): TCP → tokio-rustls TLS (ALPN `h2`, ring) →
   `h2::client::handshake` → `send_request(req, end=false)` with `:path`/`content-type:
   application/grpc`/`te: trailers`/`grpc-accept-encoding: identity` → ONE
   `SendStream::send_data(framed_request, end_of_stream=true)` (the half-close) → drain response DATA
   → read trailers `grpc-status`. v1→v1alpha fallback driver on `grpc-status == 12`.
3. Reuse the shipped v17 codec BYTE-FOR-BYTE: `encode_server_reflection_request_bytes` for the
   request payload; `decode_server_reflection_response` on the frame-stripped reply;
   `descriptor_pool_from_files` + `resolve_message` (prost-reflect, NO codegen) to resolve the
   recovered `reflectionspike.EchoRequest`/`EchoReply` schema.
4. The grpc-web-text contrast (same query, same codec): model the spec-compliant grpc-web bridge's
   bidi-block as a grpc-web-text `ServerReflectionResponse{error_response{code 12}}`, decode via
   `GrpcWebAdapter::encode_text_frame`/`parse_frames` + `decode_server_reflection_response`, assert
   it yields an ErrorResponse and NO descriptors — the exact gap native-h2 closes.

### Acceptance (ROADMAP P104 SC-1)
- Spike test RUNS + PASSES under `cargo test --no-default-features --features proto-h2-reflect
  --test h2grpc_spike`: ALPN `h2` negotiated, v1→v1alpha fallback fired, native-h2 recovered +
  decoded a `FileDescriptorProto` set, grpc-web-text path bidi-blocked (no schema).

## Task 2 — typed `gate_result` (ROADMAP P104 SC-2)

Emit a `gate_result` in SUMMARY.md with TWO SEPARATE fields: `protocol_viable` (set from the actual
spike outcome) and `reachability = UNSETTLED-BY-SPIKE` (a runtime per-target observation deferred to
H2GRPC-04; the spike NEVER asserts Envoy reachability). Evaluator = the spike.

## Task 3 — resolve the P104-CLOSE fork (ROADMAP P104 SC-3)

Per the co-driver LOCK: `protocol_viable = true` → P105 builds the transport + door
(H2GRPC-02/03/04); `false`/too-costly → P105 = Branch-B. State the resolved branch in SUMMARY.md.
Escalate (design_fork) ONLY if an UNFORESEEN invariant cost surfaces beyond the pre-ruling.

## Constraints (verified each)
NET-FREE only (127.0.0.1 loopback TLS); NO production transport code (h2grpc.rs stays reserved);
default byte-unchanged (sha `a7753795…`, Cargo.lock default diff empty — h2 already lock-present);
the spike is gated behind `proto-h2-reflect`; nm cfg-coverage / banned_dep / no_smuggle /
sec_regression still green; clippy 0 new on the feature.
