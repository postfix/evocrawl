---
author: architect
phase: 105
requirements: [H2GRPC-02, H2GRPC-03, H2GRPC-04]
---

# Phase 105 — Plan (VIABLE branch)

Tasks, each mapped to a ROADMAP success criterion as an acceptance check.

## T1 — H2GRPC-02: walled native-h2 transport client
- `Cargo.toml`: add `bytes`/`tokio-rustls` as `optional=true`; `proto-h2-reflect =
  ["proto-grpcweb-reflect","dep:h2","dep:bytes","dep:tokio-rustls"]`.
- `src/transport/h2grpc.rs`: port the P104 recipe → `reflect` / `reflect_with_config` /
  `reflect_once`; reuse the v17 codec; nm marker `h2_reflect_transport_marker`; keep the
  `_h2grpc_abuse_control`.
- **Accept:** default sha `a7753795…` held + Cargo.lock default diff empty; the `proto-h2-reflect`
  graph delta = EXACTLY the 9-crate reflect+h2 union; `no_smuggle` green (no banned token in
  `src/detect/**`); no abuse primitive in `h2grpc.rs`.

## T2 — H2GRPC-03: gated door (NON-transport return)
- `src/detect/harness.rs`: `Harness::inject_h2_reflect(authority_url, service)` runs
  scope→skip-method→destructive-URL→budget→rate then delegates to `transport::h2grpc::reflect`;
  returns `ServerReflectionResponse` (NON-transport). Anonymous (no identity).
- **Accept:** door BLOCKS without approval (out-of-scope / budget-exhausted / destructive-URL each
  return `Err`, no socket); gates PASS → delegates → real webpki TLS rejects self-signed loopback
  (`Err(Request)`, never fabricated). `sec_regression` (transport send-monopoly + caller-scope) +
  `no_smuggle` companion all pass; all three `#[cfg(test-bypass)]` firing controls FIRE.

## T3 — H2GRPC-04: honest runtime reach lift (OR-merged, transport-recorded)
- `src/surface.rs`: `GrpcWebEndpoint.reflect_transport: String` (serde default, skip-if-empty).
- `src/protocol/grpcweb.rs`: `enrich_surface_reflect_h2` + `reflect_service_h2` + `lift_native_h2`
  + `merged_with`; tag the v17 `enrich_surface_reflect` lift `"grpc-web-text"`; TRANSPORT_* consts.
- `src/main.rs`: wire the native-h2 enrichment after the grpc-web-text pass (proto-h2-reflect block).
- **Accept:** net-free loopback native-h2 fixture — a reflecting origin lifts covered
  `schema_coverage` degraded→supported + records `native-h2`; reflection-off / reflection-behind-auth
  / unreachable stay `degraded` (firing controls); OR-merge preserves a prior `grpc-web-text` tag.
  STATIC §9.3 row UNTOUCHED (typed decision).

## T4 — Gate suite + honesty
- Extend `H2_REFLECT_MARKERS`; update the two `GrpcWebEndpoint` test literals.
- New `tests/h2grpc_transport.rs` (net-free).
- **Accept:** every P101 gate green; clippy 0 new on `proto-h2-reflect`; the v17 grpcweb suite green;
  full default `cargo test` green (byte-unchanged default confirmed).
