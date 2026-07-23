---
author: architect
phase: 105
requirements: [H2GRPC-02, H2GRPC-03, H2GRPC-04]
branch: VIABLE
depends_on: [101, 104]
---

# Phase 105 — Context (Leg 1: native-h2 transport build — VIABLE branch)

## Phase boundary

P104 recorded `gate_result: protocol_viable = true` (net-free-proven) ⇒ this phase BUILDS the walled
native-h2 gRPC server-reflection transport + gated door + honest runtime reach lift (NOT Branch-B).
It ports the P104-proven tonic-free `h2 0.4` recipe from the disposable spike
(`tests/h2grpc_spike.rs`) into production code, under the P101 machine-enforcement spine that was
landed (and green) ahead of the code.

Canonical refs: `.planning/ROADMAP.md` (Phase 105, VIABLE branch, SC1–SC3);
`.planning/REQUIREMENTS.md` (H2GRPC-02/03/04); `.planning/phases/104/{SUMMARY,VERIFICATION}.md`
(the spike proof); `.planning/research/v18-native-h2-reflection.md` (Option A recipe).

## Decisions

- **Transport shape:** `src/transport/h2grpc.rs` (OUTSIDE `src/detect/**`, gated `proto-h2-reflect`)
  holds `reflect(authority, service)` (production; TLS from `fetch::rustls_config()` + ALPN `h2`) and
  `reflect_with_config(authority, service, cfg)` (the net-free seam — the test injects an
  accept-any-cert loopback config). Both run `reflect_once` = one single-request-then-half-close
  `ServerReflectionInfo` round-trip, v1→v1alpha fallback, decoded with the v17 codec reused
  byte-for-byte. `:path` is a FIXED template (never operator-chosen); no request body beyond the one
  reflection frame; no second RPC.
- **Door return type (NON-transport):** `Harness::inject_h2_reflect(authority_url, service) ->
  Result<grpcweb_reflect::ServerReflectionResponse, HarnessError>`. The return is a plain decoded
  struct (`Vec<u8>` descriptor bytes / service names / an honest error) — NEVER an `h2`
  `SendStream`/`Connection` handle. This is what lets the caller-scope scan ban the bare `h2grpc`
  identifier everywhere except {`harness.rs`, `src/transport/**`}. The door is ANONYMOUS (takes no
  identity; the raw socket carries no creds).
- **Reach lift (H2GRPC-04):** `GrpcWebAdapter::enrich_surface_reflect_h2` drives per-service recon
  through the door and applies `lift_native_h2` (the net-free-testable lift MECHANISM): a covered
  service's endpoints go `degraded`→`supported` with `reflect_transport = "native-h2"`. OR-merged
  with the v17 grpc-web-text lift (`enrich_surface_reflect`, now tagging `"grpc-web-text"`); the
  achieving transport is recorded on a new `GrpcWebEndpoint.reflect_transport` field
  (second-socket auditability). Wired into `main.rs` after the grpc-web-text pass.
- **STATIC §9.3 row = UNTOUCHED (typed decision, recorded in SUMMARY):** H2GRPC-04 is a RUNTIME
  per-endpoint observation; `report_capability` stays honest (the golden `discover_grpcweb.rs`
  never-Supported control is unchanged). No golden rewrite warranted.
- **Cargo:** `h2` was already optional (P101); ADDED `bytes` + `tokio-rustls` as `optional=true`
  under `proto-h2-reflect` — both ALREADY in the DEFAULT `-e no-dev` graph, so zero new crate + zero
  Cargo.lock change + the 9-crate reflect+h2 delta pin still holds.

## Code context (real symbols)

- Ported recipe: `tests/h2grpc_spike.rs` (P104) → `src/transport/h2grpc.rs`.
- Reused v17 codec: `grpcweb_reflect::{ReflectionQuery, ServerReflectionResponse,
  encode_server_reflection_request_bytes, decode_server_reflection_response,
  descriptor_pool_from_files}`.
- Gate chain mirrored from `Harness::inject_as_gated` / the grpc-web-text read door.
- Machine-enforcement gates (P101, now load-bearing): `tests/sec_regression.rs`
  (`transport_send_monopoly_*`, `h2grpc_caller_scope_*`), `tests/h2desync_no_smuggle.rs`
  (`no_abuse_primitive_in_h2grpc_transport`), `tests/banned_dep_gate.rs`
  (`build33_proto_h2_reflect_graph_pins_the_9_crate_reflect_h2_union`),
  `tests/v18_cfg_coverage.rs` (`H2_REFLECT_MARKERS`).
