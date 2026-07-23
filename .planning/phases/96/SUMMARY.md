---
phase: 96
title: gRPC-Web server-reflection feasibility spike + substrate — summary
requirements: [BUILD-31, GRPCWEB-05, GRPCWEB-06, GRPCWEB-07]
status: complete
verdict: design_fork
---

# Phase 96 — SUMMARY

## What shipped
- **`proto-grpcweb-reflect = ["proto-grpcweb", "dep:prost", "dep:prost-reflect"]`** OFF-by-default
  feature (Cargo.toml) + `prost = "0.14"` / `prost-reflect = "0.16"` as **optional** deps. Enabling it
  pulls EXACTLY `{either, itertools, prost, prost-derive, prost-reflect, prost-types}` into the reflect
  graph; the DEFAULT `-e no-dev` graph is byte-unchanged. NOT in `default`, NOT in `proto-grpcweb`,
  NOT in `discover`.
- **`src/protocol/grpcweb_reflect.rs`** (fully `proto-grpcweb-reflect`-gated via the mod declaration) —
  the SEED carried into P97:
  - `encode_server_reflection_request` — hand-rolled `ServerReflectionRequest` protobuf wire
    (`list_services: "*"` / `file_containing_symbol: <sym>`), wrapped in the EXISTING
    `GrpcWebAdapter::encode_text_frame` (`-text` base64, `0x00` data-frame flag) — NO new frame codec.
  - `decode_server_reflection_response` — a **bounds-checked, panic-free, skip-unknown** protobuf field
    walk extracting the repeated `FileDescriptorProto` bytes (or `ListServiceResponse` / `ErrorResponse`).
    Any malformed field ⇒ `None`, never a panic, never a partial fabrication.
  - `descriptor_pool_from_files` / `resolve_message` / `decode_message` — prost-reflect `DescriptorPool`
    built from the recovered `FileDescriptorProto` bytes with **NO codegen** (no protoc/prost-build),
    then `DynamicMessage::decode` of a response body with a field read-back. A decode miss ⇒ `None`.
- **`Harness::inject_proto_read`** (`src/detect/harness.rs`, `proto-grpcweb-reflect`-gated) — the
  read-classified reflect sibling of `inject_proto`: the IDENTICAL `Locus::ProtoBody` candidate routed
  through the SAME gated chain via `inject_as_gated(identity, &candidate, body, false, None)` —
  `enforce_method_gate = false` (gate 2 skipped: reflection list/describe is a read the protocol
  overloads onto POST), gates 1/3/4/5 + the sole `send()` kept. NO new client, NO 2nd egress, NO
  `te:trailers`. Structural mirror of `inject_json_read`; carries the `#[cfg(feature="test-bypass")]`
  in-body direct-client control so the `sec_regression.rs` door-body scan can FIRE.
- **Byte-unchanged gates**: `tests/grpcweb_reflect_cfg_coverage.rs` (UNGATED — nm cfg-coverage 4/4 +
  default-graph sha256 pin + no-always-compiled-source-diff guard over harness.rs/protocol/mod.rs);
  `scripts/banned-dep-gate.sh` NEW dedicated `REFLECT_EXTRA_BANNED` clause (PERMITS prost family, BANS
  prost-build/protoc/tonic/aws-lc/native-tls/*-sys/libxml/serde_yaml) + positive membership + a firing
  control; `tests/banned_dep_gate.rs::build31_grpcweb_reflect_graph_permits_prost_bans_class_and_pins_membership`.
  `PROTOBUF_BANNED` on proto-grpcweb/discover LEFT UNTOUCHED — still passes (prost stays out).
- **Net-free tests**: `tests/grpcweb_reflect_transport.rs` (codec+decode end-to-end; the ≥3-surface
  transport matrix; the recon firing control).
- **STACK.md**: reconciled the stale v10 prost pins (`^0.13`/`^0.4`) to the live-resolved
  `prost 0.14.4` / `prost-reflect 0.16.5`.

## Gate evidence

### SC1 — BUILD-31 dep-graph neutrality (the byte-unchanged HARD gate) → **PASS**
- **Default dep sha**: `cargo tree -e no-dev | sha256sum` ==
  `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34` — UNCHANGED after declaring the
  optional prost/prost-reflect deps (verified live, pre-code and post-build).
- **Cargo.lock diff**: `git diff --stat Cargo.lock` == `1 file changed, 53 insertions(+)` — PURE
  additions, `-0` removals ⇒ NO shared-crate version bump; no `--precise` pin was needed. The added
  `[[package]]` names are EXACTLY `{itertools, prost, prost-derive, prost-reflect, prost-types}` (the
  reflect closure; `either` was already present transitively — the tree delta below).
- **Reflect graph** (`cargo tree --features proto-grpcweb-reflect -e no-dev`): present =
  `{either v1.16.0, itertools v0.14.0, prost v0.14.4, prost-derive v0.14.4, prost-reflect v0.16.5,
  prost-types v0.14.4}`; `grep -iE 'prost-build|protoc|tonic|aws-lc|native-tls|-sys'` == EMPTY; delta
  over the default graph == EXACTLY `{either, itertools, prost, prost-derive, prost-reflect,
  prost-types}` (no `miette`/`logos` — prost-reflect's optional features stay off; `oxc-miette` is the
  default graph's own oxc fork, unrelated).
- **nm cfg-coverage 4/4**: the DEFAULT rlib has NONE of `{decode_server_reflection_response,
  encode_server_reflection_request_bytes, descriptor_pool_from_files, inject_proto_read}`; the
  `--features proto-grpcweb-reflect` rlib has ALL (negative control not vacuous). Default sha pin +
  no-always-compiled-source-diff guard PASS.
- **banned-dep gate**: `bash scripts/banned-dep-gate.sh` PASS — reflect clause OK; reflect firing
  control FIRES on a fabricated `prost-build`/`tonic`/`aws-lc-sys` line, clean on the prost family;
  `PROTOBUF_BANNED` on proto-grpcweb/discover STILL passes (prost ABSENT from plain `discover`, PRESENT
  in `discover,proto-grpcweb-reflect`).
- **Resolved versions + MSRV**: prost `0.14.4` (rust-version 1.85), prost-reflect `0.16.5`
  (rust-version 1.82), prost-types `0.14.4` (1.85). Effective reflect MSRV = **1.85 < the package
  floor 1.90** ⇒ the reflect feature does **NOT** raise MSRV; the default binary MSRV stays 1.90. Both
  crates pure-Rust (no build.rs, no *-sys, no C; prost-reflect `#![deny(unsafe_code)]`; prost-build is
  DEV-only in prost-reflect and never enters the compiled graph). STACK.md pins reconciled.

### SC2 — GRPCWEB-06 codec + GRPCWEB-07 decode, end-to-end on a fixture → **PASS**
- `tests/grpcweb_reflect_transport.rs::codec_and_prost_reflect_decode_end_to_end` — PASS. The
  hand-rolled decoder extracts the `FileDescriptorProto` bytes from a synthesized
  `ServerReflectionResponse`; prost-reflect builds a `DescriptorPool` (no codegen); `echo.EchoService`
  / `Echo` method / `echo.EchoReply` `MessageDescriptor` resolve; a grpc-web-text `EchoReply` body
  decodes to a `DynamicMessage` and the `reply` field reads back `"hello"` — the Degraded ceiling is
  lifted on a real (net-free) round-trip.
- `tests/grpcweb_reflect_transport.rs::decoder_is_panic_free_and_fail_safe_on_malformed_input` — PASS.
  Length-past-buffer, dangling tag, truncated varint, empty, and an `ErrorResponse` all yield
  `None`/empty (never a panic, never a fabricated schema).

### SC3 — GRPCWEB-05 transport (the FORK 1 decider) → **matrix recorded** (see below)
- `inject_proto_read` exists + gated; drives a `ServerReflectionRequest` through the sole gated door
  against three net-controlled server surfaces. Result: 1 `viable` (grpc-go, conditional/net-free) + 2
  `infeasible` (Envoy, grpcwebproxy — protocol wall). All 6 transport tests PASS (viable path recovers
  a real FDS; the two walls read back `None`, the honest negative; the recon firing control confirms
  reflection-ON⇒FDS and UNIMPLEMENTED/off/gate-denied⇒None).

### Builds / tests / clippy
- **Builds**: `cargo build` (default) green; `cargo build --features proto-grpcweb-reflect` green.
- **Reflect-feature tests** (net-free): `grpcweb_reflect_transport` **6 passed / 0 failed**;
  `grpcweb_reflect_cfg_coverage` **4 passed / 0 failed**;
  `banned_dep_gate::build31_grpcweb_reflect_graph_permits_prost_bans_class_and_pins_membership`
  **1 passed / 0 failed**. Full `cargo test --features proto-grpcweb-reflect` post-commit ==
  **418 passed / 0 failed** (all binaries OK).
- **Default `cargo test`** post-commit == **387 passed / 0 failed** (all binaries OK) — cfg-coverage
  (incl. reflect nm 4/4, h2probe 4/4, race 4/4) + banned-dep gates all green. **Commit-ordering
  artifact** (identical to P91's race note): PRE-COMMIT, the UNGATED `h2probe`/`race`
  `no_always_compiled_source_diff` guards strip ONLY their own feature's `#[cfg]` regions from
  `harness.rs` and diff vs `HEAD`; the P96 reflect-gated lines were absent at the pre-commit `HEAD` and
  are not stripped by those guards, so both failed PRE-COMMIT and PASS now that `HEAD` (25f1a2a)
  carries the reflect lines. Their load-bearing nm cfg-coverage + default-sha proofs passed pre-commit;
  only the HEAD-diff leg was the artifact — CONFIRMED resolved post-commit.
- **clippy**: my authored code (grpcweb_reflect.rs + the harness door + both test files) is
  warning-clean across the default + reflect graphs; the 2 residual reflect-lib warnings
  (`sarif.rs:171`, `grpcweb.rs:305`) are the pre-existing HEAD baseline — 0 new.

## GRPCWEB-05 transport feasibility — per-server-surface matrix

```yaml
gate_result:
  gate: GRPCWEB-05-transport
  fork: FORK-1
  evaluator: Phase96Runner
  phase: 96
  verdict: design_fork
  net_free: true
  matrix:
    - surface: grpc-go native grpc-web reflection
      result: viable
      net_free: true
      basis: net-controlled
      test: "tests/grpcweb_reflect_transport.rs::grpc_go_permissive_single_frame_reflection_is_viable"
      evidence: >
        A net-controlled loopback fixture faithfully emulating grpc-go's permissive grpc-web wrapper
        — it ACCEPTS the single-frame client stream + half-close (verifies the request body is exactly
        one DATA frame carrying a ServerReflectionRequest) and returns a framed FileDescriptorResponse
        + grpc-status:0. The full round-trip through Harness::inject_proto_read recovers a real
        FileDescriptorSet that builds a DescriptorPool and resolves echo.EchoReply. The door + wire +
        decode work end-to-end WHEN the server permits the single-shot bidi invocation.
      caveat: >
        CONDITIONAL / net-free: the fixture proves the machinery, not that a live grpc-go grpc-web
        endpoint accepts bidi ServerReflectionInfo over grpc-web-text (HTTP/1.1). The grpc-web spec
        limits HTTP/1.1 to unary + server-streaming; grpc-go's grpc-web support is a permissive
        wrapper (improbable-eng), whose bidi path is documented as its experimental WebSocket
        transport, NOT grpc-web-text POST. Live confirmation against a real grpc-go target is a P97
        integration concern — recorded honestly, NOT asserted.
    - surface: Envoy grpc-web filter
      result: infeasible
      net_free: true
      basis: net-controlled
      test: "tests/grpcweb_reflect_transport.rs::envoy_grpcweb_filter_walls_bidi_reflection_infeasible"
      evidence: >
        PROTOCOL WALL. ServerReflectionInfo is a bidi-streaming RPC; the spec-compliant Envoy grpc-web
        filter supports only unary + server-streaming (no client/bidi, no HTTP/2 trailer semantics),
        so it cannot invoke it — it answers with a trailers-only grpc-status:12 (UNIMPLEMENTED) and NO
        FileDescriptorResponse. The door completes the HTTP round-trip; the recon reads back None — the
        honest negative, never a fabricated descriptor.
    - surface: grpcwebproxy / traefik
      result: infeasible
      net_free: true
      basis: net-controlled
      test: "tests/grpcweb_reflect_transport.rs::grpcwebproxy_walls_bidi_reflection_infeasible"
      evidence: >
        Same protocol WALL. The spec-compliant proxy returns a framed non-zero grpc-status:13
        (INTERNAL) with NO data frame; the recon reads back None.
  consequence: >
    grpc-web-text reflection is viable ONLY against grpc-go's permissive wrapper (net-free-conditional)
    and STRUCTURALLY infeasible against the spec-compliant server majority (Envoy grpc-web filter,
    grpcwebproxy/traefik). The transport does NOT clear the bar for the spec-compliant majority ⇒ the
    co-driver FORK 1 ruling is forced at P96-CLOSE, before P97.
  rationale: >
    ServerReflectionInfo is bidi-streaming with no unary variant; gRPC-Web structurally cannot invoke
    bidi/client-streaming methods over grpc-web-text (HTTP/1.1: unary + server-streaming only, no
    HTTP/2 trailer semantics). The hand-rolled codec (GRPCWEB-06) and prost-reflect runtime decode
    (GRPCWEB-07) are PROVEN net-free (SC2), and the sole gated read door (inject_proto_read) is proven
    to carry the exchange WHEN a server permits the single-shot bidi invocation (grpc-go). But the
    dominant real-world grpc-web front-ends are walled by the protocol, so the reflection-driven
    schema lift cannot be assumed for arbitrary targets. Reporting the truth the fixtures + HIGH-
    confidence protocol facts show: viability is grpc-go-permissive-only, hence design_fork.
```

## FORK 1 verdict (at P96-CLOSE, before P97)

```yaml
gate_result:
  gate: FORK-1-grpcweb-reflect-transport
  fork: FORK-1
  evaluator: Phase96Runner
  phase: 96
  verdict: design_fork
  set: true
  paused_for: co-driver
  summary: >
    The substrate (BUILD-31), codec (GRPCWEB-06), and runtime decode (GRPCWEB-07) legs PASS net-free;
    the transport leg (GRPCWEB-05) is viable ONLY for grpc-go's permissive wrapper and infeasible for
    the spec-compliant grpc-web majority. This is the honest, red-team-EXPECTED outcome — the fork, not
    a failure. The driver PAUSES for the co-driver ruling before P97 begins.
  options:
    - id: A
      label: accept the grpc-web-text Degraded ceiling for reflection-off / non-grpc-go targets
      consequence: >
        P97 proceeds ONLY against grpc-go-class targets that expose a permissive grpc-web reflection
        wrapper; Envoy/grpcwebproxy/traefik-fronted services (and reflection-off servers) stay
        `Degraded` by construction (no schema lift, honest capability status). No new egress; no_smuggle
        stays intact. The reflect substrate + codec + gated read door already shipped this phase are
        the exact machinery P97 needs for the grpc-go path.
    - id: B
      label: ratify a native-h2 client that revises no_smuggle
      consequence: >
        To reach the spec-compliant majority, a native HTTP/2 client would carry ServerReflectionInfo
        as a genuine bidi stream (single request + half-close + single response + grpc-status trailer),
        which is a SECOND egress class outside the sole gated grpc-web door and would revise the
        no_smuggle invariant — a materially larger security-surface decision the co-driver must own.
  per_row_consequence:
    grpc-go: "viable (conditional) ⇒ P97 schema lift proceeds for this class under either option"
    envoy: "infeasible ⇒ stays Degraded under Option A; only Option B (native-h2) could reach it"
    grpcwebproxy: "infeasible ⇒ stays Degraded under Option A; only Option B (native-h2) could reach it"
  recommendation: >
    Report-only (the co-driver rules). The evidence favors Option A as the conservative default: the
    grpc-go path is the sole net-provable target, and Option B's native-h2 second egress is a
    no_smuggle revision that exceeds a feasibility-spike's mandate. Either way the typed verdict is
    recorded and P97 does not begin until the co-driver rules.
```

## FORK 1 — RATIFIED (co-driver ruling, 2026-07-23)

```yaml
decision:
  id: FORK-1-ratified
  gate: FORK-1-grpcweb-reflect-transport
  fork: FORK-1
  evaluator: co-driver
  phase: 96
  decided_by: co-driver
  chosen: A
  verdict: resolved
  ruling: >
    Option A ratified: accept the grpc-web-text `Degraded` ceiling. NO native-h2 client; the
    `no_smuggle` send-monopoly invariant stays intact. P97 recovers schema and lifts capability status
    ONLY for grpc-go-class permissive reflection targets; Envoy/grpcwebproxy/traefik-fronted and
    reflection-off targets stay `Degraded` by construction (honest degradation is first-class).
  consequence_for_p97: >
    P97 builds the read-safe reflection recon path over the EXISTING gated `inject_proto_read` door
    (shipped in P96) for grpc-go-class targets only. NO 2nd egress, NO invariant revision. Reflection
    fetch / decode miss / non-grpc-go transport all yield `None`/`Degraded`.
  deferred: >
    Option B (native-h2 client for spec-compliant bidi reflection, revising `no_smuggle`) is deferred
    to the post-v17 trajectory (see ROADMAP §Trajectory), NOT taken in v17.
```

## Non-goals confirmed absent
- No production `reflect_service` recon path, no `normalize`/`import`/`schema_coverage` lift (P97).
- No `synthesize`/`execute` override, no BOLA/IDOR oracle, no `correlate`, no GRPCWEB-04 rewrite, no
  `tests/discover_grpcweb.rs` edit, NO native-h2 client (that is the FORK 1 question, not a P96 build).
  `no_smuggle` stays intact.

## Overall verdict: **design_fork**
All gates green (SC1 dep-neutrality HARD gate PASS; SC2 codec+decode PASS; banned-dep + nm
cfg-coverage PASS). The GRPCWEB-05 transport is viable only for grpc-go's permissive wrapper and
structurally infeasible for the spec-compliant grpc-web majority ⇒ the co-driver FORK 1 ruling is
required before P97.
