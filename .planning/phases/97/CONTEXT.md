---
phase: 97
title: Reflection client + schema recovery (read-safe recon) — grpc-go-class only [FORK 1 = Option A]
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
requirements: [GRPCWEB-05, GRPCWEB-06, GRPCWEB-07, GRPCWEB-08, SEC-18]
milestone: v17.0
author: architect
responsible: architect
status: discussed
parent_artifacts: [.planning/ROADMAP.md, .planning/REQUIREMENTS.md, .planning/phases/96/SUMMARY.md]
---

# Phase 97 — Reflection client + schema recovery (read-safe recon)

## FORK 1 ruling this phase operates under (co-driver-ratified, 2026-07-23)
**Option A:** accept the grpc-web-text `Degraded` ceiling. NO native-h2 client; `no_smuggle` intact. This
phase recovers schema + lifts capability status ONLY for **grpc-go-class permissive reflection targets**
(the sole transport-viable class per the P96 matrix). Envoy/grpcwebproxy/traefik-fronted and reflection-off
targets stay `Degraded` **by construction** — that is honest, not a gap. All egress rides the EXISTING
gated `inject_proto_read` door shipped in P96. No 2nd egress, no invariant revision.

## Why this phase exists
P96 proved the substrate (feature graph, hand-rolled ServerReflection codec, prost-reflect decode, the
read-classified door) net-free. P97 ships the PRODUCTION read-safe reflection recon path: fetch descriptors
through `inject_proto_read`, decode them with the P96 seed module, and lift discovery honesty for
descriptor-covered endpoints. This is recon (read-safe) — NOT detection; no oracle, no destructive exercise
(those are P98).

## Scope (what P97 owns)
- **GRPCWEB-05 (production transport):** `GrpcWebAdapter::reflect_service` issues a `ServerReflectionRequest`
  (`list_services "*"` then `file_containing_symbol <pkg.Service>`) to
  `/grpc.reflection.v1.ServerReflection/ServerReflectionInfo`, falling back to `…v1alpha…` on a
  `grpc-status` UNIMPLEMENTED, framed as base64 grpc-web-text via the P96 seed
  (`grpcweb_reflect::encode_server_reflection_request`), sent through the gated `Harness::inject_proto_read`
  door (gate 2 skipped, gates 1/3/4/5 + send kept), reading the `grpc-status` trailer + retained-header
  fallback (`GrpcWebAdapter::grpc_status_from_trailer`). Gate-denied / non-reflecting / error / non-grpc-go
  response ⇒ `None`. Ships a **recon firing control**: reflection-ON ⇒ real `FileDescriptorSet`;
  reflection-OFF / v1-UNIMPLEMENTED-without-v1alpha / gate-denied ⇒ `None` (recon never fabricates a
  descriptor). All `#[cfg(feature = "proto-grpcweb-reflect")]`.
- **GRPCWEB-06/07 (promote the P96 seed):** the reflect_service path uses the P96
  `decode_server_reflection_response` + `descriptor_pool_from_files` + `resolve_message` + `decode_message`
  as its production codec (no throwaway divergence — the seed IS the production codec; a parity test asserts
  it still decodes the P96 fixture identically).
- **GRPCWEB-08 (schema-aware discovery output):** `normalize` enriches `RecoveredOperation.inferred_schema`
  (the `Option<String>` JSON schema field) with decoded method I/O field NAMES + TYPES for descriptor-covered
  ops; lift a covered endpoint's `GrpcWebEndpoint.schema_coverage` from `degraded` → `supported`
  (RUNTIME per-endpoint axis) ONLY when a `DescriptorPool` covers its service. Undecodable / reflection-off
  / non-grpc-go endpoints stay `degraded`.
- **SEC-18 (read-door leg):** the reflection fetch is the read-classified `inject_proto_read` (default
  read-only mode — NOT `PolicyBlocked`, no `--allow-destructive` needed for recon); the `sec_regression.rs`
  `src/protocol/**` send-monopoly scan + `no_smuggle` both stay intact (reflect code adds NO new egress —
  it calls the existing door). Decoded field VALUES never enter evidence/logs (only NAMES + types) — the
  SEC-02 discipline begins here even though the oracle is P98.

## Non-goals (explicitly deferred)
- Any `synthesize`/`execute` override, the destructive exercise path, the BOLA/IDOR oracle, the GRPCWEB-04
  rewrite — all P98. This phase adds NO `synthesize`/`execute` override; the observe/recon ceiling holds.
- `correlate` (stays honestly empty), discovery op-reveal loop integration — P99.
- Output serialization polish, release, docs — P100.
- Native-h2 client / spec-compliant grpc-web reach — deferred post-v17 (FORK 1 Option B not taken).

## Verifiable bar (success criteria)
**SC1 (GRPCWEB-05 production reflect_service, gated):**
- `reflect_service` exists on `GrpcWebAdapter`, `#[cfg(feature = "proto-grpcweb-reflect")]`, async, taking a
  `&Harness` + endpoint/service, routing through `inject_proto_read` (verified it does NOT use `inject_proto`
  and adds no new client). v1→v1alpha fallback on UNIMPLEMENTED. Returns `Option<DescriptorPool>` (or a
  typed recon result) — `None` on gate-denied / non-reflecting / error / non-grpc-go.
- Recon firing control test: reflection-ON fixture ⇒ real FDS/pool; reflection-OFF / UNIMPLEMENTED-no-v1alpha
  / gate-denied ⇒ `None`.
- Works in DEFAULT read-only harness mode (no `--allow-destructive`) — a net-controlled test proves the
  reflection fetch is NOT `PolicyBlocked`.

**SC2 (GRPCWEB-06/07 seed-as-production parity):**
- The P96 seed codec/decode is the production codec (no fork); a parity test decodes the P96 captured
  fixture identically.

**SC3 (GRPCWEB-08 schema-aware discovery, runtime axis):**
- For a descriptor-covered grpc-go endpoint: `normalize` populates `RecoveredOperation.inferred_schema` with
  decoded method I/O field NAMES + types (never values); `GrpcWebEndpoint.schema_coverage` lifts to
  `supported` (runtime per-endpoint axis).
- The STATIC `report_capability` `import` row STAYS `Degraded` (static ceiling unchanged; a golden test
  asserts the static row never becomes `Supported`).
- Enrichment is `#[cfg(feature = "proto-grpcweb-reflect")]`-gated and activates ONLY under the combo
  `discover,proto-grpcweb-reflect`; a plain `--features discover` build compiles prost out and gets NO lift
  (a covered endpoint stays `degraded`) — proven by a cfg test.
- Undecodable / reflection-off endpoints stay `degraded`.

**SC4 (invariants / SEC-18):**
- Default binary byte-unchanged (default `-e no-dev` sha == `a7753795…`; nm cfg-coverage extended to any new
  reflect symbols); Cargo.lock diff empty (no new deps this phase).
- `bash scripts/banned-dep-gate.sh` still green; `sec_regression.rs` + `no_smuggle` scans green (no new
  egress); `test-bypass` firing controls still fire.
- Decoded field VALUES never enter evidence/logs (only NAMES + types) — a test asserts a planted secret in a
  decoded field does not reach a `RecoveredOperation`/log.

## Invariants preserved (Hoare Q)
- ONE gated door: reflection egress = the existing `inject_proto_read` ONLY. `no_smuggle` intact.
- Honest degradation: reflection/decode miss, non-grpc-go transport ⇒ `None`/`degraded`, never fabricated.
- Byte-unchanged default; every reflect symbol feature-gated + nm-proven absent from default.
- Static capability axis unchanged (`import` stays `Degraded`); only the runtime per-endpoint axis lifts.

## Acceptance
- 4 planning artifacts under `.planning/phases/97/`.
- `cargo build` (default) green; `cargo build --features proto-grpcweb-reflect` green;
  `cargo build --features discover` green (prost compiled out); `cargo build --features discover,proto-grpcweb-reflect` green;
  `cargo test --features discover,proto-grpcweb-reflect` green (X passed / 0 failed); default `cargo test` green.
- Default sha `a7753795…` unchanged; banned-dep + sec_regression + no_smuggle + nm cfg-coverage green; clippy 0 new.
- reflect_service + firing control + schema-lift + static-row-unchanged + value-redaction tests pass.
- Committed: `feat(proto-grpcweb-reflect): phase 97 — read-safe reflection recon + schema-aware discovery (grpc-go-class)` (staging EXCLUDES `.smtc/memories/*`).
