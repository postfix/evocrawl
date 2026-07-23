---
phase: 97
title: Reflection client + schema recovery — executable plan
requirements: [GRPCWEB-05, GRPCWEB-06, GRPCWEB-07, GRPCWEB-08, SEC-18]
author: architect
responsible: architect
status: planned
---

# Phase 97 — executable PLAN (grounded against HEAD `c0a245e`)

## Grounding (confirmed seams — the engineer refines exact line numbers against HEAD)
- **The P96 seed module is the production codec** — `src/protocol/grpcweb_reflect.rs` ships (gated
  `#[cfg(feature="proto-grpcweb-reflect")]`): `ReflectionQuery`, `encode_server_reflection_request`,
  `decode_server_reflection_response` → `ServerReflectionResponse { file_descriptor_protos, services,
  error }`, `descriptor_pool_from_files`, `resolve_message`, `decode_message`. P97 CONSUMES these — no
  rewrite, no fork. A parity test decoding the P96 fixture guards against divergence.
- **The gated read door ships** — `Harness::inject_proto_read` (src/detect/harness.rs, gated) mirrors
  `inject_json_read`: `Locus::ProtoBody`, `inject_as_gated(…, enforce_method_gate=false, None)`. reflect_service
  routes ALL egress through it. Do NOT use `inject_proto` (destructive) for recon.
- **Frame codec exists** — `GrpcWebAdapter::encode_text_frame` / `parse_frames` / `grpc_status_from_trailer`
  (src/protocol/grpcweb.rs) handle the `-text` wire + trailer status; reflect_service reuses them to strip
  the response frame before `decode_server_reflection_response`.
- **Adapter seams** (src/protocol/grpcweb.rs): `discover_from_surface@177` builds `GrpcWebEndpoint`
  {service, method, endpoint, content_subtype, `schema_coverage: "degraded"`, reachable}; `exercise@206`
  (destructive, unchanged); `report_capability@259` STATIC axis (import=Degraded — MUST stay); `discover`
  trait impl maps endpoints → `RecoveredOperation`; `normalize@316` (discover-gated) folds observed frames.
- **Enrichment targets** (grounded): `RecoveredOperation.inferred_schema: Option<String>`
  (src/protocol/mod.rs:208, discover-gated, JSON schema string) — populate for covered ops;
  `GrpcWebEndpoint.schema_coverage: String` (src/surface.rs:296) — lift `"degraded"`→`"supported"` on the
  RUNTIME axis for covered endpoints. `evidence_status: DiscoveryEvidence` — a single observation is never
  `Confirmed`.
- **Zero new crates this phase** — everything uses the P96 deps; Cargo.lock diff must be EMPTY.

## Build sequence

### Step 1 — `reflect_service` recon path (GRPCWEB-05, gated)
- Add `#[cfg(feature = "proto-grpcweb-reflect")] pub async fn reflect_service(&self, harness: &Harness,
  base_url: &str, service: &str) -> Option<DescriptorPool>` (or a small typed recon result carrying the
  pool + covered service names) to `GrpcWebAdapter` (near `exercise`). Logic:
  1. Build the reflection endpoint URL `{authority}/grpc.reflection.v1.ServerReflection/ServerReflectionInfo`.
  2. `grpcweb_reflect::encode_server_reflection_request(ReflectionQuery::ListServices)` then
     `FileContainingSymbol(service)`; send each via `harness.inject_proto_read(harness.owner(), url,
     "application/grpc-web-text", &[("x-grpc-web","1")], &body)`.
  3. On the response: `parse_frames` → strip the DATA frame → `decode_server_reflection_response`. If the
     `grpc-status` is UNIMPLEMENTED (12) OR the decode yields an `ErrorResponse` with UNIMPLEMENTED, retry
     against `grpc.reflection.v1alpha.ServerReflection` (v1→v1alpha fallback).
  4. Collect the extracted `file_descriptor_protos` → `descriptor_pool_from_files` → `Some(pool)`. ANY of
     {gate-denied Err, non-reflecting/empty, error status without a usable descriptor, decode miss} ⇒ `None`.
- **FORK 1 Option A honesty:** a spec-compliant grpc-web front-end returns a trailers-only non-zero
  grpc-status / no data frame ⇒ `None` (Envoy/grpcwebproxy stay Degraded). Only a grpc-go-class permissive
  wrapper yields a real pool. Do NOT add any native-h2 path.

### Step 2 — schema-aware enrichment in `normalize` (GRPCWEB-08, gated)
- The op-loop calls the trait `normalize`. Add a `#[cfg(feature = "proto-grpcweb-reflect")]` enrichment
  branch (composed with the existing `#[cfg(feature="discover")]` observe-only path so it activates ONLY
  under `discover,proto-grpcweb-reflect`): when a `DescriptorPool` covers the observed op's service/method,
  resolve the method's input/output `MessageDescriptor` and serialize its FIELD NAMES + TYPES (NEVER values)
  into a JSON `InferredSchema` string on `RecoveredOperation.inferred_schema`. Undecodable ⇒ leave `None`.
- Threading the pool: reflect_service runs during discovery enrichment (Step 3); the recovered pool(s) must
  reach `normalize`. Follow the existing discovery data-flow — carry the pool on the adapter/observation
  path the op-loop already threads (the engineer grounds the exact carrier; DO NOT invent a global). If the
  cleanest carrier is a per-endpoint pool cached on the surface/enrich pass, use that; keep it gated.

### Step 3 — capability lift on the RUNTIME axis (GRPCWEB-08)
- In the `enrich_surface`/`discover_from_surface` pass (gated `proto-grpcweb-reflect`), for each discovered
  grpc-go-class endpoint, call `reflect_service`; if it returns a pool covering the endpoint's service, set
  that `GrpcWebEndpoint.schema_coverage = "supported"` (runtime per-endpoint axis). Non-covered / reflection-
  off / non-grpc-go stay `"degraded"`.
- **STATIC axis unchanged:** `report_capability`'s `import` row STAYS `CapabilityStatus::Degraded` — do NOT
  edit it. A golden test asserts the static `import` row is never `Supported` (v15 static/runtime split).

### Step 4 — SEC-18 read-door + value redaction (gated tests)
- Confirm reflect_service works in DEFAULT read-only mode (net-controlled test: no `--allow-destructive`, the
  reflection fetch succeeds and is NOT `PolicyBlocked`).
- Value-redaction test: a decoded response carrying a planted secret/email in a FIELD reaches NONE of the
  `RecoveredOperation.inferred_schema` / evidence / logs — only NAMES + types are recorded (SEC-02 begins here).

### Step 5 — tests (net-free / net-controlled, gated `proto-grpcweb-reflect` except cfg/gate legs)
- `tests/grpcweb_reflect_recon.rs`: reflect_service against a net-controlled grpc-go-permissive fixture ⇒
  real pool + inferred_schema populated + schema_coverage=="supported"; a spec-compliant/reflection-off
  fixture ⇒ None + stays "degraded". Recon firing control (ON⇒pool; OFF/UNIMPLEMENTED-no-v1alpha/gate-denied⇒None).
  v1→v1alpha fallback. Default-read-only (not PolicyBlocked). Value-redaction.
- Parity: assert the P96 fixture still decodes identically (seed==production).
- Extend `tests/grpcweb_reflect_cfg_coverage.rs` for any new reflect symbols (nm 4/4 → N/N). Add a cfg test:
  `--features discover` (no reflect) leaves a covered endpoint `"degraded"` (prost compiled out); only
  `discover,proto-grpcweb-reflect` lifts it.
- Static-axis golden: `report_capability` `import` row stays `Degraded`.

### Step 6 — gates + verify + commit
- `cargo tree -e no-dev | sha256sum` == `a7753795…`; `git diff Cargo.lock` EMPTY; `cargo build`
  {default, proto-grpcweb-reflect, discover, discover,proto-grpcweb-reflect}; `cargo test
  --features discover,proto-grpcweb-reflect`; default `cargo test`; `bash scripts/banned-dep-gate.sh`;
  sec_regression + no_smuggle; clippy 0 new across graphs.
- Author SUMMARY.md (gate evidence + honest per-server-class statement: grpc-go=lifted, others=Degraded) +
  VERIFICATION inputs.
- `git add -A` EXCEPT `.smtc/memories/*`; commit `feat(proto-grpcweb-reflect): phase 97 — read-safe
  reflection recon + schema-aware discovery (grpc-go-class)`.

## Honesty constraints (FORK 1 Option A — non-negotiable)
- NO native-h2 client, NO 2nd egress, NO `no_smuggle` revision. Only grpc-go-class targets lift; everything
  else stays `Degraded` by construction and that is the correct, honest result — do NOT stretch coverage to
  spec-compliant grpc-web. Decoded field VALUES never leave the decoder (names + types only).
