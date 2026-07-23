---
phase: 97
title: Reflection client + schema recovery (read-safe recon) — grpc-go-class only [FORK 1 = Option A]
requirements: [GRPCWEB-05, GRPCWEB-06, GRPCWEB-07, GRPCWEB-08, SEC-18]
status: complete
verdict: passed
---

# Phase 97 — SUMMARY

## What shipped (FORK 1 Option A — grpc-go-class only, no 2nd egress, no_smuggle intact)

- **`GrpcWebAdapter::reflect_service` (GRPCWEB-05, gated `proto-grpcweb-reflect`)** —
  `src/protocol/grpcweb.rs`. The PRODUCTION read-safe reflection recon path:
  `file_containing_symbol <service>` → `ServerReflectionRequest` framed as base64 grpc-web-text via
  the P96 seed (`grpcweb_reflect::encode_server_reflection_request`) → sent through the EXISTING
  gated read door `Harness::inject_proto_read` (gate 2 skipped, gates 1/3/4/5 + the sole `send()`
  kept — NO new client, NO 2nd egress). Reads the `grpc-status` from the body TRAILER frame OR the
  retained `grpc-status` header (trailers-only), strips the DATA frame via `parse_frames`, decodes
  with the P96 seed, and builds a NO-codegen `DescriptorPool`. **v1→v1alpha fallback on
  UNIMPLEMENTED** (grpc-status 12 / `ErrorResponse` code 12). Returns `Option<DescriptorPool>`;
  `None` on gate-deny / transport error / non-reflecting / spec-compliant wall / non-grpc-go /
  decode-miss — the honest fail-safe, NEVER a fabricated descriptor.
- **`GrpcWebAdapter::enrich_surface_reflect` (GRPCWEB-08, gated)** — the RUNTIME per-endpoint lift.
  For each discovered gRPC-Web endpoint, drives `reflect_service`; when a `DescriptorPool` covers the
  endpoint's service, lifts `GrpcWebEndpoint.schema_coverage` `degraded → supported` and caches the
  pool. Non-covered / reflection-off / non-grpc-go endpoints stay `degraded` **by construction**.
  Wired into the scan pre-scan (`src/main.rs`, step 3e', gated) after the P62 sync `enrich_surface`.
- **Schema-aware `normalize` (GRPCWEB-08, gated `discover,proto-grpcweb-reflect`)** — the trait
  `normalize` (the op-loop seam) enriches each recovered op's `inferred_schema` with the method I/O
  field **NAMES + TYPES** decoded from the cached pools (`grpcweb_reflect::method_io_schema`). Without
  `proto-grpcweb-reflect` this is the unchanged P89 observe-only path. The pool carrier is the
  adapter itself (`GrpcWebAdapter::with_reflect_pools`) — the sanctioned data-flow carrier, NOT a
  global; the field is gated `all(proto-grpcweb-reflect, discover)`.
- **P96 seed = production codec (GRPCWEB-06/07)** — `reflect_service` consumes the P96
  `decode_server_reflection_response` / `descriptor_pool_from_files` / `resolve_message` /
  `decode_message` unchanged. `src/protocol/grpcweb_reflect.rs` gains ONLY the additive
  `ReflectedService` carrier + `method_io_schema` (descriptor-derived field names+types; SEC-02
  value-free by construction) + `kind_label`.
- **SEC-02 value redaction begins here** — `method_io_schema` reads the DESCRIPTOR only, never a
  message body, so no decoded value can enter `inferred_schema`/evidence/logs. Proven by a
  value-redaction test with a planted secret.

## Invariants preserved (Hoare Q)
- **ONE gated door:** reflection egress = the EXISTING `inject_proto_read` ONLY. NO `inject_proto`
  for recon, NO new client, NO 2nd egress, NO `no_smuggle` revision. `sec_regression` + no_smuggle
  green; the `test-bypass` firing controls still FIRE (incl. the reflect door's `_inject_proto_read_bypass`).
- **Byte-unchanged default:** default `cargo tree -e no-dev | sha256sum` unchanged; `Cargo.lock`
  diff EMPTY (zero new deps). `grpcweb.rs` is `proto-grpcweb`-gated (absent from default); `main.rs`'s
  addition is a `proto-grpcweb-reflect`-gated block.
- **Static vs runtime axis:** the STATIC `report_capability` `import` row STAYS `Degraded` (untouched);
  only the RUNTIME per-endpoint `schema_coverage` lifts. A golden test pins the static row.
- **Feature gating:** every reflect symbol `#[cfg(feature="proto-grpcweb-reflect")]`; enrichment
  activates ONLY under `discover,proto-grpcweb-reflect`; a plain `--features discover` build compiles
  prost out and gets NO lift (cfg-symbol proof).

## Gate evidence

### SC4 — byte-unchanged default (the HARD gate) → **PASS**
- `cargo tree -e no-dev | sha256sum` == `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34` (unchanged).
- `git diff Cargo.lock` == EMPTY (no new deps this phase).
- `tests/grpcweb_reflect_cfg_coverage.rs` — **5 passed / 0 failed**: nm cfg-coverage extended to the
  new reflect symbols (markers now include `reflect_service`, `enrich_surface_reflect`,
  `method_io_schema` — 7/7); default rlib has NONE; the `--features proto-grpcweb-reflect` rlib has
  ALL (negative control non-vacuous); NEW `discover_only_build_has_no_reflect_lift_symbols` proves a
  plain `--features discover` rlib carries NONE of the lift symbols (prost compiled out ⇒ no lift);
  default-graph sha256 pin + no-always-compiled-source-diff guard (harness.rs/protocol/mod.rs) PASS.
- `bash scripts/banned-dep-gate.sh` → **exit 0** (reflect clause OK; synthetic control FIRES on
  prost-build/tonic/aws-lc-sys, clean on prost family; prost stays OUT of plain `discover`).

### SC1 — GRPCWEB-05 production reflect_service (gated) → **PASS**
`tests/grpcweb_reflect_recon.rs` (net-controlled, in-process `FixtureServer`):
- `reflect_service_viable_against_grpc_go` — grpc-go permissive wrapper ⇒ real pool resolving `echo.EchoService`.
- `reflect_service_envoy_wall_is_none` — Envoy trailers-only grpc-status:12 on v1 AND v1alpha ⇒ `None`.
- `reflect_service_grpcwebproxy_wall_is_none` — framed non-zero status, no data frame ⇒ `None`.
- `reflect_service_v1_to_v1alpha_fallback` — v1 UNIMPLEMENTED ⇒ retry v1alpha ⇒ real pool.
- `recon_firing_control_never_fabricates` — ON⇒pool; UNIMPLEMENTED-no-v1alpha⇒None; reflection-off⇒None; gate-deny (out-of-scope)⇒None.
- `reflect_service_works_in_default_read_only_mode` (SEC-18) — succeeds with `allow_destructive=false` (NOT PolicyBlocked).

### SC2 — GRPCWEB-06/07 seed==production parity → **PASS**
- `p96_fixture_decodes_identically_seed_is_production` — the P96 echo fixture decodes identically; the seed IS the production codec (no fork).
- `tests/grpcweb_reflect_transport.rs` (P96) still **6 passed / 0 failed** (no regression).

### SC3 — GRPCWEB-08 schema-aware discovery (runtime axis) → **PASS**
- `schema_aware_discovery_lifts_covered_grpc_go_endpoint` — `enrich_surface_reflect` lifts the covered
  endpoint `degraded → supported`; `normalize` then populates `inferred_schema` with field NAMES+TYPES
  (`message`/`reply`/`string`).
- `spec_compliant_reflection_off_endpoint_stays_degraded` — reflection-off endpoint stays `degraded`.
- `static_import_row_stays_degraded_under_reflect` — the STATIC `import` row stays `Degraded`.
- cfg proof (`discover_only_build_has_no_reflect_lift_symbols`) — `--features discover` alone leaves a covered endpoint `degraded`.

### SC4 / SEC-02 — value redaction → **PASS**
- `decoded_field_value_never_enters_inferred_schema` — a planted secret IS decodable from the message
  body (control non-vacuous) yet appears in NONE of `inferred_schema` / evidence — only NAMES+TYPES.

### Builds / tests / clippy
- `cargo build` green for {default, `--features proto-grpcweb-reflect`, `--features discover`,
  `--features discover,proto-grpcweb-reflect`} — all 4 warning-clean.
- `cargo test --features discover,proto-grpcweb-reflect` → **645 passed / 0 failed** (post-commit;
  see commit-ordering note). `tests/grpcweb_reflect_recon.rs` = **11/0**.
- default `cargo test` → **388 passed / 0 failed** (post-commit).
- `sec_regression` (no test-bypass) **14/0**; `h2desync_no_smuggle` **1/0**. Under `--features
  test-bypass` the send-monopoly scans FIRE on the planted bypasses (incl. `_inject_proto_read_bypass`).
- clippy: forced re-lint of the 3 P97 files (`grpcweb.rs`, `grpcweb_reflect.rs`, `main.rs`) is
  warning-clean; the sole residual `sarif.rs:171` is the pre-existing HEAD baseline — **0 new**.

### Commit-ordering artifact (identical to P91/P96)
PRE-COMMIT, the UNGATED `h2probe_cfg_coverage` / `race_cfg_coverage` `no_always_compiled_source_diff`
guards strip ONLY their OWN feature's `#[cfg]` regions from `src/main.rs` and diff vs `HEAD`. The P97
`#[cfg(feature="proto-grpcweb-reflect")]` block added to `main.rs` is absent at the pre-commit `HEAD`
and is not stripped by those guards, so both failed PRE-COMMIT (386+2 / 643+2). Their load-bearing
proofs (nm cfg-coverage + default-sha) passed throughout; only the HEAD-diff leg was the artifact —
CONFIRMED resolved post-commit (default 388/0, reflect 645/0).

## GRPCWEB-05 per-server-class honesty (FORK 1 Option A)

```yaml
gate_result:
  gate: GRPCWEB-05-schema-lift
  fork: FORK-1
  option: A
  evaluator: Phase97Runner
  phase: 97
  verdict: passed
  net_free: true
  per_server_class:
    - class: grpc-go native grpc-web (permissive single-frame reflection)
      result: lifted
      schema_coverage: supported
      basis: net-controlled
      evidence: >
        reflect_service recovers a real FileDescriptorSet through the gated inject_proto_read door,
        builds a NO-codegen DescriptorPool, lifts schema_coverage degraded→supported, and normalize
        populates inferred_schema with method I/O field NAMES+TYPES. v1→v1alpha fallback verified.
    - class: Envoy grpc-web filter (spec-compliant, unary + server-streaming only)
      result: degraded
      schema_coverage: degraded
      basis: net-controlled
      evidence: >
        Bidi ServerReflectionInfo is not invocable; trailers-only grpc-status:12 on v1 AND v1alpha ⇒
        reflect_service returns None ⇒ schema_coverage stays degraded. Honest, not a gap.
    - class: grpcwebproxy / traefik (spec-compliant)
      result: degraded
      schema_coverage: degraded
      basis: net-controlled
      evidence: >
        Framed non-zero grpc-status (INTERNAL) with no data frame ⇒ None ⇒ stays degraded.
    - class: reflection-off / non-grpc-go
      result: degraded
      schema_coverage: degraded
      basis: net-controlled
      evidence: >
        Non-base64/HTML error body ⇒ None ⇒ stays degraded. Recon never fabricates a descriptor.
  consequence: >
    Schema recovery + capability lift proceed ONLY for grpc-go-class permissive reflection targets;
    Envoy/grpcwebproxy/traefik-fronted and reflection-off targets stay Degraded BY CONSTRUCTION — the
    correct, honest result under the co-driver-ratified FORK 1 Option A. NO native-h2 client, NO 2nd
    egress, no_smuggle intact.
```

## Non-goals confirmed absent
- No `synthesize`/`execute` override (the observe/recon ceiling holds), no BOLA/IDOR oracle, no
  destructive exercise, no `correlate` change (still honestly empty), no GRPCWEB-04 rewrite, no
  `tests/discover_grpcweb.rs` edit, NO native-h2 client (FORK 1 Option B deferred post-v17).

## Overall verdict: **passed**
All SC1–SC4 gates green (byte-unchanged HARD gate PASS; reflect_service + firing control + v1→v1alpha
+ default-read-only + value-redaction + schema-lift + static-row-unchanged + discover-only-degraded +
P96-parity tests all pass; banned-dep + sec_regression + no_smuggle + nm cfg-coverage PASS; clippy 0
new). grpc-go-class targets lift to `supported`; every other class stays `Degraded` by construction.
