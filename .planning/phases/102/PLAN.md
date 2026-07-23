---
author: architect
phase: 102
---

# Phase 102 — Plan

## Task breakdown (each maps to a success criterion / acceptance check)

### T1 — IMPORT-01: FDS decode shim (reuse the decode chokepoint)
- `src/protocol/grpcweb_import.rs`: replace the reserved stub with `descriptor_pool_from_bytes(&[Vec<u8>])
  -> Option<DescriptorPool>` + a private `extract_file_descriptor_protos` that pulls each
  `FileDescriptorProto` (field 1) from an FDS buffer via the shipped `grpcweb_reflect` wire readers, then
  calls `grpcweb_reflect::descriptor_pool_from_files` (NO duplicate `DescriptorPool::decode`).
- **Accept:** valid FDS → pool covering the service; empty/malformed → `None` (panic-free). Zero new
  crate; zero codegen; no egress (local read happens in `main`).

### T2 — IMPORT-01: CLI flag
- `src/cli.rs`: add repeatable `#[arg(long = "grpc-descriptor")] grpc_descriptor: Vec<PathBuf>` on Scan,
  `#[cfg(feature = "proto-grpcweb-import")]`.
- **Accept:** flag parses under the import build; absent from default (gated).

### T3 — IMPORT-02: adapter carrier + runtime lift
- `src/protocol/grpcweb.rs`: `enrich_with_imported_descriptors(mut self, &mut AttackSurface, &[Vec<u8>])
  -> Self` — build pool, lift `schema_coverage` degraded→supported ONLY for covered services, cache
  covered pools into `reflect_pools`.
- `src/main.rs`: Scan step 3e'' (gated) — read `--grpc-descriptor` files (fail-fast on IO error),
  shadow `grpcweb_reflect_adapter` with the import-folded adapter so the BOLA oracle + `normalize` +
  `correlate` consume the imported pools.
- **Accept:** covered endpoint lifts; the returned adapter's `normalize` yields `inferred_schema`
  (NAMES/TYPES only, SEC-02).

### T4 — IMPORT-03 / RT-BLOCKER-A: honest ceiling + firing controls
- Runtime-only lift; `report_capability` + golden control UNTOUCHED (static `import` stays `Degraded`).
- Net-free firing controls: uncovered-only import does NOT lift; no-descriptor lifts nothing.
- **Accept:** `tests/grpcweb_import.rs` green; `discover_grpcweb.rs:289-309` still passes.

### T5 — gates
- `tests/v18_cfg_coverage.rs`: `IMPORT_MARKERS = ["descriptor_pool_from_bytes"]`; add `src/main.rs` +
  `src/cli.rs` to `ALWAYS_COMPILED_EDITED` (import cfg already in `NON_DEFAULT_CFGS`).
- **Accept:** default sha `a7753795…` held; Cargo.lock default diff empty; nm default-absent + import
  rlib carries its marker; banned-dep import zero-delta; source-diff guard green; clippy 0 new.

### T6 — IMPORT-04 fork
- Defer `.proto`-text; emit typed `decision` + `gate_result`. Leave `proto-grpcweb-import-text` stub.

## Non-goals
- No static §9.3 row lift (not warranted). No protox / `.proto`-text this phase. No new egress.
