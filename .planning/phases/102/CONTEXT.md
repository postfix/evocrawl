---
author: architect
phase: 102
milestone: v18.0
requirements: [IMPORT-01, IMPORT-02, IMPORT-03, IMPORT-04]
---

# Phase 102 — Leg 2: `.proto`/FileDescriptorSet import (`import` Degraded→Supported)

## Phase boundary

Ship local descriptor import so reflection-OFF gRPC-Web services are schema-decoded, lifting `import`
honestly on the RUNTIME per-endpoint axis (the STATIC §9.3 row only via a guarded decision — here
deliberately left `Degraded`, the recommended honest default). The first guaranteed-value leg; builds
directly on the P101 foundation (COMMITTED, HEAD `3f99649`).

## Canonical references

- `.planning/ROADMAP.md` — Phase 102 section (success criteria 1-4).
- `.planning/REQUIREMENTS.md` — IMPORT-01..04 (Leg 2), scope ceilings (byte-unchanged default; runtime
  axis vs static row; local file read only).
- `local://v18-shared.md` — milestone invariants + gate-suite map.
- `.planning/phases/101/SUMMARY.md` — the foundation: `proto-grpcweb-import = ["proto-grpcweb-reflect",
  "discover"]` declared, cfg-gated skeleton `src/protocol/grpcweb_import.rs`, extended gate suite.

## Code context (real symbols reused / touched)

- REUSE `src/protocol/grpcweb_reflect.rs::descriptor_pool_from_files` (:326) — the SINGLE
  `DescriptorPool::decode` chokepoint. Import extracts each `FileDescriptorProto` (field 1) from an
  FDS file via the shipped bounds-checked wire readers (`read_tag`/`read_len_payload`/`skip_field`,
  `pub(crate)`) and hands the merged set to it. NO decode logic duplicated.
- REUSE `src/protocol/grpcweb.rs::with_reflect_pools` (:298) + the `reflect_pools` carrier (:86) —
  imported pools cache alongside reflection pools so `normalize`/`synthesize`/BOLA oracle light up.
- REUSE the RUNTIME lift pattern `enrich_surface_reflect` (:409) — the new `enrich_with_imported_
  descriptors` mirrors it (lift `schema_coverage` degraded→supported ONLY for pool-covered services).
- UNTOUCHED (deliberate, IMPORT-03): `report_capability` (:575) static §9.3 rows + the golden
  `tests/discover_grpcweb.rs:289-309` never-Supported control — the static `import` row stays
  `Degraded`; the runtime axis carries the truth.
- Wire: `src/cli.rs` (Scan `--grpc-descriptor <PATH.pb>`, `Vec<PathBuf>`) + `src/main.rs` (Scan-path
  step 3e'' — local file read, pool build, adapter-carrier fold) — both fully
  `#[cfg(feature = "proto-grpcweb-import")]`-gated.

## Decisions carried in

- Runtime-only lift is the recommended honest resolution (RT-BLOCKER-A); the static-row state-thread is
  NOT warranted for a read-from-disk shim. Documented as a typed `decision` in SUMMARY.
- IMPORT-04: defer `.proto`-text (protox, +4 crates) as a cost choice; keep `proto-grpcweb-import-text`
  the reserved P101 stub. Typed `decision` + `gate_result` in SUMMARY.
