---
author: architect
phase: 102
verdict: passed
---

# Phase 102 — Summary

**Leg 2 shipped: local `.proto`/FileDescriptorSet descriptor import.** `--grpc-descriptor <PATH.pb>`
reads local FDS file(s) → a cached `DescriptorPool` (reusing the shipped `DescriptorPool::decode`
chokepoint, zero new crate, zero codegen, NO egress) → folds into the adapter's reflect-pool carrier,
lifting the RUNTIME per-endpoint `schema_coverage` `degraded`→`supported` ONLY for descriptor-covered
services. The STATIC §9.3 `import` row honestly STAYS `Degraded` (the recommended runtime-only lift);
`.proto`-text import is DEFERRED as a documented cost choice. Default single-static-musl binary
byte-unchanged (sha `a7753795…` held; Cargo.lock default diff empty).

## What was built

1. **FDS decode shim** — `src/protocol/grpcweb_import.rs`: `descriptor_pool_from_bytes(&[Vec<u8>]) ->
   Option<DescriptorPool>` extracts each `FileDescriptorProto` (field 1) from every FDS buffer via the
   shipped bounds-checked `grpcweb_reflect` wire readers (`read_tag`/`read_len_payload`/`skip_field`),
   merges them, and hands the set to `grpcweb_reflect::descriptor_pool_from_files` — the SINGLE
   `DescriptorPool::decode` chokepoint, NEVER duplicated. Multiple files merge into one pool; empty /
   malformed / unresolvable ⇒ `None` (honest, panic-free).
2. **Runtime lift + carrier fold (IMPORT-02)** — `src/protocol/grpcweb.rs::enrich_with_imported_
   descriptors` mirrors `enrich_surface_reflect`: lifts `schema_coverage` degraded→supported ONLY for
   pool-covered services and caches covered pools into `reflect_pools`, so `normalize`/`synthesize`/the
   v17 BOLA oracle/`correlate` light up for **reflection-OFF** targets.
3. **CLI + Scan wiring** — `src/cli.rs`: repeatable `--grpc-descriptor` (`Vec<PathBuf>`) on Scan.
   `src/main.rs`: Scan step 3e'' reads the file(s) (fail-fast on IO error) and shadows
   `grpcweb_reflect_adapter` with the import-folded adapter so downstream oracle/normalize consume the
   imported pools. Both fully `#[cfg(feature = "proto-grpcweb-import")]`-gated.
4. **Static row honest ceiling (IMPORT-03)** — `report_capability` + golden `discover_grpcweb.rs:289-309`
   UNTOUCHED; static `import` stays `Degraded`. FIRING control (`uncovered_only_import_does_not_lift`)
   proves an uncovered-only import does NOT lift.
5. **Gates** — `tests/v18_cfg_coverage.rs`: `IMPORT_MARKERS = ["descriptor_pool_from_bytes"]`; added
   `src/main.rs` + `src/cli.rs` to `ALWAYS_COMPILED_EDITED` (source-diff guard now proves the P102
   always-compiled edits are purely gated). New net-free test `tests/grpcweb_import.rs` (5 tests).

## Files touched

Modified: `src/protocol/grpcweb_import.rs`, `src/protocol/grpcweb.rs`, `src/cli.rs`, `src/main.rs`,
`tests/v18_cfg_coverage.rs`.
New: `tests/grpcweb_import.rs`.
UNTOUCHED (deliberate): `src/protocol/mod.rs` capability table, `report_capability`,
`tests/discover_grpcweb.rs`, `Cargo.toml` (import adds zero dep; `proto-grpcweb-import-text` stub kept).

## Key decisions

- **Runtime-only lift (RT-BLOCKER-A).** Chose to lift ONLY the runtime per-endpoint axis and leave the
  static §9.3 `import` row `Degraded`. A read-from-disk shim does not warrant the source-diff-guarded
  `adapter_capability_table` state-thread + golden-control rewrite; the runtime axis carries the truth
  and the stateless static claim stays honest.
- **`main.rs`/`cli.rs` under the source-diff guard.** Added both to `ALWAYS_COMPILED_EDITED` so the guard
  machine-proves the byte-unchanged default (every P102 always-compiled edit is inside a
  `proto-grpcweb-import` region). The reflect block is left UNTOUCHED (import folds via a gated `let`
  shadow), so stripping import regions yields the HEAD source exactly.
- **IMPORT-04 fork → DEFER `.proto`-text.** FDS import is sufficient for the floor; `.proto`-text
  (protox, +4 pure-Rust crates) is a scope/cost deferral, NOT a capability gap.

## Gate results

- default_sha_held: **y** (`a7753795…`); cargo_lock_default_empty: **y**.
- import feature build + default build: **green**.
- grpcweb_import (net-free lift + firing controls): **5/5 pass**.
- v18_cfg_coverage: **6/6** (import marker present in import rlib, absent from default; source-diff green).
- banned_dep_gate: **15/15** (import FDS zero-delta over reflect+discover).
- discover_grpcweb golden static-row control: **pass** (static import stays Degraded).
- sec_regression / no_smuggle / sibling cfg-coverage guards: **all green**.
- clippy 0 new on touched features: **y** (sole warning pre-existing in untouched `src/detect/sarif.rs`).

Full observed output in VERIFICATION.md.

## Records

```yaml
decision:
  id: IMPORT-03-static-row
  phase: 102
  fork: "lift the STATIC §9.3 import row vs runtime-only lift"
  choice: "runtime-only lift (static import row stays Degraded)"
  evaluator: architect
  rationale: >
    RT-BLOCKER-A: report_capability is stateless + a golden control bans import != Supported. A
    read-from-disk FDS shim does not warrant the deliberate source-diff-guarded adapter_capability_table
    state-thread + golden-control rewrite. The runtime per-endpoint schema_coverage axis carries the
    honest lift (degraded→supported for covered services); the static claim stays its honest ceiling.
  verdict: resolved
```

```yaml
decision:
  id: IMPORT-04-proto-text
  phase: 102
  fork: "ship .proto source-text import (protox) now vs defer"
  choice: "DEFER .proto-text; ship FDS/.pb import only"
  evaluator: architect
  rationale: >
    FDS/.pb import (protoc --descriptor_set_out / buf build -o) satisfies the IMPORT floor with ZERO new
    crate. protox 0.9.1 is a clean, pure-Rust, banned-class-clean runtime .proto parser (a real, clean
    parser EXISTS) — but adds +4 crates (protox, protox-parse, miette, logos) to a gated graph. That is
    a scope/cost deferral, NOT "no clean parser exists". The reserved proto-grpcweb-import-text P101 stub
    is kept for a future opt-in sub-feature; the banned-dep import-text pin is unchanged (nothing shipped).
  verdict: resolved
  deferred_to: "future milestone (opt-in proto-grpcweb-import-text sub-feature)"
```

```yaml
gate_result:
  id: IMPORT-04-fork
  phase: 102
  requirement: IMPORT-04
  two_outcome: "shipped-and-proven | recorded-as-deferred"
  outcome: recorded-as-deferred
  shipped: false
  reason: "FDS import sufficient; .proto-text = +4 pinned pure-Rust crates (documented cost choice)"
  banned_dep_impact: "none (proto-grpcweb-import-text stub unchanged; no protox/protox-parse/miette/logos added)"
  evaluator: architect
  verdict: pass
```

## Handoff to P103+

- P103 (Leg 3 mutation): the `with_reflect_pools` carrier now accepts BOTH reflection- and
  import-recovered pools (`enrich_with_imported_descriptors`). Net-free mutation oracle fixtures MAY
  consume the P102 import carrier (RT-MINOR-G) — build an in-test `FileDescriptorSet` (see
  `tests/grpcweb_import.rs::store_file_descriptor_set`) and feed `descriptor_pool_from_bytes`.
- The static §9.3 `mutate` row lift (if ever pursued) uses the SAME deliberate golden-rewritten
  state-thread P102 deliberately declined for `import`.
