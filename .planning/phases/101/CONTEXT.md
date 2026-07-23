---
author: architect
phase: 101
milestone: v18.0 gRPC completion
requirements: [BUILD-33, SEC-19]
---

# Phase 101 — Foundation & honesty spine

## Phase boundary

Land the feature scaffolds, cfg-gated module skeletons, and the EXTENDED safety/coverage gates for
all three v18 gRPC-completion legs **BEFORE any capability code**. Establish the byte-unchanged
default baseline + the machine-enforced send-monopoly coverage the second socket (Leg 1) needs. NO
capability behavior in this phase — every new gate is fireable before its code and passes trivially
now (no transport/import/mutation logic yet).

**In scope:** off-by-default feature declarations (`proto-grpcweb-import`, `proto-grpcweb-mutate`,
`proto-h2-reflect`, `proto-grpcweb-import-text` stub) + the direct optional `h2` dep; reserved
compiling module skeletons (`src/transport/{mod,h2grpc}.rs`, `src/detect/grpcweb_mutate.rs`,
`src/protocol/grpcweb_import.rs`); per-feature nm cfg-coverage marker sets; the source-diff
cfg-coverage guard SUITE extension; the `src/transport/**` send-monopoly coverage extension + the
`h2grpc` caller-scope scan + the `no_smuggle` NEGATIVE companion clause; the banned-dep per-graph
membership pins; the per-guard `test-bypass` firing negative controls.

**Out of scope (deferred):** the FDS import shim body (P102), the mutation strategy engine (P103),
the native-h2 feasibility spike (P104) and transport build / gated door / caller mechanism
finalization (P105), honest output rendering (P106). The caller-scope door API (`inject_h2_reflect`,
non-transport return type) is finalized in P105 — P101 ships only the structural spine that passes
trivially since only the reserved transport module references `h2grpc`.

## Decisions

- **One `tests/v18_cfg_coverage.rs`** (multi-feature, mirrors `tests/v10_cfg_coverage.rs`) carries the
  SEPARATE per-feature nm marker sets (`H2_REFLECT_MARKERS` / `IMPORT_MARKERS` / `MUTATE_MARKERS`) +
  the source-diff guard over the v18-touched always-compiled files (`src/lib.rs`,
  `src/protocol/mod.rs`, `src/detect/mod.rs`). The markers CANNOT go in `REFLECT_MARKERS` (whose
  negative control builds `--features proto-grpcweb-reflect` only, enabling none of them) — ✎RT-MAJOR-D.
- **The existing reflect/h2probe/race source-diff guards** are extended: each `NON_DEFAULT_CFGS` gains
  the three v18 cfg forms because those guards check the always-compiled files P101 edits
  (`protocol/mod.rs` → reflect; `detect/mod.rs` → h2probe + race). P101 uses NO compound `all(...)`
  cfg — all three module registrations are single-feature gates.
- **`src/lib.rs`** was not in any prior guard's `ALWAYS_COMPILED_EDITED`; the new v18 guard covers it.
- **The `h2` crate** is added as `h2 = { version = "0.4", optional = true }` in `[dependencies]`; the
  existing `[dev-dependencies]` `h2` (h2probe fixtures) is KEPT unchanged. Off-by-default ⇒ the
  default `-e no-dev` sha holds (✎RT-MINOR-F).
- **`test-bypass` controls live in NEW feature-gated files** (never always-compiled files), so no
  source-diff guard trips on them: `_transport_bypass_direct_send` (transport/mod.rs),
  `_h2grpc_abuse_control` (transport/h2grpc.rs), `_h2grpc_caller_scope_control`
  (detect/grpcweb_mutate.rs — a NON-exempt caller so the caller-scope scan fires on it).
- **The `no_smuggle` companion** for `h2grpc.rs` is a NEGATIVE ban on abuse primitives
  (`arbitrary_path` / `request_body(` / `second_rpc` / `send_trailers(`) — NOT a ban on `h2::client`
  (legit in the walled transport). Passes trivially at the stub + under Branch-B; exact P105 shape
  finalized when the transport lands (✎RT-MINOR-I).

## Canonical refs

- `.planning/ROADMAP.md` — Phase 101 success criteria (1–4).
- `.planning/REQUIREMENTS.md` — BUILD-33 (baseline), SEC-19 (spine).
- `.planning/STATE.md` — Accumulated Context (Decisions, Subsystem extension points).
- `local://v18-shared.md` — milestone invariants, feature-graph facts, gate-suite map.

## Code context (real symbols)

- `Cargo.toml` `[features]` — reflect (`proto-grpcweb-reflect` :192), `discover` (:261), `h2probe`
  (:290). New v18 block appended after h2probe.
- `src/protocol/mod.rs` — adapter module registrations (:36–53); `adapter_capability_table` (:61).
- `src/detect/mod.rs` — `grpcweb_oracle` reg (:113, `all(proto-grpcweb-reflect, discover)`).
- `src/detect/harness.rs` — `_bypass_direct_send` (:1943, the `test-bypass` precedent); `inject_proto`
  door (Leg-3 reuse); `inject_h2_reflect` read door lands P105.
- `src/protocol/grpcweb_reflect.rs` — `descriptor_pool_from_files` (Leg-2 reuse), reflection codec
  (native-h2 reuse).
- Gate suite: `tests/banned_dep_gate.rs`, `tests/sec_regression.rs`, `tests/h2desync_no_smuggle.rs`,
  `tests/{grpcweb_reflect,h2probe,race}_cfg_coverage.rs`.
