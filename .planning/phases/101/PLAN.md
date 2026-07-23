---
author: architect
phase: 101
---

# Phase 101 — Plan

Task breakdown; each task's acceptance check is a ROADMAP success criterion, verified with a real
cargo command (see VERIFICATION.md for observed output).

## T1 — Features declared (OFF by default) + `h2` optional dep  → SC1 / BUILD-33
- Add to `Cargo.toml [dependencies]`: `h2 = { version = "0.4", optional = true }`; KEEP the
  `[dev-dependencies]` `h2` unchanged.
- Add to `[features]`:
  - `proto-grpcweb-import = ["proto-grpcweb-reflect", "discover"]`
  - `proto-grpcweb-mutate = ["proto-grpcweb-reflect", "discover"]`
  - `proto-h2-reflect = ["proto-grpcweb-reflect", "dep:h2"]`
  - `proto-grpcweb-import-text = ["proto-grpcweb-import"]` (stub; NO new dep)
- **Accept:** default `cargo tree -e no-dev | sha256sum` == `a7753795…`; `git diff Cargo.lock`
  default-graph EMPTY.

## T2 — Module skeletons (cfg-gated stubs, no behavior)  → SC2
- `src/transport/mod.rs` + `src/transport/h2grpc.rs` behind `proto-h2-reflect`, OUTSIDE
  `src/detect/**`; registered in `src/lib.rs` cfg-gated. `h2grpc.rs` reserved: NO
  `h2::client`/`SendStream`/arbitrary-path/body/second-RPC tokens.
- `src/detect/grpcweb_mutate.rs` behind `proto-grpcweb-mutate`; registered in `src/detect/mod.rs`.
- `src/protocol/grpcweb_import.rs` behind `proto-grpcweb-import`; registered in `src/protocol/mod.rs`.
- Each stub carries one `pub`, non-generic, `#[inline(never)]` nm marker (`*_reserved`).
- **Accept:** default `cargo build`; `cargo build --no-default-features --features proto-h2-reflect`
  / `... proto-grpcweb-import` / `... proto-grpcweb-mutate` / combined all three — all compile.

## T3 — cfg-coverage guard SUITE extension  → SC2 / BUILD-33 / ✎RT-MAJOR-D
- New `tests/v18_cfg_coverage.rs`: SEPARATE per-feature marker sets; default rlib carries NONE; each
  feature rlib carries its OWN; default-graph sha pinned; source-diff guard over `src/lib.rs`,
  `src/protocol/mod.rs`, `src/detect/mod.rs` stripping the v18 cfg forms.
- Extend `NON_DEFAULT_CFGS` in `grpcweb_reflect_cfg_coverage.rs` (checks `protocol/mod.rs`),
  `h2probe_cfg_coverage.rs` + `race_cfg_coverage.rs` (check `detect/mod.rs`) with the exact v18 forms.
- **Accept:** v18 + reflect + h2probe + race cfg-coverage all green on default `cargo test`.

## T4 — BLOCKER-1 / SEC-19 spine  → SC3
- `tests/sec_regression.rs`: add `src/transport/**` to the send-monopoly coverage set
  (`transport_send_monopoly_…`, bans reqwest, required-file tripwire) + the caller-scope scan
  (`h2grpc_caller_scope_…`, bans bare `h2grpc` across `src/**` except {harness.rs, transport/**}).
- `tests/h2desync_no_smuggle.rs`: NEGATIVE companion clause for `src/transport/h2grpc.rs`
  (`no_abuse_primitive_in_h2grpc_transport`) banning arbitrary-path/body/second-RPC tokens.
- Each guard ships a `#[cfg(test-bypass)]` firing control (`_transport_bypass_direct_send`,
  `_h2grpc_caller_scope_control`, `_h2grpc_abuse_control`).
- **Accept:** all three pass trivially on default `cargo test`; all three FIRE under
  `--features test-bypass`.

## T5 — Banned-dep per-graph membership pins (delta-over-DEFAULT)  → SC4 / BUILD-33 / ✎RT-MAJOR-B/C
- `tests/banned_dep_gate.rs`: `proto-h2-reflect` delta over DEFAULT = the EXACT 9-crate union
  {either, fnv, h2, itertools, prost, prost-derive, prost-reflect, prost-types, tokio-util};
  `proto-grpcweb-import` (FDS) + `proto-grpcweb-mutate` add ZERO over the reflect+discover baseline;
  `PROTOBUF_BANNED` (prost out of plain discover) intact.
- **Accept:** the 3 new pins pass on default `cargo test`; no banned class in any v18 graph.

## T6 — Verify
- Default suite green; test-bypass controls fire; clippy 0 new on touched features. Author
  SUMMARY.md + VERIFICATION.md with observed output.
