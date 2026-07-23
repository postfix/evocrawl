---
author: qa
phase: 101
verdict: passed
---

# Phase 101 — Verification

Each success criterion → PASS/FAIL with the exact command + observed output. All commands run in
`/home/john/go/src/github.com/postfix/evocrawl` on 2026-07-23 (toolchain pinned; `cargo` authoritative).

## SC1 — Features declared OFF by default; default byte-unchanged  → **PASS**

Cargo.toml `[dependencies]` gained `h2 = { version = "0.4", optional = true }` (the
`[dev-dependencies]` `h2` KEPT unchanged); `[features]` gained `proto-grpcweb-import`,
`proto-grpcweb-mutate`, `proto-h2-reflect`, `proto-grpcweb-import-text` (stub).

```
$ cargo tree -e no-dev | sha256sum
a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34  -
$ git diff --stat Cargo.lock
              (empty — no default-graph change)
```
Pinned target sha `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34` HELD; the
optional off-by-default `h2` dep did NOT alter the default resolution.

## SC2 — Module skeletons compile under their features; default rlib carries none  → **PASS**

New reserved skeletons: `src/transport/{mod,h2grpc}.rs` (proto-h2-reflect, OUTSIDE `src/detect/**`,
registered in `src/lib.rs`), `src/detect/grpcweb_mutate.rs` (proto-grpcweb-mutate, registered in
`src/detect/mod.rs`), `src/protocol/grpcweb_import.rs` (proto-grpcweb-import, registered in
`src/protocol/mod.rs`). `h2grpc.rs` is a reserved stub with NO h2::client/SendStream/arbitrary-path/
body/second-RPC tokens (only in its `test-bypass` control).

```
cargo build                                                         → default bin OK
cargo build --lib --no-default-features --features proto-h2-reflect → h2-reflect OK
cargo build --lib --no-default-features --features proto-grpcweb-import → import OK
cargo build --lib --no-default-features --features proto-grpcweb-mutate → mutate OK
cargo build --lib --no-default-features --features "proto-h2-reflect proto-grpcweb-import proto-grpcweb-mutate" → combined OK
```
nm cfg-coverage (`tests/v18_cfg_coverage.rs`, 6 tests, default `cargo test`):
```
running 6 tests ...... test result: ok. 6 passed; 0 failed
```
- default rlib: 0 of {h2_reflect_transport_reserved, grpcweb_import_reserved, grpcweb_mutate_reserved};
  run_scan present (non-vacuous).
- each feature's rlib contains its OWN marker (SEPARATE per-feature sets; NOT in `REFLECT_MARKERS`).

## SC2/BUILD-33 — Whole source-diff cfg-coverage guard SUITE extended  → **PASS**

New v18 cfg forms (`proto-h2-reflect`, `proto-grpcweb-import`, `proto-grpcweb-mutate`; all
single-feature — P101 uses no compound `all(...)`) added to every relevant `NON_DEFAULT_CFGS`:
`v18_cfg_coverage.rs` (source-diff over `src/lib.rs`, `src/protocol/mod.rs`, `src/detect/mod.rs`),
plus the existing `grpcweb_reflect_cfg_coverage.rs` (checks `protocol/mod.rs`),
`h2probe_cfg_coverage.rs` + `race_cfg_coverage.rs` (check `detect/mod.rs`). `ALWAYS_COMPILED_EDITED`
of the new v18 guard = the three always-compiled files P101 touched.

```
cargo test --test v18_cfg_coverage             → 6 passed; 0 failed
cargo test --test grpcweb_reflect_cfg_coverage → 5 passed; 0 failed
cargo test --test h2probe_cfg_coverage         → 4 passed; 0 failed
cargo test --test race_cfg_coverage            → 4 passed; 0 failed
```
(A first reflect run FAILED because the import-module doc comment in the always-compiled
`protocol/mod.rs` named the reflect marker `descriptor_pool_from_files`, which survives the
reflect-only strip; reworded to avoid all reflect marker tokens — reflect now 5/5.)

## SC3 — BLOCKER-1 / SEC-19 spine (structural; passes trivially; fires under test-bypass)  → **PASS**

`tests/sec_regression.rs`:
- `transport_send_monopoly_no_direct_reqwest_in_transport` — `src/transport/**` added to the
  send-monopoly coverage set (required-file tripwire on `mod.rs`+`h2grpc.rs`; bans `reqwest`).
- `h2grpc_caller_scope_no_bare_identifier_outside_door_and_transport` — bans bare `h2grpc` across
  `src/**` except {`src/detect/harness.rs`, `src/transport/**`}.
`tests/h2desync_no_smuggle.rs`:
- `no_abuse_primitive_in_h2grpc_transport` — NEGATIVE ban on `arbitrary_path`/`request_body(`/
  `second_rpc`/`send_trailers(` in `src/transport/h2grpc.rs` (NOT a positive must-contain; NOT a ban
  on `h2::client` which is legit in the walled transport).

Default (pass trivially — no transport code):
```
cargo test --test sec_regression       → 12 passed; 0 failed  (incl. the 2 new)
cargo test --test h2desync_no_smuggle  → 2 passed; 0 failed   (incl. the new companion)
```
`test-bypass` firing controls (each MUST fire = FAILED):
```
$ cargo test --features test-bypass --test sec_regression transport_send_monopoly_...
  transport_send_monopoly_no_direct_reqwest_in_transport --- FAILED
  "send-monopoly violated — src/transport/** reaches reqwest directly ..."
$ cargo test --features test-bypass --test sec_regression h2grpc_caller_scope_...
  h2grpc_caller_scope_no_bare_identifier_outside_door_and_transport --- FAILED
  "caller-scope violated — a non-door caller names the walled `h2grpc` transport module directly ..."
$ cargo test --features test-bypass --test h2desync_no_smuggle no_abuse_primitive_in_h2grpc_transport
  no_abuse_primitive_in_h2grpc_transport --- FAILED
  "abuse primitive found in src/transport/h2grpc.rs ..."
```
All three controls FIRE (`_transport_bypass_direct_send`, `_h2grpc_caller_scope_control`,
`_h2grpc_abuse_control`) — proving each guard exists + is non-vacuous BEFORE its capability code.

## SC4 — Banned-dep per-graph membership pins (delta-over-DEFAULT)  → **PASS**

`tests/banned_dep_gate.rs` (3 new tests, default `cargo test`):
```
cargo test --test banned_dep_gate build33 → 3 passed; 0 failed
cargo test --test banned_dep_gate         → 15 passed; 0 failed
```
- `proto-h2-reflect` delta over DEFAULT = EXACTLY `{either, fnv, h2, itertools, prost, prost-derive,
  prost-reflect, prost-types, tokio-util}` (the 9-crate reflect+h2 union — ✎RT-MAJOR-B; re-derived
  via `cargo tree -e no-dev --no-default-features --features proto-h2-reflect`); no banned class; no
  aws-lc/native-tls/prost-build/protoc/tonic; `h2` present.
- `proto-grpcweb-import` (FDS) + `proto-grpcweb-mutate` add ZERO crate over the reflect+discover
  baseline (empirically empty delta).
- `PROTOBUF_BANNED`: bare `prost` stays OUT of the plain `discover` graph — asserted intact.

## Default suite green + clippy 0 new

```
$ cargo test        → 121 test binaries "test result: ok"; 0 failed across the default suite
```
Clippy on touched features:
```
$ cargo clippy --no-default-features --features "proto-h2-reflect proto-grpcweb-import proto-grpcweb-mutate"
  warning: using `contains()` instead of `iter().any()`  --> src/detect/sarif.rs:171:12   (1 warning)
$ cargo clippy --no-default-features --features "proto-grpcweb-reflect discover"   # pre-P101 baseline combo
  (same 1 warning at src/detect/sarif.rs:171)
$ git diff --stat HEAD -- src/detect/sarif.rs
  (empty — sarif.rs byte-unchanged by P101)
```
The sole warning is PRE-EXISTING in the untouched `src/detect/sarif.rs` and present under the
reflect+discover baseline the v18 features compose — **NOT introduced by P101**. clippy 0 NEW on
touched features. (Not auto-fixed: sarif.rs is outside P101's scope and byte-unchanged.)

## Gaps found

None. All four ROADMAP success criteria + BUILD-33 (baseline) + SEC-19 (spine) fully met, verified
with real cargo commands. No capability behavior introduced (as required); every new gate is fireable
before its code and passes trivially now.

## Records

```yaml
gate_result:
  phase: 101
  gate: v18-foundation-and-honesty-spine
  evaluator: qa (cargo-authoritative; SMTC LSP not consulted — cargo is authoritative for Rust)
  verdict: passed
  criteria:
    features_declared_default_byte_unchanged: pass   # sha a7753795… held; Cargo.lock default diff empty
    module_skeletons_compile_default_carries_none: pass
    cfg_coverage_guard_suite_extended: pass          # v18(6) + reflect(5) + h2probe(4) + race(4)
    blocker1_sec19_spine_fires_before_code: pass     # 3 test-bypass controls FIRE; default trivially green
    banned_dep_membership_pins_exact: pass           # h2-reflect 9-crate union; import/mutate zero-delta
  default_sha_held: y
  cargo_lock_default_empty: y
  default_test_suite: green
  clippy_new_on_touched_features: 0
  evidence_tier: structural   # cargo build/test/tree/clippy observed output
```
