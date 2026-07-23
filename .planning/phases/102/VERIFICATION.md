---
author: qa
phase: 102
verdict: passed
---

# Phase 102 — Verification

Each success criterion → PASS/FAIL with the exact command run + observed output.

## C1 — default byte-unchanged (sha held + Cargo.lock default diff empty) — PASS

```
$ cargo tree -e no-dev | sha256sum
a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34  -
$ git diff --stat Cargo.lock
(empty)
```
Pinned HEAD sha unchanged; lockfile default graph clean.

## C2 — import feature builds + default build green — PASS

```
$ cargo build --no-default-features --features proto-grpcweb-import
   Compiling evocrawl v0.1.0 ...
    Finished `dev` profile ... 
$ cargo build
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 4.04s
```

## C3 — net-free lift test (covered lifts; uncovered does NOT; no-descriptor stays Degraded) — PASS

```
$ cargo test --no-default-features --features proto-grpcweb-import --test grpcweb_import
running 5 tests
test descriptor_pool_from_bytes_honest_none_on_empty_or_malformed ... ok
test no_descriptor_import_lifts_nothing ... ok
test descriptor_pool_from_bytes_builds_pool_for_covered_service ... ok
test uncovered_only_import_does_not_lift ... ok           # FIRING CONTROL
test import_lifts_covered_endpoint_and_populates_carrier ... ok
test result: ok. 5 passed; 0 failed; ...
```
- `import_lifts_covered_endpoint_and_populates_carrier`: `store.Store` degraded→supported AND the
  returned adapter's `normalize` yields `inferred_schema` (NAMES/TYPES only — asserts no `victim`/`secret`
  value, SEC-02). Proves IMPORT-02 (carrier populated so normalize/oracle light up).
- `uncovered_only_import_does_not_lift`: `other.Svc` STAYS degraded (firing control — uncovered-only
  import does NOT lift).
- `no_descriptor_import_lifts_nothing`: empty import → both endpoints degraded.
- FDS built in-test from prost-types `FileDescriptorSet` — NO network, NO codegen, NO live target.

## C4 — static §9.3 import row matches the documented decision (stays Degraded; golden passes) — PASS

Runtime-only lift chosen (recommended honest default). `report_capability` UNTOUCHED.

```
$ cargo test --no-default-features --features proto-grpcweb-import --test discover_grpcweb \
    grpcweb_report_capability_static_rows_unchanged
running 1 test
test grpcweb_report_capability_static_rows_unchanged ... ok
```
The golden control asserts static `import == Degraded` and NEVER `Supported` — still passes.

## C5 — nm cfg-coverage (import symbols gated + in the v18 import marker set; default carries none) — PASS

```
$ cargo test --test v18_cfg_coverage
running 6 tests
test no_always_compiled_source_diff_under_v18_cfg ... ok
test cargo_tree_default_graph_byte_unchanged ... ok
test default_rlib_has_no_v18_only_symbols ... ok
test negative_control_import_rlib_contains_its_symbols ... ok
test negative_control_h2_reflect_rlib_contains_its_symbols ... ok
test negative_control_mutate_rlib_contains_its_symbols ... ok
test result: ok. 6 passed; 0 failed; ...
```
`IMPORT_MARKERS = ["descriptor_pool_from_bytes"]`: present in the import rlib, absent from default.
`ALWAYS_COMPILED_EDITED` extended with `src/main.rs` + `src/cli.rs`; source-diff guard proves every
P102 edit to an always-compiled file is purely `#[cfg(feature="proto-grpcweb-import")]`-gated (no
non-cfg line changed vs HEAD).

## C6 — banned-dep pin exact (import FDS zero-delta over reflect+discover) — PASS

```
$ cargo test --test banned_dep_gate
test build33_proto_grpcweb_import_graph_adds_zero_over_reflect_discover ... ok
test result: ok. 15 passed; 0 failed; ...
```
`proto-grpcweb-import` (FDS) adds ZERO crate over the `proto-grpcweb-reflect,discover` baseline; no
banned class. `proto-grpcweb-import-text` pin unchanged (not shipped — see C7).

## C7 — IMPORT-04 fork recorded as a typed decision/gate_result — PASS

See SUMMARY.md `## Records`: `.proto`-text DEFERRED as a documented +4-crate cost choice (protox exists
and is clean — NEVER "no clean parser exists"). `proto-grpcweb-import-text` left the reserved P101 stub.

## C8 — clippy 0 new on touched features; gate suite passes — PASS

```
$ cargo clippy --no-default-features --features proto-grpcweb-import
warning: using `contains()` ... --> src/detect/sarif.rs:171:12   (PRE-EXISTING, untouched file)
warning: `evocrawl` (lib) generated 1 warning
```
The sole warning is the pre-existing `src/detect/sarif.rs:171` (P101-documented, present under the
reflect+discover baseline). ZERO new on any P102-touched file.

Gate suite (default `cargo test`) — all green:
```
sec_regression        12 passed  (transport/protocol send-monopoly, h2grpc caller-scope)
grpcweb_reflect_cfg_coverage  5 passed
h2probe_cfg_coverage   4 passed
race_cfg_coverage      4 passed
h2desync_no_smuggle    2 passed
grpcweb_oracle/correlate/reflect_output  regression green under the import build
```

## Verdict: passed

All 8 checks PASS. Runtime axis lifts for descriptor-covered services; static §9.3 row honestly stays
`Degraded`; firing control proves an uncovered-only import does not lift; `.proto`-text deferred with a
typed record. Default binary byte-unchanged.
