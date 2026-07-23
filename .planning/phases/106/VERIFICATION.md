---
author: architect
phase: 106
verdict: passed
---

# Phase 106 — Verification

Each criterion → PASS/FAIL with the exact command + observed output. All net-free.

## Criterion 1 — OUT-20 honest output (round-trip) — PASS

Wired the mutate runtime axis into the report (`ScanReport.grpcweb_mutate_status` +
`write_ndjson` block + `evocrawl/grpcweb_mutate_status` SARIF PropertyBag; `main.rs` populates it).

```
$ cargo test --no-default-features --features proto-grpcweb-mutate --test grpcweb_v18_output
running 5 tests
test mutation_finding_classes_and_cwes_round_trip ... ok
test native_h2_reflect_transport_axis_round_trips ... ok
test static_grpcweb_rows_render_in_all_formats ... ok
test mutate_runtime_status_axis_round_trips ... ok
test output_is_deterministic ... ok
test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
```

- `static_grpcweb_rows_render_in_all_formats`: discover/import/execute/mutate ALL present in
  JSON+NDJSON+SARIF (`evocrawl/adapter_capabilities`).
- `mutation_finding_classes_and_cwes_round_trip`: `grpcweb-mutate-{sqli,ssti,mass-assignment,
  robustness}` + CWE-89/1336/915/20 render in all three; `CWE-840` / `"cwe":840` in NONE.
- `mutate_runtime_status_axis_round_trips`: `supported`/`not_observed`/`degraded`/`policy_blocked`
  all render (JSON+NDJSON+SARIF `evocrawl/grpcweb_mutate_status`, 4 rows) — no silent omission.
- `native_h2_reflect_transport_axis_round_trips`: `native-h2` + `grpc-web-text` render; a `degraded`
  endpoint records NO `reflect_transport` (skip-if-empty, no false lift).
- `output_is_deterministic`: serialize-twice byte-identical (JSON/NDJSON/SARIF) + no cross-build drift.

## Criterion 2 — SEC-19 final (spine + determinism) — PASS

**Firing controls FIRE under `--features test-bypass` (FAILED-as-designed):**
```
$ cargo test --features test-bypass --test sec_regression
test transport_send_monopoly_no_direct_reqwest_in_transport ... FAILED
test review03_send_monopoly_no_direct_reqwest_in_detect ... FAILED
test h2grpc_caller_scope_no_bare_identifier_outside_door_and_transport ... FAILED
  caller-scope violated — a non-door caller names the walled `h2grpc` transport module directly ...
  src/detect/grpcweb_mutate.rs:1075: `let _walled = "h2grpc";`
test result: FAILED. 5 passed; 7 failed  (also evo/protocol/race/rapid_reset controls fire)

$ cargo test --features test-bypass --test h2desync_no_smuggle
test no_abuse_primitive_in_h2grpc_transport ... FAILED
test no_smuggling_prefix_in_detect ... FAILED
test result: FAILED. 0 passed; 2 failed
```
All new-door / per-family controls fire: `_transport_bypass_direct_send` (src/transport/**
send-monopoly), `_h2grpc_caller_scope_control` (bare-`h2grpc` scan), `_h2grpc_abuse_control`
(no_smuggle companion), the `review03` detect scan (covers grpcweb_mutate.rs).

Under DEFAULT `cargo test` the same gates PASS (controls counted as controls, not violations):
`sec_regression` 12/12, `h2desync_no_smuggle` 2/2.

**SEC-02 hygiene — PASS:**
```
$ cargo test --lib --no-default-features --features proto-grpcweb-mutate
test detect::grpcweb_mutate::tests::sec02_injection_finding_never_carries_decoded_response_value ... ok
test result: ok. 169 passed; 0 failed
```

**Determinism suite (net-free, same seed ⇒ same output) — PASS:**
```
$ cargo test --no-default-features --features proto-grpcweb-mutate --test grpcweb_mutate
test plan_is_deterministic_same_seed_same_frames ... ok            # seeded mutation frames
test result: ok. 10 passed; 0 failed

$ cargo test --no-default-features --features discover,proto-grpcweb-reflect --test grpcweb_reflect_recon
test reflection_recon_encode_is_deterministic ... ok               # reflection recon (NEW)
test p96_fixture_decodes_identically_seed_is_production ... ok
test result: ok. 12 passed; 0 failed
```
(+ `grpcweb_v18_output::output_is_deterministic` over the full v18 report.)

## Criterion 3 — BUILD-33 final (byte-unchanged + gates) — PASS

```
$ cargo tree -e no-dev | sha256sum
a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34  -
$ git diff --stat Cargo.lock Cargo.toml
(empty — no dep change)
```
```
$ cargo test --test v18_cfg_coverage --test banned_dep_gate --test sec_regression --test h2desync_no_smuggle
banned_dep_gate ....... 15 passed; 0 failed
h2desync_no_smuggle ... 2 passed; 0 failed
sec_regression ........ 12 passed; 0 failed
v18_cfg_coverage ...... 6 passed; 0 failed
  (no_always_compiled_source_diff_under_v18_cfg ok; cargo_tree_default_graph_byte_unchanged ok;
   default_rlib_has_no_v18_only_symbols ok; negative_control_{h2_reflect,import,mutate}_rlib ok)
```
`banned_dep_gate` includes the proto-h2-reflect 9-crate union pin, import/mutate zero-delta, and
`PROTOBUF_BANNED` for non-reflect graphs. **clippy 0 new:** the only warnings under default / each
feature are the PRE-EXISTING baselines `src/detect/sarif.rs:171` (manual_contains) and
`src/protocol/grpcweb.rs:786` (struct-update) — both outside this phase's diff.

## Criterion 4 — BUILD-34 (musl static-PIE release + docs) — PASS

musl target `x86_64-unknown-linux-musl` is installed locally ⇒ REAL builds (not a substitution).
```
$ cargo build --release --target x86_64-unknown-linux-musl                                  # default
    Finished `release` profile [optimized]
$ ldd  target/x86_64-unknown-linux-musl/release/evocrawl   ->  statically linked
$ file target/x86_64-unknown-linux-musl/release/evocrawl   ->  ELF 64-bit LSB pie executable, static-pie linked

$ for f in proto-grpcweb-import proto-grpcweb-mutate proto-h2-reflect; \
    do cargo build --release --target x86_64-unknown-linux-musl --features $f; done
  proto-grpcweb-import  -> Finished
  proto-grpcweb-mutate  -> Finished
  proto-h2-reflect      -> Finished
$ ldd  target/.../release/evocrawl   (proto-h2-reflect) ->  statically linked
$ file ...                                              ->  ELF 64-bit LSB pie executable (static-pie)
```
musl static-PIE reports `statically linked` via ldd — that IS the pass condition. Reproducible-hash
leg carried CI-only (v4–v17 caveat), not blocking.

**Docs refreshed:**
- `README.md` — new "### gRPC completion — import, mutation & native-h2 reflection (v18 …)" section:
  the three legs, the native-h2 SECOND-SOCKET disclosure (second physical egress via the gated
  `inject_h2_reflect` door, machine-enforced by send-monopoly + caller-scope + no_smuggle), the
  honest OUT-20 output axes, and a scope/consent/RoE blockquote for the destructive mutation family
  (`--allow-destructive`; `PolicyBlocked` default; SEC-02). Feature-flag code block gains the v17/v18
  gRPC features.
- `docs/ARCHITECTURE.md` — new "## v18.0 — gRPC completion" section (three legs, the second-socket
  walled transport + gated door + 3 machine gates, the honest output axes, byte-unchanged) + three
  v18 rows in the Feature-flags table.

## Full default suite — PASS

```
$ cargo test        (full default)   -> exit 0; every binary "test result: ok"; lib 159 passed, 0 failed
```

## Verdict: passed
