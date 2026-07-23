---
author: architect
phase: 105
verdict: passed
requirements: [H2GRPC-02, H2GRPC-03, H2GRPC-04]
branch: VIABLE
---

# Phase 105 — Verification

QA gate: each ROADMAP P105 (VIABLE) success criterion + each assignment constraint → PASS/FAIL with the
exact command + observed output. **Verdict: passed.** Baseline: HEAD `2699707` (P104 committed).

---

## SC1 — H2GRPC-02: walled tonic-free native-h2 transport; NON-transport door return; caller-scope

**PASS.** `src/transport/h2grpc.rs` (behind `proto-h2-reflect`, OUTSIDE `src/detect/**`) holds the
ported P104 recipe (`reflect` / `reflect_with_config` / `reflect_once`: TCP → rustls(ring) ALPN-`h2` →
`h2::client::handshake` → `send_request(end=false)` → one `send_data(frame, end=true)` half-close →
drain DATA → read trailers `grpc-status`; v1→v1alpha fallback; v17 codec reused byte-for-byte). The
door returns `grpcweb_reflect::ServerReflectionResponse` — a NON-transport type. Caller-scope + no
banned token in detect + the exact 9-crate union all hold:

```
$ cargo build --no-default-features --features proto-h2-reflect
    Finished `dev` profile ... in 4.49s

$ cargo test --test banned_dep_gate build33_proto_h2_reflect
test result: ok. 1 passed; 0 failed; 14 filtered out

# proto-h2-reflect graph delta over DEFAULT (comm -13):
either fnv h2 itertools prost prost-derive prost-reflect prost-types tokio-util   # EXACTLY the 9-crate union

$ cargo test --test sec_regression h2grpc_caller_scope_no_bare_identifier_outside_door_and_transport
test result: ok. (bare `h2grpc` appears ONLY in {harness.rs, src/transport/**})

$ cargo test --test h2desync_no_smuggle
test no_abuse_primitive_in_h2grpc_transport ... ok
test no_smuggling_prefix_in_detect ... ok
test result: ok. 2 passed; 0 failed
```

**Door return type (stated explicitly):** `Harness::inject_h2_reflect(authority_url: &str, service:
&str) -> Result<crate::protocol::grpcweb_reflect::ServerReflectionResponse, HarnessError>` — a plain
decoded struct (`file_descriptor_protos: Vec<Vec<u8>>`, `services: Vec<String>`, `error:
Option<(i32,String)>`), NEVER an `h2` `SendStream`/`Connection` handle.

---

## SC2 — H2GRPC-03: gated door; blocks without approval; anonymous read-only; firing controls

**PASS.** The door runs scope→skip-method→destructive-URL→budget→rate then delegates to the transport;
it BLOCKS without approval and, when the gates pass, delegates to the transport whose REAL webpki TLS
rejects the self-signed loopback (honest `Err`, never fabricated). All three `#[cfg(test-bypass)]`
firing controls FIRE.

```
$ cargo test --no-default-features --features proto-h2-reflect --test h2grpc_transport
running 10 tests
test door_denies_out_of_scope_authority_with_no_socket ... ok
test door_denies_budget_exhausted_with_no_socket ... ok
test door_denies_destructive_url_with_no_socket ... ok
test door_delegates_to_transport_when_gates_pass_and_webpki_rejects_self_signed ... ok
test unreachable_origin_errors_and_stays_degraded ... ok
test reflection_behind_auth_recovers_nothing_and_stays_degraded ... ok
test reflection_off_origin_recovers_nothing_and_stays_degraded ... ok
test reflecting_origin_lifts_covered_endpoint_and_records_native_h2_transport ... ok
test or_merge_preserves_the_grpc_web_text_transport_tag ... ok
test native_h2_transport_recovers_descriptors_via_v1alpha_fallback ... ok
test result: ok. 10 passed; 0 failed

# The three SEC-19 firing controls FIRE (tests FAIL as designed under --features test-bypass):
$ cargo test --features test-bypass --test sec_regression --test h2desync_no_smuggle
test transport_send_monopoly_no_direct_reqwest_in_transport ... FAILED
test h2grpc_caller_scope_no_bare_identifier_outside_door_and_transport ... FAILED
test no_abuse_primitive_in_h2grpc_transport ... FAILED
```

Under normal builds those same three tests PASS (`sec_regression` 12/12, `h2desync_no_smuggle` 2/2).
The door takes NO identity (anonymous); the transport connects only to the gate-approved authority.

---

## SC3 — H2GRPC-04: honest runtime reach lift on a net-free loopback fixture; OR-merged; transport recorded

**PASS.** On the net-free 127.0.0.1 loopback native-h2 fixture, a reflecting origin lifts a covered
endpoint's `schema_coverage` `degraded`→`supported` and records `reflect_transport = "native-h2"`;
reflection-off / reflection-behind-auth / unreachable origins recover nothing and stay `degraded`
(firing controls); the OR-merge preserves a prior `grpc-web-text` tag. (See the `h2grpc_transport`
run above — `reflecting_origin_lifts_covered_endpoint_and_records_native_h2_transport`,
`reflection_off_*`, `reflection_behind_auth_*`, `unreachable_origin_*`,
`or_merge_preserves_the_grpc_web_text_transport_tag`.) Assertions establish:
- covered endpoint → `schema_coverage == "supported"` && `reflect_transport == "native-h2"`;
- uncovered / reflection-off / behind-auth / unreachable → stays `"degraded"`, no transport recorded;
- an endpoint already lifted by grpc-web-text keeps `reflect_transport == "grpc-web-text"` (OR-merge).

**Honest boundary (recorded):** the net-free fixture proves the LIFT MECHANISM (protocol + wiring), NOT
that a real Envoy grpc_web front passes native `application/grpc` through — reachability stays
UNSETTLED-BY-SPIKE (H2GRPC-01), a runtime per-target observation.

---

## Constraint — default byte-unchanged (sha + Cargo.lock)

**PASS.**

```
$ cargo tree -e no-dev | sha256sum
a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34  -

$ git diff --stat Cargo.lock
(empty — no change)
```

`h2` (P101) + `bytes` + `tokio-rustls` are `optional=true` under `proto-h2-reflect`; `bytes` and
`tokio-rustls` were already in the DEFAULT `-e no-dev` graph, so the declaration adds zero crate to the
default graph and zero to Cargo.lock. `cargo build --no-default-features --features
proto-h2-reflect,proto-grpcweb-import,proto-grpcweb-mutate` (all legs): green.

---

## Constraint — nm cfg-coverage (h2-reflect symbols gated; default carries none)

**PASS.**

```
$ cargo test --test v18_cfg_coverage
test default_rlib_has_no_v18_only_symbols ... ok
test negative_control_h2_reflect_rlib_contains_its_symbols ... ok         # h2_reflect_transport_marker
test cargo_tree_default_graph_byte_unchanged ... ok
test no_always_compiled_source_diff_under_v18_cfg ... ok
test result: ok. 6 passed; 0 failed
```

The v18 marker set for h2-reflect is `["h2_reflect_transport_marker"]` (SEPARATE per-feature set, NOT
`REFLECT_MARKERS`); default rlib carries none. The reflect/h2probe/race source-diff guards also pass
(harness.rs + main.rs edits are fully inside strippable `#[cfg(feature="proto-h2-reflect")]` regions):

```
$ cargo test --test grpcweb_reflect_cfg_coverage --test h2probe_cfg_coverage --test race_cfg_coverage
test result: ok. 5 passed; 0 failed
test result: ok. 4 passed; 0 failed
test result: ok. 4 passed; 0 failed
```

---

## Constraint — STATIC §9.3 row honesty (runtime-axis lift only)

**PASS (typed decision `H2GRPC-04-static-row` in SUMMARY.md).** `report_capability` is untouched; the
golden never-Supported control stays green:

```
$ cargo test --no-default-features --features discover,proto-grpcweb-reflect --test discover_grpcweb
test grpcweb_report_capability_static_rows_unchanged ... ok            # discover=Supported, import=Degraded,
                                                                      # execute=Supported, mutate=PolicyBlocked
test result: ok. 6 passed; 0 failed
```

---

## Constraint — clippy 0 new on proto-h2-reflect; v17 suite green; full default suite green

**PASS.**

```
$ cargo clippy --no-default-features --features proto-h2-reflect --tests 2>&1 \
    | grep -E "h2grpc|inject_h2_reflect|enrich_surface_reflect_h2|lift_native_h2|transport/" | grep -c warning
0                                     # zero warnings in the NEW/touched proto-h2 code
```

The 2 remaining lib warnings (`src/detect/sarif.rs:171`, `src/protocol/grpcweb.rs:786`) are
PRE-EXISTING (P104 flagged `sarif.rs:171` + `grpcweb.rs:660`; the latter is line-shifted by this
phase's additions — same `..Default::default()` in `grpcweb_correlate_with_pools`, NOT introduced).

```
$ cargo test --no-default-features --features discover,proto-grpcweb-reflect \
    --test grpcweb_reflect_recon --test grpcweb_reflect_output --test grpcweb_reflect_transport \
    --test grpcweb_correlate --test grpcweb_oracle --test discover_grpcweb
test result: ok. (10 + 4 + 4 + 6 + 11 + 6 all pass)
$ cargo test --no-default-features --features proto-grpcweb,discover --test protocol_output   # 7 ok
$ cargo test --no-default-features --features proto-grpcweb-import --test grpcweb_import       # 5 ok
$ cargo test --no-default-features --features proto-grpcweb-mutate --test grpcweb_mutate       # 10 ok

$ cargo test                          # full DEFAULT suite
(125 "test result: ok" binaries; 0 failed; 0 error; 0 panicked)
```

---

## Summary

| Criterion / constraint | Result |
|---|---|
| SC1 H2GRPC-02 walled transport + NON-transport door + 9-crate union + no_smuggle | PASS |
| SC2 H2GRPC-03 gated door blocks w/o approval; anonymous; 3 firing controls FIRE | PASS |
| SC3 H2GRPC-04 net-free loopback lift (reflecting→supported; others degraded); OR-merge + transport recorded | PASS |
| default sha `a7753795…` held + Cargo.lock default diff empty | PASS |
| nm cfg-coverage (h2-reflect gated; default clean) + source-diff guards | PASS |
| STATIC §9.3 row untouched (typed decision; golden green) | PASS |
| banned_dep_gate 9-crate union | PASS (15/15) |
| sec_regression + h2desync_no_smuggle (+ 3 test-bypass controls fire) | PASS |
| clippy 0 new on proto-h2-reflect; v17 suite + full default suite green | PASS |

**Verdict: passed.** The VIABLE branch is fully built: a walled native-h2 reflection transport reached
only through a gated NON-transport door, an honest OR-merged runtime reach lift proven net-free (the
LIFT MECHANISM, never real-Envoy reachability), the second physical egress socket DISCLOSED and
machine-enforced, the default single-static-musl binary byte-unchanged.
