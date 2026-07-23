---
author: architect
phase: 104
verdict: passed
requirement: H2GRPC-01
---

# Phase 104 — Verification

QA gate: each ROADMAP P104 success criterion + each assignment constraint → PASS/FAIL with the exact
command and observed output. **Verdict: passed.** Baseline: HEAD `dbc2a82` (P103 committed).

---

## SC-1 — net-free protocol proof (H2GRPC-01)

**PASS.** The net-free spike RUNS + PASSES: the tonic-free `h2 0.4` client performs a
single-request-then-half-close `ServerReflectionInfo` round-trip over native `application/grpc`
(ALPN `h2`, rustls+ring), exercises the v1→v1alpha fallback, and decodes a `FileDescriptorProto` set
with the reused v17 codec + prost-reflect — where the grpc-web-text path is bidi-blocked / UNIMPLEMENTED.

```
$ cargo build --no-default-features --features proto-h2-reflect
   Compiling evocrawl v0.1.0 (/home/john/go/src/github.com/postfix/evocrawl)
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 13.99s

$ cargo test --no-default-features --features proto-h2-reflect --test h2grpc_spike
     Running tests/h2grpc_spike.rs (target/debug/deps/h2grpc_spike-e4182bc801612fae)
running 2 tests
test native_h2_half_close_delivers_the_single_request ... ok
test native_h2_reflection_round_trip_where_grpc_web_text_is_blocked ... ok
test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.09s
```

What the passing assertions establish (from `tests/h2grpc_spike.rs`):
- `alpn_h2` — TLS negotiated ALPN `h2` with the ring-backed rustls provider (`alpn_protocol() ==
  Some(b"h2")`): the native-h2 TLS recipe works, no aws-lc.
- `fallback_used` — `grpc.reflection.v1` returned `grpc-status 12` (UNIMPLEMENTED), so the client fell
  back to `grpc.reflection.v1alpha` (the v1→v1alpha fallback fired).
- `status == 0` + `!decoded.file_descriptor_protos.is_empty()` — the single half-closed request was
  received and the descriptor set came back; `decode_server_reflection_response` (v17 codec, reused
  byte-for-byte) decoded it.
- `descriptor_pool_from_files` + `resolve_message` resolved `reflectionspike.EchoRequest` /
  `EchoReply` (prost-reflect, NO codegen) and read the field NAME `text` (schema, never a value).
- grpc-web-text contrast: the same query encoded via `GrpcWebAdapter::encode_text_frame` +
  `parse_frames` + `decode_server_reflection_response` yields `error == Some((12, "bidi reflection
  not invocable over grpc-web"))` and `web_decoded.is_empty()` — NO schema. The decisive assertion
  `!decoded.is_empty() && web_decoded.is_empty()` holds: native-h2 lifts reflection exactly where
  grpc-web-text is bidi-blocked.

---

## SC-2 — typed `gate_result` (two separate fields)

**PASS.** Recorded in SUMMARY.md `## Records` as a `gate_result` fenced block with
`protocol_viable: true` (set from the actual spike outcome) and `reachability: UNSETTLED-BY-SPIKE`
(runtime per-target observation deferred to H2GRPC-04), `evaluator = the P104 net-free spike`. The
spike NEVER asserts "Envoy fronts are reachable".

---

## SC-3 — FORK at P104-CLOSE

**PASS (auto-resolved, no escalation).** `protocol_viable = true` ⇒ P105 BUILDS the transport + door
(H2GRPC-02/03/04). Recorded explicitly in SUMMARY.md (`decision: H2GRPC-01-fork`, choice = "P105
BUILDS the transport + gated door"). No UNFORESEEN invariant cost surfaced (the second-socket cost was
pre-ruled + landed as the P101 spine), so `verdict: passed`, NOT `design_fork`.

---

## Constraint — default byte-unchanged (sha + Cargo.lock)

**PASS.**

```
$ cargo tree -e no-dev | sha256sum
a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34  -

$ git diff --stat Cargo.lock
(empty — no change)

$ git status --porcelain   # (excluding pre-existing untracked .smtc/memories/*)
?? tests/h2grpc_spike.rs
```

No `src/**` and no `Cargo.toml` modification — the lib is byte-identical to HEAD `dbc2a82`; only the
net-free spike test file is new. `h2` was already lock-present (reqwest http2 / dev fixtures), so the
optional-dep declaration (P101) adds zero to the default `-e no-dev` graph.

---

## Constraint — NO production transport code

**PASS.** `src/transport/h2grpc.rs` + `src/transport/mod.rs` are UNTOUCHED (the P101 reserved
skeleton). The entire spike (h2 client + loopback fixture) lives in `tests/h2grpc_spike.rs`. The
`no_smuggle` companion clause confirms it:

```
$ cargo test --test h2desync_no_smuggle
running 2 tests
test no_abuse_primitive_in_h2grpc_transport ... ok
test no_smuggling_prefix_in_detect ... ok
test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.03s
```

---

## Constraint — nm cfg-coverage / banned_dep_gate (proto-h2-reflect = the 9-crate union)

**PASS.** No new nm-visible symbol (spike is test-only) ⇒ default rlib still carries no v18-only
symbol; the proto-h2-reflect graph is still the exact 9-crate union.

```
$ cargo test --test banned_dep_gate --test v18_cfg_coverage
     Running tests/banned_dep_gate.rs
test result: ok. 15 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 16.70s

     Running tests/v18_cfg_coverage.rs
running 6 tests
test no_always_compiled_source_diff_under_v18_cfg ... ok
test cargo_tree_default_graph_byte_unchanged ... ok
test negative_control_h2_reflect_rlib_contains_its_symbols ... ok
test default_rlib_has_no_v18_only_symbols ... ok
test negative_control_import_rlib_contains_its_symbols ... ok
test negative_control_mutate_rlib_contains_its_symbols ... ok
test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 10.35s
```

---

## Constraint — sec_regression still green (send-monopoly + caller-scope, no production transport code)

**PASS.**

```
$ cargo test --test sec_regression
running 12 tests
test transport_send_monopoly_no_direct_reqwest_in_transport ... ok
test h2grpc_caller_scope_no_bare_identifier_outside_door_and_transport ... ok
test review03_send_monopoly_no_direct_reqwest_in_detect ... ok
test protocol_send_monopoly_no_direct_reqwest_in_protocol ... ok
test evo_send_monopoly_no_direct_reqwest_in_evo ... ok
test race_burst_body_no_direct_egress ... ok
test rapid_reset_burst_body_no_direct_egress ... ok
test build06_sidecar_is_a_workspace_member ... ok
test build06_default_manifest_has_no_browser_dependency ... ok
test f09_01_normal_body_still_parsed ... ok
test f09_01_content_length_guard_rejects_oversized_declaration ... ok
test f09_01_actual_bytes_guard_rejects_oversized_body ... ok
test result: ok. 12 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.10s
```

---

## Constraint — clippy 0 new on the proto-h2-reflect feature

**PASS.** The spike file is clippy-clean (a lone `doc_lazy_continuation` was fixed).

```
$ cargo clippy --no-default-features --features proto-h2-reflect --tests 2>&1 | grep -c "h2grpc_spike.rs"
0
```

The 2 remaining lib warnings are PRE-EXISTING (not introduced by P104 — the lib is byte-identical to
HEAD `dbc2a82`):

```
$ cargo clippy --no-default-features --features proto-h2-reflect 2>&1 | grep -E '\-\-> '
   --> src/detect/sarif.rs:171:12          # pre-existing (noted since P101)
   --> src/protocol/grpcweb.rs:660:19       # pre-existing reflect-graph warning; grpcweb.rs untouched
```

---

## Summary

| Criterion / constraint | Result |
|---|---|
| SC-1 net-free protocol proof (round-trip + FDP decode + grpc-web-text blocked + v1→v1alpha) | PASS |
| SC-2 typed gate_result (protocol_viable + reachability=UNSETTLED-BY-SPIKE) | PASS |
| SC-3 P104-CLOSE fork resolved (protocol_viable=true → P105 builds) | PASS |
| default sha `a7753795…` held + Cargo.lock default diff empty | PASS |
| NO production transport code (h2grpc.rs reserved) | PASS |
| banned_dep_gate (9-crate union) | PASS (15/15) |
| v18_cfg_coverage (default rlib clean; byte-unchanged) | PASS (6/6) |
| sec_regression (send-monopoly + caller-scope) | PASS (12/12) |
| h2desync_no_smuggle | PASS (2/2) |
| clippy 0 new on proto-h2-reflect | PASS |

**Verdict: passed. `protocol_viable = true` → P105 builds the native-h2 transport (H2GRPC-02/03/04).
Reachability UNSETTLED-BY-SPIKE (deferred to H2GRPC-04).**
