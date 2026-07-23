---
phase: 96
title: Feasibility spike + substrate (gates the milestone; forces FORK 1) — verification
author: qa
responsible: qa
verdict: passed
---

# Phase 96 — VERIFICATION (independent pass, goal-backward)

Verified against code REALITY (live cargo output + reading the committed tests/code at HEAD
`1092aa3`), NOT the SUMMARY. Cargo is authoritative for Rust build/test truth (SMTC LSP capped at
Structural for Rust). Every row cites the actual command output or `file:line` observed.

## SC1 — BUILD-31 dep-graph neutrality (the byte-unchanged HARD gate)  → **PASS**
| Criterion | Evidence | Verdict |
|---|---|---|
| default `cargo tree -e no-dev \| sha256sum` == `a7753795…c6f34` | ran live ⇒ `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34  -` — exact match | PASS |
| Cargo.lock diff pure-additions, no shared-crate bump | `git show 1092aa3 --stat -- Cargo.lock` == `53 insertions(+)`, 0 deletions; `grep -c '^-[^-]'` == 0; added `^+name = ` == EXACTLY `{itertools, prost, prost-derive, prost-reflect, prost-types}`; evocrawl pkg gains only `+prost`/`+prost-reflect`; no `--precise` needed | PASS |
| reflect graph adds {either,itertools,prost,prost-derive,prost-reflect,prost-types}, NO banned class | `cargo tree --features proto-grpcweb-reflect -e no-dev` shows prost 0.14.4 / prost-derive 0.14.4 / prost-types 0.14.4 / prost-reflect 0.16.5 / itertools 0.14.0 / either 1.16.0; `grep -iE 'prost-build\|protoc\|tonic\|aws-lc\|native-tls\|-sys'` == EMPTY | PASS |
| PROTOBUF_BANNED intact — prost ABSENT from `discover` | `cargo tree --features discover -e no-dev \| grep -c prost` == `0`; banned-gate log: "prost stays OUT of plain discover" | PASS |
| nm cfg-coverage 4/4 (marker symbols absent default, present reflect) | `cargo test --test grpcweb_reflect_cfg_coverage` (default features) ⇒ 4 passed / 0 failed (`default_rlib_has_no_reflect_only_symbols`, `negative_control_reflect_rlib_contains_reflect_symbols`, `cargo_tree_default_graph_byte_unchanged`, `no_always_compiled_source_diff_under_reflect_cfg`) | PASS |
| banned-dep reflect clause + firing control; PROTOBUF_BANNED still passes | `bash scripts/banned-dep-gate.sh` ⇒ EXIT 0; log: reflect clause "permits prost family, carries no prost-build/protoc/tonic/aws-lc/native-tls/*-sys, adds EXACTLY {either,itertools,prost,prost-derive,prost-reflect,prost-types}"; synthetic control "FIRES on prost-build + tonic + aws-lc-sys", clean on prost family | PASS |
| MSRV 1.85 < 1.90 ⇒ default MSRV unaffected | `cargo metadata --features proto-grpcweb-reflect`: prost 0.14.4 rust_version=1.85, prost-reflect 0.16.5 rust_version=1.82, prost-types 0.14.4 rust_version=1.85; package floor `rust-version = "1.90"`; STACK.md reconciled (`^0.13`→`^0.14 (0.14.4)`, `^0.4`→`^0.16 (0.16.5)`) | PASS |

## SC2 — GRPCWEB-06 codec + GRPCWEB-07 decode, end-to-end on a fixture  → **PASS**
| Criterion | Evidence | Verdict |
|---|---|---|
| hand-rolled decode → prost-reflect DescriptorPool (NO codegen) → DynamicMessage field read, real round-trip | `grpcweb_reflect_transport.rs:203-241` `codec_and_prost_reflect_decode_end_to_end` — decodes `ServerReflectionResponse` wire → asserts `file_descriptor_protos == vec![fdp]` → `descriptor_pool_from_files` (no protoc/prost-build) → resolves `echo.EchoService`/`Echo`/`echo.EchoReply` → `DynamicMessage` → `get_field_by_name("reply").as_str() == Some("hello")`. NOT a stub. PASS (test run) | PASS |
| panic-free / fail-safe on malformed input | `:245-262` `decoder_is_panic_free_and_fail_safe_on_malformed_input` — length-past-buffer/dangling-tag/truncated-varint/empty ⇒ `None`/empty; `ErrorResponse` (field 7) ⇒ honest `error=Some((12,""))` + empty fds; `descriptor_pool_from_files(&[])` ⇒ None. PASS | PASS |
| all codec/decode fully feature-gated, never fabricates | `src/protocol/mod.rs:46-47` `#[cfg(feature="proto-grpcweb-reflect")] pub mod grpcweb_reflect;`; `grep reqwest\|TcpStream\|.send(\|Client::new src/protocol/grpcweb_reflect.rs` == no matches (no egress in codec) | PASS |

## SC3 — GRPCWEB-05 transport (the FORK 1 decider)  → **matrix honestly grounded**
| Criterion | Evidence | Verdict |
|---|---|---|
| grpc-go = viable, honestly labelled net-controlled/CONDITIONAL (NOT live-net) | `:272-311` `grpc_go_permissive_single_frame_reflection_is_viable` — fixture ACCEPTS only a **single** DATA frame (`frames.len()==1 && flag&0x80==0 && !data.is_empty()` = single-frame client-stream + half-close), returns a genuine encoded FDS; round-trip through `inject_proto_read` recovers a real FDS that builds a pool and resolves `echo.EchoReply`. SUMMARY matrix labels it `viable / net-controlled / conditional` with caveat "not asserted against a live grpc-go endpoint" (`SUMMARY.md:128-142`) | PASS |
| Envoy = infeasible from a GENUINE wall (not rigged empty) | `:319-350` `envoy_grpcweb_filter_walls_bidi_reflection_infeasible` — fixture returns trailers-only `grpc-status:12` UNIMPLEMENTED, NO data frame; `recover_fds` returns `None` because `frames.find(flag&0x80==0)` finds no DATA frame. The SAME `recover_fds` yields `Some` for grpc-go ⇒ the None is server-driven, not rigged | PASS |
| grpcwebproxy = infeasible from a genuine wall | `:355-375` `grpcwebproxy_walls_bidi_reflection_infeasible` — framed non-zero `grpc-status:13` INTERNAL, no data frame ⇒ `recover_fds` None | PASS |
| recon firing control proves recon NEVER fabricates | `:384-435` `recon_fires_on_reflection_and_never_fabricates` — ON⇒real FDS (`is_some_and(!f.is_empty())`, positive not vacuous); UNIMPLEMENTED⇒None; reflection-OFF (HTML, non-base64)⇒None; out-of-scope URL⇒None (gate 1 scope denies, no send) | PASS |
| all 6 transport-file tests pass | `cargo test --features proto-grpcweb-reflect --test grpcweb_reflect_transport` ⇒ 6 passed / 0 failed | PASS |

**Transport verdict recorded** as a typed per-surface `gate_result` matrix (`SUMMARY.md:115-176`,
`evaluator: Phase96Runner`, `verdict: design_fork`, `net_free: true`): 1 `viable` (grpc-go,
conditional) + 2 `infeasible` (Envoy, grpcwebproxy — protocol wall). FORK-1 `gate_result`
(`:180-219`) records options A/B, `paused_for: co-driver`, honest report-only recommendation. The
`design_fork` verdict is grounded in the fixtures + HIGH-confidence protocol facts
(`ServerReflectionInfo` is bidi-streaming; grpc-web invokes only unary + server-streaming) — NOT a
fabricated live-net pass.

## Invariants preserved (Hoare Q)  → **PASS**
| Invariant | Evidence | Verdict |
|---|---|---|
| ONE gated door — `inject_proto_read` mirrors `inject_json_read`, no new egress | `harness.rs:667-695` — `#[cfg(feature="proto-grpcweb-reflect")]`, builds `Locus::ProtoBody { base, content_type, headers: allowlist_proto_headers(headers) }` candidate, calls `inject_as_gated(identity, &candidate, body, false, None)` (gate 2 skipped, gates 1/3/4/5 + sole `send()` kept) — byte-structural mirror of `inject_json_read` (`:583-594`); carries the `#[cfg(feature="test-bypass")]` control line so `sec_regression.rs` body-scan FIRES | PASS |
| no native-h2 client / SendStream added by P96 | `git show 1092aa3 --stat`: source touched = `harness.rs (+40)`, `grpcweb_reflect.rs (+348, new)`, `protocol/mod.rs (+2)` only. `h2::client`/`SendStream` grep hits are all in pre-existing `src/detect/h2desync/**` (NOT in the P96 diff). `no_smuggle` intact | PASS |
| GRPCWEB-04 (tests/discover_grpcweb.rs) untouched | `git show 1092aa3 --stat` does NOT list `tests/discover_grpcweb.rs` | PASS |
| everything reflect-gated; no un-gated leak | `grpcweb_reflect` mod declaration gated (`mod.rs:46`); P96 harness diff lines are `#[cfg(feature="proto-grpcweb-reflect")]` fn + its `#[cfg(feature="test-bypass")]` control; nm cfg-coverage confirms 0 reflect symbols in default rlib | PASS |
| no synthesize/execute/oracle/correlate override | `git show 1092aa3 -- src/ \| grep -iE '^\+.*(synthesize\|execute\|oracle\|correlate)'` == empty | PASS |

## Builds / tests / clippy  → **PASS**
| Check | Evidence | Verdict |
|---|---|---|
| `cargo build` (default) | EXIT 0 | PASS |
| `cargo build --features proto-grpcweb-reflect` | EXIT 0 | PASS |
| `cargo test --features proto-grpcweb-reflect` | **418 passed / 0 failed** (matches SUMMARY) | PASS |
| `cargo test` (default) | **387 passed / 0 failed** (matches SUMMARY; cfg-coverage + banned-dep gates green) | PASS |
| `bash scripts/banned-dep-gate.sh` | EXIT 0 | PASS |
| clippy 0 new vs baseline | default lib = 1 warning (`contains()` vs `iter().any()`, always-compiled baseline); reflect lib = 2 (that + `grpcweb.rs:305` struct-update, pre-existing `proto-grpcweb` code NOT in the P96 diff). **0 warnings attributable to P96** (grpcweb_reflect.rs + harness door + tests clean) | PASS |

_Minor documentation note (not a gap):_ SUMMARY.md:110-111 names the two residual reflect-lib
warnings as `sarif.rs:171` + `grpcweb.rs:305`; the observed pair is the `contains()` warning +
`grpcweb.rs:305`. The substantive claim — 0 new warnings introduced by P96 code — holds (both
warnings live outside the P96 diff / appear in the default baseline).

## Non-goals confirmed absent
- No production `reflect_service` recon path, no `normalize`/`import`/`schema_coverage` lift (P97).
- No `synthesize`/`execute` override, no BOLA/IDOR oracle, no `correlate`, no `GRPCWEB-04` rewrite,
  no `tests/discover_grpcweb.rs` edit, NO native-h2 client. `no_smuggle` intact.

## Overall verdict: **PASS**
All four success criteria proven against code reality: SC1 dep-neutrality HARD gate holds (default
sha unchanged, lock pure-additions, banned-class-clean, nm 4/4, PROTOBUF_BANNED intact, MSRV
1.85<1.90); SC2 codec+decode round-trips through a real prost-reflect `DescriptorPool` with no
codegen and is panic-free/fail-safe; SC3 transport matrix is honest (viable path decodes a real FDS,
infeasible paths yield `None` from genuine walls, recon never fabricates, grpc-go labelled
conditional/net-controlled — not a fabricated live pass); invariants held (one gated read door
mirroring `inject_json_read`, no new egress, no un-gated leak, GRPCWEB-04 untouched). The
`verdict: design_fork` is honestly grounded — the transport is viable only for grpc-go's permissive
wrapper and structurally infeasible for the spec-compliant majority, forcing the co-driver FORK-1
ruling before P97.
