---
phase: 97
title: Reflection client + schema recovery (read-safe recon) — grpc-go-class only [FORK 1 = Option A] — verification
author: qa
responsible: qa
verdict: passed
---

# Phase 97 — VERIFICATION (independent pass, goal-backward)

Verified against code REALITY (live cargo output + reading the committed tests/code at HEAD
`a401c6b`), NOT the SUMMARY. Cargo is authoritative for Rust build/test truth. Every row cites the
actual command output or `file:line` observed. Phase operates under FORK 1 = Option A
(co-driver-ratified): grpc-go-class permissive reflection targets lift to schema-recovered;
Envoy/grpcwebproxy/reflection-off stay `Degraded` **by construction** (honest, not a gap).

## SC1 — GRPCWEB-05 production `reflect_service` (gated, read-door, honest fail-safe)  → **PASS**
| Criterion | Evidence | Verdict |
|---|---|---|
| `reflect_service` exists on `GrpcWebAdapter`, gated, async, routes egress ONLY through `inject_proto_read` (NOT `inject_proto`), adds no new client | `grpcweb.rs:306-326` `reflect_service` under `#[cfg(feature="proto-grpcweb-reflect")]` (block @283); calls `reflect_query@342` which sends via `harness.inject_proto_read(...)@347-349` ONLY. Diff grep: `^\+.*inject_proto_read` = 3 hits; NO bare `inject_proto(` added; `git show -- src/` egress grep (`h2::client\|SendStream\|reqwest::Client\|hyper::client\|native-h2`) = NONE | PASS |
| v1→v1alpha fallback on UNIMPLEMENTED | `reflect_service@312-325` loops `["v1","v1alpha"]`; `ReflectOutcome::Unimplemented ⇒ continue`, else `None`/`Files` return. `reflect_service_v1_to_v1alpha_fallback` (recon:336-360, v1=status12, v1alpha=real) ⇒ real pool. PASS (run) | PASS |
| Returns `None` on gate-denied / non-reflecting / error / non-grpc-go / decode-miss (never fabricates) | `reflect_query@352` Err(gate/transport)⇒None; @372-379 status-12⇒Unimplemented, else⇒None; @385 non-base64⇒None. `recon_firing_control_never_fabricates` (recon:365-447): ON⇒`is_some`(non-vacuous), UNIMPLEMENTED-no-v1alpha⇒None, reflection-off HTML⇒None, out-of-scope URL (gate-1 scope-deny)⇒None. PASS (run) | PASS |
| Recon firing control: reflection-ON⇒real pool; walls⇒None (genuine, not rigged) | `reflect_service_viable_against_grpc_go` (recon:253-271) ⇒ pool resolves `echo.EchoService`; `reflect_service_envoy_wall_is_none` (274-305, trailers-only status:12 on v1 AND v1alpha) ⇒ None; `reflect_service_grpcwebproxy_wall_is_none` (308-333, framed status:13 no data frame) ⇒ None. Same `reflect_service` yields Some for grpc-go ⇒ None is server-driven, not rigged. PASS (run) | PASS |
| Works in DEFAULT read-only mode (not PolicyBlocked) | `reflect_service_works_in_default_read_only_mode` (recon:452-475): asserts `!harness.config.allow_destructive` precondition, then reflect ⇒ `is_some` (read via `inject_proto_read`, gate 2 skipped). PASS (run) | PASS |
| `tests/grpcweb_reflect_recon.rs` passes | `cargo test --features discover,proto-grpcweb-reflect --test grpcweb_reflect_recon` ⇒ **11 passed / 0 failed** | PASS |

## SC2 — GRPCWEB-06/07 seed==production parity  → **PASS**
| Criterion | Evidence | Verdict |
|---|---|---|
| The P96 seed codec IS the production codec (no fork); P96 fixture decodes identically | `reflect_service@316` + `reflect_query@367` consume `grpcweb_reflect::decode_server_reflection_response` / `descriptor_pool_from_files` unchanged. `p96_fixture_decodes_identically_seed_is_production` (recon:480-493): `decoded.file_descriptor_protos == vec![fdp]`, pool resolves `echo.EchoReply`. PASS (run) | PASS |
| P96 transport suite still green (no regression) | `cargo test --features proto-grpcweb-reflect --test grpcweb_reflect_transport` ⇒ **6 passed / 0 failed** | PASS |

## SC3 — GRPCWEB-08 schema-aware discovery (RUNTIME axis; static ceiling unchanged)  → **PASS**
| Criterion | Evidence | Verdict |
|---|---|---|
| `schema_coverage` lifts degraded→supported ONLY for descriptor-covered grpc-go endpoints (runtime axis) | `enrich_surface_reflect@399-434`: for each ep, `reflect_service` + `pool.get_service_by_name(&ep.service).is_some()` ⇒ `ep.schema_coverage = Supported` (@418); else stays degraded. `schema_aware_discovery_lifts_covered_grpc_go_endpoint` (recon:498-532): pre=degraded, post=supported. PASS (run) | PASS |
| `inferred_schema` gets field NAMES + TYPES, never values | `normalize@516-531` (reflect branch) sets `op.inferred_schema = self.schema_for(...)` → `method_io_schema` (grpcweb_reflect.rs:372-387) reads DESCRIPTOR only. Test asserts schema contains `"message"`,`"reply"`,`"string"` (recon:529-531). PASS (run) | PASS |
| Undecodable / reflection-off endpoints stay `degraded` | `spec_compliant_reflection_off_endpoint_stays_degraded` (recon:535-552, 404 reflection path) ⇒ stays `degraded`. PASS (run) | PASS |
| STATIC `report_capability` `import` row STAYS `Degraded` | `grpcweb.rs:462-467` `import` row = `CapabilityStatus::Degraded` (unchanged; diff touched only comment + `schema_coverage` lift lines, NOT the row). `static_import_row_stays_degraded_under_reflect` (recon:557-569) asserts it. PASS (run) | PASS |
| Enrichment activates ONLY under `discover,proto-grpcweb-reflect`; plain `--features discover` gives NO lift (prost compiled out) | `discover_only_build_has_no_reflect_lift_symbols` (cfg:142-160): builds `--features discover` rlib, `run_scan` present (non-vacuous), NONE of the 7 REFLECT_MARKERS (incl. `reflect_service`,`enrich_surface_reflect`,`method_io_schema`) leak. adapter struct field `reflect_pools` gated `all(proto-grpcweb-reflect, discover)` (grpcweb.rs:75-76). PASS (run) | PASS |

## SC4 / SEC-18 — invariants, egress monopoly, value redaction  → **PASS**
| Criterion | Evidence | Verdict |
|---|---|---|
| Default binary byte-unchanged (dep-graph sha) | `cargo tree -e no-dev \| sha256sum` ⇒ `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34` — EXACT match | PASS |
| Cargo.lock diff empty (zero new deps) | `git show --stat a401c6b \| grep -c Cargo.lock` = 0; `git diff a401c6b~1 a401c6b -- Cargo.lock` = EMPTY | PASS |
| nm cfg-coverage N/N (reflect symbols absent default AND discover-only; present reflect) | REFLECT_MARKERS now 7 (cfg:24-33, +`reflect_service`/`enrich_surface_reflect`/`method_io_schema`). `cargo test --test grpcweb_reflect_cfg_coverage` (default) ⇒ **5 passed / 0 failed** (default+discover-only have NONE; reflect rlib has ALL — non-vacuous) | PASS |
| `bash scripts/banned-dep-gate.sh` green (prost family OK, no banned class in default) | EXIT 0; log: "PASS: default binary graph carries no banned dependency class" (musl static-link/ldd deferred to CI, per script) | PASS |
| Reflect uses EXISTING P96 door — NO new egress | `git show --stat a401c6b`: src touched = `main.rs (+20)`, `grpcweb.rs (+219)`, `grpcweb_reflect.rs (+65)` ONLY; `harness.rs` NOT in diff (0 hits) ⇒ `inject_proto_read` door unchanged from P96. No `fn synthesize`/`fn execute`/`oracle`/`fn correlate`/`allow_destructive=true` added (diff grep = NONE) | PASS |
| `sec_regression` + `no_smuggle` green | `cargo test --features discover,proto-grpcweb-reflect --test sec_regression` ⇒ **14 passed / 0 failed**; `--test h2desync_no_smuggle` ⇒ **1 passed / 0 failed** | PASS |
| test-bypass firing controls FIRE | `cargo test --features test-bypass --test sec_regression` ⇒ 5 send-monopoly scans **FAILED** (fire as designed), incl. `protocol_send_monopoly` catching `grpcweb.rs:584 _bypass_direct_send`; read-door control `_inject_proto_read_bypass` present at `harness.rs:681` | PASS |
| Decoded field VALUES never enter inferred_schema / evidence / logs | `decoded_field_value_never_enters_inferred_schema` (recon:574-631): planted `SECRET` IS decodable from body (control non-vacuous), yet absent from `method_io_schema`, from `inferred_schema` even with secret in observed DATA frame, and from `evidence`. `method_io_schema` reads DESCRIPTOR only (grpcweb_reflect.rs:368-371). PASS (run) | PASS |
| `tests/discover_grpcweb.rs` (GRPCWEB-04) untouched | `git show --stat a401c6b \| grep -c "tests/discover_grpcweb.rs"` = 0 | PASS |

## Builds / tests / clippy  → **PASS**
| Check | Evidence | Verdict |
|---|---|---|
| `cargo build` (default) | EXIT 0 | PASS |
| `cargo build --features proto-grpcweb-reflect` | EXIT 0 | PASS |
| `cargo build --features discover` | EXIT 0 (prost compiled out) | PASS |
| `cargo build --features discover,proto-grpcweb-reflect` | EXIT 0 | PASS |
| `cargo test --features discover,proto-grpcweb-reflect` | **645 passed / 0 failed** (matches SUMMARY) | PASS |
| `cargo test` (default) | **388 passed / 0 failed** (matches SUMMARY) | PASS |
| clippy 0 new | reflect+discover graph = 1 real warning (`sarif.rs:171` `contains()`), default graph = same 1; P97 files (`grpcweb.rs`/`grpcweb_reflect.rs`/`main.rs`) grep = NO warnings ⇒ **0 attributable to P97** (sarif.rs:171 is the pre-existing HEAD baseline) | PASS |

## Invariants preserved (Hoare Q)  → **PASS**
- **ONE gated door:** reflection egress = the existing `inject_proto_read` ONLY (`reflect_query@347-349`); harness.rs unchanged; `no_smuggle` intact; send-monopoly scans FIRE under test-bypass.
- **Honest degradation:** gate-deny/transport-err/wall/decode-miss ⇒ `None`; non-covered/reflection-off ⇒ `degraded`. Never fabricated (firing control proven).
- **Byte-unchanged default:** default sha pinned + unchanged; Cargo.lock empty; every reflect symbol gated + nm-proven absent from default AND discover-only rlibs.
- **Static vs runtime split:** static `import` row stays `Degraded` (golden test); only runtime `schema_coverage` lifts.
- **FORK 1 Option A honesty:** NO native-h2 client, NO 2nd egress, NO `synthesize`/`execute`/oracle/`correlate` override (grpcweb.rs:543-547 pins the observe/recon ceiling). Per-server-class matrix (SUMMARY:117-159): grpc-go=lifted, Envoy/grpcwebproxy/reflection-off=Degraded by construction — honest.

## Non-blocking observation (NOT a gap; SC contracts all met)
In `src/main.rs:497-500` the pool-carrying adapter RETURNED by `enrich_surface_reflect` is discarded
(the call is `…enrich_surface_reflect(&mut surface, &harness).await;`), and the op-loop's adapter list
(`crawl.rs:1113`) registers only `OpenApiAdapter`. Consequently, in the PRODUCTION binary the
`schema_coverage` runtime-axis lift IS wired end-to-end (it mutates `surface.grpcweb_endpoints` in
place and persists), but the `inferred_schema` op-enrichment's pool-threading into the op-loop's
`normalize` is not carried through. This does NOT fail SC3: (a) both SC3 testable contracts —
`normalize` populates `inferred_schema` given a pool-carrying adapter, and `schema_coverage` lifts —
are proven by `schema_aware_discovery_lifts_covered_grpc_go_endpoint` (which uses the returned
adapter) and the value-redaction test; (b) the headline runtime-axis output (`schema_coverage`) is
genuinely wired; (c) the SUMMARY does not overclaim — it states the op-loop's `normalize` "can"
enrich, consistent with grpcweb's observe-only op-loop status (no `synthesize`/`execute`; reachability
derives only from incidentally-observed frames). Recorded for the P99 discovery op-reveal integration.

## Overall verdict: **PASS**
All four success criteria proven against code reality. SC1: `reflect_service` routes solely through the
gated `inject_proto_read` read door (no new client/egress), returns real pools only for grpc-go-class
permissive wrappers, `None` from genuine walls / decode-miss / gate-deny (never fabricates), v1→v1alpha
fallback works, and succeeds in default read-only mode (not PolicyBlocked). SC2: the P96 seed IS the
production codec (fixture decodes identically; transport suite 6/0). SC3: `schema_coverage` lifts
degraded→supported on the runtime axis for descriptor-covered endpoints with field NAMES+TYPES only,
the STATIC `import` row stays `Degraded`, and a plain `--features discover` build carries none of the
lift machinery (cfg-symbol proof). SC4/SEC-18: default binary byte-unchanged (sha pinned, Cargo.lock
empty, nm 7/7), banned-dep + sec_regression(14/0) + no_smuggle(1/0) green, test-bypass firing controls
fire, decoded field VALUES never leak (value-redaction, non-vacuous). FORK 1 Option A honesty held —
grpc-go lifts, every other class stays `Degraded` by construction; no native-h2, no 2nd egress,
`no_smuggle` intact. Builds green ×4; default 388/0, reflect 645/0; clippy 0 new.
