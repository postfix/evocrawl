---
phase: 98
title: Schema-aware exercise + BOLA/IDOR oracle (the honest Supported) [FORK 1 = Option A] — verification
author: qa
responsible: qa
verdict: passed
---

# Phase 98 — VERIFICATION (independent pass, goal-backward)

Verified against code REALITY (live cargo output + reading the committed tests/code at HEAD
`7a9cce9`), NOT the SUMMARY. Cargo is authoritative for Rust build/test truth. Every row cites the
actual command output or `file:line` observed. Phase operates under the architect ruling (recorded in
CONTEXT §"Design correction"): the oracle lives in the `Command::Scan` (`detect::run_scan`) path where
the P97 reflection pools + operator `trialB` + the gated `inject_proto` door coexist; the anti-stub
proof is an end-to-end test through the REAL Scan production entry (`grpcweb_oracle::run`, invoked by
`main.rs`), NOT `Engine::run`; registering `GrpcWebAdapter` in the Crawl op-loop registry
(`crawl.rs:1113`) is REJECTED.

## SC1 — GRPCWEB-09 synthesize + destructive exercise; the ANTI-STUB end-to-end fire  → **PASS**

**This is the milestone crux — given special weight.** The oracle FIRES genuinely end-to-end through
the REAL production Scan path. It is NOT a disguised unit test / bypass mock.

| Criterion | Evidence | Verdict |
|---|---|---|
| The e2e test drives the REAL production Scan entry (`grpcweb_oracle::run`), the SAME fn `main.rs` invokes — not a hand-assembled mock | `tests/grpcweb_oracle.rs:331` calls `grpcweb_oracle::run(&adapter, &surface, &relations, &harness)`. `main.rs` (Scan arm) calls the IDENTICAL `evocrawl::detect::grpcweb_oracle::run(&grpcweb_reflect_adapter, &attack_surface, &relations, &oracle_harness)` (main.rs diff @+789..+813, folded into `report.findings` @+1113). `adapter` comes from `recon()` (test:284-290) = the production `GrpcWebAdapter::enrich_surface_reflect` recon path (the one `main.rs` runs, now CAPTURED not discarded — main.rs diff @489-503). `cargo test … --test grpcweb_oracle` ⇒ `oracle_fires_end_to_end_through_scan_path ... ok` (4/0) | PASS |
| The synthesized message traverses the gated `Harness::inject_proto` door (not a bypass) | `grpcweb_oracle.rs:122` `adapter.synthesize(&op,&bindings)` builds the peer-identity frame; `probe()` @214-216 sends it via `harness.inject_proto(identity, endpoint, "application/grpc-web-text", &[("x-grpc-web","1")], body)` — the EXISTING destructive door (NOT `inject_proto_read`). Fixture `common::FixtureServer` is a real in-process TCP HTTP/1.1 listener (`tests/common/mod.rs:98-157` `listener.accept`/`stream.read`/`write_all`) ⇒ a real request leaves over loopback | PASS |
| Supported/Finding derives from a GENUINE decoded cross-tenant witness, not a hard-coded assert | Fixture `register_getitem(leak_to_trial=true)` (test:199-217) returns tenant-A's `item_body(1, PLANTED_SECRET)` to BOTH `ownerTok`+`trialTok`, DENIES ctrlB2 (status 7). `probe()` decodes the DATA frame against the OUTPUT descriptor (`decode_data_frame`@252, `read_field_string`@267); `classify()` @304-372 fires ONLY on owner-OK + trial-OK + id-echo match + byte-identical body + ctrlB2-subtraction. Test asserts `findings.len()==1`, `kind=="security_boundary_violation_validated"`, `cwe==639`, `param=="id"`, and `OracleStatus::Supported` — all from the real decode-compare | PASS |
| `synthesize`/`execute` overrides exist (gated `all(proto-grpcweb-reflect,discover)`), read `reflect_pools`, send via `inject_proto` (NOT a new door / NOT `inject_proto_read`) | `grpcweb.rs:673-675` `fn synthesize` (gated) → `synthesize_frame`@129 → `input_descriptor`@104 walks `self.reflect_pools`; `grpcweb.rs:695-696` `fn execute` (gated), doc @694 "The ONLY egress … `execute_for_discovery` inherits the trait default (delegates here)", body sends via `.inject_proto(` (diff line +198) | PASS |
| PolicyBlocked without `--allow-destructive` (send denied neutrally, no byte leaves) | `oracle_policyblocked_without_destructive` (test:347-374): `allow_destructive=false` ⇒ `findings.is_empty()` + `OracleStatus::PolicyBlocked`. `probe()` `Err(_)` arm @239-246 sets `gate_denied=true` ⇒ `scan_endpoint` @131-133 marks `policy_blocked`. PASS (run) | PASS |
| non-reflect build: `synthesize` returns `None` | `grpcweb_synthesize_none_without_covering_descriptor` (discover_grpcweb.rs:180…, renamed) — a bare adapter (no pool) ⇒ `synthesize` None. `cargo test … grpcweb_synthesize_none…` covered in `--test discover_grpcweb` (7/0). Trait-default None on non-reflect (override is gated) | PASS |

**Anti-stub judgment:** REAL end-to-end production-path fire. `grpcweb_oracle::run` is the exact
production entry `main.rs` Command::Scan invokes; the synthesized frame is built by the production
`synthesize` and sent over a real loopback socket through the existing gated `inject_proto` destructive
door; the verdict is computed from a genuinely decoded cross-tenant witness. Not a bypass, not a
hard-coded pass. **SC1 met.**

## SC2 — GRPCWEB-10 oracle fires on a real witness; `Locus::ProtoBody` ID-bearing  → **PASS**

| Criterion | Evidence | Verdict |
|---|---|---|
| Oracle reuses v5 `RelationTrials.cross_tenant` + operator trialB (NOT the v2 GET-URL `locus_value`/`rebuild_sibling_url` for the firing decision) | `grpcweb_oracle::run` takes `&RelationTrials`; `scan_endpoint` @106 reads `relations.cross_tenant` (trial+control); `classify` @304-372 mirrors `classify_cross_tenant` (owner/trialB/ctrlB2). Firing path never calls `locus_value`/`rebuild_sibling_url` (those stay POST-inert; the module doc @6-9 states this) | PASS |
| Fires ONLY on decoded cross-tenant witness; firing negative control does NOT fire | positive `oracle_fires_end_to_end_through_scan_path` ⇒ 1 finding + Supported; `oracle_firing_negative_control_permission_denied` (test:379-407, trialB DENIED status-7) ⇒ `findings.is_empty()` + `OracleStatus::NotObserved`. Unit `classify_*`: `classify_fires_on_cross_tenant_witness`, `classify_does_not_fire_on_permission_denied`, `classify_suppresses_globally_shared`, `classify_does_not_fire_on_distinct_data` — **4/0** (run) | PASS |
| `Locus::ProtoBody` ID-bearing: field locator added + `key()` updated | `candidate.rs` diff: `+ field_path: Vec<u32>` on the variant; `key()` now emits `pb:{content_type}:{fp}` when `field_path` non-empty (mirrors JsonBody's `j:{path}`), `pb:{content_type}` when empty | PASS |
| `locus_value`/`rebuild_sibling_url` have real ProtoBody arms; build compiles ⇒ all sites updated | `idor.rs` diff: both arms replaced `ProtoBody{..}=>None` with real reflect arms (`proto_body_read_field`/`proto_body_set_field`), non-reflect keeps `None`. `harness.rs` diff: 3 construction sites `+ field_path: Vec::new()`. All 4 builds green (below) ⇒ every match/construction site updated. `protobody_is_id_bearing_round_trip` (idor.rs, 5→7 round-trip) — **1/0** (run) | PASS |

## SC3 — SEC-18 GRPCWEB-04 rewrite + decoded-value redaction  → **PASS**

| Criterion | Evidence | Verdict |
|---|---|---|
| `tests/discover_grpcweb.rs` rewritten: `fn synthesize`/`fn execute`/`.inject_proto(`/`.exercise(` source-scan prohibitions DELETED; direct-client prohibition delegated to sec_regression; synthesize-None kept for non-covered case | discover_grpcweb.rs diff: `grpcweb_no_proto_body_on_discovery_path` (the source-scan asserting NO `fn synthesize`/`fn execute`/`.inject_proto(`/`.exercise(`) **DELETED**; header rewritten to delegate the no-reqwest/hyper/h2/TcpStream prohibition to `sec_regression.rs`; `grpcweb_synthesize_none_without_covering_descriptor` KEPT (18 ins / 50 del) | PASS |
| sec_regression send-monopoly scan (covers `src/protocol/**`) green; test-bypass firing control STILL FIRES | `cargo test … --test sec_regression` ⇒ **14/0**; `cargo test --features test-bypass --test sec_regression` ⇒ 5 FAILED (fire as designed) incl. `protocol_send_monopoly_no_direct_reqwest_in_protocol` — non-vacuity proven | PASS |
| SEC-02: decoded field VALUES never enter findings/output; leaky control proves non-vacuity | `oracle_decoded_value_never_enters_findings` (test:411-450): positive fires (non-vacuous), `serde_json::to_string(&findings)` does NOT contain `PLANTED_SECRET`; a hand-built leaky finding DOES ⇒ the check is real. Code: `classify` evidence @354-360 = field NAME + grpc-status + boolean only (`.take(240)`); value-bearing `Probe` fields (`body`/`id_echo`) are transient (module doc @20-23, `read_field_string` doc @265). PASS (run) | PASS |
| `no_smuggle` intact | `cargo test … --test h2desync_no_smuggle` ⇒ **1/0** | PASS |

## SC4 — GRPCWEB-12 §9.3 runtime statuses + invariants (byte-unchanged / deps / gates)  → **PASS**

| Criterion | Evidence | Verdict |
|---|---|---|
| Runtime `PolicyBlocked`/`NotObserved`/`Degraded`/`Supported` discriminated + rendered | `OracleStatus` enum (grpcweb_oracle.rs:33-43); `scan_endpoint` returns Degraded (no descriptor/no id-field @100/103), NotObserved (no 2nd id @107, applicable+no-hit @160), PolicyBlocked (@158), Supported (fired @154). Exercised by the 3 e2e status assertions (Supported / PolicyBlocked / NotObserved). `main.rs` logs each via `tracing::info!` (diff @+806) | PASS |
| STATIC `report_capability` rows unchanged (`import`=Degraded, `mutate`=PolicyBlocked) | `git show 7a9cce9 -- src/protocol/grpcweb.rs \| grep report_capability\|CapabilityStatus` = **EMPTY** (rows not in diff). Live: `grpcweb.rs:589` Degraded, `:601` PolicyBlocked. Golden `grpcweb_discovery_coverage_row_renders_degraded` — **1/0** (run) | PASS |
| Default binary byte-unchanged (dep-graph sha) | `cargo tree -e no-dev \| sha256sum` ⇒ `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34` — EXACT pinned match | PASS |
| Cargo.lock diff empty (zero new deps) | `git show --stat 7a9cce9 \| grep -c Cargo.lock` = **0** | PASS |
| crawl.rs op-loop registry NOT changed (architect ruling) | `git show --stat 7a9cce9 -- src/crawl.rs \| grep -c GrpcWebAdapter` = **0** (crawl.rs not in the diff at all) | PASS |
| No new egress / native-h2 client added | Whole-diff grep `^\+ … h2::client\|SendStream\|reqwest::Client\|hyper::client\|native_tls\|TcpStream::connect` = **NONE**. `harness.rs` diff = only 3 `field_path: Vec::new()` (no new door). `grpcweb_reflect.rs` diff = 5 helper fns made `pub(crate)` (reuse, not egress) | PASS |
| banned-dep gate green | `bash scripts/banned-dep-gate.sh` ⇒ exit **0**; "PASS: default binary graph carries no banned dependency class" | PASS |
| nm cfg-coverage N/N (reflect symbols absent default + discover-only; present reflect) | `cargo test --test grpcweb_reflect_cfg_coverage` ⇒ **5/0** (incl. `default_rlib_has_no_reflect_only_symbols`, `discover_only_build_has_no_reflect_lift_symbols`, `negative_control_reflect_rlib_contains_reflect_symbols`, `cargo_tree_default_graph_byte_unchanged`) | PASS |
| clippy 0 new | reflect+discover = **1** warning (`sarif.rs:171` `contains()`); default = same **1**. Identical to the P97 HEAD baseline ⇒ 0 attributable to P98 | PASS |

## Builds / tests  → **PASS**

| Check | Evidence | Verdict |
|---|---|---|
| `cargo build` (default) | Finished, EXIT 0 | PASS |
| `cargo build --features proto-grpcweb-reflect` | Finished, EXIT 0 | PASS |
| `cargo build --features discover` | Finished, EXIT 0 | PASS |
| `cargo build --features discover,proto-grpcweb-reflect` | Finished, EXIT 0 | PASS |
| `cargo test --features discover,proto-grpcweb-reflect` | **653 passed / 0 failed** (matches SUMMARY) | PASS |
| `cargo test` (default) | **388 passed / 0 failed** (matches SUMMARY) | PASS |
| Named key tests | `oracle_fires_end_to_end_through_scan_path`, `oracle_policyblocked_without_destructive`, `oracle_firing_negative_control_permission_denied`, `oracle_decoded_value_never_enters_findings` — **4/0**; `classify_*` — **4/0**; `protobody_is_id_bearing_round_trip` — **1/0** | PASS |

## Invariants preserved (Hoare Q)  → **PASS**
- **ONE gated door:** exercise egress = the EXISTING `Harness::inject_proto` (destructive-gated) ONLY
  (`grpcweb_oracle::probe` @214, `grpcweb.rs::execute` @+198); reflection recon stays on
  `inject_proto_read` (`grpcweb.rs:358`); `no_smuggle` 1/0; send-monopoly scans FIRE under test-bypass.
  NO new client / 2nd egress (whole-diff egress grep empty; harness.rs +3 field-path lines only).
- **No `Supported` without a FIRED oracle + firing negative control:** Supported only on the fired hit
  (grpcweb_oracle.rs:154); PERMISSION_DENIED and identical-across-tenants both suppress
  (`classify` @310, @324) — proven by the firing negative control + `classify_suppresses_globally_shared`.
- **Decoded field VALUES never leave the decoder:** evidence = names+types+grpc-status+boolean verdict
  (`classify` @354-360); value-bearing `Probe` fields transient; redaction test non-vacuous (leaky control).
- **Byte-unchanged default:** sha pinned + unchanged; Cargo.lock empty; every reflect/oracle symbol
  gated + nm-proven absent from default AND discover-only rlibs (cfg 5/5); crawl.rs untouched.

## Non-blocking observation (NOT a gap; SC contracts all met)
The `GrpcWebAdapter::execute` trait override (`grpcweb.rs:695-696`) exists and routes through
`inject_proto`, but the oracle does NOT call `adapter.execute` — `grpcweb_oracle::probe` inlines
`adapter.synthesize` + `harness.inject_proto` directly (the SAME semantic path `execute` would take).
So `execute`/`execute_for_discovery` on `GrpcWebAdapter` are reachable in production only via the evo
op-loop, which the architect ruling deliberately leaves UNWIRED (no Crawl registration). This makes the
CONTEXT phrasing "synthesize/execute … invoked by that Scan oracle" imprecise for `execute` (only
`synthesize` is invoked by the oracle). It is NOT a stub or a gap: (a) SC1's testable contract —
overrides EXIST, read `reflect_pools`, send via `inject_proto` — is satisfied by the code; (b) the
functional exercise (synthesize → gated `inject_proto` → decode) IS fired end-to-end via the oracle in
the real Scan path; (c) leaving `execute` unwired is consistent with the ruling that rejected op-loop
registration. `execute` is a trait-method impl (not dead-code-linted; clippy 0 new) that P99 activates
if/when the discovery op-loop is wired. Recorded for P99.

## Overall verdict: **PASS**
All four success criteria proven against code reality. **SC1 (the anti-stub crux, given special
weight):** the oracle fires GENUINELY end-to-end through the REAL production Scan entry
`grpcweb_oracle::run` (the exact fn `main.rs` Command::Scan invokes) — a production-`synthesize`d
grpc-web frame leaves over a real loopback socket through the existing gated destructive
`Harness::inject_proto` door, and `Supported`+`Finding` derive from a genuinely decoded cross-tenant
witness (not a bypass mock, not a hard-coded pass); PolicyBlocked without `--allow-destructive`
(neutral gate-deny, no byte leaves). **SC2:** `Locus::ProtoBody` is ID-bearing (`field_path` + `key()`
+ real `locus_value`/`rebuild_sibling_url` arms, round-trip proven); the oracle reuses the v5
`RelationTrials.cross_tenant`/`classify_cross_tenant` methodology, fires only on a decoded witness, and
the PERMISSION_DENIED firing negative control does not fire. **SC3:** GRPCWEB-04 rewritten (false
source-scan prohibitions deleted, direct-client prohibition delegated to `sec_regression`,
synthesize-None kept for the non-covered case); decoded VALUES never enter findings/output (SEC-02,
non-vacuous). **SC4:** runtime §9.3 statuses discriminated, STATIC rows unchanged; default byte-unchanged
(sha `a7753795…`, Cargo.lock empty, nm 5/5, crawl.rs untouched), banned-dep exit 0, sec_regression 14/0
+ test-bypass fires, no_smuggle 1/0, clippy 0 new. Builds green ×4; reflect 653/0, default 388/0. One
non-blocking observation (`execute` reachable only via the deliberately-unwired op-loop) recorded — does
not undermine the fired end-to-end oracle. FORK 1 Option A honesty + the ONE gated door held.
