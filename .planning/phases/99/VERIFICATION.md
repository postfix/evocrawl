---
phase: 99
title: Correlate (Scan-path, names-only) + honesty matrix hardening [FORK 1 = Option A] — verification
author: qa
responsible: qa
verdict: passed
---

# Phase 99 — VERIFICATION (independent pass, goal-backward)

Verified against code REALITY (live cargo output + reading the committed tests/code at HEAD
`f322d56`), NOT the SUMMARY. Cargo is authoritative for Rust build/test truth. Every row cites the
actual command output or `file:line` observed. Phase operates under the co-driver ruling (CONTEXT
§"Scope decision in force — Option A"): `correlate` is a **Scan-path, NAMES-ONLY** producer-consumer
link producer (reachable where the reflection pools live, surfaced on `report.discovery_links`);
feeding the Crawl op-reveal loop (`observe_links`→`ObservedOpRevealMap`→`Engine::run`) is honestly
DEFERRED (out-of-reach under Option A) — must NOT be faked. `crawl.rs` untouched.

## SC1 — GRPCWEB-11: Scan-path names-only correlate (reachable, names-only, honest provenance) → **PASS**

**This is the phase crux — given special weight: correlate must be REACHABLE (not dead code),
NAMES-ONLY (no value leak), with a NON-VACUOUS redaction control.**

| Criterion | Evidence | Verdict |
|---|---|---|
| correlate REACHABLE in the Scan path (not dead code) | `main.rs:820-840` Command::Scan builds `observations` from `attack_surface.grpcweb_endpoints` and calls `grpcweb_reflect_adapter.correlate(&observations)` (`main.rs:839`), gated `all(proto-grpcweb-reflect, discover)`; `main.rs:1144-1145` folds `grpcweb_effect_links` onto `report.discovery_links` (the existing OUT-16 carrier). Compiles + links in the reflect+discover build (`cargo build --features discover,proto-grpcweb-reflect` → Finished, EXIT 0). The positive test drives the SAME trait `correlate` entry over a pool-carrying adapter (`grpcweb_correlate.rs:140`) | PASS |
| Emits a real names-only producer→consumer `EffectLink` on a NAME match | `correlate_emits_names_only_producer_consumer_link` (`grpcweb_correlate.rs:135-150`): a net-free `descriptor_pool_from_files` fixture (`store.Store` CreateItem→Item{id,owner}, GetItem consumes {id}); asserts `links.len()==1`, `producer=="grpcweb store.Store/CreateItem"`, `consumer=="grpcweb store.Store/GetItem"`, `identifier=="id"`. Run: `--test grpcweb_correlate` → **4/0** | PASS |
| `identifier` carries a field NAME, never a value; impl reads decoded VALUE only for presence | `grpcweb_correlate_with_pools` (`grpcweb.rs:858-908`): `EffectLink.identifier` = `a.produced.intersection(&b.consumed)` — a field NAME from `MessageDescriptor::fields().map(f.name())`. `decoded_present_output_names` (`grpcweb.rs:916-930`) decodes the response body then `filter(f -> dm.has_field(f)).map(f.name())` — the decoded VALUE is read ONLY via `has_field` (presence), NEVER placed in the link (doc `grpcweb.rs:910-914`) | PASS |
| Value-redaction control is NON-VACUOUS | `correlate_never_leaks_a_decoded_value` (`grpcweb_correlate.rs:176-204`): the `CreateItem` response body is a REAL `Item{id=42, owner=PLANTED_SECRET}` frame; asserts none of producer/consumer/identifier contain `PLANTED_SECRET`, THEN independently decodes the SAME body via `grpcweb_reflect::decode_message` and asserts `owner.as_str()==Some(PLANTED_SECRET)` (`:199-203`) — proving the value IS genuinely decodable yet absent. Run: PASS | PASS |
| Deterministic + deduped | `correlate_is_deterministic_and_deduped` (`grpcweb_correlate.rs:155-171`): repeated observations dedup to `len==1`, byte-stable across runs. Impl uses `BTreeSet` for ops (`seen`, `grpcweb.rs:868`) + links (`grpcweb.rs:889`). Run: PASS | PASS |
| Uncovered service → nothing (observe-only ceiling) | `correlate_yields_nothing_for_uncovered_service` (`grpcweb_correlate.rs:209-217`): `other.Svc` not in any pool ⇒ `links.is_empty()`. Impl `grpcweb.rs:881-883` skips ops no cached pool covers. Run: PASS | PASS |
| Non-reflect `grpcweb_correlate` stays EMPTY (gated) | `grpcweb.rs:842-845` `#[cfg(all(discover, not(proto-grpcweb-reflect)))] fn grpcweb_correlate(_obs)->Vec<EffectLink>{ Vec::new() }`; trait override branches (`grpcweb.rs:663-674`): non-reflect→`grpcweb_correlate`, reflect→`grpcweb_correlate_with_pools`. `grpcweb_correlate_is_honestly_empty` runs on the plain `--features discover` graph (**10/0**) AND the reflect graph (pool-less adapter ⇒ empty, in the **10/0** discover,reflect run) | PASS |
| Provenance/evidence honesty: single obs Unconfirmed, never Confirmed | `grpcweb_single_observation_is_unconfirmed_never_confirmed` (`discover_grpcweb.rs:264-284`): asserts `provenance==Observed`, `evidence_status==Unconfirmed`, `!= Confirmed`. Impl `grpcweb_normalize` (`grpcweb.rs:825-835`) sets `DiscoveryProvenance::Observed` + `DiscoveryEvidence::Unconfirmed`. Run: PASS | PASS |
| No `TraceInferred` (closed-enum anti-inference RT-07) | `grep TraceInferred src/` → matches ONLY in doc/comments of the closed enums (`mod.rs:143,167,176,198` — "NO `TraceInferred` variant") + `report.rs:336` doc; NO settable variant exists in `DiscoveryProvenance` (`mod.rs:152-168`) or `DiscoveryEvidence` (`mod.rs:170-199`) | PASS |

**Anti-dead-code / anti-leak judgment:** correlate is live production code in the reflect+discover
build — `main.rs` Command::Scan invokes the exact trait `correlate` the positive test drives, and
surfaces the links on `report.discovery_links`. The link `identifier` is provably a shared field NAME;
the decoded value is read only via `has_field` for presence and the redaction control is non-vacuous
(same body decodes to the planted secret, which reaches none of the link fields). **SC1 met.**

## SC2 — GRPCWEB-12: full §9.3 honesty matrix (static axis unchanged; runtime axis across 3 formats) → **PASS**

| Criterion | Evidence | Verdict |
|---|---|---|
| STATIC `report_capability` rows unchanged + never-Supported control on static `import` | `grpcweb_report_capability_static_rows_unchanged` (`discover_grpcweb.rs:288-309`): `discover`=Supported, `import`=Degraded, `execute`=Supported, `mutate`=PolicyBlocked, + `assert_ne!(import, Supported)` control. `git show --stat f322d56` shows NO change to the static rows in `grpcweb.rs` (only correlate fns added). Run: PASS | PASS |
| RUNTIME per-endpoint status matrix renders `Supported`/`PolicyBlocked`/`NotObserved`/`Degraded` across JSON, NDJSON, SARIF | `grpcweb_runtime_status_matrix_renders_across_json_ndjson_sarif` (`protocol_output.rs:+415..+478`): builds 4 endpoints (one per status), asserts the `{supported,policy_blocked,not_observed,degraded}` set renders in JSON (`grpcweb_endpoints[].schema_coverage`), NDJSON (`kind=="grpcweb_endpoint"` records), and SARIF (`evocrawl/grpcweb_runtime_status` bag). Run: `--test protocol_output` → **7/0** | PASS |
| Runtime axis DISTINCT from static axis | SARIF: runtime rides its OWN run-level PropertyBag `evocrawl/grpcweb_runtime_status` (`sarif.rs:222-228`, gated `feature="proto"`, added only when `grpcweb_endpoints` non-empty), separate from the STATIC `evocrawl/adapter_capabilities` bag (`sarif.rs:210-216`). The test asserts BOTH bags present + distinct (`protocol_output.rs:+469..+477`) | PASS |

## SC3 — invariants (byte-unchanged / deps / gates / deferral honesty) → **PASS**

| Criterion | Evidence | Verdict |
|---|---|---|
| Default binary byte-unchanged (dep-graph sha) | `cargo tree -e no-dev \| sha256sum` ⇒ `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34` — EXACT pinned match | PASS |
| Cargo.lock diff empty (zero new deps) | `git show --stat f322d56 \| grep -c Cargo.lock` = **0** | PASS |
| `crawl.rs` NOT changed (Option A — no Crawl op-loop registration) | `git show --stat f322d56 \| grep -c crawl.rs` = **0** (crawl.rs absent from the diff) | PASS |
| Deferral is REAL, not faked (no grpc-web op-reveal wiring added) | Whole-diff grep `observe_links\|ObservedOpRevealMap\|Engine::run\|register.*GrpcWeb\|op_reveal` matches ONLY `.planning/` doc prose (CONTEXT:32,64 / SUMMARY:207,301) — **ZERO src/ wiring**. Correlate surfaces on `report.discovery_links` (output), never into the Crawl coordinator | PASS |
| nm cfg-coverage (reflect symbols absent default + discover-only; present reflect) | `--test grpcweb_reflect_cfg_coverage` ⇒ **5/0** (incl. `default_rlib_has_no_reflect_only_symbols`, `discover_only_build_has_no_reflect_lift_symbols`, `negative_control_reflect_rlib_contains_reflect_symbols`, `no_always_compiled_source_diff_under_reflect_cfg`) | PASS |
| banned-dep gate green | `bash scripts/banned-dep-gate.sh` ⇒ exit **0**; "PASS: default binary graph carries no banned dependency class (BUILD-07)" | PASS |
| sec_regression green + test-bypass firing control FIRES | `--test sec_regression` (discover,proto-grpcweb-reflect) = **14/0**; (default) = **10/0**; `--features test-bypass --test sec_regression` ⇒ **5 FAILED** (fire as designed) incl. `protocol_send_monopoly_no_direct_reqwest_in_protocol` + `review03_send_monopoly_no_direct_reqwest_in_detect` — non-vacuity proven | PASS |
| no_smuggle intact | `--test h2desync_no_smuggle` ⇒ **1/0** | PASS |
| clippy 0 new | reflect+discover = **1** real warning (`contains()` → `iter().any()`, the P98 sarif.rs baseline) + 1 summary line; default = **1** identical. default == reflect ⇒ 0 attributable to P99 | PASS |
| Decoded VALUES never enter `EffectLink`/evidence/output | `decoded_present_output_names` returns field NAMES only (`grpcweb.rs:924-928`); redaction control non-vacuous (SC1); `report.discovery_links` receives only `{producer,consumer,identifier}` all-NAME `EffectLink`s | PASS |

## Builds / tests → **PASS**

| Check | Evidence | Verdict |
|---|---|---|
| `cargo build` (default) | Finished, EXIT 0 | PASS |
| `cargo build --features proto-grpcweb-reflect` | Finished, EXIT 0 | PASS |
| `cargo build --features discover` | Finished, EXIT 0 | PASS |
| `cargo build --features discover,proto-grpcweb-reflect` | Finished, EXIT 0 | PASS |
| `cargo test --features discover,proto-grpcweb-reflect` | **660 passed / 0 failed** (matches SUMMARY; +7 over P98's 653) | PASS |
| `cargo test` (default) | **388 passed / 0 failed** (unchanged — P99 tests reflect/discover/proto-gated) | PASS |
| Named key tests | `correlate_emits_names_only_producer_consumer_link`, `correlate_never_leaks_a_decoded_value`, `correlate_is_deterministic_and_deduped`, `correlate_yields_nothing_for_uncovered_service` — **4/0**; `grpcweb_single_observation_is_unconfirmed_never_confirmed`, `grpcweb_report_capability_static_rows_unchanged`, `grpcweb_correlate_is_honestly_empty` — in **10/0**; `grpcweb_runtime_status_matrix_renders_across_json_ndjson_sarif` — in **7/0** | PASS |

## Invariants preserved (Hoare Q) → **PASS**
- **NAMES-ONLY `EffectLink` (SEC-02):** `identifier` = a shared decoded field NAME; the decoded VALUE
  is read only via `has_field` for presence (`grpcweb.rs:924-928`) and never emitted — non-vacuous
  redaction control proves the same body decodes to the planted secret yet it reaches no link field.
- **Closed provenance/evidence (no `TraceInferred`); single obs never `Confirmed`:** enums are closed
  (`mod.rs:152-168`, `170-199`), `grpcweb_normalize` sets `Observed`/`Unconfirmed`, test-pinned.
- **Correlate reachable, NOT wired into the Crawl op-loop:** `main.rs` Command::Scan invokes it and
  surfaces links on `report.discovery_links`; whole-diff grep finds ZERO `observe_links`/`Engine::run`/
  op-loop wiring in src/ — deferral is documented, not faked; `crawl.rs` untouched.
- **Static axis unchanged; only runtime axis moves:** static `report_capability` rows test-pinned
  unchanged (+ never-Supported control); runtime axis is its OWN SARIF PropertyBag, distinct.
- **Byte-unchanged default:** sha `a7753795…` (exact), Cargo.lock diff 0, nm cfg-coverage 5/0, every
  reflect/correlate symbol feature-gated; no new egress/client (no new door added by this commit).

## Overall verdict: **PASS**
All three success criteria proven against code reality. **SC1 (crux, special weight):** the Scan-path
names-only `correlate` is REACHABLE production code — `main.rs` Command::Scan invokes the exact trait
`correlate` the positive test drives and surfaces the links on `report.discovery_links`; the emitted
`EffectLink.identifier` is provably a shared field NAME, the decoded value is read only for presence
via `has_field`, and the value-redaction control is NON-VACUOUS (the same body decodes to the planted
secret, which reaches no link field); the non-reflect build keeps `correlate` honestly EMPTY; single
observations render `Unconfirmed` and `TraceInferred` has no settable variant. **SC2:** the STATIC
`report_capability` rows are unchanged (+ never-Supported control on static `import`); the RUNTIME
per-endpoint status matrix renders `Supported`/`PolicyBlocked`/`NotObserved`/`Degraded` across JSON,
NDJSON, and SARIF, on a runtime axis DISTINCT from the static `adapter_capabilities` axis. **SC3:**
default byte-unchanged (sha `a7753795…`, Cargo.lock 0, nm 5/0, crawl.rs untouched), banned-dep exit 0,
sec_regression 14/0 + test-bypass fires, no_smuggle 1/0, clippy 0 new; the Crawl op-reveal-loop feeding
is genuinely DEFERRED (zero src/ wiring — documented, not faked). Builds green ×4; reflect 660/0,
default 388/0. FORK 1 Option A honesty + the ONE gated door held. **No gaps found.**
