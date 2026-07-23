---
phase: 100
title: Output + final gates + musl release + docs [FORK 1 = Option A] — verification
author: qa
responsible: qa
verdict: passed
---

# Phase 100 — VERIFICATION (independent pass, goal-backward)

Verified against code REALITY (live cargo/git/ldd/nm output + reading the committed
tests/code/docs at HEAD `a563bc9`), NOT the SUMMARY. Cargo is authoritative for Rust
build/test truth. Every row cites the actual command output or `file:line` observed.
P100 is the v17.0 **finalization** phase: serialize recovered schema honestly across all
three formats, prove determinism, pass every gate on the full v17 surface, ship the musl
static-PIE release, update contributor docs — no new feature/oracle behavior.

## SC0 — Byte-unchanged default (HARD gate) → **PASS**

| Criterion | Evidence | Verdict |
|---|---|---|
| default `cargo tree -e no-dev \| sha256sum` == pinned | ⇒ `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34` — EXACT pinned match | PASS |
| Cargo.lock diff empty (zero new deps) | `git show --stat a563bc9 \| grep -c Cargo.lock` = **0** | PASS |
| No always-compiled src file changed by the commit | `git show --name-only a563bc9 \| grep -E '^(src/\|build.rs\|Cargo.toml\|Cargo.lock)'` ⇒ **NONE**. Full commit touches only: `.planning/phases/100/{CONTEXT,PLAN,SUMMARY}.md`, `README.md`, `docs/BUILD.md`, `tests/grpcweb_reflect_output.rs` (NEW, +300) | PASS |

## SC1 — OUT-19: recovered schema serializes honestly across JSON/NDJSON/SARIF; SEC-02 non-vacuous; two axes distinct → **PASS**

**Phase crux (special weight): schema NAMES+TYPES must render in all three formats while
decoded VALUES never serialize, with a NON-VACUOUS redaction control.**

| Criterion | Evidence | Verdict |
|---|---|---|
| SEC-02 non-vacuity control is REAL | `control_planted_value_is_decodable` (`grpcweb_reflect_output.rs:188-201`): decodes the SAME `EchoReply` body via `resolve_message`+`decode_message` and asserts `get_field_by_name("reply").as_str() == Some(SECRET)` — proves the planted `SECRET="hunter2-super-secret-token@example.com"` IS genuinely decodable, so its absence below is real redaction, not a value never present | PASS |
| Schema shape (service/method + field NAMES + TYPE label) renders in JSON; VALUE absent | `recovered_schema_shape_and_sec02_in_json` (`:203-214`): asserts `["echo.EchoService","Echo","message","reply","string"]` all `contains`, THEN `!json.contains(SECRET) && !json.contains("hunter2")`. Report built by the REAL reflect path: `GrpcWebAdapter::with_reflect_pools(...).normalize(obs)` over a body carrying the planted SECRET (`:140-155`), asserting `inferred_schema.is_some()`. Run: PASS (in 666/0) | PASS |
| Same in NDJSON + tagged record | `recovered_schema_shape_and_sec02_in_ndjson` (`:216-227`): same tokens via real `report.write_ndjson`, asserts `contains("\"grpcweb_endpoint\"")` tagged line, VALUE absent | PASS |
| Same in SARIF | `recovered_schema_shape_and_sec02_in_sarif` (`:229-239`): tokens present in `to_sarif(&report)` blob, VALUE absent | PASS |
| Static ceiling + runtime per-endpoint on SEPARATE, structurally-distinct axes | `static_ceiling_and_runtime_status_render_on_separate_sarif_axes` (`:243-280`): two distinct PropertyBag keys `evocrawl/adapter_capabilities` (static) vs `evocrawl/grpcweb_runtime_status` (runtime); STATIC grpc-web `import` row stays `degraded`; RUNTIME row lifted `supported`; asserts runtime row has NO `capability` field AND every static row has NO `schema_coverage` field — never merged. Run: PASS | PASS |
| Serialization was already complete (no src change needed) | Recovered schema rides `RecoveredOperation.inferred_schema` + `GrpcWebEndpoint.schema_coverage`, serialized in all 3 formats by prior phases; SC0 confirms zero tracked src diff | PASS |

## SC2 — BUILD-31: final gate sweep → **PASS**

| Criterion | Evidence | Verdict |
|---|---|---|
| nm cfg-coverage (reflect symbols absent default/discover-only; present reflect + negative control) | `--test grpcweb_reflect_cfg_coverage` (discover,proto-grpcweb-reflect) ⇒ **5 passed / 0 failed** | PASS |
| banned-dep gate exit 0 | `bash scripts/banned-dep-gate.sh` ⇒ `PASS: default binary graph carries no banned dependency class`, EXIT **0** | PASS |
| Positive membership: prost PRESENT in reflect graph AND `discover,proto-grpcweb-reflect`, ABSENT from plain `discover` | gate script `:419-423` asserts `prost` NOT in `--features discover` and PRESENT in `--features discover,proto-grpcweb-reflect`; output: "proto-grpcweb-reflect graph permits prost family … adds EXACTLY {either,itertools,prost,prost-derive,prost-reflect,prost-types} over default; prost stays OUT of plain discover" | PASS |
| Firing (synthetic) control | gate output: "reflect detector … FIRES on prost-build + tonic + aws-lc-sys" (clean on the prost family); also generic banned-class + race + h2probe detectors FIRE on fabricated `aws-lc-sys`/`*-sys`/`tonic`/`h2`/`prost-build` graphs | PASS |
| PROTOBUF_BANNED still enforced on proto-grpcweb/discover | gate `:165` `PROTOBUF_BANNED='\b(protobuf\|…\|prost\|prost-build\|…\|tonic\|tonic-build)\b'`; `:419-420` fails if `prost` leaks into plain `discover` (invariant holds — gate exit 0) | PASS |
| clippy 0 NEW across both graphs | default `cargo clippy` = **2** lines; `--features discover,proto-grpcweb-reflect` = **2** lines; both are the identical single pre-existing `sarif.rs contains()→iter().any()` baseline warning + its summary line (verbatim identical between graphs) ⇒ **0 attributable to P100** | PASS |

## SC3 — BUILD-32: determinism + musl static-PIE release → **PASS**

| Criterion | Evidence | Verdict |
|---|---|---|
| Determinism: repeated decode+serialize byte-identical across all 3 formats | `reflect_output_serialization_is_deterministic` (`:284-300`): builds the fixture twice and `assert_eq!` on JSON (`to_string_pretty`), NDJSON (`write_ndjson`), AND SARIF (`to_sarif` serialized) — all byte-identical. Run: PASS (in 666/0) | PASS |
| musl target present locally (not a CI-only caveat) | `rustup target list --installed \| grep musl` ⇒ `x86_64-unknown-linux-musl`; `/usr/bin/musl-gcc` + `/usr/local/bin/x86_64-linux-musl-gcc` present | PASS |
| musl release built + statically linked — default | `cargo build --release --target x86_64-unknown-linux-musl` ⇒ Finished; `file` ⇒ `ELF 64-bit … static-pie linked, BuildID[sha1]=6c834e75b069f8e71c6d88e8c0b93545f79052da, stripped`; `ldd` ⇒ `statically linked`. Size 6763168 B (~6.45 MB). BuildID EXACTLY matches SUMMARY | PASS |
| musl release built + statically linked — proto-grpcweb-reflect | `cargo build --release --target x86_64-unknown-linux-musl --features proto-grpcweb-reflect` ⇒ Finished; `file` ⇒ `static-pie linked, BuildID[sha1]=d6639c4acb5cd6076f195ddf9ac40a442654cf42, stripped`; `ldd` ⇒ `statically linked`. Size 7230144 B (~6.90 MB, +~0.45 MB). BuildID EXACTLY matches SUMMARY | PASS |

Note: the `banned-dep-gate.sh` musl leg self-reports `SKIPPED … CI-ONLY` on its own toolchain
probe, but the musl static-PIE binaries were independently BUILT and `ldd`-verified here as
static — the engineer's local-build claim is REPRODUCED, not a fabricated pass.

## SC4 — Docs honesty → **PASS**

`git show a563bc9 -- README.md docs/BUILD.md` (README +33, docs/BUILD.md +12):

| Criterion | Evidence | Verdict |
|---|---|---|
| README gains honest `proto-grpcweb-reflect` subsection | README `:+460..` "gRPC-Web schema recovery (v17, `proto-grpcweb-reflect`)": off-by-default; prost/prost-reflect in that graph only; byte-unchanged default | PASS |
| grpc-go-class ONLY (no overclaim of spec-compliant grpc-web reach) | README: "for **grpc-go-class** targets" (×3); "reflection-off, non-grpc-go, and Envoy/grpcwebproxy/traefik-fronted (spec-compliant grpc-web) endpoints **stay `Degraded`** — there is no native-HTTP/2 client" | PASS |
| FORK 1 = Option A stated | README: "**(FORK 1 = Option A).** … no native-HTTP/2 client"; docs/BUILD.md: "(FORK 1 = Option A — no native-HTTP/2 client)" | PASS |
| names+types only, values never serialized (SEC-02) | README: "field **NAMES + protobuf TYPE labels only**. Decoded message **VALUES are never serialized** (SEC-02)"; docs/BUILD.md: "field **names + types only**, never values" | PASS |
| two axes honesty (runtime lifted; static ceiling stays Degraded) | README: runtime `schema_coverage` lifted `degraded→supported`; STATIC `import` row "**stays `Degraded`**"; distinct SARIF property bags. docs/BUILD.md echoes | PASS |
| docs/BUILD.md feature matrix row + static ✅ | `\| proto-grpcweb-reflect (v17) \| --features proto-grpcweb-reflect \| ~+0.45 MB \| ✅ (prost/prost-reflect are pure-Rust; reflect graph only) \|` | PASS |

## Builds / tests / regressions → **PASS**

| Check | Evidence | Verdict |
|---|---|---|
| `cargo build` ×4 {default, proto-grpcweb-reflect, discover, discover+reflect} | all `Finished`, EXIT 0 | PASS |
| `cargo test --features discover,proto-grpcweb-reflect` | **666 passed / 0 failed** (matches SUMMARY; +6 over P99's 660) | PASS |
| `cargo test` (default) | **388 passed / 0 failed** (unchanged — P100 tests reflect+discover-gated) | PASS |
| `--test sec_regression` (reflect) / (default) | **14/0** / **10/0** | PASS |
| `--features test-bypass --test sec_regression` fires (non-vacuity) | **5 passed / 5 FAILED** — `review03_send_monopoly_no_direct_reqwest_in_detect`, `protocol_send_monopoly…`, `evo_send_monopoly…`, `race_burst_body…`, `rapid_reset_burst_body…` FAIL as designed | PASS |
| `--test h2desync_no_smuggle` | **1 passed / 0 failed** | PASS |
| new OUT-19 output tests | `control_planted_value_is_decodable`, `recovered_schema_shape_and_sec02_in_{json,ndjson,sarif}`, `static_ceiling_and_runtime_status_render_on_separate_sarif_axes`, `reflect_output_serialization_is_deterministic` — all in the 666/0 run | PASS |

## Invariants preserved (Hoare Q) → **PASS**
- **Default binary byte-unchanged:** dep-tree sha `a7753795…` EXACT, Cargo.lock diff 0, nm
  cfg-coverage 5/0, zero always-compiled src change in the commit.
- **Decoded VALUES never serialize (SEC-02, non-vacuous):** the planted `SECRET` is proven
  decodable (`control_planted_value_is_decodable`) yet absent from JSON, NDJSON, AND SARIF.
- **Static ceiling + runtime per-endpoint on SEPARATE, structurally-distinct SARIF axes:**
  `evocrawl/adapter_capabilities` (import stays `degraded`) vs `evocrawl/grpcweb_runtime_status`
  (lifted `supported`); no field overlap.
- **No new deps/egress/scope:** prost/prost-reflect family in the reflect graph ONLY; banned-dep
  gate exit 0; no new door added by this commit (no tracked src change).
- **Docs honest:** grpc-go-class only; reflection-off/non-grpc-go/spec-compliant-grpc-web stay
  `Degraded`; FORK 1 = Option A (no native-h2); names+types only.

## Overall verdict: **PASS**

All success criteria proven against code reality, no gaps found.
**SC0:** default byte-unchanged (sha `a7753795…` exact, Cargo.lock 0, no always-compiled src edit).
**SC1 (crux):** recovered schema NAMES+TYPES render across JSON/NDJSON/SARIF while the decoded VALUE
never serializes; the redaction control is NON-VACUOUS (same body decodes to the planted secret,
which reaches none of the three outputs); static ceiling and runtime per-endpoint statuses render on
SEPARATE, structurally-distinct SARIF axes.
**SC2:** nm cfg-coverage 5/0, banned-dep gate exit 0 with positive membership (prost in reflect graph
AND `discover,proto-grpcweb-reflect`, absent from plain `discover`) + firing controls + PROTOBUF_BANNED,
clippy 0 new (identical baseline both graphs).
**SC3:** determinism test byte-identical ×3; musl static-PIE release BUILT LOCALLY and `ldd`-verified
static for BOTH default and proto-grpcweb-reflect (BuildIDs `6c834e75…` / `d6639c4a…` match SUMMARY) —
the local-build claim is reproduced, not a CI-only caveat.
**SC4:** README + docs/BUILD.md carry an honest `proto-grpcweb-reflect` entry (grpc-go-class only,
FORK 1 = Option A, names+types only, spec-compliant/non-grpc-go stay Degraded) — no overclaim.
Builds green ×4; reflect 666/0, default 388/0; sec_regression 14/0 (+test-bypass fires 5/5),
no_smuggle 1/0. FORK 1 Option A honesty + the ONE gated door held. **No gaps found.**
