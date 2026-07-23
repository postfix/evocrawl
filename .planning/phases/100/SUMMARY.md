---
phase: 100
title: Output + final gates + musl release + docs — SUMMARY [FORK 1 = Option A]
requirements: [OUT-19, BUILD-31, BUILD-32]
status: complete
verdict: passed
---

# Phase 100 — SUMMARY

The v17.0 **finalization** phase. P96–P99 shipped the reflect substrate, read-safe recon, the honest
`Supported` schema-aware BOLA/IDOR oracle, and the Scan-path names-only correlate + honesty matrix.
P100 closes the milestone surface: the reflection-recovered gRPC-Web schema is proven to serialize
honestly across **all three** report formats, determinism is proven byte-for-byte, **every** gate
passes on the full v17 surface, the musl static-PIE release is built + `ldd`-clean **locally**, and
the contributor docs (README + `docs/BUILD.md`) carry an honest `proto-grpcweb-reflect` entry. No new
feature/oracle/correlate behavior — finalization only. Everything remains reflect/discover-gated ⇒ the
default single-static-musl binary is byte-unchanged.

## What shipped (finalization — no behavior change)

- **OUT-19 output-layer proof (NEW test, gated `all(discover, proto-grpcweb-reflect)`)** —
  `tests/grpcweb_reflect_output.rs`. The reflect path is driven net-free (an in-tree `DescriptorPool`
  from canned FDP bytes; `GrpcWebAdapter::with_reflect_pools` + `normalize` over an observation whose
  DATA frame carries a planted, decodable secret), and the resulting `ScanReport` — carrying the
  recovered `inferred_schema` (service/method + field NAMES + protobuf TYPE labels) on
  `discovered_operations`, the runtime `schema_coverage=supported` on `grpcweb_endpoints`, and the
  static ceiling on `adapter_capabilities` — is serialized across **JSON / NDJSON / SARIF**. Per
  format: the schema **shape** renders (service/method/names/types present) and the decoded field
  **VALUE never appears** (SEC-02). Non-vacuity is a real control: `control_planted_value_is_decodable`
  proves the same body decodes to the secret, so its absence is genuine redaction.
- **§9.3 two axes, never conflated** — `static_ceiling_and_runtime_status_render_on_separate_sarif_axes`
  asserts the STATIC ceiling (`evocrawl/adapter_capabilities`, grpc-web `import` row stays `degraded`)
  and the RUNTIME per-endpoint status (`evocrawl/grpcweb_runtime_status`, lifted `supported`) are
  DISTINCT SARIF PropertyBags with structurally distinct rows (a runtime row has no `capability`; a
  static row has no `schema_coverage`).
- **BUILD-32 determinism (NEW test)** — `reflect_output_serialization_is_deterministic`: decode+
  serialize the same fixture twice ⇒ **byte-identical** JSON, NDJSON, AND SARIF. Confirms the P99
  BTreeSet/sort discipline holds end-to-end (no HashMap iteration, timestamp, or RNG leaks into order).
- **Serialization was already complete** — the recovered schema rides `RecoveredOperation.inferred_schema`
  + `GrpcWebEndpoint.schema_coverage`, already serialized in all three formats by P89/P97/P99; P100
  finalized + tested it per format. No `report.rs`/`sarif.rs` source change was required (confirmed:
  `git diff --stat` on tracked files is empty).
- **Docs (SC4)** — `README.md` gained a dedicated **"gRPC-Web schema recovery (v17,
  `proto-grpcweb-reflect`)"** subsection (off-by-default; prost/prost-reflect in that graph only;
  grpc-go-class read-safe reflection recovery through the one gated read door; names+types only, never
  values; runtime-vs-static axis split; reflection-off/non-grpc-go/Envoy-grpcwebproxy-traefik stay
  Degraded — FORK 1 = Option A, no native-h2; destructive-gated schema-aware BOLA/IDOR oracle).
  `docs/BUILD.md` gained a feature-matrix row (`~+0.45 MB`, reflect graph only, static ✅) + an honest
  note. No overclaim (grpc-go-class only).

## Gate evidence

```yaml
gate_result:
  phase: 100
  verdict: passed
  default_cargo_tree_sha256: "a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34 (== pinned; unchanged)"
  cargo_lock_diff: empty
  tracked_source_diff: "empty — P100 adds only tests/grpcweb_reflect_output.rs (untracked) + docs; no always-compiled src change"
  builds_green: [default, proto-grpcweb-reflect, discover, "discover,proto-grpcweb-reflect"]
  cargo_test_discover_proto_grpcweb_reflect: "666 passed / 0 failed (was 660 at P99; +6 P100 output tests)"
  cargo_test_default: "388 passed / 0 failed (unchanged — P100 tests are reflect+discover-gated)"
  banned_dep_gate: "exit 0 (PASS) — reflect clause + positive membership + firing controls + PROTOBUF_BANNED all pass"
  banned_dep_positive_membership: "prost PRESENT in proto-grpcweb-reflect AND in discover,proto-grpcweb-reflect; prost ABSENT from plain discover; reflect graph adds EXACTLY {either,itertools,prost,prost-derive,prost-reflect,prost-types} over default"
  banned_dep_firing_control: "reflect_synthetic_control FIRES on prost-build/tonic/aws-lc-sys; clean on the prost family"
  nm_cfg_coverage: "grpcweb_reflect_cfg_coverage 5/5 (reflect symbols present in reflect rlib, absent from default; discover-only build has no lift symbols)"
  sec_regression: "14 passed / 0 failed (discover,proto-grpcweb-reflect); 10 passed / 0 failed (default)"
  sec_regression_test_bypass_firing: "FIRES (review03_send_monopoly_no_direct_reqwest_in_detect FAILS under --features test-bypass — non-vacuity proven)"
  no_smuggle: "1 passed / 0 failed (h2desync_no_smuggle)"
  clippy_new_warnings: 0
  clippy_baseline_note: "pre-existing baseline (incl. sarif.rs and named integration tests) unchanged; the new test file adds 0 attributable clippy warnings"
  musl_release:
    built_locally: true
    reason: "x86_64-unknown-linux-musl target + /usr/bin/musl-gcc BOTH present on this host — a real local build, not the CI-only caveat"
    default: "static-pie linked; ldd => statically linked; BuildID 6c834e75b069f8e71c6d88e8c0b93545f79052da; ~6.45 MB"
    proto_grpcweb_reflect: "static-pie linked; ldd => statically linked; BuildID d6639c4acb5cd6076f195ddf9ac40a442654cf42; ~6.90 MB (+~0.45 MB)"
  determinism_test: "reflect_output_serialization_is_deterministic — PASS (JSON + NDJSON + SARIF byte-identical on re-run)"
  output_serialization_tests:
    - "control_planted_value_is_decodable (non-vacuity control: the planted VALUE genuinely decodes) — PASS"
    - "recovered_schema_shape_and_sec02_in_json (shape present; decoded VALUE absent) — PASS"
    - "recovered_schema_shape_and_sec02_in_ndjson (shape present + tagged grpcweb_endpoint record; VALUE absent) — PASS"
    - "recovered_schema_shape_and_sec02_in_sarif (shape present; VALUE absent) — PASS"
    - "static_ceiling_and_runtime_status_render_on_separate_sarif_axes (import stays degraded; runtime lifted supported; axes structurally distinct) — PASS"
  docs_updated: [README.md, docs/BUILD.md]
  invariants:
    - "default binary byte-unchanged (sha == a7753795…, Cargo.lock diff empty, nm cfg-coverage holds, no tracked src change)"
    - "decoded field VALUES never serialize in any of JSON/NDJSON/SARIF (SEC-02, non-vacuous)"
    - "static ceiling + runtime per-endpoint statuses on SEPARATE SARIF axes"
    - "no overclaim in docs: grpc-go-class only; reflection-off/non-grpc-go/spec-compliant-grpc-web stay Degraded; FORK 1 = Option A (no native-h2)"
    - "prost/prost-reflect in the reflect graph ONLY; no new egress/client/scope; no new deps (Cargo.lock clean)"
```

## Non-goals honored (deferred to milestone close)

- Deep `docs/` architecture refresh + `.planning/codebase/` map refresh — the archaeologist's
  milestone-CLOSE step, not P100.
- Security review + MILESTONE-AUDIT — milestone close.
- Any new feature / oracle / correlate behavior — P100 is finalization only; no scope creep.
