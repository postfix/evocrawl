---
author: architect
phase: 106
verdict: passed
requirements: [OUT-20, SEC-19, BUILD-33, BUILD-34]
---

# Phase 106 — Summary (Honest output, safety, determinism, release & close)

**The v18.0 gRPC-completion milestone is rendered honestly, re-asserted safe, and shipped.** The
lifted capability table + new mutation finding classes round-trip across JSON/NDJSON/SARIF 2.1.0; the
whole safety spine + determinism suite is re-verified; the byte-unchanged default + musl static-PIE
release legs pass; and README + docs/ARCHITECTURE document the three legs, the native-h2 second-socket
disclosure, and the mutation family's scope/consent/RoE. Default single-static-musl binary
byte-unchanged (`cargo tree -e no-dev` sha `a7753795…`; `Cargo.lock`+`Cargo.toml` diff empty).

## What was built

1. **OUT-20 — mutate RUNTIME status wired into the report (the missing rendering).** P103 shipped the
   per-family `OracleStatus` verdict but only LOGGED it, so `PolicyBlocked`/`NotObserved`/`Degraded`
   mutate families vanished from output (an OUT-20 false-clean gap). P106 surfaces it:
   - `src/detect/grpcweb_mutate.rs`: new `pub struct GrpcWebMutateStatus { endpoint, status }` +
     `GrpcWebMutateStatus::new` + `oracle_status_label` (the shared §9.3 vocabulary).
   - `src/detect/mod.rs`: gated `ScanReport.grpcweb_mutate_status` field (`skip_serializing_if`
     empty) + `run_scan` init + a `write_ndjson` block (`kind:"grpcweb_mutate_status"`).
   - `src/detect/sarif.rs`: `evocrawl/grpcweb_mutate_status` run-level PropertyBag (DISTINCT from the
     STATIC `adapter_capabilities` and the reflection/import `grpcweb_runtime_status`).
   - `src/main.rs`: the Scan mutate block now carries the verdicts out and sets the report field.
   The finding classes + CWEs, the import `schema_coverage` lift, and the native-h2 `reflect_transport`
   axis already rendered; the four STATIC §9.3 rows stay their honest ceilings.
2. **Reflection-recon determinism assertion** — `tests/grpcweb_reflect_recon.rs::
   reflection_recon_encode_is_deterministic` (net-free) completes the determinism suite alongside the
   seeded-mutation `plan_is_deterministic_same_seed_same_frames`.
3. **OUT-20 round-trip test** — new `tests/grpcweb_v18_output.rs` (5 tests): every §9.3 row, finding
   class + CWE, mutate runtime status, and `reflect_transport` render across JSON/NDJSON/SARIF; no
   CWE-840; deterministic field order.
4. **Docs** — README v18 section + feature-flag entries; docs/ARCHITECTURE v18 section + 3 flag rows.

## Files touched

Modified (source, all gated): `src/detect/grpcweb_mutate.rs`, `src/detect/mod.rs`,
`src/detect/sarif.rs`, `src/main.rs`.
Modified (tests): `tests/v18_cfg_coverage.rs` (+`src/detect/sarif.rs` in `ALWAYS_COMPILED_EDITED`),
`tests/grpcweb_reflect_recon.rs`, and the mutate-compilable `ScanReport` literals
(`tests/{grpcweb_reflect_output, discover_output, protocol_output, sarif_export, sec_regression}.rs`).
New: `tests/grpcweb_v18_output.rs`.
Modified (docs): `README.md`, `docs/ARCHITECTURE.md`.
UNTOUCHED (deliberate): `report_capability` (STATIC §9.3 rows stay their honest ceilings),
`tests/discover_grpcweb.rs` golden, `Cargo.toml`/`Cargo.lock` (zero dep change).

## Key decisions

- **Surface the mutate runtime status (P103→P106 handoff).** The honest fix for OUT-20's "never a
  false clean" is a rendered per-endpoint verdict, mirroring `grpcweb_runtime_status`. Gated on
  `proto-grpcweb-mutate` + `skip_serializing_if` empty ⇒ default + non-mutate output byte-identical;
  the field strips to HEAD-identical under the source-diff guard (`src/detect/sarif.rs` added to
  `ALWAYS_COMPILED_EDITED`).
- **Only the discover-carrying `ScanReport` literals needed the field.** The inject-only output-test
  literals omit the discover fields, so they cannot compile under the discover-forcing mutate feature
  — left untouched (no latent break).
- **REAL musl builds.** `x86_64-unknown-linux-musl` is installed locally, so BUILD-34 ran the actual
  static-PIE release builds (not a host-target substitution).

## Gate results

- default_sha_held: **y** (`a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34`);
  cargo_lock_default_empty: **y** (Cargo.toml unchanged too).
- OUT-20 round-trip (`grpcweb_v18_output`): **5/5** (all formats; no CWE-840; deterministic).
- SEC-19 firing controls under `--features test-bypass`: **ALL FIRE** — sec_regression
  transport-send-monopoly + `h2grpc` caller-scope + review03-detect (7 FAILED-as-designed);
  h2desync_no_smuggle no_abuse + no_smuggle (2 FAILED-as-designed). Under default they PASS
  (sec_regression 12/12, no_smuggle 2/2).
- SEC-02 hygiene: **pass** (`sec02_injection_finding_never_carries_decoded_response_value`; lib 169/0).
- determinism suite: **pass** (seeded mutation `plan_is_deterministic…` + reflection recon
  `reflection_recon_encode_is_deterministic` + full-report `output_is_deterministic`).
- banned_dep_gate: **15/15**; v18_cfg_coverage: **6/6** (source-diff green); clippy 0 new
  (only PRE-EXISTING `sarif.rs:171` + `grpcweb.rs:786`).
- musl static-PIE release: **default + proto-grpcweb-import + proto-grpcweb-mutate + proto-h2-reflect
  all Finished + ldd `statically linked` (static-PIE)**.
- full default `cargo test`: **green** (exit 0; lib 159/0; every binary ok).

Full observed output in VERIFICATION.md.

## Records

```yaml
gate_result:
  id: OUT-20-honest-output
  phase: 106
  requirement: OUT-20
  evaluator: "tests/grpcweb_v18_output.rs (net-free round-trip) + the wired report field"
  static_rows_render: true          # discover/import/execute/mutate in JSON/NDJSON/SARIF
  finding_classes_cwes_round_trip: true  # sqli 89 / ssti 1336 / mass-assignment 915 / robustness 20
  cwe_840_absent: true
  import_runtime_axis: true         # schema_coverage (evocrawl/grpcweb_runtime_status)
  native_h2_reflect_transport_axis: true  # reflect_transport native-h2 / grpc-web-text
  mutate_runtime_status_axis: true  # NEW evocrawl/grpcweb_mutate_status (supported/not_observed/degraded/policy_blocked)
  deterministic_field_order: true
  verdict: pass
```

```yaml
gate_result:
  id: SEC-19-final
  phase: 106
  requirement: SEC-19
  evaluator: "cargo test --features test-bypass (firing controls) + net-free SEC-02/determinism suites"
  all_three_legs_ride_a_door: true   # inject_h2_reflect (Leg1) / inject_proto_metered (Leg3) / import read-only
  firing_controls_fire: true         # transport send-monopoly + h2grpc caller-scope + no_smuggle companion + review03 detect
  sec02_hygiene: true
  determinism_seeded_mutation: true
  determinism_reflection_recon: true
  verdict: pass
```

```yaml
gate_result:
  id: BUILD-33-final
  phase: 106
  requirement: BUILD-33
  evaluator: "cargo tree sha + git diff + banned_dep_gate + v18_cfg_coverage + clippy"
  default_sha: a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34
  cargo_lock_default_empty: true
  banned_dep_gate: "15/15 (h2-reflect 9-crate union; import/mutate zero-delta; PROTOBUF_BANNED intact)"
  cfg_coverage: "6/6 (nm marker sets + source-diff)"
  clippy_new: 0                      # only pre-existing sarif.rs:171 + grpcweb.rs:786
  verdict: pass
```

```yaml
gate_result:
  id: BUILD-34-release-docs
  phase: 106
  requirement: BUILD-34
  evaluator: "cargo build --release --target x86_64-unknown-linux-musl + ldd/file + docs diff"
  musl_target_installed: true        # REAL builds, not a host substitution
  release_default: "static-pie, statically linked"
  release_proto_grpcweb_import: Finished
  release_proto_grpcweb_mutate: Finished
  release_proto_h2_reflect: "static-pie, statically linked"
  reproducible_hash_leg: "CI-only (carried caveat)"
  docs_refreshed: "README + docs/ARCHITECTURE (three legs + second-socket disclosure + mutation RoE)"
  verdict: pass
```

## Handoff (milestone close)

- v18.0 P101–106 COMPLETE. The driver's SEPARATE close steps remain: the milestone-level security
  review, the codebase MAP refresh, and the MILESTONE-AUDIT.
- The native-h2 reach stays a RUNTIME per-target observation (UNSETTLED-BY-SPIKE) — never claim
  real-Envoy reachability. The second physical egress socket is disclosed + machine-enforced.
- `.smtc/memories/architect-*` remain untracked (do not sweep).
