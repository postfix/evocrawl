---
author: architect
phase: 106
requirements: [OUT-20, SEC-19, BUILD-33, BUILD-34]
---

# Phase 106 — Context (Honest output, safety, determinism, release & close)

## Phase boundary

The FINAL v18.0 phase. P101–105 (COMMITTED, HEAD `98f6d22`) shipped the three gRPC-completion legs:
Leg 2 import (runtime `schema_coverage` lift), Leg 3 mutation family (SQLi/SSTI Firm,
mass-assignment/robustness, `PolicyBlocked` without `--allow-destructive`), Leg 1 native-h2 transport
(VIABLE, gated door `inject_h2_reflect`, runtime reach lift). Static §9.3 rows stayed at their honest
ceilings (runtime-axis lifts only). P106 renders the lifted capability table + new finding classes
honestly across all three machine formats, re-asserts the WHOLE safety spine + determinism, verifies
the byte-unchanged/release legs, and refreshes README + docs/ARCHITECTURE.

## Decisions

- **Wire the mutate RUNTIME status into the report (the P103→P106 handoff).** P103 shipped the
  per-family `OracleStatus` verdict but only LOGGED it; the finding classes rendered but a
  `PolicyBlocked`/`NotObserved`/`Degraded` mutate family produced NO report artifact (a latent OUT-20
  "false clean / silent omission" gap). P106 surfaces it as a new gated `ScanReport` field
  `grpcweb_mutate_status: Vec<GrpcWebMutateStatus>` (`proto-grpcweb-mutate`-gated,
  `skip_serializing_if` empty) rendered in JSON (serde), NDJSON (a new `write_ndjson` block), and
  SARIF (`evocrawl/grpcweb_mutate_status` PropertyBag) — mirroring the existing
  `grpcweb_runtime_status` axis. This is the "wire missing rendering in report.rs/sarif.rs" the phase
  brief flagged.
- **Runtime axes stay DISTINCT from the STATIC rows.** The four STATIC §9.3 rows
  (discover=Supported / import=Degraded / execute=Supported / mutate=PolicyBlocked) render via
  `evocrawl/adapter_capabilities` unchanged (honest ceilings). The LIFTS ride separate axes:
  `evocrawl/grpcweb_runtime_status` (import `schema_coverage` + native-h2 `reflect_transport`) and the
  new `evocrawl/grpcweb_mutate_status`.
- **Add an explicit reflection-recon determinism assertion.** The seeded-mutation path already had
  `plan_is_deterministic_same_seed_same_frames`; the reflection recon encode (pure, RNG-free) lacked a
  dedicated same-input⇒same-output assertion, so P106 adds `reflection_recon_encode_is_deterministic`
  to complete the net-free determinism suite over every new stochastic/recon path.

## Canonical refs

- `.planning/ROADMAP.md` (Phase 106) — success criteria 1–4.
- `.planning/REQUIREMENTS.md` — OUT-20 (:250), SEC-19 (:254), BUILD-33 (:264), BUILD-34 (:278).

## Code context (real symbols)

- Output: `src/report.rs` (`AttackSurface`, `write_ndjson`), `src/detect/mod.rs`
  (`ScanReport` + `write_ndjson` + `run_scan`), `src/detect/sarif.rs` (`to_sarif`, `rule_for`,
  `result_for`, `cwe_help_uri`).
- Status machinery: `src/capability.rs::honest_status`, `src/detect/grpcweb_oracle.rs::OracleStatus`,
  `src/detect/grpcweb_mutate.rs::{run, GrpcWebMutateStatus}`, the STATIC
  `GrpcWebAdapter::report_capability` (grpcweb.rs:740 — four rows).
- Findings: `grpcweb-mutate-{sqli 89, ssti 1336, mass-assignment 915, robustness 20}` (never CWE-840).
- Safety spine: `Harness::inject_h2_reflect` (Leg 1 door), `Harness::inject_proto_metered` (Leg 3),
  `src/transport/h2grpc.rs` (walled), gates `tests/{sec_regression, h2desync_no_smuggle,
  banned_dep_gate, v18_cfg_coverage}.rs`.
