---
author: architect
phase: 106
---

# Phase 106 — Plan

Success criteria (ROADMAP P106) as acceptance checks. Each maps to a task + a verification.

## Task 1 — OUT-20 honest output (render + round-trip)
- Wire the mutate RUNTIME per-family `OracleStatus` into the report: new gated `ScanReport`
  field `grpcweb_mutate_status: Vec<GrpcWebMutateStatus>` + `write_ndjson` block +
  `evocrawl/grpcweb_mutate_status` SARIF PropertyBag; `main.rs` populates it after `run_scan`.
- Confirm the finding classes + CWEs (SQLi 89, SSTI 1336, mass-assignment 915, robustness 20),
  the import `schema_coverage` lift, and the native-h2 `reflect_transport` axis already render.
- **Acceptance:** a net-free round-trip test (`tests/grpcweb_v18_output.rs`) proves every §9.3 row,
  finding class + CWE, mutate runtime status, and `reflect_transport` render across JSON/NDJSON/SARIF;
  CWE-840 in NONE; serialize-twice byte-identical.

## Task 2 — SEC-19 final (re-assert the whole spine + determinism)
- Confirm all three legs ride a Harness door; the `no_smuggle` companion + `src/transport/**`
  send-monopoly + `h2grpc` caller-scope + per-family/new-door `test-bypass` controls ALL FIRE under
  `--features test-bypass`.
- Confirm the SEC-02 credential/value redaction hygiene test passes.
- Ensure a NET-FREE determinism suite over every new stochastic/recon path (seeded mutation frames +
  reflection recon) — add `reflection_recon_encode_is_deterministic` if missing.
- **Acceptance:** the firing controls FAIL-as-designed under `test-bypass`; SEC-02 hygiene green;
  determinism assertions green.

## Task 3 — BUILD-33 final (byte-unchanged + gates)
- **Acceptance:** DEFAULT `cargo tree -e no-dev | sha256sum` == `a7753795…` + `Cargo.lock` default
  diff empty; `banned_dep_gate` 15/15 (proto-h2-reflect 9-crate union; import/mutate zero-delta;
  PROTOBUF_BANNED intact); all `v18_cfg_coverage` nm marker sets + source-diff green; clippy 0 new.

## Task 4 — BUILD-34 (release + docs)
- **Acceptance:** `cargo build --release --target x86_64-unknown-linux-musl` succeeds and is
  ldd-clean (`statically linked`, static-PIE) for default + each new feature
  (proto-grpcweb-import / -mutate / proto-h2-reflect); reproducible-hash leg CI-only (carried caveat);
  README + docs/ARCHITECTURE refreshed with the three legs, the native-h2 second-socket disclosure,
  and scope/consent/RoE for the mutation family.

## Task 5 — full default suite
- **Acceptance:** full default `cargo test` green.
