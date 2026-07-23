---
author: architect
phase: 103
---

# Phase 103 — Plan (Leg 3: protobuf-body mutation/fuzzing family)

## Tasks → acceptance checks (success criteria = acceptance)

1. **MUTATE-01 strategy engine** in `src/detect/grpcweb_mutate.rs` behind `proto-grpcweb-mutate`
   (zero new crate over reflect+discover).
   - [x] TYPED path: `baseline_message` → `try_set_field(strategy)` (never `.unwrap`; `SetFieldError`
     handled) → `encode_to_vec` → `encode_text_frame` (strategies 1–6).
   - [x] RAW-WIRE path: `type_confusion_frame` (wrong wire type) + `truncated_frame` (post-encode
     byte truncation) — paths `try_set_field` structurally cannot produce.
   - [x] ChaCha-seeded DETERMINISTIC (`ChaCha8Rng::seed_from_u64`); reserved `EnumBudget` partition
     via `inject_proto_metered`; capped payloads (`OVERSIZED_CAP`, `MUTATE_BUDGET`).
   - [x] All sends ride the EXISTING destructive door (`inject_proto_metered`, gate-2 enforced);
     `no_smuggle` untouched; net-free fixtures consume an in-test `DescriptorPool`.

2. **MUTATE-02 Oracle A (schema-aware injection).**
   - [x] SQLi (CWE-89) via the sqli.rs error-fingerprint differential + reflection-exclusion +
     benign control (`mutate_injection_verdict`). **Firm.**
   - [x] SSTI (CWE-1336) via the ssti.rs arithmetic-product materialization (`mutate_ssti_fires`) —
     product vs echo. **Firm.**
   - [x] NoSQLi (CWE-943) **CUT** (MINOR-1 — no clean protobuf operator-differential control).

3. **MUTATE-03/04 Oracle B + Oracle C.**
   - [x] Oracle B (mass-assignment, CWE-915/639): privileged-field set + decoded typed witness vs a
     without-field control (`mutate_mass_assignment_verdict`). **Firm** iff witnessed + control clean,
     else **Tentative**.
   - [x] Oracle C (robustness, CWE-20/248): boundary/enum/omission/oversized/type-confusion/truncated
     vs valid baseline (`mutate_robustness_verdict`). **Tentative** ceiling; **Degraded** on baseline
     error. Each ships a firing + non-firing control.

4. **MUTATE-05 honest status + redaction.**
   - [x] Runtime per-family axis = `OracleStatus` (Supported on fired hit; NotObserved
     applicable-no-hit; Degraded reflection/import-off; PolicyBlocked without `--allow-destructive`).
   - [x] STATIC §9.3 `mutate` row STAYS `PolicyBlocked` (golden `discover_grpcweb.rs` unchanged).
   - [x] SEC-02: evidence carries names + grpc-status + verdict + own payload/product ONLY; dedicated
     redaction hygiene assertion (`sec02_injection_finding_never_carries_decoded_response_value`).

## Wiring + gates
- [x] `src/main.rs` Scan path: run the family under `#[cfg(feature="proto-grpcweb-mutate")]`, fold
  findings post-`run_scan` (source-diff-guarded — single-feature cfg only).
- [x] `tests/v18_cfg_coverage.rs`: `MUTATE_MARKERS` → the three `#[inline(never)]` verdict fns.
- [x] `tests/grpcweb_mutate.rs`: net-free determinism + firing/non-firing controls + PolicyBlocked +
  Degraded + static-row.
