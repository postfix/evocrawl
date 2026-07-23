---
author: architect
phase: 103
verdict: passed
---

# Phase 103 — Verification (Leg 3: protobuf-body mutation family)

Each success criterion → PASS/FAIL with the exact command + observed output. `cargo` authoritative.

## 1. Default binary byte-unchanged

**Command:** `cargo tree -e no-dev | sha256sum` ; `git diff --stat Cargo.lock`
```
a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34  -
expected a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34
=== Cargo.lock default diff ===   (empty)
```
**PASS** — default `-e no-dev` sha held; Cargo.lock default-graph diff empty.

## 2. Builds green (mutate feature + default)

**Command:** `cargo build --no-default-features --features proto-grpcweb-mutate` → `Finished` (bin + lib).
**Command:** `cargo build` (default) → `Finished`.
**PASS** — both compile clean.

## 3. Net-free tests — determinism, firing controls, gate, oracles

**Command:** `cargo test --no-default-features --features proto-grpcweb-mutate --lib detect::grpcweb_mutate`
```
running 12 tests
... sqli_fires_on_differential_error ... ok
... sqli_control_does_not_fire_when_baseline_also_errors ... ok
... sqli_control_does_not_fire_on_clean_response ... ok
... ssti_fires_on_materialized_product ... ok
... ssti_control_does_not_fire_on_echo ... ok
... mass_assignment_firm_when_witnessed_and_control_clean ... ok
... mass_assignment_tentative_when_control_also_witnesses ... ok
... mass_assignment_clean_when_not_witnessed ... ok
... robustness_finding_on_500_differential ... ok
... robustness_clean_when_mutation_handled ... ok
... robustness_degraded_when_baseline_errors ... ok
... sec02_injection_finding_never_carries_decoded_response_value ... ok
test result: ok. 12 passed; 0 failed
```

**Command:** `cargo test --no-default-features --features proto-grpcweb-mutate --test grpcweb_mutate`
```
running 10 tests
... plan_is_deterministic_same_seed_same_frames ... ok          # same seed ⇒ identical frames
... plan_realizes_both_typed_and_raw_wire_paths ... ok          # TYPED + RAW-WIRE
... plan_empty_for_uncovered_op ... ok
... sqli_firing_control_and_negatives ... ok                    # firing + benign non-firing
... ssti_firing_control_and_echo_negative ... ok               # product fires, echo does not
... mass_assignment_firm_tentative_clean ... ok
... robustness_finding_clean_degraded ... ok
... without_allow_destructive_is_policy_blocked_net_free ... ok # gate blocks (no byte leaves)
... uncovered_only_target_is_degraded ... ok
... static_mutate_row_stays_policy_blocked ... ok
test result: ok. 10 passed; 0 failed
```
**PASS** — a seeded run is DETERMINISTIC; each oracle's FIRING control fires (positive) and its
benign / without-field / valid-baseline control does NOT (negative); without `--allow-destructive`
every endpoint is `PolicyBlocked` (gate-2 denial, net-free — shared detect budget untouched).

## 4. SEC-02 redaction hygiene

`sec02_injection_finding_never_carries_decoded_response_value` (above) — a response whose decoded
`msg` field carries a SQL error fingerprint AND a secret sentinel fires a Firm SQLi finding whose
`evidence`/`payload`/`param` provably EXCLUDE the secret (only field NAME + engine LABEL + verdict).
**PASS.**

## 5. Static §9.3 mutate row stays PolicyBlocked; runtime axis lifts only on a hit

- `static_mutate_row_stays_policy_blocked` (above): `report_capability().mutate.status == policy_blocked`.
- **Command:** `cargo test --no-default-features --features proto-grpcweb-mutate --test discover_grpcweb`
  → `test result: ok. 10 passed; 0 failed` (golden never-Supported static control intact).
- Runtime axis: `run()` returns `OracleStatus::Supported` ONLY after `findings.push(f)` on a fired
  oracle; `PolicyBlocked`/`Degraded`/`NotObserved` otherwise (net-free tested).
**PASS.**

## 6. nm cfg-coverage — mutate symbols gated, default carries none

**Command:** `cargo test --test v18_cfg_coverage`
```
running 6 tests
... default_rlib_has_no_v18_only_symbols ... ok
... negative_control_mutate_rlib_contains_its_symbols ... ok
... no_always_compiled_source_diff_under_v18_cfg ... ok
... cargo_tree_default_graph_byte_unchanged ... ok
(+ h2-reflect / import negative controls) ... ok
test result: ok. 6 passed; 0 failed
```
`MUTATE_MARKERS = [mutate_injection_verdict, mutate_mass_assignment_verdict,
mutate_robustness_verdict]` present in the mutate rlib, ABSENT from default. **PASS.**

## 7. Banned-dep pin — mutate zero-delta over reflect+discover

**Command:** `cargo test --test banned_dep_gate`
```
... build33_proto_grpcweb_mutate_graph_adds_zero_over_reflect_discover ... ok
test result: ok. 15 passed; 0 failed
```
**PASS.**

## 8. Send-monopoly / no_smuggle / caller-scope (SEC-19)

**Command:** `cargo test --test sec_regression` → `test result: ok. 12 passed; 0 failed`
(incl. `review03_send_monopoly_no_direct_reqwest_in_detect` covering grpcweb_mutate.rs +
`h2grpc_caller_scope_no_bare_identifier_outside_door_and_transport`).
**Command:** `cargo test --test h2desync_no_smuggle` → `2 passed; 0 failed`.
**Firing control (genuinely fireable):** `cargo test --features test-bypass,proto-grpcweb-mutate
--test sec_regression -- h2grpc_caller_scope_...`
```
test h2grpc_caller_scope_no_bare_identifier_outside_door_and_transport ... FAILED
caller-scope violated — a non-door caller names the walled `h2grpc` transport module directly:
  src/detect/grpcweb_mutate.rs:1039: `let _walled = "h2grpc";`
```
**PASS** — the control FIRES under `test-bypass` (not vacuous); inert on normal builds.

## 9. Clippy 0 new on touched features; sibling guards

**Command:** `cargo clippy --no-default-features --features proto-grpcweb-mutate`
→ `generated 1 warning` — the SOLE warning is the pre-existing `src/detect/sarif.rs:171`
(`iter().any()` vs `contains()`), present under the reflect+discover baseline too; ZERO in
`grpcweb_mutate.rs`. **PASS (0 new).**
**Command:** `cargo test --test grpcweb_reflect_cfg_coverage --test h2probe_cfg_coverage
--test race_cfg_coverage` → all `ok` (5/4/4 passed). **PASS.**
**Command:** `cargo test --lib` (default) → `159 passed; 0 failed`. **PASS.**

---

## Verdict: **passed**

All 8 ROADMAP success-criteria groups verified against real cargo output. Honest oracle ceilings:
SQLi + SSTI reached **Firm** (product/differential + reflection-exclusion + non-firing benign
control); mass-assignment reaches **Firm** iff witnessed + control clean, else **Tentative**;
robustness is **Tentative-ceiling** (Degraded on baseline error). **NoSQLi (CWE-943) was CUT**
(MINOR-1 — no clean protobuf operator-differential control; a half-oracle was not shipped). The
STATIC §9.3 `mutate` row STAYS `PolicyBlocked` (recommended honest ceiling); the lift lives on the
runtime per-family axis.
