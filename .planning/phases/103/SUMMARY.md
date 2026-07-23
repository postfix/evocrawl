---
author: architect
phase: 103
verdict: passed
---

# Phase 103 — Summary

**Leg 3 shipped: destructive-gated protobuf-body mutation/fuzzing as a REAL detection family.** The
honest `mutate = PolicyBlocked` §9.3 row is now backed by a runtime per-family axis with firing
oracles + discriminating controls. A ChaCha-seeded, bounded strategy engine realizes mutations via
TWO paths (TYPED `try_set_field` + RAW-WIRE type-confusion/truncation), every send rides the EXISTING
reserved-budget destructive door (`inject_proto_metered`, gate-2 enforced), and the default
single-static-musl binary is byte-unchanged (sha `a7753795…` held; Cargo.lock default diff empty;
zero new crate over the reflect+discover baseline).

## What was built

1. **Strategy engine (MUTATE-01)** — `src/detect/grpcweb_mutate.rs`:
   - `plan_mutations(adapter, service, method, seed)` — deterministic (`ChaCha8Rng::seed_from_u64`),
     bounded plan. TYPED strategies 1–6 (`baseline_message` → `try_set_field` — `SetFieldError`
     handled, NEVER `.unwrap` → `encode_to_vec` → `encode_text_frame`): string-injection, boundary
     scalars, enum-out-of-range (`Value::EnumNumber` accepts any i32), required-field omission,
     oversized[capped 4096B], mass-assignment. RAW-WIRE `type_confusion_frame` (wrong wire type) +
     `truncated_frame` (post-encode byte chop) — paths `try_set_field` structurally can't produce.
   - All sends via `Harness::inject_proto_metered` (reserved `EnumBudget(128)`, gate-2 destructive
     ENFORCED ⇒ `PolicyBlocked` without `--allow-destructive`, shared detect budget never starved).
2. **Oracle A — schema-aware injection (MUTATE-02)**: `mutate_injection_verdict` (SQLi CWE-89, DBMS
   error-fingerprint differential + reflection-exclusion + benign control ⇒ **Firm**, engine label
   only) + `mutate_ssti_fires` (SSTI CWE-1336, arithmetic-product materialization vs echo ⇒ **Firm**,
   our product only). **NoSQLi (CWE-943) CUT** (MINOR-1).
3. **Oracle B — mass-assignment (MUTATE-03)**: `mutate_mass_assignment_verdict` (CWE-915) — privileged
   field set + decoded typed witness vs without-field control ⇒ **Firm** iff witnessed + control
   clean, else **Tentative**.
4. **Oracle C — robustness (MUTATE-04)**: `mutate_robustness_verdict` (CWE-20) — 500/grpc-status-13
   differential vs valid baseline ⇒ **Tentative** ceiling; **Degraded** if baseline errors.
5. **Honest status + redaction (MUTATE-05)**: runtime per-family axis reuses
   `grpcweb_oracle::OracleStatus` (Supported on fired hit / NotObserved / Degraded / PolicyBlocked);
   STATIC §9.3 `mutate` row STAYS `PolicyBlocked` (golden control untouched). SEC-02: decoded values
   read transiently for the match, NEVER emitted — evidence carries names + grpc-status + verdict +
   our payload/product only; dedicated hygiene assertion.
6. **Wiring** — `src/main.rs` Scan path runs the family under `#[cfg(feature="proto-grpcweb-mutate")]`,
   folds fired findings post-`run_scan`, logs the runtime status.
7. **Gates** — `tests/v18_cfg_coverage.rs` `MUTATE_MARKERS` → the three `#[inline(never)]` verdict
   fns; new net-free `tests/grpcweb_mutate.rs` (10 tests).

## Files touched

Modified: `src/detect/grpcweb_mutate.rs` (P101 stub → real engine), `src/main.rs`,
`tests/v18_cfg_coverage.rs`.
New: `tests/grpcweb_mutate.rs`.
UNTOUCHED (deliberate): `report_capability` (static `mutate` stays PolicyBlocked),
`tests/discover_grpcweb.rs`, `Cargo.toml` (mutate adds zero dep), `sqli.rs`/`ssti.rs`
(inject-gated — methodology reused, not cross-linked; see decision below).

## Key decisions

- **Reuse-methodology, not cross-link (feature-graph boundary).** `proto-grpcweb-mutate` composes
  reflect+discover (NOT `inject`); `sqli.rs`/`ssti.rs` are `inject`-gated. Cross-linking would pull
  the `inject` umbrella + break the "zero new crate over reflect+discover" pin. Following the
  `grpcweb_oracle` precedent ("reuse ONLY the METHODOLOGY"), the SQL error corpus + syntax breakers +
  the SSTI arithmetic-product logic are ported into the mutate module. `regex`/`rand`/`rand_chacha`
  are non-optional DEFAULT-graph crates ⇒ zero crate cost.
- **NoSQLi CUT (MINOR-1).** A protobuf String field has no JSON operator plane; a clean
  operator-differential / bracket-key control cannot be built without inventing a class. Cut rather
  than ship a half-oracle.
- **Runtime-only status lift (RT-BLOCKER-A).** The STATIC `mutate` §9.3 row stays its honest
  `PolicyBlocked` ceiling (recommended); the runtime per-family `OracleStatus` axis carries the lift.
- **Send door = `inject_proto_metered`.** The reserved-`EnumBudget` sibling of `inject_proto` (SAME
  Locus::ProtoBody, SAME 5-gate chain with gate-2 enforced) — satisfies both "ride the existing
  destructive door" AND "reserved EnumBudget partition" (MUTATE-01).

## Gate results

- default_sha_held: **y** (`a7753795…`); cargo_lock_default_empty: **y**.
- mutate feature build + default build: **green**.
- net-free tests: **inner 12/12 + external 10/10** (determinism, per-oracle firing + non-firing
  controls, PolicyBlocked-net-free, Degraded, SEC-02 hygiene, static-row).
- v18_cfg_coverage: **6/6** (mutate markers in mutate rlib, absent from default; source-diff green).
- banned_dep_gate: **15/15** (mutate zero-delta over reflect+discover).
- sec_regression: **12/12** (detect send-monopoly covers grpcweb_mutate.rs; caller-scope control
  FIRES under `test-bypass`); h2desync_no_smuggle: **2/2**; discover_grpcweb golden: **10/10**
  (static mutate stays PolicyBlocked); sibling cfg guards: **5/4/4**.
- clippy 0 new on touched feature: **y** (sole warning pre-existing in untouched `sarif.rs`).
- default `cargo test --lib`: **159/0**.

Full observed output in VERIFICATION.md.

## Records

```yaml
decision:
  id: MUTATE-02-nosqli-cut
  phase: 103
  fork: "ship NoSQLi (CWE-943) in Oracle A vs cut it (MINOR-1)"
  choice: "CUT NoSQLi from Oracle A"
  evaluator: architect
  rationale: >
    MINOR-1 forbids a half-oracle. A protobuf scalar String field has no JSON operator plane, so the
    v7 nosqli operator-differential + bracket-key round-trip control has no clean protobuf analogue.
    Shipping NoSQLi without its own discriminating control would be an undefined-control class. SQLi +
    SSTI (both with firing + non-firing controls) satisfy the Oracle A floor; NoSQLi is cut, not faked.
  verdict: resolved
```

```yaml
decision:
  id: MUTATE-05-static-row
  phase: 103
  fork: "lift the STATIC §9.3 mutate row vs runtime-only lift"
  choice: "runtime-only lift (static mutate row stays PolicyBlocked)"
  evaluator: architect
  rationale: >
    RT-BLOCKER-A: report_capability is stateless + golden discover_grpcweb.rs asserts static
    mutate == PolicyBlocked. The honest, recommended resolution (mirroring P102 IMPORT-03) is to lift
    ONLY the runtime per-family OracleStatus axis and leave the static claim at its honest ceiling.
    The golden control is untouched and still passes.
  verdict: resolved
```

```yaml
decision:
  id: MUTATE-01-reuse-boundary
  phase: 103
  fork: "cross-link sqli.rs/ssti.rs vs port their methodology"
  choice: "port the sqli/ssti methodology + corpus into the mutate module"
  evaluator: architect
  rationale: >
    proto-grpcweb-mutate composes reflect+discover, not inject; sqli.rs/ssti.rs are inject-gated.
    Cross-linking would pull the inject umbrella and break the banned_dep "zero new crate over
    reflect+discover" pin. Following the grpcweb_oracle precedent (reuse ONLY the methodology), the
    DBMS error-fingerprint corpus + arithmetic-product logic are ported; regex/rand/rand_chacha are
    non-optional DEFAULT-graph crates ⇒ zero crate cost.
  verdict: resolved
```

```yaml
gate_result:
  id: MUTATE-oracle-verdicts
  phase: 103
  requirement: [MUTATE-02, MUTATE-03, MUTATE-04]
  oracle_a_sqli: Firm
  oracle_a_ssti: Firm
  oracle_a_nosqli: cut
  oracle_b_mass_assignment: "Firm | Tentative"
  oracle_c_robustness: "Tentative (ceiling) | Degraded"
  evaluator: architect
  verdict: pass
```

## Handoff to P106 (output/close)

- The v18 mutation finding classes (`grpcweb-mutate-sqli` CWE-89, `grpcweb-mutate-ssti` CWE-1336,
  `grpcweb-mutate-mass-assignment` CWE-915, `grpcweb-mutate-robustness` CWE-20) + the runtime
  per-family status must round-trip across JSON/NDJSON/SARIF (OUT-20).
- The STATIC §9.3 `mutate` row stays `PolicyBlocked` (P106 §9.3 render must reflect the runtime axis
  separately, as with `import`).
