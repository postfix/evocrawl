---
phase: 90
title: "Honest output, safety, determinism, release & close — OUT-18, SEC-17, BUILD-29, BUILD-30"
author: architect
responsible: architect
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
verdict: passed
---

# Phase 90 — SUMMARY

**Phase:** the FINAL build phase — COMPOSE + serialize the now-complete 6-family coverage table +
discovered-op surface honestly, re-assert every safety/determinism/byte-unchanged gate over the FULL
composition, refresh docs, and prepare release. TESTS + DOCS only — no `src/` behavior change (the
serialization layer, both metered doors, and the coverage table all already exist from P84-89).
**Requirements:** OUT-18 (serialization), SEC-17 (final), BUILD-29 (final + positive discover-graph
membership), BUILD-30 (aggregate + determinism + release).
**Verdict:** ✅ PASSED — all 3 success criteria green. Default byte-unchanged (cargo-tree sha
`a7753795…`, Cargo.lock diff empty, nm cfg-coverage 2/2, default `cargo test` **375/0**);
`--features discover` **615/0** (+6 new: 3 `discover_output` + 2 `sec_regression` + 1
`banned_dep_gate`); clippy **0 new** (1 pre-existing `src/detect/sarif.rs:171`); the musl `--release`
build is a static-PIE binary (ldd → statically linked) for BOTH default AND `--features discover`.
Commits `03abbf5` (CONTEXT/PLAN) → `0787b6a` (tests+docs) → `72fccb8` (test-bypass cfg fix) →
`b25486e` (build29 default-count gate) + this.

## The composition (this phase COMPOSES; it does not rebuild)
The per-family work landed in prior phases and this phase serializes + re-gates it as one surface:
- **P84-86:** v13's active-discovery loop realized (real gated door), dispatched, and PROVEN
  non-dormant via the trio witness (`calibrated_ops>0`, openapi `Confirmed` on a net-free fixture).
- **P87 SOAP / P88 AsyncAPI leg-split / P89 gRPC-Web observe-only** — all at honest discovery parity;
  `discovery_coverage_table()` already renders all 6 families' rows; both metered doors
  (`inject_proto_metered`, `ws_send_metered`) already ship + are body-scoped no-new-egress.

## What landed

### 1. OUT-18 — genuine cross-format round-trip (SC1) — `tests/discover_output.rs`
The existing tests assert forward RENDER; OUT-18 (the milestone-close serialization requirement) wants
a genuine round-trip. Added (net-free, all 6 families):
- `full_family_discovery_report()` — a `ScanReport` whose `discovered_operations` span ALL SIX
  adapters (openapi Confirmed+reachable, graphql Inferred, websocket/asyncapi/grpcweb Unconfirmed
  ghost-ops, soap PolicyBlocked) + one `EffectLink` + `discovery_coverage = discovery_coverage_table()`.
- **`discovery_surface_round_trips_across_json_ndjson_sarif`** — serialize → **deserialize back** →
  assert `discovered_operations`/`discovery_links`/`discovery_coverage` each `==` originals, in all
  three formats: JSON (`from_str::<ScanReport>`), NDJSON (per-record, the inserted `kind` field
  tolerated), SARIF 2.1.0 (`runs[0].properties["evocrawl/…"]` property bags, `$schema`+`version`
  asserted `2.1.0`). All 6 adapters present in the round-tripped coverage table.
- **`run_reachability_is_separate_from_static_capability_table`** — run-level reachability (per-op
  `reachable`/`evidence_status`) lives on a DIFFERENT top-level field than the static
  build-capability table (`discovery_coverage`); a Confirmed op always has a witness; probe-free ops
  (ws/asyncapi/grpcweb) round-trip as `Unconfirmed`, never surface-inferred to Confirmed.
- **`discovery_surface_serialization_is_deterministic`** — the coverage table + full-family report
  serialize byte-identically on re-run (the pure-serialization leg of BUILD-30 over the FULL
  composition).

### 2. SEC-17 (c)+(d) (SC2) — `tests/sec_regression.rs`
- **(c) `discovered_output_and_effectlink_redact_captured_secrets`** (dedicated redaction test): a run
  observes a server secret cookie value + a transient discriminator token; the discovered-op surface +
  `EffectLink` carry ONLY structural metadata (id/method/endpoint/provenance/identifier NAME);
  serialize JSON/NDJSON/SARIF → NEITHER value appears. A FIRING control (an op carrying the token) is
  caught by the same substring check (not vacuous).
- **(d) `discovery_probe_gate_denies_out_of_scope_and_blocklisted`** (per-request gate denial,
  net-free): a Harness scoped to origin A denies (i) an out-of-scope origin-B URL on BOTH metered
  doors (`Err(OutOfScope)`), (ii) an in-scope destructive-blocklisted URL under `allow_destructive`
  (`Err(DestructiveUrl)`); NO reserved-budget spend (gates 1+3 precede gate 4). Gated
  `not(test-bypass)` — the metered doors' bypass control eagerly builds `reqwest::Client::new()`
  (panics without a crypto provider at runtime); the door-body no-new-egress guarantee under
  test-bypass stays covered by the STATIC body-scans (`inject_proto_metered_body`/`ws_send_metered_body`).

### 3. BUILD-29 positive discover-graph membership (SC2) — `tests/banned_dep_gate.rs` + `scripts/banned-dep-gate.sh`
- **`build29_discover_graph_positive_membership`** (red-team m9; `discover`-gated so DEFAULT stays
  375/0): (a) Cargo.toml `discover` = EXACTLY the 6 proto-* features (parsed; no silent 7th); (b) the
  3 vetted crates (`quick-xml`/`base64`/`serde_norway`) PRESENT in the discover graph; (c) the v15
  EXTENSION delta over the v13 trio (proto-openapi/graphql/ws) = EXACTLY {`quick-xml`,
  `serde_norway`, `unsafe-libyaml-norway`} — proto-grpcweb's `base64` is already in the default graph;
  a silent 4th declared crate enlarges this set and FAILS. The full-hash byte gate is deliberately
  blind to the discover graph, so this positive guard is load-bearing.
- `banned-dep-gate.sh` extended with a POSIX-`sh` membership block mirroring (b)+(c) (temp-file diff,
  no bashism) + the existing firing controls unchanged.

### 4. Docs refresh (SC3) — `README.md` + `docs/ARCHITECTURE.md`
Added a v15 "Discovery-loop closure & new-protocol-family parity" section to each: the runtime loop
closure (dormant→real, trio witness), the three families' parity + their honest CEILINGS (gRPC-Web
observe-only `degraded`; AsyncAPI broker `unavailable` + ws-publish structurally unconfirmable;
SOAP/AsyncAPI-http active leg destructive-gated `policy_blocked`), and the discover-graph dep note
(now pulls the v10-vetted quick-xml/serde_norway/base64; zero new crate DECLARATION; default binary
byte-unchanged; positive membership gate). Updated the stale v13 `discover` feature-flag row.

## Key decisions (all derivable — NO co-driver fork)
- **P90 is TESTS + DOCS only.** The serialization/doors/coverage-table all exist; P90 COMPOSES +
  serializes + re-gates. No `src/` edit ⇒ the default binary is byte-unchanged by construction.
- **The OUT-18 round-trip compares the vecs, not the ScanReport** — `detect::ScanReport` derives
  Serialize/Deserialize but not PartialEq; its element types (`RecoveredOperation`/`EffectLink`/
  `AdapterCapability`) are `Eq`, so equality is asserted per-vec.
- **build29 is discover-gated (unlike ungated build07/build25)** — a NEW default-target test would
  bump `cargo test` 375→376 and trip the byte-unchanged tripwire; the membership assertion belongs to
  the discover suite anyway.
- **SEC-17(d) is `not(test-bypass)`** — the runtime gate-denial test exercises the real gate chain in
  a normal build; under test-bypass the metered doors intentionally short-circuit to a panic-y
  `reqwest::Client::new()` control (whose PURPOSE is to make the static body-scans FIRE), so a runtime
  call there is out of scope.

## Deviations / notes
- **Discover count 609 → 615** — decomposed HONESTLY: +3 `discover_output` (round-trip / run-vs-static
  separation / determinism), +2 `sec_regression` (redaction / gate-denial), +1 `banned_dep_gate`
  (build29 membership). A coverage gain, no changed/weakened contracts. Default stays 375/0.
- **Run-reachability honesty (the honest leg summary):** on the shipped net-free fixtures ONLY the
  **openapi** GET leg actually EXECUTES a ≥2-of-3 probe and reaches `Confirmed` (the P86 trio witness,
  re-run deterministic here). SOAP + AsyncAPI-http are destructive POSTs ⇒ `PolicyBlocked` by default
  (never probed net-free); AsyncAPI ws-publish is structurally unconfirmable; gRPC-Web has no active
  probe (observe-only `Degraded`). Every non-openapi run-reachability leg is honestly `Unconfirmed`/
  `PolicyBlocked`/`Degraded`, NEVER a false `Confirmed`.
- **musl release built locally** — the x86_64-unknown-linux-musl target + `musl-gcc` ARE present in
  this environment, so the release leg is NOT the usual CI-only caveat: both `--release --target
  x86_64-unknown-linux-musl` (default) and `--features discover` produced a `static-pie linked`,
  `ldd → statically linked` binary. (The reproducible-hash cross-machine leg remains a CI concern.)
- **Nothing from the LEAD's close step touched:** no independent security review, no MILESTONE-AUDIT,
  no ROADMAP/STATE/REQUIREMENTS phase-complete bookkeeping.

## Files
### Modified (tests + docs + gate script only — NO `src/` change)
- `tests/discover_output.rs` — OUT-18 round-trip + run-vs-static separation + determinism (+3 tests, +helpers).
- `tests/sec_regression.rs` — SEC-17 (c) redaction + (d) gate-denial (+2 tests, +helpers; (d) `not(test-bypass)`).
- `tests/banned_dep_gate.rs` — BUILD-29 positive membership (build29, `discover`-gated) (+1 test).
- `scripts/banned-dep-gate.sh` — positive discover-graph membership block (POSIX sh).
- `README.md` — v15 discovery-parity section + v13 feature-line note.
- `docs/ARCHITECTURE.md` — v15 section + updated `discover` feature-flag row.
### New
- `.planning/phases/90/{CONTEXT,PLAN,SUMMARY,VERIFICATION}.md`.

## gate_result

```yaml
gate_result:
  phase: 90
  verdict: passed
  criteria:
    SC1_OUT18_cross_format_round_trip_run_reachability_separate_unavailable_when_off: pass
    SC2_SEC17_doors_redaction_gate_denial_BUILD29_membership_sha_bannedclean_cfg2of2_clippy0new: pass
    SC3_BUILD30_determinism_aggregate_firing_controls_musl_release_docs: pass
  requirements_status:
    OUT-18: pass   # discovered-op surface + 6-family two-axis coverage table round-trip JSON/NDJSON/SARIF 2.1.0; run-level reachability separate from static table; probe-free op stays Unconfirmed; Unavailable when discover off (surface absent)
    SEC-17: pass   # recursive scan + BOTH door-body assertions (P87/P88) + (c) EffectLink/credential redaction + (d) per-request gate denial (out-of-scope/blocklisted, both metered doors); FIRES under test-bypass
    BUILD-29: pass # discover = 6-family composition, zero new crate declaration; cargo-tree sha a7753795… MATCH; POSITIVE membership (exactly 6 proto-*/{quick-xml,serde_norway,unsafe-libyaml-norway}); banned-class + protobuf-class clean; banned-dep-gate.sh extended; cfg-coverage 2/2; clippy 0 new
    BUILD-30: pass # net-free deterministic suite (pure serialization + witness deterministic); aggregate re-run of the 3 family firing controls; musl --release static-PIE (default + discover); README + ARCHITECTURE refreshed
  locked_constraints:
    byte_unchanged_default: pass          # cargo-tree sha a7753795…, Cargo.lock empty, nm 2/2, default 375/0; TESTS+DOCS only (no src edit); build29 discover-gated to keep default count
    feature_gated_all_new_code: pass      # discover_output whole-file discover-gated; sec_regression new tests #[cfg(feature="discover")] (d also not(test-bypass)); build29 #[cfg(feature="discover")]
    one_gated_metered_chokepoint: pass    # both metered doors body-scoped no-new-egress (P87/P88, re-run 6 FIRE under test-bypass); SEC-17(d) exercises the EXISTING gate chain, adds no door
    black_box_net_free: pass              # every new test net-free (serialization + scope/destructive gates deny before any connection); run-reachability only from an executed probe
    honest_capability_statuses: pass      # clippy 0 new (1 pre-existing sarif.rs:171); coverage rows unchanged; run-reachability honest (only openapi Confirmed, rest Unconfirmed/PolicyBlocked/Degraded)
    determinism: pass                     # coverage table + full-family report serialize byte-identical on re-run; the P86 witness 4/0 identical on two runs
  evidence:
    default_tests: "375/0"
    discover_tests: "615/0"       # +3 discover_output + 2 sec_regression + 1 banned_dep_gate (build29)
    cargo_tree_sha256: a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34
    cargo_lock_diff_vs_head: empty
    discover_cfg_coverage: "2/2"
    clippy_new: 0                 # 1 pre-existing (src/detect/sarif.rs:171); new test code adds 0 (--tests locations 127/1089 pre-existing)
    banned_dep_gate_script: "PASS incl. POSITIVE membership block (extension = {quick-xml, serde_norway, unsafe-libyaml-norway}; 3 vetted crates present)"
    banned_dep_gate_test: "11/0 (--features discover; incl. build29 membership)"
    sec_regression_green: "13/0 (--features discover)"
    sec_regression_fires: "6 FAILED (--features discover,test-bypass): inject_proto_metered_body + ws_send_metered_body + race_burst_body + protocol_send_monopoly + evo_send_monopoly + review03"
    out18_round_trip: "discover_output 9/0 — discovery_surface_round_trips_across_json_ndjson_sarif + run_reachability_is_separate_from_static_capability_table + discovery_surface_serialization_is_deterministic (+ the 6 pre-existing)"
    aggregate_firing_controls: "soap 9/0 + asyncapi 12/0 + grpcweb 9/0 — each family's *_firing_control_positive_fires_negative_does_not passes"
    witness_determinism: "discover_witness 4/0 on two consecutive runs (identical)"
    musl_release_default: "static-pie linked; ldd → statically linked (stripped ELF)"
    musl_release_discover: "static-pie linked; ldd → statically linked (stripped ELF)"
    new_tests:
      - "discovery_surface_round_trips_across_json_ndjson_sarif: pass"
      - "run_reachability_is_separate_from_static_capability_table: pass"
      - "discovery_surface_serialization_is_deterministic: pass"
      - "discovered_output_and_effectlink_redact_captured_secrets: pass (firing control non-vacuous)"
      - "discovery_probe_gate_denies_out_of_scope_and_blocklisted: pass (net-free; not(test-bypass))"
      - "build29_discover_graph_positive_membership: pass (exactly 6 proto-*; extension = 3 vetted crates; no silent 4th)"
  block_triggered: false
  commits: [03abbf5, 0787b6a, 72fccb8, b25486e]
  notes: >
    Final build phase — TESTS + DOCS only (the serialization layer, both metered doors, and the
    coverage table already exist from P84-89; P90 COMPOSES + serializes + re-gates the FULL 6-family
    surface). OUT-18: a genuine deserialize-back round-trip over the full discovered-op surface + the
    complete 6-family two-axis coverage table across JSON/NDJSON/SARIF 2.1.0; run-level reachability is
    a separate top-level field from the static build-capability table; probe-free ops stay Unconfirmed.
    SEC-17: both metered doors body-scoped (P87/P88, FIRE under test-bypass) + a dedicated
    credential/PII redaction test (no secret/cookie/token in any output or EffectLink; firing control)
    + a net-free per-request gate-denial test (out-of-scope + destructive-blocklisted fully denied on
    both metered doors, no budget spend). BUILD-29: discover = the 6-family composition, cargo-tree sha
    a7753795… MATCH, Cargo.lock empty, extended graph banned-class + protobuf-class clean, cfg-coverage
    2/2, clippy 0 new, AND a positive discover-graph membership gate (m9) pinning the v15 extension to
    exactly {quick-xml, serde_norway, unsafe-libyaml-norway} over the v13 trio — a silent 4th crate
    fails. BUILD-30: net-free deterministic suite (pure serialization byte-identical + the P86 witness
    deterministic on two runs) + the aggregate re-run of the three family firing controls + a
    static-PIE musl --release binary for default AND --features discover (musl toolchain present
    locally). README + ARCHITECTURE refreshed. HONEST run-reachability leg: only the openapi GET leg
    executes a probe and reaches Confirmed net-free; every other leg is honestly Unconfirmed/
    PolicyBlocked/Degraded, never a false Confirmed. The independent security review + MILESTONE-AUDIT
    + phase-complete bookkeeping are the LEAD's separate close step.
```
