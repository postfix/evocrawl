# Phase 90 — VERIFICATION

**Provenance:** the phase-runner authored the tests + docs and ran every gate below at baseline HEAD
`c3efb58` (P89 close) with the P90 edits (artifacts `03abbf5` CONTEXT/PLAN, `0787b6a` tests+docs,
`72fccb8` test-bypass cfg fix, `b25486e` build29 default-count gate + this). Output tails are the
runner's own gate runs. The independent security review, MILESTONE-AUDIT, and ROADMAP/STATE/
REQUIREMENTS phase-complete bookkeeping remain the LEAD's separate close step.

## Gate runs

| Gate | Command | Result |
|------|---------|--------|
| default build/tests | `cargo build && cargo test` | ✅ **375 / 0** (awk-summed; unchanged vs P89 baseline) |
| discover build/tests | `cargo build --features discover && cargo test --features discover` | ✅ **615 / 0** (awk-summed; +6 vs 609: 3 discover_output + 2 sec_regression + 1 banned_dep_gate) |
| cargo-tree default sha | `cargo tree -p evocrawl -e no-dev \| sha256sum` | ✅ `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34` (MATCH) |
| Cargo.lock diff vs baseline | `git diff --stat Cargo.lock` | ✅ **empty** → zero new crate declarations |
| nm cfg-coverage | `cargo test --features discover --test discover_cfg_coverage` | ✅ **2 / 0** (default rlib has NO discover-only symbol) |
| clippy default | `cargo clippy` | ✅ **0 new** (1 pre-existing: `src/detect/sarif.rs:171`) |
| clippy discover | `cargo clippy --features discover` | ✅ **0 new** (same pre-existing) |
| clippy discover --tests (new code) | `cargo clippy --features discover --tests` | ✅ **0 new** in P90 files (only pre-existing sec_regression.rs:127 + :1089) |
| banned-dep gate (script) | `sh scripts/banned-dep-gate.sh` | ✅ PASS incl. the POSITIVE discover-graph membership block (extension = {quick-xml, serde_norway, unsafe-libyaml-norway}; 3 vetted crates present) |
| banned-dep tests | `cargo test --features discover --test banned_dep_gate` | ✅ **11 / 0** (incl. build29 positive membership) |
| OUT-18 round-trip | `cargo test --features discover --test discover_output` | ✅ **9 / 0** |
| sec_regression (green) | `cargo test --features discover --test sec_regression` | ✅ **13 / 0** (incl. SEC-17 c redaction + d gate-denial) |
| sec_regression FIRES | `cargo test --features discover,test-bypass --test sec_regression` | ✅ **6 FAILED**: `inject_proto_metered_body` + `ws_send_metered_body` + `race_burst_body` + `protocol_send_monopoly` + `evo_send_monopoly` + `review03` |
| aggregate firing controls | `cargo test --features discover --test discover_soap --test discover_asyncapi --test discover_grpcweb` | ✅ soap **9/0** + asyncapi **12/0** + grpcweb **9/0** (each `*_firing_control_positive_fires_negative_does_not` ok) |
| witness determinism | `cargo test --features discover --test discover_witness` ×2 | ✅ **4 / 0** identical on both runs |
| musl release (default) | `cargo build --release --target x86_64-unknown-linux-musl` + `ldd`/`file` | ✅ `static-pie linked`; `ldd → statically linked` |
| musl release (discover) | `cargo build --release --target x86_64-unknown-linux-musl --features discover` + `ldd`/`file` | ✅ `static-pie linked`; `ldd → statically linked` |

### OUT-18 round-trip suite tail (9/9)
```
test discovery_surface_round_trips_across_json_ndjson_sarif ... ok
test run_reachability_is_separate_from_static_capability_table ... ok
test discovery_surface_serialization_is_deterministic ... ok
test discovery_inventory_renders_two_axes_in_every_format ... ok
test discovery_coverage_table_renders_every_9_3_status_in_every_format ... ok
test ghost_op_is_retained_unconfirmed_never_dropped ... ok
test honesty_lattice_negative_control_fires ... ok
test no_captured_secret_or_token_reaches_output ... ok
test destructive_class_renders_policy_blocked ... ok
```

### musl release tail (both legs)
```
target/x86_64-unknown-linux-musl/release/evocrawl: ELF 64-bit LSB pie executable, x86-64, static-pie linked, stripped
ldd → statically linked
```

## Per-criterion verdict

### SC1 — OUT-18 cross-format round-trip; run-reachability separate; Unavailable when off — ✅ PASS
`discovery_surface_round_trips_across_json_ndjson_sarif`: the FULL six-family discovered-op surface
(`RecoveredOperation` × 6 adapters + an `EffectLink`) + the complete `discovery_coverage_table()`
serialize AND **deserialize back** to structurally-equal vecs in JSON (`from_str::<ScanReport>`),
NDJSON (per-record, the inserted `kind` field tolerated on deserialize), and SARIF 2.1.0
(`runs[0].properties["evocrawl/discovered_operations"|"discovery_links"|"discovery_coverage"]`;
`$schema`/`version` asserted `2.1.0`); every one of the 6 adapters appears in the round-tripped
coverage table. `run_reachability_is_separate_from_static_capability_table`: per-op run-level
reachability (`reachable`/`evidence_status`) is a DISTINCT top-level field from the static
build-capability table (`discovery_coverage`); every `Confirmed` op has a witness; probe-free
ws/asyncapi/grpcweb ops round-trip as `Unconfirmed` (never surface-inferred). `Unavailable` when the
feature is off is structural — under `default` the whole discovered-op surface is absent (byte-unchanged
default, proven by the sha + nm gates). `discovery_surface_serialization_is_deterministic`: the
coverage table + full report serialize byte-identically on re-run.

### SC2 — SEC-17 final + BUILD-29 final (+ positive membership) — ✅ PASS
SEC-17: the recursive `sec_regression` scan is green (**13/0**) and FIRES (**6 FAILED** under
`discover,test-bypass`, incl. BOTH door-body assertions `inject_proto_metered_body` +
`ws_send_metered_body`). (c) `discovered_output_and_effectlink_redact_captured_secrets`: a run
observing a secret cookie + a discriminator token serializes JSON/NDJSON/SARIF with NEITHER value in
any output or `EffectLink`; the firing control (an op carrying the token) is caught by the same check.
(d) `discovery_probe_gate_denies_out_of_scope_and_blocklisted`: both metered doors deny an
out-of-scope URL (`OutOfScope`) and an in-scope destructive-blocklisted URL (`DestructiveUrl`) with no
reserved-budget spend (net-free; `not(test-bypass)`). BUILD-29: `discover` = the 6-family composition,
Cargo.lock diff empty (zero new crate declaration), cargo-tree default sha `a7753795…` MATCH, the
extended `discover` graph banned-class + protobuf-class clean (`banned-dep-gate.sh` PASS + build25),
`discover_cfg_coverage` 2/2, clippy 0 new. `build29_discover_graph_positive_membership` (m9): the
Cargo.toml `discover` list = EXACTLY the 6 proto-* features; the 3 vetted crates present; the v15
extension over the v13 trio = EXACTLY {quick-xml, serde_norway, unsafe-libyaml-norway} — a silent 4th
crate fails the gate.

### SC3 — BUILD-30 aggregate + determinism + release + docs — ✅ PASS
Net-free deterministic suite green: the pure-serialization determinism test (coverage table + report
byte-identical on re-run) + the P86 witness deterministic (`discover_witness` 4/0 identical on two
consecutive runs). The AGGREGATE re-run of the per-family firing controls: SOAP/AsyncAPI/gRPC-Web each
have `*_firing_control_positive_fires_negative_does_not` passing (soap 9/0, asyncapi 12/0, grpcweb
9/0). `cargo build --release --target x86_64-unknown-linux-musl` for BOTH default AND `--features
discover` produced a `static-pie linked` binary (`ldd → statically linked`) — the musl toolchain +
`musl-gcc` are present in this environment, so this is a real local pass, not the CI-only caveat.
README + ARCHITECTURE refreshed with the runtime loop closure, the three families' parity + ceilings,
and the discover-graph dep note.

## Requirement status

| REQ | Status | Basis |
|-----|--------|-------|
| OUT-18 | ✅ pass | discovered-op surface + 6-family two-axis coverage table round-trip JSON/NDJSON/SARIF 2.1.0; run-level reachability separate from the static build-capability table; probe-free op stays Unconfirmed; Unavailable when discover off (surface absent) |
| SEC-17 | ✅ pass | recursive scan + BOTH door-body assertions + (c) EffectLink/credential redaction (firing control) + (d) per-request gate denial (out-of-scope/blocklisted, both metered doors, no budget spend); FIRES under test-bypass |
| BUILD-29 | ✅ pass | discover = 6-family composition, zero new crate declaration, cargo-tree sha a7753795… MATCH; POSITIVE membership (exactly 6 proto-*/{quick-xml,serde_norway,unsafe-libyaml-norway}); banned-class + protobuf-class clean; banned-dep-gate.sh extended; cfg-coverage 2/2; clippy 0 new |
| BUILD-30 | ✅ pass | net-free deterministic suite (pure serialization + witness deterministic); aggregate re-run of the 3 family firing controls; musl --release static-PIE (default + discover); README + ARCHITECTURE refreshed |

## Locked-invariant verification

| Invariant | Status | Evidence |
|-----------|--------|----------|
| Default binary byte-unchanged; discover off-by-default; ZERO new crate declaration | ✅ | cargo-tree sha `a7753795…`; Cargo.lock diff empty; nm 2/2; default 375/0; P90 is TESTS+DOCS only (no src edit); build29 discover-gated to keep the default count at 375 |
| Feature-gate all new code behind `discover` | ✅ | discover_output whole-file discover-gated; new sec_regression tests `#[cfg(feature="discover")]` (d also `not(test-bypass)`); build29 `#[cfg(feature="discover")]` |
| ONE gated metered send chokepoint; both doors no-new-egress | ✅ | inject_proto_metered_body + ws_send_metered_body body-scoped (P87/P88) — 6 FIRE under discover,test-bypass; SEC-17(d) exercises the EXISTING scope→method→destructive→budget→rate chain, adds no door |
| Black-box / net-free; run-reachability only from an executed probe | ✅ | every new test net-free (serialization; scope/destructive gates deny before any connection); only the openapi GET leg executes a probe + reaches Confirmed net-free (P86 witness); every other leg Unconfirmed/PolicyBlocked/Degraded |
| Honest capability statuses; clippy 0 new | ✅ | clippy 0 new (1 pre-existing sarif.rs:171); new test code adds 0 (--tests locations pre-existing); coverage rows unchanged; run-reachability honest |
| Determinism | ✅ | coverage table + full-family report serialize byte-identical on re-run; the P86 witness 4/0 identical on two runs |
| Scope discipline — LEAD's close step untouched | ✅ | no independent security review, no MILESTONE-AUDIT, no ROADMAP/STATE/REQUIREMENTS edit |

## Records

```yaml
- kind: gate_result
  gate: default_build_test
  command: "cargo build && cargo test"
  result: "375/0 (unchanged)"
  verdict: pass
- kind: gate_result
  gate: discover_build_test
  command: "cargo build --features discover && cargo test --features discover"
  result: "615/0 (+3 discover_output + 2 sec_regression + 1 banned_dep_gate)"
  verdict: pass
- kind: gate_result
  gate: cargo_tree_sha
  command: "cargo tree -p evocrawl -e no-dev | sha256sum"
  result: "a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34 (MATCH)"
  verdict: pass
- kind: gate_result
  gate: cargo_lock_diff
  command: "git diff --stat Cargo.lock"
  result: "empty (zero new crate declaration; TESTS+DOCS only)"
  verdict: pass
- kind: gate_result
  gate: nm_cfg_coverage
  command: "cargo test --features discover --test discover_cfg_coverage"
  result: "2/2 (default rlib has no discover-only symbol)"
  verdict: pass
- kind: gate_result
  gate: clippy
  command: "cargo clippy (default + --features discover + --features discover --tests)"
  result: "0 new (1 pre-existing src/detect/sarif.rs:171; new test code clippy-clean)"
  verdict: pass
- kind: gate_result
  gate: out18_round_trip
  command: "cargo test --features discover --test discover_output"
  result: "9/0 — round-trip (JSON/NDJSON/SARIF 2.1.0) + run-vs-static separation + determinism + 6 pre-existing"
  verdict: pass
- kind: gate_result
  gate: sec17_final
  command: "cargo test --features discover --test sec_regression (green) / --features discover,test-bypass (fires)"
  result: "green 13/0 (incl. c redaction + d gate-denial); FIRES 6 FAILED under test-bypass (both door-body + 4 monopoly scans)"
  verdict: pass
- kind: gate_result
  gate: build29_positive_membership
  command: "cargo test --features discover --test banned_dep_gate build29_discover_graph_positive_membership; sh scripts/banned-dep-gate.sh"
  result: "exactly 6 proto-* features; extension over v13 trio = {quick-xml, serde_norway, unsafe-libyaml-norway}; 3 vetted crates present; no silent 4th"
  verdict: pass
- kind: gate_result
  gate: banned_dep_gate
  command: "sh scripts/banned-dep-gate.sh && cargo test --features discover --test banned_dep_gate"
  result: "script PASS incl. membership block; tests 11/0"
  verdict: pass
- kind: gate_result
  gate: aggregate_firing_controls
  command: "cargo test --features discover --test discover_soap --test discover_asyncapi --test discover_grpcweb"
  result: "soap 9/0 + asyncapi 12/0 + grpcweb 9/0 — each family firing control positive fires, negative does not"
  verdict: pass
- kind: gate_result
  gate: witness_determinism
  command: "cargo test --features discover --test discover_witness (x2)"
  result: "4/0 identical on two consecutive runs (the P86 trio witness deterministic on the fixture)"
  verdict: pass
- kind: gate_result
  gate: musl_release
  command: "cargo build --release --target x86_64-unknown-linux-musl (default + --features discover) ; ldd ; file"
  result: "both legs: static-pie linked; ldd -> statically linked (stripped ELF). musl toolchain present locally (not CI-only)"
  verdict: pass
- kind: gate_result
  gate: docs_refreshed
  command: "README.md + docs/ARCHITECTURE.md"
  result: "v15 discovery-loop-closure section (loop real, family parity + ceilings, discover-graph dep note) added to both; stale v13 discover feature-line/flag-row updated"
  verdict: pass
- kind: finding
  severity: info
  summary: >
    HONEST RUN-REACHABILITY LEG SUMMARY: on the shipped net-free fixtures ONLY the openapi GET leg
    actually EXECUTES a >=2-of-3 discriminator probe and reaches Confirmed (the P86 trio witness,
    re-run deterministic here). SOAP + AsyncAPI-http are destructive POSTs -> PolicyBlocked by default
    (never probed net-free); AsyncAPI ws-publish is fire-and-forget -> structurally unconfirmable
    (never Confirmed); gRPC-Web has no active probe (observe-only Degraded). Every non-openapi
    run-reachability leg is honestly Unconfirmed/PolicyBlocked/Degraded, NEVER a false Confirmed. This
    is the ceiling the ROADMAP SCs + REQUIREMENTS forks specify, not a gap.
- kind: finding
  severity: info
  summary: >
    P90 IS TESTS + DOCS ONLY. The serialization layer (detect::ScanReport::write_ndjson +
    detect::sarif::to_sarif property bags + the flattened JSON), both reserved-budget metered doors
    (inject_proto_metered / ws_send_metered), and the 6-family discovery_coverage_table() all already
    exist from P84-89. P90 COMPOSES + serializes + re-gates the FULL surface (OUT-18 round-trip),
    closes the SEC-17 hygiene/gate-denial legs, adds the BUILD-29 positive discover-graph membership
    gate (the full-hash byte gate is blind to the discover graph), and refreshes docs. No src/ edit ->
    the default single-static-musl binary is byte-unchanged by construction (sha a7753795…).
- kind: finding
  severity: info
  summary: >
    MUSL RELEASE IS A REAL LOCAL PASS, not the usual CI-only caveat. The x86_64-unknown-linux-musl
    target + musl-gcc ARE installed in this environment, so both the default and --features discover
    --release builds produced a static-pie linked, ldd-clean stripped binary here. The cross-machine
    reproducible-hash leg remains a CI concern (unchanged v4-v14 carry).
- kind: risk
  severity: info
  summary: >
    FOR THE LEAD's CLOSE STEP: the independent security review + MILESTONE-AUDIT + ROADMAP/STATE/
    REQUIREMENTS phase-complete bookkeeping were intentionally NOT run (out of this build phase's
    scope). All P90 additions are behind #[cfg(feature="discover")] (SEC-17(d) also not(test-bypass));
    no default-build behavior or binary changed. The two SEC-17 door-body FIRE assertions were re-run
    to confirm they still fire post-composition.
```
