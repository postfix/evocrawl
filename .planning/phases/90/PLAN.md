---
phase: 90
title: "Honest output, safety, determinism, release & close — OUT-18, SEC-17, BUILD-29, BUILD-30"
author: architect
responsible: architect
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
---

# Phase 90 — PLAN

**Scope:** TESTS + DOCS only. No `src/` behavior change (the serialization layer + both metered doors
+ the coverage table all already exist from P84-89). P90 COMPOSES the full 6-family surface, adds the
missing honesty/safety/membership GATES, refreshes docs, and prepares release.

## Step 1 — OUT-18 genuine round-trip (SC1) — `tests/discover_output.rs`
Add (net-free, `#![cfg(feature = "discover")]`, all 6 families):
- `full_family_discovery_report()` helper: a `ScanReport` whose `discovered_operations` carry ops
  from ALL SIX adapters (openapi/graphql/websocket/soap/asyncapi/grpcweb), spanning both honesty axes
  (a Confirmed+reachable op, an Inferred op, an Unconfirmed ghost-op, a PolicyBlocked destructive op),
  `discovery_links` = one EffectLink, `discovery_coverage = discovery_coverage_table()` (all 6
  families' rows).
- `discovery_surface_round_trips_across_json_ndjson_sarif`:
  - **JSON:** `serde_json::from_str::<ScanReport>(&json)` → assert `.discovered_operations`,
    `.discovery_links`, `.discovery_coverage` each `==` the originals (element types are `Eq`).
  - **NDJSON:** parse each line, filter by `kind` ∈ {discovered_operation, discovery_link,
    discovery_coverage}, deserialize each back to its element type (the inserted `kind` field is
    tolerated), assert the reconstructed vecs `==` the originals.
  - **SARIF 2.1.0:** deserialize `runs[0].properties["evocrawl/discovered_operations"]` →
    `Vec<RecoveredOperation>`, `…/discovery_links` → `Vec<EffectLink>`, `…/discovery_coverage` →
    `Vec<AdapterCapability>`; assert `==` originals. Confirm `$schema`+`version` are `2.1.0`.
  - Assert all 6 adapter names appear in the round-tripped coverage table.
- `run_reachability_is_separate_from_static_capability_table`: assert the per-op run-level
  reachability (`reachable`/`evidence_status` on `discovered_operations`) lives on a DIFFERENT
  top-level field than the static build-capability table (`discovery_coverage`), and that a
  probe-free op round-trips as `Unconfirmed` (never upgraded to Confirmed without a witness).
- `discovery_surface_serialization_is_deterministic`: serialize the full-family report twice (JSON +
  NDJSON) and `discovery_coverage_table()` twice → byte-identical (the pure-serialization leg of
  BUILD-30's determinism suite over the FULL composition).

## Step 2 — SEC-17 (c)+(d) (SC2) — `tests/sec_regression.rs`
Add (`#[cfg(feature = "discover")]`, net-free):
- **(c) `discovered_output_and_effectlink_redact_captured_secrets`** (dedicated redaction test): a
  discovery run "observes" a server secret cookie value + a transient discriminator token; build the
  discovered-op surface + an `EffectLink` (which carry only structural metadata — id/method/endpoint/
  provenance/identifier NAME, never the captured VALUE); serialize JSON/NDJSON/SARIF; assert NEITHER
  the secret NOR the token appears in ANY format or in the `EffectLink`. FIRING control: an op/link
  deliberately carrying the token IS caught by the same substring check (the assertion is not
  vacuous).
- **(d) `discovery_probe_gate_denies_out_of_scope_and_blocklisted`** (per-request gate denial): a
  `Harness` scoped to origin A; call `inject_proto_metered` and `ws_send_metered` with (i) an
  out-of-scope origin-B URL → `Err(OutOfScope)`, (ii) an in-scope destructive-blocklisted URL under
  `allow_destructive=true` → `Err(DestructiveUrl)`; assert NO reserved-budget spend (gates 1+3
  precede gate 4) — origin-scoped, net-free, no egress.

## Step 3 — BUILD-29 positive discover-graph membership (SC2) — `tests/banned_dep_gate.rs`
Add `build29_discover_graph_positive_membership` (m9):
- Parse `Cargo.toml` `discover = [...]` → assert it is EXACTLY the 6 proto-* features (sorted-set
  equality; no silent 7th feature).
- Assert the 3 vetted crates (`quick-xml`, `base64`, `serde_norway`) are PRESENT in the `--features
  discover` graph (positive membership).
- Compute `extension = crate_names(discover) − crate_names(proto-openapi,proto-graphql,proto-ws)` and
  assert it is EXACTLY {`quick-xml`, `serde_norway`, `unsafe-libyaml-norway`} — a silent 4th declared
  crate would enlarge this set and FAIL the gate (the full-hash byte gate is blind to the discover
  graph, so this positive guard is load-bearing).
Keep `build25_…` (composition-only + banned-class + protobuf-class) unchanged.

## Step 4 — banned-dep-gate.sh membership check (SC2) — `scripts/banned-dep-gate.sh`
Extend the discover-graph block with a positive-membership shell check mirroring Step 3 (the 6-feature
list + the extension-delta allowlist) + confirm the firing control still fires. Keep it net-free
(`cargo tree` resolves from Cargo.lock).

## Step 5 — Docs refresh (SC3) — `README.md` + `docs/ARCHITECTURE.md`
- README: add a v15 discovery-parity note under/after the v13 `discover` section — the runtime loop
  closure (loop REAL + dispatched + proven non-dormant), the three v10 families now at discovery
  parity via the loop, the per-family CEILINGS (gRPC-Web observe-only `degraded`; AsyncAPI broker
  `unavailable` + ws-publish structurally unconfirmable; SOAP/AsyncAPI-http active leg
  destructive-gated `policy_blocked`), and the discover-graph dep note (`discover` now composes all 6
  proto-* → its graph pulls the already-vetted `quick-xml`/`serde_norway`/`base64`; default binary
  byte-unchanged).
- ARCHITECTURE: mirror the same runtime-loop-closure + family-parity + ceilings + discover-graph note.

## Step 6 — Gates (SC1/2/3), capture evidence
`cargo build` + `cargo test` (375/0); `cargo build --features discover` + `cargo test --features
discover` (≥609/0, green); `cargo tree -e no-dev | sha256sum` (== a7753795…); `git diff Cargo.lock`
(empty); `cargo clippy` default + discover (0 new); `discover_cfg_coverage` 2/2; `sh
scripts/banned-dep-gate.sh` + `cargo test --features discover --test banned_dep_gate` (clean +
membership); the new OUT-18 round-trip + determinism tests; the SEC-17 (c)+(d) tests; sec_regression
green + FIRES under `discover,test-bypass`; the AGGREGATE firing-control re-run (SOAP/AsyncAPI/gRPC-Web
positive+control); the P86 witness twice (determinism); `cargo build --release --target
x86_64-unknown-linux-musl` default + discover (ldd-clean static-PIE, or CI-only note if toolchain
absent).

## Step 7 — SUMMARY + VERIFICATION, typed Records, COMMIT
Author `.planning/phases/90/SUMMARY.md` + `VERIFICATION.md` (every SC + OUT-18/SEC-17/BUILD-29/BUILD-30
PASS/FAIL + concrete evidence; positive-membership result; musl release result or CI-only note; honest
run-reachability leg summary). Emit typed `## Records`. Commit immediately.

## Commit sequence (incremental discipline)
1. `docs(phase-90): CONTEXT + PLAN` (this + CONTEXT).
2. `test/docs(phase-90): OUT-18 round-trip + SEC-17 (c/d) + BUILD-29 membership + docs refresh`
   (Steps 1-5 atomically).
3. `docs(phase-90): SUMMARY + VERIFICATION` (Step 7) — authored AND committed as the final step.

## Out of scope (LEAD's separate close step)
Independent security review; MILESTONE-AUDIT; ROADMAP/STATE/REQUIREMENTS phase-complete bookkeeping.
