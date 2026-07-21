---
phase: 79
title: "OUT-16 + SEC-15 (final) + BUILD-26 + docs — build-side close"
author: engineer
responsible: engineer
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
---

# Phase 79 — PLAN

§-seated, grounded at HEAD `96accb1`. Every output-rendering edit is `#[cfg(feature="discover")]`-
gated so the default binary is byte-identical (sha256 `a7753795…`).

## §A — OUT-16 rendering carriers (low-blast: on `ScanReport`, not `AttackSurface`)

**§A1 — `discovery_coverage_table()`** — `src/evo/discover.rs` (`#[cfg(feature="discover")]`),
re-exported via `src/evo/mod.rs`. Returns `Vec<AdapterCapability>` — the STATIC per-family §9.3
capability table for the discovery capability, mirroring `protocol::adapter_capability_table()`.
Honest rows that span **every** §9.3 status:
- openapi/graphql/websocket × {normalize, correlate} ⇒ `Supported` (pure inference implemented).
- openapi/graphql/websocket × discover ⇒ `DiscoveryOnly` (ops recovered; Firm reachability needs a
  live ≥2-of-3 discriminator probe + `allow_active_probe`).
- discover × active-probe ⇒ `NotObserved` (no probe issued under the default passive policy; ops
  retained `Unconfirmed`).
- discover × destructive-probe ⇒ `PolicyBlocked` (non-idempotent confirmation gated — DISCOVER-07).
- discover × reachability-budget ⇒ `Unassessed` (reserved `enum_budget`; never the detect budget).
- discover × schema-conflict ⇒ `Degraded` (RT-06 stricter-confidence resolution; `conflicted`).
- soap/grpcweb/asyncapi × discover ⇒ `Unavailable` (not implemented in v13.0 — present, not omitted).

**§A2 — `ScanReport` carriers** — `src/detect/mod.rs`. Add three `#[cfg(feature="discover")]` +
`#[serde(default, skip_serializing_if = "Vec::is_empty")]` fields:
- `discovered_operations: Vec<crate::protocol::RecoveredOperation>`
- `discovery_links: Vec<crate::protocol::EffectLink>`
- `discovery_coverage: Vec<AdapterCapability>`
Init each to `Vec::new()` in the `run_scan` constructor literal (cfg-gated). The two axes render
automatically via the derived `Serialize` (separate `provenance` + `evidence_status` fields).

**§A3 — NDJSON** — `src/detect/mod.rs` `ScanReport::write_ndjson`. Add a `#[cfg(feature="discover")]`
block emitting `kind`-tagged records: `discovered_operation`, `discovery_link`,
`discovery_coverage` (mirrors the `adapter_capabilities` / `family_coverage` loops).

**§A4 — SARIF** — `src/detect/sarif.rs` `to_sarif`. Add `#[cfg(feature="discover")]` property-bag
entries: `evocrawl/discovered_operations`, `evocrawl/discovery_links`, `evocrawl/discovery_coverage`
(mirrors `evocrawl/adapter_capabilities`). Each added only when non-empty ⇒ byte-identical SARIF
when discovery is empty.

**§A5 — CLI wiring** — `src/main.rs`. After `run_scan`, attach the static coverage table under
`#[cfg(feature="discover")]` (mirrors the `adapter_capabilities` attach): `report.discovery_coverage
= evocrawl::evo::discovery_coverage_table();`. (Real runtime presence.)

**§A6 — literal fixups** — `tests/protocol_output.rs` + `tests/sarif_export.rs` `ScanReport`
literals get the three `#[cfg(feature="discover")]` inits (they compile under `--features discover`
via `proto`).

## §B — OUT-16 + honesty tests — `tests/discover_output.rs` (new, `#![cfg(feature="discover")]`)

Net-free, synthetic `ScanReport` (precedent: `tests/multistep_output.rs` / `protocol_output.rs`):
- **render_all_formats:** construct discovered ops (Observed/Inferred, Probed/Confirmed,
  Unconfirmed ghost-op, PolicyBlocked) + a conflicted-schema op + `EffectLink`s + the coverage
  table; assert JSON + NDJSON + SARIF each carry every op id, both axis labels (SOURCING +
  EVIDENCE-STATUS) as SEPARATE keys, `conflicted`:true, and the effect links.
- **coverage_table_every_status:** assert the discovery-coverage table renders every §9.3 wire
  label (`supported`/`discovery_only`/`degraded`/`policy_blocked`/`unavailable`/`not_observed`/
  `unassessed`) in JSON + NDJSON + SARIF.
- **ghost_op_retained_not_dropped:** a `reachable=false` `Unconfirmed` op renders in all three
  formats (never omitted).
- **honesty_lattice_negative_control (FIRING):** assert (a) every rendered op with
  `evidence_status: "Confirmed"` has `reachable: true` (no Confirmed without a witness); (b) NO
  `TraceInferred` substring in any format; (c) the ghost-op id is present (not dropped). Prove the
  control is FIREABLE with an in-test synthetic bad op (Confirmed + reachable=false) that the SAME
  assertion flags.
- **no_not_present_no_clean:** assert no `not_present` / `"clean"` leaks in any format.

## §C — SEC-15 (final) verification

- **§C1 hygiene** — `tests/discover_output.rs`: a discovered op whose observed body carried a
  server secret + the transient discriminator token renders WITHOUT either value (the op stores no
  token; `evidence` is the free-form provenance bag, not response bodies). Assert no secret/token
  substring in JSON/NDJSON/SARIF.
- **§C2 destructive-gate** — assert a non-idempotent op renders `PolicyBlocked` in the coverage
  rows + as an op `evidence_status`.
- **§C3 send-monopoly** — re-run `tests/sec_regression.rs` (discovery tree covered) green;
  `--features test-bypass` ⇒ the `_discover_bypass_direct_send` control FIRES (test FAILs).
- **§C4 state-pollution / sentinels** — re-run the shipped P76 isolation + sentinel tests green
  (fresh cookie jar per sequence; run-scoped unguessable token; stale marker → no false edge).

## §D — BUILD-26 + BUILD-25 re-verify (gate battery — every claim a real cargo run)

| Gate | Command |
|------|---------|
| default build | `cargo build` |
| discover build | `cargo build --features discover` |
| persist+discover build (cross-feature serde) | `cargo build --features persist,discover` |
| default tests (delta vs v12 367) | `cargo test` |
| discover tests | `cargo test --features discover` |
| 4-proto regression | `cargo test --features discover,proto-openapi,proto-graphql,proto-ws` |
| persist+discover tests (serde compat) | `cargo test --features persist,discover` |
| nm cfg-coverage 2/2 | `cargo test --test discover_cfg_coverage` |
| cargo-tree sha256 == a7753795… | `cargo tree -e no-dev \| sha256sum` |
| sec_regression green | `cargo test --test sec_regression` |
| sec_regression FIRES | `cargo test --features test-bypass --test sec_regression` |
| banned-dep matrix (nom/pest/lalrpop) | `cargo test --test banned_dep_gate` (+ scripts/banned-dep-gate.sh) |
| clippy default | `cargo clippy` |
| clippy discover | `cargo clippy --features discover` |
| determinism | discover determinism tests (P77/P78 corpus) |

## §E — Docs

- **README.md:** a new "## Evolutionary API/schema operation discovery (v13, `discover`)" section
  after the multistep section; a `discover` line in the feature-flag block + a prose paragraph.
  Scope/consent/RoE: state-pollution isolation, destructive-gate (DISCOVER-07), ghost-op
  prevention (K=3 ≥2-of-3), idempotency-FP, two-axis honesty, byte-unchanged default.
- **docs/ARCHITECTURE.md:** the GA↔recovery discovery loop (substrate → normalize/correlate →
  active-probe → loop closure → fitness → honest output) + the feature-gate/byte-unchanged story.
- Avoid the `docs_guard.rs`-banned grey-box headline figures.

## §F — Artifacts + commit

Write SUMMARY.md + VERIFICATION.md (with a `gate_result` record). Commit via
`anvil-cc commit "<msg>" --files <files...>` as work lands. Return the structured typed summary.

## Risk register
- **Blast radius:** carriers on `ScanReport` (not `AttackSurface`) minimize literal fixups; audit
  every `ScanReport {` literal compiled under `discover` via `cargo build --features discover` and
  fix each cfg-gated field. NON-NEGOTIABLE: `cargo test --features discover` must compile clean.
- **Byte-unchanged:** every edit to `report.rs`/`sarif.rs`/`detect/mod.rs`/`main.rs` is
  `#[cfg(feature="discover")]`-gated; re-verify sha256 + default 369 after.
