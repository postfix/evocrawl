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

# Phase 90 — CONTEXT

## Goal (verbatim, ROADMAP 186-208)
Serialize the (now-complete) coverage table + discovered-op surface honestly, re-assert the
safety/determinism/byte-unchanged gates over the FULL 6-family composition, refresh docs, and
prepare release. (The independent security review + MILESTONE-AUDIT are the LEAD's separate close
step — NOT part of this build phase.) This is the FINAL build phase: it COMPOSES + serializes the
per-family work landed in P84-89; it does not rebuild any family.

## State inherited (P84-89, all committed at HEAD c3efb58)
- v13's active-discovery loop is REAL, dispatched, PROVEN non-dormant (P84 realize → P85 dispatch →
  P86 trio witness, `calibrated_ops>0` on a net-free fixture).
- SOAP (P87) + AsyncAPI leg-split (P88) + gRPC-Web observe-only (P89) at honest discovery parity.
- `discover = ["proto-openapi","proto-graphql","proto-ws","proto-soap","proto-asyncapi","proto-grpcweb"]`
  — all 6 families composed; `discovery_coverage_table()` renders all 6 families' rows.
- Default `cargo test` 375/0; `--features discover` 609/0; `cargo tree -e no-dev` sha `a7753795…`;
  clippy 1 pre-existing (`src/detect/sarif.rs:171`), 0 new.

## Success criteria (ROADMAP 191-208)
1. **OUT-18 serialization:** the v15 discovered-op surface (`RecoveredOperation` — adapter/id/method/
   endpoint/`DiscoveryProvenance`/`evidence_status`/reachable + `EffectLink`s) + the per-family
   two-axis coverage table serialize across JSON / NDJSON / SARIF 2.1.0 with a genuine ROUND-TRIP
   (serialize → deserialize → structural equality). Run-level reachability (per-op `reachable`/
   `evidence_status`) is populated ONLY by an executed probe (else `Unconfirmed`), kept SEPARATE from
   the static build-capability table (`discovery_coverage`). `Unavailable` when a family feature is
   off (structurally: the whole discovered-op surface is absent from the default build).
2. **SEC-17 final + BUILD-29 final:** recursive `sec_regression` scan + door-body assertions (BOTH
   metered doors — already present) + credential/PII hygiene (dedicated redaction test: no secret/
   cookie/token in any discovered-op output or `EffectLink`) + per-request gate denial (out-of-scope/
   blocklisted URL fully denied on the metered doors). BUILD-29: `discover` = the 6-family
   composition, ZERO new crate declaration; `cargo tree -e no-dev` sha256 == full
   `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34` (mismatch = HARD fail);
   **POSITIVE discover-graph membership assertion** (m9 — the discover graph adds EXACTLY the vetted
   extension crates over the v13 trio, no silent 4th); extended `discover` graph
   banned-dep-class-clean; `banned-dep-gate.sh` extended + firing control; `discover_cfg_coverage`
   2/2; clippy 0 new.
3. **BUILD-30 aggregate + determinism + release:** net-free deterministic suite green (pure
   normalize/correlate/synthesize byte-identical; the coverage table + full-family serialization
   byte-identical on re-run; the P86 witness deterministic on the fixture); AGGREGATE re-run of the
   per-family firing controls (SOAP/AsyncAPI/gRPC-Web positive fires, control does not);
   `cargo build --release --target x86_64-unknown-linux-musl` (default + `--features discover`)
   ldd-clean static-PIE (CI-only note if the musl toolchain is absent locally); README + ARCHITECTURE
   refreshed (runtime loop closure, family parity + ceilings, discover-graph dep note).

## Invariants (violation = failure)
1. Default dep graph byte-unchanged: `cargo tree -e no-dev` (no features) sha256 == full
   `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34`. ZERO new crate DECLARATIONS.
   All P90 additions are TESTS + DOCS only — no `src/` behavior change, no new dep line.
2. Feature-gate ALL new code behind `discover`; default rlib has no discover-only symbols
   (`discover_cfg_coverage` 2/2); default `cargo test` 375/0.
3. ONE gated metered send chokepoint = `src/detect/harness.rs`. Both metered doors
   (`inject_proto_metered`, `ws_send_metered`) door-body no-new-egress (P87/P88 assertions held).
   No new egress token. The SEC-17(d) gate-denial test exercises the EXISTING gate chain
   (scope → method → destructive-URL → budget → rate) — adds no new door.
4. Black-box / read-safe. Net-free tests ONLY. Run-level reachability populated ONLY by an executed
   probe (else `Unconfirmed`). SEC-17(d) is net-free: the scope/destructive-URL gates deny BEFORE any
   connection.
5. Honest capability statuses. clippy: 0 NEW vs HEAD (baseline: 1 pre-existing
   `src/detect/sarif.rs:171`).

## Landmines (mapped from source read)
- **P90 is TESTS + DOCS only.** The serialization layer already emits discovered_operations /
  discovery_links / discovery_coverage across all three formats (`detect::ScanReport::write_ndjson`
  emits `kind:"discovered_operation"|"discovery_link"|"discovery_coverage"` records;
  `detect::sarif::to_sarif` puts them in `runs[0].properties["evocrawl/…"]` property bags; JSON is
  the flattened `ScanReport`). The existing forward-render tests
  (`discovery_inventory_renders_two_axes_in_every_format`,
  `discovery_coverage_table_renders_every_9_3_status_in_every_format`) assert RENDER; OUT-18 wants a
  genuine round-trip — so the P90 delta ADDS a deserialize-back round-trip test, no `src/` change.
- **`detect::ScanReport` derives `Debug/Serialize/Deserialize` but NOT `PartialEq`** — so a
  round-trip test compares the individual vecs (`discovered_operations` / `discovery_links` /
  `discovery_coverage`), each of whose element types (`RecoveredOperation`/`EffectLink`/
  `AdapterCapability`) derive `PartialEq, Eq`. `AdapterCapability` has a hand-rolled
  `Serialize`/`Deserialize` via `CapabilityStatus::{as_str,from_wire}` (round-trippable).
- **NDJSON records carry an inserted `kind` field.** Serde tolerates the extra field (no
  `deny_unknown_fields`), so each `discovered_operation`/`discovery_link`/`discovery_coverage` line
  deserializes straight back to its element type after filtering by `kind`.
- **BUILD-29 m9 membership:** the full-hash byte gate is deliberately blind to the discover graph
  (it hashes ONLY the default `-e no-dev` graph). So the discover-graph membership must be asserted
  positively. `discover` graph == the 6-proto-family union graph (already checked in `build25`). The
  NEW positive assertion pins the v15 EXTENSION delta: `discover − (proto-openapi∪proto-graphql∪
  proto-ws)` == EXACTLY {`quick-xml`, `serde_norway`, `unsafe-libyaml-norway`} (quick-xml from
  proto-soap; serde_norway + its libyaml backend from proto-asyncapi; proto-grpcweb's `base64` is
  ALREADY in the default graph ⇒ zero delta) — a silent 4th declared crate would grow this set and
  fail. Plus: Cargo.toml `discover` = EXACTLY the 6 proto-* features; the 3 vetted crates
  (quick-xml/base64/serde_norway) are PRESENT in the discover graph.
- **SEC-17(c) hygiene is STRUCTURAL:** `RecoveredOperation` stores id/method/endpoint/evidence-tags/
  provenance/schema; `EffectLink` stores producer/consumer/identifier NAME — never a captured cookie/
  token VALUE (the discriminator token is minted, sent, checked, DISCARDED). The dedicated redaction
  test observes a secret + token, builds the op/link surface, serializes all 3 formats, and asserts
  neither value appears; a firing control proves the assertion is not vacuous.
- **SEC-17(d) net-free:** gate 1 (scope) + gate 3 (destructive-URL) precede gate 4 (budget) + the
  send, so an out-of-scope / blocklisted URL on `inject_proto_metered` / `ws_send_metered` returns
  `Err(OutOfScope)` / `Err(DestructiveUrl)` with NO egress and NO budget spend — no server needed.
- **musl release:** the x86_64-unknown-linux-musl toolchain may be absent locally (carried v4-v14
  caveat). If `rustup target add` + the linker aren't available, the reproducible-hash + ldd leg is
  documented CI-ONLY and the build-compiles leg is still confirmed; NEVER faked green.

## Sources read
ROADMAP 172-208; REQUIREMENTS 76-167 (resolved forks + locked constraints), 305-357 (OUT-18/SEC-17/
BUILD-29/BUILD-30); P89 CONTEXT/PLAN/SUMMARY/VERIFICATION (format + inherited state); `src/protocol/
mod.rs` (DiscoveryProvenance/DiscoveryEvidence/RecoveredOperation/EffectLink derives + serde attrs);
`src/detect/mod.rs` (ScanReport fields + `write_ndjson` discover records); `src/detect/sarif.rs`
(to_sarif property bags + SARIF 2.1.0 version); `src/capability.rs` (AdapterCapability manual
Serialize/Deserialize + CapabilityStatus::{as_str,from_wire}); `src/report.rs` (AttackSurface
write_ndjson); `src/detect/harness.rs` (HarnessError variants + inject_as_gated gate chain +
inject_proto_metered/ws_send_metered signatures); `src/evo/discover.rs` (discovery_coverage_table
all 6 families); `Cargo.toml` (`discover` 6 proto-* features); `scripts/banned-dep-gate.sh`;
`tests/{discover_output,banned_dep_gate,sec_regression,discover_soap,discover_witness}.rs`; README.md
(v13 discover section) + docs/ARCHITECTURE.md.
