---
phase: 95
title: Honest output (OUT-19 serialization), final safety/build gates, determinism, release & docs
phase_type: implementation
requirements: [OUT-19, SEC-18, BUILD-31, BUILD-32]
hard_bar: true
security_relevant: true
design_fork: false
depends_on: [91, 92, 93, 94]
---

# Phase 95 — CONTEXT

## Goal
Serialize the now-complete `h2desync` §9.3 coverage table + the v16 h2 findings honestly across
JSON / NDJSON / SARIF 2.1.0 (OUT-19, round-trip), re-assert the safety / byte-unchanged / graph-
membership gates over the FULL composition (SEC-18 automated + BUILD-31 final), run the net-free
deterministic suite + the aggregate per-family firing controls + the musl release build (BUILD-32),
and refresh README + `docs/ARCHITECTURE.md`. **NOT in scope** (the driver runs these independently):
the milestone-close security review + the MILESTONE-AUDIT.

## Substrate already in place (committed 7ff335f, phases 91–94)
- `src/detect/h2desync/**` — the full family, entirely `#[cfg(feature="h2probe")]`-gated: `hidden.rs`
  (`hidden-h2` DiscoveryOnly), `downgrade.rs` (`downgrade` DiscoveryOnly/Degraded, CWE-444),
  `rapid_reset.rs` (`rapid-reset` Degraded, CWE-400, destructive-gated), `reserved.rs` (7 reserved
  families — `tunnelling` + malformed/DoS — honest `Unavailable`; `passive_dos_fingerprint_ceiling`),
  `coverage.rs` (`hidden_h2_status`/`downgrade_status` + `FamilyCoverage` re-export), `contract.rs`
  (pure verdicts), `budget.rs`/`knobs.rs`, `mod.rs` (`_h2desync_bypass_direct_send` +
  `_h2desync_smuggle_prefix_control`).
- **The serialization machinery is already shipped and generic.** `FamilyCoverage` has a manual
  snake_case `Serialize`/`Deserialize` (`src/detect/inject/coverage.rs`); `ScanReport.family_coverage`
  is `#[cfg(feature="inject")] #[serde(default, skip_serializing_if="Vec::is_empty")]`. Since
  `h2probe = ["inject",…]`, the h2desync detectors' `family_coverage()` rows thread into
  `ScanReport.family_coverage` via `run_scan`, and render in all three formats VERBATIM: JSON
  (flatten), NDJSON (`kind:"family_coverage"` — `ScanReport::write_ndjson`), SARIF
  (`runs[0].properties["evocrawl/family_coverage"]` — `detect::sarif::to_sarif`). h2 findings ride the
  standard `Finding` → `results` path. So OUT-19 needs NO new source in the output layer — it is a
  net-free ROUND-TRIP TEST over the completed table + the honesty-axis assertions.
- **Gates already shipped:** `scripts/banned-dep-gate.sh` h2probe clause (permits `h2`, bans
  aws-lc/`*-sys`/native-tls/gRPC/libxml/serde_yaml; inverse firing control; positive membership delta
  `{fnv, h2, tokio-util}`) + `tests/banned_dep_gate.rs` (11/0); `tests/h2probe_cfg_coverage.rs` (nm
  cfg-coverage 2/2 + default dep-sha pin `a7753795…` + no-always-compiled-source-diff, 4/0);
  `tests/sec_regression.rs` (`review03` covers `h2desync/**` path-aware; `rapid_reset_burst_body_no_
  direct_egress`; both FIRE under `--features h2probe,test-bypass`, 10/0); `tests/h2desync_no_smuggle.rs`
  (1/0, fires under test-bypass); the per-family firing controls (`contract.rs` verdict-flip unit tests,
  `--lib h2desync` 36/0).

## What P95 adds
1. **OUT-19** — `tests/h2desync_serialize.rs` (NEW, net-free, `#![cfg(feature="h2probe")]`): builds a
   `ScanReport` with the four h2 finding classes + the complete `h2desync` §9.3 table (built through
   the SHIPPED `hidden_h2_status`/`downgrade_status` mappers + `reserved_detectors()`), and proves:
   JSON round-trip (serialize→deserialize→equal), NDJSON one-record-per-row + all applicable statuses,
   SARIF 2.1.0 property bag + auto-derived CWE helpUris; run-level findings kept SEPARATE from the
   static coverage table (tunnelling has NO result, only a static Unavailable row); `DiscoveryOnly`
   present / `Supported` unreachable; no `not_present`/`clean`/CWE-840; credential/PII hygiene.
2. **SEC-18 + BUILD-31 (final aggregate)** — re-run every gate above + clippy 0-new; report evidence.
3. **BUILD-32** — the net-free deterministic + aggregate firing-control re-run; the
   `--release --target x86_64-unknown-linux-musl` build (default AND `--features h2probe`) ldd-clean
   static-PIE (attempted locally — the musl toolchain IS present on this host); README +
   `docs/ARCHITECTURE.md` refreshed (HTTP/2 transport, honest h2 ceilings, h2probe-graph dep note).

## Constraints (inviolable)
- Default `cargo tree -e no-dev` sha256 == `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34` (HARD fail on mismatch); nm cfg-coverage 2/2; NO new crate in either graph; default output byte-identical (`#[cfg]` + `skip_serializing_if`); clippy 0 new.
- ONE gated send chokepoint; no new UNGATED egress; honest 7-status CapabilityStatus; net-free tests.
- Banned deps unchanged; cargo authoritative (SMTC LSP may be cold); do NOT sweep untracked `.smtc/memories/*`.

## Out of scope (driver-run)
- The independent milestone-close security review + the MILESTONE-AUDIT are the driver's independent
  judgments — P95 ships only the BUILD + automated-gate deliverables + the docs refresh.
