---
phase: 95
title: Plan — OUT-19 serialization + final gates + determinism + release + docs
requirements: [OUT-19, SEC-18, BUILD-31, BUILD-32]
---

# Phase 95 — PLAN

Grounded against HEAD `7ff335f`. The output/serialization layer is ALREADY generic and threads the
h2desync rows (h2probe ⊃ inject ⇒ `ScanReport.family_coverage` populated + rendered in all 3 formats);
the safety/build gates are ALREADY shipped (P91–94). So P95 is: ONE net-free round-trip test + an
aggregate gate re-run (with evidence) + the musl release build + a docs refresh. No always-compiled
source is touched (byte-unchanged default preserved trivially).

## Step 1 — OUT-19: `tests/h2desync_serialize.rs` (NEW, net-free, `#![cfg(feature="h2probe")]`)
Modeled on `tests/race_output.rs` (the v14 precedent) + `discover_output.rs::full_family_*` (the
milestone-close full-composition round-trip). Uses the SHIPPED API — never hand-fabricated statuses:
- `family_table()`: `hidden-h2` via `hidden_h2_status(true|false)`; `downgrade` via
  `downgrade_status(&DowngradeVerdict::{Diverges,LegsUnobtained,NotObserved})`; `rapid-reset` the
  destructive-gated lattice (`Degraded`/`PolicyBlocked`/`NotObserved`/`Unassessed`); the 7 reserved
  families via `reserved_detectors().iter().flat_map(|d| d.family_coverage())`.
- `h2_findings()`: hidden-h2 (Informational, cwe None), downgrade (Low, CWE-444), rapid-reset (Low,
  CWE-400) — evidence is protocol METADATA only (versions/counts), never a captured secret.
- Tests:
  1. `h2_findings_and_coverage_render_and_round_trip` — JSON round-trip (family_coverage + findings
     byte-preserved); the 3 firing families + tunnelling present in all formats; every APPLICABLE §9.3
     status renders (NDJSON + SARIF) with `DiscoveryOnly` PRESENT + `Supported` ABSENT (the h2 ceiling);
     one NDJSON record per row; no `not_present`/`"clean"`/`840`; CWE set exactly `{400,444}`; SARIF
     2.1.0 envelope + auto-derived CWE helpUris.
  2. `run_level_results_are_separate_from_the_static_coverage_table` — SARIF `results` == findings
     count; the coverage table is a DISTINCT property bag; tunnelling (Unavailable, no executed probe)
     is a static row but NOT a result; hidden-h2 appears BOTH as a result and as a static NotObserved
     row (the two honesty axes, kept separate).
  3. `reserved_families_render_unavailable_never_omitted` — every `RESERVED_H2DESYNC_FAMILIES` renders
     Unavailable; the shipped mappers + `passive_dos_fingerprint_ceiling()` assert the honest ceilings.
  4. `credential_pii_hygiene_no_secret_in_any_h2_output` — a planted secret/cookie/PII sentinel never
     appears in any format (h2 evidence is metadata-only by construction) — SEC-18 leg (e).

## Step 2 — SEC-18 + BUILD-31 (final automated aggregate)
Re-run + capture: `sec_regression` 10/0 (`review03` covers `h2desync/**`); FIRE proof under
`--features h2probe,test-bypass` (`review03` flags `h2desync/mod.rs`, `rapid_reset_burst_body_…`,
`h2desync_no_smuggle` all FAIL = controls detected); `banned_dep_gate` 11/0 + `sh scripts/banned-dep-
gate.sh` PASS (h2probe permits h2, membership `{fnv,h2,tokio-util}`, aws-lc/-sys empty); nm cfg-coverage
2/2 (`h2probe_cfg_coverage` 4/0); default dep-sha `a7753795…` UNCHANGED; clippy `--features h2probe`
== inject baseline (2 warnings, 0 new).

## Step 3 — BUILD-32 (determinism + release + docs)
- Determinism + aggregate firing controls: `--lib h2desync` 36/0 (5 `contract.rs` verdict-flip tests),
  `h2desync_rapid_reset` 3/0, `h2desync_malformed` 4/0, `h2desync_detect` 3/0, `h2probe_feasibility` 3/0,
  `h2probe_transport` 3/0 — all net-free (server-side `h2` fixture codec is a dev-dependency only).
- Release: `cargo build --release --target x86_64-unknown-linux-musl` (default AND `--features h2probe`)
  → ldd `statically linked` + `file` `static-pie linked` (the musl toolchain IS present locally, so this
  is verified here, not a carried caveat — report which happened).
- Docs: README HTTP/2 section + fix the stale race-ceiling "h2 is banned" line (now: `race` graph bans
  h2, v16 adds opt-in `h2probe`); `docs/ARCHITECTURE.md` v16 section + `h2probe` feature-flag row.

## Step 4 — Artifacts + commit
4 planning artifacts under `.planning/phases/95/`; commit `git add -A` EXCEPT the pre-existing
untracked `.smtc/memories/*`; message `feat(h2probe): phase 95 — OUT-19 serialization + final gates +
release + docs`.

## Out of scope
Independent milestone-close security review + MILESTONE-AUDIT (driver-run).

## Risks / decisions
- Byte-unchanged default: P95 touches NO always-compiled source (only a new gated test + docs), so the
  default binary + dep graph are untouched by construction; the dep-sha + nm gates confirm.
- Naming nuance (honest): SEC-18(a) names a `_h2_bypass_direct_send` control; the shipped realization
  is the harness burst-path body-scoped assertion (`rapid_reset_burst_body_no_direct_egress`, FIRES
  under test-bypass) + the `_h2desync_bypass_direct_send` grandchild (FIRES via `review03`). The
  send-monopoly MECHANISM (recursive scan fires on a planted bypass inside the harness burst path AND
  inside `h2desync/**`) holds; only the illustrative fn name differs. Not a coverage gap.
