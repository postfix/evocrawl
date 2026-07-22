---
phase: 83
title: "Honest output, safety, determinism & build-side close — implementation plan (OUT-17 round-trip + SEC-16/BUILD-27 banned-dep + BUILD-28 determinism/release/docs)"
author: engineer
responsible: engineer
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
---

# Phase 83 — PLAN

Grounded at HEAD `fff1e4f` (P82 committed). P83 adds **no always-compiled source edits** — all work
is test files, the shell banned-dep gate, and docs — so the default binary is byte-identical
(cargo-tree sha `a7753795…`, Cargo.lock diff empty, nm cfg-coverage 4/4 unchanged).

## §A — OUT-17: race output round-trip test (`tests/race_output.rs`, `#![cfg(feature="race")]`, new)

Mirrors `tests/inject_output.rs` / `tests/multistep_output.rs`. The serialization is already plumbed
(`family_coverage` inject-gated → `run_scan` → `ScanReport` → JSON/NDJSON/SARIF; `Finding` serde;
SARIF `rule_for` CWE auto-derivation); this test proves it end-to-end for race.

**§A1** — `race_findings_and_coverage_render_and_round_trip`: a synthetic `ScanReport` with the two
race finding kinds (367 Firm, 362 Firm, 362 Tentative = the balance-TOCTOU leg on the
`race-duplicate-resource` kind) + a §9.3 coverage table exercising EVERY applicable status
(supported/degraded/policy_blocked/unavailable/not_observed/unassessed — `discovery_only` deliberately
absent, N/A). Assert: JSON round-trips (serialize → deserialize → `family_coverage` equal, findings
kind/cwe/confidence preserved); both families + all six statuses present in JSON/NDJSON/SARIF;
`discovery_only` NOT present; no format leaks `not_present`/`clean`/`840`; CWE set == {362, 367};
SARIF `version` 2.1.0 + auto-derived rule per kind with the CWE helpUri; the `Degraded` note declares
distinct-connection count `non-observable`; the balance-TOCTOU coverage note states `Declared-only` +
the `race,proto` composition.
**§A2** — `real_detectors_report_unavailable_before_any_burst`: constructs the two REAL detectors and
asserts `family_coverage()` before any run is `unavailable` (grounds the honest default; with the nm
gate this realizes "`Unavailable` when race off / no candidate").
**§A3** — `planted_secret_never_reaches_serialized_output`: a planted secret/cookie/email/token routed
through `redact_evidence` into a finding never survives into JSON/NDJSON/SARIF (SEC-16 output-hygiene
leg).

## §B — SEC-16 (final) + BUILD-27 (final): `scripts/banned-dep-gate.sh`

**§B1** — a v14 race section (after the v12 multistep block): assert the `--features race` and
`--features race,proto` graphs (FORK 3 — **NO `race,multistep`**, a combination that does not exist)
carry NO banned dependency class ($BANNED) AND none of the v14 scope-ceiling / supply-chain crates
(`RACE_EXTRA_BANNED` = tonic/prost-build/prost_build/protoc/libxml/serde_yaml/serde_yml/aws-lc-rs/
aws-lc-sys/h2). **§B2** — `race_synthetic_control`: a race-specific FIRING control that feeds a
fabricated `h2`/`tonic`/`prost-build` cargo-tree line through the exact `RACE_EXTRA_BANNED` regex,
asserts it FIRES, and is clean on benign pure-Rust crates (futures/reqwest/quick-xml). Run inline.
**§B3** — the existing send-monopoly (`sec_regression.rs`) + PII/credential hygiene (redaction firing
test P81 + §A3 output leg) + clippy-zero-new gates are re-asserted at close (no code change needed).

## §C — BUILD-28: determinism + release + docs

**§C1** — determinism: the net-free race suites (`--features race`, `--features race,proto`) run green
(pure verdicts byte-identical per P80/P82; rendezvous fixtures logical-count, no wall-clock; any
scheduler-timed fixture `#[ignore]`). **§C2** — release: `cargo build --release --target
x86_64-unknown-linux-musl` for default AND `--features race`; verify `ldd` reports "statically linked"
+ `file` reports static-PIE; record each reproducible sha256 (default rebuild reproduces its sha).
**§C3** — docs: README.md gains a "Race / TOCTOU business-logic detection (v14, `race`)" family
section (scan-name table, HTTP/1.1 ceiling, `--race-*`/`--allow-destructive`, honest coverage lattice,
Declared-only balance-TOCTOU, RoE blockquote) + a `--race-*` CLI-flags row + the `race = ["inject"]`
feature-block line; docs/ARCHITECTURE.md gains a "v14.0 — Race / TOCTOU" section + a Feature-flags
table row.

## §D — verification (cargo authoritative, TMPDIR on disk)

`cargo test` default 375/0 (unchanged — no race logic); `cargo test --features race` green
(520/0 incl. race_output 3); `cargo test --features race,proto` green (539/0); `cargo test --features
race,test-bypass --test sec_regression` FIRES; `bash scripts/banned-dep-gate.sh` passes race +
race,proto + the race firing control fires; `cargo clippy --features race` + `--features race,proto`
0 new (2 pre-existing: inject/budget.rs:56, sarif.rs:171); cargo-tree default sha `a7753795…`;
Cargo.lock diff empty; musl release default + race static-PIE + shas recorded.

## §E — out of scope (driver's milestone-close step)

Independent security review + `MILESTONE-AUDIT-v14.md` (ROADMAP P83-SC3) are the driver's separate
co-driver-gated step — NOT this phase. P83 leaves the build ready for it.
