---
phase: 83
title: "Honest output, safety, determinism & build-side close — OUT-17 + SEC-16 (final) + BUILD-27 (final) + BUILD-28"
author: engineer
responsible: engineer
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
parent_artifacts:
  - .planning/ROADMAP.md            # Phase 83 entry (goal + 3 success criteria — the authoritative contract)
  - .planning/REQUIREMENTS.md       # OUT-17, SEC-16, BUILD-27, BUILD-28, the 7 locked constraints, 3 resolved forks
  - .planning/phases/80/SUMMARY.md  # substrate (race_burst + RaceContract + RaceBudgets + coverage spine + byte-proofs)
  - .planning/phases/81/SUMMARY.md  # limit-overrun oracle + knobs + redaction leg
  - .planning/phases/82/SUMMARY.md  # duplicate-resource oracle + Declared balance-TOCTOU leg + typed-record conventions
scope_boundary: |
  P83 is the v14.0 CLOSE — honest output, safety re-assertion, determinism/release, and the
  build-side milestone-close leg. I ship: (1) OUT-17 — the two race finding classes
  (`race-limit-overrun`/CWE-367, `race-duplicate-resource`/CWE-362 incl. the Tentative balance-TOCTOU
  leg on the same kind) + the §9.3 race coverage row serialize across JSON/NDJSON/SARIF 2.1.0 with a
  full JSON round-trip test, every applicable status present (`discovery_only` N/A), `Degraded` keyed
  on observable proxies with distinct-connection count declared non-observable, CWE 362/367 never
  840, and the balance-TOCTOU coverage honestly reflecting its Declared-only/proto-gated composition.
  (2) SEC-16 (final) + BUILD-27 (final) — `scripts/banned-dep-gate.sh` extended for `race` +
  `race,proto` (NO `race,multistep`, FORK 3) with a race-specific firing control; send-monopoly +
  credential/PII hygiene assertions pass; clippy zero-new; banned crates (tonic/prost/protoc/libxml/
  serde_yaml/aws-lc/h2) absent under both graphs. (3) BUILD-28 — net-free deterministic suite green;
  `cargo build --release --target x86_64-unknown-linux-musl` for default AND `--features race`,
  ldd-clean static-PIE + recorded reproducible sha256; README + docs/ARCHITECTURE.md refreshed with
  the race family (HTTP/1.1 ceiling, `--race-*` + `--allow-destructive`, RoE, honest coverage
  lattice, balance-TOCTOU Declared-only story).

  I do NOT run the independent security review or write MILESTONE-AUDIT-v14.md — those are the
  DRIVER's separate co-driver-gated milestone-close step (ROADMAP P83-SC3). I leave the build in a
  state ready for that close. Every always-compiled edit stays byte-unchanged (there are none — all
  P83 work is test files, the shell gate, and docs), so the default binary is byte-identical
  (cargo-tree sha a7753795…, Cargo.lock diff empty, nm cfg-coverage 4/4).
---

# Phase 83 — CONTEXT

## Goal (verifiable contract — ROADMAP Phase 83, the 3 success criteria)

Serialize race findings + §9.3 coverage honestly, re-assert the safety/determinism/byte-unchanged
gates, refresh docs, and leave the build ready for the driver's independent security review +
MILESTONE-AUDIT.

1. **Race finding classes + the §9.3 race coverage row serialize across JSON / NDJSON / SARIF 2.1.0
   (round-trip test)**, every applicable status present, `Degraded` keyed on observable proxies
   (`<K identities`, rate-limit) with distinct-connection count declared non-observable, CWE 362/367
   never 840, `Unavailable` when `race` off.
2. **`scripts/banned-dep-gate.sh` extended (`race`, `race,proto`; no `race,multistep`) + firing
   control; full send-monopoly + credential/PII hygiene assertions pass; clippy zero-new.**
3. **Net-free deterministic suite green** (pure verdict byte-identical; rendezvous fixtures
   deterministic; scheduler-timed fixtures `#[ignore]`); **`--release --target
   x86_64-unknown-linux-musl` (default + `--features race`) ldd-clean static-PIE** + the reproducible
   sha256; README + ARCHITECTURE refreshed. (The independent security review + MILESTONE-AUDIT are
   the driver's separate step — NOT this phase.)

## What already exists (the serialization infra is plumbed)

OUT-17's serialization is largely already-wired from prior families: `Detector::family_coverage()`
(`#[cfg(feature="inject")]`, and `race = ["inject"]`) returns `Vec<FamilyCoverage>`; `run_scan`
threads it onto `ScanReport.family_coverage`; `write_ndjson` emits `kind:"family_coverage"` records;
`to_sarif` emits `runs[0].properties["evocrawl/family_coverage"]`; `Finding` (kind/severity/
confidence/cwe) serializes across all three; the SARIF rule auto-derives its CWE helpUri from
`kind`+`cwe`. The two race detectors (`RaceLimitOverrunDetector`, `RaceDuplicateResourceDetector`)
already implement `family_coverage()`. P83's OUT-17 is therefore a **round-trip TEST** proving this
end-to-end for race (mirroring `tests/inject_output.rs` / `tests/multistep_output.rs`), plus the
banned-dep gate + release/docs legs — NOT new serialization code.

## Non-negotiable invariants (verified this phase)

- Default single-static-musl binary byte-unchanged (no always-compiled edits in P83; cargo-tree
  default sha `a7753795…`; Cargo.lock diff vs HEAD empty; nm cfg-coverage 4/4).
- ONE gated egress via `race_burst`; send-monopoly green (`race`) / fires (`race,test-bypass`).
- Honest §9.3 coverage; `Degraded` on OBSERVABLE proxies only; distinct-connection count
  non-observable; CWE 362/367 never 840; `Unavailable` when race off.
- Balance-TOCTOU coverage reflects Declared-only + proto-gated composition honestly.
- Determinism: net-free suite deterministic (pure verdicts byte-identical; rendezvous fixtures
  logical; scheduler-timed fixtures `#[ignore]`).
- No commit (driver commits); do NOT sweep untracked `.smtc/memories/*`; clean temp scratch.
