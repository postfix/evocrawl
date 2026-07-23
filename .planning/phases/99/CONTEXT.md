---
phase: 99
title: Correlate (Scan-path, names-only) + honesty matrix hardening
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
requirements: [GRPCWEB-11, GRPCWEB-12]
milestone: v17.0
author: architect
responsible: architect
status: discussed
parent_artifacts: [.planning/ROADMAP.md, .planning/REQUIREMENTS.md, .planning/phases/98/VERIFICATION.md]
---

# Phase 99 — Correlate (Scan-path, names-only) + honesty matrix hardening

## Scope decision in force (co-driver ruling, 2026-07-23 — Option A)
GRPCWEB-11's "feed the v13/v15 op-reveal loop" is NOT reachable under FORK-1 Option A: the op-reveal loop
(`observe_links` → `ObservedOpRevealMap` → `Engine::run`, `default_executor.rs:658-661`) is a
**Command::Crawl-only** mechanism, while gRPC-Web reflection pools live in **Command::Scan** (the same
disjoint-flow reality that moved the P98 oracle into Scan). **Ruling:** P99 delivers a **Scan-path,
names-only `correlate`** (reachable where pools exist, surfaced in output) + the **full GRPCWEB-12 honesty
matrix**; feeding the Crawl op-reveal loop is honestly DEFERRED (out-of-reach under Option A; would require
Crawl-path reflect recon — a future/Option-B expansion). This is NOT a silent scope cut — it is the
co-driver-ratified consequence of the already-ratified FORK-1 = A.

## Why this phase exists
The milestone's primary value (honest `Supported` via the BOLA/IDOR oracle) shipped in P98. P99 hardens the
honesty surface: make `grpcweb_correlate` non-empty (names-only producer-consumer `EffectLink`s from decoded
fields, in the Scan path), keep provenance/evidence honest (no `TraceInferred`; single observation never
`Confirmed`), and prove the full §9.3 runtime status matrix renders across JSON/NDJSON/SARIF distinct from
the static axis.

## Scope (what P99 owns)
- **GRPCWEB-11 (Scan-path names-only correlate):** replace the honestly-empty `grpcweb_correlate`
  (`src/protocol/grpcweb.rs:834`) with one that emits producer-consumer `EffectLink`s
  (`mod.rs:280 {producer, consumer, identifier}` — all `String`) from DECODED field bindings: a response
  field NAME of op A matching a request field NAME of op B. Only field NAMES (never values) enter the
  `EffectLink.identifier` (SEC-02, mirrors the v15 name-only precedent). Reachable in the Scan path where
  the recovered `DescriptorPool`s exist (via the P98 oracle/grpcweb Scan wiring); surfaced for output
  (P100). Honest provenance/evidence: closed `DiscoveryProvenance`/`DiscoveryEvidence` (mod.rs:154/182,
  NO `TraceInferred`, RT-07 anti-inference guard); a single observation is never `Confirmed` (`Confirmed`
  requires the ≥2-of-3 discriminator witness). `#[cfg(all(feature="proto-grpcweb-reflect", feature="discover"))]`-gated;
  the non-reflect `grpcweb_correlate` stays honestly EMPTY.
- **GRPCWEB-12 (full honesty matrix):** the static-axis golden test keeps `Degraded` + its "never
  Supported" negative control (STATIC `report_capability` rows unchanged); a SEPARATE runtime
  per-endpoint status-matrix test asserts each of `Supported` / `PolicyBlocked` / `NotObserved` /
  `Degraded` renders across JSON/NDJSON/SARIF (`src/report.rs`). No fake `Supported`, no false-clean.

## Non-goals (deferred)
- Feeding the Crawl op-reveal loop (`observe_links`/`Engine::run`) — out-of-reach under Option A; deferred
  (Option B / future Crawl-path reflect recon). Explicitly documented, not faked.
- Final output serialization polish + release + docs — P100 (OUT-19/BUILD-32); P99 does the honesty-matrix
  TEST across formats, P100 does the full serialization + gates.
- Any new egress / native-h2 / oracle changes.

## Verifiable bar (success criteria)
**SC1 (GRPCWEB-11 correlate):**
- `grpcweb_correlate` (reflect+discover build) emits names-only producer-consumer `EffectLink`s from decoded
  field bindings; a positive test shows a real producer→consumer link on a NAME match; only NAMES enter
  (a value-in-EffectLink control proves no value leaks). The non-reflect build keeps it EMPTY (test).
- Provenance/evidence honesty: a single observation renders `Unconfirmed`/never `Confirmed` (test); no code
  path can set `TraceInferred` (it does not exist — closed enum).
- Correlate is reachable in the Scan path (not dead code) — proven by a test invoking it through the same
  Scan entry the P98 oracle uses (or the pure fn with a real pool + observations).

**SC2 (GRPCWEB-12 honesty matrix):**
- Static-axis golden: `report_capability` rows stay (`import` Degraded, `mutate` PolicyBlocked, `discover`/
  `execute` Supported) + a "never Supported" negative control on the static `import` row.
- Runtime per-endpoint status matrix: a test asserts `Supported`, `PolicyBlocked`, `NotObserved`, `Degraded`
  each render correctly across JSON, NDJSON, and SARIF, on the runtime axis, distinct from the static axis.

**SC3 (invariants):**
- Default binary byte-unchanged (`-e no-dev` sha `a7753795…`; Cargo.lock diff empty — no new deps; nm
  cfg-coverage holds); banned-dep + sec_regression + no_smuggle green; clippy 0 new. Decoded VALUES never
  enter `EffectLink`/evidence/output.

## Invariants preserved (Hoare Q)
- Names-only in `EffectLink` (SEC-02); closed provenance/evidence (no `TraceInferred`); single obs never
  `Confirmed`. Byte-unchanged default; everything feature-gated. No new egress. Static axis unchanged;
  only the runtime axis + correlate move.

## Acceptance
- 4 planning artifacts under `.planning/phases/99/`.
- `cargo build` green {default, proto-grpcweb-reflect, discover, discover,proto-grpcweb-reflect};
  `cargo test --features discover,proto-grpcweb-reflect` green (X passed / 0 failed); default `cargo test` green.
- Default sha `a7753795…` unchanged; Cargo.lock diff empty; banned-dep + sec_regression + no_smuggle + nm
  cfg-coverage green; clippy 0 new.
- correlate positive + names-only + non-reflect-empty + provenance/evidence honesty + static golden +
  runtime status-matrix-across-formats tests pass.
- Committed: `feat(proto-grpcweb-reflect): phase 99 — Scan-path names-only correlate + honesty matrix` (staging EXCLUDES `.smtc/memories/*`).
