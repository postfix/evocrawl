---
gsd_state_version: 1.0
status: "v14.0 — DEFINED (2026-07-21). Race / TOCTOU business-logic detection. 10 requirements (RACE ×6, OUT-17, SEC-16, BUILD-27/28), 4 phases (80–83). REQUIREMENTS.md + ROADMAP.md co-driver-approved after BOTH independence gates fired + folded. debt=0. NEXT: /anvil-discuss-phase 80."
stopped_at: "v14.0 milestone DEFINED + committed (research + REQUIREMENTS + ROADMAP + spine rotation). Ready to build. NEXT: /anvil-discuss-phase 80 (Race substrate & honesty spine)."
last_updated: "2026-07-21T00:00:00.000Z"
last_activity: 2026-07-21 - v14.0 milestone DEFINED — race/TOCTOU scope chosen by co-driver from the v13 deferred list; research (prior-art + substrate) done; requirements-interrogator + roadmap-red-team gates fired + fully folded.
progress:
  total_phases: 4
  completed_phases: 0
  total_plans: 0
  completed_plans: 0
  percent: 0
---

# Project State

## Project Reference

See: .planning/PROJECT.md (updated 2026-07-21)

**Core value:** Reach the surface other crawlers can't — authenticated + JS-derived — as one fast static Rust binary.
**Current focus:** v14.0 DEFINED — Race / TOCTOU business-logic detection (completes the business-logic cluster: v11 typed-invariant + v12 workflow/source-sink → v14 race).
**Status:** v14.0 DEFINED (2026-07-21). v13.0 SHIPPED+CLOSED. debt=0.

## Current Position

Phase: **Not started** — v14.0 DEFINED, ready to build. NEXT: `/anvil-discuss-phase 80`.
Plan: -
Milestone: **v14.0 Race / TOCTOU business-logic detection** — 4 phases (80–83): P80 race substrate & honesty spine (rendezvous concurrency spike + `race_burst` + pure `RaceContract::verdict` + candidate exclusion + byte-proofs + send-monopoly); P81 limit-overrun/TOCTOU oracle (CWE-367) + destructive gate + knobs + early redaction; P82 duplicate-resource oracle (CWE-362) + Declared balance; P83 honest output, safety, determinism & close.
Status: **DEFINING → ready to discuss phase 80.**
Last activity: 2026-07-21 - v14.0 milestone DEFINED.

Total Phases: v1.0=8 (1-8), v2.0=5 (9-13), v3.0=7 (14-20), v4.0=6 (21-26), v5.0=6 (27-32), v6.0=7 (33-39), v7.0=6 (40-45), v8.0=7 (46-52), v9.0=7 (53-59), v10.0=5 (60-64), v11.0=5 (65-69), v12.0=4 (70-73), v13.0=6 (74-79), **v14.0=4 (80-83)**.
Completed Phases (all milestones): 1-79. NEXT: phase 80.

Progress (v14.0): [          ] 0% — 0/4 phases; milestone DEFINED, not started.

## Performance Metrics

- v1.0-v12.0: see prior STATE.md entries / MILESTONES.md.
- v13.0 close: 12/12 reqs; default 370/0 (byte-unchanged, sha `a7753795…`); `--features discover` 528–529/0; security review PASSED (0 High/Critical/Medium, 2 Info); MILESTONE-AUDIT-v13 = PASS (HIGH grounding). HEAD `3b688b9`.
- v14.0: DEFINED — no build metrics yet.

## Accumulated Context

### Decisions

Full log in PROJECT.md. v1.0–v13.0 as before. **v14.0 (defined):**
- **Scope:** race / TOCTOU business-logic detection — chosen by co-driver from the v13 deferred list; the last/hardest oracle in the business-logic cluster.
- **[FORK:race-burst-mechanism] → naive-concurrent-burst-through-existing-chokepoint:** K borrows via `futures::future::join_all` through the existing `inject_as_gated` chain (no new egress door). HTTP/2 single-packet BANNED (no h2); last-byte-sync REJECTED (needs a raw-socket egress that breaks the one-chokepoint invariant). Reliable only for coarse (multi-ms) HTTP/1.1 races.
- **[FORK:race-identity-model] → Option A (co-driver):** reuse supplied v5 identities round-robin; distinct-token defeat when ≥K supplied, else shared-identity burst + honest `Degraded` (session-lock false-negative note).
- **[FORK:race-feature-composition] → race = ["inject"]:** multi-step/sub-state race (CWE-841) is OUT, so no `TaintChainRegistry` reuse; no `race,multistep` graph leg.
- **Two independence gates fired + folded:** requirements-interrogator (B1 identity→Option A; B2 determinism split; M1 connection-warming; M2 balance→Declared-only; M3 feature fork; m1–m4) + roadmap-red-team (BL-1/BL-2 → the **rendezvous fixture** that proves concurrency deterministically AND makes the negative control discriminating; MA-1 `race_burst`-body-scoped scan since `harness.rs` is scan-exempt; MA-2 uncomputable `<K-connections` → observable-proxy Degraded; MA-3 distinct-auth SC in P80; MA-4 source-diff + mandatory musl reproducible-hash byte-proof; MA-5 early redaction test; MI-1..6).

### Subsystem extension points (what v14 extends)

- **Send harness (`src/detect/harness.rs`):** ONE chokepoint `inject_as_gated:402`; add `Harness::race_burst` (`#[cfg(feature="race")]`) — concurrent join_all over borrowed sends, reserved `RaceBudget`. Precedent: `replay_flow:1112`.
- **Detect engine (`src/detect/mod.rs`):** `Detector` trait `:116`, registry `:155`, `run_scan:388` (sequential outer loop — race concurrency lives INSIDE `run`). New `src/detect/race/**` tree (mirrors `multistep/**`).
- **Statistical verdict:** mirror v8 `src/oast/timing.rs` pure `verdict()` — new pure `RaceContract::verdict` + distinct `RaceVerdict` enum.
- **Coverage (`src/capability.rs:28`):** 7-status lattice; `DiscoveryOnly` N/A for race; `Degraded` on observable proxies.
- **Feature/gates:** `race = ["inject"]` (futures already direct+default `Cargo.toml:35`); `tests/race_cfg_coverage.rs` nm gate; `scripts/banned-dep-gate.sh` +race; `tests/sec_regression.rs` path-aware over `src/detect/race/**` + a NEW race_burst-body-scoped assertion.

### Pending Todos

None. v14.0 DEFINED, ready to build. Deferred cluster (post-v14) in PROJECT.md: spec-free grammar inference; soap/grpcweb/asyncapi discovery `normalize`/`correlate`; secret-in-JS-bundle scan; Firm-witness persistence tier; non-Linux release engineering; full gRPC/HTTP2; broker transports.

### Blockers/Concerns

None blocking. Substrate note: SMTC LSP may be cold — cap cert tiers at Structural, cargo authoritative for Rust. Both interrogator + red-team ran at Structural tier (cargo/source-grounded).

## Session Continuity

Last session: 2026-07-21 (v14.0 milestone kickoff — scope pick, research, requirements + roadmap with both independence gates folded, spine rotation).
Stopped at: v14.0 milestone DEFINED + committed. NEXT: `/anvil-discuss-phase 80`.

---
*Project state — v14.0 DEFINED (race/TOCTOU). Last updated: 2026-07-21.*
