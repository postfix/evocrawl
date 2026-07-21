# Roadmap: EvoCrawl (Rust) — v14.0 Race / TOCTOU business-logic detection

## Overview

Add the **last-remaining oracle in the business-logic cluster** — concurrent-request **race / TOCTOU**
detection — over the shipped HTTP + v6/v10-recovered protocol surface, through the ONE gated `Harness`,
reusing the v2 detect engine, the v8 statistical-confidence discipline, the v5 relational identities, and
the §9.3 honest capability lattice. Completes the cluster after v11 (typed-invariant) + v12 (workflow +
source-to-sink). ONE new off-by-default feature — **`race = ["inject"]`** (composition only; **zero new
crates** — `futures` is already direct+default); single-static-musl default byte-unchanged; honest §9.3
coverage + a firing negative control.

**Structural scope ceiling (research-locked).** HTTP/2 single-packet attack is banned (`reqwest` has no
HTTP/2; `h2` banned); even last-byte-sync is rejected (it needs a raw-socket egress that would bypass the
gated chokepoint, `harness.rs:454-458`). v14 ships **naive concurrent burst** (`join_all` through the
existing gate chain — reqwest opens K distinct HTTP/1.1 connections natively, no second egress), reliable
only for **coarse (multi-ms) single-endpoint limit-overrun / TOCTOU** races; tight/sub-ms/multi-endpoint
(CWE-841)/deferred are honestly Degraded/Unavailable. See `.planning/research/v14/`.

**Co-driver scope LOCK:** naive-burst over HTTP/1.1 only; single-endpoint limit-overrun (CWE-367) +
duplicate-resource (CWE-362) firing families; balance-TOCTOU only behind Declared `--invariants`;
multi-step/single-endpoint sub-state (CWE-841) is Degraded coverage, not a firing family (co-driver
ratified, red-team MI-6). Destructive ⇒ opt-in (`--allow-destructive`, `PolicyBlocked` else).

**Resolved design forks (in REQUIREMENTS.md):** [FORK:race-burst-mechanism] → naive-burst;
[FORK:race-identity-model] → reuse-supplied-identities-else-Degraded (Option A, co-driver);
[FORK:race-feature-composition] → race = ["inject"].

**Why this is tractable — every seam is shipped (or cleanly extendible).**
- **The chokepoint takes concurrency for free.** `Harness{Arc<ScanConfig>,Arc<Identity>}` is `Send+Sync`;
  `inject_as_gated(&self,…)` (`harness.rs:402`) takes `&self`; budget is `Arc<AtomicUsize>` AcqRel
  (`harness.rs:336`, race-safe); `HostRateLimiter` (GCRA) + `reqwest::Client` are concurrency-safe.
- **Precedents exist.** v12 `Harness::replay_flow` (`harness.rs:1112`) = multi-gated-send orchestration
  from a reserved budget; v8 `src/oast/timing.rs` `verdict()` (`:114-141`) = pure statistical verdict;
  `src/detect/multistep/**` = the family layout; `capability.rs:28` = the honest lattice.

**The dependency-ordered build sequence fixes the risk gradient:**

| Phase | Risk | Lands |
|-------|------|-------|
| 80 — Race substrate & honesty spine | **medium** | rendezvous-fixture concurrency spike (proves the burst overlaps) → `race_burst` (RACE-01) + pure `RaceContract::verdict`/`RaceVerdict` (RACE-02) + candidate-exclusion FP spine (RACE-05) + feature gate + `nm`/source byte-proofs + `race_burst`-body-scoped + path-aware send-monopoly + reserved `RaceBudget` non-starvation |
| 81 — Limit-overrun / TOCTOU oracle (CWE-367) | **medium** | `race-limit-overrun` detector (RACE-03) + destructive gate + `--race-*` knobs + connection warming + distinct-identity burst + **redaction firing test** (RACE-06, SEC-16 early) |
| 82 — Duplicate-resource oracle (CWE-362) | low-med | `race-duplicate-resource` (RACE-04, Firm) + Declared-sourced balance-TOCTOU (Tentative) |
| 83 — Honest output, safety, determinism & close | **low** | OUT-17 coverage/SARIF + SEC-16 final + BUILD-27 byte-unchanged + BUILD-28 determinism/release + docs + security review + MILESTONE-AUDIT |

P80 front-loads the two hardest risks — **proving a net-free burst is genuinely concurrent** (the
rendezvous spike, which also de-risks BL-1/BL-2) and K gated sends without a new egress door / budget
non-starvation under concurrency. Oracles (81, 82) build on a proven burst + verdict. Close (83) is
low-risk serialization + hardening + the independent gates.

---

## Phase details

### Phase 80 — Race substrate & honesty spine
**Goal:** stand up the `race` feature, the `Harness::race_burst` concurrent primitive (through the
existing gate, reserved budget, identity-distributed), the pure `RaceContract::verdict`, and the
candidate-exclusion FP spine — with concurrency, byte-unchanged-default, send-monopoly, and
non-starvation all proven from the first file.
**Requirements:** RACE-01, RACE-02, RACE-05, SEC-16 (spine), BUILD-27 (`nm` + source byte-proof).
**Success criteria:**
1. **Concurrency spike (first, standalone deliverable — red-team BL-1/BL-2):** a net-free
   **rendezvous fixture** (K-party logical barrier releasing "first M" only when ≥2 requests are
   simultaneously parked in the critical window) proves `race_burst` genuinely overlaps — a truly
   concurrent burst releases + passes deterministically; a serialized burst deadlocks the barrier and
   hits a generous-timeout **FAIL**. Deterministic (logical count, never `Instant`).
2. `Harness::race_burst` issues K concurrent sends all through `inject_as_gated` using a **destructive
   POST under `allow_destructive`** (MI-2); with ≥2 identities the K branches carry **distinct
   `auth_ctx`/cookie jars** (MA-3), a single identity surfaces the `Degraded` session-lock note; a
   real-harness test proves the burst **and** warming draw from the reserved `RaceBudget`, never the
   shared detect budget (non-starvation, MI-4).
3. Pure `RaceContract::verdict(...) -> RaceVerdict` (distinct enum, not `Confidence` — MI-5) returns
   Firm/Tentative/NotObserved deterministically over synthetic outcome vectors; candidate exclusion drops
   read-only/idempotent/append-only endpoints (an idempotent GET yields no candidate).
4. Byte-unchanged default: `tests/race_cfg_coverage.rs` `nm` gate 2/2 + cargo-tree before==after + the
   **no-always-compiled-source-diff guard**; send-monopoly: the **`race_burst`-body-scoped assertion**
   (no `reqwest::Client`/`TcpStream`/`.connect(`/`.send(` beyond `inject_as_gated`) + the recursive scan
   covers `src/detect/race/**` and fires under `test-bypass`.

### Phase 81 — Limit-overrun / TOCTOU oracle (CWE-367)
**Goal:** the reliable single-endpoint firing family with the destructive-safety contract, operator
knobs, and the early PII-redaction guard.
**Requirements:** RACE-03, RACE-06, SEC-16 (redaction leg).
**Success criteria:**
1. `race-limit-overrun` probes every non-excluded state-changing single-endpoint action, runs
   baseline+burst over N rounds, and emits Firm on a reproducible `accepted_count > limit` on a
   **rendezvous** redeem-once fixture; a locked-endpoint fixture (firing negative control) does NOT fire,
   and the **spaced-out control reproduces the baseline** (both asserted on the same fixture).
2. No burst without `--allow-destructive` (coverage `PolicyBlocked`); `--race-k` capped at 30,
   `--race-rounds 1` clamped to floor 2, `--race-margin` respected; a non-trivial `--rate-limit` drives
   `Degraded` and a test confirms K burst sends do not stall the outer scan loop (MI-1). Connection
   warming precedes the burst; a single-identity run reports the shared-identity `Degraded` note.
3. **Redaction FIRING test (red-team MA-5, landed here not at close):** a fixture response carrying a
   planted secret/cookie/PII is **redacted** in the emitted before/after diff.

### Phase 82 — Duplicate-resource oracle (CWE-362) + Declared balance
**Goal:** the duplicate-resource uniqueness-violation family (Firm) plus a Declared-only balance-TOCTOU
leg (never inferred).
**Requirements:** RACE-04.
**Success criteria:**
1. `race-duplicate-resource` emits Firm on duplicate resource IDs from a "create-unique" rendezvous
   fixture; a unique-per-request fixture does NOT fire.
2. The balance-TOCTOU leg emits only when the user supplies expected balance semantics via `--invariants`
   (Tentative); without a Declared source it is not emitted (anti-inference guard test).

### Phase 83 — Honest output, safety, determinism & close
**Goal:** serialize race findings + §9.3 coverage honestly, re-assert the safety/determinism/byte-unchanged
gates, refresh docs, run the independent security review + MILESTONE-AUDIT.
**Requirements:** OUT-17, SEC-16 (final), BUILD-27 (final), BUILD-28.
**Success criteria:**
1. Race finding classes + the §9.3 race coverage row (every applicable status; `Degraded` keyed on
   observable proxies — `<K identities`, rate-limit — with distinct-connection count declared
   non-observable; CWE 362/367 never 840) serialize across JSON / NDJSON / SARIF 2.1.0 (round-trip test);
   `Unavailable` when `race` off.
2. `scripts/banned-dep-gate.sh` extended (`race`, `race,proto`; **no `race,multistep`**) + firing control;
   full send-monopoly + credential/PII hygiene assertions pass; clippy zero-new.
3. Net-free deterministic suite green (pure verdict byte-identical; rendezvous fixtures deterministic;
   scheduler-timed fixtures `#[ignore]`); `--release --target x86_64-unknown-linux-musl` (default +
   `--features race`) ldd-clean static-PIE + the **musl reproducible-hash leg mandatory in CI**
   (documented if toolchain absent locally); README + ARCHITECTURE refreshed (family, HTTP/1.1 ceiling,
   `--race-*` + `--allow-destructive`, RoE); independent security review + MILESTONE-AUDIT = PASS.

---

## Traceability

| REQ-ID | Phase | Success criterion |
|---|---|---|
| RACE-01 | 80 | SC1/SC2 (rendezvous concurrency + race_burst + distinct-auth + non-starvation) |
| RACE-02 | 80 | SC3 (pure verdict / RaceVerdict) |
| RACE-05 | 80 | SC3 (candidate exclusion + FP spine) |
| RACE-03 | 81 | SC1 (limit-overrun Firm + discriminating control) |
| RACE-06 | 81 | SC2 (destructive gate + knobs + rate-limit) |
| RACE-04 | 82 | SC1/SC2 (duplicate-resource Firm + Declared balance) |
| OUT-17 | 83 | SC1 (coverage + serialization) |
| SEC-16 | 80 (spine + body-scan) + 81 (redaction) + 83 (final) | 80-SC4 + 81-SC3 + 83-SC2 |
| BUILD-27 | 80 (nm + source proof) + 83 (banned-dep) | 80-SC4 + 83-SC2 |
| BUILD-28 | 83 | SC3 (determinism + release + docs) |

**Coverage: 10/10 requirements mapped across 4 phases (80–83). 100%.**

---
*v14.0 Race / TOCTOU roadmap. Phases continue from v13's 79. BOTH independence gates fired + folded
(requirements-interrogator + roadmap-red-team → rendezvous fixture, harness.rs body-scan, observable-proxy
Degraded, distinct-auth SC, binary byte-proof, early redaction). Pending co-driver approval.*
