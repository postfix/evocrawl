# Requirements: EvoCrawl (Rust) — v14.0 Race / TOCTOU business-logic detection

Milestone type: **brownfield build** on the shipped v1.0–v13.0 foundation. Add the **last-remaining
oracle in the business-logic cluster** — concurrent-request **race / TOCTOU** detection (limit-overrun:
coupon/voucher/gift-card reuse, double-spend, rate-limit bypass; duplicate-resource TOCTOU) — over the
shipped HTTP + v6/v10-recovered protocol surface, through the ONE gated `Harness`, reusing the v2
detect engine, the v8 statistical-confidence discipline, and the v5 relational identities. Completes
the cluster after v11 (typed-invariant) + v12 (workflow-bypass + source-to-sink). ONE new off-by-default
feature — `race`; **zero new crates in any graph**; single-static-musl default byte-unchanged; honest
§9.3 coverage + a firing negative control.

**Structural scope ceiling (research-locked — the milestone's defining honesty constraint).** The
modern SOTA race technique — the HTTP/2 **single-packet attack** (~1 ms request alignment) — is **off
the table by construction**: `reqwest` is compiled WITHOUT HTTP/2 and the banned-dep class forbids `h2`.
Over **HTTP/1.1** the primitive is last-byte synchronization (~4 ms median spread, 4–10× worse; sub-ms
windows undetectable) — **and even that is not reachable through our chokepoint**, because last-byte-sync
needs raw-socket byte-withholding `reqwest` does not expose; the sole egress is gate-7
`identity.auth_ctx.send()` (`harness.rs:454-458`), so a byte-withholding path would be a SECOND egress
bypassing the gate chain — breaking the send-monopoly invariant (REJECTED, see resolved fork). v14
therefore ships **naive concurrent burst** (`join_all` through the existing gate chain), whose timing
window is *wider* than last-byte-sync (naive dispatch skips pre-buffer compression) — reliable only for
**coarse (multi-ms) single-endpoint limit-overrun / TOCTOU** races. Tight/sub-ms, multi-endpoint,
deferred/background, and partial-construction races are **honestly Degraded/Unavailable**, never a false
clean. See `.planning/research/v14/{SUMMARY,PRIOR-ART,SUBSTRATE,REQ-INTERROGATION}.md`.

**Explicitly OUT of v14.0 (co-driver, LOCKED at kickoff):**
- **HTTP/2 single-packet attack** + any raw-socket / last-byte-sync egress path (breaks reqwest-only
  chokepoint; needs `h2`). v14 is naive-concurrent-burst over HTTP/1.1 only.
- **Sub-state / multi-step workflow race as a firing family** (CWE-841) — multi-endpoint alignment is
  unreliable over HTTP/1.1; reported as Degraded/Unavailable coverage, not shipped as a firing oracle.
  Single-endpoint state-transition races are covered incidentally by RACE-03 (no dedicated 841 family).
- **Deferred / background-thread races** (no synchronous HTTP signal) — would need the v8 collaborator
  channel; not in v14 corpus.
- **Balance/stock inconsistency via INFERENCE** — an expected balance is not black-box observable and
  inferring it brushes the v11/v12 anti-inference guard; balance checking ships ONLY behind Declared
  sourcing (RACE-04), never inferred.
- **Cleanup / state-reversal of destructive race residue** — operators own residue (documented RoE);
  automated rollback is out.

## Resolved design forks (recorded — not deferred)

```yaml
# FORK 1 — resolved at milestone-intent (research-grounded; validated by requirements-interrogator + roadmap-red-team)
decision:
  id: FORK:race-burst-mechanism
  resolved_to: naive-concurrent-burst-through-existing-chokepoint
  evaluator: architect (research-grounded) + anvil-requirements-interrogator
  basis: |
    The concurrent burst is K borrows of &Harness driven by futures::future::join_all, each routing
    through the EXISTING inject_as_gated 7-gate chain — NO new egress door, NO new send-class
    (precedent: v12 Harness::replay_flow, harness.rs:1112). Preserves one-gated-chokepoint + reqwest-only
    verbatim. Cost is honest: naive dispatch's window is WIDER than last-byte-sync's ~4 ms floor, so v14
    reliably detects only COARSE (multi-ms) races — the real HTTP/1.1 target per prior art.
  rejected:
    - last-byte-synchronization: needs raw-socket byte-withholding reqwest cannot do (sole egress is
      gate-7 identity.auth_ctx.send(), harness.rs:454-458); a raw TcpStream/hyper-low-level path is a
      SECOND egress bypassing the gated chokepoint — breaks the send-monopoly invariant. Marginal gain
      (still ≥4 ms) does not justify it.
    - http2-single-packet: requires the banned h2 transport class; reqwest has no HTTP/2 compiled.

# FORK 2 — resolved: interrogator B1, co-driver ruling at kickoff
decision:
  id: FORK:race-identity-model
  resolved_to: reuse-supplied-identities-else-degraded (Option A)
  evaluator: co-driver
  basis: |
    race_burst distributes the K concurrent sends over the v5 relational identities the user already
    supplies (--idor-* / --idor-userc-*). The distinct-session-token-per-request FP defeat (kills
    PHP-style per-session serialization false-negatives) applies WHEN ≥K identities are available; with
    a single configured login the burst falls back to shared-identity dispatch and coverage reports
    Degraded (documented session-lock false-negative risk). No new session-minting capability, no extra
    logins, invariant-clean. Still catches the primary target (most limit-overrun/coupon races do not
    session-lock the mutation).
  rejected:
    - mint-K-fresh-sessions-inline (Option B): a new re-login-K-times capability (K logins/burst = more
      destructive/noisy) + a new client per branch to watch against the send-monopoly. More capable
      against session-locked backends but more code/risk; deferred unless a finding earns it.

# FORK 3 — resolved: interrogator M3
decision:
  id: FORK:race-feature-composition
  resolved_to: race = ["inject"]
  evaluator: architect (interrogator M3 fold)
  basis: |
    Multi-step / sub-state race (CWE-841, TaintChainRegistry territory) is scoped OUT, so race does NOT
    reuse the multistep chain machinery. race composes over `inject` only (per-family coverage/budget
    substrate + Locus arms). The `race,multistep` banned-dep graph leg is DROPPED from BUILD-27 (it
    tested a combination that does not exist); BUILD-27 exercises `race` and `race,proto` only.
  rejected:
    - race = ["multistep"]: would pull bizlogic+authvuln+proto for TaintChainRegistry reuse that v14's
      single-endpoint scope never touches — needless coupling.
```

## Locked constraints (verified EVERY phase)

1. **Single-static-musl default holds — byte-unchanged default binary.** All v14 code sits behind ONE
   NEW OFF-by-default cargo feature — **`race = ["inject"]`** (composition-only; **zero new crate**).
   The burst driver uses `futures::future::join_all`; **`futures = "0.3"` is already a DIRECT + DEFAULT
   dependency** (`Cargo.toml:35`), so `race` adds no crate trivially (interrogator-verified — no P0
   dependency question). The whole new race surface (`Harness::race_burst`, the `src/detect/race/**`
   tree, the `main.rs` detector-registry block) is `#[cfg(feature="race")]`-gated; nothing v14 adds
   compiles into `default = ["jstier2"]`. `cargo tree -e no-dev` default graph adds **no crate** and
   stays byte-unchanged (sha256 == v13 HEAD `a7753795…`); no C / OpenSSL / native-tls / `aws-lc*` /
   `*-sys` / `h2` in any graph. Any always-compiled file touched has its v14 additions `#[cfg]`-gated.
   Local proof = `nm` cfg-coverage gate (`tests/race_cfg_coverage.rs`, default rlib has no `race`-only
   symbols: `race_burst`, `RaceDetector`, `RaceContract`, `RaceFamilyPartition`, `RaceBudgets`) +
   cargo-tree before==after.
2. **Send-monopoly: ONE gated chokepoint — extended, never bypassed.** Every byte that leaves the
   process funnels through `Harness`'s `scope → method → destructive → budget → rate` chain
   (`inject_as_gated`, `harness.rs:402`). `race_burst` constructs **no** new HTTP client and introduces
   **no** new `reqwest`/`.send(`/`.execute(`/raw-`TcpStream` token on a live line — it calls the private
   `inject_as_gated` K times concurrently. **No new send-class, no new Harness door.** The recursive
   `tests/sec_regression.rs` source-scan covers `src/detect/race/**` + the `race_burst` method **as soon
   as the first `race`-gated file lands** (required-file set extended in P0, PATH-AWARE — not deferred to
   close); the tree ships a `#[cfg(feature="test-bypass")]` `_race_bypass_direct_send` firing negative
   control.
3. **Black-box only; destructive is opt-in.** No target instrumentation. Race probing is **inherently
   destructive** (the concurrent state-changing send IS the experiment). The burst is method-gated ⇒
   **`PolicyBlocked` without `--allow-destructive`**, never a false clean. K is **bounded** (`--race-k`
   cap 30), rate-limited through the chokepoint. RoE docs state operators own destructive residue
   (double-redeemed coupons, spent balance).
4. **Race honesty — Firm needs a reproducible limit/uniqueness violation + a firing negative control.**
   `Confidence::Firm` requires the anomaly (`accepted_count ≥ limit + margin`, or duplicate resource
   IDs where uniqueness expected) to **recur across ≥2-of-N rounds** (N ≥ 2 enforced — `--race-rounds`
   floor 2 so Firm is reachable); a single anomalous batch is NEVER Firm (jitter FP), it is `Tentative`.
   The **spaced-out negative control** (same K, sequential/delayed) MUST reproduce the baseline; if the
   control also fires it is not a race (broken limit ⇒ different bug, or non-determinism) and no race
   finding is emitted. A positive self-test fixture proves the detector fires on a known-vulnerable
   server. No-signal = **NotObserved (≠ clean)**.
5. **FP-mode prevention designed in, not bolted on** — the full PRIOR-ART 8-mode table is covered:
   (a) **Predict collisions first** — exclude read-only / idempotent (GET/HEAD/OPTIONS) / append-only /
   keyed-on-distinct-record endpoints from candidates (no state to race → not a candidate).
   (b) **Distinct session/auth token per request** in the burst batch (FORK 2 Option A: from the v5
   identities when ≥K supplied; else shared-identity + `Degraded` session-lock false-negative note).
   (c) **Connection-setup skew → connection warming**: send a few inconsequential warm-up requests
   through the gate before the measured burst; substrate assumption stated — the burst needs K **distinct
   connections** (HTTP/1.1 cannot multiplex), so a pooled/connection-capped client silently serializes
   the burst ⇒ `Degraded`.
   (d) Client/proxy **retries disabled** on the burst path; count distinct intended sends only.
   (e) **Cross-backend (LB fan-out)** divergence in the baseline ⇒ **inconclusive**, not positive.
   (f) **Eventual consistency**: require a limit/uniqueness violation (not a transient read-lag); re-read
   after settle in the control.
6. **Determinism where it is definable — the DECISION is pure, the TIMING is not.** The burst's
   wall-clock timing is inherently non-deterministic; the milestone does NOT test a real racing fixture
   for a byte-identical verdict (that would flap). Faithfully mirroring the v8 precedent
   (`src/oast/timing.rs` pure `verdict()` over synthetic sample vectors, `:114-141`, `:191-201`):
   - The verdict lives in a **pure function** `RaceContract::verdict(baseline: &[Outcome], burst_rounds:
     &[&[Outcome]], margin, min_rounds) -> RaceVerdict` — deterministic over recorded outcome vectors.
     **This** is what BUILD-28's "byte-identical under a fixed seed + fixture" attaches to.
   - The **net-free fixture server** models the observable OUTCOME deterministically (e.g. returns
     "redeemed" for the first M of K requests it sees, regardless of true scheduler timing) so the
     positive self-test fires without depending on scheduler luck.
   - Any genuinely-racing (scheduler-timed) fixture kept for realism is `#[ignore]` / out of the default
     `cargo test` gate (precedent: the non-deterministic sidecar tests) and is NEVER asserted
     byte-identical.
   Seeded `ChaCha` for randomized probe labels; `AtomicUsize` counters; the reserved `RaceBudget`
   partition never draws from the shared detect budget.
7. **Coverage lattice reuse — no new status; `DiscoveryOnly` is N/A for race.** The §9.3 7-status
   `CapabilityStatus` (`capability.rs:28`) covers race with no new status: no race-able endpoint /
   feature off ⇒ `Unavailable`; destructive burst not permitted (`--allow-destructive` absent) ⇒
   `PolicyBlocked` (**owns** the "candidate found but not exercised" case — `DiscoveryOnly` is explicitly
   N/A for race, no identify-but-not-exercise state distinct from PolicyBlocked); rate-limit widens the
   burst window past usefulness, OR only <K distinct connections / <K identities / tight / multi-endpoint
   candidates ⇒ `Degraded`; burst sent, no reproducible signal ⇒ `NotObserved`; confirmed ⇒ `Supported`;
   budget exhausted ⇒ `Unassessed`. Every applicable status renders in output.

Every requirement is **testable** and behavior-centric.

REQ-ID format: `CATEGORY-NN`. **New** category: RACE. **Extended** from v1–v13: OUT, SEC, BUILD
(numbering continues from OUT-16 / SEC-15 / BUILD-26 — interrogator-verified against MILESTONES.md).

> **v1.0 (27) + v2.0 (23) + v3.0 (16) + v4.0 (22) + v5.0 (19) + v6.0 (20) + v7.0 (17) + v8.0 (16) +
> v9.0 (15) + v10.0 (13) + v11.0 (12) + v12.0 (12) + v13.0 (12) reqs — all VALIDATED and SHIPPED.**
> See `.planning/MILESTONES.md`. Not re-listed here.

---

## Milestone v14.0 Requirements

### RACE — concurrent-request race / TOCTOU detection (6)

- [ ] **RACE-01** (substrate): `Harness::race_burst(&self, identities, candidate, payload, k,
  race_budget)` (`#[cfg(feature="race")]`) issues **K concurrent** sends by driving K borrows of `&self`
  through `futures::future::join_all`, distributing the sends over the supplied `identities` slice
  (FORK 2 Option A — round-robin over `&[&Identity]`; a single identity ⇒ shared-identity burst),
  **each routing through the EXISTING private `inject_as_gated` gate chain** (scope→method→destructive→
  budget→rate). **No new egress door, no new send-class** (precedent: v12 `replay_flow`). Draws from a
  **reserved `RaceBudget` partition** (never the shared detect budget; overdraw ⇒ `BudgetExhausted`).
  Returns per-response `(Instant, identity_label, Result<HarnessResult, HarnessError>)` for temporal +
  outcome analysis. Optional connection warming (constraint 5c) precedes the measured burst. Net-free
  fixture: assert K gated sends fire concurrently, all pass the gate chain, distinct identities carry
  distinct auth, and the shared detect budget is untouched. **Test**: a real-harness invariant test that
  `race_burst` cannot deduct from the shared detect budget (mirrors v13 DISCOVER-03/SC4 non-starvation).
- [ ] **RACE-02** (statistical differential oracle): a **pure** `RaceContract::verdict(baseline,
  burst_rounds, margin, min_rounds) -> RaceVerdict` (mirrors v8 `TimingContract`, tested on synthetic
  outcome vectors — constraint 6) decides a race ONLY when the burst anomaly **exceeds a hard threshold**
  (`accepted_count ≥ limit + margin`, or duplicate resource IDs) **and recurs in ≥2-of-N rounds**; else
  `NotObserved`. Emits `Confidence::Firm` on a reproducible over-limit/uniqueness violation, `Tentative`
  on a single/borderline anomaly. The detector wires the harness burst + baseline + an injectable `Clock`
  to this pure function (no timing/concurrency in the deterministic test). **Firing negative control**:
  the spaced-out control must reproduce the baseline (test asserts the control does NOT fire on the
  vulnerable fixture while the burst does). Deterministic-outcome net-free fixture (constraint 6).
- [ ] **RACE-03** (limit-overrun / TOCTOU family — **CWE-367**): the reliable single-endpoint class —
  coupon/voucher/gift-card **reuse**, redeem-once redeemed **twice**, **double-spend**, **rate-limit
  bypass**. Positive candidate selection = **every non-excluded state-changing single-endpoint action**
  (probe-all-mutations — the enforced limit is what the oracle TESTS FOR via the differential, NOT a
  black-box precondition it must detect first; candidate exclusion is RACE-05). Oracle = RACE-02 with
  signal `accepted_count > allowed_limit`. `#[cfg(feature="race")]` `Detector` (`name()` =
  `"race-limit-overrun"`). Firm-capable. Net-free fixture (a "redeem-once" endpoint whose fixture accepts
  the first M of K) + a firing negative control (a properly locked endpoint must NOT fire).
- [ ] **RACE-04** (duplicate-resource family — **CWE-362**): duplicate resource IDs where uniqueness was
  expected (two objects created from a "create-unique" action) — a clean, Firm-capable black-box oracle
  (uniqueness violation is directly observable). `Detector` (`name()` = `"race-duplicate-resource"`).
  **Balance/stock inconsistency ships ONLY behind Declared sourcing**: when the user supplies expected
  balance semantics (reusing the v11 `--invariants` declaration path — start value + per-op delta), the
  oracle emits a `Tentative` balance-TOCTOU signal; **without a Declared source the balance leg is not
  emitted** (never inferred — anti-inference guard). Net-free fixtures for both the duplicate-ID (Firm)
  and the Declared-balance (Tentative) legs + a negative control.
- [ ] **RACE-05** (candidate exclusion + FP-mode spine — see constraint 5): the candidate selector
  **excludes** read-only / idempotent (GET/HEAD/OPTIONS) / append-only / keyed-on-distinct-record
  endpoints (no state to race). Distinct session/auth token per burst request via FORK 2 Option A
  (≥K identities ⇒ distinct; else `Degraded`). Connection warming precedes the burst; client retries
  disabled; cross-backend divergence ⇒ inconclusive; eventual-consistency handled by the
  limit/uniqueness-only threshold + control re-read. Net-free tests: an idempotent GET yields **no** race
  candidate; a session-lock fixture with a single identity reports `Degraded` (not a silent no-op).
- [ ] **RACE-06** (destructive-safety contract + operator knobs): the burst is **method-gated** ⇒
  `PolicyBlocked` without `--allow-destructive` (coverage reports `PolicyBlocked`, never `NotObserved`).
  CLI knobs with pinned defaults: **`--race-k`** (concurrency, default **8**, hard cap **30**),
  **`--race-rounds`** (repeat count, default **3**, floor **2**), **`--race-margin`** (threshold margin,
  default **1**). Rate-limit interaction is honest: when `--rate-limit` is non-trivial the GCRA spaces
  the burst → coverage `Degraded` + documented. Tests: no burst without `--allow-destructive`; K is
  capped at 30; `--race-rounds 1` is rejected/clamped to 2; a non-trivial rate-limit drives `Degraded`.

### OUT — honest race output & coverage (1)

- [ ] **OUT-17**: race finding classes (`kind` ∈ {`race-limit-overrun`, `race-duplicate-resource`},
  `severity`, `confidence` Firm/Tentative, `cwe` ∈ {362, 367} — **never 840**, `endpoint`/`param`,
  `evidence` = before/after outcome diff + observed-vs-allowed count (bounded + redacted), `request`
  reproducible) serialize across **JSON / NDJSON / SARIF 2.1.0**; the §9.3 **race coverage row** renders
  every applicable status (`Supported`/`Degraded`/`PolicyBlocked`/`Unavailable`/`NotObserved`/
  `Unassessed`; `DiscoveryOnly` N/A per constraint 7), with a documented note that multi-endpoint/
  sub-state (CWE-841) + sub-ms + deferred races are **Degraded/Unavailable by construction** (HTTP/1.1
  ceiling) and that shared-identity / connection-capped bursts report `Degraded`. `Unavailable` when
  `race` is not compiled. Net-free serialization round-trip test across all three formats.

### SEC — send-monopoly, hygiene & destructive honesty (1)

- [ ] **SEC-16**: the `tests/sec_regression.rs` recursive source-scan is extended **path-aware** to
  cover `src/detect/race/**` + the `race_burst` harness method (zero new egress token on a live line;
  fires under `test-bypass` via `_race_bypass_direct_send`); credential/PII hygiene (no captured secret,
  cookie value, or PII in findings, evidence, or logs — the before/after diff is bounded + redacted);
  the destructive burst passes every per-request gate — a burst against an out-of-scope or
  destructive-blocklisted URL is fully denied. Firing negative control included.

### BUILD — feature gating, byte-unchanged default, determinism & release (2)

- [ ] **BUILD-27**: the off-by-default **`race = ["inject"]`** feature composes with **zero new dep
  declarations** (`futures` is direct+default, `Cargo.toml:35`); `cargo tree -e no-dev` default graph
  byte-unchanged (sha256 == v13 HEAD `a7753795…`); the `race` and `race,proto` graphs are
  banned-dep-class-clean (no `h2`/`aws-lc`/`*-sys`/OpenSSL/native-tls — **no `race,multistep` leg**, FORK
  3); `scripts/banned-dep-gate.sh` extended with a `race` entry + firing negative control;
  `tests/race_cfg_coverage.rs` `nm` gate 2/2 (default rlib has no `race`-only symbols); clippy == HEAD
  baseline (zero new).
- [ ] **BUILD-28**: net-free deterministic test suite over every new path — the pure `RaceContract::
  verdict` is byte-identical under fixed synthetic outcome vectors (constraint 6); the deterministic-
  outcome fixture drives the positive self-test; any scheduler-timed racing fixture is `#[ignore]`.
  Seeded `ChaCha` for probe labels/session tokens + `AtomicUsize` counters. Release verification —
  `cargo build --release --target x86_64-unknown-linux-musl` (default AND `--features race`) yields
  ldd-clean static-PIE binaries (musl-static-link/ldd/reproducible-hash legs CI-only if the musl
  toolchain is absent locally; documented). Docs (README + ARCHITECTURE) refreshed with the race family,
  the **HTTP/1.1 scope ceiling**, `--allow-destructive`/`--race-*` knobs, and RoE/consent for destructive
  residue.

---

## Traceability (filled by roadmap)

| REQ-ID | Phase | Success criterion |
|---|---|---|
| RACE-01..06, OUT-17, SEC-16, BUILD-27/28 | (assigned by ROADMAP) | (per-phase) |

**Requirement count: 10** (RACE ×6, OUT ×1, SEC ×1, BUILD ×2).

---
*v14.0 Race / TOCTOU business-logic detection — REQUIREMENTS. Research-grounded (`.planning/research/v14/`).
Requirements-interrogator gate fired + all findings folded (B1 identity-model → co-driver Option A;
B2 determinism split; M1 connection-warming/eventual-consistency; M2 balance→Declared-only; M3 feature
fork recorded; m1–m4 folded). Pending co-driver confirmation.*
