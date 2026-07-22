# Requirements: EvoCrawl (Rust) — v14.0 Race / TOCTOU business-logic detection

> **STATUS: ✅ SHIPPED+CLOSED 2026-07-21.** All 10 requirements (RACE-01..06 / OUT-17 / SEC-16 /
> BUILD-27/28) validated across phases 80–83. Default `cargo test` 375/0 (byte-unchanged, sha
> `a7753795…`, zero new crates), `--features race` 520/0, `--features race,proto` 539/0; send-monopoly
> fires under `race,test-bypass`; clippy 0 new; musl static-PIE release default+race. Independent
> security review PASSED (0 High/Critical/Medium; 2 Info accepted); MILESTONE-AUDIT-v14 = PASS (HIGH
> grounding). HEAD `fff4bf7`. See MILESTONES.md / MILESTONE-AUDIT-v14.md / SECURITY-REVIEW-v14.md.

Milestone type: **brownfield build** on the shipped v1.0–v13.0 foundation. Add the **last-remaining
oracle in the business-logic cluster** — concurrent-request **race / TOCTOU** detection (limit-overrun:
coupon/voucher/gift-card reuse, double-spend, rate-limit bypass; duplicate-resource TOCTOU) — over the
shipped HTTP + v6/v10-recovered protocol surface, through the ONE gated `Harness`, reusing the v2 detect
engine, the v8 statistical-confidence discipline, and the v5 relational identities. Completes the cluster
after v11 (typed-invariant) + v12 (workflow-bypass + source-to-sink). ONE new off-by-default feature —
`race`; **zero new crates in any graph**; single-static-musl default byte-unchanged; honest §9.3 coverage
+ a firing negative control.

**Structural scope ceiling (research-locked — the milestone's defining honesty constraint).** The HTTP/2
**single-packet attack** (~1 ms alignment) is **off the table by construction**: `reqwest` has no HTTP/2
and `h2` is banned. Over HTTP/1.1 the primitive is last-byte synchronization (~4 ms floor) — **and even
that is not reachable through our chokepoint**: the sole egress is gate-7 `identity.auth_ctx.send()`
(`harness.rs:454-458`), so byte-withholding would be a SECOND egress bypassing the gate chain — breaking
the send-monopoly invariant (REJECTED, see fork). v14 ships **naive concurrent burst** (`join_all` through
the existing gate chain), whose timing window is *wider* than last-byte-sync — reliable only for **coarse
(multi-ms) single-endpoint limit-overrun / TOCTOU** races. Tight/sub-ms, multi-endpoint (CWE-841),
deferred, and partial-construction races are **honestly Degraded/Unavailable**, never a false clean. See
`.planning/research/v14/{SUMMARY,PRIOR-ART,SUBSTRATE,REQ-INTERROGATION,ROADMAP-REDTEAM}.md`.

**Explicitly OUT of v14.0 (co-driver, LOCKED at kickoff):**
- **HTTP/2 single-packet attack** + any raw-socket / last-byte-sync egress path (breaks reqwest-only
  chokepoint; needs `h2`). v14 is naive-concurrent-burst over HTTP/1.1 only.
- **Sub-state / multi-step workflow race as a firing family** (CWE-841) — multi-endpoint alignment is
  unreliable over HTTP/1.1. Reported as Degraded/Unavailable coverage. Single-endpoint state-transition
  races are **fully OUT as a dedicated family** (co-driver ratified, red-team MI-6 / interrogator m4);
  any incidental single-endpoint case is covered by RACE-03's limit differential, not a separate 841 oracle.
- **Deferred / background-thread races** (no synchronous HTTP signal) — would need the v8 collaborator
  channel; not in v14 corpus.
- **Balance/stock inconsistency via INFERENCE** — an expected balance is not black-box observable;
  inferring it brushes the v11/v12 anti-inference guard. Balance checking ships ONLY behind Declared
  sourcing (RACE-04), never inferred.
- **Cleanup / state-reversal of destructive race residue** — operators own residue (documented RoE).

## Resolved design forks (recorded — not deferred)

```yaml
# FORK 1 — resolved at milestone-intent (research-grounded; validated by both independence gates)
decision:
  id: FORK:race-burst-mechanism
  resolved_to: naive-concurrent-burst-through-existing-chokepoint
  evaluator: architect (research-grounded) + anvil-requirements-interrogator + anvil-roadmap-red-team
  basis: |
    K borrows of &Harness driven by futures::future::join_all, each through the EXISTING inject_as_gated
    7-gate chain — NO new egress door, NO new send-class (precedent: v12 Harness::replay_flow,
    harness.rs:1112). Preserves one-gated-chokepoint + reqwest-only verbatim. Honest cost: naive dispatch's
    window is WIDER than last-byte-sync's ~4 ms floor → v14 detects only COARSE (multi-ms) races.
    Red-team confirmed: reqwest opens K distinct HTTP/1.1 connections natively for K concurrent requests
    (uncapped pool, harness.rs:53-58), so naive burst genuinely overlaps without a second egress.
  rejected:
    - last-byte-synchronization: needs raw-socket byte-withholding reqwest cannot do (sole egress gate-7,
      harness.rs:454-458) → a SECOND egress bypassing the gated chokepoint. Marginal gain (still ≥4 ms).
    - http2-single-packet: requires the banned h2 transport class.

# FORK 2 — resolved: interrogator B1, co-driver ruling at kickoff
decision:
  id: FORK:race-identity-model
  resolved_to: reuse-supplied-identities-else-degraded (Option A)
  evaluator: co-driver
  basis: |
    race_burst distributes the K concurrent sends round-robin over the v5 relational identities the user
    supplies (--idor-* / --idor-userc-*). The distinct-session-token-per-request FP defeat (kills PHP-style
    per-session serialization false-negatives) applies WHEN ≥K identities are available; a single login ⇒
    shared-identity burst + coverage Degraded (documented session-lock false-negative risk). No new
    session-minting capability. Still catches the primary target (most limit-overrun races don't
    session-lock the mutation).
  rejected:
    - mint-K-fresh-sessions-inline (Option B): a new re-login-K-times capability + a new client per branch
      to watch against the send-monopoly. Deferred unless a finding earns it.

# FORK 3 — resolved: interrogator M3
decision:
  id: FORK:race-feature-composition
  resolved_to: race = ["inject"]
  evaluator: architect (interrogator M3 fold)
  basis: |
    Multi-step / sub-state race (CWE-841, TaintChainRegistry territory) is scoped OUT, so race composes
    over `inject` only. The `race,multistep` banned-dep graph leg is DROPPED (a combination that does not
    exist); BUILD-27 exercises `race` and `race,proto` only.
```

## Locked constraints (verified EVERY phase)

1. **Single-static-musl default holds — byte-unchanged default binary.** All v14 code sits behind ONE
   NEW OFF-by-default feature — **`race = ["inject"]`** (composition-only; **zero new crate** — `futures
   = "0.3"` is already DIRECT + DEFAULT, `Cargo.toml:35`, interrogator-verified). The whole new race
   surface (`Harness::race_burst`, `src/detect/race/**`, the `main.rs` registry block) is
   `#[cfg(feature="race")]`-gated; nothing v14 adds compiles into `default = ["jstier2"]`. `cargo tree -e
   no-dev` default graph byte-unchanged (sha256 == v13 HEAD `a7753795…`); no C / OpenSSL / native-tls /
   `aws-lc*` / `*-sys` / `h2` in any graph. **Two byte-proofs, not one** (red-team MA-4): (a) `nm`
   cfg-coverage gate (`tests/race_cfg_coverage.rs`, default rlib has no `race`-only symbols — `race_burst`,
   `RaceDetector`, `RaceContract`, `RaceFamilyPartition`, `RaceBudgets`) + cargo-tree before==after; AND
   (b) a source-level guard that **no always-compiled file's non-`#[cfg]` lines changed vs v13 HEAD** (any
   v14 edit to an always-compiled file is `#[cfg(feature="race")]`-gated). The musl reproducible-hash
   binary leg is **mandatory in CI** (documented if the musl toolchain is absent locally).
2. **Send-monopoly: ONE gated chokepoint — extended, never bypassed; guarded even inside `harness.rs`.**
   Every byte funnels through `inject_as_gated` (`harness.rs:402`). `race_burst` constructs **no** new HTTP
   client and introduces **no** new `reqwest`/`.send(`/`.execute(`/`TcpStream`/`.connect(` token — it calls
   the private `inject_as_gated` K times concurrently. **No new send-class, no new door.** The recursive
   `tests/sec_regression.rs` source-scan **exempts `harness.rs`** (`:252`) — so it is BLIND to a second
   egress introduced inside `race_burst` (red-team MA-1). v14 therefore adds a **NEW `race_burst`-body-
   scoped assertion**: extract the `race_burst` fn body and assert it contains no `reqwest::Client` /
   `TcpStream` / `.connect(` / `.send(` / `.execute(` beyond delegating to `inject_as_gated`. The
   `src/detect/race/**` tree is covered by the existing recursive scan from the first file (path-aware),
   with a `#[cfg(feature="test-bypass")]` `_race_bypass_direct_send` firing negative control.
3. **Black-box only; destructive is opt-in.** No target instrumentation. Race probing is **inherently
   destructive** (the concurrent state-changing send IS the experiment). The burst is method-gated ⇒
   **`PolicyBlocked` without `--allow-destructive`**, never a false clean. K **bounded** (`--race-k` cap
   30), rate-limited through the chokepoint. RoE docs: operators own destructive residue.
4. **Race honesty — Firm needs a reproducible limit/uniqueness violation + a *discriminating* firing
   negative control.** `Confidence::Firm` requires the anomaly (`accepted_count ≥ limit + margin`, or
   duplicate resource IDs) to **recur across ≥2-of-N rounds** (N ≥ 2 enforced — `--race-rounds` floor 2).
   A single anomalous batch is `Tentative`, never Firm. The **spaced-out negative control** (same K,
   sequential/delayed) MUST reproduce the baseline and NOT fire; if it fires too, no finding is emitted.
   Per constraint 6 the fixture is concurrency-STRUCTURE sensitive so the control is genuinely
   discriminating (burst fires, control does not). A positive self-test proves the detector fires on a
   known-vulnerable server. No-signal = **NotObserved (≠ clean)**.
5. **FP-mode prevention designed in — the full PRIOR-ART 8-mode table:**
   (a) **Predict collisions first** — exclude read-only / idempotent (GET/HEAD/OPTIONS) / append-only /
   keyed-on-distinct-record endpoints (no state to race → not a candidate).
   (b) **Distinct session/auth token per request** (FORK 2 Option A: from the v5 identities when ≥K
   supplied; else shared-identity + `Degraded` session-lock note).
   (c) **Connection-setup skew → connection warming**: a few inconsequential warm-up requests through the
   gate (metered against `RaceBudget`, never the shared detect budget — red-team MI-4) precede the burst.
   reqwest opens K distinct HTTP/1.1 connections natively (uncapped pool, `harness.rs:53-58`), so the
   burst genuinely overlaps; the actual distinct-connection COUNT is **not black-box observable** (reqwest
   exposes no connection-reuse introspection — red-team MA-2), so `Degraded` is keyed on **observable
   proxies** (`<K identities`, non-trivial `--rate-limit`), NOT on a connection count (which would tempt a
   socket-introspection second egress).
   (d) Client/proxy **retries disabled** on the burst path; count distinct intended sends only.
   (e) **Cross-backend (LB fan-out)** divergence in the baseline ⇒ **inconclusive**, not positive.
   (f) **Eventual consistency**: require a limit/uniqueness violation (not a transient read-lag); re-read
   after settle in the control.
6. **Determinism — the DECISION and the CONCURRENCY-PROOF are pure/logical; wall-clock is never asserted**
   (red-team BL-1/BL-2, MI-3). Mirroring v8 `src/oast/timing.rs` (`verdict()` pure over synthetic vectors,
   `:114-141`, `:191-201`):
   - The verdict lives in a **pure function** `RaceContract::verdict(baseline: &[Outcome], burst_rounds:
     &[&[Outcome]], margin, min_rounds) -> RaceVerdict` — deterministic over recorded outcome vectors.
     `RaceVerdict {Firm|Tentative|NotObserved}` is a **distinct enum** (NOT `Confidence` — which is only
     `{Firm,Tentative}`; `NotObserved` maps to "no finding emitted" — red-team MI-5). This is what
     BUILD-28's byte-identical proof attaches to.
   - The **net-free fixture is concurrency-STRUCTURE sensitive via a logical rendezvous** (red-team
     BL-1/BL-2 — the load-bearing fix): a K-party barrier / in-flight counter inside the fixture releases
     the "first M" successes **only when ≥2 requests are simultaneously parked in the check-then-use
     window** — a deterministic function of observed CONCURRENCY STRUCTURE, **never wall-clock**. A truly
     concurrent burst reaches the rendezvous → releases M → passes deterministically. A **serialized**
     burst leaves later requests never arriving while the first blocks → the barrier never releases →
     generous-timeout **FAIL** (proving concurrency). The **spaced-out control** never has >1 request
     in-flight → each proceeds alone → exactly 1 redeemed = baseline → control does NOT fire. This single
     fixture is the only honest net-free proof of concurrency AND the discriminating negative control.
   - Any genuinely scheduler-timed fixture kept for realism is `#[ignore]` / out of the default `cargo
     test` gate and is NEVER asserted byte-identical. Per-response `Instant` gaps from `race_burst` are
     **runtime EVIDENCE only** — no default-gate test asserts on them.
   Seeded `ChaCha` for randomized probe labels; `AtomicUsize` counters; reserved `RaceBudget` partition.
7. **Coverage lattice reuse — no new status; `DiscoveryOnly` N/A.** The §9.3 7-status `CapabilityStatus`
   (`capability.rs:28`) covers race: no race-able endpoint / feature off ⇒ `Unavailable`;
   `--allow-destructive` absent ⇒ `PolicyBlocked` (**owns** the found-but-not-exercised case;
   `DiscoveryOnly` N/A); `<K identities` OR non-trivial `--rate-limit` (observable proxies for a widened /
   shared-identity burst) ⇒ `Degraded`; burst sent, no reproducible signal ⇒ `NotObserved`; confirmed ⇒
   `Supported`; budget exhausted ⇒ `Unassessed`. Every applicable status renders. Actual distinct-
   connection count is declared **non-observable** (not a status trigger — MA-2).

Every requirement is **testable** and behavior-centric.

REQ-ID format: `CATEGORY-NN`. **New** category: RACE. **Extended** from v1–v13: OUT, SEC, BUILD
(continues from OUT-16 / SEC-15 / BUILD-26 — interrogator-verified).

> **v1.0 (27) + v2.0 (23) + v3.0 (16) + v4.0 (22) + v5.0 (19) + v6.0 (20) + v7.0 (17) + v8.0 (16) +
> v9.0 (15) + v10.0 (13) + v11.0 (12) + v12.0 (12) + v13.0 (12) reqs — all VALIDATED and SHIPPED.**
> See `.planning/MILESTONES.md`. Not re-listed here.

---

## Milestone v14.0 Requirements

### RACE — concurrent-request race / TOCTOU detection (6)

- [ ] **RACE-01** (substrate): `Harness::race_burst(&self, identities, candidate, payload, k, race_budget)`
  (`#[cfg(feature="race")]`) issues **K concurrent** sends by driving K borrows of `&self` through
  `futures::future::join_all`, distributing round-robin over the supplied `identities` slice (FORK 2
  Option A; a single identity ⇒ shared-identity burst), **each routing through the EXISTING private
  `inject_as_gated` gate chain**. **No new egress door, no new send-class.** Draws from a **reserved
  `RaceBudget` partition** (never the shared detect budget; overdraw ⇒ `BudgetExhausted`); optional
  connection warming also meters against `RaceBudget` (MI-4). Returns per-response `(Instant,
  identity_label, Result<HarnessResult, HarnessError>)` (`Instant` = runtime evidence only, never asserted
  — MI-3). **Tests** (net-free): (1) the **rendezvous fixture** (constraint 6) proves the burst is
  genuinely concurrent — a serialized burst deadlocks the rendezvous and times out FAIL; (2) with ≥2
  supplied identities the K branches carry **distinct `auth_ctx`/cookie jars** (MA-3), a single identity
  surfaces the `Degraded` note; (3) the burst uses a **destructive POST under `allow_destructive`** (MI-2
  — a GET proves nothing about the real path); (4) a real-harness invariant test that `race_burst` (burst
  **and** warming) cannot deduct from the shared detect budget (mirrors v13 DISCOVER-03/SC4).
- [ ] **RACE-02** (statistical differential oracle): the **pure** `RaceContract::verdict(baseline,
  burst_rounds, margin, min_rounds) -> RaceVerdict` (distinct enum, MI-5; mirrors v8 `TimingContract`,
  tested on synthetic outcome vectors) decides a race ONLY when the anomaly **exceeds a hard threshold**
  (`accepted_count ≥ limit + margin`, or duplicate resource IDs) **and recurs in ≥2-of-N rounds**; else
  `NotObserved`. Firm on a reproducible over-limit/uniqueness violation, `Tentative` on a single/borderline
  anomaly. The detector wires the harness burst + baseline + injectable `Clock` to this pure function.
  **Firing negative control** is discriminating via the rendezvous fixture (constraint 6): burst fires,
  spaced-out control reproduces the baseline and does NOT fire (test asserts both on the same fixture).
- [ ] **RACE-03** (limit-overrun / TOCTOU family — **CWE-367**): coupon/voucher/gift-card **reuse**,
  redeem-once-twice, **double-spend**, **rate-limit bypass**. Positive candidate selection = **every
  non-excluded state-changing single-endpoint action** (probe-all-mutations — the enforced limit is what
  the oracle TESTS FOR via the differential, NOT a black-box precondition; exclusion is RACE-05). Oracle =
  RACE-02 with signal `accepted_count > allowed_limit`. `Detector` (`name()` = `"race-limit-overrun"`).
  Firm-capable. Net-free rendezvous fixture (redeem-once) + firing negative control (properly locked
  endpoint must NOT fire; spaced control reproduces baseline).
- [ ] **RACE-04** (duplicate-resource family — **CWE-362**): duplicate resource IDs where uniqueness was
  expected (Firm — uniqueness violation is directly observable). `Detector` (`name()` =
  `"race-duplicate-resource"`). **Balance/stock TOCTOU ships ONLY behind Declared sourcing**: with
  user-supplied expected balance semantics (reusing v11 `--invariants` — start value + per-op delta) the
  oracle emits a `Tentative` signal; **without a Declared source the balance leg is not emitted** (never
  inferred — anti-inference guard, test-enforced). Net-free fixtures for both legs + negative control.
- [ ] **RACE-05** (candidate exclusion + FP-mode spine — constraint 5): exclude read-only / idempotent /
  append-only / keyed-on-distinct-record endpoints; distinct token via FORK 2 Option A (≥K identities ⇒
  distinct, else `Degraded`); connection warming precedes the burst (metered against `RaceBudget`); client
  retries disabled; cross-backend divergence ⇒ inconclusive; eventual-consistency via limit/uniqueness-only
  threshold + control re-read. Net-free tests: an idempotent GET yields **no** race candidate; a
  session-lock fixture with a single identity reports `Degraded` (not a silent no-op).
- [ ] **RACE-06** (destructive-safety contract + operator knobs): burst **method-gated** ⇒ `PolicyBlocked`
  without `--allow-destructive` (coverage `PolicyBlocked`, never `NotObserved`). Knobs with pinned
  defaults: **`--race-k`** (default 8, hard cap 30), **`--race-rounds`** (default 3, floor 2),
  **`--race-margin`** (default 1). Rate-limit honesty: non-trivial `--rate-limit` spaces the GCRA burst →
  coverage `Degraded` + documented; a note/test that K burst sends under a live `--rate-limit` do not
  stall the outer scan loop (MI-1 — gate-5 rate limiter is shared, only gate-4 budget is partitioned).
  Tests: no burst without `--allow-destructive`; K capped at 30; `--race-rounds 1` clamped to floor 2.

### OUT — honest race output & coverage (1)

- [ ] **OUT-17**: race finding classes (`kind` ∈ {`race-limit-overrun`, `race-duplicate-resource`},
  `severity`, `confidence` Firm/Tentative, `cwe` ∈ {362, 367} — **never 840**, `endpoint`/`param`,
  `evidence` = before/after outcome diff + observed-vs-allowed count **bounded + redacted**, `request`
  reproducible) serialize across **JSON / NDJSON / SARIF 2.1.0**; the §9.3 **race coverage row** renders
  every applicable status (`Supported`/`Degraded`/`PolicyBlocked`/`Unavailable`/`NotObserved`/
  `Unassessed`; `DiscoveryOnly` N/A), with documented notes that (a) multi-endpoint/sub-state (CWE-841) +
  sub-ms + deferred races are Degraded/Unavailable by construction (HTTP/1.1 ceiling), (b) shared-identity
  / rate-limited bursts report `Degraded` via observable proxies, and (c) actual distinct-connection count
  is non-observable. `Unavailable` when `race` is not compiled. Net-free serialization round-trip test.

### SEC — send-monopoly, hygiene & destructive honesty (1)

- [ ] **SEC-16**: (a) the `race_burst`-body-scoped assertion (constraint 2 — the recursive scan is blind
  to `harness.rs`); (b) the recursive `tests/sec_regression.rs` scan covers `src/detect/race/**`
  path-aware from the first file (fires under `test-bypass` via `_race_bypass_direct_send`); (c) a
  **redaction FIRING test landed alongside the FIRST oracle that emits a diff (P81, not close** — red-team
  MA-5): a fixture response carrying a planted secret/cookie/PII must be **redacted** in the emitted
  before/after diff; (d) the destructive burst passes every per-request gate — a burst against an
  out-of-scope or destructive-blocklisted URL is fully denied.
### BUILD — feature gating, byte-unchanged default, determinism & release (2)

- [ ] **BUILD-27**: off-by-default **`race = ["inject"]`** with **zero new dep declarations** (`futures`
  direct+default); `cargo tree -e no-dev` default graph byte-unchanged (sha256 == v13 HEAD `a7753795…`);
  `race` + `race,proto` graphs banned-dep-class-clean (**no `race,multistep` leg** — FORK 3);
  `scripts/banned-dep-gate.sh` extended (`race` entry) + firing control; `tests/race_cfg_coverage.rs` `nm`
  gate 2/2; the **no-always-compiled-source-diff guard** (constraint 1b); clippy == HEAD baseline (0 new).
- [ ] **BUILD-28**: net-free deterministic suite over every new path — the pure `RaceContract::verdict` is
  byte-identical under fixed synthetic vectors; the **rendezvous fixture** drives the positive self-test +
  discriminating control (constraint 6); scheduler-timed fixtures `#[ignore]`; seeded `ChaCha`. Release
  verification — `cargo build --release --target x86_64-unknown-linux-musl` (default AND `--features
  race`) ldd-clean static-PIE; the **musl reproducible-hash binary leg is mandatory in CI** (constraint 1;
  documented if the toolchain is absent locally). Docs (README + ARCHITECTURE) refreshed with the race
  family, the **HTTP/1.1 scope ceiling**, `--allow-destructive`/`--race-*` knobs, RoE for destructive
  residue.

---

## Traceability

| REQ-ID | Phase | Success criterion |
|---|---|---|
| RACE-01 | 80 | SC1/SC2 — rendezvous concurrency proof + race_burst + distinct-auth + non-starvation |
| RACE-02 | 80 | SC3 — pure RaceContract::verdict / RaceVerdict |
| RACE-05 | 80 | SC3 — candidate exclusion + FP-mode spine |
| RACE-03 | 81 | SC1 — limit-overrun Firm + discriminating control |
| RACE-06 | 81 | SC2 — destructive gate + --race-* knobs + rate-limit Degraded |
| RACE-04 | 82 | SC1/SC2 — duplicate-resource Firm + Declared-only balance |
| OUT-17 | 83 | SC1 — coverage row + JSON/NDJSON/SARIF serialization |
| SEC-16 | 80 (body-scan+path scan) / 81 (redaction) / 83 (final) | 80-SC4 + 81-SC3 + 83-SC2 |
| BUILD-27 | 80 (nm+source proof) / 83 (banned-dep) | 80-SC4 + 83-SC2 |
| BUILD-28 | 83 | SC3 — determinism + release + docs |

**Requirement count: 10** (RACE ×6, OUT ×1, SEC ×1, BUILD ×2).

---
*v14.0 Race / TOCTOU — REQUIREMENTS. Research-grounded (`.planning/research/v14/`). BOTH independence
gates fired + folded: requirements-interrogator (B1→co-driver Option A; B2 determinism split; M1 warming;
M2 balance→Declared; M3 feature fork; m1–m4) AND roadmap-red-team (BL-1/BL-2 rendezvous fixture; MA-1
harness.rs scan; MA-2 uncomputable Degraded→proxies; MA-3 distinct-auth SC; MA-4 binary byte-proof; MA-5
early redaction; MI-1..6). Co-driver-approved.*
