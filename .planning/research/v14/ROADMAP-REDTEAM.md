# v14.0 ROADMAP Red-Team — independent adversarial pre-mortem

**Reviewer:** RoadmapRedTeamV14 (independent; did NOT author the roadmap or requirements).
**Under review:** `.planning/ROADMAP.md` v14.0 (Race/TOCTOU, phases 80–83), against `.planning/REQUIREMENTS.md`
and the folded interrogator gate (`REQ-INTERROGATION.md`), grounded on HEAD source.
**Cert tier:** Structural (cargo/source authoritative; SMTC LSP not consulted — may be cold). Every
substrate claim cites file:line.

---

## VERDICT — APPROVE-AFTER-FIXES (2 BLOCKERs must be resolved before P80 executes)

The spine is sound and the ordering instinct is right: naive K-borrow burst through the *existing*
`inject_as_gated` chokepoint is genuinely doorless (harness.rs:402-458; `Harness` is `Send+Sync`, budget
is `Arc<AtomicUsize>` AcqRel, harness.rs:336), the pure-verdict precedent is real (timing.rs:114-141),
traceability is complete (10/10, no double-count), and the M2/M3/m2 folds landed. **But the milestone's
entire reason to exist — that a CONCURRENT burst races — is never actually proven by any success
criterion, and the determinism fold (B2) as phrased makes the firing negative control unsatisfiable.**
Both defects live in one artifact the whole milestone builds on: the P80 net-free fixture. As written,
every test can go green while `race_burst` executes *sequentially* and nothing ever raced (BL-1), and the
detector can *never legitimately emit Firm* on the vulnerable fixture (BL-2). The sharpest invariant
tension (connection-warming vs the send-monopoly, axis 5) does **not** force a second egress — reqwest
opens K distinct HTTP/1.1 connections for K concurrent requests natively — but the guard that would catch
an accidental second egress is **blind to the one file `race_burst` lives in** (MA-1), and the
"<K distinct connections ⇒ Degraded" honesty branch is **uncomputable** through reqwest (MA-2). Fix BL-1
+ BL-2 (one rendezvous-fixture design, routed to co-driver), fold MA-1..MA-5, and this is executable.

---

## BLOCKERS

### BL-1 — No SC proves the burst is CONCURRENT; every test passes with a sequential burst (axes 2 + 3)
- **Phase/SC:** P80-SC1 ("`race_burst` issues K concurrent sends"), P81-SC1 (Firm on redeem-once fixture);
  constraint 6 (REQUIREMENTS.md:150-152); RACE-01/RACE-03.
- **Evidence.** The folded fixture model is timing-BLIND by design: it "returns 'redeemed' for the first
  M of K requests it sees, **regardless of true scheduler timing**" (REQUIREMENTS.md:151-152). The burst
  primitive is `futures::future::join_all` over K futures (SUBSTRATE.md:129-138). On a net-free in-process
  fixture that answers synchronously, a future can return `Ready` on its first poll and complete before
  the next is polled — `join_all` does not force overlap. So a fixture that hands out M successes to the
  first M requests *it sees, in any order or timing* returns M whether the K sends overlapped or ran
  strictly one-after-another. **P80-SC1 counts K sends + proves budget isolation (harness.rs:336 atomic),
  P81-SC1 counts M successes + fires the pure verdict (timing.rs:114-141 pattern) — none of that requires
  a single pair of requests to be simultaneously in flight.** This is precisely the "tests pass but
  `race_burst` never raced anything" gap. The failure surfaces only against a real target (or the
  `#[ignore]` racing fixture that CI never runs) — i.e. LATE, after P81/P82 build oracles on it.
- **Why BLOCKER.** The one capability v14 exists to add is unverified by its own acceptance criteria, in
  the phase that authors it, and everything downstream inherits the unproven primitive.
- **Fix (route to co-driver, same fixture as BL-2).** Make the net-free fixture concurrency-STRUCTURE
  sensitive via a *logical rendezvous*, not wall-clock: a K-party barrier / in-flight counter inside the
  fixture that only releases the "first M" response once ≥2 (or all K) requests are simultaneously parked
  inside the check-then-use window. A truly concurrent burst reaches the barrier → releases → returns M →
  test passes deterministically. A serialized burst leaves request 2 never arriving while request 1 blocks
  → the barrier never releases → generous-timeout FAIL. This asserts "concurrent" **deterministically**
  (a logical count, never an `Instant` comparison) and is the only honest net-free proof of concurrency.
  Make this SC1's *first, standalone* P80 deliverable (a throwaway spike de-risking the whole milestone),
  not one clause bundled with verdict + exclusion + nm + monopoly.

### BL-2 — The B2 fold's timing-blind fixture makes RACE-02's firing negative control UNSATISFIABLE (axis 2, fold regression)
- **Phase/SC:** P81-SC1 ("spaced-out control reproduces the baseline"); RACE-02 (REQUIREMENTS.md:200-202);
  constraint 4 (REQUIREMENTS.md:122-129) vs constraint 6 (REQUIREMENTS.md:150-152).
- **Evidence — a direct internal contradiction the fold introduced.** Constraint 4 + RACE-02 require: on
  the SAME vulnerable fixture, the burst fires but the **spaced-out (sequential/delayed) control MUST
  reproduce the baseline** (1 redeemed) and NOT fire; "if the control also fires it is not a race … no
  finding is emitted." But constraint 6's fixture returns M-of-K "regardless of true scheduler timing" —
  so the spaced-out control sends its K requests, the fixture "sees" them, and returns M redeemed too.
  **The control fires identically to the burst ⇒ per constraint 4 the detector emits NO finding, even on
  the known-vulnerable fixture.** P81-SC1 ("emits Firm … AND spaced-out control reproduces baseline") is
  therefore unsatisfiable with the fixture as folded; an engineer would have to *fake* the control to make
  the SC pass. B2 correctly split the pure VERDICT (held — timing.rs precedent is faithful) but the
  FIXTURE half silently broke the negative-control discipline. The fold did **not** fully hold.
- **Why BLOCKER.** A firing negative control that cannot fire honestly is theater; without a discriminating
  control the FP discipline (constraint 4) is unenforced.
- **Fix.** The BL-1 rendezvous fixture resolves this too: burst → K rendezvous → M redeemed; spaced control
  → never >1 in-flight in the window → each proceeds → exactly 1 redeemed = baseline → control does NOT
  fire. Replace constraint-6's "regardless of true scheduler timing" with "as a deterministic function of
  the observed CONCURRENCY STRUCTURE (requests simultaneously inside the critical window), via a logical
  rendezvous — never wall-clock." Update RACE-02's test clause and P81-SC1 to reference the rendezvous
  fixture so burst vs control are distinguishable deterministically.

---

## MAJOR

### MA-1 — SEC-16's "scan covers the `race_burst` harness method" is UNIMPLEMENTABLE by the existing scan; the second-egress guard is blind to the one file that matters (axes 4a + 5)
- **Phase/SC:** P80-SC4 / P83-SC2 (SEC-16 spine + final); trap: connection warming (P81, RACE-05 5c).
- **Evidence.** `race_burst` lives in `harness.rs` (SUBSTRATE.md §1.6, RACE-01). The send-monopoly scan
  **fully exempts** harness.rs: `else if has_token && !is_harness` (sec_regression.rs:252) — every
  `reqwest`/`.send(`/`.execute(` token in harness.rs is ignored; the file's only assertion is that the
  named `_bypass_direct_send` control exists (sec_regression.rs:375-378). So a second egress introduced
  *inside* `race_burst` — a raw `TcpStream`, a `.connect(`, or a fresh `reqwest::Client::builder()` to
  "hold K distinct warm connections" — passes the scan **clean**. SEC-16 (REQUIREMENTS.md:248-250) claims
  the scan covers "the `race_burst` harness method," but the mechanism structurally cannot: it is designed
  to ignore harness.rs tokens.
- **Why MAJOR.** The exact invariant trap the milestone worries about (a warming/"distinct-connections"
  path becoming a second egress) lands precisely in the scan's blind spot, and SEC-16 asserts a guarantee
  it cannot deliver.
- **Fix.** Add a `race_burst`-body-scoped assertion (extract the `race_burst` fn body from harness.rs; assert
  it contains no `reqwest::Client`, `TcpStream`, `.connect(`, or `.send(`/`.execute(` beyond delegating to
  `inject_as_gated`). This is a NEW check, not the existing recursive scan. Land it in the P80 SEC-16 spine.

### MA-2 — "<K distinct connections ⇒ Degraded" is UNCOMPUTABLE through reqwest; the status can never fire and tempts a second egress (axis 5)
- **Phase/SC:** OUT-17 (P83-SC1), RACE-05 (P80-SC3), constraint 5c + 7 (REQUIREMENTS.md:136-138, 162-164).
- **Evidence.** Each `Identity` builds a plain `reqwest::Client` with NO pool configuration
  (harness.rs:53-58, 79-84, 108-113, 142-147; fetch.rs:40-44) — reqwest defaults leave concurrent
  connections uncapped, so K concurrent HTTP/1.1 requests DO open K distinct connections (good: no
  serialization, so the "pooled/capped client silently serializes" fear is largely moot by default). BUT
  reqwest exposes **no per-request connection-reuse introspection** — the scanner cannot observe how many
  distinct connections were actually used. So the "<K distinct connections ⇒ `Degraded`" branch
  (constraint 7) has no observable trigger: it can never be deterministically raised, and no SC can test
  it. Worse, an engineer trying to *make* it observable would reach for socket-level introspection = the
  second egress MA-1 is blind to.
- **Fix.** Drop/redefine the "<K distinct connections" trigger as uncomputable; key `Degraded` only on the
  **observable proxies** already available — `<K identities supplied` (countable) and non-trivial
  `--rate-limit` (config-visible, drives GCRA spacing, SUBSTRATE.md:148, harness.rs:447). State explicitly
  in OUT-17 that actual distinct-connection count is not black-box observable.

### MA-3 — P80-SC1 omits the distinct-identity / distinct-auth assertion that is the entire point of the B1 Option-A fold (axis 2, fold under-verification)
- **Phase/SC:** P80-SC1; RACE-01 test clause (REQUIREMENTS.md:190-193); B1 fold / FORK 2.
- **Evidence.** RACE-01's own net-free test requires asserting "distinct identities carry distinct auth"
  (REQUIREMENTS.md:192). The B1 fold's whole purpose is the distinct-token-per-request FP defeat against
  PHP-style session serialization. Yet **P80-SC1 mentions neither** — it asserts K sends + budget
  isolation only (ROADMAP.md:79-81). The distinct-identity burst is deferred to P81-SC3 (ROADMAP.md:59,
  102-103), so the phase that BUILDS `race_burst(&self, identities, …)` never verifies the round-robin
  distributes distinct auth. B1 is folded into the requirement but not into the phase that implements it.
- **Fix.** Add to P80-SC1: with ≥2 supplied identities the K branches carry distinct `auth_ctx`/cookie jars
  (harness.rs:30-40 isolation), and a single-identity burst surfaces the `Degraded` session-lock note.

### MA-4 — "byte-unchanged default" has no phase-local falsifiable BINARY proof (axis 4b)
- **Phase/SC:** BUILD-27 (P80-SC4 nm / P83-SC2), BUILD-28 (P83-SC3).
- **Evidence.** BUILD-27's `sha256 == v13 HEAD a7753795…` is a hash of the `cargo tree -e no-dev` **dep
  graph** (REQUIREMENTS.md:257-259), not the binary. The `nm` gate proves race-only SYMBOL absence
  (ROADMAP.md:86-87). The only true byte proof — the musl reproducible-hash leg — is BUILD-28 and is
  "CI-only if the musl toolchain is absent locally; documented" (ROADMAP.md:126, REQUIREMENTS.md:268-269).
  A non-race-typed always-compiled edit (a reordered match, an always-compiled helper) changes the binary
  yet passes both nm (no new race symbol) and cargo-tree (deps unchanged). Mitigant: an un-gated edit that
  *references* a race-gated type fails to compile the default lib → caught by the nm test's default build;
  only edits touching no race symbol evade — but those are the ones "byte-unchanged" is supposed to forbid.
- **Fix.** Make the reproducible-hash leg **mandatory** at P83-SC3 (not optional), or add a guard that no
  always-compiled file's non-`#[cfg]` lines changed vs v13 HEAD.

### MA-5 — PII/credential-redaction firing test is deferred to P83 while the leaky before/after diff is authored in P81/P82 (axis 4d)
- **Phase/SC:** SEC-16 (P83-SC2 final) vs RACE-03/RACE-04 evidence diff (P81-SC1, P82-SC1).
- **Evidence.** The finding `evidence` is a "before/after outcome diff" (OUT-17, REQUIREMENTS.md:238;
  SUBSTRATE.md:206 "≤200 chars; diff of before/after response states"). The natural implementation of a
  response diff dumps body deltas — which for redeem/balance endpoints contain balances, session tokens,
  PII. SEC-16's credential/PII hygiene + redaction firing assertion lands at P83 (ROADMAP.md:122-123), one
  to two phases AFTER the diff is born in P81/P82. A leak exists and ships green through P81/P82.
- **Fix.** Land a redaction FIRING test (fixture response carries a planted secret → assert it is redacted
  in the emitted diff) alongside the first oracle that emits a diff (P81-SC1), not at close.

---

## MINOR

### MI-1 — RaceBudget isolates the budget counter but NOT the rate limiter; SC1 "non-starvation" is narrower than the real risk (axis 1)
`EnumBudget`/RaceBudget replaces only gate-4 (harness.rs:439-442). Gate 5 is `self.config.rate_limiter.wait`
(harness.rs:447) — **shared**. K concurrent burst waiters compete for the main scan's per-host GCRA
allowance. P80-SC1's "non-starvation" proves gate-4 counter isolation only, not rate-limiter fairness / no
priority-inversion under K concurrent waiters (governor won't deadlock — low risk — but the interaction is
untested). Add a "K burst sends under a live `--rate-limit` do not stall the outer scan loop" note/test.

### MI-2 — P80-SC1's burst-fires test must use a destructive POST under `allow_destructive`, not a GET (axis 1, test construction)
Gate 2 denies POST/PUT/PATCH/DELETE without `allow_destructive` (harness.rs:422-428). To prove "K concurrent
sends fire through `inject_as_gated`," the P80 fixture must use a state-changing candidate with
`allow_destructive=true` — but RACE-05 EXCLUDES idempotent GET candidates (REQUIREMENTS.md:219-220). If SC1
is tested with a GET for convenience it proves nothing about the real (destructive) path. Pin the candidate.

### MI-3 — RACE-01's per-response `Instant` timestamps invite a flaky wall-clock assertion (axis 3)
`race_burst` returns `(Instant, identity_label, Result<…>)` "for temporal analysis … minimum gap between
first/last response" (RACE-01 REQUIREMENTS.md:189; SUBSTRATE.md:145). No SC forbids a deterministic test
asserting on those gaps; one that does becomes CI-flaky. Add an explicit guard: `Instant` gaps are runtime
EVIDENCE only; no default-gate test asserts on them.

### MI-4 — Warm-up requests must meter against RaceBudget, else they drain the shared detect budget (axis 4c)
Connection warming (RACE-05 5c) sends real requests through the gate. If warming passes `None` to gate 4 it
deducts from the SHARED detect budget (harness.rs:441). Pin: warm-up meters `Some(race_budget)`, and P80-SC1's
"shared budget untouched" assertion must include the warming phase. (Separately: warming is only *effective*
if it is itself concurrent — a sequential warm-up seeds one idle connection, not K; note but don't gate.)

### MI-5 — `RaceVerdict {Firm|Tentative|NotObserved}` must not be conflated with `Confidence {Firm|Tentative}` (consistency)
P80-SC2 says verdict returns "Firm/Tentative/NotObserved" (ROADMAP.md:82-83) but `Confidence` is only
`{Firm, Tentative}` (SUBSTRATE.md:200, findings.rs:18). `RaceVerdict` must be a distinct enum whose
`NotObserved` maps to "no finding emitted." Ensure the plan keeps them separate.

### MI-6 — single-endpoint CWE-841 sub-state race: attempted-as-Tentative vs fully-out is a latent co-driver call (axis 6)
The roadmap treats all CWE-841 as out/Degraded (ROADMAP.md:23, OUT-17). A single-endpoint state-transition
race (confirm→pay on one endpoint) may be coarsely reachable and a defensible Tentative family. Low severity
(the HTTP/1.1 ceiling mostly covers it) — note as a co-driver call, not assumed settled (interrogator m4).

---

## Axis scorecard (adversarial coverage)

| Axis | Verdict |
|---|---|
| 1 Critical-path / ordering | P80 front-loading is correct in spirit, but the crux (concurrency proof) is buried in SC1 and is the LATE-failure risk → BL-1 + MI-1/MI-2. Recommend the rendezvous spike as P80's first deliverable. |
| 2 SCs that don't prove the requirement | **The dominant defect** — BL-1 (concurrency never proven), BL-2 (control can't fire), MA-3 (distinct-auth unverified). |
| 3 Determinism trap / B2 fold | B2's verdict half held; its FIXTURE half broke (BL-2) and re-opened flakiness via `Instant` gaps (MI-3). Concurrency is assertable deterministically ONLY via the rendezvous barrier (BL-1 fix), never via timing. |
| 4 Invariant traps | (a) guarded everywhere except harness.rs → MA-1; (b) no local binary proof → MA-4; (c) atomic try_spend is race-safe (harness.rs:336) — clean, but warming budget → MI-4; (d) redaction late → MA-5. |
| 5 Warming vs send-monopoly | **Not a forced second egress** — reqwest opens K distinct HTTP/1.1 connections natively (harness.rs:53-58, uncapped pool). The real hazards are MA-1 (guard blind to harness.rs) + MA-2 (uncomputable Degraded status tempting socket introspection). |
| 6 Scope / phase-count / demoability | 4 phases + 10/10 traceability sound, no double-count. P80 is the heaviest and should shed the concurrency spike to the front; P82 is thin but independently demoable (CWE-362 fixture + control) — keep. Folds M2/M3/m2 landed; B1 under-verified (MA-3), B2 broke (BL-2). |

---

## Routed to co-driver
- **BL-1 + BL-2** (one ruling): mandate the concurrency-structure-sensitive rendezvous fixture in P80-SC1
  and re-word constraint 6 / RACE-02 / P81-SC1 around it. This is the single most important pre-execution fix.
- **MA-2:** approve keying `Degraded` on observable proxies (`<K identities`, rate-limit) and declaring
  actual distinct-connection count non-observable.
- **MI-6:** ratify CWE-841 single-endpoint sub-state as fully-out (vs a Tentative family).

*Independent roadmap-red-team gate — RoadmapRedTeamV14. Result: APPROVE-AFTER-FIXES. 2 BLOCKERs
(BL-1 concurrency unproven, BL-2 control-unsatisfiable), 5 MAJORs, 6 MINORs. Cert tier: Structural.*
