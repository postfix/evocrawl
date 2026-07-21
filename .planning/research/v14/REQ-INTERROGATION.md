# v14.0 REQUIREMENTS Interrogation — independent gate

**Reviewer:** ReqInterrogatorV14 (independent; did not author the draft)
**Date:** 2026-07-21
**Under review:** `.planning/REQUIREMENTS.md` v14.0 (Race/TOCTOU), grounded against HEAD source + `.planning/research/v14/{SUMMARY,PRIOR-ART,SUBSTRATE}.md`.
**Cert tier:** Structural (cargo/source authoritative; SMTC LSP not consulted). All substrate claims cite file:line.

---

## VERDICT — plan-ready-AFTER-FIXES (NOT a clean pass)

The architectural spine is **sound and honestly grounded**: naive concurrent burst through the *existing* `inject_as_gated` chokepoint is genuinely achievable with no second egress (harness.rs:402-458; precedent `replay_flow` harness.rs:1112-1168), and the last-byte-sync rejection is **correct** — reqwest exposes no byte-level socket control, so byte-withholding would require a raw `TcpStream` egress that bypasses gate 7 (harness.rs:454-458), breaking the send-monopoly invariant. The "naive burst window is wider than last-byte-sync's ~4 ms" claim is defensible (naive dispatch skips the pre-buffer compression, so its spread is ≥ last-byte-sync by construction) — v14 is *loudly*, not quietly, under-powered. The `futures` dependency risk (BUILD-27) is already resolved in our favour.

BUT two internal contradictions would mislead planning into building unimplementable/flaky code, and one prior-art FP mode is uncovered. This is a timing-sensitive milestone; the clean spine is real, but these must be fixed before ROADMAP:

- **B1 (BLOCKER):** RACE-01's `race_burst` signature (K borrows of one `&self.identity`) **cannot deliver** RACE-05's "distinct session token per request." The draft's own substrate sketch proves the contradiction.
- **B2 (BLOCKER):** RACE-02/BUILD-28 demand a "byte-identical VERDICT" from a fixture that *actually races* a shared counter (check→sleep→update). That is non-deterministic by nature and does **not** mirror the v8 precedent it claims to mirror.
- **M1 (MAJOR):** Connection-setup skew — the dominant noise source for naive burst per PRIOR-ART, and *more* acute here than for last-byte-sync — has **no covering requirement** (connection warming is absent). Eventual-consistency FP also uncovered.

Fix B1/B2 (text-level) + M1, route the recorded forks below to the co-driver, and this is plan-ready.

---

## BLOCKERS

### B1 — RACE-01 `race_burst` cannot satisfy RACE-05 "distinct session token per request" (identity-model contradiction)
- **REQ-IDs:** RACE-01 (REQUIREMENTS.md:125-134) vs RACE-05 (REQUIREMENTS.md:158-164) + constraint 5(b) (REQUIREMENTS.md:94-96).
- **Evidence.** `Harness` holds exactly **one** `Arc<Identity>` (harness.rs:35-38 / SUBSTRATE.md:35-38); `Identity` carries a single `auth_ctx` + a single `reqwest::Client` (harness.rs:30 / SUBSTRATE.md:14-19). The draft's own substrate sketch drives the burst as `(0..k).map(|_| … self.inject_as_gated(&self.identity, …))` — **all K sends use the same identity / same auth context / same cookie jar** (SUBSTRATE.md:129-138). RACE-01's signature `race_burst(&self, candidate, payload, k, race_budget)` has **no parameter** for K distinct identities.
- **Why it's a blocker.** RACE-05's distinct-token-per-request is the *sole* defeat for the PHP-session-serialization false-negative (PRIOR-ART.md:228). As specified, RACE-01 gives every burst request the SAME session token, so a session-locked backend serializes the whole batch and the detector silently no-ops — the exact FP mode RACE-05 claims to defeat. A planner implementing RACE-01 literally builds the thing RACE-05 forbids. Worse: one shared `reqwest::Client` = one cookie store, so a mid-burst `Set-Cookie` from one response can pollute the others.
- **Fix (route to co-driver).** Decide the identity model explicitly and make RACE-01 + RACE-05 consistent:
  - Option A: extend `race_burst` to `race_burst(&self, identities: &[&Identity], candidate, payload, race_budget)` and derive K distinct sessions from the v5 relational identities the user supplied; scope RACE-05's distinct-token claim to "when ≥K identities are available, else `Degraded` + documented false-negative risk."
  - Option B: keep one identity but **mint K fresh sessions** inline (re-login / fresh cookie jar per branch) — requires a new capability and probably a new client per branch (watch the send-monopoly: still route through `inject_as_gated`).
  - Either way, RACE-05 must state where the K tokens come from and what happens when they can't be produced (honest `Degraded`, never a false clean).

### B2 — RACE-02/BUILD-28 "byte-identical VERDICT" from a real check→sleep→update fixture is self-contradictory; does NOT mirror v8
- **REQ-IDs:** RACE-02 (REQUIREMENTS.md:135-144), constraint 6 (REQUIREMENTS.md:98-103), BUILD-28 (REQUIREMENTS.md:202-209).
- **Evidence — how v8 actually resolves the tension.** `src/oast/timing.rs` contains the contract as **pure functions** (`percentile`, `median`, `plan_doses`, `verdict`) that take **synthetic sample slices** as arguments (timing.rs:114-141). Determinism is achieved by unit-testing the DECISION on hand-built vectors — e.g. `dose1 = [secs(2); 5]`, `false_ctrl = [ms(55); 5]` → `assert_eq!(verdict(...), Fire)` (timing.rs:191-201). **No real timing, no real concurrency, no network** ever runs in the deterministic test. The detector merely wires the harness + `Clock` to these pure functions.
- **The contradiction.** The draft proposes the deterministic test be "an in-process fixture server that deterministically simulates a race window (a shared counter with a check→sleep→update gap)" (REQUIREMENTS.md:100-103, 143-144) and asserts a "byte-identical race VERDICT" (REQUIREMENTS.md:204-205). A fixture that runs an *actual* concurrent burst against a real sleep-gap counter is decided by the **tokio scheduler + wall-clock interleaving** — sometimes the K futures land inside the window, sometimes not. The verdict is **probabilistic/flaky**, not byte-identical. A CI gate written to this literal spec would flap. This is the milestone's #1 soundness risk and the draft's mitigation reintroduces it.
- **Fix.** Split the requirement to faithfully mirror timing.rs:
  1. `RaceContract::verdict(baseline_outcomes: &[Outcome], burst_outcomes_by_round: &[&[Outcome]], margin, min_rounds) -> RaceVerdict` — a **pure function** over recorded outcome vectors. This is what BUILD-28's "byte-identical under fixed seed + fixture" must attach to (mirrors timing.rs:114-141). Test it on synthetic outcome vectors (baseline `[1 success]`, burst `[3 successes]×N` → `Firm`; single-round anomaly → `Tentative`; control reproduces baseline → no finding).
  2. The **fixture server** must model the *observable OUTCOME* deterministically (e.g. return "redeemed" for the first M of K requests it sees, regardless of true timing) — NOT run a real sleep-gap race. That gives a deterministic positive self-test (the detector fires) without depending on scheduler luck.
  3. If a genuinely-racing fixture is kept for realism, it must be `#[ignore]`/out of the default `cargo test` gate (precedent: `sidecar` non-deterministic test, Cargo.toml:144-148) and NEVER asserted byte-identical.

---

## MAJOR

### M1 — Connection-setup skew (→ connection warming) and eventual-consistency FP modes are uncovered
- **REQ-IDs:** constraint 5 (REQUIREMENTS.md:92-97), RACE-05 (REQUIREMENTS.md:158-164).
- **Evidence.** PRIOR-ART's FP table (PRIOR-ART.md:219-228) has 8 rows. The draft covers: idempotent (predict-collisions, RACE-05), session-locking (distinct token — but see B1), retries (disabled, RACE-05), LB fan-out (cross-backend inconclusive, constraint 5d), network-jitter + server-non-determinism (multi-round repeat, RACE-02/constraint 4). **Uncovered:** (a) **connection-setup skew** — front-end fresh-vs-reused connection variance mis-read as app behaviour, whose prescribed prevention is **connection warming** (PRIOR-ART.md:116-126, 222); and (b) **eventual consistency** — async-replication read-after-write masquerading as TOCTOU (PRIOR-ART.md:227).
- **Why MAJOR.** Connection-setup skew is *the* dominant noise source for **naive** burst specifically: each request rides its own connection, and PRIOR-ART flags warming as "arguably more important there" for HTTP/1.1 (PRIOR-ART.md:124-126). Also a real substrate assumption goes unstated: the burst relies on `reqwest` opening K *distinct* connections; HTTP/1.1 cannot multiplex, so if the client pools/caps in-flight connections the "concurrent" burst silently **serializes** and the window collapses. No requirement pins this.
- **Fix.** Add connection-warming to the FP-mode spine (RACE-05 or a new clause): send a few inconsequential warm-up requests through the gate before the measured burst; if the warmed batch tightens, discount setup delay. State the "K distinct connections required; a pooled/capped client degrades the burst → `Degraded`" substrate assumption explicitly. Add eventual-consistency handling (require a limit/uniqueness violation, re-read after settle in the control) — the draft's "limit/uniqueness violation only" threshold partly covers this but should say so.

### M2 — RACE-04 balance-inconsistency has no sourcing story (inference-FP risk, brushes the anti-inference guard)
- **REQ-ID:** RACE-04 (REQUIREMENTS.md:152-157); constraint 4 (REQUIREMENTS.md:85-91).
- **Evidence.** "final balance/stock inconsistent with the number of accepted operations" (REQUIREMENTS.md:153-155) requires knowing the **expected** balance — starting value + per-op delta — which is not black-box observable. The project holds a hard **anti-inference guard** across v11/v12 (PROJECT.md:58, 184: trace-inferred constraints are a type-level anti-feature). RACE-04's balance leg "requiring inference" (REQUIREMENTS.md:156) sits right on that line and, unlike the clean duplicate-ID leg, has no declared source for the expected value.
- **Why MAJOR.** As written this is an FP generator, not an oracle: without a declared balance semantics the detector cannot compute "inconsistent," so it will either never fire (dead) or fire on any balance it can't reconcile (noise). The duplicate-resource-ID leg IS a clean, Firm-capable black-box oracle and should be kept.
- **Fix.** Give the balance leg a sourcing story mirroring v11 `--invariants` (Declared | SpecDerived expected balance / per-op amount), OR drop the balance leg from RACE-04 and ship duplicate-resource only (rename the family accordingly). Do not ship an inference-sourced balance check.

### M3 — `race` feature composition (`inject` vs `multistep`) presented as settled but flagged OPEN in substrate
- **REQ-IDs:** RACE-01 (REQUIREMENTS.md:128 "precedent v12 replay_flow"), constraint 1 (REQUIREMENTS.md:59-62 "composition over the shipped inject"), BUILD-27 (REQUIREMENTS.md:196-198 tests `race,multistep`).
- **Evidence.** SUBSTRATE.md:250-261 explicitly leaves this as "**Decision for P?? planning**": `race = ["inject"]` vs `race = ["multistep"]` if the race oracle reuses `TaintChainRegistry` for "redeem twice in a flow." The draft silently commits to `["inject"]` (defensible, since CWE-841 multi-step race is scoped OUT at REQUIREMENTS.md:27-28) but never records the decision as a resolved fork, while BUILD-27 still exercises a `race,multistep` graph — implying the combination matters.
- **Fix.** Record `[FORK:race-feature-composition] resolved_to: race=["inject"]` with the rationale (multi-step/sub-state race is OUT, so `TaintChainRegistry` reuse is unneeded), OR route to co-driver. Then either justify or drop the `race,multistep` graph leg in BUILD-27.

---

## MINOR

### m1 — `DiscoveryOnly` status: draft and substrate disagree on the destructive-blocked case
- **REQ-IDs:** constraint 7 (REQUIREMENTS.md:104-108), OUT-17 (REQUIREMENTS.md:178-180), RACE-06 (REQUIREMENTS.md:165-167).
- The lattice has **7** statuses including `DiscoveryOnly` (capability.rs:28-45). The draft maps race to only 6 (omits `DiscoveryOnly`) and sends "destructive candidate found but `--allow-destructive` absent" → `PolicyBlocked`. But SUBSTRATE.md:288-294 describes `DiscoveryOnly` for race as exactly "candidate found, burst not possible (no destructive-gate)." Two docs, two statuses for one situation.
- **Fix.** State explicitly that `DiscoveryOnly` is N/A for race (no identify-but-not-exercise state distinct from `PolicyBlocked`) and that `PolicyBlocked` owns the no-destructive case — or adopt `DiscoveryOnly` and align RACE-06. Constraint 7's "every status renders" needs the N/A call made, not left silent.

### m2 — Firm reachability depends on an unspecified minimum rounds; K/rounds/margin defaults presented as settled but ungrounded
- **REQ-IDs:** constraint 4 (REQUIREMENTS.md:87-88 "≥2-of-N rounds"), RACE-01/RACE-06 (REQUIREMENTS.md:125, 166-168).
- "≥2-of-N" makes `Firm` **unreachable** if a user sets `--race-rounds 1`; no floor (N≥2) is stated. K default "e.g. 8" (REQUIREMENTS.md:167) is a middle guess — PRIOR-ART's sweet spot is 20–30, "2 often suffices" (PRIOR-ART.md:247-249). `--race-margin` and `--race-rounds` defaults are undefined.
- **Fix.** Pin a minimum `--race-rounds` floor (≥2) so `Firm` is reachable; state defaults for K/rounds/margin with a one-line grounding (or mark them as a planning-tuning fork, not "e.g." hand-waves).

### m3 — Positive candidate extraction is unowned; RACE-05 does exclusion double-duty
- **REQ-IDs:** RACE-05 (REQUIREMENTS.md:158-164), RACE-03 (REQUIREMENTS.md:145-148).
- RACE-05 specifies only **exclusion** (drop read-only/idempotent/append-only). *Positive* selection — how the detector finds "a state-changing single-endpoint action with an enforced limit (redeem/apply/spend/vote POST)" (RACE-03:147) from the surface — is unstated. Black-box, "has an enforced limit" is not knowable a priori.
- **Fix.** Either add a candidate-extraction clause or make RACE-05 explicit that positive selection = "every non-excluded state-changing single-endpoint action" (probe-all-mutations), so no requirement silently assumes limit-detection the oracle cannot do.

### m4 — CWE-841 single-endpoint sub-state: attempted-as-Degraded vs fully-out is a latent fork
- **REQ-ID:** OUT list (REQUIREMENTS.md:27-28), OUT-17 (REQUIREMENTS.md:178-181).
- The draft lumps ALL sub-state (CWE-841) as out/Degraded on the multi-endpoint-unreliability rationale. A single-endpoint state-transition race (e.g. "confirm→pay" on one endpoint) may be coarsely reachable and a defensible Tentative family. Low severity — the HTTP/1.1-ceiling rationale mostly covers it — but note it as a co-driver call rather than assuming settled.

---

## Items VERIFIED CLEAN (adversarially checked, held up)

- **Numbering (Q5).** OUT-17 / SEC-16 / BUILD-27,28 correctly continue from v13's OUT-16 / SEC-15 / BUILD-25,26 (MILESTONES.md:523-529; PROJECT.md:37). ✅
- **`futures` dependency (BUILD-27, Q2).** `futures = "0.3"` is a **direct, non-optional, DEFAULT** dependency (Cargo.toml:35) — already in the default graph. `race` using `futures::future::join_all` therefore adds **zero** crates trivially; the "P0 must confirm else fall back to tokio" hedge (REQUIREMENTS.md:66-68) is **moot** — the answer is already yes. Recommend downgrading that hedge to a stated fact (`futures` is direct+default) rather than an open P0 question, so planning doesn't waste a gate on it. NOT a blocker (good news).
- **One-chokepoint / last-byte-sync rejection (Q1).** Sole egress is gate 7 `identity.auth_ctx.send(rb, url)` (harness.rs:454-458); no lower-level byte-withholding hook exists in reqwest, so last-byte-sync genuinely needs a second (raw-socket) egress → the rejection is sound, not under-powering by stealth. `Harness` is `Send+Sync` and the budget is `Arc<AtomicUsize>` AcqRel (SUBSTRATE.md:41-42, 111) so K concurrent gated sends are safe. ✅
- **Determinism precedent exists (Q3).** timing.rs pure-function-on-synthetic-vectors pattern (timing.rs:114-141, 191-201) is a real, faithful model for a deterministic `RaceContract` — the draft just misapplies it (see B2). The correct pattern is available.

---

*Gate result: PLAN-READY-AFTER-FIXES. 2 BLOCKERs (B1 identity-model contradiction, B2 determinism self-contradiction) + 3 MAJORs (M1 connection-warming/eventual-consistency gap, M2 balance-inconsistency sourcing, M3 unrecorded feature-composition fork) + 4 MINORs. Route B1, B2's identity/fixture design, M3, m2 defaults, and m4 to the co-driver; the rest are text-level requirement fixes.*
