---
author: V3RoadmapRedTeam (task subagent)
responsible: architect
kind: adversarial-review (independent pre-mortem)
milestone: v3.0 — Evolutionary Crawl (paper-grounded, hybrid substrate)
reviewed_artifacts:
  - .planning/ROADMAP.md (v3.0 draft, phases 14–19)
  - .planning/REQUIREMENTS.md (v3.0)
  - .planning/PROJECT.md (Product Constraints + Key Decisions)
  - .planning/research/v3-{SUMMARY,METHOD,ARCH,STACK,PITFALLS}.md
  - .planning/reference/paper/2025-366-paper.pdf (§I–V independently read: Table I, §III-B, §IV, §V-A)
grounding: claims cited to artifact:line, src:line (code I read), or paper §. Code spot-checked:
  src/frontier.rs, src/detect/harness.rs, src/qjs.rs, .smtc/analyzers/.
---

# v3.0 Roadmap — Adversarial Pre-Mortem (Red-Team)

## VERDICT: **SHIP-WITH-CHANGES**

The plan is genuinely well-researched, honest about fidelity, and architecturally sound in its
big moves (risk-first isolation of the stochastic core; two-pass seam preserved; zero-new-default-dep
GA; sidecar quarantine; refusing the paper's headline numbers). It is **not** ready to plan as-is:
three BLOCKERs make specific phases unbuildable or unsafe *as written*, and a cluster of MAJORs
stem from a single systemic pattern — **load-bearing prerequisites and safety/determinism contracts
that the research surfaced but the roadmap silently dropped or deferred**. None are fatal; all are
pre-plan corrections. Fix the BLOCKERs and MAJORs before writing phase plans.

---

## BLOCKERS (a phase cannot meet its own stated acceptance, or ships something unsafe)

### BLOCKER-1 — Phase 15's `R_submit` calibration is architecturally impossible as written: the harness discards the signals it needs.
- **Location:** ROADMAP Phase 15 SC1/SC3 (lines 78, 80); REQUIREMENTS EVO-05 (lines 46–51). Real
  code: `src/detect/harness.rs:147-154` — `HarnessResult { status, body, request }` retains **only**
  status + body; it discards response **headers and final/redirect URL**. Redirects are `Policy::none`
  (per v2), so a `3xx` returns its `Location` in a header the struct throws away.
- **Risk:** `R_submit`'s entire proxy — "POST→3xx (Post/Redirect/Get) / `Location` to a new resource
  / new `Set-Cookie` flash" (REQUIREMENTS EVO-05 line 46–47; METHOD §2a line 88; STACK §A3.1) — is
  computed from headers + final URL. With today's `HarnessResult` those are gone before fitness runs.
  Phase 15 SC3 ("`R_submit` calibrated on ≥2 fixture apps") is **unachievable** without first
  extending the struct, and this is the milestone's *highest-risk* item, buried inside a phase that
  never names the prerequisite. STACK explicitly flags this as "the only stack change for fitness"
  (§A3.1 lines 263–273) — yet no phase success-criterion schedules it.
- **Fix (cheap, high-consequence):** Add an explicit Phase-15 sub-task + SC: *extend `HarnessResult`
  inside the send monopoly to carry `headers` (typed subset: `Location`, `Set-Cookie`, `Content-Type`,
  `Content-Length`) and `final_url`/`redirect_location`* (one file, one struct, no new dep, no new
  client, no new TLS). Everything downstream (`R_submit`, `R_state` novelty) depends on it.

### BLOCKER-2 — "Reuse the send monopoly verbatim" is false for evo form submission; the real egress path needs a NEW harness entry point that widens exactly the surface SEC-05 must lock.
- **Location:** ROADMAP standing invariant "Send-monopoly extends to evo" (lines 38–41), Phase 15
  SC2 / EVO-09 (line 79); the plan note only asks "share vs duplicate the gate chain" (lines 83–85).
  Real code: `src/detect/harness.rs:456-471` — `Locus::FormField { field, other_fields }` substitutes
  **one** field with the payload and copies the rest verbatim; `build_request` emits `.form(&pairs)`
  (urlencoded, single-locus). `inject`/`inject_as`/`replay_as`/`observe` are all single-candidate,
  single-payload shaped.
- **Risk:** Evo form submission = fill **many** fields with paper-heuristic values (`value`/
  `placeholder`/URL/email/`esm{i}`) and submit (EVO-04). That does **not** map onto any existing
  harness method. So evo must either (a) add a new multi-field form-POST entry point to `harness.rs`
  — which grows the send-monopoly surface the SEC-05 SMTC spec must cover — or (b) build its own
  request, silently breaking the monopoly. The roadmap assumes verbatim reuse; the send-monopoly SMTC
  spec (`.smtc/analyzers/send-monopoly.yaml`, exists, 403B) is scoped to today's harness and will not
  cover a new evo egress method unless updated in lockstep. EVO-09/SEC-05 as specified therefore
  guard a path that doesn't exist yet.
- **Fix:** Make it an explicit Phase-15 design decision + task: add a single `Harness` method for
  multi-field form submission (heuristic-filled body) that runs the **same** gate chain in the same
  file, and **extend `send-monopoly.yaml` in Phase 15** (not Phase 19) to include it. State in EVO-09
  that "reuse" means "same gate module + same gate order," not "same API surface." (See also MAJOR-2.)

### BLOCKER-3 — The reward-vs-guard reconciliation (gate-denied submission = neutral) is missing from every requirement and success criterion.
- **Location:** Absent from ROADMAP Phase 15/EVO-09 and everywhere else. PITFALLS §5 (lines 140–147)
  and its explicit roadmap recommendation (lines 202–205) name it as a required, testable contract;
  the paper's #1 reward is form submission (Table I w1=40, paper §III-B4 line 183–185) and it "places
  submit buttons at the end … to increase the chances of successfully submitting" (paper §III-B1) —
  i.e. the GA is *engineered to maximize the exact action SEC-04 forbids for destructive forms*.
- **Risk:** Without a rule, a gate-denied POST (destructive / out-of-scope / budget-exhausted) gets
  scored *somehow*. If it lands as `P_invalid` (penalty), the GA conflates safety denials with genuine
  mis-orderings and **corrupts its dependency map**; if any residual gradient distinguishes gated from
  ungated targets, the GA can **evolve toward gate/scope evasion**. This is the core v3 safety tension
  and it is unaddressed.
- **Fix:** Add a requirement + Phase-15 SC + test: *"A gate-denied (destructive/out-of-scope/
  budget-exhausted) submission is a distinct, neutral fitness outcome — never rewarded, never
  penalized as mis-ordering — and never feeds the dependency map."* Pair with a negative-control test
  (a destructive form is offered; assert no request is sent AND fitness is unchanged/neutral).

---

## MAJOR (will derail execution, undermine a locked constraint, or defeat the milestone's value if not fixed)

### MAJOR-1 — The load-bearing fixtures are only scheduled in Phase 19, but Phases 15/16/17 cannot demonstrate their headline SCs without them.
- **Location:** Fixtures ("dependency-gated / multi-step-form") appear as a deliverable only in
  ROADMAP Phase 19 BUILD-07 (line 137) and REQUIREMENTS BUILD-07 (lines 96–99). Yet Phase 15 SC3
  needs "≥2 fixture apps" for `R_submit` calibration (line 80); Phase 16 SC2 needs a dependency-gated
  fixture to show "deeper than BFS" (line 95); Phase 17 SC1 needs a form "only reachable via an
  evolved sequence" (line 108).
- **Risk:** Three phases silently depend on an artifact owned by the last phase. Each will stall or
  fake its demo.
- **Fix:** Move fixture construction earlier: the ≥2 calibration apps into Phase 15, the
  dependency-gated/multi-step fixture into Phase 16. Phase 19 then only *extends* the suite, not
  invents the fixtures the earlier phases already required.

### MAJOR-2 — SEC-05's automated send-monopoly enforcement is deferred to Phase 19; it must start in Phase 15 when evo egress first exists.
- **Location:** ROADMAP standing invariant "promoted to a re-runnable whole-crate SMTC spec … in
  Phase 19" (line 41); Phase 19 SC1 (line 136). PITFALLS recommends the enforcement gate run "on
  every subsequent commit" from the moment the risk is introduced (lines 206–208).
- **Risk:** Evo egress (the far-more-active explorer) is introduced in Phase 15 and grows through
  16/17, protected only by "re-checked each evo phase" (manual). The one mechanical guarantee — the
  SMTC spec + negative control — arrives *after* all the egress code is written. Four phases of the
  most safety-critical surface accrue without automated enforcement.
- **Fix:** Extend `send-monopoly.yaml` to `evo::` symbols in **Phase 15** (the moment the new egress
  method lands, per BLOCKER-2), with the negative control, and run it every phase thereafter. Phase 19
  only *hardens* it. This mirrors how v2 made P1 (security review) a gate, not a finale.

### MAJOR-3 — Phase 18's "parallelizable after Phase 14" is over-stated; its acceptance needs Phase 15 (and effectively 17).
- **Location:** ROADMAP Phase 18 Depends-on (lines 118–119) and Progress note (lines 144–145):
  "parallelizable after Phase 14." SC1 (line 122) requires evo to "drive faithful DOM-interaction
  genes … and execution-confirmed XSS on a JS-heavy fixture that **the default path can only mark
  structural**."
- **Risk:** The `Executor` *trait* is defined in 14, so the sidecar *plumbing* (IPC, browser worker,
  DOM interaction) is parallelizable after 14 — true. But the SC1 *acceptance* needs: (a) the value
  heuristics + gene-building + a fitness that can actually drive the GA toward submission (Phase 15's
  EVO-04/05 — Phase 14 ships only a "fitness skeleton," line 67), and (b) the "default path marks
  structural" comparison requires the DefaultExecutor (15) to exist, and the XSS-finding demo leans
  on the detector wiring/labelling of Phase 17. A team that starts 18 right after 14 will build
  plumbing, then block on 15 for the demo.
- **Fix:** Restate Depends-on as **"14 for the trait; 15 for the acceptance demo."** Or split:
  *18a sidecar plumbing* (dep 14, genuinely parallel) and *18b sidecar acceptance / execution-XSS*
  (dep 15, +17 for the labelled finding). Keeps the honest "off critical path, may slip" posture
  without the optimistic dependency claim.

### MAJOR-4 — The Phase-15 `R_submit` calibration is a "measure it" step, not a real gate: no pass bar, no fallback, and it omits the strongest black-box signal (canary echo).
- **Location:** ROADMAP Phase 15 SC3 (line 80): "calibrated … with its FP/FN modes documented and
  results labelled inferred." REQUIREMENTS EVO-05 (lines 46–51). PITFALLS §3 (line 124) names
  **canary echo** (high-entropy per-input marker reflected in the post-submit response) as "the
  black-box analogue of the paper's binlog" and the primary signal — it is **absent** from EVO-05,
  which lists only status/redirect/success-indicator.
- **Risk:** "Documented FP/FN" is satisfiable by writing down "R_submit is 60% wrong" and shipping —
  it proves you *measured*, not that the signal *works*. PITFALLS warns "a false reward is worse than
  no reward — it actively misdirects the GA." And the single most attributable submission witness
  (canary reflection) isn't even in the requirement.
- **Fix:** (a) Add canary-echo (reuse the v2 high-entropy marker discipline; require a *full* token
  match, not a substring — POC LANDMINE #34) as the primary `R_submit` signal in EVO-05. (b) Give
  calibration a quantitative pass bar (e.g. precision ≥ target on the fixtures) and an explicit
  fallback: if the bar isn't met, `R_submit` is down-weighted / gated and `R_surface`+`R_state`
  carry the search. A gate with no failing condition is not a gate.

### MAJOR-5 — Defaulting the weight vector to the paper's w1=40 dominance puts the highest weight on our *noisiest* proxy, so the GA amplifies noise.
- **Location:** ROADMAP Phase 15 SC3 "weights are seeded config" (line 80); REQUIREMENTS EVO-05
  "weight vector is seeded config (paper weights are tunable)" (line 50). Paper Table I: w1=40 form
  submissions ≈ 2× the next reward (verified, paper §III-B4 line 189–191). METHOD weight caveat
  (lines 64–70) and open Q4 (lines 305–307): "with canary-echo replacing binlog, are the *relative*
  weights still sane? … Treat defaults as a starting point, not validated."
- **Risk:** The paper's w1 rides a *DB-confirmed* signal (near-zero FP). Ours is the *most* error-prone
  proxy (BLOCKER-1/MAJOR-4). Mirroring w1=40 by default weights the least-trustworthy signal highest,
  and since the GA is built to maximize form submission, it optimizes hardest toward the noisiest
  reward.
- **Fix:** State explicitly that the **default** weights must NOT blindly mirror the paper's ratio
  under black-box proxies: down-weight `R_submit` relative to the more reliable `R_surface`/`R_state`
  until calibration (MAJOR-4) justifies otherwise. Make this a documented decision, not an implicit
  copy of Table I.

### MAJOR-6 — EVO-03 over-claims determinism: "fixed seed → byte-identical decision log" is only true under fixed/canned responses, and the coordinator's second `JoinSet` (Phase 16) is a determinism hole the SC doesn't close.
- **Location:** ROADMAP Phase 14 SC3 (line 65) & REQUIREMENTS EVO-03 (lines 38–41): "a fixed seed
  produces a byte-identical sequence/decision log across repeated runs" — **no "canned responses"
  qualifier.** PITFALLS §1 words the requirement correctly: *"Given `--seed S` and canned responses,
  the population trace is byte-identical"* (lines 200–201). Phase 16 SC1 introduces "a second
  `JoinSet`, async, rate-gated" with "ESM-discovered URLs feed back via `enqueue_candidate`" (line 94);
  SC4 is only "standing invariants hold" (line 97).
- **Risk:** Determinism is a **locked** constraint. Fitness reads live HTTP; against a live/dynamic
  target (tokens, timing, ordering) the decision log is *not* reproducible — the claim is only honest
  for the stub executor (Phase 14) and canned-response tests. As written, EVO-03 promises what the
  substrate can't deliver for Phase 16+ live runs. Separately, feeding `enqueue_candidate` in
  task-*completion* order makes the frontier (and, under `max_pages`, *which* pages are crawled)
  nondeterministic — the sorted-generation barrier is described for the in-page GA (Phase 14) but the
  cross-task frontier feedback in Phase 16 is not covered.
- **Fix:** (a) Scope EVO-03 to "under fixed/canned responses"; document that live runs are
  *replayable-after-the-fact* via the logged seed (best-effort), not bit-reproducible. (b) Add a
  Phase-16 SC: "with a fixed seed + canned responses, the enriched surface AND frontier order are
  byte-identical" — i.e. buffer each generation's ESM outputs, sort by a stable key, then enqueue.
  Extend the barrier discipline to the coordinator, not just the in-page GA.

### MAJOR-7 — Fixture-state reset is unaddressed: evo mutates server state, so the "deterministic, network-free" suite (BUILD-07) will be flaky at the *fixture* level even with a perfect seed.
- **Location:** REQUIREMENTS BUILD-07 (lines 96–99) & ROADMAP Phase 19 SC2 (line 137): "integration
  against the bundled local test server." The paper resets every app instance before each session
  "because of the randomness of the evolutionary algorithm" and because submissions mutate state
  (paper §V-A lines 313/327). The roadmap's entire determinism story is RNG-only.
- **Risk:** If evo POSTs mutate the bundled test server, run N+1 sees a different app than run N →
  non-reproducible discovered surface and findings, *independent of the seed*. This breaks the locked
  determinism constraint from a direction the RNG plumbing can't fix.
- **Fix:** Require the integration suite to either (a) reset fixture state per test run, or (b) drive
  evo tests off **canned/recorded responses** (which also satisfies MAJOR-6). Make it an explicit
  BUILD-07 acceptance clause.

### MAJOR-8 — Phase 15 is too big to verify in one pass; the research's own decomposition (B1..B4) was collapsed into it.
- **Location:** ROADMAP Phase 15 (lines 71–86) carries EVO-04+05+06+09 — DefaultExecutor + gene
  building + value heuristics + guarded egress + `HarnessResult` extension (BLOCKER-1) + multi-field
  POST entry (BLOCKER-2) + five fitness proxies + empirical `R_submit` calibration + dependency
  tracking + gene elimination. The research proposed these as **separate** stages (SUMMARY build order
  B1 GA / B2 executor+gates / B3 fitness / B4 deps+elim, lines 100–103; PITFALLS phase model P1/P2/P3,
  lines 76–82).
- **Risk:** The milestone's highest-risk item (calibration) is buried inside a phase with 4
  requirements and 2 unscheduled harness changes — impossible to verify in one pass, and a single
  slip stalls the critical path.
- **Fix:** Split into **15a** (DefaultExecutor + guarded multi-field egress + harness extensions —
  EVO-04, EVO-09) and **15b** (black-box fitness + `R_submit` calibration gate + dependency tracking
  + gene elimination — EVO-05, EVO-06). Isolates the empirical risk into its own verifiable phase.

### MAJOR-9 — BUILD-06 chose the weaker isolation shape, and the CI gate is under-specified (no exact command, no negative control).
- **Location:** ROADMAP Phase 18 SC1 "separate feature-gated `[[bin]]`" & SC2 "ldd-clean + a
  dependency-tree check in CI" (lines 122–123); REQUIREMENTS BUILD-06 (lines 92–95). STACK §A2.2
  ranks **separate crate / workspace member** (option 1, "the cleanest guarantee … the two dependency
  graphs are physically disjoint") **above** the feature-gated `[[bin]]` in one crate (option 2,
  "weaker … a stray default-feature edit could leak it in") — lines 204–217.
- **Risk:** A feature-gated `[[bin]]` shares the crate's dependency resolution; a mis-edited default
  feature or a transitive pull (the documented `fantoccini`→OpenSSL landmine, STACK §A2.1) can leak
  the browser graph into the default musl build. And "a dependency-tree check" names neither the
  command nor the failing condition, nor proves the gate actually *fires*.
- **Fix:** Adopt STACK's option 1 — a **separate `evocrawl-sidecar` crate** the default binary never
  lists. Specify the CI gate concretely: `ldd` = "not a dynamic executable" on the musl release build
  **with default features**, plus `cargo tree --no-default-features` asserting zero
  browser/OpenSSL/native-tls/`*-sys`. Add a **negative control** (temporarily add a browser dep to
  the default graph → CI must fail), mirroring SEC-05's negative-control discipline.

### MAJOR-10 — The make-or-break value question ("does default-path evo beat BFS at all?") is answered in the *last* phase.
- **Location:** The nodt ablation lives only in Phase 19 BUILD-07 (ROADMAP line 137). The default
  path stubs the DOM (`src/qjs.rs:286-289` — "all DOM/timer/storage surface is stubbed … NOTHING
  performs real I/O"), so dependency tracking — the paper's #1 coverage lever (§V-D) — is exactly
  the mechanism the default path approximates weakest. METHOD open Q2/Q3 (lines 297–304) flags this
  as "a real ceiling on the default path."
- **Risk:** If default-path evo ≈ BFS+form-fill (which v2's `CandidateExtractor` already does), the
  milestone discovers it *after* 5 phases of investment. The honest mitigation (nodt ablation,
  sidecar as faithful path) exists but fires too late to redirect effort.
- **Fix:** Promote Phase 16 SC2 ("deeper than BFS") into a **quantified value gate** and run a
  *mini* nodt ablation there (dependency-tracking on/off on ≥1 fixture). If Phase 16 shows evo ≈ BFS
  on the default path, pivot investment to the sidecar (Phase 18) immediately rather than at Phase 19.

### MAJOR-11 — Multipart upload (the paper's w3 reward) has no send path; EVO-05's `R_fill` "uploads" component is unbuildable as specified.
- **Location:** REQUIREMENTS EVO-05 "`R_fill` (filled inputs + uploads)" (line 48); METHOD Table I
  row w3 and §2c note "requires multipart support in the harness" (lines 56, 90); paper Table I w3=20
  "Number of Uploaded Files" + "sample file uploads" (§III-B4 line 183). Real code:
  `src/detect/harness.rs:469` builds only `.form(&pairs)` (urlencoded) — no multipart anywhere.
- **Risk:** A named reward component (w3=20, equal to filled-inputs) has zero implementation path.
  Either evo silently never scores uploads (dishonest `R_fill`) or unscheduled harness work is needed.
- **Fix:** Either (a) add multipart support to the shared send path as an explicit Phase-15 task and
  keep uploads in `R_fill`, or (b) explicitly scope uploads OUT of v3, drop the "+ uploads" clause
  from EVO-05, and label the gap in the honest-fidelity ledger. Do not leave it implied-but-absent.

### MAJOR-12 — Evo/detect budget arbitration is unresolved; evo's volume can silently starve the detection pass.
- **Location:** No requirement/SC resolves it. PITFALLS open Q5 (lines 190–192): "Should evo and v2
  detection share one `budget_max` or hold separate sub-ceilings? Leaning separate." Real code:
  `src/detect/harness.rs:166-169` — a single shared `budget: Arc<AtomicUsize>` + `budget_max`.
  EVO-09/SEC-05 say the budget "holds under high-throughput evo" but don't say whose budget.
- **Risk:** If evo and detect share one ceiling, an aggressive evo run exhausts the budget before the
  detect pass runs, silently degrading scan quality with no error. If separate, a new ceiling must be
  designed. "Budget holds" is tested for the gate firing, not for *result completeness*.
- **Fix:** Decide explicitly (PITFALLS recommends separate): add `--evo-max-requests` as a distinct
  sub-ceiling so evo cannot starve detection, and log both ceilings in the run header.

---

## MINOR (correctness/clarity; fix opportunistically)

### MINOR-1 — EVO-08 is mapped to two phases and the two traceability tables disagree.
- **Location:** ROADMAP maps EVO-08 to **both** Phase 16 (SC3, emit enriched surface, line 96) and
  Phase 17 (SC1, "end-to-end" finding, line 108); its req→phase table lists "16 | EVO-07, EVO-08" and
  "17 | EVO-08 (end-to-end) …" (lines 162–163). REQUIREMENTS' table lists "EVO-08 … | 17" only
  (line 132). The brief asks that every requirement map to exactly one phase.
- **Fix:** Reconcile the tables. Either split EVO-08 into two sub-IDs (surface-emit vs detector-find)
  with one owning phase each, or state the split explicitly and make both tables agree.

### MINOR-2 — Token-in-URL session handling (Opencart/phpBB) is dropped from the ESM↔frontier seed exchange.
- **Location:** The paper auto-detects persistent URL-embedded session tokens and rewrites them when
  exchanging seeds ESM↔PM (§IV lines 259–267); "tokens that appear in only some URLs … leading to the
  exchange of invalid seeds." PITFALLS 6c names it; METHOD (line 62) hand-waves it to "v1 auth/session
  cookie machinery." No requirement covers it. EVO-06/EVO-07 (ROADMAP lines 94, REQUIREMENTS 52–59)
  push evo-discovered URLs to the frontier with no token normalization at the boundary.
- **Fix:** Add a note/limitation: strip/parameterize known session tokens at the seed boundary, or
  document that token-in-URL apps may yield some invalid seeds (paper: "slows down … does not break").

### MINOR-3 — Content-based seed dedup is missing; evo amplifies the URL-redundancy waste the paper itself flags.
- **Location:** `src/frontier.rs:29-32,60-62` dedups by `Normalized.key` (URL-based) only. Paper §VII
  "Seed Selection" and PITFALLS 6a (lines 158) recommend deduping seeds by normalized-*content*
  identity (reuse `idor::normalize`/`similarity` + `surface::canonical`). Evo issues far more requests
  and discovers far more near-duplicate URLs than linear crawl, so URL-only dedup wastes the (larger)
  evo budget on similar pages.
- **Fix:** Add an EVO-07/Phase-16 clause: content-dedup evo-discovered seeds via `idor::normalize`
  before enqueue (skip if ≥ similarity threshold to a visited page).

### MINOR-4 — OUT-06's "never claims the headline numbers" is trivially passable and the label vocabulary is narrower than the fidelity gap.
- **Location:** REQUIREMENTS OUT-06 (lines 78–81) / ROADMAP Phase 17 SC3 (line 110): labels
  `submission: inferred`, `xss: structural`. Verified paper headline: "59% … coverage … 5× …
  form submission" (paper §I line 13/69).
- **Risk:** "No output string contains 59%/5×" is a passable-by-default check that won't stop a
  docs/README overclaim; and `R_surface`/`R_state` are *also* inferred proxies but only submission and
  xss get a fidelity label. A user may read "reached N new states" as server-truth.
- **Fix:** Extend the self-label vocabulary to mark all proxy-derived rewards as observed/inferred (not
  just submission+xss), and add a docs guard so prose never restates the grey-box headline numbers.

---

## What's already right — do NOT change these

These are load-bearing decisions the review *confirms*; re-opening them would be a regression:

1. **Risk-first ordering — Phase 14 isolates the stochastic core against a stub executor before it
   touches the live loop** (ROADMAP lines 10–14, 47, 56–68). Correct: determinism is nailed where it
   is cheapest to prove. Matches SUMMARY build order A→B (lines 100–103).
2. **Zero-new-default-dep, hand-rolled GA over `rand` + `rand_chacha`, seeded with ChaCha (not
   `StdRng`)** (STACK §A1.3/§A1.4 lines 135–171). Independently correct — `StdRng` is documented
   non-portable; ChaCha is the right reproducibility substrate. Rejecting genevo/oxigen/radiate is
   well-justified (paradigm + maintenance).
3. **Two-pass seam preserved: evo is live *exploration* emitting a frozen, additively-enriched
   `AttackSurface` that `detect::run_scan` consumes byte-for-byte unchanged** (ROADMAP lines 42–43,
   96; ARCH §3.2). Architecturally sound; keeps the v2 send-monopoly-per-phase invariant and makes
   detectors *wiring*, not new engines. Confirmed against `detect/mod.rs`/`candidate.rs` claims.
4. **Honest-fidelity posture: FAITHFUL default GA / APPROXIMATED black-box signals / FAITHFUL sidecar,
   `R_submit` always labelled *inferred*, and refusing the paper's 59%/5× headline numbers** (ROADMAP
   lines 23–26; REQUIREMENTS OUT-06; METHOD §5). Consistent across PROJECT/REQUIREMENTS/ROADMAP/
   research and matches the paper's own grey-box basis (binlog §III-B4, Xdebug/Coverband §V-A). This
   is the plan's best feature — keep it.
5. **Send-monopoly *intent* + POST default-deny behind `--evo-submit-forms` + destructive-URL
   blocklist always on** (EVO-09; ROADMAP line 79). The gate chain exists and is correct
   (`harness.rs:218-262`); the reuse *intent* is right (the fixes above are about the API shape and
   enforcement timing, not the direction).
6. **Sidecar quarantine off the critical path** (ROADMAP lines 51, 118–119). The differentiator is
   correctly isolated so it can slip without blocking the default milestone (the fix is only to the
   dependency claim and isolation *shape*, MAJOR-3/MAJOR-9).
7. **nodt ablation as an honest verification tool** (ROADMAP line 137; paper §V-D). Exactly the right
   mechanism to prove dependency tracking earns its keep (the fix is only to run it *earlier*,
   MAJOR-10).
8. **100% requirement→phase coverage with no orphan capability** — every PROJECT.md "Active" line
   (lines 66–71) maps to a requirement, and all 15 requirements are mapped. Clean.
9. **Standing invariants re-checked every phase** (ROADMAP lines 28–43). The right discipline; the
   fixes are about *what* they must assert (canned-response determinism, evo egress spec), not that
   they exist.

---

## Summary table

| # | Grade | One-line |
|---|---|---|
| B1 | BLOCKER | `HarnessResult` discards headers/final-URL → `R_submit` calibration (Phase 15) unbuildable |
| B2 | BLOCKER | Evo multi-field POST has no harness entry point → "verbatim monopoly reuse" false; SEC-05 scope wrong |
| B3 | BLOCKER | "Gate-denied submission = neutral" safety contract missing from all requirements |
| M1 | MAJOR | Load-bearing fixtures scheduled in Phase 19 but needed by 15/16/17 |
| M2 | MAJOR | SEC-05 SMTC enforcement deferred to 19; must start in 15 with evo egress |
| M3 | MAJOR | Phase 18 "parallel after 14" over-stated; acceptance needs 15 (+17) |
| M4 | MAJOR | `R_submit` calibration has no pass bar/fallback and omits canary-echo |
| M5 | MAJOR | Default weights mirroring w1=40 weight the noisiest proxy highest |
| M6 | MAJOR | EVO-03 determinism over-claimed (no "canned responses"); Phase-16 JoinSet feedback unbarriered |
| M7 | MAJOR | Fixture-state reset unaddressed → evo mutation makes the suite flaky despite the seed |
| M8 | MAJOR | Phase 15 too big to verify in one pass; split 15a/15b |
| M9 | MAJOR | BUILD-06 weaker isolation shape + under-specified CI gate, no negative control |
| M10 | MAJOR | Value gate (evo-vs-BFS / nodt ablation) answered in the last phase |
| M11 | MAJOR | Multipart upload (w3 reward) has no send path; `R_fill` uploads unbuildable |
| M12 | MAJOR | Evo/detect budget arbitration unresolved → evo can starve detection |
| m1 | MINOR | EVO-08 mapped to two phases; traceability tables disagree |
| m2 | MINOR | Token-in-URL session handling dropped from seed exchange |
| m3 | MINOR | Content-based seed dedup missing; evo amplifies URL redundancy |
| m4 | MINOR | OUT-06 headline-number check trivially passable; label vocabulary too narrow |
