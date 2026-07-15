---
author: anvil-researcher
responsible: architect
kind: research-candidate
milestone: v3.0 — Evolutionary Crawl (paper-grounded, coverage-feedback exploration)
dimension: METHOD — fidelity map of the paper's method onto the two v3 paths
grounding: HIGH for paper/POC claims (cited by §/line + POC file); HIGH for v2 detector mapping (cited by src/detect symbol); MEDIUM for the black-box proxy design (design synthesis over cited prior art); external tool claims cited to primary sources.
parent_artifacts:
  - .planning/reference/paper/2025-366-paper.pdf   # NDSS 2025, EvoCrawl (Guo, Kawlay, Liu, Lie)
  - .planning/reference/evocrawl-poc/ARCHITECTURE.md
  - .planning/PROJECT.md   # Product Constraints + Key Decisions (v3 hybrid substrate)
  - src/detect/{xss.rs,idor.rs,harness.rs,mod.rs}  # the v2 detection substrate we map onto
---

# v3.0 Research — METHOD: Fidelity Map of the Paper onto Our Two Paths

> **Reading key.** Every paper mechanism below is realized twice: once in the **default
> single-static-musl path** (HTTP-form + Tier-4 bounded-QuickJS interaction sequences, no
> browser) and once in the **opt-in Tier-5 browser sidecar** (out-of-process real-DOM).
> Fidelity verdicts are deliberately conservative and honest so requirements can be written
> without over-promising. `FAITHFUL` = same mechanism & signal; `APPROXIMATED` = same intent,
> weaker/black-box signal; `N-A` = out of scope this milestone.
>
> **The two grey-box signals the paper leans on are OUT OF SCOPE by locked decision**
> (PROJECT.md "Out of Scope for v3.0"): the DB-binlog form-submission reward (§III-B4, paper
> L183–185; POC `inputs_detection/` → `a_insertions.json`, ARCHITECTURE.md L61–65) and
> Xdebug/Coverband target code-coverage (§V-A, paper L315–317). v3 is **black-box-proxy only**.

---

## 1. Fidelity Table (paper mechanism → two realizations)

Legend for columns: **Default** = single-static musl (HTTP + Tier-4 QuickJS); **Sidecar** =
opt-in Tier-5 browser worker; **Fid.** = the *honest* verdict (default / sidecar).

### 1a. Page Collection Module (PM) — the fast breadth crawler

| Paper mechanism (§III-A) | Default no-browser realization | Opt-in Tier-5 sidecar realization | Fid. (def/side) | Notes |
|---|---|---|---|---|
| PM = recursive breadth crawl, three stages: **links / events / forms** crawling (L131–157) | v1/v2 crawler already does links+forms breadth crawl; "events" become Tier-4 QuickJS handler discovery (`DiscoveredEndpoint` from static-JS/QuickJS, v2-ENGINE A0) | sidecar can also do real DOM-event discovery (MutationObserver-equivalent) and feed URLs back | APPROXIMATED / FAITHFUL | The PM is *already ~90% built* (v1 crawl + v2 surface). v3 adds only the "events" leg's evo hand-off. |
| **Seed = `<URL, EVENT>` tuple** (L123); PM emits `<URL,Event1>`,`<URL,Event2>` but **never** combines events — leaves combination to ESM (L147–153) | Seed = `{url, trigger}` where trigger is a QuickJS-discovered handler / static event, no combining | Seed trigger = CSS selector of a DOM-event element (paper's exact model) | APPROXIMATED / FAITHFUL | Default "event" is a logic-engine handler, not a rendered DOM event — the trigger identity is coarser. |
| PM ↔ ESM **exchange discovered URLs**: ESM's new URLs become PM seeds; PM's pages become ESM targets (§III intro L109–121; Fig. 2) | Both feed one in-process frontier (reuse v1 `crawl` frontier + v2 frozen-surface handoff) | Same frontier; sidecar-discovered URLs also enqueue | FAITHFUL / FAITHFUL | We *do not* need Kafka (POC uses it only for cross-process IPC, ARCHITECTURE.md L259); in-process channel suffices. |

### 1b. Evolutionary Search Module (ESM) — the fine-grain sequence search

| Paper mechanism (§III-B) | Default no-browser realization | Opt-in Tier-5 sidecar realization | Fid. (def/side) | Notes |
|---|---|---|---|---|
| **Gene = web-element interaction pair** (L143–145), e.g. `input-typeText`, `input-click`; **chromosome = ordered gene sequence**; **population = {seq, fitness}** (POC `evolutionarycrawler.js`, ARCHITECTURE.md L112) | Gene over the *HTTP+QuickJS* action set: `{field, fill}`, `{form, submit}`, `{handler, invoke}` — the interactable set is v2's `Form.inputs` + `DiscoveredEndpoint` + QuickJS handlers | Gene over the *DOM* action set: `{selector, click|type|select|upload}` — the paper's exact element×action alphabet | APPROXIMATED / FAITHFUL | Default gene alphabet is narrower (no hover/drag/real click cascade). The **GA data model itself is fully faithful** in both paths. |
| **Sequence generation: crossover** — concat first half of top-Seq1 + last half of top-Seq2; **place submit buttons at end** (L155–160) | Identical GA op over our gene type; "submit at end" = ensure a `{form,submit}` gene is last | Identical, over DOM genes | FAITHFUL / FAITHFUL | Pure algorithm — no substrate dependency. Seeded RNG makes it deterministic (PROJECT req). |
| **Sequence generation: mutation** — enforces tracked dependencies (adds revealed elements after their trigger) (L125, L169) | Faithful GA mutation; dependency source is our (approximated) reveal-map | Faithful; dependency source is real DOM MutationObserver | FAITHFUL / FAITHFUL | The *op* is faithful; only the dependency *input* differs (see 1c). |
| **Sequence generation: random combination** for diversity (L105) | Faithful | Faithful | FAITHFUL / FAITHFUL | — |
| **Input value heuristics** — read `value`/`placeholder`; keyword-match `URL`/`email` → `www.esm{i}.com`; else default `esm{i}`; unique `i` per input (L167) | Directly portable to Rust over `Input{name,kind}` + attributes; v2 already mints high-entropy per-probe markers (`evoc<rand>`, xss.rs L32 `PROBE_COUNTER`) | Same, over rendered input attributes | FAITHFUL / FAITHFUL | The unique-`i` tainting is what the paper's binlog match needs; **we reuse the tag for black-box reflection instead** (see §2/§3). |
| **Fitness function** `f = Σ oᵢ·wᵢ` (Eq. 1, L195) with Table I weights (below) | Same linear form; **weights re-mapped to black-box proxies** (§2) | Same, with more signals faithful | APPROXIMATED / APPROXIMATED | Linear-sum shape is faithful; the *objective vector* `oᵢ` is what changes. |
| ↳ **w1 = 40, # Form Submissions** (dominant reward) — signal = **query the target DB for the tainted value** (grey-box binlog) (L183–185) | **PROXY** (§2): inferred submission from response status/redirect/success-indicator/created-surface | Same proxy (sidecar still can't read the DB) | APPROXIMATED / APPROXIMATED | **The single biggest fidelity gap.** OUT OF SCOPE to read the DB (PROJECT). Honest proxy only. |
| ↳ **w2 = 20, # Filled Inputs** | **Client-side action count** — we know how many fields we filled | Same | FAITHFUL / FAITHFUL | It is a count of *our own* action; no target signal needed → transfers exactly. |
| ↳ **w3 = 20, # Uploaded Files** | Client-side count of multipart uploads we issued | Same (sidecar can also drive `<input type=file>`) | FAITHFUL / FAITHFUL | Requires multipart support in the send-harness; count is ours. |
| ↳ **w4 = 15, # Triggered JS Events** | **APPROX**: count Tier-4 QuickJS handler firings that mutate our page model | Real DOM events fired + observed | APPROXIMATED / FAITHFUL | Default counts logic-engine handler invocations, not rendered events. |
| ↳ **w5 = −2, # Invisible Elements** (penalty for wrong ordering) | **APPROX**: penalize interacting with a gene whose element is not currently reachable in our model (gated behind an un-fired handler) | Real visibility check (TestCafe `isVisible`-equivalent, paper L255) | APPROXIMATED / FAITHFUL | Default has no true "visible on screen"; reachability is the proxy. |
| **Dependency tracking** — gene triggers a JS event → new elements appear → link revealed elements to the triggering gene; false deps "very rare" (§III-B2, L169); POC persists `dependantelements.json` | **APPROX**: reveal-map built from QuickJS side-effects (new handlers/endpoints appearing after a handler gene) + newly-extractable DOM nodes | **FAITHFUL**: rrweb/MutationObserver-equivalent captures elements that became visible after the gene (paper L257) | APPROXIMATED / FAITHFUL | This is the paper's **#1 coverage lever** (§V-D EvoCrawl-nodt ablation). Default reveal-map is real but coarser (no true DOM mutation stream). |
| **Dependency enforcement** — mutation adds revealed elements *after* their trigger, pruning impossible orderings (L169) | Faithful GA enforcement over the (approx) reveal-map | Faithful over the real reveal-map | FAITHFUL / FAITHFUL | Enforcement op is substrate-independent; quality follows the map quality above. |
| **Gene elimination** — a gene that navigates to another page resets JS state → remove that gene *and every sequence containing it* from the search space; record the new URL, send to PM, navigate back (§III-B3, L171–175) | **FAITHFUL**: a `{link,click}`/submit gene that yields a navigation (3xx/new document) is recorded to the frontier and eliminated from the current page's gene pool | Faithful (real navigation detected via URL change, paper L165) | FAITHFUL / FAITHFUL | Cheap and fully portable; also the mechanism that keeps the search "on the current page". |
| **Seed-queue exchange / durability** — Kafka durable queue, separate consumer groups per module; token replacement for URL-embedded session tokens (Opencart/phpBB) (§IV, L259–267) | In-process bounded channel + the v1 frontier; **no Kafka** (dep-free). URL-token replacement handled by v1 auth/session cookie machinery | Sidecar consumes the same in-process frontier over IPC | APPROXIMATED / APPROXIMATED | We *intentionally* drop Kafka (single-binary constraint; redb-persist frontier explicitly deferred, PROJECT). Durability across restarts is deferred, not faithful. |

**Weight-value caveat (MEDIUM).** Table I (paper) gives **w1=40 / w2=20 / w3=20 / w4=15 /
w5=−2**. The POC *code* uses different constants — `SEQ_REWARD_FORM=80`, `SEQ_REWARD_INSERT=20`
(ARCHITECTURE.md L115) — so paper and artifact disagree on the exact numbers. The paper itself
says the weights are empirical and **tunable** (§III-B4, L197–199; §VII "Parameter Tuning"
L496–500). **Recommendation:** treat the weight *vector* as configurable (seeded, documented
defaults), not as a load-bearing constant, and cite the paper's ratio (form ≫ inputs ≈ uploads
> events ≫ invisible-penalty) rather than the literal values.

---

## 2. Black-Box Fitness Proxy Design

The paper's fitness reads two grey-box signals we have banned: the **DB binlog** (form-submit,
the dominant +40 reward) and **target code coverage** (the headline metric, not itself a fitness
input but the thing coverage-guided fitness is *for*). Everything else in Table I is either a
count of our own action (w2/w3, transferable) or a client-side observation (w4/w5, approximable).
So the proxy problem reduces to: **replace the DB-confirmed form-submission reward, and add
black-box-native rewards that stand in for "explored new code/state," without touching the
target.**

### 2a. Per-reward proxy + honest gap

| Paper reward (weight) | Paper's signal | Black-box proxy signal (ours) | Honest fidelity gap |
|---|---|---|---|
| **Form submission (+40)** | Tainted value found in DB via binlog (grey-box) | **Inferred submission**: POST→`3xx` redirect (Post/Redirect/Get success idiom), OR `2xx` **without** the same form re-rendered with validation-error markers, OR a success indicator (flash text / `Location` to a new resource / a newly created object URL appearing in the frontier) | Cannot prove the row persisted. FP: a `200` that silently discarded input, an idempotent redirect. FN: an XHR-only submit whose success we can't see (default path). This is the **largest single loss** vs the paper. |
| **Filled inputs (+20)** | Count of fields ESM filled | **Same** — count of fields we filled (client-side, ours) | None — transfers exactly. |
| **Uploaded files (+20)** | Count of file uploads | **Same** — count of multipart uploads we issued | None (needs multipart in the harness). |
| **Triggered JS events (+15)** | Count of DOM events fired in the browser | Default: **QuickJS handler firings that mutate our model**; sidecar: real DOM events | Default undercounts/mis-attributes vs a real browser (Tier-4 is a logic engine, not a renderer). Faithful only in the sidecar. |
| **Invisible-element penalty (−2)** | Element not visible on screen when interacted (TestCafe visibility) | **Element not currently reachable in our model** (behind an un-fired handler / absent from current extraction) | Default has no true render-visibility; "reachability" is a proxy for "visible". Faithful only in the sidecar. |
| *(implicit) code/state exploration* — the *purpose* of the whole fitness | Xdebug/Coverband line coverage (grey-box, eval-only, §V) | **New-surface + state-transition + response-novelty** (see 2c) | We never see server line coverage; we reward *observable* proxies for it. This is the accepted black-box bargain. |

### 2b. How related BLACK-BOX tools infer success/coverage without instrumenting the target

The task calls out five tools; the honest split is **two are black-box (our model) and three are
grey-box (require exactly the instrumentation we banned)**:

- **BlackWidow [6]** (Eriksson, Pellegrino, Sabelfeld, IEEE S&P 2021) — *black-box*. Three
  pillars: **navigation modeling, traversing, and tracking inter-state dependencies**
  ([1]/[2] below; paper related-work L566–568). It has no target instrumentation: it infers
  progress from **growth of its navigation graph (new edges/states)** and tracks injected
  tokens across states (**entry-point→exit-point** dependency tracking) to know an injection
  "took". *Borrowable:* new-edge/new-state = our **new-surface reward**; token tracking = our
  reused high-entropy marker. (Its *coverage numbers* in the eval are measured with server-side
  line coverage — a measurement harness, not a runtime signal.)
- **Enemy of the State [7]** (Doupé, Cavedon, Kruegel, Vigna, USENIX Sec 2012) — *black-box*.
  It **infers the web app's internal state machine by observing/clustering responses** and
  detects that a request **changed server state** when the observed response model changes
  ([3]/[4] below; paper related-work L550). This is the canonical no-instrumentation
  **state-transition proxy**: state change ≡ response differs from the model. *Borrowable
  directly* as our state-transition reward.
- **webfuzz [27]** (van Rooij et al., ESORICS 2021) — **grey-box**: "Grey-box fuzzing for web
  applications," PHP-specific, needs **coverage instrumentation of the target** (paper L558).
  Not available to us.
- **BackREST [28]** (Gauthier et al., 2021) — **grey-box**: "model-based **feedback-driven
  greybox** fuzzer," couples a black-box *crawler front-end* with **server-side coverage
  feedback** (paper L558; ref [28]). Borrowable idea: a black-box crawler seeding a fuzzer; its
  *feedback loop* is grey-box and out of scope.
- **Witcher [29]** (Trickel et al., IEEE S&P 2023) — **grey-box**: "Applying **Grey-box
  Coverage-Guided** Mutational Fuzzing…"; its effectiveness is explicitly tied to the
  black-box scanner it wraps (paper L558). Coverage feedback is grey-box → out of scope.

**Takeaway (HIGH):** the only two related tools that operate under *our* constraint (no target
instrumentation) — BlackWidow and Enemy of the State — both derive their exploration signal from
**observable response/graph deltas**, never from the target's internals. That validates the
proxy shortlist below and is exactly the honest ceiling for v3.

### 2c. Distilled proxy-reward shortlist (the 3–5 to implement)

1. **`R_submit` — inferred form submission (replaces w1, the dominant reward).**
   POST→3xx redirect, or 2xx with no re-rendered validation error, or a success/created-resource
   indicator. Config-weighted highest (mirror the paper's form ≫ everything ratio). *Honest
   label:* "inferred submission," never "confirmed submission."
2. **`R_fill` — inputs filled + files uploaded (w2 + w3, transferred faithfully).**
   Client-side action counts; cheap, exact, keeps the paper's "fill more optional fields"
   incentive (§III-B4 case study, L219–225).
3. **`R_surface` — new surface revealed.** New URLs / endpoints / params / forms / interactable
   elements produced by executing the sequence (paper's second ESM goal, L131–139; BlackWidow's
   new-edge signal). Feeds the frontier *and* the fitness — the paper's PM↔ESM virtuous loop.
4. **`R_state` — state transition / response novelty.** The same request now yields a
   response that differs from its pre-sequence baseline (Enemy-of-the-State state-change proxy),
   OR a response body/status/structure never seen before (dedup via shingling/simhash over
   normalized bodies — reuse v2's `idor::normalize` UUID/epoch/CSRF stripping so novelty isn't
   fooled by nonces). Best available proxy for the banned coverage signal.
5. **`P_invalid` — invalid-interaction penalty (replaces w5).** Interacting with a gene whose
   element is not currently reachable/visible in our model → negative reward, driving the GA
   toward valid orderings (the paper's dependency-respecting pressure).

`R_events` (w4) is folded into `R_state`/`R_surface` in the default path (a handler firing only
"counts" if it changed the model) and surfaces as a first-class faithful reward in the sidecar.
**All five must respect seeded RNG** so runs stay reproducible (PROJECT req; v1/v2 determinism).

---

## 3. Detector Mapping — XVD / IVD onto v2 (default) and the sidecar

### 3a. XSS: paper XVD vs our detectors

**Paper XVD (§III-C1, L219–221):** injects a payload replacing input text; a unique
UNIX-timestamp integer is pushed into a **global list pre-inserted into the page header** *iff
the payload actually executes in the browser's JS engine*; checking the list confirms execution
and traces sink→source. **This is execution-confirmed XSS and intrinsically needs a browser.**

| XVD facet | Default path (v2 `src/detect/xss.rs`) | Sidecar path (Tier-5) | Fidelity |
|---|---|---|---|
| Source→sink tainting via unique marker per input | **Present** — `PROBE_COUNTER` mints grep-unique canaries/markers (xss.rs L32–33); entry→exit tracked for stored (`Harness::observe`) | Same marker; browser confirms the *exit* is executable | Marker model FAITHFUL both paths |
| Oracle = **execution** confirmed | **NO** — v2 oracle is **structural re-parse**: after a context-fitted breakout (`classify_context`→`breakout_for`), `scraper::Html::parse_document` checks whether `img[data-evo=<marker>]` **materialized** as a live node → `Firm`; unencoded-but-not-materialized → `Tentative`; encoded → **no finding** (xss.rs L8–15, L406–432) | **YES** — payload runs in the sidecar's real JS engine; a global sink hook / callback confirms execution = the paper's exact mechanism | Default **APPROXIMATED** (asserts injectability, not execution); Sidecar **FAITHFUL** to XVD |
| Injection into PM **and** ESM submissions | v3 wires evo-submitted forms into the detect harness (`Harness::inject`) so evo-reached fields get XVD payloads | Same, over DOM-submitted forms | FAITHFUL intent both paths |

**Verdict:** the default XSS realization is the honest black-box structural oracle already
shipped in v2 — **APPROXIMATED** vs the paper's execution oracle, which is the correct and
defensible claim (v2-ENGINE A6.1). The **FAITHFUL** execution XSS is exactly what the Tier-5
sidecar buys, and it slots onto the same marker/entry→exit machinery.

- **Table-stakes for v3:** evo/PM-discovered surface must **feed the existing v2 XSS detector**
  (PROJECT active req "Evo-discovered surface integrates with … v2 detection engine"). The
  detector itself already exists — v3 owns the *wiring + injecting XVD-style payloads at
  evo-submitted forms*, not a new XSS engine.
- **Deferable / opt-in:** execution-confirmed XSS (the faithful XVD) rides the opt-in sidecar;
  full live-DOM XSS taint beyond the sidecar's execution oracle is explicitly deferred (PROJECT
  Out-of-Scope).

### 3b. IDOR: paper IVD (triad test) vs our detector

**Paper IVD (§III-C2, §IV, L223–267):** builds a **sitemap** while crawling; classifies a
resource **public** if reachable from the lower-priv user's UI (a **replayer** re-walks each
edge as userB), **private** otherwise; then the **triad test** forges three requests to each
private resource as **userA (crawler), userB (replayer), userC (same privilege as userB)** and
decides disclosure via (1) **access-denied keyword sentences** (manually collected per app, 5
suffice; full list in the paper appendix) then (2) **response comparison**, using userC to
**subtract user-specific data** so only genuine object leakage remains.

| IVD facet | Default path (v2 `src/detect/idor.rs`) | Sidecar path | Fidelity |
|---|---|---|---|
| Cross-identity differential replay of the **same** object | **Present & central** — `Harness::replay_as` replays the verbatim request under **owner / anonymous / others**, each isolated (own client+jar+scope) (idor.rs L1–32) | Same replay engine (identity is an HTTP/session property, not a DOM one) | FAITHFUL — the core decision procedure maps 1:1 (owner≈userA, other≈userB) |
| Public/private classification | **APPROX** — the **anonymous distinctness precondition** (owner vs anon "essentially same" ⇒ public ⇒ skip; idor.rs L22–24) is the black-box analogue of "reachable from lower-priv UI ⇒ public"; candidate objects come from v2's `{id}`-normalized surface, not a replayer walking sitemap edges | Sidecar could re-walk UI edges as another identity (closer to the paper's replayer) | APPROXIMATED — surface-derived, not edge-replay-derived |
| Subtract user-specific data (the **userC** third identity) | **APPROX** — no true userC; `idor::normalize` strips UUIDs/epochs/CSRF nonces and `similarity()` uses Jaccard ≥ 0.85 (Firm ≥ 0.98) to tolerate user-specific noise (idor.rs L49–52, L267–306) | Same normalization; a real third identity could be added | APPROXIMATED — heuristic normalization stands in for userC |
| Access-denied recognition | **APPROX** — status `401/403` + body divergence from owner (idor.rs L25–27), not per-app manually-curated "access-denied sentences" | Same | APPROXIMATED — more general, less app-tuned |
| Read-only safety | **Present** — GET-only default; non-GET denied by the harness method gate unless `--allow-destructive` (idor.rs L29–32) | Same | FAITHFUL to a *safer* posture than the paper (which forges POSTs freely) |

**Verdict:** v2's cross-identity replay is a **faithful realization of the triad's core
decision procedure** (owner vs other, similarity-normalized) and an **APPROXIMATED** realization
of the surrounding sitemap-classification + true-userC machinery. The gaps (a genuine
same-privilege userC; replayer-based public/private edge classification) are enhancements, not
prerequisites — and **cross-object IDOR is explicitly deferred** (PROJECT Out-of-Scope).

- **Table-stakes for v3:** evo/PM-discovered endpoints (esp. JS/AJAX-only `DiscoveredEndpoint`s
  the paper's L540 GitLab `autocomplete/users.json` bug typifies) must **feed the existing v2
  IDOR detector**. Again v3 owns the *wiring*, not a new IDOR engine.
- **Deferable:** a real third identity (userC) to sharpen user-specific-data subtraction;
  replayer-style UI-reachability classification; per-app access-denied sentence tuning.

---

## 4. Table-Stakes vs Differentiators vs Anti-Features (v3.0, given the constraints)

**Table-stakes (the milestone is not v3 without these):**
- ESM genetic search over interaction **sequences** — genes (element+action), crossover,
  mutation, random combination, fitness-guided selection (paper §III-B; PROJECT active req).
- **Black-box fitness** with the §2c proxy rewards (no target instrumentation, ever).
- **Dependency tracking + enforcement + gene elimination** — the paper's #1 coverage lever
  (§V-D ablation) and cheapest big win; gene elimination is fully faithful even in the default
  path.
- Evo/PM-discovered surface **flows into the v1 frontier + the v2 XSS/IDOR detectors**
  (integration, not new detectors).
- **Deterministic/seeded** stochastic search; **default build stays one static musl binary**
  (the sidecar is never linked in / never required).

**Differentiators (cheap, high-value, worth taking):**
- **Faithful DOM-interaction search + execution-confirmed XSS via the opt-in Tier-5 sidecar** —
  the only faithful path to the paper's headline mechanism, gated so the default stays
  self-contained. This is the product's "reach the surface others can't."
- **Honest fidelity labelling in output** — findings/telemetry say "inferred submission" /
  "structural (not execution) XSS" so results are trustworthy; most scanners overclaim.
- **Reuse of the v2 send-monopoly harness** (`scope→destructive→budget→rate→auth`, v2-ENGINE
  A2/A5) for *every* evo-driven request — safety-by-construction for a now-far-more-active tool.

**Anti-features (explicitly NOT this milestone — building them breaks a constraint or the
deployability guarantee):**
- **Reading the target DB/binlog** for the form-submit reward, or **Xdebug/Coverband coverage
  fitness** — grey-box, PROJECT Out-of-Scope. (Optional lab/CI grey-box mode is a *later*
  milestone, and even then must be additive, never default.)
- **Kafka / external durable queue** (POC used it; we use an in-process frontier — single-binary
  constraint). Resumable **redb frontier** is deferred.
- **A browser in the default build** (headless Chrome / TestCafe-equivalent linked in) — breaks
  single-static-musl; the sidecar is out-of-process and opt-in only.
- **WAF-evasion / sanitizer-bypass payload evolution** — the paper itself scopes this out
  ("EvoCrawl … not [to] generate inputs that successfully pass sanitizer checks," §VIII-C
  L560–562); noisy against prod, scope creep.
- **Cross-object IDOR, full live-DOM XSS taint beyond the sidecar oracle** — PROJECT
  Out-of-Scope.

---

## 5. FAITHFUL vs APPROXIMATED — the honest one-line ledger (for requirement wording)

**FAITHFUL in the default path** (write these as "implements the paper's X"):
- GA data model (gene/chromosome/population), crossover, mutation, random combination.
- Dependency **enforcement** (the mutation op) and **gene elimination** (navigation-pruning).
- Input-value heuristics (`value`/`placeholder`/URL/email keyword) with unique per-input tags.
- The `R_fill` reward (filled inputs + uploads = client-side counts).
- IDOR **cross-identity differential-replay decision procedure** (owner vs other + normalized
  similarity), read-only by default.
- PM↔ESM URL exchange / frontier interplay.

**APPROXIMATED in the default path** (write these as "black-box proxy for the paper's X — not
the paper's grey-box/browser signal"):
- Form-submission reward (`R_submit`, inferred from response, **not** DB-confirmed) — the
  dominant reward and the **biggest honest gap**.
- Triggered-JS-events reward & invisible-element penalty (QuickJS/reachability proxies).
- Dependency **tracking input** (reveal-map from QuickJS side-effects, not a real DOM mutation
  stream).
- Coverage/state exploration signal (`R_surface` + `R_state` proxies for banned line coverage).
- IDOR public/private classification (surface-derived, no replayer) and user-specific-data
  subtraction (normalization, no true userC).
- XSS oracle (structural re-parse = injectability, **not** execution) in the default path.
- Seed-queue durability (in-process, non-persistent; Kafka intentionally dropped).

**FAITHFUL only when the opt-in Tier-5 sidecar is present:** real DOM events (w4), true
visibility (w5), real MutationObserver dependency tracking, and **execution-confirmed XSS
(the paper's XVD)**.

**N-A / out of scope this milestone:** DB-binlog form-submit reward, Xdebug/Coverband coverage
fitness, cross-object IDOR, redb resumable frontier, non-Linux targets.

---

## 6. Open Questions / Unknowns

1. **`R_submit` precision (HIGH-priority unknown).** How well does "POST→3xx / success-indicator
   / created-surface" track *actual* persistence across real apps? The paper's whole edge is the
   form-submit reward; if our proxy is noisy, the GA may optimize toward the wrong signal. Needs
   an empirical calibration on 2–3 apps at plan/verify time (against a *manually observed* ground
   truth, since we can't read the DB). **Unknown until measured.**
2. **Default-path gene alphabet coverage.** Without a renderer, how much of the paper's benefit
   survives on HTTP+QuickJS genes alone? The paper's biggest wins (HotCRP, Kanboard, Opencart)
   hinge on JS-event ordering to reveal fields (§V-B/C). **Likely a real ceiling on the default
   path; the sidecar is where fidelity is recovered.** Magnitude unknown without a bake-off.
3. **Reveal-map fidelity from QuickJS.** Can Tier-4 side-effects yield a dependency map good
   enough to matter, or does dependency tracking effectively require the sidecar? The paper's
   nodt ablation says dependency tracking is the main lever — so a weak default reveal-map may
   erode the default path's value. **Unknown; test with the nodt-style ablation.**
4. **Exact weight vector.** Paper Table I (40/20/20/15/−2) vs POC code (form=80/insert=20)
   disagree; paper calls them tunable. Do our *proxy* rewards want the same ratios? **Treat as
   seeded config; tune empirically (paper §VII agrees).**
5. **Sidecar engine choice** (WPE-WebKit/JSC vs Servo vs CDP) is an open design-fork (PROJECT
   Key Decisions) — affects how faithfully w4/w5/execution-XSS land. Out of scope for METHOD;
   flagged for the STACK/ARCH dimensions.
6. **State-novelty dedup tuning.** Shingling/simhash threshold for `R_state` reuses `idor::
   normalize`, but the paper itself lists "seed selection / near-duplicate pages" as an open
   limitation (§VII, L504–514). Same risk here; needs a dedup threshold sweep.

---

## 7. Recommendations for Requirements & Roadmap

1. **Write the fitness requirement in terms of the §2c proxy shortlist, not Table I literally.**
   State plainly that `R_submit` is *inferred* (black-box), name the other four rewards, and put
   the weight vector behind seeded config. This keeps requirements honest and un-falsifiable by a
   reviewer who knows the DB signal is banned.
2. **Make "faithful vs approximated" a first-class output/telemetry contract**, not a footnote:
   every evo run and every finding must self-label its fidelity (e.g. `submission: inferred`,
   `xss: structural`). Add a verifiable acceptance criterion for it.
3. **Sequence the roadmap default-first:** (a) GA core + gene model + crossover/mutation/random
   (all FAITHFUL, no substrate risk, seeded); (b) dependency tracking + **gene elimination**
   (highest coverage/effort ratio; elimination is faithful even default); (c) black-box fitness
   proxies + `R_submit` calibration (highest *risk* — schedule the empirical check early); (d)
   evo-surface → v2 XSS/IDOR wiring (integration req); (e) opt-in Tier-5 sidecar for the faithful
   DOM search + execution XSS (the differentiator, isolated so it can slip without blocking the
   default milestone).
4. **Bake in an EvoCrawl-nodt-style ablation** as a verification tool (paper §V-D): run with
   dependency tracking on/off on ≥1 app to prove the mechanism earns its keep — mirrors the
   paper's own validation and gives an honest, seeded, network-free-adjacent metric.
5. **Route every evo-driven request through the existing v2 `Harness` send-monopoly.** Make "no
   `reqwest`/`.send()` outside the harness" a review rule for the new evo module exactly as v2
   does for detectors (v2-ENGINE A2; xss.rs/idor.rs send-monopoly docs) — an active *evolutionary*
   scanner amplifies request volume far more than v2, so the budget/rate/scope/destructive gates
   are more load-bearing, not less.
6. **Do not promise the paper's headline numbers** (59% coverage, 5× form submission). Those are
   grey-box-measured against instrumented targets over 24h. v3's honest claim is "paper-grounded
   evolutionary sequence search with black-box proxy fitness," with the sidecar as the faithful
   upper bound.

---

### External sources (verified this session)
- [1] Eriksson, Pellegrino, Sabelfeld, *Black Widow: Blackbox Data-driven Web Scanning*, IEEE
  S&P 2021 — three pillars incl. **inter-state dependency tracking**; blackbox, no target
  instrumentation. https://www.cse.chalmers.se/research/group/security/black-widow/ ,
  https://trouge.net/papers/blackwidow_sp2021.pdf (HIGH).
- [3] Doupé, Cavedon, Kruegel, Vigna, *Enemy of the State: A State-Aware Black-Box Web
  Vulnerability Scanner*, USENIX Security 2012 — **infers the app state machine from observed
  responses**; state change ≡ response-model change (the black-box state-transition proxy).
  https://www.usenix.org/system/files/conference/usenixsecurity12/sec12-final225.pdf (HIGH).
- webfuzz [27] (ESORICS 2021), BackREST [28] (arXiv 2021), Witcher [29] (IEEE S&P 2023) — all
  **grey-box / coverage-instrumented**, per the paper's own related-work characterization
  (§VIII-B, L558) → out of scope as fitness sources; borrow only their black-box front-ends.
