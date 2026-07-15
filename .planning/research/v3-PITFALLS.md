---
author: V3PitfallsResearch (task subagent)
responsible: architect
kind: research-candidate
milestone: v3.0 — Evolutionary Crawl (paper-grounded, coverage-feedback exploration)
status: draft-for-synthesis
grounding: HIGH on paper + v2 source (cited by §/file:symbol; crate versions verified against
  this repo's Cargo.lock on 2026-07-15); MEDIUM on the proposed v3 phase model (a proposal to
  reconcile with ROADMAP, exactly as v2-STACK/v2-ENGINE did).
scope: the LANDMINES of adding evolutionary/coverage-feedback search to a black-box,
  single-static-musl crawler+scanner. For each pitfall: symptom → cause → prevention → owning phase.
non-goals: ESM algorithm design (see v3-METHOD), module wiring/sidecar protocol (see v3-ARCH),
  crate selection (see v3-STACK). This file is the risk register only.
sources:
  - The paper — `.planning/reference/paper/2025-366-paper.pdf`
    · §II Motivation (n^(events) search-space blowup, the n^11 example)
    · §III-B Evolutionary Search (fitness Table I; §III-B2 dependency tracking; §III-B3 gene
      elimination; §III-B4 fitness function — DB-binlog form-submission reward)
    · §IV Implementation (TestCafe+rrweb+Kafka; ESM/PM separate processes w/ distinct cookie
      sessions; Opencart/phpBB token-in-URL handling)
    · §V-A Experiment Setup ("we ran EvoCrawl 5 times because of the randomness of the
      evolutionary algorithm"; reset app before every session)
    · §VII LIMITATIONS (Parameter Tuning; Seed Selection / URL redundancy)
  - POC — `.planning/reference/evocrawl-poc/LANDMINES.md` (esp. #34 3-char false-positive token,
    #24 fixed-sleep readiness, #28 FIFO-not-priority queue, #35 non-randomized payload) and
    `STACK.md` (grey-box coverage/binlog instrumentation is off-repo & core to fitness).
  - Product — `.planning/PROJECT.md` (Product Constraints locked; Key Decisions; Out of Scope).
  - v2 source (reuse substrate) — `src/detect/harness.rs` (send-monopoly; gates
    scope→method→destructive→budget→rate; `ScanConfig{allow_destructive,budget:Arc<AtomicUsize>,
    budget_max}`; `DESTRUCTIVE_METHODS`; F13-01 `MAX_INJECTION_BODY_BYTES`), `src/detect/idor.rs`
    (`similarity()`/`normalize()` nonce+epoch stripping, threshold, anonymous public guard),
    `src/detect/mod.rs` (frozen surface, `run_scan`), `src/destructive.rs::is_destructive` (SEC-04).
  - Cargo.lock (this repo) — `rand 0.8.7` + `rand_chacha 0.3.1` (deterministic ChaCha PRNG),
    `getrandom 0.2.17`, all already linked → seeded RNG needs NO new dep.
---

# EvoCrawl v3.0 — Pitfalls of Evolutionary / Coverage-Feedback Search (research candidate)

> **Headline verdict.** The v3 risk surface is dominated by **three collisions**, not by novel
> algorithm bugs. (1) A *stochastic* GA collides with v1/v2's **deterministic, network-free test
> suite** — solvable only if a single seeded ChaCha PRNG is threaded everywhere *and* generation
> boundaries are made order-independent of tokio's nondeterministic task scheduling. (2) The paper's
> **#1 fitness reward — "successful form submission" (w1=40, Table I)** — is exactly what **SEC-04
> forbids** for destructive forms; the reward signal and the safety guard point in opposite
> directions and must be reconciled by construction, not by hope. (3) The **opt-in Tier-5 browser
> sidecar** is the only component that can silently break the single-static-musl invariant, so it
> MUST be quarantined behind a feature gate / separate process and defended by an **ldd-clean CI
> gate**. Everything else (search-space blowup, fitness noise, seed redundancy, false-dependency
> inference, token-in-URL sessions, weight brittleness) is a *known* trap the paper itself names in
> §II/§IV/§VII, and each has a concrete, black-box-compatible prevention that reuses the v2
> send-monopoly harness. **No pitfall here requires target instrumentation to avoid** — that would
> reintroduce the grey-box coupling PROJECT explicitly rules out of scope.

---

## Guiding constraints (recap — these are what the pitfalls threaten)

- **Single static `x86_64-unknown-linux-musl` binary, rustls, no new C dep in the DEFAULT build.**
  Evo search runs in the default path over **HTTP-form + Tier-4 bounded-QuickJS** interaction
  sequences (no browser). (PROJECT "Product Constraints".)
- **Opt-in Tier-5 browser sidecar** (out-of-process) unlocks the paper's faithful DOM search; it MUST
  NOT be linked into or required by the default binary. (PROJECT Key Decisions, v3.0 row.)
- **Black-box fitness ONLY.** The paper's dominant reward (form submission via **MySQL binlog**,
  §III-B4) and its headline metric (**Xdebug/Coverband coverage**, §V-A) are grey-box and **OUT OF
  SCOPE** (PROJECT "Out of Scope for v3.0"). We approximate with response status/redirect/new-content,
  newly-discovered endpoints/params, state transitions, and response-novelty. The sidecar is *our*
  client-side instrumentation (allowed), never the target's.
- **Determinism preserved.** v1/v2 have a deterministic, network-free test suite; the stochastic evo
  search MUST support seeded, reproducible runs. (PROJECT active requirements; task brief.)
- **Send monopoly holds.** ALL egress funnels through `src/detect/harness.rs`, which enforces
  scope/method/destructive/budget/rate. Evo-driven requests reuse these gates verbatim.

**Proposed v3 phase model** (owning-phase labels below reference it; reconcile with ROADMAP —
P0 is the fixed cross-cutting gate, matching how v2 fixed P1=security review):
- **P0 — Determinism & reproducibility substrate** (seeded RNG plumbing + deterministic scheduling +
  the stochastic-engine test strategy). *Cross-cutting; gates every stochastic phase.*
- **P1 — ESM core** (gene model, sequence generation: crossover / mutation / random-combination,
  fitness-guided selection).
- **P2 — Black-box fitness proxies + dependency tracking + gene elimination + evo budget.**
- **P3 — Page-Collection interplay** (evo surface → v1 frontier + v2 XSS/IDOR detectors) + safety
  wiring of evo requests through the harness.
- **P4 — Opt-in Tier-5 browser sidecar** (out-of-process) + the ldd-clean CI invariant gate.

---

## 1. Determinism vs. stochastic search  *(the single-binary test-suite collision)*

| | |
|---|---|
| **Symptom** | Two runs with "the same" inputs produce different populations, different discovered surface, different findings; a v3 unit/integration test is flaky and cannot assert an expected outcome; a reported bug cannot be reproduced. |
| **Why it happens** | (a) A GA is intrinsically random — the paper ran EvoCrawl **5× per app precisely "because of the randomness of the evolutionary algorithm"** (§V-A). (b) `rand::thread_rng()` / OS entropy is unseeded. (c) **Even with a seeded PRNG**, async concurrency reintroduces nondeterminism: if selection/crossover consumes candidates in *network-response-arrival* order (tokio task completion is not deterministic), the seeded draws land on a different candidate set each run. (d) Iteration over `HashMap`/`HashSet` (Rust randomizes hash seeds) reorders genes/seeds. |
| **Prevention** | **(1) One seeded PRNG, threaded everywhere.** Use `rand 0.8.7` + `rand_chacha 0.3.1`'s `StdRng`/`ChaCha20Rng` (**both already in Cargo.lock — zero new dep, musl-clean**); a `ChaCha` stream is fully reproducible from a `u64`/`[u8;32]` seed. Seed from a `--seed` CLI flag (default: derive+log a random seed via `getrandom 0.2.17` so every run is *replayable after the fact*). **Ban `thread_rng()` in evo code** (enforce with a review rule / SMTC text spec, mirroring v2's send-monopoly discipline). **(2) Deterministic generation boundary.** Make the GA barrier-synchronous: evaluate a whole generation's sequences, *collect* all results, **sort the result set by a stable key (e.g. sequence hash) BEFORE any RNG draw**, then apply seeded selection/crossover/mutation. This decouples evolution from tokio arrival order — concurrency stays for throughput, determinism comes from the sorted barrier. **(3) Deterministic tie-breaking.** Equal-fitness sequences MUST order by a stable secondary key (sequence hash, then insertion index), never by hash-map iteration. Avoid `HashMap`/`HashSet` on the GA hot path or wrap in `BTreeMap`/sort-on-read. **(4) Test strategy for a stochastic engine (network-free, per v1/v2):** unit-test the *deterministic* pieces directly — crossover/mutation/gene-elimination/fitness-scoring are **pure functions of (population, seed)** → seed a fixed RNG, assert the exact child sequences and scores (this is how `idor.rs` already unit-tests `similarity()` with literal asserts). For the end-to-end loop, assert **seed-reproducibility as the invariant** ("same seed + same canned `ProbeResult` fixtures ⇒ byte-identical population trace"), not a specific biological outcome. Feed the harness canned responses (no network), exactly as v2 tests do. |
| **Owning phase** | **P0** (RNG plumbing + deterministic barrier + tie-break policy + the stochastic-engine test harness). Every later phase inherits `--seed` and the sorted-barrier contract. |

> **Honesty note for the sidecar:** a real browser (Tier-5) is inherently nondeterministic (timing,
> network, engine internals). Seeded determinism is a **hard guarantee for the default Tier-4 path
> only**; the sidecar path is *best-effort* reproducible. State this in docs rather than promising
> what the substrate can't deliver. (Owner: P0 states the boundary; P4 honors it.)

---

## 2. Search-space explosion  *(n^(events) growth)*

| | |
|---|---|
| **Symptom** | The evo run never converges on a page; a page with a handful of interactive elements consumes the whole time budget; memory grows unbounded holding candidate sequences; the run does far fewer pages than a plain crawl. |
| **Why it happens** | The sequence space grows **exponentially with the number of web elements**: the paper's own example is "10 JavaScript events and 1 HTML form ⇒ a search space of **n^11** for sequences of n interactions" (§II). BlackWidow/Enemy-of-the-State avoid the search by brute-force filling every field; EvoCrawl instead *searches subsets*, which is finer-grained but **larger** unless bounded (§I, §III intro). |
| **Prevention** | The paper bounds it with **two innovations we must port faithfully** plus **one budget we already own**: **(a) Dependency tracking (§III-B2)** — infer that element E becomes visible only after gene G triggers it, and *enforce* that ordering in mutation so impossible sequences are never generated. **(b) Gene elimination (§III-B3)** — a gene that navigates away from the page is *removed from the search space entirely* (it and every sequence containing it are dropped), because navigation resets the page's JS state. **(c) Fixed structural caps** — the paper fixes sequence length and generation count for all benchmarks (§V-A); expose them as seeded, config-bounded knobs (`--evo-generations`, `--evo-seq-len`, `--evo-population`). **(d) Bound the whole campaign with the v2 evo budget.** Reuse `ScanConfig.budget: Arc<AtomicUsize>` + `budget_max` (`harness.rs`): the harness already stops cleanly with `HarnessError::BudgetExhausted` (Gate 4, `fetch_update` atomic) when the injection budget hits zero. Every evo-issued request decrements the **same** counter as v2 injection — so `params × payloads × identities × sequences × generations` cannot blow past the operator's ceiling. **Interaction with `ScanConfig.budget`:** the evo loop must treat `BudgetExhausted` as a *graceful generation-abort* (flush the best-so-far population + partial findings), matching v2's "always flush" contract — NOT a panic. Recommend a **separate `--evo-max-requests` sub-ceiling** carved from the global budget so a runaway evo phase can't starve the deterministic v2 injection phase. |
| **Owning phase** | **P2** (dependency tracking + gene elimination + evo budget wiring). Structural caps land in **P1** (ESM core). |

> **POC caution (LANDMINE #28):** the reference "PriorityQueue" wasn't one — `_siftUp()` was
> commented out so it degraded to FIFO. If we schedule seeds/sequences by fitness, the priority
> structure must actually maintain its invariant (and be unit-tested), or the search-space bound
> silently reverts to insertion-order breadth-first.

---

## 3. Black-box fitness noise / false submission signals

| | |
|---|---|
| **Symptom** | The GA converges on sequences that *look* successful but aren't; fitness rewards junk; the population fills with sequences that hammer a form that never actually submitted; response-novelty reward fires on every request so nothing is distinguishable; two runs disagree on which sequences are "good." |
| **Why it happens** | The paper's dominant reward — **"A successful form submission is determined by inspecting the server-side web application's database … the input text contains a unique tainted value [queried] in the database" (§III-B4, w1=40 in Table I)** — is **grey-box (MySQL binlog)** and is **OUT OF SCOPE** (PROJECT). We must *approximate* "form submitted" from the HTTP response alone, which is intrinsically ambiguous: a 200 with the form re-rendered (validation error) looks like a 200 with a success page; a redirect may or may not mean success; dynamic content (CSRF tokens, timestamps, session nonces) makes naive response-diffing report spurious novelty on **every** request. A false reward is worse than no reward — it *actively misdirects* the GA's selection. |
| **Prevention** | **(1) Canary echo, not DB query.** We already place a unique per-input marker (v2 XSS canary discipline, `evoc<rand>`). Reuse it as the *submission witness*: if the exact tainted marker **reflects back** in the post-submit response (a "your entry was saved: …" echo, a listing that now contains it, a follow-up GET of the resource), that is a **positive, attributable** submission signal — the black-box analogue of the paper's binlog query. High-entropy markers kill the LANDMINE #34 failure mode (the POC matched **3-char tokens case-insensitively anywhere** in decoded binlog → `eho`/`eop` substrings inflated the reward; we require a full high-entropy token, not a substring). **(2) Redirect/status heuristics as *weak* signals, tiered.** Treat `3xx`-to-a-*different*-path, or a `2xx` whose body **no longer contains the form** (the field disappeared) as *tentative* submission evidence; treat `2xx` that **re-renders the same form with error text** as *failure*. Weight tentative signals **below** the canary-echo signal so they can't dominate. **(3) Response-diff baselines (reuse the v2 IDOR similarity logic verbatim).** `src/detect/idor.rs::similarity()`/`normalize()` already strips nonces/epochs/whitespace and reordering (its tests assert `csrf=xxx…`/`ts=…` noise normalizes to ≥0.98 similarity). Use the **same normalized similarity vs. the pre-submit baseline response**: "did the page *materially* change (score < threshold), ignoring nonce noise?" is a defensible, deterministic novelty/transition proxy — and it's the exact machinery v2 already ships and unit-tests, so no new fuzzy-hash / C dep. Novelty hashing MUST run over `normalize()`d bodies, or dynamic content poisons it. **(4) Distinct, honest reward tiers** in the fitness function: `canary-echoed-submission > new-endpoint-discovered > material-state-transition (similarity<τ) > filled-input/JS-event`, with the paper's `-w5` penalty for interacting with an **invisible element** (§III-B4) preserved (it's a pure client-side signal, black-box-safe). **(5) Never reward a gate-denied action** — see Pitfall 5. |
| **Owning phase** | **P2** (fitness proxies + baseline diffing). The marker/similarity primitives are *inherited* from v2 (P3 wires them in). |

---

## 4. Sidecar breaking the single-binary invariant

| | |
|---|---|
| **Symptom** | The "single static musl binary" quietly gains a dynamic dependency; `ldd target/x86_64-unknown-linux-musl/release/evocrawl` no longer prints "not a dynamic executable"; the binary won't run air-gapped/in a scratch container; a browser/CDP crate pulls OpenSSL/`*-sys`/libcurl into the default build; a user who never asked for Tier-5 now needs Chrome on PATH. |
| **Why it happens** | The paper's faithful method is **intrinsically browser + grey-box** — "built using a customized version of **TestCafe**" + injected **rrweb** + **Kafka** (§IV). Bringing DOM-interaction genes / MutationObserver dependency tracking / execution-based XSS into the product tempts linking a real browser engine (WPE/Servo) or a CDP/WebDriver client (`chromiumoxide`/`fantoccini`/`thirtyfour`) — every one of which breaks self-containment (v2-STACK already rejected them as "v3 Tier-5"). The danger is **silent default-build contamination**: a Cargo `[dependencies]` entry (not behind a feature) or a `default = ["sidecar"]` feature would link browser plumbing into the binary everyone ships. |
| **Prevention** | **(1) Hard isolation — the sidecar is a separate process, never linked into the default binary.** PROJECT locks this: "the default build stays single-static, the sidecar is the only component that breaks self-containment, and it is **never required**." Enforce with a **non-default Cargo feature** (e.g. `--features tier5-sidecar`, `default = []`) OR a **separate binary/crate** (`evocrawl-sidecar`) that the default binary discovers/spawns over IPC — the default `cargo build --target …-musl` must compile with **zero** sidecar code. **(2) Communicate over a process boundary**, not a linked API (stdin/stdout JSON or a local socket), so the browser engine's transitive graph (OpenSSL, GTK, system libs) can never enter the default link. **(3) ldd-clean CI gate (the load-bearing check).** Extend the existing v2 build gate: CI builds the **default** `--target x86_64-unknown-linux-musl` binary and asserts **`ldd` reports "not a dynamic executable"** (or `file` shows "statically linked"), AND `cargo tree -e no-dev --target x86_64-unknown-linux-musl` shows **no `openssl*` / `*native-tls` / libcurl `*-sys`** crate — with the sidecar feature OFF. Add a second job that builds *with* `--features tier5-sidecar` separately, so the sidecar is exercised but its deps are provably absent from the default artifact. This mirrors v2-STACK's proposed `cargo tree` gate, extended to prove the *feature-gated* boundary. **(4) Runtime fail-soft.** If `--use-sidecar` is passed but no sidecar binary/browser is present, the default binary **degrades to Tier-4 evo** with a clear log line — never hard-crashes and never silently pulls a runtime dep. |
| **Owning phase** | **P4** (sidecar isolation + the CI invariant gate). The gate itself should be added **early in P4 and run on every subsequent commit**, so contamination is caught the moment it's introduced, not at release. |

---

## 5. Safety under high-throughput evo  *(the reward-vs-guard collision)*

| | |
|---|---|
| **Symptom** | The GA, chasing the form-submission reward, fires a flood of POST/mutating requests; it auto-submits a destructive form (delete/purge/logout/settings-change) and damages or resets the target; multi-identity or re-login storms exhaust the target's sessions; scope escapes via a payload-derived or `Location` redirect; the target is DoS'd by sheer sequence volume. |
| **Why it happens** | **This is the core v3 safety tension.** The paper's fitness function **most strongly rewards successful form submission (w1=40, §III-B4/Table I)** and explicitly "places the submit buttons at the end of each sequence to increase the chances of successfully submitting" (§III-B1). So the GA is *engineered to maximize form submissions* — precisely the action **SEC-04 forbids** for destructive/state-changing forms, and the action that most amplifies request volume and side effects. A naive port would evolve toward exactly the behavior the guard is meant to stop. Volume compounds it: evo issues `sequences × generations × elements` requests, far more than a linear crawl. |
| **Prevention** | **(1) Reuse the send-monopoly — no evo code may build a client or call `.send()`.** Every evo request goes through `src/detect/harness.rs`, inheriting the full gate chain **scope → method → destructive → budget → rate** (harness doc-comment + `inject`/`replay_as`). Enforce the monopoly on the new evo module with the same rule/spec v2 uses (only `harness.rs` imports `reqwest`). **(2) Never auto-submit destructive forms (SEC-04) — and reconcile it with the reward.** `DESTRUCTIVE_METHODS = [POST,PUT,PATCH,DELETE]` are denied unless `allow_destructive` (harness Gate 2), and `destructive::is_destructive` blocks state-changing URLs even on GET (Gate 3). **Critical design rule:** a **gate-denied submission MUST be a distinct fitness outcome — neither rewarded (it didn't submit) nor penalized as an "invisible element" (§III-B4's `-w5`, which means wrong ordering).** Score it `0`/neutral so the GA simply stops evolving toward blocked forms instead of thrashing against them. This is the concrete resolution of the reward-vs-guard collision. **(3) Bounded volume.** The same `ScanConfig.budget`/`budget_max` atomic ceiling (Pitfall 2) caps total evo egress; the per-host GCRA `ratelimit::HostRateLimiter` (Gate 5) paces it at (or below) crawl rate — recommend a distinct `--evo-rate ≤ crawl-rate`. F13-01's `MAX_INJECTION_BODY_BYTES` (10 MiB cap) already bounds per-response allocation, so a hostile target can't OOM the evo loop via huge bodies. **(4) Bounded re-login / session reuse.** Multi-identity or long evo runs must reuse cached sessions and the v1 bounded re-login guard (AUTH-06) — never an unbounded relogin loop; stop on lockout markers. **(5) Scope holds on every hop.** Re-run `scope.in_scope` on the *final* URL and any redirect target (evo may surface an open-redirect param or a navigating gene); an off-scope hop is recorded, never followed. **(6) `--evo-dry-run`** that plans+counts the sequences a generation would issue and sends none, so an operator can size blast radius first (mirrors v2 `--scan-dry-run`). |
| **Owning phase** | **P3** (evo→harness wiring + the gate-denied-is-neutral fitness rule). The gates themselves are inherited from v2 (SEC-03/SEC-04, already shipped); P3 must prove evo requests can't bypass them, and P0's seeded/deterministic tests should include a "no destructive submit under evo" assertion. |

---

## 6. Paper-specific traps  *(named by the paper; easy to reproduce as bugs)*

The paper's §VII (Limitations) and §IV (Implementation) enumerate failure modes the authors hit.
Porting the method faithfully means porting these traps unless we prevent them.

| # | Trap (paper cite) | Symptom | Cause | Prevention | Owns |
|---|---|---|---|---|---|
| 6a | **Seed / URL redundancy** (§VII "Seed Selection") | Evo re-crawls pages it already processed; wasted budget; different runs explore different subsets. | Many distinct URLs map to the **same or highly similar page** (e.g. different sort orders); the paper "relies on page URLs as seeds," so redundancy is unavoidable with URL-only identity. The paper's own future fix is **"DOM comparison … instead of relying solely on page URLs."** | **Dedup seeds by normalized-content identity, not URL.** Reuse `idor.rs::similarity()`/`normalize()` (nonce/epoch/whitespace-insensitive): before enqueuing a seed, compare its (normalized) page fingerprint to visited pages; skip if ≥ threshold similar. Also reuse v1's `surface::canonical` endpoint template (query-param collapse) as a cheap first-pass URL dedup before the content check. This is the paper's proposed fix, built from primitives we already ship. | P2/P3 |
| 6b | **False dependency inference** (§III-B2) | ESM records "element B depends on gene A" when it doesn't; mutation then wrongly *forces* B after A, excluding valid orderings; some sequences never get generated. | Dependency tracking is a **heuristic** ("new element appeared after gene A ⇒ A reveals it"); page nondeterminism (async loads, animations) can make an *unrelated* element appear right after A. Paper says such false deps are "very rare" but real. | **Make it seed-deterministic + falsifiable + soft.** (1) With the P0 seeded PRNG and the deterministic generation barrier, "what appeared after gene A" is at least *reproducible*, so a false dep is debuggable, not Heisenbug. (2) Treat inferred deps as **soft constraints with confirmation**: require the element to appear after gene A across ≥2 observations before enforcing, or decay a dep that later appears without A. (3) Never let a false dep *permanently* exclude a gene — pair with gene-elimination carefully so a wrongly-ordered gene isn't also eliminated. | P2 |
| 6c | **Token-in-URL session handling** (§IV, Opencart/phpBB) | Seeds exchanged between crawl frontier and evo carry a stale session token; requests fail auth or hit the wrong session; some seeds are simply invalid. | Apps like **Opencart/phpBB embed per-session tokens *in* page URLs** that must match cookie values. The paper auto-detects **persistent** token names (by diffing post-login redirect query strings) and rewrites them per module — but **"tokens that appear in only some URLs cannot be identified … leading to the exchange of invalid seeds"** (it "slows down EvoCrawl but does not break" it). | **Reuse the v1/v2 origin-scoped session substrate; strip/parameterize tokens at the seed boundary.** v2 already isolates each identity's cookies via `OriginScopedJar` (harness `Identity`). For token-in-URL apps: (1) detect persistent token params via the same post-login redirect-diff heuristic, (2) treat the token as a **non-identity URL parameter** normalized out of the seed key (so `?token=A` and `?token=B` dedup to one seed — reuses the 6a normalization), and (3) let the harness's per-identity auth/cookie attach the *current* token rather than trusting the seed's. Accept the paper's residual limitation (non-persistent tokens) as a **known, logged** slowdown, not a correctness bug — and never let an invalid-token seed escape scope or spin forever (bound retries). | P3 |
| 6d | **Parameter-tuning brittleness** (§VII "Parameter Tuning") | Fitness weights that work on one app misrank sequences on another; results swing with hand-tuned constants; not reproducible across targets. | The fitness weights (Table I: **w1=40 submissions, w2=20 filled inputs, w3=20 uploads, w4=15 JS events, w5=−2 invisible**) are **manually set and fixed for all benchmarks**; the paper concedes they "require manual parameter adjustments" and did **not** fine-tune per app, flagging auto-tuning as future work. Our black-box proxies *replace* the binlog-based w1 signal, so the paper's exact weights don't even transfer directly. | **Make weights explicit, defaulted, seed-logged config — never hidden constants.** (1) Expose all weights via config (TOML/CLI) with the paper's values as documented defaults, adapted for the black-box reward tiers of Pitfall 3 (canary-echo replaces binlog for w1). (2) **Log the exact weight vector + seed in the run header** so any result is reproducible and the weights are auditable (avoids the POC's "constants scattered in code" anti-pattern, LANDMINE #38). (3) Unit-test fitness scoring as a **pure function of (objectives, weights)** with literal asserts (like `idor.rs` tests), so a weight change's effect is visible and deterministic. (4) Do **not** attempt auto-tuning this milestone (paper defers it; PROJECT keeps v3 black-box-proxy only) — just make the manual knobs honest and reproducible. | P2 |

> **Extra POC traps worth carrying forward** (from `LANDMINES.md`, not the paper): **#24 fixed-sleep
> "readiness"** — the POC did `sleep 1m` between starting sub-processes and hoped state was ready;
> our evo↔frontier↔sidecar handoffs MUST use explicit readiness signals, not timers. **#35
> non-randomized payload** — the POC's XSS payload was a hardcoded constant; our evo markers/canaries
> MUST be high-entropy (already the v2 discipline). **#2/STACK grey-box coverage instrumentation was
> off-repo and likely dead** — a standing reminder that coverage-as-fitness is a reproducibility trap;
> our black-box novelty proxy avoids depending on any external, unpinned instrumentation.

---

## Open questions / unknowns

1. **Deterministic barrier vs. throughput.** The sorted-generation barrier (Pitfall 1) trades some
   concurrency for reproducibility. Is a per-generation barrier acceptable throughput-wise on large
   pages, or do we need a *bounded-async* scheme that's still seed-reproducible? **Unknown** until the
   ESM core exists (P1) — flag for a P1 spike. *(MEDIUM confidence this is a real tension.)*
2. **Black-box "form submitted" precision.** How often does canary-echo miss a genuine submission
   (write-only forms whose result never reflects in any reachable response)? The paper sidesteps this
   with the binlog; we can't measure our false-negative rate without a labelled target. **Unknown** —
   recommend an internal deterministic fixture app in the test suite to characterize it. *(MEDIUM.)*
3. **Sidecar determinism boundary.** Exactly which evo outcomes become non-reproducible once Tier-5 is
   engaged (DOM timing, MutationObserver races)? Needs empirical scoping in P4; document the boundary
   rather than over-promising. *(LOW — depends on unbuilt sidecar.)*
4. **Weight transfer under black-box proxies.** The paper's weights were tuned against a binlog w1;
   with canary-echo replacing it, are the *relative* weights still sane? No ground truth without
   running against instrumented apps (which is out of scope). Treat defaults as a starting point, not
   validated. *(MEDIUM.)*
5. **Evo budget vs. v2 injection budget arbitration.** Should evo and v2 detection share one
   `budget_max` or hold separate sub-ceilings? Leaning separate (Pitfall 2), but the split policy is a
   ROADMAP/plan decision. *(MEDIUM.)*

## Recommendations for requirements & roadmap

- **Make P0 (determinism substrate) a fixed gate**, the v3 analogue of v2's "P1 security review gates
  everything." Seeded RNG plumbing, the sorted-generation barrier, deterministic tie-breaking, and the
  stochastic-engine test strategy MUST land **before** any stochastic phase ships — otherwise every
  later phase's tests are flaky and the "reproducible runs" requirement is unmet. Add an explicit
  requirement: *"Given `--seed S` and canned responses, the population trace is byte-identical across
  runs."*
- **Add an explicit `SEC` requirement for evo egress**: *"Evo-driven requests route exclusively
  through the `harness.rs` send monopoly; a gate-denied (destructive/out-of-scope/budget-exhausted)
  submission is scored neutral, never rewarded and never penalized as mis-ordering."* This encodes the
  Pitfall-5 reconciliation as a testable contract.
- **Elevate the ldd-clean invariant to a CI requirement with a feature-gated twist**: default-build
  artifact proven statically linked + `*-sys`/OpenSSL-free **with the sidecar feature OFF**, plus a
  separate sidecar build job. Run it on every commit from the start of P4.
- **Budget everything through the existing `ScanConfig.budget`** rather than inventing a parallel evo
  limiter; add `--evo-max-requests`/`--evo-rate`/`--evo-generations`/`--evo-seq-len`/`--seed`/
  `--evo-dry-run` and **log the full config + seed in the run header** (reproducibility + weight
  auditability in one move).
- **Adopt the paper's fitness weights as documented, config-overridable defaults**, explicitly noting
  they are *un-validated under black-box proxies* and that auto-tuning is deferred (matches §VII +
  PROJECT Out-of-Scope). No hidden constants.
- **Reuse, don't rebuild:** seed/response dedup and state-transition novelty ride on
  `idor.rs::similarity()`/`normalize()` and `surface::canonical`; the submission witness rides on the
  v2 canary discipline; safety rides on the shipped v2 gates. v3's genuinely-new code is the ESM
  (genes/sequences/GA), dependency tracking, gene elimination, fitness scoring, and the sidecar — the
  risk register above shows the safety/determinism/single-binary properties are **inherited**, not
  re-derived, if we keep the send monopoly and the seeded barrier inviolable.
