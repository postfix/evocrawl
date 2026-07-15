---
author: V3StackResearch (librarian/anvil-researcher subagent)
responsible: architect
kind: research-candidate
milestone: v3.0 — Evolutionary Crawl (paper-grounded, hybrid substrate)
status: draft-for-synthesis
grounding: HIGH for crate versions/deps (verified against index.crates.io sparse index, docs.rs
  rustdoc, and lib.rs on 2026-07-15) AND the repo's own Cargo.lock/Cargo.toml; paper method cited
  by section from .planning/reference/paper/2025-366-paper.pdf; harness facts cited to src/detect/harness.rs.
scope: (1) evolutionary/genetic loop crate-vs-hand-rolled + determinism; (2) opt-in Tier-5 browser
  sidecar driver options + isolation from the default static binary; (3) black-box fitness extraction
  from the existing reqwest/response path; (4) single-static-musl invariant audit.
non-goals: ESM algorithm design internals (see v3-METHOD / v3-ENGINE candidates), pitfalls/target-safety
  (see v3-PITFALLS), sidecar protocol/architecture internals (see v3-ARCH). This file is stack + toolchain only.
sources:
  - Paper §III (Design): III.A Page Collection, III.B ESM (genes/crossover/mutation/gene-elimination/
    fitness Table I), §IV Implementation (TestCafe/rrweb/Kafka/MySQL-binlog) — 2025-366-paper.pdf
  - Cargo.toml / Cargo.lock / rust-toolchain.toml (this repo; toolchain 1.96.0, edition 2024)
  - src/detect/harness.rs (the send monopoly; HarnessResult/inject/replay/observe)
  - .planning/PROJECT.md (Product Constraints + Key Decisions, esp. hybrid-substrate resolution)
  - index.crates.io sparse index (every version + dep list below); docs.rs rustdoc; lib.rs release history
  - Prior-art the v2 files established (v2-STACK.md reuse-first rule, v2-ENGINE.md harness contract)
---

# EvoCrawl v3.0 — Evolutionary-Crawl Stack + Toolchain (research candidate)

> **Headline verdict.** v3.0's *default* build needs **zero new crates**. The evolutionary loop is a
> **hand-rolled GA over primitives already in `Cargo.lock`** — `rand` **0.9.5** and `rand_chacha`
> **0.9.0** are *already linked transitively* (verified in the lockfile), so seeded/reproducible
> search costs nothing in dependency surface, compile time, binary size, or C/OpenSSL risk. No
> off-the-shelf GA crate (`genevo`/`oxigen`/`radiate`) fits the paper's **non-standard** ESM
> (explore-many-not-one, element+action genes, concatenation crossover, dependency-ordered mutation,
> gene elimination); all three are either stale or a paradigm/version mismatch. **Black-box fitness**
> is read from the **existing `reqwest` (rustls) response** the send-monopoly harness already issues —
> the only change is a small struct extension to `HarnessResult` to *retain* response headers +
> final status/URL it currently discards (no new HTTP client, no new TLS). The **single genuinely new
> dependency surface is the opt-in Tier-5 browser sidecar** — and it is isolated **by construction**
> as a **separate binary / never-default cargo target**, so the default
> `x86_64-unknown-linux-musl` static binary's graph is untouched. **Recommended driver:
> `chromiumoxide` 0.9.1 (CDP over `ws://localhost`, rustls-only, no TLS needed on the CDP hop) in a
> standalone sidecar binary speaking JSON-over-stdio to the core.** The default single-static-binary
> invariant holds.

---

## Guiding constraints (recap, from PROJECT.md "Product Constraints" + "Key Decisions" + task brief)

Rust + tokio · **DEFAULT** = ONE static `x86_64-unknown-linux-musl` binary · **rustls (ring), never
OpenSSL / native-tls / C-TLS in the default build** · evolutionary search in the default path runs over
**HTTP-form + Tier-4 bounded-QuickJS interaction sequences (no browser)** · **black-box fitness only**
(no target instrumentation; the paper's MySQL-binlog form-submission reward and Xdebug/Coverband
coverage metric are grey-box and OUT OF SCOPE — approximated by black-box proxies) · **determinism
preserved** (v1/v2 have a network-free deterministic suite; the stochastic evo search MUST be seedable
and reproducible) · **all egress still funnels through `src/detect/harness.rs` (the send monopoly)** —
evo-driven requests inherit its scope/method/destructive/budget/rate gates by construction · **Tier-5
browser sidecar is opt-in, out-of-process, and never linked into or required by the default binary**
(it is the ONLY component allowed to break self-containment).

Toolchain (verified `rust-toolchain.toml`): channel **1.96.0**, edition **2024**, target
`x86_64-unknown-linux-musl`. Every crate below is MSRV-compatible with 1.96.0.

---

# PART A — Stack + toolchain additions

## A0. Reuse-first (same rule as v2): check `Cargo.lock` before adding anything

Verified in `Cargo.lock` on 2026-07-15 (`grep name = Cargo.lock`): the evo loop's primitives are
**already linked** (pulled transitively today by ring/reqwest/governor/etc.), so using them costs
**zero** extra dependency surface, compile time, or binary size, and cannot introduce a C/TLS regression.

| Concern (evo loop) | Crate | Ver in lock | How it's already pulled | musl-static |
|---|---|---|---|---|
| RNG (selection/crossover/mutation draws) | **rand** | **0.9.5** (+0.8.7) | transitive (governor jitter, ring, etc.) | ✅ pure Rust |
| **Portable, reproducible seeded RNG** | **rand_chacha** | **0.9.0** (+0.3.1) | transitive (via rand's `std_rng`) | ✅ pure Rust (ppv-lite86 0.2.21) |
| CSPRNG entropy (marker/seed bootstrap) | **getrandom** | 0.2.17 (+0.3.4/0.4.3) | via ring / rand | ✅ (ring already static) |
| SIMD backend for ChaCha | **ppv-lite86** | 0.2.21 | via rand_chacha | ✅ pure Rust |
| Interaction-sequence DOM model source | **scraper 0.27 / html5ever 0.39** | direct (v1) | v1 extract | ✅ pure Rust |
| Static-JS gene surface (Tier-2) | **oxc_* 0.140** | direct (feature `jstier2`) | v1 ladder | ✅ pure Rust |
| Tier-4 gene execution (bounded JS) | **rquickjs 0.12** | opt `jstier4_qjs` | v1 ladder | ✅ static C via `cc` (musl-clean) |
| Evo request egress | **reqwest 0.13 (rustls)** | direct (v1) | send monopoly | ✅ rustls+ring — **no 2nd HTTP/TLS stack** |
| Per-host evo rate control | **governor 0.10** | direct (v1) | harness gate 5 | ✅ pure Rust |
| Concurrency fan-out over candidates | **futures 0.3 / tokio 1.52** | direct (v1) | crawl/detect | ✅ `buffer_unordered(N)` |
| GA-state / population serialization | **serde / serde_json 1** | direct (v1) | report | ✅ pure Rust |
| Scope/URL handling on evo targets | **url 2.5** | direct (v1) | scope gate | ✅ pure Rust |

> **Practical rule (unchanged from v2):** before proposing any new crate for the *default* build, check
> `Cargo.lock`. The evo loop's needs are already satisfied; promoting `rand`/`rand_chacha` from
> transitive to direct `[dependencies]` only pins intent — it does not grow the graph.

---

## A1. Sub-question 1 — Evolutionary/genetic loop: roll-our-own vs. a crate

### A1.1 What the paper's search actually *is* (why the paradigm matters)

The EvoCrawl ESM (paper §III.B) is **not a textbook GA**. Verified from the paper:

- **"traditional genetic algorithms typically aim to find a single optimal solution… In contrast, the
  objective of the evolutionary search module in EvoCrawl is not to seek a single optimal solution but
  to explore and uncover as many relevant solutions as possible."** (§III.B) → **explore-many, not
  optimize-one.** There is no single fitness optimum; every high-scoring sequence is a *kept output*.
- **Gene = a web-element interaction pair** — e.g. `input-typeText`, `input-click`, `button-click`
  (§III.B.1). A chromosome is an ordered sequence of genes on one page.
- **Crossover = concatenation**: "concatenate the first half of Sequence 1 with the last half of
  Sequence 2", then **"places the submit buttons at the end of each sequence"** (§III.B.1). Not the
  point/uniform bit-crossover GA crates assume.
- **Mutation = dependency enforcement**: revealed elements are appended *after* the gene that revealed
  them (dynamic dependency map, §III.B.2); plus **random combination** for diversity (§III design).
- **Gene elimination**: a gene that navigates away is removed from the whole search space (§III.B.3) —
  a search-space edit, not a genome operator.
- **Fitness (Table I, §III.B.4)** is additive over objectives: `f = Σ oᵢ·wᵢ` with
  w1=40 (form submissions), w2=20 (filled inputs), w3=20 (uploaded files), w4=15 (triggered JS events),
  w5=-2 (invisible-element interactions). **w1's ground truth is the MySQL binlog** (grey-box, OUT OF
  SCOPE) — v3 replaces it with black-box proxies (§A3).
- **Per-page population, persisted every generation** for resumability (paper §IV / POC
  `evolutionarycrawler.js` ~2044 lines: `new_seq_population.json`, `next_gen.json`,
  `genescoremap.json`, `dependantelements.json` — POC ARCHITECTURE.md).

### A1.2 The candidate crates (verified against index.crates.io on 2026-07-15)

| Crate | Latest ver | Last publish | Maintenance | Pure-Rust / musl | RNG dep | Verdict |
|---|---|---|---|---|---|---|
| **genevo** | **0.7.1** | **2022-03-13** | **stale (~4 yr, no release)** | ✅ (rayon, rand 0.8, rand_xoshiro 0.6, chrono, fixedbitset, smallvec) — all pure Rust | rand **0.8** | **REJECT** — unmaintained + classic single-optimum GA (`Genotype`/`FitnessFunction`/`SelectionOp`/`CrossoverOp`) fights explore-many + concat-crossover + gene-elimination |
| **oxigen** | **2.2.2** | **2021-02-28** | **stale (~5 yr)**; many earlier ver yanked | ✅ (rand 0.7, rayon, historian) | rand **0.7** (very old) | **REJECT** — unmaintained + rand 0.7 predates repo's 0.9; parallel-GA framework, wrong paradigm |
| **radiate** | **1.3.0** | **2026-06-20** | **active** (frequent releases through 2026) | ✅ but **multi-crate** (radiate-core/engines/alters/selectors/error, rayon optional) | rand **0.10.1** (ahead of repo's 0.9) | **REJECT for v3** — heavyweight GP/NEAT/optimization engine; `Engine`/`Chromosome`/`Codec` model is built for converging on an objective, not "keep every good dependency-ordered sequence." Would add 5+ crates and drag in rand 0.10. Note as reference/future only. |
| **hand-rolled** over `rand` 0.9.5 + `rand_chacha` 0.9.0 | — | — | ours | ✅ **already in lock** | rand **0.9.5** (matches repo) | **RECOMMEND** — see A1.4 |

Dependency facts confirmed from the sparse index: `genevo` 0.7.1 deps = `rand ^0.8 (getrandom)`,
`rand_xoshiro ^0.6`, `rayon`, `chrono`, `fixedbitset` (opt), `smallvec` (opt) — no C, but frozen since
Mar 2022. `oxigen` 2.2.2 deps = `rand ^0.7 (small_rng)`, `rayon`, `historian ^4` — no release since Feb
2021. `radiate` 1.3.0 is a facade over `radiate-{core,engines,alters,selectors,error}` each `^1.3.0`,
on `rand ^0.10.1`.

### A1.3 Determinism (the hard requirement) — use `rand_chacha`, NOT `StdRng`

**Verified on docs.rs (rand 0.10.2 `StdRng` rustdoc, 2026-07-15):** `StdRng` is documented
**"Non-portable: any future library version may replace the algorithm and results may be
platform-dependent… even with a fixed seed, output is not portable. (For a portable version, use the
[chacha20] crate directly.)"** and **"`seed_from_u64` is not suitable where security is required."**

Implication for a security-testing tool whose runs must be **reproducible across binary versions,
platforms, and CI**: **do not seed `StdRng` and expect reproducibility.** Use a **named, versioned
CSPRNG directly** — `rand_chacha::ChaCha8Rng` (or `ChaCha20Rng`) via `SeedableRng::seed_from_u64(seed)`
/ `from_seed([u8;32])`. ChaCha's stream is algorithmically fixed, so the same seed yields the same
sequence on any host and any rand_chacha 0.9.x. Both `rand` **0.9.5** and `rand_chacha` **0.9.0** are
**already in `Cargo.lock`** (verified) and pure-Rust (ppv-lite86, no C) → musl-clean, zero new graph.

Concurrency + determinism: the candidate pool is evaluated with `buffer_unordered(N)` (non-deterministic
completion order). Keep reproducibility by **deriving per-task sub-seeds deterministically from the root
RNG before dispatch** (e.g. `let sub = root.next_u64()` per candidate → seed a child `ChaCha8Rng`), so
each candidate's stochastic choices depend only on its assigned sub-seed, never on scheduling. Fitness
scoring must be an order-independent reduction. This mirrors the network-free-determinism discipline the
v1/v2 suite already relies on.

### A1.4 Recommendation — **hand-rolled GA over `rand` 0.9 + `rand_chacha` 0.9**

**Roll our own.** Rationale, in order:
1. **Paradigm fit.** The ESM is explore-many with concatenation crossover, dependency-ordered mutation,
   and gene elimination (search-space edits). None of the crates model this; each would force adapter
   code that is *larger and less clear* than the ~few-hundred-line loop itself. (genevo/oxigen also fail
   the maintenance bar; radiate fails the weight/paradigm bar.)
2. **Zero dependency cost.** `rand` 0.9.5 + `rand_chacha` 0.9.0 are already linked — promote both to
   direct `[dependencies]` to pin intent; the graph does not grow, and no C/TLS enters.
3. **Determinism is ours to control.** A hand-rolled loop threading one `ChaCha8Rng` (root → per-task
   sub-seeds) gives exact, portable reproducibility a framework's internal RNG would obscure.
4. **Persistence + resumability** (per-page population every generation) reuses `serde_json` — trivial
   for our own structs, awkward to bolt onto a framework's opaque state.

New direct deps for the default build from sub-question 1: **`rand = "0.9"`**, **`rand_chacha = "0.9"`**
(both already resolved in-lock; **no new crates compiled**). Everything else reuses A0.

---

## A2. Sub-question 2 — Opt-in Tier-5 browser sidecar

The Tier-5 sidecar unlocks the paper's *faithful* DOM-interaction search (real JS events,
`MutationObserver`-based dependency tracking, execution-based XSS) that TestCafe+rrweb gave the POC
(paper §IV). It is the **only** component permitted to break self-containment, and PROJECT.md pins it
**opt-in / out-of-process / never required**. The stack question is: which driver, and how to keep it
out of the default binary.

### A2.1 Rust driver options (versions/deps verified 2026-07-15)

| Driver | Latest ver | Maintenance | Transport | Pulls C / OpenSSL by default? | TLS-clean option | Notes |
|---|---|---|---|---|---|---|
| **chromiumoxide** | **0.9.1** (2026-02-25) | **active**, ~611k dl/mo, 198 dependents | **CDP over WebSocket** to a Chrome/Chromium process; async, **tokio-only** | **No C in the CDP path.** `rustls`/`native-tls` are needed **only** for the optional `fetcher` (auto-download Chrome) | ✅ **CDP to `ws://127.0.0.1` needs NO TLS at all**; if fetcher wanted, pick `rustls` feature | Large generated CDP tree (~60K LoC gen). Talks to a *user-provided* Chrome by default. |
| **thirtyfour** | **0.37.2** (2026-07-05) | **active**, ~84k dl/mo | **W3C WebDriver over HTTP** to chromedriver/geckodriver/Selenium (via reqwest); async tokio; optional `cdp`/`cdp-events`/`bidi` | **No** — **default feature is `rustls-tls`** (verified feature list) | ✅ default already rustls | MSRV 1.88 ≤ 1.96. Cross-browser. Needs an external WebDriver process. |
| **fantoccini** | **0.22.1** (2026-02-28) | **active** (jonhoo) | **W3C WebDriver over HTTP** to geckodriver/chromedriver (hyper) | **YES — default `native-tls` → `openssl ^0.10.60`** (verified docs.rs feature graph: `default→native-tls→hyper-tls+openssl`) | ⚠️ must set `default-features=false` + `rustls-tls` (`hyper-rustls`) | **Landmine:** the naive `fantoccini = "0.22"` pulls OpenSSL. WebDriver hop is `http://localhost:4444` (no TLS actually needed), but the graph still drags TLS unless gated. |
| **headless_chrome** | **1.0.22** (2026-06-11) | **active**, ~302k dl/mo | **CDP over WebSocket** to Chrome; **synchronous (threads), not tokio** | No C in CDP path; auto-fetch behind `fetch` feature | ✅ CDP to localhost needs no TLS | Sync API mismatches the tokio product **in-process**, but that's irrelevant for a *separate-process* sidecar. Fewer CDP features than chromiumoxide (no WS inspection, no frames). |

Non-Rust engines (both are **inherently out-of-process** — you cannot statically link either into a
musl binary):
- **WPE-WebKit (headless embedded WebKit / JavaScriptCore, no GTK).** A large **C/C++ + GObject/GLib**
  stack; pulls the whole WebKit + GLib + Cairo/graphics chain. **Cannot be linked into the default musl
  static binary** and is not a cargo crate you embed. It would be a **prebuilt external engine** the
  sidecar process drives (its own IPC), on gnu, not musl. High capability, heavy operational cost.
- **Servo.** Rust, but an entire browser engine, not an embeddable crate; enormous build, no stable
  embedding API for our use. Would also run as its own process. Recorded as a PROJECT.md design-fork
  option; **not a v3 stack pick.**

### A2.2 Isolation — how the default static binary stays untouched (three shapes)

The invariant is preserved **by construction**, ranked best-first:

1. **Separate binary target / workspace member (RECOMMENDED).** Ship the sidecar as its own crate
   (e.g. `evocrawl-sidecar`) with its OWN `[dependencies]` (chromiumoxide etc.). The default
   `evocrawl` binary **never lists a browser crate**, so `cargo build --target
   x86_64-unknown-linux-musl -p evocrawl` cannot pull it — the two dependency graphs are physically
   disjoint. The sidecar may target `x86_64-unknown-linux-gnu` (it already requires a non-self-contained
   browser, so static-musl buys it nothing). **This is the cleanest guarantee** and matches PROJECT.md's
   "the sidecar is the only component that breaks self-containment."
2. **Opt-in feature that produces a second `[[bin]]`, off by default.** One crate, a `tier5` feature
   gating a `#[cfg(feature="tier5")]` binary + its `dep:chromiumoxide`. Correct only if the **default
   feature set never enables it** and CI proves `cargo tree --no-default-features …` (and the musl build)
   is browser-crate-free. Weaker than (1) because a stray default-feature edit could leak it in.
3. **(REJECT) any in-process link into the core binary** — violates the invariant outright.

Whichever shape: the core `evocrawl` musl binary contains **none** of chromiumoxide/thirtyfour/
fantoccini/headless_chrome, and the CI gate below (§B) enforces it.

### A2.3 IPC / subprocess boundary (core ↔ sidecar)

The core spawns the sidecar as a child process. Boundary options:

| Boundary | Shape | TLS? | Verdict |
|---|---|---|---|
| **JSON-over-stdio (line-delimited)** | core writes request objects to sidecar stdin, reads result objects from stdout; `serde_json` both ends (already a dep) | **none** | **RECOMMEND** — simplest, no ports, no TLS, no auth; trivially seedable/loggable; the sidecar internally uses **CDP-over-`ws://127.0.0.1`** to its Chrome (that hop needs no TLS either) |
| Local TCP / Unix socket + JSON | sidecar listens on a loopback port / UDS | none needed (loopback) | Viable if concurrency/multiplexing wanted later; more moving parts than stdio |
| CDP-over-websocket exposed to core | core speaks CDP directly | none (localhost) | **Reject** — would drag a CDP/websocket client into the *core* graph, defeating isolation |

So the recommended data path is: **core (musl, static) ⇄ JSON/stdio ⇄ sidecar (gnu) ⇄ CDP/`ws://localhost`
⇄ user-provided Chrome.** No TLS anywhere in this chain (target HTTPS is fetched by the sidecar's browser,
which brings its own TLS).

### A2.4 Recommendation — **chromiumoxide 0.9.1 in a standalone sidecar binary, JSON-over-stdio**

- **Driver: `chromiumoxide` 0.9.1** — active, tokio-native (matches the product's async model *within
  the sidecar*), CDP gives the low-level control the paper needs (JS execution for execution-based XSS,
  DOM mutation observation for dependency tracking), and **the CDP transport needs no TLS** (localhost
  websocket). Build it **without the fetcher** (assume a user-provided Chrome; document the requirement)
  so no `rustls`/`native-tls`/`zip` features are needed at all; if auto-fetch is later wanted, gate the
  `fetcher` + `rustls` features — never `native-tls`.
- **Second choice: `thirtyfour` 0.37.2** if a **WebDriver** (cross-browser, chromedriver/geckodriver)
  boundary is preferred — its default is already `rustls-tls`, so it is TLS-clean out of the box. Costs
  an external WebDriver process.
- **Avoid `fantoccini` unless gated** — its default pulls **OpenSSL**; only acceptable as
  `fantoccini = { version = "0.22", default-features = false, features = ["rustls-tls"] }`, and even then
  it's sidecar-only. `headless_chrome` is fine functionally but its **sync** model and thinner CDP
  coverage make it a weaker fit than chromiumoxide.
- **Shape: separate binary (A2.2 option 1) + JSON-over-stdio (A2.3).** This is the shape that best
  preserves the single-static-default invariant: the browser crate cannot enter the core graph because
  it lives in a different crate the core never depends on.

---

## A3. Sub-question 3 — Black-box fitness extraction from the existing `reqwest`/response path

**No new HTTP client.** Every evo request already flows through `Harness::inject` / `inject_as` /
`replay_as` / (observe) in `src/detect/harness.rs`, which sends via the v1 rustls `reqwest` client
under all gates. Fitness signals are read from the `reqwest::Response` that call already produces.

### A3.1 What's cheaply available (and one small gap to close)

`reqwest::Response` exposes, before the body is consumed, all of: `.status()`, `.url()` (final URL —
redirects are **manual/OFF** in this codebase, `redirect::Policy::none` per v2-ENGINE, so a 3xx returns
its `Location` header directly), `.headers()` (Set-Cookie, Location, Content-Type, Content-Length), and
then the body. **Current gap:** `HarnessResult` (harness.rs:145-154) retains only `status: u16`,
`body: String`, and the redacted `request` — it **discards headers and final URL.** So the *only* stack
change for fitness is to **extend `HarnessResult` inside the send monopoly** to also carry
`headers` (or a small typed subset) and `final_url`/`redirect_location`. This is a struct/field
addition in the one file that already owns egress — **not a new dependency, not a new client, no new
TLS.** (The 10 MiB body cap `read_capped_body` / F13-01 still applies.)

### A3.2 Black-box proxies for the paper's grey-box rewards (all from existing crates)

| Paper reward (grey-box, §III.B.4 Table I) | Ground truth in paper | Black-box proxy signal (v3) | Cheap source (existing crate) |
|---|---|---|---|
| **w1=40 form submission** | tainted value found in **MySQL binlog** (OUT OF SCOPE) | 2xx/3xx after a POST/GET-submit **+** redirect to a non-error page (`Location`) **+** absence of the form's re-render / validation-error markers **+** a new `Set-Cookie`/flash-cookie **+** body no longer echoes the empty form | `HarnessResult.status` + new `headers`/`final_url` (A3.1); body scan via `scraper`/`regex` (deps) |
| **w2=20 filled inputs / w3=20 uploaded files** | count of filled/uploaded fields | count of fields we actually populated in the built request (known by construction — we placed them) | our own gene→request builder; no response needed |
| **w4=15 triggered JS events / reveal new elements** | DOM mutation after event (browser) | **default path:** new links/forms/endpoints in the response body not previously seen (diff vs. baseline seen-set); **Tier-5 path:** real DOM mutation via sidecar | `scraper` (parse), `url` (normalize), std `HashSet` (seen-set); Tier-5 via §A2 |
| new server-side **state** explored | binlog/coverage | **response-novelty**: body hash / normalized-length band / token-shingle Jaccard vs. prior responses; new status transitions; newly-discovered endpoints/params folding back into the surface | body hash (std/`memchr`), shingle-Jaccard (std, as v2-STACK already recommended) or optional `similar` |
| **w5=-2 invisible-element interaction** | element visibility (browser) | **default path:** heuristic — gene targeted an element not present/derivable in the current HTTP/QuickJS DOM model (penalize); **Tier-5:** real visibility check | our DOM model (Tier-1..4); Tier-5 via §A2 |

Key honesty note (mirror v2's black-box framing): these are **proxies**, not the paper's binlog/coverage
ground truth (explicitly OUT OF SCOPE per PROJECT.md). The response-signal set above is exactly what
ZAP/Burp/DalFox-class black-box tools use, and it is entirely derivable from the response object the
harness already holds. **No `reqwest` addition, no second client, no new TLS.**

---

## A4. Sub-question 4 — Single-static-musl / no-OpenSSL invariant audit

| v3 stack element | New crate(s)? | C / OpenSSL / dynamic? | In default musl binary? | Isolation |
|---|---|---|---|---|
| Evo loop (hand-rolled GA) | `rand` 0.9, `rand_chacha` 0.9 — **already in-lock** | ❌ pure Rust (ppv-lite86, no C) | ✅ yes (default) | n/a — pure Rust |
| Determinism (ChaCha seeding) | reuses `rand_chacha` | ❌ | ✅ | n/a |
| Black-box fitness | **none** (extend `HarnessResult` struct) | ❌ reuses reqwest/rustls | ✅ | n/a |
| Tier-4 QuickJS genes | `rquickjs` (existing opt `jstier4_qjs`) | static C via `cc` — **musl-clean**, already gated | opt-in, links static | existing feature gate |
| **Tier-5 browser sidecar** | chromiumoxide 0.9.1 (or thirtyfour 0.37) | driver crates are pure-Rust, but a **browser is required at runtime** (not self-contained) | **❌ NEVER** | **separate binary / non-default target (A2.2); JSON-over-stdio (A2.3)** |

**Verdict: nothing here forces OpenSSL or breaks `x86_64-unknown-linux-musl` static linking in the
default build.** The evo loop and fitness are pure-Rust reuse; the *only* self-containment break is the
Tier-5 sidecar, and it is quarantined into a **physically separate dependency graph** so the default
binary's `cargo tree` never sees a browser crate. **Landmine to document:** `fantoccini`'s default
features pull `openssl` — if fantoccini is ever chosen it MUST be `default-features=false` +
`rustls-tls`, and regardless lives only in the sidecar crate.

### CI gate (extend the v2 gate)
Keep the v2 check that `cargo tree -e no-dev --target x86_64-unknown-linux-musl` (default features) shows
**no `openssl*` / `*native-tls` / libcurl `*-sys`**. **Add for v3:** assert the same default/musl tree
contains **none of** `chromiumoxide`, `thirtyfour`, `fantoccini`, `headless_chrome` (nor
`hyper-tls`/`openssl` via them). This makes sidecar leakage a build-breaking failure, not a review miss.

---

## Open questions / unknowns

1. **`rand`/`rand_chacha` major-version drift.** Repo currently carries rand 0.9.5 / rand_chacha 0.9.0
   (in-lock). `rand` 0.10.x exists; if a future transitive bump pulls 0.10, the ChaCha reproducibility
   contract is unaffected (ChaCha stream is stable), but the GA code's rand API imports would move. LOW
   risk; pin `rand`/`rand_chacha` as direct deps to control it. (HIGH confidence the in-lock 0.9 pair is
   sufficient today.)
2. **ChaCha round count for the seeded RNG.** `ChaCha8Rng` (fast) vs. `ChaCha12Rng`/`ChaCha20Rng`
   (StdRng uses ChaCha12). For search-space sampling, security of the stream is irrelevant → `ChaCha8Rng`
   is the pragmatic pick; not yet decided. (Design detail, defer to v3-ENGINE.)
3. **Exact `HarnessResult` extension surface.** Whether to expose the full `HeaderMap` or a minimal typed
   subset (status/final_url/location/set_cookie/content_type/content_length). Affects the send-monopoly
   API and its SMTC spec; decide with v3-ENGINE/v3-ARCH. (The *need* to retain headers is HIGH
   confidence; the shape is open.)
4. **Sidecar Chrome provisioning.** Recommendation assumes a **user-provided** Chrome/Chromium (no
   fetcher → no `rustls`/`zip` features on chromiumoxide). If auto-fetch is later required, it adds
   rustls + zip to the *sidecar* graph only. Operational, not a default-binary risk. (MEDIUM — depends on
   product UX decision.)
5. **WPE vs. Servo vs. Chrome for the sidecar engine** remains a PROJECT.md design-fork. This file
   recommends Chrome-via-CDP (chromiumoxide) as the lowest-effort, best-supported path; WPE/Servo are
   heavier external engines and are NOT stack picks here. (Decision owned by architect.)
6. **Reproducibility under `buffer_unordered` parallelism** is designed-for (per-task sub-seeds, A1.3)
   but must be *validated* by a seeded-run determinism test in the engine phase. (Verification item, not
   a stack risk.)

## Recommendations for requirements & roadmap

- **REQ (evo loop):** hand-rolled GA over `rand` 0.9 + `rand_chacha` 0.9 (both already in-lock; promote
  to direct deps). No GA crate. Acceptance: seeded run is bit-reproducible across two invocations and two
  hosts; parallel eval does not change results.
- **REQ (determinism):** all evo randomness flows through a single root `ChaCha*Rng` seeded from a CLI
  `--seed`; `StdRng` is banned in evo code (non-portable). Add a determinism test to the existing
  network-free suite.
- **REQ (fitness):** black-box proxies only (A3.2), read from an **extended `HarnessResult`** (retain
  headers + final URL) inside the send monopoly — no new HTTP client. Send-monopoly SMTC spec must still
  hold (no direct reqwest in evo modules; all egress via harness).
- **REQ (Tier-5 sidecar):** opt-in, out-of-process, **separate binary/crate** (chromiumoxide 0.9.1
  recommended; thirtyfour 0.37 the WebDriver alternative), JSON-over-stdio boundary, **never in the
  default musl graph**. Acceptance: default `cargo build --target x86_64-unknown-linux-musl` produces a
  static binary containing no browser crate; sidecar absent ⇒ core still runs (default path).
- **BUILD gate:** extend the v2 `cargo tree` CI check to also fail on any browser driver / `openssl` /
  `native-tls` / `*-sys` C-TLS crate in the default+musl tree.
- **Phasing:** the default evo engine (GA + black-box fitness + `HarnessResult` extension) is a
  self-contained, single-static-binary deliverable and should land **before** the Tier-5 sidecar; the
  sidecar is a clearly-separable follow-on phase whose only new external requirement is a browser.
