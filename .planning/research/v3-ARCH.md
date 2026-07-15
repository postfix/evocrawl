# v3 Research — Evo-Engine ⇄ Existing-Codebase Integration Architecture

> **Scope (my one dimension):** *how* the paper's evolutionary search (ESM + Page-Collection, §III)
> bolts onto the shipped v1/v2 Rust modules — the frontier control flow, where interaction "genes"
> come from, how evo-discovered surface reaches the v2 detectors, the Tier-5 sidecar IPC boundary,
> and a dependency-ordered new-module build plan. Every codebase claim is grounded to a symbol I
> read (`file::symbol`); paper claims cite §III by paragraph; crate/version choices are **deferred to
> `v3-STACK.md`** (sibling lane) and only flagged here.
> Confidence tags: **HIGH** = read the source / paper text directly; **MEDIUM** = inferred from read
> code but a design fork; **LOW** = needs a decision I cannot derive from code alone.

---

## 0. Executive integration map (the one picture)

```mermaid
flowchart TD
  subgraph Crawl["crawl::crawl coordinator (owns frontier, single task)"]
    F[frontier::Frontier<br/>FIFO VecDeque + DashSet dedup] -->|pop| SP[spawn worker<br/>fetch_one]
    SP --> LAD[ladder::Ladder::run<br/>T1 HTML..T4 QuickJS<br/>spawn_blocking]
    LAD --> ABS[crawl::absorb → enqueue_candidate]
    ABS -->|new in-scope GET links| F
  end
  subgraph Evo["NEW src/evo/ (this milestone)"]
    ESM[evo::Esm generation loop<br/>crossover/mutation/random-combo/select]
    FIT[evo::fitness black-box proxies]
    DEP[evo::deps dependency map + gene elim]
    EX[evo::Executor trait]
    ESM --> EX
    EX --> FIT
    ESM --> DEP
  end
  LAD -->|page elements = genes| ESM
  EX -->|default backend:<br/>form-fill→send, Tier-4 replay| SEND[evo egress chokepoint<br/>= detect/harness gate chain]
  EX -.opt-in.-> SIDE[sidecar IPC boundary<br/>out-of-process browser]
  ESM -->|new URLs/forms/state pages| F
  ESM --> SURF[enriched report::AttackSurface JSON]
  SURF --> SCAN[detect::run_scan<br/>FROZEN 2nd pass, unchanged]
  SCAN --> HARN[detect::harness send-monopoly]
  SEND -.same gates.-> HARN
```

**One-sentence thesis:** the paper's **PM** (Page-Collection) maps onto — and augments — the
existing `crawl::crawl` + `frontier::Frontier` loop; the paper's **ESM** is an entirely **new
per-page inner search** (`src/evo/`) that has no analogue today; both write into the *same*
`report::AttackSurface`, which `detect::run_scan` then consumes **frozen and unchanged**, preserving
ENGINE-04a. The only genuinely new egress path (evo submitting forms) must inherit the
`detect/harness.rs` gate chain.

---

## 1. Current crawl-frontier control flow & where an evo scheduler hooks in

### 1.1 What exists today (HIGH — read `frontier.rs`, `crawl.rs`)

The frontier is a **pure BFS FIFO with no prioritization whatsoever**:

- `frontier::Frontier { queue: VecDeque<QueueItem>, visited: DashSet<String> }` (`frontier.rs:29`).
- `Frontier::pop()` is literally `self.queue.pop_front()` (`frontier.rs:60`) — first-in-first-out,
  no score, no ordering key.
- `frontier::QueueItem { url: Url, depth: usize, redirect_hops: usize }` (`frontier.rs:18`) — a work
  unit is **a bare URL** plus depth/hops. **There is no `EVENT`/interaction field** — contrast the
  paper's PM seed which is a `<URL, EVENT>` tuple (§III-A, ¶"Each interaction … to form a tuple
  <URL, EVENT>, which we call a seed").
- Admission dedup: `Frontier::enqueue` / `enqueue_redirect` insert the normalized `Normalized.key`
  into `visited` the moment a URL is *accepted* (`frontier.rs:42`,`:48`), so each canonical URL is
  fetched at most once per run.

The **scheduler is the coordinator loop inside `crawl::crawl`** (`crawl.rs:475-535`), a single task
that owns `frontier` (no lock needed):

1. Spawn-while-permits: `while spawned < opts.max_pages && !frontier.is_empty()` acquires a
   `Semaphore` permit, `frontier.pop()`, and spawns `fetch_one(ctx, item)` into a
   `JoinSet<WorkerOutput>` (`crawl.rs:482-493`).
2. Await a finished worker → `crawl::absorb(out, &mut frontier, …)` (`crawl.rs:521-522`).
3. `absorb` (`crawl.rs:547`) records the page/forms/endpoints and, for each discovered link, calls
   `crawl::enqueue_candidate(link, child_depth, 0, …)` (`crawl.rs:590-592`).
4. `crawl::enqueue_candidate` (`crawl.rs:616`) is the **single admission gate** for new URLs:
   destructive filter → scope → depth → hop cap → `frontier.enqueue_redirect` (`crawl.rs:625-643`).

So today prioritization = **insertion order = BFS**. Depth and `max_pages` are the only "controls".

### 1.2 Where the evolutionary scheduler hooks in (MEDIUM — design)

The paper is explicitly **two searches** (§III, ¶"EvoCrawl is actually composed of two modules"):
the **PM** (breadth: discover pages) and the **ESM** (depth: search interaction sequences *within* a
page). Map each to a distinct hook:

| Paper module | Maps onto | Concrete hook | New code |
|---|---|---|---|
| **PM seed queue** (`<URL,EVENT>` best-first) | `frontier::Frontier` | Replace FIFO `pop_front` with a **fitness-scored / priority pop**; extend `QueueItem` to carry an optional `EVENT` (interaction seed) | `frontier.rs` extension OR new `evo/seedqueue.rs` |
| **ESM per-page sub-search** | *nothing today* | A **new inner loop** invoked after `fetch_one` yields a page's interactable elements, run **before/around** `absorb` | `src/evo/` (all new) |

**Hook A — macro (frontier ordering).** Two sub-options:
- *Augment*: keep `Frontier` FIFO but let the ESM *push* high-value discovered seeds
  (`enqueue_candidate` already the choke) — minimal blast radius, still BFS-ish.
- *Replace*: swap `VecDeque` for a scored structure and make `pop()` best-first (paper's PM). This
  changes `Frontier`'s core contract; every caller is `crawl.rs` only (`enqueue`, `enqueue_redirect`,
  `pop`, `is_empty`, `visited_count`), so blast radius is contained to `crawl.rs` + `frontier.rs`.
  **Recommend replace-with-score**, defaulting the score to insertion order so v1/v2 determinism and
  the network-free tests are preserved when evo is off.

**Hook B — micro (per-page ESM).** The cleanest insertion point is in the worker result path. Today
`fetch_one` returns `WorkerOutput::Fetched { links, forms, endpoints, … }` (`crawl.rs:854-862`) and
`absorb` folds it in. The ESM needs the page's **interactable elements** (forms + JS-revealed
elements), which means the ESM sub-search must run where the page body is still available — i.e.
either (a) inside `fetch_one` after `ladder.run` (`crawl.rs:844-853`), returning ESM-discovered
surface alongside the ladder's, or (b) as a follow-up task the coordinator schedules for pages the
frontier flagged as "evo targets." Option (a) reuses the existing `spawn_blocking` CPU-offload site;
option (b) keeps ESM (which is I/O-bound — it *sends* requests) off `spawn_blocking`. **Recommend
(b):** ESM issues live requests (form submits), so it must be async and cannot live inside the
`spawn_blocking` closure that runs the ladder. The coordinator gains a second `JoinSet` for ESM
tasks, gated by the same `Semaphore`/rate machinery.

**Determinism note (HIGH constraint):** `crawl::crawl` already installs a Ctrl-C `AtomicBool` and a
deterministic loop; the stochastic ESM must take a **seeded RNG** threaded through `CrawlOptions`
(new field alongside `CrawlOptions::ladder`, `crawl.rs:89`) so a fixed seed → fixed sequence of
crossover/mutation choices. Crate choice deferred to `v3-STACK.md`.

---

## 2. Where interaction sequences live — the raw material for "genes"

Paper definition (HIGH, §III-B-1 ¶"We define each gene as a web element interaction pair … an
'input' HTML element can lead to genes such as 'input-click' or 'input-typeText'"). A **gene =
(element, action)**; a **sequence = ordered genes**, submit buttons appended last (§III-B-1
¶"places the submit buttons at the end"). So v3 needs, per page: (1) an enumerable element set, and
(2) an action vocabulary per element type.

### 2.1 Element sources that exist in the DEFAULT path today

| Source | Symbol | What it yields | Gene potential |
|---|---|---|---|
| **HTML forms** | `extract::extract_forms` → `surface::Form { method, action, inputs: Vec<Input> }`, `surface::Input { name, kind }` (`extract.rs:60`, `surface.rs:31`,`:21`) | Every form + typed control (`text`/`select`/`textarea`/…) | **PRIMARY default gene source**: `field-typeText`, `select-choose`, `submit-click`. Field `kind` drives value heuristics (paper §III-B-1 URL/email keyword inference). |
| **HTML links** | `extract::extract_links` / `PageExtract.links` (`extract.rs:55`) | `<a href>`/`<area href>` navigable links | Navigation genes (`a-click`); note paper *eliminates* navigating genes (§III-B-3, gene elimination). |
| **Tier-3 handlers** | `handlers::HandlersTier` (route manifests, `data-endpoint`/`data-url`/`data-api`) (`handlers.rs:21`) | Synthesized endpoints | Endpoints, **not** interaction genes (no DOM event model). |
| **Tier-2 static JS** | `jsanalyze::StaticJsTier` (`ladder.rs:368`) | `fetch`/axios/XHR URLs + methods | Endpoints, not genes. |
| **Tier-4 bounded QuickJS** | `qjs::run_page_logic` → `PageLogic { requests: Vec<CapturedRequest>, routes: Vec<CapturedRoute>, outcome }` (`qjs.rs:149`,`:124`); `CapturedRequest { kind, method, url, body }` (`qjs.rs:102`); `CapturedRoute { kind, path }` (`qjs.rs:115`) | Requests/routes the page *logic* constructs, recorded by shims `__ev_req`/`__ev_route` (`qjs.rs` HARNESS const `:286`) | The **request/route material** page JS would fire — replayable as HTTP genes, but **not** real DOM click/typeText events. |

**The critical fidelity gap (HIGH — from reading `qjs.rs`):** Tier-4 is a *logic sandbox, not a
browser* (`qjs.rs:3` module doc; `ARCHITECTURE.md:89`). Its DOM/timer/storage surface is **stubbed**
so page logic runs "to the point of constructing requests without throwing, and NOTHING performs real
I/O" (`qjs.rs:288`). Consequently, in the default path there is **no real event-listener model, no
MutationObserver, no "clicking element X reveals element Y"** — which is *exactly* the paper's
dependency-tracking substrate (§III-B-2, via rrweb `MutationObserver`, §IV-A). Therefore:

- **Default-path genes** = HTTP-form field-fill/submit sequences (from `Form`/`Input`) **+**
  Tier-4-captured requests treated as replayable actions. Element-reveal *dependencies* can only be
  *approximated* (e.g., "which fields a submit needs") — the true JS-event dependency map needs the
  sidecar.
- **Sidecar-path genes** = the paper-faithful `element-click` / `element-typeText` over the *live*
  DOM, with real MutationObserver-observed reveals feeding dependency tracking.

This split is the load-bearing architectural consequence of the hybrid-substrate decision
(`PROJECT.md` Key Decisions, v3.0 row): the default binary gets an HTTP-form + Tier-4 flavour of the
ESM; the sidecar gets the faithful DOM flavour. Both drive the *same* ESM loop through the executor
trait (§4).

### 2.2 The gene model (new — MEDIUM)

New `evo::Gene { element_ref, action, value: Option<String> }` where `element_ref` is a form-field
identity (default path) or a CSS selector (sidecar path, matching the paper's "CSS selector of the
element", §III-A ¶event-crawling). Value generation mirrors §III-B-1: check `value`/`placeholder`,
then URL/email keyword heuristics, else `esm{i}` tainted default (the `{i}` unique integer is our
black-box submission-inference marker — see `v3-METHOD.md` lane for the reward math). Build genes
from `surface::Form.inputs` in the default path and from a sidecar element snapshot in the opt-in
path.

---

## 3. Integration with the v2 detection engine (frozen surface vs live loop)

### 3.1 The v2 contract (HIGH — read `detect/mod.rs`, `harness.rs`, `candidate.rs`)

- `detect::run_scan(surface: AttackSurface, registry, config, identity)` (`detect/mod.rs:118`) is a
  **frozen, offline second pass**: its doc says "the surface is frozen before scanning; no re-crawl
  occurs during a scan" (`detect/mod.rs:8`, ENGINE-04a). It loops detectors × candidates and issues
  every request through one shared `Harness` (`detect/mod.rs:124-149`).
- Candidates come **only** from concrete `pages[]`/`forms[]`, never normalized `endpoints[]`:
  `candidate::CandidateExtractor::extract(&surface)` → `Candidate { method, url, locus,
  endpoint_template }` with `Locus::{QueryParam, PathSegment, FormField}` (`candidate.rs:16`,`:42`;
  MAP.md line 22).
- Every send passes `detect/harness.rs`'s gate chain **scope → method → destructive → budget →
  rate** before `identity.auth_ctx.send()` (`harness.rs:218-262`), and `harness.rs` is the **sole**
  reqwest-touching detect file (send-monopoly, ENGINE-02 / REVIEW-03; `harness.rs:3`).
- The scan input is just the crawl's JSON: `main.rs` `Command::Scan` reads the file and
  `serde_json::from_str::<AttackSurface>` (`main.rs:129-130`), then builds `ScanConfig` +
  identities + registry and calls `run_scan` (`main.rs:137-209`).

### 3.2 Must the surface stay frozen? — YES for detectors, NO for evo (MEDIUM, reconciling ENGINE-04a)

The evo search is intrinsically a **live loop**: the ESM "evaluates a sequence by executing it"
(§III-B-1 ¶"We evaluate a sequence by executing it"), reads fitness from the response, and mutates —
it *must* send during exploration. That looks like it violates ENGINE-04a ("crawl→inject
separation"). It does **not**, if we place evo on the correct side of the seam:

> **ENGINE-04a separates the *crawl/exploration* phase from the *vuln-detection* phase.** Evo search
> is exploration (it is the paper's crawler), **not** a v2 detector. It runs *during* crawl, emits an
> **enriched frozen `AttackSurface`**, and that surface then feeds `detect::run_scan` **unchanged**.

So the reconciliation is:

1. **Evo = live**, inside/alongside `crawl::crawl` (§1 Hook B). Its egress must inherit the harness
   gates (§3.3).
2. **Enriched surface = frozen**, written by the same `report::AttackSurface` model
   (`report.rs:32`: `seed, stopped_reason, pages, forms, endpoints, discovered_endpoints`). Evo adds
   new concrete `pages[]` (state-reached URLs), new `forms[]`, and new `discovered_endpoints[]`
   (state-transition provenance, e.g. `source: "evo:submit"`). **No new detect-side code needed** —
   `CandidateExtractor::extract` already mines `pages[]`/`forms[]`, so evo-discovered forms
   automatically become XSS/IDOR candidates.
3. **`detect::run_scan` stays byte-for-byte the same.** The only *optional* surface-model addition is
   new fields on `AttackSurface`/`DiscoveredEndpoint` (additive, `serde` back-compatible), which the
   detectors may ignore.

This keeps the crisp v2 invariant: **one send-monopoly per phase**. Crawl/evo has its send chokepoint
(§3.3); detect has `harness.rs`. They never interleave.

### 3.3 Evo's egress must inherit the harness gate chain (HIGH tension — needs a decision, MEDIUM)

Today, **crawl egress** (`fetch_one`) enforces robots/rate/scope/redirect inline and only issues
**GET** (`crawl.rs:682-875`), while **detect egress** (`harness.rs`) enforces the full
scope→method→destructive→budget→rate chain and can be allowed to POST. **Evo submits forms → POST**
(the paper's whole headline: "submits HTML forms 5× more frequently", Abstract). That is a
**state-mutating egress that does not exist in v1 crawl**.

- `detect/harness.rs` gates POST behind `ScanConfig.allow_destructive` (`harness.rs:225`,
  `DESTRUCTIVE_METHODS = [POST,PUT,PATCH,DELETE]` `:173`) and *always* enforces the destructive-URL
  blocklist even on GET (`harness.rs:231-234`). This is exactly the guard evo form-submission needs.
- **Recommendation:** evo's sequence executor routes its live requests through a **crawl-side send
  chokepoint that reuses `detect/harness.rs`'s gate order** (ideally the *same* `Harness`/`ScanConfig`
  types, lifted so both `crawl` and `detect` can use them, or a thin shared gate module). Evo
  form-submission is enabled by an explicit `--evo-submit-forms` (an `allow_destructive`-style
  opt-in) but the **destructive-URL blocklist stays default-deny** so evo never POSTs to
  `logout`/`delete` (`destructive::is_destructive`, used at `harness.rs:232` and
  `crawl.rs:625`). **LOW/DECISION:** whether to physically share `Harness` or duplicate the gate
  chain — a refactor-vs-duplication call for the plan phase; sharing is cleaner but touches the
  send-monopoly SMTC spec (`.smtc/analyzers/send-monopoly.yaml`) scope.

### 3.4 Page-Collection ⇄ ESM ⇄ detector interplay (HIGH, §III paragraph "both the PM and ESM exchange")

The paper's PM and ESM exchange URLs, and both feed the IVD/XVD (§III ¶"Both modules exchange URLs
with the two vulnerability detectors"). In our architecture:

- **PM→ESM**: frontier hands page URLs to the per-page ESM (§1 Hook B).
- **ESM→PM**: when a gene navigates to a new URL, the ESM records it and sends it back to the
  frontier (paper §III-B-1 ¶"record the new URL, send it to the Page Collection module") — via the
  existing `crawl::enqueue_candidate` choke (`crawl.rs:616`).
- **→detectors**: not live in our design (that would re-entangle the phases). Instead the enriched
  frozen surface flows to `run_scan` after crawl completes. (The paper runs detectors inline because
  it is one process; we keep the v2 two-pass separation, which is *strictly safer* for an
  untrusted-target scanner.)

---

## 4. The sidecar IPC boundary (Tier-5, opt-in)

### 4.1 Where it plugs in relative to the ladder (MEDIUM)

Tier-4 (`qjs::QjsTier`, `TierId::Qjs`, `ladder.rs:375-384`) is the ladder's top rung and is
**in-process** (`run_page_logic` is a plain sync fn, `qjs.rs:149`). Tier-5 is fundamentally
different: it is **out-of-process** and **not a passive analysis tier** — it is an *interaction
execution backend* for the ESM. So it does **not** slot in as another `ladder::Tier` behind `Qjs`;
instead it is the **sidecar implementation of the ESM `Executor` trait** (§2.1 split). The ladder
stays 4 tiers; the sidecar is a peer of the default in-process executor.

```
evo::Executor (trait)              # the ESM talks only to this
 ├── evo::DefaultExecutor          # in-process: Form-fill → shared harness send; Tier-4 replay
 └── evo::SidecarExecutor          # opt-in: RPC to the out-of-process browser (feature-gated)
```

This mirrors how `ladder::Tier`/`ladder::Ladder` already abstract pluggable, toggleable units
(`ladder.rs:246`,`:347`) and how `detect::Detector`/`DetectorRegistry` abstract detectors
(`detect/mod.rs:40`,`:61`) — the codebase idiom is "trait + registry", so `Executor` is a natural
sibling, not a new paradigm.

### 4.2 Process / protocol sketch (MEDIUM — architecture; crate/engine choice = `v3-STACK.md`)

Per the locked decision, the sidecar is a **lazy, reusable-ephemeral-page out-of-process worker**
(WPE-WebKit/JavaScriptCore *or* Servo — engine choice is a `v3-STACK.md` design-fork), the **only**
component that breaks self-containment, and **never linked into or required by the default binary**
(`PROJECT.md` Key Decisions; Product Constraints "Tier 5 … opt-in out-of-process sidecar").

```mermaid
sequenceDiagram
  participant ESM as evo::Esm (main binary)
  participant SC as evo::SidecarExecutor (IPC client)
  participant BR as browser sidecar (separate process/bin)
  ESM->>SC: evaluate(Sequence{genes})
  SC->>BR: OpenPage{url, session_cookies}
  BR-->>SC: PageState{elements[], url}
  loop each gene
    SC->>BR: Interact{selector, action, value}
    BR-->>SC: GeneResult{revealed_elements[], captured_requests[], navigated_url?, xss_marker_hits[]}
  end
  SC-->>ESM: SequenceResult{fitness_signals, new_urls[], captured_requests[], revealed_map}
```

- **Transport:** length-prefixed JSON (or a compact framed protocol) over **stdio of a spawned child
  process** (simplest, no ports, matches single-binary-adjacent deployment) or a **Unix domain
  socket** (reusable across sequences). Recommend spawned-child + stdio for lifecycle simplicity;
  the sidecar keeps the browser warm across sequences (the "reusable-ephemeral-page" design).
- **What crosses the boundary:**
  - **Genes down:** serialized `Gene { selector, action, value }` sequences (paper's
    `<element, action>` pairs, §III-B-1).
  - **Results up:** `GeneResult`/`SequenceResult` carrying (a) **revealed elements** — the
    dependency-tracking signal the paper gets from rrweb's `MutationObserver` (§IV-A); (b)
    **captured requests** — the sidecar's client-side instrumentation (allowed per constraints; this
    is *our* client, not the *target*), analogous to `qjs::CapturedRequest` but from a real browser;
    (c) **navigated URL** → back to the frontier; (d) **XSS marker hits** — the execution-based
    oracle the default path cannot do (§III-C-1 XVD unique-integer global list).
- **Fitness across the boundary:** the sidecar returns *raw observations*; **fitness scoring stays in
  the main process** (`evo::fitness`) so the black-box proxy policy is one code path regardless of
  backend. This keeps determinism controllable (the seeded RNG and scoring never live in the child).

### 4.3 Egress & safety across the boundary (HIGH constraint — MEDIUM design)

The sidecar browser makes its **own** network requests (that is the point). Constraints say this
client-side instrumentation is allowed, but scope/rate/destructive policy must still hold. Options:
(a) the sidecar is configured with the same `Scope`/rate/destructive policy and self-enforces; (b)
the sidecar's egress is routed through an in-process proxy that funnels to the shared harness gate
chain. **Recommend (a) for the browser's own subresource loads (unavoidable) + (b)/policy-config for
any evo-*driven* form submits** so the send-monopoly spirit survives. **DECISION for plan phase.**
Critically: the sidecar **must not** be a link/dep of the default `x86_64-unknown-linux-musl` build —
it is a separate `[[bin]]` and/or feature-gated crate (`feature = "sidecar"`/`render`, currently
*undeclared* per `ARCHITECTURE.md:168`).

---

## 5. New modules + dependency-ordered build sequence

### 5.1 New module inventory

| New module | Responsibility | Depends on (existing symbols) |
|---|---|---|
| `src/evo/mod.rs` | ESM generation loop (crossover / mutation / random-combination / selection, §III-B-1); population; seeded-RNG driver; public `Esm` entry | `evo::Gene`, `evo::Executor`, `evo::fitness` |
| `src/evo/gene.rs` | `Gene`/`Sequence`/`Population` model; build genes from `surface::Form`/`Input` (default) and sidecar element snapshots | `surface::Form`, `surface::Input` |
| `src/evo/fitness.rs` | Black-box fitness proxies (status/redirect/new-content, new endpoints/params, state-transition, response-novelty); weight table analog to paper Table I | `report::AttackSurface` (novelty vs known surface) |
| `src/evo/deps.rs` | Dependency tracking (dynamic map) + gene elimination (§III-B-2/3); default-path approximation, sidecar-path from `revealed_elements` | — |
| `src/evo/execute.rs` | `Executor` trait + `DefaultExecutor` (form-fill → shared gate chain → send; Tier-4 replay) | shared `Harness`/gate chain, `qjs::run_page_logic` |
| `src/evo/harness.rs` *(or lift `detect::harness`)* | Crawl-side send chokepoint reusing the scope→method→destructive→budget→rate gate order for evo POSTs | `scope::Scope`, `ratelimit::HostRateLimiter`, `destructive::is_destructive`, `auth::AuthContext` |
| `src/frontier.rs` *(extend)* | Scored/priority frontier (PM best-first); `QueueItem` gains optional `EVENT`/seed + score | `normalize::Normalized` |
| `src/sidecar/mod.rs` + `src/sidecar/protocol.rs` | IPC client (`SidecarExecutor`) + wire types (`Gene`,`GeneResult`,`SequenceResult`); **feature-gated, opt-in** | `evo::Gene`, `evo::Executor` |
| `src/bin/evocrawl-sidecar.rs` *(new bin, feature-gated)* | The out-of-process browser worker (WPE/Servo) — **never** linked into the default binary | `sidecar::protocol` only |
| `src/config.rs` / `src/cli.rs` *(extend)* | `evo` flags/config (seed, generations, seq length, `--evo-submit-forms`, `--sidecar`); new subcommand or `crawl --evo` | existing `ConfigOverrides`, `Command` |

### 5.2 Build order (dependency-ordered; ∥ = parallelizable phases)

**Phase A — foundation contract (SEQUENTIAL, do first, inline; everything depends on it):**
`evo/gene.rs` (Gene/Sequence model) + the `Executor` trait signature in `evo/execute.rs` + the
`fitness` trait/weight-table skeleton + the seeded-RNG plumbing into `CrawlOptions`. This is the
shared interface the parallel phases build against — it is the prerequisite that has nothing to run
beside it, so it is **not** delegated.

**Phase B — ESM internals (∥ behind Phase A's contract):**
- **B1** `evo/mod.rs` ESM loop (crossover/mutation/random-combo/selection) over the abstract
  `Executor` (no backend yet — a stub/echo executor for tests, mirroring
  `detect::test_detector::EchoDetector`, `detect/mod.rs:23`).
- **B2** `DefaultExecutor` (`evo/execute.rs`) + `evo/harness.rs` shared gate chain — the in-process
  form-fill→send + Tier-4 replay backend.
- **B3** `evo/fitness.rs` black-box proxies.
- **B4** `evo/deps.rs` dependency tracking + gene elimination (default-path approximation).
  B1–B4 are genuinely independent behind the Phase-A traits and can be four parallel slices.

**Phase C — PM↔ESM interplay (depends on B1+B3):** scored frontier (`frontier.rs` extension) +
wiring the ESM into the `crawl::crawl` coordinator (§1 Hook B: second `JoinSet`, ESM→frontier via
`enqueue_candidate`). Needs the ESM loop + fitness to exist.

**Phase D — sidecar (∥ with Phase C; depends only on Phase A + the `Executor` trait):**
`sidecar/protocol.rs` (wire types) → `sidecar/mod.rs` `SidecarExecutor` → `bin/evocrawl-sidecar`.
Feature-gated, opt-in; **structurally independent of C** because it is just another `Executor` impl.
Build in parallel with the frontier work.

**Phase E — integration + cleanup (depends on C, optionally D):** CLI/config surface
(`cli.rs`/`config.rs`), `AttackSurface` additive enrichment fields (`report.rs`), verify the enriched
surface round-trips through `detect::run_scan` unchanged, seeded-determinism tests (fixed seed →
identical sequence log), and the single-static-musl / send-monopoly invariant re-checks.

**Critical path:** A → B1 → C → E. **Off-critical-path parallel work:** B2/B3/B4 (∥ each other) and
all of D (∥ with C). The heaviest independent slice is D (sidecar + browser engine), which can start
the moment Phase A lands.

---

## 6. Open questions / unknowns

1. **(DECISION) Frontier: augment vs replace.** Does the PM warrant a true scored priority queue, or
   is "ESM pushes high-value seeds into the existing FIFO" enough for v3? Replace is more faithful but
   touches `Frontier`'s core contract. *Grounded:* `frontier.rs:60` FIFO; callers confined to
   `crawl.rs`. **MEDIUM.**
2. **(DECISION) Share `detect::harness::Harness` vs duplicate the gate chain for evo egress.**
   Sharing is DRY but widens the send-monopoly SMTC spec's scope (`.smtc/analyzers/send-monopoly.yaml`
   currently targets `src/detect/`). Duplicating risks drift. **MEDIUM.**
3. **(DECISION) Evo form-submission opt-in default.** POST is default-deny in the harness
   (`harness.rs:225`); the paper's value *is* POSTing forms. What is the safe default for a
   general-purpose scanner — off, requiring `--evo-submit-forms`? **LOW/DECISION** (product call).
4. **Default-path dependency tracking fidelity.** Without a real DOM/MutationObserver
   (`qjs.rs:288` stubs DOM), how much of §III-B-2 dependency tracking is *approximable* from
   form structure + Tier-4 captures alone? Likely partial; the sidecar is the faithful path. **LOW —
   needs a spike; overlaps `v3-METHOD.md`/`v3-PITFALLS.md` lanes.**
5. **Sidecar transport & egress enforcement** (stdio-child vs UDS; how the browser's own egress
   respects scope/rate). **MEDIUM — plan phase.**
6. **Crate/engine specifics** (RNG crate, IPC serialization crate, WPE vs Servo, whether QuickJS
   Tier-4 can host a synthetic MutationObserver shim to *approximate* reveals) — **explicitly
   deferred to `v3-STACK.md`.**
7. **`report::AttackSurface` enrichment shape.** What exactly evo adds (state-transition edges /
   sitemap graph à la paper Fig. 4? new-state provenance on `DiscoveredEndpoint.source`?) and whether
   any of it changes the JSON contract v2 consumers rely on (must stay additive). **MEDIUM — overlaps
   `v3-METHOD.md`.**

## 7. Recommendations for requirements & roadmap

- **R1 — Two integration seams, two phases.** Treat "PM/frontier integration" (macro) and "ESM
  per-page search" (micro) as separate requirements; the ESM (`src/evo/`) is the risk-bearing new
  subsystem and should be built and tested against a stub `Executor` **before** it touches
  `crawl::crawl`. This isolates the stochastic core from the live crawl loop.
- **R2 — Preserve the two-pass seam (ENGINE-04a).** Make it an explicit requirement that evo emits a
  **frozen enriched `AttackSurface`** and that `detect::run_scan` is consumed **unchanged**. This is
  the cleanest way to reap XSS/IDOR on evo-discovered forms *for free* via
  `CandidateExtractor::extract` — no detector changes.
- **R3 — Shared gate chain is a first-class requirement.** Evo's live egress (esp. POST form
  submits) MUST inherit the `scope→method→destructive→budget→rate` chain; specify whether this is a
  lift of `detect::harness` or a shared `gate` module, and extend the send-monopoly SMTC spec to
  cover the evo egress site. An active *explorer* that mutates state is as dangerous as an active
  scanner.
- **R4 — Determinism is a testable requirement, not a hope.** Require a seeded-RNG field on the evo
  config and a test that a fixed seed produces an identical sequence/decision log, so v1/v2's
  network-free deterministic suite extends to the stochastic search.
- **R5 — Sidecar as an independent, opt-in phase.** Because `SidecarExecutor` depends only on the
  Phase-A `Executor` contract, schedule it as a **parallel** roadmap track (feature-gated
  `[[bin]]` + crate), with a hard acceptance gate: `ldd` on the default musl build shows **no**
  browser/sidecar linkage (the standing single-static invariant, `ARCHITECTURE.md:172`).
- **R6 — Additive surface schema.** Any `AttackSurface`/`DiscoveredEndpoint` field evo adds must be
  `serde`-additive (default-on-missing) so old v2 scan tooling and existing report tests keep
  passing.
