# v4.0 Research — Full live-DOM XSS taint tracking (opt-in Tier-5 sidecar)

> Researcher: DomTaint. Scope: real-browser DOM-XSS taint for the `evocrawl-sidecar` (chromiumoxide/CDP,
> user-provided Chrome). RESEARCH ONLY — no source modified. Feeds architect's REQUIREMENTS.md + ROADMAP.md.
> Constraints honored: single-static-musl default untouched (sidecar-only); no browser-binary modification;
> all egress through the sidecar's CDP-Fetch gate; deterministic/seeded; black-box (page instrumentation, NOT target instrumentation).

## Summary

Three families of DOM-XSS taint tracking exist: **(a) JS-level source/sink instrumentation** (monkey-patch
sources like `location`/`document.referrer`/`postMessage` and sinks like `innerHTML`/`eval`/`document.write`,
injected pre-navigation), **(b) engine-level byte-precise taint** (a *modified browser*: Project Foxhound /
Firefox, Melicher "DOMsday" / Lekies "25M Flows" modified Chromium, DOMinator / instrumented SpiderMonkey),
and **(c) CDP Debugger/Runtime breakpoint-on-sink observation**. For an **out-of-process chromiumoxide sidecar
driving an unmodified user-provided Chrome**, only **(a)** and **(c)** are viable; **(b) is disqualified** — it
requires shipping/patching a browser binary, which breaks BUILD-06's "user-provided Chrome, no fetcher" premise
and the "never required / opt-in" posture.

**Recommended: approach (a) — extend the sidecar's already-injected `INIT_SCRIPT`** (`sidecar/src/main.rs:35`,
via `Page::evaluate_on_new_document` = CDP `Page.addScriptToEvaluateOnNewDocument`, already wired at
`main.rs:207`) with a **marker-taint** layer: hook the canonical source/sink set, and on each sink invocation
record `{sink, source_hint, matched_marker}` into `window.__evocrawl.taint[]`, read back by the existing
`eval_str_array` poll pattern (`main.rs:399-420`) after `settle()`. This is a *substring/marker* propagation
model (not byte-precise), which is the honest fidelity ceiling of JS-level hooks — and it dovetails with the
per-input unique markers EvoCrawl already mints. It reuses the exact push/poll/absorb plumbing that today
carries `xss_execution`, so integration is additive across three files (`proto`, sidecar, executor) with no new
external dependency.

## Findings (with sources)

### F1. Approaches to DOM-XSS taint tracking via a real browser

**(a) JS-level source/sink instrumentation (injected page script).** Before any page script runs, replace or
wrap the JS accessors for sources and sinks so every read of a source and every write to a sink is observed.
Feasibility for our sidecar: **HIGH** — this is exactly what `INIT_SCRIPT` already does for the execution
oracle (it wraps `window.alert/confirm/prompt` and exposes `window.__xss`, `main.rs:41-47`) and for
`MutationObserver` reveals (`main.rs:55-73`). No browser modification; injected pre-nav via
`Page.addScriptToEvaluateOnNewDocument`. **Limitation:** cannot follow taint *through* native string operations
(`+`, `.replace`, `.slice`, template literals) — it only sees the value that finally *arrives at the sink*, so
propagation is approximated by **substring-matching a known source marker inside the sink argument**. This is
the same design BlackWidow uses (payload-execution + reflection), and it is what the EvoCrawl paper's XVD does
(F3). Confidence: **HIGH** (read from `sidecar/src/main.rs`; corroborated by OWASP/PortSwigger sink lists, F2).

**(b) Engine-level (browser-internal) byte-precise taint.** A *modified* browser whose JS engine + DOM taints
strings character-by-character and reports every tainted flow into a sink with the exact tainted substring and
any encoding applied. Prior art:
- **Project Foxhound** — a Firefox fork with a dynamic taint engine in SpiderMonkey + the DOM/content model;
  the current reference implementation for client-side taint research (SAP). Source:
  https://github.com/SAP/project-foxhound ; OWASP talk "Protecting Web Applications with Project Foxhound"
  https://god.owasp.de/2024/assets/docs/Thomas%20Barber%20-%20Protecting%20Web%20Applications%20with%20Project%20Foxhound.pdf . Confidence: **HIGH** (official repo + slides).
- **Melicher et al., "Riding out DOMsday" (NDSS 2018)** — a *modified Chromium* with taint tracking in the JS
  engine; logs, for each sensitive-function call on tainted data, the tainted argument, tainted characters, and
  any built-in encoding. Sources = `document.location`, cross-origin messages, referrer, cookies; sinks =
  `eval`, `document.write`, `innerHTML`, JS event handlers. Static tools missed ~90% of what this dynamic
  approach found. https://www.ndss-symposium.org/wp-content/uploads/2018/02/ndss2018_05A-1_Melicher_paper.pdf .
  Confidence: **HIGH** (paper abstract/methodology read).
- Lineage: Lekies et al. "25 Million Flows Later: Large-scale Detection of DOM-based XSS" (CCS 2013) — the
  original taint-enhanced Chromium/V8 build; **DOMinator** (Di Paola) — an instrumented Firefox/SpiderMonkey
  DOM-XSS tool. Confidence: **MEDIUM** (secondary; well-known lineage, versions not re-verified).

  Feasibility for our sidecar: **DISQUALIFIED.** Every one of these ships or patches a browser binary. BUILD-06
  pins the sidecar to a *user-provided, unmodified* Chrome with `fetcher` off (`sidecar/Cargo.toml:12-15`);
  requiring a custom Foxhound/Chromium build reintroduces a heavyweight, version-brittle runtime dependency and
  contradicts "opt-in / out-of-process / never required" (PROJECT.md Product Constraints). Reject.

**(c) CDP Debugger/Runtime observation (breakpoint-on-sink).** Use `Debugger.setBreakpoint` /
`Runtime.evaluate` / `DOMDebugger.setEventListenerBreakpoint` to trap when a sink executes and inspect its
arguments; CDP itself carries **no taint** — it only lets you observe call sites. Feasibility: **MEDIUM but not
recommended** — pausing the JS engine per sink call is slow, races with the GA's timing, and reintroduces
nondeterminism (breakpoint hit ordering under async). It buys nothing over (a) for a marker model, since you
still substring-match. chromiumoxide exposes arbitrary CDP via `Page::execute` (`main.rs:213`) so it is
*possible*, but (a) is strictly simpler and more deterministic. Confidence: **MEDIUM** (CDP Debugger domain
semantics; chromiumoxide `execute` verified in-repo).

### F2. Canonical source→sink taxonomy (to encode in the taint spec)

Sources (attacker/user-controllable entry points) — OWASP DOM-Based XSS + Melicher + PortSwigger:
- **URL family:** `location`, `location.href/search/hash/pathname`, `document.URL`, `document.documentURI`,
  `document.baseURI`.
- **Referrer:** `document.referrer`.
- **Cross-document messaging:** `message` events (`postMessage` → `event.data`).
- **Client storage:** `localStorage`, `sessionStorage`, `document.cookie`.
- **Navigation/window name:** `window.name`.
- (Server-reflected values are the v2 detector's lane — DOM taint owns the *client-side* sources above.)

Sinks (dynamic HTML/code/nav execution) — OWASP DOM-XSS Prevention Cheat Sheet + Melicher:
- **Code execution:** `eval`, `Function` ctor, `setTimeout`/`setInterval` with a **string** arg,
  `execScript`.
- **HTML injection:** `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`/`writeln`,
  `Element.setAttribute` (esp. event-handler/`href`/`src` attrs), `Range.createContextualFragment`,
  DOMParser, `srcdoc`.
- **Script/resource loading:** `script.src`, `script.text/textContent`, dynamic `<script>`, `img.src`,
  `iframe.src`.
- **Navigation:** `location`/`location.href` assignment, `location.assign/replace`, `window.open`.
- **jQuery-style (if present):** `$(...).html()`, `$.globalEval`.

Sources: OWASP DOM Based XSS https://owasp.org/www-community/attacks/DOM_Based_XSS ; OWASP DOM-based XSS
Prevention Cheat Sheet
https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html ; PortSwigger DOM XSS
sources/sinks https://portswigger.net/web-security/cross-site-scripting/dom-based ; Melicher (F1). Confidence:
**HIGH** (three independent authoritative lists agree on the core set).

### F3. What the EvoCrawl paper does, and the black-box distinction

**Paper XVD (§III-C1, "1) XSS Vulnerability Detector", p.7 of `2025-366-paper.pdf`, lines 219-221):** the XVD
replaces input text with an XSS payload (payload "similar to the one used by BlackWidow"). *If the payload
injected into an input field is successfully executed by the browser's JS engine*, a **unique integer (a UNIX
timestamp) is pushed into a global list pre-inserted into the HTML header**. By checking the list you learn
*which* payload executed and can **trace it back to the source input field**. Implementation substrate (§IV,
lines 253-257): a customized **TestCafe** + injected **rrweb** (`MutationObserver`) — i.e. **JS-level page
instrumentation, approach (a)**, not an engine-taint browser.

So the paper is itself an **execution-confirmation + source-attribution** design, *not* byte-precise flow
taint. Our v3 sidecar already implements exactly this (the `window.__evocrawl.xss` sentinel list,
`main.rs:38-47`; `xss_execution`/`xss_detail`, `proto/src/lib.rs:121-128`). **v4's "full live-DOM XSS taint" is
therefore the increment BEYOND the paper's oracle**: from "a payload executed somewhere" to "which *source*
(URL/referrer/postMessage/storage/name), through which *sink*, produced the execution" — i.e. add the
source-tagging + sink-observation layer the paper's global-integer list only gestures at.

**Black-box constraint (critical clarification for REQUIREMENTS).** "Black-box, no instrumentation" forbids
reading the *target's* server DB / coverage / code (the grey-box binlog reward, explicitly out of scope,
PROJECT.md; paper §III-B4 w1=40). It does **NOT** forbid instrumenting **the page's own client-side JS in our
browser** — that JS runs in *our* Chrome, is *our* client, and is observed entirely from the outside of the
target's server. This is the identical justification already accepted for the sidecar's CDP-Fetch egress gate
("client-side instrumentation is ours, not the target's", ROADMAP Phase-19 criterion 3;
`.planning/phases/19/SUMMARY.md:30`) and for the execution sentinel. DOM taint via injected page hooks sits
squarely inside the black-box line. Confidence: **HIGH** (paper section read; project constraint docs read).

### F4. chromiumoxide 0.9.1 recipe (verified API surface)

- **Inject the instrumentation pre-navigation:** `page.evaluate_on_new_document(SCRIPT)` — the chromiumoxide
  wrapper for CDP **`Page.addScriptToEvaluateOnNewDocument`**; runs before any page script on every new
  document/frame. **Already used** at `sidecar/src/main.rs:207`. Confidence: **HIGH** (in-repo).
- **Read taint reports back (poll model, recommended):** evaluate a JS expression returning the accumulated
  array, e.g. `page.evaluate_expression("(window.__evocrawl && window.__evocrawl.taint) || []")` →
  `.into_value::<Vec<String>>()`. **Already the pattern** in `eval_str_array` (`main.rs:415-420`), used for
  `revealed`/`xss` (`main.rs:399-405`). Deterministic: read once after `settle()`. Confidence: **HIGH** (in-repo).
- **Push model (optional alternative):** `Page::expose_function(name, js)` = CDP **`Runtime.addBinding`**;
  page JS calls the binding with a **single string arg**, and Rust receives a **`Runtime.bindingCalled`** event
  via `page.event_listener::<EventBindingCalled>()` (type in `chromiumoxide_cdp::cdp::js_protocol::runtime`).
  This is the same `event_listener` mechanism the sidecar already uses for `Fetch.requestPaused`
  (`main.rs:322-325`). Trade-off: push is real-time but *less* deterministic (event interleaving) than a single
  post-`settle` poll. Recommend **poll** for determinism; keep binding as a documented option. Confidence:
  **HIGH** (chromiumoxide `expose_function`/`bindingCalled`/`event_listener` confirmed via docs.rs-grounded
  search; `event_listener` pattern verified in-repo).

## Recommended approach — JS-injection marker-taint, extend `INIT_SCRIPT`

**Approach (a), additive to the existing sidecar.** Concretely:

1. **Tag sources with per-source markers.** In `INIT_SCRIPT`, before page scripts run, wrap the F2 source
   accessors (`location.*`, `document.referrer/cookie`, `window.name`, `localStorage`/`sessionStorage`
   getters, `message` event `data`) so each returns/annotates its value carrying a **known, high-entropy
   per-source marker** (e.g. `EVOTAINT_url_<seed>`, one per source class). Determinism comes from the core's
   seeded RNG minting markers (mirror `default_executor.rs` `ValueGen`, `src/evo/default_executor.rs:180`).
   Seed the taint probes into the sources the sidecar controls: append a marker to the navigated URL's
   query/hash, set `window.name`/referrer where the harness allows, and (optionally) drive a `postMessage`.
2. **Observe sinks.** Wrap/define property setters + function hooks for the F2 sink set. On each sink call,
   scan the argument for any source marker substring; if found, push
   `{"sink":"innerHTML","source":"url","marker":"…","frag":"…"}` (JSON string) into `window.__evocrawl.taint`.
   Also keep the existing execution sentinel (`window.__xss`) — a *confirmed flow* (source marker → sink) plus
   *execution* (`__xss`/dialog fired) is the strongest, lowest-FP signal.
3. **Read back deterministically** via the existing poll (`eval_str_array` after `settle()`), fold into a new
   `taint_flows: Vec<WireTaintFlow>` on `SidecarResponse`, and `absorb` it in `SidecarExecutor` alongside
   `execution_xss`.
4. **Fidelity honesty.** This is **substring/marker taint, not byte-precise engine taint** — label findings
   accordingly (`xss: taint` distinct from `xss: execution`/`structural`), matching the report-layer
   self-labelling discipline (OUT-06). It cannot see taint that is *transformed* (base64/hash/split-rejoin)
   before the sink; document that as the known ceiling versus Foxhound-class engine taint.

Why not (b)/(c): (b) breaks the user-provided-Chrome/self-containment premise; (c) adds nondeterminism and CPU
for no marker-model gain. (a) reuses 100% of the existing injection/poll/absorb plumbing and adds **zero**
external dependencies.

## Integration points (real files/symbols)

- **`sidecar/src/main.rs`**
  - `const INIT_SCRIPT` (`:35-117`) — **extend** with the source-tagging + sink-observation hooks; add
    `st.taint = []` beside `st.xss`/`st.revealed` (`:38`).
  - `Driver::run` (`:197-291`) — after the interaction loop and `settle()` (near the `read_xss` block
    `:262-268`), add `let taint = read_taint(&page).await;` and populate the new response field.
  - `read_xss`/`read_reveals`/`eval_str_array` (`:399-420`) — clone the pattern into `read_taint`.
  - Source-injection of URL markers ties into `page.goto(&req.url)` (`:219`); `window.name`/referrer/postMessage
    seeding is new JS in `do_action`/init.
- **`proto/src/lib.rs`** — add `pub struct WireTaintFlow { sink, source, marker, frag }` (mirror
  `WireRevealEdge`, `:70-76`) and `pub taint_flows: Vec<WireTaintFlow>` on `SidecarResponse` (beside
  `xss_execution`/`xss_detail`, `:117-128`). Pure-serde; keeps the crate browser-free (BUILD-06).
- **`src/evo/sidecar_executor.rs`** — extend `absorb` (`:211-248`) to fold `resp.taint_flows` into a new
  accumulator (mirror `execution_xss`, `:222-227`); add a `taint_flows()` accessor (mirror `execution_xss()` /
  `discovered_urls()`, `:150`); surface via `src/evo/mod.rs` re-exports (`:45`) as a new `TaintFlow`/`DomTaint`
  type next to `ExecutionXss`.
- **`tests/sidecar_exec_xss.rs`** — add an `#[ignore]` real-Chrome acceptance mirroring
  `execution_confirmed_xss_via_sidecar` (`:45-88`); new fixture `tests/fixtures/xss_taint.html` with a
  `location.hash → innerHTML` sink (the PortSwigger canonical case).
- **Isolation invariant unchanged:** all new browser/CDP code stays in `sidecar/`; the proto addition is
  serde-only; `scripts/isolation-gate.sh` + `tests/sec_regression.rs` guards continue to pass unmodified.

## Pitfalls & risks

- **Marker taint ≠ byte-precise taint (fidelity).** Transformed/encoded flows are missed; over-claiming
  "taint tracking" invites the same honesty critique the docs-guard already fires on. **Mitigation:** label
  `xss: taint` and document the ceiling vs Foxhound (F1/F3).
- **False positives from coincidental substrings.** A short/low-entropy marker can appear by chance in benign
  sink content. **Mitigation:** high-entropy per-source markers (reuse `ValueGen` discipline); require the
  marker to appear *in a dangerous position* (HTML-parsed, not text-encoded) or pair with execution
  (`__xss`) for a `Firm` finding — mirrors the v2 `Firm`/`Tentative` structural gradation
  (`.planning/research/v3-METHOD.md:169`).
- **Hook evasion / clobbering.** Page scripts (or frameworks) can overwrite `innerHTML`/`eval` or capture the
  original before our wrap. Injecting via `addScriptToEvaluateOnNewDocument` (pre-page) mitigates ordering; a
  page that re-defines accessors afterward can still blind us. Accept + document (also a limitation of
  approach (a) generally).
- **Determinism (RT).** Async sinks (microtasks, `<img onerror>`, `setTimeout`) fire after interactions — the
  existing fixed `settle()` (`main.rs:445-447`, 120ms) is a **fixed-sleep readiness** smell (POC LANDMINE #24,
  `.planning/research/v3-PITFALLS.md:163`). More sinks = more timing sensitivity. **Mitigation:** single
  post-`settle` poll (not push), and consider a bounded "quiet-period" wait; document the determinism boundary
  as P19 did (`.planning/research/v3-PITFALLS.md:183-185`).
- **Egress safety.** Seeding a `postMessage`/URL-marker source must not create an off-policy request; all
  browser requests already pass `request_allowed` (`main.rs:346-379`). New source-injection JS issues no
  network itself — verify no marker leaks scope via a `location` assignment that navigates cross-origin.
- **iframes/cross-origin frames.** `addScriptToEvaluateOnNewDocument` applies to new documents/frames, but
  cross-origin frame contents are isolated; taint across frames (except `postMessage`) is out of reach. Scope
  v4 to same-origin/top-frame; document.
- **Performance/scope creep.** Full sink coverage per gene per generation multiplies JS work. Keep the sink
  set to the F2 core; make the taint layer opt-in *within* `--sidecar` if overhead is measurable.

## Open questions

1. **New fidelity tier name & report wiring.** Is `xss: taint` a distinct tier from `xss: execution`, and how
   does it flow into the v2 SARIF/report layer + `report::AttackSurface`? (Architect/report-layer decision;
   overlaps OUT-06 self-labelling.)
2. **Does taint feed fitness, or only detection?** A confirmed source→sink flow could be an evo fitness signal
   (like `state_novel`), or purely a detector output. Determinism impact differs. (Overlaps the fitness lane.)
3. **How many sources does the sidecar actually control per run?** URL is easy; referrer/window.name/storage/
   postMessage require deliberate seeding that may not fit every page. Which sources are in-scope for v4 vs
   deferred? (Needs a spike on the fixture set.)
4. **Poll vs binding under the multi-gene loop.** Is one post-`settle` poll sufficient, or do some flows need a
   `Runtime.bindingCalled` push to avoid missing transient sinks? Validate empirically; keep determinism.
5. **Quiet-period vs fixed `settle()`.** Should v4 replace the 120ms sleep with a bounded network/DOM-idle
   wait to reduce flakiness as sink coverage grows? (Verification/hardening item.)
