# Feature Research — v20.0 Deep DOM-XSS

**Domain:** Deep client-side (DOM) XSS / taint detection for a black-box DAST crawler (EvoCrawl Tier-5 chromiumoxide sidecar)
**Researched:** 2026-07-24
**Confidence:** HIGH (primary sources: W3C Trusted Types spec, MDN, PortSwigger Web Security Academy + DOM Invader docs/blog, OWASP cheatsheets, HackTricks; grounded against shipped `sidecar/src/main.rs` INIT_SCRIPT + v4 taint machinery)

This file is the FEATURES dimension: **how each of the four v20 client-side-depth capabilities actually works / what a security crawler must do to detect it**, categorized table-stakes vs differentiator vs anti-feature, with complexity and dependency on the shipped taint machinery. It feeds the v20 REQUIREMENTS and ROADMAP. It does **not** re-research already-shipped capability (v4 `xss: taint` marker-flow oracle, execution-XSS, CDP Fetch egress).

## Shipped baseline (the surface v20 deepens — do NOT re-scope)

Grounded in `sidecar/src/main.rs` INIT_SCRIPT and `src/evo/sidecar_executor.rs` (v4, phase 24):

- **Sinks hooked today** (via `taintCheck(sink,val)` on FULL-marker match only): `eval`, `Function`, `Element.innerHTML`, `Element.outerHTML`, `Element.insertAdjacentHTML`, `Document.write`, `Element.setAttribute`, `HTMLScriptElement.src`, string-arg `setTimeout`/`setInterval`, `Location.assign`/`.replace`.
- **Sources seeded today**: `window.name`, `localStorage`/`sessionStorage`, `document.referrer`, `postMessage`, and `location` (marker ridden in the URL **fragment** via `taint_nav_url`, client-only ⇒ black-box).
- **Fidelity today**: flow recorded only on a **FULL high-entropy marker** match (never a substring — RT:MINOR-4). `xss: taint` is a **distinct** finding kind (not `structural`/`execution`). Tiering: **Firm** = flow+execution, **Tentative** = flow-alone.
- **Not yet present**: DOM-XSS-reveal GA fitness term (v4 taint is detection-only, does NOT feed evo fitness); SPA/shadow-DOM traversal; Trusted-Types awareness; DOM-clobbering / prototype-pollution oracles; char/substring provenance; partial-flow & sanitizer-bypass witnesses.

---

## Feature Landscape

### AXIS 1 — Sink/source oracle breadth (broadened DOM-XSS surface)

#### Table Stakes (a modern DOM-XSS oracle is expected to cover these)

| Feature | Why Expected | Complexity | Notes / dependency on shipped machinery |
| --- | --- | --- | --- |
| `document.writeln` sink | PortSwigger's canonical sink list pairs it with `document.write`; trivial gap in current set | LOW | One extra `hookMethod(Document.prototype,'writeln',…)` line beside the existing `write` hook. Pure INIT_SCRIPT, no new crate. |
| `Range.createContextualFragment` sink | On every authoritative HTML-sink list (HackTricks, DOM Invader); parses attacker HTML into live nodes → executes via `img onerror` etc. | LOW | `hookMethod(Range.prototype,'createContextualFragment','createContextualFragment',0)`. Reuses `taintCheck`. |
| `iframe.srcdoc` sink | Executes attacker HTML in a same-origin frame; standard HTML sink | LOW | `hookSetter(HTMLIFrameElement.prototype,'srcdoc',…)`. |
| `script.text` / `.textContent` / `.innerText` (code sinks) | Setting text on a `<script>` runs it; TT ScriptSink; missing today (only `script.src` hooked) | LOW-MED | Setter hooks on `HTMLScriptElement.prototype.text` + `Node.prototype.textContent` scoped to script elements (guard `this instanceof HTMLScriptElement`). |
| `Element.setAttribute` for `href`/`src`/`on*` + `setAttributeNS` | `setAttribute` is hooked but `setAttributeNS` is not; and value-level context (javascript: URL vs event handler) is unmodeled | MED | Add `setAttributeNS` hook; classify attribute name → sub-sink (`setAttribute:href`, `:src`, `:onevent`) for honest sink labeling. |
| `location.href` / `location` property assignment + `window.open` | Open-redirect / `javascript:` execution sink; current hook only covers `assign`/`replace` methods, not the `href` setter | MED | `Location.href` setter is often non-configurable (documented best-effort in code comment); add `window.open` method hook as the reliable path. Honest `NotObserved` when the setter can't be trapped. |

#### Differentiators (breadth that sets EvoCrawl apart, aligned to "deep client-side detection")

| Feature | Value Proposition | Complexity | Notes / dependency |
| --- | --- | --- | --- |
| jQuery-family sink coverage (`$()`, `.html()`, `.append()`, `.attr()`, `jQuery.parseHTML`) | Third-party libs are where real-world DOM-XSS lives (PortSwigger dedicates labs to jQuery `href`/`$()` selector sinks); a self-contained sink list misses them | HIGH | jQuery is not always present/global; hook must be conditional (`window.jQuery`/`$`) and re-applied if loaded late (MutationObserver or a getter trap on `window.jQuery`). Fidelity: these are **wrappers** over native sinks already hooked — risk of double-counting; dedup by flow identity. Honest ceiling: **Tentative** unless execution confirms. |
| `DOMParser.parseFromString` (structural sink) | Parses attacker HTML into an inert document; scripts don't auto-run, but output commonly re-inserted into a live sink | MED | Records a **structural** flow (source→parser), NOT execution. Must be labeled distinctly (`xss: taint` Tentative) — a DOMParser flow alone is NOT Firm. |
| WebSocket / EventSource / Worker URL sinks | Cheatsheet "WebSocket URL Poisoning" + SSRF-style egress; a URL source reaching `new WebSocket(url)` is a real client-side finding | MED | These are **not** code-execution sinks → cap at Tentative and a distinct semantic (URL-poisoning, not script-exec). CDP Fetch interception already gates egress; a WS/ES connection is observable. |
| Value-context classification (HTML vs attribute vs URL vs code) at the sink | Turns "marker reached innerHTML" into "marker reached innerHTML in an unquoted-attribute context" — the difference between a real and a dead flow | HIGH | Requires capturing the marker's surrounding bytes at hook time and light context parsing in INIT_SCRIPT. Pure JS. Raises Firm/Tentative honesty (see Axis 4). |

#### Anti-Features (breadth that looks good but a black-box crawler cannot honestly ship)

| Feature | Why Requested | Why Problematic | Alternative |
| --- | --- | --- | --- |
| Exhaustive hooking of *every* library sink across React/Vue/Angular/lodash/etc. | "Cover everything" | Framework internals mutate the DOM through native sinks already hooked; per-library hooks are brittle, version-specific, and double-count. Maintenance debt with no honesty gain. | Hook the **native** sinks the frameworks ultimately call; add library hooks ONLY for the small set (jQuery) with documented CVE-grade sink APIs. |
| Server-side-flow "sink" claims (reflected/stored feeding DOM) attributed to DOM taint | Blur DOM-XSS with reflected-XSS for a bigger number | Conflates client-only (black-box, fragment-safe) with server truth the crawler already covers via `xss: structural`/`execution`. Breaks the honest-fidelity separation. | Keep `xss: taint` strictly client-source→client-sink; let the existing detectors own server reflection. |

---

### AXIS 2 — Trusted Types awareness

#### Table Stakes

| Feature | Why Expected | Complexity | Notes / dependency |
| --- | --- | --- | --- |
| Detect whether a TT policy is in force and its mode | A crawler that ignores TT reports false flows into sinks the browser actually blocks | LOW-MED | Read CSP via CDP response headers / `document.` state; distinguish **enforcing** (`require-trusted-types-for 'script'`) from **report-only** (`Content-Security-Policy-Report-Only`). Sources: MDN `require-trusted-types-for`, W3C TT spec. Pure observation. |
| Honest downgrade under enforcing TT | Under enforcing TT a plain-string→sink assignment **throws** and the value never reaches the sink (W3C: "in enforcing mode an error will be thrown") | MED | When enforcing TT is present and no default policy accepts the marker, a flow that would be Firm must be reported as **Tentative/NotObserved-blocked** — the sink did not fire. Depends directly on shipped `taintCheck` (the hook still sees the attempt, but must annotate "TT-blocked"). |

#### Differentiators

| Feature | Value Proposition | Complexity | Notes / dependency |
| --- | --- | --- | --- |
| Observe TT **policy violations** as a first-class signal | Violation events are an "intrusion-detection" signal (uriports); a violation on the crawler's marker = a real would-be sink | MED | Hook `trustedTypes.createPolicy`/listen for `securitypolicyviolation` events in INIT_SCRIPT; correlate `sample`/`blockedURI` with the minted marker. Pure JS + existing wire types (add a `WireTaintFlow` sub-kind or note field). |
| Default-policy fallback detection | If a `default` TT policy exists, strings ARE coerced through it; in report-only the **original value is still used** (W3C spec) → the flow is live despite TT | MED-HIGH | Detect `trustedTypes.defaultPolicy`; a permissive/echoing default policy re-opens the sink. Honest: report the flow as live but annotate the default-policy caveat. |

#### Anti-Features

| Feature | Why Requested | Why Problematic | Alternative |
| --- | --- | --- | --- |
| Claiming "TT makes the app safe / no finding" when report-only | TT presence looks like mitigation | Report-only TT does **not** block — it only reports (MDN CSP guide; W3C spec). Suppressing findings under report-only TT hides real vulns. | Treat report-only TT as **non-mitigating**: report the flow, note the report-only observation. |
| Auto-forging a TrustedHTML to "prove" the sink | Bypass TT to confirm execution | Minting a TrustedHTML from the crawler is an active exploit primitive and can trip enforcing-policy state / is not black-box-honest. | Report the TT-blocked attempt as `NotObserved` (blocked) + the policy mode as evidence; never forge trust. |

---

### AXIS 3 — Client-side gadget families (DOM clobbering, prototype pollution)

#### Differentiators — DOM Clobbering

| Feature | Value Proposition | Complexity | Notes / dependency |
| --- | --- | --- | --- |
| Named-property-collision oracle | DOM clobbering lets benign, script-less HTML (`<a id=x name=y>`, `<form>`) overwrite `window`/`document` named properties that JS later trusts as a sink input (PortSwigger; OWASP DOM Clobbering Prevention; HackTricks). A crawler that only seeds string markers misses this entirely. | HIGH | Oracle = inject a clobbering element carrying the marker into a controllable HTML-injection point, then observe whether a `window.<name>`/`document.<name>` read returns the clobbered node/collection and reaches a hooked sink. Depends on shipped sink hooks + marker machinery, plus a NEW injection-element gadget (element `id`/`name`, HTMLCollection via duplicate `id`, `<a>.toString()`→href). |
| Collision-set enumeration on `document`/`window` | Report which named properties are clobberable (feed to sink reachability) | MED | Enumerate named-accessible props before/after injection; deterministic. |

#### Differentiators — Prototype Pollution → known-gadget reachability

| Feature | Value Proposition | Complexity | Notes / dependency |
| --- | --- | --- | --- |
| PP **source** detection (URL/hash/JSON-merge → `__proto__`) | A client-side PP source is any user-controlled query/hash/JSON prop merged into an object (PortSwigger KB 00200316). Detecting the source is honest and black-box | MED | Seed `__proto__[markerProp]` via query/hash; after settle, read `Object.prototype.markerProp` — if defined, the source polluted the prototype. Pure JS + a new marker shape. **Firm-able** (the pollution is directly observable). |
| **Known**-gadget reachability (polluted prop → hooked sink) | The valuable, honest claim: a polluted property flows into a sink already in scope (DOM Invader "scan for gadgets") | HIGH | After polluting `Object.prototype.<gadget>` (from a curated list of documented gadget prop names, e.g. `srcdoc`, `src`, `innerHTML`-ish config keys), observe whether it reaches a hooked sink. Depends on the whole shipped taint pipeline. Honest ceiling: reachability of a **known** gadget only. |

#### Anti-Features

| Feature | Why Requested | Why Problematic | Alternative |
| --- | --- | --- | --- |
| **Novel-gadget discovery** (auto-find previously-unknown PP gadgets) | "Find gadgets nobody has seen" — sounds like the DOM Invader gadget scanner | Requires deep dynamic analysis / source-level reasoning that is not black-box-honest; unbounded, non-deterministic, FP-heavy. DOM Invader itself only *scans candidate* gadgets and needs manual confirmation (PortSwigger docs). Claiming discovery overstates capability. | Ship **reachability of a curated, documented gadget set** only; label everything else `NotObserved` ≠ `NotPresent`. Never assert "no gadget exists." |
| Asserting PP is exploitable end-to-end without a sink witness | Bigger severity | Prototype pollution with no reachable sink is often unexploitable client-side; claiming impact is dishonest | Report the **source** as its own finding (Tentative), upgrade to Firm only when a known gadget reaches an execution-confirmed sink. |
| DOM-clobbering claims where the collision doesn't feed a sink | Any collision looks scary | Named-property collisions are extremely common and mostly benign (frameworks, ad scripts) → massive FP surface | Require the clobbered value to reach a **hooked sink** before emitting; otherwise suppress. Realistic FP boundary is the sink-reachability gate. |

---

### AXIS 4 — SPA / framework-aware reach

#### Table Stakes

| Feature | Why Expected | Complexity | Notes / dependency |
| --- | --- | --- | --- |
| Client-side route enumeration (hash / History `pushState`/`replaceState` / `popstate`) | SPAs render views client-side; a crawler that only navigates server URLs sees ONE page where there are dozens (MDN Hash routing; Chrome Navigation API). Views behind `#/x` or `pushState('/x')` are invisible otherwise | MED-HIGH | Hook/observe `history.pushState`/`replaceState`, dispatch `hashchange`/`popstate`, and drive in-page `<a>`/router links via the sidecar's existing DOM action dispatcher. Each revealed view is re-scanned for sinks. Feeds the NEW `w_dom` fitness term (Axis-cross). |
| Open shadow-DOM sink traversal | Web components hide markup in `element.shadowRoot`; sinks inside an **open** shadow root are reachable (`mode:'open'` exposes `shadowRoot`) | MED | Hooks on `Element.prototype` (innerHTML etc.) already fire **inside** shadow roots because they share the prototype — verify + add explicit shadow-root DOM walking for reveal/dispatch. Traversal is honest for open mode. |

#### Differentiators

| Feature | Value Proposition | Complexity | Notes / dependency |
| --- | --- | --- | --- |
| DOM-XSS-reveal GA **fitness term** (`w_dom`) | Closes the v4-deferred detection↔fitness loop: the GA STEERS toward client-side-injectable surface, mirroring shipped `w_discover`/`w_novel_ops` | MED | A per-sequence scalar = f(new sinks reached, new sources seeded-through, new routes revealed). Depends on Axis-1/2/3 oracles producing countable events + `src/evo/fitness.rs` `Weights` contract. This is the flagship v20 differentiator. |
| Framework view-transition awareness (React/Vue/Angular) | Route change ≠ DOM settled; frameworks render async | MED | Post-navigation settle heuristic (MutationObserver quiescence, already used by the reveal tracker) before `read_flows`. Reuses shipped MutationObserver machinery. |

#### Anti-Features

| Feature | Why Requested | Why Problematic | Alternative |
| --- | --- | --- | --- |
| **Closed** shadow-DOM introspection | "Traverse all shadow roots" | `attachShadow({mode:'closed'})` returns `null` from `element.shadowRoot` — the internals are unreachable by design (web platform). Any claim to see them is fabricated. Prototype hooks injected at document-start MAY still observe sink *calls* originating inside a closed root (the hook is on the shared prototype), but the tree is NOT walkable. | Honestly report closed shadow roots as `NotObserved` for tree-walk; still capture sink calls that surface through the prototype hooks, labeled as such. |
| Full SPA state-space exploration (every reachable route/state) | "Crawl the whole app" | Combinatorial explosion, non-deterministic ordering → breaks seeded-ChaCha determinism and the net-free default test contract | Bounded, deterministic route enumeration driven by the GA budget; document coverage as best-effort, not exhaustive. |
| Executing framework template expressions to force render (e.g. AngularJS `{{}}` sandbox escapes) as a crawl primitive | Reveal more views | Crosses from observation into active exploitation; non-black-box; version-specific | Rely on real user-like navigation (link clicks, route dispatch) only. |

---

### AXIS 5 — Higher-fidelity taint (raises Firm vs Tentative honestly)

#### Differentiators

| Feature | Value Proposition | Complexity | Notes / dependency |
| --- | --- | --- | --- |
| Char/substring provenance (beyond FULL-marker match) | Today a flow is recorded ONLY on a full high-entropy marker (RT:MINOR-4). Substring provenance detects flows where the app splits/reencodes the marker, and locates the exact bytes that survived | HIGH | Requires relaxing the FULL-match rule *carefully*: a short substring is high-FP, so provenance must use a **long, still-high-entropy** sub-window + record offset/length. Changes `WireTaintFlow` (add matched-span metadata) and `taintCheck`. Central determinism/FP hazard — must ship a firing negative control. |
| Partial-flow detection | Marker partially reaches a sink (prefix/suffix stripped by validation) → evidence the input is *processed* toward a sink even if not fully | HIGH | Report as **Tentative** (processing observed, execution not proven). Depends on substring provenance. |
| Sanitizer-bypass witnesses | When a marker carrying active chars (`<`, `"`, `>`) reaches a sink **un-neutralized**, that's the difference between a dead and a live flow | HIGH | Compare injected special chars vs what arrives at the sink (captured surrounding bytes from Axis-1 context classification). A surviving `<img onerror>` primitive + execution ⇒ **Firm**; survival without execution ⇒ Tentative. Depends on Axis-1 value-context capture + shipped execution-XSS confirmation. |

#### Anti-Features

| Feature | Why Requested | Why Problematic | Alternative |
| --- | --- | --- | --- |
| Lowering the substring threshold to catch "more" flows | More findings | Short substrings collide with app data by chance → FP flood; violates the honest-fidelity contract and the deterministic-test guarantee | Keep a high-entropy minimum sub-window length; treat below-threshold as `NotObserved`. |
| Reporting Firm on flow-alone (no execution) | Fewer "weak" findings | Breaks the shipped Firm=flow+execution / Tentative=flow-alone invariant | Preserve the tiering exactly; substring/partial flows are Tentative until execution confirms. |
| Full dynamic taint-tracking VM (byte-accurate through all JS ops) | "Perfect provenance" | Not achievable via INIT_SCRIPT hooks in a black-box CDP sidecar; would need a instrumented JS engine (engine LOCKED to chromiumoxide+Chrome). Non-deterministic, out of scope | Hook-point provenance (source-seed + sink-capture) with span metadata — honest, bounded, deterministic. |

---

## Feature Dependencies

```
w_dom GA fitness term (flagship)
    └──requires──> countable detection events from:
                       ├── Axis-1 broadened sink oracle
                       ├── Axis-3 gadget oracles (clobbering / PP)
                       └── Axis-4 SPA route reveal
    └──requires──> src/evo/fitness.rs Weights contract (shipped)

Axis-1 sink breadth ──requires──> shipped taintCheck + WireTaintFlow (v4)
Axis-2 Trusted Types ──enhances──> Axis-1 (annotates which flows the browser actually blocks)
Axis-3 DOM clobbering ──requires──> Axis-1 sink-reachability gate (else FP flood)
Axis-3 PP-gadget reach ──requires──> Axis-1 hooked sinks + new marker shapes
Axis-4 SPA reveal ──requires──> shipped MutationObserver reveal tracker + DOM action dispatcher
Axis-4 open shadow DOM ──requires──> Element.prototype hooks (shipped, shared-proto)
Axis-5 char provenance ──requires──> WireTaintFlow span metadata (NEW) + taintCheck change
Axis-5 sanitizer-bypass ──requires──> Axis-1 value-context capture + shipped execution-XSS confirm

Axis-5 substring relaxation ──conflicts──> deterministic/net-free test contract (must be gated by entropy threshold)
Closed-shadow tree-walk ──conflicts──> web-platform reality (anti-feature)
Novel-gadget discovery ──conflicts──> black-box honesty (anti-feature)
```

### Dependency Notes

- **`w_dom` requires the oracles first:** the fitness term is a scalar over detection events; without broadened sinks + gadget + route reveals there is nothing to steer toward. Roadmap: oracles land before the fitness fold.
- **Trusted Types enhances (does not gate) Axis-1:** TT awareness re-labels Firm/Tentative honestly (enforcing-blocked vs report-only-live) but the sink hooks fire regardless.
- **DOM clobbering / PP reachability require the sink-reachability gate:** without requiring the clobbered/polluted value to reach a hooked sink, both become FP factories. The gate IS the FP boundary.
- **Char provenance conflicts with determinism unless entropy-thresholded:** the single central hazard; a firing negative control (a benign page where the sub-window would false-match at a lower threshold but must NOT at the shipped threshold) is mandatory.

## MVP Definition

### Launch With (v20.0 core)

- [ ] **Broadened native sink oracle** (Axis-1 table-stakes: `writeln`, `createContextualFragment`, `srcdoc`, `script.text/.textContent`, `setAttributeNS`, `window.open`) — table-stakes, pure INIT_SCRIPT, zero new crate.
- [ ] **Trusted Types mode observation + honest downgrade** (Axis-2 table-stakes) — prevents FP flows into browser-blocked sinks.
- [ ] **SPA route reveal** (hash + pushState/replaceState/popstate) + **open shadow-DOM traversal** (Axis-4 table-stakes) — the reach without which deeper oracles see one page.
- [ ] **`w_dom` GA fitness term** (Axis-4 differentiator, flagship) — closes the v4-deferred detection↔fitness loop; the milestone's reason to exist.
- [ ] **Char/substring provenance with entropy threshold + partial-flow Tentative** (Axis-5) — the fidelity uplift + its firing negative control.

### Add After Validation (v20.x)

- [ ] **Prototype-pollution source detection** (Axis-3) — honest, Firm-able source finding; add once markers/routing stable.
- [ ] **DOM-clobbering named-collision oracle** (Axis-3) — gated on sink-reachability; add after PP source proves the marker/gate pattern.
- [ ] **jQuery-family sink hooks** (Axis-1 differentiator) — conditional-load hooks, dedup against native.
- [ ] **TT policy-violation event capture + default-policy fallback** (Axis-2 differentiator).
- [ ] **Sanitizer-bypass witnesses** (Axis-5) — depends on Axis-1 value-context capture.

### Future Consideration (v21+)

- [ ] **Known-gadget PP reachability** (curated gadget-prop set → sink) — highest complexity honest claim; defer until source + clobbering oracles bed in.
- [ ] **Value-context classification at every sink** (HTML/attr/URL/code) — broad refactor of capture; high value but touches every hook.

## Feature Prioritization Matrix

| Feature | User Value | Implementation Cost | Priority |
| --- | --- | --- | --- |
| `w_dom` GA fitness term | HIGH | MEDIUM | P1 |
| Broadened native sink oracle (Axis-1 table-stakes) | HIGH | LOW | P1 |
| SPA route reveal (hash/pushState) | HIGH | MEDIUM | P1 |
| Open shadow-DOM traversal | MEDIUM | MEDIUM | P1 |
| Trusted Types mode observation + downgrade | MEDIUM | MEDIUM | P1 |
| Char/substring provenance + partial-flow | HIGH | HIGH | P1/P2 |
| Prototype-pollution source detection | HIGH | MEDIUM | P2 |
| DOM-clobbering named-collision oracle | MEDIUM | HIGH | P2 |
| jQuery-family sink hooks | MEDIUM | HIGH | P2 |
| TT policy-violation / default-policy fallback | MEDIUM | MEDIUM | P2 |
| Sanitizer-bypass witnesses | HIGH | HIGH | P2 |
| Known-gadget PP reachability | HIGH | HIGH | P3 |
| Value-context classification at every sink | MEDIUM | HIGH | P3 |

**Priority key:** P1 = must have for v20 launch · P2 = should have, add when possible · P3 = future.

## Competitor Feature Analysis

| Feature | PortSwigger DOM Invader (Burp) | Generic headless crawlers (Firecrawl-class) | EvoCrawl v20 approach |
| --- | --- | --- | --- |
| Sink/source coverage | Broad canary-based augmented-DOM sink list incl. jQuery | None (scrape-only, no taint) | Native-sink-first, jQuery as conditional differentiator; distinct `xss: taint` kind |
| Trusted Types | Aware; tests around TT | N/A | Observe mode, honest downgrade (report-only = non-mitigating) |
| DOM clobbering | Manual + docs | N/A | Named-collision oracle gated on sink reachability |
| Prototype pollution | Source detection + "scan for gadgets" (candidate, manual confirm) | N/A | Source detection (Firm-able) + known-gadget reachability (P3); **no novel-gadget claim** |
| SPA/shadow DOM | Manual navigation | JS-render only, no security oracle | GA-steered deterministic route reveal + open-shadow traversal; closed-shadow honestly `NotObserved` |
| Fitness-driven steering | None (manual tool) | None | Evolutionary `w_dom` term — the unique capability |

## Honesty-ceiling flags (where Firm/Tentative/Degraded/NotObserved apply)

- **Firm** requires flow **+ execution** (shipped invariant, preserved). Substring/partial flows, DOMParser flows, WS/ES-URL flows, PP-source-only, clobbering-without-sink → **Tentative** at most.
- **Enforcing Trusted Types** that blocks the marker → the sink did NOT fire → `NotObserved (TT-blocked)`, never Firm. **Report-only TT** is **non-mitigating** → flow reported live with a note.
- **Closed shadow DOM** internals → `NotObserved` for tree-walk (web-platform impossibility); prototype-hook sink calls surfacing through it are captured but labeled.
- **`NotObserved` ≠ `NotPresent`** everywhere: absence of a revealed route/gadget/flow is not proof of safety.
- **Novel-gadget discovery** and **closed-shadow introspection** are **anti-features** — structurally impossible to claim honestly black-box; explicitly out of scope.
- **Substring provenance** MUST stay above a high-entropy sub-window threshold; below-threshold matches are `NotObserved`, not findings (determinism + FP-control hazard, firing negative control required).

## Sources

- PortSwigger Web Security Academy — DOM-based XSS (sink/source list, jQuery `$()`/`attr()`, AngularJS, reflected/stored DOM): https://portswigger.net/web-security/cross-site-scripting/dom-based
- PortSwigger — DOM clobbering: https://portswigger.net/web-security/dom-based/dom-clobbering ; lab (attributes bypass HTMLJanitor): https://portswigger.net/web-security/dom-based/dom-clobbering/lab-dom-clobbering-attributes-to-bypass-html-filters
- PortSwigger — Client-side prototype pollution: https://portswigger.net/web-security/prototype-pollution/client-side ; KB 00200316 (PP source = user-controlled query/hash/JSON merged): https://portswigger.net/kb/issues/00200316_client-side-prototype-pollution ; DOM Invader gadget scan: https://portswigger.net/burp/documentation/desktop/tools/dom-invader/prototype-pollution ; blog: https://portswigger.net/blog/finding-client-side-prototype-pollution-with-dom-invader
- PortSwigger — DOM Invader (canary sinks/sources, PP gadget scan): https://portswigger.net/burp/documentation/desktop/tools/dom-invader ; https://portswigger.net/blog/introducing-dom-invader
- Sources-And-Sinks cheatsheet (extended sink taxonomy incl. WebSocket-URL, storage, JSON, DOM-data): https://github.com/Sivnerof/Sources-And-Sinks-Cheatsheet
- HackTricks — DOM XSS sink list (incl. `range.createContextualFragment`, `execCommand`): https://hacktricks.wiki/en/pentesting-web/xss-cross-site-scripting/dom-xss.html ; DOM clobbering: https://hacktricks.wiki/en/pentesting-web/xss-cross-site-scripting/dom-clobbering.html
- OWASP DOM Clobbering Prevention Cheat Sheet (named-property collision, DOMPurify default removal): https://cheatsheetseries.owasp.org/cheatsheets/DOM_Clobbering_Prevention_Cheat_Sheet.html
- W3C Trusted Types spec (default-policy fallback: enforcing throws, report-only uses original value): https://www.w3.org/TR/trusted-types/
- MDN — CSP `require-trusted-types-for` / `trusted-types` (enforcement gating): https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/trusted-types ; CSP report-only guide: https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
- uriports — Trusted Types violation reports as IDS signal: https://www.uriports.com/blog/csp-trusted-types/ ; canhas.report default-policy behavior: https://canhas.report/trusted-types-default-policy
- MDN — Hash routing / History API (SPA client-side routes): https://developer.mozilla.org/en-US/docs/Glossary/Hash_routing ; Chrome Navigation API: https://developer.chrome.com/docs/web-platform/navigation-api
- Grounding (shipped code): `sidecar/src/main.rs` (INIT_SCRIPT sink hooks, `taintCheck`, `taint_seed_script`, `taint_nav_url`), `src/evo/sidecar_executor.rs` (v4 `xss: taint` Firm/Tentative tiering), `.planning/codebase/MAP.md` v4 addendum (phase 24 DOM taint).

---
*Feature research for: EvoCrawl v20.0 deep client-side DOM-XSS (evolutionary taint, SPA reach, gadget chains)*
*Researched: 2026-07-24*
