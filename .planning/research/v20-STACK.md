# Stack Research

**Domain:** DAST / deep client-side DOM-XSS detection via a chromiumoxide CDP browser sidecar (EvoCrawl v20.0)
**Researched:** 2026-07-24
**Confidence:** HIGH (CDP surface verified against local crate source `chromiumoxide_cdp-0.9.1`; browser-API semantics graded per-item below)

## TL;DR verdict

**No new crate is required for any of the four v20 axes. The default dependency graph (sha `a7753795…`) stays byte-unchanged: zero recommendations touch the core `evocrawl` graph.** All four axes are reachable with (a) CDP commands *already generated* into `chromiumoxide_cdp-0.9.1` (the whole DevTools protocol is code-generated, so every domain/command below is present even at `default-features = false`), and (b) more sophisticated injected JavaScript in the sidecar's `INIT_SCRIPT` / seed scripts. The `sidecar/` graph gains **zero** new crates under the primary recommendation. One *optional* fidelity nicety (structured binding callbacks) is already covered by chromiumoxide's built-in `expose_function` — still zero new crates.

This matches the constraint intent: "most depth is achievable in the sidecar's injected JS (`INIT_SCRIPT`) + existing wire types."

## Recommended Stack

### Core Technologies (all ALREADY present — no additions)

| Technology | Version | Purpose | Why Recommended |
| --- | --- | --- | --- |
| chromiumoxide (core) | 0.9.1, `default-features = false`, `features=["bytes"]` | CDP transport + high-level `Page`/`Browser` | LOCKED engine (BUILD-06). The whole CDP is code-generated; `Page::execute<T: Command>` sends any raw command, so no capability gap forces a new dep. |
| chromiumoxide_cdp | 0.9.1 (transitive) | Generated CDP domain/command/event types | Contains **every** domain needed below: `page`, `dom`, `dom_debugger`, `dom_snapshot`, `fetch`, `network`, `runtime`, `target`. Verified by enumerating `pub mod` in `src/cdp.rs`. |
| Injected JS (`INIT_SCRIPT` + seed scripts) | in-repo string constants | Sink/source hooks, TrustedTypes/proto-pollution/clobbering oracles, char-provenance taint | Runs at `document-start` via `Page.addScriptToEvaluateOnNewDocument`; pure browser-side, no Rust dep, no wire change beyond existing `WireTaintMarker`/`WireTaintFlow` (extend fields, not crates). |

### Supporting Libraries

**None.** No supporting library is recommended or required. The primary recommendation is **zero new crates in either graph**.

### Development Tools

| Tool | Purpose | Notes |
| --- | --- | --- |
| existing seeded-ChaCha net-free harness | deterministic default tests | Real-Chrome paths stay `#[ignore]` + `--features sidecar`; determinism/FP-control remains the central hazard (unchanged by v20). |

---

## Axis-by-axis CDP / browser-API mapping

### Axis 1 — DOM-XSS-reveal GA fitness term (`w_dom`)
Pure **core-side** GA/fitness plumbing (mirrors shipped `w_discover`/`w_novel_ops` in `src/evo/fitness.rs`). Its *input signal* is the sidecar's already-shipped `SidecarResponse.taint_flows` / `xss_execution` mapped back through `src/evo/sidecar_executor.rs`. **No CDP command, no crate, no wire-type addition** — the flow/execution signal already crosses the wire (`proto::WireTaintFlow`, `SidecarResponse.xss_execution`). v20 only needs to *consume* it as a fitness term.
- **Crate cost:** zero. **Graph:** touches core only in fitness math (no new dep — same as `w_discover`).
- **Confidence:** HIGH.

### Axis 2 — SPA / framework-aware reach (client-side routing, view transitions, shadow DOM)

| Need | CDP command / event (verified present) | Notes |
| --- | --- | --- |
| Detect hash / `history.pushState` / `replaceState` in-document navigation | **`Page.navigatedWithinDocument`** event (`EventNavigatedWithinDocument`, cdp.rs:610) | The canonical SPA-route signal: fires on same-document URL change without a full nav. Subscribe via existing `page.event_listener::<EventNavigatedWithinDocument>()`. |
| Frame-level nav / route settle | **`Page.frameNavigated`**, **`Page.lifecycleEvent`** (`EventLifecycleEvent`, cdp.rs:607; `SetLifecycleEventsEnabledParams`, cdp.rs:91632) | `lifecycleEvent` (`networkIdle`, `load`, `DOMContentLoaded`) gives a deterministic settle beyond the current fixed 120 ms `settle()` sleep — reduces nondeterminism. |
| Drive client-side routing | No CDP command needed — dispatch from injected JS: `history.pushState`, `location.hash=…`, or click SPA `<a>` (framework listeners already fire via existing `__evocrawl_do` dispatched events) | React/Vue/Angular routers listen on `popstate`/click; the existing event-dispatch dispatcher already triggers them. Enumerate route candidates in-JS (scan `[routerLink]`, `a[href^="#"]`, `data-*` router attrs). |
| Shadow-DOM / web-component sink traversal | **`DOM.getDocument`/`getFlattenedDocument`/`describeNode` with `pierce: true`** (`DescribeNodeParams.pierce`, cdp.rs:43569); **`DOM.shadowRootPushed` / `shadowRootPopped`** events (cdp.rs:447-448) | `pierce:true` flattens open shadow roots so element resolution + sink scanning reach shadow subtrees. **Closed** shadow roots are NOT observable via CDP OR JS — a hard limit (see Caveats). Better in practice: hook `Element.prototype.attachShadow` in `INIT_SCRIPT` to retain a handle to every root (incl. `mode:"closed"`) at creation time — pure JS, zero crate. |
- **Crate cost:** zero. **Graph:** sidecar JS + generic `page.execute(...)`; no new dep.
- **Confidence:** HIGH for open shadow DOM + pushState/hashchange; MEDIUM for closed shadow roots (requires the `attachShadow` interception trick, verified as a standard technique but browser-version sensitive).

### Axis 3 — Broadened sink/source oracle + client-side gadget families

| Family | Observable purely from injected JS? | Hook surface |
| --- | --- | --- |
| Trusted Types-aware detection | YES | `window.trustedTypes` present ⇒ CSP `require-trusted-types-for 'script'` may be active. Hook `trustedTypes.createPolicy` and wrap the returned policy's `createHTML`/`createScript`/`createScriptURL` to observe the *pre-sanitizer* string reaching a sink (records a flow even when the sink itself receives a `TrustedHTML` object). Detect `default` policy registration (a common bypass gadget). |
| DOM clobbering | YES | Named-property access: `window[name]` / `document[name]` resolving to an element (not undefined) is the clobbering primitive. From JS, after DOM settle, probe candidate names and check `Object.getOwnPropertyDescriptor`/`typeof window[x] === 'object' && x instanceof Element`. Sentinel: seed an `id=`/`name=` element and confirm it shadows an expected global. |
| Prototype pollution → gadget | YES | Set `Object.prototype` sentinels in `INIT_SCRIPT` **before** page scripts run (e.g. define a getter tripwire on `Object.prototype.__evocrawl_pp` / poison-key probes), then observe whether the app's merge/clone code reads them. Forward taint: seed a marker via a pollution vector and watch it surface at a hooked sink (`innerHTML`, `script.src`). |
| CDP-side reinforcement (optional) | — | `DOMDebugger.setDOMBreakpoint` / attribute-modified breakpoints exist (`dom_debugger` module, cdp.rs:48419) if event-driven sink observation is ever preferred over polling — but JS hooks are simpler and already the established pattern. Not recommended for v20 (adds nondeterminism). |
- **Crate cost:** zero. **Graph:** all in `INIT_SCRIPT` JS.
- **Confidence:** HIGH (all three families are standard client-side JS-observable primitives; `window.trustedTypes` is a real, shippable API in the pinned Chrome).

### Axis 4 — Higher-fidelity taint (char/substring provenance, partial flow, sanitizer-bypass witnesses)

Current fidelity (`sidecar/src/main.rs` `taintCheck`) is **FULL-marker `indexOf` match only** (RT:MINOR-4). To raise fidelity **purely in injected JS**:

- **Char/substring provenance:** at each hooked sink, instead of `indexOf(marker) === -1`, compute the longest common substring / matched span of `marker` in the sink value and record `{matched_len, marker_len, offset}`. Pure JS string ops — no crate. Wire it through by adding fields to `WireTaintFlow` (existing crate `evocrawl-sidecar-proto`, **not** a new crate — `#[serde(default)]` keeps back-compat, exactly as `taint_markers` was added).
- **Partial-flow detection:** a flow where `0 < matched_len < marker_len` ⇒ the value was transformed/truncated (encoded, substring'd) between source and sink — a *Tentative* (flow-alone) signal, distinct from a *Firm* full-marker+execution flow. Preserves the `Firm = flow+execution` / `Tentative = flow-alone` vocab.
- **Sanitizer-bypass witnesses:** wrap DOMPurify-style entry points if present (`window.DOMPurify.sanitize`) and the TrustedTypes policy callbacks (Axis 3) to capture the (input, output) pair; a witness = marker present in *input* but the sink still executes / the marker survives sanitization in a dangerous context. All JS.
- **Where a crate *could* be argued** (and why it still isn't needed): a Rust-side fuzzy/substring matcher (e.g. `aho-corasick`, `memchr`, `regex`) — but the matching happens **in the browser JS at the sink**, not in Rust, so no Rust matcher is pulled in. If a future design moved matching Rust-side over the wire, candidates would be **`memchr`** and **`aho-corasick`** (both pure-Rust, no `*-sys`/OpenSSL/native-tls/aws-lc/protoc — banned-class-clean) and would land **only in the disjoint `sidecar/` graph**. **v20 does NOT need them; do not add.**
- **Crate cost:** zero (matching stays in JS). **Graph:** JS + `proto` field additions (no new crate).
- **Confidence:** HIGH that char-provenance + partial-flow are pure-JS achievable; MEDIUM on sanitizer-bypass *completeness* (depends on which sanitizer the target uses; oracle must ship a firing negative control per the honesty rule).

---

## chromiumoxide 0.9.1 known limits (no-fetcher build)

| Limit | Impact on v20 | Verified |
| --- | --- | --- |
| `default-features = false` drops the **fetcher** (auto Chrome download + rustls/zip/native-tls) | None — by design the sidecar drives a **user-provided** Chrome (`EVOCRAWL_CHROME` / auto-detect). This is what keeps the banned classes out of even the sidecar graph. | `sidecar/Cargo.toml` comment + build ships today |
| High-level `Page` helpers are thin; not every CDP param is surfaced by a named method (e.g. `addScriptToEvaluateOnNewDocument` `world_name`/`run_immediately`, `Fetch.enable` `patterns`) | None — `Page::execute<T: Command>` (page.rs:235) sends **any** generated command with full params. `AddScriptToEvaluateOnNewDocumentParams` exposes `world_name`, `include_command_line_api`, `run_immediately` (cdp.rs:88744). Use raw `execute` when a helper is missing. | source-verified |
| Fixed `settle()` sleep (120 ms) is the current nav-settle primitive | Not a crate limit — `Page.lifecycleEvent`/`networkIdle` (present) can replace it for determinism if desired. | cdp.rs:91632 |
| Closed shadow roots not exposed by `pierce` | Real browser limit (not chromiumoxide). Mitigate with `attachShadow` JS interception. | web-platform behavior |

---

## Fetch/Network interception granularity (Axis-2 nav-path confirmation)

The shipped egress gate (`spawn_interceptor`) uses `Fetch.enable` with default (all-request) interception and `Fetch.requestPaused` → continue/fail. Verified that the Fetch domain supports **`RequestPattern { url_pattern, resource_type, request_stage }`** (`EnableParams.patterns`, cdp.rs fetch module) and **`RequestStage { Request, Response }`**. Consequences for v20's new nav paths:
- SPA in-document navigations (`pushState`/`hashchange`) **do not issue a network request**, so they are *not* an egress concern — the client-side rate limiter should key on `navigatedWithinDocument` too if route changes should be throttled, but the scope/method/destructive gate is unaffected.
- All **sub-resource** requests a new route triggers (XHR/fetch/`script.src`) already flow through `Fetch.requestPaused` (default pattern = all resource types), so the existing scope→method→destructive gate (mirroring the single core `Harness` order) **already covers** the new SPA-reachable request surface. No change to the gate's security contract.
- **Confidence:** HIGH.

---

## Alternatives Considered

| Recommended | Alternative | When to Use Alternative |
| --- | --- | --- |
| JS `Proxy`/getter hooks in `INIT_SCRIPT` for sink observation | CDP `DOMDebugger.setDOMBreakpoint` event-driven observation | Only if a future design needs breakpoint-accurate attribution; rejected for v20 (adds nondeterminism, violates the deterministic-default-test hazard). |
| Substring/provenance matching in browser JS | Rust-side `memchr`/`aho-corasick` matching over the wire | Only if matcher must be Rust-side; then sidecar-graph-only, banned-class-clean. Not needed for v20. |
| `chromiumoxide::expose_function` (built-in `AddBinding`+`BindingCalled`) for structured JS→Rust callbacks | Poll `window.__evocrawl` via `evaluate_expression` (current approach) | Current polling is deterministic (single post-settle read, RT-avoiding). Keep polling; bindings only if push-based structured events are later required — still zero new crates (built into chromiumoxide, page.rs:326). |

## What NOT to Use

| Avoid | Why | Use Instead |
| --- | --- | --- |
| Any new **default-graph** crate | Breaks locked sha `a7753795…` + nm cfg-coverage; out-of-scope per invariant | Nothing — v20 needs no core dep |
| Re-enabling chromiumoxide `fetcher` / adding `rustls`/`native-tls`/`zip` | Pulls banned classes into the sidecar graph | Keep `default-features = false`; user-provided Chrome |
| Any `*-sys` / OpenSSL / aws-lc / protoc crate (even sidecar-side) | Banned class; violates BUILD-06 self-containment intent | Pure-Rust only; prefer zero crates |
| A separate DOM/HTML parser crate (e.g. `scraper`, `html5ever`) | The **live browser DOM** is the ground truth; parsing serialized HTML loses shadow-DOM/runtime state and adds deps | Query the live DOM via injected JS / `DOM` domain with `pierce` |

## Stack Patterns by Variant

**If closed shadow roots matter:**
- Hook `Element.prototype.attachShadow` in `INIT_SCRIPT` at document-start and retain roots in `window.__evocrawl`.
- Because CDP `pierce` and JS traversal both cannot reach a closed root after creation.

**If nav-settle nondeterminism becomes a test hazard:**
- Replace `settle()` sleep with `Page.lifecycleEvent` (`networkIdle`) gating.
- Because a fixed sleep is both slow and flaky; the lifecycle event is deterministic.

## Version Compatibility

| Package A | Compatible With | Notes |
| --- | --- | --- |
| chromiumoxide 0.9.1 (`default-features=false`, `bytes`) | user-provided Chrome/Chromium (new-headless) | Ships today; whole CDP generated regardless of features. |
| evocrawl-sidecar-proto (serde-only) | both core (musl) + sidecar (gnu) | Extend `WireTaintFlow` with `#[serde(default)]` fields — no new crate, back-compatible (same pattern that added `taint_markers`). |

## Unknowns / to validate in ROADMAP

1. **Exact pinned-Chrome version** the user provides governs `window.trustedTypes` + `attachShadow`-closed availability. Both are stable in modern Chrome, but the honest-coverage rule demands a **firing negative control** per family on the actual target Chrome. (Confidence MEDIUM until pinned.)
2. **`navigatedWithinDocument` coverage across frameworks** — Angular's `HashLocationStrategy` vs. `PathLocationStrategy` both emit it, but exotic routers using only internal state (no URL change) won't fire it; those need DOM-mutation-based route detection (already have `MutationObserver`). (Confidence MEDIUM.)
3. **Prototype-pollution sentinel non-interference** — poisoning `Object.prototype` before page scripts risks perturbing the app (false positives/crashes). Must gate behind a probe-then-restore pattern and a negative control. (Confidence MEDIUM — determinism/FP hazard, flag to red-team.)
4. Whether `w_dom` fitness term should weight *Firm* (flow+execution) above *Tentative* (partial/flow-alone) — a GA-tuning decision for REQUIREMENTS, not a stack question.

## Sources

- `~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/chromiumoxide_cdp-0.9.1/src/cdp.rs` — enumerated `pub mod` domains (dom, dom_debugger, dom_snapshot, fetch, network, page, runtime, target); verified `EventNavigatedWithinDocument` (610), `EventLifecycleEvent` (607), `SetLifecycleEventsEnabledParams` (91632), `DomShadowRootPushed/Popped` (447-448), `DescribeNodeParams.pierce` (43569), `AddScriptToEvaluateOnNewDocumentParams{source,world_name,include_command_line_api,run_immediately}` (88744), Fetch `RequestPattern{url_pattern,resource_type,request_stage}` + `RequestStage{Request,Response}` + `EnableParams.patterns`, `AddBindingParams` (18587) / `EventBindingCalled`. HIGH confidence (source of truth).
- `~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/chromiumoxide-0.9.1/src/page.rs` — `execute<T:Command>` (235), `event_listener` (313), `expose_function`→`AddBindingParams` (326-334), `evaluate_on_new_document` (1274). Confirms any raw CDP command is reachable. HIGH.
- `sidecar/src/main.rs`, `proto/src/lib.rs`, `sidecar/Cargo.toml` (in-repo) — established `INIT_SCRIPT` hook pattern, `taintCheck` full-marker match, `WireTaintMarker`/`WireTaintFlow`, `default-features=false` no-fetcher build, Fetch-interception egress gate order. HIGH.
- Web-platform semantics (Trusted Types `window.trustedTypes.createPolicy`, DOM clobbering named-property access, `Object.prototype` gadget, closed `attachShadow` opacity) — standard, verified-by-spec browser behavior; graded MEDIUM where Chrome-version-sensitive, flagged in Unknowns.

---
*Stack research for: EvoCrawl v20.0 deep client-side DOM-XSS (STACK dimension)*
*Researched: 2026-07-24*
