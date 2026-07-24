# Architecture Research — v20.0 Deep DOM-XSS Integration

**Domain:** Integration architecture for four v20 axes into the shipped Tier-5 sidecar/taint/GA/wire/report stack
**Researched:** 2026-07-24
**Confidence:** HIGH (every structural claim grounded in file:line reads)

---

## 0. Orientation — The Existing Architecture

```
┌──────────────────────────────────────────────────────────────────────────────┐
│  evocrawl (default, musl-static)                                             │
│                                                                              │
│  src/crawl.rs::run_esm()                                                     │
│    ├── WeightedFitness { w_submit, w_fill, w_surface, w_state, p_invalid }   │
│    │   #[cfg(discover)] w_discover, w_novel_ops                              │
│    │                                                                          │
│    ├── Engine::run()  [src/evo/mod.rs]                                        │
│    │   └── executor.evaluate(seq) → SequenceOutcome                          │
│    │       └── executor.observed_reveal() → Option<ObservedRevealMap>        │
│    │                                                                          │
│    └── SidecarExecutor (or DefaultExecutor) [src/evo/sidecar_executor.rs]   │
│        ├── taint_markers: Vec<WireTaintMarker>   (minted by TaintGen)        │
│        ├── absorb(SidecarResponse) → SequenceOutcome                         │
│        │   ├── taint_flows → TaintFinding{url,source,sink,confidence}        │
│        │   └── reveal_edges → ObservedRevealMap                              │
│        └── taint_findings() accessor → NOT fed to GA fitness (v4 deferred)  │
│                                                                              │
│  proto/src/lib.rs  (serde-only, browser-free, shared crate)                 │
│    SidecarRequest { url, genes, policy, taint_seed, taint_markers }         │
│    SidecarResponse { … taint_flows: Vec<WireTaintFlow>, … }                 │
│                                                                              │
│  src/report.rs                                                               │
│    EvoProvenance { …, taint_flows: Vec<TaintFlowRecord> }                   │
│    TaintFlowRecord { url, source, sink, confidence }                         │
│                                                                              │
│  src/detect/sarif.rs                                                         │
│    taint_rule() + taint_result() → "xss: taint" CWE-79                     │
└──────────────────────────────────────────────────────────────────────────────┘
         JSON/stdio stdio
         ↕ (line-delimited, dep-free proto crate)
┌──────────────────────────────────────────────────────────────────────────────┐
│  evocrawl-sidecar (gnu, opt-in — physically disjoint dep graph)              │
│                                                                              │
│  sidecar/src/main.rs                                                         │
│    INIT_SCRIPT (document-start, addScriptToEvaluateOnNewDocument)            │
│    ├── taintCheck(sink, val) — FULL marker match only                        │
│    ├── hookSetter / hookMethod — 11 sinks hooked                             │
│    ├── MutationObserver — DOM reveal tracking                                │
│    └── window.__evocrawl_do — gene dispatcher                               │
│                                                                              │
│    taint_seed_script() — seeds windowName/storage/referrer/postMessage       │
│    taint_nav_url()     — location.hash via URL fragment                      │
│    read_flows()        — post-settle JSON.stringify poll                     │
│    spawn_interceptor() — CDP Fetch: scope→destructive→method gate           │
└──────────────────────────────────────────────────────────────────────────────┘
```

The **critical gap v20 closes**: `taint_findings()` is accumulated by the executor but never
surfaced into `SequenceOutcome`, so the `WeightedFitness::score` never sees it — the GA cannot
steer toward client-side-injectable surface. All four axes add depth on top of this base.

---

## 1. System Overview — v20 Axes Mapped to Components

```
┌──────────────────────────────────── v20 Axes ────────────────────────────────────┐
│  Axis 1: w_dom FITNESS TERM                                                      │
│    src/evo/execute.rs       SequenceOutcome.taint_flow_count (NEW field)         │
│    src/evo/sidecar_executor.rs  absorb() MODIFIED — emit per-eval delta          │
│    src/evo/fitness.rs       Weights.w_dom + score() let-f rebind (NEW term)      │
│                                                                                  │
│  Axis 2: SPA / FRAMEWORK REACH                                                   │
│    sidecar/src/main.rs      INIT_SCRIPT SPA hooks (NEW JS in existing const)    │
│    proto/src/lib.rs         SidecarResponse.spa_routes Vec<String> (NEW field)  │
│    sidecar/src/main.rs      Driver::run — read spa_routes → discovered_urls      │
│                                                                                  │
│  Axis 3: BROADENED SINKS/SOURCES + GADGET FAMILIES                              │
│    sidecar/src/main.rs      INIT_SCRIPT new sink hooks + source seeding          │
│    src/evo/default_executor.rs  TAINT_SOURCES expansion                          │
│    sidecar/src/main.rs      taint_seed_script() new source branches              │
│    proto/src/lib.rs         WireTaintFlow.gadget_chain (NEW optional field)     │
│    src/report.rs            TaintFlowRecord.gadget_chain (NEW optional field)   │
│                                                                                  │
│  Axis 4: HIGHER-FIDELITY TAINT                                                   │
│    proto/src/lib.rs         WireTaintMarker.anchor (NEW optional field)          │
│    proto/src/lib.rs         WireTaintFlow.partial (NEW bool field)               │
│    sidecar/src/main.rs      taintCheck() EXTENDED — partial anchor match path    │
│    src/evo/sidecar_executor.rs  TaintFinding.partial (NEW field)                 │
│    src/report.rs            TaintFlowRecord.partial (NEW optional field)         │
└──────────────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Axis 1 — DOM-XSS-Reveal GA Fitness Term (w_dom)

### The Gap

The v4-deferred integration point is explicit in the MAP.md v4 addendum: "Detection-only in v4 (does NOT feed evo fitness)." After `Engine::run` completes, `taint_findings()` is read at `src/crawl.rs:585-600` and folded into `EvoProvenance.taint_flows`, but the GA never saw the taint count during any generation's fitness scoring.

### Integration Points

**MODIFIED: `src/evo/execute.rs:SequenceOutcome` (line ~18)**

Add one cfg-gated field following the exact `w_novel_ops` / `confirmed_undoc_ops` precedent:

```rust
/// v20.0 DOM-XSS: count of NEW distinct source→sink taint flows recorded in THIS eval
/// (the per-eval delta, not the accumulated run total). The ONLY quantity `w_dom` rewards —
/// a repeated flow (already in taint_findings) contributes zero. Absent under `default`;
/// skip-if-zero ⇒ default SequenceOutcome serialized form is byte-identical.
#[cfg(feature = "dom-xss")]
#[serde(default, skip_serializing_if = "usize_is_default")]
pub taint_flow_count: usize,
```

The field MUST be a **per-eval delta** (new distinct flows discovered in this one sequence
evaluation), not the accumulated total. This is the only way the fitness reward steers the GA
toward sequences that surface new taint paths — rewarding a sequence that keeps finding the
same already-known flows would inflate fitness artificially.

**MODIFIED: `src/evo/sidecar_executor.rs:absorb` (line ~265–298)**

The current `absorb` accumulates findings into `self.taint_findings` across the run.  To expose
the per-eval delta:

```rust
// Before the flow loop, snapshot the current count.
let pre_len = self.taint_findings.len();
// … existing loop: for flow in &resp.taint_flows { … push if not dup … }
let new_count = self.taint_findings.len() - pre_len;

// Populate the SequenceOutcome delta field.
#[cfg(feature = "dom-xss")]
{ outcome.taint_flow_count = new_count; }
```

The `absorb` method must return a mutable `SequenceOutcome` (currently it builds and returns it
directly), so the delta write is straightforward before the return.

**MODIFIED: `src/evo/fitness.rs:Weights` (line ~18–50)**

Follow the `w_novel_ops` pattern exactly:

```rust
/// v20.0 DOM-XSS (DOM-FIT-01): reward per NEW distinct source→sink taint flow surfaced in
/// this eval (the per-eval delta from SequenceOutcome.taint_flow_count). Steers the GA toward
/// client-side-injectable surface. Default 15.0 is BELOW w_surface(20) — surface exploration
/// still leads when noisy — and ABOVE w_submit(10) since a new taint path is high-value.
/// Absent under `default` ⇒ the shipped Weights is byte-identical (five-field struct).
#[cfg(feature = "dom-xss")]
pub w_dom: f64,
```

Default value rationale: 15.0 (= w_state) — a new DOM taint path is about as valuable as a
novel server-side state, but below w_surface(20) so surface exploration still leads if taint
is noisy. This is a pre-registered ablation knob: zero-it to disable DOM steering.

**MODIFIED: `src/evo/fitness.rs:Default for Weights` (line ~52–75)**

```rust
#[cfg(feature = "dom-xss")]
w_dom: 15.0,
```

**MODIFIED: `src/evo/fitness.rs:WeightedFitness::score` (line ~106–135)**

Append at the END of the existing `let-f` rebind chain, after the `w_novel_ops` line:

```rust
// DOM-FIT-01: the DOM-taint steering dimension. Rewards ONLY the per-eval delta of NEW
// distinct source→sink flows (taint_flow_count). A repeated flow (already found) scores
// zero — no reward inflation. Dead under `default` ⇒ shipped fitness unchanged.
#[cfg(feature = "dom-xss")]
let f = f + (o.taint_flow_count as f64) * w.w_dom;
```

The `let-f` chain pattern (never `let mut f`) is the load-bearing byte-stability mechanism
established at P110. Adding a new link at the END is safe — all previous links compile to
nothing under `default`, so the v4 default score is byte-identical.

### Fitness-Contract-Stability Check

Under `default` (no `dom-xss` feature):
- `SequenceOutcome` has no `taint_flow_count` field → unchanged struct, same serde layout
- `Weights` has no `w_dom` field → same five-field struct, same defaults
- `score()` has no `w_dom` term → identical computation

Under `#[cfg(feature = "dom-xss")]`:
- `SequenceOutcome` gains one `usize` field, `skip_serializing_if = "usize_is_default"` → a default executor always emits 0, so the JSON output is byte-identical for any non-sidecar run
- `Weights` gains `w_dom: 15.0` → existing tests that construct `Weights` explicitly must add the field; the `Default` impl is extended but backward-compatible JSON deserialization holds (no `serde(deny_unknown_fields)` on `Weights`)

### Surfacing via Executor Trait

The GA engine reads `executor.observed_reveal()` to close the PM↔ESM loop. The DOM-XSS fitness
term does NOT need a new `Executor` trait method — it operates through `SequenceOutcome.taint_flow_count`
which is returned by `absorb`, which is called inside `evaluate`. The fitness score sees it
immediately in `Engine::evaluate` at `src/evo/mod.rs:~349`:

```rust
let outcome = executor.evaluate(s).await;
pop.push(Scored::new(s.clone(), fitness.score(&outcome)));
```

No trait change is required. The GA steers toward taint-producing sequences automatically.

---

## 3. Axis 2 — SPA / Framework-Aware Reach

### Integration Points

**MODIFIED: `sidecar/src/main.rs:INIT_SCRIPT` (line ~39, the `const INIT_SCRIPT: &str` literal)**

The INIT_SCRIPT is pure JS injected via `page.evaluate_on_new_document(INIT_SCRIPT)` at
`sidecar/src/main.rs:272`. Adding new JS to this constant costs zero new crates and nothing
in the default graph (the sidecar dep graph is already disjoint).

New hooks to add to the existing `(function() { … })()` IIFE:

```js
// ── SPA routing (v20 Axis 2) ──
// Track client-side route transitions via history API + hash changes.
st.spa_routes = [];
function recordRoute(url) {
  try {
    if (url && st.spa_routes.indexOf(url) === -1) st.spa_routes.push(String(url));
  } catch(e) {}
}
// history.pushState / replaceState (React Router, Vue Router, Angular)
try {
  var _push = history.pushState;
  history.pushState = function(state, title, url) {
    var r = _push.apply(this, arguments);
    if (url) recordRoute(String(url));
    return r;
  };
  var _replace = history.replaceState;
  history.replaceState = function(state, title, url) {
    var r = _replace.apply(this, arguments);
    if (url) recordRoute(String(url));
    return r;
  };
} catch(e) {}
// hashchange / popstate (hash-based routing)
try {
  window.addEventListener('hashchange', function() {
    recordRoute(window.location.href);
  });
  window.addEventListener('popstate', function() {
    recordRoute(window.location.href);
  });
} catch(e) {}
// Shadow DOM sink traversal: intercept attachShadow to re-hook innerHTML on shadow roots.
try {
  var _attachShadow = Element.prototype.attachShadow;
  Element.prototype.attachShadow = function(init) {
    var shadow = _attachShadow.call(this, init);
    // Re-hook innerHTML on shadow root's Element.prototype (same prototype chain,
    // but explict re-hook for closed-mode roots).
    hookSetter(shadow.constructor.prototype || Element.prototype, 'innerHTML', 'shadowRoot:innerHTML');
    return shadow;
  };
} catch(e) {}
```

**Implementation note on shadow DOM**: the existing `hookSetter(Element.prototype, 'innerHTML', ...)` at line ~90 DOES apply to shadow DOM elements (they're `Element` instances). The `attachShadow` override above adds a belt-and-suspenders hook for closed-mode shadow roots and explicitly labels the sink `shadowRoot:innerHTML` so findings are distinct.

**NEW: `proto/src/lib.rs:SidecarResponse`** — add one skip-if-empty field:

```rust
/// SPA routes discovered via client-side navigation (history.pushState/replaceState,
/// hashchange, popstate) during gene execution. Empty on the default path and on
/// non-SPA pages — `skip`-omitted so pre-v20 response JSON is byte-identical.
#[serde(default, skip_serializing_if = "Vec::is_empty")]
pub spa_routes: Vec<String>,
```

**MODIFIED: `sidecar/src/main.rs:Driver::run`** — after `settle()` (line ~303), add:

```rust
// SPA routes discovered via client-side navigation.
let spa_routes = eval_str_array(
    &page,
    "(window.__evocrawl && window.__evocrawl.spa_routes) || []"
).await;
// Merge into discovered_urls (already scope-filtered below).
resp.spa_routes = spa_routes.clone();
// Also fold into discovered_urls so the existing frontier feed picks them up.
resp.discovered_urls.extend(spa_routes);
```

**MODIFIED: `src/evo/sidecar_executor.rs:absorb`** — the `spa_routes` field in `SidecarResponse`
will be automatically folded into `discovered_urls` on the sidecar side (see above), so `absorb`
needs no change — the existing dedup loop at line ~299 will handle them.

### Framework-Specific View Transitions

For React/Vue/Angular component-level transitions that do NOT emit `pushState` (e.g., conditional
renders via `useState`), the MutationObserver in `INIT_SCRIPT` (lines ~130–150) already fires
on `addedNodes`. The `record` function captures `[name]`/`[id]` attributes. For v20, extend
`record` to also capture `data-route`, `data-view`, and `aria-current="page"` attributes:

```js
function record(el) {
  try {
    var k = (el.getAttribute && (
      el.getAttribute('name') || el.getAttribute('id') ||
      el.getAttribute('data-route') || el.getAttribute('data-view')
    ));
    if (k) st.revealed.push(k);
    // Also capture newly-rendered hrefs (SPA link injection).
    if (el.tagName === 'A' && el.href) recordRoute(el.href);
  } catch(e) {}
}
```

This costs nothing beyond the existing MutationObserver call budget.

---

## 4. Axis 3 — Broadened Sink/Source Oracle + Gadget Families

### New Sinks in INIT_SCRIPT

The existing 11 sinks are: `eval`, `Function`, `innerHTML`, `outerHTML`, `insertAdjacentHTML`,
`document.write`, `setAttribute`, `script.src`, `setTimeout` (string), `setInterval` (string),
`location.assign/replace/href`.

**New sinks to add** (DOM clobbering, Trusted Types, prototype pollution):

```js
// ── Trusted Types sinks (v20 Axis 3) ──
// trustedTypes.createPolicy / createHTML / createScript / createScriptURL intercept.
try {
  if (window.trustedTypes && window.trustedTypes.createPolicy) {
    var _createPolicy = window.trustedTypes.createPolicy.bind(window.trustedTypes);
    window.trustedTypes.createPolicy = function(name, rules) {
      var wrapped = {};
      if (rules.createHTML)   wrapped.createHTML   = function(v) { taintCheck('trustedTypes:createHTML', v); return rules.createHTML(v); };
      if (rules.createScript) wrapped.createScript = function(v) { taintCheck('trustedTypes:createScript', v); return rules.createScript(v); };
      if (rules.createScriptURL) wrapped.createScriptURL = function(v) { taintCheck('trustedTypes:createScriptURL', v); return rules.createScriptURL(v); };
      return _createPolicy(name, wrapped);
    };
  }
} catch(e) {}
// ── DOM clobbering detection ──
// document.domain write (can relax SOP — a high-value sink).
try { hookSetter(Document.prototype, 'domain', 'document.domain'); } catch(e) {}
// ── Prototype pollution gadget sinks ──
// Object.assign to __proto__ or Object.prototype — record as source pollution event.
try {
  var _assign = Object.assign;
  Object.assign = function(target) {
    for (var i = 1; i < arguments.length; i++) {
      var src = arguments[i];
      if (src != null) {
        Object.keys(src).forEach(function(k) { taintCheck('Object.assign:' + k, src[k]); });
      }
    }
    return _assign.apply(this, arguments);
  };
} catch(e) {}
// window.open (nav sink, different from location).
try { hookMethod(window, 'open', 'window.open', 0); } catch(e) {}
// fetch() URL arg (SPA XHR sink, not captured by Fetch domain for taint).
try {
  var _fetch = window.fetch;
  window.fetch = function(url) { taintCheck('fetch', url); return _fetch.apply(this, arguments); };
} catch(e) {}
// XMLHttpRequest.open URL (complementary to fetch).
try {
  hookMethod(XMLHttpRequest.prototype, 'open', 'xhr.open', 1);
} catch(e) {}
```

### New Sources in TAINT_SOURCES

**MODIFIED: `src/evo/default_executor.rs:TAINT_SOURCES` (line 282)**

Current array (5 entries): `["location", "referrer", "postMessage", "storage", "windowName"]`

Proposed expansion for v20:

```rust
pub const TAINT_SOURCES: &[&str] = &[
    // v4 shipped sources:
    "location",
    "referrer",
    "postMessage",
    "storage",
    "windowName",
    // v20 new sources:
    "cookie",       // document.cookie (read at page load, seeded via Set-Cookie header mock)
    "opener",       // window.opener.location.href (cross-origin opener attacks)
    "searchParams", // URLSearchParams.get() / URL constructor from location
];
```

**Constraint check**: Adding 3 new entries to `TAINT_SOURCES` changes the `TaintGen::mint_markers`
output for ANY run seed — the 6th, 7th, 8th markers are new. This is a **breaking change to
marker determinism** for runs that compare taint output across v19 and v20. The remedy is to
document this as a v20 breaking change in the taint marker vocabulary (version the source set
if needed), OR to append-only while making the wire protocol carry the source name (already
done — `WireTaintMarker.source` carries the string name, so old sidecar binaries receiving
new markers will simply not know how to seed `opener`/`searchParams` but will ignore unknown
sources gracefully via the seed-script guard).

**MODIFIED: `sidecar/src/main.rs:taint_seed_script` (line 527)**

Add seeding branches for new sources:

```js
else if (e.source === 'cookie') {{
  // Seed document.cookie — only if we can write it (same-origin).
  try {{ document.cookie = 'evocrawl_taint=' + e.marker; }} catch (x) {{}}
}}
else if (e.source === 'opener') {{
  // window.opener is read-only in cross-origin context; best-effort mock.
  try {{
    Object.defineProperty(window, 'opener', {{
      configurable: true,
      get: function() {{ return {{ location: {{ href: e.marker }} }}; }}
    }});
  }} catch (x) {{}}
}}
else if (e.source === 'searchParams') {{
  // Seed URLSearchParams by patching URL / location.search.
  try {{
    var url = new URL(window.location.href);
    url.searchParams.set('evocrawl_taint', e.marker);
    history.replaceState(null, '', url.toString());
  }} catch (x) {{}}
}}
```

### Gadget Chain Wire Type

**NEW: `proto/src/lib.rs:WireTaintFlow`** — add an optional gadget-chain field:

```rust
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireTaintFlow {
    pub source: String,
    pub sink: String,
    /// v20.0 Axis 3: intermediate gadget labels observed between source and sink
    /// (e.g., `["Object.assign:__proto__", "gadget:innerHTML"]`). Empty for
    /// direct flows. `skip`-omitted when empty — pre-v20 flow JSON is byte-identical.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gadget_chain: Vec<String>,
}
```

**NEW: `src/report.rs:TaintFlowRecord`** — mirror field:

```rust
/// v20.0 Axis 3: gadget chain labels (empty for direct source→sink flows).
/// `skip`-omitted when empty ⇒ pre-v20 report JSON is byte-identical.
#[serde(default, skip_serializing_if = "Vec::is_empty")]
pub gadget_chain: Vec<String>,
```

**MODIFIED: `src/evo/sidecar_executor.rs:TaintFinding`** — add `gadget_chain: Vec<String>` field
and map it from `WireTaintFlow.gadget_chain` in `absorb`.

**MODIFIED: `src/detect/sarif.rs:taint_result`** — include `gadget_chain` in the SARIF message
when non-empty (skip-if-empty guard preserves current output).

---

## 5. Axis 4 — Higher-Fidelity Taint (Partial Flows + Sanitizer Witnesses)

### The Fidelity Ceiling

The current `taintCheck` at `sidecar/src/main.rs:57–72` requires the FULL high-entropy marker
(`esmtaint{source}{n}{a:016x}{b:016x}`, ≥44 chars) at the sink. A transform chain
(`btoa(val)`, `val.split('').join('...')`, `encodeURIComponent(val)`) will break the full-token
match, producing a MISSED flow (silently `NotObserved` when in reality the source DID reach the
sink). RT:MINOR-4 documents this ceiling.

### Partial-Match Architecture

**NEW: `proto/src/lib.rs:WireTaintMarker`** — add an anchor field:

```rust
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireTaintMarker {
    pub source: String,
    pub marker: String,
    /// v20.0 Axis 4: a shorter "anchor" substring (first 16 hex chars of the entropy tail)
    /// for partial-flow detection. A sink hit on `anchor` but not `marker` records a
    /// `partial: true` flow — evidence the value reached the sink after transformation.
    /// `None` when partial detection is disabled (back-compat default).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor: Option<String>,
}
```

The anchor is the first 16 hex characters of the 32-hex entropy suffix (i.e., `{a:016x}`
in `format!("esmtaint{source}{n}{a:016x}{b:016x}")`). Length 16 hex = 8 bytes of entropy
= 2^64 collision space — low FP risk for a substring match on typical page content.

**MODIFIED: `src/evo/default_executor.rs:TaintGen::mint_markers`** — extend to emit the anchor:

```rust
pub fn mint_markers_with_anchors(seed: u64) -> Vec<(String, String, String)> {
    let mut tg = Self::new(seed);
    TAINT_SOURCES.iter().map(|src| {
        let marker = tg.next_marker(src);
        // anchor = first 16 hex chars of the entropy tail (after "esmtaint{source}{n}")
        let prefix_len = "esmtaint".len() + src.len() + /* counter digits */ 1 + 1;
        let anchor = marker.get(prefix_len .. prefix_len + 16)
            .unwrap_or(&marker[..marker.len().min(16)])
            .to_string();
        (src.to_string(), marker, anchor)
    }).collect()
}
```

The existing `mint_markers` stays unchanged for backward compat; the sidecar executor calls
`mint_markers_with_anchors` when the `dom-xss` or `partial-taint` feature is active.

**MODIFIED: `sidecar/src/main.rs:taintCheck` (line 57–72)**

Extend the sink check with a partial-match path:

```js
function taintCheck(sink, val) {
  try {
    if (val == null) return;
    var s = (typeof val === 'string') ? val : String(val);
    if (!s) return;
    var ms = st.markers;
    for (var i = 0; i < ms.length; i++) {
      var m = ms[i];
      if (!m || !m.marker) continue;
      var fullHit = s.indexOf(m.marker) !== -1;
      // v20 Axis 4: partial-anchor path — only when anchor is supplied.
      var partialHit = !fullHit && m.anchor && s.indexOf(m.anchor) !== -1;
      if (!fullHit && !partialHit) continue;
      var dup = false;
      for (var j = 0; j < st.flows.length; j++) {
        if (st.flows[j].source === m.source && st.flows[j].sink === sink
            && !!st.flows[j].partial === !fullHit) { dup = true; break; }
      }
      if (!dup) st.flows.push({ source: m.source, sink: sink, partial: !fullHit });
    }
  } catch(e) {}
}
```

**NEW: `proto/src/lib.rs:WireTaintFlow`** — add `partial` field (additive to gadget_chain above):

```rust
/// v20.0 Axis 4: true when only the anchor (not the full marker) was found at the sink —
/// evidence of a transform chain (base64/encode/split). Always `Tentative` confidence.
/// `false` default ⇒ pre-v20 JSON is byte-identical (`skip_serializing_if` not applied
/// here — `false` is the meaningful zero value, kept for clarity).
#[serde(default)]
pub partial: bool,
```

**MODIFIED: `src/evo/sidecar_executor.rs:TaintFinding` (line 55–69)**

```rust
pub struct TaintFinding {
    pub url: String,
    pub source: String,
    pub sink: String,
    pub confidence: Confidence,
    /// v20.0 Axis 4: true when the anchor (not the full marker) matched at the sink.
    pub partial: bool,
}
```

**MODIFIED: `absorb` (line 283–298)** — map `flow.partial` to `TaintFinding.partial`; partial
flows are ALWAYS `Tentative` regardless of `xss_execution`:

```rust
let confidence = if flow.partial {
    Confidence::Tentative // partial-match → always Tentative, never Firm
} else if resp.xss_execution {
    Confidence::Firm
} else {
    Confidence::Tentative
};
```

**MODIFIED: `src/report.rs:TaintFlowRecord` (line ~70)**

```rust
/// v20.0 Axis 4: true when the flow was detected via partial anchor match (transform chain).
/// `skip`-omitted when false ⇒ pre-v20 report output is byte-identical.
#[serde(default, skip_serializing_if = "bool_is_false")]
pub partial: bool,
```

### Sanitizer-Bypass Witnesses

Track known sanitizer invocations in the INIT_SCRIPT. A sanitizer-bypass is detected when:
a tainted value passes through a sanitizer hook (recording a `sanitized` marker in `st.sanitized`)
and then appears at a sink anyway (meaning the sanitizer did not neutralize the marker).

```js
// ── Sanitizer-bypass witness (v20 Axis 4) ──
st.sanitized = {}; // { marker: true } when sanitizer was invoked on that marker
function taintSanitizerHook(val) {
  try {
    var s = (typeof val === 'string') ? val : String(val);
    for (var i = 0; i < st.markers.length; i++) {
      var m = st.markers[i];
      if (m && m.marker && s.indexOf(m.marker) !== -1) {
        st.sanitized[m.marker] = true;
      }
    }
  } catch(e) {}
}
// Hook DOMPurify (most common sanitizer).
try {
  if (window.DOMPurify && window.DOMPurify.sanitize) {
    var _dp = window.DOMPurify.sanitize;
    window.DOMPurify.sanitize = function(val) {
      taintSanitizerHook(val);
      return _dp.apply(this, arguments);
    };
  }
} catch(e) {}
```

Then in `taintCheck`, when a full-marker hit occurs, record whether the sanitizer was previously
invoked on that marker:

```js
st.flows.push({
  source: m.source, sink: sink, partial: !fullHit,
  sanitizer_bypassed: !!st.sanitized[m.marker]
});
```

This adds `sanitizer_bypassed: bool` to `WireTaintFlow` / `TaintFinding` / `TaintFlowRecord`
(all skip-if-false for byte-identity).

---

## 6. Wire / Report Changes — Byte-Identity Constraint

All wire and report changes follow the established `#[serde(default, skip_serializing_if = ...)]`
discipline:

| Field Added | Type | Location | Skip-if | Default path byte-identical? |
|---|---|---|---|---|
| `SidecarResponse.spa_routes` | `Vec<String>` | `proto/src/lib.rs` | `Vec::is_empty` | YES — empty on non-SPA pages |
| `WireTaintFlow.gadget_chain` | `Vec<String>` | `proto/src/lib.rs` | `Vec::is_empty` | YES — empty for direct flows |
| `WireTaintFlow.partial` | `bool` | `proto/src/lib.rs` | `bool_is_false` (helper) | YES — false on full-marker flows |
| `WireTaintFlow.sanitizer_bypassed` | `bool` | `proto/src/lib.rs` | `bool_is_false` | YES |
| `WireTaintMarker.anchor` | `Option<String>` | `proto/src/lib.rs` | `Option::is_none` | YES — None when feature off |
| `TaintFlowRecord.gadget_chain` | `Vec<String>` | `src/report.rs` | `Vec::is_empty` | YES |
| `TaintFlowRecord.partial` | `bool` | `src/report.rs` | `bool_is_false` | YES |
| `TaintFlowRecord.sanitizer_bypassed` | `bool` | `src/report.rs` | `bool_is_false` | YES |
| `TaintFinding.partial` | `bool` | `src/evo/sidecar_executor.rs` | N/A (in-memory) | N/A |
| `TaintFinding.gadget_chain` | `Vec<String>` | `src/evo/sidecar_executor.rs` | N/A | N/A |
| `SequenceOutcome.taint_flow_count` | `usize` | `src/evo/execute.rs` | `usize_is_default` | YES — 0 on default path |
| `Weights.w_dom` | `f64` | `src/evo/fitness.rs` | `#[cfg(feature="dom-xss")]` | YES — absent under default |

**The single existing proto test** (`proto/src/lib.rs:tests::taint_flows_round_trip_and_are_omitted_when_empty`)
must be extended to cover the new fields, but the test's assertion that empty `taint_flows` is
omitted from JSON still holds — no behavior change on the existing test.

---

## 7. Data Flow Changes

### v20 Taint Flow (complete path, DOM-XSS axis)

```
TaintGen::mint_markers_with_anchors(seed)          [src/evo/default_executor.rs:338]
  ↓ Vec<(source, marker, anchor)>
SidecarExecutor::spawn() → self.taint_markers      [src/evo/sidecar_executor.rs:~126]
  ↓ to_request() packs WireTaintMarker{source, marker, anchor}
                                                    [proto/src/lib.rs:~44]
  ↓ JSON line → sidecar stdin
sidecar Driver::run():
  page.evaluate_on_new_document(INIT_SCRIPT)        [sidecar/src/main.rs:271]
  page.evaluate_on_new_document(taint_seed_script)  [sidecar/src/main.rs:275]
  taint_nav_url → URL fragment                      [sidecar/src/main.rs:572]
    ↓ page.goto(nav_url)
  INIT_SCRIPT taintCheck() fires at hooked sinks     [sidecar/src/main.rs:57]
    — full marker → partial=false, sanitizer_bypassed=?
    — anchor only → partial=true
  settle() + read_flows()                            [sidecar/src/main.rs:513]
  resp.taint_flows = [{source,sink,partial,gadget_chain,sanitizer_bypassed}]
  resp.spa_routes  = [route1, route2, …]
    ↓ JSON line → sidecar stdout
absorb(SidecarResponse):                             [src/evo/sidecar_executor.rs:283]
  pre_len = taint_findings.len()
  for flow: drop unminted sources, dedup, push TaintFinding
  outcome.taint_flow_count = taint_findings.len() - pre_len  [cfg(dom-xss)]
  discovered_urls ← resp.spa_routes merged             [new]
    ↓ SequenceOutcome{…, taint_flow_count}
WeightedFitness::score(outcome)                      [src/evo/fitness.rs:106]
  f += taint_flow_count * w.w_dom                    [cfg(dom-xss), NEW]
    ↓ Scored<Sequence> fitness
Engine::run() generation loop                        [src/evo/mod.rs:360]
  sort_population → elitist selection → crossover+mutate
  (GA steers toward sequences that surface new taint paths)
    ↓ exec.taint_findings() at run_esm end
crawl.rs::run_esm():                                 [src/crawl.rs:585]
  out.taint_flows = exec.taint_findings() → TaintFlowRecord{…, partial, gadget_chain}
    ↓ EsmOutput
crawl.rs barrier:                                    [src/crawl.rs:815]
  report.evo.taint_flows.push(tf)
    ↓ EvoProvenance.taint_flows
src/detect/sarif.rs::to_sarif():                     [src/detect/sarif.rs:188]
  if !taint.is_empty() → taint_rule() + taint_result() per flow
    message includes partial/sanitizer_bypassed labels
```

### v20 SPA Route Harvest (separate path)

```
INIT_SCRIPT spa_routes hook (NEW in INIT_SCRIPT)
  → window.__evocrawl.spa_routes populated by pushState/popstate/hashchange
  → eval_str_array("window.__evocrawl.spa_routes")    [new read in Driver::run]
  → resp.spa_routes                                    [new WireTaintFlow field]
  → absorb: merged into discovered_urls                [src/evo/sidecar_executor.rs:~299]
  → SidecarExecutor::discovered_urls()                 [src/evo/sidecar_executor.rs:194]
  → crawl.rs::run_esm: out.seed_urls                   [src/crawl.rs:563]
  → frontier feed (content-deduped via idor::normalize)
```

---

## 8. New vs. Modified Components

### NEW Components

| Component | Location | Axis | Notes |
|---|---|---|---|
| `TaintGen::mint_markers_with_anchors` | `src/evo/default_executor.rs` | 4 | New method alongside `mint_markers`; existing method unchanged |
| `SequenceOutcome.taint_flow_count` | `src/evo/execute.rs` | 1 | `#[cfg(feature="dom-xss")]` + skip-if-zero |
| `Weights.w_dom` + score term | `src/evo/fitness.rs` | 1 | `#[cfg(feature="dom-xss")]`; let-f rebind |
| `WireTaintMarker.anchor` | `proto/src/lib.rs` | 4 | Optional, skip-if-None |
| `WireTaintFlow.partial` | `proto/src/lib.rs` | 4 | bool, skip-if-false |
| `WireTaintFlow.sanitizer_bypassed` | `proto/src/lib.rs` | 4 | bool, skip-if-false |
| `WireTaintFlow.gadget_chain` | `proto/src/lib.rs` | 3 | Vec, skip-if-empty |
| `SidecarResponse.spa_routes` | `proto/src/lib.rs` | 2 | Vec, skip-if-empty |
| `TaintFlowRecord.partial` | `src/report.rs` | 4 | bool, skip-if-false |
| `TaintFlowRecord.sanitizer_bypassed` | `src/report.rs` | 4 | bool, skip-if-false |
| `TaintFlowRecord.gadget_chain` | `src/report.rs` | 3 | Vec, skip-if-empty |
| `TaintFinding.partial` | `src/evo/sidecar_executor.rs` | 4 | In-memory field |
| `TaintFinding.gadget_chain` | `src/evo/sidecar_executor.rs` | 3 | In-memory Vec |
| `bool_is_false` serde helper | `proto/src/lib.rs` | 4 | Mirrors `usize_is_default` |

### MODIFIED Components

| Component | Location | What Changes | Axis |
|---|---|---|---|
| `INIT_SCRIPT const` | `sidecar/src/main.rs:39` | SPA hooks, shadow DOM, new sinks, partial taintCheck, sanitizer hooks | 2/3/4 |
| `taint_seed_script()` | `sidecar/src/main.rs:527` | New source branches: `cookie`, `opener`, `searchParams` | 3 |
| `Driver::run()` | `sidecar/src/main.rs:~271` | Read `spa_routes` after settle; merge into `discovered_urls` | 2 |
| `TAINT_SOURCES` | `src/evo/default_executor.rs:282` | Extend with `cookie`, `opener`, `searchParams` | 3 |
| `SidecarExecutor::absorb` | `src/evo/sidecar_executor.rs:283` | Emit `taint_flow_count` delta; map `partial`/`gadget_chain`/`sanitizer_bypassed` | 1/3/4 |
| `SidecarExecutor::spawn` | `src/evo/sidecar_executor.rs:~100` | Call `mint_markers_with_anchors` when `dom-xss` feature on | 4 |
| `SidecarExecutor::to_request` | `src/evo/sidecar_executor.rs:~218` | Pack `WireTaintMarker.anchor` into request | 4 |
| `crawl.rs::run_esm` | `src/crawl.rs:594` | Map new `TaintFinding` fields to `TaintFlowRecord` | 3/4 |
| `sarif.rs::taint_result` | `src/detect/sarif.rs:133` | Include `partial`/`sanitizer_bypassed`/`gadget_chain` in message | 3/4 |
| `Weights::Default` | `src/evo/fitness.rs:52` | Add `w_dom: 15.0` under `#[cfg(feature="dom-xss")]` | 1 |
| `WeightedFitness::score` | `src/evo/fitness.rs:106` | Append `w_dom` let-f term at end of chain | 1 |

---

## 9. Build Order (Dependency-Respecting)

### Phase A — Proto Wire Types (no dep, no binary behavior change)

**Why first**: `WireTaintMarker.anchor`, `WireTaintFlow.{partial, sanitizer_bypassed, gadget_chain}`,
`SidecarResponse.spa_routes` must all be in the proto crate before any other crate can use them.
All new fields are skip-if-empty/false/None → zero behavioral change before the sidecar uses them.

- `proto/src/lib.rs`: add `anchor`, `partial`, `sanitizer_bypassed`, `gadget_chain`, `spa_routes`
- Add `bool_is_false` helper
- Extend existing proto round-trip tests
- **Verify**: `cargo test -p evocrawl-sidecar-proto` green; `taint_flows_round_trip` still passes

### Phase B — Core Type Substrate (depends on proto; no fitness change yet)

- `src/evo/execute.rs`: add `SequenceOutcome.taint_flow_count` under `#[cfg(feature="dom-xss")]`
- `src/evo/sidecar_executor.rs`: add `TaintFinding.{partial, gadget_chain}` + extend `absorb` to
  emit `taint_flow_count` delta and map new fields
- `src/evo/default_executor.rs`: add `mint_markers_with_anchors` + expand `TAINT_SOURCES`
- `src/report.rs`: add `TaintFlowRecord.{partial, sanitizer_bypassed, gadget_chain}` + extend
  `EvoProvenance` if needed
- `src/crawl.rs`: extend `run_esm` taint-findings map to cover new fields
- **Verify**: `cargo test` default green; `cargo test --features dom-xss` green; new field is
  always-zero/false on echo/default-executor path

### Phase C — Sidecar JS (depends on proto for field names; disjoint from core)

- `sidecar/src/main.rs:INIT_SCRIPT`: add SPA hooks, shadow-DOM hook, new sinks (Trusted Types,
  `document.domain`, `Object.assign`, `window.open`, `fetch`, `xhr.open`), sanitizer witness hook,
  extend `taintCheck` with partial-anchor path
- `sidecar/src/main.rs:taint_seed_script`: add `cookie`/`opener`/`searchParams` branches
- `sidecar/src/main.rs:Driver::run`: read `spa_routes` after settle; merge into `discovered_urls`
- **Verify**: `cargo test -p evocrawl-sidecar` non-browser unit tests green; `url_allowed` unchanged

### Phase D — Fitness Integration (depends on B; the last semantic change)

- `src/evo/fitness.rs`: add `Weights.w_dom` + `Default` value + `score()` let-f rebind
- Add ablation test: `w_dom = 0.0` → score identical to pre-v20
- Add positive test: `taint_flow_count = 2, w_dom = 15.0` → score includes `30.0` delta
- **Verify**: `cargo test --features dom-xss` green; `cargo test` (default) still 100% green and
  score values byte-identical to pre-v20

### Phase E — Report + SARIF (depends on B; can parallel Phase C)

- `src/detect/sarif.rs:taint_result`: extend message with `partial`/`sanitizer_bypassed`/`gadget_chain`
- Add SARIF round-trip test for a `partial: true` flow
- **Verify**: SARIF output byte-identical when all new fields are at their zero values; non-empty
  case renders correctly

### Parallel opportunity: Phases C and E can run in parallel after Phase B. Phase D is the final
gating step — it must not land before B's `taint_flow_count` field is present and populated.

---

## 10. Risks and Mitigations

### Fitness-Contract-Stability Risks

**Risk 1: Feature-gate asymmetry** — `SequenceOutcome.taint_flow_count` added under `dom-xss`
but `score()` term added under a different or absent gate → field always 0 but compiled into the
struct, wasting space and risking future confusion.
*Mitigation*: Use exactly ONE feature flag (`dom-xss`) for ALL three changes: `SequenceOutcome`
field, `Weights.w_dom`, `score()` rebind. Gate check in CI: `cargo test` without the feature must
report the same number of tests and the same score as pre-v20 (add a score-regression test with a
fixed seed and canned response sequence).

**Risk 2: `w_dom` miscalibration** — too high a weight drives the GA into degenerate sequences
that repeat the same taint path for reward without exploring new surface.
*Mitigation*: Pre-register `w_dom` as an ablation knob (`EngineConfig.weights.w_dom = 0.0` to
disable). Log the taint-flow-count delta per generation so operators can observe steering behavior.

**Risk 3: Delta vs. cumulative taint count** — if `absorb` accidentally uses the CUMULATIVE count
(`self.taint_findings.len()`) instead of the per-eval delta, every sequence after the first one
yields a fitness bonus for old flows, causing fitness inflation.
*Mitigation*: Snapshot `pre_len = self.taint_findings.len()` before the flow loop and assert
`outcome.taint_flow_count == taint_findings.len() - pre_len` in a dedicated unit test.

### Determinism Risks

**Risk 4: SPA route timing** — `hashchange`/`popstate` events are asynchronous. If a gene
triggers a route change and the route handler fires after the `settle()` wait (120ms), the route
is missed.
*Mitigation*: The settle window is already tuned for `<img onerror>` microtasks. For SPA routes,
the first `settle()` after navigation may be sufficient for synchronous routers (React Router,
Vue Router). Add a secondary settle after the gene loop specifically for route collection. Document
that missed routes are `NotObserved` not `NotPresent` (consistent with the honesty constraint).

**Risk 5: Partial anchor false positives** — a 16-hex-char anchor may collide with real page
content (e.g., a numeric hash in a script tag).
*Mitigation*: The anchor is always derived from the entropy tail of a seed-specific marker
(`{a:016x}` where `a = splitmix64(seed ^ (n+1) * 0x9E3779B97F4A7C15)`). The probability of
a false 16-hex collision is ~1/2^64 per checked character position. Acceptable. Partial flows are
always labeled `Tentative`, so even a FP is not a `Firm` finding.

**Risk 6: Prototype-pollution gadget tracking is stateful** — tracking `Object.assign` calls
and gadget invocations is order-sensitive; the same page may produce different gadget-chain
observations on different runs depending on script-execution order.
*Mitigation*: Gate gadget-chain tracking behind its own feature flag or a `--gadget-chains` CLI
flag, default OFF. Gadget chains surface as `Tentative` only, labeled `"gadget"` provenance.
Real-Chrome tests for gadget chains are `#[ignore]` (non-deterministic by definition).

### Build-Graph Risks

**Risk 7: New crate in default graph** — if any Axis 2/3/4 implementation reaches for a new crate
in the default evocrawl binary.
*Mitigation*: All JS runs in the sidecar (disjoint graph). All Rust additions to the core use only
existing crates (`serde`, `serde_json`, `evocrawl-sidecar-proto`). The banned-dep-gate script
(`scripts/banned-dep-gate.sh`) + `cargo tree -p evocrawl` assertion must pass after each phase.

**Risk 8: TAINT_SOURCES expansion breaks determinism contracts** — adding 3 new sources changes
the v20 marker set relative to v19 for the same seed.
*Mitigation*: This is intentional and documented as a v20 breaking change in the taint channel.
Existing determinism tests must be re-baselined with the new 8-source set. Cross-version comparison
(v19 vs v20 taint output for the same seed) is expected to diverge — document this in the v20
CHANGELOG.

### Coverage / FP-Control Risks

**Risk 9: Trusted-Types hook rewraps policy functions** — if a target page uses CSP with
`require-trusted-types-for 'script'`, rewrapping `createPolicy.createHTML` may trigger a
policy violation error.
*Mitigation*: Wrap the entire Trusted Types block in a try/catch (already a convention in
INIT_SCRIPT). A policy violation is swallowed; the worst case is the hook fails silently (the
sink goes unmonitored for that page). Label this as a known coverage gap.

**Risk 10: Shadow DOM closed mode** — `attachShadow({mode:'closed'})` returns a shadow root with
no external JS access; the `taintCheck` hook cannot observe it.
*Mitigation*: The `Element.prototype.attachShadow` override intercepts the call before the shadow
is closed, allowing the hook to install. If the page's own code installs `attachShadow` on a
sub-prototype (rare), the hook may miss it. Document as a known coverage gap per the honesty
constraint (`NotObserved ≠ NotPresent`).

---

## 11. Integration Points Summary (file:line)

| Axis | Hook | File:Symbol | Line (approx) | New/Modified |
|---|---|---|---|---|
| 1 | `SequenceOutcome.taint_flow_count` | `src/evo/execute.rs:SequenceOutcome` | 18 | NEW field |
| 1 | Emit delta in `absorb` | `src/evo/sidecar_executor.rs:absorb` | 283 | MODIFIED |
| 1 | `Weights.w_dom` | `src/evo/fitness.rs:Weights` | 30 | NEW field |
| 1 | `Default for Weights` | `src/evo/fitness.rs:Default` | 52 | MODIFIED |
| 1 | `score()` let-f rebind | `src/evo/fitness.rs:WeightedFitness::score` | 133 | MODIFIED |
| 2 | SPA hooks in INIT_SCRIPT | `sidecar/src/main.rs:INIT_SCRIPT` | 39 | MODIFIED const |
| 2 | `SidecarResponse.spa_routes` | `proto/src/lib.rs:SidecarResponse` | ~185 | NEW field |
| 2 | Read + merge spa_routes | `sidecar/src/main.rs:Driver::run` | ~303 | MODIFIED |
| 2 | Shadow-DOM attachShadow hook | `sidecar/src/main.rs:INIT_SCRIPT` | ~39 | MODIFIED const |
| 3 | New sinks in INIT_SCRIPT | `sidecar/src/main.rs:INIT_SCRIPT` | ~74 | MODIFIED const |
| 3 | `TAINT_SOURCES` expansion | `src/evo/default_executor.rs:TAINT_SOURCES` | 282 | MODIFIED |
| 3 | `taint_seed_script` new branches | `sidecar/src/main.rs:taint_seed_script` | 527 | MODIFIED |
| 3 | `WireTaintFlow.gadget_chain` | `proto/src/lib.rs:WireTaintFlow` | ~111 | NEW field |
| 3 | `TaintFlowRecord.gadget_chain` | `src/report.rs:TaintFlowRecord` | ~70 | NEW field |
| 3 | `sarif::taint_result` gadget label | `src/detect/sarif.rs:taint_result` | ~133 | MODIFIED |
| 4 | `WireTaintMarker.anchor` | `proto/src/lib.rs:WireTaintMarker` | ~44 | NEW field |
| 4 | `WireTaintFlow.partial` | `proto/src/lib.rs:WireTaintFlow` | ~111 | NEW field |
| 4 | `WireTaintFlow.sanitizer_bypassed` | `proto/src/lib.rs:WireTaintFlow` | ~111 | NEW field |
| 4 | `taintCheck` partial-anchor path | `sidecar/src/main.rs:INIT_SCRIPT` | ~57 | MODIFIED JS |
| 4 | Sanitizer witness hook | `sidecar/src/main.rs:INIT_SCRIPT` | ~39 | NEW JS |
| 4 | `mint_markers_with_anchors` | `src/evo/default_executor.rs:TaintGen` | ~338 | NEW method |
| 4 | `TaintFinding.partial` | `src/evo/sidecar_executor.rs:TaintFinding` | 55 | NEW field |
| 4 | `TaintFlowRecord.partial` | `src/report.rs:TaintFlowRecord` | ~70 | NEW field |
| 4 | `TaintFlowRecord.sanitizer_bypassed` | `src/report.rs:TaintFlowRecord` | ~70 | NEW field |
| 4 | Partial confidence override in `absorb` | `src/evo/sidecar_executor.rs:absorb` | ~280 | MODIFIED |

---

## 12. Essential Files

| File | Why Essential |
|---|---|
| `sidecar/src/main.rs` | INIT_SCRIPT sink/source hooks, taintCheck, taint_seed_script, taint_nav_url, read_flows, Driver::run, spawn_interceptor — ALL four axes hook here |
| `src/evo/sidecar_executor.rs` | TaintFinding, SidecarExecutor fields, absorb(), taint_findings() — the core-side taint accumulator; Axis 1 delta emission |
| `src/evo/default_executor.rs` | TAINT_SOURCES, TaintGen, splitmix64, mint_markers — the deterministic marker minting; Axis 3/4 source expansion |
| `src/evo/execute.rs` | SequenceOutcome, Executor trait — Axis 1 new field |
| `src/evo/fitness.rs` | Weights, WeightedFitness::score, let-f chain — Axis 1 w_dom term |
| `src/evo/mod.rs` | Engine::run, observed_reveal pattern — model for how Axis 1 fits without trait change |
| `proto/src/lib.rs` | Wire types WireTaintMarker, WireTaintFlow, SidecarResponse — ALL four axes add fields here |
| `src/report.rs` | TaintFlowRecord, EvoProvenance — Axes 3/4 new report fields |
| `src/detect/sarif.rs` | taint_rule, taint_result, to_sarif — Axes 3/4 render carriers |
| `src/crawl.rs:run_esm` | The coordinator: SidecarExecutor spawn, taint_findings fold, spa_routes fold (lines 534–600, 810–818) |

---

## Sources

- `sidecar/src/main.rs` (full read, lines 1–704): INIT_SCRIPT, Driver::run, taint_seed_script, taint_nav_url, read_flows, url_allowed
- `src/evo/sidecar_executor.rs` (full read, lines 1–598): TaintFinding, SidecarExecutor, absorb, observed_reveal
- `src/evo/default_executor.rs` (lines 280–350): TAINT_SOURCES, TaintGen, splitmix64, mint_markers
- `src/evo/execute.rs` (lines 14–183): SequenceOutcome, Executor trait, SubmitSignals
- `src/evo/fitness.rs` (lines 18–280): Weights struct + Default + WeightedFitness::score + let-f chain
- `src/evo/mod.rs` (lines 299–700): Engine::run + generation loop + observed_reveal pattern
- `proto/src/lib.rs` (lines 24–284): WireTaintMarker, WireTaintFlow, SidecarRequest, SidecarResponse
- `src/report.rs` (lines 1–203): TaintFlowRecord, EvoProvenance, EvoRunFidelity, SignalFidelity
- `src/detect/sarif.rs` (lines 1–253): taint_rule, taint_result, to_sarif
- `src/crawl.rs` (lines 479–603, 808–820): run_esm, EsmOutput, SidecarExecutor spawn and fold
- `.planning/codebase/MAP.md` (v3 and v4 addenda): workspace shape, BUILD-06 invariants, v4 DOM-taint addendum

---

*Architecture research for: v20.0 Deep DOM-XSS integration — four axes, shipped sidecar base*
*Researched: 2026-07-24*
