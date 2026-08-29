//! `evocrawl-sidecar` — the opt-in Tier-5 browser worker (EVO-10, engine = chromiumoxide 0.9.1).
//!
//! A long-lived child process the `evocrawl` core spawns and drives over **line-delimited JSON on
//! stdio** (the dep-free [`evocrawl_sidecar_proto`] wire crate). For each request line it:
//!   1. launches (once) a user-provided Chrome over CDP (`ws://127.0.0.1`, no fetcher),
//!   2. opens a fresh page, injecting — before any page script — an execution-XSS sentinel
//!      (`window.__xss` / `alert`/`confirm`/`prompt` hooks) and a DOM `MutationObserver`,
//!   3. enforces the egress policy client-side via the **CDP Fetch domain** (scope host allowlist +
//!      destructive-URL blocklist + POST/destructive default-deny; rate at navigation) — criterion 3,
//!   4. executes the gene sequence as faithful DOM interactions (typeText/select/click/submit via
//!      dispatched DOM events),
//!   5. reads back execution-confirmed XSS, MutationObserver reveal edges, and surfaced URLs,
//! then writes one JSON response line.
//!
//! This crate is a **physically-disjoint dependency graph** the default `evocrawl` musl binary never
//! lists (BUILD-06): all browser/CDP code lives here, behind the stdio boundary.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use chromiumoxide::browser::{Browser, BrowserConfig};
use chromiumoxide::cdp::browser_protocol::fetch::{
    ContinueRequestParams, EnableParams, EventRequestPaused, FailRequestParams,
};
use chromiumoxide::cdp::browser_protocol::network::ErrorReason;
use chromiumoxide::page::Page;
use evocrawl_sidecar_proto as proto;
use futures::StreamExt;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

/// Injected BEFORE any page script (`addScriptToEvaluateOnNewDocument`): the execution-XSS sentinel
/// + the MutationObserver reveal tracker + the DOM action dispatcher.
const INIT_SCRIPT: &str = r#"
(function () {
  if (window.__evocrawl) return;
  // NOTE: `pp.store`/`pp.fired` are NULL-prototype maps — a plain `{}` inherits the per-candidate
  // `Object.prototype[key]` accessor the PP oracle installs, so `store[key]=v` / reads would RECURSE
  // through the sentinel (stack overflow). `Object.create(null)` breaks that inheritance (DEC-116-4).
  var st = { xss: [], revealed: [], markers: [], flows: [], spa_routes: [], capabilities: [], gadget: [], pp: { results: [], store: Object.create(null), fired: Object.create(null) }, lastMutation: 0, tt: { enforce: false, report: false } };
  window.__evocrawl = st;
  function nowTs() { try { return (window.performance && performance.now) ? performance.now() : Date.now(); } catch (e) { return Date.now(); } }
  st.lastMutation = nowTs();
  // SPA route reveal (DOMSPA-01): record client-side navigations (absolute location.href), deduped.
  // Navigation is IN-PAGE (history API / hash) — the core folds these into the crawl frontier; the
  // sidecar never page.goto()s a guessed URL (SEC-21).
  function recordRoute() {
    try { var u = location.href; if (st.spa_routes.indexOf(u) === -1) st.spa_routes.push(u); } catch (e) {}
  }
  // Capability-status channel (OUT-22): record a sidecar-only observation limit + reason, deduped.
  function recordCap(family, status, reason) {
    try {
      for (var i = 0; i < st.capabilities.length; i++) {
        var c = st.capabilities[i];
        if (c.family === family && c.status === status && c.reason === reason) return;
      }
      st.capabilities.push({ family: family, status: status, reason: reason });
    } catch (e) {}
  }
  try { var _ps = history.pushState; history.pushState = function () { var r = _ps.apply(this, arguments); recordRoute(); return r; }; } catch (e) {}
  try { var _rs = history.replaceState; history.replaceState = function () { var r = _rs.apply(this, arguments); recordRoute(); return r; }; } catch (e) {}
  try { window.addEventListener('hashchange', recordRoute); } catch (e) {}
  try { window.addEventListener('popstate', recordRoute); } catch (e) {}
  // Trusted-Types observation (DOMSINK-02): a require-trusted-types-for violation surfaces as a
  // SecurityPolicyViolationEvent. disposition==="enforce" ⇒ enforcing (string sink writes throw —
  // throw-on-string-sink — so the marker→sink flow stays NotObserved); disposition==="report" ⇒
  // report-only (writes still run, the flow IS observed live). NotObserved != NotPresent.
  try {
    window.addEventListener('securitypolicyviolation', function (e) {
      try {
        var dir = (e && (e.effectiveDirective || e.violatedDirective)) || '';
        if (dir.indexOf('require-trusted-types-for') === -1 && dir.indexOf('trusted-types') === -1) return;
        if (e.disposition === 'report') {
          st.tt.report = true;
          recordCap('trusted-types', 'Observed', 'require-trusted-types-for is report-only (SecurityPolicyViolationEvent.disposition="report"): string sink writes still execute, so marker->sink flows ARE observed live');
        } else {
          st.tt.enforce = true;
          recordCap('trusted-types', 'NotObserved', 'require-trusted-types-for is enforcing (SecurityPolicyViolationEvent.disposition="enforce"): string sink writes are blocked, so the marker->sink flow is TT-blocked, not observable');
        }
      } catch (x) {}
    });
  } catch (e) {}
  // Execution-XSS sentinels: a payload that actually EXECUTES calls these (never mere reflection).
  window.__xss = function (t) { try { st.xss.push('sentinel:' + String(t)); } catch (e) {} };
  var _alert = window.alert;
  window.alert = function (m) { st.xss.push('alert:' + String(m)); };
  var _confirm = window.confirm;
  window.confirm = function (m) { st.xss.push('confirm:' + String(m)); return true; };
  var _prompt = window.prompt;
  window.prompt = function (m) { st.xss.push('prompt:' + String(m)); return ''; };
  // ── DOM taint (TAINT-01 + v20.0 P117 DOMTAINT-01/02): source→sink flow recording. `st.markers`
  // is populated per-request by a second document-start script. A hooked SINK receiving a value
  // containing the FULL high-entropy marker records a full flow; a value containing only a
  // high-entropy SUB-WINDOW of the marker (>= TAINT_SUBWINDOW_MIN chars, drawn from the marker's
  // high-entropy hex tail) records a `partial` (char/substring-provenance) flow — Tentative, never
  // Firm. Below-threshold matches are NOT recorded (NotObserved — the FP-flood / determinism guard).
  // Marker BYTES are NEVER placed on the flow (only source/sink + booleans): the non-leaking anchor
  // is minted core-side on the marker (SEC-21 / ✎I-M2).
  var TAINT_SUBWINDOW_MIN = 16; // >= 16 hex chars = 64 bits of entropy => collision-improbable
  var TAINT_ENTROPY_TAIL = 32;  // mirror TaintGen::MIN_ENTROPY_HEX — only the hex tail is scanned
  // The HTML/JS-executing sinks: a full-marker value reaching one of these is a sanitizer-bypass
  // witness candidate (DOMTAINT-02); the core promotes it to Firm ONLY if __xss also fired.
  function isExecSink(sink) {
    return sink === 'innerHTML' || sink === 'outerHTML' || sink === 'insertAdjacentHTML'
      || sink === 'document.write' || sink === 'document.writeln'
      || sink === 'Range.createContextualFragment' || sink === 'iframe.srcdoc'
      || sink === 'script.text' || sink === 'script.textContent' || sink === 'script.src'
      || sink === 'eval' || sink === 'Function' || sink === 'setTimeout' || sink === 'setInterval';
  }
  // True iff `hay` contains a contiguous run (length >= TAINT_SUBWINDOW_MIN) of the marker's
  // HIGH-ENTROPY hex tail. Scanning only the tail avoids false positives on the low-entropy
  // `esmtaint{source}{n}` prefix. Detecting any length-MIN tail window suffices: a longer run
  // contains a length-MIN window, and a length-MIN window IS a >= MIN run.
  function hasMarkerSubwindow(hay, marker) {
    var L = marker.length, w = TAINT_SUBWINDOW_MIN;
    var start = (L > TAINT_ENTROPY_TAIL) ? (L - TAINT_ENTROPY_TAIL) : 0;
    if (L - start < w) return hay.indexOf(marker.substr(start)) !== -1;
    for (var o = start; o + w <= L; o++) {
      if (hay.indexOf(marker.substr(o, w)) !== -1) return true;
    }
    return false;
  }
  function taintCheck(sink, val) {
    try {
      if (val == null) return;
      var s = (typeof val === 'string') ? val : String(val);
      if (!s) return;
      var ms = st.markers;
      for (var i = 0; i < ms.length; i++) {
        var m = ms[i];
        if (!m || !m.marker) continue;
        var full = s.indexOf(m.marker) !== -1;
        var partial = false;
        if (!full) {
          if (hasMarkerSubwindow(s, m.marker)) partial = true;
          else continue; // below-threshold => NotObserved (no flow), never a low-entropy substring
        }
        var sb = full && isExecSink(sink); // sanitizer-bypass witness candidate (core Firm-gates it)
        var dupIdx = -1;
        for (var j = 0; j < st.flows.length; j++) {
          if (st.flows[j].source === m.source && st.flows[j].sink === sink) { dupIdx = j; break; }
        }
        if (dupIdx === -1) {
          var f = { source: m.source, sink: sink };
          if (partial) f.partial = true;              // char/substring provenance => Tentative
          if (sb) f.sanitizer_bypassed = true;        // reached an executing sink
          st.flows.push(f);
        } else {
          // A later FULL match UPGRADES a prior partial-only record; a full exec-sink hit sets the
          // sanitizer-bypass witness flag. (Never downgrade a full flow back to partial.)
          if (full && st.flows[dupIdx].partial) delete st.flows[dupIdx].partial;
          if (sb) st.flows[dupIdx].sanitizer_bypassed = true;
        }
      }
    } catch (e) {}
  }
  // Trusted-Types-aware sink guard (DOMSINK-02): run the real sink op FIRST, then record the flow
  // ONLY if it did NOT throw (honest downgrade). Under enforcing require-trusted-types-for a string
  // write to a script/HTML sink THROWS (throw-on-string-sink): the flow stays NotObserved + the TT
  // reason is recorded on the capability channel. Under report-only / no-TT the write succeeds so the
  // flow IS recorded live. `record` performs the full-marker taint match on success only.
  function ttError(e) {
    try { var s = String((e && (e.message || e.name)) || e); return /require-trusted-types|Trusted(HTML|Script|ScriptURL)|This document requires/i.test(s); } catch (x) { return false; }
  }
  function sinkGuard(sinkName, doWrite, record) {
    var threw = false, err = null;
    try { return doWrite(); }
    catch (e) { threw = true; err = e; throw e; }
    finally {
      if (threw) {
        if (st.tt.enforce || ttError(err)) {
          st.tt.enforce = true;
          recordCap('trusted-types', 'NotObserved', 'require-trusted-types-for enforcing: the string write to ' + sinkName + ' threw (throw-on-string-sink); the marker->' + sinkName + ' flow is TT-blocked, not observable (NotObserved != NotPresent)');
        }
      } else { try { record(); } catch (x) {} }
    }
  }
  function hookMethod(obj, name, sink, argIdx) {
    try {
      var orig = obj[name];
      if (typeof orig !== 'function') return;
      obj[name] = function () {
        var self = this, args = arguments;
        return sinkGuard(sink, function () { return orig.apply(self, args); }, function () { taintCheck(sink, args[argIdx]); });
      };
    } catch (e) {}
  }
  function hookSetter(proto, name, sink) {
    try {
      var d = Object.getOwnPropertyDescriptor(proto, name);
      if (!d || !d.set) return;
      var os = d.set;
      Object.defineProperty(proto, name, {
        configurable: true, enumerable: d.enumerable, get: d.get,
        set: function (v) { var self = this; return sinkGuard(sink, function () { return os.call(self, v); }, function () { taintCheck(sink, v); }); }
      });
    } catch (e) {}
  }
  // eval / Function (string code sinks) — TT-guarded (require-trusted-types-for 'script' blocks both).
  try { var _eval = window.eval; window.eval = function (c) { var self = this, args = arguments; return sinkGuard('eval', function () { return _eval.apply(self, args); }, function () { taintCheck('eval', c); }); }; } catch (e) {}
  try {
    var _Fn = window.Function;
    var FnHook = function () { var self = this, args = arguments; return sinkGuard('Function', function () { return _Fn.apply(self, args); }, function () { for (var i = 0; i < args.length; i++) taintCheck('Function', args[i]); }); };
    FnHook.prototype = _Fn.prototype;
    window.Function = FnHook;
  } catch (e) {}
  // HTML sinks.
  hookSetter(Element.prototype, 'innerHTML', 'innerHTML');
  hookSetter(Element.prototype, 'outerHTML', 'outerHTML');
  hookMethod(Element.prototype, 'insertAdjacentHTML', 'insertAdjacentHTML', 1);
  try { hookMethod(Document.prototype, 'write', 'document.write', 0); } catch (e) {}
  // v20.0 P114 broadened NATIVE HTML/code sinks (DOMSINK-01) — distinct labels, disjoint JS graph.
  try { hookMethod(Document.prototype, 'writeln', 'document.writeln', 0); } catch (e) {}
  try { hookMethod(Range.prototype, 'createContextualFragment', 'Range.createContextualFragment', 0); } catch (e) {}
  try { hookSetter(HTMLIFrameElement.prototype, 'srcdoc', 'iframe.srcdoc'); } catch (e) {}
  try { hookSetter(HTMLScriptElement.prototype, 'text', 'script.text'); } catch (e) {}
  // script.textContent: HTMLScriptElement.prototype has its OWN textContent accessor (it SHADOWS
  // Node.prototype's), so hook it directly — inherently script-only code injection, labelled distinct.
  try { hookSetter(HTMLScriptElement.prototype, 'textContent', 'script.textContent'); } catch (e) {}
  // Attribute + script.src sinks.
  hookMethod(Element.prototype, 'setAttribute', 'setAttribute', 1);
  try { hookMethod(Element.prototype, 'setAttributeNS', 'setAttributeNS', 2); } catch (e) {}
  try { hookSetter(HTMLScriptElement.prototype, 'src', 'script.src'); } catch (e) {}
  // v20.0 P114 broadened NATIVE URL sinks (DOMSINK-01) — NOT Trusted-Types-guarded (TT guards script
  // injection, not navigation/network); recorded on the same full-marker match.
  try { hookMethod(window, 'open', 'window.open', 0); } catch (e) {}
  try { var _fetch = window.fetch; if (typeof _fetch === 'function') window.fetch = function (r) { var u = (r && typeof r === 'object' && 'url' in r) ? r.url : r; taintCheck('fetch', u); return _fetch.apply(this, arguments); }; } catch (e) {}
  try { hookMethod(XMLHttpRequest.prototype, 'open', 'XMLHttpRequest.open', 1); } catch (e) {}
  // String-argument timer sinks (a code string, not a function).
  try { var _stmo = window.setTimeout; window.setTimeout = function (h) { if (typeof h === 'string') taintCheck('setTimeout', h); return _stmo.apply(this, arguments); }; } catch (e) {}
  try { var _sivl = window.setInterval; window.setInterval = function (h) { if (typeof h === 'string') taintCheck('setInterval', h); return _sivl.apply(this, arguments); }; } catch (e) {}
  // location assignment sinks (best-effort; Location props are often non-configurable).
  try { hookMethod(Location.prototype, 'assign', 'location', 0); } catch (e) {}
  try { hookMethod(Location.prototype, 'replace', 'location', 0); } catch (e) {}
  try { hookSetter(Location.prototype, 'href', 'location'); } catch (e) {}
  // MutationObserver-based dependency tracking: record newly-added [name]/[id] elements.
  function record(el) {
    try {
      var k = (el.getAttribute && (el.getAttribute('name') || el.getAttribute('id')));
      if (k) st.revealed.push(k);
    } catch (e) {}
  }
  function onMutations(muts) {
    st.lastMutation = nowTs();
    for (var i = 0; i < muts.length; i++) {
      var added = muts[i].addedNodes;
      for (var j = 0; j < added.length; j++) {
        var n = added[j];
        if (n.nodeType === 1) {
          record(n);
          if (n.querySelectorAll) {
            var inner = n.querySelectorAll('[name],[id]');
            for (var k = 0; k < inner.length; k++) record(inner[k]);
          }
        }
      }
    }
  }
  function observeTree(target) {
    try { new MutationObserver(onMutations).observe(target, { childList: true, subtree: true }); } catch (e) {}
  }
  function start() { if (document.documentElement) observeTree(document.documentElement); }
  if (document.documentElement) start();
  else document.addEventListener('DOMContentLoaded', start);
  // Shadow DOM (DOMSPA-02): re-hook attachShadow. OPEN roots get a reveal observer (a
  // MutationObserver does not pierce shadow boundaries); shared-prototype sink hooks on
  // Element.prototype already fire mode-agnostically inside ANY root, so a marker→innerHTML inside a
  // mode:'closed' root IS observed. Only CLOSED-root introspection / per-root sink discovery is
  // opaque — record NotObserved (never a tree-walk, an anti-feature). NotObserved != NotPresent.
  try {
    var _attachShadow = Element.prototype.attachShadow;
    if (typeof _attachShadow === 'function') {
      Element.prototype.attachShadow = function (init) {
        var root = _attachShadow.apply(this, arguments);
        try {
          if (init && init.mode === 'closed') {
            recordCap('shadow-dom', 'NotObserved', 'closed shadow-root introspection / per-root sink discovery is opaque (element.shadowRoot === null); shared-prototype sink hooks still fire mode-agnostically');
          } else if (root) {
            observeTree(root);
          }
        } catch (e) {}
        return root;
      };
    }
  } catch (e) {}
  // Event-driven bounded settle (DOMSPA-03): resolve when the DOM has been mutation-quiet for
  // quietMs (a microtask drain flushes pending promise jobs first) OR a hard capMs cap elapses.
  // Replaces the fixed sleep with quiescence; the caller records 'cap' on the capability channel.
  window.__evocrawl_settle = function (quietMs, capMs) {
    return new Promise(function (resolve) {
      var startTs = nowTs();
      (function poll() {
        var t = nowTs();
        var quiet = (t - st.lastMutation) >= quietMs;
        var capped = (t - startTs) >= capMs;
        if (quiet || capped) {
          var hitCap = capped && !quiet;
          Promise.resolve().then(function () { resolve(hitCap ? 'cap' : 'quiet'); });
          return;
        }
        setTimeout(poll, 8);
      })();
    });
  };
  // ── DOM-clobbering gadget oracle (DOMSINK-03, ✎RT-B1). PER-CANDIDATE execution attribution: for
  // each clobberable candidate it drives ONE clobber state and observes whether `__xss` fires for
  // THAT probe (a per-candidate `st.xss`-length delta across an awaited settle) — DECOUPLED from the
  // per-run `xss_execution`. Records the result on the matching `st.flows[].gadget_chain`; a
  // clobberable name with no consuming gadget → a `dom-clobbering`/`NotObserved` cap, NO flow.
  //
  // Candidate discovery: `window`/`document` named properties REFERENCED by inline page script that
  // are currently `undefined` (i.e. clobberable). Documented ceiling: a gadget that reads the named
  // property ONLY at first page-load (not on the generic re-trigger event) is not observed in-page.
  window.__evocrawl_clobber_candidates = function () {
    var found = [], seen = {};
    try {
      var scripts = document.getElementsByTagName('script');
      var re = /(?:window|document|self|top|globalThis)\s*\.\s*([A-Za-z_$][A-Za-z0-9_$]*)/g;
      for (var i = 0; i < scripts.length; i++) {
        var code = scripts[i].textContent || '';
        var m;
        while ((m = re.exec(code)) !== null) {
          var name = m[1];
          if (seen[name]) continue;
          var wUndef = true, dUndef = true;
          try { wUndef = (typeof window[name] === 'undefined'); } catch (e) {}
          try { dUndef = (typeof document[name] === 'undefined'); } catch (e) {}
          if (wUndef && dUndef) { seen[name] = 1; found.push(name); }
          if (found.length >= 16) break;
        }
        if (found.length >= 16) break;
      }
    } catch (e) {}
    return found;
  };
  window.__evocrawl_clobber_oracle = async function (quietMs, capMs) {
    var results = [];
    var names;
    try { names = window.__evocrawl_clobber_candidates(); } catch (e) { names = []; }
    for (var i = 0; i < names.length; i++) {
      var name = names[i];
      var beforeXss = st.xss.length;
      var beforeFlows = st.flows.length;
      // A per-candidate marker so the SHARED taintCheck records a domClobbering->sink flow when the
      // gadget writes the clobbered value into a hooked sink. The ORACLE is the authority for this
      // source (the core never mints it — the flow is oracle-attributed).
      var cm = 'esmclobber' + name + 'a1b2c3d4e5f60718' + i;
      // ONE candidate clobber state: a SINGLE element whose id/name collides with `name` (so
      // window[name]/document[name] resolve to IT directly), carrying a payload that is BOTH an
      // execution vector (<img onerror> -> __xss) AND the marker (for the full-marker flow match).
      // The payload attribute is set via `dataset` (NOT the hooked `setAttribute`) and the marker is
      // registered ONLY AFTER the element is built+appended, so the oracle's OWN DOM construction
      // can never self-trip a sink hook — only a genuine PAGE gadget consuming the clobber records a
      // flow (defends the per-candidate attribution against oracle-induced false positives).
      var el = null;
      try {
        el = document.createElement('a');
        el.id = name;
        el.setAttribute('name', name); // no marker in the value -> never a self-flow
        el.dataset.evocrawlClobber = "<img src=x onerror=\"window.__xss('clobber:" + name + "')\">" + cm;
        (document.body || document.documentElement).appendChild(el);
      } catch (e) {}
      st.markers.push({ source: 'domClobbering', marker: cm });
      // Generic in-page re-trigger (the DOM-Invader PoC model): fire an event a load-time/event-driven
      // gadget may listen on. No page.goto (SEC-21) — purely in-page.
      try { window.dispatchEvent(new Event('evocrawl:clobber')); } catch (e) {}
      try { document.dispatchEvent(new Event('evocrawl:clobber')); } catch (e) {}
      // The consuming gadget's flow is recorded SYNCHRONOUSLY during dispatch (the sink write runs
      // inside the event handler). The EXECUTION signal (`<img onerror>` after a failed load) is
      // async and does NOT extend MutationObserver quiescence, so we poll the sentinel directly for
      // THIS candidate: resolve as soon as a new `__xss` appears, else give up at the hard cap.
      try {
        await new Promise(function (resolve) {
          var start = nowTs();
          (function poll() {
            if (st.xss.length > beforeXss || (nowTs() - start) >= capMs) { resolve(); return; }
            setTimeout(poll, 8);
          })();
        });
      } catch (e) {}
      var executed = st.xss.length > beforeXss;   // PER-CANDIDATE delta, NOT the global xss_execution
      var sink = '', flowed = false;
      for (var j = beforeFlows; j < st.flows.length; j++) {
        if (st.flows[j].source === 'domClobbering') {
          flowed = true; sink = st.flows[j].sink;
          var step = { family: 'dom-clobbering', name: name, sink: sink, executed: executed };
          st.flows[j].gadget_chain = (st.flows[j].gadget_chain || []).concat([step]);
        }
      }
      if (!flowed) {
        recordCap('dom-clobbering', 'NotObserved', 'clobberable named property "' + name + '" is referenced by page script but no consuming gadget carried the clobbered value to a sink on the in-page re-trigger (NotObserved != NotPresent)');
      }
      results.push({ name: name, sink: sink, executed: executed, flowed: flowed });
      try { if (el && el.parentNode) el.parentNode.removeChild(el); } catch (e) {}
    }
    st.gadget = results;
    return JSON.stringify(results);
  };
  // ── Prototype-pollution gadget oracle (DOMSINK-04, ✎RT-B1/✎I-m5). TWO DISTINCT finding kinds,
  // both PER-CANDIDATE and DECOUPLED from the per-run xss_execution:
  //   (a) SOURCE primitive: an accessor sentinel on Object.prototype[K] catches the page's OWN
  //       pollution primitive writing it LIVE -> a `dom: prototype-pollution-source` finding (NOT an
  //       XSS finding). The oracle NEVER writes Object.prototype itself (DEC-116-4) — it only drives
  //       the page's vulnerable merge and OBSERVES whether the sentinel setter fired.
  //   (b) gadget CHAIN: a page gadget that reads the polluted Object.prototype[K] and carries it to a
  //       sink -> a `prototypePollution` flow enriched with a `prototype-pollution` gadget step, Firm
  //       ONLY if __xss fired for THIS candidate's probe (reuses the P115 gadget_chain path verbatim).
  // Candidate keys are a FIXED known-gadget corpus (known-gadget reachability only; novel-gadget
  // discovery is OUT). Each candidate's sentinel is removed before the next (no cross-candidate bleed).
  var PP_CANARY_KEYS = ['template', 'content', 'html', 'evocrawlPP'];
  window.__evocrawl_pp_install_sentinel = function (key) {
    try {
      Object.defineProperty(Object.prototype, key, {
        configurable: true,
        get: function () { return st.pp.store[key]; },
        set: function (v) { st.pp.store[key] = v; st.pp.fired[key] = true; }
      });
    } catch (e) {}
  };
  window.__evocrawl_pp_uninstall_sentinel = function (key) {
    try { delete Object.prototype[key]; } catch (e) {}
    try { delete st.pp.store[key]; delete st.pp.fired[key]; } catch (e) {}
  };
  window.__evocrawl_pp_oracle = async function (quietMs, capMs) {
    var results = [];
    for (var i = 0; i < PP_CANARY_KEYS.length; i++) {
      var key = PP_CANARY_KEYS[i];
      var beforeXss = st.xss.length;   // any pre-existing (unrelated) XSS is EXCLUDED from this probe
      var beforeFlows = st.flows.length;
      st.pp.fired[key] = false;
      // Per-candidate marker so the SHARED taintCheck records a prototypePollution->sink flow when a
      // gadget writes the polluted value into a hooked sink (oracle-attributed source, like clobbering).
      var cm = 'esmpp' + key + 'a1b2c3d4e5f60718' + i;
      // Payload = an execution vector (<img onerror> -> __xss) AND the marker (for the full-marker flow).
      var pv = '<img src=x onerror="window.__xss(\'pp:' + key + '\')">' + cm;
      st.markers.push({ source: 'prototypePollution', marker: cm });
      window.__evocrawl_pp_install_sentinel(key);
      // Drive the page's OWN vulnerable merge WITHOUT self-polluting (DEC-116-4): a generic in-page
      // re-trigger carrying the PP payload in `detail`. A vulnerable page handler that deep-merges
      // `__proto__.KEY` pollutes Object.prototype[key] -> the sentinel setter fires (kind a). No
      // navigation (SEC-21); no location.hash mutation (keeps the frontier clean).
      var detail = { path: '__proto__.' + key, key: key, value: pv, proto: '__proto__' };
      try { window.dispatchEvent(new CustomEvent('evocrawl:pp', { detail: detail })); } catch (e) {}
      try { document.dispatchEvent(new CustomEvent('evocrawl:pp', { detail: detail })); } catch (e) {}
      // Poll the per-candidate __xss delta (bounded by capMs) — <img onerror> is async and does not
      // extend MutationObserver quiescence; resolve as soon as a NEW __xss appears for THIS probe.
      try {
        await new Promise(function (resolve) {
          var start = nowTs();
          (function poll() {
            if (st.xss.length > beforeXss || (nowTs() - start) >= capMs) { resolve(); return; }
            setTimeout(poll, 8);
          })();
        });
      } catch (e) {}
      var gadgetExecuted = st.xss.length > beforeXss; // PER-CANDIDATE delta, NOT the global xss_execution
      var sourceExecuted = st.pp.fired[key] === true; // the sentinel caught the page's live write
      // kind (a): a SOURCE finding ONLY when the pollution primitive OBSERVABLY executed (sentinel fired).
      if (sourceExecuted) {
        results.push({ key: key, executed: true });
      } else {
        recordCap('prototype-pollution-source', 'NotObserved', 'canary Object.prototype["' + key + '"] was probed but no page pollution primitive wrote it (no observed prototype-pollution sink for this key; NotObserved != NotPresent)');
      }
      // kind (b): enrich any NEW prototypePollution flow's gadget_chain with a per-candidate step.
      var flowed = false, sink = '';
      for (var j = beforeFlows; j < st.flows.length; j++) {
        if (st.flows[j].source === 'prototypePollution') {
          flowed = true; sink = st.flows[j].sink;
          var step = { family: 'prototype-pollution', name: key, sink: sink, executed: gadgetExecuted };
          st.flows[j].gadget_chain = (st.flows[j].gadget_chain || []).concat([step]);
        }
      }
      if (!flowed) {
        recordCap('prototype-pollution-gadget', 'NotObserved', 'no gadget carried the polluted Object.prototype["' + key + '"] to a sink on the in-page re-trigger (NotObserved != NotPresent)');
      }
      window.__evocrawl_pp_uninstall_sentinel(key);
    }
    st.pp.results = results;
    return JSON.stringify(results);
  };
  // Faithful DOM action dispatcher. Resolves an element ref (raw selector | [name] | [id]) and
  // performs the interaction via dispatched DOM events (frameworks listen on input/change/click).
  window.__evocrawl_do = function (ref, action, value) {
    var el = null;
    var cands = [ref, '[name="' + ref + '"]', '[id="' + ref + '"]'];
    for (var i = 0; i < cands.length; i++) {
      try { el = document.querySelector(cands[i]); } catch (e) { el = null; }
      if (el) break;
    }
    if (action === 'typeText' || action === 'select') {
      if (!el) return 'invalid';
      try { el.focus && el.focus(); } catch (e) {}
      el.value = (value == null) ? '' : value;
      el.dispatchEvent(new Event('input', { bubbles: true }));
      el.dispatchEvent(new Event('change', { bubbles: true }));
      return 'filled';
    }
    if (action === 'click') {
      if (!el) return 'invalid';
      el.dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true, view: window }));
      try { if (el.click) el.click(); } catch (e) {}
      return 'clicked';
    }
    if (action === 'submit') {
      var form = el && (el.form || (el.closest && el.closest('form')));
      if (!form) {
        var m = /#(\d+)$/.exec(ref || '');
        var idx = m ? parseInt(m[1], 10) : 0;
        form = document.forms[idx] || document.forms[0];
      }
      if (form) {
        try { if (form.requestSubmit) form.requestSubmit(); else form.submit(); } catch (e) {}
        return 'submitted';
      }
      if (el && el.click) { el.click(); return 'clicked'; }
      return 'invalid';
    }
    return 'noop';
  };
})();
"#;

#[tokio::main]
async fn main() -> Result<()> {
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    let mut stdout = tokio::io::stdout();

    // The browser is launched lazily on the first request and reused across requests.
    let mut driver: Option<Driver> = None;

    while let Some(line) = lines.next_line().await? {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let req: proto::SidecarRequest = match serde_json::from_str(line) {
            Ok(r) => r,
            Err(e) => {
                write_line(&mut stdout, &err_resp(format!("bad request json: {e}"))).await?;
                continue;
            }
        };

        if driver.is_none() {
            match Driver::launch().await {
                Ok(d) => driver = Some(d),
                Err(e) => {
                    write_line(
                        &mut stdout,
                        &err_resp(format!("browser launch failed: {e}")),
                    )
                    .await?;
                    continue;
                }
            }
        }
        let resp = match driver.as_mut().unwrap().run(&req).await {
            Ok(r) => r,
            Err(e) => err_resp(format!("run failed: {e}")),
        };
        write_line(&mut stdout, &resp).await?;
    }

    if let Some(d) = driver {
        d.close().await;
    }
    Ok(())
}

/// Owns the launched browser + its handler task; drives one request at a time.
struct Driver {
    browser: Browser,
    _handler: tokio::task::JoinHandle<()>,
    /// Per-host last-navigation instant for the client-side rate limiter.
    last_nav: HashMap<String, Instant>,
}

impl Driver {
    /// Launch a user-provided Chrome (new-headless, no-sandbox) over CDP. `EVOCRAWL_CHROME` overrides
    /// the executable; otherwise chromiumoxide auto-detects `google-chrome`/`chromium`.
    async fn launch() -> Result<Self> {
        let mut builder = BrowserConfig::builder()
            .new_headless_mode()
            .no_sandbox()
            .args(vec!["--disable-gpu", "--disable-dev-shm-usage"]);
        if let Ok(exe) = std::env::var("EVOCRAWL_CHROME") {
            builder = builder.chrome_executable(exe);
        }
        let config = builder
            .build()
            .map_err(|e| anyhow::anyhow!("browser config: {e}"))?;
        let (browser, mut handler) = Browser::launch(config)
            .await
            .context("launch chrome over CDP")?;
        let _handler = tokio::spawn(async move { while handler.next().await.is_some() {} });
        Ok(Self {
            browser,
            _handler,
            last_nav: HashMap::new(),
        })
    }

    /// Execute one request against a fresh page and produce the wire response.
    async fn run(&mut self, req: &proto::SidecarRequest) -> Result<proto::SidecarResponse> {
        // Client-side rate limit at navigation (per-host min interval = 1 / rate_per_sec).
        self.rate_limit(&req.url, req.policy.rate_per_sec).await;

        // v20.0 SEC-21 (✎I-M5): a FRESH incognito browser context per sequence so context-persisted
        // sources (localStorage/sessionStorage/cookies/window.name) never carry across evals and
        // corrupt the per-eval w_dom Firm-delta. Disposed after the page closes (DEC-113-1). The
        // `&mut Self` it returns is dropped by `.is_ok()` before the shared `new_page` borrow.
        let incognito = self.browser.start_incognito_context().await.is_ok();
        let page = self
            .browser
            .new_page("about:blank")
            .await
            .context("open page")?;
        // Sentinel + observer + dispatcher + taint SINK hooks injected before the target's scripts.
        page.evaluate_on_new_document(INIT_SCRIPT)
            .await
            .context("inject init script")?;
        // DOM taint (TAINT-01/04): seed the canonical SOURCES with the core-minted markers via a
        // second document-start script (runs after INIT_SCRIPT, so `window.__evocrawl` exists). The
        // `location` source is seeded by appending the marker to the navigation URL fragment below
        // (client-only — a fragment never reaches the target server, keeping this black-box).
        if !req.taint_markers.is_empty() {
            page.evaluate_on_new_document(taint_seed_script(&req.taint_markers))
                .await
                .context("inject taint seed script")?;
        }

        // CDP Fetch interception enforces scope + destructive-URL + method policy (criterion 3).
        let policy = Arc::new(req.policy.clone());
        page.execute(EnableParams::default())
            .await
            .context("enable Fetch domain")?;
        let intercept = spawn_interceptor(page.clone(), Arc::clone(&policy)).await?;

        // Navigate; a scope/destructive-blocked top navigation surfaces as a nav error we tolerate.
        // The `location` taint marker (if any) rides in the URL fragment so `location.hash`-reading
        // page JS carries it toward a sink (the `location.hash → innerHTML` acceptance shape).
        let nav_url = taint_nav_url(&req.url, &req.taint_markers);
        let nav_ok = page.goto(&nav_url).await.is_ok();
        if nav_ok {
            let _ = page.wait_for_navigation().await;
        }

        let mut resp = proto::SidecarResponse::default();

        if nav_ok {
            let mut settle_capped = settle(&page).await;
            // Baseline reveals present on first load (before any interaction) are not attributed.
            let mut prev_reveal = read_reveals(&page).await.len();

            for gene in &req.genes {
                let status = do_action(&page, gene).await;
                match status.as_str() {
                    "filled" => resp.filled += 1,
                    "submitted" => resp.submitted = true,
                    "invalid" => resp.invalid += 1,
                    _ => {}
                }
                settle_capped |= settle(&page).await;

                // Attribute newly-revealed elements (this gene's MutationObserver delta) to it.
                let all = read_reveals(&page).await;
                if all.len() > prev_reveal {
                    // The observer records a node both directly and via its inner [name]/[id] scan;
                    // dedup the fresh slice first-seen so each revealed element appears once.
                    let mut fresh: Vec<String> = Vec::new();
                    for r in &all[prev_reveal..] {
                        if !fresh.contains(r) {
                            fresh.push(r.clone());
                        }
                    }
                    resp.revealed.extend(fresh.clone());
                    resp.reveal_edges.push(proto::WireRevealEdge {
                        trigger: gene.element.clone(),
                        revealed: fresh,
                    });
                    prev_reveal = all.len();
                }
            }

            // Give async handlers (e.g. `<img onerror>`) a final beat, then read execution XSS.
            settle_capped |= settle(&page).await;
            // v20.0 P115 (DOMSINK-03, ✎RT-B1): drive the per-candidate DOM-clobbering gadget oracle
            // AFTER the page has settled and BEFORE reading xss/flows — so any gadget it fires is
            // captured and its per-candidate gadget_chain enrichment rides back on read_flows.
            run_clobber_oracle(&page).await;
            // v20.0 P116 (DOMSINK-04, ✎RT-B1): drive the per-candidate prototype-pollution oracle
            // right after the clobbering oracle — its `<img onerror>` execution and its
            // `prototypePollution` flow enrichment must be captured before read_xss/read_flows below.
            run_pp_oracle(&page).await;
            let mut xss = read_xss(&page).await;
            xss.dedup(); // collapse identical sentinel fires (e.g. a handler that ran twice)
            if !xss.is_empty() {
                resp.xss_execution = true;
                resp.xss_detail = xss;
            }
            // DOM taint (TAINT-04): a SINGLE post-settle poll read-back of the recorded source→sink
            // flows (no event-push nondeterminism).
            resp.taint_flows = read_flows(&page).await;
            // v20.0 P116 (DOMSINK-04 kind (a)): prototype-pollution SOURCE primitives the oracle
            // observed executing (a distinct finding kind from the taint flows above).
            resp.proto_pollution = read_proto_pollution(&page).await;
            // v20.0 DOMSPA-01: client-side routes reached this run, scope-filtered through the SAME
            // gate as discovered_urls (DEC-113-2); the core folds them into the crawl frontier.
            resp.spa_routes = filter_scope(read_spa_routes(&page).await, &policy.allowed_hosts);
            // v20.0 OUT-22: sidecar-only capability-status rows recorded client-side (closed-shadow
            // introspection opacity, …) plus a settle-timeout row when the hard cap was hit.
            let mut caps = read_capabilities(&page).await;
            if settle_capped {
                caps.push(proto::WireCapability {
                    family: "settle".to_string(),
                    status: "Degraded".to_string(),
                    reason:
                        "MutationObserver quiescence not reached before the hard settle cap; the DOM may not be fully settled"
                            .to_string(),
                });
            }
            resp.capabilities = caps;

            // Canary echo (PRIMARY R_submit): a typed value appears in the final DOM.
            let content = page.content().await.unwrap_or_default();
            let sent: Vec<&str> = req
                .genes
                .iter()
                .filter_map(|g| g.value.as_deref())
                .collect();
            resp.canary_echo = sent.iter().any(|v| !v.is_empty() && content.contains(v));

            // Frontier feed + surface novelty: same-origin links surfaced in the final DOM.
            let links = read_links(&page).await;
            resp.discovered_urls = filter_scope(links, &policy.allowed_hosts);
            resp.new_surface = resp.discovered_urls.len();
            resp.state_novel = !resp.reveal_edges.is_empty() || resp.xss_execution;
        } else {
            resp.error = Some(format!("navigation blocked or failed for {}", req.url));
        }

        intercept.abort();
        let _ = page.close().await;
        if incognito {
            // v20.0 SEC-21 (✎I-M5): dispose the per-sequence incognito context so no
            // cookies/localStorage/sessionStorage/cache carry into the next eval.
            let _ = self.browser.quit_incognito_context().await;
        }
        Ok(resp)
    }

    /// Enforce a per-host minimum interval between navigations (`rate_per_sec`; 0 = unlimited).
    async fn rate_limit(&mut self, url: &str, rate_per_sec: u32) {
        if rate_per_sec == 0 {
            return;
        }
        let host = host_of(url).unwrap_or_default();
        let min = Duration::from_secs_f64(1.0 / rate_per_sec as f64);
        if let Some(prev) = self.last_nav.get(&host) {
            let elapsed = prev.elapsed();
            if elapsed < min {
                tokio::time::sleep(min - elapsed).await;
            }
        }
        self.last_nav.insert(host, Instant::now());
    }

    async fn close(mut self) {
        let _ = self.browser.close().await;
        let _ = self.browser.wait().await;
        self._handler.abort();
    }
}

/// Spawn the Fetch-interception task: continue in-policy requests, fail off-policy ones (scope /
/// destructive-URL / POST-when-not-allowed). Returns the task handle so the caller can abort it.
async fn spawn_interceptor(
    page: Page,
    policy: Arc<proto::WirePolicy>,
) -> Result<tokio::task::JoinHandle<()>> {
    let mut events = page
        .event_listener::<EventRequestPaused>()
        .await
        .context("listen for Fetch.requestPaused")?;
    let handle = tokio::spawn(async move {
        while let Some(ev) = events.next().await {
            let id = ev.request_id.clone();
            let allow = request_allowed(&ev, &policy);
            if allow {
                let _ = page.execute(ContinueRequestParams::new(id)).await;
            } else {
                let _ = page
                    .execute(FailRequestParams::new(id, ErrorReason::Aborted))
                    .await;
            }
        }
    });
    Ok(handle)
}

/// The egress gate applied to every intercepted browser request (mirrors the core harness gate
/// order: scope → destructive-URL → method/destructive default-deny).
fn request_allowed(ev: &EventRequestPaused, policy: &proto::WirePolicy) -> bool {
    url_allowed(
        ev.request.url.as_str(),
        &ev.request.method.to_ascii_uppercase(),
        policy,
    )
}

/// Pure egress-gate decision over a URL + upper-cased method (mirrors the core harness gate order:
/// scope → destructive-URL → method/destructive default-deny). Split out so it is unit-testable
/// without a live CDP event.
fn url_allowed(url: &str, method: &str, policy: &proto::WirePolicy) -> bool {
    // Belt-and-suspenders (security-review Info-2): a black-box browser scan must NEVER fetch a
    // local file, regardless of scope config. Default-deny the `file:` scheme up front rather than
    // letting non-http(s) schemes fall through the scope gate.
    if url.len() >= 5 && url[..5].eq_ignore_ascii_case("file:") {
        return false;
    }
    // Scope: if a host allowlist is configured, the request host must match one entry.
    if !policy.allowed_hosts.is_empty() {
        match host_authority(url) {
            Some((host, auth)) => {
                let ok = policy.allowed_hosts.iter().any(|spec| {
                    spec.eq_ignore_ascii_case(&host) || spec.eq_ignore_ascii_case(&auth)
                });
                if !ok {
                    return false;
                }
            }
            // Non-http(s) (data:/about:/blob:) requests carry no host to match; they fall through
            // the scope gate (file: is already denied above).
            None => {}
        }
    }
    // Destructive-URL blocklist: any token substring match is always blocked.
    if policy
        .destructive_blocklist
        .iter()
        .any(|t| !t.is_empty() && url.contains(t.as_str()))
    {
        return false;
    }
    // Destructive method default-deny: POST/PUT/DELETE/PATCH require allow_destructive.
    let destructive_method = matches!(method, "POST" | "PUT" | "DELETE" | "PATCH");
    if destructive_method && !policy.allow_destructive {
        return false;
    }
    true
}

/// Perform one gene's DOM interaction via the injected dispatcher; returns its status string.
async fn do_action(page: &Page, gene: &proto::WireGene) -> String {
    let value_js = match &gene.value {
        Some(v) => serde_json::to_string(v).unwrap_or_else(|_| "null".to_string()),
        None => "null".to_string(),
    };
    let expr = format!(
        "window.__evocrawl_do({}, {}, {})",
        json_str(&gene.element),
        json_str(&gene.action),
        value_js
    );
    match page.evaluate_expression(expr).await {
        Ok(r) => r
            .into_value::<String>()
            .unwrap_or_else(|_| "noop".to_string()),
        Err(_) => "invalid".to_string(),
    }
}

async fn read_reveals(page: &Page) -> Vec<String> {
    eval_str_array(
        page,
        "(window.__evocrawl && window.__evocrawl.revealed) || []",
    )
    .await
}

async fn read_xss(page: &Page) -> Vec<String> {
    eval_str_array(page, "(window.__evocrawl && window.__evocrawl.xss) || []").await
}

/// Read back the recorded source→sink taint flows (TAINT-01/04) — a single post-settle poll of
/// `window.__evocrawl.flows`, JSON-encoded so the `{source, sink}` pairs map straight into the wire.
async fn read_flows(page: &Page) -> Vec<proto::WireTaintFlow> {
    let expr = "JSON.stringify((window.__evocrawl && window.__evocrawl.flows) || [])";
    match page.evaluate_expression(expr).await {
        Ok(r) => r
            .into_value::<String>()
            .ok()
            .and_then(|s| serde_json::from_str::<Vec<proto::WireTaintFlow>>(&s).ok())
            .unwrap_or_default(),
        Err(_) => Vec::new(),
    }
}

/// Read back the client-side routes the page reached (DOMSPA-01) — a post-settle poll of
/// `window.__evocrawl.spa_routes` (absolute `location.href` snapshots at each pushState/hash nav).
async fn read_spa_routes(page: &Page) -> Vec<String> {
    eval_str_array(page, "(window.__evocrawl && window.__evocrawl.spa_routes) || []").await
}

/// Read back the sidecar-only capability-status rows (OUT-22) recorded client-side this run —
/// JSON-encoded so the `{family, status, reason}` triples map straight into the wire.
async fn read_capabilities(page: &Page) -> Vec<proto::WireCapability> {
    let expr = "JSON.stringify((window.__evocrawl && window.__evocrawl.capabilities) || [])";
    match page.evaluate_expression(expr).await {
        Ok(r) => r
            .into_value::<String>()
            .ok()
            .and_then(|s| serde_json::from_str::<Vec<proto::WireCapability>>(&s).ok())
            .unwrap_or_default(),
        Err(_) => Vec::new(),
    }
}

/// v20.0 P116 (DOMSINK-04 kind (a)): read back the prototype-pollution SOURCE findings the
/// per-candidate PP oracle recorded (a pollution primitive that observably wrote `Object.prototype`),
/// JSON-encoded so the `{key, executed}` records map straight into the wire.
async fn read_proto_pollution(page: &Page) -> Vec<proto::WireProtoPollution> {
    let expr = "JSON.stringify((window.__evocrawl && window.__evocrawl.pp && window.__evocrawl.pp.results) || [])";
    match page.evaluate_expression(expr).await {
        Ok(r) => r
            .into_value::<String>()
            .ok()
            .and_then(|s| serde_json::from_str::<Vec<proto::WireProtoPollution>>(&s).ok())
            .unwrap_or_default(),
        Err(_) => Vec::new(),
    }
}

/// Build the per-request document-start script that seeds the canonical JS-writable taint SOURCES
/// with the core-minted markers and publishes them to `window.__evocrawl.markers` (TAINT-01/04). The
/// `location` source is seeded via the URL fragment ([`taint_nav_url`]), not here. Runs after
/// `INIT_SCRIPT`, so `window.__evocrawl` exists.
fn taint_seed_script(markers: &[proto::WireTaintMarker]) -> String {
    let json = serde_json::to_string(markers).unwrap_or_else(|_| "[]".to_string());
    format!(
        r#"
(function () {{
  var m = {json};
  if (window.__evocrawl) window.__evocrawl.markers = m;
  function seedReferrer(v) {{
    try {{ Object.defineProperty(document, 'referrer', {{ configurable: true, get: function () {{ return v; }} }}); }} catch (e) {{}}
  }}
  for (var i = 0; i < m.length; i++) {{
    var e = m[i];
    try {{
      if (e.source === 'windowName') {{ window.name = e.marker; }}
      else if (e.source === 'storage') {{
        try {{ localStorage.setItem('evocrawl_taint', e.marker); }} catch (x) {{}}
        try {{ sessionStorage.setItem('evocrawl_taint', e.marker); }} catch (x) {{}}
      }}
      else if (e.source === 'referrer') {{ seedReferrer(e.marker); }}
      else if (e.source === 'postMessage') {{ try {{ window.postMessage(e.marker, '*'); }} catch (x) {{}} }}
      else if (e.source === 'cookie') {{ try {{ document.cookie = 'evocrawl_taint=' + e.marker; }} catch (x) {{}} }}
      else if (e.source === 'opener') {{
        try {{ window.opener = e.marker; }} catch (x) {{}}
        try {{ if (window.opener !== e.marker) Object.defineProperty(window, 'opener', {{ configurable: true, get: function () {{ return e.marker; }} }}); }} catch (x) {{}}
      }}
    }} catch (x) {{}}
  }}
}})();
"#
    )
}

/// Append taint markers to the navigation URL so page JS reading them carries the marker toward a
/// sink (TAINT-01, P114 DOMSINK-01). The `location` marker rides the URL **fragment** (client-only,
/// never sent to the target server — black-box); the `searchParams` marker is a single read-safe GET
/// query param, since `location.search`/`URLSearchParams` inherently read the query string. Returns
/// `url` unchanged when neither marker is present.
fn taint_nav_url(url: &str, markers: &[proto::WireTaintMarker]) -> String {
    let mut out = url.to_string();
    if let Some(m) = markers.iter().find(|m| m.source == "searchParams") {
        let sep = if out.contains('?') { '&' } else { '?' };
        out = format!("{out}{sep}evocrawl_taint={}", m.marker);
    }
    match markers.iter().find(|m| m.source == "location") {
        Some(m) if out.contains('#') => format!("{out}{}", m.marker),
        Some(m) => format!("{out}#{}", m.marker),
        None => out,
    }
}

async fn read_links(page: &Page) -> Vec<String> {
    eval_str_array(
        page,
        "Array.prototype.slice.call(document.querySelectorAll('a[href]')).map(function(a){return a.href;})",
    )
    .await
}

async fn eval_str_array(page: &Page, expr: &str) -> Vec<String> {
    match page.evaluate_expression(expr).await {
        Ok(r) => r.into_value::<Vec<String>>().unwrap_or_default(),
        Err(_) => Vec::new(),
    }
}

/// Keep only http(s) links whose host is in scope (empty allowlist = keep all), deduped first-seen.
fn filter_scope(links: Vec<String>, allowed_hosts: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for l in links {
        if !(l.starts_with("http://") || l.starts_with("https://")) {
            continue;
        }
        let in_scope = allowed_hosts.is_empty()
            || host_authority(&l)
                .map(|(h, a)| {
                    allowed_hosts
                        .iter()
                        .any(|s| s.eq_ignore_ascii_case(&h) || s.eq_ignore_ascii_case(&a))
                })
                .unwrap_or(false);
        if in_scope && !out.contains(&l) {
            out.push(l);
        }
    }
    out
}

/// v20.0 DOMSPA-03: event-driven bounded settle. Awaits `window.__evocrawl_settle` (installed by
/// `INIT_SCRIPT`), which resolves once the DOM has been MutationObserver-quiet for `SETTLE_QUIET_MS`
/// (a microtask drain flushes pending promise jobs first) OR the hard `SETTLE_CAP_MS` cap elapses —
/// replacing the fixed 120 ms sleep with a quiescence wait. Returns `true` iff the hard cap was hit
/// before quiescence (a settle-timeout the caller records on the capability channel). Net-free JS in
/// the disjoint sidecar graph; on a page without the helper (nav failed) it falls back to a short beat.
const SETTLE_QUIET_MS: u32 = 32;
const SETTLE_CAP_MS: u32 = 400;
async fn settle(page: &Page) -> bool {
    let func = format!(
        "() => (window.__evocrawl_settle ? window.__evocrawl_settle({SETTLE_QUIET_MS}, {SETTLE_CAP_MS}) : Promise.resolve('quiet'))"
    );
    match page.evaluate_function(func).await {
        Ok(r) => r.into_value::<String>().map(|s| s == "cap").unwrap_or(false),
        Err(_) => {
            tokio::time::sleep(Duration::from_millis(120)).await;
            false
        }
    }
}

/// v20.0 P115 (DOMSINK-03, ✎RT-B1): drive the per-candidate DOM-clobbering gadget oracle installed
/// by `INIT_SCRIPT`. It discovers clobberable `window`/`document` named properties referenced by
/// page script, then per candidate drives ONE clobber state and observes whether `__xss` fires for
/// THAT probe (a per-candidate `st.xss`-length delta across an awaited settle — DECOUPLED from the
/// per-run `xss_execution`), enriching the matching `st.flows[].gadget_chain` and recording a
/// `dom-clobbering`/`NotObserved` capability for a clobberable-but-unconsumed name. Awaits the
/// returned Promise (like [`settle`]). Purely in-page (no navigation, SEC-21); net-free sidecar JS.
async fn run_clobber_oracle(page: &Page) {
    let func = format!(
        "() => (window.__evocrawl_clobber_oracle ? window.__evocrawl_clobber_oracle({SETTLE_QUIET_MS}, {SETTLE_CAP_MS}) : Promise.resolve('[]'))"
    );
    let _ = page.evaluate_function(func).await;
}

/// v20.0 P116 (DOMSINK-04, ✎RT-B1): drive the per-candidate prototype-pollution gadget oracle
/// installed by `INIT_SCRIPT`. Per canary key it installs an `Object.prototype[key]` accessor
/// sentinel, drives the page's OWN vulnerable merge via a generic in-page `evocrawl:pp` re-trigger
/// (the oracle NEVER writes `Object.prototype` itself — DEC-116-4), and observes: (a) whether the
/// sentinel caught a live write (the pollution primitive observably executed) and (b) whether `__xss`
/// fired for THAT probe (a per-candidate gadget-chain execution, decoupled from the per-run stamp).
/// Awaits the returned Promise (like [`settle`]). Purely in-page (no navigation, SEC-21); net-free.
async fn run_pp_oracle(page: &Page) {
    let func = format!(
        "() => (window.__evocrawl_pp_oracle ? window.__evocrawl_pp_oracle({SETTLE_QUIET_MS}, {SETTLE_CAP_MS}) : Promise.resolve('[]'))"
    );
    let _ = page.evaluate_function(func).await;
}

fn err_resp(msg: String) -> proto::SidecarResponse {
    proto::SidecarResponse {
        error: Some(msg),
        ..Default::default()
    }
}

async fn write_line<W: AsyncWriteExt + Unpin>(
    w: &mut W,
    resp: &proto::SidecarResponse,
) -> Result<()> {
    let mut line = serde_json::to_string(resp)?;
    line.push('\n');
    w.write_all(line.as_bytes()).await?;
    w.flush().await?;
    Ok(())
}

/// JSON-encode a string as a JS/JSON string literal (safe interpolation of arbitrary payloads).
fn json_str(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string())
}

/// `(host, host:port)` of an http(s) URL, or `None` for other schemes / hostless URLs.
fn host_authority(url: &str) -> Option<(String, String)> {
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))?;
    let default_port = if url.starts_with("https://") { 443 } else { 80 };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let authority = authority.rsplit('@').next().unwrap_or(authority); // strip userinfo
    if authority.is_empty() {
        return None;
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse::<u16>().unwrap_or(default_port)),
        None => (authority.to_string(), default_port),
    };
    Some((host.clone(), format!("{host}:{port}")))
}

fn host_of(url: &str) -> Option<String> {
    host_authority(url).map(|(h, _)| h)
}

#[cfg(test)]
mod tests {
    use super::proto::WirePolicy;
    use super::url_allowed;

    fn policy(hosts: &[&str], destructive: bool) -> WirePolicy {
        WirePolicy {
            allowed_hosts: hosts.iter().map(|s| s.to_string()).collect(),
            allow_destructive: destructive,
            ..Default::default()
        }
    }

    #[test]
    fn file_scheme_is_always_denied() {
        assert!(!url_allowed(
            "file:///etc/passwd",
            "GET",
            &policy(&[], false)
        ));
        assert!(!url_allowed(
            "FILE:///etc/passwd",
            "GET",
            &policy(&["ex.com"], false)
        ));
    }

    #[test]
    fn in_scope_get_allowed_out_of_scope_denied() {
        let p = policy(&["ex.com"], false);
        assert!(url_allowed("http://ex.com/a", "GET", &p));
        assert!(!url_allowed("http://evil.com/a", "GET", &p));
    }

    #[test]
    fn non_http_non_file_schemes_pass_scope_gate() {
        let p = policy(&["ex.com"], false);
        assert!(url_allowed("about:blank", "GET", &p));
        assert!(url_allowed("data:text/html,x", "GET", &p));
    }

    #[test]
    fn destructive_method_requires_allow() {
        assert!(!url_allowed(
            "http://ex.com/a",
            "POST",
            &policy(&["ex.com"], false)
        ));
        assert!(url_allowed(
            "http://ex.com/a",
            "POST",
            &policy(&["ex.com"], true)
        ));
    }

    #[test]
    fn pushstate_route_triggered_offscope_fetch_is_denied() {
        // v20.0 DOMSPA-01 / SEC-21: a client-side route change (pushState) adds a frontier URL but
        // grants NO egress privilege — a fetch the new route fires to an off-scope host still rides
        // the SAME gate and is denied; an in-scope asset load is allowed.
        let p = policy(&["app.example"], false);
        assert!(
            url_allowed("https://app.example/spa/user/42/data.json", "GET", &p),
            "in-scope route asset load is allowed"
        );
        assert!(
            !url_allowed("https://tracker.evil/collect?u=/spa/user/42", "GET", &p),
            "off-scope fetch spawned by a pushState route is denied"
        );
    }

    #[test]
    fn web_component_internal_request_is_scope_and_method_gated() {
        // v20.0 DOMSPA-02 / SEC-21 (✎RT-M5): a web-component's internal request (a custom element
        // fetching a template/resource, incl. from inside an open OR closed shadow root) is not
        // privileged — an off-scope GET is denied and an in-scope destructive POST still needs
        // allow_destructive. No client-side bypass of the egress gate.
        let p = policy(&["app.example"], false);
        assert!(
            !url_allowed("https://cdn.evil/widget-template.html", "GET", &p),
            "off-scope web-component resource is denied"
        );
        assert!(
            !url_allowed("https://app.example/api/save", "POST", &p),
            "in-scope destructive component POST is denied without allow_destructive"
        );
        assert!(
            url_allowed("https://app.example/components/data.json", "GET", &p),
            "in-scope read for the component is allowed"
        );
    }

    fn marker(source: &str, marker: &str) -> super::proto::WireTaintMarker {
        super::proto::WireTaintMarker { source: source.to_string(), marker: marker.to_string(), anchor: None }
    }

    #[test]
    fn taint_nav_url_routes_location_to_fragment_and_searchparams_to_query() {
        // v20.0 P114 (DOMSINK-01): the `location` marker rides the client-only fragment (never sent
        // to the server — black-box); the `searchParams` marker is a single read-safe GET query param
        // (the vector `location.search`/`URLSearchParams` reading page JS actually consumes).
        use super::taint_nav_url;
        let loc = vec![marker("location", "MLOC")];
        assert_eq!(taint_nav_url("http://ex.com/p", &loc), "http://ex.com/p#MLOC");
        assert_eq!(taint_nav_url("http://ex.com/p#a", &loc), "http://ex.com/p#aMLOC");
        let sp = vec![marker("searchParams", "MSP")];
        assert_eq!(taint_nav_url("http://ex.com/p", &sp), "http://ex.com/p?evocrawl_taint=MSP");
        assert_eq!(taint_nav_url("http://ex.com/p?x=1", &sp), "http://ex.com/p?x=1&evocrawl_taint=MSP");
        let both = vec![marker("searchParams", "MSP"), marker("location", "MLOC")];
        assert_eq!(taint_nav_url("http://ex.com/p", &both), "http://ex.com/p?evocrawl_taint=MSP#MLOC");
        // A non-URL-vector source (e.g. cookie) leaves the nav URL unchanged.
        assert_eq!(taint_nav_url("http://ex.com/p", &[marker("cookie", "MC")]), "http://ex.com/p");
    }

    #[test]
    fn clobbered_form_autosubmit_post_is_denied_without_allow_destructive() {
        // v20.0 P115 (DOMSINK-03 / SEC-21, ✎RT-M5): DOM clobbering can rewrite a form's `action`
        // and auto-submit it. That grants NO egress privilege — a clobbered-form POST still rides
        // the SAME url_allowed gate and is DENIED without allow_destructive; an off-scope clobbered
        // action is denied regardless; a read (GET) is allowed. No client-side bypass of the gate.
        let p = policy(&["app.example"], false);
        assert!(
            !url_allowed("https://app.example/account/delete", "POST", &p),
            "an in-scope clobbered-form auto-submit POST is DENIED without allow_destructive"
        );
        assert!(
            !url_allowed("https://attacker.evil/collect", "POST", &p),
            "an off-scope clobbered-form action is denied regardless of method"
        );
        assert!(
            !url_allowed("https://attacker.evil/collect", "GET", &p),
            "an off-scope clobbered-form action is denied even for a GET"
        );
        assert!(
            url_allowed("https://app.example/account", "GET", &p),
            "an in-scope read is allowed (the gate is method-aware, not a blanket block)"
        );
        // With allow_destructive the in-scope POST is permitted (the gate is the ONLY authority —
        // clobbering never widens it, and consent still governs destructive methods).
        let pd = policy(&["app.example"], true);
        assert!(
            url_allowed("https://app.example/account/delete", "POST", &pd),
            "with allow_destructive the in-scope clobbered-form POST is permitted"
        );
    }

    /// v20.0 P118 (SEC-21) — the CONSOLIDATED, AUTHORITATIVE milestone-close re-assertion of the CDP
    /// Fetch-interceptor `url_allowed` gate: ALL v20 denial vectors under ONE test, plus the gate
    /// ORDER (`file:`-deny → scope → destructive-URL → destructive-method default-deny). This
    /// RE-ASSERTS (does not replace) the per-phase witnesses `file_scheme_is_always_denied`,
    /// `pushstate_route_triggered_offscope_fetch_is_denied` (P113), `web_component_internal_request_is_scope_and_method_gated`
    /// (P113), and `clobbered_form_autosubmit_post_is_denied_without_allow_destructive` (P115).
    #[test]
    fn sec21_consolidated_url_allowed_denial_suite() {
        let p = policy(&["app.example"], false); // in-scope host, destructive default-deny

        // (1) file: scheme — denied FIRST, regardless of scope config (belt-and-suspenders).
        assert!(!url_allowed("file:///etc/passwd", "GET", &p), "file: is denied up front");
        assert!(!url_allowed("FILE:///etc/shadow", "GET", &p), "file: deny is case-insensitive");

        // (2) scope — a pushState-route-triggered off-scope fetch rides the SAME gate (P113 DOMSPA-01).
        assert!(
            !url_allowed("https://tracker.evil/collect?u=/spa/user/42", "GET", &p),
            "pushState route grants no egress privilege — off-scope fetch denied"
        );
        // A web-component's off-scope internal resource load is denied (P113 DOMSPA-02).
        assert!(
            !url_allowed("https://cdn.evil/widget-template.html", "GET", &p),
            "off-scope web-component resource denied"
        );

        // (3)/(4) destructive-method default-deny — an IN-SCOPE clobbered-form auto-submit POST and a
        // web-component POST are BOTH denied without --allow-destructive (P115 DOMSINK-03 / P113).
        assert!(
            !url_allowed("https://app.example/account/delete", "POST", &p),
            "in-scope clobbered-form POST denied w/o allow_destructive"
        );
        assert!(
            !url_allowed("https://app.example/api/save", "POST", &p),
            "in-scope web-component POST denied w/o allow_destructive"
        );
        // Method gate is not a blanket block — an in-scope READ is allowed.
        assert!(url_allowed("https://app.example/account", "GET", &p), "in-scope GET allowed");

        // The gate is the SOLE authority: with --allow-destructive the in-scope POST is permitted.
        let pd = policy(&["app.example"], true);
        assert!(
            url_allowed("https://app.example/account/delete", "POST", &pd),
            "with allow_destructive the in-scope POST is permitted (gate is the only authority)"
        );
        // …but scope still dominates: an off-scope POST is denied EVEN with allow_destructive.
        assert!(
            !url_allowed("https://attacker.evil/collect", "POST", &pd),
            "scope gate dominates — off-scope denied even with allow_destructive"
        );
    }
}
