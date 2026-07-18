//! Tier 4 — bounded QuickJS execution (RENDER-04), built on the Phase-1 proven bound spike.
//!
//! An *instrumented JS **logic** engine* (NOT a browser): it runs page JavaScript —
//! request-construction, route registration, simple event handlers, validation, DOM-lite logic,
//! API-response processing, state reducers — inside a QuickJS runtime with **three enforced
//! bounds** (memory limit, max JS stack, wall-clock interrupt), captures the URLs/requests/routes
//! the logic constructs via instrumented shims, and hands them back to the analysis ladder, which
//! feeds them (scope-normalized) into the crawl surface + frontier.
//!
//! - [`run_with_time_limit`] / [`run_with_stack_limit`] are the Phase-1 functional bound proofs
//!   (kept: their `tests/qjs_bound.rs` watchdog tests are the standing evidence).
//! - [`run_page_logic`] is the Tier-4 engine: it installs Rust **host sinks** (`__ev_req` /
//!   `__ev_route`) so a `fetch(...)`/`XMLHttpRequest`/`axios`/`history.pushState` in the page
//!   RECORDS its request/route into Rust instead of performing it, runs the [`HARNESS`] browser-lite
//!   shims + the page scripts under all three bounds, and returns the captures + the outcome.
//! - [`QjsTier`] plugs that engine into the ladder as [`TierId::Qjs`], the escalation target above
//!   Tier 3 — invoked ONLY when the page has executable JS (see [`crate::ladder`]).
//!
//! IMPORTANT: the crate never enables rquickjs `rust-alloc`/`allocator` — doing so silently turns
//! `set_memory_limit` into a no-op (documented upstream). Capture is via Rust host callbacks so it
//! is robust even after a bound fires (no post-mortem JS read of a poisoned/OOM context).

use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use rquickjs::context::EvalOptions;
use rquickjs::{Context, Function, Runtime, Value};

use crate::ladder::{Discovered, ResponseCtx, Signals, Tier, TierId, record_discovered};
#[cfg(feature = "proto-ws")]
use crate::surface::WsEndpoint;

/// Outcome of a bounded QuickJS evaluation.
#[derive(Debug)]
pub enum BoundedOutcome {
    /// The script ran to completion (no bound fired).
    Completed,
    /// A bound fired (or a setup/engine error occurred): the engine raised an error and returned
    /// control to Rust. Carries the engine's error text for evidence.
    Bounded(String),
}

/// Evaluate `script` under a wall-clock interrupt deadline.
///
/// The interrupt handler returns `true` once `budget` elapses, which raises an uncatchable
/// exception in the engine and unwinds back to Rust — so an infinite loop terminates as
/// [`BoundedOutcome::Bounded`] rather than hanging.
pub fn run_with_time_limit(script: &str, budget: Duration) -> BoundedOutcome {
    let rt = Runtime::new().expect("create quickjs runtime");
    let deadline = Instant::now() + budget;
    rt.set_interrupt_handler(Some(Box::new(move || Instant::now() >= deadline)));

    let ctx = Context::full(&rt).expect("create quickjs context");
    ctx.with(|ctx| match ctx.eval::<(), _>(script) {
        Ok(()) => BoundedOutcome::Completed,
        Err(e) => BoundedOutcome::Bounded(format!("{e}")),
    })
}

/// Evaluate `script` under a hard maximum JS stack size (bytes).
///
/// Unbounded recursion overflows the JS stack; QuickJS's stack-overflow check throws before
/// the native stack is exhausted, so it returns [`BoundedOutcome::Bounded`] instead of
/// segfaulting. A generous interrupt is also installed as defence-in-depth so a
/// non-overflowing pathological script can still never hang the caller.
pub fn run_with_stack_limit(script: &str, stack_bytes: usize) -> BoundedOutcome {
    let rt = Runtime::new().expect("create quickjs runtime");
    rt.set_max_stack_size(stack_bytes);
    let deadline = Instant::now() + Duration::from_secs(5);
    rt.set_interrupt_handler(Some(Box::new(move || Instant::now() >= deadline)));

    let ctx = Context::full(&rt).expect("create quickjs context");
    ctx.with(|ctx| match ctx.eval::<(), _>(script) {
        Ok(()) => BoundedOutcome::Completed,
        Err(e) => BoundedOutcome::Bounded(format!("{e}")),
    })
}

/// The three enforced execution bounds for a Tier-4 invocation.
#[derive(Debug, Clone, Copy)]
pub struct QjsBounds {
    /// Hard memory ceiling in bytes (`set_memory_limit`). Enforced only because the crate does NOT
    /// enable rquickjs `rust-alloc`/`allocator`.
    pub memory_bytes: usize,
    /// Hard JS stack size in bytes (`set_max_stack_size`).
    pub stack_bytes: usize,
    /// Wall-clock budget (`set_interrupt_handler`).
    pub time: Duration,
}

impl Default for QjsBounds {
    fn default() -> Self {
        Self {
            memory_bytes: 16 * 1024 * 1024,
            stack_bytes: 512 * 1024,
            time: Duration::from_millis(250),
        }
    }
}

/// A request the page logic constructed (recorded by an instrumented shim, never performed).
#[derive(Debug, Clone)]
pub struct CapturedRequest {
    /// Which shim recorded it (`fetch`/`xhr`/`axios`/`jquery`/`websocket`/`eventsource`).
    pub kind: String,
    /// HTTP method, as the call implied (default `GET`).
    pub method: String,
    /// The (possibly runtime-constructed) request URL.
    pub url: String,
    /// The request body, if the call supplied one.
    pub body: Option<String>,
}

/// A route/navigation the page logic registered (`history.pushState`, `location` change, …).
#[derive(Debug, Clone)]
pub struct CapturedRoute {
    /// Which shim recorded it (`history`/`location`).
    pub kind: String,
    /// The route path/URL.
    pub path: String,
}

/// The result of running page logic under bounds: the captured surface + how the run ended.
#[derive(Debug)]
pub struct PageLogic {
    /// Requests the logic constructed.
    pub requests: Vec<CapturedRequest>,
    /// Routes the logic registered.
    pub routes: Vec<CapturedRoute>,
    /// Whether the run completed or a bound/engine error fired (captures above are still valid —
    /// whatever the logic recorded before the bound is retained).
    pub outcome: BoundedOutcome,
}

/// Sloppy-mode global eval — browser `<script>` bodies are non-strict, and our shims assign to
/// `globalThis` so they are visible to the (separately-evaluated) page scripts.
#[allow(clippy::field_reassign_with_default)]
fn sloppy() -> EvalOptions {
    let mut opts = EvalOptions::default();
    opts.strict = false;
    opts
}

/// Execute `scripts` (concatenated, in order) as one program under `bounds`, against page `base`.
///
/// Rust host sinks capture every request/route the instrumented shims record; a bound firing (time
/// interrupt / stack overflow / memory ceiling) or any engine error returns
/// [`BoundedOutcome::Bounded`] while retaining whatever was captured before it fired. This function
/// never panics on hostile input — it is the crawl's Tier-4 entry point.
pub fn run_page_logic(scripts: &[String], base: &str, bounds: &QjsBounds) -> PageLogic {
    let reqs: Arc<Mutex<Vec<CapturedRequest>>> = Arc::new(Mutex::new(Vec::new()));
    let routes: Arc<Mutex<Vec<CapturedRoute>>> = Arc::new(Mutex::new(Vec::new()));
    let outcome = run_inner(scripts, base, bounds, &reqs, &routes);
    PageLogic {
        requests: std::mem::take(&mut *reqs.lock()),
        routes: std::mem::take(&mut *routes.lock()),
        outcome,
    }
}

fn run_inner(
    scripts: &[String],
    base: &str,
    bounds: &QjsBounds,
    reqs: &Arc<Mutex<Vec<CapturedRequest>>>,
    routes: &Arc<Mutex<Vec<CapturedRoute>>>,
) -> BoundedOutcome {
    let joined = scripts.join("\n;\n");

    let rt = match Runtime::new() {
        Ok(r) => r,
        Err(e) => return BoundedOutcome::Bounded(format!("qjs runtime: {e}")),
    };
    // Stack cap can be set up front (it only bounds recursion depth).
    rt.set_max_stack_size(bounds.stack_bytes);
    let ctx = match Context::full(&rt) {
        Ok(c) => c,
        Err(e) => return BoundedOutcome::Bounded(format!("qjs context: {e}")),
    };

    // --- setup: register host sinks + install the browser-lite shim harness (unbounded, trusted) ---
    let base_owned = base.to_string();
    let setup: rquickjs::Result<()> = ctx.with(|ctx| {
        let g = ctx.globals();
        let sink = Arc::clone(reqs);
        let f_req = Function::new(
            ctx.clone(),
            move |kind: String, method: String, url: String, body: String| {
                sink.lock().push(CapturedRequest {
                    kind,
                    method,
                    url,
                    body: if body.is_empty() { None } else { Some(body) },
                });
            },
        )?;
        g.set("__ev_req", f_req)?;

        let sink = Arc::clone(routes);
        let f_route = Function::new(ctx.clone(), move |kind: String, path: String| {
            sink.lock().push(CapturedRoute { kind, path });
        })?;
        g.set("__ev_route", f_route)?;
        g.set("__ev_base", base_owned)?;

        ctx.eval_with_options::<Value, _>(HARNESS, sloppy())?;
        Ok(())
    });
    if let Err(e) = setup {
        return BoundedOutcome::Bounded(format!("qjs harness: {e}"));
    }

    // --- bounds: memory ceiling set AFTER setup so the harness is never starved; then the deadline ---
    rt.set_memory_limit(bounds.memory_bytes);
    let deadline = Instant::now() + bounds.time;
    rt.set_interrupt_handler(Some(Box::new(move || Instant::now() >= deadline)));

    // --- run the page scripts under all three bounds ---
    let res: rquickjs::Result<()> = ctx.with(|ctx| {
        ctx.eval_with_options::<Value, _>(joined, sloppy())
            .map(|_| ())
    });

    // Disable the interrupt so dropping the runtime is not itself interrupted.
    rt.set_interrupt_handler(None);

    match res {
        Ok(()) => BoundedOutcome::Completed,
        Err(e) => BoundedOutcome::Bounded(format!("{e}")),
    }
}

/// Tier 4 — bounded QuickJS logic execution, plugged into the ladder above Tier 3.
pub struct QjsTier {
    bounds: QjsBounds,
}

impl QjsTier {
    /// Build the tier with the given execution bounds.
    pub fn new(bounds: QjsBounds) -> Self {
        Self { bounds }
    }
}

impl Tier for QjsTier {
    fn id(&self) -> TierId {
        TierId::Qjs
    }

    fn analyze(&self, resp: &ResponseCtx, acc: &mut Discovered) -> Signals {
        // Gather the executable JS: a JS response is the body itself; an HTML page's inline scripts
        // are re-extracted here (Tier 2 drains `acc.scripts`, so we cannot rely on it).
        let scripts: Vec<String> = if resp.is_javascript() {
            vec![resp.body.clone()]
        } else {
            crate::extract::extract_page(&resp.body, &resp.url).scripts
        };
        if scripts.iter().all(|s| s.trim().is_empty()) {
            return Signals::default();
        }

        let logic = run_page_logic(&scripts, resp.url.as_str(), &self.bounds);
        // A bound firing degrades gracefully: we still record whatever was captured before it, and
        // never propagate an error — a Tier-4 failure must never abort the crawl.
        for req in &logic.requests {
            // WS endpoints (P37, WS-01) ride the typed `ws` channel under `proto-ws` — `record_
            // discovered` would drop them (non-http scheme). Everything else (incl. SSE/eventsource,
            // which is http) records unchanged; without `proto-ws` this whole branch vanishes.
            #[cfg(feature = "proto-ws")]
            if req.kind == "websocket"
                && (req.url.starts_with("ws://") || req.url.starts_with("wss://"))
            {
                acc.push_ws(WsEndpoint {
                    url: req.url.clone(),
                    discovery: "qjs:recorder".to_string(),
                    subprotocol: String::new(),
                    messages: Vec::new(),
                });
                continue;
            }
            record_discovered(
                acc,
                &resp.url,
                &req.url,
                &req.method,
                &format!("jstier4:{}", req.kind),
            );
        }
        for route in &logic.routes {
            record_discovered(
                acc,
                &resp.url,
                &route.path,
                "GET",
                &format!("jstier4:{}", route.kind),
            );
        }
        Signals::default()
    }
}

/// The instrumented browser-lite shim harness. Evaluated once (sloppy, global) before the page
/// scripts. Every request/route sink calls back into Rust (`__ev_req` / `__ev_route`); all DOM /
/// timer / storage surface is stubbed so page logic runs to the point of constructing requests
/// without throwing, and NOTHING performs real I/O.
const HARNESS: &str = r#"
(function(){
  var g = globalThis;
  function rec(kind, method, url, body){
    try { g.__ev_req(String(kind), String(method || 'GET'), String(url), body == null ? '' : String(body)); } catch(e){}
  }
  function route(kind, path){
    try { if (path != null) g.__ev_route(String(kind), String(path)); } catch(e){}
  }
  function thenable(v){
    return {
      then: function(f){ try { if (typeof f === 'function'){ var r = f(v); return thenable(r === undefined ? v : r); } } catch(e){} return this; },
      catch: function(){ return this; },
      finally: function(f){ try { if (typeof f === 'function') f(); } catch(e){} return this; }
    };
  }
  function el(){
    return {
      nodeType: 1, tagName: 'DIV', style: {}, dataset: {}, attributes: {}, children: [], childNodes: [],
      classList: { add: function(){}, remove: function(){}, toggle: function(){}, contains: function(){ return false; } },
      innerHTML: '', outerHTML: '', textContent: '', value: '', checked: false, href: '', src: '',
      setAttribute: function(k, v){ this.attributes[k] = v; if (String(k).indexOf('data-') === 0){ this.dataset[String(k).slice(5)] = v; } },
      getAttribute: function(k){ return this.attributes[k] != null ? this.attributes[k] : null; },
      removeAttribute: function(){}, hasAttribute: function(){ return false; },
      appendChild: function(c){ this.children.push(c); return c; },
      removeChild: function(c){ return c; }, insertBefore: function(c){ return c; },
      addEventListener: function(){}, removeEventListener: function(){}, dispatchEvent: function(){ return true; },
      querySelector: function(){ return el(); }, querySelectorAll: function(){ return []; },
      getElementsByTagName: function(){ return []; }, getElementsByClassName: function(){ return []; },
      cloneNode: function(){ return el(); }, focus: function(){}, blur: function(){},
      click: function(){}, submit: function(){}, remove: function(){}
    };
  }
  g.__el = el;

  g.fetch = function(url, opts){
    opts = opts || {};
    rec('fetch', opts.method || 'GET', url, opts.body);
    var res = {
      ok: true, status: 200, statusText: 'OK', url: String(url), redirected: false,
      headers: { get: function(){ return null; }, has: function(){ return false; } },
      json: function(){ return thenable({}); }, text: function(){ return thenable(''); },
      blob: function(){ return thenable({}); }, arrayBuffer: function(){ return thenable({}); },
      formData: function(){ return thenable({}); }, clone: function(){ return res; }
    };
    return thenable(res);
  };

  function XHR(){ this._m = 'GET'; this._u = ''; this.readyState = 0; this.status = 0; this.responseText = ''; }
  XHR.prototype.open = function(m, u){ this._m = m; this._u = u; this.readyState = 1; };
  XHR.prototype.setRequestHeader = function(){};
  XHR.prototype.getResponseHeader = function(){ return null; };
  XHR.prototype.getAllResponseHeaders = function(){ return ''; };
  XHR.prototype.addEventListener = function(t, f){
    if ((t === 'load' || t === 'readystatechange' || t === 'loadend') && typeof f === 'function'){
      try { this.readyState = 4; this.status = 200; this.responseText = ''; f(); } catch(e){}
    }
  };
  XHR.prototype.send = function(body){ rec('xhr', this._m, this._u, body); };
  XHR.prototype.abort = function(){};
  g.XMLHttpRequest = XHR;

  function axios(cfg){ cfg = cfg || {}; rec('axios', cfg.method || 'GET', cfg.url || '', cfg.data != null ? JSON.stringify(cfg.data) : null); return thenable({ data: {}, status: 200 }); }
  axios.get = function(u){ rec('axios', 'GET', u, null); return thenable({ data: {}, status: 200 }); };
  axios.delete = function(u){ rec('axios', 'DELETE', u, null); return thenable({ data: {}, status: 200 }); };
  axios.head = function(u){ rec('axios', 'HEAD', u, null); return thenable({ data: {}, status: 200 }); };
  axios.options = function(u){ rec('axios', 'OPTIONS', u, null); return thenable({ data: {}, status: 200 }); };
  axios.post = function(u, d){ rec('axios', 'POST', u, d != null ? JSON.stringify(d) : null); return thenable({ data: {}, status: 200 }); };
  axios.put = function(u, d){ rec('axios', 'PUT', u, d != null ? JSON.stringify(d) : null); return thenable({ data: {}, status: 200 }); };
  axios.patch = function(u, d){ rec('axios', 'PATCH', u, d != null ? JSON.stringify(d) : null); return thenable({ data: {}, status: 200 }); };
  axios.request = function(cfg){ return axios(cfg); };
  axios.create = function(){ return axios; };
  g.axios = axios;

  var jq = function(){ return el(); };
  jq.ajax = function(cfg){ cfg = cfg || {}; rec('jquery', cfg.type || cfg.method || 'GET', cfg.url || '', cfg.data != null ? String(cfg.data) : null); return thenable({}); };
  jq.get = function(u){ rec('jquery', 'GET', u, null); return thenable({}); };
  jq.post = function(u, d){ rec('jquery', 'POST', u, d != null ? String(d) : null); return thenable({}); };
  jq.getJSON = function(u){ rec('jquery', 'GET', u, null); return thenable({}); };
  g.$ = jq; g.jQuery = jq;

  g.history = {
    length: 0, state: null, scrollRestoration: 'auto',
    pushState: function(s, t, u){ route('history', u); },
    replaceState: function(s, t, u){ route('history', u); },
    back: function(){}, forward: function(){}, go: function(){}
  };

  var href = g.__ev_base || '';
  var loc = {
    origin: '', protocol: 'http:', host: '', hostname: '', port: '', pathname: '/', search: '', hash: '',
    assign: function(u){ route('location', u); },
    replace: function(u){ route('location', u); },
    reload: function(){}, toString: function(){ return href; }
  };
  try {
    Object.defineProperty(loc, 'href', {
      get: function(){ return href; },
      set: function(u){ href = String(u); route('location', u); }
    });
  } catch(e){ loc.href = href; }
  g.location = loc;

  g.document = {
    cookie: '', title: '', readyState: 'complete', location: loc, documentElement: el(),
    body: el(), head: el(),
    createElement: function(){ return el(); }, createElementNS: function(){ return el(); },
    createTextNode: function(){ return el(); }, createDocumentFragment: function(){ return el(); },
    getElementById: function(){ return el(); },
    getElementsByClassName: function(){ return []; }, getElementsByTagName: function(){ return []; },
    getElementsByName: function(){ return []; },
    querySelector: function(){ return el(); }, querySelectorAll: function(){ return []; },
    addEventListener: function(t, f){ if ((t === 'DOMContentLoaded' || t === 'load') && typeof f === 'function'){ try { f(); } catch(e){} } },
    removeEventListener: function(){}, dispatchEvent: function(){ return true; }
  };

  g.window = g; g.self = g;
  g.navigator = { userAgent: 'evocrawl', language: 'en', languages: ['en'], platform: '', onLine: true, cookieEnabled: false };
  g.screen = { width: 1920, height: 1080 };
  g.console = { log: function(){}, warn: function(){}, error: function(){}, info: function(){}, debug: function(){}, trace: function(){}, group: function(){}, groupEnd: function(){}, table: function(){}, assert: function(){} };
  g.alert = function(){}; g.confirm = function(){ return true; }; g.prompt = function(){ return null; };

  function store(){ var m = {}; return {
    getItem: function(k){ return m[k] != null ? m[k] : null; }, setItem: function(k, v){ m[k] = String(v); },
    removeItem: function(k){ delete m[k]; }, clear: function(){ m = {}; }, key: function(){ return null; }, length: 0
  }; }
  g.localStorage = store(); g.sessionStorage = store();

  g.setTimeout = function(f){ try { if (typeof f === 'function') f(); } catch(e){} return 0; };
  g.setInterval = function(){ return 0; };
  g.clearTimeout = function(){}; g.clearInterval = function(){};
  g.requestAnimationFrame = function(f){ try { if (typeof f === 'function') f(); } catch(e){} return 0; };
  g.cancelAnimationFrame = function(){};
  g.queueMicrotask = function(f){ try { if (typeof f === 'function') f(); } catch(e){} };
  g.addEventListener = function(t, f){ if ((t === 'load' || t === 'DOMContentLoaded') && typeof f === 'function'){ try { f(); } catch(e){} } };
  g.removeEventListener = function(){};
  g.dispatchEvent = function(){ return true; };
  g.matchMedia = function(){ return { matches: false, addListener: function(){}, removeListener: function(){} }; };
  g.getComputedStyle = function(){ return {}; };

  g.URLSearchParams = function(){ this._p = {}; this.set = function(k, v){ this._p[k] = v; }; this.get = function(k){ return this._p[k] != null ? this._p[k] : null; }; this.append = function(k, v){ this._p[k] = v; }; this.has = function(k){ return this._p[k] != null; }; this.delete = function(k){ delete this._p[k]; }; this.toString = function(){ var s = []; for (var k in this._p){ s.push(k + '=' + this._p[k]); } return s.join('&'); }; };
  g.URL = function(u, base){
    u = String(u);
    var full = u;
    if (base != null && u.indexOf('://') < 0){
      base = String(base).replace(/\/+$/, '');
      full = (u.charAt(0) === '/') ? base + u : base + '/' + u;
    }
    this.href = full; this.toString = function(){ return full; };
    this.searchParams = new g.URLSearchParams();
    var q = full.indexOf('?'); this.search = q >= 0 ? full.slice(q) : '';
    var h = full.indexOf('#'); this.hash = h >= 0 ? full.slice(h) : '';
    this.pathname = full;
  };
  g.WebSocket = function(u){ rec('websocket', 'GET', u, null); return { send: function(){}, close: function(){}, addEventListener: function(){} }; };
  g.EventSource = function(u){ rec('eventsource', 'GET', u, null); return { close: function(){}, addEventListener: function(){} }; };
})();
"#;
