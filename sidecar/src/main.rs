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
  var st = { xss: [], revealed: [], markers: [], flows: [] };
  window.__evocrawl = st;
  // Execution-XSS sentinels: a payload that actually EXECUTES calls these (never mere reflection).
  window.__xss = function (t) { try { st.xss.push('sentinel:' + String(t)); } catch (e) {} };
  var _alert = window.alert;
  window.alert = function (m) { st.xss.push('alert:' + String(m)); };
  var _confirm = window.confirm;
  window.confirm = function (m) { st.xss.push('confirm:' + String(m)); return true; };
  var _prompt = window.prompt;
  window.prompt = function (m) { st.xss.push('prompt:' + String(m)); return ''; };
  // ── DOM taint (TAINT-01): full-marker source→sink flow recording. `st.markers` is populated
  // per-request by a second document-start script; a hooked SINK that receives a value containing
  // the FULL high-entropy marker records a source→sink flow (RT:MINOR-4 — never a short substring).
  function taintCheck(sink, val) {
    try {
      if (val == null) return;
      var s = (typeof val === 'string') ? val : String(val);
      if (!s) return;
      var ms = st.markers;
      for (var i = 0; i < ms.length; i++) {
        var m = ms[i];
        if (!m || !m.marker) continue;
        if (s.indexOf(m.marker) === -1) continue; // FULL marker match only
        var dup = false;
        for (var j = 0; j < st.flows.length; j++) {
          if (st.flows[j].source === m.source && st.flows[j].sink === sink) { dup = true; break; }
        }
        if (!dup) st.flows.push({ source: m.source, sink: sink });
      }
    } catch (e) {}
  }
  function hookMethod(obj, name, sink, argIdx) {
    try {
      var orig = obj[name];
      if (typeof orig !== 'function') return;
      obj[name] = function () { taintCheck(sink, arguments[argIdx]); return orig.apply(this, arguments); };
    } catch (e) {}
  }
  function hookSetter(proto, name, sink) {
    try {
      var d = Object.getOwnPropertyDescriptor(proto, name);
      if (!d || !d.set) return;
      var os = d.set;
      Object.defineProperty(proto, name, {
        configurable: true, enumerable: d.enumerable, get: d.get,
        set: function (v) { taintCheck(sink, v); return os.call(this, v); }
      });
    } catch (e) {}
  }
  // eval / Function (string code sinks).
  try { var _eval = window.eval; window.eval = function (c) { taintCheck('eval', c); return _eval.apply(this, arguments); }; } catch (e) {}
  try {
    var _Fn = window.Function;
    var FnHook = function () { for (var i = 0; i < arguments.length; i++) taintCheck('Function', arguments[i]); return _Fn.apply(this, arguments); };
    FnHook.prototype = _Fn.prototype;
    window.Function = FnHook;
  } catch (e) {}
  // HTML sinks.
  hookSetter(Element.prototype, 'innerHTML', 'innerHTML');
  hookSetter(Element.prototype, 'outerHTML', 'outerHTML');
  hookMethod(Element.prototype, 'insertAdjacentHTML', 'insertAdjacentHTML', 1);
  try { hookMethod(Document.prototype, 'write', 'document.write', 0); } catch (e) {}
  // Attribute + script.src sinks.
  hookMethod(Element.prototype, 'setAttribute', 'setAttribute', 1);
  try { hookSetter(HTMLScriptElement.prototype, 'src', 'script.src'); } catch (e) {}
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
  function start() {
    try {
      var obs = new MutationObserver(function (muts) {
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
      });
      obs.observe(document.documentElement, { childList: true, subtree: true });
    } catch (e) {}
  }
  if (document.documentElement) start();
  else document.addEventListener('DOMContentLoaded', start);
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
            settle().await;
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
                settle().await;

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
            settle().await;
            let mut xss = read_xss(&page).await;
            xss.dedup(); // collapse identical sentinel fires (e.g. a handler that ran twice)
            if !xss.is_empty() {
                resp.xss_execution = true;
                resp.xss_detail = xss;
            }
            // DOM taint (TAINT-04): a SINGLE post-settle poll read-back of the recorded source→sink
            // flows (no event-push nondeterminism).
            resp.taint_flows = read_flows(&page).await;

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
    }} catch (x) {{}}
  }}
}})();
"#
    )
}

/// Append the `location` taint marker to the navigation URL's fragment so `location.hash`-reading
/// page JS carries it toward a sink (TAINT-01). A fragment is client-only (never sent to the target
/// server), keeping this black-box. Returns `url` unchanged when there is no `location` marker.
fn taint_nav_url(url: &str, markers: &[proto::WireTaintMarker]) -> String {
    match markers.iter().find(|m| m.source == "location") {
        Some(m) if url.contains('#') => format!("{url}{}", m.marker),
        Some(m) => format!("{url}#{}", m.marker),
        None => url.to_string(),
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

/// Settle window for async DOM callbacks (MutationObserver microtasks, `<img onerror>`).
async fn settle() {
    tokio::time::sleep(Duration::from_millis(120)).await;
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
}
