//! The cost-graduated analysis ladder (RENDER-01).
//!
//! Every fetched response body flows through an ordered set of analysis **tiers**, cheapest first.
//! A higher tier runs *only* when the accumulated [`Signals`] justify it (scripts present, SPA
//! markers, unresolved client routes) — so a plain HTML page never pays for JS parsing, while a
//! script-heavy or JS response escalates. Tiers are pluggable ([`Tier`] trait) and individually
//! toggleable ([`LadderConfig`]).
//!
//! - **Tier 1** ([`HtmlTier`]) — the existing HTML link/form extraction, adapted behind the trait;
//!   it also harvests inline `<script>` bodies + `<script src>` links and sets escalation signals.
//! - **Tier 2** ([`crate::jsanalyze::StaticJsTier`], feature `jstier2`) — static JavaScript analysis
//!   (oxc, no execution) of inline + bundled JS → endpoints/routes/request templates.
//! - **Tier 3** ([`crate::handlers::HandlersTier`]) — deterministic handlers that recognize known
//!   client-side patterns (JSON route manifest, `data-endpoint` attributes) and synthesize endpoints.
//!
//! The whole ladder is CPU-bound + synchronous; the crawl engine runs [`Ladder::run`] inside
//! `tokio::task::spawn_blocking`.


use url::Url;

use crate::extract::extract_page;
use crate::normalize::{AddressBudget, KeyIndex, Normalized};
#[cfg(feature = "proto")]
use crate::surface::WsEndpoint;
use crate::surface::{DiscoveredEndpoint, Form};

/// A single response handed to the ladder for analysis.
pub struct ResponseCtx {
    /// The (final) URL the body was fetched from — the base for resolving relative references.
    pub url: Url,
    /// HTTP status code.
    pub status: u16,
    /// Lower-cased `Content-Type` (may be empty).
    pub content_type: String,
    /// The response body (HTML or JavaScript source).
    pub body: String,
}

impl ResponseCtx {
    /// Does this response look like JavaScript (by content-type or URL extension)?
    pub fn is_javascript(&self) -> bool {
        let ct = &self.content_type;
        if ct.contains("javascript") || ct.contains("ecmascript") || ct.contains("application/js") {
            return true;
        }
        let path = self.url.path();
        path.ends_with(".js") || path.ends_with(".mjs") || path.ends_with(".cjs")
    }

    /// Does this response look like HTML (by content-type, or empty/unknown content-type)?
    pub fn is_html(&self) -> bool {
        let ct = &self.content_type;
        if self.is_javascript() {
            return false;
        }
        ct.is_empty() || ct.contains("text/html") || ct.contains("application/xhtml")
    }
}

/// Identifies a tier for toggling, escalation policy, and telemetry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TierId {
    /// Tier 1 — HTML extraction (always the base of the ladder).
    Html,
    /// Tier 2 — static JavaScript analysis.
    StaticJs,
    /// Tier 3 — deterministic client-side-pattern handlers.
    Handlers,
    /// Tier 4 — bounded QuickJS execution (feature `jstier4_qjs`).
    Qjs,
}

impl TierId {
    /// A short stable label (used in provenance + telemetry).
    pub fn label(self) -> &'static str {
        match self {
            TierId::Html => "tier1-html",
            TierId::StaticJs => "tier2-staticjs",
            TierId::Handlers => "tier3-handlers",
            TierId::Qjs => "tier4-qjs",
        }
    }
}

/// Escalation signals accumulated as tiers run. A tier both *reads* the signals gathered so far
/// (via the policy) and *contributes* new ones (its return value), so e.g. a route table found in
/// Tier 2 can justify escalating to Tier 3.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Signals {
    /// The response itself is JavaScript (bundle / linked script).
    pub is_javascript: bool,
    /// Inline or linked scripts are present on an HTML page.
    pub has_scripts: bool,
    /// Total bytes of inline script bodies seen (linked bundles do not count — no body yet).
    pub script_bytes: usize,
    /// SPA mount point / framework marker present.
    pub spa_markers: bool,
    /// A JSON route/data manifest was detected (Tier-1 marker or Tier-2 route table).
    pub route_manifest: bool,
    /// A `data-endpoint`/`data-url`/`data-api` attribute was detected.
    pub data_endpoints: bool,
    /// Client routes were found that are not directly navigable links (need synthesis).
    pub unresolved_routes: bool,
}

impl Signals {
    /// Fold `other`'s set signals into `self` (monotonic OR / max).
    pub fn merge(&mut self, other: &Signals) {
        self.is_javascript |= other.is_javascript;
        self.has_scripts |= other.has_scripts;
        self.script_bytes = self.script_bytes.max(other.script_bytes);
        self.spa_markers |= other.spa_markers;
        self.route_manifest |= other.route_manifest;
        self.data_endpoints |= other.data_endpoints;
        self.unresolved_routes |= other.unresolved_routes;
    }
}

/// A raw JavaScript source chunk queued for Tier-2 analysis (inter-tier scratch on [`Discovered`]).
#[derive(Debug, Clone)]
pub struct JsChunk {
    /// The JavaScript source text.
    pub source: String,
    /// Provenance label (e.g. `inline#0`) — used only for endpoint source tagging / diagnostics.
    pub origin: String,
}

/// The requests that one page may add to the learned model, of those that read, of those that
/// write, and of each again for other hosts.
#[cfg(feature = "discover")]
pub const MAX_PAGE_CALLS: usize = 1000;

/// The shared blackboard tiers append to. `links`/`forms`/`endpoints` are the analysis output;
/// `scripts` is inter-tier scratch (Tier 1 fills it, Tier 2 drains it) and is never serialized.
#[derive(Debug, Default)]
pub struct Discovered {
    /// Navigable links (HTML links, linked bundles, concrete JS/handler URLs) → the frontier.
    pub links: Vec<Normalized>,
    /// Forms discovered by Tier 1.
    pub forms: Vec<Form>,
    /// Endpoints synthesized by Tier 2 / Tier 3 with provenance → the attack surface.
    pub endpoints: Vec<DiscoveredEndpoint>,
    /// Inline scripts queued by Tier 1 for Tier 2 (scratch).
    pub scripts: Vec<JsChunk>,
    /// Credentials in the string literals of the scripts Tier 2 read (SECRET-06).
    #[cfg(feature = "secretscan")]
    pub secret_literals: crate::secretscan::LiteralScan,
    /// Recovered WebSocket endpoints (P37, WS-01). A dedicated `proto`-gated channel: `ws://`/`wss://`
    /// endpoints are NOT valid `record_discovered` links (the http-only `normalize` drops them), so
    /// they ride here instead of polluting `endpoints`/the frontier. Folded into
    /// `AttackSurface.ws_endpoints` by the crawl. Never serialized here.
    #[cfg(feature = "proto")]
    pub ws: Vec<WsEndpoint>,
    /// The requests the scripts make, only when [`Ladder::learning`] asked for them.
    #[cfg(feature = "discover")]
    pub calls: std::collections::BTreeSet<crate::evo::api_model::ObservedCall>,
    #[cfg(feature = "discover")]
    pub(crate) learn: bool,
    /// A limit left calls of the page out.
    #[cfg(feature = "discover")]
    pub(crate) calls_cut: bool,
    /// The calls kept of each kind (see [`crate::jsanalyze`]).
    #[cfg(feature = "discover")]
    call_kinds: [usize; 4],
    // Where the keys of the entries above are, so that a new entry is checked in constant time
    // instead of against all earlier ones (a page may name 100,000 addresses), without a copy of
    // any key (a page may have a long address). `push_*` is the only writer of `links`,
    // `endpoints`, `ws` and `forms`: the indexes are private, so a struct literal cannot leave them
    // out of step, and the lists stay readable and movable by callers.
    link_index: KeyIndex,
    endpoint_index: KeyIndex,
    #[cfg(feature = "proto")]
    ws_index: KeyIndex,
    /// What the page may still add, over all its sources (see [`MAX_ADDRESS_BYTES`]).
    budget: AddressBudget,
    /// The action that the forms without one share (the address of the page, one allocation): the
    /// first form that carries it is charged for it, the others are not.
    shared_action: Option<std::sync::Arc<str>>,
}

impl Discovered {
    /// Append a link, deduped within this response by its canonical key, if the page still has room
    /// for its addresses.
    pub fn push_link(&mut self, n: Normalized) {
        if self
            .link_index
            .contains(&n.key, |i| self.links[i].key == n.key)
        {
            return;
        }
        if self.budget.admit(n.fetch_url.as_str().len() + n.key.len()) {
            self.link_index.add(&n.key, self.links.len());
            self.links.push(n);
        }
    }

    /// Append a discovered endpoint, deduped by (method, url).
    pub fn push_endpoint(&mut self, e: DiscoveredEndpoint) {
        let key = (&e.method, &e.url);
        if self.endpoint_index.contains(key, |i| {
            self.endpoints[i].method == e.method && self.endpoints[i].url == e.url
        }) {
            return;
        }
        if self.budget.admit(e.url.len()) {
            self.endpoint_index.add(key, self.endpoints.len());
            self.endpoints.push(e);
        }
    }

    /// Keep a request of a script; identical ones count once, and the address and the names are
    /// charged to the page.
    #[cfg(feature = "discover")]
    pub fn push_call(&mut self, call: crate::evo::api_model::ObservedCall, foreign: bool) {
        if self.calls.contains(&call) {
            return;
        }
        let write = !matches!(call.method.as_str(), "GET" | "HEAD" | "OPTIONS");
        let kind = &mut self.call_kinds[2 * usize::from(foreign) + usize::from(write)];
        if *kind < MAX_PAGE_CALLS && self.budget.admit(call.stored_len()) {
            *kind += 1;
            self.calls.insert(call);
        } else {
            self.calls_cut = true;
        }
    }

    /// Append a form, if the page still has room for its action. The address of the page is stored
    /// once for all of its forms (`PageForm::url` is shared), so it is not charged per form; nor
    /// is the action that the forms without one share (the same allocation), after the first.
    pub fn push_form(&mut self, f: Form) {
        let again = self
            .shared_action
            .as_ref()
            .is_some_and(|shared| std::sync::Arc::ptr_eq(shared, &f.action));
        if self.budget.admit(if again { 0 } else { f.action.len() }) {
            if std::sync::Arc::strong_count(&f.action) > 1 && self.shared_action.is_none() {
                self.shared_action = Some(f.action.clone());
            }
            self.forms.push(f);
        }
    }

    /// Queue an inline script for Tier 2.
    pub fn push_script(&mut self, source: String, origin: String) {
        self.scripts.push(JsChunk { source, origin });
    }

    /// Append a recovered WebSocket endpoint, deduped by URL (first-seen provenance wins).
    #[cfg(feature = "proto")]
    pub fn push_ws(&mut self, e: WsEndpoint) {
        if self.ws_index.contains(&e.url, |i| self.ws[i].url == e.url) {
            return;
        }
        if self.budget.admit(e.url.len()) {
            self.ws_index.add(&e.url, self.ws.len());
            self.ws.push(e);
        }
    }

    /// Entries that were not kept because the page reached its limit for addresses.
    pub fn left_out(&self) -> usize {
        self.budget.left_out()
    }

    /// Count entries that an earlier stage of the same page (the extraction) left out.
    pub fn add_left_out(&mut self, n: usize) {
        self.budget.add_left_out(n);
    }
}

/// Does `s` look like a navigable URL/path worth recording (vs. an arbitrary JS string/identifier)?
pub fn looks_like_url(s: &str) -> bool {
    let s = s.trim();
    if s.is_empty() || s.contains(char::is_whitespace) {
        return false;
    }
    s.starts_with("http://")
        || s.starts_with("https://")
        || s.starts_with('/')
        || s.starts_with("./")
        || s.starts_with("../")
}

/// Replace `${expr}` and `{param}` placeholders with `1` so a templated URL resolves to a concrete,
/// inventory-observable URL (the surface inventory then collapses `/api/u/1` → `/api/u/{id}`).
pub fn substitute_placeholders(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i] as char;
        // `${...}` — skip the `$` then the braced group.
        if c == '$' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'}' {
                i += 1;
            }
            i += 1; // consume '}'
            out.push('1');
            continue;
        }
        // `{...}` — a bare placeholder group.
        if c == '{' {
            i += 1;
            while i < bytes.len() && bytes[i] != b'}' {
                i += 1;
            }
            i += 1;
            out.push('1');
            continue;
        }
        out.push(c);
        i += 1;
    }
    out
}

/// Record a discovered URL/path into `acc`: always as a [`DiscoveredEndpoint`] (surface), and — when
/// it is a concrete (non-templated), in-`http(s)` URL — also as a frontier [`Normalized`] link.
pub fn record_discovered(acc: &mut Discovered, base: &Url, raw: &str, method: &str, source: &str) {
    let raw = raw.trim();
    if !looks_like_url(raw) {
        return;
    }
    let templated = raw.contains("${") || raw.contains('{');
    let concrete = if templated {
        substitute_placeholders(raw)
    } else {
        raw.to_string()
    };
    let Some(n) = crate::normalize::normalize(base, &concrete) else {
        return; // unparseable or non-http(s)
    };
    let method = if method.trim().is_empty() {
        "GET".to_string()
    } else {
        method.trim().to_ascii_uppercase()
    };
    let is_get = method == "GET";
    acc.push_endpoint(DiscoveredEndpoint {
        url: n.fetch_url.to_string(),
        method,
        source: source.to_string(),
    });
    // Only enqueue concrete, GET-navigable URLs; a templated or non-GET endpoint is surface-only.
    if !templated && is_get {
        acc.push_link(n);
    }
}

/// A pluggable analysis tier.
pub trait Tier: Send + Sync {
    /// Which tier this is.
    fn id(&self) -> TierId;
    /// Analyze `resp`, appending discoveries to `acc`, and return the signals it observed.
    fn analyze(&self, resp: &ResponseCtx, acc: &mut Discovered) -> Signals;
}

/// The rule set deciding when to escalate. Higher tiers run only when their justification holds.
#[derive(Debug, Clone, Copy)]
pub struct EscalationPolicy {
    /// Minimum inline-script bytes on an HTML page that justify escalating to Tier 2.
    pub escalate_min_script_bytes: usize,
}

impl Default for EscalationPolicy {
    fn default() -> Self {
        Self {
            escalate_min_script_bytes: 1,
        }
    }
}

impl EscalationPolicy {
    /// Does `next` tier's justification rule fire given the signals gathered so far?
    pub fn justifies(&self, next: TierId, s: &Signals) -> bool {
        match next {
            // Tier 1 is the always-run base of the ladder.
            TierId::Html => true,
            // Tier 2: the response is JS, OR the page has SPA markers / unresolved routes, OR there
            // is enough inline script to be worth parsing.
            TierId::StaticJs => {
                s.is_javascript
                    || s.spa_markers
                    || s.unresolved_routes
                    || (s.has_scripts && s.script_bytes >= self.escalate_min_script_bytes)
            }
            // Tier 3: a recognizable client-side pattern is present (manifest / data-attr / SPA).
            TierId::Handlers => s.spa_markers || s.route_manifest || s.data_endpoints,
            // Tier 4: executable JS is present (a JS response or a scripted page). A pure-HTML page
            // (no scripts) never pays for QuickJS execution — the tier runs only when justified.
            TierId::Qjs => s.is_javascript || s.has_scripts,
        }
    }
}

/// Per-tier toggles + escalation thresholds, derived from crawl config.
#[derive(Debug, Clone, Copy)]
pub struct LadderConfig {
    /// Enable Tier 1 (HTML extraction). Disabling starves the crawl of links — mostly for tests.
    pub tier1: bool,
    /// Enable Tier 2 (static JS analysis).
    pub tier2: bool,
    /// Enable Tier 3 (deterministic handlers).
    pub tier3: bool,
    /// Enable Tier 4 (bounded QuickJS execution; feature `jstier4_qjs`). Ignored unless that
    /// feature is built.
    pub tier4: bool,
    /// Escalation threshold: minimum inline-script bytes to justify Tier 2.
    pub escalate_min_script_bytes: usize,
    /// Tier-4 hard memory ceiling (bytes).
    pub tier4_memory_bytes: usize,
    /// Tier-4 hard JS stack size (bytes).
    pub tier4_stack_bytes: usize,
    /// Tier-4 wall-clock budget (milliseconds).
    pub tier4_time_ms: u64,
}

impl Default for LadderConfig {
    fn default() -> Self {
        Self {
            tier1: true,
            tier2: true,
            tier3: true,
            tier4: true,
            escalate_min_script_bytes: 1,
            tier4_memory_bytes: 16 * 1024 * 1024,
            tier4_stack_bytes: 512 * 1024,
            tier4_time_ms: 250,
        }
    }
}

/// The outcome of running the ladder on one response.
#[derive(Debug, Default)]
pub struct LadderOutcome {
    /// Everything discovered across the tiers that ran.
    pub discovered: Discovered,
    /// The tiers that actually ran, in order (telemetry / escalation assertions).
    pub tiers_run: Vec<TierId>,
    /// The final accumulated signals.
    pub signals: Signals,
}

/// One entry in the ordered tier list: its id, whether it is enabled, and the tier itself.
struct TierEntry {
    id: TierId,
    enabled: bool,
    tier: Box<dyn Tier>,
}

/// The assembled, ordered ladder.
pub struct Ladder {
    tiers: Vec<TierEntry>,
    policy: EscalationPolicy,
    /// Learn the requests of scripts (`crawl --evo`).
    #[cfg(feature = "discover")]
    learn: bool,
}

impl Ladder {
    /// Assemble the ladder from config. Tier 2 is only present when the `jstier2` feature is built.
    #[allow(clippy::vec_init_then_push)]
    pub fn new(cfg: LadderConfig) -> Self {
        // Built incrementally because Tier 2 is conditionally compiled (`jstier2`); `vec![]` can't
        // hold a `#[cfg]`-gated element cleanly.
        let mut tiers: Vec<TierEntry> = Vec::new();
        tiers.push(TierEntry {
            id: TierId::Html,
            enabled: cfg.tier1,
            tier: Box::new(HtmlTier),
        });
        #[cfg(feature = "jstier2")]
        tiers.push(TierEntry {
            id: TierId::StaticJs,
            enabled: cfg.tier2,
            tier: Box::new(crate::jsanalyze::StaticJsTier),
        });
        tiers.push(TierEntry {
            id: TierId::Handlers,
            enabled: cfg.tier3,
            tier: Box::new(crate::handlers::HandlersTier),
        });
        #[cfg(feature = "jstier4_qjs")]
        tiers.push(TierEntry {
            id: TierId::Qjs,
            enabled: cfg.tier4,
            tier: Box::new(crate::qjs::QjsTier::new(crate::qjs::QjsBounds {
                memory_bytes: cfg.tier4_memory_bytes,
                stack_bytes: cfg.tier4_stack_bytes,
                time: std::time::Duration::from_millis(cfg.tier4_time_ms),
            })),
        });
        Self {
            tiers,
            policy: EscalationPolicy {
                escalate_min_script_bytes: cfg.escalate_min_script_bytes,
            },
            #[cfg(feature = "discover")]
            learn: false,
        }
    }

    /// Also learn the requests that scripts make: their method, and the names and types of what
    /// they send. An address of a request that is not a GET is then not queued as a GET.
    #[cfg(feature = "discover")]
    pub fn learning(mut self, learn: bool) -> Self {
        self.learn = learn;
        self
    }

    /// Run the ladder on one response, escalating only when justified.
    pub fn run(&self, resp: &ResponseCtx) -> LadderOutcome {
        // The analysis of this page: a permit for a large page, if it takes one, is held until here.
        let _page = crate::normalize::PageScope::enter();
        // The parses of this page's body, in every tier, share one CPU budget.
        let _parse = crate::extract::ParseScope::enter();
        let mut out = LadderOutcome::default();
        // Seed a response-level signal so a JS response escalates straight to Tier 2.
        out.signals.is_javascript = resp.is_javascript();
        #[cfg(feature = "discover")]
        {
            out.discovered.learn = self.learn;
        }

        for entry in &self.tiers {
            if !entry.enabled {
                continue;
            }
            if !self.policy.justifies(entry.id, &out.signals) {
                continue;
            }
            let s = entry.tier.analyze(resp, &mut out.discovered);
            out.signals.merge(&s);
            out.tiers_run.push(entry.id);
        }
        // One warning for the page, with the number of entries (links, endpoints, forms, WebSocket
        // addresses; a script address counts as a link and as an endpoint) and never an address:
        // with `secretscan` the page is not named either.
        if out.discovered.left_out() > 0 {
            tracing::warn!(
                left_out = out.discovered.left_out(),
                page = %crate::extract::page_for_log(&resp.url),
                "entries beyond the limit for one page were left out"
            );
        }
        out
    }
}

/// Tier 1 — HTML extraction adapted behind the [`Tier`] trait (RENDER-01; wraps EXTRACT-01/02).
pub struct HtmlTier;

impl Tier for HtmlTier {
    fn id(&self) -> TierId {
        TierId::Html
    }

    fn analyze(&self, resp: &ResponseCtx, acc: &mut Discovered) -> Signals {
        // Only parse HTML here; a JS response is left for Tier 2.
        if !resp.is_html() {
            return Signals::default();
        }
        let pe = extract_page(&resp.body, &resp.url);
        for link in pe.links {
            acc.push_link(link);
        }
        // Linked bundles become frontier links so they are fetched and re-enter the ladder as JS.
        for src in &pe.script_srcs {
            acc.push_link(src.clone());
        }
        for form in pe.forms {
            acc.push_form(form);
        }
        acc.add_left_out(pe.left_out);
        #[cfg(feature = "secretscan")]
        acc.secret_literals.add(pe.secret_data, resp.url.as_str());

        let mut script_bytes = 0usize;
        for (i, body) in pe.scripts.into_iter().enumerate() {
            script_bytes += body.len();
            acc.push_script(body, format!("inline#{i}"));
        }
        let has_scripts = script_bytes > 0 || !pe.script_srcs.is_empty();

        Signals {
            is_javascript: false,
            has_scripts,
            script_bytes,
            spa_markers: pe.markers.spa,
            route_manifest: pe.markers.json_scripts,
            data_endpoints: pe.markers.data_endpoints,
            unresolved_routes: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn html_ctx(body: &str) -> ResponseCtx {
        ResponseCtx {
            url: Url::parse("http://ex.com/").unwrap(),
            status: 200,
            content_type: "text/html".to_string(),
            body: body.to_string(),
        }
    }

    #[test]
    fn pure_html_page_stays_at_tier1() {
        // No scripts, no markers → the ladder must not escalate (cheapest-first, RENDER-01 SC1).
        let ladder = Ladder::new(LadderConfig::default());
        let out = ladder.run(&html_ctx("<a href='/x'>x</a><form action='/s'></form>"));
        assert_eq!(out.tiers_run, vec![TierId::Html]);
        assert!(!out.tiers_run.contains(&TierId::StaticJs));
        assert!(!out.tiers_run.contains(&TierId::Handlers));
    }

    #[cfg(feature = "jstier2")]
    #[test]
    fn script_heavy_page_escalates_to_tier2() {
        let ladder = Ladder::new(LadderConfig::default());
        let out = ladder.run(&html_ctx("<script>fetch('/api/x')</script>"));
        assert!(out.tiers_run.contains(&TierId::StaticJs));
    }

    #[test]
    fn json_manifest_escalates_to_tier3_without_tier2() {
        // A JSON manifest but no executable JS → Tier 3 justified, Tier 2 not.
        let ladder = Ladder::new(LadderConfig::default());
        let out = ladder.run(&html_ctx(
            r#"<script type="application/json" id="__ROUTES__">["/api/a"]</script>"#,
        ));
        assert!(out.tiers_run.contains(&TierId::Handlers));
        assert!(!out.tiers_run.contains(&TierId::StaticJs));
    }

    #[cfg(feature = "jstier2")]
    #[test]
    fn tier2_toggle_disables_escalation() {
        let ladder = Ladder::new(LadderConfig {
            tier2: false,
            ..LadderConfig::default()
        });
        let out = ladder.run(&html_ctx("<script>fetch('/api/x')</script>"));
        assert!(!out.tiers_run.contains(&TierId::StaticJs));
    }

    #[test]
    fn js_response_seeds_javascript_signal() {
        let ladder = Ladder::new(LadderConfig::default());
        let ctx = ResponseCtx {
            url: Url::parse("http://ex.com/bundle.js").unwrap(),
            status: 200,
            content_type: "application/javascript".to_string(),
            body: "console.log(1)".to_string(),
        };
        let out = ladder.run(&ctx);
        assert!(out.signals.is_javascript);
        #[cfg(feature = "jstier2")]
        assert!(out.tiers_run.contains(&TierId::StaticJs));
    }
}
