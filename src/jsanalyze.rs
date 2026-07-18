//! Tier 2 — static JavaScript analysis (RENDER-02).
//!
//! Parses inline `<script>` bodies and linked/bundled `.js` **without executing them** and walks the
//! oxc AST to harvest the client-side attack surface:
//!
//! - `fetch(...)`, `axios.get/post/...(...)`, `XMLHttpRequest.open(method, url)` call URLs (with the
//!   HTTP method where the call implies one),
//! - URL string literals and template literals (`` `/api/users/${id}` `` → `/api/users/{id}`),
//! - client route tables (heuristic signal to escalate to the Tier-3 handlers).
//!
//! Concrete GET URLs feed the crawl frontier; every discovery is recorded on the attack surface via
//! [`crate::ladder::record_discovered`]. For minified / truncated / otherwise unparseable chunks the
//! oxc parse is skipped or supplemented by a **regex fallback** URL scan, so a broken bundle still
//! yields endpoints instead of being dropped.
//!
//! Parsing is CPU-bound + synchronous; the ladder (and thus this tier) runs inside the crawl
//! engine's `spawn_blocking`.

#[cfg(not(feature = "jstier2_ts"))]
use std::sync::LazyLock;

#[cfg(feature = "proto-ws")]
use crate::surface::WsEndpoint;
use oxc_allocator::Allocator;
#[cfg(feature = "proto-ws")]
use oxc_ast::ast::NewExpression;
use oxc_ast::ast::{Argument, CallExpression, Expression, StringLiteral, TemplateLiteral};
use oxc_ast_visit::{Visit, walk};
use oxc_parser::Parser;
use oxc_span::SourceType;
#[cfg(not(feature = "jstier2_ts"))]
use regex::Regex;
use url::Url;

use crate::ladder::{
    Discovered, ResponseCtx, Signals, Tier, TierId, looks_like_url, record_discovered,
};

/// Tier 2 — static JS analysis via oxc (no execution).
pub struct StaticJsTier;

impl Tier for StaticJsTier {
    fn id(&self) -> TierId {
        TierId::StaticJs
    }

    fn analyze(&self, resp: &ResponseCtx, acc: &mut Discovered) -> Signals {
        let mut route_tables = false;
        if resp.is_javascript() {
            // The whole response body is a JS bundle/module.
            route_tables |= analyze_source(&resp.body, &resp.url, acc);
        } else {
            // HTML page: consume the inline scripts Tier 1 stashed.
            let scripts = std::mem::take(&mut acc.scripts);
            for chunk in &scripts {
                route_tables |= analyze_source(&chunk.source, &resp.url, acc);
            }
        }
        Signals {
            // A route table found here justifies escalating to the Tier-3 handlers.
            route_manifest: route_tables,
            unresolved_routes: route_tables,
            ..Signals::default()
        }
    }
}

/// Analyze one JS source string against `base`, recording discoveries. Returns whether it looks like
/// it contains a client route table (escalation signal).
fn analyze_source(src: &str, base: &Url, acc: &mut Discovered) -> bool {
    let allocator = Allocator::default();
    // Accept modules + JSX so ESM bundles and React route tables parse.
    let source_type = SourceType::mjs().with_jsx(true);
    let ret = Parser::new(&allocator, src, source_type).parse();

    if ret.panicked {
        // Unrecoverable parse → degrade instead of dropping the chunk: a URL sweep (regex) plus,
        // under `jstier2_ts`, an error-tolerant tree-sitter CST scan.
        degraded_scan(src, base, acc);
        return has_route_table(src);
    }

    let mut visitor = UrlVisitor::default();
    visitor.visit_program(&ret.program);
    for hit in &visitor.hits {
        record_discovered(
            acc,
            base,
            &hit.url,
            &hit.method,
            &format!("jstier2:{}", hit.kind),
        );
    }

    // WS endpoints (P37, WS-01) ride a dedicated `proto`-gated channel — `ws://`/`wss://` are not
    // http(s) links so they never reach `record_discovered`/the frontier.
    #[cfg(feature = "proto-ws")]
    for (url, discovery) in &visitor.ws_hits {
        acc.push_ws(WsEndpoint {
            url: url.clone(),
            discovery: discovery.clone(),
            subprotocol: String::new(),
            messages: Vec::new(),
        });
    }

    // A partial parse (diagnostics but no panic) may have skipped a broken region — supplement with
    // the regex sweep so we do not lose URLs from the unparsed part. Dedup collapses the overlap.
    if !ret.diagnostics.is_empty() {
        degraded_scan(src, base, acc);
    }

    has_route_table(src)
}

/// A single URL discovery from the AST walk.
struct Hit {
    url: String,
    method: String,
    kind: String,
}

/// Visits the AST collecting URL-shaped string/template literals and request-call URLs.
#[derive(Default)]
struct UrlVisitor {
    hits: Vec<Hit>,
    /// Spans of literal arguments already consumed by a request call (fetch/axios/xhr) so the
    /// generic string/template sweep does not re-record them as a spurious GET.
    consumed: std::collections::HashSet<(u32, u32)>,
    /// `ws://`/`wss://` endpoints harvested from `new WebSocket(...)` callsites + bare WS-URL
    /// literals (P37, WS-01). `(url, discovery-tag)`; deduped by URL, first-seen tag wins.
    #[cfg(feature = "proto-ws")]
    ws_hits: Vec<(String, String)>,
}

impl UrlVisitor {
    fn push(&mut self, url: String, method: &str, kind: &str) {
        if looks_like_url(&url) {
            self.hits.push(Hit {
                url,
                method: method.to_string(),
                kind: kind.to_string(),
            });
        }
    }

    /// Record the URL argument of a request call with its method, marking the argument literal as
    /// consumed so the generic sweep skips it.
    fn record_call_arg(&mut self, arg: Option<&Argument>, method: &str, kind: &str) {
        let Some(arg) = arg else { return };
        if let Some(span) = arg_span(arg) {
            self.consumed.insert(span);
        }
        if let Some(u) = arg_to_url(arg) {
            self.push(u, method, kind);
        }
    }

    /// Record a `ws://`/`wss://` URL as a WS endpoint hit (deduped by URL). Non-WS URLs are ignored
    /// (the http(s) sweep owns those).
    #[cfg(feature = "proto-ws")]
    fn push_ws_if_url(&mut self, url: &str, discovery: &str) {
        if is_ws_url(url) && !self.ws_hits.iter().any(|(u, _)| u == url) {
            self.ws_hits.push((url.to_string(), discovery.to_string()));
        }
    }
}

impl<'a> Visit<'a> for UrlVisitor {
    fn visit_string_literal(&mut self, it: &StringLiteral<'a>) {
        // Every URL-shaped string literal is a GET candidate (route-table paths, config URLs, …),
        // unless it was already recorded as a specific request call's URL argument.
        if !self.consumed.contains(&(it.span.start, it.span.end)) {
            self.push(it.value.as_str().to_string(), "GET", "string-literal");
            #[cfg(feature = "proto-ws")]
            self.push_ws_if_url(it.value.as_str(), "jstier2:literal");
        }
        walk::walk_string_literal(self, it);
    }

    fn visit_template_literal(&mut self, it: &TemplateLiteral<'a>) {
        if !self.consumed.contains(&(it.span.start, it.span.end)) {
            self.push(template_to_string(it), "GET", "template-literal");
            #[cfg(feature = "proto-ws")]
            self.push_ws_if_url(&template_to_string(it), "jstier2:literal");
        }
        walk::walk_template_literal(self, it);
    }

    /// `new WebSocket(<url>)` / `new WebSocket(<url>, <proto>)` — the constructor's first string/
    /// template argument is a WS endpoint (P37, WS-01). Gated: WS types only exist under `proto`.
    #[cfg(feature = "proto-ws")]
    fn visit_new_expression(&mut self, it: &NewExpression<'a>) {
        if let Expression::Identifier(id) = &it.callee
            && id.name == "WebSocket"
            && let Some(u) = it.arguments.first().and_then(arg_to_url)
        {
            self.push_ws_if_url(&u, "jstier2:new-websocket");
        }
        walk::walk_new_expression(self, it);
    }

    fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
        // Mark consumed args BEFORE walking children so the arg literals are skipped by the sweep.
        if let Some(name) = it.callee_name() {
            match name {
                // fetch(url, ...) — GET by default (method in an options object is left to Tier 4).
                "fetch" => self.record_call_arg(it.arguments.first(), "GET", "fetch"),
                // XMLHttpRequest#open(method, url)
                "open" => {
                    let method = it
                        .arguments
                        .first()
                        .and_then(arg_string)
                        .unwrap_or_else(|| "GET".to_string());
                    self.record_call_arg(it.arguments.get(1), &method, "xhr.open");
                }
                // axios.get/post/... / $.get/post / http.get(...) — the method is the callee name.
                "get" | "post" | "put" | "delete" | "patch" | "head" | "options" | "request" => {
                    let method = if name == "request" {
                        "GET".to_string()
                    } else {
                        name.to_ascii_uppercase()
                    };
                    self.record_call_arg(it.arguments.first(), &method, &format!("axios.{name}"));
                }
                _ => {}
            }
        }
        walk::walk_call_expression(self, it);
    }
}

/// Does `s` look like a WebSocket URL (`ws://`/`wss://`, no embedded whitespace)?
#[cfg(feature = "proto-ws")]
fn is_ws_url(s: &str) -> bool {
    let s = s.trim();
    (s.starts_with("ws://") || s.starts_with("wss://")) && !s.contains(char::is_whitespace)
}

/// The source span (start, end) of a string/template literal argument.
fn arg_span(arg: &Argument) -> Option<(u32, u32)> {
    match arg.as_expression()? {
        Expression::StringLiteral(s) => Some((s.span.start, s.span.end)),
        Expression::TemplateLiteral(t) => Some((t.span.start, t.span.end)),
        _ => None,
    }
}

/// Extract the URL string from a call argument that is a string or template literal.
fn arg_to_url(arg: &Argument) -> Option<String> {
    match arg.as_expression()? {
        Expression::StringLiteral(s) => Some(s.value.as_str().to_string()),
        Expression::TemplateLiteral(t) => Some(template_to_string(t)),
        _ => None,
    }
}

/// Extract a plain string-literal argument value (used for the XHR method arg).
fn arg_string(arg: &Argument) -> Option<String> {
    match arg.as_expression()? {
        Expression::StringLiteral(s) => Some(s.value.as_str().to_string()),
        _ => None,
    }
}

/// Reconstruct a template literal into a path with `{param}` placeholders for each `${…}` slot.
fn template_to_string(t: &TemplateLiteral) -> String {
    let mut s = String::new();
    for (i, q) in t.quasis.iter().enumerate() {
        let part = q
            .value
            .cooked
            .as_ref()
            .map(|a| a.as_str())
            .unwrap_or_else(|| q.value.raw.as_str());
        s.push_str(part);
        if i < t.expressions.len() {
            s.push_str("{param}");
        }
    }
    s
}

/// Heuristic: does this source look like it declares a client route table?
fn has_route_table(src: &str) -> bool {
    src.contains("path:")
        || src.contains("routes")
        || src.contains("createBrowserRouter")
        || src.contains("createRouter")
        || src.contains("<Route")
}

/// Compiled once: a quoted URL/path literal (`'…'`, `"…"`, or a backtick template).
#[cfg(not(feature = "jstier2_ts"))]
static URL_LITERAL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"['"`]((?:https?://|/)[^'"`\s]+)['"`]"#).expect("static regex"));

/// Degraded-mode scan for URL-shaped literals when the AST parse is unavailable/incomplete.
#[cfg(not(feature = "jstier2_ts"))]
fn regex_fallback(src: &str, base: &Url, acc: &mut Discovered) {
    for cap in URL_LITERAL.captures_iter(src) {
        if let Some(m) = cap.get(1) {
            record_discovered(acc, base, m.as_str(), "GET", "jstier2:regex-fallback");
        }
    }
}

/// The degraded (unparseable / partially-parsed) path. Recovers URLs from a chunk the oxc parse
/// could not fully handle. Default build → a cheap regex URL sweep (GET candidates). The `jstier2_ts`
/// build instead walks an **error-tolerant tree-sitter CST**, which supersedes the regex sweep: it
/// recovers the same URL literals *plus* request-call method precision, and its consumed-argument
/// de-dup avoids recording a POST-only endpoint as a spurious GET link.
fn degraded_scan(src: &str, base: &Url, acc: &mut Discovered) {
    #[cfg(not(feature = "jstier2_ts"))]
    regex_fallback(src, base, acc);
    #[cfg(feature = "jstier2_ts")]
    treesitter_fallback(src, base, acc);
}

/// Tier-2 error-tolerant CST fallback (feature `jstier2_ts`).
///
/// tree-sitter parses even syntactically broken JS into a lossy CST (ERROR nodes are localized, the
/// rest of the tree survives), so on minified/truncated/obfuscated bundles — exactly where the oxc
/// parse panics — we still recover: (a) request-call URLs with their HTTP method
/// (`fetch`/`axios.<m>`/`$.get`/`XMLHttpRequest.open`), mirroring the oxc [`UrlVisitor`], and
/// (b) bare URL-shaped string/template literals as GET candidates — de-duplicated by argument byte
/// range so a POST-only URL is never double-recorded as a spurious GET.
#[cfg(feature = "jstier2_ts")]
fn treesitter_fallback(src: &str, base: &Url, acc: &mut Discovered) {
    use std::collections::HashSet;
    use tree_sitter::Parser as TsParser;

    let mut parser = TsParser::new();
    if parser
        .set_language(&tree_sitter_javascript::LANGUAGE.into())
        .is_err()
    {
        return;
    }
    let Some(tree) = parser.parse(src, None) else {
        return;
    };
    let bytes = src.as_bytes();
    // (start_byte, method, url) for request calls; (start_byte, url) for bare literals.
    let mut calls: Vec<(usize, String, String)> = Vec::new();
    let mut lits: Vec<(usize, String)> = Vec::new();
    let mut consumed: HashSet<usize> = HashSet::new();
    ts_collect(
        tree.root_node(),
        bytes,
        &mut calls,
        &mut lits,
        &mut consumed,
    );

    for (_, method, url) in &calls {
        record_discovered(acc, base, url, method, "jstier2:treesitter");
    }
    for (start, url) in &lits {
        if consumed.contains(start) {
            continue; // already recorded (with a method) as a request-call argument
        }
        record_discovered(acc, base, url, "GET", "jstier2:treesitter");
    }
}

/// Text of a `string`/`template_string` CST node with the surrounding quotes/backticks trimmed.
#[cfg(feature = "jstier2_ts")]
fn ts_literal(node: tree_sitter::Node, bytes: &[u8]) -> Option<(usize, String)> {
    match node.kind() {
        "string" | "template_string" => {
            let raw = node.utf8_text(bytes).ok()?;
            let val = raw
                .trim_matches(|c| c == '\'' || c == '"' || c == '`')
                .to_string();
            Some((node.start_byte(), val))
        }
        _ => None,
    }
}

/// The method name a call implies, by the callee's last identifier (mirrors oxc `callee_name`):
/// `fetch`→GET, `open`→(from arg), `get/post/put/delete/patch/head/options`→that verb,
/// `request`→GET. Returns `None` for non-request calls.
#[cfg(feature = "jstier2_ts")]
fn ts_call_method(name: &str) -> Option<&'static str> {
    match name {
        "fetch" => Some("GET"),
        "open" => Some("__xhr_open"), // method taken from the first string arg
        "get" | "request" => Some("GET"),
        "post" => Some("POST"),
        "put" => Some("PUT"),
        "delete" => Some("DELETE"),
        "patch" => Some("PATCH"),
        "head" => Some("HEAD"),
        "options" => Some("OPTIONS"),
        _ => None,
    }
}

/// Recursively walk the CST collecting request-call URLs (with method) and bare URL literals.
#[cfg(feature = "jstier2_ts")]
fn ts_collect(
    node: tree_sitter::Node,
    bytes: &[u8],
    calls: &mut Vec<(usize, String, String)>,
    lits: &mut Vec<(usize, String)>,
    consumed: &mut std::collections::HashSet<usize>,
) {
    if node.kind() == "call_expression" {
        if let Some(func) = node.child_by_field_name("function") {
            // Last identifier of the callee: the whole `identifier`, or a member's `property`.
            let callee = match func.kind() {
                "member_expression" => func.child_by_field_name("property"),
                _ => Some(func),
            }
            .and_then(|n| n.utf8_text(bytes).ok())
            .unwrap_or("");
            if let Some(method) = ts_call_method(callee)
                && let Some(args) = node.child_by_field_name("arguments")
            {
                let mut c = args.walk();
                let str_args: Vec<(usize, String)> = args
                    .named_children(&mut c)
                    .filter_map(|n| ts_literal(n, bytes))
                    .collect();
                if method == "__xhr_open" {
                    // open(method, url): first literal is the method, second is the URL.
                    if str_args.len() >= 2 {
                        let m = str_args[0].1.to_ascii_uppercase();
                        consumed.insert(str_args[1].0);
                        calls.push((str_args[1].0, m, str_args[1].1.clone()));
                    }
                } else if let Some((start, url)) = str_args.first() {
                    consumed.insert(*start);
                    calls.push((*start, method.to_string(), url.clone()));
                }
            }
        }
    } else if let Some((start, url)) = ts_literal(node, bytes) {
        lits.push((start, url));
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        ts_collect(child, bytes, calls, lits, consumed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> Url {
        Url::parse("http://ex.com/app/").unwrap()
    }

    fn analyze(src: &str) -> Discovered {
        let mut acc = Discovered::default();
        analyze_source(src, &base(), &mut acc);
        acc
    }

    fn eps(acc: &Discovered) -> Vec<String> {
        acc.endpoints.iter().map(|e| e.url.clone()).collect()
    }

    #[test]
    fn extracts_fetch_and_string_literals() {
        let acc = analyze("const u='/api/config'; fetch('/api/ping'); doThing('/api/data');");
        let e = eps(&acc);
        assert!(e.contains(&"http://ex.com/api/ping".to_string()));
        assert!(e.contains(&"http://ex.com/api/config".to_string()));
        assert!(e.contains(&"http://ex.com/api/data".to_string()));
        // concrete GET URLs also feed the frontier
        assert!(acc.links.iter().any(|l| l.key == "http://ex.com/api/ping"));
    }

    #[test]
    fn extracts_axios_method_and_xhr_open() {
        let acc = analyze(
            "axios.post('/api/orders', {}); \
             const x=new XMLHttpRequest(); x.open('PUT','/api/user/5');",
        );
        let post = acc
            .endpoints
            .iter()
            .find(|e| e.url.ends_with("/api/orders"))
            .unwrap();
        assert_eq!(post.method, "POST");
        let put = acc.endpoints.iter().find(|e| e.method == "PUT").unwrap();
        assert_eq!(put.url, "http://ex.com/api/user/5");
        // POST endpoint is surface-only (not enqueued as a GET link).
        assert!(!acc.links.iter().any(|l| l.key.contains("/api/orders")));
    }

    #[test]
    fn extracts_template_literal_as_param_endpoint() {
        let acc = analyze("const id=1; fetch(`/api/users/${id}/profile`);");
        // placeholder substituted → concrete, inventory-observable, but NOT enqueued.
        assert!(eps(&acc).contains(&"http://ex.com/api/users/1/profile".to_string()));
        assert!(!acc.links.iter().any(|l| l.key.contains("/api/users")));
    }

    #[test]
    fn ignores_non_url_strings() {
        let acc = analyze("const s='hello world'; const t='useState'; log('done');");
        assert!(acc.endpoints.is_empty());
    }

    #[test]
    fn regex_fallback_handles_broken_js() {
        // Deliberately unparseable (dangling brace) → oxc panics/errors → regex sweep still finds it.
        let acc = analyze("function( { fetch('/api/broken'  <<< ;;; garbage");
        assert!(eps(&acc).iter().any(|u| u.ends_with("/api/broken")));
    }

    // The `jstier2_ts` degraded path uses tree-sitter, which recovers method-precise request calls
    // from broken bundles that oxc cannot parse — beyond what the regex sweep (GET-only) can do.
    #[cfg(feature = "jstier2_ts")]
    #[test]
    fn treesitter_recovers_method_from_broken_js() {
        // Dangling brace / stray tokens → oxc parse panics → degraded_scan → tree-sitter CST.
        let acc = analyze("function( { axios.post('/api/orders', body) ;;; <<< garbage");
        let post = acc
            .endpoints
            .iter()
            .find(|e| e.url.ends_with("/api/orders"))
            .expect("tree-sitter recovered the endpoint from broken JS");
        // Method precision the regex fallback cannot provide, and the tree-sitter provenance.
        assert_eq!(post.method, "POST");
        assert_eq!(post.source, "jstier2:treesitter");
        // POST-only endpoint is surface-only — NOT enqueued as a spurious GET link.
        assert!(!acc.links.iter().any(|l| l.key.contains("/api/orders")));
    }
}
