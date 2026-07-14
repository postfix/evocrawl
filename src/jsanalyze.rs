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

use std::sync::LazyLock;

use oxc_allocator::Allocator;
use oxc_ast::ast::{Argument, CallExpression, Expression, StringLiteral, TemplateLiteral};
use oxc_ast_visit::{Visit, walk};
use oxc_parser::Parser;
use oxc_span::SourceType;
use regex::Regex;
use url::Url;

use crate::ladder::{Discovered, ResponseCtx, Signals, Tier, TierId, looks_like_url, record_discovered};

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
        // Unrecoverable parse → degrade to a regex URL sweep instead of dropping the chunk.
        regex_fallback(src, base, acc);
        return has_route_table(src);
    }

    let mut visitor = UrlVisitor::default();
    visitor.visit_program(&ret.program);
    for hit in &visitor.hits {
        record_discovered(acc, base, &hit.url, &hit.method, &format!("jstier2:{}", hit.kind));
    }

    // A partial parse (diagnostics but no panic) may have skipped a broken region — supplement with
    // the regex sweep so we do not lose URLs from the unparsed part. Dedup collapses the overlap.
    if !ret.diagnostics.is_empty() {
        regex_fallback(src, base, acc);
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
}

impl<'a> Visit<'a> for UrlVisitor {
    fn visit_string_literal(&mut self, it: &StringLiteral<'a>) {
        // Every URL-shaped string literal is a GET candidate (route-table paths, config URLs, …),
        // unless it was already recorded as a specific request call's URL argument.
        if !self.consumed.contains(&(it.span.start, it.span.end)) {
            self.push(it.value.as_str().to_string(), "GET", "string-literal");
        }
        walk::walk_string_literal(self, it);
    }

    fn visit_template_literal(&mut self, it: &TemplateLiteral<'a>) {
        if !self.consumed.contains(&(it.span.start, it.span.end)) {
            self.push(template_to_string(it), "GET", "template-literal");
        }
        walk::walk_template_literal(self, it);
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
static URL_LITERAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"['"`]((?:https?://|/)[^'"`\s]+)['"`]"#).expect("static regex")
});

/// Degraded-mode scan for URL-shaped literals when the AST parse is unavailable/incomplete.
fn regex_fallback(src: &str, base: &Url, acc: &mut Discovered) {
    for cap in URL_LITERAL.captures_iter(src) {
        if let Some(m) = cap.get(1) {
            record_discovered(acc, base, m.as_str(), "GET", "jstier2:regex-fallback");
        }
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
        let post = acc.endpoints.iter().find(|e| e.url.ends_with("/api/orders")).unwrap();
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
}
