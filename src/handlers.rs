//! Tier 3 — deterministic built-in handlers (RENDER-03).
//!
//! When the ladder escalates to Tier 3, [`HandlersTier`] re-parses the HTML and applies a small set
//! of deterministic, execution-free handlers that recognize common client-side patterns and
//! synthesize the endpoints/requests they imply. No JavaScript is executed. Two patterns ship:
//!
//! 1. **JSON route manifest** — a `<script type="application/json">` block (e.g. `id="__ROUTES__"`)
//!    holding a route table: a plain array of path strings, an array of `{ "path": … }` objects, or
//!    an object with a `routes`/`children`/`paths` array. Each path becomes a synthesized GET endpoint.
//! 2. **`data-*` endpoint attribute convention** — any element carrying `data-endpoint`/`data-url`/
//!    `data-api`; the value is the endpoint, the method comes from `data-method` (default GET).
//!
//! Both are recorded via [`crate::ladder::record_discovered`] so concrete GET URLs feed the frontier
//! and every synthesized endpoint reaches the attack surface.

use scraper::{Html, Selector};

use crate::ladder::{Discovered, ResponseCtx, Signals, Tier, TierId, record_discovered};

/// Tier 3 — deterministic client-side-pattern handlers.
pub struct HandlersTier;

impl Tier for HandlersTier {
    fn id(&self) -> TierId {
        TierId::Handlers
    }

    fn analyze(&self, resp: &ResponseCtx, acc: &mut Discovered) -> Signals {
        if !resp.is_html() {
            return Signals::default();
        }
        let doc = crate::extract::parse_page(&resp.body, &resp.url);
        handle_route_manifests(&doc, resp, acc);
        handle_data_endpoints(&doc, resp, acc);
        Signals::default()
    }
}

/// Handler 1: JSON route manifests in `<script type="application/json">` blocks.
fn handle_route_manifests(doc: &Html, resp: &ResponseCtx, acc: &mut Discovered) {
    let sel = Selector::parse(r#"script[type="application/json"]"#).expect("static selector");
    for el in doc.select(&sel) {
        let raw = el.inner_html();
        let Ok(value) = serde_json::from_str::<serde_json::Value>(raw.trim()) else {
            continue; // not valid JSON → not a manifest we can act on
        };
        let mut paths: Vec<String> = Vec::new();
        collect_paths(&value, &mut paths, 0);
        for p in paths {
            record_discovered(acc, &resp.url, &p, "GET", "jstier3:route-manifest");
        }
    }
}

/// Handler 2: the `data-endpoint`/`data-url`/`data-api` attribute convention.
fn handle_data_endpoints(doc: &Html, resp: &ResponseCtx, acc: &mut Discovered) {
    let sel = Selector::parse("[data-endpoint], [data-url], [data-api]").expect("static selector");
    for el in doc.select(&sel) {
        let v = el.value();
        let Some(raw) = v
            .attr("data-endpoint")
            .or_else(|| v.attr("data-url"))
            .or_else(|| v.attr("data-api"))
        else {
            continue;
        };
        let method = v.attr("data-method").unwrap_or("GET");
        record_discovered(acc, &resp.url, raw, method, "jstier3:data-attr");
    }
}

/// Recursively pull route paths out of a manifest JSON value.
///
/// - array element strings are candidate paths (a plain `["/a","/b"]` table);
/// - objects contribute their `path`/`route`/`url` string and recurse into `routes`/`children`/`paths`.
fn collect_paths(v: &serde_json::Value, out: &mut Vec<String>, depth: usize) {
    if depth > 16 {
        return; // guard against pathological nesting
    }
    match v {
        serde_json::Value::String(s) => out.push(s.clone()),
        serde_json::Value::Array(a) => {
            for item in a {
                collect_paths(item, out, depth + 1);
            }
        }
        serde_json::Value::Object(o) => {
            for key in ["path", "route", "url"] {
                if let Some(p) = o.get(key).and_then(|x| x.as_str()) {
                    out.push(p.to_string());
                }
            }
            for key in ["routes", "children", "paths"] {
                if let Some(x) = o.get(key) {
                    collect_paths(x, out, depth + 1);
                }
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use url::Url;

    fn ctx(body: &str) -> ResponseCtx {
        ResponseCtx {
            url: Url::parse("http://ex.com/app").unwrap(),
            status: 200,
            content_type: "text/html".to_string(),
            body: body.to_string(),
        }
    }

    fn urls(acc: &Discovered) -> Vec<String> {
        acc.endpoints.iter().map(|e| e.url.clone()).collect()
    }

    #[test]
    fn synthesizes_from_json_route_manifest_array_of_objects() {
        let mut acc = Discovered::default();
        let t = HandlersTier;
        t.analyze(
            &ctx(
                r#"<div id="root"></div>
                   <script type="application/json" id="__ROUTES__">
                     {"routes":[{"path":"/dashboard"},{"path":"/api/users/{id}"},{"path":"/settings"}]}
                   </script>"#,
            ),
            &mut acc,
        );
        let u = urls(&acc);
        assert!(u.contains(&"http://ex.com/dashboard".to_string()));
        assert!(u.contains(&"http://ex.com/settings".to_string()));
        // templated route → substituted + recorded but NOT enqueued as a link.
        assert!(u.contains(&"http://ex.com/api/users/1".to_string()));
        assert!(acc.links.iter().any(|l| l.key == "http://ex.com/dashboard"));
        assert!(!acc.links.iter().any(|l| l.key.contains("/api/users")));
    }

    #[test]
    fn synthesizes_from_plain_path_array() {
        let mut acc = Discovered::default();
        HandlersTier.analyze(
            &ctx(r#"<script type="application/json">["/a","/b","not-a-path"]</script>"#),
            &mut acc,
        );
        let u = urls(&acc);
        assert!(u.contains(&"http://ex.com/a".to_string()));
        assert!(u.contains(&"http://ex.com/b".to_string()));
        // "not-a-path" has no leading slash → rejected by the URL-shape filter.
        assert!(!u.iter().any(|x| x.contains("not-a-path")));
    }

    #[test]
    fn synthesizes_from_data_endpoint_attribute() {
        let mut acc = Discovered::default();
        HandlersTier.analyze(
            &ctx(
                r#"<button data-endpoint="/api/checkout" data-method="post">Buy</button>
                    <div data-url="/api/status"></div>"#,
            ),
            &mut acc,
        );
        let checkout = acc
            .endpoints
            .iter()
            .find(|e| e.url.contains("checkout"))
            .unwrap();
        assert_eq!(checkout.method, "POST");
        assert_eq!(checkout.source, "jstier3:data-attr");
        // POST endpoint recorded but not enqueued as a GET link.
        assert!(!acc.links.iter().any(|l| l.key.contains("checkout")));
        assert!(
            acc.endpoints
                .iter()
                .any(|e| e.url == "http://ex.com/api/status")
        );
        assert!(
            acc.links
                .iter()
                .any(|l| l.key == "http://ex.com/api/status")
        );
    }

    #[test]
    fn ignores_non_json_script_blocks() {
        let mut acc = Discovered::default();
        HandlersTier.analyze(
            &ctx(r#"<script type="application/json">this is not json</script>"#),
            &mut acc,
        );
        assert!(acc.endpoints.is_empty());
    }

    #[test]
    fn a_page_of_nested_unclosed_elements_is_parsed_in_bounded_time() {
        let mut acc = Discovered::default();
        let body = format!(
            "{}<div data-url='/api/status'></div>",
            "<rt>".repeat(25_000)
        );
        let t = std::time::Instant::now();
        HandlersTier.analyze(&ctx(&body), &mut acc);
        assert!(
            t.elapsed() < std::time::Duration::from_secs(10),
            "{:?}",
            t.elapsed()
        );
        assert!(urls(&acc).contains(&"http://ex.com/api/status".to_string()));
    }
}
