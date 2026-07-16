//! HTML link + form extraction (EXTRACT-01, EXTRACT-02).
//!
//! Parse fetched HTML and pull (a) navigable links (`<a href>`, `<area href>`), resolved +
//! normalized against the page base, and (b) forms — method, action (resolved against the page
//! URL), and each `<input>`/`<select>`/`<textarea>`'s name + type (the form/input attack surface).
//! Scope/destructive filtering happens in the crawl engine; this module only harvests. Parsing is
//! CPU-bound and synchronous — the engine calls [`extract_page`] inside `tokio::task::spawn_blocking`.

use scraper::{Html, Selector};
use url::Url;

use crate::normalize::{Normalized, normalize};
use crate::surface::{Form, Input};

/// Cheap structural markers detected during the single HTML parse — used by the ladder's escalation
/// policy to decide (without re-parsing) whether a page justifies a higher analysis tier.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HtmlMarkers {
    /// SPA mount point / framework marker present (`#root`/`#app`, `data-reactroot`, `ng-app`, …).
    pub spa: bool,
    /// At least one `<script type="application/json">` block (a candidate route/data manifest).
    pub json_scripts: bool,
    /// At least one element carrying a `data-endpoint`/`data-url`/`data-api` attribute.
    pub data_endpoints: bool,
}

/// Everything harvested from one page in a single parse pass.
pub struct PageExtract {
    /// Navigable links, normalized + in-page deduped (EXTRACT-01).
    pub links: Vec<Normalized>,
    /// Forms with their controls (EXTRACT-02).
    pub forms: Vec<Form>,
    /// Inline `<script>` bodies (non-empty), in document order — Tier-2 static-JS input (RENDER-02).
    pub scripts: Vec<String>,
    /// Resolved `<script src>` URLs — enqueued so bundles are fetched and re-enter the ladder as JS.
    pub script_srcs: Vec<Normalized>,
    /// Cheap escalation markers from this parse.
    pub markers: HtmlMarkers,
}

/// Parse `html` once and harvest links, forms, inline/linked scripts, and escalation markers.
pub fn extract_page(html: &str, base: &Url) -> PageExtract {
    let doc = Html::parse_document(html);
    let (scripts, script_srcs) = scripts_from_doc(&doc, base);
    PageExtract {
        links: links_from_doc(&doc, base),
        forms: forms_from_doc(&doc, base),
        scripts,
        script_srcs,
        markers: markers_from_doc(&doc),
    }
}

/// Extract navigable links from `html`, resolved against `base`, deduped within the page by key.
pub fn extract_links(html: &str, base: &Url) -> Vec<Normalized> {
    links_from_doc(&Html::parse_document(html), base)
}

/// Extract forms from `html`, resolving each `action` against `base` (EXTRACT-02).
pub fn extract_forms(html: &str, base: &Url) -> Vec<Form> {
    forms_from_doc(&Html::parse_document(html), base)
}

fn links_from_doc(doc: &Html, base: &Url) -> Vec<Normalized> {
    // Selector is a constant literal → the parse cannot fail; unwrap is total.
    let selector = Selector::parse("a[href], area[href]").expect("static selector");

    let mut out: Vec<Normalized> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    for el in doc.select(&selector) {
        let Some(href) = el.value().attr("href") else {
            continue;
        };
        if let Some(n) = normalize(base, href)
            && !seen.contains(&n.key)
        {
            seen.push(n.key.clone());
            out.push(n);
        }
    }
    out
}

fn forms_from_doc(doc: &Html, base: &Url) -> Vec<Form> {
    let form_sel = Selector::parse("form").expect("static selector");
    let input_sel = Selector::parse("input, select, textarea").expect("static selector");

    let mut out: Vec<Form> = Vec::new();
    for form in doc.select(&form_sel) {
        let method = form
            .value()
            .attr("method")
            .map(|m| m.trim().to_ascii_uppercase())
            .filter(|m| !m.is_empty())
            .unwrap_or_else(|| "GET".to_string());

        let action_raw = form.value().attr("action").unwrap_or("").trim();
        let action = if action_raw.is_empty() {
            // An empty/absent action submits back to the page itself.
            base.to_string()
        } else {
            base.join(action_raw)
                .map(|u| u.to_string())
                .unwrap_or_else(|_| action_raw.to_string())
        };

        let mut inputs: Vec<Input> = Vec::new();
        for ctrl in form.select(&input_sel) {
            let el = ctrl.value();
            let name = el.attr("name").unwrap_or("").to_string();
            let kind = match el.name() {
                "select" => "select".to_string(),
                "textarea" => "textarea".to_string(),
                // <input> — the `type` attribute, defaulting to `text` per HTML.
                _ => el
                    .attr("type")
                    .map(|t| t.trim().to_ascii_lowercase())
                    .filter(|t| !t.is_empty())
                    .unwrap_or_else(|| "text".to_string()),
            };
            let value = el.attr("value").map(str::to_string);
            let placeholder = el.attr("placeholder").map(str::to_string);
            inputs.push(Input {
                name,
                kind,
                value,
                placeholder,
            });
        }

        // `enctype` (lower-cased) — the multipart-form marker (UPLOAD-02). Absent → None.
        let enctype = form
            .value()
            .attr("enctype")
            .map(|e| e.trim().to_ascii_lowercase())
            .filter(|e| !e.is_empty());

        out.push(Form {
            method,
            action,
            inputs,
            enctype,
        });
    }
    out
}

/// Harvest inline `<script>` bodies (non-empty) and resolved `<script src>` URLs in one pass.
fn scripts_from_doc(doc: &Html, base: &Url) -> (Vec<String>, Vec<Normalized>) {
    let sel = Selector::parse("script").expect("static selector");
    let mut inline: Vec<String> = Vec::new();
    let mut srcs: Vec<Normalized> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    for el in doc.select(&sel) {
        // A JSON/data manifest is not executable JS — leave it to the Tier-3 handlers.
        let ty = el
            .value()
            .attr("type")
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let is_data = ty.contains("json") || ty == "text/template" || ty == "application/ld+json";
        if let Some(src) = el.value().attr("src") {
            if let Some(n) = normalize(base, src)
                && !seen.contains(&n.key)
            {
                seen.push(n.key.clone());
                srcs.push(n);
            }
            continue;
        }
        if is_data {
            continue;
        }
        let body = el.inner_html();
        if !body.trim().is_empty() {
            inline.push(body);
        }
    }
    (inline, srcs)
}

/// Detect cheap escalation markers (SPA mount points, JSON manifests, data-endpoint attrs).
fn markers_from_doc(doc: &Html) -> HtmlMarkers {
    // A single combined selector per marker family; all literals → parse cannot fail.
    let spa_sel = Selector::parse(
        "#root, #app, [data-reactroot], [ng-app], [data-ng-app], [data-server-rendered], [data-vue], [data-v-app], [data-turbo]",
    )
    .expect("static selector");
    let json_sel = Selector::parse(r#"script[type="application/json"]"#).expect("static selector");
    let data_sel =
        Selector::parse("[data-endpoint], [data-url], [data-api]").expect("static selector");
    HtmlMarkers {
        spa: doc.select(&spa_sel).next().is_some(),
        json_scripts: doc.select(&json_sel).next().is_some(),
        data_endpoints: doc.select(&data_sel).next().is_some(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_and_normalizes_anchor_and_area_links() {
        let base = Url::parse("http://ex.com/dir/").unwrap();
        let html = r#"
            <html><body>
              <a href="a">rel</a>
              <a href="/b#frag">abs frag</a>
              <a href="mailto:x@y.com">mail</a>
              <a href="javascript:void(0)">js</a>
              <map><area href="../c?utm_source=z"></map>
              <a href="a">dup</a>
            </body></html>
        "#;
        let links = extract_links(html, &base);
        let keys: Vec<&str> = links.iter().map(|n| n.key.as_str()).collect();
        assert!(keys.contains(&"http://ex.com/dir/a"));
        assert!(keys.contains(&"http://ex.com/b")); // fragment stripped
        assert!(keys.contains(&"http://ex.com/c")); // relative resolved, tracking stripped
        assert!(!keys.iter().any(|k| k.contains("mailto")));
        assert!(!keys.iter().any(|k| k.contains("javascript")));
        // "a" appears twice but dedupes within the page.
        assert_eq!(
            keys.iter().filter(|k| **k == "http://ex.com/dir/a").count(),
            1
        );
    }

    #[test]
    fn extracts_form_method_action_and_typed_inputs() {
        let base = Url::parse("http://ex.com/page").unwrap();
        let html = r#"
            <form method="post" action="/submit">
              <input type="text" name="user">
              <input type="password" name="pass">
              <input type="hidden" name="csrf">
              <input name="noattrtype">
              <select name="role"><option>a</option></select>
              <textarea name="bio"></textarea>
            </form>
            <form action=""><input type="search" name="q"></form>
        "#;
        let forms = extract_page(html, &base).forms;
        assert_eq!(forms.len(), 2);

        let f = &forms[0];
        assert_eq!(f.method, "POST");
        assert_eq!(f.action, "http://ex.com/submit"); // resolved against page base
        let got: Vec<(&str, &str)> = f
            .inputs
            .iter()
            .map(|i| (i.name.as_str(), i.kind.as_str()))
            .collect();
        assert_eq!(
            got,
            vec![
                ("user", "text"),
                ("pass", "password"),
                ("csrf", "hidden"),
                ("noattrtype", "text"), // <input> with no type defaults to text
                ("role", "select"),
                ("bio", "textarea"),
            ]
        );

        // Missing method → GET; empty action → the page URL itself.
        assert_eq!(forms[1].method, "GET");
        assert_eq!(forms[1].action, "http://ex.com/page");
        assert_eq!(
            forms[1].inputs,
            vec![Input {
                name: "q".into(),
                kind: "search".into(),
                value: None,
                placeholder: None,
            }]
        );
    }

    #[test]
    fn extracts_input_value_and_placeholder_attrs() {
        let base = Url::parse("http://ex.com/page").unwrap();
        let html = r#"
            <form method="post" action="/submit">
              <input type="text" name="user" value="preset">
              <input type="email" name="email" placeholder="you@example.com">
              <input type="text" name="bare">
            </form>
        "#;
        let inputs = &extract_page(html, &base).forms[0].inputs;
        assert_eq!(inputs[0].value.as_deref(), Some("preset"));
        assert_eq!(inputs[0].placeholder, None);
        assert_eq!(inputs[1].placeholder.as_deref(), Some("you@example.com"));
        assert_eq!(inputs[1].value, None);
        assert_eq!(inputs[2].value, None);
        assert_eq!(inputs[2].placeholder, None);
    }
}
