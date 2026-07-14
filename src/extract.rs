//! HTML link extraction (EXTRACT-01).
//!
//! Parse fetched HTML and pull navigable links (`<a href>`, `<area href>`), resolving + normalizing
//! each against the page base. Scope/destructive filtering happens in the crawl engine; this module
//! only harvests and normalizes candidates. Parsing is CPU-bound and synchronous — the engine calls
//! it inside `tokio::task::spawn_blocking`.

use scraper::{Html, Selector};
use url::Url;

use crate::normalize::{Normalized, normalize};

/// Extract navigable links from `html`, resolved against `base`, deduped within the page by key.
pub fn extract_links(html: &str, base: &Url) -> Vec<Normalized> {
    // Selector is a constant literal → the parse cannot fail; unwrap is total.
    let selector = Selector::parse("a[href], area[href]").expect("static selector");
    let doc = Html::parse_document(html);

    let mut out: Vec<Normalized> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    for el in doc.select(&selector) {
        let Some(href) = el.value().attr("href") else {
            continue;
        };
        if let Some(n) = normalize(base, href) {
            if !seen.contains(&n.key) {
                seen.push(n.key.clone());
                out.push(n);
            }
        }
    }
    out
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
        assert_eq!(keys.iter().filter(|k| **k == "http://ex.com/dir/a").count(), 1);
    }
}
