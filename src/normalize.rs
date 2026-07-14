//! URL normalization → a stable dedup key.
//!
//! The crawler dedupes on a *normalized* key but fetches the *original* resolved URL (servers can
//! be sensitive to query order / tracking params). [`normalize`] returns both.
//!
//! Normalization steps (per `.planning/research/STACK-core.md` §4):
//! 1. resolve the raw href against the page base (`Url::join`),
//! 2. keep only `http`/`https`,
//! 3. drop the fragment (never sent to the server) and the default port (the `url` crate already
//!    drops `:80`/`:443` for known schemes on parse),
//! 4. for the *key*: sort query pairs and strip known tracking params so `?b=2&a=1` and
//!    `?a=1&b=2&utm_source=x` collapse to one key.

use url::Url;

/// Query parameters that never change the server's response — stripped from the dedup key.
const TRACKING_PARAMS: &[&str] = &[
    "utm_source",
    "utm_medium",
    "utm_campaign",
    "utm_term",
    "utm_content",
    "utm_id",
    "utm_reader",
    "fbclid",
    "gclid",
    "gclsrc",
    "dclid",
    "msclkid",
    "mc_eid",
    "mc_cid",
    "igshid",
    "yclid",
    "_ga",
];

/// A resolved URL alongside its canonical dedup key.
#[derive(Debug, Clone)]
pub struct Normalized {
    /// The URL to actually fetch (resolved + fragment removed; original query order preserved).
    pub fetch_url: Url,
    /// The stable canonical key used for dedup (sorted query, tracking params stripped).
    pub key: String,
}

/// Resolve `raw` against `base` and produce a `(fetch_url, key)` pair, or `None` if the link is
/// unparseable or not an `http`/`https` URL (mailto:, javascript:, tel:, data:, fragments-only, …).
pub fn normalize(base: &Url, raw: &str) -> Option<Normalized> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }

    let mut resolved = base.join(raw).ok()?;

    if !matches!(resolved.scheme(), "http" | "https") {
        return None;
    }

    // Fragments never reach the server.
    resolved.set_fragment(None);

    // The URL to fetch keeps the original query order.
    let fetch_url = resolved.clone();

    // Build the canonical key: sort query pairs, drop tracking params.
    let mut key_url = resolved;
    canonicalize_query(&mut key_url);

    Some(Normalized {
        fetch_url,
        key: key_url.into(),
    })
}

/// Sort the query pairs and drop tracking params in place (for the dedup key only).
fn canonicalize_query(url: &mut Url) {
    let Some(query) = url.query() else {
        return;
    };
    if query.is_empty() {
        url.set_query(None);
        return;
    }

    let mut pairs: Vec<(String, String)> = url::form_urlencoded::parse(query.as_bytes())
        .filter(|(k, _)| !TRACKING_PARAMS.contains(&k.as_ref()))
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();

    if pairs.is_empty() {
        url.set_query(None);
        return;
    }

    pairs.sort();
    let encoded: String = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs.iter().map(|(k, v)| (k.as_str(), v.as_str())))
        .finish();
    url.set_query(Some(&encoded));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> Url {
        Url::parse("http://ex.com/dir/page").unwrap()
    }

    #[test]
    fn resolves_relative_against_base() {
        let n = normalize(&base(), "../other?x=1").unwrap();
        assert_eq!(n.fetch_url.as_str(), "http://ex.com/other?x=1");
    }

    #[test]
    fn strips_fragment() {
        let n = normalize(&base(), "/a#section").unwrap();
        assert_eq!(n.fetch_url.as_str(), "http://ex.com/a");
        assert_eq!(n.key, "http://ex.com/a");
    }

    #[test]
    fn query_order_and_tracking_collapse_in_key() {
        let a = normalize(&base(), "/a?b=2&a=1").unwrap();
        let b = normalize(&base(), "/a?a=1&b=2&utm_source=news").unwrap();
        let c = normalize(&base(), "/a#frag").unwrap();
        // Different key for /a?a=1&b=2 vs /a (query present), but the two query variants match.
        assert_eq!(a.key, b.key, "sorted + tracking-stripped keys must match");
        assert_eq!(a.key, "http://ex.com/a?a=1&b=2");
        // But the fetch URLs keep original order.
        assert_eq!(
            b.fetch_url.as_str(),
            "http://ex.com/a?a=1&b=2&utm_source=news"
        );
        // /a with only-tracking or fragment collapses to bare /a.
        assert_eq!(c.key, "http://ex.com/a");
        let only_tracking = normalize(&base(), "/a?utm_source=x").unwrap();
        assert_eq!(only_tracking.key, "http://ex.com/a");
    }

    #[test]
    fn rejects_non_http_schemes() {
        assert!(normalize(&base(), "mailto:x@y.com").is_none());
        assert!(normalize(&base(), "javascript:void(0)").is_none());
        assert!(normalize(&base(), "tel:+123").is_none());
        assert!(normalize(&base(), "").is_none());
    }

    #[test]
    fn drops_default_port() {
        let n = normalize(&Url::parse("http://ex.com:80/").unwrap(), "/a").unwrap();
        assert_eq!(n.fetch_url.as_str(), "http://ex.com/a");
    }
}
