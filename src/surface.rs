//! Attack-surface domain model + normalized parameter/endpoint inventory (EXTRACT-02, EXTRACT-03).
//!
//! Two concerns live here:
//!
//! 1. **Form model** — [`Form`]/[`Input`]/[`PageForm`]: the form/input attack surface produced by
//!    [`crate::extract::extract_forms`] and carried through the crawl report into the output layer.
//! 2. **Endpoint inventory** — [`SurfaceInventory`] canonicalizes each observed URL into an
//!    *endpoint template* that collapses dynamic values so near-duplicate URLs group together:
//!    dynamic path segments (numeric ids, UUIDs, long hex tokens) become `{id}`, and query values
//!    are dropped so `?id=1` and `?id=2` share one endpoint whose observed parameter names are
//!    tracked. This borrows the POC's `clusterURL`/`replaceRandom` idea (numeric-segment + random-
//!    value normalization) without its per-app hardcoded name maps.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use url::Url;

/// A single form control (`<input>`/`<select>`/`<textarea>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Input {
    /// The control's `name` attribute (empty string when unnamed).
    pub name: String,
    /// The control type: an `<input type>` (default `text`), or `select`/`textarea`.
    #[serde(rename = "type")]
    pub kind: String,
    /// The control's `value` attribute, when present (EVO-04 value heuristic seed).
    #[serde(default)]
    pub value: Option<String>,
    /// The control's `placeholder` attribute, when present (EVO-04 value heuristic hint).
    #[serde(default)]
    pub placeholder: Option<String>,
}

/// A form discovered on a page: method, resolved action, and its controls (EXTRACT-02).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Form {
    /// HTTP method, upper-cased; defaults to `GET` when unspecified.
    pub method: String,
    /// The form `action`, resolved against the page URL (empty action → the page URL itself).
    pub action: String,
    /// The form's controls in document order.
    pub inputs: Vec<Input>,
    /// The form `enctype` attribute (lower-cased), when present (UPLOAD-02). `multipart/form-data`
    /// marks a file-upload form. `#[serde(default)]` keeps report back-compat with pre-P22 JSON.
    #[serde(default)]
    pub enctype: Option<String>,
}

impl Form {
    /// Whether this form should be sent as `multipart/form-data` (UPLOAD-02): the `enctype`
    /// attribute names multipart, OR any control is a file input (the reliable signal — a file
    /// field cannot be urlencoded). Text-only urlencoded forms return `false` (unchanged path).
    pub fn is_multipart(&self) -> bool {
        self.enctype
            .as_deref()
            .is_some_and(|e| e.to_ascii_lowercase().contains("multipart/form-data"))
            || self.inputs.iter().any(|i| i.kind.eq_ignore_ascii_case("file"))
    }
}

/// A [`Form`] tagged with the page URL it was found on (report entry shape).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageForm {
    /// The page the form appears on.
    pub url: String,
    /// The form itself (flattened into the same JSON object as `url`).
    #[serde(flatten)]
    pub form: Form,
}

/// A normalized endpoint: a canonical template plus the set of parameter names observed for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Endpoint {
    /// Canonical template — `scheme://authority/path` with dynamic path segments collapsed to
    /// `{id}` and, if any query keys were seen, `?name&name` (sorted, values dropped).
    pub template: String,
    /// Sorted union of observed parameter names (path-derived + query keys).
    pub params: Vec<String>,
}

/// An endpoint synthesized by the analysis ladder (Tier 2 static-JS / Tier 3 handlers) with the
/// provenance of how it was found. Unlike [`Endpoint`] (a normalized inventory entry), this is the
/// raw discovery record carried through the crawl report so JS-only endpoints reach the surface even
/// when they are never fetched (e.g. a POST-only or unreachable API endpoint).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredEndpoint {
    /// The discovered URL (absolute where resolvable; a templated form keeps `{param}` placeholders).
    pub url: String,
    /// HTTP method (upper-cased); defaults to `GET` when the source implies no method.
    pub method: String,
    /// How it was discovered, e.g. `jstier2:fetch`, `jstier2:axios.get`, `jstier3:route-manifest`.
    pub source: String,
}

/// Accumulates observed URLs into a deduplicated endpoint inventory (EXTRACT-03).
#[derive(Debug, Default)]
pub struct SurfaceInventory {
    /// endpoint template → union of observed parameter names.
    map: BTreeMap<String, BTreeSet<String>>,
}

impl SurfaceInventory {
    /// Create an empty inventory.
    pub fn new() -> Self {
        Self::default()
    }

    /// Record one URL: canonicalize it to a template and merge its parameter names.
    pub fn observe(&mut self, url: &Url) {
        let (template, params) = canonical(url);
        let entry = self.map.entry(template).or_default();
        for p in params {
            entry.insert(p);
        }
    }

    /// Number of distinct endpoint templates seen.
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// Whether no endpoints have been observed.
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Consume the inventory into a sorted, deterministic list of endpoints.
    pub fn into_endpoints(self) -> Vec<Endpoint> {
        self.map
            .into_iter()
            .map(|(template, params)| Endpoint {
                template,
                params: params.into_iter().collect(),
            })
            .collect()
    }
}

/// Canonicalize a URL into `(endpoint_template, param_names)`.
///
/// - Path: dynamic segments → `{id}`; each contributes a param named after the preceding static
///   segment (`/item/1` → `item`), or `seg{index}` when there is none.
/// - Query: keys collected (values dropped); appended to the template as sorted `?a&b`.
pub(crate) fn canonical(url: &Url) -> (String, Vec<String>) {
    let origin = url.origin().ascii_serialization();

    let mut path = String::new();
    let mut params: Vec<String> = Vec::new();
    let mut prev_static: Option<String> = None;
    let mut idx = 0usize;

    if let Some(segments) = url.path_segments() {
        for seg in segments {
            if seg.is_empty() {
                continue;
            }
            path.push('/');
            if is_dynamic(seg) {
                path.push_str("{id}");
                let name = prev_static.clone().unwrap_or_else(|| format!("seg{idx}"));
                params.push(name);
            } else {
                path.push_str(seg);
                prev_static = Some(seg.to_string());
            }
            idx += 1;
        }
    }
    if path.is_empty() {
        path.push('/');
    }

    let mut query_names: BTreeSet<String> = BTreeSet::new();
    if let Some(q) = url.query() {
        for (k, _) in url::form_urlencoded::parse(q.as_bytes()) {
            if !k.is_empty() {
                query_names.insert(k.into_owned());
            }
        }
    }

    let mut template = format!("{origin}{path}");
    if !query_names.is_empty() {
        template.push('?');
        template.push_str(&query_names.iter().cloned().collect::<Vec<_>>().join("&"));
    }
    params.extend(query_names);

    (template, params)
}

/// Does a path segment look like a dynamic value (id/uuid/token) that should collapse?
fn is_dynamic(seg: &str) -> bool {
    // Purely numeric — the common `/item/1` case.
    if !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    // UUID (8-4-4-4-12 hex).
    if is_uuid(seg) {
        return true;
    }
    // Long hex token (>= 8 hex chars containing at least one digit — avoids flagging plain words).
    if seg.len() >= 8
        && seg.bytes().all(|b| b.is_ascii_hexdigit())
        && seg.bytes().any(|b| b.is_ascii_digit())
    {
        return true;
    }
    false
}

/// Recognize the canonical 8-4-4-4-12 UUID shape (hex + dashes).
fn is_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (i, &c) in b.iter().enumerate() {
        match i {
            8 | 13 | 18 | 23 => {
                if c != b'-' {
                    return false;
                }
            }
            _ => {
                if !c.is_ascii_hexdigit() {
                    return false;
                }
            }
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    fn form(enctype: Option<&str>, kinds: &[&str]) -> Form {
        Form {
            method: "POST".into(),
            action: "http://ex.com/upload".into(),
            inputs: kinds
                .iter()
                .map(|k| Input {
                    name: "f".into(),
                    kind: (*k).into(),
                    value: None,
                    placeholder: None,
                })
                .collect(),
            enctype: enctype.map(str::to_string),
        }
    }

    #[test]
    fn form_is_multipart_by_enctype_or_file_input() {
        // enctype names multipart → multipart.
        assert!(form(Some("multipart/form-data"), &["text"]).is_multipart());
        // any file input → multipart even without an enctype (the reliable signal).
        assert!(form(None, &["text", "file"]).is_multipart());
        // text-only, no enctype → urlencoded (unchanged path).
        assert!(!form(None, &["text", "email"]).is_multipart());
        // an unrelated enctype (e.g. text/plain) with no file input → not multipart.
        assert!(!form(Some("text/plain"), &["text"]).is_multipart());
    }

    #[test]
    fn form_deserializes_legacy_json_without_enctype() {
        // Pre-P22 reports have no enctype — serde(default) must fill None (report back-compat).
        let legacy = r#"{"method":"GET","action":"http://ex.com/","inputs":[]}"#;
        let got: Form = serde_json::from_str(legacy).unwrap();
        assert_eq!(got.enctype, None);
        assert!(!got.is_multipart());
    }

    #[test]
    fn input_deserializes_legacy_json_without_value_placeholder() {
        // Old reports (pre-EVO-04) have no value/placeholder — serde(default) must fill None.
        let legacy = r#"{"name":"user","type":"text"}"#;
        let got: Input = serde_json::from_str(legacy).unwrap();
        assert_eq!(
            got,
            Input {
                name: "user".into(),
                kind: "text".into(),
                value: None,
                placeholder: None,
            }
        );

        // Round-trip a fully-populated input.
        let full = Input {
            name: "email".into(),
            kind: "email".into(),
            value: Some("a@b.com".into()),
            placeholder: Some("you@example.com".into()),
        };
        let json = serde_json::to_string(&full).unwrap();
        assert_eq!(serde_json::from_str::<Input>(&json).unwrap(), full);
    }

    #[test]
    fn numeric_path_segments_collapse() {
        let mut inv = SurfaceInventory::new();
        inv.observe(&u("http://ex.com/item/1"));
        inv.observe(&u("http://ex.com/item/2"));
        inv.observe(&u("http://ex.com/item/9999"));
        let eps = inv.into_endpoints();
        assert_eq!(
            eps.len(),
            1,
            "numeric ids must collapse to one endpoint: {eps:?}"
        );
        assert_eq!(eps[0].template, "http://ex.com/item/{id}");
        assert_eq!(eps[0].params, vec!["item".to_string()]);
    }

    #[test]
    fn query_values_collapse_but_names_tracked() {
        // Same path + same key set, differing only in value → one endpoint (values dropped).
        let mut inv = SurfaceInventory::new();
        inv.observe(&u("http://ex.com/p?id=1"));
        inv.observe(&u("http://ex.com/p?id=2"));
        let eps = inv.into_endpoints();
        assert_eq!(eps.len(), 1, "same path+keys collapse: {eps:?}");
        assert_eq!(eps[0].template, "http://ex.com/p?id");
        assert_eq!(eps[0].params, vec!["id".to_string()]);

        // A differing key set (adds `sort`) is a genuinely distinct endpoint.
        let mut inv = SurfaceInventory::new();
        inv.observe(&u("http://ex.com/p?id=1"));
        inv.observe(&u("http://ex.com/p?id=3&sort=asc"));
        let eps = inv.into_endpoints();
        assert_eq!(eps.len(), 2, "different key sets stay distinct: {eps:?}");
    }

    #[test]
    fn distinct_paths_stay_distinct() {
        let mut inv = SurfaceInventory::new();
        inv.observe(&u("http://ex.com/a"));
        inv.observe(&u("http://ex.com/b"));
        inv.observe(&u("http://ex.com/item/1"));
        assert_eq!(inv.len(), 3);
    }

    #[test]
    fn uuid_and_hex_tokens_are_dynamic() {
        assert!(is_dynamic("550e8400-e29b-41d4-a716-446655440000"));
        assert!(is_dynamic("0a1b2c3d")); // 8 hex with a digit
        assert!(is_dynamic("42"));
        assert!(!is_dynamic("deadbeef")); // all-hex but no digit → a word, not an id
        assert!(!is_dynamic("products"));
        assert!(!is_dynamic("v2ish")); // not all-hex
    }

    #[test]
    fn root_and_default_port_normalize() {
        let mut inv = SurfaceInventory::new();
        inv.observe(&u("http://ex.com/"));
        inv.observe(&u("http://ex.com:80/")); // default port dropped by origin serialization
        assert_eq!(inv.len(), 1);
        let eps = inv.into_endpoints();
        assert_eq!(eps[0].template, "http://ex.com/");
    }
}
