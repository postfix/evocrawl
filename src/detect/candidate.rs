//! Candidate model — a concrete re-issuable injection target (MAJOR-6, ENGINE-01).
//!
//! **CRITICAL**: candidates are extracted from `pages[]` (concrete URLs with real id values) and
//! `forms[]`, NOT from `endpoints[]` (whose normalized template collapses ids and drops query
//! values). This preserves the real parameter values needed to make the injection re-issuable.

use std::collections::HashSet;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use url::Url;

use crate::report::AttackSurface;
use crate::surface::Input;

/// Where in a request the payload is injected.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Locus {
    /// A URL query parameter by name. Sent with the candidate's method (a read method is a GET).
    QueryParam(String),
    /// A path segment at the given 0-based index (was a concrete id value).
    PathSegment(usize),
    /// A form field: the injectable field name + all controls of the form as the crawl recorded them
    /// (name, kind and value; the tested one may be among them). The list is held once per form and
    /// shared by its candidates, so a form with many fields does not multiply its values. What is sent
    /// for a control that is not tested is decided by the harness (`form_fields` in harness.rs): most
    /// keep their recorded value, a button or a box is empty, one with a blocked word is empty or left
    /// out. Sent with the candidate's method, as a browser sends the form: a GET form carries its fields
    /// in the query (the query of the action is replaced) and no body; POST, PUT, PATCH and DELETE
    /// carry them as an urlencoded body.
    FormField {
        field: String,
        #[serde(with = "shared_list")]
        controls: Arc<[Input]>,
    },
    /// A field inside a JSON request body, at an object-key `path`, with the canonical base body
    /// frozen alongside (mirrors `FormField`'s `controls`) so the candidate stays self-contained
    /// and re-issuable. The payload is injected at `path`; `base` is the surrounding JSON. Gated on
    /// `proto` (RT:B2): only protocol adapters (P35/P36) produce JSON-body candidates, so the default
    /// build neither compiles this variant nor changes codegen. Base is owned `String` (RT:B1).
    #[cfg(feature = "proto")]
    JsonBody { base: String, path: Vec<String> },
    /// A named request header (INJ-02, v7.0). The payload is injected as the value of the header
    /// `name` on an otherwise-unmodified request to the candidate URL (the candidate's method). Gated on `inject`: only the
    /// header/host family (HDR-01) produces these, so the default build neither compiles this variant
    /// nor changes codegen. Reuses the existing `send()` door via the `build_request` header arm — no
    /// new harness send method. `name` is owned `String` (RT:B1).
    #[cfg(feature = "inject")]
    Header { name: String },
    /// A raw XML request body (XXE external-entity, OAST-01/XXE-01, v8.0). The injected payload IS the
    /// XML document; `base` keeps the endpoint's template body for re-issuability (mirrors `FormField`/
    /// `JsonBody`). Gated on `oast`: only the XXE family produces these, so the default build neither
    /// compiles this variant nor changes codegen. Sent via `build_request`'s POST-XML arm through the
    /// EXISTING `send()` door — no new harness send method. `base` is owned `String` (RT:B1).
    #[cfg(feature = "oast")]
    XmlBody { base: String },
    /// A raw POST body for a SOAP or gRPC-Web request (ADAPTER-04, [RT:door], v10.0). ONE generic
    /// door for BOTH families: the injected payload IS the request body, `content_type` is the
    /// caller-chosen media type (`text/xml`|`application/soap+xml` for SOAP;
    /// `application/grpc-web-text` for gRPC-Web), and `headers` is a small ALLOWLISTED set
    /// (`SOAPAction`/`x-grpc-web` only — enforced at the `Harness::inject_proto` door, never
    /// `te:trailers`). `base` keeps the endpoint's template body for re-issuability (mirrors
    /// `FormField`/`JsonBody`/`XmlBody`). `field_path` is the protobuf field-NUMBER path locating an
    /// ID-bearing field inside a decoded gRPC-Web message (v17.0 P98, GRPCWEB-10) — empty for SOAP
    /// and for the generic exercise/reflect doors (no field targeted). Gated on
    /// `any(proto-soap, proto-grpcweb)`: only those families produce these, so the default build
    /// neither compiles this variant nor changes codegen. Sent via `build_request`'s POST arm through
    /// the EXISTING `send()` door — no new send token.
    #[cfg(any(feature = "proto-soap", feature = "proto-grpcweb"))]
    ProtoBody {
        base: String,
        content_type: String,
        headers: Vec<(String, String)>,
        field_path: Vec<u32>,
    },
}

/// `Arc<[Input]>` as a plain list (serde has no support for `Arc` without its `rc` feature).
mod shared_list {
    use super::{Arc, Input};
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(list: &Arc<[Input]>, s: S) -> Result<S::Ok, S::Error> {
        list.as_ref().serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Arc<[Input]>, D::Error> {
        Ok(Vec::deserialize(d)?.into())
    }
}

impl Locus {
    /// A stable, unique key for deduplication within a (method, url) pair.
    pub fn key(&self) -> String {
        match self {
            Locus::QueryParam(name) => format!("q:{name}"),
            Locus::PathSegment(idx) => format!("p:{idx}"),
            Locus::FormField { field, .. } => format!("f:{field}"),
            #[cfg(feature = "proto")]
            Locus::JsonBody { path, .. } => format!("j:{}", path.join(".")),
            #[cfg(feature = "inject")]
            Locus::Header { name } => format!("h:{name}"),
            #[cfg(feature = "oast")]
            Locus::XmlBody { .. } => "x:xml".to_string(),
            #[cfg(any(feature = "proto-soap", feature = "proto-grpcweb"))]
            Locus::ProtoBody {
                content_type,
                field_path,
                ..
            } => {
                if field_path.is_empty() {
                    format!("pb:{content_type}")
                } else {
                    let fp = field_path
                        .iter()
                        .map(u32::to_string)
                        .collect::<Vec<_>>()
                        .join(".");
                    format!("pb:{content_type}:{fp}")
                }
            }
        }
    }
}

/// A concrete, re-issuable injection target extracted from the crawl surface (MAJOR-6).
///
/// Derived from `pages[]`/`forms[]` (concrete URLs), **not** from `endpoints[]`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Candidate {
    /// HTTP method (GET / POST / etc.), upper-cased. The harness judges, sends and reports this one
    /// method (POST for the XML and proto loci, which are POST by protocol, and for a JSON body with
    /// a read method); see `Harness::inject`.
    pub method: String,
    /// Concrete URL with real id values preserved (not collapsed to `{id}`).
    pub url: String,
    /// The injectable parameter locus.
    pub locus: Locus,
    /// The endpoint template this candidate maps to (for dedup and reporting).
    pub endpoint_template: String,
}

impl Candidate {
    /// `METHOD|endpoint_template|param`, the dedup key of a detector. The method is the one that goes
    /// on the wire ([`wire_method`](super::harness::wire_method), the only source): a GET and a POST
    /// of one path and field are two keys, and an XML or proto locus is a POST whatever `method` says.
    pub fn dedup_key(&self, param: &str) -> String {
        format!("{}|{}|{}", super::harness::wire_method(self), self.endpoint_template, param)
    }
}

/// Extract injection candidates from a frozen `AttackSurface`.
pub struct CandidateExtractor;

impl CandidateExtractor {
    /// Build the full set of injection candidates from the surface.
    ///
    /// Sources:
    /// - `surface.pages` → `QueryParam` (any query param) + `PathSegment` (numeric/UUID segments)
    /// - `surface.forms` → `FormField` (one candidate per non-empty input name)
    ///
    /// Deduplication key: `(method, url, locus.key())`.
    pub fn extract(surface: &AttackSurface) -> Vec<Candidate> {
        let mut candidates = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();

        // Pages → QueryParam + PathSegment candidates
        for page in &surface.pages {
            let Ok(url) = Url::parse(&page.url) else {
                continue;
            };
            let tmpl = template_for_url(&url);

            // Query param candidates (one per unique param name in this URL)
            for (name, _value) in url.query_pairs() {
                let name = name.into_owned();
                let locus = Locus::QueryParam(name.clone());
                let dedup = format!("GET:{}:{}", page.url, locus.key());
                if seen.insert(dedup) {
                    candidates.push(Candidate {
                        method: "GET".to_string(),
                        url: page.url.clone(),
                        locus,
                        endpoint_template: tmpl.clone(),
                    });
                }
            }

            // PathSegment candidates — segments that look like concrete ids
            let segs: Vec<&str> = url
                .path_segments()
                .map(Iterator::collect)
                .unwrap_or_default();
            for (idx, seg) in segs.iter().enumerate() {
                if is_id_like(seg) {
                    let locus = Locus::PathSegment(idx);
                    let dedup = format!("GET:{}:{}", page.url, locus.key());
                    if seen.insert(dedup) {
                        candidates.push(Candidate {
                            method: "GET".to_string(),
                            url: page.url.clone(),
                            locus,
                            endpoint_template: tmpl.clone(),
                        });
                    }
                }
            }
        }

        // Forms → FormField candidates
        for pf in &surface.forms {
            let Ok(url) = Url::parse(&pf.form.action) else {
                continue;
            };
            let method = pf.form.method.to_uppercase();
            let tmpl = template_for_url(&url);

            // One list for all candidates of the form.
            let controls: Arc<[Input]> = pf.form.inputs.as_slice().into();

            for input in controls.iter().filter(|i| !i.name.is_empty()) {
                let locus = Locus::FormField {
                    field: input.name.clone(),
                    controls: controls.clone(),
                };
                let dedup = format!("{}:{}:{}", method, pf.form.action, locus.key());
                if seen.insert(dedup) {
                    candidates.push(Candidate {
                        method: method.clone(),
                        url: pf.form.action.to_string(),
                        locus,
                        endpoint_template: tmpl.clone(),
                    });
                }
            }
        }

        candidates
    }
}

/// Does a path segment look like a concrete id value?
///
/// Recognized shapes: pure numeric (`42`), canonical UUID (`8-4-4-4-12` hex), and the tight
/// **numeric-suffixed composites** enumerated by the BOLA pass (BOLA-01) — `word[-_]digits`
/// (`order-1042`) and `digits.ext` (`1042.json`). UUIDs are recognized here so they surface as
/// candidates, but the BOLA pass records them non-enumerable and skips them (OWASP: GUIDs are the
/// mitigation).
fn is_id_like(seg: &str) -> bool {
    if seg.is_empty() {
        return false;
    }
    // All-digit (numeric id, e.g. `42`, `1234`)
    if seg.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    // UUID 8-4-4-4-12 hex pattern
    if is_uuid(seg) {
        return true;
    }
    // Numeric-suffixed composite (order-1042 / 1042.json)
    is_numeric_composite(seg)
}

/// Recognize the tight numeric-suffixed composite id shapes the BOLA pass enumerates (BOLA-01):
/// `word[-_]digits` (e.g. `order-1042`) or `digits.ext` (e.g. `1042.json`). Intentionally narrow so
/// version/path segments like `v1`, `api2`, or `s3` are NOT mistaken for object ids.
fn is_numeric_composite(seg: &str) -> bool {
    // word[-_]digits : ascii letters, a single '-'/'_' separator, then all digits.
    if let Some(pos) = seg.find(['-', '_']) {
        let (head, rest) = (&seg[..pos], &seg[pos + 1..]);
        if !head.is_empty()
            && head.bytes().all(|b| b.is_ascii_alphabetic())
            && !rest.is_empty()
            && rest.bytes().all(|b| b.is_ascii_digit())
        {
            return true;
        }
    }
    // digits.ext : all digits, a single '.', then an alnum extension.
    if let Some(pos) = seg.find('.') {
        let (head, rest) = (&seg[..pos], &seg[pos + 1..]);
        if !head.is_empty()
            && head.bytes().all(|b| b.is_ascii_digit())
            && !rest.is_empty()
            && rest.bytes().all(|b| b.is_ascii_alphanumeric())
        {
            return true;
        }
    }
    false
}

/// Recognize the canonical 8-4-4-4-12 UUID shape (hex + dashes).
fn is_uuid(s: &str) -> bool {
    let parts: Vec<&str> = s.split('-').collect();
    if parts.len() != 5 {
        return false;
    }
    let expected = [8usize, 4, 4, 4, 12];
    parts
        .iter()
        .zip(expected.iter())
        .all(|(p, &len)| p.len() == len && p.chars().all(|c| c.is_ascii_hexdigit()))
}

/// Build a simple normalized endpoint template for a URL (for dedup and reporting).
///
/// Path segments that look like ids are replaced with `{id}`;
/// query values are dropped (only key names kept).
fn template_for_url(url: &Url) -> String {
    let mut base = format!("{}://{}", url.scheme(), url.host_str().unwrap_or(""));
    if let Some(port) = url.port() {
        base.push(':');
        base.push_str(&port.to_string());
    }

    // Normalize path segments
    let path: String = url
        .path_segments()
        .map(|segs| {
            let normalized: Vec<&str> = segs
                .map(|seg| if is_id_like(seg) { "{id}" } else { seg })
                .collect();
            normalized.join("/")
        })
        .unwrap_or_default();

    if !path.is_empty() {
        base.push('/');
        base.push_str(&path);
    } else {
        base.push_str(url.path());
    }

    // Query: keep key names only, sorted
    let mut keys: Vec<String> = url.query_pairs().map(|(k, _)| k.into_owned()).collect();
    keys.sort();
    keys.dedup();
    if !keys.is_empty() {
        base.push('?');
        base.push_str(&keys.join("&"));
    }

    base
}

#[cfg(test)]
mod tests {
    use super::{is_id_like, is_numeric_composite};

    #[test]
    fn pure_numeric_and_uuid_are_id_like() {
        assert!(is_id_like("42"));
        assert!(is_id_like("1042"));
        assert!(is_id_like("550e8400-e29b-41d4-a716-446655440000"));
    }

    #[test]
    fn numeric_suffixed_composites_are_id_like() {
        for s in [
            "order-1042",
            "order_1042",
            "1042.json",
            "invoice-7",
            "9.pdf",
        ] {
            assert!(is_id_like(s), "{s} should be id-like");
            assert!(is_numeric_composite(s), "{s} should be a numeric composite");
        }
    }

    #[test]
    fn version_like_segments_are_not_id_like() {
        // Tight patterns: no separator (v1), multiple runs, or non-numeric parts are rejected.
        for s in ["v1", "api2", "s3", "users", "app.js", "a-b-1", "1.2.3", ""] {
            assert!(
                !is_numeric_composite(s),
                "{s} must NOT be a numeric composite"
            );
        }
        assert!(!is_id_like("users"));
        assert!(!is_id_like("v1"));
    }
}
