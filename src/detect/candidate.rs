//! Candidate model — a concrete re-issuable injection target (MAJOR-6, ENGINE-01).
//!
//! **CRITICAL**: candidates are extracted from `pages[]` (concrete URLs with real id values) and
//! `forms[]`, NOT from `endpoints[]` (whose normalized template collapses ids and drops query
//! values). This preserves the real parameter values needed to make the injection re-issuable.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use url::Url;

use crate::report::AttackSurface;

/// Where in a request the payload is injected.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Locus {
    /// A URL query parameter by name.
    QueryParam(String),
    /// A path segment at the given 0-based index (was a concrete id value).
    PathSegment(usize),
    /// A form field: the injectable field name + the other fields frozen at empty placeholder values.
    FormField {
        field: String,
        other_fields: Vec<(String, String)>,
    },
}

impl Locus {
    /// A stable, unique key for deduplication within a (method, url) pair.
    pub fn key(&self) -> String {
        match self {
            Locus::QueryParam(name) => format!("q:{name}"),
            Locus::PathSegment(idx) => format!("p:{idx}"),
            Locus::FormField { field, .. } => format!("f:{field}"),
        }
    }
}

/// A concrete, re-issuable injection target extracted from the crawl surface (MAJOR-6).
///
/// Derived from `pages[]`/`forms[]` (concrete URLs), **not** from `endpoints[]`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Candidate {
    /// HTTP method (GET / POST / etc.), upper-cased.
    pub method: String,
    /// Concrete URL with real id values preserved (not collapsed to `{id}`).
    pub url: String,
    /// The injectable parameter locus.
    pub locus: Locus,
    /// The endpoint template this candidate maps to (for dedup and reporting).
    pub endpoint_template: String,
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

            let input_names: Vec<String> = pf
                .form
                .inputs
                .iter()
                .filter(|i| !i.name.is_empty())
                .map(|i| i.name.clone())
                .collect();

            for field in &input_names {
                let other_fields: Vec<(String, String)> = input_names
                    .iter()
                    .filter(|n| *n != field)
                    .map(|n| (n.clone(), String::new()))
                    .collect();
                let locus = Locus::FormField {
                    field: field.clone(),
                    other_fields,
                };
                let dedup = format!("{}:{}:{}", method, pf.form.action, locus.key());
                if seen.insert(dedup) {
                    candidates.push(Candidate {
                        method: method.clone(),
                        url: pf.form.action.clone(),
                        locus,
                        endpoint_template: tmpl.clone(),
                    });
                }
            }
        }

        candidates
    }
}

/// Does a path segment look like a concrete id value (numeric or UUID-shaped)?
fn is_id_like(seg: &str) -> bool {
    if seg.is_empty() {
        return false;
    }
    // All-digit (numeric id, e.g. `42`, `1234`)
    if !seg.is_empty() && seg.chars().all(|c| c.is_ascii_digit()) {
        return true;
    }
    // UUID 8-4-4-4-12 hex pattern
    is_uuid(seg)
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
    let mut base = format!(
        "{}://{}",
        url.scheme(),
        url.host_str().unwrap_or("")
    );
    if let Some(port) = url.port() {
        base.push(':');
        base.push_str(&port.to_string());
    }

    // Normalize path segments
    let path: String = url
        .path_segments()
        .map(|segs| {
            let normalized: Vec<&str> = segs.map(|seg| if is_id_like(seg) { "{id}" } else { seg }).collect();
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
    let mut keys: Vec<String> = url
        .query_pairs()
        .map(|(k, _)| k.into_owned())
        .collect();
    keys.sort();
    keys.dedup();
    if !keys.is_empty() {
        base.push('?');
        base.push_str(&keys.join("&"));
    }

    base
}
