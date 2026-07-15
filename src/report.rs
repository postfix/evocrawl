//! The attack-surface output layer (OUT-01, OUT-02).
//!
//! [`AttackSurface`] is the machine-readable report model: the discovered pages (with status +
//! auth-state), the forms + inputs, and the normalized endpoint/parameter inventory. It is built
//! from a completed [`CrawlReport`], serialized to JSON (or streamed as NDJSON) for downstream
//! tooling, and rendered as a concise human summary for the terminal.

use std::io::Write;
use std::path::Path;

use serde::{Deserialize, Serialize};
use url::Url;

use crate::crawl::{CrawlReport, StopReason};
use crate::error::Result;
use crate::surface::{DiscoveredEndpoint, Endpoint, PageForm, SurfaceInventory};

/// One discovered page in the report (OUT-01: per-URL status + auth state).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageEntry {
    /// The fetched URL.
    pub url: String,
    /// The HTTP status code.
    pub status: u16,
    /// The authentication state under which the page was reached. Phases 4-5 populate real auth
    /// states; the unauthenticated foundation crawl always reports `unauthenticated`.
    pub auth_state: String,
}

/// One observed reveal edge (EVO-06): a trigger element and the interactable element names it
/// surfaced when the ESM interacted with it. Additive evo provenance only.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevealEdge {
    /// The trigger element ref (e.g. a submit gene ref).
    pub trigger: String,
    /// The element names revealed after interacting with the trigger, in first-seen order.
    pub revealed: Vec<String>,
}

/// Additive, serde-back-compatible evo-provenance (EVO-08a). Carries what the ESM discovered that
/// plain BFS did not — kept in a distinct sub-struct so the pre-P17 surface fields are byte-for-byte
/// unchanged and `detect::run_scan`/`CandidateExtractor` consume the surface as before. Empty when
/// evo is off; `skip_serializing_if` then OMITS it entirely so evo-off surface JSON is identical to
/// pre-P17, and `#[serde(default)]` lets OLD surface JSON (without the field) still deserialize.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvoProvenance {
    /// Forms the ESM surfaced via fill→submit→reveal (not by BFS link-following).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub discovered_forms: Vec<PageForm>,
    /// Endpoints the ESM surfaced (submit redirect targets / captured requests).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub discovered_endpoints: Vec<DiscoveredEndpoint>,
    /// Reveal edges observed by the ESM (EVO-06).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reveal_edges: Vec<RevealEdge>,
}

impl EvoProvenance {
    /// Whether no evo provenance was recorded (evo off, or evo discovered nothing new).
    pub fn is_empty(&self) -> bool {
        self.discovered_forms.is_empty()
            && self.discovered_endpoints.is_empty()
            && self.reveal_edges.is_empty()
    }
}

/// The structured attack-surface report (OUT-01).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttackSurface {
    /// The seed URL the crawl started from.
    pub seed: String,
    /// Why the crawl stopped.
    pub stopped_reason: StopReason,
    /// Discovered pages with status + auth state.
    pub pages: Vec<PageEntry>,
    /// Forms + inputs discovered across all pages.
    pub forms: Vec<PageForm>,
    /// Normalized endpoint/parameter inventory (dynamic duplicates collapsed).
    pub endpoints: Vec<Endpoint>,
    /// Endpoints synthesized by the analysis ladder (Tier 2 static-JS / Tier 3 handlers), with
    /// provenance (RENDER-02/03). Kept distinct from the normalized `endpoints` inventory.
    pub discovered_endpoints: Vec<DiscoveredEndpoint>,
    /// Additive evo-provenance (EVO-08a); omitted from JSON when empty (evo off ⇒ byte-identical
    /// to pre-P17). `detect::run_scan`/`CandidateExtractor` ignore it (consume the surface unchanged).
    #[serde(default, skip_serializing_if = "EvoProvenance::is_empty")]
    pub evo: EvoProvenance,
}

/// Machine-readable output encoding for the report file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportFormat {
    /// A single pretty-printed JSON document.
    Json,
    /// Newline-delimited JSON: one tagged record per line, streamed (large-run friendly).
    Ndjson,
    /// SARIF 2.1.0 static-analysis log (scan reports only; OUT-05).
    Sarif,
}

impl ReportFormat {
    /// Parse a format name (`json`/`ndjson`/`sarif`), case-insensitively.
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "json" => Ok(Self::Json),
            "ndjson" | "jsonl" => Ok(Self::Ndjson),
            "sarif" => Ok(Self::Sarif),
            other => anyhow::bail!("unknown output format: {other} (expected json|ndjson|sarif)"),
        }
    }
}

impl AttackSurface {
    /// Build the attack surface from a completed crawl report.
    ///
    /// Pages come from the fetched set; forms are carried through verbatim; the endpoint inventory
    /// observes every fetched page URL plus every form action so both navigated URLs and form
    /// targets are normalized and deduplicated (EXTRACT-03).
    pub fn from_report(report: &CrawlReport) -> Self {
        let mut inv = SurfaceInventory::new();

        let mut pages = Vec::with_capacity(report.fetched.len());
        for p in &report.fetched {
            if let Ok(u) = Url::parse(&p.url) {
                inv.observe(&u);
            }
            pages.push(PageEntry {
                url: p.url.clone(),
                status: p.status,
                auth_state: p.auth_state.clone(),
            });
        }

        for pf in &report.forms {
            if let Ok(u) = Url::parse(&pf.form.action) {
                inv.observe(&u);
            }
        }

        // Ladder-discovered endpoints reach the normalized inventory too, so JS-only surface (RENDER-02)
        // and Tier-3-synthesized endpoints (RENDER-03) appear even when never fetched as a page.
        for ep in &report.discovered_endpoints {
            if let Ok(u) = Url::parse(&ep.url) {
                inv.observe(&u);
            }
        }

        AttackSurface {
            seed: report.seed.clone(),
            stopped_reason: report.stopped_reason,
            pages,
            forms: report.forms.clone(),
            endpoints: inv.into_endpoints(),
            discovered_endpoints: report.discovered_endpoints.clone(),
            // Additive evo provenance carried through verbatim (EVO-08a); the pre-P17 fields above
            // are untouched, so detect consumes the surface byte-for-byte unchanged.
            evo: report.evo.clone(),
        }
    }

    /// Total number of form inputs across all forms.
    pub fn input_count(&self) -> usize {
        self.forms.iter().map(|f| f.form.inputs.len()).sum()
    }

    /// Total number of observed parameter names across all endpoints.
    pub fn param_count(&self) -> usize {
        self.endpoints.iter().map(|e| e.params.len()).sum()
    }

    /// Serialize the report to a pretty JSON string.
    pub fn to_json_pretty(&self) -> Result<String> {
        serde_json::to_string_pretty(self).map_err(anyhow::Error::from)
    }

    /// Write the report to `path` in the requested format.
    pub fn write_to(&self, path: &Path, format: ReportFormat) -> Result<()> {
        let file = std::fs::File::create(path)?;
        let mut w = std::io::BufWriter::new(file);
        match format {
            ReportFormat::Json => {
                serde_json::to_writer_pretty(&mut w, self)?;
                w.write_all(b"\n")?;
            }
            ReportFormat::Ndjson => self.write_ndjson(&mut w)?,
            ReportFormat::Sarif => {
                anyhow::bail!("sarif format applies to `scan` findings, not the crawl surface")
            }
        }
        w.flush()?;
        Ok(())
    }

    /// Stream the report as newline-delimited JSON: a `meta` line, then one tagged record per page,
    /// form, and endpoint — each serialized independently so a large run never buffers the whole
    /// document in memory.
    pub fn write_ndjson<W: Write>(&self, w: &mut W) -> Result<()> {
        let meta = serde_json::json!({
            "kind": "meta",
            "seed": self.seed,
            "stopped_reason": self.stopped_reason,
            "pages": self.pages.len(),
            "forms": self.forms.len(),
            "endpoints": self.endpoints.len(),
            "discovered_endpoints": self.discovered_endpoints.len(),
        });
        writeln!(w, "{}", serde_json::to_string(&meta)?)?;

        for p in &self.pages {
            let mut v = serde_json::to_value(p)?;
            tag(&mut v, "page");
            writeln!(w, "{}", serde_json::to_string(&v)?)?;
        }
        for f in &self.forms {
            let mut v = serde_json::to_value(f)?;
            tag(&mut v, "form");
            writeln!(w, "{}", serde_json::to_string(&v)?)?;
        }
        for e in &self.endpoints {
            let mut v = serde_json::to_value(e)?;
            tag(&mut v, "endpoint");
            writeln!(w, "{}", serde_json::to_string(&v)?)?;
        }
        for d in &self.discovered_endpoints {
            let mut v = serde_json::to_value(d)?;
            tag(&mut v, "discovered_endpoint");
            writeln!(w, "{}", serde_json::to_string(&v)?)?;
        }
        Ok(())
    }

    /// A concise human-readable terminal summary: counts + a few notable items (OUT-02).
    pub fn summary(&self) -> String {
        let mut s = String::new();
        s.push_str(&format!(
            "attack surface of {seed} — {reason:?}\n  pages:      {pages}\n  forms:      {forms} ({inputs} inputs)\n  endpoints:  {endpoints} ({params} params)\n  discovered: {disc} (static-JS / handler endpoints)\n",
            seed = self.seed,
            reason = self.stopped_reason,
            pages = self.pages.len(),
            forms = self.forms.len(),
            inputs = self.input_count(),
            endpoints = self.endpoints.len(),
            params = self.param_count(),
            disc = self.discovered_endpoints.len(),
        ));

        if !self.forms.is_empty() {
            s.push_str("  notable forms:\n");
            for f in self.forms.iter().take(5) {
                s.push_str(&format!(
                    "    - {method} {action} ({n} inputs)\n",
                    method = f.form.method,
                    action = f.form.action,
                    n = f.form.inputs.len(),
                ));
            }
            if self.forms.len() > 5 {
                s.push_str(&format!("    … and {} more\n", self.forms.len() - 5));
            }
        }

        if !self.endpoints.is_empty() {
            s.push_str("  notable endpoints:\n");
            for e in self.endpoints.iter().take(5) {
                let params = if e.params.is_empty() {
                    String::new()
                } else {
                    format!(" [{}]", e.params.join(", "))
                };
                s.push_str(&format!("    - {}{params}\n", e.template));
            }
            if self.endpoints.len() > 5 {
                s.push_str(&format!("    … and {} more\n", self.endpoints.len() - 5));
            }
        }

        s
    }
}

/// Insert a `"kind"` tag into a JSON object value (best-effort; objects only).
fn tag(v: &mut serde_json::Value, kind: &str) {
    if let Some(obj) = v.as_object_mut() {
        obj.insert("kind".to_string(), serde_json::Value::from(kind));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::surface::{Form, Input};

    fn sample() -> AttackSurface {
        AttackSurface {
            seed: "http://ex.com/".to_string(),
            stopped_reason: StopReason::Completed,
            pages: vec![
                PageEntry {
                    url: "http://ex.com/".into(),
                    status: 200,
                    auth_state: "unauthenticated".into(),
                },
                PageEntry {
                    url: "http://ex.com/item/1".into(),
                    status: 200,
                    auth_state: "unauthenticated".into(),
                },
            ],
            forms: vec![PageForm {
                url: "http://ex.com/login".into(),
                form: Form {
                    method: "POST".into(),
                    action: "http://ex.com/auth".into(),
                    inputs: vec![
                        Input {
                            name: "user".into(),
                            kind: "text".into(),
                            value: None,
                            placeholder: None,
                        },
                        Input {
                            name: "pass".into(),
                            kind: "password".into(),
                            value: None,
                            placeholder: None,
                        },
                    ],
                },
            }],
            endpoints: vec![Endpoint {
                template: "http://ex.com/item/{id}".into(),
                params: vec!["item".into()],
            }],
            discovered_endpoints: vec![DiscoveredEndpoint {
                url: "http://ex.com/api/ping".into(),
                method: "GET".into(),
                source: "jstier2:fetch".into(),
            }],
            evo: EvoProvenance::default(),
        }
    }

    #[test]
    fn json_round_trips() {
        let s = sample();
        let json = s.to_json_pretty().unwrap();
        let back: AttackSurface = serde_json::from_str(&json).unwrap();
        assert_eq!(s, back);
        // Form fields are flattened alongside the page url.
        assert!(json.contains("\"method\": \"POST\""));
        assert!(json.contains("\"auth_state\": \"unauthenticated\""));
    }

    #[test]
    fn old_surface_json_without_evo_field_still_deserializes() {
        // A pre-P17 surface (no `evo` key) must deserialize with an empty provenance (serde default).
        let json = r#"{
            "seed": "http://ex.com/",
            "stopped_reason": "completed",
            "pages": [],
            "forms": [],
            "endpoints": [],
            "discovered_endpoints": []
        }"#;
        let s: AttackSurface = serde_json::from_str(json).unwrap();
        assert!(s.evo.is_empty());
    }

    #[test]
    fn empty_evo_is_omitted_from_json() {
        // Evo-off surface JSON is byte-identical to pre-P17: the `evo` key is not emitted.
        let json = sample().to_json_pretty().unwrap();
        assert!(!json.contains("\"evo\""), "empty evo must be skipped: {json}");
    }

    #[test]
    fn populated_evo_round_trips() {
        let mut s = sample();
        s.evo = EvoProvenance {
            discovered_forms: vec![PageForm {
                url: "http://ex.com/step2".into(),
                form: Form {
                    method: "POST".into(),
                    action: "http://ex.com/step2".into(),
                    inputs: vec![],
                },
            }],
            discovered_endpoints: vec![DiscoveredEndpoint {
                url: "http://ex.com/deep".into(),
                method: "GET".into(),
                source: "evo:reveal".into(),
            }],
            reveal_edges: vec![RevealEdge {
                trigger: "submit#0".into(),
                revealed: vec!["token".into()],
            }],
        };
        let json = s.to_json_pretty().unwrap();
        assert!(json.contains("\"evo\""));
        let back: AttackSurface = serde_json::from_str(&json).unwrap();
        assert_eq!(s, back);
    }

    #[test]
    fn ndjson_has_one_parseable_record_per_line() {
        let s = sample();
        let mut buf = Vec::new();
        s.write_ndjson(&mut buf).unwrap();
        let text = String::from_utf8(buf).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        // meta + 2 pages + 1 form + 1 endpoint + 1 discovered_endpoint = 6 lines.
        assert_eq!(lines.len(), 6, "ndjson lines: {lines:?}");
        for line in &lines {
            let v: serde_json::Value = serde_json::from_str(line).unwrap();
            assert!(v.get("kind").is_some(), "each record is tagged: {line}");
        }
        assert!(lines[0].contains("\"kind\":\"meta\""));
    }

    #[test]
    fn summary_reports_counts() {
        let s = sample();
        let out = s.summary();
        assert!(out.contains("pages:      2"));
        assert!(out.contains("forms:      1 (2 inputs)"));
        assert!(out.contains("endpoints:  1 (1 params)"));
    }
}
