//! JSON-over-stdio wire protocol for the opt-in Tier-5 browser sidecar (EVO-10, BUILD-06).
//!
//! This crate is **dependency-free apart from `serde`** — it carries NO browser, CDP, OpenSSL, or
//! `*-sys` code. Both the default `evocrawl` core (a musl-static, browser-free binary) and the
//! separate `evocrawl-sidecar` browser worker depend on it to speak the same line-delimited JSON
//! protocol, WITHOUT the core ever gaining a browser dependency (the load-bearing isolation
//! invariant, BUILD-06). The two dependency graphs stay physically disjoint; only this tiny pure
//! crate is shared.
//!
//! Data path: `core (musl, static) ⇄ JSON/stdio (this crate) ⇄ sidecar (gnu) ⇄ CDP ⇄ Chrome`.
//!
//! One request line ⇒ one response line. The core sends a [`SidecarRequest`] (the gene sequence to
//! execute against a URL, plus the egress policy); the sidecar drives a real browser and replies
//! with a [`SidecarResponse`] (a `SequenceOutcome`-equivalent enriched with execution-confirmed XSS
//! and MutationObserver-revealed elements).

use serde::{Deserialize, Serialize};

/// A single (element, action) interaction — the wire mirror of the core `evo::Gene`.
///
/// `element` is the opaque element identity (a form-field `name` / synthetic locus id / CSS
/// selector); the sidecar resolves it to a live DOM node. `action` is the lowercase interaction
/// verb (`typeText`/`click`/`select`/`submit`), matching the core's camelCase serde renaming.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireGene {
    /// Opaque element identity (form-field name / selector). Resolved to a DOM node by the sidecar.
    pub element: String,
    /// Interaction verb: `typeText` | `click` | `select` | `submit`.
    pub action: String,
    /// The value to type/select; `None` for value-less actions (click/submit).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

/// A core-minted, seed-derived high-entropy taint marker for one canonical client-side **source**
/// (TAINT-01/03, RT:MAJOR-2). The request-side taint channel: the core mints one marker per source
/// (a pure function of the run seed) and the sidecar seeds that source with `marker` before any
/// page script runs. When a hooked **sink** later receives a value containing the FULL `marker`
/// (RT:MINOR-4 — never a short/low-entropy substring), the sidecar records a source→sink flow.
///
/// This crate stays browser-free: it only carries the `(source, marker)` pair over the wire; the
/// seeding + sink-matching is the sidecar's job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireTaintMarker {
    /// The canonical source this marker tags — one of the sidecar's source vocabulary:
    /// `location` | `referrer` | `postMessage` | `storage` | `windowName`.
    pub source: String,
    /// The high-entropy marker token seeded into that source (full-token matched at sinks).
    pub marker: String,
}

/// The egress policy the sidecar enforces client-side via CDP Fetch/Network interception before the
/// browser navigates or submits (criterion 3): the SAME `scope → destructive → rate` gates the core
/// harness applies, re-expressed for the out-of-process browser (whose requests never flow through
/// the core `Harness`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WirePolicy {
    /// In-scope host / `host:port` authority specs (from the crawl [`scope`](../evocrawl)). A
    /// browser request whose host matches NONE of these is blocked by CDP interception.
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    /// Whether POST / form submission (destructive interaction) is permitted. Default-deny.
    #[serde(default)]
    pub allow_destructive: bool,
    /// Destructive-URL token blocklist: a request URL containing any of these is always blocked.
    #[serde(default)]
    pub destructive_blocklist: Vec<String>,
    /// Per-host request rate (requests/second); `0` disables rate limiting.
    #[serde(default)]
    pub rate_per_sec: u32,
}

/// One request line: execute `genes` against `url` under `policy`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SidecarRequest {
    /// The target page URL to open before executing the sequence.
    pub url: String,
    /// The interaction sequence (submit genes last, as ordered by the core).
    pub genes: Vec<WireGene>,
    /// The egress policy the sidecar must enforce for this sequence.
    #[serde(default)]
    pub policy: WirePolicy,
    /// The run seed the core minted the taint markers from (TAINT-04 provenance channel,
    /// RT:MAJOR-2). Carried so the request self-documents its deterministic marker derivation.
    #[serde(default)]
    pub taint_seed: u64,
    /// Core-minted, seed-derived high-entropy taint markers — one per canonical source (TAINT-01/03,
    /// RT:MAJOR-2). The sidecar seeds each named source with its marker before page scripts run.
    /// Empty ⇒ taint tracking is off (the default; back-compatible via `#[serde(default)]`).
    #[serde(default)]
    pub taint_markers: Vec<WireTaintMarker>,
}

/// One reveal edge observed via the DOM `MutationObserver`: interacting via `trigger` added the
/// `revealed` elements to the DOM (the sidecar's faithful version of the core's dependency map).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireRevealEdge {
    /// The element ref of the gene whose action revealed the elements.
    pub trigger: String,
    /// The element refs (names/ids) that appeared in the DOM after that action.
    pub revealed: Vec<String>,
}

/// One source→sink **taint flow** observed in the sidecar's browser (TAINT-01/02): a core-minted
/// source marker reached a hooked sink. The response-side mirror of [`WireRevealEdge`]. A flow is
/// recorded only on a FULL marker match (RT:MINOR-4) — a short/low-entropy substring never flows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireTaintFlow {
    /// The canonical source the matched marker tagged (`location`/`referrer`/`postMessage`/
    /// `storage`/`windowName`).
    pub source: String,
    /// The canonical sink the tainted value reached (`eval`/`Function`/`innerHTML`/`outerHTML`/
    /// `insertAdjacentHTML`/`document.write`/`setAttribute`/`script.src`/`setTimeout`/`setInterval`/
    /// `location`).
    pub sink: String,
}

/// One response line: the observed outcome of executing a [`SidecarRequest`].
///
/// The first block mirrors the core `evo::SequenceOutcome` / `SubmitSignals` (so the core maps it
/// 1:1); the second block carries the faithful-browser-only signals the default path cannot produce
/// — execution-confirmed XSS and MutationObserver reveal edges.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SidecarResponse {
    // ── SequenceOutcome-equivalent (maps 1:1 into evo::SequenceOutcome) ──
    /// `R_fill` — inputs actually filled.
    #[serde(default)]
    pub filled: usize,
    /// Whether a submit/destructive action was actually performed (gate-passed).
    #[serde(default)]
    pub submitted: bool,
    /// PRIMARY R_submit signal: a per-input canary reflected as a full token post-submit.
    #[serde(default)]
    pub canary_echo: bool,
    /// R_submit: the submit response redirected (3xx / Location).
    #[serde(default)]
    pub redirect_3xx: bool,
    /// R_submit: 2xx with no validation-error marker.
    #[serde(default)]
    pub success_2xx: bool,
    /// R_submit: the submit introduced new surface.
    #[serde(default)]
    pub created_surface: bool,
    /// `R_surface` — count of novel URLs/forms/endpoints revealed this run.
    #[serde(default)]
    pub new_surface: usize,
    /// `R_state` — the response/DOM state was novel this run.
    #[serde(default)]
    pub state_novel: bool,
    /// `P_invalid` — count of invalid interactions (element not reachable in the live DOM).
    #[serde(default)]
    pub invalid: usize,
    /// Flat list of element refs revealed by executing the sequence (feeds `SequenceOutcome`).
    #[serde(default)]
    pub revealed: Vec<String>,

    // ── Faithful-browser-only signals (the P19 differentiator) ──
    /// Per-trigger reveal edges from the DOM `MutationObserver` — real dependency tracking (EVO-06).
    #[serde(default)]
    pub reveal_edges: Vec<WireRevealEdge>,
    /// **Execution-confirmed XSS**: a payload actually EXECUTED (a sentinel `window.__xss` fired or
    /// a `dialog`/`alert` opened) — never merely reflected. The default path can only mark
    /// `structural`; this is the `xss: execution` fidelity tier (EVO-10).
    #[serde(default)]
    pub xss_execution: bool,
    /// Detail(s) of the execution-confirmed XSS (the fired sentinel tag / dialog message).
    #[serde(default)]
    pub xss_detail: Vec<String>,
    /// URLs surfaced during execution (response-body links / navigations) — the frontier feed.
    #[serde(default)]
    pub discovered_urls: Vec<String>,
    /// **Source→sink taint flows** observed this run (TAINT-01/02): a core-minted source marker
    /// reached a hooked sink (full-marker match, RT:MINOR-4). Empty on the default path and whenever
    /// no taint markers were supplied, so it is `skip`-omitted when empty and back-compatible.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub taint_flows: Vec<WireTaintFlow>,
    /// A sidecar-side error for THIS request (browser launch/nav/action failure). The core treats a
    /// non-`None` error as a neutral outcome — never a panic.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_round_trips_through_json_line() {
        let req = SidecarRequest {
            url: "http://127.0.0.1:8080/app".to_string(),
            genes: vec![
                WireGene {
                    element: "msg".to_string(),
                    action: "typeText".to_string(),
                    value: Some("<img src=x onerror=window.__xss(1)>".to_string()),
                },
                WireGene {
                    element: "go".to_string(),
                    action: "click".to_string(),
                    value: None,
                },
            ],
            policy: WirePolicy {
                allowed_hosts: vec!["127.0.0.1:8080".to_string()],
                allow_destructive: true,
                destructive_blocklist: vec!["logout".to_string()],
                rate_per_sec: 5,
            },
            taint_seed: 42,
            taint_markers: vec![WireTaintMarker {
                source: "location".to_string(),
                marker: "esmtaintlocation0a1b2c3d4e5f6071".to_string(),
            }],
        };
        let line = serde_json::to_string(&req).unwrap();
        assert!(!line.contains('\n'), "wire line must be single-line JSON");
        let back: SidecarRequest = serde_json::from_str(&line).unwrap();
        assert_eq!(req, back);
    }

    #[test]
    fn taint_flows_round_trip_and_are_omitted_when_empty() {
        // A response carrying taint flows round-trips them (source→sink pairs preserved).
        let resp = SidecarResponse {
            xss_execution: true,
            taint_flows: vec![
                WireTaintFlow {
                    source: "location".to_string(),
                    sink: "innerHTML".to_string(),
                },
                WireTaintFlow {
                    source: "referrer".to_string(),
                    sink: "eval".to_string(),
                },
            ],
            ..Default::default()
        };
        let line = serde_json::to_string(&resp).unwrap();
        let back: SidecarResponse = serde_json::from_str(&line).unwrap();
        assert_eq!(resp, back);

        // Empty taint_flows is skip-omitted so pre-taint / default-path output is byte-identical.
        let plain = SidecarResponse::default();
        assert!(
            !serde_json::to_string(&plain)
                .unwrap()
                .contains("taint_flows")
        );
        // Request without a taint channel deserializes to empty markers (back-compatible).
        let old_req: SidecarRequest =
            serde_json::from_str(r#"{"url":"http://x/","genes":[]}"#).unwrap();
        assert_eq!(old_req.taint_seed, 0);
        assert!(old_req.taint_markers.is_empty());
    }

    #[test]
    fn response_round_trips_and_defaults_tolerate_missing_fields() {
        let resp = SidecarResponse {
            filled: 2,
            submitted: true,
            canary_echo: true,
            success_2xx: true,
            new_surface: 1,
            state_novel: true,
            revealed: vec!["secret".to_string()],
            reveal_edges: vec![WireRevealEdge {
                trigger: "go".to_string(),
                revealed: vec!["secret".to_string()],
            }],
            xss_execution: true,
            xss_detail: vec!["pwned".to_string()],
            discovered_urls: vec!["http://127.0.0.1:8080/deep".to_string()],
            ..Default::default()
        };
        let line = serde_json::to_string(&resp).unwrap();
        let back: SidecarResponse = serde_json::from_str(&line).unwrap();
        assert_eq!(resp, back);

        // A minimal `{}` response deserializes to all-defaults (forward-compat tolerance).
        let empty: SidecarResponse = serde_json::from_str("{}").unwrap();
        assert_eq!(empty, SidecarResponse::default());
    }
}
