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
        };
        let line = serde_json::to_string(&req).unwrap();
        assert!(!line.contains('\n'), "wire line must be single-line JSON");
        let back: SidecarRequest = serde_json::from_str(&line).unwrap();
        assert_eq!(req, back);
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
