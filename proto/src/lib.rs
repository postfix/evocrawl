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
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WireTaintMarker {
    /// The canonical source this marker tags — one of the sidecar's source vocabulary:
    /// `location` | `referrer` | `postMessage` | `storage` | `windowName`.
    pub source: String,
    /// The high-entropy marker token seeded into that source (full-token matched at sinks).
    pub marker: String,
    /// v20.0 P117 (DOMTAINT-01, ✎I-M2 / SEC-21): a **non-leaking** provenance anchor for this
    /// marker — matched-span offset+length + a redacted (hashed) source-prefix token, NEVER the
    /// literal marker bytes. Core-minted alongside the marker ([`WireTaintAnchor::for_marker`]) so
    /// char/substring-provenance flows can be attributed WITHOUT any marker byte ever entering
    /// evidence/logs/output. `serde(default, skip_serializing_if="Option::is_none")` ⇒ a marker
    /// without an anchor is byte-identical on the wire; EXCLUDED from the `Eq`/dedup key
    /// `(source, marker)` (manual impl below) — the anchor is provenance metadata, not identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor: Option<WireTaintAnchor>,
}

// ✎I-M2 / SEC-21: the marker dedup identity is `(source, marker)` ONLY. The redacted `anchor` is
// non-identity provenance metadata; a derived `Eq` would fold it into the key.
impl PartialEq for WireTaintMarker {
    fn eq(&self, other: &Self) -> bool {
        self.source == other.source && self.marker == other.marker
    }
}
impl Eq for WireTaintMarker {}

/// v20.0 P117 (DOMTAINT-01, ✎I-M2 / SEC-21): a **non-leaking** taint-provenance anchor. It encodes
/// WHERE the high-entropy sub-window of a marker lives (`offset`/`length` — position/length metadata
/// only) plus a `prefix` — a redacted, one-way digest token of the marker — so char/substring
/// provenance can be attributed WITHOUT ever serializing marker bytes. The `prefix` is a fixed-width
/// FNV-1a digest (never contains any marker substring; proven by the SEC-21 redaction test) and
/// `offset`/`length` are integers. NOTHING here can reconstruct a taint-matching sub-window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireTaintAnchor {
    /// Byte offset of the marker's designated high-entropy sub-window (position metadata only).
    pub offset: u32,
    /// Length of that high-entropy sub-window (length metadata only; never the bytes).
    pub length: u32,
    /// A redacted, one-way digest token of the marker (an uppercase fixed-width FNV-1a hex digest,
    /// `T`-sentinel-prefixed to stay structurally disjoint from a lowercase-hex taint sub-window).
    /// NEVER contains marker bytes.
    pub prefix: String,
}

/// The high-entropy hex tail length of a minted marker (mirrors `TaintGen::MIN_ENTROPY_HEX` in the
/// core) — the sub-window the DOMTAINT-01 anchor points at. Kept here so the dep-free wire crate can
/// mint an anchor without a core dependency.
const MARKER_ENTROPY_TAIL: u32 = 32;

impl WireTaintAnchor {
    /// Mint a non-leaking anchor for `marker` (DOMTAINT-01, ✎I-M2 / SEC-21). The `prefix` is a
    /// one-way FNV-1a 64-bit digest of the whole marker rendered as uppercase fixed-width hex with a
    /// `T` sentinel — a redacted token that NEVER contains marker bytes (the redaction test proves
    /// it). `offset`/`length` locate the marker's high-entropy hex tail (position/length only).
    pub fn for_marker(marker: &str) -> Self {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for b in marker.as_bytes() {
            h ^= u64::from(*b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        let len = marker.len() as u32;
        let tail = MARKER_ENTROPY_TAIL.min(len);
        WireTaintAnchor {
            offset: len.saturating_sub(tail),
            length: tail,
            prefix: format!("T{h:016X}"),
        }
    }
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

/// One step in a client-side **gadget chain** the sidecar's per-candidate DOM-gadget oracle drove
/// and observed (DOMSINK-03, ✎RT-B1). A gadget step records ONE candidate clobber state and whether
/// the execution sentinel (`window.__xss`) fired **for that candidate's probe window** — the
/// per-candidate execution attribution that is DECOUPLED from the per-run
/// [`SidecarResponse::xss_execution`] stamp. `executed == false` = the clobberable name is present
/// and consumed by a gadget that reached a sink but did NOT execute (surface fact / `Tentative`);
/// `executed == true` = a real gadget executed for THIS candidate (per-candidate `Firm`). A
/// clobberable name with no consuming gadget yields no gadget flow at all (a `NotObserved`
/// capability row instead), never a finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireGadgetStep {
    /// The gadget family this step belongs to (`dom-clobbering`).
    pub family: String,
    /// The clobberable named property the oracle drove (the `id`/`name` collision value, e.g.
    /// `appTemplate`) — a `window`/`document` named property, NOT a source marker.
    pub name: String,
    /// The sink the clobbered value reached for this candidate (`innerHTML`/`eval`/…).
    pub sink: String,
    /// Whether the execution sentinel (`window.__xss`) fired for THIS candidate's probe window —
    /// the per-candidate execution observation (DECOUPLED from the per-run `xss_execution`).
    pub executed: bool,
}

/// A confirmed client-side **prototype-pollution SOURCE primitive** the sidecar's per-candidate PP
/// oracle observed OBSERVABLY EXECUTING (DOMSINK-04 kind (a), ✎I-m5). An accessor sentinel the oracle
/// installs on `Object.prototype[key]` caught a LIVE write by the page's own pollution primitive — a
/// DISTINCT finding kind from an XSS taint flow: it records that the app HAS a prototype-pollution
/// sink (the primitive fired), NOT that a script executed. It is NOT rendered as an XSS finding.
/// `executed` is the per-candidate observation that the sentinel setter fired for THIS candidate's
/// probe — DECOUPLED from the per-run [`SidecarResponse::xss_execution`] stamp. A pollutable path with
/// NO observed write is a stage-1 surface fact — never recorded here (a `NotObserved` capability row
/// instead), so this vector is only ever populated by a genuine, observed pollution primitive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireProtoPollution {
    /// The `Object.prototype` property key the pollution primitive wrote (the canary the oracle probed).
    pub key: String,
    /// Whether the accessor sentinel on `Object.prototype[key]` fired for THIS candidate's probe —
    /// the per-candidate "pollution primitive observably executed" observation (the `Firm` basis).
    pub executed: bool,
}

/// One source→sink **taint flow** observed in the sidecar's browser (TAINT-01/02): a core-minted
/// source marker reached a hooked sink. The response-side mirror of [`WireRevealEdge`]. A flow is
/// recorded only on a FULL marker match (RT:MINOR-4) — a short/low-entropy substring never flows.
///
/// `Eq`/dedup identity is `(source, sink)` ONLY (manual impl below): the v20.0 P115
/// [`gadget_chain`](Self::gadget_chain) is per-candidate ENRICHMENT and is EXCLUDED from the dedup
/// key (✎RT-m4) — two flows differing only in their gadget chain are the SAME flow.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WireTaintFlow {
    /// The canonical source the matched marker tagged (`location`/`referrer`/`postMessage`/
    /// `storage`/`windowName`), or `domClobbering` for an oracle-attributed gadget flow.
    pub source: String,
    /// The canonical sink the tainted value reached (`eval`/`Function`/`innerHTML`/`outerHTML`/
    /// `insertAdjacentHTML`/`document.write`/`setAttribute`/`script.src`/`setTimeout`/`setInterval`/
    /// `location`).
    pub sink: String,
    /// v20.0 P115 (DOMSINK-03, ✎RT-B1/✎RT-m4): the per-candidate DOM-gadget chain that produced this
    /// flow, each step carrying its OWN per-candidate `executed` observation (decoupled from the
    /// per-run `xss_execution`). Empty for a plain marker flow ⇒ `skip`-omitted so the default path
    /// output is byte-identical. NOT part of the `Eq`/dedup key `(source, sink)` (see the manual
    /// `PartialEq` below).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gadget_chain: Vec<WireGadgetStep>,
    /// v20.0 P117 (DOMTAINT-01): this flow is a **char/substring (partial) provenance** match — a
    /// high-entropy sub-window of the marker (>= the sub-window threshold) reached the sink, but NOT
    /// the full marker. A partial flow is `Tentative` and is NEVER `Firm`. Empty (false) for a
    /// full-marker flow ⇒ `skip`-omitted so the default path is byte-identical. NOT part of the
    /// `Eq`/dedup key `(source, sink)`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub partial: bool,
    /// v20.0 P117 (DOMTAINT-02): the tainted value reached an HTML/JS-**executing** sink (a
    /// sanitizer, if present, did not neutralize it). A sanitizer-bypass WITNESS reaches `Firm` ONLY
    /// when execution is ALSO confirmed (the core ANDs this with `xss_execution`); without execution
    /// it stays `Tentative`. Empty (false) ⇒ `skip`-omitted (default byte-identical). NOT part of the
    /// `Eq`/dedup key.
    #[serde(default, skip_serializing_if = "is_false")]
    pub sanitizer_bypassed: bool,
}

// ✎RT-m4: the flow dedup key is `(source, sink)` ONLY. A derived `Eq` would fold `gadget_chain` into
// the key, splitting two otherwise-identical flows that differ only in their per-candidate gadget
// enrichment into distinct entries — the exact double-count the red team flagged. The manual impl
// keeps the key `(source, sink)`; `gadget_chain` rides along as non-identity metadata.
impl PartialEq for WireTaintFlow {
    fn eq(&self, other: &Self) -> bool {
        self.source == other.source && self.sink == other.sink
    }
}
impl Eq for WireTaintFlow {}

/// serde `skip_serializing_if` predicate for `bool` fields that default to `false` — so a false
/// flag is omitted and the default-path wire stays byte-identical (P117 partial/sanitizer_bypassed).
fn is_false(b: &bool) -> bool {
    !*b
}

/// One **capability-status + reason** row the sidecar surfaces so sidecar-only observation limits —
/// closed-shadow-root introspection opacity, settle hard-cap timeout, an un-traversed framework —
/// cross the stdio boundary for the core to render at close (OUT-22 §9.3; ✎RT-M2 / ✎I-M4). The core
/// half cannot infer these (it never touches the browser). `NotObserved` ≠ `NotPresent`: the reason
/// distinguishes an opaque-but-present slice from a true absence (there is no `NotPresent` status by
/// design). Empty on the default path ⇒ the carrier is `skip`-omitted so default output is unchanged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireCapability {
    /// The capability family the row is about (`shadow-dom` / `settle` / `framework-router` / …).
    pub family: String,
    /// The honest status label (`NotObserved` / `Degraded` / …) — never `NotPresent`.
    pub status: String,
    /// A human-readable reason the status is what it is (rendered at P118).
    pub reason: String,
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
    /// **Client-side routes** the page reached via the history API / hash navigation during this run
    /// (DOMSPA-01): `history.pushState`/`replaceState` + `hashchange`/`popstate` snapshots, already
    /// scope-filtered sidecar-side through the SAME gate as [`discovered_urls`](Self::discovered_urls).
    /// The core folds them into the crawl frontier. In-page navigation issues no request; the requests
    /// a route then triggers ride the existing CDP Fetch gate (SEC-21). Empty on the default path ⇒
    /// `skip`-omitted so default output is byte-identical.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub spa_routes: Vec<String>,
    /// **Capability-status + reason channel** (OUT-22, ✎RT-M2 / ✎I-M4): sidecar-only observation
    /// limits the browser-free core cannot infer, carried across the stdio boundary for P118 to
    /// render. Empty ⇒ `skip`-omitted so default output is byte-identical.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<WireCapability>,
    /// **Prototype-pollution SOURCE findings** (DOMSINK-04 kind (a), ✎I-m5): pollution primitives the
    /// per-candidate PP oracle observed OBSERVABLY EXECUTING (a live `Object.prototype[key]` write). A
    /// DISTINCT finding kind from `taint_flows` (NOT an XSS finding — the kind (b) gadget CHAIN rides
    /// `taint_flows[].gadget_chain`). Empty on the default path ⇒ `skip`-omitted so default output is
    /// byte-identical.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub proto_pollution: Vec<WireProtoPollution>,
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
                anchor: None,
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
                    gadget_chain: Vec::new(),
                    partial: false,
                    sanitizer_bypassed: false,
                },
                WireTaintFlow {
                    source: "referrer".to_string(),
                    sink: "eval".to_string(),
                    gadget_chain: Vec::new(),
                    partial: false,
                    sanitizer_bypassed: false,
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

    #[test]
    fn spa_routes_and_capabilities_round_trip_and_are_omitted_when_empty() {
        // v20.0 P113: the SPA-route frontier feed + the capability-status channel round-trip.
        let resp = SidecarResponse {
            spa_routes: vec![
                "http://127.0.0.1:8080/spa/user".to_string(),
                "http://127.0.0.1:8080/spa/order".to_string(),
            ],
            capabilities: vec![
                WireCapability {
                    family: "shadow-dom".to_string(),
                    status: "NotObserved".to_string(),
                    reason: "closed shadow-root introspection opaque".to_string(),
                },
                WireCapability {
                    family: "settle".to_string(),
                    status: "Degraded".to_string(),
                    reason: "hard settle cap reached before quiescence".to_string(),
                },
            ],
            ..Default::default()
        };
        let line = serde_json::to_string(&resp).unwrap();
        assert!(!line.contains('\n'), "wire line must be single-line JSON");
        let back: SidecarResponse = serde_json::from_str(&line).unwrap();
        assert_eq!(resp, back);

        // Both new carriers are skip-omitted when empty so DEFAULT output is byte-identical.
        let plain = serde_json::to_string(&SidecarResponse::default()).unwrap();
        assert!(!plain.contains("spa_routes"), "empty spa_routes must be skip-omitted");
        assert!(!plain.contains("capabilities"), "empty capabilities must be skip-omitted");

        // An old response without the new fields deserializes to empty (forward/back-compatible).
        let old: SidecarResponse =
            serde_json::from_str(r#"{"filled":1,"discovered_urls":["http://x/a"]}"#).unwrap();
        assert!(old.spa_routes.is_empty());
        assert!(old.capabilities.is_empty());
    }

    #[test]
    fn gadget_chain_excluded_from_eq_dedup_key() {
        // v20.0 P115 (✎RT-m4): the flow dedup key is `(source, sink)` ONLY. Two flows with the SAME
        // source+sink but DIFFERENT per-candidate gadget_chain are the SAME flow — they compare
        // equal and dedup to a single entry. This is the load-bearing exclusion: a gadget chain is
        // per-candidate enrichment, never a distinct flow identity.
        let bare = WireTaintFlow { source: "domClobbering".to_string(), sink: "innerHTML".to_string(), gadget_chain: Vec::new(), partial: false, sanitizer_bypassed: false };
        let enriched = WireTaintFlow { source: "domClobbering".to_string(), sink: "innerHTML".to_string(), gadget_chain: vec![WireGadgetStep {
            family: "dom-clobbering".to_string(),
            name: "appTemplate".to_string(),
            sink: "innerHTML".to_string(),
            executed: true,
        }], partial: false, sanitizer_bypassed: false };
        // Differ ONLY in gadget_chain ⇒ Eq-equal (key excludes gadget_chain).
        assert_eq!(bare, enriched, "gadget_chain must be excluded from the Eq/dedup key");
        // A different sink IS a distinct flow (the key still discriminates on (source, sink)).
        let other_sink = WireTaintFlow { source: "domClobbering".to_string(), sink: "eval".to_string(), gadget_chain: Vec::new(), partial: false, sanitizer_bypassed: false };
        assert_ne!(bare, other_sink, "a different sink is a distinct flow");
        // Dedup: the enriched flow is NOT pushed onto a Vec already holding the bare one.
        let mut flows = vec![bare.clone()];
        if !flows.contains(&enriched) {
            flows.push(enriched.clone());
        }
        assert_eq!(flows.len(), 1, "two flows differing only in gadget_chain dedup to ONE entry");
    }

    #[test]
    fn gadget_chain_round_trips_and_is_omitted_when_empty() {
        // A flow carrying a gadget_chain round-trips it (asserted by direct field inspection, since
        // Eq deliberately ignores gadget_chain — see gadget_chain_excluded_from_eq_dedup_key).
        let resp = SidecarResponse {
            xss_execution: true,
            taint_flows: vec![WireTaintFlow {
                source: "domClobbering".to_string(),
                sink: "innerHTML".to_string(),
                gadget_chain: vec![WireGadgetStep {
                    family: "dom-clobbering".to_string(),
                    name: "appTemplate".to_string(),
                    sink: "innerHTML".to_string(),
                    executed: true,
                }],
                partial: false,
                sanitizer_bypassed: false,
            }],
            ..Default::default()
        };
        let line = serde_json::to_string(&resp).unwrap();
        assert!(!line.contains('\n'), "wire line must be single-line JSON");
        assert!(line.contains("gadget_chain"), "a non-empty gadget_chain must serialize");
        let back: SidecarResponse = serde_json::from_str(&line).unwrap();
        let gc = &back.taint_flows[0].gadget_chain;
        assert_eq!(gc.len(), 1, "gadget_chain survives the round-trip");
        assert_eq!(gc[0].name, "appTemplate");
        assert_eq!(gc[0].sink, "innerHTML");
        assert!(gc[0].executed, "per-candidate executed flag survives the round-trip");

        // An EMPTY gadget_chain is skip-omitted ⇒ a plain marker-flow response is byte-identical to
        // the pre-P115 wire (default output unchanged).
        let plain = SidecarResponse {
            taint_flows: vec![WireTaintFlow {
                source: "location".to_string(),
                sink: "innerHTML".to_string(),
                gadget_chain: Vec::new(),
                partial: false,
                sanitizer_bypassed: false,
            }],
            ..Default::default()
        };
        let pj = serde_json::to_string(&plain).unwrap();
        assert!(
            !pj.contains("gadget_chain"),
            "empty gadget_chain must be skip-omitted so default output is byte-identical: {pj}"
        );
    }

    #[test]
    fn proto_pollution_round_trips_and_is_omitted_when_empty() {
        // v20.0 P116 (DOMSINK-04 kind (a)): the prototype-pollution SOURCE carrier round-trips.
        let resp = SidecarResponse {
            xss_execution: false,
            proto_pollution: vec![
                WireProtoPollution { key: "template".to_string(), executed: true },
                WireProtoPollution { key: "content".to_string(), executed: true },
            ],
            ..Default::default()
        };
        let line = serde_json::to_string(&resp).unwrap();
        assert!(!line.contains('\n'), "wire line must be single-line JSON");
        assert!(line.contains("proto_pollution"), "a non-empty proto_pollution must serialize");
        let back: SidecarResponse = serde_json::from_str(&line).unwrap();
        assert_eq!(resp, back);

        // Empty proto_pollution is skip-omitted ⇒ the default-path output is byte-identical.
        let plain = serde_json::to_string(&SidecarResponse::default()).unwrap();
        assert!(
            !plain.contains("proto_pollution"),
            "empty proto_pollution must be skip-omitted so default output is byte-identical: {plain}"
        );
        // An old response without the field deserializes to empty (forward/back-compatible).
        let old: SidecarResponse =
            serde_json::from_str(r#"{"filled":1}"#).unwrap();
        assert!(old.proto_pollution.is_empty());
    }

    #[test]
    fn partial_and_sanitizer_bypassed_excluded_from_eq_dedup_key() {
        // v20.0 P117 (✎RT-m4): the flow dedup key stays `(source, sink)` ONLY. Two flows with the
        // SAME source+sink but DIFFERENT `partial`/`sanitizer_bypassed` are the SAME flow — they
        // compare equal and dedup to a single entry. The new provenance flags are metadata, never
        // identity (mirrors the P115 gadget_chain exclusion).
        let plain = WireTaintFlow {
            source: "location".to_string(),
            sink: "innerHTML".to_string(),
            gadget_chain: Vec::new(),
            partial: false,
            sanitizer_bypassed: false,
        };
        let flagged = WireTaintFlow {
            source: "location".to_string(),
            sink: "innerHTML".to_string(),
            gadget_chain: Vec::new(),
            partial: true,
            sanitizer_bypassed: true,
        };
        assert_eq!(plain, flagged, "partial/sanitizer_bypassed must be excluded from the Eq/dedup key");
        // A different sink is still a distinct flow (the key discriminates on (source, sink)).
        let other = WireTaintFlow {
            source: "location".to_string(),
            sink: "eval".to_string(),
            gadget_chain: Vec::new(),
            partial: true,
            sanitizer_bypassed: true,
        };
        assert_ne!(plain, other, "a different sink is a distinct flow");
        let mut flows = vec![plain.clone()];
        if !flows.contains(&flagged) {
            flows.push(flagged.clone());
        }
        assert_eq!(flows.len(), 1, "flows differing only in the provenance flags dedup to ONE entry");
    }

    #[test]
    fn partial_and_sanitizer_flags_round_trip_and_are_omitted_when_false() {
        // A flow carrying the flags round-trips them (direct field inspection — Eq ignores them).
        let resp = SidecarResponse {
            taint_flows: vec![WireTaintFlow {
                source: "location".to_string(),
                sink: "innerHTML".to_string(),
                gadget_chain: Vec::new(),
                partial: true,
                sanitizer_bypassed: true,
            }],
            ..Default::default()
        };
        let line = serde_json::to_string(&resp).unwrap();
        assert!(!line.contains('\n'), "wire line must be single-line JSON");
        assert!(line.contains("partial"), "a true partial flag must serialize");
        assert!(line.contains("sanitizer_bypassed"), "a true sanitizer_bypassed flag must serialize");
        let back: SidecarResponse = serde_json::from_str(&line).unwrap();
        assert!(back.taint_flows[0].partial);
        assert!(back.taint_flows[0].sanitizer_bypassed);

        // FALSE flags are skip-omitted ⇒ a plain marker-flow response is byte-identical to the
        // pre-P117 wire (default output unchanged).
        let plain = SidecarResponse {
            taint_flows: vec![WireTaintFlow {
                source: "location".to_string(),
                sink: "innerHTML".to_string(),
                gadget_chain: Vec::new(),
                partial: false,
                sanitizer_bypassed: false,
            }],
            ..Default::default()
        };
        let pj = serde_json::to_string(&plain).unwrap();
        assert!(!pj.contains("partial"), "a false partial flag must be skip-omitted: {pj}");
        assert!(
            !pj.contains("sanitizer_bypassed"),
            "a false sanitizer_bypassed flag must be skip-omitted: {pj}"
        );
        // An empty anchor is skip-omitted so a plain marker is byte-identical too.
        let m = serde_json::to_string(&WireTaintMarker {
            source: "location".to_string(),
            marker: "esmtaintlocation0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6".to_string(),
            anchor: None,
        })
        .unwrap();
        assert!(!m.contains("anchor"), "an absent anchor must be skip-omitted: {m}");
    }

    #[test]
    fn anchor_never_serializes_marker_bytes() {
        // v20.0 P117 SEC-21 / ✎I-M2 — the LOAD-BEARING redaction proof. Construct a high-entropy
        // marker and its minted anchor, then serialize the anchor and prove it contains NO marker
        // bytes: not the full marker, not its high-entropy hex tail, and not ANY contiguous >= 8-byte
        // marker substring (well below the 16-char taint sub-window threshold — so the anchor can
        // never itself furnish a taint-matching fragment). The anchor carries position/length +
        // a redacted one-way digest ONLY.
        let marker = "esmtaintlocation0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6"; // 17-char prefix + 32 hex
        let anchor = WireTaintAnchor::for_marker(marker);
        // Structure: position/length metadata locate the high-entropy hex tail; prefix is redacted.
        assert_eq!(anchor.length, 32, "the anchor length is the high-entropy tail length");
        assert_eq!(anchor.offset, (marker.len() - 32) as u32, "the anchor offset locates the tail");
        assert!(anchor.prefix.starts_with('T'), "the redacted token is a T-sentinel digest: {}", anchor.prefix);

        let anchor_json = serde_json::to_string(&anchor).unwrap();
        assert!(!anchor_json.contains(marker), "the anchor must not contain the full marker");
        let tail = &marker[marker.len() - 32..];
        assert!(!anchor_json.contains(tail), "the anchor must not contain the high-entropy hex tail");
        // No contiguous >= 8-byte marker substring may appear anywhere in the serialized anchor.
        let bytes: Vec<char> = marker.chars().collect();
        for w in 8..=bytes.len() {
            for o in 0..=bytes.len() - w {
                let frag: String = bytes[o..o + w].iter().collect();
                assert!(
                    !anchor_json.contains(&frag),
                    "anchor leaks a {w}-byte marker substring {frag:?}: {anchor_json}"
                );
            }
        }
        // And a matched FLOW never carries marker bytes either (only source/sink + flags): the flow
        // half of the char/substring-provenance record is byte-clean by construction.
        let flow = serde_json::to_string(&WireTaintFlow {
            source: "location".to_string(),
            sink: "innerHTML".to_string(),
            gadget_chain: Vec::new(),
            partial: true,
            sanitizer_bypassed: false,
        })
        .unwrap();
        assert!(!flow.contains(tail), "a partial flow must not carry marker bytes: {flow}");
    }
}
