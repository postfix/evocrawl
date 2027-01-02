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
use crate::detect::findings::Confidence;
use crate::error::Result;
use crate::revision::TargetRevision;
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

/// An execution-confirmed XSS observation surfaced by the opt-in Tier-5 browser sidecar (EVO-10,
/// the `xss: execution` tier). Report-layer mirror of `evo::sidecar_executor::ExecutionXss`: the
/// core report crate must not depend on the browser sidecar types, so `crawl.rs` maps the executor
/// observation 1:1 into this serde-friendly record. Present only when the sidecar actually confirmed
/// real JS execution — the DEFAULT no-browser path never produces it, so it is `skip`-omitted and
/// evo-off / default-path output stays byte-identical.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionXssRecord {
    /// The page URL the sidecar drove when the payload executed.
    pub url: String,
    /// The fired sentinel tag(s) / dialog message(s) proving REAL JS execution (not reflection).
    pub detail: Vec<String>,
}

/// A confirmed source→sink **taint flow** surfaced by the opt-in Tier-5 sidecar as the distinct
/// `xss: taint` finding (TAINT-02). Report-layer mirror of `evo::TaintFinding`: the core report crate
/// must not depend on the browser sidecar types, so `crawl.rs` maps the executor finding 1:1 into
/// this serde-friendly record. Present only when the sidecar confirmed a marker flow — the DEFAULT
/// no-browser path never produces it, so it is `skip`-omitted and default output stays byte-identical.
///
/// Fidelity ceiling (documented, OUT-06 honesty guard): marker/substring taint, NOT byte-precise
/// engine taint — a flow that base64/hash/split-rejoin TRANSFORMS the marker is missed. `confidence`
/// is `Firm` only when real JS execution was ALSO confirmed on the same run (flow+execution); a flow
/// alone is `Tentative` (RT:MINOR-4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaintFlowRecord {
    /// The page URL the sidecar drove when the flow was observed.
    pub url: String,
    /// The canonical client-side source the marker tagged (`location`/`referrer`/…).
    pub source: String,
    /// The canonical sink the tainted value reached (`innerHTML`/`eval`/…).
    pub sink: String,
    /// `firm` = flow + execution; `tentative` = flow alone (RT:MINOR-4).
    pub confidence: Confidence,
}

impl TaintFlowRecord {
    /// The distinct finding label this record surfaces as in every serialized output (OUT-07),
    /// mirroring the sidecar's `TaintFinding::KIND`. Kept SEPARATE from `xss: execution` /
    /// `xss: structural`: a black-box marker/substring source→sink flow, NEVER server-truth
    /// execution (honest-fidelity guard, OUT-06/OUT-07).
    pub const KIND: &'static str = "xss: taint";
}

/// One DOM-XSS **capability-coverage** row (OUT-22, ✎RT-M2/✎I-M4) — the per-family CAPABILITY axis of
/// the two-axis §9.3 render, the complement of the per-observation FIDELITY axis carried by
/// [`TaintFlowRecord`] (`Firm`/`Tentative`). Report-layer mirror of `proto::WireCapability`: the core
/// report crate must not depend on the browser sidecar types, so `crawl.rs` maps the P113 capability
/// channel (`SidecarExecutor::capabilities()`) 1:1 into this serde-friendly record.
///
/// ## §9.3 divergence (documented, ✎RT-m3 — recorded IN CODE, not only the roadmap)
///
/// This deliberately DIVERGES from the always-present detect-family convention (the `inject`-gated
/// `ScanReport.family_coverage`, which lists EVERY applicable family on every scan, never-fired ones
/// as an honest `NotObserved` roster). A DOM capability row is a **skip-if-empty carrier**: it is
/// present ONLY when the opt-in Tier-5 sidecar actually observed a limit the browser-free core cannot
/// infer (closed-shadow-introspection opacity / settle-timeout / Trusted-Types enforcement / an
/// un-traversed framework router). The DEFAULT no-browser path produces none, so the carrier is empty
/// and `skip`-omitted ⇒ default JSON/NDJSON/SARIF is byte-identical (the divergence is what KEEPS the
/// default byte-stable while still rendering an honest DOM coverage axis under `--sidecar`).
///
/// `status` is a **black-box wire `String`** (`"NotObserved"`/`"Degraded"`/…), never an enum: there is
/// **no `NotPresent` variant by design** (§9.3 anti-status honesty — `NotObserved ≠ NotPresent`, always
/// rendered WITH a `reason`). It is never conflated with "the capability does not exist".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomCapabilityRow {
    /// The DOM capability family this row describes (`shadow-dom` / `settle` / `framework-router` /
    /// `trusted-types` / `prototype-pollution-*` / …).
    pub family: String,
    /// The honest §9.3 status label carried over the wire (`NotObserved` / `Degraded` / …). NEVER
    /// `NotPresent` — absence-of-evidence is a first-class status, not a silent omission.
    pub status: String,
    /// Why this status — the sidecar-only reason the browser-free core cannot observe.
    pub reason: String,
}

impl DomCapabilityRow {
    /// The distinct NDJSON `kind` tag for a DOM capability-coverage row (the CAPABILITY axis), kept
    /// separate from the `xss: taint` fidelity records and the `inject` `family_coverage` rows.
    pub const KIND: &'static str = "dom: capability";
}

/// Additive, serde-back-compatible evo-provenance (EVO-08a). Carries what the ESM discovered that
/// plain BFS did not — kept in a distinct sub-struct so the pre-P17 surface fields are byte-for-byte
/// unchanged and `detect::run_scan`/`CandidateExtractor` consume the surface as before. Empty when
/// evo is off; `skip_serializing_if` then OMITS it entirely so evo-off surface JSON is identical to
/// pre-P17, and `#[serde(default)]` lets OLD surface JSON (without the field) still deserialize.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvoProvenance {
    /// Forms the ESM surfaced via fill→submit→reveal (not by BFS link-following).
    #[serde(default, skip_serializing_if = "Vec::is_empty", with = "crate::surface::page_forms")]
    pub discovered_forms: Vec<PageForm>,
    /// Endpoints the ESM surfaced (submit redirect targets / captured requests).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub discovered_endpoints: Vec<DiscoveredEndpoint>,
    /// Reveal edges observed by the ESM (EVO-06).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reveal_edges: Vec<RevealEdge>,
    /// Execution-confirmed XSS observations from the opt-in Tier-5 sidecar (EVO-10). Empty on the
    /// DEFAULT no-browser path, so it is `skip`-omitted and evo-off / default output is byte-identical.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub execution_xss: Vec<ExecutionXssRecord>,
    /// Confirmed source→sink taint flows from the opt-in Tier-5 sidecar surfaced as `xss: taint`
    /// findings (TAINT-02). Empty on the DEFAULT no-browser path, so `skip`-omitted (byte-identical).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub taint_flows: Vec<TaintFlowRecord>,
    /// v20.0 DOM-XSS **capability-coverage** rows (OUT-22) — the per-family CAPABILITY axis of the
    /// two-axis §9.3 render, from the P113 capability channel (`SidecarExecutor::capabilities()`). A
    /// skip-if-empty carrier (see [`DomCapabilityRow`] for the documented §9.3 divergence): empty on
    /// the DEFAULT no-browser path ⇒ `skip`-omitted ⇒ default output byte-identical.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dom_capabilities: Vec<DomCapabilityRow>,
    /// The API operations learned from scripts, forms and answers: names and types, no values.
    #[cfg(feature = "discover")]
    #[serde(default, skip_serializing_if = "crate::evo::api_model::ApiModel::is_empty")]
    pub api: crate::evo::api_model::ApiModel,
}

impl EvoProvenance {
    /// Whether no evo provenance was recorded (evo off, or evo discovered nothing new).
    pub fn is_empty(&self) -> bool {
        self.discovered_forms.is_empty()
            && self.discovered_endpoints.is_empty()
            && self.reveal_edges.is_empty()
            && self.execution_xss.is_empty()
            && self.taint_flows.is_empty()
            && self.dom_capabilities.is_empty()
            && self.api_is_empty()
    }

    fn api_is_empty(&self) -> bool {
        #[cfg(feature = "discover")]
        return self.api.is_empty();
        #[cfg(not(feature = "discover"))]
        true
    }
}

/// Fidelity vocabulary for an evolutionary-crawl run's proxy-derived signals (OUT-06, RT:MINOR-4).
///
/// Every signal the black-box ESM produces is self-labelled so a report never overstates what was
/// proven. The honesty floor is a HARD requirement: `Inferred` is never `Observed`, and default-path
/// `Structural` XSS is never `Execution` (execution confirmation is the opt-in Tier-5 sidecar, P19).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SignalFidelity {
    /// Directly observed in the HTTP exchange (reached state / discovered surface / cross-identity
    /// differential read).
    Observed,
    /// Inferred from a black-box proxy, never confirmed against the target (DB/coverage). The
    /// form-submission reward is ALWAYS inferred.
    Inferred,
    /// XSS proven by structural re-parse (the injected element materializes as a live DOM node) —
    /// injectability, NOT execution. The default-path XSS tier.
    Structural,
    /// XSS proven by real JS execution — only via the opt-in Tier-5 browser sidecar (P19).
    Execution,
}

/// Top-level fidelity self-label for an evolutionary-crawl RUN (OUT-06). Present only when the
/// surface carries evo provenance; a non-evo (plain BFS) run has no proxy signals to label, so this
/// is omitted entirely (evo-off output stays byte-identical).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvoRunFidelity {
    /// Form-submission reward: ALWAYS `Inferred` (black-box proxy — status/redirect/canary-echo —
    /// never a DB-confirmed write).
    pub submission: SignalFidelity,
    /// Reached server-side state: `Observed` (the deep page was actually fetched).
    pub state: SignalFidelity,
    /// Discovered surface (forms/endpoints): `Observed`.
    pub surface: SignalFidelity,
    /// XSS confirmation tier on the DEFAULT path: `Structural` (re-parse injectability). Execution
    /// confirmation is the P19 sidecar.
    pub xss: SignalFidelity,
}

impl EvoRunFidelity {
    /// The honest evo-run fidelity: submission inferred; state/surface observed. The XSS tier is
    /// `Structural` on the DEFAULT no-browser path and is promoted to `Execution` only when the
    /// opt-in Tier-5 sidecar actually confirmed real JS execution (a non-empty `execution_xss`).
    /// Returns `Some` only for an evo-derived surface (non-empty [`EvoProvenance`]).
    pub fn for_surface(evo: &EvoProvenance) -> Option<Self> {
        if evo.is_empty() {
            return None;
        }
        let xss = if evo.execution_xss.is_empty() {
            SignalFidelity::Structural
        } else {
            SignalFidelity::Execution
        };
        Some(Self {
            submission: SignalFidelity::Inferred,
            state: SignalFidelity::Observed,
            surface: SignalFidelity::Observed,
            xss,
        })
    }
}

/// Per-finding fidelity self-label (OUT-06), computed at report emission from (a) whether the
/// finding's endpoint lies on evo-discovered surface and (b) the finding kind. The `Detector` impls
/// are UNTOUCHED — this is a report-layer annotation derived from the finding + the surface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingFidelity {
    /// The finding's endpoint template (correlates 1:1 with the aligned `findings[]` entry).
    pub endpoint: String,
    /// The finding kind (`xss`/`idor`).
    pub kind: String,
    /// True when the finding's endpoint was reached on evo-discovered surface (its path matches an
    /// [`EvoProvenance`] discovered endpoint/form) — i.e. an evo-derived finding.
    pub evo_derived: bool,
    /// This finding's confirmation tier: `xss → structural` (default path; execution is P19),
    /// `idor → observed` (cross-identity differential read is directly observed).
    pub confirmation: SignalFidelity,
    /// For an evo-derived finding, the reach path used the black-box submission proxy — always
    /// `Inferred`. `None` for a BFS-reached (non-evo) finding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reached_via_submission: Option<SignalFidelity>,
}

impl FindingFidelity {
    /// Derive a finding's fidelity from its `kind`/`endpoint`/concrete `request_url` and the surface
    /// evo provenance. `confirmation` is `structural` for XSS (default path), else `observed`.
    pub fn derive(kind: &str, endpoint: &str, request_url: &str, evo: &EvoProvenance) -> Self {
        let evo_derived = evo_path_match(request_url, evo) || evo_path_match(endpoint, evo);
        let confirmation = if kind == "xss" {
            // Promote to `Execution` when the sidecar confirmed real JS execution on this finding's
            // page (path match against an `execution_xss` record); else the default `Structural` tier.
            if evo_xss_execution_match(request_url, evo) || evo_xss_execution_match(endpoint, evo) {
                SignalFidelity::Execution
            } else {
                SignalFidelity::Structural
            }
        } else {
            SignalFidelity::Observed
        };
        Self {
            endpoint: endpoint.to_string(),
            kind: kind.to_string(),
            evo_derived,
            confirmation,
            reached_via_submission: evo_derived.then_some(SignalFidelity::Inferred),
        }
    }
}

/// The URL path of `s` as an owned string (best-effort). Parses via [`Url`]; falls back to the
/// substring before `?` (already-templated endpoints like `/record/{id}` have no scheme).
fn url_path(s: &str) -> String {
    match Url::parse(s) {
        Ok(u) => u.path().to_string(),
        Err(_) => s.split('?').next().unwrap_or(s).to_string(),
    }
}

/// Whether `url_or_endpoint`'s path matches any evo-discovered endpoint or form-action path.
fn evo_path_match(url_or_endpoint: &str, evo: &EvoProvenance) -> bool {
    let p = url_path(url_or_endpoint);
    if p.is_empty() {
        return false;
    }
    evo.discovered_endpoints
        .iter()
        .any(|e| url_path(&e.url) == p)
        || evo
            .discovered_forms
            .iter()
            .any(|f| url_path(&f.form.action) == p || url_path(&f.url) == p)
}

/// Whether `url_or_endpoint`'s path matches a page the sidecar confirmed execution-XSS on.
fn evo_xss_execution_match(url_or_endpoint: &str, evo: &EvoProvenance) -> bool {
    let p = url_path(url_or_endpoint);
    if p.is_empty() {
        return false;
    }
    evo.execution_xss.iter().any(|x| url_path(&x.url) == p)
}

/// The structured attack-surface report (OUT-01).
#[cfg_attr(not(feature = "secretscan"), derive(Debug))]
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttackSurface {
    /// The seed URL the crawl started from.
    pub seed: String,
    /// Why the crawl stopped.
    pub stopped_reason: StopReason,
    /// Discovered pages with status + auth state.
    pub pages: Vec<PageEntry>,
    /// Forms + inputs discovered across all pages.
    #[serde(with = "crate::surface::page_forms")]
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
    /// Top-level fidelity self-label for an evo run (OUT-06); `Some` only when `evo` is non-empty,
    /// so it is omitted from JSON for evo-off crawls (byte-identical to pre-P18). Because
    /// [`crate::detect::ScanReport`] flattens the surface, the scan JSON carries this block too.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evo_fidelity: Option<EvoRunFidelity>,
    /// The black-box target revision pinned at the seed (REVISION-02). `#[serde(default)]` keeps
    /// output back-compat: old surface JSON without this field still deserializes.
    #[serde(default)]
    pub target_revision: TargetRevision,
    /// Recovered REST operations (P35, OPENAPI-01..04). Gated on `proto` + `skip_serializing_if`:
    /// the field is absent from the default build (byte-unchanged default, RT:B2) and omitted from
    /// JSON when empty (proto-on but no OpenAPI recovery ⇒ identical output). Owned-String records
    /// keep `AttackSurface: Eq`.
    #[cfg(feature = "proto")]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rest_operations: Vec<crate::surface::RestOperation>,
    /// Exposed credentials found by the passive secret scan during the crawl (SECRET-01). Gated on
    /// `secretscan` + `skip_serializing_if`: absent from the default build (byte-unchanged default)
    /// and omitted from JSON when empty. Carried per the 2026-09-07 product decision — the value is
    /// in each finding.
    #[cfg(feature = "secretscan")]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secret_findings: Vec<crate::secretscan::SecretFinding>,
    #[cfg(feature = "secretscan")]
    #[serde(default, skip_serializing_if = "crate::secretscan::Coverage::is_complete")]
    pub secret_coverage: crate::secretscan::Coverage,
    /// Captured bodies the provider pass ran over completely during the crawl (OUT-23). A surface
    /// saved without the key loads with 0; a reader of a build without `secretscan` ignores it.
    #[cfg(feature = "secretscan")]
    #[serde(default, skip_serializing_if = "crate::secretscan::is_zero")]
    pub secret_scanned_bodies: u64,
    /// Scripts whose string literals the syntax walk read (SECRET-06). A surface saved without the
    /// key loads with 0.
    #[cfg(feature = "secretscan")]
    #[serde(default, skip_serializing_if = "crate::secretscan::is_zero")]
    pub secret_literal_scripts: u64,
    /// Some script got no full-script harvest; limits the literal coverage rows only.
    #[cfg(feature = "secretscan")]
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub secret_literal_incomplete: bool,
    /// Recovered GraphQL operations (P36, GRAPHQL-01..03). Gated on `proto` + `skip_serializing_if`
    /// exactly like `rest_operations` (byte-unchanged default; omitted when empty). Owned-String
    /// records keep `AttackSurface: Eq`.
    #[cfg(feature = "proto")]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub graphql_operations: Vec<crate::surface::GraphQlOperation>,
    /// Recovered WebSocket endpoints (P37, WS-01/WS-02). Gated on `proto` + `skip_serializing_if`
    /// exactly like the other protocol fields (byte-unchanged default; omitted when empty).
    #[cfg(feature = "proto")]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ws_endpoints: Vec<crate::surface::WsEndpoint>,
    /// Recovered SOAP operations (P61, SOAP-01/02). Gated on `proto` + `skip_serializing_if` exactly
    /// like the other protocol fields (byte-unchanged default; omitted when empty).
    #[cfg(feature = "proto")]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub soap_operations: Vec<crate::surface::SoapOperation>,
    /// Recovered gRPC-Web endpoints (P62, GRPCWEB-01/02). Gated on `proto`; omitted when empty.
    #[cfg(feature = "proto")]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub grpcweb_endpoints: Vec<crate::surface::GrpcWebEndpoint>,
    /// Recovered AsyncAPI channels (P63, ASYNCAPI-01/02). Gated on `proto`; omitted when empty.
    #[cfg(feature = "proto")]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub asyncapi_channels: Vec<crate::surface::AsyncApiChannel>,
    /// Sourced typed invariants (P65 carrier, [FORK:surface-carrier]). Populated by user
    /// `--invariants` declarations (BIZLOGIC-01, P66) and/or recovered OpenAPI/SOAP facets
    /// (BIZLOGIC-02/03, P66); empty in P65 (no sourcing yet). Gated on `proto` + `skip_serializing_if`
    /// exactly like the other protocol fields (byte-unchanged default; omitted when empty). The
    /// carrier's `source` provenance is the honesty spine — only `Declared` | `SpecDerived` exist.
    #[cfg(feature = "proto")]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub declared_invariants: Vec<crate::surface::DeclaredInvariant>,
    /// Sourced multi-step workflow flows (P70 carrier, [FORK:surface-carrier]). Populated by user
    /// `--flows` declarations (MULTISTEP-01, P71) and/or spec-derived structure; empty in P70 (no
    /// sourcing yet). Gated on `multistep` + `skip_serializing_if` exactly like `declared_invariants`
    /// (byte-unchanged default; omitted when empty). The `FlowSource` provenance enum has NO
    /// `TraceInferred` variant — the anti-inference type-level guard (MULTISTEP-08).
    #[cfg(feature = "multistep")]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub declared_flows: Vec<crate::surface::DeclaredFlow>,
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

#[cfg(feature = "secretscan")]
impl std::fmt::Debug for AttackSurface {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AttackSurface(<redacted>)")
    }
}

/// The page addresses of the forms redacted so far: the allocation of the address as it was (by its
/// address, with the `Arc` that keeps it alive) and the redacted `Arc` that its forms now share.
#[cfg(feature = "secretscan")]
type FormPages = std::collections::HashMap<*const u8, (std::sync::Arc<str>, std::sync::Arc<str>)>;

/// A form discovered on a page. Extraction lower-cases `method`, `enctype` and the control type, so
/// they are also checked in upper case; names, values and placeholders are page text.
#[cfg(feature = "secretscan")]
fn redact_form(
    secrets: &crate::secretscan::Secrets,
    page_form: &mut PageForm,
    pages: &mut FormPages,
) {
    use crate::surface::{Form, Input};
    let PageForm { url, form: Form { method, action, inputs, enctype } } = page_form;
    // The forms of a page share one address: redact it once per page, and keep it shared.
    let original = url.clone();
    // (looked up by the address of the allocation, in constant time: the entry keeps the old `Arc`
    // alive, so its address is not given to another page while the pass runs)
    match pages.get(&std::sync::Arc::as_ptr(url).cast::<u8>()) {
        Some((_, redacted)) => *url = redacted.clone(),
        None => {
            let old = url.clone();
            let mut text = url.to_string();
            secrets.redact(&mut text);
            if *text != **url {
                *url = std::sync::Arc::from(text);
            }
            pages.insert(std::sync::Arc::as_ptr(&old).cast::<u8>(), (old, url.clone()));
        }
    }
    // an action that is the address of the page stays the one allocation of the page address
    if **action == *original {
        *action = url.clone();
    } else {
        let mut text = action.to_string();
        secrets.redact(&mut text);
        *action = std::sync::Arc::from(text);
    }
    secrets.redact_normalized(method);
    enctype.iter_mut().for_each(|value| secrets.redact_normalized(value));
    for input in inputs {
        let Input { name, kind, value, placeholder } = input;
        secrets.redact_text(name);
        secrets.redact_normalized(kind);
        value.iter_mut().chain(placeholder).for_each(|text| secrets.redact_text(text));
    }
}

/// `entries` with every name that holds a value replaced by a placeholder, each one distinct and
/// none equal to a name that was kept, so that two withheld names stay two entries.
#[cfg(all(feature = "secretscan", feature = "proto"))]
fn redact_names<T, M: FromIterator<(String, T)>>(
    secrets: &crate::secretscan::Secrets,
    entries: impl IntoIterator<Item = (String, T)>,
    mut visit: impl FnMut(&mut T),
) -> M {
    let (mut kept, mut withheld) = (Vec::new(), Vec::new());
    for (name, mut item) in entries {
        visit(&mut item);
        let mut shown = name.clone();
        secrets.redact_text(&mut shown);
        if shown == name { kept.push((name, item)) } else { withheld.push(item) }
    }
    let taken: std::collections::HashSet<String> = kept.iter().map(|(name, _)| name.clone()).collect();
    let placeholders = (0..).map(|n| match n {
        0 => crate::secretscan::REDACTED_LOCATION.to_owned(),
        n => format!("{}#{n}", crate::secretscan::REDACTED_LOCATION),
    });
    let fresh = placeholders.filter(|name| !taken.contains(name));
    kept.into_iter().chain(fresh.zip(withheld)).collect()
}

/// Every string of a JSON value, and every key of its objects. Page text: a `%` that starts no
/// escape is an ordinary character.
#[cfg(all(feature = "secretscan", feature = "proto"))]
fn redact_json(secrets: &crate::secretscan::Secrets, value: &mut serde_json::Value) {
    match value {
        serde_json::Value::String(text) => secrets.redact_text(text),
        serde_json::Value::Array(items) => items.iter_mut().for_each(|item| redact_json(secrets, item)),
        serde_json::Value::Object(map) => {
            *map = redact_names(secrets, std::mem::take(map), |item| redact_json(secrets, item));
        }
        _ => {}
    }
}

#[cfg(all(feature = "secretscan", feature = "proto"))]
fn redact_schema(secrets: &crate::secretscan::Secrets, schema: &mut crate::surface::BodyFieldSchema) {
    use crate::surface::BodyFieldSchema;
    let BodyFieldSchema {
        field_type, required: _, min, max, exclusive_min, exclusive_max, multiple_of, pattern, enum_values, items, properties, read_only: _,
        example, format, min_length: _, max_length: _,
    } = schema;
    // names, bounds and patterns come from a server's description: page text
    let redact = |value: &mut String| secrets.redact_text(value);
    redact(field_type);
    [min, max, exclusive_min, exclusive_max, multiple_of, pattern].into_iter().flatten().for_each(redact);
    enum_values.iter_mut().for_each(redact);
    format.iter_mut().for_each(redact);
    if let Some(example) = example {
        redact_json(secrets, example);
    }
    if let Some(items) = items {
        redact_schema(secrets, items);
    }
    *properties = redact_names(secrets, std::mem::take(properties), |property| redact_schema(secrets, property));
}

/// The recovered protocol operations. A scan-time enricher adds more after redaction has run; that
/// path is outside this pass.
#[cfg(all(feature = "secretscan", feature = "proto"))]
fn redact_protocols(
    secrets: &crate::secretscan::Secrets,
    rest: &mut [crate::surface::RestOperation],
    graphql: &mut [crate::surface::GraphQlOperation],
    ws: &mut [crate::surface::WsEndpoint],
    soap: &mut [crate::surface::SoapOperation],
    grpc: &mut [crate::surface::GrpcWebEndpoint],
    asyncapi: &mut [crate::surface::AsyncApiChannel],
) {
    use crate::surface::{AsyncApiChannel, GraphQlArg, GraphQlOperation, GrpcWebEndpoint, RestOperation, RestParam, SoapOperation, WsEndpoint, WsMessage};
    let redact = |value: &mut String| secrets.redact(value);
    for operation in rest {
        let RestOperation {
            method, path, server, params, has_request_body: _, request_body_media_types, security, provenance,
            reachable: _, mutating: _, request_body_schema, answer_fields,
        } = operation;
        [method, path, server].into_iter().for_each(redact);
        for param in params {
            let RestParam { name, location, required: _ } = param;
            [name, location].into_iter().for_each(redact);
        }
        [request_body_media_types, security, provenance].into_iter().flatten().for_each(redact);
        if let Some(schema) = request_body_schema {
            redact_schema(secrets, schema);
        }
        *answer_fields = redact_names(secrets, std::mem::take(answer_fields), |ty| secrets.redact_text(ty));
    }
    for operation in graphql {
        let GraphQlOperation {
            name, op_type, endpoint, args, return_type, recovery, schema_existence: _, operation_reachable: _, mutating: _,
        } = operation;
        [name, op_type, endpoint, return_type, recovery].into_iter().for_each(redact);
        for arg in args {
            let GraphQlArg { name, type_name, required: _ } = arg;
            [name, type_name].into_iter().for_each(redact);
        }
    }
    for endpoint in ws {
        let WsEndpoint { url, discovery, subprotocol, messages } = endpoint;
        [url, discovery, subprotocol].into_iter().for_each(redact);
        for message in messages {
            let WsMessage { direction, frame_type, envelope, correlation_id } = message;
            [direction, frame_type, envelope, correlation_id].into_iter().for_each(redact);
        }
    }
    for operation in soap {
        let SoapOperation { name, soap_action, endpoint, binding_style, soap_version, provenance, reachable: _ } = operation;
        [name, soap_action, endpoint, binding_style, soap_version].into_iter().for_each(redact);
        provenance.iter_mut().for_each(redact);
    }
    for endpoint in grpc {
        let GrpcWebEndpoint { service, method, endpoint, content_subtype, schema_coverage, reachable: _, reflect_transport } = endpoint;
        [service, method, endpoint, content_subtype, schema_coverage, reflect_transport].into_iter().for_each(redact);
    }
    for channel in asyncapi {
        let AsyncApiChannel { name, address, protocol, action, binding_coverage, reachable: _ } = channel;
        [name, address, protocol, action, binding_coverage].into_iter().for_each(redact);
    }
}

/// A crawl report that [`AttackSurface::from_report`] can read: the report itself (its lists move
/// into the surface) or a reference to it (the fields the surface reads are copied).
pub trait SurfaceSource {
    /// The report, owned.
    fn into_report(self) -> CrawlReport;
}

impl SurfaceSource for CrawlReport {
    fn into_report(self) -> CrawlReport {
        self
    }
}

impl SurfaceSource for &CrawlReport {
    fn into_report(self) -> CrawlReport {
        self.clone_for_surface()
    }
}

impl AttackSurface {
    /// Withhold every location, label and text of the surface that holds a reported value or key
    /// text (SECRET-02). One matcher serves the whole pass. Every field is bound by an exhaustive
    /// pattern without `..`, so a field added to one of these types does not compile until it is
    /// decided here: redacted, or left with a stated reason (a fixed label, a number, a digest).
    #[cfg(feature = "secretscan")]
    pub fn redact_secret_locations(&mut self) {
        use crate::secretscan::{Secrets, WITHHELD_SEED};
        let secrets = Secrets::new(&self.secret_findings, self.secret_coverage.is_partial());
        let Self {
            seed,
            // fixed enum label
            stopped_reason: _,
            pages,
            forms,
            endpoints,
            discovered_endpoints,
            evo,
            // a fixed label of the run
            evo_fidelity: _,
            target_revision,
            #[cfg(feature = "proto")]
            rest_operations,
            secret_findings,
            // an enum
            secret_coverage: _,
            // a count
            secret_scanned_bodies: _,
            // a count
            secret_literal_scripts: _,
            secret_literal_incomplete: _,
            #[cfg(feature = "proto")]
            graphql_operations,
            #[cfg(feature = "proto")]
            ws_endpoints,
            #[cfg(feature = "proto")]
            soap_operations,
            #[cfg(feature = "proto")]
            grpcweb_endpoints,
            #[cfg(feature = "proto")]
            asyncapi_channels,
            #[cfg(feature = "proto")]
            declared_invariants,
            #[cfg(feature = "multistep")]
            declared_flows,
        } = self;
        let redact = |value: &mut String| secrets.redact(value);
        if secrets.sensitive(seed) {
            *seed = WITHHELD_SEED.to_owned();
        }
        for page in pages {
            let PageEntry { url, status: _, auth_state: _ } = page; // a number; a fixed label
            redact(url);
        }
        let mut form_pages = FormPages::new();
        for form in forms.iter_mut().chain(&mut evo.discovered_forms) {
            redact_form(&secrets, form, &mut form_pages);
        }
        for endpoint in endpoints {
            let Endpoint { template, params } = endpoint;
            redact(template);
            params.iter_mut().for_each(redact);
        }
        for endpoint in discovered_endpoints.iter_mut().chain(&mut evo.discovered_endpoints) {
            let DiscoveredEndpoint { url, method, source } = endpoint;
            // the method comes from `data-method` or the first argument of `open`
            [url, method, source].into_iter().for_each(redact);
        }
        let crate::revision::TargetRevision {
            // 64-bit digests, not page text
            revision_id: _,
            asset_fingerprints,
            schema_fingerprint: _,
            build_headers,
            // operator input
            deployment_id: _,
            first_seen: _,
            last_confirmed: _,
        } = target_revision;
        asset_fingerprints.iter_mut().for_each(redact);
        build_headers.retain(|key, value| !secrets.sensitive(key) && !secrets.sensitive(value));
        let EvoProvenance {
            discovered_forms: _,
            discovered_endpoints: _,
            reveal_edges,
            execution_xss,
            taint_flows,
            dom_capabilities,
            #[cfg(feature = "discover")]
            api,
        } = evo;
        #[cfg(feature = "discover")]
        api.redact(&redact, &|name| secrets.redact_text(name));
        for edge in reveal_edges {
            let RevealEdge { trigger, revealed } = edge;
            redact(trigger);
            revealed.iter_mut().for_each(redact);
        }
        for execution in execution_xss {
            let ExecutionXssRecord { url, detail } = execution;
            redact(url);
            detail.iter_mut().for_each(redact);
        }
        for flow in taint_flows {
            let TaintFlowRecord { url, source, sink, confidence: _ } = flow;
            [url, source, sink].into_iter().for_each(redact);
        }
        for capability in dom_capabilities {
            // the sidecar fills all three from a page object
            let DomCapabilityRow { family, status, reason } = capability;
            [family, status, reason].into_iter().for_each(redact);
        }
        #[cfg(feature = "proto")]
        {
            redact_protocols(
                &secrets,
                rest_operations,
                graphql_operations,
                ws_endpoints,
                soap_operations,
                grpcweb_endpoints,
                asyncapi_channels,
            );
            for invariant in declared_invariants {
                let crate::surface::DeclaredInvariant { method, path, server, field, kind: _, source: _, constraint } = invariant;
                [method, path, server, field].into_iter().for_each(redact);
                redact_json(&secrets, constraint);
            }
        }
        #[cfg(feature = "multistep")]
        for flow in declared_flows {
            use crate::surface::{DeclaredFlow, FlowVariant, Step, WitnessSpec};
            let DeclaredFlow { id, source: _, steps, variants } = flow;
            redact(id);
            for step in steps {
                let Step { id, order: _, method, url, field, body, privileged: _, prerequisites, auth_transition: _, witness } = step;
                [id, method, url, field].into_iter().chain(body).for_each(redact);
                prerequisites.iter_mut().for_each(redact);
                if let Some(WitnessSpec { readback_url, sink_class }) = witness {
                    redact(readback_url);
                    sink_class.iter_mut().for_each(redact);
                }
            }
            for variant in variants {
                let FlowVariant { id, steps } = variant;
                redact(id);
                steps.iter_mut().for_each(redact);
            }
        }
        // a finding keeps each exact location unless that holds another finding's value or key text
        // (or, on a partial surface, a run that could be a dropped one); the primary location and
        // every secondary one are judged on their own
        for finding in secret_findings {
            let withheld: Vec<bool> = finding.locations.iter().map(|location| secrets.location(finding, &location.url)).collect();
            if secrets.finding(finding) {
                finding.url = crate::secretscan::REDACTED_LOCATION.to_owned();
            }
            for (location, withheld) in finding.locations.iter_mut().zip(withheld) {
                if withheld {
                    location.url = crate::secretscan::REDACTED_LOCATION.to_owned();
                }
            }
        }
    }

    /// Build the attack surface from a completed crawl report.
    ///
    /// Pages come from the fetched set; forms are carried through verbatim; the endpoint inventory
    /// observes every fetched page URL plus every form action so both navigated URLs and form
    /// targets are normalized and deduplicated (EXTRACT-03).
    ///
    /// Given the report by value, the lists move into the surface; given a reference, the fields
    /// the surface reads are copied first. A crawl that ends in a report of millions of entries
    /// must pass it by value (`from_report(report)`), or the entries are held twice.
    pub fn from_report(report: impl SurfaceSource) -> Self {
        let report = report.into_report();
        let mut inv = SurfaceInventory::new();

        let mut pages = Vec::with_capacity(report.fetched.len());
        for p in report.fetched {
            if let Ok(u) = Url::parse(&p.url) {
                inv.observe(&u);
            }
            pages.push(PageEntry {
                url: p.url,
                status: p.status,
                auth_state: p.auth_state,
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

        #[allow(unused_mut)]
        let mut surface = AttackSurface {
            seed: report.seed,
            stopped_reason: report.stopped_reason,
            pages,
            forms: report.forms,
            endpoints: inv.into_endpoints(),
            discovered_endpoints: report.discovered_endpoints,
            // Additive evo provenance carried through verbatim (EVO-08a); the pre-P17 fields above
            // are untouched, so detect consumes the surface byte-for-byte unchanged.
            evo_fidelity: EvoRunFidelity::for_surface(&report.evo),
            evo: report.evo,
            // The seed-pinned target revision (REVISION-02).
            target_revision: report.target_revision,
            #[cfg(feature = "proto")]
            rest_operations: {
                // v15.0 DISCOVER-10 (P85): the crawl-path discovery loop folds discovered ops onto
                // the report; carry them into the detect-engine surface. Proto-only (no discover)
                // output stays byte-identical (still empty).
                #[cfg(feature = "discover")]
                {
                    report.rest_operations
                }
                #[cfg(not(feature = "discover"))]
                {
                    Vec::new()
                }
            },
            #[cfg(feature = "proto")]
            graphql_operations: {
                // the fields the crawl's undocumented discovery confirmed
                #[cfg(feature = "discover")]
                {
                    report.graphql_operations
                }
                #[cfg(not(feature = "discover"))]
                {
                    Vec::new()
                }
            },
            #[cfg(feature = "proto")]
            ws_endpoints: report.ws_endpoints,
            #[cfg(feature = "proto")]
            soap_operations: Vec::new(),
            #[cfg(feature = "proto")]
            grpcweb_endpoints: Vec::new(),
            #[cfg(feature = "proto")]
            asyncapi_channels: Vec::new(),
            #[cfg(feature = "proto")]
            declared_invariants: Vec::new(),
            #[cfg(feature = "multistep")]
            declared_flows: Vec::new(),
            #[cfg(feature = "secretscan")]
            secret_findings: report.secret_findings,
            #[cfg(feature = "secretscan")]
            secret_coverage: report.secret_coverage,
            #[cfg(feature = "secretscan")]
            secret_scanned_bodies: report.secret_scanned_bodies,
            #[cfg(feature = "secretscan")]
            secret_literal_scripts: report.secret_literal_scripts,
            #[cfg(feature = "secretscan")]
            secret_literal_incomplete: report.secret_literal_incomplete,
        };
        #[cfg(feature = "secretscan")]
        surface.redact_secret_locations();
        surface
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
        #[cfg(feature = "discover")]
        let meta = {
            let mut meta = meta;
            if self.evo.api.truncated {
                meta["api_truncated"] = true.into();
            }
            meta
        };
        #[cfg(feature = "secretscan")]
        let meta = {
            let mut meta = meta;
            if !self.secret_coverage.is_complete() {
                meta["secret_coverage"] = serde_json::to_value(self.secret_coverage)?;
            }
            if self.secret_scanned_bodies != 0 {
                meta["secret_scanned_bodies"] = self.secret_scanned_bodies.into();
            }
            if self.secret_literal_scripts != 0 {
                meta["secret_literal_scripts"] = self.secret_literal_scripts.into();
            }
            if self.secret_literal_incomplete {
                meta["secret_literal_incomplete"] = true.into();
            }
            meta
        };
        writeln!(w, "{}", serde_json::to_string(&meta)?)?;

        for p in &self.pages {
            let mut v = serde_json::to_value(p)?;
            tag(&mut v, "page");
            writeln!(w, "{}", serde_json::to_string(&v)?)?;
        }
        for i in 0..self.forms.len() {
            // the address of the page only with the first form of a run; no `action` that is the page
            let mut v = crate::surface::page_forms::entry_value(&self.forms, i);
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
        #[cfg(feature = "secretscan")]
        for finding in &self.secret_findings {
            let mut v = serde_json::to_value(finding)?;
            tag(&mut v, "secret_finding");
            writeln!(w, "{}", serde_json::to_string(&v)?)?;
        }
        // the API operations that `crawl --evo` learned: names and types, one record each
        #[cfg(feature = "discover")]
        for (key, operation) in &self.evo.api.operations {
            let mut v = serde_json::to_value(operation)?;
            if let Some(record) = v.as_object_mut() {
                for (name, value) in [("origin", &key.origin), ("path", &key.path), ("method", &key.method)] {
                    record.insert(name.to_string(), value.clone().into());
                }
            }
            tag(&mut v, "api_operation");
            writeln!(w, "{}", serde_json::to_string(&v)?)?;
        }
        // v4 DOM-taint (OUT-07): each confirmed source→sink flow surfaces as a distinct
        // `xss: taint` record (black-box marker/substring, tiered Firm/Tentative). Empty on the
        // default no-browser path ⇒ zero lines, so evo-off NDJSON stays byte-identical.
        for t in &self.evo.taint_flows {
            let mut v = serde_json::to_value(t)?;
            tag(&mut v, TaintFlowRecord::KIND);
            writeln!(w, "{}", serde_json::to_string(&v)?)?;
        }
        // v20.0 two-axis §9.3 CAPABILITY axis (OUT-22): each DOM capability-coverage row surfaces as a
        // distinct `dom: capability` record (family × honest status + reason), the complement of the
        // `xss: taint` fidelity records above. Empty on the default no-browser path ⇒ zero lines, so
        // default NDJSON stays byte-identical (the documented §9.3 divergence, see `DomCapabilityRow`).
        for c in &self.evo.dom_capabilities {
            let mut v = serde_json::to_value(c)?;
            tag(&mut v, DomCapabilityRow::KIND);
            writeln!(w, "{}", serde_json::to_string(&v)?)?;
        }
        // v6 recovered protocol surface (P38, OUT-09): one record per recovered REST/GraphQL
        // operation + WS endpoint. All `proto`-gated + empty by default ⇒ default NDJSON unchanged.
        #[cfg(feature = "proto")]
        {
            for op in &self.rest_operations {
                let mut v = serde_json::to_value(op)?;
                tag(&mut v, "rest_operation");
                writeln!(w, "{}", serde_json::to_string(&v)?)?;
            }
            for op in &self.graphql_operations {
                let mut v = serde_json::to_value(op)?;
                tag(&mut v, "graphql_operation");
                writeln!(w, "{}", serde_json::to_string(&v)?)?;
            }
            for we in &self.ws_endpoints {
                let mut v = serde_json::to_value(we)?;
                tag(&mut v, "ws_endpoint");
                writeln!(w, "{}", serde_json::to_string(&v)?)?;
            }
            for op in &self.soap_operations {
                let mut v = serde_json::to_value(op)?;
                tag(&mut v, "soap_operation");
                writeln!(w, "{}", serde_json::to_string(&v)?)?;
            }
            for ep in &self.grpcweb_endpoints {
                let mut v = serde_json::to_value(ep)?;
                tag(&mut v, "grpcweb_endpoint");
                writeln!(w, "{}", serde_json::to_string(&v)?)?;
            }
            for ch in &self.asyncapi_channels {
                let mut v = serde_json::to_value(ch)?;
                tag(&mut v, "asyncapi_channel");
                writeln!(w, "{}", serde_json::to_string(&v)?)?;
            }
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

        if let Some(fid) = &self.evo_fidelity {
            let xss_note = if fid.xss == SignalFidelity::Execution {
                "xss EXECUTION-confirmed (Tier-5 sidecar)"
            } else {
                "xss structural — not execution"
            };
            s.push_str(&format!(
                "  evo fidelity: submission={:?} state={:?} surface={:?} xss={:?} \
                 (black-box proxy signals; submission inferred, {xss_note})\n",
                fid.submission, fid.state, fid.surface, fid.xss,
            ));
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
            target_revision: Default::default(),
            #[cfg(feature = "proto")]
            rest_operations: Vec::new(),
            #[cfg(feature = "proto")]
            graphql_operations: Vec::new(),
            #[cfg(feature = "proto")]
            ws_endpoints: Vec::new(),
            #[cfg(feature = "proto")]
            soap_operations: Vec::new(),
            #[cfg(feature = "proto")]
            grpcweb_endpoints: Vec::new(),
            #[cfg(feature = "proto")]
            asyncapi_channels: Vec::new(),
            #[cfg(feature = "proto")]
            declared_invariants: Vec::new(),
            #[cfg(feature = "multistep")]
            declared_flows: Vec::new(),
            #[cfg(feature = "secretscan")]
            secret_findings: Vec::new(),
            #[cfg(feature = "secretscan")]
            secret_coverage: Default::default(),
            #[cfg(feature = "secretscan")]
            secret_scanned_bodies: 0,
            #[cfg(feature = "secretscan")]
            secret_literal_scripts: 0,
            #[cfg(feature = "secretscan")]
            secret_literal_incomplete: false,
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
                    enctype: None,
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
            evo_fidelity: None,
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
        assert!(
            !json.contains("\"evo\""),
            "empty evo must be skipped: {json}"
        );
    }

    #[test]
    fn populated_evo_round_trips() {
        let mut s = sample();
        s.evo = EvoProvenance {
            #[cfg(feature = "discover")]
            api: Default::default(),
            discovered_forms: vec![PageForm {
                url: "http://ex.com/step2".into(),
                form: Form {
                    method: "POST".into(),
                    action: "http://ex.com/step2".into(),
                    inputs: vec![],
                    enctype: None,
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
            execution_xss: Vec::new(),
            taint_flows: vec![TaintFlowRecord {
                url: "http://ex.com/render".into(),
                source: "location".into(),
                sink: "innerHTML".into(),
                confidence: Confidence::Tentative,
            }],
            dom_capabilities: Vec::new(),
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
    fn ndjson_renders_taint_flows_as_distinct_xss_taint_records() {
        // OUT-07: a DOM-taint flow on the surface surfaces as a distinct `xss: taint` NDJSON record
        // (source→sink + tier), and the same fields appear in the flattened JSON under `evo`.
        let mut s = sample();
        s.evo = EvoProvenance {
            taint_flows: vec![TaintFlowRecord {
                url: "http://ex.com/render".into(),
                source: "location".into(),
                sink: "innerHTML".into(),
                confidence: Confidence::Firm,
            }],
            ..Default::default()
        };
        let mut buf = Vec::new();
        s.write_ndjson(&mut buf).unwrap();
        let text = String::from_utf8(buf).unwrap();
        let taint_line = text
            .lines()
            .find(|l| l.contains("xss: taint"))
            .expect("an xss: taint NDJSON record");
        let v: serde_json::Value = serde_json::from_str(taint_line).unwrap();
        assert_eq!(v["kind"], TaintFlowRecord::KIND);
        assert_eq!(v["source"], "location");
        assert_eq!(v["sink"], "innerHTML");
        assert_eq!(v["confidence"], "firm");

        // JSON: the flow is carried under the flattened evo block (source→sink + tier).
        let json = s.to_json_pretty().unwrap();
        assert!(json.contains("\"taint_flows\""));
        assert!(json.contains("\"innerHTML\""));
    }

    #[test]
    fn ndjson_and_json_render_dom_capability_axis_honestly() {
        // OUT-22 two-axis §9.3: the DOM CAPABILITY axis (family × honest status + reason) renders as a
        // distinct `dom: capability` NDJSON record and under the flattened JSON `evo` block, alongside
        // the `xss: taint` FIDELITY axis — the two axes co-present. `NotObserved` is rendered WITH a
        // reason and is NEVER `not_present` (anti-status honesty; no enum variant).
        let mut s = sample();
        s.evo = EvoProvenance {
            taint_flows: vec![TaintFlowRecord {
                url: "http://ex.com/render".into(),
                source: "location".into(),
                sink: "innerHTML".into(),
                confidence: Confidence::Tentative,
            }],
            dom_capabilities: vec![
                DomCapabilityRow {
                    family: "shadow-dom".into(),
                    status: "NotObserved".into(),
                    reason: "closed shadow-root introspection is opaque".into(),
                },
                DomCapabilityRow {
                    family: "settle".into(),
                    status: "Degraded".into(),
                    reason: "hard settle cap reached before quiescence".into(),
                },
            ],
            ..Default::default()
        };
        let mut buf = Vec::new();
        s.write_ndjson(&mut buf).unwrap();
        let text = String::from_utf8(buf).unwrap();
        // CAPABILITY axis: one `dom: capability` record per row, tagged + honest.
        let cap_lines: Vec<&str> = text
            .lines()
            .filter(|l| l.contains("dom: capability"))
            .collect();
        assert_eq!(cap_lines.len(), 2, "one record per DOM capability row: {cap_lines:?}");
        let shadow: serde_json::Value = serde_json::from_str(
            cap_lines.iter().find(|l| l.contains("shadow-dom")).unwrap(),
        )
        .unwrap();
        assert_eq!(shadow["kind"], DomCapabilityRow::KIND);
        assert_eq!(shadow["family"], "shadow-dom");
        assert_eq!(shadow["status"], "NotObserved");
        assert!(shadow["reason"].as_str().unwrap().contains("opaque"));
        // FIDELITY axis is ALSO present (two-axis co-presence).
        assert!(text.lines().any(|l| l.contains("xss: taint")), "fidelity axis co-present");
        // Honesty floor: the CAPABILITY axis never reads `not_present` (no enum variant by design).
        assert!(!text.to_lowercase().contains("not_present"), "NotObserved != NotPresent");

        // JSON: both axes ride the flattened evo block.
        let json = s.to_json_pretty().unwrap();
        assert!(json.contains("\"dom_capabilities\""), "capability axis in JSON");
        assert!(json.contains("\"taint_flows\""), "fidelity axis in JSON");
        assert!(!json.to_lowercase().contains("not_present"));
    }

    #[test]
    fn empty_dom_capabilities_are_skip_omitted_default_byte_identical() {
        // OUT-22 / BUILD-37: the DEFAULT no-browser path produces no capability rows ⇒ the skip-if-empty
        // carrier is omitted from JSON AND NDJSON ⇒ default output byte-identical (the §9.3 divergence
        // is exactly what keeps default byte-stable).
        let s = sample(); // no evo ⇒ empty dom_capabilities
        let json = s.to_json_pretty().unwrap();
        assert!(!json.contains("dom_capabilities"), "empty capability carrier must be omitted");
        let mut buf = Vec::new();
        s.write_ndjson(&mut buf).unwrap();
        let text = String::from_utf8(buf).unwrap();
        assert!(!text.contains("dom: capability"), "no capability NDJSON records when empty");
    }

    #[test]
    fn summary_reports_counts() {
        let s = sample();
        let out = s.summary();
        assert!(out.contains("pages:      2"));
        assert!(out.contains("forms:      1 (2 inputs)"));
        assert!(out.contains("endpoints:  1 (1 params)"));
    }

    #[test]
    fn evo_run_fidelity_default_path_is_structural() {
        // A default-path evo surface (some provenance, NO execution_xss) labels xss as structural.
        let evo = EvoProvenance {
            discovered_endpoints: vec![DiscoveredEndpoint {
                url: "http://ex.com/deep".into(),
                method: "GET".into(),
                source: "evo:reveal".into(),
            }],
            ..Default::default()
        };
        let fid = EvoRunFidelity::for_surface(&evo).expect("evo surface has fidelity");
        assert_eq!(fid.xss, SignalFidelity::Structural);
    }

    #[test]
    fn evo_run_fidelity_promotes_to_execution_with_sidecar_xss() {
        // A non-empty execution_xss (sidecar-confirmed) promotes the run-level xss tier to execution.
        let evo = EvoProvenance {
            execution_xss: vec![ExecutionXssRecord {
                url: "http://ex.com/render".into(),
                detail: vec!["sentinel:pwned".into()],
            }],
            ..Default::default()
        };
        let fid = EvoRunFidelity::for_surface(&evo).expect("evo surface has fidelity");
        assert_eq!(fid.xss, SignalFidelity::Execution);
    }

    #[test]
    fn finding_fidelity_xss_execution_only_on_confirmed_page() {
        // The sidecar confirmed execution on /render but not /reflect; both are evo-discovered forms.
        let evo = EvoProvenance {
            discovered_forms: vec![
                PageForm {
                    url: "http://ex.com/render".into(),
                    form: Form {
                        method: "POST".into(),
                        action: "http://ex.com/render".into(),
                        inputs: vec![],
                        enctype: None,
                    },
                },
                PageForm {
                    url: "http://ex.com/reflect".into(),
                    form: Form {
                        method: "POST".into(),
                        action: "http://ex.com/reflect".into(),
                        inputs: vec![],
                        enctype: None,
                    },
                },
            ],
            execution_xss: vec![ExecutionXssRecord {
                url: "http://ex.com/render".into(),
                detail: vec!["sentinel:pwned".into()],
            }],
            ..Default::default()
        };
        let confirmed = FindingFidelity::derive("xss", "/render", "http://ex.com/render", &evo);
        assert_eq!(confirmed.confirmation, SignalFidelity::Execution);
        assert!(confirmed.evo_derived);
        // A reflected-only page (no execution confirmation) stays structural even though evo-derived.
        let structural = FindingFidelity::derive("xss", "/reflect", "http://ex.com/reflect", &evo);
        assert_eq!(structural.confirmation, SignalFidelity::Structural);
        // IDOR is unaffected (observed).
        let idor = FindingFidelity::derive("idor", "/render", "http://ex.com/render", &evo);
        assert_eq!(idor.confirmation, SignalFidelity::Observed);
    }
}
