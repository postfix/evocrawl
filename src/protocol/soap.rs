//! SOAP/WSDL adapter (SOAP-01, SOAP-02, SEC-11) — v10.0 P61.
//!
//! SOAP is plain XML-over-HTTP/1.1 POST — the most black-box-reachable of the v10 families. This
//! adapter recovers operations from a fetched WSDL 1.1/2.0 document (`import_wsdl`) and from
//! description-free observed surface signals (`recover_from_surface`), fetches the WSDL through the
//! gated harness read door (`enrich_surface` → `Harness::observe`, [RT:wsdl-fetch]), synthesizes a
//! SOAP 1.1/1.2 envelope (`synthesize`), and exercises it through the shared gated POST-body door
//! (`exercise` → `Harness::inject_proto`, [RT:door]).
//!
//! **Send monopoly (§9.2):** recovery, WSDL parsing, and envelope synthesis are PURE (no I/O); the
//! ONLY place a byte leaves the process is a call to `Harness::observe` (read the WSDL) or
//! `Harness::inject_proto` (execute a synthesized envelope). This file constructs no HTTP client and
//! reaches no `reqwest` token on a live line. Enforced by the `src/protocol/**` source-scan in
//! `tests/sec_regression.rs`; the `#[cfg(feature = "test-bypass")]` [`_bypass_direct_send`] control
//! makes that scan FIRE on a deliberate bypass.
//!
//! **Parse safety (SEC-11, CWE-611/776):** the WSDL/SOAP XML parse is **XXE-safe by construction**.
//! `quick-xml` is a non-validating pull parser that NEVER resolves external/general entities or
//! processes DTDs — a `<!ENTITY … SYSTEM "file:///…">` declaration arrives as an inert
//! [`quick_xml::events::Event::DocType`] and a `&xxe;` reference as an unexpanded
//! [`quick_xml::events::Event::GeneralRef`]; the parser opens no file and makes no network call, so a
//! hostile WSDL cannot read a local file, SSRF the scanner, or OOM it via a billion-laughs entity
//! bomb. Parsing is additionally bounded ([`MAX_WSDL_ELEMENTS`]) and the fetched body is capped by
//! the harness's `MAX_INJECTION_BODY_BYTES` (10 MiB). Malformed XML stops the scan and returns what
//! was recovered so far — never a panic.

use std::collections::{BTreeMap, BTreeSet};

use quick_xml::events::Event;
use quick_xml::reader::Reader;

use super::capability::{AdapterCapability, CapabilityStatus};
use super::{
    DiscoveryPolicy, ExecutableMessage, ProtocolAdapter, ProtocolObservation,
    RecoveredOperation,
};
use crate::detect::harness::Harness;
use crate::report::AttackSurface;
use crate::surface::{DiscoveredEndpoint, SoapOperation};

/// Upper bound on WSDL elements parsed — a hostile document cannot drive unbounded work even within
/// the 10 MiB body cap. Real WSDLs are far smaller.
const MAX_WSDL_ELEMENTS: usize = 100_000;

/// The SOAP/WSDL protocol adapter.
#[derive(Debug, Default)]
pub struct SoapAdapter;

impl SoapAdapter {
    /// The adapter identity used across the capability table + operation provenance.
    pub const CAPABILITY_ID: &'static str = "soap";

    /// Construct the adapter.
    pub fn new() -> Self {
        Self
    }

    /// Parse a fetched WSDL 1.1/2.0 document into recovered SOAP operations (SOAP-01). XXE-safe by
    /// construction (see the module docs): entities/DTDs are never resolved. Namespace-agnostic (keys
    /// on element *local* names) so both the `wsdl:`/`soap:` (1.1) and WSDL-2.0 `interface`/`endpoint`
    /// shapes recover. Every recovered op is `reachable: false` (§9.1/H3 — recovery is not
    /// reachability; only a live `exercise` confirms it). Deterministic (ops sorted by name).
    pub fn import_wsdl(wsdl: &str) -> Vec<SoapOperation> {
        let version = if wsdl.contains("soap12")
            || wsdl.contains("2003/05/soap-envelope")
            || wsdl.contains("application/soap+xml")
        {
            "1.2"
        } else {
            "1.1"
        };

        let mut reader = Reader::from_str(wsdl);
        // XXE-safe: quick-xml never resolves entities/DTDs; we additionally ignore DocType/GeneralRef.
        let mut op_names: BTreeSet<String> = BTreeSet::new();
        let mut action_by_name: BTreeMap<String, String> = BTreeMap::new();
        let mut endpoint = String::new();
        let mut style = String::new();
        let mut cur_op: Option<String> = None;
        let mut count = 0usize;

        loop {
            match reader.read_event() {
                Ok(Event::Eof) => break,
                Ok(Event::Start(e)) | Ok(Event::Empty(e)) => {
                    count += 1;
                    if count > MAX_WSDL_ELEMENTS {
                        break;
                    }
                    let local = local_name(e.name().as_ref());
                    match local.as_str() {
                        "operation" => {
                            if let Some(name) = attr_value(&e, "name") {
                                // portType / interface / binding operation: names + current binding op.
                                op_names.insert(name.clone());
                                cur_op = Some(name);
                            }
                            // soap:operation (no `name`, carries `soapAction`) — attach to current op.
                            if let Some(action) = attr_value(&e, "soapAction")
                                && let Some(op) = &cur_op
                            {
                                action_by_name.insert(op.clone(), action);
                            }
                        }
                        "binding" => {
                            if let Some(s) = attr_value(&e, "style") {
                                style = s;
                            }
                        }
                        // soap:address location="…" (1.1) / wsdl2 endpoint address="…"
                        "address" => {
                            if let Some(loc) = attr_value(&e, "location")
                                && endpoint.is_empty()
                            {
                                endpoint = loc;
                            }
                        }
                        "endpoint" => {
                            if let Some(addr) = attr_value(&e, "address")
                                && endpoint.is_empty()
                            {
                                endpoint = addr;
                            }
                        }
                        _ => {}
                    }
                }
                Ok(Event::End(e)) => {
                    if local_name(e.name().as_ref()) == "operation" {
                        cur_op = None;
                    }
                }
                // Text / CData / Comment / Decl / PI / DocType / GeneralRef: ignored — the DocType and
                // GeneralRef arms are the XXE-safety guarantee (declarations + entity refs are inert).
                Ok(_) => {}
                // Malformed XML: stop, keep what was recovered. Never a panic on hostile input.
                Err(_) => break,
            }
        }

        op_names
            .into_iter()
            .map(|name| {
                let soap_action = action_by_name.get(&name).cloned().unwrap_or_default();
                SoapOperation {
                    name,
                    soap_action,
                    endpoint: endpoint.clone(),
                    binding_style: style.clone(),
                    soap_version: version.to_string(),
                    provenance: vec!["wsdl".to_string()],
                    reachable: false,
                }
            })
            .collect()
    }

    /// Description-free recovery from observed surface signals (SOAP-01): any observed URL that looks
    /// like a SOAP/WSDL surface (`?wsdl`, `.asmx`, `.svc`, `.wsdl`) becomes a `DiscoveryOnly`
    /// endpoint-level op (`reachable: false`, no operation names — the WSDL was not parsed). Mirrors
    /// `openapi::recover_from_surface`. Deterministic (deduped by endpoint).
    pub fn recover_from_surface(surface: &AttackSurface) -> Vec<SoapOperation> {
        let mut out: Vec<SoapOperation> = Vec::new();
        let mut seen: BTreeSet<String> = BTreeSet::new();
        for url in surface
            .pages
            .iter()
            .map(|p| p.url.as_str())
            .chain(surface.discovered_endpoints.iter().map(|d| d.url.as_str()))
        {
            if !is_soap_surface(url) {
                continue;
            }
            let endpoint = strip_wsdl_query(url);
            if !seen.insert(endpoint.clone()) {
                continue;
            }
            out.push(SoapOperation {
                name: String::new(),
                soap_action: String::new(),
                endpoint,
                binding_style: String::new(),
                soap_version: "1.1".to_string(),
                provenance: vec!["observed".to_string()],
                reachable: false,
            });
        }
        out
    }

    /// Candidate WSDL URLs to fetch: observed `?wsdl`/`.wsdl`/`.asmx`/`.svc` URLs on the surface.
    fn wsdl_candidates(surface: &AttackSurface) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        let mut seen: BTreeSet<String> = BTreeSet::new();
        for url in surface
            .pages
            .iter()
            .map(|p| p.url.as_str())
            .chain(surface.discovered_endpoints.iter().map(|d| d.url.as_str()))
        {
            if is_soap_surface(url) && seen.insert(url.to_string()) {
                out.push(url.to_string());
            }
        }
        out
    }

    /// Synthesize a SOAP 1.1/1.2 request envelope for a recovered operation (SOAP-02). Returns the
    /// executable message; the concrete content-type + `SOAPAction` are derived by [`Self::exercise`]
    /// from the operation's version. Read-only body: a bare operation element (no mutating args).
    pub fn synthesize(op: &SoapOperation) -> ExecutableMessage {
        let body = if op.soap_version == "1.2" {
            format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
<soap:Envelope xmlns:soap=\"http://www.w3.org/2003/05/soap-envelope\">\
<soap:Body><{name}/></soap:Body></soap:Envelope>",
                name = op.name
            )
        } else {
            format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
<soap:Envelope xmlns:soap=\"http://schemas.xmlsoap.org/soap/envelope/\">\
<soap:Body><{name}/></soap:Body></soap:Envelope>",
                name = op.name
            )
        };
        ExecutableMessage {
            adapter: Self::CAPABILITY_ID.to_string(),
            endpoint: op.endpoint.clone(),
            method: "POST".to_string(),
            body: Some(body),
        }
    }

    /// Exercise a recovered SOAP operation (SOAP-02): synthesize the envelope and send it through the
    /// shared gated POST-body door [`Harness::inject_proto`] (destructive-gated by default —
    /// [FLAG:soap-readsafe]: a SOAP POST requires `allow_destructive`). SOAP 1.1 uses `text/xml` + a
    /// `SOAPAction` header; SOAP 1.2 uses `application/soap+xml` with the action folded into the
    /// content-type. A gate-denied / failed send yields an EMPTY vec — neutral, no fabricated
    /// observation, never a panic. NO byte leaves here; the concrete send + gate chain live in the
    /// harness.
    pub async fn exercise(op: &SoapOperation, harness: &Harness) -> Vec<ProtocolObservation> {
        if op.endpoint.is_empty() || op.name.is_empty() {
            return Vec::new();
        }
        let msg = Self::synthesize(op);
        let Some(body) = msg.body.as_deref() else {
            return Vec::new();
        };
        let (content_type, headers): (String, Vec<(String, String)>) = if op.soap_version == "1.2" {
            let ct = if op.soap_action.is_empty() {
                "application/soap+xml; charset=utf-8".to_string()
            } else {
                format!(
                    "application/soap+xml; charset=utf-8; action=\"{}\"",
                    op.soap_action
                )
            };
            (ct, Vec::new())
        } else {
            let mut h = Vec::new();
            // SOAP 1.1 requires a SOAPAction header (may be an empty quoted string).
            h.push((
                "SOAPAction".to_string(),
                format!("\"{}\"", op.soap_action),
            ));
            ("text/xml; charset=utf-8".to_string(), h)
        };
        match harness
            .inject_proto(harness.owner(), &op.endpoint, &content_type, &headers, body)
            .await
        {
            Ok(res) => vec![ProtocolObservation {
                endpoint: op.endpoint.clone(),
                status: res.status,
                body: res.body,
            }],
            Err(_) => Vec::new(),
        }
    }

    /// Classify a SOAP response (SOAP-02 `normalize`): `"fault"` for an HTTP 500 carrying a
    /// `<…:Fault>` element, `"success"` for a 2xx, `"other"` otherwise. Pure.
    pub fn classify_response(status: u16, body: &str) -> &'static str {
        let has_fault = body.contains("Fault>") || body.contains(":Fault");
        if status == 500 && has_fault {
            "fault"
        } else if (200..300).contains(&status) {
            "success"
        } else {
            "other"
        }
    }

    /// Pre-scan surface enrichment (SOAP-01 integration, [RT:wsdl-fetch]): fetch the operator-supplied
    /// WSDL (if any) + any observed `?wsdl`-style URLs (when `allow_active_probe`) through the gated
    /// [`Harness::observe`] read door, parse each XXE-safely, merge with description-free recovery,
    /// fold each SOAP endpoint into `discovered_endpoints` (surface visibility — recovered ops are
    /// POST-body execute targets, NOT GET injection loci, [RT:detect-fold]), and record the typed
    /// operations on `surface.soap_operations`. Recovery only: nothing is executed here (SOAP POSTs
    /// are destructive-gated).
    pub async fn enrich_surface(
        surface: &mut AttackSurface,
        wsdl_url: Option<&str>,
        harness: &Harness,
        allow_active_probe: bool,
    ) {
        let mut ops: Vec<SoapOperation> = Vec::new();

        let mut fetch_urls: Vec<String> = Vec::new();
        if let Some(u) = wsdl_url {
            fetch_urls.push(u.to_string());
        }
        if allow_active_probe {
            for u in Self::wsdl_candidates(surface) {
                if !fetch_urls.contains(&u) {
                    fetch_urls.push(u);
                }
            }
        }

        for url in &fetch_urls {
            let parsed = match harness.observe(url).await {
                Ok(res) if looks_like_wsdl(&res.body) => {
                    ops.extend(Self::import_wsdl(&res.body));
                    true
                }
                _ => false,
            };
            // Operator-facing honesty (v10 close, Info-2): an EXPLICIT `--soap-wsdl` that fails
            // to fetch/parse gets a warning — otherwise indistinguishable from "doc had no ops".
            if !parsed && wsdl_url == Some(url.as_str()) {
                tracing::warn!(
                    "--soap-wsdl {url}: not recovered (off-scope, fetch failed, or not a WSDL doc)"
                );
            }
        }

        // Merge description-free surface recovery (endpoint-only DiscoveryOnly ops), deduped by
        // (name, endpoint) so a parsed op is never shadowed by a bare endpoint recovery.
        let mut seen: BTreeSet<(String, String)> = ops
            .iter()
            .map(|o| (o.name.clone(), o.endpoint.clone()))
            .collect();
        for o in Self::recover_from_surface(surface) {
            if seen.insert((o.name.clone(), o.endpoint.clone())) {
                ops.push(o);
            }
        }

        // Fold each distinct SOAP endpoint into discovered_endpoints for surface visibility (POST;
        // NOT a GET injection candidate — the candidate extractor has no XML-body locus, [RT:detect-fold]).
        let mut endpoints: BTreeSet<String> = BTreeSet::new();
        for op in &ops {
            if !op.endpoint.is_empty() {
                endpoints.insert(op.endpoint.clone());
            }
        }
        for ep in endpoints {
            if !surface
                .discovered_endpoints
                .iter()
                .any(|d| d.url == ep && d.method == "POST")
            {
                surface.discovered_endpoints.push(DiscoveredEndpoint {
                    url: ep,
                    method: "POST".to_string(),
                    source: "soap:wsdl".to_string(),
                });
            }
        }

        ops.sort_by(|a, b| a.endpoint.cmp(&b.endpoint).then(a.name.cmp(&b.name)));
        surface.soap_operations = ops;
    }
}

impl ProtocolAdapter for SoapAdapter {
    fn capability_id(&self) -> &str {
        Self::CAPABILITY_ID
    }

    fn report_capability(&self) -> Vec<AdapterCapability> {
        // §9.3 honest report — all rows present, never omitted. No WSDL reachable on a given run ⇒
        // `surface.soap_operations` is simply empty (nothing claimed reachable); these rows declare
        // what the adapter CAN do (mirrors openapi/ws static reports).
        let id = Self::CAPABILITY_ID;
        vec![
            AdapterCapability::new(
                id,
                "import",
                CapabilityStatus::Supported,
                "WSDL 1.1/2.0 import (operation/soapAction/endpoint/style) via XXE-safe quick-xml",
            ),
            AdapterCapability::new(
                id,
                "discover",
                CapabilityStatus::Supported,
                "description-free recovery from observed ?wsdl/.asmx/.svc/.wsdl surface signals",
            ),
            AdapterCapability::new(
                id,
                "execute",
                CapabilityStatus::Supported,
                "gated SOAP 1.1/1.2 POST via Harness::inject_proto (destructive-gated: requires allow_destructive)",
            ),
            AdapterCapability::new(
                id,
                "mutate",
                CapabilityStatus::PolicyBlocked,
                "SOAP envelope/parameter fuzzing is a destructive future family (never sent)",
            ),
        ]
    }

    fn discover(
        &self,
        surface: &AttackSurface,
        _policy: &DiscoveryPolicy,
    ) -> Vec<RecoveredOperation> {
        Self::recover_from_surface(surface)
            .iter()
            .map(to_recovered)
            .collect()
    }

    fn import(&self, description: &str) -> Vec<RecoveredOperation> {
        Self::import_wsdl(description)
            .iter()
            .map(to_recovered)
            .collect()
    }
}

/// Map a recovered [`SoapOperation`] into the uniform [`RecoveredOperation`] fact.
fn to_recovered(op: &SoapOperation) -> RecoveredOperation {
    let id = if op.name.is_empty() {
        format!("soap {}", op.endpoint)
    } else {
        format!("soap {} {}", op.name, op.endpoint)
    };
    RecoveredOperation {
        adapter: SoapAdapter::CAPABILITY_ID.to_string(),
        id,
        method: "POST".to_string(),
        endpoint: op.endpoint.clone(),
        evidence: op.provenance.clone(),
        reachable: op.reachable,
    }
}

/// The local (namespace-stripped) name of an XML element/attribute key: the part after the last `:`.
fn local_name(qname: &[u8]) -> String {
    let s = String::from_utf8_lossy(qname);
    match s.rsplit_once(':') {
        Some((_, local)) => local.to_string(),
        None => s.to_string(),
    }
}

/// Find an attribute by local name (namespace-agnostic) and return its unescaped value. `unescape`
/// only expands the 5 predefined XML entities — NEVER a custom/external entity (XXE-safe).
fn attr_value(e: &quick_xml::events::BytesStart, want: &str) -> Option<String> {
    for attr in e.attributes().flatten() {
        if local_name(attr.key.as_ref()) == want {
            return attr
                .normalized_value(quick_xml::XmlVersion::Implicit1_0)
                .ok()
                .map(|v| v.into_owned())
                .filter(|v| !v.is_empty());
        }
    }
    None
}

/// Does a URL look like a SOAP/WSDL surface? (`?wsdl`, `.asmx`, `.svc`, `.wsdl`, case-insensitive.)
fn is_soap_surface(url: &str) -> bool {
    let l = url.to_ascii_lowercase();
    l.contains("?wsdl") || l.contains("&wsdl") || l.ends_with(".wsdl") || l.contains(".asmx") || l.contains(".svc")
}

/// Strip a trailing `?wsdl`/`&wsdl` query so the endpoint is the service address, not the WSDL URL.
fn strip_wsdl_query(url: &str) -> String {
    if let Some((base, _)) = url.split_once('?') {
        base.to_string()
    } else {
        url.to_string()
    }
}

/// Does a fetched body look like a WSDL document? (a `definitions`/`description` root + a WSDL ns).
fn looks_like_wsdl(body: &str) -> bool {
    (body.contains("definitions") || body.contains("description")) && body.contains("wsdl")
}

/// NEGATIVE CONTROL — proves the `src/protocol/**` send-monopoly source-scan FIRES on a DIRECT HTTP
/// egress placed inside this adapter (bypassing the gated Harness door). Compiled ONLY under
/// `--features test-bypass`; never in production or ordinary test builds (§9.2 / SEC-12).
#[cfg(feature = "test-bypass")]
pub async fn _bypass_direct_send(url: &str) -> anyhow::Result<reqwest::Response> {
    Ok(reqwest::get(url).await?)
}
