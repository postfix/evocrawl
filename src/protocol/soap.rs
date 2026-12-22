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
#[cfg(feature = "discover")]
use super::EffectLink;
#[cfg(feature = "discover")]
use std::future::Future;
#[cfg(feature = "discover")]
use std::pin::Pin;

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

        // The bodies of the documents that were recovered: read again for the invariants below.
        let mut documents: Vec<String> = Vec::new();
        for url in &fetch_urls {
            let mut cut = false;
            let parsed = match harness.observe(url).await {
                // a cut body is empty: it is no document, and the warning says it was cut
                Ok(res) if res.end != crate::detect::harness::BodyEnd::Complete => {
                    cut = true;
                    false
                }
                Ok(res) if looks_like_wsdl(&res.body) => {
                    ops.extend(Self::import_wsdl(&res.body));
                    documents.push(res.body);
                    true
                }
                _ => false,
            };
            // Operator-facing honesty (v10 close, Info-2): an EXPLICIT `--soap-wsdl` that fails
            // to fetch/parse gets a warning — otherwise indistinguishable from "doc had no ops".
            if !parsed && wsdl_url == Some(url.as_str()) {
                // the operator's URL is target text: not logged when secretscan is on
                #[cfg(feature = "secretscan")]
                let url = "[withheld]";
                if cut {
                    tracing::warn!(
                        "--soap-wsdl {url}: not recovered (the document was cut: over the size limit, broken off or timed out)"
                    );
                } else {
                    tracing::warn!(
                        "--soap-wsdl {url}: not recovered (off-scope, fetch failed, or not a WSDL doc)"
                    );
                }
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

        // v11.0 P66 BIZLOGIC-03: derive typed invariants from the WSDL's XSD facets (a STRUCTURAL
        // walk — nested cursor state + a 4-level operation→message→part→element join for BOTH WSDL
        // 1.1 and 2.0; no XSD `ref=` resolution; no `<types>` ⇒ ∅ invariants ⇒ BIZLOGIC-08
        // `Unavailable`). Reuse the already-fetched bodies (no extra `observe`, no new egress).
        let mut invs: Vec<crate::surface::DeclaredInvariant> = Vec::new();
        for body in &documents {
            invs.extend(Self::import_invariants(body));
        }
        surface.declared_invariants.extend(invs);
    }

    /// v11.0 P66 BIZLOGIC-03: structural XSD facet extraction from a WSDL 1.1/2.0 document. A
    /// SIBLING to [`Self::import_wsdl`] — its OWN event loop with nested cursor state + a 4-level
    /// operation→message→part→element JOIN for WSDL 1.1 (`message/part` indirection) AND a 3-level
    /// operation→input-element join for WSDL 2.0 (inline `interface/operation/input element`).
    ///
    /// **No XSD `ref=` resolution** (per [RT:wsdl-xsd-walk]): a `type="tns:Foo"` reference IS resolved
    /// single-level (look up `Foo` in named-simpleType facets); a `ref="tns:Other"` reference is NOT
    /// followed (the field name is recovered, its type is `None`); a `type="tns:Complex"` reference
    /// to a complexType is NOT walked (recover-and-degrade).
    ///
    /// XXE-safe by construction (inherits the existing parse discipline: entities/DTDs are never
    /// resolved; bounded by [`MAX_WSDL_ELEMENTS`]). No `<types>` ⇒ ∅ invariants. Deterministic
    /// (sorted). Net-free.
    pub fn import_invariants(wsdl: &str) -> Vec<crate::surface::DeclaredInvariant> {
        let mut walker = XsdWalker::new();
        walker.walk(wsdl);
        walker.join_emit()
    }
}

/// One facet set extracted from an XSD node (an element's inline `simpleType/restriction`, or a named
/// `simpleType` referenced via `type=`). Numeric bounds stored as `String` (RT:dec-precision-bridge —
/// XSD values are authoring-exact; we don't take on a decimal crate in P66).
#[derive(Default, Clone)]
struct XsdFacets {
    min: Option<String>,        // minInclusive
    max: Option<String>,        // maxInclusive
    min_excl: Option<String>,   // minExclusive
    max_excl: Option<String>,   // maxExclusive
    pattern: Option<String>,
    enumeration: Vec<String>,
}

impl XsdFacets {
    fn is_empty(&self) -> bool {
        self.min.is_none()
            && self.max.is_none()
            && self.min_excl.is_none()
            && self.max_excl.is_none()
            && self.pattern.is_none()
            && self.enumeration.is_empty()
    }
}
/// Nested-cursor frame for the XSD structural walk.
#[derive(Clone)]
enum XsdFrame {
    Types,
    Schema,
    /// `<xs:complexType name="…">` — `name` is `Some` for a top-level named complexType; `None`
    /// for an inline complexType nested inside an element (fields accumulate in `fields`).
    ComplexType {
        name: Option<String>,
        fields: Vec<(String, Option<String>)>,
    },
    /// `<xs:simpleType name="…">` — `name` is `Some` for a top-level named simpleType (facets go
    /// to `type_facets`); `None` for an inline simpleType nested inside an element (facets lift to
    /// the enclosing Element frame).
    SimpleType {
        name: Option<String>,
        facets: XsdFacets,
    },
    /// `<xs:element name="…" type="…">` — collects inline facets (from a nested simpleType) for the
    /// element itself; inline complexType children's fields are collected by the nested
    /// ComplexType frame and stored under the element's name on pop.
    Element {
        name: String,
        #[allow(dead_code)]
        ty: Option<String>,
        facets: XsdFacets,
    },
    /// `<xs:restriction base="…">` — collects min/max/enum/pattern; lifts to the enclosing
    /// SimpleType or Element on pop.
    Restriction {
        _base: Option<String>,
        facets: XsdFacets,
    },
    Sequence,
    Message { name: String },
    PortOperation { name: String },
}

/// The structural XSD walker — single event loop with nested cursor state. Phase 1 collects the
/// three XSD maps; phase 2 collects the operation→message→element join tables; phase 3
/// ([`Self::join_emit`]) joins them into the emitted `DeclaredInvariant`s.
struct XsdWalker {
    stack: Vec<XsdFrame>,
    /// Inline facets on an element (from its nested `<xs:simpleType><xs:restriction>`).
    element_facets: BTreeMap<String, XsdFacets>,
    /// Facets on a named `<xs:simpleType name="…">` (looked up via `element type="…"`).
    type_facets: BTreeMap<String, XsdFacets>,
    /// Fields of a named complexType OR an element's inline complexType wrapper. Keyed by the
    /// complexType's name (named) or the wrapper element's name (inline). Each lookup tries BOTH
    /// keys at join time (element-name and element-type-name).
    type_fields: BTreeMap<String, Vec<(String, Option<String>)>>,
    /// WSDL 1.1: operation name → input message local-name.
    op_input_message: BTreeMap<String, String>,
    /// WSDL 1.1: message name → first part's element/type local-name.
    message_element: BTreeMap<String, String>,
    /// WSDL 2.0: operation name → input element local-name (inline `interface/operation/input`).
    op_input_element: BTreeMap<String, String>,
    /// Saw any `<types>` (gates the BIZLOGIC-08 `Unavailable` path — no `<types>` ⇒ ∅ invariants).
    saw_types: bool,
}

impl XsdWalker {
    fn new() -> Self {
        Self {
            stack: Vec::new(),
            element_facets: BTreeMap::new(),
            type_facets: BTreeMap::new(),
            type_fields: BTreeMap::new(),
            op_input_message: BTreeMap::new(),
            message_element: BTreeMap::new(),
            op_input_element: BTreeMap::new(),
            saw_types: false,
        }
    }

    fn walk(&mut self, wsdl: &str) {
        let mut reader = Reader::from_str(wsdl);
        let mut count = 0usize;
        loop {
            match reader.read_event() {
                Ok(Event::Eof) => break,
                Ok(Event::Start(e)) => {
                    count += 1;
                    if count > MAX_WSDL_ELEMENTS {
                        break;
                    }
                    let local = local_name(e.name().as_ref());
                    self.on_start(&local, &e);
                }
                Ok(Event::Empty(e)) => {
                    // Self-closing: process as Start then immediately End so frames pop + state
                    // harvests (e.g. `<xs:element name="…" type="…"/>` with no children).
                    count += 1;
                    if count > MAX_WSDL_ELEMENTS {
                        break;
                    }
                    let local = local_name(e.name().as_ref());
                    self.on_start(&local, &e);
                    self.on_end(&local);
                }
                Ok(Event::End(e)) => self.on_end(&local_name(e.name().as_ref())),
                // Text / CData / Comment / Decl / PI / DocType / GeneralRef: ignored — XXE-safe.
                Ok(_) => {}
                Err(_) => break,
            }
        }
    }

    /// Phase 1 + 2 collection on a `Start` (or `Empty`) event.
    fn on_start(&mut self, local: &str, e: &quick_xml::events::BytesStart) {
        match local {
            "types" => {
                self.saw_types = true;
                self.stack.push(XsdFrame::Types);
            }
            "schema" => self.stack.push(XsdFrame::Schema),
            "complexType" => {
                self.stack.push(XsdFrame::ComplexType {
                    name: attr_value(e, "name"),
                    fields: Vec::new(),
                });
            }
            "simpleType" => {
                self.stack.push(XsdFrame::SimpleType {
                    name: attr_value(e, "name"),
                    facets: XsdFacets::default(),
                });
            }
            "element" => {
                let name_attr = attr_value(e, "name");
                let ty_attr = attr_value(e, "type");
                let ref_attr = attr_value(e, "ref");
                // `ref="tns:Other"` — recover the local-name as the field name; type stays None
                // (no XSD ref= resolution per [RT:wsdl-xsd-walk]).
                // `type="tns:Foo"` — store the LOCAL name (`Foo`) so the single-level named-
                // simpleType lookup at join time matches `simpleType name="Foo"`.
                let (name, ty) = match (name_attr, ref_attr) {
                    (Some(n), _) => (n, ty_attr.map(|t| local_name(t.as_bytes()))),
                    (None, Some(r)) => (local_name(r.as_bytes()), None),
                    (None, None) => (String::new(), None),
                };
                // If we are inside a ComplexType frame (the nearest enclosing one, even across a
                // Sequence/Choice/All intermediary), this element is one of its child fields:
                // record (name, type) into the ComplexType's `fields` accumulator. This is the
                // 4-level walk's child-collection step.
                if !name.is_empty()
                    && let Some(XsdFrame::ComplexType { fields, .. }) = self
                        .stack
                        .iter_mut()
                        .rev()
                        .find(|f| matches!(f, XsdFrame::ComplexType { .. }))
                {
                    fields.push((name.clone(), ty.clone()));
                }
                self.stack.push(XsdFrame::Element {
                    name,
                    ty,
                    facets: XsdFacets::default(),
                });
            }
            "restriction" => {
                self.stack.push(XsdFrame::Restriction {
                    _base: attr_value(e, "base"),
                    facets: XsdFacets::default(),
                });
            }
            "sequence" | "choice" | "all" => self.stack.push(XsdFrame::Sequence),
            // XSD restriction children — attach to the in-progress Restriction frame.
            "minInclusive" | "maxInclusive" | "minExclusive" | "maxExclusive" | "pattern"
            | "enumeration" => {
                if let Some(v) = attr_value(e, "value")
                    && let Some(XsdFrame::Restriction { facets, .. }) = self.stack.last_mut()
                {
                    match local {
                        "minInclusive" => facets.min = Some(v),
                        "maxInclusive" => facets.max = Some(v),
                        "minExclusive" => facets.min_excl = Some(v),
                        "maxExclusive" => facets.max_excl = Some(v),
                        "pattern" => facets.pattern = Some(v),
                        "enumeration" => facets.enumeration.push(v),
                        _ => {}
                    }
                }
            }
            // WSDL 1.1 message/part indirection.
            "message" => {
                if let Some(name) = attr_value(e, "name") {
                    self.stack.push(XsdFrame::Message { name });
                }
            }
            "part" => {
                let element = attr_value(e, "element");
                let part_type = attr_value(e, "type");
                let resolved = element
                    .map(|q| local_name(q.as_bytes()))
                    .or(part_type.map(|q| local_name(q.as_bytes())));
                if let Some(el) = resolved
                    && let Some(XsdFrame::Message { name }) = self.stack.last()
                {
                    // First part wins (the SOAP body conventionally carries one element).
                    self.message_element.entry(name.clone()).or_insert(el);
                }
            }
            "operation" => {
                // Both portType/interface operations AND binding operations carry `name`. We push
                // a PortOperation frame either way; the JOIN only records ops whose `<input>` child
                // appears (binding operations have `<soap:operation>` instead of `<input>`).
                let name = attr_value(e, "name").unwrap_or_default();
                self.stack.push(XsdFrame::PortOperation { name });
            }
            "input" => {
                // WSDL 1.1: `message="tns:MsgName"`. WSDL 2.0: `element="tns:EltName"`.
                let message = attr_value(e, "message").map(|q| local_name(q.as_bytes()));
                let element = attr_value(e, "element").map(|q| local_name(q.as_bytes()));
                if let Some(XsdFrame::PortOperation { name }) = self.stack.last().cloned()
                    && !name.is_empty()
                {
                    if let Some(m) = message {
                        self.op_input_message.insert(name.clone(), m);
                    }
                    if let Some(el) = element {
                        self.op_input_element.insert(name.clone(), el);
                    }
                }
            }
            _ => {}
        }
    }

    /// On `End`, pop the matching frame and lift collected state into the global maps.
    fn on_end(&mut self, local: &str) {
        match local {
            "element" => {
                if let Some(XsdFrame::Element { name, facets, .. }) = self.stack.pop()
                    && !name.is_empty()
                    && !facets.is_empty()
                {
                    self.element_facets.insert(name, facets);
                }
            }
            "simpleType" => {
                let popped = self.stack.pop();
                if let Some(XsdFrame::SimpleType { name, facets }) = popped {
                    if let Some(n) = name
                        && !facets.is_empty()
                    {
                        self.type_facets.insert(n, facets.clone());
                    }
                    // Inline (unnamed) simpleType nested inside an Element: lift facets to it.
                    if let Some(XsdFrame::Element { facets: ef, .. }) = self.stack.last_mut()
                        && !facets.is_empty()
                    {
                        *ef = facets;
                    }
                }
            }
            "restriction" => {
                if let Some(XsdFrame::Restriction { facets, .. }) = self.stack.pop() {
                    // Lift facets into the enclosing SimpleType or Element frame.
                    if let Some(parent) = self.stack.last_mut() {
                        match parent {
                            XsdFrame::SimpleType { facets: f, .. } => *f = facets,
                            XsdFrame::Element { facets: f, .. } => *f = facets,
                            _ => {}
                        }
                    }
                }
            }
            "complexType" => {
                if let Some(XsdFrame::ComplexType { name, fields }) = self.stack.pop()
                    && !fields.is_empty()
                {
                    let key = name.unwrap_or_else(|| {
                        // Unnamed inline complexType — key by the enclosing Element's name.
                        self.stack
                            .iter()
                            .rev()
                            .find_map(|f| match f {
                                XsdFrame::Element { name, .. } => Some(name.clone()),
                                _ => None,
                            })
                            .unwrap_or_default()
                    });
                    if !key.is_empty() {
                        self.type_fields.insert(key, fields);
                    }
                }
            }
            // Frames with no collected state — just pop IF the top frame matches the local name.
            // `part` and `input` are typically Empty (self-closing) — for Empty, on_start already
            // captured state and NO frame was pushed (so on_end has nothing to pop). For a
            // non-Empty `<part>…</part>` we never push a frame either, so don't pop on these.
            "types" | "schema" | "sequence" | "choice" | "all" | "message" | "operation" => {
                let matches_top = match self.stack.last() {
                    Some(XsdFrame::Types) => local == "types",
                    Some(XsdFrame::Schema) => local == "schema",
                    Some(XsdFrame::Sequence) => {
                        local == "sequence" || local == "choice" || local == "all"
                    }
                    Some(XsdFrame::Message { .. }) => local == "message",
                    Some(XsdFrame::PortOperation { .. }) => local == "operation",
                    _ => false,
                };
                if matches_top {
                    self.stack.pop();
                }
            }
            // part/input: no frame ever pushed → no pop. (Defensive: malformed nested input/part
            // with children is not a real WSDL shape.)
            "part" | "input" => {}
            _ => {}
        }
    }

    /// Phase 3 — JOIN operations to elements and emit `DeclaredInvariant`s.
    fn join_emit(self) -> Vec<crate::surface::DeclaredInvariant> {
        use crate::surface::DeclaredInvariant;


        // BIZLOGIC-08 `Unavailable` path: no `<types>` ⇒ zero sourced SOAP invariants.
        if !self.saw_types {
            return Vec::new();
        }

        // Resolve each operation to its input element local-name.
        // WSDL 1.1: op → message → element (4-level via message/part indirection).
        // WSDL 2.0: op → element directly (3-level).
        let mut op_to_element: BTreeMap<String, String> = BTreeMap::new();
        for (op, msg) in &self.op_input_message {
            if let Some(el) = self.message_element.get(msg) {
                op_to_element.insert(op.clone(), el.clone());
            }
        }
        for (op, el) in &self.op_input_element {
            op_to_element.entry(op.clone()).or_insert_with(|| el.clone());
        }

        let mut out: Vec<DeclaredInvariant> = Vec::new();
        for (op, element) in &op_to_element {
            // (a) The element itself may carry inline facets (leaf element with simpleType).
            if let Some(facets) = self.element_facets.get(element) {
                emit_soap_facets(&mut out, op, element, facets);
            }
            // (b) The element may have inline child fields (a complexType sequence wrapper) OR a
            // named complexType referenced via the element's own name. For each named field, merge
            // its inline element facets with its `type=`-referenced simpleType facets (single-level
            // lookup — no chain following, per [RT:wsdl-xsd-walk]).
            let fields = self.type_fields.get(element).cloned().unwrap_or_default();
            for (field_name, field_ty) in &fields {
                let mut merged = self
                    .element_facets
                    .get(field_name)
                    .cloned()
                    .unwrap_or_default();
                if let Some(ty) = field_ty
                    && let Some(typed) = self.type_facets.get(ty)
                {
                    if merged.min.is_none() && typed.min.is_some() {
                        merged.min = typed.min.clone();
                    }
                    if merged.max.is_none() && typed.max.is_some() {
                        merged.max = typed.max.clone();
                    }
                    if merged.min_excl.is_none() && typed.min_excl.is_some() {
                        merged.min_excl = typed.min_excl.clone();
                    }
                    if merged.max_excl.is_none() && typed.max_excl.is_some() {
                        merged.max_excl = typed.max_excl.clone();
                    }
                    if merged.enumeration.is_empty() && !typed.enumeration.is_empty() {
                        merged.enumeration = typed.enumeration.clone();
                    }
                    if merged.pattern.is_none() && typed.pattern.is_some() {
                        merged.pattern = typed.pattern.clone();
                    }
                }
                if !merged.is_empty() {
                    emit_soap_facets(&mut out, op, field_name, &merged);
                }
            }
        }

        // Deterministic ordering.
        out.sort_by(|a, b| {
            a.method
                .cmp(&b.method)
                .then(a.path.cmp(&b.path))
                .then(a.field.cmp(&b.field))
                .then(kind_rank(&a.kind).cmp(&kind_rank(&b.kind)))
        });
        out
    }
}

/// Emit zero, one, or two `DeclaredInvariant`s from one XSD facet set: `NumericBounds` (any numeric
/// facet), optionally `NonNegative` (`minInclusive="0"` with no exclusive floor below 0), and
/// `EnumOrRole` (enumeration values present). `pattern` is NOT a probe target in v11 (regex is out
/// of scope, future work). `source` is `SpecDerived` (SOAP/WSDL spec). `method` is `POST` (SOAP).
fn emit_soap_facets(
    out: &mut Vec<crate::surface::DeclaredInvariant>,
    op: &str,
    field: &str,
    facets: &XsdFacets,
) {
    use crate::surface::{DeclaredInvariant, InvariantKind, InvariantSource};
    use serde_json::{json, Map};
    let has_num = facets.min.is_some()
        || facets.max.is_some()
        || facets.min_excl.is_some()
        || facets.max_excl.is_some();
    if has_num {
        let mut c = Map::new();
        if let Some(v) = &facets.min {
            c.insert("min".to_string(), json!(v));
        }
        if let Some(v) = &facets.max {
            c.insert("max".to_string(), json!(v));
        }
        if let Some(v) = &facets.min_excl {
            c.insert("exclusiveMin".to_string(), json!(v));
        }
        if let Some(v) = &facets.max_excl {
            c.insert("exclusiveMax".to_string(), json!(v));
        }
        out.push(DeclaredInvariant {
            method: "POST".to_string(),
            path: op.to_string(),
            server: String::new(),
            field: field.to_string(),
            kind: InvariantKind::NumericBounds,
            source: InvariantSource::SpecDerived,
            constraint: serde_json::Value::Object(c),
        });
    }
    if let Some(min) = &facets.min
        && min.trim_start_matches('+').parse::<i64>().ok() == Some(0)
        && facets
            .min_excl
            .as_ref()
            .and_then(|v| v.trim_start_matches('+').parse::<i64>().ok())
            .map(|x| x >= 0)
            .unwrap_or(true)
    {
        out.push(DeclaredInvariant {
            method: "POST".to_string(),
            path: op.to_string(),
            server: String::new(),
            field: field.to_string(),
            kind: InvariantKind::NonNegative,
            source: InvariantSource::SpecDerived,
            constraint: serde_json::Value::Object(Map::new()),
        });
    }
    if !facets.enumeration.is_empty() {
        let allowed: Vec<serde_json::Value> = facets.enumeration.iter().map(|v| json!(v)).collect();
        let mut c = Map::new();
        c.insert("allowed".to_string(), serde_json::Value::Array(allowed));
        out.push(DeclaredInvariant {
            method: "POST".to_string(),
            path: op.to_string(),
            server: String::new(),
            field: field.to_string(),
            kind: InvariantKind::EnumOrRole,
            source: InvariantSource::SpecDerived,
            constraint: serde_json::Value::Object(c),
        });
    }
    // pattern: out of scope for v11.
    let _ = &facets.pattern;
    let _ = (InvariantKind::CrossField,); // CrossField is user-declared only (no spec signal).
}

/// Stable rank for [`crate::surface::InvariantKind`] for deterministic SOAP output ordering.
fn kind_rank(k: &crate::surface::InvariantKind) -> u8 {
    use crate::surface::InvariantKind;
    match k {
        InvariantKind::NumericBounds => 0,
        InvariantKind::NonNegative => 1,
        InvariantKind::EnumOrRole => 2,
        InvariantKind::CrossField => 3,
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

    /// SOAP-03 (v15.0 P87): fold an observed SOAP 1.1/1.2 response into op facts. `Observed` on a
    /// SUCCESSFUL response (a 2xx envelope whose Body's first child is an operation `*Response`
    /// element), the empty vec on a FAULT (a `<…:Fault>` element) — a fault is never a discovered
    /// op. Pure (XXE-safe quick-xml — see the module docs). TRAIT override (the op-loop calls this,
    /// not the inherent `synthesize@211` — interrogator F3).
    #[cfg(feature = "discover")]
    fn normalize(&self, observation: &ProtocolObservation) -> Vec<RecoveredOperation> {
        soap_normalize(observation)
    }

    /// SOAP-03 (v15.0 P87): infer producer-consumer `EffectLink`s from a batch of observed SOAP
    /// responses (a returned id in one op's response → a downstream op whose response carries the
    /// same id ⇒ one edge; downstream = LATER in the observation vector, deterministic). Pure,
    /// XXE-safe. TRAIT override (F3).
    #[cfg(feature = "discover")]
    fn correlate(&self, observations: &[ProtocolObservation]) -> Vec<super::EffectLink> {
        soap_correlate(observations)
    }

    /// SOAP-04 (v15.0 P87): build a concrete SOAP request from a recovered operation + bindings by
    /// BRIDGING to the inherent envelope builder (`SoapAdapter::synthesize(&SoapOperation)@211`,
    /// wrong signature for the trait — F3). Reconstructs `(name, endpoint, version)` from the op
    /// (populated fields, else the schema-blind realize-stub op-id). `None` when no endpoint/name is
    /// recoverable. Read-only body (the inherent builder emits a bare operation element; a SOAP POST
    /// is destructive-gated at the door regardless — no mutating args synthesized). TRAIT override (F3).
    #[cfg(feature = "discover")]
    fn synthesize(
        &self,
        operation: &RecoveredOperation,
        _bindings: &[(String, String)],
    ) -> Option<ExecutableMessage> {
        soap_synthesize(operation)
    }

    /// SOAP-02 execute (TRAIT): send a synthesized SOAP envelope through the sanctioned UNMETERED
    /// POST-body door [`Harness::inject_proto`]. Retained for library-helper parity (mirrors openapi);
    /// the runtime realize path uses the METERED [`Self::execute_for_discovery`]. A gate-denied /
    /// failed send ⇒ empty (honest — no fabricated observation).
    #[cfg(feature = "discover")]
    fn execute<'a>(
        &'a self,
        message: &'a ExecutableMessage,
        harness: &'a Harness,
    ) -> Pin<Box<dyn Future<Output = Vec<ProtocolObservation>> + Send + 'a>> {
        Box::pin(async move {
            let Some(body) = message.body.as_deref() else {
                return Vec::new();
            };
            let (content_type, headers) = soap_send_headers(body);
            match harness
                .inject_proto(harness.owner(), &message.endpoint, &content_type, &headers, body)
                .await
            {
                Ok(res) => vec![ProtocolObservation {
                    endpoint: message.endpoint.clone(),
                    status: res.status,
                    body: res.body,
                }],
                Err(_) => Vec::new(),
            }
        })
    }

    /// SOAP-04 (v15.0 P87, FORK 3): the METERED variant of [`Self::execute`] — IDENTICAL envelope +
    /// header derivation, but the send routes through NEW [`Harness::inject_proto_metered`] so gate 4
    /// spends the RESERVED `budget` partition, NEVER the shared detect budget (RT-13 /
    /// locked-constraint #7). A SOAP POST is `Mutating` ⇒ gate 2 denies without `allow_destructive`
    /// ⇒ empty (a NEUTRAL, PolicyBlocked realization — never a false clean). Same sanctioned door —
    /// NO new send-class / NO new Harness door (extend-never-bypass).
    #[cfg(feature = "discover")]
    fn execute_for_discovery<'a>(
        &'a self,
        message: &'a ExecutableMessage,
        harness: &'a Harness,
        budget: &'a crate::detect::harness::EnumBudget,
    ) -> Pin<Box<dyn Future<Output = Vec<ProtocolObservation>> + Send + 'a>> {
        Box::pin(async move {
            let Some(body) = message.body.as_deref() else {
                return Vec::new();
            };
            let (content_type, headers) = soap_send_headers(body);
            match harness
                .inject_proto_metered(
                    harness.owner(),
                    &message.endpoint,
                    &content_type,
                    &headers,
                    body,
                    budget,
                )
                .await
            {
                Ok(res) => vec![ProtocolObservation {
                    endpoint: message.endpoint.clone(),
                    status: res.status,
                    body: res.body,
                }],
                Err(_) => Vec::new(),
            }
        })
    }
}

/// Map a recovered [`SoapOperation`] into the uniform [`RecoveredOperation`] fact.
// `..Default::default()` fills the fields that only the `discover` feature adds; without it the literal
// names every field and the update has no effect.
#[allow(clippy::needless_update)]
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
        ..Default::default()
    }
}

/// SOAP-03 `normalize` body (pure; `#[cfg(feature="discover")]`). `Observed` op on a SUCCESSFUL
/// SOAP response, empty on a fault (a `<…:Fault>` element ⇒ `soap_extract_op_name` returns `None`)
/// or a non-2xx status. The recovered op carries `DiscoveryProvenance::Observed` (directly observed
/// via its response) + `DiscoveryEvidence::Unconfirmed` (a single observation never confirms; SOAP
/// reachability needs a ≥2-of-3 discriminator probe, which is destructive-gated — DISCOVER-11).
#[cfg(feature = "discover")]
fn soap_normalize(observation: &ProtocolObservation) -> Vec<RecoveredOperation> {
    use super::{DiscoveryEvidence, DiscoveryProvenance};
    if SoapAdapter::classify_response(observation.status, &observation.body) != "success" {
        return Vec::new();
    }
    let Some(op_name) = soap_extract_op_name(&observation.body) else {
        return Vec::new();
    };
    vec![RecoveredOperation {
        adapter: SoapAdapter::CAPABILITY_ID.to_string(),
        id: format!("soap {} {}", op_name, observation.endpoint),
        method: "POST".to_string(),
        endpoint: observation.endpoint.clone(),
        evidence: vec!["observed".to_string()],
        reachable: false,
        provenance: DiscoveryProvenance::Observed,
        inferred_schema: None,
        evidence_status: DiscoveryEvidence::Unconfirmed,
    }]
}

/// SOAP-03 `correlate` body (pure; `#[cfg(feature="discover")]`). Producer-consumer inference over a
/// batch of observed SOAP responses: an id leaf value returned by one op's response, appearing in a
/// DOWNSTREAM op's response (LATER in the observation vector — deterministic by order), yields one
/// `EffectLink { producer, consumer, identifier }`. Faults are excluded (they are not ops). Deduped.
#[cfg(feature = "discover")]
fn soap_correlate(observations: &[ProtocolObservation]) -> Vec<EffectLink> {
    struct Parsed {
        op: String,
        leaves: Vec<(String, String)>,
    }
    let parsed: Vec<Parsed> = observations
        .iter()
        .filter_map(|obs| {
            if SoapAdapter::classify_response(obs.status, &obs.body) != "success" {
                return None;
            }
            let op_name = soap_extract_op_name(&obs.body)?;
            Some(Parsed {
                op: format!("soap {} {}", op_name, obs.endpoint),
                leaves: soap_extract_leaves(&obs.body),
            })
        })
        .collect();
    let mut links: Vec<EffectLink> = Vec::new();
    for (pi, prod) in parsed.iter().enumerate() {
        for (field, value) in &prod.leaves {
            if value.is_empty() {
                continue;
            }
            // Only LATER ops are downstream consumers (deterministic direction, no double edge).
            for cons in parsed.iter().skip(pi + 1) {
                if cons.op == prod.op {
                    continue;
                }
                if cons.leaves.iter().any(|(_, v)| v == value) {
                    let edge = EffectLink {
                        producer: prod.op.clone(),
                        consumer: cons.op.clone(),
                        identifier: field.clone(),
                    };
                    if !links.iter().any(|l| {
                        l.producer == edge.producer
                            && l.consumer == edge.consumer
                            && l.identifier == edge.identifier
                    }) {
                        links.push(edge);
                    }
                }
            }
        }
    }
    links
}

/// SOAP-04 `synthesize` body (pure; `#[cfg(feature="discover")]`). Reconstruct `(name, endpoint,
/// version)` from the recovered op — populated `endpoint`/`id` for a `discover`-recovered op, else
/// the schema-blind realize-stub op-id (`"soap <name> <endpoint>"`) — then BRIDGE to the inherent
/// envelope builder [`SoapAdapter::synthesize`]. `None` when no endpoint/name is recoverable (a
/// bare-endpoint recovery has no operation element to build).
#[cfg(feature = "discover")]
fn soap_synthesize(operation: &RecoveredOperation) -> Option<ExecutableMessage> {
    let (name, endpoint, version) = soap_op_parts(operation)?;
    if name.is_empty() || endpoint.is_empty() {
        return None;
    }
    let sop = SoapOperation {
        name,
        soap_action: String::new(),
        endpoint,
        binding_style: String::new(),
        soap_version: version,
        provenance: vec!["observed".to_string()],
        reachable: false,
    };
    Some(SoapAdapter::synthesize(&sop))
}

/// Recover `(name, endpoint, version)` from a [`RecoveredOperation`] for SOAP synthesis. A
/// `discover`-recovered op carries a populated `endpoint`; the schema-blind realize-stub
/// (`realize_invoke_metered`) carries the op only as its op-id (`"soap <name> <endpoint>"` /
/// `"soap <endpoint>"`, `endpoint` empty), so parse it. Version defaults `1.1` (the observation
/// stub does not carry it; the envelope builder switches on `1.2`). `endpoint` is the last
/// whitespace-delimited token (a URL never contains a space).
#[cfg(feature = "discover")]
fn soap_op_parts(op: &RecoveredOperation) -> Option<(String, String, String)> {
    let version = "1.1".to_string();
    if !op.endpoint.is_empty() {
        let name = op
            .id
            .strip_prefix("soap ")
            .and_then(|r| r.strip_suffix(op.endpoint.as_str()))
            .map(|n| n.trim().to_string())
            .unwrap_or_default();
        return Some((name, op.endpoint.clone(), version));
    }
    let rest = op.id.strip_prefix("soap ").unwrap_or(op.id.as_str()).trim();
    if rest.is_empty() {
        return None;
    }
    match rest.rsplit_once(' ') {
        Some((name, endpoint)) => Some((
            name.trim().to_string(),
            endpoint.trim().to_string(),
            version,
        )),
        None => Some((String::new(), rest.to_string(), version)),
    }
}

/// Derive the SOAP send content-type + header set from an envelope body (mirrors the inherent
/// [`SoapAdapter::exercise`]): SOAP 1.2 (`2003/05/soap-envelope` namespace) ⇒
/// `application/soap+xml`, no `SOAPAction` header; SOAP 1.1 ⇒ `text/xml` + an empty quoted
/// `SOAPAction` (the header allowlist at the door keeps only `SOAPAction`).
#[cfg(feature = "discover")]
fn soap_send_headers(body: &str) -> (String, Vec<(String, String)>) {
    if body.contains("2003/05/soap-envelope") {
        ("application/soap+xml; charset=utf-8".to_string(), Vec::new())
    } else {
        (
            "text/xml; charset=utf-8".to_string(),
            vec![("SOAPAction".to_string(), "\"\"".to_string())],
        )
    }
}

/// The operation name from a SOAP response envelope: the local name of the FIRST element inside
/// `Body`, with a trailing `Response` stripped (`CreateOrderResponse` ⇒ `CreateOrder`). Returns
/// `None` when that element is a `Fault` (a fault is never a discovered op) or when no Body element
/// is present. XXE-safe + bounded (quick-xml never resolves entities/DTDs; capped at
/// [`MAX_WSDL_ELEMENTS`]).
#[cfg(feature = "discover")]
fn soap_extract_op_name(body: &str) -> Option<String> {
    let mut reader = Reader::from_str(body);
    let mut in_body = false;
    let mut count = 0usize;
    loop {
        match reader.read_event() {
            Ok(Event::Eof) => break,
            Ok(Event::Start(e)) | Ok(Event::Empty(e)) => {
                count += 1;
                if count > MAX_WSDL_ELEMENTS {
                    break;
                }
                let ln = local_name(e.name().as_ref());
                if !in_body {
                    if ln == "Body" {
                        in_body = true;
                    }
                    continue;
                }
                if ln == "Fault" {
                    return None;
                }
                let name = ln.strip_suffix("Response").unwrap_or(&ln).to_string();
                if name.is_empty() {
                    return None;
                }
                return Some(name);
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }
    None
}

/// Extract `(leaf-element-local-name, trimmed-text)` pairs from a SOAP XML body — the leaf values a
/// producer op's response exposes as candidate identifiers. Only the innermost element's text is
/// captured (a Start resets the current element; an End clears it), so a container's whitespace is
/// ignored. XXE-safe + bounded. `unescape` expands ONLY the 5 predefined entities, never a
/// custom/external one.
#[cfg(feature = "discover")]
fn soap_extract_leaves(body: &str) -> Vec<(String, String)> {
    let mut reader = Reader::from_str(body);
    let mut out: Vec<(String, String)> = Vec::new();
    let mut cur: Option<String> = None;
    let mut count = 0usize;
    loop {
        match reader.read_event() {
            Ok(Event::Eof) => break,
            Ok(Event::Start(e)) => {
                count += 1;
                if count > MAX_WSDL_ELEMENTS {
                    break;
                }
                cur = Some(local_name(e.name().as_ref()));
            }
            Ok(Event::Text(t)) => {
                if let Some(name) = &cur
                    && let Ok(decoded) = t.decode()
                    && let Ok(txt) = quick_xml::escape::unescape(&decoded)
                {
                    let s = txt.trim().to_string();
                    if !s.is_empty() {
                        out.push((name.clone(), s));
                    }
                }
            }
            Ok(Event::End(_)) => {
                cur = None;
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }
    out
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
