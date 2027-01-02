//! Reflected + stored XSS detector (XSS-01..04, ENGINE-04b, CWE-79).
//!
//! **Send monopoly (ENGINE-02 / REVIEW-03)**: this module never touches the HTTP client
//! directly. Every request goes through `Harness::inject` (reflected) or `Harness::observe`
//! (stored re-observation). The `review03` text scan and the `send-monopoly` SMTC spec both
//! enforce that no `reqwest`/`.send()`/`.execute()` token appears here.
//!
//! ## Structural oracle (XSS-02, CRITICAL)
//! A substring match is NOT enough to prove exploitability. After a context-fitted breakout
//! injection, the response body is re-parsed with `extract::parse_page` (bounded) and queried
//! for the injected element (`img[data-evo=<marker>]`). Only if the parser *materializes* our
//! element as a live DOM node do we report **Firm**. If the raw unencoded breakout tag is
//! present but not materialized, we report **Tentative**. If the metacharacters were
//! HTML-encoded, no element materializes and we emit **no finding** — this is what makes the
//! encoded negative controls provably distinguishable from a naive `body.contains(marker)`.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use parking_lot::Mutex;
use scraper::{Html, Selector};

use crate::destructive::has_blocked_word;
use crate::report::AttackSurface;

use super::Detector;
use super::candidate::{Candidate, CandidateExtractor, Locus};
use crate::surface::Input;
use super::findings::{next_marker_counters, scan_marker, scan_nonce, scan_tag, Confidence, Finding, Severity};
use super::findings::{ReproducibleRequest, Skipped};
use super::harness::{BodyEnd, Harness, HarnessError, HarnessResult, wire_method};

/// The HTML sink context a reflected value lands in.
///
/// `Url` (href/src) is folded into `Attr` for breakout purposes, exactly as the spec allows.
#[derive(Debug, Clone, PartialEq, Eq)]
enum XssContext {
    /// Canary sits in a text node (`<p>HERE</p>`).
    HtmlText,
    /// Canary sits inside an open tag's attribute value; `quote` is the pending HTML quote
    /// (`Some('"')`, `Some('\'')`, or `None` for unquoted).
    Attr { quote: Option<char> },
    /// Canary sits inside a `<script>` element; `quote` is the pending JS string quote.
    ScriptString { quote: Option<char> },
    /// Canary sits inside an HTML comment (`<!-- HERE -->`).
    Comment,
}

impl XssContext {
    /// Stable label used for dedup keys and evidence annotation.
    fn label(&self) -> &'static str {
        match self {
            XssContext::HtmlText => "html-text",
            XssContext::Attr { quote: Some('"') } => "attr-double",
            XssContext::Attr { quote: Some('\'') } => "attr-single",
            XssContext::Attr { .. } => "attr-unquoted",
            XssContext::ScriptString { .. } => "script-string",
            XssContext::Comment => "comment",
        }
    }
}

/// Verdict of the structural re-parse oracle.
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    /// Injected element materialized as a live DOM node → exploitable.
    Firm,
    /// Raw breakout present unencoded but not materialized as a live node.
    Tentative,
    /// Metacharacters neutralized (encoded) → not exploitable.
    None,
}

/// What the stored pass did not cover, beyond the fields counted in `Skipped`.
#[derive(Debug, Default)]
struct StoredGaps {
    /// Fields not planted because of the injection limit.
    fields_over_limit: usize,
    /// Forms not planted as a whole because of the injection limit.
    forms_over_limit: usize,
    /// Forms whose plant of the whole form was refused or failed without an answer.
    forms_failed: usize,
    /// Pages not read because of the injection limit.
    pages_over_limit: usize,
    /// Pages whose request was refused or failed, whose answer was cut, or that answered with a
    /// redirect or an error that hides their content.
    pages_failed: usize,
    /// Fields not tested because the surface has no page address to read.
    fields_without_page: usize,
}

impl StoredGaps {
    /// Counts and fixed reasons only, no target text; `None` when the pass covered everything.
    fn note(&self) -> Option<String> {
        let mut over = Vec::new();
        if self.fields_over_limit > 0 {
            over.push(format!("{} not planted", counted(self.fields_over_limit, "field")));
        }
        if self.forms_over_limit > 0 {
            over.push(format!("{} not planted as a whole", counted(self.forms_over_limit, "form")));
        }
        if self.pages_over_limit > 0 {
            over.push(format!("{} not read", counted(self.pages_over_limit, "page")));
        }
        let mut parts = Vec::new();
        if !over.is_empty() {
            parts.push(format!("stored pass over the injection limit: {}", over.join(", ")));
        }
        if self.forms_failed > 0 {
            parts.push(format!("stored pass: {} not planted as a whole (refused or failed)", counted(self.forms_failed, "form")));
        }
        if self.pages_failed > 0 {
            parts.push(format!("stored pass: {} not read (refused, cut, failed or answered with an error status)", counted(self.pages_failed, "page")));
        }
        if self.fields_without_page > 0 {
            parts.push(format!("stored pass: {} not tested: no page to read", counted(self.fields_without_page, "field")));
        }
        (!parts.is_empty()).then(|| parts.join("; "))
    }
}

/// Did the secret scan withhold this address? Then nothing is sent to it, as `run_scan` does for a
/// candidate.
fn is_withheld(_url: &str) -> bool {
    #[cfg(feature = "secretscan")]
    return _url == crate::secretscan::REDACTED_LOCATION;
    #[cfg(not(feature = "secretscan"))]
    false
}

/// Does a browser render an answer with these headers as markup? No content type, HTML, XHTML, XML or
/// any `+xml` type. A marker in any other answer (JSON, plain text) is at most Tentative.
fn renders_markup(headers: &[(String, String)]) -> bool {
    let Some((_, value)) = headers.iter().find(|(name, _)| name.eq_ignore_ascii_case("content-type")) else {
        return true;
    };
    let mime = value.split(';').next().unwrap_or_default().trim().to_ascii_lowercase();
    matches!(mime.as_str(), "" | "text/html" | "application/xhtml+xml" | "text/xml" | "application/xml") || mime.ends_with("+xml")
}

/// Work counted for the unit tests of this module (never a clock).
#[cfg(test)]
mod work {
    use std::cell::Cell;
    thread_local! {
        /// Elements looked at while the plants of whole forms are prepared.
        pub static STEPS: Cell<usize> = const { Cell::new(0) };
        /// Payloads of whole-form plants built.
        pub static PAYLOADS: Cell<usize> = const { Cell::new(0) };
        /// Searches through the body of a page.
        pub static SEARCHES: Cell<usize> = const { Cell::new(0) };
    }
}

/// Add one to a counter of [`work`]; nothing outside the unit tests.
macro_rules! tally {
    ($counter:ident) => {
        #[cfg(test)]
        work::$counter.with(|n| n.set(n.get() + 1));
    };
}

/// Where a planted marker came from.
struct Injection {
    endpoint: String,
    param: String,
    url: String,
    payload: String,
    /// Shared by the fields that one request carried; copied only into a finding.
    request: Arc<ReproducibleRequest>,
    /// One finding for each: the candidate's `dedup_key`.
    key: String,
}

/// The markers of one sent plant of a whole form, each with its injection point.
fn whole_form_injections(
    candidate: &Candidate,
    fields: Vec<(String, String, String)>,
    request: ReproducibleRequest,
) -> Vec<(String, Injection)> {
    let request = Arc::new(request);
    fields
        .into_iter()
        .map(|(param, marker, payload)| {
            let injection = Injection {
                key: candidate.dedup_key(&param),
                endpoint: candidate.endpoint_template.clone(),
                param,
                url: candidate.url.clone(),
                payload,
                request: request.clone(),
            };
            (marker, injection)
        })
        .collect()
}

/// Longer than any marker of [`scan_marker`]: how far a place that starts like one is read.
const MAX_MARKER: usize = 64;

/// The planted values that the answer of a page shows.
struct PageMarkers<'a> {
    body: &'a str,
    live: HashSet<String>,
    complete: bool,
    markup: bool,
    /// Each marker of this scan that the text holds, with its first place.
    in_text: HashMap<&'a str, usize>,
    /// The markers that the text holds in the planted element, unencoded.
    raw: HashSet<&'a str>,
}

impl<'a> PageMarkers<'a> {
    fn new(body: &'a str, url: &str, markup: bool) -> Self {
        let (live, complete) = materialized_markers(body, url);
        // one search for what every marker of this scan starts with
        let mut in_text = HashMap::new();
        let mut raw = HashSet::new();
        tally!(SEARCHES);
        for (at, _) in body.match_indices(&format!("evo{}", scan_tag())) {
            let rest = &body[at..];
            // only ASCII is counted, so the end is a character boundary
            let len = rest.bytes().take(MAX_MARKER).take_while(|b| b.is_ascii_alphanumeric() || *b == b'-').count();
            let marker = &rest[..len];
            in_text.entry(marker).or_insert(at);
            if body[..at].ends_with("<img src=x data-evo=") && rest[marker.len()..].starts_with('>') {
                raw.insert(marker);
            }
        }
        Self { body, live, complete, markup, in_text, raw }
    }

    /// Firm only in an answer that a browser renders, and when the parse left nothing out: a marker
    /// that is live in a bounded parse, or absent from it, may differ from what a browser builds. The
    /// raw payload in the text is then the evidence that something was stored.
    fn confidence(&self, marker: &str) -> Option<Confidence> {
        if self.live.contains(marker) {
            return Some(if self.complete && self.markup { Confidence::Firm } else { Confidence::Tentative });
        }
        (!self.complete && self.raw.contains(marker)).then_some(Confidence::Tentative)
    }

    /// The text around the marker, for the evidence.
    fn snippet(&self, marker: &str) -> String {
        match self.in_text.get(marker) {
            Some(&at) => snippet_at(self.body, at, marker.len()),
            None => self.body.chars().take(120).collect(),
        }
    }
}

/// Does a browser show the body of this answer as markup? Not one of a redirect, and not one whose
/// content type it does not render. A marker in any other body is at most Tentative.
fn rendered(answer: &HarnessResult) -> bool {
    !(300..400).contains(&answer.status) && renders_markup(&answer.headers)
}

/// A plant that writes a separate marker into every text field of one form at once.
struct WholeForm {
    /// The candidate of the first of these fields; its controls carry the values of the others.
    candidate: Candidate,
    /// For each field: its name, its marker and the value planted into it.
    fields: Vec<(String, String, String)>,
}

/// A form that gets a plant of the whole form; nothing is built for it until it is sent.
struct PlannedForm<'a> {
    /// The candidate of the first text field.
    first: &'a Candidate,
    inputs: &'a [Input],
    /// The distinct names of the text fields, in the order of the form.
    names: Vec<&'a str>,
}

impl PlannedForm<'_> {
    fn build(&self) -> WholeForm {
        let fields: Vec<(String, String, String)> = self
            .names
            .iter()
            .map(|name| {
                let marker = scan_marker("evo", next_marker_counters(1), scan_nonce());
                let payload = stored_payload(&marker);
                (name.to_string(), marker, payload)
            })
            .collect();
        // the first field's value goes through `inject`
        let values: HashMap<&str, &str> = fields.iter().skip(1).map(|(name, _, payload)| (name.as_str(), payload.as_str())).collect();
        let mut controls = self.inputs.to_vec();
        for control in &mut controls {
            if let Some(payload) = values.get(&*control.name) {
                control.value = Some((*payload).into());
            }
        }
        let mut candidate = self.first.clone();
        candidate.locus = Locus::FormField { field: fields[0].0.clone(), controls: controls.into() };
        WholeForm { candidate, fields }
    }
}

/// The forms that get one plant with a separate marker in every text field at once, because the
/// single plants of a form that keeps one record replace each other.
///
/// A form gets it when it has two or more text fields, or one text field that is not the last field
/// planted at its address and method (the later plant, of this form or of another one, may send that
/// field's recorded value again). Hidden fields, tokens
/// and every other control keep their recorded values. The work grows linearly with the number of
/// controls and candidates (but for sorting the names of a form).
fn whole_forms<'a>(surface: &'a AttackSurface, candidates: &'a [Candidate], blocklist: &[String]) -> Vec<PlannedForm<'a>> {
    // (action, method, field) of every form candidate, and the last place of each (action, method);
    // the single plants go out in the order of the candidates
    let mut by_field: HashMap<(&str, &str, &str), (usize, &Candidate)> = HashMap::new();
    let mut last_plant: HashMap<(&str, &str), usize> = HashMap::new();
    for (at, candidate) in candidates.iter().enumerate() {
        tally!(STEPS);
        if let Locus::FormField { field, .. } = &candidate.locus {
            let (action, method) = (candidate.url.as_str(), candidate.method.as_str());
            by_field.entry((action, method, field.as_str())).or_insert((at, candidate));
            last_plant.insert((action, method), at);
        }
    }
    let mut seen = HashSet::new();
    let mut forms = Vec::new();
    for form in surface.forms.iter().map(|page_form| &page_form.form) {
        let mut texts: HashSet<&str> = HashSet::new();
        let mut names: Vec<&str> = Vec::new();
        for input in form.inputs.iter() {
            tally!(STEPS);
            let name: &str = &input.name;
            if name.is_empty() {
                continue;
            }
            let text = ["", "text", "textarea", "search"].iter().any(|kind| input.kind.eq_ignore_ascii_case(kind));
            // the harness leaves a field with a blocked name out
            if text && !has_blocked_word(name, blocklist) && texts.insert(name) {
                names.push(name);
            }
        }
        if names.is_empty() {
            continue;
        }
        let method = form.method.to_uppercase();
        let Some(&(at, first)) = by_field.get(&(&*form.action, method.as_str(), names[0])) else { continue };
        if names.len() == 1 && last_plant.get(&(&*form.action, method.as_str())) == Some(&at) {
            continue;
        }
        let mut sorted = names.clone();
        sorted.sort_unstable();
        if !seen.insert(format!("{} {} {sorted:?}", wire_method(first), first.url)) {
            continue;
        }
        forms.push(PlannedForm { first, inputs: &form.inputs, names });
    }
    forms
}

/// The value that the stored pass writes: an element that is live only where it is not encoded.
fn stored_payload(marker: &str) -> String {
    tally!(PAYLOADS);
    format!("<img src=x data-evo={marker}>")
}

/// The identity of a field for counting it once.
fn field_key(field: &Candidate) -> String {
    format!("{} {} {}", wire_method(field), field.url, field.locus.key())
}

/// `1 page`, `2 pages`.
fn counted(n: usize, thing: &str) -> String {
    format!("{n} {thing}{}", if n == 1 { "" } else { "s" })
}

/// Reflected + stored XSS detector.
pub struct XssDetector {
    /// Reported triples `(endpoint | param | context-label)` for dedup (XSS-04).
    seen: Mutex<HashSet<String>>,
    /// The fields a gate refused, whose answer was cut or whose request failed: counted, never read
    /// as "no reflection".
    skipped: Mutex<Skipped>,
    /// The fields counted in `skipped`, so that a field that both passes could not test is one field.
    not_tested: Mutex<HashSet<String>>,
    /// The fields a gate other than the budget refused: the limit is not why they were not planted.
    refused: Mutex<HashSet<String>>,
    /// What the stored pass left out.
    gaps: Mutex<StoredGaps>,
    /// A request of this detector was sent and its answer judged.
    tested: std::sync::atomic::AtomicBool,
}

impl XssDetector {
    pub fn new() -> Self {
        Self {
            seen: Mutex::new(HashSet::new()),
            skipped: Mutex::new(Skipped::default()),
            not_tested: Mutex::new(HashSet::new()),
            refused: Mutex::new(HashSet::new()),
            gaps: Mutex::new(StoredGaps::default()),
            tested: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// The answer of one send that tests `field`, when it can be judged: a whole body. A refusal, a
    /// cut body and a failed request give `None` (the failed request is the error) and count the
    /// field in `skipped`, once, whichever pass or probe it was.
    fn judged(&self, field: &Candidate, sent: Result<HarnessResult, HarnessError>) -> anyhow::Result<Option<HarnessResult>> {
        let sent = match sent {
            Ok(r) if r.end == BodyEnd::Complete => {
                self.tested.store(true, std::sync::atomic::Ordering::Relaxed);
                return Ok(Some(r));
            }
            other => other,
        };
        if matches!(&sent, Err(e) if e.is_refusal() && !matches!(e, HarnessError::BudgetExhausted)) {
            self.refused.lock().insert(field_key(field));
        }
        if self.not_tested.lock().insert(field_key(field)) {
            self.skipped.lock().judge(&sent);
        }
        match sent {
            Err(HarnessError::Request(e)) => Err(e),
            _ => Ok(None),
        }
    }

    /// The fields this detector could not test, with the reasons, and what the stored pass left out
    /// (`None` when both covered everything).
    pub fn untested_note(&self) -> Option<String> {
        let skipped = self.skipped.lock();
        let fields = (skipped.total() > 0).then(|| skipped.annotate("xss"));
        match (fields, self.gaps.lock().note()) {
            (Some(fields), Some(gaps)) => Some(format!("{fields}; {gaps}")),
            (None, Some(gaps)) => Some(format!("xss: {gaps}")),
            (fields, None) => fields,
        }
    }

    /// Human-readable parameter name for a candidate locus.
    fn param_name(candidate: &Candidate) -> String {
        match &candidate.locus {
            Locus::QueryParam(name) => name.clone(),
            Locus::PathSegment(idx) => format!("seg{idx}"),
            Locus::FormField { field, .. } => field.clone(),
            #[cfg(feature = "proto")]
            Locus::JsonBody { path, .. } => path.join("."),
            #[cfg(feature = "inject")]
            Locus::Header { name } => format!("header:{name}"),
            #[cfg(feature = "oast")]
            Locus::XmlBody { .. } => "xml_body".to_string(),
            #[cfg(any(feature = "proto-soap", feature = "proto-grpcweb"))]
            Locus::ProtoBody { .. } => "proto_body".to_string(),
        }
    }

    /// Stored-XSS re-observation pass (XSS-03, ENGINE-04b), with what is left of the shared budget.
    /// `run_scan` runs it through `Detector::after_candidates`, which may allow it less.
    ///
    /// 1. Inject a persistent marker element into every candidate (`harness.inject`). The method gate
    ///    holds: without `allow_destructive` only GET fields are planted. A plant that got an answer,
    ///    also a cut one, may be stored and is looked for.
    ///    After these, a form that may keep one record gets one plant with a separate marker in every
    ///    text field (see `whole_forms` for which forms).
    /// 2. Read each distinct page address of the surface once (`harness.observe`). The addresses of
    ///    planted GET query and path fields come last, because reading one sends the original value
    ///    again, which can overwrite a marker.
    /// 3. A planted marker that is a live element in such a page is one finding for each `dedup_key`
    ///    (Firm only when a browser renders that answer; a later Firm replaces a Tentative one),
    ///    with both addresses in the evidence, which starts with `stored xss` (SARIF gives such a
    ///    finding its own fingerprint).
    ///
    /// With a limit, half of it (rounded up), at most the number of page addresses, is kept for
    /// reading; with fewer than 2 requests it sends nothing. Without a page address it plants
    /// nothing. A refused, cut or failed request concerns that field or page only. What was left out
    /// is counted for `untested_note`; the result is never an error.
    pub async fn stored_pass(
        &self,
        surface: &AttackSurface,
        harness: &Harness,
    ) -> anyhow::Result<Vec<Finding>> {
        self.stored_pass_within(surface, harness, None).await
    }

    /// [`XssDetector::stored_pass`] with at most `allowance` requests (`None`: no limit of its own).
    async fn stored_pass_within(
        &self,
        surface: &AttackSurface,
        harness: &Harness,
        allowance: Option<usize>,
    ) -> anyhow::Result<Vec<Finding>> {
        let mut injected: Vec<(String, Injection)> = Vec::new();
        // Page addresses to read after all others (planted GET query and path fields).
        let mut read_last: HashSet<String> = HashSet::new();

        let mut candidates = self.candidates(surface);
        candidates.retain(|c| !is_withheld(&c.url));
        #[cfg(all(feature = "inject", feature = "proto"))]
        {
            let blocked = super::inject::synth::blocked_rest_bodies(surface, &harness.config.destructive_blocklist);
            candidates.retain(|c| !super::inject::synth::writes_blocked_body(c, &blocked));
        }
        // Each distinct page address of the surface once.
        let mut listed: HashSet<&str> = HashSet::new();
        let mut pages: Vec<&str> = surface.pages.iter().map(|p| p.url.as_str()).filter(|url| !is_withheld(url) && listed.insert(url)).collect();
        // Without a page a plant could never be seen.
        if pages.is_empty() {
            // a field that a gate refused is already counted for that reason
            let refused = self.refused.lock();
            self.gaps.lock().fields_without_page += candidates.iter().filter(|c| !refused.contains(&field_key(c))).count();
            return Ok(Vec::new());
        }

        // What may still be sent: the smaller of the allowance and the shared budget, `usize::MAX`
        // when neither limits. Half (rounded up), at most the number of pages, is kept for reading;
        // planting uses the rest. With one request left a plant could never be seen.
        let shared = || match harness.config.budget_max {
            0 => usize::MAX,
            _ => harness.config.budget.load(Ordering::Acquire),
        };
        let allowed = allowance.unwrap_or(usize::MAX);
        let left = |spent: usize| shared().min(allowed.saturating_sub(spent));
        let limited = left(0) != usize::MAX;
        let reserve = pages.len().min(left(0).div_ceil(2));
        let too_little = left(0) < 2;
        let short = |spent: usize| limited && (too_little || left(spent) <= reserve);
        let mut spent = 0;
        let mut fields_over_limit = 0;

        // Phase 1: plant persistent breakout markers.
        for candidate in &candidates {
            if short(spent) {
                // a field that a gate refused is already counted for that reason
                if !self.refused.lock().contains(&field_key(candidate)) {
                    fields_over_limit += 1;
                }
                continue;
            }
            let marker = scan_marker("evo", next_marker_counters(1), scan_nonce());
            let payload = stored_payload(&marker);

            let sent = harness.inject(candidate, &payload).await;
            if !matches!(&sent, Err(e) if e.is_refusal()) {
                spent += 1;
            }
            let request = match sent {
                // Also a cut answer: the value may be stored, so its marker is looked for.
                Ok(result) => {
                    self.tested.store(true, Ordering::Relaxed);
                    result.request
                }
                // Refused, or failed without an answer: `judged` counts this field.
                unanswered => {
                    let _ = self.judged(candidate, unanswered);
                    continue;
                }
            };

            if wire_method(candidate) == "GET" && matches!(candidate.locus, Locus::QueryParam(_) | Locus::PathSegment(_)) {
                read_last.insert(candidate.url.clone());
            }
            let param = Self::param_name(candidate);
            injected.push((
                marker,
                Injection {
                    key: candidate.dedup_key(&param),
                    endpoint: candidate.endpoint_template.clone(),
                    param,
                    url: candidate.url.clone(),
                    payload,
                    request: Arc::new(request),
                },
            ));
        }

        // The plants of whole forms, after every single plant: they are the first to be left out.
        let mut forms_over_limit = 0;
        for form in whole_forms(surface, &candidates, &harness.config.destructive_blocklist) {
            // a form whose every field a gate refused is already counted
            let refused = form.names.iter().all(|name| {
                let locus = Locus::FormField { field: name.to_string(), controls: Vec::new().into() };
                self.refused.lock().contains(&field_key(&Candidate { locus, ..form.first.clone() }))
            });
            if refused {
                continue;
            }
            if short(spent) {
                forms_over_limit += 1;
                continue;
            }
            // the first field's value goes through `inject`, the others sit in the controls
            let WholeForm { candidate, fields } = form.build();
            let sent = harness.inject(&candidate, &fields[0].2).await;
            if !matches!(&sent, Err(e) if e.is_refusal()) {
                spent += 1;
            }
            let Ok(result) = sent else {
                self.gaps.lock().forms_failed += 1;
                continue;
            };
            injected.extend(whole_form_injections(&candidate, fields, result.request));
        }

        // Phase 2: re-observe surface pages through the harness.
        let mut findings: Vec<Finding> = Vec::new();
        // The finding of each `dedup_key`, by its place in `findings`.
        let mut reported: HashMap<String, usize> = HashMap::new();

        {
            let mut gaps = self.gaps.lock();
            gaps.fields_over_limit += fields_over_limit;
            gaps.forms_over_limit += forms_over_limit;
        }
        // Nothing planted: no page is read. When the limit is why, the pages count as not read.
        if injected.is_empty() {
            if fields_over_limit + forms_over_limit > 0 {
                self.gaps.lock().pages_over_limit += pages.len();
            }
            return Ok(findings);
        }

        pages.sort_by_key(|url| read_last.contains(*url));
        for url in pages {
            if limited && left(spent) == 0 {
                self.gaps.lock().pages_over_limit += 1;
                continue;
            }
            let sent = harness.observe(url).await;
            if !matches!(&sent, Err(e) if e.is_refusal()) {
                spent += 1;
            }
            let result = match sent {
                Ok(r) if r.end == BodyEnd::Complete => r,
                _ => {
                    self.gaps.lock().pages_failed += 1;
                    continue;
                }
            };
            // A redirect, a login demand or a server error is searched like any answer, but the page
            // was not read.
            if matches!(result.status, 300..=399 | 401 | 403 | 429 | 500..=599) {
                self.gaps.lock().pages_failed += 1;
            }
            let markup = rendered(&result);

            let shown = PageMarkers::new(&result.body, url, markup);
            for (marker, inj) in &injected {
                let earlier = reported.get(&inj.key).copied();
                if earlier.is_some_and(|at| findings[at].confidence == Confidence::Firm) {
                    continue;
                }
                let confidence = shown.confidence(marker);
                if let Some(confidence) = confidence {
                    // a Tentative finding stays until a Firm one replaces it
                    if earlier.is_some() && confidence == Confidence::Tentative {
                        continue;
                    }
                    let evidence = format!(
                        "stored xss [inject: {} param={}] [observe: {}] {}",
                        inj.url,
                        inj.param,
                        url,
                        shown.snippet(marker),
                    );
                    let finding = Finding {
                        kind: "xss".to_string(),
                        severity: Severity::High,
                        confidence,
                        cwe: Some(79),
                        endpoint: inj.endpoint.clone(),
                        param: inj.param.clone(),
                        payload: inj.payload.clone(),
                        evidence,
                        request: (*inj.request).clone(),
                    };
                    match earlier {
                        Some(at) => findings[at] = finding,
                        None => {
                            reported.insert(inj.key.clone(), findings.len());
                            findings.push(finding);
                        }
                    }
                }
            }
        }

        Ok(findings)
    }
}

impl Default for XssDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl Detector for XssDetector {
    fn name(&self) -> &str {
        "xss"
    }

    fn candidates(&self, surface: &AttackSurface) -> Vec<Candidate> {
        let candidates = CandidateExtractor::extract(surface);
        // the string fields of the JSON bodies of the REST writes
        #[cfg(all(feature = "inject", feature = "proto"))]
        let candidates = {
            let mut candidates = candidates;
            candidates.extend(super::inject::synth::plan_rest_json_body_injection(surface).candidates);
            candidates
        };
        candidates
    }

    fn untested(&self) -> Option<String> {
        self.untested_note()
    }

    /// The stored pass: see [`XssDetector::stored_pass`].
    fn after_candidates<'a>(
        &'a self,
        surface: &'a AttackSurface,
        harness: &'a Harness,
        allowance: Option<usize>,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<Vec<Finding>>> + Send + 'a>> {
        Box::pin(self.stored_pass_within(surface, harness, allowance))
    }

    /// A row only when a field could not be tested or the stored pass left something out: a clean
    /// run adds nothing to the report.
    #[cfg(feature = "inject")]
    fn family_coverage(&self) -> Vec<super::inject::coverage::FamilyCoverage> {
        use crate::capability::CapabilityStatus;
        let gaps = self.gaps.lock().note();
        let skipped = self.skipped.lock();
        let tested = self.tested.load(std::sync::atomic::Ordering::Relaxed);
        let (status, note) = match gaps {
            None if skipped.total() == 0 => return Vec::new(),
            None => (
                skipped.status(tested, CapabilityStatus::NotObserved),
                skipped.annotate("xss: some fields were not tested"),
            ),
            Some(gaps) => (
                CapabilityStatus::Degraded,
                format!("{}; {gaps}", skipped.annotate("xss: not all was tested")),
            ),
        };
        vec![super::inject::coverage::FamilyCoverage::new("xss", status, note)]
    }

    fn run<'a>(
        &'a self,
        candidate: &'a Candidate,
        harness: &'a Harness,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<Vec<Finding>>> + Send + 'a>> {
        Box::pin(async move {
            // 1. Inject a unique high-entropy canary.
            let canary = scan_marker("evo", next_marker_counters(1), scan_nonce());

            let result = match self.judged(candidate, harness.inject(candidate, &canary).await)? {
                Some(r) => r,
                None => return Ok(Vec::new()),
            };

            // 2. No reflection → no probe.
            let Some(idx) = result.body.find(&canary) else {
                return Ok(Vec::new());
            };

            // 3. Classify the HTML sink context around the reflection.
            let ctx = classify_context(&result.body, idx);
            let label = ctx.label();
            let param = Self::param_name(candidate);
            // An answer that is not shown as markup has its own triple: its Tentative finding must not
            // hide a Firm one of another address with the same key.
            let triple_of = |shown: bool| format!("{}|{label}{}", candidate.dedup_key(&param), if shown { "" } else { "|data" });
            let shown = rendered(&result);

            // 4. Dedup (XSS-04): skip a triple already reported. Guard dropped before await.
            {
                let seen = self.seen.lock();
                if seen.contains(&triple_of(shown)) {
                    return Ok(Vec::new());
                }
            }

            // 5. Context-fitted breakout probe carrying a fresh unique marker.
            let marker = scan_marker("evo", next_marker_counters(1), scan_nonce());
            let breakout = breakout_for(&ctx, &marker);

            let result2 = match self.judged(candidate, harness.inject(candidate, &breakout).await)? {
                Some(r) => r,
                None => return Ok(Vec::new()),
            };

            // 6. Structural oracle: re-parse and demand a materialized element.
            let confidence = match structural_verdict(&result2.body, &marker, &candidate.url) {
                Verdict::Firm if rendered(&result2) => Confidence::Firm,
                Verdict::Firm => Confidence::Tentative,
                Verdict::Tentative => Confidence::Tentative,
                Verdict::None => return Ok(Vec::new()),
            };

            // 7. Record the triple (dedup) and emit the finding. Both answers must be shown as markup:
            // an address can answer the breakout in another way than the canary.
            {
                let mut seen = self.seen.lock();
                if !seen.insert(triple_of(shown && rendered(&result2))) {
                    return Ok(Vec::new());
                }
            }

            let evidence = format!("[{label}] {}", snippet_around(&result2.body, &marker));
            Ok(vec![Finding {
                kind: "xss".to_string(),
                severity: Severity::High,
                confidence,
                cwe: Some(79),
                endpoint: candidate.endpoint_template.clone(),
                param,
                payload: breakout,
                evidence,
                request: result2.request,
            }])
        })
    }
}

// ── Context classification ──────────────────────────────────────────────────────

/// Classify the HTML sink context at byte offset `idx` (where the canary starts).
///
/// A small state scan of the preceding bytes: comment > script > open-tag attribute > text.
fn classify_context(body: &str, idx: usize) -> XssContext {
    let pre = &body[..idx];

    // Inside an HTML comment?
    let last_comment_open = pre.rfind("<!--");
    let last_comment_close = pre.rfind("-->");
    let in_comment = match (last_comment_open, last_comment_close) {
        (Some(o), Some(c)) => o > c,
        (Some(_), None) => true,
        _ => false,
    };
    if in_comment {
        return XssContext::Comment;
    }

    // Inside a <script> element?
    let last_script_open = rfind_ci(pre, "<script");
    let last_script_close = rfind_ci(pre, "</script");
    let in_script = match (last_script_open, last_script_close) {
        (Some(o), Some(c)) => o > c,
        (Some(_), None) => true,
        _ => false,
    };
    if let (true, Some(open)) = (in_script, last_script_open) {
        // Script content begins after the '>' that closes the opening <script ...> tag.
        let script_start = pre[open..].find('>').map(|p| open + p + 1).unwrap_or(open);
        let quote = pending_quote(&pre[script_start..]);
        return XssContext::ScriptString { quote };
    }

    // Inside an open tag (between the last '<' and a not-yet-seen '>')?
    let last_lt = pre.rfind('<');
    let last_gt = pre.rfind('>');
    let in_tag = match (last_lt, last_gt) {
        (Some(l), Some(g)) => l > g,
        (Some(_), None) => true,
        _ => false,
    };
    if let (true, Some(lt)) = (in_tag, last_lt) {
        let quote = pending_quote(&pre[lt..]);
        return XssContext::Attr { quote };
    }

    XssContext::HtmlText
}

/// Case-insensitive `rfind` for ASCII needles (tags are ASCII).
fn rfind_ci(haystack: &str, needle: &str) -> Option<usize> {
    let hay = haystack.to_ascii_lowercase();
    let ndl = needle.to_ascii_lowercase();
    hay.rfind(&ndl)
}

/// Return the currently-open quote char (`"` or `'`) at the end of `s`, if any.
fn pending_quote(s: &str) -> Option<char> {
    let mut cur: Option<char> = None;
    for ch in s.chars() {
        match cur {
            Some(q) if ch == q => cur = None,
            Some(_) => {}
            None if ch == '"' || ch == '\'' => cur = Some(ch),
            None => {}
        }
    }
    cur
}

// ── Breakout payloads ───────────────────────────────────────────────────────────

/// Build a context-fitted breakout payload embedding a unique marker.
///
/// Each breakout closes its enclosing context, then injects a real `<img data-evo=MARKER>`
/// element whose materialization is the structural signal.
fn breakout_for(ctx: &XssContext, marker: &str) -> String {
    let tag = format!("<img src=x data-evo={marker}>");
    match ctx {
        XssContext::HtmlText => tag,
        XssContext::Attr { quote: Some('"') } => format!("\">{tag}"),
        XssContext::Attr { quote: Some('\'') } => format!("'>{tag}"),
        XssContext::Attr { .. } => format!(" >{tag}"),
        // Prefer the `</script>` structural break — re-parseable into a live element.
        XssContext::ScriptString { .. } => format!("</script>{tag}"),
        XssContext::Comment => format!("-->{tag}"),
    }
}

// ── Structural oracle ───────────────────────────────────────────────────────────

/// The parsed page, and whether the bounded parse left nothing out (see
/// `extract::parse_page_checked`).
fn page_doc(body: &str, page: &str) -> (Html, bool) {
    let page = url::Url::parse(page)
        .unwrap_or_else(|_| url::Url::parse("http://invalid/").expect("static url"));
    // The oracle reads `<img>`, which the extractor itself does not keep in deep nesting.
    crate::extract::parse_page_checked(body, &page, &["img"])
}

/// Set of `data-evo` marker values that materialized as live `<img>` DOM nodes, and whether the
/// parse was complete: if not, a marker may be missing from the set, or present where a browser
/// would not build it, so no verdict from this set is Firm.
fn materialized_markers(body: &str, page: &str) -> (HashSet<String>, bool) {
    let mut out = HashSet::new();
    // Bounded parse: a hostile page cannot stall the scan (see `extract::parse_page`). Its verdicts
    // equal those of the unbounded parse for pages below the limits.
    let (doc, complete) = page_doc(body, page);
    if let Ok(sel) = Selector::parse("img[data-evo]") {
        for el in doc.select(&sel) {
            if let Some(v) = el.value().attr("data-evo") {
                out.insert(v.to_string());
            }
        }
    }
    (out, complete)
}

/// Structural verdict: did our breakout materialize a live element with `marker`?
fn structural_verdict(body: &str, marker: &str, page: &str) -> Verdict {
    let (live, complete) = materialized_markers(body, page);
    if live.contains(marker) && complete {
        return Verdict::Firm;
    }
    // Raw, unencoded breakout tag present but not parsed into a live node (e.g. textarea sink), or
    // a live one in a parse that left something out.
    if live.contains(marker) || body.contains(&format!("<img src=x data-evo={marker}>")) {
        return Verdict::Tentative;
    }
    Verdict::None
}

/// Up to ~120 chars of body context around the first occurrence of `needle`.
fn snippet_around(body: &str, needle: &str) -> String {
    match body.find(needle) {
        Some(i) => snippet_at(body, i, needle.len()),
        None => body.chars().take(120).collect(),
    }
}

/// The context around the `len` bytes at `i`.
fn snippet_at(body: &str, i: usize, len: usize) -> String {
    // Clamp to char boundaries.
    let start = floor_char_boundary(body, i.saturating_sub(40));
    let end = floor_char_boundary(body, (i + len + 40).min(body.len()));
    body[start..end].replace('\n', " ")
}

/// Nearest char boundary at or below `i` (stable-Rust replacement for `floor_char_boundary`).
fn floor_char_boundary(s: &str, mut i: usize) -> usize {
    if i >= s.len() {
        return s.len();
    }
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_page_of_nested_unclosed_elements_is_parsed_in_bounded_time() {
        let body = format!("{}<img data-evo='m1' src=x>", "<rt>".repeat(25_000));
        let t = std::time::Instant::now();
        let (live, _) = materialized_markers(&body, "http://ex.com/p");
        assert!(
            t.elapsed() < std::time::Duration::from_secs(10),
            "{:?}",
            t.elapsed()
        );
        assert!(live.contains("m1"));
    }

    fn form_surface(forms: Vec<(String, Vec<String>)>) -> AttackSurface {
        let mut surface: AttackSurface = serde_json::from_value(serde_json::json!({
            "seed": "http://ex.com/", "stopped_reason": "completed",
            "pages": [], "forms": [], "endpoints": [], "discovered_endpoints": []
        }))
        .unwrap();
        for (action, names) in forms {
            surface.forms.push(crate::surface::PageForm {
                url: "http://ex.com/".into(),
                form: crate::surface::Form {
                    method: "GET".into(),
                    action: action.as_str().into(),
                    inputs: names
                        .iter()
                        .map(|n| crate::surface::Input { name: n.as_str().into(), kind: "text".into(), value: None, placeholder: None })
                        .collect(),
                    enctype: None,
                },
            });
        }
        surface
    }

    /// One form with many fields and many small forms: the work of preparing the plants of whole forms
    /// grows with the number of controls, and no payload is built before a form is sent.
    #[test]
    fn whole_forms_are_prepared_in_linear_work_and_built_when_sent() {
        let big: Vec<String> = (0..600).map(|i| format!("f{i}")).collect();
        let mut forms = vec![("http://ex.com/big".to_string(), big)];
        forms.extend((0..300).map(|i| (format!("http://ex.com/s{i}"), vec!["a".to_string(), "b".to_string()])));
        let surface = form_surface(forms);
        let candidates = CandidateExtractor::extract(&surface);
        work::STEPS.with(|n| n.set(0));
        work::PAYLOADS.with(|n| n.set(0));

        let prepared = whole_forms(&surface, &candidates, &[]);

        assert_eq!(prepared.len(), 301, "every form is counted");
        let (steps, controls) = (work::STEPS.with(|n| n.get()), 600 + 300 * 2);
        assert!(steps <= 4 * (controls + candidates.len()), "{steps} steps for {controls} controls");
        assert_eq!(work::PAYLOADS.with(|n| n.get()), 0, "payloads built before a form is sent");
    }

    /// The request of a sent plant is held once, however many fields it carried.
    #[test]
    fn the_request_of_a_whole_form_plant_is_held_once() {
        let surface = form_surface(vec![("http://ex.com/w".to_string(), vec!["a".to_string()])]);
        let candidate = CandidateExtractor::extract(&surface).remove(0);
        let fields = ["a", "b", "c"].map(|n| (n.to_string(), format!("m{n}"), stored_payload(n))).to_vec();
        let request = ReproducibleRequest::build("GET", "http://ex.com/w?a=1", Vec::new(), None);

        let injected = whole_form_injections(&candidate, fields, request);

        assert_eq!(injected.len(), 3);
        for (_, other) in &injected[1..] {
            assert!(std::ptr::eq(injected[0].1.request.url.as_ptr(), other.request.url.as_ptr()), "a copy of the request");
        }
    }

    /// A bounded parse and many planted markers: the body is searched once, not once per marker.
    #[test]
    fn a_cut_parse_is_searched_once_for_all_markers() {
        let markers: Vec<String> = (0..200).map(|i| scan_marker("evo", i, scan_nonce())).collect();
        let body = format!("{}{}", "<object>".repeat(200), stored_payload(&markers[7]));
        work::SEARCHES.with(|n| n.set(0));

        let shown = PageMarkers::new(&body, "http://ex.com/p", true);
        let found: Vec<usize> = (0..markers.len()).filter(|i| shown.confidence(&markers[*i]).is_some()).collect();
        assert!(!shown.complete);
        assert_eq!(found, [7]);
        assert!(shown.snippet(&markers[7]).contains(&markers[7]));
        assert!(work::SEARCHES.with(|n| n.get()) <= 1, "{}", work::SEARCHES.with(|n| n.get()));
    }

    /// A page that repeats the start of a marker with nothing in between: each place is read to the
    /// length of a marker, not to the end of the text.
    #[test]
    fn joined_marker_starts_are_read_to_the_length_of_a_marker() {
        let start = format!("evo{}", scan_tag());
        let body = start.repeat(1000);

        let shown = PageMarkers::new(&body, "http://ex.com/p", true);

        assert!(shown.in_text.len() < 20, "{} different texts", shown.in_text.len());
        assert!(scan_marker("evo", 1_000_000_000_000_000, scan_nonce()).len() <= MAX_MARKER, "a real marker is read whole");
    }

    #[test]
    fn markup_is_html_xml_or_no_content_type() {
        let header = |v: &str| vec![("content-type".to_string(), v.to_string())];
        assert!(renders_markup(&[]));
        for v in ["text/html", "TEXT/HTML; charset=utf-8", "application/xhtml+xml", "text/xml", "application/xml", "image/svg+xml"] {
            assert!(renders_markup(&header(v)), "{v}");
        }
        for v in ["application/json", "text/plain", "application/problem+json", "text/javascript", "application/octet-stream"] {
            assert!(!renders_markup(&header(v)), "{v}");
        }
    }

    #[test]
    fn markers_of_an_ordinary_page_are_those_of_a_live_img() {
        // Structure, not text: a marker inside a comment, a script string or an attribute is no node.
        let body = "<p><img data-evo='live' src=x></p><!-- <img data-evo='c' src=x> -->\
            <script>var s=\"<img data-evo='s' src=x>\";</script><textarea><img data-evo='t'></textarea>\
            <div title=\"<img data-evo='a'>\"></div>";
        let (live, complete) = materialized_markers(body, "http://ex.com/p");
        assert_eq!(live, HashSet::from(["live".to_string()]));
        assert!(complete);
    }

    #[test]
    fn a_marker_in_a_parse_that_left_something_out_is_not_firm() {
        // html-v1-8: 100 `<div>`, then `<svg><p></p><style><img data-evo=m></style>`: a bounded
        // parse and a browser disagree about the `<style>` (text in HTML, markup in svg).
        let deep = "<div>".repeat(100);
        let raw = "<img src=x data-evo=m>";
        for (label, body) in [
            ("svg style", format!("{deep}<svg><p></p><style>{raw}</style>")),
            ("objects", format!("{}{raw}", "<object>".repeat(200))),
        ] {
            let (live, complete) = materialized_markers(&body, "http://ex.com/p");
            assert!(!complete, "{label}: the parse left tags out");
            assert!(live.contains("m") || body.contains(raw), "{label}");
            assert_eq!(
                structural_verdict(&body, "m", "http://ex.com/p"),
                Verdict::Tentative,
                "{label}"
            );
        }
        // Complete parse: unchanged.
        assert_eq!(
            structural_verdict(raw, "m", "http://ex.com/p"),
            Verdict::Firm
        );
    }
}
