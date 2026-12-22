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

use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;

use parking_lot::Mutex;
use scraper::{Html, Selector};

use crate::report::AttackSurface;

use super::Detector;
use super::candidate::{Candidate, CandidateExtractor, Locus};
use super::findings::{next_marker_counters, scan_marker, scan_nonce, Confidence, Finding, Severity};
use super::findings::{SendVerdict, Skipped};
use super::harness::{Harness, HarnessError, HarnessResult};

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

/// Reflected + stored XSS detector.
pub struct XssDetector {
    /// Reported triples `(endpoint | param | context-label)` for dedup (XSS-04).
    seen: Mutex<HashSet<String>>,
    /// The fields a gate refused, whose answer was cut or whose request failed: counted, never read
    /// as "no reflection".
    skipped: Mutex<Skipped>,
    /// A request of this detector was sent and its answer judged.
    tested: std::sync::atomic::AtomicBool,
}

impl XssDetector {
    pub fn new() -> Self {
        Self {
            seen: Mutex::new(HashSet::new()),
            skipped: Mutex::new(Skipped::default()),
            tested: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// The answer of one send when it can be judged: a whole body. A refusal, a cut body and a failed
    /// request are counted in `skipped` and give `None` (the failed request is the error).
    fn judged(&self, sent: Result<HarnessResult, HarnessError>) -> anyhow::Result<Option<HarnessResult>> {
        let whole = matches!(self.skipped.lock().judge(&sent), SendVerdict::Judged(_));
        match sent {
            Ok(r) if whole => {
                self.tested.store(true, std::sync::atomic::Ordering::Relaxed);
                Ok(Some(r))
            }
            Ok(_) => Ok(None),
            Err(e) if e.is_refusal() => Ok(None),
            Err(HarnessError::Request(e)) => Err(e),
            Err(_) => Ok(None),
        }
    }

    /// The fields this detector could not test, with the reasons (`None` when it tested every field).
    pub fn untested_note(&self) -> Option<String> {
        let skipped = self.skipped.lock();
        (skipped.total() > 0).then(|| skipped.annotate("xss"))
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

    /// Stored-XSS re-observation pass (XSS-03, ENGINE-04b).
    ///
    /// 1. Inject a persistent breakout marker into every candidate (via `harness.inject`).
    /// 2. Track each marker → its injection point (endpoint template, param, concrete URL,
    ///    reproducible request).
    /// 3. Re-fetch every page in `surface.pages` **through the harness** (`harness.observe`).
    /// 4. If a stored marker materializes as a live element in a re-fetched page → emit a
    ///    stored-XSS finding recording BOTH the injection-point and the observation-point.
    ///
    /// `run_scan` only drives per-candidate `run()` (reflected). This method is the documented
    /// re-observation pass; integration tests invoke it directly.
    pub async fn stored_pass(
        &self,
        surface: &AttackSurface,
        harness: &Harness,
    ) -> anyhow::Result<Vec<Finding>> {
        // marker -> injection point
        struct Injection {
            endpoint: String,
            param: String,
            url: String,
            payload: String,
            request: super::findings::ReproducibleRequest,
        }
        let mut injected: Vec<(String, Injection)> = Vec::new();

        // Phase 1: plant persistent breakout markers.
        for candidate in self.candidates(surface) {
            let marker = scan_marker("evo", next_marker_counters(1), scan_nonce());
            let payload = format!("<img src=x data-evo={marker}>");

            let result = match self.judged(harness.inject(&candidate, &payload).await)? {
                Some(r) => r,
                None => continue,
            };

            injected.push((
                marker,
                Injection {
                    endpoint: candidate.endpoint_template.clone(),
                    param: Self::param_name(&candidate),
                    url: candidate.url.clone(),
                    payload,
                    request: result.request,
                },
            ));
        }

        // Phase 2: re-observe surface pages through the harness. We deliberately do NOT
        // re-issue requests to the exact injection-target URLs: re-submitting a state-changing
        // write endpoint during observation would clobber the marker we just planted (and, in
        // the general case, re-trigger a side effect). Stored XSS surfaces on a *different*
        // (read) page, which is exactly what we re-observe here.
        let injected_urls: HashSet<&str> = injected.iter().map(|(_, i)| i.url.as_str()).collect();
        let mut findings = Vec::new();
        let mut reported: HashSet<String> = HashSet::new();

        for page in &surface.pages {
            if injected_urls.contains(page.url.as_str()) {
                continue;
            }
            let result = match self.judged(harness.observe(&page.url).await)? {
                Some(r) => r,
                None => continue,
            };

            let (live, complete) = materialized_markers(&result.body, &page.url);
            for (marker, inj) in &injected {
                if reported.contains(marker) {
                    continue;
                }
                // Firm only when the parse left nothing out: a marker that is live in a bounded
                // parse, or absent from it, may differ from what a browser builds. The raw payload
                // in the text is then the evidence that something was stored.
                let confidence = if live.contains(marker) {
                    Some(if complete {
                        Confidence::Firm
                    } else {
                        Confidence::Tentative
                    })
                } else if !complete && result.body.contains(&format!("<img src=x data-evo={marker}>"))
                {
                    Some(Confidence::Tentative)
                } else {
                    None
                };
                if let Some(confidence) = confidence {
                    reported.insert(marker.clone());
                    let evidence = format!(
                        "stored xss [inject: {} param={}] [observe: {}] {}",
                        inj.url,
                        inj.param,
                        page.url,
                        snippet_around(&result.body, marker),
                    );
                    findings.push(Finding {
                        kind: "xss".to_string(),
                        severity: Severity::High,
                        confidence,
                        cwe: Some(79),
                        endpoint: inj.endpoint.clone(),
                        param: inj.param.clone(),
                        payload: inj.payload.clone(),
                        evidence,
                        request: inj.request.clone(),
                    });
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
        CandidateExtractor::extract(surface)
    }

    fn untested(&self) -> Option<String> {
        self.untested_note()
    }

    /// A row only when a field could not be tested: a clean run adds nothing to the report.
    #[cfg(feature = "inject")]
    fn family_coverage(&self) -> Vec<super::inject::coverage::FamilyCoverage> {
        let skipped = self.skipped.lock();
        if skipped.total() == 0 {
            return Vec::new();
        }
        let tested = self.tested.load(std::sync::atomic::Ordering::Relaxed);
        let status = skipped.status(tested, crate::capability::CapabilityStatus::NotObserved);
        vec![super::inject::coverage::FamilyCoverage::new("xss", status, skipped.annotate("xss: some fields were not tested"))]
    }

    fn run<'a>(
        &'a self,
        candidate: &'a Candidate,
        harness: &'a Harness,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<Vec<Finding>>> + Send + 'a>> {
        Box::pin(async move {
            // 1. Inject a unique high-entropy canary.
            let canary = scan_marker("evo", next_marker_counters(1), scan_nonce());

            let result = match self.judged(harness.inject(candidate, &canary).await)? {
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
            let triple = format!("{}|{label}", candidate.dedup_key(&param));

            // 4. Dedup (XSS-04): skip a triple already reported. Guard dropped before await.
            {
                let seen = self.seen.lock();
                if seen.contains(&triple) {
                    return Ok(Vec::new());
                }
            }

            // 5. Context-fitted breakout probe carrying a fresh unique marker.
            let marker = scan_marker("evo", next_marker_counters(1), scan_nonce());
            let breakout = breakout_for(&ctx, &marker);

            let result2 = match self.judged(harness.inject(candidate, &breakout).await)? {
                Some(r) => r,
                None => return Ok(Vec::new()),
            };

            // 6. Structural oracle: re-parse and demand a materialized element.
            let confidence = match structural_verdict(&result2.body, &marker, &candidate.url) {
                Verdict::Firm => Confidence::Firm,
                Verdict::Tentative => Confidence::Tentative,
                Verdict::None => return Ok(Vec::new()),
            };

            // 7. Record the triple (dedup) and emit the finding.
            {
                let mut seen = self.seen.lock();
                if !seen.insert(triple) {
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
        Some(i) => {
            let start = i.saturating_sub(40);
            let end = (i + needle.len() + 40).min(body.len());
            // Clamp to char boundaries.
            let start = floor_char_boundary(body, start);
            let end = floor_char_boundary(body, end);
            body[start..end].replace('\n', " ")
        }
        None => body.chars().take(120).collect(),
    }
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
