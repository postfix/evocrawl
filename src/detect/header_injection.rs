//! Header / host injection detector (HDR-01, CWE-644 / CWE-113) — honestly **DEGRADED**.
//!
//! **Send monopoly (ENGINE-02 / REVIEW-03)**: this module never touches the HTTP client directly.
//! Every probe rides `Harness::inject`; no `reqwest`/`.send()`/`.execute()` token appears here.
//!
//! The weakest in-band v7 family. Two Firm sub-oracles, one honest `Degraded` top-line status:
//!
//! ## A. Host-header reflection (CWE-644, `kind:"host-injection"`, Medium, Firm)
//! A spoofed `Host` / `X-Forwarded-Host` reflected into a **server-generated absolute URL** (an
//! `<a href>`, `<base href>`, `<link>`, a `content=`/`src=` URL, or a redirect `Location`) is the
//! password-reset / cache-poisoning vector. A unique off-origin canary host `evohost<id>.invalid`
//! (RFC 6761 reserved TLD ⇒ off-origin by construction) is injected as the header value via a
//! detector-local `Locus::Header` candidate. **Firm** iff the canary appears as the **host of an
//! absolute URL** in the response (never inert body text — mirrors `open_redirect.rs`'s host-parse
//! discipline). The canary as a bare hostname in body text is NOT a URL host ⇒ no finding.
//!
//! ## B. CRLF response splitting (CWE-113, `kind:"header-injection"`, High, Firm)
//! A `\r\n` in a value that flows into a response header splits off a new header/body. Driven through
//! `QueryParam`/`FormField` (NOT `Locus::Header`: reqwest rejects a CRLF-bearing request-header value
//! at build time — `harness.rs:1108-1109`). RAW `\r\n` payloads (the harness percent-encodes query
//! values, so a vulnerable server that decodes once and reflects unsanitized splits; a double-encoded
//! `%250d%250a` is the negative control). **Firm** iff a distinct retained `set-cookie` header carries
//! the canary cookie `evocrlf<id>`, OR the body starts with the forced-split marker `EVOCRLFBODY<id>`.
//!
//! ## Honest coverage `[RT] D44-1/D44-3`
//! Top-line **`CapabilityStatus::Degraded`** whenever probed, never bare `Supported`. Generic
//! novel-header CRLF split is bounded by the harness `retain_headers` allow-list
//! (`location|set-cookie|content-type|content-length`, `harness.rs:1237-1251`); reset-poisoning +
//! cache-poisoning are OOB → v8 (`Unassessed`). `NotObserved` only when no candidate was probed.

use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};

use parking_lot::Mutex;
use url::Url;

use super::candidate::{Candidate, CandidateExtractor, Locus};
use super::findings::{Confidence, Finding, Severity};
use super::harness::{Harness, HarnessError};
use super::inject::budget::FamilyBudgets;
use super::inject::coverage::FamilyCoverage;
use super::inject::param_name;
use super::Detector;
use crate::capability::CapabilityStatus;
use crate::report::AttackSurface;

/// Probe counter — makes every canary grep-unique across concurrent runs (mirrors `xss.rs`).
static PROBE_COUNTER: AtomicUsize = AtomicUsize::new(0);

/// Request-header names carrying an attacker-controlled Host for the reflection sub-oracle.
const HOST_HEADERS: &[&str] = &["Host", "X-Forwarded-Host"];

/// Accumulated observation for the honest per-family coverage row.
#[derive(Default)]
struct Obs {
    /// At least one candidate was probed (drives the top-line `Degraded`).
    probed: bool,
}

/// Header / host injection detector — the seventh (last) v7 family, honestly DEGRADED.
pub struct HeaderInjectionDetector {
    /// Reported `endpoint|param|kind` triples for dedup.
    seen: Mutex<HashSet<String>>,
    /// Reserved per-family probe budget (bounded, non-starving).
    budgets: FamilyBudgets,
    /// Coverage observations for `family_coverage()`.
    obs: Mutex<Obs>,
}

impl HeaderInjectionDetector {
    /// Construct a fresh header/host injection detector.
    pub fn new() -> Self {
        Self {
            seen: Mutex::new(HashSet::new()),
            budgets: FamilyBudgets::with_defaults(),
            obs: Mutex::new(Obs::default()),
        }
    }

    /// Spend one unit of the reserved `host-injection` partition; `false` when exhausted.
    fn spend(&self) -> bool {
        match self.budgets.for_family("host-injection") {
            Some(eb) => eb.try_spend_one().is_ok(),
            None => true,
        }
    }

    /// Record the dedup triple and build a single Firm finding, or `Ok(vec![])` on a dup.
    #[allow(clippy::too_many_arguments)]
    fn emit(
        &self,
        candidate: &Candidate,
        param: &str,
        kind: &str,
        severity: Severity,
        cwe: u32,
        payload: String,
        request: super::findings::ReproducibleRequest,
        evidence: String,
    ) -> anyhow::Result<Vec<Finding>> {
        let triple = format!("{}|{}|{}", candidate.endpoint_template, param, kind);
        {
            let mut seen = self.seen.lock();
            if !seen.insert(triple) {
                return Ok(Vec::new());
            }
        }
        Ok(vec![Finding {
            kind: kind.to_string(),
            severity,
            confidence: Confidence::Firm,
            cwe: Some(cwe),
            endpoint: candidate.endpoint_template.clone(),
            param: param.to_string(),
            payload,
            evidence,
            request,
        }])
    }
}

impl Default for HeaderInjectionDetector {
    fn default() -> Self {
        Self::new()
    }
}

/// Extract every absolute-URL **host** appearing in `body`. An absolute URL is a `scheme://host…` or a
/// scheme-relative `//host…` token; a bare hostname in prose (no scheme, no leading `//`) is NOT
/// matched — that is what distinguishes the benign-reflection negative control from a poisoned link.
fn absolute_url_hosts(body: &str) -> Vec<String> {
    let mut hosts = Vec::new();
    let bytes = body.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        // Find the next `//` (covers `http://`, `https://`, and scheme-relative `//host`).
        let Some(rel) = body[i..].find("//") else {
            break;
        };
        let slashes = i + rel;
        // Determine the token start: include a leading `scheme:` if present so `Url::parse` works;
        // otherwise treat it as scheme-relative and synthesize `https:`.
        let scheme_end = slashes; // position of the first '/'
        let mut token_start = scheme_end;
        // Walk back over an optional `scheme:` immediately preceding `//`.
        let prefix = &body[..scheme_end];
        if let Some(colon) = prefix.rfind(':') {
            let scheme = &prefix[colon + 1..];
            if scheme.is_empty() {
                // find the scheme word before the colon
                let word_start = prefix[..colon]
                    .char_indices()
                    .rev()
                    .find(|(_, c)| !(c.is_ascii_alphanumeric() || *c == '+' || *c == '-' || *c == '.'))
                    .map(|(p, c)| p + c.len_utf8())
                    .unwrap_or(0);
                let scheme_word = &prefix[word_start..colon];
                if !scheme_word.is_empty()
                    && scheme_word.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
                {
                    token_start = word_start;
                }
            }
        }
        // The token ends at the first character that cannot appear in a URL here.
        let rest = &body[slashes + 2..];
        let end_rel = rest
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '\\' | ')' | '`'))
            .unwrap_or(rest.len());
        let raw = &body[token_start..slashes + 2 + end_rel];
        let candidate_url = if raw.starts_with("//") {
            format!("https:{raw}")
        } else {
            raw.to_string()
        };
        if let Ok(u) = Url::parse(&candidate_url)
            && let Some(h) = u.host_str()
        {
            hosts.push(h.to_ascii_lowercase());
        }
        i = slashes + 2 + end_rel;
    }
    hosts
}

/// The redirect `location` header value's host (absolute, or joined against the request URL).
fn location_host(request_url: &Url, location: &str) -> Option<String> {
    if let Ok(abs) = Url::parse(location) {
        return abs.host_str().map(|h| h.to_ascii_lowercase());
    }
    request_url
        .join(location)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()))
}

impl HeaderInjectionDetector {
    /// Sub-oracle A: host-header reflection. Injects an off-origin canary as the `Host` /
    /// `X-Forwarded-Host` value and fires Firm iff the canary is the host of an absolute URL in the
    /// response (or the `location` header) and is not the request host.
    async fn run_host_reflection(
        &self,
        candidate: &Candidate,
        harness: &Harness,
    ) -> anyhow::Result<Vec<Finding>> {
        let param = param_name(candidate);
        let request_url = match Url::parse(&candidate.url) {
            Ok(u) => u,
            Err(_) => return Ok(Vec::new()),
        };
        let request_host = request_url.host_str().map(|h| h.to_ascii_lowercase());

        if !self.spend() {
            return Ok(Vec::new());
        }
        let id = PROBE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let canary = format!("evohost{id:x}.invalid");

        let result = match harness.inject(candidate, &canary).await {
            Ok(r) => r,
            Err(
                HarnessError::OutOfScope(_)
                | HarnessError::MethodDenied { .. }
                | HarnessError::DestructiveUrl(_)
                | HarnessError::BudgetExhausted,
            ) => return Ok(Vec::new()),
            Err(HarnessError::Request(e)) => return Err(e),
        };

        // Absolute-URL hosts in the body + the retained `location` header target host.
        let mut hosts = absolute_url_hosts(&result.body);
        if let Some((_, loc)) = result.headers.iter().find(|(k, _)| k == "location")
            && let Some(h) = location_host(&request_url, loc)
        {
            hosts.push(h);
        }
        let canary_lc = canary.to_ascii_lowercase();
        if hosts.contains(&canary_lc) && request_host.as_deref() != Some(canary_lc.as_str())
        {
            return self.emit(
                candidate,
                &param,
                "host-injection",
                Severity::Medium,
                644,
                canary.clone(),
                result.request,
                format!(
                    "host-injection: spoofed {param} reflected as the host of an absolute URL ({canary}) in a server-generated link (password-reset / cache-poisoning vector; reset/cache confirmation is OOB → v8)"
                ),
            );
        }
        Ok(Vec::new())
    }

    /// Sub-oracle B: CRLF response splitting. Injects RAW-`\r\n` payloads into a value-into-header
    /// locus; fires Firm iff a distinct retained `set-cookie` carries the canary cookie, or the body
    /// starts with the forced-split marker. Generic novel-header split stays invisible
    /// (`retain_headers`) — the family's DEGRADED dimension.
    async fn run_crlf(
        &self,
        candidate: &Candidate,
        harness: &Harness,
    ) -> anyhow::Result<Vec<Finding>> {
        let param = param_name(candidate);

        // (a) Set-Cookie split — Set-Cookie is one of the four retained headers.
        if !self.spend() {
            return Ok(Vec::new());
        }
        let id = PROBE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let cookie_canary = format!("evocrlf{id:x}");
        let cookie_payload = format!("x\r\nSet-Cookie: {cookie_canary}=1");
        match harness.inject(candidate, &cookie_payload).await {
            Ok(result) => {
                if result
                    .headers
                    .iter()
                    .any(|(k, v)| k == "set-cookie" && v.contains(&cookie_canary))
                {
                    return self.emit(
                        candidate,
                        &param,
                        "header-injection",
                        Severity::High,
                        113,
                        cookie_payload,
                        result.request,
                        format!(
                            "header-injection: CRLF in {param} injected a distinct Set-Cookie ({cookie_canary}) into the response (HTTP response splitting; novel-header splits bounded by retain_headers → Degraded)"
                        ),
                    );
                }
            }
            Err(
                HarnessError::OutOfScope(_)
                | HarnessError::MethodDenied { .. }
                | HarnessError::DestructiveUrl(_)
                | HarnessError::BudgetExhausted,
            ) => return Ok(Vec::new()),
            Err(HarnessError::Request(e)) => return Err(e),
        }

        // (b) Body split — forced full split; the marker lands at the body start.
        if !self.spend() {
            return Ok(Vec::new());
        }
        let id = PROBE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let body_marker = format!("EVOCRLFBODY{id:x}");
        let body_payload = format!("x\r\n\r\n{body_marker}");
        match harness.inject(candidate, &body_payload).await {
            Ok(result) => {
                if result.body.trim_start().starts_with(&body_marker) {
                    return self.emit(
                        candidate,
                        &param,
                        "header-injection",
                        Severity::High,
                        113,
                        body_payload,
                        result.request,
                        format!(
                            "header-injection: CRLF in {param} forced a full header/body split; injected marker ({body_marker}) materialized at the body start"
                        ),
                    );
                }
            }
            Err(
                HarnessError::OutOfScope(_)
                | HarnessError::MethodDenied { .. }
                | HarnessError::DestructiveUrl(_)
                | HarnessError::BudgetExhausted,
            ) => return Ok(Vec::new()),
            Err(HarnessError::Request(e)) => return Err(e),
        }

        Ok(Vec::new())
    }
}

impl Detector for HeaderInjectionDetector {
    fn name(&self) -> &str {
        "host-injection"
    }

    /// Detector-local candidate widening ([RT:B2] / D42-1 pattern): reuse `CandidateExtractor::extract`
    /// (query/form/id-path + `proto` JSON — the CRLF loci) and ADD a `Locus::Header` candidate per
    /// host-header per page URL (the host-reflection loci). `CandidateExtractor::{extract,is_id_like}`
    /// stay byte-frozen; the widening lives entirely here.
    fn candidates(&self, surface: &AttackSurface) -> Vec<Candidate> {
        let mut cands = CandidateExtractor::extract(surface);

        #[cfg(feature = "proto")]
        {
            cands.extend(super::inject::synth::synthesize_protocol_candidates(surface));
        }

        // Dedup key mirrors CandidateExtractor: (METHOD:url:locus.key()).
        let mut seen: HashSet<String> = cands
            .iter()
            .map(|c| format!("{}:{}:{}", c.method, c.url, c.locus.key()))
            .collect();

        for page in &surface.pages {
            for hname in HOST_HEADERS {
                let locus = Locus::Header {
                    name: (*hname).to_string(),
                };
                let dedup = format!("GET:{}:{}", page.url, locus.key());
                if seen.insert(dedup) {
                    cands.push(Candidate {
                        method: "GET".to_string(),
                        url: page.url.clone(),
                        locus,
                        endpoint_template: page.url.clone(),
                    });
                }
            }
        }
        cands
    }

    fn run<'a>(
        &'a self,
        candidate: &'a Candidate,
        harness: &'a Harness,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<Vec<Finding>>> + Send + 'a>> {
        Box::pin(async move {
            {
                let mut obs = self.obs.lock();
                obs.probed = true;
            }
            match &candidate.locus {
                Locus::Header { .. } => self.run_host_reflection(candidate, harness).await,
                Locus::QueryParam(_) | Locus::FormField { .. } => {
                    self.run_crlf(candidate, harness).await
                }
                #[cfg(feature = "proto")]
                Locus::JsonBody { .. } => self.run_crlf(candidate, harness).await,
                #[allow(unreachable_patterns)]
                _ => Ok(Vec::new()),
            }
        })
    }

    fn family_coverage(&self) -> Vec<FamilyCoverage> {
        let obs = self.obs.lock();
        // D44-3: host-reflection + Set-Cookie/body-split fire Firm, but generic novel-header CRLF split
        // is bounded by retain_headers and reset/cache poisoning are OOB → the top-line is Degraded,
        // never bare Supported.
        let (status, note) = if obs.probed {
            (
                CapabilityStatus::Degraded,
                "host-header reflection into absolute links + CRLF via Set-Cookie/body-split confirmable (Firm); generic novel-header CRLF split bounded by the retain_headers allow-list; reset-poisoning + cache-poisoning Unassessed → v8 (OOB)".to_string(),
            )
        } else {
            (
                CapabilityStatus::NotObserved,
                "no header/host injection candidate was probed".to_string(),
            )
        };
        vec![FamilyCoverage::new("host-injection", status, note)]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Regression (SecReview-v7 Medium): a multibyte char immediately before an empty `scheme://`
    /// must not panic the scheme-word slicing (pre-fix: `p + 1` landed mid-char).
    #[test]
    fn multibyte_prefix_does_not_panic() {
        let _ = absolute_url_hosts("\u{20ac}://evohost.invalid/"); // must not panic
    }

    #[test]
    fn fresh_detector_reports_not_observed() {
        let d = HeaderInjectionDetector::new();
        let cov = d.family_coverage();
        assert_eq!(cov.len(), 1);
        assert_eq!(cov[0].family, "host-injection");
        assert_eq!(cov[0].status, CapabilityStatus::NotObserved);
    }

    #[test]
    fn absolute_url_hosts_parses_link_positions_only() {
        // Absolute + scheme-relative URLs → host extracted.
        let body = r#"<a href="https://evohostbeef.invalid/reset">reset</a>
                      <base href="//evohostbeef.invalid/">
                      <link rel="canonical" href="http://other.example/x">"#;
        let hosts = absolute_url_hosts(body);
        assert!(hosts.iter().any(|h| h == "evohostbeef.invalid"));
        assert!(hosts.iter().any(|h| h == "other.example"));
    }

    #[test]
    fn absolute_url_hosts_rejects_bare_hostname_in_prose() {
        // Canary appears only as inert body text (no scheme, no leading //) → NOT a URL host.
        let body = "<p>Your host header was: evohostbeef.invalid (ignored)</p>";
        let hosts = absolute_url_hosts(body);
        assert!(
            !hosts.iter().any(|h| h == "evohostbeef.invalid"),
            "bare hostname in prose must not be treated as a URL host: {hosts:?}"
        );
    }
}
