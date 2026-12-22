//! Open-redirect detector (REDIR-01, CWE-601).
//!
//! **Send monopoly (ENGINE-02 / REVIEW-03)**: this module never touches the HTTP client directly.
//! Every probe rides `Harness::inject`; no `reqwest`/`.send()`/`.execute()` token appears here.
//!
//! ## Off-origin oracle (REDIR-01, [RT:m2])
//! A body substring is NEVER a finding. Each probe injects a unique off-origin canary host
//! `evoredir<id>.invalid` (RFC 6761 reserved TLD ⇒ off-origin from any real target by construction)
//! into a redirect-target parameter. Confirmation parses the redirect **target host**, never inert
//! body text:
//! - **`Location` header (server-side, FIRM):** the harness client is built `redirect(none())`, so a
//!   3xx keeps its `location` in [`HarnessResult::headers`]. The value is resolved (absolute, or
//!   joined against the request URL when relative) and its host compared: a host equal to the canary
//!   ⇒ the server redirects off-origin to our canary ⇒ **Firm** finding.
//! - **`<meta http-equiv="refresh">` (server-side, FIRM):** same host-parse on the `url=` target.
//! - **Same-origin / relative redirect:** the target host is the request host (or absent) ⇒ **no
//!   finding** — this is exactly what makes the same-origin negative control distinguishable.
//! - **JS navigation (`location=…`) → `DiscoveryOnly` ([RT] D42-2):** a `<script>location=<canary>`
//!   cannot be confirmed without executing JS (the opt-in Tier-5 browser). It is recorded as a
//!   `DiscoveryOnly` observation and emits **no** finding — never a fabricated redirect.

use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};

use parking_lot::Mutex;
use url::Url;

use super::candidate::{Candidate, CandidateExtractor};
use super::findings::{Confidence, Finding, SendVerdict, Severity, Skipped};
use super::harness::{Harness, HarnessError};
use super::inject::budget::FamilyBudgets;
use super::inject::coverage::FamilyCoverage;
use super::inject::param_name;
use super::Detector;
use crate::capability::CapabilityStatus;
use crate::report::AttackSurface;

/// Probe counter — makes every canary host grep-unique across concurrent runs (mirrors `xss.rs`).
static PROBE_COUNTER: AtomicUsize = AtomicUsize::new(0);

/// Open-redirect payload templates (PayloadsAllTheThings Open-Redirect). `%CANARY%` is replaced by
/// the per-probe off-origin canary host; each form exercises a distinct parser/normalizer confusion.
const REDIRECT_PAYLOADS: &[&str] = &[
    "https://%CANARY%/",          // absolute off-origin
    "//%CANARY%/",                // scheme-relative
    "https:/%CANARY%",           // missing-slash normalization
    "/\\%CANARY%",               // backslash → slash normalization
    "https://target.example@%CANARY%/", // userinfo confusion (host is still the canary)
];

/// Accumulated observation for the honest per-family coverage row.
#[derive(Default)]
struct Obs {
    /// At least one probe confirmed an off-origin `Location`/meta redirect (→ `Supported`).
    fired: bool,
    /// The canary reflected only into a JS navigation (unconfirmable in-band → `DiscoveryOnly`).
    js_nav_only: bool,
    /// At least one candidate was probed.
    probed: bool,
}

/// Open-redirect detector.
pub struct OpenRedirectDetector {
    /// Reported `endpoint|param` pairs for dedup.
    seen: Mutex<HashSet<String>>,
    /// Reserved per-family probe budget (bounded, non-starving).
    budgets: FamilyBudgets,
    /// Coverage observations for `family_coverage()`.
    obs: Mutex<Obs>,
    /// The fields this run could not test (refused by a gate, or answered with a cut body).
    skipped: Mutex<Skipped>,
}

impl OpenRedirectDetector {
    /// Construct a fresh open-redirect detector.
    pub fn new() -> Self {
        Self {
            seen: Mutex::new(HashSet::new()),
            budgets: FamilyBudgets::with_defaults(),
            obs: Mutex::new(Obs::default()),
            skipped: Mutex::new(Skipped::default()),
        }
    }

    /// Spend one unit of the reserved `open-redirect` partition; `false` when exhausted.
    fn spend(&self) -> bool {
        match self.budgets.for_family("open-redirect") {
            Some(eb) => eb.try_spend_one().is_ok(),
            None => true,
        }
    }
}

impl Default for OpenRedirectDetector {
    fn default() -> Self {
        Self::new()
    }
}

/// The redirect target host implied by a `Location` value, resolved against the request URL when
/// the value is relative. Returns `None` when the value has no host after resolution (a same-origin
/// relative path like `/dashboard` resolves to the request host — handled by the caller's compare).
fn location_host(request_url: &Url, location: &str) -> Option<String> {
    if let Ok(abs) = Url::parse(location) {
        return abs.host_str().map(str::to_string);
    }
    // Relative Location — resolve against the request URL. A path-only relative redirect resolves to
    // the request host (same-origin), which the caller rejects.
    request_url
        .join(location)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
}

/// Extract the `url=` target host from the first `<meta http-equiv="refresh" content="0;url=…">`.
fn meta_refresh_host(request_url: &Url, body: &str) -> Option<String> {
    let lower = body.to_ascii_lowercase();
    let meta_pos = lower.find("http-equiv=\"refresh\"").or_else(|| lower.find("http-equiv='refresh'"))?;
    let after = &lower[meta_pos..];
    let content_pos = after.find("content=")?;
    let content = &after[content_pos + "content=".len()..];
    // The content attribute is quoted; take up to the closing quote.
    let quote = content.chars().next()?;
    let rest = &content[quote.len_utf8()..];
    let inner_end = rest.find(quote)?;
    let inner = &rest[..inner_end];
    let url_pos = inner.find("url=")?;
    let target = inner[url_pos + "url=".len()..].trim();
    location_host(request_url, target)
}

/// Does `body` navigate to `canary` via a JS assignment (`location=…` / `location.href=…` /
/// `window.location…=…`)? Used only to classify a `DiscoveryOnly` observation — never a finding.
fn js_navigates_to(body: &str, canary: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    let canary = canary.to_ascii_lowercase();
    for marker in ["location=", "location.href", "location.replace", "location.assign", "window.location"] {
        let mut from = 0;
        while let Some(rel) = lower[from..].find(marker) {
            let idx = from + rel;
            // Look at a bounded window after the marker for the canary host.
            let mut end = (idx + marker.len() + 200).min(lower.len());
            while end > idx && !lower.is_char_boundary(end) {
                end -= 1;
            }
            if lower[idx..end].contains(&canary) {
                return true;
            }
            from = idx + marker.len();
        }
    }
    false
}

impl OpenRedirectDetector {
    /// Record the dedup triple and build the single Firm finding.
    fn emit(
        &self,
        candidate: &Candidate,
        param: String,
        payload: String,
        request: super::findings::ReproducibleRequest,
        evidence: String,
    ) -> anyhow::Result<Vec<Finding>> {
        let triple = candidate.dedup_key(&param);
        {
            let mut seen = self.seen.lock();
            if !seen.insert(triple) {
                return Ok(Vec::new());
            }
        }
        {
            let mut obs = self.obs.lock();
            obs.fired = true;
            obs.probed = true;
        }
        Ok(vec![Finding {
            kind: "open-redirect".to_string(),
            severity: Severity::Medium,
            confidence: Confidence::Firm,
            cwe: Some(601),
            endpoint: candidate.endpoint_template.clone(),
            param,
            payload,
            evidence,
            request,
        }])
    }
}

/// Judge one send: a refusal or a cut body ends this field (counted in `skipped`, never read as an
/// empty answer); a request error is the caller's error. Unlike the body readers, a cut body does not
/// end the field here: the `Location` header arrived whole and is what the oracle reads (the cut is
/// still counted, since a meta-refresh in the lost body cannot be seen). A send that went out marks the family probed.
macro_rules! gate_or_return {
    ($self:expr, $sent:expr) => {{
        let sent = $sent;
        let (refused, _cut) = match $self.skipped.lock().judge(&sent) {
            SendVerdict::Refused(_) => (true, false),
            SendVerdict::Cut(_) => (false, true),
            SendVerdict::Judged(_) | SendVerdict::Failed(_) => (false, false),
        };
        if !refused {
            $self.obs.lock().probed = true;
        }
        if refused {
            return Ok(Vec::new());
        }
        match sent {
            Ok(r) => r,
            Err(HarnessError::Request(e)) => return Err(e),
            Err(_) => unreachable!("a refusal returned above"),
        }
    }};
}

impl Detector for OpenRedirectDetector {
    fn name(&self) -> &str {
        "open-redirect"
    }

    fn candidates(&self, surface: &AttackSurface) -> Vec<Candidate> {
        let cands = CandidateExtractor::extract(surface);
        // Protocol surface (JSON-body loci) when `proto` is on (P40 synthesis helper).
        #[cfg(feature = "proto")]
        let cands = {
            let mut cands = cands;
            cands.extend(super::inject::synth::synthesize_protocol_candidates(surface));
            cands
        };
        cands
    }

    fn run<'a>(
        &'a self,
        candidate: &'a Candidate,
        harness: &'a Harness,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<Vec<Finding>>> + Send + 'a>> {
        Box::pin(async move {
            let param = param_name(candidate);
            let triple = candidate.dedup_key(&param);
            {
                let seen = self.seen.lock();
                if seen.contains(&triple) {
                    return Ok(Vec::new());
                }
            }
            let request_url = match Url::parse(&candidate.url) {
                Ok(u) => u,
                Err(_) => return Ok(Vec::new()),
            };
            let request_host = request_url.host_str().map(str::to_string);

            let mut js_nav_here = false;
            for tmpl in REDIRECT_PAYLOADS {
                if !self.spend() {
                    break;
                }
                let id = PROBE_COUNTER.fetch_add(1, Ordering::Relaxed);
                let canary = format!("evoredir{id:x}.invalid");
                let payload = tmpl.replace("%CANARY%", &canary);

                let result = gate_or_return!(self, harness.inject(candidate, &payload).await);

                // ── FIRM: off-origin Location header (server-side 3xx via redirect(none())) ──
                let location = result
                    .headers
                    .iter()
                    .find(|(k, _)| k == "location")
                    .map(|(_, v)| v.clone());
                if let Some(loc) = &location
                    && let Some(host) = location_host(&request_url, loc)
                    && host.eq_ignore_ascii_case(&canary)
                    && Some(&host) != request_host.as_ref()
                {
                    return self.emit(
                        candidate,
                        param,
                        payload,
                        result.request,
                        format!(
                            "open-redirect: server 3xx Location resolves off-origin to canary host {canary} (status {})",
                            result.status
                        ),
                    );
                }

                // ── FIRM: off-origin <meta refresh> target ──
                if let Some(host) = meta_refresh_host(&request_url, &result.body)
                    && host.eq_ignore_ascii_case(&canary)
                    && Some(&host) != request_host.as_ref()
                {
                    return self.emit(
                        candidate,
                        param,
                        payload,
                        result.request,
                        format!("open-redirect: <meta refresh> target resolves off-origin to canary host {canary}"),
                    );
                }

                // ── DiscoveryOnly: JS navigation to the canary (unconfirmable in-band) ──
                if js_navigates_to(&result.body, &canary) {
                    js_nav_here = true;
                }
            }

            if js_nav_here {
                let mut obs = self.obs.lock();
                obs.js_nav_only = true;
            }
            Ok(Vec::new())
        })
    }

    fn family_coverage(&self) -> Vec<FamilyCoverage> {
        let obs = self.obs.lock();
        let skipped = self.skipped.lock();
        let (status, note) = if obs.fired {
            (
                CapabilityStatus::Supported,
                "off-origin redirect confirmed via Location header / meta-refresh host parse (Firm)".to_string(),
            )
        } else if obs.js_nav_only {
            (
                CapabilityStatus::DiscoveryOnly,
                "canary observed in a JS navigation only; in-band confirmation needs the opt-in browser (Tier-5) → v8".to_string(),
            )
        } else {
            (
                skipped.status(obs.probed, CapabilityStatus::NotObserved),
                if obs.probed {
                    "probed redirect-target parameters with off-origin canaries; no off-origin redirect observed"
                } else {
                    "no redirect-target parameter was probed"
                }
                .to_string(),
            )
        };
        let note = skipped.annotate(&note);
        vec![FamilyCoverage::new("open-redirect", status, note)]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Regression (SecReview-v7 Medium): attacker-controlled multibyte response bodies must not
    /// panic the char-boundary slicing in meta_refresh_host / js_navigates_to (run_scan does not
    /// catch panics, so a panic here would abort the whole scan).
    #[test]
    fn multibyte_body_does_not_panic() {
        let req = Url::parse("http://target.example/go").unwrap();
        // `content=` value starting with a multibyte char (pre-fix: `content[1..]` sliced mid-char).
        let body = "<meta http-equiv=\"refresh\" content=\u{20ac}0;url=x\">";
        let _ = meta_refresh_host(&req, body); // must not panic
        // JS window whose +200-byte scan boundary lands inside a multibyte char.
        let js = format!("location={}\u{20ac}tail", "a".repeat(199));
        let _ = js_navigates_to(&js, "evoredirx.invalid"); // must not panic
    }

    /// Same-origin / relative Location resolves to the request host, never the canary → no fire.
    #[test]
    fn relative_location_resolves_same_origin() {
        let req = Url::parse("http://target.example/go?next=x").unwrap();
        assert_eq!(location_host(&req, "/dashboard").as_deref(), Some("target.example"));
        assert_eq!(location_host(&req, "next-page").as_deref(), Some("target.example"));
    }

    /// An absolute off-origin Location exposes the off-origin host.
    #[test]
    fn absolute_location_exposes_offorigin_host() {
        let req = Url::parse("http://target.example/go?next=x").unwrap();
        assert_eq!(
            location_host(&req, "https://evoredir1a.invalid/").as_deref(),
            Some("evoredir1a.invalid")
        );
        assert_eq!(
            location_host(&req, "//evoredir1a.invalid/").as_deref(),
            Some("evoredir1a.invalid")
        );
    }

    /// The meta-refresh parser extracts the `url=` target host.
    #[test]
    fn meta_refresh_host_parses_target() {
        let req = Url::parse("http://target.example/go").unwrap();
        let body = r#"<html><head><meta http-equiv="refresh" content="0;url=https://evoredirx.invalid/p"></head></html>"#;
        assert_eq!(meta_refresh_host(&req, body).as_deref(), Some("evoredirx.invalid"));
    }

    /// JS-navigation detection recognizes a `location=` assignment to the canary.
    #[test]
    fn js_navigation_detected() {
        assert!(js_navigates_to("<script>location='https://evoredirz.invalid/'</script>", "evoredirz.invalid"));
        assert!(js_navigates_to("<script>window.location.href = \"//evoredirz.invalid\"</script>", "evoredirz.invalid"));
        assert!(!js_navigates_to("<p>evoredirz.invalid</p>", "evoredirz.invalid"));
    }

    /// A fresh detector (no probes) reports its family present but NotObserved (never omitted).
    #[test]
    fn fresh_detector_reports_not_observed() {
        let d = OpenRedirectDetector::new();
        let cov = d.family_coverage();
        assert_eq!(cov.len(), 1);
        assert_eq!(cov[0].family, "open-redirect");
        assert_eq!(cov[0].status, CapabilityStatus::NotObserved);
    }
}
