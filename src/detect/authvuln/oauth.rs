//! OAuth2-flow abuse detector (OAUTH-01 redirect_uri / OAUTH-02 flow-integrity, v9.0).
//!
//! **Send monopoly (ENGINE-02 / REVIEW-03 / [RT:sec-verified])**: never touches the HTTP client
//! directly. The redirect_uri probe rides `Harness::inject`; no `reqwest`/`.send()`/`.execute()` token
//! appears here.
//!
//! ## redirect_uri open-redirect oracle (OAUTH-01, `kind:"oauth-redirect"`, CWE-601)
//! An authorize endpoint (recognized by its standard OAuth params — `redirect_uri` + `client_id` or
//! `response_type`) is probed with an **off-origin** `redirect_uri` (a random `evooauth<id>.invalid`
//! host) via `Locus::QueryParam("redirect_uri")`. The harness client is `redirect(none())`, so a 3xx
//! keeps its `Location`; if the redirect authority resolves to the injected off-origin canary host ⇒
//! **Firm/High** (the server honors an unregistered off-origin `redirect_uri`). The **grant is never
//! completed** (one request, redirects off, no code exchanged). FP guard: the random canary host means
//! a validating endpoint (which redirects to an error / the registered URI) never matches.
//!
//! ## flow-integrity oracle (OAUTH-02, `kind:"oauth-flow"`, CWE-1275, observational ⇒ Degraded)
//! Config-observational weaknesses read from the crawled authorize URL (no grant, no token capture,
//! SEC-02): implicit-flow token exposure (`response_type=token` ⇒ token in the URL fragment), a missing
//! `state` (CSRF-on-OAuth), and an absent PKCE `code_challenge`. These cannot be end-to-end
//! harness-confirmed black-box, so they ship honestly as `Degraded`, never Firm.

use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};

use parking_lot::Mutex;
use url::Url;

use super::budget::FamilyBudgets;
use super::coverage::FamilyCoverage;
use crate::capability::CapabilityStatus;
use crate::detect::Detector;
use crate::detect::candidate::{Candidate, Locus};
use crate::detect::findings::{Confidence, Finding, Severity, Skipped};
use crate::detect::harness::{Harness, HarnessError};
use crate::report::AttackSurface;

static PROBE_COUNTER: AtomicUsize = AtomicUsize::new(0);

/// Does `url` look like an OAuth2 authorize endpoint? Recognized by the standard param set.
fn is_authorize_endpoint(url: &Url) -> bool {
    let mut has_redirect = false;
    let mut has_client_or_rt = false;
    for (k, _) in url.query_pairs() {
        match k.as_ref() {
            "redirect_uri" => has_redirect = true,
            "client_id" | "response_type" => has_client_or_rt = true,
            _ => {}
        }
    }
    has_redirect && has_client_or_rt
}

/// The redirect target host implied by a `Location` value, resolved against the request URL when the
/// value is relative (mirrors `open_redirect::location_host`).
fn location_host(request_url: &Url, location: &str) -> Option<String> {
    if let Ok(abs) = Url::parse(location) {
        return abs.host_str().map(str::to_string);
    }
    if let Ok(joined) = request_url.join(location) {
        return joined.host_str().map(str::to_string);
    }
    None
}

#[derive(Default)]
struct Obs {
    /// A candidate was run (the surface has an authorize endpoint).
    seen: bool,
    /// A request was sent to one.
    probed: bool,
    /// Requests that were refused or failed, by reason.
    skipped: Skipped,
    firm: bool,
    degraded: bool,
}

/// OAuth2-flow abuse detector.
pub struct OAuthDetector {
    seen_redirect: Mutex<HashSet<String>>,
    seen_flow: Mutex<HashSet<String>>,
    budgets: FamilyBudgets,
    obs: Mutex<Obs>,
}

impl OAuthDetector {
    pub fn new() -> Self {
        Self {
            seen_redirect: Mutex::new(HashSet::new()),
            seen_flow: Mutex::new(HashSet::new()),
            budgets: FamilyBudgets::with_defaults(),
            obs: Mutex::new(Obs::default()),
        }
    }

    fn spend(&self) -> bool {
        match self.budgets.for_family("oauth") {
            Some(eb) => eb.try_spend_one().is_ok(),
            None => true,
        }
    }
}

impl Default for OAuthDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl Detector for OAuthDetector {
    fn name(&self) -> &str {
        "oauth"
    }

    /// One `Locus::QueryParam("redirect_uri")` candidate per crawled authorize endpoint URL.
    fn candidates(&self, surface: &AttackSurface) -> Vec<Candidate> {
        let mut cands = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        for page in &surface.pages {
            let Ok(url) = Url::parse(&page.url) else {
                continue;
            };
            if is_authorize_endpoint(&url) && seen.insert(page.url.clone()) {
                cands.push(Candidate {
                    method: "GET".to_string(),
                    url: page.url.clone(),
                    locus: Locus::QueryParam("redirect_uri".to_string()),
                    endpoint_template: page.url.clone(),
                });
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
            self.obs.lock().seen = true;
            let request_url = match Url::parse(&candidate.url) {
                Ok(u) => u,
                Err(_) => return Ok(Vec::new()),
            };
            let request_host = request_url.host_str().map(str::to_string);
            let mut findings = Vec::new();

            // ── OAUTH-02: flow-integrity (observational ⇒ Degraded), from the crawled URL query ──
            {
                let mut weaknesses: Vec<&str> = Vec::new();
                let mut has_state = false;
                let mut has_pkce = false;
                let mut implicit = false;
                for (k, v) in request_url.query_pairs() {
                    match k.as_ref() {
                        "state" => has_state = true,
                        "code_challenge" => has_pkce = true,
                        "response_type" if v.split_whitespace().any(|t| t == "token") => {
                            implicit = true;
                        }
                        _ => {}
                    }
                }
                if implicit {
                    weaknesses.push("implicit flow (response_type=token) exposes the access token in the URL fragment");
                }
                if !has_state {
                    weaknesses.push("missing `state` parameter (no CSRF binding on the OAuth flow)");
                }
                if !has_pkce {
                    weaknesses.push("absent PKCE `code_challenge` (public clients are exposed to code interception)");
                }
                if !weaknesses.is_empty() {
                    let key = candidate.dedup_key("authorize");
                    let mut seen = self.seen_flow.lock();
                    if seen.insert(key) {
                        drop(seen);
                        self.obs.lock().degraded = true;
                        findings.push(Finding {
                            kind: "oauth-flow".to_string(),
                            severity: Severity::Low,
                            confidence: Confidence::Tentative,
                            cwe: Some(1275),
                            endpoint: candidate.endpoint_template.clone(),
                            param: "authorize".to_string(),
                            payload: String::new(),
                            evidence: format!(
                                "oauth-flow (observational, Degraded): {} (no grant completed; no token captured — SEC-02)",
                                weaknesses.join("; ")
                            ),
                            request: crate::detect::findings::ReproducibleRequest::build(
                                "GET",
                                &candidate.url,
                                Vec::new(),
                                None,
                            ),
                        });
                    }
                }
            }

            // ── OAUTH-01: redirect_uri off-origin oracle (Firm) ──
            if !self.spend() {
                self.obs.lock().skipped.refusal(&HarnessError::BudgetExhausted);
            } else {
                let id = PROBE_COUNTER.fetch_add(1, Ordering::Relaxed);
                let canary = format!("evooauth{id:x}.invalid");
                let payload = format!("https://{canary}/cb");
                match harness.inject(candidate, &payload).await {
                    Ok(result) => {
                        self.obs.lock().probed = true;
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
                            let key = candidate.dedup_key("redirect_uri");
                            let mut seen = self.seen_redirect.lock();
                            if seen.insert(key) {
                                drop(seen);
                                self.obs.lock().firm = true;
                                findings.push(Finding {
                                    kind: "oauth-redirect".to_string(),
                                    severity: Severity::High,
                                    confidence: Confidence::Firm,
                                    cwe: Some(601),
                                    endpoint: candidate.endpoint_template.clone(),
                                    param: "redirect_uri".to_string(),
                                    payload,
                                    evidence: format!(
                                        "oauth-redirect: the authorize endpoint honors an off-origin redirect_uri — the 3xx Location resolves to the injected canary host {canary} (status {}); grant NOT completed (CWE-601)",
                                        result.status
                                    ),
                                    request: result.request,
                                });
                            }
                        }
                    }
                    Err(HarnessError::Request(e)) => return Err(e),
                    // a gate refused it: nothing was sent, and the row says so
                    Err(e) => self.obs.lock().skipped.refusal(&e),
                }
            }

            Ok(findings)
        })
    }

    fn family_coverage(&self) -> Vec<FamilyCoverage> {
        let obs = self.obs.lock();
        let (status, note) = if !obs.seen {
            (
                CapabilityStatus::Unavailable,
                "no OAuth2 authorize endpoint discovered in the surface".to_string(),
            )
        } else if obs.firm {
            (
                CapabilityStatus::Supported,
                "off-origin redirect_uri honored by an authorize endpoint (Firm); flow-integrity weaknesses observational".to_string(),
            )
        } else if obs.degraded {
            (
                CapabilityStatus::Degraded,
                "flow-integrity weakness observed (implicit/state/PKCE), config-observational only; no off-origin redirect_uri confirmed".to_string(),
            )
        } else {
            (
                obs.skipped.status(obs.probed, CapabilityStatus::NotObserved),
                if obs.skipped.total() == 0 {
                    "probed authorize endpoint(s); redirect_uri validated and no flow-integrity weakness observed".to_string()
                } else {
                    "the redirect_uri probe was not sent to every authorize endpoint".to_string()
                },
            )
        };
        let note = obs.skipped.annotate(&note);
        vec![FamilyCoverage::new("oauth", status, note)]
    }
}
