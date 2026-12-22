//! CSRF detector (CSRF-01, CWE-352, v9.0).
//!
//! **Send monopoly (ENGINE-02 / REVIEW-03 / [RT:sec-verified])**: never touches the HTTP client
//! directly. The only egress is `Harness::observe` (a gated read-only GET) to read the app's Set-Cookie;
//! no `reqwest`/`.send()`/`.execute()` token appears here.
//!
//! ## Passive, non-destructive oracle (CSRF-01, [RT:sev])
//! Two black-box signals, NEVER executing the state change:
//! - **Missing anti-CSRF token:** a state-changing form (method ∉ GET/HEAD/OPTIONS) whose inputs carry
//!   no CSRF-token-named field (structural over the SHIPPED `surface.forms[]` — no new scrape).
//! - **Weak session cookie:** a Set-Cookie (read via a gated `observe`) parsed with the `cookie` crate
//!   that lacks `SameSite`(Lax/Strict) or (on HTTPS) `Secure`.
//!
//! Severity is evidence-gated ([RT:sev]): a missing-token form **plus** a session cookie that is NOT
//! `SameSite`(Lax/Strict)-defended ⇒ **Firm/Medium** (the request is cross-site-forgeable). A missing
//! token but a `SameSite`(Lax/Strict) cookie — or no session cookie observed to prove exploitability —
//! ceilings at **Degraded** (SameSite is a browser-enforced defense; a missing token is then
//! defense-in-depth only). **Active** confirmation (replaying the state change without the token) is
//! intrinsically destructive ⇒ `PolicyBlocked` (never fired; needs `--allow-destructive`).

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;

use parking_lot::Mutex;
use url::Url;

use super::budget::FamilyBudgets;
use super::coverage::FamilyCoverage;
use crate::capability::CapabilityStatus;
use crate::detect::Detector;
use crate::detect::candidate::{Candidate, Locus};
use crate::detect::findings::{Confidence, Finding, Severity};
use crate::detect::harness::{Harness, HarnessError};
use crate::report::AttackSurface;

/// Substrings (case-insensitive) that mark a form field as an anti-CSRF token. Presence of any such
/// field makes the form NOT a missing-token candidate (conservative — avoids false positives).
const CSRF_TOKEN_NAMES: &[&str] = &[
    "csrf",
    "xsrf",
    "authenticity_token",
    "requestverificationtoken",
    "csrfmiddlewaretoken",
    "_token",
];

fn is_csrf_token_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    CSRF_TOKEN_NAMES.iter().any(|t| n.contains(t))
}

/// Is a form method state-changing (a CSRF surface)? GET/HEAD/OPTIONS are safe/idempotent reads.
fn is_state_changing(method: &str) -> bool {
    !matches!(method.to_ascii_uppercase().as_str(), "GET" | "HEAD" | "OPTIONS")
}

/// One state-changing form recorded for a page URL.
#[derive(Clone)]
struct CsrfForm {
    action: String,
    has_token: bool,
}

#[derive(Default)]
struct Obs {
    /// At least one state-changing form exists on the surface.
    has_surface: bool,
    /// At least one candidate URL was probed.
    probed: bool,
    /// A Firm CSRF (missing token + undefended session cookie) was confirmed.
    firm: bool,
    /// A Degraded/report-only weakness was observed.
    degraded: bool,
}

/// CSRF detector.
pub struct CsrfDetector {
    /// Page URL → its state-changing forms (recorded in `candidates()`).
    targets: Mutex<HashMap<String, Vec<CsrfForm>>>,
    /// Reported page URLs for dedup.
    seen: Mutex<HashSet<String>>,
    /// Reserved per-family probe budget (bounded, non-starving).
    budgets: FamilyBudgets,
    /// Coverage observations.
    obs: Mutex<Obs>,
}

impl CsrfDetector {
    pub fn new() -> Self {
        Self {
            targets: Mutex::new(HashMap::new()),
            seen: Mutex::new(HashSet::new()),
            budgets: FamilyBudgets::with_defaults(),
            obs: Mutex::new(Obs::default()),
        }
    }

    fn spend(&self) -> bool {
        match self.budgets.for_family("csrf") {
            Some(eb) => eb.try_spend_one().is_ok(),
            None => true,
        }
    }

    // the arguments are the parts of one finding; a parameter struct would only move them
    #[allow(clippy::too_many_arguments)]
    fn emit(
        &self,
        candidate: &Candidate,
        param: &str,
        payload: String,
        request: crate::detect::findings::ReproducibleRequest,
        severity: Severity,
        firm: bool,
        evidence: String,
    ) -> anyhow::Result<Vec<Finding>> {
        {
            let mut seen = self.seen.lock();
            if !seen.insert(candidate.url.clone()) {
                return Ok(Vec::new());
            }
        }
        {
            let mut obs = self.obs.lock();
            if firm {
                obs.firm = true;
            } else {
                obs.degraded = true;
            }
        }
        Ok(vec![Finding {
            kind: "csrf".to_string(),
            severity,
            confidence: if firm { Confidence::Firm } else { Confidence::Tentative },
            cwe: Some(352),
            endpoint: candidate.endpoint_template.clone(),
            param: param.to_string(),
            payload,
            evidence,
            request,
        }])
    }
}

impl Default for CsrfDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl Detector for CsrfDetector {
    fn name(&self) -> &str {
        "csrf"
    }

    /// Structural scan of the SHIPPED `surface.forms[]`: record every state-changing form (+ whether it
    /// already carries an anti-CSRF token) per page URL, and emit one observe candidate per such URL.
    fn candidates(&self, surface: &AttackSurface) -> Vec<Candidate> {
        let mut map: HashMap<String, Vec<CsrfForm>> = HashMap::new();
        for pf in &surface.forms {
            if !is_state_changing(&pf.form.method) {
                continue;
            }
            let has_token = pf.form.inputs.iter().any(|i| is_csrf_token_name(&i.name));
            map.entry(pf.url.to_string()).or_default().push(CsrfForm {
                action: pf.form.action.to_string(),
                has_token,
            });
        }
        {
            let mut obs = self.obs.lock();
            obs.has_surface = !map.is_empty();
        }
        let mut cands = Vec::new();
        for url in map.keys() {
            cands.push(Candidate {
                method: "GET".to_string(),
                url: url.clone(),
                // Marker only — `run()` uses `harness.observe(url)` (the locus is not injected).
                locus: Locus::Header {
                    name: "cookie-observe".to_string(),
                },
                endpoint_template: url.clone(),
            });
        }
        *self.targets.lock() = map;
        cands
    }

    fn run<'a>(
        &'a self,
        candidate: &'a Candidate,
        harness: &'a Harness,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<Vec<Finding>>> + Send + 'a>> {
        Box::pin(async move {
            {
                let seen = self.seen.lock();
                if seen.contains(&candidate.url) {
                    return Ok(Vec::new());
                }
            }
            let forms = match self.targets.lock().get(&candidate.url) {
                Some(f) => f.clone(),
                None => return Ok(Vec::new()),
            };
            {
                self.obs.lock().probed = true;
            }
            if !self.spend() {
                return Ok(Vec::new());
            }

            // Read the app's Set-Cookie via a gated read-only GET (no state change).
            let result = match harness.observe(&candidate.url).await {
                Ok(r) => r,
                Err(
                    HarnessError::OutOfScope(_)
                    | HarnessError::MethodDenied { .. }
                    | HarnessError::DestructiveUrl(_)
                    | HarnessError::BudgetExhausted,
                ) => return Ok(Vec::new()),
                Err(HarnessError::Request(e)) => return Err(e),
            };

            let is_https = Url::parse(&candidate.url)
                .map(|u| u.scheme() == "https")
                .unwrap_or(false);

            // Parse every Set-Cookie the app set. `cookie_observed` = a session context exists;
            // `same_site_defended` = at least one cookie is SameSite=Lax/Strict; `weak_cookie` = a
            // cookie lacks SameSite or (on https) Secure.
            let mut cookie_observed = false;
            let mut same_site_defended = false;
            let mut weak_cookie = false;
            for (k, v) in &result.headers {
                if k != "set-cookie" {
                    continue;
                }
                cookie_observed = true;
                if let Ok(c) = cookie::Cookie::parse(v.as_str()) {
                    match c.same_site() {
                        Some(cookie::SameSite::Strict) | Some(cookie::SameSite::Lax) => {
                            same_site_defended = true;
                        }
                        _ => weak_cookie = true,
                    }
                    if is_https && c.secure() != Some(true) {
                        weak_cookie = true;
                    }
                } else {
                    // Unparseable Set-Cookie → treat as no SameSite defense (conservative).
                    weak_cookie = true;
                }
            }

            let untokened: Vec<&CsrfForm> = forms.iter().filter(|f| !f.has_token).collect();

            if let Some(f) = untokened.first() {
                if cookie_observed && !same_site_defended {
                    // Firm: state-changing form without a token, and the session cookie is
                    // cross-site-forgeable (no SameSite Lax/Strict).
                    return self.emit(
                        candidate,
                        "form",
                        f.action.clone(),
                        result.request,
                        Severity::Medium,
                        true,
                        format!(
                            "csrf: state-changing form (action `{}`) has no anti-CSRF token AND the session cookie is not SameSite(Lax/Strict)-defended — cross-site-forgeable (CWE-352). Active confirmation is destructive → PolicyBlocked.",
                            f.action
                        ),
                    );
                }
                // Degraded ceiling: missing token but SameSite-defended, or no session cookie observed
                // to prove exploitability.
                let reason = if same_site_defended {
                    "the session cookie is SameSite(Lax/Strict)-defended (browser-enforced), so the missing token is defense-in-depth only"
                } else {
                    "no session cookie was observed, so cross-site forgeability is not confirmable in-band"
                };
                return self.emit(
                    candidate,
                    "form",
                    f.action.clone(),
                    result.request,
                    Severity::Low,
                    false,
                    format!(
                        "csrf: state-changing form (action `{}`) has no anti-CSRF token, but {reason} — Degraded. Active confirmation is destructive → PolicyBlocked.",
                        f.action
                    ),
                );
            }

            // No untokened form; report a standalone weak-cookie signal if present.
            if weak_cookie {
                return self.emit(
                    candidate,
                    "cookie",
                    String::new(),
                    result.request,
                    Severity::Low,
                    false,
                    "csrf: a session cookie lacks SameSite (Lax/Strict) or (on HTTPS) the Secure attribute — weakens CSRF/exfiltration defenses (CWE-352, report-only)".to_string(),
                );
            }

            Ok(Vec::new())
        })
    }

    fn family_coverage(&self) -> Vec<FamilyCoverage> {
        let obs = self.obs.lock();
        let (status, note) = if !obs.has_surface {
            (
                CapabilityStatus::Unavailable,
                "no state-changing form surface to assess for CSRF".to_string(),
            )
        } else if obs.firm {
            (
                CapabilityStatus::Supported,
                "missing anti-CSRF token confirmed on a state-changing form with an undefended session cookie (active confirm PolicyBlocked)".to_string(),
            )
        } else if obs.degraded {
            (
                CapabilityStatus::Degraded,
                "CSRF weakness observed but ceilinged (SameSite-defended, no session cookie, or cookie-attribute only); active confirm is destructive → PolicyBlocked".to_string(),
            )
        } else {
            (
                CapabilityStatus::NotObserved,
                "assessed state-changing forms; all carried an anti-CSRF token and cookies were SameSite-defended".to_string(),
            )
        };
        vec![FamilyCoverage::new("csrf", status, note)]
    }
}
