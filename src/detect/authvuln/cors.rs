//! CORS misconfiguration detector (CORS-01, CWE-942, v9.0).
//!
//! **Send monopoly (ENGINE-02 / REVIEW-03 / [RT:sec-verified])**: this module never touches the HTTP
//! client directly. Every probe rides `Harness::inject`; no `reqwest`/`.send()`/`.execute()` token
//! appears here.
//!
//! ## Active reflection oracle (CORS-01, [RT:sev])
//! An active probe injects an attacker-controlled `Origin` request header (via `Locus::Header{origin}`,
//! through the SAME gated `send()` door) and reads the retained `Access-Control-Allow-Origin` (ACAO) +
//! `Access-Control-Allow-Credentials` (ACAC) response headers (retained only under `authvuln`, P53).
//! Three probes per page: a **random unguessable** origin (`https://evocors<id>.invalid`), the special
//! **`null`** origin, and a **trusted-variant** (`https://<host>.evocors<id>.invalid` — catches naive
//! prefix/suffix Origin validation). FP guard: the random label means a static/echoing `ACAO` can NEVER
//! equal the injected Origin, so a reflection match proves *dynamic* reflection (a baseline diff by
//! construction) — a fixed same-origin `ACAO` never fires.
//!
//! Severity ([RT:sev]): ACAO reflects the injected Origin (or `null`) **AND** `ACAC:true` ⇒ **Firm/High**
//! (a cross-origin site can read credentialed responses). Reflected **without** credentials ⇒ report-only
//! **Low** (no credential exposure). Wildcard `*` **with** credentials ⇒ report-only **Low** (browsers
//! reject `*`+creds, so it is a misconfig signal, not an exploit).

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
use crate::detect::findings::{Confidence, Finding, Severity};
use crate::detect::harness::{Harness, HarnessError};
use crate::report::AttackSurface;

/// Probe counter — makes every injected Origin label grep-unique across concurrent runs.
static PROBE_COUNTER: AtomicUsize = AtomicUsize::new(0);

/// Accumulated observation for the honest per-family coverage row.
#[derive(Default)]
struct Obs {
    /// At least one candidate was probed.
    probed: bool,
    /// A credential-exposing reflection was confirmed (→ `Supported`).
    firm: bool,
    /// A report-only weakness (reflected-no-creds / wildcard+creds) was observed (→ `Degraded`).
    weak: bool,
}

/// CORS misconfiguration detector.
pub struct CorsDetector {
    /// Reported page URLs for dedup (one finding per page).
    seen: Mutex<HashSet<String>>,
    /// Reserved per-family probe budget (bounded, non-starving).
    budgets: FamilyBudgets,
    /// Coverage observations for `family_coverage()`.
    obs: Mutex<Obs>,
}

impl CorsDetector {
    /// Construct a fresh CORS detector.
    pub fn new() -> Self {
        Self {
            seen: Mutex::new(HashSet::new()),
            budgets: FamilyBudgets::with_defaults(),
            obs: Mutex::new(Obs::default()),
        }
    }

    /// Spend one unit of the reserved `cors` partition; `false` when exhausted.
    fn spend(&self) -> bool {
        match self.budgets.for_family("cors") {
            Some(eb) => eb.try_spend_one().is_ok(),
            None => true,
        }
    }

    /// Record the finding once per page and return it.
    fn emit(
        &self,
        candidate: &Candidate,
        origin: String,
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
                obs.weak = true;
            }
        }
        Ok(vec![Finding {
            kind: "cors".to_string(),
            severity,
            confidence: Confidence::Firm,
            cwe: Some(942),
            endpoint: candidate.endpoint_template.clone(),
            param: "header:origin".to_string(),
            payload: origin,
            evidence,
            request,
        }])
    }
}

impl Default for CorsDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl Detector for CorsDetector {
    fn name(&self) -> &str {
        "cors"
    }

    /// Synthesize one `Locus::Header{origin}` candidate per distinct crawled page URL (mirrors
    /// `header_injection`'s host-header widening). Deduped per URL.
    fn candidates(&self, surface: &AttackSurface) -> Vec<Candidate> {
        let mut cands = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        for page in &surface.pages {
            if seen.insert(page.url.clone()) {
                cands.push(Candidate {
                    method: "GET".to_string(),
                    url: page.url.clone(),
                    locus: Locus::Header {
                        name: "origin".to_string(),
                    },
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
            {
                let seen = self.seen.lock();
                if seen.contains(&candidate.url) {
                    return Ok(Vec::new());
                }
            }
            {
                self.obs.lock().probed = true;
            }
            let request_url = match Url::parse(&candidate.url) {
                Ok(u) => u,
                Err(_) => return Ok(Vec::new()),
            };
            let host = request_url.host_str().unwrap_or("").to_string();

            let id = PROBE_COUNTER.fetch_add(1, Ordering::Relaxed);
            let random_origin = format!("https://evocors{id:x}.invalid");
            let mut probes = vec![random_origin, "null".to_string()];
            if !host.is_empty() {
                probes.push(format!("https://{host}.evocors{id:x}.invalid"));
            }

            for origin in probes {
                if !self.spend() {
                    break;
                }
                let result = match harness.inject(candidate, &origin).await {
                    Ok(r) => r,
                    Err(
                        HarnessError::OutOfScope(_)
                        | HarnessError::MethodDenied { .. }
                        | HarnessError::DestructiveUrl(_)
                        | HarnessError::BudgetExhausted,
                    ) => return Ok(Vec::new()),
                    Err(HarnessError::Request(e)) => return Err(e),
                };

                let acao = result
                    .headers
                    .iter()
                    .find(|(k, _)| k == "access-control-allow-origin")
                    .map(|(_, v)| v.clone());
                let creds = result
                    .headers
                    .iter()
                    .find(|(k, _)| k == "access-control-allow-credentials")
                    .map(|(_, v)| v.eq_ignore_ascii_case("true"))
                    .unwrap_or(false);

                let Some(acao) = acao else { continue };
                let reflected = acao.eq_ignore_ascii_case(&origin);
                let wildcard = acao == "*";

                if reflected && creds {
                    return self.emit(
                        candidate,
                        origin.clone(),
                        result.request,
                        Severity::High,
                        true,
                        format!(
                            "cors: ACAO reflects the injected Origin `{origin}` with ACAC:true — a cross-origin site can read credentialed responses (CWE-942)"
                        ),
                    );
                }
                if reflected && !creds {
                    return self.emit(
                        candidate,
                        origin.clone(),
                        result.request,
                        Severity::Low,
                        false,
                        format!(
                            "cors: ACAO reflects the injected Origin `{origin}` WITHOUT credentials — report-only (no credentialed cross-origin read)"
                        ),
                    );
                }
                if wildcard && creds {
                    return self.emit(
                        candidate,
                        origin.clone(),
                        result.request,
                        Severity::Low,
                        false,
                        "cors: ACAO `*` with ACAC:true — browsers reject wildcard+credentials, so report-only (misconfiguration signal)".to_string(),
                    );
                }
            }
            Ok(Vec::new())
        })
    }

    fn family_coverage(&self) -> Vec<FamilyCoverage> {
        let obs = self.obs.lock();
        let (status, note) = if !obs.probed {
            (
                CapabilityStatus::Unavailable,
                "no crawled page to probe for CORS reflection".to_string(),
            )
        } else if obs.firm {
            (
                CapabilityStatus::Supported,
                "credential-exposing Origin reflection confirmed (ACAO reflects injected Origin + ACAC:true)".to_string(),
            )
        } else if obs.weak {
            (
                CapabilityStatus::Degraded,
                "report-only CORS weakness observed (reflected-without-credentials or wildcard+credentials)".to_string(),
            )
        } else {
            (
                CapabilityStatus::NotObserved,
                "probed pages with random/null/trusted-variant Origins; no reflecting ACAO observed".to_string(),
            )
        };
        vec![FamilyCoverage::new("cors", status, note)]
    }
}
