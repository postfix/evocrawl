//! Session-fixation detector (SESSFIX-01, CWE-384, v9.0).
//!
//! **Send monopoly (ENGINE-02 / REVIEW-03 / [RT:sec-verified])**: this module issues NO HTTP request
//! itself — it delegates to [`crate::login::session_fixation_probe`] (auth infrastructure, outside the
//! detect send-monopoly scope), so no `reqwest`/`.send()`/`.execute()` token appears here.
//!
//! ## Non-destructive pre/post-auth rotation differential (SESSFIX-01, [RT:sessfix])
//! Reuses the shipped form-login flow on a FRESH isolated cookie jar (injects nothing) and diffs the
//! session cookie captured after the pre-auth GET of the login page vs after the login POST. If a
//! session-identifier cookie is **not rotated** across authentication (same value before and after) ⇒
//! **Firm** session fixation. **SEC-02:** the finding cites the cookie NAME + the behavior, NEVER the
//! session value.
//!
//! Requires a configured auth flow ⇒ `Unavailable` (honest, never clean) when none is supplied. The
//! privilege-elevation and attacker-set-id variants (which need a login-replay door) are deferred to a
//! `Degraded` follow-up.

use std::future::Future;
use std::pin::Pin;

use parking_lot::Mutex;

use super::budget::FamilyBudgets;
use super::coverage::FamilyCoverage;
use crate::capability::CapabilityStatus;
use crate::detect::Detector;
use crate::detect::candidate::{Candidate, Locus};
use crate::detect::findings::{Confidence, Finding, Severity};
use crate::detect::harness::Harness;
use crate::login::FormLogin;
use crate::report::AttackSurface;

/// Case-insensitive substrings that mark a cookie as a session identifier (the fixable target).
const SESSION_COOKIE_HINTS: &[&str] = &["sess", "sid", "auth"];

fn looks_like_session(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    SESSION_COOKIE_HINTS.iter().any(|h| n.contains(h))
}

#[derive(Default)]
struct Obs {
    configured: bool,
    /// The address rule refused an address of the login; what was refused.
    refused: Option<&'static str>,
    probed: bool,
    firm: bool,
    degraded: bool,
}

/// Session-fixation detector. `login` is `None` when no form-login flow is configured for the scan.
pub struct SessionFixationDetector {
    login: Option<FormLogin>,
    /// The address rule of the scan (`--include`/`--exclude`/`--destructive`); none ⇒ every address.
    gate: crate::login::AddressGate,
    budgets: FamilyBudgets,
    obs: Mutex<Obs>,
    seen: Mutex<bool>,
}

impl SessionFixationDetector {
    /// Construct with the configured form-login (or `None` ⇒ family reports `Unavailable`).
    pub fn new(login: Option<FormLogin>) -> Self {
        Self {
            login,
            gate: std::sync::Arc::new(|_| true),
            budgets: FamilyBudgets::with_defaults(),
            obs: Mutex::new(Obs::default()),
            seen: Mutex::new(false),
        }
    }

    /// The login probe asks `gate` before every address it requests (the login page, the form's
    /// action, each redirect), because it sends with its own client, outside the harness's gates.
    pub fn with_gate(mut self, gate: crate::login::AddressGate) -> Self {
        self.gate = gate;
        self
    }

    fn spend(&self) -> bool {
        match self.budgets.for_family("session-fixation") {
            Some(eb) => eb.try_spend_one().is_ok(),
            None => true,
        }
    }
}

impl Detector for SessionFixationDetector {
    fn name(&self) -> &str {
        "session-fixation"
    }

    /// One marker candidate when a form-login flow is configured; none otherwise (⇒ `Unavailable`).
    /// `run()` drives the login via the seam — the candidate's locus/url are not injected.
    fn candidates(&self, _surface: &AttackSurface) -> Vec<Candidate> {
        let mut obs = self.obs.lock();
        obs.configured = self.login.is_some();
        match &self.login {
            Some(login) => vec![Candidate {
                method: "POST".to_string(),
                url: login.login_url.clone(),
                locus: Locus::Header {
                    name: "session-fixation-probe".to_string(),
                },
                endpoint_template: login.login_url.clone(),
            }],
            None => Vec::new(),
        }
    }

    fn run<'a>(
        &'a self,
        candidate: &'a Candidate,
        _harness: &'a Harness,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<Vec<Finding>>> + Send + 'a>> {
        Box::pin(async move {
            {
                let mut seen = self.seen.lock();
                if *seen {
                    return Ok(Vec::new());
                }
                *seen = true;
            }
            let Some(login) = self.login.as_ref() else {
                return Ok(Vec::new());
            };
            {
                self.obs.lock().probed = true;
            }
            if !self.spend() {
                return Ok(Vec::new());
            }

            let diff = match crate::login::session_fixation_probe_gated(login, &self.gate).await {
                Ok(crate::login::SessionProbe::Done(d)) => d,
                Ok(crate::login::SessionProbe::Refused(what)) => {
                    tracing::warn!("{what} is outside --include/--exclude/--destructive; session-fixation is not tested");
                    self.obs.lock().refused = Some(what);
                    return Ok(Vec::new());
                }
                Err(_) => {
                    self.obs.lock().degraded = true;
                    return Ok(Vec::new());
                }
            };

            // Diff session-identifier cookies across the auth boundary. A same-valued session cookie
            // pre- and post-auth means the id was NOT rotated (fixation). SEC-02: never record the value.
            let mut fixated_name: Option<String> = None;
            for (name, pre_val) in &diff.pre_auth {
                if !looks_like_session(name) {
                    continue;
                }
                if let Some((_, post_val)) = diff.post_auth.iter().find(|(n, _)| n == name)
                    && post_val == pre_val
                {
                    fixated_name = Some(name.clone());
                    break;
                }
            }

            if !diff.authenticated {
                self.obs.lock().degraded = true;
                return Ok(Vec::new());
            }

            if let Some(name) = fixated_name {
                self.obs.lock().firm = true;
                let request = crate::detect::findings::ReproducibleRequest::build(
                    "POST",
                    &candidate.url,
                    Vec::new(),
                    None,
                );
                return Ok(vec![Finding {
                    kind: "session-fixation".to_string(),
                    severity: Severity::High,
                    confidence: Confidence::Firm,
                    cwe: Some(384),
                    endpoint: candidate.endpoint_template.clone(),
                    param: format!("cookie:{name}"),
                    payload: String::new(),
                    evidence: format!(
                        "session-fixation: the session cookie `{name}` is NOT rotated across authentication (identical value pre- and post-login) — a pre-set session id survives login (CWE-384). Value redacted (SEC-02)."
                    ),
                    request,
                }]);
            }

            Ok(Vec::new())
        })
    }

    fn family_coverage(&self) -> Vec<FamilyCoverage> {
        let obs = self.obs.lock();
        let (status, note) = if !obs.configured {
            (
                CapabilityStatus::Unavailable,
                "no configured form-login flow to assess session rotation (supply --form-login-url)".to_string(),
            )
        } else if let Some(what) = obs.refused {
            (
                CapabilityStatus::Unavailable,
                format!("not tested: {what} is outside --include/--exclude/--destructive, so the login was not sent"),
            )
        } else if obs.firm {
            (
                CapabilityStatus::Supported,
                "session identifier not rotated across authentication (fixation confirmed)".to_string(),
            )
        } else if obs.degraded {
            (
                CapabilityStatus::Degraded,
                "login did not clearly succeed or the probe failed; rotation not confirmable (privilege-elevation / attacker-set-id variants deferred)".to_string(),
            )
        } else {
            (
                CapabilityStatus::NotObserved,
                "session identifier rotated across authentication (or no pre-auth session cookie to fixate)".to_string(),
            )
        };
        vec![FamilyCoverage::new("session-fixation", status, note)]
    }
}
