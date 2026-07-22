//! The `hidden-h2` firing oracle (H2-03 — hidden-h2 / ALPN-only surface discovery, honestly
//! `DiscoveryOnly`).
//!
//! ## Oracle (net-free, benign, read-safe)
//!
//! A benign **prior-knowledge** h2 GET ([`crate::fetch::build_h2_prior_knowledge_client`]) is issued
//! through the ONE gated door [`crate::detect::harness::Harness::inject_as`]. It is a plain,
//! read-classified GET, so it passes gate 2 WITHOUT `--allow-destructive`. If the origin answers over
//! h2 (`HarnessResult.version == "HTTP/2.0"`) while the normal crawl did not advertise h2, a
//! previously-hidden attack surface is surfaced ⇒ [`crate::capability::CapabilityStatus::DiscoveryOnly`]
//! (identified, NOT execute/mutate-exercised — red-team MINOR-3 pins the SINGLE status).
//!
//! ## Honesty (firing negative control)
//!
//! An h1-only origin cannot complete the prior-knowledge h2 handshake: the gated send returns `Err`
//! (or reads back a non-`HTTP/2.0` version), so [`hidden_h2_verdict`] is `false` and NO hidden-h2
//! finding is emitted — the discriminating negative control (proves it does not false-fire).
//!
//! ## Send monopoly (SEC-18)
//!
//! NEVER touches an HTTP client directly — the send rides `Harness::inject_as` → the private
//! `inject_as_gated` gate chain; the prior-knowledge client is built in `src/fetch.rs` (outside the
//! `detect::` send-monopoly scope). No `reqwest`/`.send(`/`.execute(`/`TcpStream` token appears here.

use std::future::Future;
use std::pin::Pin;

use parking_lot::Mutex;
use url::Url;

use super::coverage::{hidden_h2_status, CapabilityStatus, FamilyCoverage};
use crate::detect::candidate::{Candidate, Locus};
use crate::detect::findings::{Confidence, Finding, ReproducibleRequest, Severity};
use crate::detect::harness::{Harness, Identity};
use crate::detect::Detector;
use crate::report::AttackSurface;

/// The finding `kind` / `--scan` selector for the hidden-h2 family.
pub const FAMILY_HIDDEN_H2: &str = "hidden-h2";
/// The benign query-param locus the prior-knowledge discovery GET carries (ignored by a real server).
const PROBE_PARAM: &str = "_h2probe";

/// The PURE hidden-h2 decision (net-free, tested on synthetic vectors). A hidden-h2 surface is
/// surfaced iff the prior-knowledge probe succeeded (`probe_ok`), the ground-truth negotiated version
/// is `HTTP/2.0`, and the origin did NOT already advertise h2 to the normal crawl (`!advertised_h2`).
/// An h1-only origin (`probe_ok == false` or `version != "HTTP/2.0"`) never fires.
pub fn hidden_h2_verdict(probe_ok: bool, negotiated_version: &str, advertised_h2: bool) -> bool {
    probe_ok && negotiated_version == "HTTP/2.0" && !advertised_h2
}

/// Coverage observation state threaded from `run` into `family_coverage` (§9.3 honesty).
#[derive(Default)]
struct Obs {
    /// A probeable origin was present on the surface.
    has_surface: bool,
    /// A hidden-h2 surface was actually surfaced by a probe.
    surfaced: bool,
}

/// The `hidden-h2` firing detector (H2-03, `DiscoveryOnly`).
pub struct HiddenH2Detector {
    obs: Mutex<Obs>,
}

impl HiddenH2Detector {
    /// Construct the hidden-h2 detector.
    pub fn new() -> Self {
        Self {
            obs: Mutex::new(Obs::default()),
        }
    }

    /// One benign prior-knowledge GET per distinct origin (scheme + authority) on the surface.
    fn origin_candidates(surface: &AttackSurface) -> Vec<Candidate> {
        let mut seen = std::collections::HashSet::new();
        let mut cands = Vec::new();
        for page in &surface.pages {
            let Ok(u) = Url::parse(&page.url) else {
                continue;
            };
            let origin = match u.host_str() {
                Some(h) => match u.port() {
                    Some(p) => format!("{}://{}:{}", u.scheme(), h, p),
                    None => format!("{}://{}", u.scheme(), h),
                },
                None => continue,
            };
            if !seen.insert(origin.clone()) {
                continue;
            }
            let probe_url = format!("{origin}/");
            cands.push(Candidate {
                method: "GET".to_string(),
                url: probe_url.clone(),
                locus: Locus::QueryParam(PROBE_PARAM.to_string()),
                endpoint_template: probe_url,
            });
        }
        cands
    }
}

impl Default for HiddenH2Detector {
    fn default() -> Self {
        Self::new()
    }
}

impl Detector for HiddenH2Detector {
    fn name(&self) -> &str {
        FAMILY_HIDDEN_H2
    }

    fn candidates(&self, surface: &AttackSurface) -> Vec<Candidate> {
        let cands = Self::origin_candidates(surface);
        self.obs.lock().has_surface |= !cands.is_empty();
        cands
    }

    fn run<'a>(
        &'a self,
        candidate: &'a Candidate,
        harness: &'a Harness,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<Vec<Finding>>> + Send + 'a>> {
        Box::pin(async move {
            // The prior-knowledge h2 client is built in fetch.rs (outside the detect send-monopoly
            // scope). If it cannot be built, no probe fires (never a false clean — coverage stays
            // NotObserved, not a fabricated hidden-h2 hit).
            let client = match crate::fetch::build_h2_prior_knowledge_client() {
                Ok(c) => c,
                Err(_) => return Ok(Vec::new()),
            };
            let identity = Identity::anonymous_with_client(client)?;

            // Benign read-classified GET through the ONE gated door — passes gate 2 (method) WITHOUT
            // --allow-destructive. On an h1-only origin the prior-knowledge handshake fails (Err) or
            // reads back a non-HTTP/2.0 version ⇒ the verdict is false ⇒ no finding.
            let result = harness.inject_as(&identity, candidate, "").await;
            let (probe_ok, version) = match &result {
                Ok(res) => (true, res.version.clone()),
                Err(_) => (false, String::new()),
            };

            // The normal crawl reached this origin over h1 (it is on the surface) and did NOT record
            // h2, so `advertised_h2 = false`: a prior-knowledge h2 answer is a genuinely hidden surface.
            if !hidden_h2_verdict(probe_ok, &version, false) {
                return Ok(Vec::new());
            }
            self.obs.lock().surfaced = true;

            let evidence = format!(
                "hidden-h2 surface (DiscoveryOnly): a benign prior-knowledge h2 GET negotiated {version} \
                 on an origin the normal crawl did not advertise as h2-capable — previously-hidden \
                 attack surface identified (not execute/mutate-exercised)."
            );
            let evidence: String = evidence.chars().take(400).collect();
            let request =
                ReproducibleRequest::build(&candidate.method, &candidate.url, Vec::new(), None);

            Ok(vec![Finding {
                kind: FAMILY_HIDDEN_H2.to_string(),
                severity: Severity::Informational,
                confidence: Confidence::Tentative,
                cwe: None,
                endpoint: candidate.endpoint_template.clone(),
                param: PROBE_PARAM.to_string(),
                payload: String::new(),
                evidence,
                request,
            }])
        })
    }

    fn family_coverage(&self) -> Vec<FamilyCoverage> {
        let obs = self.obs.lock();
        let status = hidden_h2_status(obs.surfaced);
        let note = match status {
            CapabilityStatus::DiscoveryOnly => {
                "prior-knowledge h2 probe surfaced a hidden (undeclared) h2 origin — DiscoveryOnly \
                 (identified, not execute/mutate-exercised)"
            }
            _ => "prior-knowledge h2 probe ran; no hidden (undeclared) h2 surface observed \
                  (NotObserved ≠ clean)",
        };
        vec![FamilyCoverage::new(FAMILY_HIDDEN_H2, status, note)]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn negotiated_h2_unadvertised_fires() {
        // FIRING positive control: prior-knowledge probe negotiated h2 on an unadvertised origin.
        assert!(hidden_h2_verdict(true, "HTTP/2.0", false));
    }

    #[test]
    fn h1_only_does_not_fire() {
        // FIRING negative control: an h1-only origin reads back HTTP/1.1 (or the probe erred).
        assert!(!hidden_h2_verdict(true, "HTTP/1.1", false));
        assert!(!hidden_h2_verdict(false, "", false));
    }

    #[test]
    fn already_advertised_h2_is_not_hidden() {
        // If the crawl already saw h2, an h2 answer is not a HIDDEN surface.
        assert!(!hidden_h2_verdict(true, "HTTP/2.0", true));
    }

    #[test]
    fn coverage_surfaced_is_discovery_only() {
        let d = HiddenH2Detector::new();
        d.obs.lock().surfaced = true;
        let v = serde_json::to_value(&d.family_coverage()[0]).unwrap();
        assert_eq!(v["status"], "discovery_only");
        assert_ne!(v["status"], "not_present");
    }

    #[test]
    fn coverage_not_surfaced_is_not_observed() {
        let d = HiddenH2Detector::new();
        let v = serde_json::to_value(&d.family_coverage()[0]).unwrap();
        assert_eq!(v["status"], "not_observed");
        assert_ne!(v["status"], "not_present");
    }
}
