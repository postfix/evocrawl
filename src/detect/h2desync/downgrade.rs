//! The `downgrade` firing oracle (H2DESYNC-01, **CWE-444** — h2→h1 downgrade / h2-vs-h1 differential
//! fingerprint, honestly `DiscoveryOnly`/`Degraded`).
//!
//! ## Oracle (net-free, well-formed, read-safe)
//!
//! 1. **Pair** — the SAME benign well-formed GET is issued over the P91 version-pinned client PAIR:
//!    the h2-preferring [`crate::fetch::build_h2_client`] leg and the `http1_only`
//!    [`crate::fetch::build_h1_pinned_client`] leg (two SEPARATE pinned clients — red-team MAJOR-2: a
//!    per-request `.version()` cannot downgrade a pooled h2 connection). BOTH ride the ONE gated door
//!    [`crate::detect::harness::Harness::inject_as`] (an extension, never a 2nd egress).
//! 2. **Readback** — the ground-truth negotiated protocol is `HarnessResult.version` for each leg
//!    (NEVER the requested version). The differential is keyed on `version` + status/header deltas,
//!    with benign h2↔h1 normalization baselined FIRST ([`normalized_header_delta`], constraint 4).
//! 3. **Verdict** — the PURE [`downgrade_verdict`] → [`DowngradeVerdict`] (tested on synthetic
//!    signal vectors, BUILD-28 determinism spine). Honest scope: "this origin speaks h2 and appears
//!    to downgrade / diverges h2-vs-h1", NEVER "this origin is smuggleable".
//!
//! ## Honesty (never a false clean)
//!
//! If both protocol legs cannot be obtained (the pair mechanism fails on a target), the verdict is
//! [`DowngradeVerdict::LegsUnobtained`] ⇒ `Degraded` — never a false clean. A divergence explained
//! away by benign normalization / cross-backend noise is [`DowngradeVerdict::Inconclusive`] ⇒
//! `Degraded`. Only a clean, normalization-surviving divergence with both legs on their pinned
//! protocol is [`DowngradeVerdict::Diverges`] ⇒ the `DiscoveryOnly` fingerprint. No destructive gate
//! (a pure well-formed differential).
//!
//! ## Send monopoly (SEC-18)
//!
//! NEVER touches an HTTP client directly — every send rides `Harness::inject_as` → the private
//! `inject_as_gated` gate chain; the version-pinned clients are built in `src/fetch.rs` (outside the
//! `detect::` send-monopoly scope). No `reqwest`/`.send(`/`.execute(`/`TcpStream` token appears here;
//! `src/detect/h2desync/**` is covered by the recursive `sec_regression.rs` scan + the
//! `_h2desync_bypass_direct_send` grandchild control.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;

use parking_lot::Mutex;
use url::Url;

use super::coverage::{downgrade_status, FamilyCoverage};
use crate::detect::candidate::{Candidate, Locus};
use crate::detect::findings::{Confidence, Finding, ReproducibleRequest, Severity};
use crate::detect::harness::{Harness, Identity};
use crate::detect::Detector;
use crate::report::AttackSurface;

/// The finding `kind` / `--scan` selector for the downgrade family.
pub const FAMILY_DOWNGRADE: &str = "downgrade";
/// CWE-444 — HTTP request/response smuggling (inconsistent interpretation). The honest ceiling here
/// is a *downgrade/divergence fingerprint*, NOT a smuggle confirmation. NEVER CWE-840.
const CWE_SMUGGLING: u32 = 444;
/// The benign query-param locus the well-formed differential GET carries (ignored by a real server).
const PROBE_PARAM: &str = "_h2probe";

/// Hop-by-hop / connection-specific header names that h2↔h1 normalization legitimately reshapes
/// (RFC 7540 §8.1.2.2). A difference in ANY of these is benign normalization, NEVER a divergence.
const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "upgrade",
    "te",
];

/// The pure signal bundle the differential verdict keys on — the ground-truth readback + deltas.
#[derive(Debug, Clone)]
pub struct DowngradeSignals {
    /// The h2-preferring leg's send succeeded (`Ok` from the gated door).
    pub h2_ok: bool,
    /// The h1-pinned leg's send succeeded.
    pub h1_ok: bool,
    /// `HarnessResult.version` readback for the h2 leg (e.g. `"HTTP/2.0"`).
    pub h2_version: String,
    /// `HarnessResult.version` readback for the h1 leg (e.g. `"HTTP/1.1"`).
    pub h1_version: String,
    /// ANY status/header/timing delta observed BEFORE benign normalization.
    pub raw_divergence: bool,
    /// A status/header delta that SURVIVES benign h2↔h1 normalization (the load-bearing signal).
    pub normalized_divergence: bool,
}

/// The pure differential verdict (distinct enum, mirrors `race::contract::RaceVerdict`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DowngradeVerdict {
    /// Both legs on their pinned protocol + a normalization-surviving divergence ⇒ `DiscoveryOnly`.
    Diverges,
    /// A divergence only within benign normalization / cross-backend noise ⇒ `Degraded` (honest).
    Inconclusive,
    /// One or both protocol legs could not be obtained on their pinned protocol ⇒ `Degraded`.
    LegsUnobtained,
    /// Both legs obtained, no divergence ⇒ `NotObserved` (never a false clean).
    NotObserved,
}

/// The PURE differential decision (net-free, tested on synthetic vectors). A downgrade fingerprint
/// requires BOTH legs on their pinned protocol (h2 leg negotiated `HTTP/2.0`, h1 leg `HTTP/1.1`);
/// otherwise the pair mechanism failed and the verdict is `LegsUnobtained` (never a false clean).
/// With both legs present, a normalization-surviving divergence is `Diverges`; a raw-only divergence
/// (explained away by benign normalization) is `Inconclusive`; no divergence is `NotObserved`.
pub fn downgrade_verdict(s: &DowngradeSignals) -> DowngradeVerdict {
    let h2_leg = s.h2_ok && s.h2_version == "HTTP/2.0";
    let h1_leg = s.h1_ok && s.h1_version == "HTTP/1.1";
    if !(h2_leg && h1_leg) {
        return DowngradeVerdict::LegsUnobtained;
    }
    if s.normalized_divergence {
        DowngradeVerdict::Diverges
    } else if s.raw_divergence {
        DowngradeVerdict::Inconclusive
    } else {
        DowngradeVerdict::NotObserved
    }
}

/// Benign-normalization baseline (constraint 4, FP discipline): whether the two legs' retained
/// headers differ AFTER dropping hop-by-hop / connection-specific names and lowercasing. Case-only
/// and hop-by-hop-only differences are NORMALIZATION, never a divergence; a genuine surviving
/// difference (a `content-type`/`location`/`set-cookie`/status-shaping header) IS.
pub fn normalized_header_delta(
    h2_headers: &[(String, String)],
    h1_headers: &[(String, String)],
) -> bool {
    fn normalize(headers: &[(String, String)]) -> BTreeMap<String, String> {
        headers
            .iter()
            .map(|(k, v)| (k.to_ascii_lowercase(), v.clone()))
            .filter(|(k, _)| !HOP_BY_HOP.contains(&k.as_str()))
            .collect()
    }
    normalize(h2_headers) != normalize(h1_headers)
}

/// Coverage observation state threaded from `run` into `family_coverage` (§9.3 honesty).
#[derive(Default)]
struct Obs {
    /// A downgrade candidate origin was present on the surface.
    has_surface: bool,
    /// The worst-informative verdict observed across probed origins.
    verdict: Option<DowngradeVerdict>,
}

impl Obs {
    /// Record a verdict, keeping the MOST-informative (Diverges > Inconclusive/LegsUnobtained >
    /// NotObserved) so one clean fingerprint is never masked by a later inconclusive origin.
    fn record(&mut self, v: DowngradeVerdict) {
        let rank = |x: &DowngradeVerdict| match x {
            DowngradeVerdict::Diverges => 3,
            DowngradeVerdict::Inconclusive => 2,
            DowngradeVerdict::LegsUnobtained => 2,
            DowngradeVerdict::NotObserved => 1,
        };
        if self.verdict.map(|c| rank(&v) > rank(&c)).unwrap_or(true) {
            self.verdict = Some(v);
        }
    }
}

/// The `downgrade` firing detector (H2DESYNC-01 / CWE-444).
pub struct DowngradeDetector {
    obs: Mutex<Obs>,
}

impl DowngradeDetector {
    /// Construct the downgrade detector.
    pub fn new() -> Self {
        Self {
            obs: Mutex::new(Obs::default()),
        }
    }

    /// One benign differential GET per distinct origin (scheme + authority) on the surface.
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

impl Default for DowngradeDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl Detector for DowngradeDetector {
    fn name(&self) -> &str {
        FAMILY_DOWNGRADE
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
            // Build the version-pinned PAIR (two SEPARATE pinned clients — MAJOR-2). If either
            // client cannot be built the pair mechanism is unavailable ⇒ Degraded, never a clean.
            let (h2_client, h1_client) =
                match (crate::fetch::build_h2_client(), crate::fetch::build_h1_pinned_client()) {
                    (Ok(a), Ok(b)) => (a, b),
                    _ => {
                        self.obs.lock().record(DowngradeVerdict::LegsUnobtained);
                        return Ok(Vec::new());
                    }
                };
            let h2_identity = Identity::anonymous_with_client(h2_client)?;
            let h1_identity = Identity::anonymous_with_client(h1_client)?;

            // The SAME well-formed benign GET over each leg through the ONE gated door.
            let h2_res = harness.inject_as(&h2_identity, candidate, "").await;
            let h1_res = harness.inject_as(&h1_identity, candidate, "").await;

            let signals = match (&h2_res, &h1_res) {
                (Ok(a), Ok(b)) => {
                    let raw_divergence =
                        a.status != b.status || a.headers != b.headers;
                    let normalized_divergence = a.status != b.status
                        || normalized_header_delta(&a.headers, &b.headers);
                    DowngradeSignals {
                        h2_ok: true,
                        h1_ok: true,
                        h2_version: a.version.clone(),
                        h1_version: b.version.clone(),
                        raw_divergence,
                        normalized_divergence,
                    }
                }
                _ => DowngradeSignals {
                    h2_ok: h2_res.is_ok(),
                    h1_ok: h1_res.is_ok(),
                    h2_version: h2_res.as_ref().map(|r| r.version.clone()).unwrap_or_default(),
                    h1_version: h1_res.as_ref().map(|r| r.version.clone()).unwrap_or_default(),
                    raw_divergence: false,
                    normalized_divergence: false,
                },
            };

            let verdict = downgrade_verdict(&signals);
            self.obs.lock().record(verdict);

            if verdict != DowngradeVerdict::Diverges {
                // Inconclusive / LegsUnobtained / NotObserved ⇒ no finding (coverage records it).
                return Ok(Vec::new());
            }

            let evidence = format!(
                "downgrade fingerprint (CWE-444, DiscoveryOnly): this origin speaks h2 (leg={}) and \
                 appears to downgrade / diverges vs h1 (leg={}) — status/header delta survives benign \
                 h2↔h1 normalization. Honest scope: divergence fingerprint, NOT a smuggle confirmation.",
                signals.h2_version, signals.h1_version,
            );
            let evidence: String = evidence.chars().take(400).collect();
            let request = ReproducibleRequest::build(
                &candidate.method,
                &candidate.url,
                Vec::new(),
                None,
            );

            Ok(vec![Finding {
                kind: FAMILY_DOWNGRADE.to_string(),
                severity: Severity::Low,
                confidence: Confidence::Tentative,
                cwe: Some(CWE_SMUGGLING),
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
        let verdict = obs.verdict.unwrap_or(DowngradeVerdict::NotObserved);
        let status = if !obs.has_surface && obs.verdict.is_none() {
            // No origin to probe ⇒ nothing observed (present in the table, never `not_present`).
            crate::capability::CapabilityStatus::NotObserved
        } else {
            downgrade_status(&verdict)
        };
        let note = match status {
            crate::capability::CapabilityStatus::DiscoveryOnly => {
                "h2-vs-h1 differential surfaced a downgrade/divergence fingerprint (CWE-444, \
                 DiscoveryOnly) — divergence survives benign normalization; NOT a smuggle confirmation"
            }
            crate::capability::CapabilityStatus::Degraded => {
                "h2-vs-h1 differential inconclusive — divergence within benign normalization, or the \
                 version-pinned pair could not obtain both protocol legs (Degraded, never a false clean)"
            }
            _ => "h2-vs-h1 differential ran; no downgrade/divergence surfaced (NotObserved ≠ clean)",
        };
        vec![FamilyCoverage::new(FAMILY_DOWNGRADE, status, note)]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sig(
        h2v: &str,
        h1v: &str,
        raw: bool,
        norm: bool,
    ) -> DowngradeSignals {
        DowngradeSignals {
            h2_ok: true,
            h1_ok: true,
            h2_version: h2v.to_string(),
            h1_version: h1v.to_string(),
            raw_divergence: raw,
            normalized_divergence: norm,
        }
    }

    #[test]
    fn both_legs_plus_normalized_divergence_fires_diverges() {
        // The FIRING positive control: h2 leg h2.0, h1 leg 1.1, divergence survives normalization.
        assert_eq!(
            downgrade_verdict(&sig("HTTP/2.0", "HTTP/1.1", true, true)),
            DowngradeVerdict::Diverges
        );
    }

    #[test]
    fn raw_only_divergence_is_inconclusive() {
        // Divergence explained away by benign normalization ⇒ Degraded, never a fingerprint.
        assert_eq!(
            downgrade_verdict(&sig("HTTP/2.0", "HTTP/1.1", true, false)),
            DowngradeVerdict::Inconclusive
        );
    }

    #[test]
    fn no_divergence_is_not_observed_never_clean() {
        // The FIRING negative control: identical legs ⇒ NotObserved (does NOT emit a finding).
        assert_eq!(
            downgrade_verdict(&sig("HTTP/2.0", "HTTP/1.1", false, false)),
            DowngradeVerdict::NotObserved
        );
    }

    #[test]
    fn missing_h2_leg_is_legs_unobtained() {
        // h2 leg did not negotiate h2 (pooled/h1) ⇒ pair mechanism failed ⇒ Degraded, never clean.
        assert_eq!(
            downgrade_verdict(&sig("HTTP/1.1", "HTTP/1.1", true, true)),
            DowngradeVerdict::LegsUnobtained
        );
    }

    #[test]
    fn missing_h1_leg_is_legs_unobtained() {
        assert_eq!(
            downgrade_verdict(&sig("HTTP/2.0", "HTTP/2.0", true, true)),
            DowngradeVerdict::LegsUnobtained
        );
        // A failed h1 send is equally LegsUnobtained.
        let mut s = sig("HTTP/2.0", "HTTP/1.1", true, true);
        s.h1_ok = false;
        assert_eq!(downgrade_verdict(&s), DowngradeVerdict::LegsUnobtained);
    }

    #[test]
    fn normalization_ignores_case_and_hop_by_hop() {
        // Case-only + hop-by-hop-only differences are benign normalization, NOT a divergence.
        let h2 = vec![
            ("content-type".to_string(), "text/html".to_string()),
            ("connection".to_string(), "close".to_string()),
        ];
        let h1 = vec![
            ("Content-Type".to_string(), "text/html".to_string()),
            ("Keep-Alive".to_string(), "timeout=5".to_string()),
        ];
        assert!(!normalized_header_delta(&h2, &h1));
    }

    #[test]
    fn normalization_keeps_a_genuine_header_difference() {
        let h2 = vec![("content-type".to_string(), "text/html".to_string())];
        let h1 = vec![("content-type".to_string(), "application/json".to_string())];
        assert!(normalized_header_delta(&h2, &h1));
    }

    #[test]
    fn coverage_renders_honest_status() {
        let d = DowngradeDetector::new();
        d.obs.lock().has_surface = true;
        d.obs.lock().record(DowngradeVerdict::Diverges);
        let cov = d.family_coverage();
        assert_eq!(cov.len(), 1);
        let v = serde_json::to_value(&cov[0]).unwrap();
        assert_eq!(v["status"], "discovery_only");
        assert_ne!(v["status"], "not_present");
    }
}
