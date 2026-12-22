//! The `rapid-reset` bounded resilience observation (H2DESYNC-03, **CWE-400** DoS —
//! destructive-gated, honestly `Degraded`).
//!
//! Replaces the P92 reserved `rapid-reset` [`H2desyncReservedDetector`](super::reserved::
//! H2desyncReservedDetector) honest-`Unavailable` no-op with a REAL observational oracle (the exact
//! P70→P71 / P80→P81 progression). Observes whether an origin's h2 connection DEGRADES after a bounded
//! open+immediate-cancel burst — the black-box, read-safe shadow of the CVE-2023-44487 rapid-reset
//! pattern, WITHOUT ever emitting a flood.
//!
//! ## Oracle (net-free wiring; keys ONLY on reqwest-observable proxies)
//!
//! 1. **Control** — an identical burst of *completed* GETs (NO preceding storm) through
//!    [`Harness::rapid_reset_burst`] (`cancel = false`) establishes the healthy baseline. This IS the
//!    discriminating negative control (a healthy origin behaves the same before/after a storm).
//! 2. **Reset storm** — a bounded open+immediate-cancel burst (`cancel = true`): each concurrent h2
//!    stream is polled once then ABANDONED (future-drop ⇒ `RST_STREAM`, NO raw codec). Bounded to
//!    [`RapidResetKnobs`] (`k` cap 10, single connection) — NEVER a flood.
//! 3. **Follow-up** — a second completed burst AFTER the storm. The PURE [`rapid_reset_verdict`]
//!    compares its connection error-rate / latency-climb to the control. GOAWAY is NOT keyed on (it is
//!    unreadable through reqwest — red-team MINOR-2).
//!
//! `Degraded` is the CEILING: an observation, NEVER a vuln confirmation (a bounded probe cannot
//! distinguish "vulnerable" from "healthy, under-pushed" — that is `rapid-reset-vuln-confirm`,
//! `Unavailable`, H2DESYNC-04).
//!
//! ## Safety (SEC-18, constraint 3)
//!
//! The reset storm is intrinsically destructive (a resilience perturbation), so it is
//! **destructive-gated**: without `--allow-destructive` the family reports `PolicyBlocked` and NO burst
//! leaves (never a false clean). Both warming AND bursts meter the reserved [`RapidResetBudget`]
//! partition, never the shared detect budget (non-starvation).
//!
//! ## Rate limit
//!
//! With a rate limit (`--rate`) NOTHING is sent and the family is `Unassessed`: the limiter spaces the
//! concurrent bursts (its wait would read as a latency climb) and the storm's single poll stops in
//! the limiter before the request is sent. A report never says `not_observed` for a storm that did
//! not take place.
//!
//! ## Send monopoly (SEC-18)
//!
//! NEVER touches an HTTP client directly — every send rides [`Harness::rapid_reset_burst`] → the
//! private `inject_as_gated` gate chain. No `reqwest`/`.send(`/`.execute(`/`TcpStream`/`h2::client`
//! token appears here; `src/detect/h2desync/**` is covered by the recursive `sec_regression.rs` scan.

use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;

use parking_lot::Mutex;
use url::Url;

use super::budget::RapidResetBudget;
use super::contract::{rapid_reset_verdict, ProbeOutcome, RapidResetVerdict};
use super::coverage::{honest_status, CapabilityStatus, FamilyCoverage};
use super::knobs::RapidResetKnobs;
use crate::detect::candidate::{Candidate, Locus};
use crate::detect::findings::{Confidence, Finding, ReproducibleRequest, Severity};
use crate::detect::harness::{Harness, RapidResetSample};
use crate::detect::Detector;
use crate::report::AttackSurface;

/// The finding `kind` / `--scan` selector for the rapid-reset resilience family.
pub const FAMILY_RAPID_RESET: &str = "rapid-reset";
/// CWE-400 — Uncontrolled Resource Consumption (DoS). NEVER CWE-840.
const CWE_DOS: u32 = 400;
/// The benign query-param locus the resilience GET carries (ignored by a real server).
const PROBE_PARAM: &str = "_h2probe";

/// Mutable observation state threaded from `run` into `family_coverage` (§9.3 honesty).
#[derive(Default)]
struct Obs {
    /// A probeable origin was present on the surface.
    has_surface: bool,
    /// A probe actually ran (candidate reached `run`).
    probed: bool,
    /// The destructive gate blocked the storm (no `--allow-destructive`).
    policy_blocked: bool,
    /// The follow-up burst degraded vs the control (observational signal).
    degraded: bool,
    /// The reserved burst budget was exhausted before assessment.
    budget_exhausted: bool,
    /// A rate limit is on: no burst was sent (see `run`).
    rate_limited: bool,
}

/// The `rapid-reset` resilience detector (H2DESYNC-03 / CWE-400, destructive-gated, `Degraded`).
pub struct RapidResetResilienceDetector {
    knobs: RapidResetKnobs,
    budget: RapidResetBudget,
    seen: Mutex<HashSet<String>>,
    obs: Mutex<Obs>,
}

impl RapidResetResilienceDetector {
    /// Construct with the clamped [`RapidResetKnobs`] and the reserved burst partition.
    pub fn new(knobs: RapidResetKnobs) -> Self {
        Self {
            knobs,
            budget: RapidResetBudget::with_default(),
            seen: Mutex::new(HashSet::new()),
            obs: Mutex::new(Obs::default()),
        }
    }

    /// One benign GET per distinct origin (scheme + authority) on the surface — a bounded,
    /// single-connection resilience probe target.
    fn origin_candidates(surface: &AttackSurface) -> Vec<Candidate> {
        let mut seen = HashSet::new();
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

    /// Reduce a completed measurement burst to the pure oracle signal vector.
    fn to_outcomes(samples: &[RapidResetSample]) -> Vec<ProbeOutcome> {
        samples
            .iter()
            .map(|s| ProbeOutcome::new(s.errored, s.latency_ms))
            .collect()
    }
}

impl Detector for RapidResetResilienceDetector {
    fn name(&self) -> &str {
        FAMILY_RAPID_RESET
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
            {
                let mut seen = self.seen.lock();
                if !seen.insert(candidate.endpoint_template.clone()) {
                    return Ok(Vec::new());
                }
            }
            self.obs.lock().probed = true;

            // Destructive gate (constraint 3): a reset storm is a resilience PERTURBATION, so it is
            // destructive regardless of HTTP method. Without --allow-destructive the family is
            // PolicyBlocked and NO burst leaves — never a false clean.
            if !harness.config.allow_destructive {
                self.obs.lock().policy_blocked = true;
                return Ok(Vec::new());
            }

            // A rate limit spaces the concurrent bursts (the latency of a branch would then be the
            // limiter's wait, which the oracle reads as a climb) and stops the storm's single poll
            // in the limiter before its request is sent. Nothing can be tested, so nothing is sent
            // and the family says so: never `not_observed`, never a finding from the limiter.
            if harness.config.rate_limiter.enabled() {
                self.obs.lock().rate_limited = true;
                return Ok(Vec::new());
            }

            let budget = self.budget.burst_budget();
            let k = self.knobs.k;

            // Connection warming (FP-mode c): non-destructive GET reads through the gate, metered
            // against the reserved budget, preceding the measurement bursts.
            let _ = harness
                .rapid_reset_burst(candidate, self.knobs.warm, false, budget)
                .await;

            // Control: an identical burst of COMPLETED requests (no preceding storm) — the healthy
            // baseline + the discriminating negative control.
            let control = harness.rapid_reset_burst(candidate, k, false, budget).await;

            // The bounded reset storm (open + immediate-cancel; future-drop ⇒ RST_STREAM). Returns no
            // measured samples — the storm IS the perturbation.
            let _ = harness.rapid_reset_burst(candidate, k, true, budget).await;

            // Follow-up: a second COMPLETED burst after the storm.
            let follow_up = harness.rapid_reset_burst(candidate, k, false, budget).await;

            // Budget exhaustion honesty: if the reserved partition ran out, we could not fully assess.
            if budget.remaining() == 0 && control.len() < k {
                self.obs.lock().budget_exhausted = true;
            }

            let verdict = rapid_reset_verdict(
                &Self::to_outcomes(&follow_up),
                &Self::to_outcomes(&control),
            );

            match verdict {
                RapidResetVerdict::Degraded => {
                    self.obs.lock().degraded = true;
                }
                RapidResetVerdict::NotObserved => return Ok(Vec::new()),
            }

            let control_err = control.iter().filter(|s| s.errored).count();
            let follow_up_err = follow_up.iter().filter(|s| s.errored).count();
            let evidence = format!(
                "rapid-reset resilience (CWE-400, OBSERVATIONAL — NOT a vuln confirmation, see \
                 rapid-reset-vuln-confirm=Unavailable): after a bounded open+immediate-cancel burst \
                 (k={k}, single connection, RST_STREAM via future-drop, no flood) the follow-up burst \
                 degraded vs an identical completed-burst control — errors {follow_up_err}/{n} vs \
                 {control_err}/{n} and/or a latency climb.",
                n = follow_up.len().max(control.len()),
            );
            let evidence: String = evidence.chars().take(400).collect();

            let request = ReproducibleRequest::build(
                &candidate.method,
                &candidate.url,
                Vec::new(),
                None,
            );

            Ok(vec![Finding {
                kind: FAMILY_RAPID_RESET.to_string(),
                // Observational resilience signal, never a confirmed vuln.
                severity: Severity::Low,
                confidence: Confidence::Tentative,
                cwe: Some(CWE_DOS),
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
        let precondition_absent = !obs.has_surface && !obs.probed;
        // Degraded is the CEILING for this family — `fired_hit` is ALWAYS false (a bounded probe never
        // confirms a vuln; that is rapid-reset-vuln-confirm=Unavailable). So the honest lattice yields
        // Unavailable / PolicyBlocked / Degraded / NotObserved — never Supported.
        let status = if obs.rate_limited || (obs.budget_exhausted && !obs.degraded) {
            CapabilityStatus::Unassessed
        } else {
            honest_status(precondition_absent, obs.policy_blocked, obs.degraded, false)
        };
        let note = match status {
            CapabilityStatus::Unavailable => {
                "no probeable origin on the surface for a rapid-reset resilience observation".to_string()
            }
            CapabilityStatus::PolicyBlocked => {
                "rapid-reset resilience storm is destructive — blocked without --allow-destructive \
                 (PolicyBlocked, never a false clean)"
                    .to_string()
            }
            CapabilityStatus::Degraded => {
                "follow-up burst degraded (elevated connection error-rate / latency climb) vs an \
                 identical completed-burst control after a bounded open+immediate-cancel storm — an \
                 OBSERVATION, never a vuln confirmation (CWE-400)"
                    .to_string()
            }
            CapabilityStatus::Unassessed if obs.rate_limited => {
                "not assessed: a rate limit is on (--rate), which spaces the concurrent bursts and \
                 stops the reset storm before it is sent; nothing was sent. Run without --rate."
                    .to_string()
            }
            CapabilityStatus::Unassessed => {
                "reserved rapid-reset burst budget exhausted before assessment".to_string()
            }
            _ => "bounded rapid-reset storm sent; no follow-up degradation vs control observed \
                  (NotObserved ≠ clean)"
                .to_string(),
        };
        vec![FamilyCoverage::new(FAMILY_RAPID_RESET, status, note)]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn family_coverage_unavailable_when_no_surface_and_unprobed() {
        let d = RapidResetResilienceDetector::new(RapidResetKnobs::default());
        let v = serde_json::to_value(&d.family_coverage()[0]).unwrap();
        assert_eq!(v["status"], "unavailable");
    }

    #[test]
    fn family_coverage_policy_blocked_after_destructive_gate() {
        // The pure PolicyBlocked-without-flag control: the destructive gate set policy_blocked, so the
        // family renders PolicyBlocked (never a false clean).
        let d = RapidResetResilienceDetector::new(RapidResetKnobs::default());
        {
            let mut o = d.obs.lock();
            o.probed = true;
            o.policy_blocked = true;
        }
        let v = serde_json::to_value(&d.family_coverage()[0]).unwrap();
        assert_eq!(v["status"], "policy_blocked");
    }

    #[test]
    fn family_coverage_degraded_is_the_ceiling_never_supported() {
        let d = RapidResetResilienceDetector::new(RapidResetKnobs::default());
        {
            let mut o = d.obs.lock();
            o.probed = true;
            o.degraded = true;
        }
        let v = serde_json::to_value(&d.family_coverage()[0]).unwrap();
        assert_eq!(v["status"], "degraded");
    }

    #[test]
    fn name_is_the_scan_selector() {
        let d = RapidResetResilienceDetector::new(RapidResetKnobs::default());
        assert_eq!(d.name(), "rapid-reset");
    }
}
