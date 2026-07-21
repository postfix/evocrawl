//! The `race-limit-overrun` firing oracle (RACE-03, **CWE-367** TOCTOU check-then-use).
//!
//! Replaces the P80 reserved `race-limit-overrun` [`RaceDetector`](super::reserved::RaceDetector)
//! honest-`Unavailable` no-op with a REAL differential oracle (the exact P70→P71 multistep
//! progression). Detects coupon/voucher/gift-card **reuse**, redeem-once-twice, double-spend, and
//! rate-limit bypass: a limited resource that a concurrent burst over-redeems past its enforced
//! limit.
//!
//! ## Oracle (RACE-02 wiring)
//!
//! 1. **Baseline (spaced)** — `k` sequential (width-1) sends establish the legitimate accepted count
//!    = the enforced `limit` (a redeem-once coupon → 1). This IS the discriminating spaced-out
//!    control (constraint 4): it must reproduce the baseline and NOT over-run.
//! 2. **Burst** — `--race-rounds` rounds of `k` CONCURRENT sends through [`Harness::race_burst`]
//!    (P80): reqwest opens K distinct HTTP/1.1 connections natively, so a genuine TOCTOU server
//!    over-redeems (M > limit).
//! 3. **Verdict** — the PURE [`RaceContract::verdict`] decides Firm (over-run recurs in ≥2 rounds) /
//!    Tentative (one round) / NotObserved (never). No wall-clock (MI-3).
//!
//! ## Safety (RACE-06)
//!
//! The burst is intrinsically destructive (the concurrent state-changing send IS the experiment), so
//! it is **method-gated**: without `--allow-destructive` the family reports `PolicyBlocked` and NO
//! burst leaves (never a false clean). Burst width `k` (cap 30), rounds (floor 2), and margin are the
//! [`RaceKnobs`]. Connection-warming precedes the burst (FP-mode c). Both warming AND burst meter the
//! reserved [`RaceBudgets`] partition, never the shared detect budget (non-starvation, MI-4).
//!
//! ## Send monopoly (SEC-16)
//!
//! NEVER touches an HTTP client directly — every send rides [`Harness::race_burst`] → the private
//! `inject_as_gated` 7-gate chain. No `reqwest`/`.send(`/`.execute(`/`TcpStream`/`.connect(` token
//! appears here; `src/detect/race/**` is covered by the recursive `sec_regression.rs` scan.

use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use parking_lot::Mutex;
use url::Url;

use super::budget::RaceBudgets;
use super::candidate::{is_race_candidate, EndpointTraits};
use super::contract::{accepted_count, Outcome, RaceContract, RaceVerdict};
use super::coverage::{honest_status, race_burst_degraded, FamilyCoverage};
use super::knobs::RaceKnobs;
use super::redact::redact_evidence;
use crate::capability::CapabilityStatus;
use crate::detect::candidate::{Candidate, Locus};
use crate::detect::findings::{Confidence, Finding, ReproducibleRequest, Severity};
use crate::detect::harness::{Harness, HarnessError, Identity, RaceResponse};
use crate::detect::Detector;
use crate::report::AttackSurface;

/// The finding `kind` / `--scan` selector for the limit-overrun family.
pub const FAMILY_LIMIT_OVERRUN: &str = "race-limit-overrun";
/// CWE-367 — Time-of-check Time-of-use (TOCTOU) race. NEVER CWE-840.
const CWE_TOCTOU: u32 = 367;

/// The injectable parameter the burst varies (the coupon / voucher token).
const COUPON_PARAM: &str = "coupon";
/// Benign rendezvous-cohort hint the burst tags each request with (`_evo_rv=<width>`). A real server
/// ignores an unknown query param and races physically; the net-free deterministic fixture uses it to
/// reproduce the concurrency window without wall-clock (constraint 6). The oracle VERDICT depends
/// ONLY on the observed accepted counts, never on this hint.
const RENDEZVOUS_PARAM: &str = "_evo_rv";

/// State-changing (unsafe) HTTP methods that can host a limit-overrun race.
const STATE_CHANGING: &[&str] = &["POST", "PUT", "PATCH", "DELETE"];

/// Mutable observation state threaded from `run` into `family_coverage` (§9.3 honesty).
#[derive(Default)]
struct Obs {
    has_surface: bool,
    probed: bool,
    policy_blocked: bool,
    degraded: bool,
    firm: bool,
    tentative: bool,
    budget_exhausted: bool,
}

/// The `race-limit-overrun` firing detector (RACE-03 / CWE-367).
pub struct RaceLimitOverrunDetector {
    /// The v5 relational identities the burst distributes round-robin over (FORK 2 Option A). Empty
    /// ⇒ single-identity burst (the caller/coverage reports the shared-identity `Degraded` note).
    identities: Vec<Arc<Identity>>,
    /// Operator knobs (clamped): burst width `k`, rounds, margin, warming count.
    knobs: RaceKnobs,
    /// Reserved per-family burst budget partitions (never the shared detect budget, MI-4).
    budgets: RaceBudgets,
    /// Dedup of already-probed endpoint templates.
    seen: Mutex<HashSet<String>>,
    /// Coverage observation state.
    obs: Mutex<Obs>,
}

impl RaceLimitOverrunDetector {
    /// Construct with the supplied relational `identities` and clamped `knobs`.
    pub fn new(knobs: RaceKnobs, identities: Vec<Arc<Identity>>) -> Self {
        Self {
            identities,
            knobs,
            budgets: RaceBudgets::with_defaults(),
            seen: Mutex::new(HashSet::new()),
            obs: Mutex::new(Obs::default()),
        }
    }

    /// The reserved burst partition for this family.
    fn budget(&self) -> Option<&crate::detect::harness::EnumBudget> {
        self.budgets.burst_budget(FAMILY_LIMIT_OVERRUN)
    }

    /// Build a phase candidate: `base` URL with the rendezvous-cohort hint `_evo_rv=w` set, injecting
    /// the coupon token into a query param. Preserves the base method + endpoint template.
    fn phase_candidate(base: &Candidate, w: usize) -> Candidate {
        let url = match Url::parse(&base.url) {
            Ok(mut u) => {
                let pairs: Vec<(String, String)> = u
                    .query_pairs()
                    .filter(|(k, _)| k != RENDEZVOUS_PARAM)
                    .map(|(k, v)| (k.into_owned(), v.into_owned()))
                    .collect();
                u.query_pairs_mut().clear();
                for (k, v) in &pairs {
                    u.query_pairs_mut().append_pair(k, v);
                }
                u.query_pairs_mut().append_pair(RENDEZVOUS_PARAM, &w.to_string());
                u.to_string()
            }
            Err(_) => base.url.clone(),
        };
        Candidate {
            method: base.method.clone(),
            url,
            // A state-changing redeem is a real POST: the coupon rides the FORM BODY (a genuine
            // POST/PUT/PATCH/DELETE on the wire), NOT a query param (which `build_request` would
            // downgrade to a GET). The rendezvous-cohort hint stays in the URL query.
            locus: Locus::FormField {
                field: COUPON_PARAM.to_string(),
                other_fields: Vec::new(),
            },
            endpoint_template: base.endpoint_template.clone(),
        }
    }

    /// Map one gated-send outcome to the oracle signal: accepted iff the send succeeded with a 2xx
    /// (the limited resource was granted). Non-2xx / gate-denied / transport-error ⇒ not accepted.
    fn accepted(r: &RaceResponse) -> bool {
        matches!(&r.result, Ok(res) if (200..300).contains(&res.status))
    }

    /// Whether every branch in a burst was method-gated (destructive burst denied — PolicyBlocked).
    fn all_method_denied(round: &[RaceResponse]) -> bool {
        !round.is_empty()
            && round
                .iter()
                .all(|r| matches!(&r.result, Err(HarnessError::MethodDenied { .. })))
    }
}

impl Detector for RaceLimitOverrunDetector {
    fn name(&self) -> &str {
        FAMILY_LIMIT_OVERRUN
    }

    /// One candidate per non-excluded state-changing single-endpoint action (probe-all-mutations,
    /// RACE-03) — `surface.forms` with a state-changing method, filtered through the RACE-05
    /// `is_race_candidate` exclusion spine. Templated/unresolvable actions are skipped.
    fn candidates(&self, surface: &AttackSurface) -> Vec<Candidate> {
        let mut cands = Vec::new();
        let mut seen = HashSet::new();
        for pf in &surface.forms {
            let method = pf.form.method.trim().to_uppercase();
            if !STATE_CHANGING.contains(&method.as_str()) {
                continue;
            }
            if !is_race_candidate(&EndpointTraits::state_changing(&method)) {
                continue;
            }
            // Resolve the action against the page URL (empty action → the page URL itself).
            let action = pf.form.action.trim();
            let url = if action.is_empty() {
                pf.url.clone()
            } else if let Ok(u) = Url::parse(&pf.url).and_then(|base| base.join(action)) {
                u.to_string()
            } else {
                action.to_string()
            };
            if url.contains('{') {
                continue; // unresolved template — no concrete resource to race
            }
            let dedup = format!("{method}:{url}");
            if !seen.insert(dedup.clone()) {
                continue;
            }
            cands.push(Candidate {
                method,
                url: url.clone(),
                locus: Locus::FormField {
                    field: COUPON_PARAM.to_string(),
                    other_fields: Vec::new(),
                },
                endpoint_template: url,
            });
        }
        self.obs.lock().has_surface |= !cands.is_empty();
        cands
    }

    fn run<'a>(
        &'a self,
        candidate: &'a Candidate,
        harness: &'a Harness,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<Vec<Finding>>> + Send + 'a>> {
        Box::pin(async move {
            let dedup = candidate.endpoint_template.clone();
            {
                let mut seen = self.seen.lock();
                if !seen.insert(dedup) {
                    return Ok(Vec::new());
                }
            }
            self.obs.lock().probed = true;

            // Observable-proxy Degraded (MA-2): fewer than K supplied identities (shared-identity
            // burst) or a live per-host rate limit spacing the burst. Recorded regardless of verdict.
            let rate_limited = harness.config.rate_limiter.enabled();
            let identity_count = self.identities.len().max(1);
            if race_burst_degraded(identity_count, self.knobs.k, rate_limited) {
                self.obs.lock().degraded = true;
            }

            // Destructive gate (RACE-06): the burst is method-gated. Every candidate here is a
            // state-changing method, so without --allow-destructive the burst is PolicyBlocked and NO
            // request leaves — never a false clean.
            if !harness.config.allow_destructive {
                self.obs.lock().policy_blocked = true;
                return Ok(Vec::new());
            }

            let budget = match self.budget() {
                Some(b) => b,
                None => return Ok(Vec::new()),
            };

            // Connection warming (FP-mode c) — a few non-destructive GET reads through the gate,
            // metered against the reserved race budget, PRECEDING the burst. k=0 ⇒ warming only.
            let warm_cand = Self::phase_candidate(candidate, self.knobs.k);
            let _ = harness
                .race_burst(&self.identities, &warm_cand, "", 0, self.knobs.warm, budget)
                .await;

            // Baseline (spaced): k sequential width-1 sends establish the legitimate `limit`. This IS
            // the discriminating spaced-out control (constraint 4).
            let base_cand = Self::phase_candidate(candidate, 1);
            let mut baseline: Vec<Outcome> = Vec::new();
            let mut method_denied_all = true;
            for _ in 0..self.knobs.k {
                let resp = harness
                    .race_burst(&self.identities, &base_cand, "evorace-base", 1, 0, budget)
                    .await;
                if Self::all_method_denied(&resp) {
                    // (Defensive — the early allow_destructive gate already returned above.)
                    self.obs.lock().policy_blocked = true;
                    return Ok(Vec::new());
                }
                method_denied_all = false;
                baseline.extend(resp.iter().map(|r| Outcome::new(Self::accepted(r))));
            }
            let _ = method_denied_all;

            // Burst rounds: k CONCURRENT sends per round over a fresh coupon (a distinct limited
            // resource each round, so an over-run is a genuine re-run, not a stale coupon).
            let burst_cand = Self::phase_candidate(candidate, self.knobs.k);
            let mut rounds: Vec<Vec<Outcome>> = Vec::new();
            let mut sample_body: Option<String> = None;
            for r in 0..self.knobs.rounds {
                let coupon = format!("evorace-b{r}");
                let resp = harness
                    .race_burst(&self.identities, &burst_cand, &coupon, self.knobs.k, 0, budget)
                    .await;
                if sample_body.is_none() {
                    sample_body = resp.iter().find_map(|r| match &r.result {
                        Ok(res) if (200..300).contains(&res.status) => Some(res.body.clone()),
                        _ => None,
                    });
                }
                rounds.push(resp.iter().map(|r| Outcome::new(Self::accepted(r))).collect());
            }

            let limit = accepted_count(&baseline);
            let round_refs: Vec<&[Outcome]> = rounds.iter().map(|r| r.as_slice()).collect();
            let contract = RaceContract {
                margin: self.knobs.margin,
                min_rounds: 2,
            };
            let verdict = contract.verdict(&baseline, &round_refs);

            let (confidence, severity) = match verdict {
                RaceVerdict::Firm => {
                    self.obs.lock().firm = true;
                    (Confidence::Firm, Severity::High)
                }
                RaceVerdict::Tentative => {
                    self.obs.lock().tentative = true;
                    (Confidence::Tentative, Severity::Medium)
                }
                RaceVerdict::NotObserved => return Ok(Vec::new()),
            };

            let burst_max = round_refs
                .iter()
                .map(|r| accepted_count(r))
                .max()
                .unwrap_or(0);
            // Before/after outcome diff — the response body snippet is REDACTED (SEC-16 / MA-5).
            let resp_snip = sample_body
                .as_deref()
                .map(redact_evidence)
                .unwrap_or_default();
            let evidence = format!(
                "limit-overrun (TOCTOU, CWE-367): spaced baseline redeemed {limit}/{k} (the enforced \
                 limit); a concurrent burst redeemed {burst_max}/{k} on {rounds}/{total} round(s) \
                 (over-limit, reproducible). resp: {resp_snip}",
                k = self.knobs.k,
                rounds = round_refs.iter().filter(|r| accepted_count(r) >= limit + self.knobs.margin.max(1)).count(),
                total = self.knobs.rounds,
            );
            let evidence: String = evidence.chars().take(400).collect();

            let request = ReproducibleRequest::build(
                &candidate.method,
                &burst_cand.url,
                Vec::new(),
                Some(format!("{COUPON_PARAM}=evorace-b0")),
            );

            Ok(vec![Finding {
                kind: FAMILY_LIMIT_OVERRUN.to_string(),
                severity,
                confidence,
                cwe: Some(CWE_TOCTOU),
                endpoint: candidate.endpoint_template.clone(),
                param: COUPON_PARAM.to_string(),
                payload: "evorace-b0".to_string(),
                evidence,
                request,
            }])
        })
    }

    fn family_coverage(&self) -> Vec<FamilyCoverage> {
        let obs = self.obs.lock();
        let precondition_absent = !obs.has_surface && !obs.probed;
        let fired = obs.firm || obs.tentative;
        let status = if obs.budget_exhausted && !fired {
            CapabilityStatus::Unassessed
        } else {
            honest_status(precondition_absent, obs.policy_blocked, obs.degraded, fired)
        };
        let note = match status {
            CapabilityStatus::Unavailable => {
                "no state-changing single-endpoint race candidate on the surface".to_string()
            }
            CapabilityStatus::PolicyBlocked => {
                "state-changing burst is destructive — blocked without --allow-destructive \
                 (PolicyBlocked, never a false clean)"
                    .to_string()
            }
            CapabilityStatus::Degraded => {
                "burst weakened via observable proxies (< K supplied identities ⇒ shared-identity \
                 burst, and/or a non-trivial --rate-limit spaces the burst); distinct-connection \
                 count is non-observable"
                    .to_string()
            }
            CapabilityStatus::Supported => {
                "limit-overrun burst confirmed a reproducible over-limit (CWE-367 TOCTOU)".to_string()
            }
            CapabilityStatus::Unassessed => {
                "reserved race burst budget exhausted before assessment".to_string()
            }
            _ => "burst sent; no reproducible over-limit observed (NotObserved ≠ clean)".to_string(),
        };
        vec![FamilyCoverage::new(FAMILY_LIMIT_OVERRUN, status, note)]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phase_candidate_sets_rendezvous_hint_and_coupon_locus() {
        let base = Candidate {
            method: "POST".to_string(),
            url: "http://ex.com/redeem".to_string(),
            locus: Locus::QueryParam(COUPON_PARAM.to_string()),
            endpoint_template: "http://ex.com/redeem".to_string(),
        };
        let c = RaceLimitOverrunDetector::phase_candidate(&base, 4);
        assert!(c.url.contains("_evo_rv=4"), "rendezvous hint missing: {}", c.url);
        assert_eq!(c.method, "POST");
        assert!(matches!(&c.locus, Locus::FormField { field, .. } if field == COUPON_PARAM));
    }

    #[test]
    fn phase_candidate_replaces_stale_rendezvous_hint() {
        let base = Candidate {
            method: "POST".to_string(),
            url: "http://ex.com/redeem?_evo_rv=1&x=1".to_string(),
            locus: Locus::QueryParam(COUPON_PARAM.to_string()),
            endpoint_template: "http://ex.com/redeem".to_string(),
        };
        let c = RaceLimitOverrunDetector::phase_candidate(&base, 8);
        assert!(c.url.contains("_evo_rv=8"));
        assert!(!c.url.contains("_evo_rv=1"));
        assert!(c.url.contains("x=1"), "other params preserved: {}", c.url);
    }

    #[test]
    fn family_coverage_unavailable_when_no_surface_and_unprobed() {
        let d = RaceLimitOverrunDetector::new(RaceKnobs::default(), Vec::new());
        let cov = d.family_coverage();
        assert_eq!(cov.len(), 1);
        let v = serde_json::to_value(&cov[0]).unwrap();
        assert_eq!(v["status"], "unavailable");
    }

    #[test]
    fn family_coverage_policy_blocked_after_gate() {
        let d = RaceLimitOverrunDetector::new(RaceKnobs::default(), Vec::new());
        {
            let mut o = d.obs.lock();
            o.probed = true;
            o.policy_blocked = true;
        }
        let v = serde_json::to_value(&d.family_coverage()[0]).unwrap();
        assert_eq!(v["status"], "policy_blocked");
    }
}
