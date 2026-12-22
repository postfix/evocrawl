//! The `race-duplicate-resource` firing oracle (RACE-04, **CWE-362** — concurrent execution using a
//! shared resource with improper synchronization) + the Declared-only balance-TOCTOU leg.
//!
//! Replaces the P80 reserved `race-duplicate-resource` [`RaceDetector`](super::reserved::RaceDetector)
//! honest-`Unavailable` no-op with a REAL uniqueness-violation oracle (the exact P70→P71 multistep
//! progression). Detects a "create-unique" endpoint whose resource-id assignment is a non-atomic
//! check-then-use: a concurrent burst that should each yield a UNIQUE id instead produces DUPLICATES.
//!
//! ## Uniqueness oracle (RACE-02 wiring, the Firm leg)
//!
//! 1. **Baseline (spaced)** — `k` sequential (width-1) creates establish that a correctly-behaving
//!    endpoint yields a fresh id per request (collision-free). This IS the discriminating spaced-out
//!    control (constraint 4).
//! 2. **Burst** — `--race-rounds` rounds of `k` CONCURRENT creates through [`Harness::race_burst`]
//!    (P80): reqwest opens K distinct HTTP/1.1 connections natively, so a genuine TOCTOU server
//!    returns colliding ids.
//! 3. **Verdict** — the PURE [`duplicate_verdict`] decides Firm (collision recurs in ≥2 rounds) /
//!    Tentative (one round) / NotObserved (unique per request — the negative control). No wall-clock.
//!
//! ## Declared-only balance-TOCTOU leg (Tentative — RACE-04 anti-inference)
//!
//! Balance/stock is **not black-box observable** (inferring it brushes the v11/v12 anti-inference
//! guard), so the balance leg ships **ONLY behind Declared sourcing**: it reuses the v11 `--invariants`
//! carrier ([`crate::report::AttackSurface::declared_invariants`], populated by the existing
//! `--invariants` flag — NO parallel flag). For a Declared (`InvariantSource::Declared`) numeric-bounds
//! invariant on the candidate endpoint it reads the declared balance ceiling (`max` = start value;
//! per-op delta from `multipleOf`, default 1 ⇒ allowed = start/delta). If a concurrent burst's
//! accepted count exceeds that ceiling it emits a **`Tentative`** signal (never Firm — the ceiling is
//! declared, not directly observed). **WITHOUT a Declared source the balance leg is never emitted**
//! (`balance_decls` stays empty — the anti-inference guard, test-enforced). The carrier is `proto`-
//! gated, so the reading block is `#[cfg(feature = "proto")]`; under `race` alone the leg is dormant.
//!
//! ## Safety (RACE-06)
//!
//! The concurrent create burst is intrinsically destructive, so it is **method-gated**: without
//! `--allow-destructive` the family reports `PolicyBlocked` and NO burst leaves (never a false clean).
//! Both warming AND burst meter the reserved [`RaceBudgets`] partition, never the shared detect budget
//! (non-starvation, MI-4).
//!
//! ## Send monopoly (SEC-16)
//!
//! NEVER touches an HTTP client directly — every send rides [`Harness::race_burst`] → the private
//! `inject_as_gated` 7-gate chain. No `reqwest`/`.send(`/`.execute(`/`TcpStream`/`.connect(` token
//! appears here; `src/detect/race/**` is covered by the recursive `sec_regression.rs` scan.

use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};

use parking_lot::Mutex;
use url::Url;

use super::budget::RaceBudgets;
use super::candidate::{is_race_candidate, EndpointTraits};
use super::contract::{duplicate_verdict, RaceVerdict};
use super::coverage::{honest_status, race_burst_degraded, FamilyCoverage};
use super::knobs::RaceKnobs;
use super::{classify, Addresses, Branch, Untested};
use super::redact::redact_evidence;
use crate::capability::CapabilityStatus;
use crate::detect::candidate::{Candidate, Locus};
use crate::detect::findings::{next_marker_counters, scan_marker, scan_nonce, Confidence, Finding, ReproducibleRequest, Severity};
use crate::detect::harness::{BodyEnd, Harness, HarnessError, Identity, RaceResponse};
use crate::detect::Detector;
use crate::report::AttackSurface;

/// The finding `kind` / `--scan` selector for the duplicate-resource family.
pub const FAMILY_DUPLICATE_RESOURCE: &str = "race-duplicate-resource";
/// CWE-362 — concurrent execution using a shared resource with improper synchronization. NEVER 840.
const CWE_RACE: u32 = 362;

/// The injectable parameter the create burst varies (the create request token).
const CREATE_PARAM: &str = "resource";
/// Benign rendezvous-cohort hint the burst tags each request with (`_evo_rv=<width>`). A real server
/// ignores an unknown query param and races physically; the net-free deterministic fixture uses it to
/// reproduce the concurrency window without wall-clock (constraint 6). The oracle VERDICT depends
/// ONLY on the observed resource ids (and, for the balance leg, the accepted count), never on it.
const RENDEZVOUS_PARAM: &str = "_evo_rv";

/// State-changing (unsafe) HTTP methods that can host a duplicate-resource race.
const STATE_CHANGING: &[&str] = &["POST", "PUT", "PATCH", "DELETE"];

/// A Declared balance ceiling captured from a `--invariants` numeric-bounds declaration (RACE-04
/// balance leg). Plain owned data (always compiled) so the struct has no conditional fields — the
/// `proto`-gated reading in `candidates` is the ONLY balance code that needs the proto carrier.
#[derive(Debug, Clone)]
struct BalanceDecl {
    /// Endpoint method (uppercased) the declared balance constrains.
    method: String,
    /// Endpoint path/template the declared balance constrains (matched as a substring of the
    /// candidate URL — the reused `--invariants` carrier keys on `(method, path)`).
    path: String,
    /// The declared maximum allowed successful concurrent operations = start value / per-op delta.
    allowed: usize,
}

/// Mutable observation state threaded from `run` into `family_coverage` (§9.3 honesty).
#[derive(Default)]
struct Obs {
    has_surface: bool,
    probed: bool,
    policy_blocked: bool,
    degraded: bool,
    firm: bool,
    tentative: bool,
    /// What could not be tested (no answer, refused before sending), for the coverage note.
    untested: Untested,
    /// How the addresses ended, counted once each.
    addresses: Addresses,
}

/// The `race-duplicate-resource` firing detector (RACE-04 / CWE-362) + the Declared-only balance leg.
pub struct RaceDuplicateResourceDetector {
    /// The v5 relational identities the burst distributes round-robin over (FORK 2 Option A). Empty
    /// ⇒ single-identity burst (the caller/coverage reports the shared-identity `Degraded` note).
    identities: Vec<Arc<Identity>>,
    /// Operator knobs (clamped): burst width `k`, rounds, margin, warming count.
    knobs: RaceKnobs,
    /// Reserved per-family burst budget partitions (never the shared detect budget, MI-4).
    budgets: OnceLock<RaceBudgets>,
    /// The number of candidates `candidates()` returned (sizes the reserved budget).
    operations: std::sync::atomic::AtomicUsize,
    /// Dedup of already-probed endpoint templates.
    seen: Mutex<HashSet<String>>,
    /// Declared balance ceilings captured from `--invariants` (Declared source ONLY). Empty ⇒ the
    /// balance leg is not emitted (anti-inference). Populated only under `proto` (the carrier gate).
    balance_decls: Mutex<Vec<BalanceDecl>>,
    /// Coverage observation state.
    obs: Mutex<Obs>,
}

impl RaceDuplicateResourceDetector {
    /// Construct with the supplied relational `identities` and clamped `knobs`.
    pub fn new(knobs: RaceKnobs, identities: Vec<Arc<Identity>>) -> Self {
        Self {
            identities,
            knobs,
            budgets: OnceLock::new(),
            operations: std::sync::atomic::AtomicUsize::new(0),
            seen: Mutex::new(HashSet::new()),
            balance_decls: Mutex::new(Vec::new()),
            obs: Mutex::new(Obs::default()),
        }
    }

    /// The reserved burst partition for this family.
    /// Requests one candidate sends: warming, the spaced baseline and the bursts.
    fn per_operation(&self) -> usize {
        self.knobs.warm + self.knobs.k + self.knobs.rounds * self.knobs.k
    }

    /// The reserved burst partition for this family, sized from the operations and capped by
    /// `--injection-budget` (the harness carries it).
    fn budget(&self, harness: &Harness) -> &crate::detect::harness::EnumBudget {
        self.budgets
            .get_or_init(|| {
                let ops = self.operations.load(std::sync::atomic::Ordering::Relaxed);
                RaceBudgets::for_operations(ops, self.per_operation(), harness.config.budget_max)
            })
            .burst_budget(FAMILY_DUPLICATE_RESOURCE)
            .expect("known race family")
    }

    /// Build a phase candidate: `base` URL with the rendezvous-cohort hint `_evo_rv=w` set, injecting
    /// the create token into the form body (a genuine POST, NOT a query param which `build_request`
    /// downgrades to GET). Preserves the base method + endpoint template.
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
            locus: Locus::FormField {
                field: CREATE_PARAM.to_string(),
                controls: Default::default(),
            },
            endpoint_template: base.endpoint_template.clone(),
        }
    }

    /// Map one gated-send outcome to `(accepted, resource_id)`: accepted iff a 2xx; the resource id
    /// is extracted from the response body (`{"id": …}`) when accepted.
    /// A 2xx answer whose body was cut off: accepted by its status, but the id in it is missing, so the
    /// create cannot be shown unique or duplicate. (Where only the status counts, as in the balance
    /// leg's accepted count, a cut body changes nothing.)
    fn cut_accept(r: &RaceResponse) -> bool {
        matches!((&r.result, classify(r)), (Ok(res), Branch::Accepted) if res.end != BodyEnd::Complete)
    }

    fn outcome_of(r: &RaceResponse) -> (bool, Option<String>) {
        match (&r.result, classify(r)) {
            (Ok(res), Branch::Accepted) => (true, extract_id(&res.body)),
            _ => (false, None),
        }
    }

    /// Whether every branch in a burst was method-gated (destructive burst denied — PolicyBlocked).
    fn all_method_denied(round: &[RaceResponse]) -> bool {
        !round.is_empty()
            && round
                .iter()
                .all(|r| matches!(&r.result, Err(HarnessError::MethodDenied { .. })))
    }

    /// The declared balance ceiling matching this candidate's endpoint, if any (RACE-04 balance leg).
    fn matching_balance(&self, candidate: &Candidate) -> Option<usize> {
        let method = candidate.method.trim().to_uppercase();
        self.balance_decls
            .lock()
            .iter()
            .find(|d| d.method == method && candidate.endpoint_template.contains(&d.path))
            .map(|d| d.allowed)
    }
}

/// Extract a resource id from a create response body. Recognises a JSON `{"id": "…"|<number>}`;
/// returns the id as a string. Non-JSON / no id ⇒ `None` (a create that returns no id can never
/// evidence a uniqueness violation, so it is not counted as a collision candidate).
fn extract_id(body: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(body).ok()?;
    match v.get("id")? {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

impl Detector for RaceDuplicateResourceDetector {
    fn name(&self) -> &str {
        FAMILY_DUPLICATE_RESOURCE
    }

    /// One candidate per non-excluded state-changing single-endpoint create action (probe-all-
    /// mutations, RACE-04), filtered through the RACE-05 `is_race_candidate` exclusion spine. Also
    /// captures Declared balance ceilings from the reused `--invariants` carrier (proto-gated).
    fn candidates(&self, surface: &AttackSurface) -> Vec<Candidate> {
        // Declared-only balance leg (RACE-04 anti-inference): read the v11 `--invariants` carrier
        // (proto-gated field). ONLY `InvariantSource::Declared` numeric-bounds records with a `max`
        // become a balance ceiling — SpecDerived / inferred sources are NEVER a balance source.
        #[cfg(feature = "proto")]
        {
            use crate::surface::{InvariantKind, InvariantSource};
            let mut decls = self.balance_decls.lock();
            for inv in &surface.declared_invariants {
                if !matches!(inv.source, InvariantSource::Declared)
                    || !matches!(inv.kind, InvariantKind::NumericBounds)
                {
                    continue;
                }
                let obj = match inv.constraint.as_object() {
                    Some(o) => o,
                    None => continue,
                };
                // Values are stringified in the declared carrier (RT:dec-precision-bridge); accept a
                // JSON string or number. `max` = start balance; `multipleOf` = per-op delta (≥1).
                let start = obj.get("max").and_then(num_facet);
                let start = match start {
                    Some(s) => s,
                    None => continue,
                };
                let delta = obj.get("multipleOf").and_then(num_facet).unwrap_or(1).max(1);
                decls.push(BalanceDecl {
                    method: inv.method.trim().to_uppercase(),
                    path: inv.path.clone(),
                    allowed: (start / delta) as usize,
                });
            }
        }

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
            let action = pf.form.action.trim();
            let url = if action.is_empty() {
                pf.url.to_string()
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
                    field: CREATE_PARAM.to_string(),
                    controls: Default::default(),
                },
                endpoint_template: url,
            });
        }
        self.obs.lock().has_surface |= !cands.is_empty();
        // The reserved budget grows with the operations: warming, the spaced baseline and the bursts.
        self.operations.store(cands.len(), std::sync::atomic::Ordering::Relaxed);
        cands
    }

    fn run<'a>(
        &'a self,
        candidate: &'a Candidate,
        harness: &'a Harness,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<Vec<Finding>>> + Send + 'a>> {
        Box::pin(async move {
            // The method is part of the key: a POST and a PUT to one URL are separate operations.
            let dedup = format!("{}|{}", candidate.method, candidate.endpoint_template);
            {
                let mut seen = self.seen.lock();
                if !seen.insert(dedup) {
                    return Ok(Vec::new());
                }
            }
            self.obs.lock().probed = true;

            // Observable-proxy Degraded (MA-2): fewer than K supplied identities (shared-identity
            // burst) or a live per-host rate limit spacing the burst.
            let rate_limited = harness.config.rate_limiter.enabled();
            let identity_count = self.identities.len().max(1);
            if race_burst_degraded(identity_count, self.knobs.k, rate_limited) {
                self.obs.lock().degraded = true;
            }

            // Destructive gate (RACE-06): the create burst is method-gated. Without --allow-destructive
            // the burst is PolicyBlocked and NO request leaves — never a false clean.
            if !harness.config.allow_destructive {
                let mut obs = self.obs.lock();
                obs.policy_blocked = true;
                obs.addresses.method += 1;
                return Ok(Vec::new());
            }

            let budget = self.budget(harness);
            // An address whose requests no longer fit as a whole is not started: the rest of the
            // budget is not spent on half a test.
            if budget.remaining() < self.per_operation() {
                self.obs.lock().addresses.limit += 1;
                return Ok(Vec::new());
            }

            // Connection warming (FP-mode c) — non-destructive GET reads through the gate, metered
            // against the reserved race budget, PRECEDING the burst.
            let warm_cand = Self::phase_candidate(candidate, self.knobs.k);
            let _ = harness
                .race_burst(&self.identities, &warm_cand, "", 0, self.knobs.warm, budget)
                .await;

            // Baseline (spaced): k sequential width-1 creates — a correct endpoint yields a fresh id
            // per request (collision-free). This IS the discriminating spaced-out control.
            let base_cand = Self::phase_candidate(candidate, 1);
            // Names carry this scan's random value: a target with a unique-name rule keeps the names
            // of an earlier scan and would reject every create of this one.
            // One counter for the whole process (both race detectors): the next operation of this scan
            // gets other names; baseline and bursts have one prefix and one length.
            let nonce = scan_nonce();
            let first = next_marker_counters(self.knobs.k + self.knobs.rounds);
            let first_token = scan_marker("evo", first + self.knobs.k, nonce);
            let mut baseline_ids: Vec<String> = Vec::new();
            let mut unanswered_base = 0usize;
            let mut cut = 0usize;
            let mut refused = Untested::default();
            for i in 0..self.knobs.k {
                let token = scan_marker("evo", first + i, nonce);
                let resp = harness
                    .race_burst(&self.identities, &base_cand, &token, 1, 0, budget)
                    .await;
                if Self::all_method_denied(&resp) {
                    let mut obs = self.obs.lock();
                    obs.policy_blocked = true;
                    obs.addresses.method += 1;
                    return Ok(Vec::new());
                }
                for r in &resp {
                    if Self::cut_accept(r) {
                        unanswered_base += 1;
                        cut += 1;
                    }
                    match classify(r) {
                        Branch::NoAnswer => unanswered_base += 1,
                        b => refused.add_refused(b),
                    }
                    let (accepted, id) = Self::outcome_of(r);
                    if accepted && let Some(id) = id {
                        baseline_ids.push(id);
                    }
                }
            }

            // Burst rounds: k CONCURRENT creates per round. Collect BOTH the returned ids (uniqueness
            // signal) and the accepted count (balance-leg signal) from the SAME burst.
            let burst_cand = Self::phase_candidate(candidate, self.knobs.k);
            let mut round_ids: Vec<Vec<String>> = Vec::new();
            let mut round_accepted: Vec<usize> = Vec::new();
            let mut sample_body: Option<String> = None;
            let mut unanswered_burst = 0usize;
            for r in 0..self.knobs.rounds {
                let token = scan_marker("evo", first + self.knobs.k + r, nonce);
                let resp = harness
                    .race_burst(&self.identities, &burst_cand, &token, self.knobs.k, 0, budget)
                    .await;
                for r in &resp {
                    if Self::cut_accept(r) {
                        unanswered_burst += 1;
                        cut += 1;
                    }
                    match classify(r) {
                        Branch::NoAnswer => unanswered_burst += 1,
                        b => refused.add_refused(b),
                    }
                }
                let mut ids = Vec::new();
                let mut acc = 0usize;
                for rr in &resp {
                    let (accepted, id) = Self::outcome_of(rr);
                    if accepted {
                        acc += 1;
                        if sample_body.is_none() && let Ok(res) = &rr.result {
                            sample_body = Some(res.body.clone());
                        }
                        if let Some(id) = id {
                            ids.push(id);
                        }
                    }
                }
                round_ids.push(ids);
                round_accepted.push(acc);
            }

            let mut findings = Vec::new();
            // ── Uniqueness leg (Firm-capable, directly observable) ──────────────────────────────
            let id_refs: Vec<&[String]> = round_ids.iter().map(|r| r.as_slice()).collect();
            // An unanswered baseline create may have taken an id the baseline never saw: the baseline
            // cannot show that ids are unique, so a collision inside the bursts is Tentative at most.
            // An unanswered burst branch may have returned a colliding id the answered branches
            // cannot show: with no finding the probe is inconclusive, not "not observed".
            let mut verdict = duplicate_verdict(&baseline_ids, &id_refs, self.knobs.rounds);
            if unanswered_base > 0 && verdict == RaceVerdict::Firm {
                verdict = RaceVerdict::Tentative;
            }
            let dup_conf = match verdict {
                RaceVerdict::Firm => {
                    self.obs.lock().firm = true;
                    Some((Confidence::Firm, Severity::High))
                }
                RaceVerdict::Tentative => {
                    self.obs.lock().tentative = true;
                    Some((Confidence::Tentative, Severity::Medium))
                }
                RaceVerdict::NotObserved => None,
            };
            {
                let mut obs = self.obs.lock();
                obs.untested.no_answer += unanswered_base + unanswered_burst;
                obs.untested.cut += cut;
                // The address counts as tested only when no request was refused before sending and
                // the missing answers did not leave the verdict open.
                if !obs.addresses.refused(&refused) {
                    if dup_conf.is_none() && unanswered_base + unanswered_burst > 0 {
                        obs.addresses.failed += 1;
                    } else {
                        obs.addresses.tested += 1;
                    }
                }
            }
            if let Some((confidence, severity)) = dup_conf {
                let colliding = id_refs
                    .iter()
                    .filter(|ids| super::contract::round_has_duplicate(ids))
                    .count();
                let resp_snip = sample_body.as_deref().map(redact_evidence).unwrap_or_default();
                let missing = if unanswered_base + unanswered_burst > 0 {
                    format!(
                        "; {} request(s) got no answer (baseline {unanswered_base}, burst {unanswered_burst})",
                        unanswered_base + unanswered_burst
                    )
                } else {
                    String::new()
                };
                let evidence = format!(
                    "duplicate-resource (uniqueness violation, CWE-362): a spaced baseline yielded \
                     {b} unique resource id(s); a concurrent burst of {k} produced DUPLICATE ids on \
                     {colliding}/{total} round(s) (a create-unique TOCTOU){missing}. name `{first_token}`. resp: {resp_snip}",
                    b = baseline_ids.len(),
                    k = self.knobs.k,
                    total = self.knobs.rounds,
                );
                let evidence: String = evidence.chars().take(400).collect();
                let request = ReproducibleRequest::build(
                    &candidate.method,
                    &burst_cand.url,
                    Vec::new(),
                    Some(format!("{CREATE_PARAM}={first_token}")),
                );
                findings.push(Finding {
                    kind: FAMILY_DUPLICATE_RESOURCE.to_string(),
                    severity,
                    confidence,
                    cwe: Some(CWE_RACE),
                    endpoint: candidate.endpoint_template.clone(),
                    param: CREATE_PARAM.to_string(),
                    payload: first_token.clone(),
                    evidence,
                    request,
                });
            }

            // ── Declared-only balance-TOCTOU leg (Tentative; anti-inference) ────────────────────
            // Emitted ONLY when a Declared invariant supplies the balance ceiling. `matching_balance`
            // returns None when `balance_decls` is empty (no Declared source) ⇒ NO emission — the
            // anti-inference guard. Never Firm (the ceiling is declared, not directly observed).
            if let Some(allowed) = self.matching_balance(candidate) {
                let burst_max = round_accepted.iter().copied().max().unwrap_or(0);
                let over_rounds = round_accepted.iter().filter(|&&a| a > allowed).count();
                if over_rounds >= 1 {
                    self.obs.lock().tentative = true;
                    let resp_snip =
                        sample_body.as_deref().map(redact_evidence).unwrap_or_default();
                    let evidence = format!(
                        "declared-balance TOCTOU (CWE-362, Declared source): the declared balance \
                         ceiling (start/delta) allows {allowed} concurrent op(s), but a burst of {k} \
                         succeeded {burst_max} time(s) on {over_rounds}/{total} round(s) — a declared \
                         over-draw (Tentative: the balance is declared, not black-box observed). \
                         name `{first_token}`. resp: {resp_snip}",
                        k = self.knobs.k,
                        total = self.knobs.rounds,
                    );
                    let evidence: String = evidence.chars().take(400).collect();
                    let request = ReproducibleRequest::build(
                        &candidate.method,
                        &burst_cand.url,
                        Vec::new(),
                        Some(format!("{CREATE_PARAM}={first_token}")),
                    );
                    findings.push(Finding {
                        kind: FAMILY_DUPLICATE_RESOURCE.to_string(),
                        severity: Severity::Medium,
                        confidence: Confidence::Tentative,
                        cwe: Some(CWE_RACE),
                        endpoint: candidate.endpoint_template.clone(),
                        param: CREATE_PARAM.to_string(),
                        payload: first_token.clone(),
                        evidence,
                        request,
                    });
                }
            }

            Ok(findings)
        })
    }

    fn family_coverage(&self) -> Vec<FamilyCoverage> {
        let obs = self.obs.lock();
        let precondition_absent = !obs.has_surface && !obs.probed;
        let fired = obs.firm || obs.tentative;
        let untested = [obs.addresses.text(), obs.untested.text()]
            .into_iter()
            .filter(|t| !t.is_empty())
            .collect::<Vec<_>>()
            .join("; ");
        let table = if fired { None } else { obs.addresses.status() };
        let status = if let Some(s) = table {
            s // the refusal table: Degraded, PolicyBlocked or Unassessed
        } else if obs.untested.no_answer > 0 && !fired && !obs.policy_blocked {
            CapabilityStatus::Unassessed
        } else {
            honest_status(precondition_absent, obs.policy_blocked, obs.degraded, fired)
        };
        let mut note = match status {
            CapabilityStatus::Unavailable => {
                "no state-changing single-endpoint create candidate on the surface".to_string()
            }
            CapabilityStatus::PolicyBlocked => {
                "state-changing create burst is destructive — blocked without --allow-destructive \
                 (PolicyBlocked, never a false clean)"
                    .to_string()
            }
            CapabilityStatus::Degraded if !obs.degraded => {
                "part of the addresses were tested, the others were not".to_string()
            }
            CapabilityStatus::Degraded => {
                "burst weakened via observable proxies (< K supplied identities ⇒ shared-identity \
                 burst, and/or a non-trivial --rate-limit spaces the burst); distinct-connection \
                 count is non-observable"
                    .to_string()
            }
            CapabilityStatus::Supported => {
                "duplicate-resource burst confirmed a reproducible uniqueness violation (CWE-362), \
                 and/or a Declared balance over-draw (Tentative)"
                    .to_string()
            }
            CapabilityStatus::Unassessed => format!("uniqueness could not be judged: {untested}"),
            _ => "burst sent; no reproducible duplicate id observed (NotObserved ≠ clean)".to_string(),
        };
        if status != CapabilityStatus::Unassessed && !untested.is_empty() {
            note = format!("{note}; not tested: {untested}");
        }
        vec![FamilyCoverage::new(FAMILY_DUPLICATE_RESOURCE, status, note)]
    }
}

/// Parse a numeric facet from the declared-invariant carrier: a JSON number, or a stringified number
/// (RT:dec-precision-bridge — declared facets are stored as authoring-text strings). Truncates a
/// fractional value toward zero (a balance ceiling is a whole-op count).
#[cfg(feature = "proto")]
fn num_facet(v: &serde_json::Value) -> Option<u64> {
    match v {
        serde_json::Value::Number(n) => n.as_u64().or_else(|| n.as_f64().map(|f| f as u64)),
        serde_json::Value::String(s) => s
            .parse::<u64>()
            .ok()
            .or_else(|| s.parse::<f64>().ok().map(|f| f as u64)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_id_reads_json_id() {
        assert_eq!(extract_id(r#"{"id":"abc"}"#).as_deref(), Some("abc"));
        assert_eq!(extract_id(r#"{"id":42}"#).as_deref(), Some("42"));
        assert_eq!(extract_id(r#"{"status":"ok"}"#), None);
        assert_eq!(extract_id("not json"), None);
    }

    #[test]
    fn phase_candidate_sets_rendezvous_hint_and_create_locus() {
        let base = Candidate {
            method: "POST".to_string(),
            url: "http://ex.com/create".to_string(),
            locus: Locus::QueryParam(CREATE_PARAM.to_string()),
            endpoint_template: "http://ex.com/create".to_string(),
        };
        let c = RaceDuplicateResourceDetector::phase_candidate(&base, 4);
        assert!(c.url.contains("_evo_rv=4"), "rendezvous hint missing: {}", c.url);
        assert_eq!(c.method, "POST");
        assert!(matches!(&c.locus, Locus::FormField { field, .. } if field == CREATE_PARAM));
    }

    #[test]
    fn family_coverage_unavailable_when_no_surface_and_unprobed() {
        let d = RaceDuplicateResourceDetector::new(RaceKnobs::default(), Vec::new());
        let cov = d.family_coverage();
        assert_eq!(cov.len(), 1);
        let v = serde_json::to_value(&cov[0]).unwrap();
        assert_eq!(v["status"], "unavailable");
    }

    #[test]
    fn no_balance_decl_means_no_balance_match() {
        // Anti-inference at the unit level: with no Declared balance decl captured, an endpoint never
        // matches a balance ceiling ⇒ the balance leg cannot emit.
        let d = RaceDuplicateResourceDetector::new(RaceKnobs::default(), Vec::new());
        let cand = Candidate {
            method: "POST".to_string(),
            url: "http://ex.com/spend".to_string(),
            locus: Locus::FormField { field: CREATE_PARAM.to_string(), controls: Default::default() },
            endpoint_template: "http://ex.com/spend".to_string(),
        };
        assert!(d.matching_balance(&cand).is_none());
    }
}
