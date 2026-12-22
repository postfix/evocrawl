//! Time-based blind injection oracle (SQLI-02, CMDI-02, CWE-89/78, v8.0).
//!
//! **Send monopoly (ENGINE-02 / REVIEW-03)**: every probe rides `Harness::inject`; no
//! `reqwest`/`.send()`/`.execute()` token appears here.
//!
//! **Collaborator-independent** (risk-first, P47): confirms injection by a calibrated response-time
//! **dose-response differential** — no OAST collaborator, no crypto. One generic
//! [`BlindTimeDetector`] carries both families ([`BlindTimeDetector::sqli`] / [`BlindTimeDetector::cmdi`]),
//! differing only in the finding kind/CWE/severity and the per-engine delay [`TimingPrimitive`] corpus.
//!
//! The FP-honest core is the **pinned statistical contract** in [`crate::oast::timing`]
//! ([RT:M6]): baseline jitter gate → ≥2-dose monotone ladder → median-of-k → true-delays/
//! false-doesn't conditional pair. Elapsed time is measured through the injectable
//! [`crate::oast::clock::Clock`] seam, so the family tests are **net-free + deterministic** (synthetic
//! timings via `MockClock`, no real sleeps). Firm-capable — `Degraded` only when baseline jitter is
//! too high to separate the doses, never `Degraded`-by-default.

use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use parking_lot::Mutex;

use super::candidate::{Candidate, CandidateExtractor};
use super::findings::{Confidence, Finding, ReproducibleRequest, Severity, Skipped};
use super::harness::{BodyEnd, EnumBudget, Harness, HarnessError};
use super::inject::coverage::FamilyCoverage;
use super::inject::param_name;
use super::Detector;
use crate::capability::CapabilityStatus;
use crate::oast::clock::{Clock, SystemClock};
use crate::oast::timing::{self, DosePlan, TimingContract, TimingVerdict};
use crate::report::AttackSurface;

/// A per-engine time-based primitive: build the (dose, false-control) payloads for a delay in seconds.
/// The `dose` payload must delay; the `false_ctrl` (a false-guarded variant) must NOT — the
/// conditional pair that proves the injection point controls the timing, not a constant lag.
struct TimingPrimitive {
    engine: &'static str,
    dose: fn(u64) -> String,
    false_ctrl: fn(u64) -> String,
}

#[derive(Default)]
struct TimeObs {
    probed: bool,
    fired: bool,
    degraded: bool,
    /// A step was mostly cut by the client's time limit: its doses cannot be compared.
    censored: bool,
    /// Fields (candidates) whose measurement ended before it gave a result: a failed request, or a
    /// gate or budget stop. Their result is unknown.
    unmeasured: usize,
    /// Fields whose measurement was started.
    fields: usize,
}

/// More than half of a step's samples ended by the client's time limit. The elapsed time of such a
/// sample is only "at least this long", and all of them stop at the same limit, so the step cannot
/// tell a delay from a hang (a server that hangs, or a limit shorter than the sleep values).
fn mostly_cut(cut: usize, samples: usize) -> bool {
    cut * 2 > samples
}

/// A generic time-based blind injection detector, parameterized by family (SQLi / cmdi).
pub struct BlindTimeDetector {
    name: &'static str,
    cwe: u32,
    severity: Severity,
    primitives: Vec<TimingPrimitive>,
    clock: Arc<dyn Clock>,
    /// This family's OWN reserved partition (no cross-family starvation), sized in `candidates` to
    /// the most that every field can use, so no field is left out for lack of budget. An explicit
    /// `--injection-budget` limits through the shared detect budget of the harness.
    budget: Mutex<EnumBudget>,
    contract: TimingContract,
    seen: Mutex<HashSet<String>>,
    obs: Mutex<TimeObs>,
    /// The fields a gate refused (the method gate, the destructive-URL gate, scope, budget), by reason.
    skipped: Mutex<Skipped>,
}

impl BlindTimeDetector {
    /// Time-based blind SQLi (`sqli-blind-time`, CWE-89): per-DBMS `SLEEP`/`pg_sleep`/`WAITFOR DELAY`.
    pub fn sqli() -> Self {
        Self::new("sqli-blind-time", 89, Severity::High, sqli_primitives())
    }

    /// Time-based blind command injection (`cmdi-blind-time`, CWE-78): `sleep N`/`ping -c` via shell
    /// metacharacter contexts.
    pub fn cmdi() -> Self {
        Self::new("cmdi-blind-time", 78, Severity::Critical, cmdi_primitives())
    }

    fn new(
        name: &'static str,
        cwe: u32,
        severity: Severity,
        primitives: Vec<TimingPrimitive>,
    ) -> Self {
        Self {
            name,
            cwe,
            severity,
            primitives,
            clock: Arc::new(SystemClock::new()),
            budget: Mutex::new(EnumBudget::new(0)),
            contract: TimingContract::default(),
            seen: Mutex::new(HashSet::new()),
            obs: Mutex::new(TimeObs::default()),
            skipped: Mutex::new(Skipped::default()),
        }
    }

    /// Inject a deterministic clock (net-free tests). Production uses the real `SystemClock`.
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Spend one unit of this family's reserved partition; `false` when exhausted (stop probing).
    fn spend(&self) -> bool {
        self.budget.lock().try_spend_one().is_ok()
    }

    /// Measure `k` round-trip elapsed times for `payload` through the harness, timed via the injected
    /// clock. Returns the elapsed samples, the first request snapshot and how many samples ended by the
    /// client's time limit (a request that timed out is a sample with the time that passed; no other
    /// request error is). A gate/budget stop yields a short vector (caller treats `< k` as "cannot
    /// confirm"); any other request error propagates.
    async fn measure_k(
        &self,
        candidate: &Candidate,
        payload: &str,
        harness: &Harness,
    ) -> anyhow::Result<(Vec<std::time::Duration>, Option<ReproducibleRequest>, usize)> {
        let mut elapsed = Vec::with_capacity(self.contract.k);
        let mut request = None;
        let mut cut = 0;
        let mut decided = false;
        for _ in 0..self.contract.k {
            if !self.spend() {
                break;
            }
            // The rate limiter's pause is inside this call (gate 5, before the request is built; the
            // client's own time limit starts at the send, so `cut` is not touched by it). It is not
            // the target's delay: what the limiter counted as waited meanwhile comes off the sample.
            // The counter is shared by every sender, but nothing else sends while this runs: the
            // enrichers finish before the detectors, and `run_scan` awaits one detector and one
            // candidate at a time.
            let limiter = &harness.config.rate_limiter;
            let t0 = self.clock.now();
            let waited0 = limiter.waited();
            let (result, sent) = harness.inject_recorded(candidate, payload).await;
            let waited = limiter.waited().saturating_sub(waited0);
            match result {
                // The header came but the time limit ended the body: as cut as a request without an answer.
                Ok(r) if r.end == BodyEnd::TimedOut => {
                    cut += 1;
                    if request.is_none() {
                        request = Some(r.request);
                    }
                    decided = cut * 2 > self.contract.k;
                }
                // The transfer broke off: a failed request, nothing was measured.
                Ok(r) if r.end == BodyEnd::Broken => {
                    return Err(anyhow::anyhow!("the response body broke off before its end"));
                }
                Ok(r) => {
                    if request.is_none() {
                        request = Some(r.request);
                    }
                }
                Err(e) if e.is_timeout() => {
                    cut += 1;
                    if request.is_none() {
                        request = sent;
                    }
                    // Most of the step is cut: it is decided, more samples would only wait again.
                    decided = cut * 2 > self.contract.k;
                }
                Err(e) if e.is_refusal() => {
                    self.skipped.lock().refusal(&e);
                    break;
                }
                Err(HarnessError::Request(e)) => return Err(e),
                Err(_) => break,
            }
            let t1 = self.clock.now();
            elapsed.push(t1.saturating_sub(t0).saturating_sub(waited));
            if decided {
                break;
            }
        }
        Ok((elapsed, request, cut))
    }

    #[allow(clippy::too_many_arguments)]
    fn emit(
        &self,
        candidate: &Candidate,
        param: String,
        engine: &str,
        payload: String,
        request: ReproducibleRequest,
        med1: std::time::Duration,
        med2: std::time::Duration,
        cut: usize,
    ) -> anyhow::Result<Vec<Finding>> {
        let triple = candidate.dedup_key(&param);
        {
            let mut seen = self.seen.lock();
            if !seen.insert(triple) {
                return Ok(Vec::new());
            }
        }
        Ok(vec![Finding {
            kind: self.name.to_string(),
            severity: self.severity,
            confidence: Confidence::Firm,
            cwe: Some(self.cwe),
            endpoint: candidate.endpoint_template.clone(),
            param,
            payload,
            evidence: format!(
                "{name}: monotonic time-delay dose-response ({engine}) — median {m1}ms @N1 vs {m2}ms @N2, \
                 false-control at baseline (median-of-{k}; injection controls the timing){cut_note}",
                name = self.name,
                m1 = med1.as_millis(),
                m2 = med2.as_millis(),
                k = self.contract.k,
                cut_note = if cut > 0 {
                    format!("; {cut} sample(s) were cut by the client's time limit (a minority of their step)")
                } else {
                    String::new()
                },
            ),
            request,
        }])
    }
}

impl BlindTimeDetector {
    /// Measure one field: baseline, jitter gate, dose ladder. `incomplete` is set when a step stopped
    /// short for a gate or budget reason (the result for this field is then unknown).
    async fn probe(
        &self,
        candidate: &Candidate,
        harness: &Harness,
        param: String,
        incomplete: &mut bool,
    ) -> anyhow::Result<Vec<Finding>> {
        // Baseline (benign, empty injection) → jitter gate + dose ladder.
        let (baseline, _, baseline_cut) = self.measure_k(candidate, "", harness).await?;
        if mostly_cut(baseline_cut, baseline.len()) {
            self.obs.lock().censored = true;
            return Ok(Vec::new());
        }
        let (jitter, n1, n2) = match timing::plan_doses(&baseline, &self.contract) {
            DosePlan::Unavailable => {
                *incomplete = true;
                return Ok(Vec::new());
            }
            DosePlan::Degraded => {
                self.obs.lock().degraded = true;
                return Ok(Vec::new());
            }
            DosePlan::Ready { jitter, n1, n2 } => (jitter, n1, n2),
        };
        let n1s = n1.as_secs().max(1);
        let n2s = n2.as_secs().max(2);

        for prim in &self.primitives {
            let dose1_payload = (prim.dose)(n1s);
            let (dose1, request, cut1) = self.measure_k(candidate, &dose1_payload, harness).await?;
            if mostly_cut(cut1, dose1.len()) {
                self.obs.lock().censored = true;
                return Ok(Vec::new());
            }
            if dose1.len() < self.contract.k {
                *incomplete = true;
                break; // budget/gate stop — cannot confirm; honest bound.
            }
            let (dose2, _, cut2) = self
                .measure_k(candidate, &(prim.dose)(n2s), harness)
                .await?;
            if mostly_cut(cut2, dose2.len()) {
                self.obs.lock().censored = true;
                return Ok(Vec::new());
            }
            if dose2.len() < self.contract.k {
                *incomplete = true;
                break;
            }
            let (fctrl, _, cut_f) = self
                .measure_k(candidate, &(prim.false_ctrl)(n1s), harness)
                .await?;
            if mostly_cut(cut_f, fctrl.len()) {
                self.obs.lock().censored = true;
                return Ok(Vec::new());
            }
            if fctrl.len() < self.contract.k {
                *incomplete = true;
                break;
            }
            if timing::verdict(jitter, n1, n2, &dose1, &dose2, &fctrl, &self.contract)
                == TimingVerdict::Fire
            {
                self.obs.lock().fired = true;
                let med1 = timing::median(&dose1);
                let med2 = timing::median(&dose2);
                let Some(request) = request else {
                    *incomplete = true;
                    break;
                };
                return self.emit(candidate, param, prim.engine, dose1_payload, request, med1, med2, cut1 + cut2 + cut_f);
            }
        }
        Ok(Vec::new())
    }
}

impl Detector for BlindTimeDetector {
    fn name(&self) -> &str {
        self.name
    }

    fn candidates(&self, surface: &AttackSurface) -> Vec<Candidate> {
        let cands = CandidateExtractor::extract(surface);
        #[cfg(feature = "proto")]
        let cands = {
            let mut cands = cands;
            cands.extend(super::inject::synth::synthesize_protocol_candidates(surface));
            cands
        };
        // Most a field can use: a baseline and, per engine, two doses and a false control.
        let per_field = self.contract.k * (1 + 3 * self.primitives.len());
        *self.budget.lock() = EnumBudget::new(per_field * cands.len());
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
                if self.seen.lock().contains(&triple) {
                    return Ok(Vec::new());
                }
            }
            {
                let mut obs = self.obs.lock();
                obs.probed = true;
                obs.fields += 1;
            }
            let mut incomplete = false;
            let out = self.probe(candidate, harness, param, &mut incomplete).await;
            // A failed request, or a gate or budget stop, measured nothing for this field: its result
            // is unknown (a finding, or a step cut by the time limit, is already a result).
            if out.is_err() || (incomplete && out.as_ref().is_ok_and(|f| f.is_empty())) {
                self.obs.lock().unmeasured += 1;
            }
            out
        })
    }

    fn family_coverage(&self) -> Vec<FamilyCoverage> {
        let obs = self.obs.lock();
        let (status, note) = if obs.fired {
            (
                CapabilityStatus::Supported,
                "time-based blind injection confirmed (monotonic dose-response, median-of-k)"
                    .to_string(),
            )
        } else if obs.degraded {
            (
                CapabilityStatus::Degraded,
                "target too erratic (baseline jitter above cap) to separate delay doses".to_string(),
            )
        } else if obs.censored {
            (
                CapabilityStatus::Degraded,
                "the requests of a measuring step were cut by the client's time limit (a server that hangs, \
                 or a limit shorter than the delay): the delay doses cannot be compared, result unknown"
                    .to_string(),
            )
        } else if obs.unmeasured > 0 {
            (
                CapabilityStatus::Unassessed,
                format!(
                    "{} of {} field(s) were not measured (a request failed, or the gate or the injection \
                     budget stopped the measurement): result unknown",
                    obs.unmeasured, obs.fields
                ),
            )
        } else if obs.probed {
            (
                CapabilityStatus::NotObserved,
                "time-based probes issued; no monotonic dose-response delay observed".to_string(),
            )
        } else {
            (
                CapabilityStatus::NotObserved,
                "no injectable loci observed for time-based blind injection".to_string(),
            )
        };
        // A gate stop is told by its reason; when no field was measured and only the method or
        // destructive-URL gate refused, the policy blocked the family.
        let skipped = self.skipped.lock();
        let tested = obs.fields > obs.unmeasured;
        let status = match skipped.status(tested, status) {
            CapabilityStatus::PolicyBlocked => CapabilityStatus::PolicyBlocked,
            _ => status,
        };
        vec![FamilyCoverage::new(self.name, status, skipped.annotate(&note))]
    }
}

/// Per-DBMS time-based SQLi primitives. The `dose` delays; the `false_ctrl` is a false-guarded variant
/// that must not. SQLite has no time primitive ⇒ never fires (honest `NotObserved`/`Unavailable`).
fn sqli_primitives() -> Vec<TimingPrimitive> {
    vec![
        // MySQL / MariaDB (string context): OR forces the right operand to evaluate (delays); the
        // false control's AND with a false equality short-circuits before SLEEP (no delay).
        TimingPrimitive {
            engine: "mysql",
            dose: |n| format!("' OR SLEEP({n})-- -"),
            false_ctrl: |n| format!("' AND '1'='2' AND SLEEP({n})-- -"),
        },
        // PostgreSQL: pg_sleep in a subquery; false control guards it behind a false predicate.
        TimingPrimitive {
            engine: "postgres",
            dose: |n| format!("' OR (SELECT 1 FROM pg_sleep({n}))IS NOT NULL-- -"),
            false_ctrl: |n| {
                format!("' AND '1'='2' AND (SELECT 1 FROM pg_sleep({n}))IS NOT NULL-- -")
            },
        },
        // MSSQL: WAITFOR DELAY; the false control gates it behind IF(1=2) so it never runs.
        TimingPrimitive {
            engine: "mssql",
            dose: |n| format!("'; WAITFOR DELAY '0:0:{n}'-- -"),
            false_ctrl: |n| format!("'; IF(1=2) WAITFOR DELAY '0:0:{n}'-- -"),
        },
    ]
}

/// POSIX shell time-based command-injection primitives (dose delays; false control does not run the
/// delay because its guard is false).
fn cmdi_primitives() -> Vec<TimingPrimitive> {
    vec![
        // Command separator: `; sleep N` delays; the false control's `; false && sleep N` does not.
        TimingPrimitive {
            engine: "posix-sep",
            dose: |n| format!("; sleep {n}"),
            false_ctrl: |n| format!("; false && sleep {n}"),
        },
        // Command substitution: `$(sleep N)` delays; the guarded variant does not.
        TimingPrimitive {
            engine: "posix-subst",
            dose: |n| format!("$(sleep {n})"),
            false_ctrl: |n| format!("$(false && sleep {n})"),
        },
        // Pipe form using ping as a portable timer where sleep is unavailable.
        TimingPrimitive {
            engine: "posix-ping",
            dose: |n| format!("| ping -c {n} 127.0.0.1"),
            false_ctrl: |n| format!("| false && ping -c {n} 127.0.0.1"),
        },
    ]
}
