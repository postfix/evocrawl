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
use super::findings::{Confidence, Finding, ReproducibleRequest, Severity};
use super::harness::{Harness, HarnessError};
use super::inject::budget::FamilyBudgets;
use super::inject::coverage::FamilyCoverage;
use super::inject::param_name;
use super::Detector;
use crate::capability::CapabilityStatus;
use crate::oast::clock::{Clock, SystemClock};
use crate::oast::timing::{self, DosePlan, TimingContract, TimingVerdict};
use crate::report::AttackSurface;

/// Reserved probe budget for a time-based family: baseline (k) + up to `engines × 3k`. Sized so a
/// handful of candidates each get a full dose-ladder before the honest bound stops probing. Its OWN
/// reserved `EnumBudget` partition (no cross-family starvation).
const TIME_PROBE_BUDGET: usize = 320;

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
}

/// A generic time-based blind injection detector, parameterized by family (SQLi / cmdi).
pub struct BlindTimeDetector {
    name: &'static str,
    cwe: u32,
    severity: Severity,
    primitives: Vec<TimingPrimitive>,
    clock: Arc<dyn Clock>,
    budgets: FamilyBudgets,
    contract: TimingContract,
    seen: Mutex<HashSet<String>>,
    obs: Mutex<TimeObs>,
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
            budgets: FamilyBudgets::new(TIME_PROBE_BUDGET),
            contract: TimingContract::default(),
            seen: Mutex::new(HashSet::new()),
            obs: Mutex::new(TimeObs::default()),
        }
    }

    /// Inject a deterministic clock (net-free tests). Production uses the real `SystemClock`.
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Spend one unit of this family's reserved partition; `false` when exhausted (stop probing).
    fn spend(&self) -> bool {
        match self.budgets.for_family(self.name) {
            Some(eb) => eb.try_spend_one().is_ok(),
            None => true,
        }
    }

    /// Measure `k` round-trip elapsed times for `payload` through the harness, timed via the injected
    /// clock. Returns the elapsed samples + the first successful request snapshot. A gate/budget stop
    /// yields a short vector (caller treats `< k` as "cannot confirm"); a request error propagates.
    async fn measure_k(
        &self,
        candidate: &Candidate,
        payload: &str,
        harness: &Harness,
    ) -> anyhow::Result<(Vec<std::time::Duration>, Option<ReproducibleRequest>)> {
        let mut elapsed = Vec::with_capacity(self.contract.k);
        let mut request = None;
        for _ in 0..self.contract.k {
            if !self.spend() {
                break;
            }
            let t0 = self.clock.now();
            match harness.inject(candidate, payload).await {
                Ok(r) => {
                    if request.is_none() {
                        request = Some(r.request);
                    }
                }
                Err(
                    HarnessError::OutOfScope(_)
                    | HarnessError::MethodDenied { .. }
                    | HarnessError::DestructiveUrl(_)
                    | HarnessError::BudgetExhausted,
                ) => break,
                Err(HarnessError::Request(e)) => return Err(e),
            }
            let t1 = self.clock.now();
            elapsed.push(t1.saturating_sub(t0));
        }
        Ok((elapsed, request))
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
    ) -> anyhow::Result<Vec<Finding>> {
        let triple = format!("{}|{}", candidate.endpoint_template, param);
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
                 false-control at baseline (median-of-{k}; injection controls the timing)",
                name = self.name,
                m1 = med1.as_millis(),
                m2 = med2.as_millis(),
                k = self.contract.k,
            ),
            request,
        }])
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
        cands
    }

    fn run<'a>(
        &'a self,
        candidate: &'a Candidate,
        harness: &'a Harness,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<Vec<Finding>>> + Send + 'a>> {
        Box::pin(async move {
            let param = param_name(candidate);
            let triple = format!("{}|{}", candidate.endpoint_template, param);
            {
                if self.seen.lock().contains(&triple) {
                    return Ok(Vec::new());
                }
            }
            {
                self.obs.lock().probed = true;
            }

            // Baseline (benign, empty injection) → jitter gate + dose ladder.
            let (baseline, _) = self.measure_k(candidate, "", harness).await?;
            let (jitter, n1, n2) = match timing::plan_doses(&baseline, &self.contract) {
                DosePlan::Unavailable => return Ok(Vec::new()),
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
                let (dose1, request) = self.measure_k(candidate, &dose1_payload, harness).await?;
                if dose1.len() < self.contract.k {
                    break; // budget/gate stop — cannot confirm; honest bound.
                }
                let (dose2, _) = self
                    .measure_k(candidate, &(prim.dose)(n2s), harness)
                    .await?;
                if dose2.len() < self.contract.k {
                    break;
                }
                let (fctrl, _) = self
                    .measure_k(candidate, &(prim.false_ctrl)(n1s), harness)
                    .await?;
                if fctrl.len() < self.contract.k {
                    break;
                }
                if timing::verdict(jitter, n1, n2, &dose1, &dose2, &fctrl, &self.contract)
                    == TimingVerdict::Fire
                {
                    self.obs.lock().fired = true;
                    let med1 = timing::median(&dose1);
                    let med2 = timing::median(&dose2);
                    let request = request.expect("dose1 had >=k successful sends ⇒ a request snapshot");
                    return self.emit(candidate, param, prim.engine, dose1_payload, request, med1, med2);
                }
            }
            Ok(Vec::new())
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
        vec![FamilyCoverage::new(self.name, status, note)]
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
