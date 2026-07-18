//! Reflected OS command injection detector (CMDI-01, CWE-78).
//!
//! **Send monopoly (ENGINE-02 / REVIEW-03)**: this module never touches the HTTP client directly.
//! Every probe rides `Harness::inject`; no `reqwest`/`.send()`/`.execute()` token appears here.
//!
//! ## Materialization oracle (CMDI-01, [RT:C1])
//! A substring match is NEVER a finding. Two confirmation shapes, both of which only a shell that
//! *executed* the injected command can produce — never the echoed payload:
//! - **Arithmetic canary (primary):** inject `<sep>echo m<r1>$((a*b))m<r2>` with **seeded random**
//!   operands. The shell computes `a*b`; **Firm** iff `m<r1><product>m<r2>` appears (the product is
//!   only producible by arithmetic expansion). An echoed payload comes back as the literal
//!   `m<r1>$((a*b))m<r2>` → **no finding** — this is what distinguishes the echo negative control.
//! - **Structured `id` output:** inject `<sep>id`; **Firm** iff a `uid=…(…) gid=…(` shape appears
//!   AND the payload itself carries no `uid=` (execution, not reflection).
//!
//! ## Honest coverage `[RT:m1]`
//! Reflected command injection is only a *narrow* slice of the family: the common case is **blind**
//! (no reflected output), which needs time-based / OOB confirmation deferred to v8. So the top-line
//! status is `CapabilityStatus::Degraded` (reflected covered; blind `Unassessed`), NEVER bare
//! `Supported`.

use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::LazyLock;

use parking_lot::Mutex;
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha8Rng;
use regex::Regex;

use super::candidate::{Candidate, CandidateExtractor};
use super::findings::{Confidence, Finding, Severity};
use super::harness::{Harness, HarnessError};
use super::inject::budget::FamilyBudgets;
use super::inject::coverage::FamilyCoverage;
use super::inject::param_name;
use super::Detector;
use crate::capability::CapabilityStatus;
use crate::report::AttackSurface;

/// Probe counter — makes every canary marker grep-unique across concurrent runs (mirrors `xss.rs`).
static PROBE_COUNTER: AtomicUsize = AtomicUsize::new(0);

/// Default deterministic operand seed (see `SstiDetector`; keeps seeded canaries reproducible).
const DEFAULT_SEED: u64 = 0x434D_4431; // "CMD1"

/// The structured `id` output shape: `uid=0(root) gid=0(root)…`. Compiled once.
static UID_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"uid=\d+\([^)]*\) gid=\d+\(").expect("static regex"));

/// Shell command separators (POSIX). Each prefixes the injected command so it runs alongside the
/// intended one; command-substitution forms wrap the command instead.
const CMDI_SEPARATORS: &[&str] = &["; ", "| ", "&& ", "|| ", "\n"];

/// Accumulated observation for the honest per-family coverage row.
#[derive(Default)]
struct Obs {
    /// At least one candidate was probed (drives the top-line `Degraded`).
    probed: bool,
}

/// Reflected OS command injection detector.
pub struct CmdiDetector {
    /// Reported `endpoint|param` pairs for dedup.
    seen: Mutex<HashSet<String>>,
    /// Seeded operand source (deterministic given the seed).
    rng: Mutex<ChaCha8Rng>,
    /// Reserved per-family probe budget (bounded, non-starving).
    budgets: FamilyBudgets,
    /// Coverage observations for `family_coverage()`.
    obs: Mutex<Obs>,
}

impl CmdiDetector {
    /// Construct with the default deterministic seed.
    pub fn new() -> Self {
        Self::with_seed(DEFAULT_SEED)
    }

    /// Construct with an explicit operand seed (deterministic canaries; used by tests).
    pub fn with_seed(seed: u64) -> Self {
        Self {
            seen: Mutex::new(HashSet::new()),
            rng: Mutex::new(ChaCha8Rng::seed_from_u64(seed)),
            budgets: FamilyBudgets::with_defaults(),
            obs: Mutex::new(Obs::default()),
        }
    }

    /// Draw a fresh seeded operand pair (3-digit each → 5-6-digit product).
    fn operands(&self) -> (u32, u32) {
        let mut rng = self.rng.lock();
        (rng.random_range(100..1000), rng.random_range(100..1000))
    }

    /// Spend one unit of the reserved `cmdi` partition; `false` when exhausted (stop probing).
    fn spend(&self) -> bool {
        match self.budgets.for_family("cmdi") {
            Some(eb) => eb.try_spend_one().is_ok(),
            None => true,
        }
    }
}

impl Default for CmdiDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl Detector for CmdiDetector {
    fn name(&self) -> &str {
        "cmdi"
    }

    fn candidates(&self, surface: &AttackSurface) -> Vec<Candidate> {
        let cands = CandidateExtractor::extract(surface);
        // Protocol surface (JSON-body loci) when `proto` is on (P40 synthesis helper).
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
                let seen = self.seen.lock();
                if seen.contains(&triple) {
                    return Ok(Vec::new());
                }
            }
            {
                let mut obs = self.obs.lock();
                obs.probed = true;
            }

            for sep in CMDI_SEPARATORS {
                // ── Arithmetic canary ─────────────────────────────────────────────
                if !self.spend() {
                    break;
                }
                let id = PROBE_COUNTER.fetch_add(1, Ordering::Relaxed);
                let (a, b) = self.operands();
                let product = (u64::from(a) * u64::from(b)).to_string();
                let m1 = format!("EVOCMDm{id:x}a");
                let m2 = format!("EVOCMDm{id:x}b");
                let payload = format!("{sep}echo {m1}$(({a}*{b})){m2}");

                let result = match harness.inject(candidate, &payload).await {
                    Ok(r) => r,
                    Err(
                        HarnessError::OutOfScope(_)
                        | HarnessError::MethodDenied { .. }
                        | HarnessError::DestructiveUrl(_)
                        | HarnessError::BudgetExhausted,
                    ) => return Ok(Vec::new()),
                    Err(HarnessError::Request(e)) => return Err(e),
                };

                if result.body.contains(&format!("{m1}{product}{m2}")) {
                    return self.emit(candidate, param, payload, result.request, format!(
                        "cmdi: shell computed {a}*{b}={product} between unique markers (arithmetic expansion executed, not echoed)"
                    ));
                }

                // ── Structured `id` output ────────────────────────────────────────
                if !self.spend() {
                    break;
                }
                let id_payload = format!("{sep}id");
                let id_result = match harness.inject(candidate, &id_payload).await {
                    Ok(r) => r,
                    Err(
                        HarnessError::OutOfScope(_)
                        | HarnessError::MethodDenied { .. }
                        | HarnessError::DestructiveUrl(_)
                        | HarnessError::BudgetExhausted,
                    ) => return Ok(Vec::new()),
                    Err(HarnessError::Request(e)) => return Err(e),
                };
                // The payload carries no `uid=`, so a match proves the shell ran `id` (not an echo).
                if UID_RE.is_match(&id_result.body) && !id_payload.contains("uid=") {
                    return self.emit(
                        candidate,
                        param,
                        id_payload,
                        id_result.request,
                        "cmdi: injected `id` produced a structured uid=…(…) gid=…( shape (execution, not echo)".to_string(),
                    );
                }
            }

            Ok(Vec::new())
        })
    }

    fn family_coverage(&self) -> Vec<FamilyCoverage> {
        let obs = self.obs.lock();
        // [RT:m1]: reflected command output is covered; blind cmdi (the common case) needs time-based
        // / OOB confirmation deferred to v8 → the top-line is Degraded, never bare Supported.
        let (status, note) = if obs.probed {
            (
                CapabilityStatus::Degraded,
                "reflected command output covered (Firm arithmetic/id canary); blind command injection Unassessed → v8 (needs OOB/time-based)".to_string(),
            )
        } else {
            (
                CapabilityStatus::NotObserved,
                "no injectable loci observed for reflected command injection".to_string(),
            )
        };
        vec![FamilyCoverage::new("cmdi", status, note)]
    }
}

impl CmdiDetector {
    /// Record the dedup triple and build the single Firm finding.
    fn emit(
        &self,
        candidate: &Candidate,
        param: String,
        payload: String,
        request: super::findings::ReproducibleRequest,
        evidence: String,
    ) -> anyhow::Result<Vec<Finding>> {
        let triple = format!("{}|{}", candidate.endpoint_template, param);
        {
            let mut seen = self.seen.lock();
            if !seen.insert(triple) {
                return Ok(Vec::new());
            }
        }
        Ok(vec![Finding {
            kind: "cmdi".to_string(),
            severity: Severity::Critical,
            confidence: Confidence::Firm,
            cwe: Some(78),
            endpoint: candidate.endpoint_template.clone(),
            param,
            payload,
            evidence,
            request,
        }])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Seeded operands are deterministic given a fixed seed (SC5: deterministic canaries).
    #[test]
    fn seeded_operands_are_deterministic() {
        let d1 = CmdiDetector::with_seed(999);
        let d2 = CmdiDetector::with_seed(999);
        for _ in 0..8 {
            assert_eq!(d1.operands(), d2.operands());
        }
    }

    /// The `uid=` shape regex matches real `id` output but not an echoed payload.
    #[test]
    fn uid_regex_matches_only_structured_id_output() {
        assert!(UID_RE.is_match("uid=0(root) gid=0(root) groups=0(root)"));
        assert!(UID_RE.is_match("uid=1000(www) gid=1000(www)"));
        assert!(!UID_RE.is_match(";id"));
        assert!(!UID_RE.is_match("please provide your uid"));
    }

    /// A fresh detector (no probes) reports its family present but NotObserved (never omitted).
    #[test]
    fn fresh_detector_reports_not_observed() {
        let d = CmdiDetector::new();
        let cov = d.family_coverage();
        assert_eq!(cov.len(), 1);
        assert_eq!(cov[0].family, "cmdi");
        assert_eq!(cov[0].status, CapabilityStatus::NotObserved);
    }
}
