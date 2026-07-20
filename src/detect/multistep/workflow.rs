//! Workflow-bypass oracle detector (MULTISTEP-03/04/07, CWE-841/837, v12.0 P71).
//!
//! Replaces the P70 reserved `workflow-bypass` detector with a REAL effect-witnessed oracle over
//! declared [`crate::surface::DeclaredFlow`]s. Detects three step-order violations:
//!
//! - **SKIP** (MULTISTEP-03, CWE-841): a privileged step is accepted WITHOUT its declared
//!   prerequisite being completed.
//! - **REPLAY** (MULTISTEP-04, CWE-837 Single Unique Action): a completed step is re-submitted
//!   and accepted AGAIN.
//! - **REORDER** (MULTISTEP-04, CWE-841): steps are accepted out-of-declared-order.
//!
//! ## Send monopoly (ENGINE-02 / SEC-14)
//!
//! NEVER touches the HTTP client directly. Probes ride the EXISTING [`Harness::inject`] door (a
//! `FormField` or `JsonBody` candidate → the method-gated `inject_as` path); witness readbacks
//! ride [`Harness::observe`]. NO `reqwest`/`.send()`/`.execute()` token appears here. The
//! privileged-step probes use the **baseline-authenticated identity** (`harness.identity`) — NOT
//! `replay_flow` (auth-transition-only per [RT:replay-flow-not-generalizable]).
//!
//! ## Effect-witness honesty (MULTISTEP-07)
//!
//! Mirrors the mass_assignment inject-canary-then-readback ladder:
//! - **Step rejected** (non-2xx) ⇒ **no finding** (correct enforcement — the negative control).
//! - **Step accepted** (2xx) + no witness ⇒ **Tentative**, `cwe: None` (acceptance-only).
//! - **Step accepted** + witness readback attempted, marker NOT found ⇒ **Tentative**, `cwe: None`
//!   (readback-without-effect ⇒ Degraded).
//! - **Step accepted** + witness readback, marker FOUND ⇒ **Firm**, `cwe: Some(841/837)` (CWE
//!   emitted ONLY when the effect witness fires).
//!
//! The write is intrinsically destructive (POST/PUT/PATCH/DELETE) ⇒ **method-gated** (gate 2):
//! without `--allow-destructive` the probe is denied neutrally and the family reports
//! `PolicyBlocked` (never a false clean).

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};

use parking_lot::Mutex;

use super::budget::FamilyBudgets;
use super::coverage::FamilyCoverage;
use crate::capability::CapabilityStatus;
use crate::detect::Detector;
use crate::detect::candidate::{Candidate, Locus};
use crate::detect::findings::{Confidence, Finding, Severity};
use crate::detect::harness::{Harness, HarnessError, HarnessResult};
use crate::report::AttackSurface;
use crate::surface::{DeclaredFlow, Step};

/// Deterministic probe counter (SEC-13 hygiene — self-identifying, no captured secret/PII leak).
/// Each probe carries a unique sentinel marker used for the effect-witness readback.
static PROBE_COUNTER: AtomicUsize = AtomicUsize::new(0);

/// The finding kind for a step-SKIP violation (CWE-841).
pub const KIND_SKIP: &str = "workflow-step-skip";
/// The finding kind for a step-REPLAY violation (CWE-837 Single Unique Action).
pub const KIND_REPLAY: &str = "workflow-step-replay";
/// The finding kind for a step-REORDER violation (CWE-841).
pub const KIND_REORDER: &str = "workflow-step-reorder";

/// The CWE for skip/reorder (Improper Enforcement of Behavioral Workflow). NEVER CWE-840.
const CWE_WORKFLOW: u32 = 841;
/// The CWE for replay (Single Unique Action).
const CWE_REPLAY: u32 = 837;

/// Which step-order violation to probe for a given candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProbeKind {
    Skip,
    Replay,
    Reorder,
}

impl ProbeKind {
    fn label(self) -> &'static str {
        match self {
            ProbeKind::Skip => "skip",
            ProbeKind::Replay => "replay",
            ProbeKind::Reorder => "reorder",
        }
    }

    fn from_label(s: &str) -> Option<Self> {
        match s {
            "skip" => Some(ProbeKind::Skip),
            "replay" => Some(ProbeKind::Replay),
            "reorder" => Some(ProbeKind::Reorder),
            _ => None,
        }
    }
}

#[derive(Default)]
struct Obs {
    has_flows: bool,
    probed: bool,
    policy_blocked: bool,
    firm: bool,
    tentative: bool,
    budget_exhausted: bool,
}

/// The workflow-bypass oracle detector (MULTISTEP-03/04/07).
///
/// Extracts one candidate per (flow × privileged step × probe-kind) from `surface.declared_flows`,
/// then probes each through `Harness::inject` + `Harness::observe`. Probes are destructive-gated
/// (POST/PUT/PATCH/DELETE ⇒ needs `--allow-destructive`); without it the family reports
/// `PolicyBlocked`.
///
/// Stateful across candidates: `candidates()` stores the flows + seed for `run()` to look up the
/// full [`Step`] model (witness config) — the `Detector::run` signature carries only the candidate.
pub struct WorkflowBypassDetector {
    /// The declared flows, stored during `candidates()` for `run()` lookup.
    flows: Mutex<Vec<DeclaredFlow>>,
    /// The surface seed URL, stored during `candidates()` for URL joining.
    seed: Mutex<String>,
    seen: Mutex<std::collections::HashSet<String>>,
    budgets: FamilyBudgets,
    obs: Mutex<Obs>,
}

impl WorkflowBypassDetector {
    /// Construct with the default per-family budget partitions (64 probes + 64 witnesses).
    pub fn new() -> Self {
        Self {
            flows: Mutex::new(Vec::new()),
            seed: Mutex::new(String::new()),
            seen: Mutex::new(std::collections::HashSet::new()),
            budgets: FamilyBudgets::with_defaults(),
            obs: Mutex::new(Obs::default()),
        }
    }

    fn family() -> &'static str {
        super::reserved::FAMILY_WORKFLOW_BYPASS
    }

    /// Spend one probe unit from the workflow-bypass probe partition. Returns false if exhausted.
    fn spend_probe(&self) -> bool {
        match self.budgets.probe_budget(Self::family()) {
            Some(eb) => eb.try_spend_one().is_ok(),
            None => true,
        }
    }

    /// Spend one witness unit from the workflow-bypass witness partition (before calling observe).
    fn spend_witness(&self) -> bool {
        match self.budgets.witness_budget(Self::family()) {
            Some(eb) => eb.try_spend_one().is_ok(),
            None => true,
        }
    }

    /// Look up the declared step by (flow_id, step_id) from the stored flows.
    fn lookup_step(&self, flow_id: &str, step_id: &str) -> Option<Step> {
        let flows = self.flows.lock();
        for f in flows.iter() {
            if f.id == flow_id {
                for s in &f.steps {
                    if s.id == step_id {
                        return Some(s.clone());
                    }
                }
            }
        }
        None
    }
}

impl Default for WorkflowBypassDetector {
    fn default() -> Self {
        Self::new()
    }
}

/// Join a base URL (the seed origin) with a (possibly relative) step URL. Absolute step URLs
/// pass through unchanged.
fn join_url(base: &str, step_url: &str) -> String {
    if step_url.starts_with("http://") || step_url.starts_with("https://") {
        return step_url.to_string();
    }
    let base = base.trim_end_matches('/');
    let path = step_url.trim_start_matches('/');
    format!("{base}/{path}")
}

impl Detector for WorkflowBypassDetector {
    fn name(&self) -> &str {
        Self::family()
    }

    /// Extract one candidate per (flow × privileged step × probe-kind). Stores the flows + seed
    /// for `run()` lookup. The candidate's `url` is the ABSOLUTE step URL; `endpoint_template`
    /// encodes `flow_id|step_id|kind` for `run()` to decode.
    fn candidates(&self, surface: &AttackSurface) -> Vec<Candidate> {
        #[cfg(feature = "multistep")]
        {
            // Store the flows + seed for run() lookup.
            {
                let mut flows = self.flows.lock();
                flows.clear();
                flows.extend(surface.declared_flows.iter().cloned());
            }
            {
                *self.seed.lock() = surface.seed.clone();
            }
            self.obs.lock().has_flows = !surface.declared_flows.is_empty();

            let seed = &surface.seed;
            let mut cands = Vec::new();
            for flow in &surface.declared_flows {
                for step in &flow.steps {
                    if !step.privileged || step.prerequisites.is_empty() {
                        continue;
                    }
                    let abs_url = join_url(seed, &step.url);
                    for kind in [ProbeKind::Skip, ProbeKind::Replay, ProbeKind::Reorder] {
                        let locus = match &step.body {
                            Some(base) => Locus::JsonBody {
                                base: base.clone(),
                                path: vec![step.field.clone()],
                            },
                            None => Locus::FormField {
                                field: step.field.clone(),
                                other_fields: Vec::new(),
                            },
                        };
                        cands.push(Candidate {
                            method: step.method.clone(),
                            url: abs_url.clone(),
                            locus,
                            endpoint_template: format!(
                                "{}|{}|{}",
                                flow.id,
                                step.id,
                                kind.label()
                            ),
                        });
                    }
                }
            }
            cands
        }
        #[cfg(not(feature = "multistep"))]
        {
            let _ = surface;
            Vec::new()
        }
    }

    fn run<'a>(
        &'a self,
        candidate: &'a Candidate,
        harness: &'a Harness,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<Vec<Finding>>> + Send + 'a>> {
        Box::pin(async move {
            // Decode the probe metadata: `flow_id|step_id|kind`.
            let parts: Vec<&str> = candidate.endpoint_template.splitn(3, '|').collect();
            if parts.len() != 3 {
                return Ok(Vec::new());
            }
            let flow_id = parts[0];
            let step_id = parts[1];
            let Some(kind) = ProbeKind::from_label(parts[2]) else {
                return Ok(Vec::new());
            };

            // Dedup: skip if we already probed this (flow, step, kind) triple.
            let dedup = candidate.endpoint_template.clone();
            {
                let seen = self.seen.lock();
                if seen.contains(&dedup) {
                    return Ok(Vec::new());
                }
            }

            // Look up the full Step model (witness config) from the stored flows.
            let Some(step) = self.lookup_step(flow_id, step_id) else {
                return Ok(Vec::new());
            };

            // Spend one probe unit.
            {
                self.obs.lock().probed = true;
            }
            if !self.spend_probe() {
                self.obs.lock().budget_exhausted = true;
                return Ok(Vec::new());
            }

            let id = PROBE_COUNTER.fetch_add(1, Ordering::Relaxed);
            let marker = format!("evoWF{id:x}");

            let seed = self.seed.lock().clone();
            let ctx = ProbeCtx {
                flow_id,
                step_id,
                step: &step,
                seed: &seed,
            };

            // Execute the probe.
            let findings = match kind {
                ProbeKind::Skip => {
                    self.probe_skip(harness, candidate, &marker, &ctx).await?
                }
                ProbeKind::Replay => {
                    self.probe_replay(harness, candidate, &marker, &ctx).await?
                }
                ProbeKind::Reorder => {
                    self.probe_reorder(harness, candidate, &marker, &ctx).await?
                }
            };

            // Mark as seen (dedup).
            {
                self.seen.lock().insert(dedup);
            }

            // Record observation state for coverage.
            if findings.iter().any(|f| f.confidence == Confidence::Firm) {
                self.obs.lock().firm = true;
            } else if !findings.is_empty() {
                self.obs.lock().tentative = true;
            }

            Ok(findings)
        })
    }

    fn family_coverage(&self) -> Vec<FamilyCoverage> {
        let obs = self.obs.lock();
        let (status, note) = if !obs.has_flows {
            (
                CapabilityStatus::Unavailable,
                "no sourced workflow flows (no --flows declaration) — family Unavailable"
                    .to_string(),
            )
        } else if obs.firm {
            (
                CapabilityStatus::Supported,
                "a privileged step was accepted out-of-order AND its effect confirmed by readback \
                 (CWE-841/837 Firm)"
                    .to_string(),
            )
        } else if obs.tentative {
            (
                CapabilityStatus::Degraded,
                "a privileged step was accepted out-of-order but the effect witness did not fire \
                 (acceptance-only / Tentative)"
                    .to_string(),
            )
        } else if obs.policy_blocked {
            (
                CapabilityStatus::PolicyBlocked,
                "workflow probe was a mutating op gated off (supply --allow-destructive to confirm)"
                    .to_string(),
            )
        } else if obs.budget_exhausted {
            (
                CapabilityStatus::NotObserved,
                "probe partition exhausted before a violation — remaining candidates Unassessed"
                    .to_string(),
            )
        } else {
            (
                CapabilityStatus::NotObserved,
                "privileged steps were correctly rejected (prerequisite enforced) — no violation"
                    .to_string(),
            )
        };
        vec![FamilyCoverage::new(Self::family(), status, note)]
    }
}

// ── Status helper ─────────────────────────────────────────────────────────────

fn accepted(status: u16) -> bool {
    (200..300).contains(&status)
}

impl WorkflowBypassDetector {
    /// SKIP probe (MULTISTEP-03, CWE-841): attempt the privileged step directly without its
    /// prerequisite.
    async fn probe_skip(
        &self,
        harness: &Harness,
        candidate: &Candidate,
        marker: &str,
        ctx: &ProbeCtx<'_>,
    ) -> anyhow::Result<Vec<Finding>> {
        let result = match harness.inject(candidate, marker).await {
            Ok(r) => r,
            Err(HarnessError::MethodDenied { .. }) => {
                self.obs.lock().policy_blocked = true;
                return Ok(Vec::new());
            }
            Err(
                HarnessError::OutOfScope(_)
                | HarnessError::DestructiveUrl(_)
                | HarnessError::BudgetExhausted,
            ) => return Ok(Vec::new()),
            Err(HarnessError::Request(e)) => return Err(e),
        };

        if !accepted(result.status) {
            // Correctly rejected — the prerequisite IS enforced. No finding (negative control).
            return Ok(Vec::new());
        }

        let spec = FindingSpec {
            kind: KIND_SKIP,
            cwe: CWE_WORKFLOW,
            label: "step-SKIP",
            detail: "accepted WITHOUT its prerequisite being completed",
        };
        self.emit_finding(harness, &result, marker, ctx, &spec).await
    }

    /// REPLAY probe (MULTISTEP-04, CWE-837): complete the step, then re-submit with a second
    /// marker. If both accepted → replay.
    async fn probe_replay(
        &self,
        harness: &Harness,
        candidate: &Candidate,
        marker: &str,
        ctx: &ProbeCtx<'_>,
    ) -> anyhow::Result<Vec<Finding>> {
        // First submission (complete the step).
        let first_marker = format!("{marker}a");
        let first = match harness.inject(candidate, &first_marker).await {
            Ok(r) => r,
            Err(HarnessError::MethodDenied { .. }) => {
                self.obs.lock().policy_blocked = true;
                return Ok(Vec::new());
            }
            Err(
                HarnessError::OutOfScope(_)
                | HarnessError::DestructiveUrl(_)
                | HarnessError::BudgetExhausted,
            ) => return Ok(Vec::new()),
            Err(HarnessError::Request(e)) => return Err(e),
        };
        if !accepted(first.status) {
            return Ok(Vec::new()); // first submission rejected — step can't be completed at all
        }

        // Second submission (replay): a DIFFERENT marker to prove the step executed twice.
        let second_marker = format!("{marker}b");
        let second = match harness.inject(candidate, &second_marker).await {
            Ok(r) => r,
            Err(HarnessError::MethodDenied { .. }) => {
                self.obs.lock().policy_blocked = true;
                return Ok(Vec::new());
            }
            Err(
                HarnessError::OutOfScope(_)
                | HarnessError::DestructiveUrl(_)
                | HarnessError::BudgetExhausted,
            ) => return Ok(Vec::new()),
            Err(HarnessError::Request(e)) => return Err(e),
        };

        if !accepted(second.status) {
            // Second submission rejected — single-unique-action IS enforced. No finding.
            return Ok(Vec::new());
        }

        let spec = FindingSpec {
            kind: KIND_REPLAY,
            cwe: CWE_REPLAY,
            label: "step-REPLAY",
            detail: "re-submitted AFTER completion and accepted AGAIN (Single Unique Action violated)",
        };
        self.emit_finding(harness, &second, &second_marker, ctx, &spec).await
    }

    /// REORDER probe (MULTISTEP-04, CWE-841): attempt the step before its prerequisite.
    async fn probe_reorder(
        &self,
        harness: &Harness,
        candidate: &Candidate,
        marker: &str,
        ctx: &ProbeCtx<'_>,
    ) -> anyhow::Result<Vec<Finding>> {
        let result = match harness.inject(candidate, marker).await {
            Ok(r) => r,
            Err(HarnessError::MethodDenied { .. }) => {
                self.obs.lock().policy_blocked = true;
                return Ok(Vec::new());
            }
            Err(
                HarnessError::OutOfScope(_)
                | HarnessError::DestructiveUrl(_)
                | HarnessError::BudgetExhausted,
            ) => return Ok(Vec::new()),
            Err(HarnessError::Request(e)) => return Err(e),
        };

        if !accepted(result.status) {
            return Ok(Vec::new());
        }

        let spec = FindingSpec {
            kind: KIND_REORDER,
            cwe: CWE_WORKFLOW,
            label: "step-REORDER",
            detail: "accepted out-of-declared-order (before its prerequisite)",
        };
        self.emit_finding(harness, &result, marker, ctx, &spec).await
    }

    /// The shared effect-witness ladder: given an accepted step result, optionally read back the
    /// witness URL and check for the marker. Emits a Firm finding (CWE) only when the marker
    /// surfaces; a Tentative finding (no CWE) on acceptance-only / readback-without-effect.
    async fn emit_finding(
        &self,
        harness: &Harness,
        result: &HarnessResult,
        marker: &str,
        ctx: &ProbeCtx<'_>,
        spec: &FindingSpec,
    ) -> anyhow::Result<Vec<Finding>> {
        let ProbeCtx { flow_id, step_id, step, seed } = *ctx;
        let kind = spec.kind;
        let cwe = spec.cwe;

        // No witness configured ⇒ acceptance-only Tentative (cwe: None — CWE NOT emitted).
        let Some(witness) = &step.witness else {
            return Ok(vec![tentative_finding(
                kind, cwe, spec.label, spec.detail, flow_id, step_id, &step.field, marker, result,
                "No effect witness configured — the privileged action's side-effect is NOT confirmed",
            )]);
        };

        // Spend one witness unit before calling observe.
        if !self.spend_witness() {
            return Ok(vec![tentative_finding(
                kind, cwe, spec.label, spec.detail, flow_id, step_id, &step.field, marker, result,
                "Witness budget exhausted — effect witness could not be read",
            )]);
        }

        // Read back the witness URL via Harness::observe (rate-limited by witness_budget above).
        let readback_url = join_url(seed, &witness.readback_url);
        let effect_confirmed = match harness.observe(&readback_url).await {
            Ok(r) => r.body.contains(marker),
            Err(_) => false,
        };

        if effect_confirmed {
            // FIRM: effect witness fired ⇒ CWE emitted (MULTISTEP-07).
            Ok(vec![Finding {
                kind: kind.to_string(),
                severity: Severity::High,
                confidence: Confidence::Firm,
                cwe: Some(cwe),
                endpoint: format!("{flow_id}/{step_id}"),
                param: step.field.clone(),
                payload: marker.to_string(),
                evidence: format!(
                    "{} (Firm): the privileged step `{step_id}` in flow `{flow_id}` was {} AND \
                     its side-effect confirmed — the probe marker `{marker}` surfaced in the \
                     readback of `{}` (CWE-{cwe}).",
                    spec.label, spec.detail, witness.readback_url
                ),
                request: result.request.clone(),
            }])
        } else {
            // TENTATIVE: readback-without-effect ⇒ Degraded (CWE NOT emitted).
            Ok(vec![tentative_finding(
                kind, cwe, spec.label, spec.detail, flow_id, step_id, &step.field, marker, result,
                &format!(
                    "the probe marker did NOT surface in the readback of `{}` — the side-effect \
                     is NOT confirmed",
                    witness.readback_url
                ),
            )])
        }
    }
}

/// Shared context for a workflow probe: the flow/step identity, the full Step model (with witness
/// config), and the seed URL for joining relative witness URLs. Built once in `run()`.
struct ProbeCtx<'a> {
    flow_id: &'a str,
    step_id: &'a str,
    step: &'a Step,
    seed: &'a str,
}

/// The finding-class specification for one probe: kind, CWE, and human-readable label/detail.
struct FindingSpec {
    kind: &'static str,
    cwe: u32,
    label: &'static str,
    detail: &'static str,
}

/// Build a Tentative finding (no CWE — the effect witness did not fire). Shared by the
/// no-witness, budget-exhausted, and readback-without-effect paths.
#[allow(clippy::too_many_arguments)]
fn tentative_finding(
    kind: &str,
    cwe: u32,
    label: &str,
    detail: &str,
    flow_id: &str,
    step_id: &str,
    field: &str,
    marker: &str,
    result: &HarnessResult,
    reason: &str,
) -> Finding {
    Finding {
        kind: kind.to_string(),
        severity: Severity::Low,
        confidence: Confidence::Tentative,
        cwe: None,
        endpoint: format!("{flow_id}/{step_id}"),
        param: field.to_string(),
        payload: marker.to_string(),
        evidence: format!(
            "{label} (Tentative): the privileged step `{step_id}` in flow `{flow_id}` was \
             {detail} (accepted, 2xx). {reason} (CWE-{cwe} deferred until an effect witness fires)."
        ),
        request: result.request.clone(),
    }
}
