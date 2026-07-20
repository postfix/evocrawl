//! v11.0 P67 — shared probe engine: the 4-way acceptance matrix + the sentinel-asymmetry guard,
//! composed over the EXISTING `Harness::inject` door and the shipped v7 stability discipline
//! (`inject/differential.rs`). Both numeric oracles compose this core.
//!
//! ## The contract (FP-guarded differential — see `.planning/phases/67/CONTEXT.md`)
//!
//! **Fire iff ALL hold:**
//! 1. baseline behaves (in-bounds accepted + endpoint stable across two identical baselines);
//! 2. breach-A (out-of-bounds sentinel 1) accepted (2xx);
//! 3. breach-B (a DISTINCT out-of-bounds sentinel 2) accepted AND its normalized response DIFFERS
//!    from breach-A's (sentinel-asymmetry: the field is effective, not coerced/clamped/ignored).
//!
//! **Silence (the 4-way matrix FP guard):** rejected-both (baseline or breach 4xx), error-both
//! (5xx), or accepted-both-without-sentinel-asymmetry (both breaches accepted but byte-identical
//! after normalization ⇒ the server coerces/ignores the field). These three are exactly the classic
//! business-logic FPs the guard exists to kill (PITFALLS.md: "Trusting acceptance alone").
//!
use std::pin::Pin;

use crate::detect::candidate::{Candidate, Locus};
use crate::detect::harness::{Harness, HarnessError, HarnessResult};
use crate::detect::inject::differential::{is_stable, DEFAULT_THRESHOLD};

/// `true` iff a response status is an acceptance (2xx — the server did not reject the probe).
pub fn accepted(status: u16) -> bool {
    (200..300).contains(&status)
}

/// Where the probed field lives: a URL query parameter (type-correct for numeric probes) or a JSON
/// request-body field (consistent string-encoding — strict servers reject both ⇒ honest silence).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocusKind {
    /// A URL query parameter (the field is `QueryParam(name)`; the server parses the textual value).
    Query,
    /// A JSON request-body property (`JsonBody { base, path: [field] }`).
    Body,
}

/// The carried probe spec: the in-bounds baseline + two DISTINCT out-of-bounds breach sentinels,
/// plus the locus shape. Built by the oracle in `candidates()` (the surface is NOT available in
/// `run()`), keyed by the candidate's dedup key (mirrors mass-assignment's `seen`-set side-channel).
#[derive(Debug, Clone)]
pub struct ProbeSpec {
    /// The field/parameter name being probed.
    pub field: String,
    /// Query vs JSON-body.
    pub locus_kind: LocusKind,
    /// For `Body`: the canonical base JSON the oracle injects into (the field is set inside it).
    pub base_body: String,
    /// A known in-bounds value (textual; exact-integer for bounds, exact-decimal for non-negative).
    pub in_bounds: String,
    /// Out-of-bounds sentinel 1.
    pub breach_a: String,
    /// A DISTINCT out-of-bounds sentinel 2 (the sentinel-asymmetry guard needs two distinct values).
    pub breach_b: String,
    /// Human-readable boundary description for finding evidence.
    pub boundary_desc: String,
}

impl ProbeSpec {
    /// The stable dedup/lookup key the oracle stores this spec under — matches the candidate's
    /// `(method, url, locus.key())` triple.
    pub fn key(method: &str, url: &str, locus: &Locus) -> String {
        format!("{method}|{url}|{}", locus.key())
    }
}

/// Build the `Candidate` a probe spec materializes into (one shape per `LocusKind`).
pub fn build_candidate(method: &str, url: &str, spec: &ProbeSpec) -> Candidate {
    let locus = match spec.locus_kind {
        LocusKind::Query => Locus::QueryParam(spec.field.clone()),
        LocusKind::Body => Locus::JsonBody {
            base: spec.base_body.clone(),
            path: vec![spec.field.clone()],
        },
    };
    Candidate {
        method: method.to_uppercase(),
        url: url.to_string(),
        locus,
        endpoint_template: url.to_string(),
    }
}

/// The two breach responses on a Violation (the sentinel-asymmetry evidence).
pub type ViolationEvidence = (HarnessResult, HarnessResult);

pub enum ProbeOutcome {
    /// The matrix fired: baseline behaved + both breaches accepted + sentinel-asymmetry held.
    /// Carries the two distinct breach responses (evidence), boxed to keep the enum variants
    /// similarly sized (the two `HarnessResult`s are large).
    Violation(Box<ViolationEvidence>),
    /// Silence: rejected-both / error-both / coerced (accepted-both-without-sentinel-asymmetry) /
    /// unstable baseline / baseline not accepted / asymmetric breach acceptance.
    Silence,
    /// A mutating-op probe was method-gated off (gate 2): the harness returned `MethodDenied`. The
    /// oracle records `PolicyBlocked` (never a false clean).
    PolicyBlocked,
    /// The probe/witness partition was exhausted before the sequence completed (never silently
    /// dropped — the oracle records `Unassessed` for the remaining candidate).
    BudgetExhausted,
    /// A hard transport error (the caller surfaces it as `Err`).
    Error(anyhow::Error),
}

/// Run the FP-guarded differential: two stability baselines + two distinct breach sentinels, then
/// the 4-way matrix + sentinel-asymmetry classification. `spend_probe` is called once per inject
/// (4 per Violation attempt); returning `false` ⇒ `BudgetExhausted` (the candidate is capped at
/// `Unassessed`, never silently dropped).
pub fn differential_probe<'a>(
    harness: &'a Harness,
    candidate: &'a Candidate,
    spec: &'a ProbeSpec,
    spend_probe: Box<dyn Fn() -> bool + Send + Sync + 'a>,
) -> Pin<Box<dyn Future<Output = ProbeOutcome> + Send + 'a>> {
    Box::pin(async move {
        // ── Baseline A: a known in-bounds value (the stability first half). ──
        if !spend_probe() {
            return ProbeOutcome::BudgetExhausted;
        }
        let baseline_a = match harness.inject(candidate, &spec.in_bounds).await {
            Ok(r) => r,
            Err(HarnessError::MethodDenied { .. }) => return ProbeOutcome::PolicyBlocked,
            Err(HarnessError::BudgetExhausted) => return ProbeOutcome::BudgetExhausted,
            Err(
                HarnessError::OutOfScope(_)
                | HarnessError::DestructiveUrl(_),
            ) => return ProbeOutcome::Silence,
            Err(HarnessError::Request(e)) => return ProbeOutcome::Error(e),
        };
        // ── Baseline B: identical, for the C2 noise guard. ──
        if !spend_probe() {
            return ProbeOutcome::BudgetExhausted;
        }
        let baseline_b = match harness.inject(candidate, &spec.in_bounds).await {
            Ok(r) => r,
            Err(HarnessError::MethodDenied { .. }) => return ProbeOutcome::PolicyBlocked,
            Err(HarnessError::BudgetExhausted) => return ProbeOutcome::BudgetExhausted,
            Err(HarnessError::OutOfScope(_) | HarnessError::DestructiveUrl(_)) => {
                return ProbeOutcome::Silence
            }
            Err(HarnessError::Request(e)) => return ProbeOutcome::Error(e),
        };
        // C2 noise guard: an unstable endpoint (CSRF/nonce/timestamp noise) yields NO finding.
        if !is_stable(&baseline_a.body, &baseline_b.body, DEFAULT_THRESHOLD) {
            return ProbeOutcome::Silence;
        }
        // The baseline must itself be accepted (otherwise the endpoint needs auth/other fields ⇒
        // inconclusive — rejected-both/error-both matrix cell).
        if !accepted(baseline_a.status) {
            return ProbeOutcome::Silence;
        }
        // ── Breach A: the first out-of-bounds sentinel. ──
        if !spend_probe() {
            return ProbeOutcome::BudgetExhausted;
        }
        let breach_a = match harness.inject(candidate, &spec.breach_a).await {
            Ok(r) => r,
            Err(HarnessError::MethodDenied { .. }) => return ProbeOutcome::PolicyBlocked,
            Err(HarnessError::BudgetExhausted) => return ProbeOutcome::BudgetExhausted,
            Err(HarnessError::OutOfScope(_) | HarnessError::DestructiveUrl(_)) => {
                return ProbeOutcome::Silence
            }
            Err(HarnessError::Request(e)) => return ProbeOutcome::Error(e),
        };
        if !accepted(breach_a.status) {
            return ProbeOutcome::Silence; // rejected/error: server validates correctly
        }
        // ── Breach B: a DISTINCT out-of-bounds sentinel (the asymmetry probe). ──
        if !spend_probe() {
            return ProbeOutcome::BudgetExhausted;
        }
        let breach_b = match harness.inject(candidate, &spec.breach_b).await {
            Ok(r) => r,
            Err(HarnessError::MethodDenied { .. }) => return ProbeOutcome::PolicyBlocked,
            Err(HarnessError::BudgetExhausted) => return ProbeOutcome::BudgetExhausted,
            Err(HarnessError::OutOfScope(_) | HarnessError::DestructiveUrl(_)) => {
                return ProbeOutcome::Silence
            }
            Err(HarnessError::Request(e)) => return ProbeOutcome::Error(e),
        };
        if !accepted(breach_b.status) {
            return ProbeOutcome::Silence; // asymmetric acceptance ⇒ inconclusive
        }
        // ── Sentinel-asymmetry: two distinct breaches accepted; do they respond DISTINCTLY? ──
        // If the normalized responses are byte-identical the server coerced (clamped both to one
        // value) or ignored the field entirely ⇒ the accepted-both-without-effect FP guard fires.
        let na = crate::detect::inject::differential::normalized(&breach_a.body);
        let nb = crate::detect::inject::differential::normalized(&breach_b.body);
        if na == nb {
            return ProbeOutcome::Silence; // coerced / field-ignored
        }
        ProbeOutcome::Violation(Box::new((breach_a, breach_b)))
    })
}
