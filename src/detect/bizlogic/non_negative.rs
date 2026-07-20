//! v11.0 P67 BIZLOGIC-05 — the non-negative (money/quantity) differential oracle.
//!
//! Detects a NEGATIVE value ACCEPTED on a declared/spec-derived non-negative field, compared via the
//! hand-rolled exact-decimal [`super::dec`] module (**never f64**). The boundary corpus is
//! dec-verified (`-1` + a DISTINCT `-0.01` sentinel for the asymmetry guard; both exact-negative).
//! A violation ships **Tentative** (acceptance-only, GET) or **Degraded** (POST + observe readback
//! showing the breach persisted — Firm promotion deferred to v11.x). CWE-681 (improper conversion
//! between numeric types — a negative value accepted where non-negative is required is the textbook
//! sign-conversion / signed↔unsigned wraparound failure; the oracle sends exact-negative sentinels
//! `-1`/`-0.01`, the sign boundary IS CWE-681's domain).
//!
//! **[FLAG:money-blocked-by-default]:** money-moving endpoints (`/checkout`/`/payment`/`/transfer`/
//! `/refund`) targeting a `SpecDerived` non-negative invariant stay **PolicyBlocked** (a declaration
//! IS the opt-in consent — no declaration ⇒ no probe). Mutating-op (POST/PUT/PATCH/DELETE) targets
//! are method-gated by the harness (gate 2) ⇒ **PolicyBlocked** without `--allow-destructive`. GET
//! query-param probes fire read-safely regardless of the money-moving path.
//!
//! Replaces the P65 reserved `non-negative` detector (honest `Unavailable`) with a real oracle.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};

use parking_lot::Mutex;

use super::coverage::FamilyCoverage;
use super::dec::Dec;
use super::probe::{differential_probe, LocusKind, ProbeOutcome, ProbeSpec, build_candidate};
use super::reserved::FAMILY_NON_NEGATIVE;
use crate::capability::honest_status;
use crate::detect::Detector;
use crate::detect::candidate::Candidate;
use crate::detect::findings::{Confidence, Finding, Severity};
use crate::detect::harness::Harness;
use crate::report::AttackSurface;
use crate::surface::{DeclaredInvariant, InvariantKind, InvariantSource, RestOperation};

/// Deterministic probe counter (SEC-13 hygiene — self-identifying, no captured secret/PII leak).
static PROBE_COUNTER: AtomicUsize = AtomicUsize::new(0);

/// Money-moving path segments — PolicyBlocked for SpecDerived non-negative invariants
/// (declaration = opt-in consent; [FLAG:money-blocked-by-default]).
const MONEY_MOVING_PATHS: &[&str] = &["/checkout", "/payment", "/transfer", "/refund"];

fn is_money_moving(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    MONEY_MOVING_PATHS.iter().any(|m| p.contains(m))
}

/// Whether a method is mutating (POST/PUT/PATCH/DELETE) — the method-gate class. Money-moving
/// PolicyBlocked applies only to mutating targets; a GET is read-safe and fires unconditionally.
fn is_mutating_method(method: &str) -> bool {
    matches!(
        method.to_ascii_uppercase().as_str(),
        "POST" | "PUT" | "PATCH" | "DELETE"
    )
}

/// One oracle's observed coverage state.
#[derive(Default)]
struct Obs {
    has_surface: bool,
    probed: bool,
    fired: bool,
    /// Method-gated mutating op (PolicyBlocked, no --allow-destructive).
    policy_blocked: bool,
    /// Money-moving + SpecDerived (PolicyBlocked, no consent).
    policy_blocked_money: bool,
    /// Probe partition exhausted before a fire (remaining ⇒ Unassessed).
    budget_exhausted: bool,
    /// A readback confirmed the breach persisted ⇒ Degraded (effect witness; Firm deferred).
    degraded: bool,
    /// Witness partition exhausted before a readback (capped at Tentative, no Degraded promotion).
    witness_exhausted: bool,
}

/// The non-negative (money/quantity) differential oracle (BIZLOGIC-05).
pub struct NonNegativeDetector {
    specs: Mutex<HashMap<String, ProbeSpec>>,
    budgets: super::budget::FamilyBudgets,
    obs: Mutex<Obs>,
}

impl NonNegativeDetector {
    pub fn new() -> Self {
        Self {
            specs: Mutex::new(HashMap::new()),
            budgets: super::budget::FamilyBudgets::with_defaults(),
            obs: Mutex::new(Obs::default()),
        }
    }

    fn spend_probe(&self) -> bool {
        match self.budgets.probe_budget(FAMILY_NON_NEGATIVE) {
            Some(eb) => eb.try_spend_one().is_ok(),
            None => true,
        }
    }

    /// Spend one witness-budget unit (the [RT:observe-budget-free] option-2 reserved partition) for an
    /// `observe` readback. `false` ⇒ partition exhausted (cap at Tentative, no readback).
    fn spend_witness(&self) -> bool {
        match self.budgets.witness_budget(FAMILY_NON_NEGATIVE) {
            Some(eb) => eb.try_spend_one().is_ok(),
            None => true,
        }
    }
}

impl Default for NonNegativeDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl Detector for NonNegativeDetector {
    fn name(&self) -> &str {
        FAMILY_NON_NEGATIVE
    }

    fn candidates(&self, surface: &AttackSurface) -> Vec<Candidate> {
        let mut cands = Vec::new();
        let mut specs = self.specs.lock();
        let mut blocked_money = false;
        #[cfg(feature = "proto")]
        for inv in &surface.declared_invariants {
            if !matches!(inv.kind, InvariantKind::NonNegative) {
                continue;
            }
            // [FLAG:money-blocked-by-default]: a SPEC-DERIVED non-negative on a money-moving MUTATING
            // endpoint stays PolicyBlocked (no user consent). A DECLARED one = opt-in consent ⇒ probe.
            // A GET (read-safe) fires regardless of the money-moving path (GET is not a money-movement).
            if is_money_moving(&inv.path)
                && matches!(inv.source, InvariantSource::SpecDerived)
                && is_mutating_method(&inv.method)
            {
                blocked_money = true;
                continue;
            }
            let Some(spec) = build_nonneg_spec(inv, &surface.rest_operations) else {
                continue;
            };
            let url = join_op_url(inv, &surface.rest_operations);
            let Some(url) = url else { continue };
            let candidate = build_candidate(&inv.method, &url, &spec);
            let key = ProbeSpec::key(&inv.method, &url, &candidate.locus);
            specs.insert(key, spec);
            cands.push(candidate);
        }
        let _ = surface;
        {
            let mut o = self.obs.lock();
            o.has_surface = !cands.is_empty() || blocked_money;
            o.policy_blocked_money = blocked_money;
        }
        cands
    }

    fn run<'a>(
        &'a self,
        candidate: &'a Candidate,
        harness: &'a Harness,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<Vec<Finding>>> + Send + 'a>> {
        Box::pin(async move {
            let key = ProbeSpec::key(&candidate.method, &candidate.url, &candidate.locus);
            let spec = {
                let specs = self.specs.lock();
                match specs.get(&key).cloned() {
                    Some(s) => s,
                    None => return Ok(Vec::new()),
                }
            };
            {
                self.obs.lock().probed = true;
            }
            let me: &'a Self = self;
            let spend = move || me.spend_probe();
            let outcome = differential_probe(harness, candidate, &spec, Box::new(spend)).await;
            match outcome {
                ProbeOutcome::Violation(b) => {
                    let (breach_a, _breach_b) = *b;
                    self.obs.lock().fired = true;
                    let id = PROBE_COUNTER.fetch_add(1, Ordering::Relaxed);
                    // The acceptance-vs-effect witness ladder ([FLAG:read-only-firm-bar]):
                    // - GET query-param (read-safe): acceptance-only ⇒ Tentative (no readback).
                    // - POST/PUT body-field: spend witness_budget; an observe readback showing the
                    //   breach persisted ⇒ Degraded (effect witness; Firm deferred to v11.x).
                    let (confidence, severity, witness_note) = if spec.locus_kind == LocusKind::Body
                        && candidate.method != "GET"
                    {
                        if me.spend_witness() {
                            match harness.observe(&candidate.url).await {
                                Ok(readback) => {
                                    let persisted = readback.body.contains(&spec.breach_a)
                                        || readback.body.contains(&spec.breach_b);
                                    if persisted {
                                        self.obs.lock().degraded = true;
                                        (
                                            Confidence::Tentative,
                                            Severity::Low,
                                            "the negative value persisted (observe readback) — \
                                             Degraded (effect witness; Firm deferred to v11.x)",
                                        )
                                    } else {
                                        (
                                            Confidence::Tentative,
                                            Severity::Low,
                                            "acceptance-only — the breach was not echoed in the \
                                             readback (Tentative)",
                                        )
                                    }
                                }
                                Err(_) => (
                                    Confidence::Tentative,
                                    Severity::Low,
                                    "acceptance-only — the readback failed (Tentative)",
                                ),
                            }
                        } else {
                            self.obs.lock().witness_exhausted = true;
                            (
                                Confidence::Tentative,
                                Severity::Low,
                                "witness partition exhausted — no readback (Tentative)",
                            )
                        }
                    } else {
                        (
                            Confidence::Tentative,
                            Severity::Medium,
                            "acceptance-only (read-safe GET probe) — Tentative; Firm deferred",
                        )
                    };
                    Ok(vec![Finding {
                        kind: "non-negative-violation".to_string(),
                        severity,
                        confidence,
                        cwe: Some(681),
                        endpoint: candidate.endpoint_template.clone(),
                        param: format!("non-negative:{}", spec.field),
                        payload: format!(
                            "{} (sentinels {} / {})",
                            spec.boundary_desc, spec.breach_a, spec.breach_b
                        ),
                        evidence: format!(
                            "non-negative-violation: a NEGATIVE value `{}` was ACCEPTED (2xx) on a \
                             declared/spec-derived non-negative field while the non-negative baseline \
                             behaved; a DISTINCT negative `{}` was also accepted and produced a \
                             DISTINCT response (sentinel-asymmetry — exact-decimal compared via `dec`, \
                             never f64). {witness_note}. CWE-681. [probe#{id:x}]",
                            spec.breach_a, spec.breach_b
                        ),
                        request: breach_a.request,
                    }])
                }
                ProbeOutcome::PolicyBlocked => {
                    self.obs.lock().policy_blocked = true;
                    Ok(Vec::new())
                }
                ProbeOutcome::BudgetExhausted => {
                    self.obs.lock().budget_exhausted = true;
                    Ok(Vec::new())
                }
                ProbeOutcome::Silence => Ok(Vec::new()),
                ProbeOutcome::Error(e) => Err(e),
            }
        })
    }

    fn family_coverage(&self) -> Vec<FamilyCoverage> {
        let obs = self.obs.lock();
        let status = if !obs.has_surface {
            honest_status(true, false, false, false) // Unavailable
        } else if obs.policy_blocked || obs.policy_blocked_money {
            honest_status(false, true, false, false) // PolicyBlocked
        } else if obs.degraded || ((obs.budget_exhausted || obs.witness_exhausted) && !obs.fired) {
            honest_status(false, false, true, false) // Degraded (effect witness OR partition cap)
        } else {
            honest_status(false, false, false, obs.fired) // Supported | NotObserved
        };
        let note = if !obs.has_surface {
            "no sourced non-negative invariant (no --invariants declaration, no spec-derived \
             non-negative facet) — family Unavailable".to_string()
        } else if obs.policy_blocked_money {
            "money-moving endpoint + spec-derived (no user consent) — PolicyBlocked (declare the \
             invariant to opt in)".to_string()
        } else if obs.policy_blocked {
            "non-negative probe was a mutating op gated off (supply --allow-destructive to \
             confirm)".to_string()
        } else if obs.degraded {
            "a negative value was accepted AND persisted (Degraded effect witness; Firm deferred)".to_string()
        } else if (obs.budget_exhausted || obs.witness_exhausted) && !obs.fired {
            "partition exhausted before a violation — remaining candidates Unassessed".to_string()
        } else if obs.fired {
            "a negative value was accepted (acceptance-only Tentative; Firm deferred)".to_string()
        } else {
            "probed 0 and negative values; the endpoint enforced non-negativity (no violation)".to_string()
        };
        vec![FamilyCoverage::new(FAMILY_NON_NEGATIVE, status, note)]
    }
}

/// Join a REST operation's server + path into the concrete probe URL.
fn join_op_url(inv: &DeclaredInvariant, ops: &[RestOperation]) -> Option<String> {
    let op = find_op(inv, ops)?;
    Some(format!(
        "{}/{}",
        op.server.trim_end_matches('/'),
        op.path.trim_start_matches('/')
    ))
}

fn find_op<'o>(inv: &DeclaredInvariant, ops: &'o [RestOperation]) -> Option<&'o RestOperation> {
    ops.iter()
        .find(|op| op.method.eq_ignore_ascii_case(&inv.method) && op.path == inv.path)
}

fn field_locus(inv: &DeclaredInvariant, ops: &[RestOperation]) -> Option<LocusKind> {
    let op = find_op(inv, ops)?;
    let fname = field_name(inv);
    if op
        .params
        .iter()
        .any(|p| p.name == fname && p.location == "query")
    {
        return Some(LocusKind::Query);
    }
    if op.has_request_body {
        return Some(LocusKind::Body);
    }
    None
}

fn field_name(inv: &DeclaredInvariant) -> &str {
    inv.field
        .strip_prefix("body.")
        .or_else(|| inv.field.strip_prefix("query."))
        .unwrap_or(&inv.field)
}

/// Build the dec-verified negative boundary corpus. The two breach sentinels are DISTINCT negatives
/// (`-1` and `-0.01`), each verified negative via the exact-decimal `dec` module (never f64). The
/// in-bounds baseline is `0` (zero IS non-negative — the zero-decimal-currency-honest boundary).
fn build_nonneg_spec(inv: &DeclaredInvariant, ops: &[RestOperation]) -> Option<ProbeSpec> {
    let locus_kind = field_locus(inv, ops)?;
    let fname = field_name(inv).to_string();
    // The exact-decimal breach corpus — verified negative via `dec` (never f64).
    let breach_a = Dec::parse("-1")?;
    let breach_b = Dec::parse("-0.01")?;
    debug_assert!(breach_a.is_negative() && breach_b.is_negative(), "breaches negative");
    let in_bounds = Dec::zero(); // 0 is non-negative
    let base_body = if locus_kind == LocusKind::Body {
        format!("{{\"{}\":0}}", fname)
    } else {
        String::new()
    };
    Some(ProbeSpec {
        field: fname,
        locus_kind,
        base_body,
        in_bounds: in_bounds.to_canonical_string(),
        breach_a: breach_a.to_canonical_string(),
        breach_b: breach_b.to_canonical_string(),
        boundary_desc: "non-negative (money/quantity); breaches -1 / -0.01 (exact-decimal)".to_string(),
    })
}
