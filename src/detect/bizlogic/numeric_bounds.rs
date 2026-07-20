//! v11.0 P67 BIZLOGIC-04 — the numeric-bounds differential oracle.
//!
//! Detects an out-of-bounds value ACCEPTED while the in-bounds baseline behaves — a differential
//! probe through the EXISTING `Harness::inject` door, classified by the 4-way acceptance matrix +
//! the sentinel-asymmetry guard ([`super::probe`]). The boundary corpus is exact-integer (i128
//! arithmetic — exact for any i64/u64 bound; serialized to text; **never f64**). A violation ships
//! **Tentative** (acceptance-only; Firm needs the destructive-gated persistence readback, v11.x —
//! [FLAG:read-only-firm-bar]). CWE-1284 (improper validation of specified quantity).
//!
//! Replaces the P65 reserved `numeric-bounds` detector (honest `Unavailable`) with a real oracle.

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};

use parking_lot::Mutex;

use super::budget::FamilyBudgets;
use super::coverage::FamilyCoverage;
use super::probe::{differential_probe, ProbeOutcome, ProbeSpec, build_candidate};
use crate::capability::honest_status;
use crate::detect::Detector;
use crate::detect::candidate::Candidate;
use crate::detect::findings::{Confidence, Finding, Severity};
use crate::detect::harness::Harness;
use crate::report::AttackSurface;
use crate::surface::{DeclaredInvariant, InvariantKind, RestOperation};

/// Deterministic probe counter — each probe carries a unique sentinel-derived suffix (firing
/// negative-control marker; SEC-13 hygiene — self-identifying, no captured secret/PII leak).
static PROBE_COUNTER: AtomicUsize = AtomicUsize::new(0);

/// One oracle's observed coverage state (the honest-status decision inputs).
#[derive(Default)]
struct Obs {
    /// `true` once `candidates()` found ≥1 numeric-bounds invariant with a matching op + locus.
    has_surface: bool,
    /// `true` once a candidate actually fired probes (reached `run`).
    probed: bool,
    /// `true` once a violation fired (a Tentative finding emitted).
    fired: bool,
    /// `true` if the only outcome was `PolicyBlocked` (method-gated mutating op).
    policy_blocked: bool,
    /// `true` if the probe partition was exhausted before a fire (remaining ⇒ Unassessed).
    budget_exhausted: bool,
}

/// The numeric-bounds differential oracle (BIZLOGIC-04).
pub struct NumericBoundsDetector {
    /// Side-channel carrying each candidate's boundary corpus (the surface is NOT available in
    /// `run()`); keyed by `(method, url, locus.key())` — mirrors mass-assignment's `seen`-set.
    specs: Mutex<HashMap<String, ProbeSpec>>,
    budgets: FamilyBudgets,
    obs: Mutex<Obs>,
}

impl NumericBoundsDetector {
    pub fn new() -> Self {
        Self {
            specs: Mutex::new(HashMap::new()),
            budgets: FamilyBudgets::with_defaults(),
            obs: Mutex::new(Obs::default()),
        }
    }

    /// Spend one probe-budget unit for this family. `false` ⇒ partition exhausted (the caller caps
    /// the candidate at `Unassessed`, never silently dropping it).
    fn spend_probe(&self) -> bool {
        match self.budgets.probe_budget(super::reserved::FAMILY_NUMERIC_BOUNDS) {
            Some(eb) => eb.try_spend_one().is_ok(),
            None => true,
        }
    }
}

impl Default for NumericBoundsDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl Detector for NumericBoundsDetector {
    fn name(&self) -> &str {
        super::reserved::FAMILY_NUMERIC_BOUNDS
    }

    /// One candidate per sourced `NumericBounds` invariant that matches a recovered REST operation
    /// with a resolvable field locus (query param or JSON-body field).
    fn candidates(&self, surface: &AttackSurface) -> Vec<Candidate> {
        let mut cands = Vec::new();
        let mut specs = self.specs.lock();
        #[cfg(feature = "proto")]
        for inv in &surface.declared_invariants {
            if !matches!(inv.kind, InvariantKind::NumericBounds) {
                continue;
            }
            let Some(spec) = build_bounds_spec(inv, &surface.rest_operations) else {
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
        self.obs.lock().has_surface = !cands.is_empty();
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
            // Borrow self immutably through the spend closure (the budget partition is read-only
            // here); the &'a Self reference moves into the closure — no unsafe needed.
            let me: &'a Self = self;
            let spend = move || me.spend_probe();
            let outcome = differential_probe(harness, candidate, &spec, Box::new(spend)).await;
            match outcome {
                ProbeOutcome::Violation(b) => {
                    let (breach_a, _breach_b) = *b;
                    self.obs.lock().fired = true;
                    let id = PROBE_COUNTER.fetch_add(1, Ordering::Relaxed);
                    Ok(vec![Finding {
                        kind: "numeric-bounds-violation".to_string(),
                        severity: Severity::Medium,
                        confidence: Confidence::Tentative,
                        cwe: Some(1284),
                        endpoint: candidate.endpoint_template.clone(),
                        param: format!("numeric:{}", spec.field),
                        payload: format!(
                            "{} (sentinels {} / {})",
                            spec.boundary_desc, spec.breach_a, spec.breach_b
                        ),
                        evidence: format!(
                            "numeric-bounds-violation (Tentative, acceptance-only): the out-of-bounds \
                             value `{}` was ACCEPTED (2xx) while the in-bounds baseline behaved; a \
                             DISTINCT breach `{}` was also accepted and produced a DISTINCT response \
                             (sentinel-asymmetry — the field is effective, not coerced/clamped). \
                             Firm confirmation needs the destructive-gated persistence readback (v11.x). \
                             CWE-1284. [probe#{id:x}]",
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
        // Precedence: Unavailable (no surface) > PolicyBlocked > Unassessed (budget cap) >
        // Supported (fired) > NotObserved (probed, no violation).
        let status = if !obs.has_surface {
            honest_status(true, false, false, false) // Unavailable
        } else if obs.policy_blocked {
            honest_status(false, true, false, false) // PolicyBlocked
        } else if obs.budget_exhausted && !obs.fired {
            // A partition cap that left candidates Unassessed — Degraded (partial).
            honest_status(false, false, true, false) // Degraded
        } else {
            honest_status(false, false, false, obs.fired) // Supported | NotObserved
        };
        let note = if !obs.has_surface {
            "no sourced numeric-bounds invariant (no --invariants declaration, no spec-derived \
             min/max) — family Unavailable".to_string()
        } else if obs.policy_blocked {
            "numeric-bounds probe was a mutating op gated off (supply --allow-destructive to \
             confirm)".to_string()
        } else if obs.budget_exhausted && !obs.fired {
            "probe partition exhausted before a violation — remaining candidates Unassessed".to_string()
        } else if obs.fired {
            "an out-of-bounds value was accepted (acceptance-only Tentative; Firm deferred)".to_string()
        } else {
            "probed in-bounds/out-of-bounds; the endpoint enforced the bound (no violation)".to_string()
        };
        vec![FamilyCoverage::new(
            super::reserved::FAMILY_NUMERIC_BOUNDS,
            status,
            note,
        )]
    }
}

/// Join a REST operation's server + path into the concrete probe URL (server trimmed + path joined).
fn join_op_url(inv: &DeclaredInvariant, ops: &[RestOperation]) -> Option<String> {
    let op = find_op(inv, ops)?;
    Some(format!(
        "{}/{}",
        op.server.trim_end_matches('/'),
        op.path.trim_start_matches('/')
    ))
}

/// Find the REST operation matching the invariant's (method, path).
fn find_op<'o>(inv: &DeclaredInvariant, ops: &'o [RestOperation]) -> Option<&'o RestOperation> {
    ops.iter().find(|op| {
        op.method.eq_ignore_ascii_case(&inv.method) && op.path == inv.path
    })
}

/// Resolve the field's locus: a query param if a RestParam named `field` has location=="query";
/// else a JSON-body field if the op has a request body; else None.
fn field_locus(inv: &DeclaredInvariant, ops: &[RestOperation]) -> Option<super::probe::LocusKind> {
    use super::probe::LocusKind;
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

/// Strip an optional `body.`/`query.` prefix from the invariant field to get the raw name.
fn field_name(inv: &DeclaredInvariant) -> &str {
    inv.field
        .strip_prefix("body.")
        .or_else(|| inv.field.strip_prefix("query."))
        .unwrap_or(&inv.field)
}

/// Parse the NumericBounds constraint payload into the exact-integer boundary corpus + locus.
///
/// Reads the `min`/`max`/`exclusiveMin`/`exclusiveMax` string facets (any subset). The boundary
/// arithmetic is i128-exact (covers the full i64 and u64 ranges; serialized to text; never f64).
fn build_bounds_spec(inv: &DeclaredInvariant, ops: &[RestOperation]) -> Option<ProbeSpec> {
    use super::probe::LocusKind;
    let obj = inv.constraint.as_object()?;
    // Parse whichever integer facets are present (i128 — exact for i64/u64).
    let min_incl = get_int(obj, "min");
    let max_incl = get_int(obj, "max");
    let min_excl = get_int(obj, "exclusiveMin");
    let max_excl = get_int(obj, "exclusiveMax");
    let (eff_min, min_exclusive) = match (min_incl, min_excl) {
        (Some(m), _) => (Some(m), false),
        (None, Some(m)) => (Some(m), true),
        (None, None) => (None, false),
    };
    let (eff_max, max_exclusive) = match (max_incl, max_excl) {
        (Some(m), _) => (Some(m), false),
        (None, Some(m)) => (Some(m), true),
        (None, None) => (None, false),
    };
    if eff_min.is_none() && eff_max.is_none() {
        return None; // no numeric facet — not a probeable bound
    }

    let locus_kind = field_locus(inv, ops)?;
    let fname = field_name(inv).to_string();

    // Choose an in-bounds baseline and two DISTINCT out-of-bounds sentinels (i128-exact).
    let (in_bounds, breach_a, breach_b, desc) = match (eff_min, eff_max) {
        (Some(lo), Some(hi)) => {
            let mid = lo + ((hi - lo) / 2);
            let over = hi + 1;
            let over2 = hi + 1000;
            (
                mid.to_string(),
                over.to_string(),
                over2.to_string(),
                format!("bounds [{lo}..{hi}] (exclusive_min={min_exclusive}, exclusive_max={max_exclusive})"),
            )
        }
        (Some(lo), None) => {
            let under = lo - 1;
            let under2 = lo - 1000;
            (
                lo.to_string(),
                under.to_string(),
                under2.to_string(),
                format!("min {lo} (exclusive={min_exclusive})"),
            )
        }
        (None, Some(hi)) => {
            let over = hi + 1;
            let over2 = hi + 1000;
            (
                hi.to_string(),
                over.to_string(),
                over2.to_string(),
                format!("max {hi} (exclusive={max_exclusive})"),
            )
        }
        // (None, None) handled above.
        _ => return None,
    };

    let base_body = if locus_kind == LocusKind::Body {
        // A minimal object carrying the field as a placeholder; the probe path overwrites it.
        format!("{{\"{}\":0}}", fname)
    } else {
        String::new()
    };

    Some(ProbeSpec {
        field: fname,
        locus_kind,
        base_body,
        in_bounds,
        breach_a,
        breach_b,
        boundary_desc: desc,
    })
}

/// Read an integer facet from the constraint object (accepts a JSON string or number). i128-exact.
fn get_int(obj: &serde_json::Map<String, serde_json::Value>, key: &str) -> Option<i128> {
    let v = obj.get(key)?;
    match v {
        serde_json::Value::String(s) => s.trim().parse::<i128>().ok(),
        serde_json::Value::Number(n) => n.as_i64().map(|i| i as i128),
        _ => None,
    }
}
