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

use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;

use parking_lot::Mutex;

use super::budget::FamilyBudgets;
use super::op_index::OpIndex;
use super::coverage::FamilyCoverage;
use super::probe::{differential_probe, ProbeOutcome, ProbeSpec, build_candidate};
use crate::capability::{CapabilityStatus, honest_status};
use crate::detect::Detector;
use crate::detect::candidate::Candidate;
use crate::detect::findings::{Confidence, Finding, Severity};
use crate::detect::harness::Harness;
use crate::report::AttackSurface;
use crate::surface::{DeclaredInvariant, InvariantKind};

/// Deterministic probe counter — each probe carries a unique sentinel-derived suffix (firing
/// negative-control marker; SEC-13 hygiene — self-identifying, no captured secret/PII leak).
static PROBE_COUNTER: AtomicUsize = AtomicUsize::new(0);

/// One oracle's observed coverage state (the honest-status decision inputs).
#[derive(Default)]
struct Obs {
    /// What the probes concluded (for the coverage row).
    tally: super::probe::Tally,
    /// `true` once `candidates()` found ≥1 numeric-bounds invariant with a matching op + locus.
    has_surface: bool,
    /// `true` once a candidate actually fired probes (reached `run`).
    probed: bool,
    /// `true` once a violation fired (a Tentative finding emitted).
    fired: bool,
}

/// The numeric-bounds differential oracle (BIZLOGIC-04).
pub struct NumericBoundsDetector {
    /// Side-channel carrying each candidate's boundary corpus (the surface is NOT available in
    /// `run()`); keyed by `(method, url, locus.key())` — mirrors mass-assignment's `seen`-set.
    specs: Mutex<super::probe::SpecStore<ProbeSpec>>,
    budgets: OnceLock<FamilyBudgets>,
    obs: Mutex<Obs>,
}

impl NumericBoundsDetector {
    pub fn new() -> Self {
        Self {
            specs: Mutex::new(Default::default()),
            budgets: OnceLock::new(),
            obs: Mutex::new(Obs::default()),
        }
    }

    /// Spend one probe-budget unit for this family. `false` ⇒ partition exhausted (the caller caps
    /// the candidate at `Unassessed`, never silently dropping it).
    fn budgets(&self) -> &super::budget::FamilyBudgets {
        self.budgets.get_or_init(super::budget::FamilyBudgets::with_defaults)
    }

    fn spend_probe(&self) -> bool {
        match self.budgets().probe_budget(super::reserved::FAMILY_NUMERIC_BOUNDS) {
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
        #[cfg_attr(not(feature = "proto"), allow(unused_mut))]
        let mut unfilled: Vec<String> = Vec::new();
        #[cfg_attr(not(feature = "proto"), allow(unused_mut))]
        let mut no_value = 0usize;
        #[cfg_attr(not(feature = "proto"), allow(unused_mut))]
        let mut no_probe: Vec<String> = Vec::new();
        #[cfg_attr(not(feature = "proto"), allow(unused_mut))]
        let mut blocked_money = 0usize;
        #[cfg_attr(not(feature = "proto"), allow(unused_mut))]
        let mut deleted = 0usize;
        #[cfg(feature = "proto")]
        let index = OpIndex::new(&surface.rest_operations, &surface.seed);
        #[cfg(feature = "proto")]
        let mut schemas = super::probe::SchemaCache::new();
        #[cfg(feature = "proto")]
        let soap = super::probe::soap_operation_names(surface);
        #[cfg(feature = "proto")]
        for inv in &surface.declared_invariants {
            if !matches!(inv.kind, InvariantKind::NumericBounds) {
                continue;
            }
            if super::probe::is_delete(inv) {
                deleted += 1;
                continue;
            }
            if super::probe::money_blocked(inv, &index) {
                blocked_money += 1;
                continue;
            }
            let mut spec = match build_bounds_spec(inv, &index) {
                Built::Spec(spec) => spec,
                Built::NoValue => {
                    no_value += 1;
                    continue;
                }
                Built::NotProbeable => {
                    no_probe.push(super::probe::unprobed_rule(inv, &soap));
                    continue;
                }
            };
            let url = join_op_url(inv, &index);
            let Some(url) = url else { continue };
            if url.contains('{') {
                // An unfilled variable in the address: no concrete resource, nothing is sent.
                unfilled.push(format!("{} {}", inv.method.to_uppercase(), inv.path));
                continue;
            }
            spec.schema = super::probe::share_schema(&mut schemas, &index, inv, &url);
            spec.facts.unread = super::probe::body_unread(surface, &index, inv);
            let candidate = build_candidate(&inv.method, &url, &spec);
            let key = ProbeSpec::key(&inv.method, &url, &candidate.locus);
            specs.insert(key, spec);
            cands.push(candidate);
        }
        let _ = surface;
        {
            let mut o = self.obs.lock();
            o.has_surface = !cands.is_empty() || !unfilled.is_empty() || no_value > 0 || !no_probe.is_empty() || blocked_money > 0 || deleted > 0;
            o.tally.not_sent = unfilled;
            o.tally.no_value = no_value;
            o.tally.money = blocked_money;
            o.tally.delete = deleted;
            o.tally.no_probe = no_probe;
        }
        // The reserved budget grows with the operations (a long surface is not left untested).
        let _ = self.budgets.set(super::budget::FamilyBudgets::for_operations(cands.len()));
        cands
    }

    fn run<'a>(
        &'a self,
        candidate: &'a Candidate,
        harness: &'a Harness,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<Vec<Finding>>> + Send + 'a>> {
        Box::pin(async move {
            let key = ProbeSpec::key(&candidate.method, &candidate.url, &candidate.locus);
            let mut spec = {
                let mut specs = self.specs.lock();
                match specs.take(&key) {
                    Some(s) => s,
                    None => return Ok(Vec::new()),
                }
            };
            {
                self.obs.lock().probed = true;
            }
            // Borrow self immutably through the spend closure (the budget partition is read-only
            // here); the &'a Self reference moves into the closure — no unsafe needed.
            let candidate = &spec.with_skeleton(candidate, &harness.config.destructive_blocklist);
            if self.obs.lock().tally.forbids(candidate, &spec.facts) {
                return Ok(Vec::new());
            }
            let me: &Self = self;
            let spend = move || me.spend_probe();
            let (outcome, sent) = differential_probe(harness, candidate, &spec, Box::new(spend)).await;
            self.obs.lock().tally.record(&outcome);
            if sent {
                self.obs.lock().tally.sent(candidate, &spec.facts);
            }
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
                    self.obs.lock().tally.method += 1;
                    Ok(Vec::new())
                }
                ProbeOutcome::BudgetExhausted => {
                    self.obs.lock().tally.limit += 1;
                    Ok(Vec::new())
                }
                ProbeOutcome::Silence
                | ProbeOutcome::Coerced
                | ProbeOutcome::Inconclusive
                | ProbeOutcome::Cut
                | ProbeOutcome::OutOfScope
                | ProbeOutcome::AddressBlocked => Ok(Vec::new()),
                ProbeOutcome::Error(e) => Err(e),
            }
        })
    }

    fn family_coverage(&self) -> Vec<FamilyCoverage> {
        let obs = self.obs.lock();
        let refusal = if obs.fired { None } else { obs.tally.refusal_status() };
        // Precedence: Unavailable (no surface) > PolicyBlocked > Unassessed (budget cap) >
        // Supported (fired) > NotObserved (probed, no violation).
        let status = if !obs.has_surface {
            honest_status(true, false, false, false) // Unavailable
        } else if let Some(s) = refusal {
            s // the refusal table: Degraded, PolicyBlocked or Unassessed
        } else if !obs.fired && !obs.tally.complete() {
            CapabilityStatus::Unassessed // some probed candidates could not be tested
        } else {
            honest_status(false, false, false, obs.fired) // Supported | NotObserved
        };
        let note = if !obs.has_surface {
            "no sourced numeric-bounds invariant (no --invariants declaration, no spec-derived \
             min/max) — family Unavailable".to_string()
        } else if refusal.is_some() {
            format!("not every candidate could be tested: {}", obs.tally.summary())
        } else if obs.fired {
            obs.tally.annotate("an out-of-bounds value was accepted (acceptance-only Tentative; Firm deferred)")
        } else if !obs.tally.complete() {
            format!("not every probed candidate could be tested: {}", obs.tally.summary())
        } else {
            obs.tally.no_violation_note("probed in-bounds/out-of-bounds; the endpoint enforced the bound (no violation)")
        };
        vec![FamilyCoverage::new(
            super::reserved::FAMILY_NUMERIC_BOUNDS,
            status,
            obs.tally.with_left_out(note),
        )]
    }
}

/// Join a REST operation's server + path into the concrete probe URL (server trimmed + path joined).
fn join_op_url(inv: &DeclaredInvariant, ops: &OpIndex<'_>) -> Option<String> {
    let op = ops.find(inv)?;
    Some(format!(
        "{}/{}",
        op.server.trim_end_matches('/'),
        op.path.trim_start_matches('/')
    ))
}

/// Resolve the field's locus: a query param if a RestParam named `field` has location=="query";
/// else a JSON-body field if the op has a request body; else None.
fn field_locus(inv: &DeclaredInvariant, ops: &OpIndex<'_>) -> Option<super::probe::LocusKind> {
    use super::probe::LocusKind;
    let op = ops.find(inv)?;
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

/// What a numeric-bounds rule gives: a probe, a rule with no integer to send (counted), or a rule
/// that is not probeable here (no facet, no locus; not counted, as before).
enum Built {
    Spec(ProbeSpec),
    NoValue,
    NotProbeable,
}

/// What the declared limits of one rule give (`min`, `max`, `exclusiveMin`, `exclusiveMax`,
/// `multipleOf`), read exactly and rounded inward to whole numbers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BoundsPlan {
    /// A valid whole number (the nearest to 1 that satisfies every limit) and two distinct whole
    /// numbers outside the range, written above the maximum when there is one, else below the minimum.
    /// `lo` and `hi` are the ends of the valid range that the limits give.
    Valid { valid: i128, breach_a: i128, breach_b: i128, lo: Option<i128>, hi: Option<i128> },
    /// The limits can be read and no whole number satisfies them all (or no value outside the range
    /// can be written at the end of the i128 range).
    NoneExists,
    /// A declared limit cannot be read: not a number, an exponent beyond the bound, more digits than
    /// an i128 holds, or a `multipleOf` of zero or below (the rule is then not tested).
    Unreadable,
    /// No limit of a range (`min`, `max`, `exclusiveMin`, `exclusiveMax`) is declared.
    NoLimit,
}

/// The largest exponent of ten that is read; a text such as `1e999999999` is unreadable and costs
/// nothing.
const MAX_EXP: i32 = 400;

/// A decimal `m * 10^e` read from text, `None` when it is not a number or beyond the bounds.
fn read_decimal(text: &str) -> Option<(i128, i32)> {
    let t = text.trim();
    if t.is_empty() || t.len() > 80 {
        return None;
    }
    let (neg, rest) = match t.as_bytes()[0] {
        b'-' => (true, &t[1..]),
        b'+' => (false, &t[1..]),
        _ => (false, t),
    };
    let (mantissa, exp_text) = match rest.find(['e', 'E']) {
        Some(i) => (&rest[..i], Some(&rest[i + 1..])),
        None => (rest, None),
    };
    let (int_part, frac_part) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    if int_part.is_empty() && frac_part.is_empty() {
        return None;
    }
    if !int_part.bytes().chain(frac_part.bytes()).all(|b| b.is_ascii_digit()) {
        return None;
    }
    // Accumulated as a negative number: it holds one more value than the positive side (`i128::MIN`).
    let mut m: i128 = 0;
    for b in int_part.bytes().chain(frac_part.bytes()) {
        m = m.checked_mul(10)?.checked_sub(i128::from(b - b'0'))?;
    }
    let m = if neg { m } else { m.checked_neg()? };
    let mut e: i32 = -(frac_part.len() as i32);
    if let Some(x) = exp_text {
        let digits = x.strip_prefix(['+', '-']).unwrap_or(x);
        if digits.is_empty() || digits.len() > 6 || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let v: i32 = digits.parse().ok()?;
        e = e.checked_add(if x.starts_with('-') { -v } else { v })?;
    }
    if e.abs() > MAX_EXP {
        return None;
    }
    Some((m, e))
}

/// The whole numbers just below and above `m * 10^e`: `(floor, ceil)`; `None` when it does not fit.
fn floor_ceil(m: i128, e: i32) -> Option<(i128, i128)> {
    if m == 0 {
        return Some((0, 0));
    }
    if e >= 0 {
        let v = m.checked_mul(10i128.checked_pow(u32::try_from(e).ok()?)?)?;
        return Some((v, v));
    }
    let k = u32::try_from(-e).ok()?;
    // 10^k beyond i128 (k > 38): the value is a fraction of magnitude below 1.
    let Some(p) = 10i128.checked_pow(k) else {
        return Some(if m > 0 { (0, 1) } else { (-1, 0) });
    };
    let (q, r) = (m / p, m % p);
    Some((q - i128::from(r < 0), q + i128::from(r > 0)))
}

/// The whole numbers that are multiples of `m * 10^e` (positive) are the multiples of the returned
/// step: the numerator of the fraction in lowest terms. `0.01` gives 1, `2.5` gives 5, `5` gives 5.
fn integer_step(m: i128, e: i32) -> Option<i128> {
    if m <= 0 {
        return None;
    }
    if e >= 0 {
        return m.checked_mul(10i128.checked_pow(u32::try_from(e).ok()?)?);
    }
    // m / 10^k in lowest terms: remove up to k factors of 2 and of 5 from m.
    let (mut n, mut twos, mut fives) = (m, -e, -e);
    while twos > 0 && n % 2 == 0 {
        n /= 2;
        twos -= 1;
    }
    while fives > 0 && n % 5 == 0 {
        n /= 5;
        fives -= 1;
    }
    Some(n)
}

/// Read one facet: `Ok(None)` when it is absent (or `null`), `Err` when it is there and unreadable.
fn read_facet(obj: &serde_json::Map<String, serde_json::Value>, key: &str) -> Result<Option<(i128, i32)>, ()> {
    let text = match obj.get(key) {
        None | Some(serde_json::Value::Null) => return Ok(None),
        Some(serde_json::Value::String(s)) => s.clone(),
        Some(serde_json::Value::Number(n)) => n.to_string(),
        Some(_) => return Err(()),
    };
    read_decimal(&text).map(Some).ok_or(())
}

/// The plan of one rule: the valid value and the breach values, "none exists", or "cannot be read".
/// Exact (no floating point), checked arithmetic (no panic and no wrap-around at the ends of i128).
pub fn plan_bounds(constraint: &serde_json::Value) -> BoundsPlan {
    let Some(obj) = constraint.as_object() else {
        return BoundsPlan::NoLimit;
    };
    let facets = ["min", "max", "exclusiveMin", "exclusiveMax", "multipleOf"].map(|k| read_facet(obj, k));
    if facets.iter().any(Result::is_err) {
        return BoundsPlan::Unreadable;
    }
    let [min, max, ex_min, ex_max, multiple] = facets.map(Result::unwrap);
    if min.is_none() && max.is_none() && ex_min.is_none() && ex_max.is_none() {
        return if multiple.is_some_and(|(m, _)| m <= 0) { BoundsPlan::Unreadable } else { BoundsPlan::NoLimit };
    }
    let step = match multiple {
        None => 1,
        Some((m, e)) => match integer_step(m, e) {
            Some(n) => n,
            None => return BoundsPlan::Unreadable,
        },
    };
    // The whole numbers that satisfy the limits start at `lo` and end at `hi`; the stricter limit of
    // each side wins. A candidate that does not fit i128 (`None`) leaves no whole number on that side.
    let mut lows: Vec<Option<i128>> = Vec::new();
    let mut highs: Vec<Option<i128>> = Vec::new();
    if let Some((m, e)) = min {
        lows.push(floor_ceil(m, e).map(|(_, c)| c));
    }
    if let Some((m, e)) = ex_min {
        lows.push(floor_ceil(m, e).and_then(|(f, _)| f.checked_add(1)));
    }
    if let Some((m, e)) = max {
        highs.push(floor_ceil(m, e).map(|(f, _)| f));
    }
    if let Some((m, e)) = ex_max {
        highs.push(floor_ceil(m, e).and_then(|(_, c)| c.checked_sub(1)));
    }
    // A limit beyond the i128 range that is on the far side (`min` of 1e50) leaves none; on the near side
    // it is not a limit that can be sent against, so the rule is unreadable.
    if [min, ex_min, max, ex_max].iter().flatten().any(|&(m, e)| floor_ceil(m, e).is_none()) {
        return BoundsPlan::Unreadable;
    }
    if lows.iter().chain(&highs).any(Option::is_none) {
        return BoundsPlan::NoneExists;
    }
    let lo = lows.into_iter().flatten().max();
    let hi = highs.into_iter().flatten().min();
    if matches!((lo, hi), (Some(l), Some(h)) if l > h) {
        return BoundsPlan::NoneExists;
    }
    // The valid value: 1 moved into the range, then to the nearest multiple of the step inside it.
    let mut target: i128 = 1;
    if let Some(l) = lo {
        target = target.max(l);
    }
    if let Some(h) = hi {
        target = target.min(h);
    }
    let down = target.div_euclid(step).checked_mul(step);
    let up = down.and_then(|d| d.checked_add(step));
    let inside = |c: &i128| lo.is_none_or(|l| *c >= l) && hi.is_none_or(|h| *c <= h);
    let Some(valid) = [down, up].into_iter().flatten().filter(inside).min_by_key(|c| c.abs_diff(target)) else {
        return BoundsPlan::NoneExists;
    };
    // Two distinct whole numbers outside the range: above the maximum, else below the minimum.
    let above = hi.and_then(|h| Some((h.checked_add(1)?, h.checked_add(1000).or(h.checked_add(2))?)));
    let below = lo.and_then(|l| Some((l.checked_sub(1)?, l.checked_sub(1000).or(l.checked_sub(2))?)));
    let Some((breach_a, breach_b)) = above.or(below) else {
        return BoundsPlan::NoneExists;
    };
    BoundsPlan::Valid { valid, breach_a, breach_b, lo, hi }
}

/// Parse the NumericBounds constraint payload into the exact-integer boundary corpus + locus (see
/// [`plan_bounds`]).
fn build_bounds_spec(inv: &DeclaredInvariant, ops: &OpIndex<'_>) -> Built {
    use super::probe::LocusKind;
    let plan = plan_bounds(&inv.constraint);
    if plan == BoundsPlan::NoLimit {
        return Built::NotProbeable; // no numeric facet — not a probeable bound
    }
    let Some(locus_kind) = field_locus(inv, ops) else {
        return Built::NotProbeable;
    };
    let fname = field_name(inv).to_string();
    let BoundsPlan::Valid { valid, breach_a, breach_b, lo, hi } = plan else {
        return Built::NoValue;
    };
    let range = |v: Option<i128>| v.map_or_else(|| "..".to_string(), |v| v.to_string());
    let desc = format!("valid whole numbers [{}..{}]", range(lo), range(hi));
    let base_body = if locus_kind == LocusKind::Body {
        // A minimal object carrying the field as a placeholder; the probe path overwrites it. Built
        // by serde_json so a quote in the field name stays text.
        serde_json::json!({ fname.as_str(): 0 }).to_string()
    } else {
        String::new()
    };
    Built::Spec(ProbeSpec {
        field: fname,
        locus_kind,
        base_body,
        in_bounds: valid.to_string(),
        breach_a: breach_a.to_string(),
        breach_b: breach_b.to_string(),
        boundary_desc: desc,
        schema: None,
        facts: Default::default(),
    })
}
