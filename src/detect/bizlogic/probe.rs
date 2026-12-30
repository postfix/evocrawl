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
use std::collections::HashMap;
use std::pin::Pin;

use crate::detect::candidate::{Candidate, Locus};
use crate::detect::harness::{Harness, HarnessError, HarnessResult};
use crate::detect::inject::differential::{is_stable, DEFAULT_THRESHOLD};

/// `true` iff a response status is an acceptance (2xx — the server did not reject the probe).
pub fn accepted(status: u16) -> bool {
    (200..300).contains(&status)
}

/// `true` iff a non-2xx status is an answer to the probe itself: the server looked at the value and
/// refused it (4xx other than 408 and 429, and 3xx). 408, 429 and 5xx say the server timed out,
/// throttled or failed, so nothing is learned about the bound and the probe is inconclusive.
pub fn is_rejection(status: u16) -> bool {
    !accepted(status) && !matches!(status, 408 | 429 | 500..=599)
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

    /// Make `value` the valid value: the baseline and, for a JSON body, the value in the body skeleton
    /// (built by serde_json, so a quote in the field name or the value stays text).
    pub fn set_valid(&mut self, value: &str) {
        self.in_bounds = value.to_string();
        if self.locus_kind == LocusKind::Body {
            self.base_body = serde_json::json!({ self.field.as_str(): value }).to_string();
        }
    }
}

/// Whether two answers have the same number of words and differ in fewer than half of them: a short
/// answer to a create (`{"id":101,"quantity":1}`), which [`is_stable`] calls unstable for its `id`.
fn same_shape(a: &str, b: &str) -> bool {
    let words = |s: &str| -> Vec<String> {
        s.split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty()).map(str::to_string).collect()
    };
    let (a, b) = (words(a), words(b));
    a.len() == b.len() && a.iter().zip(&b).filter(|(x, y)| x != y).count() * 2 < a.len()
}

/// Whether `x` and `y` differ only in words that also differ between the two equal baselines `a` and
/// `b` (a request number, a time of day): such a difference says nothing about the tested value.
fn same_but_for_noise(a: &str, b: &str, x: &str, y: &str) -> bool {
    let words = |s: &str| -> Vec<String> {
        s.split(|c: char| !(c.is_alphanumeric() || matches!(c, '-' | '.'))).map(str::to_string).collect()
    };
    let (a, b, x, y) = (words(a), words(b), words(x), words(y));
    a != b && [b.len(), x.len(), y.len()].iter().all(|n| *n == a.len()) && (0..a.len()).all(|i| x[i] == y[i] || a[i] != b[i])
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
    /// Silence: the in-bounds baseline was accepted and the first out-of-bounds value was rejected,
    /// so the server enforces the bound (a tested negative).
    Silence,
    /// Both out-of-bounds values were accepted and answered alike (clamped or ignored): no violation
    /// was observed, and nothing shows the bound is enforced either.
    Coerced,
    /// Nothing could be concluded: no request left (out of scope, destructive URL), the baseline
    /// was unstable or was not accepted, or the second out-of-bounds value was rejected after the
    /// first was accepted. Never evidence that the bound is enforced.
    Inconclusive,
    /// An answer whose body is compared was cut off (too large, broken, timed out): two empty bodies
    /// are neither "equal" nor "different", so the candidate is not judged.
    Cut,
    /// The address is outside the scan scope: nothing was sent.
    OutOfScope,
    /// The address holds a blocked word (destructive-URL rule): nothing was sent.
    AddressBlocked,
    /// A mutating-op probe was method-gated off (gate 2): the harness returned `MethodDenied`. The
    /// oracle records `PolicyBlocked` (never a false clean).
    PolicyBlocked,
    /// The probe/witness partition was exhausted before the sequence completed (never silently
    /// dropped — the oracle records `Unassessed` for the remaining candidate).
    BudgetExhausted,
    /// A hard transport error (the caller surfaces it as `Err`).
    Error(anyhow::Error),
}

/// A read counts only when its body arrived whole (not cut off, broken or timed out).
pub fn is_whole(r: &HarnessResult) -> bool {
    r.end == crate::detect::harness::BodyEnd::Complete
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
        let mut last = String::new();
        probe_core(harness, candidate, spec, None, spend_probe, &mut last).await
    })
}

/// [`differential_probe`] for a field that may take only whole numbers: when the second breach (a
/// fraction) is refused after the first was accepted, `whole` is sent instead and takes its place.
/// Returns the outcome and the value that was sent LAST (the one that proves a write persisted).
pub fn differential_probe_with_whole<'a>(
    harness: &'a Harness,
    candidate: &'a Candidate,
    spec: &'a ProbeSpec,
    whole: &'a str,
    spend_probe: Box<dyn Fn() -> bool + Send + Sync + 'a>,
) -> Pin<Box<dyn Future<Output = (ProbeOutcome, String)> + Send + 'a>> {
    Box::pin(async move {
        let mut last = spec.breach_b.clone();
        let outcome = probe_core(harness, candidate, spec, Some(whole), spend_probe, &mut last).await;
        (outcome, last)
    })
}

/// The probe sequence of both entry points. `last` ends as the last breach value sent.
fn probe_core<'a>(
    harness: &'a Harness,
    candidate: &'a Candidate,
    spec: &'a ProbeSpec,
    whole: Option<&'a str>,
    spend_probe: Box<dyn Fn() -> bool + Send + Sync + 'a>,
    last: &'a mut String,
) -> Pin<Box<dyn Future<Output = ProbeOutcome> + Send + 'a>> {
    Box::pin(async move {
        // ── Baseline A: a known in-bounds value (the stability first half). ──
        if !spend_probe() {
            return ProbeOutcome::BudgetExhausted;
        }
        let mut baseline_a = match harness.inject(candidate, &spec.in_bounds).await {
            Ok(r) => r,
            Err(HarnessError::MethodDenied { .. }) => return ProbeOutcome::PolicyBlocked,
            Err(HarnessError::BudgetExhausted) => return ProbeOutcome::BudgetExhausted,
            Err(HarnessError::OutOfScope(_)) => return ProbeOutcome::OutOfScope,
            Err(HarnessError::DestructiveUrl(_)) => return ProbeOutcome::AddressBlocked,
            Err(HarnessError::Request(e)) => return ProbeOutcome::Error(e),
        };
        // The values went out as JSON numbers. A server that refused the baseline (a real refusal, not a
        // throttle, a timeout or an error) may take the field only as text: the same baseline is sent as
        // text, once, and every later probe of this candidate is text.
        let text_candidate;
        let candidate = match crate::detect::harness::with_text_numbers(candidate) {
            Some(text) if is_rejection(baseline_a.status) => {
                if !spend_probe() {
                    return ProbeOutcome::BudgetExhausted;
                }
                text_candidate = text;
                baseline_a = match harness.inject(&text_candidate, &spec.in_bounds).await {
                    Ok(r) => r,
                    Err(HarnessError::MethodDenied { .. }) => return ProbeOutcome::PolicyBlocked,
                    Err(HarnessError::BudgetExhausted) => return ProbeOutcome::BudgetExhausted,
                    Err(HarnessError::OutOfScope(_)) => return ProbeOutcome::OutOfScope,
                    Err(HarnessError::DestructiveUrl(_)) => return ProbeOutcome::AddressBlocked,
                    Err(HarnessError::Request(e)) => return ProbeOutcome::Error(e),
                };
                &text_candidate
            }
            _ => candidate,
        };
        // ── Baseline B: identical, for the C2 noise guard. ──
        if !spend_probe() {
            return ProbeOutcome::BudgetExhausted;
        }
        let baseline_b = match harness.inject(candidate, &spec.in_bounds).await {
            Ok(r) => r,
            Err(HarnessError::MethodDenied { .. }) => return ProbeOutcome::PolicyBlocked,
            Err(HarnessError::BudgetExhausted) => return ProbeOutcome::BudgetExhausted,
            Err(HarnessError::OutOfScope(_)) => return ProbeOutcome::OutOfScope,
            Err(HarnessError::DestructiveUrl(_)) => return ProbeOutcome::AddressBlocked,
            Err(HarnessError::Request(e)) => return ProbeOutcome::Error(e),
        };
        // The two baselines are compared by their bodies: a cut-off body is empty, and two empty bodies
        // would pass for "stable".
        if !is_whole(&baseline_a) || !is_whole(&baseline_b) {
            return ProbeOutcome::Cut;
        }
        // C2 noise guard: an unstable endpoint (CSRF/nonce/timestamp noise) yields NO finding.
        // A short answer to a create (a new `id` each time) has few words, and one number is much of
        // it: it counts as stable when the two have the same words but a few.
        if !is_stable(&baseline_a.body, &baseline_b.body, DEFAULT_THRESHOLD) && !same_shape(&baseline_a.body, &baseline_b.body) {
            return ProbeOutcome::Inconclusive;
        }
        // The baseline must itself be accepted (otherwise the endpoint needs auth/other fields ⇒
        // inconclusive — rejected-both/error-both matrix cell).
        if !accepted(baseline_a.status) {
            return ProbeOutcome::Inconclusive;
        }
        // ── Breach A: the first out-of-bounds sentinel. ──
        if !spend_probe() {
            return ProbeOutcome::BudgetExhausted;
        }
        let breach_a = match harness.inject(candidate, &spec.breach_a).await {
            Ok(r) => r,
            Err(HarnessError::MethodDenied { .. }) => return ProbeOutcome::PolicyBlocked,
            Err(HarnessError::BudgetExhausted) => return ProbeOutcome::BudgetExhausted,
            Err(HarnessError::OutOfScope(_)) => return ProbeOutcome::OutOfScope,
            Err(HarnessError::DestructiveUrl(_)) => return ProbeOutcome::AddressBlocked,
            Err(HarnessError::Request(e)) => return ProbeOutcome::Error(e),
        };
        if !accepted(breach_a.status) {
            return if is_rejection(breach_a.status) {
                ProbeOutcome::Silence // rejected after an accepted baseline: the server enforces
            } else {
                ProbeOutcome::Inconclusive // timeout, throttle or server error: nothing learned
            };
        }
        // ── Breach B: a DISTINCT out-of-bounds sentinel (the asymmetry probe). ──
        if !spend_probe() {
            return ProbeOutcome::BudgetExhausted;
        }
        let mut breach_b = match harness.inject(candidate, &spec.breach_b).await {
            Ok(r) => r,
            Err(HarnessError::MethodDenied { .. }) => return ProbeOutcome::PolicyBlocked,
            Err(HarnessError::BudgetExhausted) => return ProbeOutcome::BudgetExhausted,
            Err(HarnessError::OutOfScope(_)) => return ProbeOutcome::OutOfScope,
            Err(HarnessError::DestructiveUrl(_)) => return ProbeOutcome::AddressBlocked,
            Err(HarnessError::Request(e)) => return ProbeOutcome::Error(e),
        };
        // A field that takes only whole numbers refuses the fraction after `-1` was accepted: one whole
        // negative number takes its place as the second value (and the proof of a write).
        if is_rejection(breach_b.status)
            && let Some(whole) = whole
        {
            if !spend_probe() {
                return ProbeOutcome::BudgetExhausted;
            }
            *last = whole.to_string();
            breach_b = match harness.inject(candidate, whole).await {
                Ok(r) => r,
                Err(HarnessError::MethodDenied { .. }) => return ProbeOutcome::PolicyBlocked,
                Err(HarnessError::BudgetExhausted) => return ProbeOutcome::BudgetExhausted,
                Err(HarnessError::OutOfScope(_)) => return ProbeOutcome::OutOfScope,
                Err(HarnessError::DestructiveUrl(_)) => return ProbeOutcome::AddressBlocked,
                Err(HarnessError::Request(e)) => return ProbeOutcome::Error(e),
            };
        }
        if !accepted(breach_b.status) {
            return ProbeOutcome::Inconclusive; // asymmetric acceptance ⇒ inconclusive
        }
        // ── Sentinel-asymmetry: two distinct breaches accepted; do they respond DISTINCTLY? ──
        // If the normalized responses are byte-identical the server coerced (clamped both to one
        // value) or ignored the field entirely ⇒ the accepted-both-without-effect FP guard fires.
        // (Where only the status counts, above, a cut body changes nothing. Here the bodies are compared.)
        if !is_whole(&breach_a) || !is_whole(&breach_b) {
            return ProbeOutcome::Cut;
        }
        let na = crate::detect::inject::differential::normalized(&breach_a.body);
        let nb = crate::detect::inject::differential::normalized(&breach_b.body);
        // Words that differ between the two equal baselines (a request number, a time) are noise: two
        // answers that differ only there are one answer.
        let (ba, bb) = (
            crate::detect::inject::differential::normalized(&baseline_a.body),
            crate::detect::inject::differential::normalized(&baseline_b.body),
        );
        if na == nb || same_but_for_noise(&ba, &bb, &na, &nb) {
            return ProbeOutcome::Coerced; // clamped / field-ignored
        }
        ProbeOutcome::Violation(Box::new((breach_a, breach_b)))
    })
}

/// [FLAG:money-blocked-by-default] (security-v6-32, user decision): a rule that comes from the
/// description (`SpecDerived`) on a money-moving address is not tested with a write; a rule declared
/// with `--invariants` is (declaring it is the consent), and a GET fires regardless. The same test
/// for all the write oracles: the address list is `non_negative::is_money_moving`.
#[cfg(feature = "proto")]
pub(super) fn money_blocked(inv: &crate::surface::DeclaredInvariant, ops: &super::op_index::OpIndex<'_>) -> bool {
    matches!(inv.source, crate::surface::InvariantSource::SpecDerived)
        && matches!(inv.method.to_ascii_uppercase().as_str(), "POST" | "PUT" | "PATCH" | "DELETE")
        && ops.find(inv).is_some_and(|op| super::non_negative::is_money_moving(&op.server, &op.path))
}

/// The probes of a family, by candidate key. Two rules can give one key (an enum rule and a role rule
/// on one field, or one rule from the document and one from `--invariants`): each is kept, and each
/// run of a candidate with that key takes the next one, so no rule is replaced by another.
pub struct SpecStore<T> {
    items: HashMap<String, (Vec<T>, usize)>,
}

impl<T> Default for SpecStore<T> {
    fn default() -> Self {
        Self { items: HashMap::new() }
    }
}

impl<T: Clone> SpecStore<T> {
    pub fn insert(&mut self, key: String, item: T) {
        self.items.entry(key).or_default().0.push(item);
    }

    /// The next stored item for `key` (it starts again after the last).
    pub fn take(&mut self, key: &str) -> Option<T> {
        let (list, next) = self.items.get_mut(key)?;
        let item = list.get(*next % list.len())?.clone();
        *next += 1;
        Some(item)
    }
}

/// What the probes of one family concluded, per candidate. Kept so the coverage row says only what
/// was tested: a candidate that could not be tested is never counted as enforced.
#[derive(Default, Clone)]
pub struct Tally {
    /// The baseline was accepted and the out-of-bounds value rejected.
    pub enforced: usize,
    /// Both out-of-bounds values were accepted and answered alike.
    pub coerced: usize,
    /// Not sent, unstable or rejected baseline, or asymmetric acceptance.
    pub inconclusive: usize,
    /// A request was sent and got no answer.
    pub failed: usize,
    /// Candidates not judged because an answer that is compared by its body was cut off (these are
    /// also counted in `inconclusive`).
    pub cut: usize,
    /// Candidates whose probe found a violation.
    pub violations: usize,
    /// Candidates not tested: the request limit (shared budget or the family's own) was reached.
    pub limit: usize,
    /// Candidates not tested: a state-changing method without `--allow-destructive`.
    pub method: usize,
    /// Candidates not tested: the address holds a blocked word.
    pub address: usize,
    /// Candidates not tested: every allowed value of the rule holds a blocked word, so no valid value
    /// can be sent.
    pub value_blocked: usize,
    /// Candidates not tested: a money-moving address and the rule comes from the description (a
    /// declaration is the opt-in).
    pub money: usize,
    /// Candidates not tested: the address is outside the scan scope (named only).
    pub scope: usize,
    /// Candidates not tested: the rule leaves no integer to send (no valid value inside the range, or
    /// no value outside it that can be written).
    pub no_value: usize,
    /// Operations that were not sent because the address has an unfilled variable (`METHOD path`).
    pub not_sent: Vec<String>,
    /// Rules that gave no probe: the operation or field is not in the surface, or the rule cannot be
    /// tested (`METHOD path: field`).
    pub no_probe: Vec<String>,
}

/// The names of the SOAP operations of a surface.
#[cfg(feature = "proto")]
pub(super) fn soap_operation_names(surface: &crate::report::AttackSurface) -> std::collections::HashSet<&str> {
    surface.soap_operations.iter().map(|op| op.name.as_str()).collect()
}

/// How a coverage note names a rule that gave no probe: `METHOD path: field`, with the reason when
/// the rule is for a SOAP operation (a WSDL declares such rules; the detectors probe REST only).
#[cfg(feature = "proto")]
pub(super) fn unprobed_rule(inv: &crate::surface::DeclaredInvariant, soap: &std::collections::HashSet<&str>) -> String {
    let name = format!("{} {}: {}", inv.method.to_uppercase(), inv.path, inv.field);
    if soap.contains(inv.path.as_str()) {
        return format!("{name} (a SOAP operation, which is not probed)");
    }
    name
}

impl Tally {
    /// Count the outcome of one candidate (the violation, policy and budget outcomes are kept in
    /// their own flags by the detectors).
    pub fn record(&mut self, outcome: &ProbeOutcome) {
        match outcome {
            ProbeOutcome::Silence => self.enforced += 1,
            ProbeOutcome::Coerced => self.coerced += 1,
            ProbeOutcome::Inconclusive => self.inconclusive += 1,
            ProbeOutcome::Cut => {
                self.inconclusive += 1;
                self.cut += 1;
            }
            ProbeOutcome::Error(_) => self.failed += 1,
            ProbeOutcome::Violation(_) => self.violations += 1,
            ProbeOutcome::OutOfScope => self.scope += 1,
            ProbeOutcome::AddressBlocked => self.address += 1,
            // The detectors count the method and limit outcomes themselves (`method`, `limit`).
            ProbeOutcome::PolicyBlocked | ProbeOutcome::BudgetExhausted => {}
        }
    }

    /// Every candidate that was probed gave a result about the endpoint.
    pub fn complete(&self) -> bool {
        self.inconclusive == 0
            && self.failed == 0
            && self.not_sent.is_empty()
            && self.no_probe.is_empty()
            && self.no_value == 0
            && self.limit + self.refused() == 0
            && (self.scope == 0 || self.tested() > 0)
    }

    /// Candidates a rule refused (not the request limit): method, blocked word in the address or in
    /// every allowed value, money-moving address.
    fn refused(&self) -> usize {
        self.method + self.address + self.value_blocked + self.money
    }

    /// Candidates whose probe reached a conclusion about the endpoint.
    pub fn tested(&self) -> usize {
        self.enforced + self.coerced + self.violations
    }

    /// The status of a family without a finding that left candidates untested for a reason of the
    /// refusal table (request limit, method rule, address rule): some tested, some not is
    /// `Degraded`; none tested and every one refused by the method or address rule is
    /// `PolicyBlocked`; none tested for another reason is `Unassessed`. `None`: no such refusal.
    pub fn refusal_status(&self) -> Option<crate::capability::CapabilityStatus> {
        use crate::capability::CapabilityStatus as S;
        if self.limit + self.refused() == 0 {
            None
        } else if self.tested() > 0 {
            Some(S::Degraded)
        } else if self.limit == 0 && self.inconclusive == 0 && self.failed == 0 && self.scope == 0 && self.no_value == 0 && self.no_probe.is_empty() && self.not_sent.is_empty() {
            Some(S::PolicyBlocked)
        } else {
            Some(S::Unassessed)
        }
    }

    /// The candidates that were not tested because a rule or a limit refused them, by reason, naming
    /// the option that changes it. Empty when there are none.
    pub fn refusal_text(&self) -> String {
        let mut parts = Vec::new();
        if self.limit > 0 {
            parts.push(format!("{} candidate(s) not tested: the request limit was reached (raise --injection-budget, 0 = unlimited)", self.limit));
        }
        if self.method > 0 {
            parts.push(format!("{} candidate(s) not tested: the method changes state and --allow-destructive is not set", self.method));
        }
        if self.address > 0 {
            parts.push(format!("{} candidate(s) not tested: the address holds a blocked word", self.address));
        }
        if self.value_blocked > 0 {
            parts.push(format!("{} candidate(s) not tested: every allowed value holds a blocked word", self.value_blocked));
        }
        if self.money > 0 {
            parts.push(format!("{} candidate(s) not tested: a money-moving address and the rule comes from the description (no consent; declare the rule to opt in)", self.money));
        }
        if self.scope > 0 {
            parts.push(format!("{} candidate(s) not tested: the address is outside the scan scope", self.scope));
        }
        parts.join("; ")
    }

    /// The counts, for a note.
    pub fn summary(&self) -> String {
        let mut text = format!(
            "{} rejected the out-of-bounds value, {} accepted it without a distinct effect, {} inconclusive (not sent, unstable or rejected baseline, error or throttle answer, or only one value accepted), no answer was received for {}",
            self.enforced, self.coerced, self.inconclusive, self.failed
        );
        if self.cut > 0 {
            text.push_str(&format!(
                "; {} candidate(s) with an answer cut off (too large, broken off or timed out), not compared",
                self.cut
            ));
        }
        let refused = self.refusal_text();
        if !refused.is_empty() {
            text.push_str("; ");
            text.push_str(&refused);
        }
        if self.no_value > 0 {
            text.push_str(&format!(
                "; {} candidate(s) not tested: the rule has no valid value to send (none exists, a limit could not be read, or no value outside it can be written)",
                self.no_value
            ));
        }
        if !self.no_probe.is_empty() {
            let mut names = self.no_probe.clone();
            names.sort();
            let more = names.len().saturating_sub(3);
            names.truncate(3);
            text.push_str(&format!(
                "; {} rule(s) gave no probe (the operation or field is not in the surface, or the rule cannot be tested): {}",
                self.no_probe.len(),
                names.join("; ")
            ));
            if more > 0 {
                text.push_str(&format!("; and {more} more"));
            }
        }
        if !self.not_sent.is_empty() {
            let mut names = self.not_sent.clone();
            names.sort();
            let more = names.len().saturating_sub(3);
            names.truncate(3);
            text.push_str(&format!(
                "; {} operation(s) not sent, the address has an unfilled variable: {}",
                self.not_sent.len(),
                names.join("; ")
            ));
            if more > 0 {
                text.push_str(&format!("; and {more} more"));
            }
        }
        text
    }

    /// `note`, followed by the counts when some probed candidate could not be tested.
    pub fn annotate(&self, note: &str) -> String {
        if self.complete() {
            let refused = self.refusal_text();
            if refused.is_empty() { note.to_string() } else { format!("{note} ({refused})") }
        } else {
            format!("{note} ({})", self.summary())
        }
    }

    /// The note for a family that probed and found no violation, with `enforced` as its text when
    /// every candidate was enforced; with a coerced candidate it says that no violation was observed
    /// and nothing more.
    pub fn no_violation_note(&self, enforced: &str) -> String {
        if self.coerced == 0 {
            let refused = self.refusal_text();
            if refused.is_empty() { enforced.to_string() } else { format!("{enforced} ({refused})") }
        } else {
            format!("no violation observed: {}", self.summary())
        }
    }
}
