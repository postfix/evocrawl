//! v11.0 P68 BIZLOGIC-06 — the enum/role-gated differential oracle.
//!
//! ONE detector handles BOTH subclasses of the `EnumOrRole` family, discriminated by the
//! constraint key:
//!
//! - **Enum-allowlist** (`constraint.allowed`): a value OUTSIDE the allowlist was ACCEPTED.
//!   Standard value differential through the EXISTING [`Harness::inject`] door, classified
//!   by the 4-way acceptance matrix + sentinel-asymmetry guard ([`super::probe`]). Fires
//!   **Tentative** (acceptance-only; Firm deferred — [FLAG:read-only-firm-bar]).
//!
//! - **Role-gated** (`constraint.roles`): a field accepted for an UNAUTHORIZED role — the
//!   v5 identity differential. The detector holds an optional set of extra identities
//!   (`others`, threaded from `--idor-*` in `main.rs`). **[FLAG:role-degraded]:** a
//!   single-identity baseline (no `others`) ships **Degraded** (no second identity ⇒ no
//!   cross-role differential). With ≥1 extra identity: owner baseline accepted + the
//!   lower-priv identity's field-setting accepted ⇒ violation (via the EXISTING
//!   [`Harness::inject_as`] door — no new send token). CWE-20 (improper input validation).
//!
//! Replaces the P65 reserved `enum-role` detector (honest `Unavailable`) with a real oracle.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

use parking_lot::Mutex;

use super::coverage::FamilyCoverage;
use super::op_index::OpIndex;
use super::probe::{accepted, differential_probe, build_candidate, is_rejection, LocusKind, ProbeOutcome, ProbeSpec};
use super::reserved::FAMILY_ENUM_ROLE;
use crate::capability::{CapabilityStatus, honest_status};
use crate::detect::Detector;
use crate::detect::candidate::Candidate;
use crate::detect::findings::{scan_marker, scan_nonce, Confidence, Finding, Severity};
use crate::detect::harness::{Harness, HarnessError, Identity};
use crate::detect::inject::differential::{is_stable, normalized, DEFAULT_THRESHOLD};
use crate::report::AttackSurface;
use crate::surface::{DeclaredInvariant, InvariantKind};

/// Deterministic probe counter (SEC-13 hygiene — self-identifying, no captured secret/PII leak).
static PROBE_COUNTER: AtomicUsize = AtomicUsize::new(0);

/// One oracle's observed coverage state.
#[derive(Default)]
struct Obs {
    /// What the probes concluded (for the coverage row).
    tally: super::probe::Tally,
    /// `true` once `candidates()` found ≥1 enum/role-gated invariant with a matching op + locus.
    has_surface: bool,
    /// `true` once a candidate actually fired probes (reached `run`).
    probed: bool,
    /// `true` once a violation fired (a Tentative finding emitted).
    fired: bool,
    /// `true` if role-gated candidates were present but no extra identity was supplied
    /// ([FLAG:role-degraded] — single-identity baseline ⇒ Degraded).
    role_gated_no_identity: bool,
}

/// The enum/role-gated differential oracle (BIZLOGIC-06).
pub struct EnumRoleDetector {
    /// Side-channel carrying each candidate's probe spec (the surface is NOT available in
    /// `run()`); keyed by `(method, url, locus.key())`.
    specs: Mutex<super::probe::SpecStore<(ProbeSpec, bool, Vec<String>)>>,
    /// Extra authenticated identities for the role-gated differential (threaded from
    /// `--idor-*` in `main.rs`). Empty ⇒ single-identity ⇒ Degraded ([FLAG:role-degraded]).
    others: Vec<Arc<Identity>>,
    budgets: OnceLock<super::budget::FamilyBudgets>,
    obs: Mutex<Obs>,
}

impl EnumRoleDetector {
    /// Build with a set of extra identities for the role-gated differential. Empty `others`
    /// ⇒ single-identity baseline ⇒ role-gated ships Degraded ([FLAG:role-degraded]).
    pub fn new(others: Vec<Arc<Identity>>) -> Self {
        Self {
            specs: Mutex::new(Default::default()),
            others,
            budgets: OnceLock::new(),
            obs: Mutex::new(Obs::default()),
        }
    }

    /// Spend one probe-budget unit for this family. `false` ⇒ partition exhausted.
    fn budgets(&self) -> &super::budget::FamilyBudgets {
        self.budgets.get_or_init(super::budget::FamilyBudgets::with_defaults)
    }

    fn spend_probe(&self) -> bool {
        match self.budgets().probe_budget(FAMILY_ENUM_ROLE) {
            Some(eb) => eb.try_spend_one().is_ok(),
            None => true,
        }
    }
}

impl Default for EnumRoleDetector {
    fn default() -> Self {
        Self::new(Vec::new())
    }
}

impl Detector for EnumRoleDetector {
    fn name(&self) -> &str {
        FAMILY_ENUM_ROLE
    }

    /// An accepted probe can raise the role of the scan's own account.
    fn may_change_account(&self) -> bool {
        true
    }

    /// One candidate per sourced `EnumOrRole` invariant that matches a recovered REST op
    /// with a resolvable field locus. Discriminates enum-allowlist (`allowed`) vs
    /// role-gated (`roles`) by the constraint key.
    fn candidates(&self, surface: &AttackSurface) -> Vec<Candidate> {
        let mut cands = Vec::new();
        let mut specs = self.specs.lock();
        #[cfg_attr(not(feature = "proto"), allow(unused_mut))]
        let mut unfilled: Vec<String> = Vec::new();
        #[cfg_attr(not(feature = "proto"), allow(unused_mut))]
        let mut no_probe: Vec<String> = Vec::new();
        let mut role_gated_no_identity = false;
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
            if !matches!(inv.kind, InvariantKind::EnumOrRole) {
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
            let Some(obj) = inv.constraint.as_object() else {
                no_probe.push(super::probe::unprobed_rule(inv, &soap));
                continue;
            };
            let is_role = obj.contains_key("roles");
            let is_enum = obj.contains_key("allowed");
            if !is_role && !is_enum {
                // no discriminator — not a probeable enum/role invariant, and named as such
                no_probe.push(super::probe::unprobed_rule(inv, &soap));
                continue;
            }
            let Some((mut spec, values)) = build_enum_role_spec(inv, &index, is_role) else {
                no_probe.push(super::probe::unprobed_rule(inv, &soap));
                continue;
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
            if is_role && self.others.is_empty() {
                role_gated_no_identity = true;
            }
            // The role flag travels with the probe: a role rule and an enum rule on one field keep
            // their own probes (the later no longer replaces the earlier).
            specs.insert(key, (spec, is_role, values));
            cands.push(candidate);
        }
        let _ = surface;
        {
            let mut o = self.obs.lock();
            o.has_surface = !cands.is_empty() || role_gated_no_identity || !unfilled.is_empty() || !no_probe.is_empty() || blocked_money > 0 || deleted > 0;
            o.tally.not_sent = unfilled;
            o.tally.no_probe = no_probe;
            o.tally.money = blocked_money;
            o.tally.delete = deleted;
            o.role_gated_no_identity = role_gated_no_identity && self.others.is_empty();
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
            let (mut spec, is_role, values) = {
                let mut specs = self.specs.lock();
                match specs.take(&key) {
                    Some(s) => s,
                    None => return Ok(Vec::new()),
                }
            };
            {
                self.obs.lock().probed = true;
            }
            // The valid value is the first declared one without a blocked word (raw or percent-encoded):
            // a description-derived value such as `delete` is never sent. With none left nothing is
            // sent and the candidate is counted under the address rule.
            let blocklist = &harness.config.destructive_blocklist;
            let Some(valid) = values.iter().find(|v| !crate::destructive::has_blocked_word(v, blocklist)) else {
                self.obs.lock().tally.value_blocked += 1;
                return Ok(Vec::new());
            };
            spec.set_valid(valid);
            let candidate = &spec.with_skeleton(candidate, blocklist);
            if self.obs.lock().tally.forbids(candidate, &spec.facts) {
                return Ok(Vec::new());
            }
            // ── Dispatch: role-gated arm vs enum arm ──
            if is_role {
                self.run_role_gated(candidate, harness, &spec).await
            } else {
                self.run_enum(candidate, harness, &spec).await
            }
        })
    }

    fn family_coverage(&self) -> Vec<FamilyCoverage> {
        let obs = self.obs.lock();
        let refusal = if obs.fired { None } else { obs.tally.refusal_status() };
        // Precedence: Unavailable (no surface) > PolicyBlocked > Degraded (role-gated
        // single-identity OR partition cap) > Supported (fired) > NotObserved.
        let status = if !obs.has_surface {
            honest_status(true, false, false, false) // Unavailable
        } else if obs.role_gated_no_identity && obs.tally.complete() && !obs.fired {
            honest_status(false, false, true, false) // Degraded
        } else if let Some(s) = refusal {
            s // the refusal table: Degraded, PolicyBlocked or Unassessed
        } else if !obs.fired && !obs.tally.complete() {
            CapabilityStatus::Unassessed // some probed candidates could not be tested
        } else {
            honest_status(false, false, false, obs.fired) // Supported | NotObserved
        };
        let note = if !obs.has_surface {
            "no sourced enum/role-gated invariant (no --invariants declaration, no spec-derived \
             enum facet) — family Unavailable"
                .to_string()
        } else if obs.role_gated_no_identity && obs.tally.complete() && !obs.fired {
            "role-gated invariant sourced but no second identity (--idor-*); single-identity \
             baseline ⇒ Degraded (the cross-role differential needs a second identity)"
                .to_string()
        } else if refusal.is_some() {
            format!("not every candidate could be tested: {}", obs.tally.summary())
        } else if obs.fired {
            obs.tally.annotate(
                "an out-of-enum value was accepted, or a role-gated field was accepted for an \
                 unauthorized role (acceptance-only Tentative; Firm deferred)",
            )
        } else if !obs.tally.complete() {
            format!("not every probed candidate could be tested: {}", obs.tally.summary())
        } else {
            obs.tally.no_violation_note(
                "probed in-enum/out-of-enum (or owner/lower-priv); the endpoint enforced the \
                 constraint (no violation)",
            )
        };
        // A role rule that could not be run is named beside whatever else the row says.
        let note = if obs.role_gated_no_identity && !note.starts_with("role-gated") {
            format!("{note}; role-gated rule(s) not tested: no second identity (--idor-*)")
        } else {
            note
        };
        vec![FamilyCoverage::new(FAMILY_ENUM_ROLE, status, obs.tally.with_left_out(note))]
    }
}

impl EnumRoleDetector {
    /// The enum-allowlist arm: standard value differential via the shared probe engine.
    async fn run_enum(
        &self,
        candidate: &Candidate,
        harness: &Harness,
        spec: &ProbeSpec,
    ) -> anyhow::Result<Vec<Finding>> {
        let me: &Self = self;
        let spend = move || me.spend_probe();
        let (outcome, sent) = differential_probe(harness, candidate, spec, Box::new(spend)).await;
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
                    kind: "enum-or-role-violation".to_string(),
                    severity: Severity::Medium,
                    confidence: Confidence::Tentative,
                    cwe: Some(20),
                    endpoint: candidate.endpoint_template.clone(),
                    param: format!("enum:{}", spec.field),
                    payload: format!(
                        "{} (sentinels {} / {})",
                        spec.boundary_desc, spec.breach_a, spec.breach_b
                    ),
                    evidence: format!(
                        "enum-or-role-violation (enum-allowlist; Tentative, acceptance-only): an \
                         OUT-OF-ENUM value `{}` was ACCEPTED (2xx) on a field whose allowlist does \
                         NOT contain it, while the in-enum baseline behaved; a DISTINCT out-of-enum \
                         `{}` was also accepted and produced a DISTINCT response (sentinel-asymmetry \
                         — the field is effective, not coerced/clamped). Firm confirmation needs the \
                         destructive-gated persistence readback (v11.x). CWE-20. [probe#{id:x}]",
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
    }

    /// The role-gated arm: the v5 identity differential. Single-identity ⇒ Degraded (no
    /// probes); multi-identity ⇒ owner baseline + lower-priv breach via `inject_as`.
    async fn run_role_gated(
        &'_ self,
        candidate: &Candidate,
        harness: &Harness,
        spec: &ProbeSpec,
    ) -> anyhow::Result<Vec<Finding>> {
        // [FLAG:role-degraded]: no second identity ⇒ cannot run the cross-role differential.
        // Honest Degraded — the invariant WAS sourced (has_surface), but the differential
        // needs a second identity. Zero probes spent.
        if self.others.is_empty() {
            // obs.role_gated_no_identity already set in candidates(); nothing to do.
            return Ok(Vec::new());
        }
        let other = &self.others[0];

        // ── Baseline A: the OWNER injects an authorized role value (in_bounds). ──
        if !self.spend_probe() {
            self.obs.lock().tally.limit += 1;
            return Ok(Vec::new());
        }
        let baseline_a = match harness.inject(candidate, &spec.in_bounds).await {
            Ok(r) => r,
            Err(HarnessError::MethodDenied { .. }) => {
                self.obs.lock().tally.method += 1;
                return Ok(Vec::new());
            }
            Err(HarnessError::BudgetExhausted) => {
                self.obs.lock().tally.limit += 1;
                return Ok(Vec::new());
            }
            Err(HarnessError::OutOfScope(_)) => {
                self.obs.lock().tally.scope += 1;
                return Ok(Vec::new());
            }
            Err(HarnessError::DestructiveUrl(_)) => {
                self.obs.lock().tally.address += 1;
                return Ok(Vec::new());
            }
            Err(HarnessError::Request(e)) => {
                self.obs.lock().tally.failed += 1;
                return Err(e);
            }
        };
        self.obs.lock().tally.sent(candidate, &spec.facts);
        // ── Baseline B: identical, for the C2 noise guard. ──
        if !self.spend_probe() {
            self.obs.lock().tally.limit += 1;
            return Ok(Vec::new());
        }
        let baseline_b = match harness.inject(candidate, &spec.in_bounds).await {
            Ok(r) => r,
            Err(HarnessError::MethodDenied { .. }) => {
                self.obs.lock().tally.method += 1;
                return Ok(Vec::new());
            }
            Err(HarnessError::BudgetExhausted) => {
                self.obs.lock().tally.limit += 1;
                return Ok(Vec::new());
            }
            Err(HarnessError::OutOfScope(_)) => {
                self.obs.lock().tally.scope += 1;
                return Ok(Vec::new());
            }
            Err(HarnessError::DestructiveUrl(_)) => {
                self.obs.lock().tally.address += 1;
                return Ok(Vec::new());
            }
            Err(HarnessError::Request(e)) => {
                self.obs.lock().tally.failed += 1;
                return Err(e);
            }
        };
        if !super::probe::is_whole(&baseline_a) || !super::probe::is_whole(&baseline_b) {
            // Two cut-off bodies are empty, not "stable": nothing is judged.
            let mut obs = self.obs.lock();
            obs.tally.inconclusive += 1;
            obs.tally.cut += 1;
            return Ok(Vec::new());
        }
        if !is_stable(&baseline_a.body, &baseline_b.body, DEFAULT_THRESHOLD)
            || !accepted(baseline_a.status)
        {
            // Unstable, or the owner was rejected ⇒ the endpoint needs auth/fields ⇒ inconclusive.
            self.obs.lock().tally.inconclusive += 1;
            return Ok(Vec::new());
        }

        // ── Breach A: the LOWER-PRIV identity injects the SAME authorized value. ──
        // If accepted, the unauthorized identity can set the role-gated field = violation.
        if !self.spend_probe() {
            self.obs.lock().tally.limit += 1;
            return Ok(Vec::new());
        }
        let breach_a = match harness.inject_as(other, candidate, &spec.in_bounds).await {
            Ok(r) => r,
            Err(HarnessError::MethodDenied { .. }) => {
                self.obs.lock().tally.method += 1;
                return Ok(Vec::new());
            }
            Err(HarnessError::BudgetExhausted) => {
                self.obs.lock().tally.limit += 1;
                return Ok(Vec::new());
            }
            Err(HarnessError::OutOfScope(_)) => {
                self.obs.lock().tally.scope += 1;
                return Ok(Vec::new());
            }
            Err(HarnessError::DestructiveUrl(_)) => {
                self.obs.lock().tally.address += 1;
                return Ok(Vec::new());
            }
            Err(HarnessError::Request(e)) => {
                self.obs.lock().tally.failed += 1;
                return Err(e);
            }
        };
        if !accepted(breach_a.status) {
            // A refusal (401, 403, 404, ...) shows the role gate enforced; a timeout, throttle or
            // server error shows nothing.
            let mut obs = self.obs.lock();
            if is_rejection(breach_a.status) {
                obs.tally.enforced += 1;
            } else {
                obs.tally.inconclusive += 1;
            }
            return Ok(Vec::new());
        }

        // ── Breach B: the SAME lower-priv identity injects a DISTINCT value. ──
        // Sentinel-asymmetry: if both accepted + distinct responses ⇒ the field is effective
        // for the unauthorized identity (not coerced/clamped).
        if !self.spend_probe() {
            self.obs.lock().tally.limit += 1;
            return Ok(Vec::new());
        }
        let breach_b = match harness.inject_as(other, candidate, &spec.breach_b).await {
            Ok(r) => r,
            Err(HarnessError::MethodDenied { .. }) => {
                self.obs.lock().tally.method += 1;
                return Ok(Vec::new());
            }
            Err(HarnessError::BudgetExhausted) => {
                self.obs.lock().tally.limit += 1;
                return Ok(Vec::new());
            }
            Err(HarnessError::OutOfScope(_)) => {
                self.obs.lock().tally.scope += 1;
                return Ok(Vec::new());
            }
            Err(HarnessError::DestructiveUrl(_)) => {
                self.obs.lock().tally.address += 1;
                return Ok(Vec::new());
            }
            Err(HarnessError::Request(e)) => {
                self.obs.lock().tally.failed += 1;
                return Err(e);
            }
        };
        if !accepted(breach_b.status) {
            self.obs.lock().tally.inconclusive += 1;
            return Ok(Vec::new()); // asymmetric acceptance ⇒ inconclusive
        }
        // Where only the status counted (above) a cut body changes nothing; here the bodies are compared.
        if !super::probe::is_whole(&breach_a) || !super::probe::is_whole(&breach_b) {
            let mut obs = self.obs.lock();
            obs.tally.inconclusive += 1;
            obs.tally.cut += 1;
            return Ok(Vec::new());
        }
        let na = normalized(&breach_a.body);
        let nb = normalized(&breach_b.body);
        if na == nb {
            self.obs.lock().tally.coerced += 1;
            return Ok(Vec::new()); // coerced / field-ignored
        }

        // ── Violation: the unauthorized identity set the role-gated field effectively. ──
        self.obs.lock().fired = true;
        let id = PROBE_COUNTER.fetch_add(1, Ordering::Relaxed);
        Ok(vec![Finding {
            kind: "enum-or-role-violation".to_string(),
            severity: Severity::Medium,
            confidence: Confidence::Tentative,
            cwe: Some(20),
            endpoint: candidate.endpoint_template.clone(),
            param: format!("role-gated:{}", spec.field),
            payload: format!(
                "{} (authorized value `{}` accepted by an unauthorized identity; sentinel `{}`)",
                spec.boundary_desc, spec.in_bounds, spec.breach_b
            ),
            evidence: format!(
                "enum-or-role-violation (role-gated; Tentative, acceptance-only): a field gated to \
                 roles [{roles}] was ACCEPTED (2xx) when set by an UNAUTHORIZED identity \
                 (`{other}`), while the owner baseline behaved; a DISTINCT value `{sentinel}` was \
                 also accepted by the same unauthorized identity and produced a DISTINCT response \
                 (sentinel-asymmetry — the field is effective for the unauthorized identity). This \
                 is a role-gate bypass / privilege escalation. Firm confirmation needs the \
                 destructive-gated readback (v11.x). CWE-20. [probe#{id:x}]",
                roles = spec.boundary_desc,
                other = other.label,
                sentinel = spec.breach_b,
            ),
            request: breach_a.request,
        }])
    }
}

// ── Spec construction (shared helpers, mirroring numeric_bounds) ──────────────

/// Join a REST operation's server + path into the concrete probe URL.
fn join_op_url(inv: &DeclaredInvariant, ops: &OpIndex<'_>) -> Option<String> {
    let op = ops.find(inv)?;
    Some(format!(
        "{}/{}",
        op.server.trim_end_matches('/'),
        op.path.trim_start_matches('/')
    ))
}

/// Resolve the field's locus: query param if `field` is a query RestParam; else JSON-body.
fn field_locus(inv: &DeclaredInvariant, ops: &OpIndex<'_>) -> Option<LocusKind> {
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

/// Strip an optional `body.`/`query.` prefix from the invariant field.
fn field_name(inv: &DeclaredInvariant) -> &str {
    inv.field
        .strip_prefix("body.")
        .or_else(|| inv.field.strip_prefix("query."))
        .unwrap_or(&inv.field)
}

/// Read a string array from the constraint object (`allowed` or `roles`).
fn read_str_array<'o>(obj: &'o serde_json::Map<String, serde_json::Value>, key: &str) -> Vec<&'o str> {
    match obj.get(key) {
        Some(serde_json::Value::Array(a)) => a.iter().filter_map(|v| v.as_str()).collect(),
        _ => Vec::new(),
    }
}

/// Build the probe spec for an enum-allowlist or role-gated invariant.
///
/// `is_role` selects the role-gated shape (the value differential uses the authorized role
/// value as the baseline + a DISTINCT out-of-roles sentinel as breach-b). The breach-a/b
/// sentinels are deterministic self-identifying markers (SEC-13 hygiene) verified NOT in the
/// allowlist/roles set.
fn build_enum_role_spec(
    inv: &DeclaredInvariant,
    ops: &OpIndex<'_>,
    is_role: bool,
) -> Option<(ProbeSpec, Vec<String>)> {
    let locus_kind = field_locus(inv, ops)?;
    let fname = field_name(inv).to_string();
    let obj = inv.constraint.as_object()?;
    let set_key = if is_role { "roles" } else { "allowed" };
    let allowed: Vec<&str> = read_str_array(obj, set_key);
    if allowed.is_empty() {
        return None; // empty allowlist/roles ⇒ not probeable
    }
    // The first value; `run` takes the first one without a blocked word (`ProbeSpec::set_valid`).
    let in_bounds = allowed[0].to_string();
    let values: Vec<String> = allowed.iter().map(|v| v.to_string()).collect();

    // Two DISTINCT out-of-set sentinels (SEC-13: deterministic self-identifying, no captured
    // secret/PII). The `zzz-evocrawl-` prefix guarantees they are NOT in any sane allowlist.
    let nonce = scan_nonce();
    // Short: 15 characters of prefix and 7 of marker, so a field with a length limit of 32 takes them.
    // The two values differ in the prefix; the counter is the one of the whole process.
    // Never read back, and the two differ in their prefix: no counter is taken, so none is used up
    // (a large description would otherwise make every later marker longer).
    let counter = 0;
    let breach_a = scan_marker("zzz-evocrawl-A-", counter, nonce);
    let breach_b = scan_marker("zzz-evocrawl-B-", counter, nonce);
    debug_assert!(
        !allowed.contains(&breach_a.as_str()) && !allowed.contains(&breach_b.as_str()),
        "breach sentinels must NOT be in the allowlist"
    );

    let base_body = if locus_kind == LocusKind::Body {
        serde_json::json!({ fname.as_str(): in_bounds }).to_string()
    } else {
        String::new()
    };
    let boundary_desc = if is_role {
        format!("roles [{}] (role-gated)", allowed.join(","))
    } else {
        format!("allowed [{}] (enum-allowlist)", allowed.join(","))
    };
    Some((
        ProbeSpec {
            field: fname,
            locus_kind,
            base_body,
            in_bounds,
            breach_a,
            breach_b,
            boundary_desc,
            schema: None,
            facts: Default::default(),
        },
        values,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_is_single_identity() {
        let d = EnumRoleDetector::default();
        assert!(d.others.is_empty(), "default enum-role detector has no extra identities");
    }

    #[test]
    fn read_str_array_handles_objects() {
        let v = serde_json::json!({"allowed": ["a","b"], "roles": ["admin"]});
        let obj = v.as_object().unwrap();
        assert_eq!(read_str_array(obj, "allowed"), vec!["a", "b"]);
        assert_eq!(read_str_array(obj, "roles"), vec!["admin"]);
        assert!(read_str_array(obj, "missing").is_empty());
    }
}
