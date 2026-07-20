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

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use parking_lot::Mutex;

use super::coverage::FamilyCoverage;
use super::probe::{accepted, differential_probe, build_candidate, LocusKind, ProbeOutcome, ProbeSpec};
use super::reserved::FAMILY_ENUM_ROLE;
use crate::capability::honest_status;
use crate::detect::Detector;
use crate::detect::candidate::Candidate;
use crate::detect::findings::{Confidence, Finding, Severity};
use crate::detect::harness::{Harness, HarnessError, Identity};
use crate::detect::inject::differential::{is_stable, normalized, DEFAULT_THRESHOLD};
use crate::report::AttackSurface;
use crate::surface::{DeclaredInvariant, InvariantKind, RestOperation};

/// Deterministic probe counter (SEC-13 hygiene — self-identifying, no captured secret/PII leak).
static PROBE_COUNTER: AtomicUsize = AtomicUsize::new(0);

/// One oracle's observed coverage state.
#[derive(Default)]
struct Obs {
    /// `true` once `candidates()` found ≥1 enum/role-gated invariant with a matching op + locus.
    has_surface: bool,
    /// `true` once a candidate actually fired probes (reached `run`).
    probed: bool,
    /// `true` once a violation fired (a Tentative finding emitted).
    fired: bool,
    /// `true` if the only outcome was `PolicyBlocked` (method-gated mutating op).
    policy_blocked: bool,
    /// `true` if the probe partition was exhausted before a fire (remaining ⇒ Unassessed).
    budget_exhausted: bool,
    /// `true` if role-gated candidates were present but no extra identity was supplied
    /// ([FLAG:role-degraded] — single-identity baseline ⇒ Degraded).
    role_gated_no_identity: bool,
}

/// The enum/role-gated differential oracle (BIZLOGIC-06).
pub struct EnumRoleDetector {
    /// Side-channel carrying each candidate's probe spec (the surface is NOT available in
    /// `run()`); keyed by `(method, url, locus.key())`.
    specs: Mutex<HashMap<String, ProbeSpec>>,
    /// The set of candidate keys that are ROLE-GATED (the rest are enum-allowlist). The
    /// `run()` arm dispatches on membership here — no ProbeSpec widening needed.
    role_gated_keys: Mutex<HashSet<String>>,
    /// Extra authenticated identities for the role-gated differential (threaded from
    /// `--idor-*` in `main.rs`). Empty ⇒ single-identity ⇒ Degraded ([FLAG:role-degraded]).
    others: Vec<Arc<Identity>>,
    budgets: super::budget::FamilyBudgets,
    obs: Mutex<Obs>,
}

impl EnumRoleDetector {
    /// Build with a set of extra identities for the role-gated differential. Empty `others`
    /// ⇒ single-identity baseline ⇒ role-gated ships Degraded ([FLAG:role-degraded]).
    pub fn new(others: Vec<Arc<Identity>>) -> Self {
        Self {
            specs: Mutex::new(HashMap::new()),
            role_gated_keys: Mutex::new(HashSet::new()),
            others,
            budgets: super::budget::FamilyBudgets::with_defaults(),
            obs: Mutex::new(Obs::default()),
        }
    }

    /// Spend one probe-budget unit for this family. `false` ⇒ partition exhausted.
    fn spend_probe(&self) -> bool {
        match self.budgets.probe_budget(FAMILY_ENUM_ROLE) {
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

    /// One candidate per sourced `EnumOrRole` invariant that matches a recovered REST op
    /// with a resolvable field locus. Discriminates enum-allowlist (`allowed`) vs
    /// role-gated (`roles`) by the constraint key.
    fn candidates(&self, surface: &AttackSurface) -> Vec<Candidate> {
        let mut cands = Vec::new();
        let mut specs = self.specs.lock();
        let mut role_keys = self.role_gated_keys.lock();
        let mut role_gated_no_identity = false;
        #[cfg(feature = "proto")]
        for inv in &surface.declared_invariants {
            if !matches!(inv.kind, InvariantKind::EnumOrRole) {
                continue;
            }
            let obj = match inv.constraint.as_object() {
                Some(o) => o,
                None => continue,
            };
            let is_role = obj.contains_key("roles");
            let is_enum = obj.contains_key("allowed");
            if !is_role && !is_enum {
                continue; // no discriminator — not a probeable enum/role invariant
            }
            let Some(spec) = build_enum_role_spec(inv, &surface.rest_operations, is_role) else {
                continue;
            };
            let url = join_op_url(inv, &surface.rest_operations);
            let Some(url) = url else { continue };
            let candidate = build_candidate(&inv.method, &url, &spec);
            let key = ProbeSpec::key(&inv.method, &url, &candidate.locus);
            if is_role {
                role_keys.insert(key.clone());
                if self.others.is_empty() {
                    role_gated_no_identity = true;
                }
            }
            specs.insert(key, spec);
            cands.push(candidate);
        }
        let _ = surface;
        {
            let mut o = self.obs.lock();
            o.has_surface = !cands.is_empty() || role_gated_no_identity;
            o.role_gated_no_identity = role_gated_no_identity && self.others.is_empty();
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
            let (spec, is_role) = {
                let specs = self.specs.lock();
                let role_keys = self.role_gated_keys.lock();
                match specs.get(&key).cloned() {
                    Some(s) => (s, role_keys.contains(&key)),
                    None => return Ok(Vec::new()),
                }
            };
            {
                self.obs.lock().probed = true;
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
        // Precedence: Unavailable (no surface) > PolicyBlocked > Degraded (role-gated
        // single-identity OR partition cap) > Supported (fired) > NotObserved.
        let status = if !obs.has_surface {
            honest_status(true, false, false, false) // Unavailable
        } else if obs.policy_blocked {
            honest_status(false, true, false, false) // PolicyBlocked
        } else if obs.role_gated_no_identity
            || (obs.budget_exhausted && !obs.fired)
        {
            honest_status(false, false, true, false) // Degraded
        } else {
            honest_status(false, false, false, obs.fired) // Supported | NotObserved
        };
        let note = if !obs.has_surface {
            "no sourced enum/role-gated invariant (no --invariants declaration, no spec-derived \
             enum facet) — family Unavailable"
                .to_string()
        } else if obs.role_gated_no_identity {
            "role-gated invariant sourced but no second identity (--idor-*); single-identity \
             baseline ⇒ Degraded (the cross-role differential needs a second identity)"
                .to_string()
        } else if obs.policy_blocked {
            "enum/role-gated probe was a mutating op gated off (supply --allow-destructive to \
             confirm)"
                .to_string()
        } else if obs.budget_exhausted && !obs.fired {
            "probe partition exhausted before a violation — remaining candidates Unassessed"
                .to_string()
        } else if obs.fired {
            "an out-of-enum value was accepted, or a role-gated field was accepted for an \
             unauthorized role (acceptance-only Tentative; Firm deferred)"
                .to_string()
        } else {
            "probed in-enum/out-of-enum (or owner/lower-priv); the endpoint enforced the \
             constraint (no violation)"
                .to_string()
        };
        vec![FamilyCoverage::new(FAMILY_ENUM_ROLE, status, note)]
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
        let outcome = differential_probe(harness, candidate, spec, Box::new(spend)).await;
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
            self.obs.lock().budget_exhausted = true;
            return Ok(Vec::new());
        }
        let baseline_a = match harness.inject(candidate, &spec.in_bounds).await {
            Ok(r) => r,
            Err(HarnessError::MethodDenied { .. }) => {
                self.obs.lock().policy_blocked = true;
                return Ok(Vec::new());
            }
            Err(HarnessError::BudgetExhausted) => {
                self.obs.lock().budget_exhausted = true;
                return Ok(Vec::new());
            }
            Err(HarnessError::OutOfScope(_) | HarnessError::DestructiveUrl(_)) => {
                return Ok(Vec::new());
            }
            Err(HarnessError::Request(e)) => return Err(e),
        };
        // ── Baseline B: identical, for the C2 noise guard. ──
        if !self.spend_probe() {
            self.obs.lock().budget_exhausted = true;
            return Ok(Vec::new());
        }
        let baseline_b = match harness.inject(candidate, &spec.in_bounds).await {
            Ok(r) => r,
            Err(HarnessError::MethodDenied { .. }) => {
                self.obs.lock().policy_blocked = true;
                return Ok(Vec::new());
            }
            Err(HarnessError::BudgetExhausted) => {
                self.obs.lock().budget_exhausted = true;
                return Ok(Vec::new());
            }
            Err(HarnessError::OutOfScope(_) | HarnessError::DestructiveUrl(_)) => {
                return Ok(Vec::new());
            }
            Err(HarnessError::Request(e)) => return Err(e),
        };
        if !is_stable(&baseline_a.body, &baseline_b.body, DEFAULT_THRESHOLD) {
            return Ok(Vec::new());
        }
        if !accepted(baseline_a.status) {
            return Ok(Vec::new()); // owner rejected ⇒ endpoint needs auth/fields ⇒ inconclusive
        }

        // ── Breach A: the LOWER-PRIV identity injects the SAME authorized value. ──
        // If accepted, the unauthorized identity can set the role-gated field = violation.
        if !self.spend_probe() {
            self.obs.lock().budget_exhausted = true;
            return Ok(Vec::new());
        }
        let breach_a = match harness.inject_as(other, candidate, &spec.in_bounds).await {
            Ok(r) => r,
            Err(HarnessError::MethodDenied { .. }) => {
                self.obs.lock().policy_blocked = true;
                return Ok(Vec::new());
            }
            Err(HarnessError::BudgetExhausted) => {
                self.obs.lock().budget_exhausted = true;
                return Ok(Vec::new());
            }
            Err(HarnessError::OutOfScope(_) | HarnessError::DestructiveUrl(_)) => {
                return Ok(Vec::new());
            }
            Err(HarnessError::Request(e)) => return Err(e),
        };
        if !accepted(breach_a.status) {
            return Ok(Vec::new()); // lower-priv rejected ⇒ the role gate enforced
        }

        // ── Breach B: the SAME lower-priv identity injects a DISTINCT value. ──
        // Sentinel-asymmetry: if both accepted + distinct responses ⇒ the field is effective
        // for the unauthorized identity (not coerced/clamped).
        if !self.spend_probe() {
            self.obs.lock().budget_exhausted = true;
            return Ok(Vec::new());
        }
        let breach_b = match harness.inject_as(other, candidate, &spec.breach_b).await {
            Ok(r) => r,
            Err(HarnessError::MethodDenied { .. }) => {
                self.obs.lock().policy_blocked = true;
                return Ok(Vec::new());
            }
            Err(HarnessError::BudgetExhausted) => {
                self.obs.lock().budget_exhausted = true;
                return Ok(Vec::new());
            }
            Err(HarnessError::OutOfScope(_) | HarnessError::DestructiveUrl(_)) => {
                return Ok(Vec::new());
            }
            Err(HarnessError::Request(e)) => return Err(e),
        };
        if !accepted(breach_b.status) {
            return Ok(Vec::new()); // asymmetric acceptance ⇒ inconclusive
        }
        let na = normalized(&breach_a.body);
        let nb = normalized(&breach_b.body);
        if na == nb {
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
    ops.iter()
        .find(|op| op.method.eq_ignore_ascii_case(&inv.method) && op.path == inv.path)
}

/// Resolve the field's locus: query param if `field` is a query RestParam; else JSON-body.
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
    ops: &[RestOperation],
    is_role: bool,
) -> Option<ProbeSpec> {
    let locus_kind = field_locus(inv, ops)?;
    let fname = field_name(inv).to_string();
    let obj = inv.constraint.as_object()?;
    let (set_key, kind_label) = if is_role {
        ("roles", "role-gated")
    } else {
        ("allowed", "enum-allowlist")
    };
    let allowed: Vec<&str> = read_str_array(obj, set_key);
    if allowed.is_empty() {
        return None; // empty allowlist/roles ⇒ not probeable
    }
    let in_bounds = allowed[0].to_string();

    // Two DISTINCT out-of-set sentinels (SEC-13: deterministic self-identifying, no captured
    // secret/PII). The `zzz-evocrawl-` prefix guarantees they are NOT in any sane allowlist.
    let id = PROBE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let breach_a = format!("zzz-evocrawl-{kind_label}-A-{id:x}");
    let breach_b = format!("zzz-evocrawl-{kind_label}-B-{:x}", id + 1);
    debug_assert!(
        !allowed.contains(&breach_a.as_str()) && !allowed.contains(&breach_b.as_str()),
        "breach sentinels must NOT be in the allowlist"
    );

    let base_body = if locus_kind == LocusKind::Body {
        format!("{{\"{fname}\":\"{in_bounds}\"}}")
    } else {
        String::new()
    };
    let boundary_desc = if is_role {
        format!("roles [{}] (role-gated)", allowed.join(","))
    } else {
        format!("allowed [{}] (enum-allowlist)", allowed.join(","))
    };
    Some(ProbeSpec {
        field: fname,
        locus_kind,
        base_body,
        in_bounds,
        breach_a,
        breach_b,
        boundary_desc,
    })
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
