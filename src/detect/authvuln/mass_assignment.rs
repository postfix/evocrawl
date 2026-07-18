//! Mass-assignment detector (MASSASGN-01, CWE-915, v9.0).
//!
//! **Send monopoly (ENGINE-02 / REVIEW-03 / [RT:sec-verified])**: never touches the HTTP client
//! directly. The write rides `Harness::inject` (a `Locus::JsonBody` candidate → the method-gated
//! `inject_json` path, NOT `inject_json_read*` — [RT:locus]); the readback rides `Harness::observe`.
//! No `reqwest`/`.send()`/`.execute()` token appears here.
//!
//! ## Effect-witnessed extra-field injection (MASSASGN-01, [RT:sev])
//! Injects an extra **protected** field (`role`/`isAdmin`/`owner_id`/…) with a unique canary value into a
//! mutating JSON body of a recovered REST operation, then confirms the field is **effective — not merely
//! accepted** via a readback (a GET of the same resource for PUT/PATCH, or the `Location` for a POST
//! create). The classic mass-assignment FP is "the field was echoed": that alone is only `Degraded`
//! (reflection). A readback showing the attacker-set field **persisted** is the enforcement witness ⇒
//! **Firm** ([RT:sev]: no High without a real witness). A unique canary means an ignoring endpoint
//! never matches (the firing negative control).
//!
//! The write is intrinsically destructive ⇒ **method-gated** (gate 2): without `--allow-destructive`
//! the probe is denied neutrally and the family reports `PolicyBlocked` (never a false clean).

use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};

use parking_lot::Mutex;
use url::Url;

use super::budget::FamilyBudgets;
use super::coverage::FamilyCoverage;
use crate::capability::CapabilityStatus;
use crate::detect::Detector;
use crate::detect::candidate::{Candidate, Locus};
use crate::detect::findings::{Confidence, Finding, Severity};
use crate::detect::harness::{Harness, HarnessError};
use crate::report::AttackSurface;

static PROBE_COUNTER: AtomicUsize = AtomicUsize::new(0);

/// Extra "protected" field names a client should not be able to set (bounded, high-signal).
const PROTECTED_FIELDS: &[&str] = &[
    "role",
    "isAdmin",
    "is_admin",
    "admin",
    "owner_id",
    "user_id",
    "price",
    "account_balance",
];

fn accepted(status: u16) -> bool {
    (200..300).contains(&status)
}

/// The protected-field name a `Locus::JsonBody` candidate targets (single-segment path).
fn field_of(candidate: &Candidate) -> Option<String> {
    match &candidate.locus {
        Locus::JsonBody { path, .. } => path.last().cloned(),
        _ => None,
    }
}

#[derive(Default)]
struct Obs {
    has_surface: bool,
    probed: bool,
    policy_blocked: bool,
    firm: bool,
    degraded: bool,
}

/// Mass-assignment detector.
pub struct MassAssignmentDetector {
    seen: Mutex<HashSet<String>>,
    budgets: FamilyBudgets,
    obs: Mutex<Obs>,
}

impl MassAssignmentDetector {
    pub fn new() -> Self {
        Self {
            seen: Mutex::new(HashSet::new()),
            budgets: FamilyBudgets::with_defaults(),
            obs: Mutex::new(Obs::default()),
        }
    }

    fn spend(&self) -> bool {
        match self.budgets.for_family("mass-assignment") {
            Some(eb) => eb.try_spend_one().is_ok(),
            None => true,
        }
    }
}

impl Default for MassAssignmentDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl Detector for MassAssignmentDetector {
    fn name(&self) -> &str {
        "mass-assignment"
    }

    /// One `Locus::JsonBody{base:"{}", path:[field]}` candidate per (mutating JSON REST op × protected
    /// field). Templated paths (unfilled `{…}`) are skipped (no concrete resource to write).
    fn candidates(&self, surface: &AttackSurface) -> Vec<Candidate> {
        let mut cands = Vec::new();
        #[cfg(feature = "proto")]
        for op in &surface.rest_operations {
            if !op.mutating || !op.has_request_body {
                continue;
            }
            if !op
                .request_body_media_types
                .iter()
                .any(|m| m.contains("json"))
            {
                continue;
            }
            let url = format!(
                "{}/{}",
                op.server.trim_end_matches('/'),
                op.path.trim_start_matches('/')
            );
            if url.contains('{') {
                continue; // unfilled path template — no concrete resource
            }
            for field in PROTECTED_FIELDS {
                cands.push(Candidate {
                    method: op.method.to_uppercase(),
                    url: url.clone(),
                    locus: Locus::JsonBody {
                        base: "{}".to_string(),
                        path: vec![(*field).to_string()],
                    },
                    endpoint_template: url.clone(),
                });
            }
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
            let Some(field) = field_of(candidate) else {
                return Ok(Vec::new());
            };
            let dedup = format!("{}|{field}", candidate.endpoint_template);
            {
                let seen = self.seen.lock();
                if seen.contains(&dedup) {
                    return Ok(Vec::new());
                }
            }
            {
                self.obs.lock().probed = true;
            }
            if !self.spend() {
                return Ok(Vec::new());
            }

            let id = PROBE_COUNTER.fetch_add(1, Ordering::Relaxed);
            let canary = format!("evomass{id:x}");

            // The extra-field write (method-gated: destructive ⇒ needs --allow-destructive).
            let write = match harness.inject(candidate, &canary).await {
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
            if !accepted(write.status) {
                return Ok(Vec::new()); // rejected (e.g. missing required fields) — inconclusive
            }
            let reflected = write.body.contains(&canary);

            // Effect witness: read the resource back and check the canary PERSISTED.
            let readback_url = if candidate.method == "POST" {
                write
                    .headers
                    .iter()
                    .find(|(k, _)| k == "location")
                    .and_then(|(_, loc)| Url::parse(&candidate.url).ok()?.join(loc).ok())
                    .map(|u| u.to_string())
            } else {
                Some(candidate.url.clone()) // PUT/PATCH: the same resource
            };
            let persisted = if let Some(url) = &readback_url {
                match harness.observe(url).await {
                    Ok(r) => r.body.contains(&canary),
                    Err(_) => false,
                }
            } else {
                false
            };

            {
                let mut seen = self.seen.lock();
                if !seen.insert(dedup) {
                    return Ok(Vec::new());
                }
            }

            if persisted {
                self.obs.lock().firm = true;
                return Ok(vec![Finding {
                    kind: "mass-assignment".to_string(),
                    severity: Severity::High,
                    confidence: Confidence::Firm,
                    cwe: Some(915),
                    endpoint: candidate.endpoint_template.clone(),
                    param: format!("json:{field}"),
                    payload: canary.clone(),
                    evidence: format!(
                        "mass-assignment: the extra protected field `{field}` set by the request PERSISTED (a readback returns the injected canary) — it is EFFECTIVE, not merely accepted (CWE-915)."
                    ),
                    request: write.request,
                }]);
            }
            if reflected {
                self.obs.lock().degraded = true;
                return Ok(vec![Finding {
                    kind: "mass-assignment".to_string(),
                    severity: Severity::Low,
                    confidence: Confidence::Tentative,
                    cwe: Some(915),
                    endpoint: candidate.endpoint_template.clone(),
                    param: format!("json:{field}"),
                    payload: canary.clone(),
                    evidence: format!(
                        "mass-assignment (Degraded): the extra protected field `{field}` was accepted and echoed but persistence could not be confirmed by readback — reflection-only, not proven effective (CWE-915)."
                    ),
                    request: write.request,
                }]);
            }
            Ok(Vec::new()) // field ignored — the endpoint drops unknown fields (negative control)
        })
    }

    fn family_coverage(&self) -> Vec<FamilyCoverage> {
        let obs = self.obs.lock();
        let (status, note) = if !obs.has_surface {
            (
                CapabilityStatus::Unavailable,
                "no mutating JSON-body REST operation to test for mass-assignment".to_string(),
            )
        } else if obs.firm {
            (
                CapabilityStatus::Supported,
                "an attacker-set protected field persisted (readback-confirmed effective)".to_string(),
            )
        } else if obs.degraded {
            (
                CapabilityStatus::Degraded,
                "a protected field was accepted/echoed but persistence was not confirmed (reflection-only)".to_string(),
            )
        } else if obs.policy_blocked {
            (
                CapabilityStatus::PolicyBlocked,
                "the extra-field write is destructive and gated off (supply --allow-destructive to confirm)".to_string(),
            )
        } else {
            (
                CapabilityStatus::NotObserved,
                "injected extra protected fields; the endpoint ignored them (no acceptance/persistence)".to_string(),
            )
        };
        vec![FamilyCoverage::new("mass-assignment", status, note)]
    }
}
