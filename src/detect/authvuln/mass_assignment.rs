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

use std::collections::{BTreeMap, HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::OnceLock;

use parking_lot::Mutex;
use url::Url;

use super::budget::FamilyBudgets;
use super::coverage::FamilyCoverage;
use crate::capability::CapabilityStatus;
use crate::detect::Detector;
use crate::detect::candidate::{Candidate, Locus};
use crate::detect::findings::{next_marker_counters, scan_marker, scan_nonce, Confidence, Finding, Severity};
use crate::detect::harness::{BodyEnd, Harness, HarnessError};
use crate::report::AttackSurface;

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

/// Whether the user declared a rule (`--invariants`) for this operation: the same method and path,
/// and the same server when the rule names one. A rule recovered from a description does not count.
#[cfg(feature = "proto")]
fn declared_for(surface: &AttackSurface, op: &crate::surface::RestOperation) -> bool {
    surface.declared_invariants.iter().any(|inv| {
        matches!(inv.source, crate::surface::InvariantSource::Declared)
            && inv.method.eq_ignore_ascii_case(&op.method)
            && inv.path == op.path
            && (inv.server.is_empty() || inv.server == op.server)
    })
}

/// What happened to the write of one field of one operation. The order is the order of what is
/// known: later is more.
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
enum OpState {
    /// No request left (denied, out of scope, unusable URL, budget spent, or not run).
    #[default]
    NotSent,
    /// A request went out and no answer was received.
    NoAnswer,
    /// A write was answered with a status outside 2xx: nothing was learned about the field.
    Rejected,
    /// A write was answered with 2xx, but the resource could not be read back (no address to
    /// read, or the read was not 2xx): whether the field persisted is unknown.
    AcceptedNotReadBack,
    /// A write was answered with 2xx and the readback was 2xx.
    Accepted,
}

#[derive(Default)]
struct Obs {
    has_surface: bool,
    probed: bool,
    /// Every operation the candidates came from, with what became of its writes. Only when all of
    /// them were accepted can the family say the endpoints took the fields and ignored them.
    ops: HashMap<(String, String), BTreeMap<String, OpState>>,
    /// Operations whose address still has an unfilled `{variable}`: no request can be built.
    unfilled: Vec<String>,
    firm: bool,
    degraded: bool,
    /// Operations (`METHOD url`) with a field write not made, by reason: the request limit (the
    /// shared budget or the reserved partition), the method rule, the address rule, the scan scope.
    /// A set, so an operation is counted once however many of its fields were refused.
    limit: std::collections::BTreeSet<String>,
    method: std::collections::BTreeSet<String>,
    address: std::collections::BTreeSet<String>,
    /// Operations (`METHOD url`) that get no write because the address moves money and no
    /// `--invariants` rule names the operation (security-v6-4): nothing was sent to them.
    money: std::collections::BTreeSet<String>,
    scope: std::collections::BTreeSet<String>,
    /// Per operation (`METHOD url`): the top-level fields its request schema lists, and whether the
    /// description marks each `readOnly`. Only the top level matters: the probe writes `{field: canary}`.
    listed: HashMap<(String, String), BTreeMap<String, bool>>,
    /// Operations whose schema was learned from the scripts of the site: no description lists
    /// their fields.
    learned: HashSet<(String, String)>,
    /// Operations that a description and the scripts of the site both say something of: a listed
    /// field may come from either.
    mixed: HashSet<(String, String)>,
    /// Operations whose body the scripts of the site were only partly read from.
    partly: HashSet<(String, String)>,
    /// Operations, as `METHOD url`, whose host no script names.
    assumed: std::collections::BTreeSet<String>,
}

/// Without the model of `discover`: a body of an operation that scripts call and no description
/// lists is taken for a learned one. Whether it was only partly read is not known.
#[cfg(not(feature = "discover"))]
fn learned_body(_: &AttackSurface, op: &crate::surface::RestOperation) -> Option<bool> {
    let described = op.provenance.iter().any(|tag| tag.starts_with("openapi-spec"));
    let called = op.provenance.iter().any(|tag| tag == "js-callsite");
    (called && !described && op.request_body_schema.is_some()).then_some(false)
}

/// The body that the model learned for `op`: whether it was only partly read.
#[cfg(feature = "discover")]
fn learned_body(surface: &AttackSurface, op: &crate::surface::RestOperation) -> Option<bool> {
    let origin = url::Url::parse(&op.server).ok()?.origin().ascii_serialization();
    let key = crate::evo::api_model::OpKey { origin, path: op.path.clone(), method: op.method.clone() };
    let learned = surface.evo.api.operations.get(&key)?;
    learned.body.as_ref().map(|_| learned.body_unread)
}

/// Mass-assignment detector.
pub struct MassAssignmentDetector {
    seen: Mutex<HashSet<String>>,
    budgets: OnceLock<FamilyBudgets>,
    obs: Mutex<Obs>,
}

impl MassAssignmentDetector {
    pub fn new() -> Self {
        Self {
            seen: Mutex::new(HashSet::new()),
            budgets: OnceLock::new(),
            obs: Mutex::new(Obs::default()),
        }
    }

    /// Record what became of the write of the field of `candidate` (the best state is kept).
    fn note_op(&self, candidate: &Candidate, state: OpState) {
        let mut obs = self.obs.lock();
        let fields = obs.ops.entry((candidate.method.clone(), candidate.url.clone())).or_default();
        let slot = fields.entry(field_of(candidate).unwrap_or_default()).or_default();
        *slot = (*slot).max(state);
    }

    fn spend(&self) -> bool {
        match self.budgets.get_or_init(FamilyBudgets::with_defaults).for_family("mass-assignment") {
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

    /// An accepted probe can raise the role of the scan's own account.
    fn may_change_account(&self) -> bool {
        true
    }

    /// One `Locus::JsonBody{base:"{}", path:[field]}` candidate per (mutating JSON REST op × protected
    /// field). Templated paths (unfilled `{…}`) are skipped (no concrete resource to write).
    fn candidates(&self, surface: &AttackSurface) -> Vec<Candidate> {
        let mut cands = Vec::new();
        #[cfg(feature = "proto")]
        let mut unfilled = Vec::new();
        #[cfg(feature = "proto")]
        let mut listed = HashMap::new();
        #[cfg(feature = "proto")]
        let mut money = std::collections::BTreeSet::new();
        #[cfg(feature = "proto")]
        let mut learned = HashSet::new();
        let mut mixed = HashSet::new();
        let mut partly = HashSet::new();
        let mut assumed = std::collections::BTreeSet::new();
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
            if op.provenance.iter().any(|tag| tag == "host-assumed") {
                assumed.insert(format!("{} {url}", op.method.to_uppercase()));
            }
            if url.contains('{') {
                // Unfilled variable — no concrete resource; counted and named as not sent.
                unfilled.push(format!("{} {url}", op.method.to_uppercase()));
                continue;
            }
            if let Some(schema) = &op.request_body_schema {
                let has = |tag: &str| op.provenance.iter().any(|p| p == tag);
                // an endpoint that a script only calls has the tag too: the fields are learned
                // only where the model holds a body
                if has("js-callsite")
                    && let Some(partly_read) = learned_body(surface, op)
                {
                    let described = has("openapi-spec") || has("openapi-spec-other-host");
                    let set = if described { &mut mixed } else { &mut learned };
                    set.insert((op.method.to_uppercase(), url.clone()));
                    if partly_read {
                        partly.insert((op.method.to_uppercase(), url.clone()));
                    }
                }
                listed.insert(
                    (op.method.to_uppercase(), url.clone()),
                    schema.properties.iter().map(|(name, f)| (name.clone(), f.read_only)).collect(),
                );
            }
            // A money-moving address (`/payment`, `/transfer`, ...) is written to only when the user
            // declared a rule for this operation with `--invariants`: declaring it is the consent
            // (the same rule as the bizlogic detectors). A rule from the description is not.
            if crate::destructive::is_money_moving(&op.server, &op.path) && !declared_for(surface, op) {
                money.insert(format!("{} {url}", op.method.to_uppercase()));
                continue;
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
        {
            let mut obs = self.obs.lock();
            obs.has_surface = !cands.is_empty();
            #[cfg(feature = "proto")]
            {
                obs.has_surface |= !money.is_empty();
                obs.money = money;
                obs.unfilled = unfilled;
                obs.listed = listed;
                obs.learned = learned;
                obs.mixed = mixed;
                obs.partly = partly;
                obs.assumed = assumed;
            }
            for c in &cands {
                obs.ops
                    .entry((c.method.clone(), c.url.clone()))
                    .or_default()
                    .entry(field_of(c).unwrap_or_default())
                    .or_default();
            }
        }
        // The reserved budget grows with the operations: one spend per candidate.
        let _ = self.budgets.set(FamilyBudgets::for_operations(cands.len()));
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
            // The method is part of the key: PUT and PATCH on one URL are separate operations.
            let dedup = format!("{}|{}|{field}", candidate.method, candidate.endpoint_template);
            let op_key = format!("{} {}", candidate.method, candidate.url);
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
                self.obs.lock().limit.insert(op_key.clone());
                return Ok(Vec::new());
            }

            // `e` and 7 characters: 8 in all, so a field with a length limit of 8 takes it.
            let canary = scan_marker("e", next_marker_counters(1), scan_nonce());

            // The extra-field write (method-gated: destructive ⇒ needs --allow-destructive).
            let write = match harness.inject(candidate, &canary).await {
                Ok(r) => r,
                Err(HarnessError::MethodDenied { .. }) => {
                    self.obs.lock().method.insert(op_key.clone());
                    return Ok(Vec::new());
                }
                Err(HarnessError::OutOfScope(_)) => {
                    self.obs.lock().scope.insert(op_key.clone());
                    return Ok(Vec::new());
                }
                Err(HarnessError::DestructiveUrl(_)) => {
                    self.obs.lock().address.insert(op_key.clone());
                    return Ok(Vec::new());
                }
                Err(HarnessError::BudgetExhausted) => {
                    self.obs.lock().limit.insert(op_key.clone());
                    return Ok(Vec::new());
                }
                Err(HarnessError::Request(e)) => {
                    // A URL that does not parse (relative) never left; any other failure did: the
                    // request went out and no answer came back.
                    if Url::parse(&candidate.url).is_ok() {
                        self.note_op(candidate, OpState::NoAnswer);
                    }
                    return Err(e);
                }
            };
            if !accepted(write.status) {
                self.note_op(candidate, OpState::Rejected);
                return Ok(Vec::new()); // rejected (e.g. missing required fields) — inconclusive
            }
            // A cut-off write answer is an empty body: it does not show an echo.
            let reflected = write.end == BodyEnd::Complete && write.body.contains(&canary);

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
            // `None`: the resource could not be read back (no address, a failed or non-2xx read).
            let read_back = if let Some(url) = &readback_url {
                match harness.observe(url).await {
                    // A cut-off readback body is empty: it would read as "the canary is not there".
                    // Persistence is unknown, the same as a readback that failed.
                    Ok(r) if accepted(r.status) && r.end == BodyEnd::Complete => Some(r.body.contains(&canary)),
                    _ => None,
                }
            } else {
                None
            };
            let persisted = read_back == Some(true);
            self.note_op(
                candidate,
                if read_back.is_some() { OpState::Accepted } else { OpState::AcceptedNotReadBack },
            );

            {
                let mut seen = self.seen.lock();
                if !seen.insert(dedup) {
                    return Ok(Vec::new());
                }
            }

            if persisted {
                // Does the request schema of this operation list the field? `Some(read_only)` if so.
                let key = (candidate.method.clone(), candidate.url.clone());
                let (documented, learned, mixed, partly) = {
                    let obs = self.obs.lock();
                    let field = obs.listed.get(&key).and_then(|f| f.get(&field).copied());
                    (field, obs.learned.contains(&key), obs.mixed.contains(&key), obs.partly.contains(&key))
                };
                let (severity, confidence, evidence) = match documented {
                    // the client of the site sends the field itself
                    Some(false) if learned => (
                        Severity::Medium,
                        Confidence::Tentative,
                        format!(
                            "mass-assignment: the field `{field}` set by the request PERSISTED (a readback returns the injected value), but the scripts of the site send this field themselves; it is a defect only if this user must not set it (CWE-915)."
                        ),
                    ),
                    Some(false) if mixed => (
                        Severity::Medium,
                        Confidence::Tentative,
                        format!(
                            "mass-assignment: the field `{field}` set by the request PERSISTED (a readback returns the injected value), but the description of the operation or the scripts of the site name the field; it is a defect only if this user must not set it (CWE-915)."
                        ),
                    ),
                    // listed and writable: many descriptions are generated from the data model and list
                    // `role` too, so this is a defect only if this user must not set the field
                    Some(false) => (
                        Severity::Medium,
                        Confidence::Tentative,
                        format!(
                            "mass-assignment: the field `{field}` set by the request PERSISTED (a readback returns the injected value), but the description of the operation lists the field; it is a defect only if this user must not set it (CWE-915)."
                        ),
                    ),
                    // listed as readOnly: the description itself forbids writing it
                    Some(true) => (
                        Severity::High,
                        Confidence::Firm,
                        format!(
                            "mass-assignment: the field `{field}` is listed as readOnly in the description, yet the request set it and it PERSISTED (a readback returns the injected value) — it is EFFECTIVE, not merely accepted (CWE-915)."
                        ),
                    ),
                    None => (
                        Severity::High,
                        Confidence::Firm,
                        format!(
                            "mass-assignment: the extra protected field `{field}` set by the request PERSISTED (a readback returns the injected canary) — it is EFFECTIVE, not merely accepted (CWE-915).{}",
                            if partly { " The body that the scripts of the site send was only partly read, so they may send this field." } else { "" }
                        ),
                    ),
                };
                let evidence = if self.obs.lock().assumed.contains(&op_key) {
                    format!("{evidence} The script does not name the host of this operation: it is assumed to be the website's.")
                } else {
                    evidence
                };
                // the readback witness holds whatever the grade of the finding
                self.obs.lock().firm = true;
                return Ok(vec![Finding {
                    kind: "mass-assignment".to_string(),
                    severity,
                    confidence,
                    cwe: Some(915),
                    endpoint: candidate.endpoint_template.clone(),
                    param: format!("json:{field}"),
                    payload: canary.clone(),
                    evidence,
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
        // An operation counts as tested only as far as its LEAST known field: one accepted write
        // does not make an operation whose other fields were rejected, unanswered or not sent tested.
        let state_of = |fields: &BTreeMap<String, OpState>| fields.values().copied().min().unwrap_or_default();
        let count = |want: OpState| obs.ops.values().filter(|f| state_of(f) == want).count();
        let (accepted_n, unread_n, rejected_n, no_answer_n, unsent_n) = (
            count(OpState::Accepted),
            count(OpState::AcceptedNotReadBack),
            count(OpState::Rejected),
            count(OpState::NoAnswer),
            count(OpState::NotSent),
        );
        // The refusal table: some written, some refused is Degraded; none written and all refused by
        // the method or address rule is PolicyBlocked; none written for another reason is Unassessed.
        let written = accepted_n + unread_n + rejected_n;
        let refused = obs.limit.len() + obs.method.len() + obs.address.len() + obs.money.len();
        let refusal = if refused == 0 {
            None
        } else if written > 0 {
            Some(CapabilityStatus::Degraded)
        } else if obs.limit.is_empty() && no_answer_n == 0 && obs.scope.is_empty() && obs.unfilled.is_empty() {
            Some(CapabilityStatus::PolicyBlocked)
        } else {
            Some(CapabilityStatus::Unassessed)
        };
        let mut refused_text = Vec::new();
        if !obs.limit.is_empty() {
            refused_text.push(format!("{} operation(s) not tested in full: the request limit was reached (raise --injection-budget, 0 = unlimited)", obs.limit.len()));
        }
        if !obs.method.is_empty() {
            refused_text.push(format!("{} operation(s) not tested in full: the method changes state and --allow-destructive is not set", obs.method.len()));
        }
        if !obs.address.is_empty() {
            refused_text.push(format!("{} operation(s) not tested in full: the address holds a blocked word", obs.address.len()));
        }
        if !obs.money.is_empty() {
            refused_text.push(format!("{} operation(s) not tested in full: the address is money-moving and no --invariants rule names the operation", obs.money.len()));
        }
        if !obs.scope.is_empty() {
            refused_text.push(format!("{} operation(s) not tested in full: the address is outside the scan scope", obs.scope.len()));
        }
        let refused_text = refused_text.join("; ");
        let all_accepted = !obs.ops.is_empty() && accepted_n == obs.ops.len() && obs.unfilled.is_empty();
        // The fields whose write was not accepted, per operation (at most three operations named).
        let mut untested: Vec<String> = obs
            .ops
            .iter()
            .filter(|(_, f)| state_of(f) != OpState::Accepted)
            .map(|((method, url), f)| {
                let names: Vec<&str> = f
                    .iter()
                    .filter(|(_, st)| **st != OpState::Accepted)
                    .map(|(name, _)| name.as_str())
                    .collect();
                format!("{method} {url}: {}", names.join(", "))
            })
            .collect();
        untested.sort();
        let more = untested.len().saturating_sub(3);
        untested.truncate(3);
        let mut tally = format!(
            "fully answered {} of {} operations: {accepted_n} accepted and read back, {unread_n} accepted but not read back, {rejected_n} rejected; no answer was received for {no_answer_n}; {unsent_n} not sent",
            accepted_n + unread_n + rejected_n,
            obs.ops.len(),
        );
        if !obs.unfilled.is_empty() {
            let mut names = obs.unfilled.clone();
            names.sort();
            let more = names.len().saturating_sub(3);
            names.truncate(3);
            tally.push_str(&format!(
                "; {} operation(s) not sent, the address has an unfilled variable: {}",
                obs.unfilled.len(),
                names.join("; ")
            ));
            if more > 0 {
                tally.push_str(&format!("; and {more} more"));
            }
        }
        if !untested.is_empty() {
            tally.push_str(&format!("; fields not accepted or not read back: {}", untested.join("; ")));
            if more > 0 {
                tally.push_str(&format!("; and {more} more operations"));
            }
        }
        let (status, note) = if !obs.has_surface && obs.unfilled.is_empty() {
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
        } else if let Some(status) = refusal {
            (status, "not every field write could be made".to_string())
        } else if !all_accepted {
            (CapabilityStatus::Unassessed, tally.clone())
        } else {
            (
                CapabilityStatus::NotObserved,
                "injected extra protected fields; the endpoint accepted them, and they were not visible when read back".to_string(),
            )
        };
        // Whatever the status, say what was not tested when not every operation took a write.
        let note = if all_accepted || matches!(status, CapabilityStatus::Unassessed | CapabilityStatus::Unavailable) {
            note
        } else {
            format!("{note} ({tally})")
        };
        // The refused field writes, by reason, whatever the status (a finding keeps its status).
        let note = if refused_text.is_empty() || note.contains(&refused_text) {
            note
        } else {
            format!("{note}; {refused_text}")
        };
        let note = if obs.assumed.is_empty() {
            note
        } else {
            let names: Vec<&str> = obs.assumed.iter().take(3).map(String::as_str).collect();
            let more = obs.assumed.len().saturating_sub(3);
            let more = if more > 0 { format!("; and {more} more") } else { String::new() };
            format!("{note}; the script does not name the host of {} operation(s): {}{more}", obs.assumed.len(), names.join("; "))
        };
        vec![FamilyCoverage::new("mass-assignment", status, note)]
    }
}

#[cfg(all(test, not(feature = "discover")))]
mod without_the_model {
    use super::learned_body;
    use crate::report::AttackSurface;

    /// A report that a `discover` build saved: the body of an operation that only scripts call was
    /// learned from them.
    #[test]
    fn a_body_that_no_description_lists_is_a_learned_one() {
        let op = |tags: &[&str]| -> crate::surface::RestOperation {
            serde_json::from_value(serde_json::json!({
                "method": "POST", "path": "/u", "server": "http://h.test", "params": [], "has_request_body": true,
                "request_body_media_types": [], "security": [], "reachable": false, "mutating": true,
                "provenance": tags, "request_body_schema": {"field_type": "object", "required": false, "min": null,
                    "max": null, "exclusive_min": null, "exclusive_max": null, "min_length": null, "max_length": null,
                    "pattern": null, "enum_values": [], "read_only": false, "write_only": false, "properties": {}, "items": null},
            }))
            .unwrap()
        };
        let surface: AttackSurface = serde_json::from_value(serde_json::json!({
            "seed": "http://h.test/", "stopped_reason": "completed",
            "pages": [], "forms": [], "endpoints": [], "discovered_endpoints": []
        }))
        .unwrap();
        assert!(learned_body(&surface, &op(&["js-callsite"])).is_some());
        assert!(learned_body(&surface, &op(&["js-callsite", "openapi-spec"])).is_none());
    }
}
