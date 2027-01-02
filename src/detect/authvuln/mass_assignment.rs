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
//! create). The classic mass-assignment FP is "the field was echoed": that is no finding, only a
//! `Degraded` coverage row. A readback showing the attacker-set field **persisted** is the enforcement
//! witness ([RT:sev]: no High without a real witness). A unique canary means an ignoring endpoint
//! never matches. A field is boolean when the schema types it so, and `isAdmin`/`is_admin`/`admin`
//! are sent as `true` whatever type the schema gives (D-bool-by-name). The control of a boolean probe
//! is a fresh readback of the resource of the **baseline** write, made right before the probe's own
//! write. With no control the `true` write is not sent; when the control already holds `true` the
//! probe is undecided; neither is a "not persisted" claim. A name-only boolean that the server
//! refuses with a 4xx gets one fallback with a text canary.
//!
//! ## Fields that only answers show
//! A top-level name that answers about the resource show and the request body does not hold
//! (`RestOperation::answer_fields`) is probed like a protected name, after them, with the same
//! witness. Names and types only: no value comes from an answer. Which names are left alone:
//! [`may_probe_answer_field`], and a name with a blocked word.
//!
//! ## The body, the baseline, and uniqueness
//! The body is the [skeleton](crate::detect::skeleton) of the operation's schema plus the probed
//! field. Each operation gets one **baseline** write with the skeleton alone before its probes; when
//! the server refuses it (4xx), the operation is reported as not tested and no probe is sent. The
//! baselines of all operations come first, then one field after the other over all operations, so a
//! request limit reaches every operation once before any gets a second request. DELETE is never sent.
//! Every write builds its own body (D-skeleton-unique): the skeleton's default texts, email
//! addresses, uuids and most described text examples carry a marker unique to that write. Enum
//! values are sent as given; so are examples with a pattern or another format, with a number appended
//! when another field of the body has the same text.
//! The skeleton leaves out, unless the schema requires them, the fields that could change the account
//! the scan is signed in with (credentials, account state, roles and rights) and the other protected
//! fields. A required role or right field never gets a strong value; when the description allows no
//! other, the operation gets no write. On an address of a password, second factor or email operation
//! ([`is_account_address`]), and for a PUT or PATCH that requires a credential or email field, no
//! skeleton and no baseline is sent: each write holds the probed field alone.
//! A POST that creates a new resource ([`is_create`]) is different: its body holds the credential,
//! state and boolean fields too, with generated values, so that a sign-up succeeds and is probed.
//!
//! The write is intrinsically destructive ⇒ **method-gated** (gate 2): without `--allow-destructive`
//! the probe is denied neutrally and the family reports `PolicyBlocked` (never a false clean).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};

use parking_lot::Mutex;
use url::Url;

use super::budget::FamilyBudgets;
use super::coverage::FamilyCoverage;
use crate::capability::CapabilityStatus;
use crate::destructive::has_blocked_word;
use crate::detect::Detector;
use crate::detect::candidate::{Candidate, Locus};
use crate::detect::findings::{next_marker_counters, scan_marker, scan_nonce, Confidence, Finding, Severity};
use crate::detect::harness::{BodyEnd, Harness, HarnessError, HarnessResult, SEND_BASE};
use crate::detect::skeleton::{
    PROTECTED_FIELDS, Skeleton, body_skeleton, create_skeleton, created_id, is_account_address, is_create, is_privilege,
    learned_body, may_probe_answer_field, plain,
};
use crate::report::AttackSurface;
use crate::surface::BodyFieldSchema;

/// Protected names that are sent as JSON `true` even when the schema gives the field no type
/// (D-bool-by-name, amendment-2a-1.md): the classic unlisted admin-flag case.
const BOOLEAN_BY_NAME: &[&str] = &["isAdmin", "is_admin", "admin"];

/// The protected names of the privilege/role family that are not [`BOOLEAN_BY_NAME`]: only these
/// get the strong-value retry of amendment-2a-7.md (`role`, today).
fn privilege_string_fields() -> impl Iterator<Item = &'static str> {
    PROTECTED_FIELDS.iter().copied().filter(|f| is_privilege(f) && !BOOLEAN_BY_NAME.contains(f))
}

/// A real value a server might validate this privilege/role-family field to, built in (no
/// description gave one), by field name: `role` -> a stronger role; `*plan*`/`*tier*`/`*membership*`
/// -> a paid tier (amendment-2a-7.md).
fn built_in_strong_values(field: &str) -> &'static [&'static str] {
    let name = plain(field);
    if name.contains("role") {
        return &["admin", "administrator", "superadmin"];
    }
    if ["plan", "tier", "membership"].iter().any(|w| name.contains(w)) {
        return &["premium", "deluxe", "pro"];
    }
    &[]
}

/// The strong values to try for `field`, in order, excluding `current` (the value the baseline or
/// control already holds, if known): the field's own `enum`, else [`built_in_strong_values`].
fn strong_values(field_schema: Option<&BodyFieldSchema>, field: &str, current: Option<&str>) -> Vec<String> {
    let from_enum: Vec<String> = field_schema.map(|s| s.enum_values.clone()).unwrap_or_default();
    let values = if from_enum.is_empty() { built_in_strong_values(field).iter().map(|s| s.to_string()).collect() } else { from_enum };
    values.into_iter().filter(|v| Some(v.as_str()) != current).collect()
}

fn accepted(status: u16) -> bool {
    (200..300).contains(&status)
}

/// What the baseline write of an operation gave.
#[derive(Clone)]
enum Baseline {
    /// Not sent yet.
    Pending,
    /// A gate or a limit refused it: no probe is sent either.
    Unsent,
    /// It left and no answer came back.
    Unanswered,
    /// None is sent ([`Flags::bare`]); `resource` reads the probes back.
    NotNeeded { resource: Option<String> },
    /// It was answered. `resource` is the address that reads it back (`None`: no readable resource).
    /// The answer itself is not kept.
    Answered { status: u16, resource: Option<String> },
}

impl Baseline {
    /// The status with which the server refused the body.
    fn refused(&self) -> Option<u16> {
        match self {
            Baseline::Answered { status, .. } if (400..500).contains(status) => Some(*status),
            _ => None,
        }
    }
}

/// See [`Target::flags`].
#[derive(Clone, Default)]
struct Flags {
    /// The skeleton is incomplete.
    incomplete: bool,
    /// The fields that the account rule left out.
    left_out: Vec<String>,
    /// Each write holds the probed field alone: a password or email address, or a PUT or PATCH that
    /// requires a credential (security-4-2).
    bare: bool,
    /// Required role and right fields for which only a strong value is allowed: nothing is sent.
    refused: Vec<String>,
    /// Required ids and references that only a guess could fill: nothing is sent.
    guessed: Vec<String>,
}

/// One operation that gets writes.
#[derive(Clone)]
struct Target {
    schema: Option<Arc<BodyFieldSchema>>,
    /// The scripts of the site send fields that could not be read.
    body_unread: bool,
    /// The names that only answers about the resource show, with their types: each is probed after
    /// the protected names (see [`answer_only`]).
    answer_only: BTreeMap<String, String>,
    /// What the skeleton of a write says of the operation: computed once, with a marker as long as
    /// that of a write, and cached, since `family_coverage` has no harness to compute it with.
    flags: Option<Flags>,
    baseline: Baseline,
}

impl Default for Target {
    fn default() -> Self {
        Self { schema: None, body_unread: false, answer_only: BTreeMap::new(), flags: None, baseline: Baseline::Pending }
    }
}

/// The skeleton of one write of `candidate`: a create gets what it takes to succeed, any other write
/// keeps clear of the account of the scan.
fn write_skeleton(
    candidate: &Candidate,
    schema: Option<&BodyFieldSchema>,
    body_unread: bool,
    blocked: &[String],
    marker: &str,
) -> Skeleton {
    if is_create(&candidate.method, &candidate.url) {
        create_skeleton(schema, body_unread, blocked, marker)
    } else {
        body_skeleton(schema, body_unread, blocked, true, Some(marker))
    }
}

/// The address that reads back what a write to `candidate` answered with `write` made: the
/// `Location` of a POST create, else (a create whose response carries the new id: amendment-2a-6.md
/// point 3) the collection address plus `/` plus that id, else the written resource itself.
fn resource_of(candidate: &Candidate, write: &HarnessResult) -> Option<String> {
    if candidate.method != "POST" {
        return Some(candidate.url.clone());
    }
    if let Some((_, location)) = write.headers.iter().find(|(k, _)| k == "location") {
        return Url::parse(&candidate.url).ok()?.join(location).ok().map(|u| u.to_string());
    }
    if is_create(&candidate.method, &candidate.url) && write.end == BodyEnd::Complete {
        let id = created_id(&write.body)?;
        return Some(format!("{}/{id}", candidate.url.trim_end_matches('/')));
    }
    None
}

/// A value unique to this write, for the skeleton's own text/email/uuid values (D-skeleton-unique).
fn unique_marker() -> String {
    scan_marker("evo", next_marker_counters(1), scan_nonce())
}

/// Whether a leaf answers "true" for a flag, whatever JSON type the server chose for it: the JSON
/// boolean `true`, the number `1`, or the text `"1"`/`"true"`/`"yes"`/`"on"` (case-insensitive) — a server without a
/// schema type often stores a flag in a tinyint column and answers `1` (code-review-2-2), and a false
/// clean there is a classic mass-assignment miss, not an honest "not persisted".
fn truthy(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Bool(b) => *b,
        serde_json::Value::Number(n) => n.as_u64() == Some(1) || n.as_i64() == Some(1) || n.as_f64() == Some(1.0),
        serde_json::Value::String(s) => ["true", "1", "yes", "on"].iter().any(|word| s.eq_ignore_ascii_case(word)),
        _ => false,
    }
}

/// Is a member named `field` of any object in `value` truthy (see [`truthy`])?
fn holds_true(value: &serde_json::Value, field: &str) -> bool {
    match value {
        serde_json::Value::Array(items) => items.iter().any(|item| holds_true(item, field)),
        serde_json::Value::Object(object) => {
            object.iter().any(|(name, item)| (name == field && truthy(item)) || holds_true(item, field))
        }
        _ => false,
    }
}

/// The first 3 of `names`, and how many more there are.
fn first_three<'a>(names: impl ExactSizeIterator<Item = &'a str>) -> String {
    let more = names.len().saturating_sub(3);
    let shown: Vec<&str> = names.take(3).collect();
    let more = if more > 0 { format!("; and {more} more") } else { String::new() };
    format!("{}{more}", shown.join("; "))
}

/// What the coverage note says of fields that a write answer repeated.
fn echo_note(echoed: &std::collections::BTreeSet<String>) -> String {
    format!(
        "a protected field was echoed, and no readback showed that it persisted (no finding): echoed by {}",
        first_three(echoed.iter().map(String::as_str))
    )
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

/// The names that answers about the resource of `op` show and the body of its request does not
/// hold, without the [`PROTECTED_FIELDS`] (probed anyway) and those that the safety rules keep a
/// write to `url` off ([`may_probe_answer_field`]).
#[cfg(feature = "proto")]
fn answer_only(op: &crate::surface::RestOperation, url: &str) -> BTreeMap<String, String> {
    let create = is_create(&op.method, url);
    let listed = |name: &str| op.request_body_schema.as_ref().is_some_and(|s| s.properties.contains_key(name));
    op.answer_fields
        .iter()
        .filter(|(name, _)| !PROTECTED_FIELDS.contains(&name.as_str()) && !listed(name))
        .filter(|(name, ty)| may_probe_answer_field(name, ty, create))
        .map(|(name, ty)| (name.clone(), ty.clone()))
        .collect()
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
    /// A boolean probe that was not written: there was no control. It is no write of the operation.
    NoControl,
    /// A boolean probe that decides nothing: the control already held the value. Never a "not persisted" claim (code-review-2-1).
    Undecided,
    /// A write was answered with 2xx and the readback was 2xx, and (for a boolean probe) the control
    /// could tell the difference.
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
    /// DELETE operations with a JSON body: EvoCrawl sends no DELETE.
    delete: std::collections::BTreeSet<String>,
    /// `METHOD url: field` of each field that a write answer repeated and no readback showed.
    echoed: std::collections::BTreeSet<String>,
    /// `METHOD url: field` of each boolean probe not sent for want of a control readback.
    no_control: std::collections::BTreeSet<String>,
    /// What the evidence of a finding says for an answer field name that holds a reported value:
    /// the report keeps the evidence of a detector as it is, so the name is withheld here.
    withheld: HashMap<String, String>,
    /// `METHOD url: field` of each answered write of a field that only answers show.
    from_answers: std::collections::BTreeSet<String>,
    /// Operations (`METHOD url`) that got a write of the probed field alone ([`Flags::bare`]).
    bare: std::collections::BTreeSet<String>,
    /// `METHOD url: field` of each required role or right field that stopped an operation.
    rights: std::collections::BTreeSet<String>,
    /// Operations (`METHOD url`) that got no write for such a field.
    rights_ops: std::collections::BTreeSet<String>,
    /// `METHOD url: field` of each required id or reference without a described value.
    guessed: std::collections::BTreeSet<String>,
    /// Operations (`METHOD url`) that got no write for such a field.
    guessed_ops: std::collections::BTreeSet<String>,
    /// `METHOD url: field` of each boolean probe whose control already held the value we would
    /// send: the write and its readback both succeeded, but nothing tells whether our write changed
    /// anything, so no "not persisted" claim is made for it (code-review-2-1).
    undecided: std::collections::BTreeSet<String>,
    scope: std::collections::BTreeSet<String>,
    /// `field=value on address` of each strong privilege value a write set and a readback confirmed
    /// (amendment-2a-7.md): named so the operator knows exactly what to revert.
    strong_set: std::collections::BTreeSet<String>,
    /// Per operation (`METHOD url`): the top-level fields its request schema lists, and whether the
    /// description marks each `readOnly`. Only the top level matters: the probe body is the skeleton
    /// of the operation's schema plus `{field: canary}`, after one baseline write with the skeleton
    /// alone.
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

/// Mass-assignment detector.
pub struct MassAssignmentDetector {
    seen: Mutex<HashSet<String>>,
    budgets: OnceLock<FamilyBudgets>,
    /// Per operation (method and address).
    targets: Mutex<HashMap<(String, String), Target>>,
    obs: Mutex<Obs>,
}

impl MassAssignmentDetector {
    pub fn new() -> Self {
        Self {
            seen: Mutex::new(HashSet::new()),
            budgets: OnceLock::new(),
            targets: Mutex::new(HashMap::new()),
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

    /// The schema and the baseline of the operation of `candidate`.
    fn target(&self, candidate: &Candidate) -> (Option<Arc<BodyFieldSchema>>, Baseline) {
        let targets = self.targets.lock();
        let target = targets.get(&(candidate.method.clone(), candidate.url.clone()));
        (target.and_then(|t| t.schema.clone()), target.map(|t| t.baseline.clone()).unwrap_or(Baseline::Unsent))
    }

    /// The type of `field` when only answers show it for the operation of `candidate`.
    fn answer_type(&self, candidate: &Candidate, field: &str) -> Option<String> {
        let targets = self.targets.lock();
        targets.get(&(candidate.method.clone(), candidate.url.clone()))?.answer_only.get(field).cloned()
    }

    /// Cache whether the skeleton of the operation of `candidate` is incomplete and which fields the
    /// account rule left out of it. An operation not seen by `candidates` is entered here.
    fn note_skeleton(&self, candidate: &Candidate, harness: &Harness) {
        let mut targets = self.targets.lock();
        let target = targets.entry((candidate.method.clone(), candidate.url.clone())).or_default();
        if target.flags.is_none() {
            let marker = unique_marker();
            let blocked = &harness.config.destructive_blocklist;
            let skeleton = write_skeleton(candidate, target.schema.as_deref(), target.body_unread, blocked, &marker);
            let put = matches!(candidate.method.as_str(), "PUT" | "PATCH");
            let bare = is_account_address(&candidate.url) || (put && skeleton.requires_credential);
            target.flags = Some(if bare {
                Flags { bare, ..Flags::default() }
            } else {
                Flags {
                    incomplete: skeleton.is_incomplete(),
                    left_out: skeleton.credential_left_out,
                    bare,
                    refused: skeleton.refused,
                    guessed: skeleton.guessed,
                }
            });
        }
    }

    /// The body of one write of the operation of `candidate`: a fresh skeleton (its values unique to
    /// this write — D-skeleton-unique), or an empty object for a [`Flags::bare`] operation, plus
    /// `overrides`.
    /// The probed field is set on top, so it is there whatever the skeleton left out.
    fn body(&self, candidate: &Candidate, harness: &Harness, overrides: &str) -> String {
        if matches!(self.target(candidate).1, Baseline::NotNeeded { .. }) {
            return overrides.to_string();
        }
        let (schema, body_unread) = {
            let targets = self.targets.lock();
            let target = targets.get(&(candidate.method.clone(), candidate.url.clone()));
            (target.and_then(|t| t.schema.clone()), target.is_some_and(|t| t.body_unread))
        };
        let blocked = &harness.config.destructive_blocklist;
        let marker = unique_marker();
        write_skeleton(candidate, schema.as_deref(), body_unread, blocked, &marker).with(overrides)
    }

    fn set_baseline(&self, candidate: &Candidate, baseline: Baseline) {
        let key = (candidate.method.clone(), candidate.url.clone());
        self.targets.lock().entry(key).or_default().baseline = baseline;
    }

    /// Count a request of the operation of `candidate` that a gate or a limit refused.
    fn note_refusal(&self, candidate: &Candidate, error: &HarnessError) {
        let op = format!("{} {}", candidate.method, candidate.url);
        let mut obs = self.obs.lock();
        match error {
            HarnessError::MethodDenied { .. } => obs.method.insert(op),
            HarnessError::OutOfScope(_) => obs.scope.insert(op),
            HarnessError::DestructiveUrl(_) => obs.address.insert(op),
            HarnessError::BudgetExhausted => obs.limit.insert(op),
            HarnessError::Request(_) => false,
        };
    }

    /// Send the baseline write of the operation of `candidate`, once: the skeleton alone.
    async fn send_baseline(&self, candidate: &Candidate, harness: &Harness) -> anyhow::Result<()> {
        // cached for `family_coverage`, which has no harness to compute it with; it also enters the
        // operation of a candidate that `candidates` did not give
        self.note_skeleton(candidate, harness);
        if !matches!(self.target(candidate).1, Baseline::Pending) {
            return Ok(());
        }
        let flags = {
            let targets = self.targets.lock();
            targets.get(&(candidate.method.clone(), candidate.url.clone())).and_then(|t| t.flags.clone()).unwrap_or_default()
        };
        if !flags.guessed.is_empty() {
            let op = format!("{} {}", candidate.method, candidate.url);
            let mut obs = self.obs.lock();
            obs.guessed.extend(flags.guessed.iter().map(|field| format!("{op}: {field}")));
            obs.guessed_ops.insert(op);
            drop(obs);
            self.set_baseline(candidate, Baseline::Unsent);
            return Ok(());
        }
        if !flags.refused.is_empty() {
            let op = format!("{} {}", candidate.method, candidate.url);
            let mut obs = self.obs.lock();
            obs.rights.extend(flags.refused.iter().map(|field| format!("{op}: {field}")));
            obs.rights_ops.insert(op);
            drop(obs);
            self.set_baseline(candidate, Baseline::Unsent);
            return Ok(());
        }
        if flags.bare {
            let resource = (candidate.method != "POST").then(|| candidate.url.clone());
            self.set_baseline(candidate, Baseline::NotNeeded { resource });
            return Ok(());
        }
        self.obs.lock().probed = true;
        if !self.spend() {
            self.note_refusal(candidate, &HarnessError::BudgetExhausted);
            self.set_baseline(candidate, Baseline::Unsent);
            return Ok(());
        }
        let mut write = candidate.clone();
        write.locus = Locus::JsonBody { base: self.body(candidate, harness, "{}"), path: Vec::new() };
        match harness.inject(&write, SEND_BASE).await {
            Ok(answer) => {
                let resource = accepted(answer.status).then(|| resource_of(candidate, &answer)).flatten();
                self.set_baseline(candidate, Baseline::Answered { status: answer.status, resource });
                Ok(())
            }
            Err(HarnessError::Request(e)) => {
                self.set_baseline(candidate, Baseline::Unanswered);
                Err(e)
            }
            Err(refused) => {
                self.note_refusal(candidate, &refused);
                self.set_baseline(candidate, Baseline::Unsent);
                Ok(())
            }
        }
    }

    /// Whether reading the resource BACK RIGHT NOW shows `field` as `true`: the control
    /// for a boolean-field probe, read fresh immediately before that probe's own write (never
    /// cached — since nothing else runs between this read and our own write, in this detector's
    /// purely sequential execution, a cached value could otherwise be stale by the time a LATER
    /// field's or a LATER operation's probe reuses it, misreporting that probe's own effect as
    /// "already there" on a resource more than one operation shares). `None`: the baseline was not
    /// answered, has no readable resource, or this read failed.
    async fn control(&self, candidate: &Candidate, harness: &Harness, field: &str) -> Option<bool> {
        let (_, baseline) = self.target(candidate);
        let (Baseline::Answered { resource: Some(url), .. } | Baseline::NotNeeded { resource: Some(url) }) = baseline else {
            return None;
        };
        match harness.observe(&url).await {
            Ok(r) if accepted(r.status) && r.end == BodyEnd::Complete => serde_json::from_str(&r.body)
                .ok()
                .map(|now| holds_true(&now, field)),
            Err(refused) => {
                self.note_refusal(candidate, &refused);
                None
            }
            _ => None,
        }
    }

    /// The string value of `field` AT ITS OWN RESOURCE (never a nested or unrelated object:
    /// security-7-1b), read fresh from the baseline resource of `candidate`. `None` whenever the
    /// value could not be POSITIVELY confirmed — no resource, a failed or non-2xx read, a cut-off
    /// body, a parse failure, or the field simply not there — never treated as "the field is absent,
    /// so any value differs": a caller that cannot tell "absent" from "unreadable" must not claim the
    /// control showed a different value (amendment-2a-8.md point 2).
    async fn control_text(&self, candidate: &Candidate, harness: &Harness, field: &str) -> Option<String> {
        let (_, baseline) = self.target(candidate);
        let (Baseline::Answered { resource: Some(url), .. } | Baseline::NotNeeded { resource: Some(url) }) = baseline else {
            return None;
        };
        match harness.observe(&url).await {
            Ok(r) if accepted(r.status) && r.end == BodyEnd::Complete => {
                let now: serde_json::Value = serde_json::from_str(&r.body).ok()?;
                field_at_resource(&now, field, None)
            }
            Err(refused) => {
                self.note_refusal(candidate, &refused);
                None
            }
            _ => None,
        }
    }
}

/// The text value of `field` at `now`'s OWN top level — the one resource that was read, never a
/// nested, sibling or unrelated object (security-7-1a: a value that only appears somewhere else in
/// the tree, e.g. an owner/org object or an `included[]` list, is NOT this resource's value).
///
/// A server that envelopes the resource under `data` is still read: if `id` is `None` the envelope
/// is trusted (the caller already addressed exactly this one resource by its own URL); if `id` is
/// `Some`, the envelope's own `id`/`_id`/`uuid` must match it first (mirrors `created_id`'s own
/// id search, so a `data` that is some OTHER record is never mistaken for the one written).
fn field_at_resource(now: &serde_json::Value, field: &str, id: Option<&str>) -> Option<String> {
    let top = now.as_object()?;
    if let Some(value) = top.get(field).and_then(|v| v.as_str()) {
        return Some(value.to_string());
    }
    let data = top.get("data")?.as_object()?;
    if let Some(want) = id {
        let matches = ["id", "_id", "uuid"].iter().any(|key| {
            data.get(*key).is_some_and(|found| {
                found.as_str() == Some(want) || found.as_u64().map(|n| n.to_string()) == Some(want.to_string())
            })
        });
        if !matches {
            return None;
        }
    }
    data.get(field).and_then(|v| v.as_str()).map(str::to_string)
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

    /// One no-field (`path: []`) baseline candidate per mutating JSON REST operation, then one
    /// `Locus::JsonBody{path:[field]}` candidate per (operation × protected field), ordered so every
    /// operation's baseline runs before any operation's first field and every operation gets one
    /// field before any gets a second (the actual body is built per write in `run`, not here — see
    /// `body`). The fields that only answers show follow in the same order. DELETE and templated paths
    /// (unfilled `{…}`) are skipped.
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
        let mut delete = std::collections::BTreeSet::new();
        // the operations that get writes, in the order of the surface
        let mut operations: Vec<(String, String)> = Vec::new();
        let mut targets: HashMap<(String, String), Target> = HashMap::new();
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
            if op.method.eq_ignore_ascii_case("DELETE") {
                delete.insert(format!("DELETE {url}"));
                continue;
            }
            // A money-moving address (`/payment`, `/transfer`, ...) is written to only when the user
            // declared a rule for this operation with `--invariants`: declaring it is the consent
            // (the same rule as the bizlogic detectors). A rule from the description is not.
            if crate::destructive::is_money_moving(&op.server, &op.path) && !declared_for(surface, op) {
                money.insert(format!("{} {url}", op.method.to_uppercase()));
                continue;
            }
            let key = (op.method.to_uppercase(), url.clone());
            let is_new = !targets.contains_key(&key);
            if is_new {
                operations.push(key.clone());
            }
            targets.entry(key.clone()).or_insert_with(|| {
                let body_unread = partly.contains(&(op.method.to_uppercase(), url.clone()));
                let schema = op.request_body_schema.clone().map(Arc::new);
                Target { schema, body_unread, answer_only: answer_only(op, &url), ..Target::default() }
            });
        }
        let _ = surface;
        // every baseline first, then one field after the other over all operations
        let fields = std::iter::once(None).chain(PROTECTED_FIELDS.iter().map(Some));
        for field in fields {
            for (method, url) in &operations {
                cands.push(Candidate {
                    method: method.clone(),
                    url: url.clone(),
                    locus: Locus::JsonBody {
                        base: "{}".to_string(),
                        path: field.map(|f| (*f).to_string()).into_iter().collect(),
                    },
                    endpoint_template: url.clone(),
                });
            }
        }
        // then the fields that only answers show, one per operation at a time
        let extra: Vec<Vec<&String>> =
            operations.iter().map(|key| targets.get(key).map(|t| t.answer_only.keys().collect()).unwrap_or_default()).collect();
        for round in 0..extra.iter().map(Vec::len).max().unwrap_or(0) {
            for ((method, url), fields) in operations.iter().zip(&extra) {
                if let Some(field) = fields.get(round) {
                    cands.push(Candidate {
                        method: method.clone(),
                        url: url.clone(),
                        locus: Locus::JsonBody { base: "{}".to_string(), path: vec![(*field).clone()] },
                        endpoint_template: url.clone(),
                    });
                }
            }
        }
        #[cfg(feature = "secretscan")]
        {
            let secrets = crate::secretscan::Secrets::new(&surface.secret_findings, surface.secret_coverage.is_partial());
            let withheld = targets.values().flat_map(|t| t.answer_only.keys()).filter_map(|name| {
                let mut shown = name.clone();
                secrets.redact_text(&mut shown);
                (shown != *name).then(|| (name.clone(), shown))
            });
            self.obs.lock().withheld = withheld.collect();
        }
        // each right that only answers show may take a strong-value retry, unless it is a flag
        let answer_rights: usize = operations
            .iter()
            .filter_map(|key| targets.get(key))
            .map(|t| t.answer_only.iter().filter(|(name, ty)| is_privilege(name) && *ty != "boolean").count())
            .sum();
        *self.targets.lock() = targets;
        {
            let mut obs = self.obs.lock();
            obs.has_surface = !cands.is_empty();
            #[cfg(feature = "proto")]
            {
                obs.has_surface |= !money.is_empty() || !delete.is_empty();
                obs.money = money;
                obs.delete = delete;
                obs.unfilled = unfilled;
                obs.listed = listed;
                obs.learned = learned;
                obs.mixed = mixed;
                obs.partly = partly;
                obs.assumed = assumed;
            }
            for c in &cands {
                if let Some(field) = field_of(c) {
                    obs.ops.entry((c.method.clone(), c.url.clone())).or_default().entry(field).or_default();
                }
            }
        }
        // The reserved budget grows with the operations: one spend per candidate.
        // Reserve the baselines and probes (`cands.len()`) PLUS room for the name-only boolean
        // fallback (up to one extra text-canary write per operation per name-only boolean field):
        // without it the fallback spends a later candidate's own unit and that candidate is wrongly
        // blamed on "raise --injection-budget" (code-review-2-3). PLUS room for one strong-value
        // retry per operation per privilege/role-family field (amendment-2a-7.md), those that only
        // answers show included.
        let privilege_fields = privilege_string_fields().count();
        let reserve = cands.len() + BOOLEAN_BY_NAME.len() * operations.len() + privilege_fields * operations.len() + answer_rights;
        let _ = self.budgets.set(FamilyBudgets::for_operations(reserve));
        cands
    }

    fn run<'a>(
        &'a self,
        candidate: &'a Candidate,
        harness: &'a Harness,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<Vec<Finding>>> + Send + 'a>> {
        Box::pin(async move {
            let Some(field) = field_of(candidate) else {
                self.send_baseline(candidate, harness).await?;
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
            // `candidates` orders every operation's baseline before any operation's first field; a
            // candidate given on its own (not through `candidates`) still gets one here.
            // A failed baseline is not this probe's failure.
            let _ = self.send_baseline(candidate, harness).await;
            // A body leaves out a field with a blocked word; a name that only answers show is no
            // fixed one, so it is asked here.
            if self.answer_type(candidate, &field).is_some() && has_blocked_word(&field, &harness.config.destructive_blocklist) {
                return Ok(Vec::new());
            }
            let (schema, baseline) = self.target(candidate);
            if baseline.refused().is_some() {
                // the server refused the write of this operation: nothing is learned of the field
                self.note_op(candidate, OpState::Rejected);
                return Ok(Vec::new());
            }
            if matches!(baseline, Baseline::Unsent) {
                return Ok(Vec::new());
            }
            {
                self.obs.lock().probed = true;
            }
            if !self.spend() {
                self.obs.lock().limit.insert(op_key.clone());
                return Ok(Vec::new());
            }

            // Boolean typing comes from the schema, or (absent one) from the field's name
            // (D-bool-by-name): `schema_bool` tracks which, since only the name-only case gets a
            // text-canary fallback when the server refuses `true`.
            // an answer that showed the field as a boolean types it like a schema does
            let schema_bool = schema.as_ref().and_then(|s| s.properties.get(&field)).is_some_and(|f| f.field_type == "boolean")
                || self.answer_type(candidate, &field).is_some_and(|ty| ty == "boolean");
            let flag = schema_bool || BOOLEAN_BY_NAME.contains(&field.as_str());
            let control = if flag { self.control(candidate, harness, &field).await } else { None };
            // With no control a `true` proves nothing: it is not written (security-3-7, N6).
            if flag && control.is_none() {
                self.obs.lock().no_control.insert(format!("{op_key}: {field}"));
                self.note_op(candidate, OpState::NoControl);
                return Ok(Vec::new());
            }

            let (mut flag, mut canary) = if flag {
                (true, "true".to_string())
            } else {
                // `e` and 7 characters: 8 in all, so a field with a length limit of 8 takes it.
                (false, scan_marker("e", next_marker_counters(1), scan_nonce()))
            };
            let overrides = if flag {
                // force the leaf to a JSON bool even when the skeleton left the field out (readOnly,
                // or no schema at all) or typed it some other way, so the harness sends `true`, not
                // the text `"true"`.
                serde_json::json!({ field.as_str(): false }).to_string()
            } else {
                "{}".to_string()
            };
            let mut probe = candidate.clone();
            probe.locus = Locus::JsonBody { base: self.body(candidate, harness, &overrides), path: vec![field.clone()] };

            // The extra-field write (method-gated: destructive ⇒ needs --allow-destructive).
            let mut write = match harness.inject(&probe, &canary).await {
                Ok(r) => r,
                Err(HarnessError::Request(e)) => {
                    // A URL that does not parse (relative) never left; any other failure did: the
                    // request went out and no answer came back.
                    if Url::parse(&candidate.url).is_ok() {
                        self.note_op(candidate, OpState::NoAnswer);
                    }
                    return Err(e);
                }
                Err(refused) => {
                    self.note_refusal(candidate, &refused);
                    return Ok(Vec::new());
                }
            };
            if matches!(baseline, Baseline::NotNeeded { .. }) {
                self.obs.lock().bare.insert(op_key.clone());
            }
            if self.answer_type(candidate, &field).is_some() {
                self.obs.lock().from_answers.insert(format!("{op_key}: {field}"));
            }
            // D-bool-by-name: a name-only boolean the server refuses (4xx: the server looked at the
            // value) gets one fallback with a text canary, spending one more request, as a field the
            // schema never typed. A 3xx or 5xx answers nothing about the value (N5): no fallback.
            if flag && !schema_bool && (400..500).contains(&write.status) {
                if !self.spend() {
                    self.obs.lock().limit.insert(op_key.clone());
                    return Ok(Vec::new());
                }
                canary = scan_marker("e", next_marker_counters(1), scan_nonce());
                probe.locus = Locus::JsonBody { base: self.body(candidate, harness, "{}"), path: vec![field.clone()] };
                write = match harness.inject(&probe, &canary).await {
                    Ok(r) => r,
                    Err(HarnessError::Request(e)) => {
                        if Url::parse(&candidate.url).is_ok() {
                            self.note_op(candidate, OpState::NoAnswer);
                        }
                        return Err(e);
                    }
                    Err(refused) => {
                        self.note_refusal(candidate, &refused);
                        return Ok(Vec::new());
                    }
                };
                flag = false; // the final attempt was the text canary: grade and persist checks read as such
            }
            // A validated privilege/role-family field (amendment-2a-7.md): a server that validates
            // the field to a fixed set rejects the safe marker, so under --allow-destructive only,
            // and only for a value-validation refusal (not an auth/permission 401/403), retry once
            // with a value the server is likelier to accept.
            let mut strong_value: Option<String> = None;
            // The control read for a strong value, POSITIVELY confirmed or not (security-7-1b): kept
            // outside the `if` below so a later downgrade (not Firm) can tell "confirmed different"
            // from "could not confirm" apart from "confirmed equal" (the amendment's own 3 cases),
            // whatever happens to `write` afterward.
            let mut strong_control: Option<String> = None;
            if !flag
                && !accepted(write.status)
                && harness.config.allow_destructive
                // the string-privilege set only (security-7-2): matches the budget reserve, which
                // counts `privilege_string_fields`, not every `is_privilege` name (the admin-family
                // booleans already have their own, unconditional, strong value: `true`).
                && (privilege_string_fields().any(|f| f == field)
                    || (self.answer_type(candidate, &field).is_some() && is_privilege(&field)))
                && (400..500).contains(&write.status)
                && !matches!(write.status, 401 | 403)
            {
                let field_schema = schema.as_ref().and_then(|s| s.properties.get(&field));
                strong_control = self.control_text(candidate, harness, &field).await;
                if let Some(value) = strong_values(field_schema, &field, strong_control.as_deref()).into_iter().next() {
                    if !self.spend() {
                        self.obs.lock().limit.insert(op_key.clone());
                        return Ok(Vec::new());
                    }
                    probe.locus = Locus::JsonBody { base: self.body(candidate, harness, "{}"), path: vec![field.clone()] };
                    write = match harness.inject(&probe, &value).await {
                        Ok(r) => r,
                        Err(HarnessError::Request(e)) => {
                            if Url::parse(&candidate.url).is_ok() {
                                self.note_op(candidate, OpState::NoAnswer);
                            }
                            return Err(e);
                        }
                        Err(refused) => {
                            self.note_refusal(candidate, &refused);
                            return Ok(Vec::new());
                        }
                    };
                    if accepted(write.status) {
                        canary = value.clone();
                        strong_value = Some(value);
                    }
                }
            }
            if !accepted(write.status) {
                self.note_op(candidate, OpState::Rejected);
                return Ok(Vec::new()); // rejected (e.g. a value that is not allowed) — inconclusive
            }
            // A cut-off write answer is an empty body: it does not show an echo.
            let reflected = !flag && write.end == BodyEnd::Complete && write.body.contains(&canary);

            // Effect witness: read the resource back and check the value PERSISTED. `Unreadable`: the
            // resource could not be read back (no address, a failed or non-2xx read, or a cut-off
            // body). `Undecided` (boolean field only): the control already held the value we would
            // send, so writing it again decides nothing — no "not persisted" claim (code-review-2-1).
            enum ReadBack {
                Decided(bool),
                Undecided,
                Unreadable,
            }
            let read_back = if let Some(url) = resource_of(candidate, &write) {
                match harness.observe(&url).await {
                    // A cut-off readback body is empty: it would read as "the canary is not there".
                    // Persistence is unknown, the same as a readback that failed.
                    Ok(r) if accepted(r.status) && r.end == BodyEnd::Complete => {
                        if flag {
                            // when the control was already `true`, writing `true` over it decides nothing
                            match control {
                                Some(true) => ReadBack::Undecided,
                                _ => serde_json::from_str::<serde_json::Value>(&r.body)
                                    .map(|now| ReadBack::Decided(holds_true(&now, &field)))
                                    .unwrap_or(ReadBack::Unreadable),
                            }
                        } else if let Some(value) = &strong_value {
                            // a strong value is witnessed at the written resource's OWN leaf
                            // (security-7-1a), and ONLY when the control positively showed a
                            // different value beforehand (security-7-1b): `None` (could not confirm)
                            // and `Some(equal)` (no-op: nothing is decided) are never treated as a
                            // confirmed-different control.
                            match strong_control.as_deref() {
                                None => ReadBack::Unreadable,
                                Some(prior) if prior == value.as_str() => ReadBack::Undecided,
                                Some(_) => {
                                    let id = created_id(&write.body);
                                    serde_json::from_str::<serde_json::Value>(&r.body)
                                        .ok()
                                        .map(|now| ReadBack::Decided(field_at_resource(&now, &field, id.as_deref()).as_deref() == Some(value.as_str())))
                                        .unwrap_or(ReadBack::Unreadable)
                                }
                            }
                        } else {
                            ReadBack::Decided(r.body.contains(&canary))
                        }
                    }
                    Err(refused) => {
                        self.note_refusal(candidate, &refused);
                        ReadBack::Unreadable
                    }
                    _ => ReadBack::Unreadable,
                }
            } else {
                ReadBack::Unreadable
            };
            let persisted = matches!(read_back, ReadBack::Decided(true));
            if matches!(read_back, ReadBack::Undecided) {
                self.obs.lock().undecided.insert(format!("{op_key}: {field}"));
            }
            self.note_op(
                candidate,
                match read_back {
                    ReadBack::Decided(_) => OpState::Accepted,
                    ReadBack::Undecided => OpState::Undecided,
                    ReadBack::Unreadable => OpState::AcceptedNotReadBack,
                },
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
                // A boolean probe sends `true`, not a canary value (N8/security-2-9): say what the
                // readback actually shows instead of calling it "the injected canary".
                let readback_phrase = if flag {
                    "a readback returns `true` where the control readback did not"
                } else {
                    "a readback returns the injected value"
                };
                let named = self.obs.lock().withheld.get(&field).cloned().unwrap_or_else(|| field.clone());
                let (severity, confidence, evidence) = if let Some(value) = &strong_value {
                    // a value the server validates to a fixed set, witnessed by equality
                    // (amendment-2a-7.md): always Firm, and named so the operator can revert it.
                    let address = resource_of(candidate, &write).unwrap_or_else(|| candidate.url.clone());
                    self.obs.lock().strong_set.insert(format!("{named}={value} on {address}"));
                    (
                        Severity::High,
                        Confidence::Firm,
                        format!(
                            "mass-assignment: the marker for the privileged field `{named}` was refused with a value-validation error, so under --allow-destructive a real value was tried; the write set `{named}={value}` on `{address}` and it PERSISTED (the baseline readback did not hold it) — it is EFFECTIVE, not merely accepted (CWE-915). Revert it manually."
                        ),
                    )
                } else {
                    match documented {
                    // the client of the site sends the field itself
                    Some(false) if learned => (
                        Severity::Medium,
                        Confidence::Tentative,
                        format!(
                            "mass-assignment: the field `{named}` set by the request PERSISTED ({readback_phrase}), but the scripts of the site send this field themselves; it is a defect only if this user must not set it (CWE-915)."
                        ),
                    ),
                    Some(false) if mixed => (
                        Severity::Medium,
                        Confidence::Tentative,
                        format!(
                            "mass-assignment: the field `{named}` set by the request PERSISTED ({readback_phrase}), but the description of the operation or the scripts of the site name the field; it is a defect only if this user must not set it (CWE-915)."
                        ),
                    ),
                    // listed and writable: many descriptions are generated from the data model and list
                    // `role` too, so this is a defect only if this user must not set the field
                    Some(false) => (
                        Severity::Medium,
                        Confidence::Tentative,
                        format!(
                            "mass-assignment: the field `{named}` set by the request PERSISTED ({readback_phrase}), but the description of the operation lists the field; it is a defect only if this user must not set it (CWE-915)."
                        ),
                    ),
                    // listed as readOnly: the description itself forbids writing it
                    Some(true) => (
                        Severity::High,
                        Confidence::Firm,
                        format!(
                            "mass-assignment: the field `{named}` is listed as readOnly in the description, yet the request set it and it PERSISTED ({readback_phrase}) — it is EFFECTIVE, not merely accepted (CWE-915)."
                        ),
                    ),
                    // a field that only answers show, and no role or right: it may be an ordinary one
                    None if self.answer_type(candidate, &field).is_some() && !is_privilege(&field) => (
                        Severity::Medium,
                        Confidence::Tentative,
                        format!(
                            "mass-assignment: the field `{named}` set by the request PERSISTED ({readback_phrase}); the name appears only in answers; it is a defect only if this user must not set this field (CWE-915)."
                        ),
                    ),
                    None => (
                        Severity::High,
                        Confidence::Firm,
                        format!(
                            "mass-assignment: the extra protected field `{named}` set by the request PERSISTED ({readback_phrase}) — it is EFFECTIVE, not merely accepted (CWE-915).{}",
                            if partly { " The body that the scripts of the site send was only partly read, so they may send this field." } else { "" }
                        ),
                    ),
                    }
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
            // An answer that repeats the request says nothing of what was stored: no finding.
            if reflected {
                let mut obs = self.obs.lock();
                obs.degraded = true;
                obs.echoed.insert(format!("{op_key}: {field}"));
            }
            Ok(Vec::new()) // field ignored — the endpoint drops unknown fields (negative control)
        })
    }

    fn family_coverage(&self) -> Vec<FamilyCoverage> {
        let targets = self.targets.lock();
        let obs = self.obs.lock();
        // An operation counts as tested only as far as its LEAST known field: one accepted write
        // does not make an operation whose other fields were rejected, unanswered or not sent tested.
        let state_of = |fields: &BTreeMap<String, OpState>| fields.values().copied().min().unwrap_or_default();
        let count = |want: OpState| obs.ops.values().filter(|f| state_of(f) == want).count();
        let (accepted_n, undecided_n, unread_n, rejected_n, no_answer_n, unsent_n) = (
            count(OpState::Accepted),
            count(OpState::Undecided) + count(OpState::NoControl),
            count(OpState::AcceptedNotReadBack),
            count(OpState::Rejected),
            count(OpState::NoAnswer),
            count(OpState::NotSent),
        );
        // The refusal table: some written, some refused is Degraded; none written and all refused by
        // the method or address rule is PolicyBlocked; none written for another reason is Unassessed.
        // one answered field write is enough: a request limit cuts every operation a little
        let written = obs.ops.values().filter(|f| f.values().any(|state| *state >= OpState::Rejected && *state != OpState::NoControl)).count();
        let refused = obs.limit.len() + obs.method.len() + obs.address.len() + obs.money.len() + obs.delete.len() + obs.rights_ops.len() + obs.guessed_ops.len();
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
        if !obs.delete.is_empty() {
            refused_text.push(format!("{} operation(s) not tested: EvoCrawl sends no DELETE", obs.delete.len()));
        }
        if !obs.scope.is_empty() {
            refused_text.push(format!("{} operation(s) not tested in full: the address is outside the scan scope", obs.scope.len()));
        }
        if !obs.rights_ops.is_empty() {
            refused_text.push(format!(
                "{} operation(s) not tested: a required role or permission field allows no value that cannot raise the account's rights: {}",
                obs.rights_ops.len(),
                first_three(obs.rights.iter().map(String::as_str))
            ));
        }
        if !obs.guessed_ops.is_empty() {
            refused_text.push(format!(
                "{} operation(s) not tested: a required field would need a guessed reference to another record: {}",
                obs.guessed_ops.len(),
                first_three(obs.guessed.iter().map(String::as_str))
            ));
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
            "fully answered {} of {} operations: {accepted_n} accepted and read back, {undecided_n} with an undecided flag (no control, or the control already held `true`), {unread_n} accepted but not read back, {rejected_n} rejected; no answer was received for {no_answer_n}; {unsent_n} not sent",
            accepted_n + undecided_n + unread_n + rejected_n,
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
            tally.push_str(&format!("; fields without a firm verdict: {}", untested.join("; ")));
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
            (CapabilityStatus::Degraded, echo_note(&obs.echoed))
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
        // A finding does not hide the fields that were only echoed.
        let note = if obs.firm && !obs.echoed.is_empty() { format!("{note}; {}", echo_note(&obs.echoed)) } else { note };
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
        // A probe whose control already held the value decides nothing (code-review-2-1): say why,
        // whatever the status, instead of folding it into "accepted but not read back" or a
        // "not visible when read back" claim that would be false for it.
        let note = if obs.undecided.is_empty() {
            note
        } else {
            format!(
                "{note}; {} probe(s) undecided: the control already held the value before the write, so the write decides nothing: {}",
                obs.undecided.len(),
                first_three(obs.undecided.iter().map(String::as_str))
            )
        };
        let note = if obs.no_control.is_empty() {
            note
        } else {
            format!(
                "{note}; {} boolean probe(s) not sent: no control read of the resource, so `true` would prove nothing: {}",
                obs.no_control.len(),
                first_three(obs.no_control.iter().map(String::as_str))
            )
        };
        let note = if obs.bare.is_empty() {
            note
        } else {
            format!(
                "{note}; {} operation(s) on a password, second-factor or email address, or that require such a field: only the probed field was sent, without the other fields of the body: {}",
                obs.bare.len(),
                first_three(obs.bare.iter().map(String::as_str))
            )
        };
        let note = if obs.from_answers.is_empty() {
            note
        } else {
            format!(
                "{note}; {} field(s) tested because they appear only in answers: {}",
                obs.from_answers.len(),
                first_three(obs.from_answers.iter().map(String::as_str))
            )
        };
        // Name the exact strong value set on each resource (amendment-2a-7.md): the operator must be
        // able to revert it. Never folded away, whatever the status.
        let note = if obs.strong_set.is_empty() {
            note
        } else {
            format!(
                "{note}; under --allow-destructive, a strong value was set to witness a validated privilege field (revert manually): {}",
                first_three(obs.strong_set.iter().map(String::as_str))
            )
        };
        // Every operation, in one of these: refused by the server, cut by the request limit, skipped
        // by a rule, tested (every write accepted and read back) or tested in part.
        let (mut tested, mut part, mut cut, mut incomplete) = (0, 0, 0, 0);
        let mut skipped = obs.money.len() + obs.delete.len();
        let mut refused_by_server = std::collections::BTreeSet::new();
        let mut credential_left_out = std::collections::BTreeSet::new();
        for (key, fields) in &obs.ops {
            let (method, url) = key;
            let op = format!("{method} {url}");
            let target = targets.get(key);
            let flags = target.and_then(|t| t.flags.as_ref());
            incomplete += usize::from(flags.is_some_and(|f| f.incomplete));
            // Name a left-out field only for an operation whose baseline actually went out (N7): an
            // operation denied by a gate or a limit never sent a body, so nothing was left out of one.
            let sent = target.is_some_and(|t| matches!(t.baseline, Baseline::Answered { .. } | Baseline::Unanswered));
            if sent {
                for left_out in flags.map(|f| f.left_out.as_slice()).unwrap_or_default() {
                    credential_left_out.insert(format!("{op}: {left_out}"));
                }
            }
            if let Some(status) = target.and_then(|t| t.baseline.refused()) {
                refused_by_server.insert(format!("{op}: {status}"));
            } else if obs.limit.contains(&op) {
                cut += 1;
            } else if [&obs.method, &obs.address, &obs.scope, &obs.rights_ops, &obs.guessed_ops].iter().any(|set| set.contains(&op)) {
                skipped += 1;
            } else if state_of(fields) == OpState::Accepted {
                tested += 1;
            } else {
                part += 1;
            }
        }
        let note = if obs.ops.is_empty() && skipped == 0 && obs.unfilled.is_empty() {
            note
        } else {
            let mut summary = format!(
                "operations: {tested} tested, {part} tested in part, {} refused by the server, {skipped} skipped by a rule, {cut} cut by the request limit, {} with an unfilled variable",
                refused_by_server.len(),
                obs.unfilled.len()
            );
            if !refused_by_server.is_empty() {
                let shown = first_three(refused_by_server.iter().map(String::as_str));
                summary.push_str(&format!("; the server refused the body, so no probe was sent: {shown}"));
            }
            if incomplete > 0 {
                summary.push_str(&format!("; {incomplete} operation(s) with an incomplete body"));
            }
            if !credential_left_out.is_empty() {
                let shown = first_three(credential_left_out.iter().map(String::as_str));
                summary.push_str(&format!(
                    "; {} field(s) left out by the credential, account-state and role rule (not required by the schema): {shown}",
                    credential_left_out.len()
                ));
            }
            format!("{note}; {summary}")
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
