//! IDOR / BOLA detector via same-object cross-identity differential replay (IDOR-01..04, CWE-639).
//!
//! **Send monopoly (ENGINE-02 / REVIEW-03)**: this module never touches the HTTP client directly.
//! Every request is issued through [`Harness::replay_as`] (multi-identity, gated) — the `review03`
//! text scan and the `send-monopoly` SMTC spec both enforce that no `reqwest`/`.send()`/`.execute()`
//! token appears here.
//!
//! ## Approach (IDOR-01, MAJOR-2)
//! An IDOR/BOLA is an *authorization* flaw: an object is reachable under a stable, guessable
//! reference, authentication is required, but per-object ownership is **not** checked — so a second
//! authenticated identity can read the first one's object. We detect it by **differential replay**:
//! replay the *same concrete request* (verbatim URL, no payload substitution) under several isolated
//! identities and compare the responses.
//!
//! The primary/owner identity is the harness's own [`Harness::owner`]. The detector additionally
//! owns a set of `others` (extra authenticated identities) and one `anonymous` identity, each with
//! its own client + cookie jar + auth scope (MAJOR-2 isolation is guaranteed by [`Identity`]).
//!
//! ## Decision procedure (IDOR-02, IDOR-04)
//! For each candidate (id-shaped path segment or id-like query param):
//! 1. Replay as **owner**. If the owner does not get a `2xx`, there is no object to compare → skip.
//! 2. Replay as **anonymous** — the *distinctness precondition* (IDOR-04): if the owner and the
//!    anonymous identity see essentially the same content, the resource is **public**, not an IDOR
//!    → skip. This is the primary false-positive guard.
//! 3. Replay as each **other** identity. `401`/`403` (or a body that diverges from the owner's) is a
//!    **denied baseline** (proper authz) → no finding. A `2xx` whose body is ≥ `threshold` similar to
//!    the owner's means the other identity got the owner's object → **IDOR finding** (High, CWE-639).
//!
//! ## Read-only default (IDOR-03)
//! Replay is GET-only. A non-GET candidate is denied by the harness method gate
//! ([`HarnessError::MethodDenied`]) unless `allow_destructive`, so a POST candidate is skipped and
//! never sent.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, LazyLock};

use parking_lot::Mutex;
use regex::Regex;

use crate::report::AttackSurface;

use super::Detector;
use super::candidate::{Candidate, CandidateExtractor, Locus};
use super::findings::{Confidence, Finding, ReproducibleRequest, Severity};
use super::harness::{BodyEnd, EnumBudget, Harness, HarnessError, HarnessResult, Identity};
use super::relation::{CoverageStatus, RelationClass, RelationCoverage};

/// Similarity at/above which two bodies are treated as "the same object" (default per IDOR-04).
const SIMILARITY_THRESHOLD: f64 = 0.85;
/// Similarity at/above which the cross-identity match is confident enough to report `Firm`.
const FIRM_THRESHOLD: f64 = 0.98;
/// Default cross-object delta-window half-width `k` (`W(base) = base±k ∪ {1,2}`) (BOLA-01/04).
const DEFAULT_ENUM_WINDOW: u64 = 5;
/// Default per-locus cap on enumerated sibling ids (BOLA-04).
const DEFAULT_ENUM_MAX: usize = 10;
/// Offset added to `base` to probe a near-certainly-absent id — the reader's soft-404/not-found
/// template fingerprint (guard b). Large + fixed ⇒ deterministic, RNG-free.
const SENTINEL_OFFSET: u64 = 987_654_321;
/// The second offset, read when the first read of the absent id was cut or refused.
const SENTINEL_OFFSET_RETRY: u64 = 123_456_789;
/// Added to the evidence of a finding made without the not-found check.
const NOT_FOUND_UNCHECKED: &str = "not-found check not made";
/// Added to the evidence of a finding made without the public check (the anonymous read was
/// throttled).
const PUBLIC_UNCHECKED: &str = "public check not made";
/// Added to a row whose identity was answered with nothing but 401 or redirects.
const LOGIN_EXPIRED: &str = "every answer of an identity was a 401, a redirect, a login page or a server error: its login may have expired";
/// Added when a control answered, but not with an answer that decides.
const CONTROL_UNUSABLE: &str = "control gave no usable answer";
/// Built-in access-denied keyword set complementing 401/403 status detection — the enforcement-
/// exists witness (BOLA-03(d)). Matched case-insensitively as a substring of the response body.
const ACCESS_DENIED_KEYWORDS: &[&str] = &["access denied", "permission denied", "not authorized"];
/// The login texts of an expired session: the witness uses them like the denial texts, but a
/// control that answers with one has not shown isolation.
const LOGIN_KEYWORDS: &[&str] = &["must be logged in", "login required", "authentication required"];

/// A single widened-matrix relation trial (AUTHZ-01/02/03, Phase 30): the trial identity plus its
/// optional matched noise/isolation control. Capped at ONE representative + ONE control per relation
/// class (AUTHZ-05 — no tenant×role cartesian). Data-only carriers; every read still funnels through
/// [`Harness::replay_as_metered`].
pub struct RelationTrial {
    /// The trial actor (`trialB` cross-tenant attacker / `trialLow` lower-priv attacker).
    pub trial: Arc<Identity>,
    /// The matched noise/isolation control (`ctrlB2` tenant-noise / `ctrlLow2` role-noise). Absent ⇒
    /// the relation caps at Medium/Tentative with a coverage note (RT:MAJOR-3 / honesty contract).
    pub control: Option<Arc<Identity>>,
}

/// The widened §13.3 relation trials (Phase 30). Each `Option` is a shipped relation: cross-tenant
/// isolation (AUTHZ-01), read-only lower-privilege BFLA (AUTHZ-02), and the operator-gated
/// lifecycle/revoked oracle (AUTHZ-03, default *not assessed*). All default `None` ⇒ byte-identical v4.
#[derive(Default)]
pub struct RelationTrials {
    /// Cross-tenant: `trialB` (same-role tenant B) + `ctrlB2` (tenant-noise control).
    pub cross_tenant: Option<RelationTrial>,
    /// Read-only BFLA: `trialLow` (lower-priv) + `ctrlLow2` (role-noise control).
    pub lower_role: Option<RelationTrial>,
    /// Lifecycle: the operator-supplied revoked identity (its noise control is the owner/G1 itself;
    /// the took-effect control is derived black-box from a known-protected in-window sibling).
    pub revoked: Option<Arc<Identity>>,
}

/// The IDOR/BOLA detector (IDOR-01..04 same-object + BOLA-01..04 cross-object, CWE-639).
pub struct IdorDetector {
    /// Extra authenticated identities to replay each candidate under (the "other owners").
    others: Vec<Arc<Identity>>,
    /// The anonymous identity used for the public-resource distinctness precondition (IDOR-04).
    anonymous: Arc<Identity>,
    /// Optional third identity `userC` — the paper's triad noise-subtraction control (BOLA-03).
    /// Present ⇒ the cross-object pass can subtract per-user personalization and report High/Firm;
    /// absent ⇒ cross-object findings are capped at Medium/Tentative (RT:BLOCKER-2).
    user_c: Option<Arc<Identity>>,
    /// "Same object" similarity threshold (0.0..=1.0).
    threshold: f64,
    /// Firm-confidence similarity threshold (0.0..=1.0).
    firm_threshold: f64,
    /// Cross-object delta-window half-width `k` (BOLA-01).
    enum_window: u64,
    /// Per-locus cap on enumerated sibling ids (BOLA-04).
    enum_max: usize,
    /// Reserved request-budget partition for the cross-object pass — separate from the shared detect
    /// budget so BOLA enumeration can never starve XSS / same-object IDOR (BOLA-04 / RT:MAJOR-1).
    enum_budget: EnumBudget,
    /// Dedup key set: one finding per `(endpoint, owner_label, other_label)` (same-object AND
    /// cross-object share it, so a leak is reported once per endpoint × identity-pair).
    seen: Mutex<HashSet<String>>,
    /// Widened §13.3 relation trials (AUTHZ-01/02/03, Phase 30). `Default` (all `None`) ⇒
    /// byte-identical v4 — the classifiers in `cross_object_pass` are a no-op with no trials.
    relations: RelationTrials,
    /// Reads and comparisons that were not judged, by coverage row (see [`Tally`]).
    tally: Mutex<[Tally; ROWS.len()]>,
    /// What each tracked identity was answered over the whole run: (answers, answers other than a
    /// 401 or a redirect), by coverage row and label. See [`IdorDetector::note_answer`].
    logins: Mutex<std::collections::BTreeMap<(usize, String), (usize, usize)>>,
    /// Reads without any answer in a row, by operation: the candidate ends at [`MAX_DEAD_READS`].
    dead: Mutex<HashMap<String, usize>>,
    /// The identities that got a decided 2xx of their own object somewhere in the run: their login
    /// works, so a 401 or a 400 of theirs at a foreign id is a refusal.
    alive: Mutex<HashSet<String>>,
}

/// Reads without any answer in a row after which a candidate ends.
const MAX_DEAD_READS: usize = 3;

/// The coverage rows a run can leave not judged, in tally order.
const ROWS: [RelationClass; 6] = [
    RelationClass::Owner,
    RelationClass::PeerSameTenant,
    RelationClass::Anonymous,
    RelationClass::CrossTenant,
    RelationClass::LowerRole,
    RelationClass::Revoked,
];

/// Why a read or comparison was not judged: the answer was cut off, or a gate refused the request.
/// A cut answer has an empty body and two empty bodies are "the same object", so it is never
/// compared: not the same, not different, not absent, not a proof of isolation.
#[derive(Clone, Copy)]
enum NotJudged {
    TooLarge,
    Broken,
    TimedOut,
    Method,
    Address,
    Scope,
    Budget,
    /// The request failed before any answer came (the connection was closed or refused).
    NoAnswer,
    /// A whole answer that says the server could not answer now (408, 429, 503): it decides nothing
    /// about access.
    Throttled,
    /// The revoked session read the owner's object and no denial showed that the revocation took
    /// effect: nothing can be said about the read.
    RevocationNotConfirmed,
    /// The owner's own read of the object was refused (401, 403) or failed on the server (5xx).
    OwnerRefused,
}

const NOT_JUDGED_NAMES: [&str; 11] = [
    "too large",
    "broken transfer",
    "time limit",
    "method refused",
    "address refused",
    "out of scope",
    "budget spent",
    "no answer",
    "throttled or unavailable",
    "revocation not confirmed",
    "owner could not read the object",
];

impl NotJudged {
    fn of_end(end: BodyEnd) -> Option<Self> {
        match end {
            BodyEnd::Complete => None,
            BodyEnd::TooLarge => Some(Self::TooLarge),
            BodyEnd::Broken => Some(Self::Broken),
            BodyEnd::TimedOut => Some(Self::TimedOut),
        }
    }

    fn of_refusal(e: &HarnessError) -> Self {
        match e {
            HarnessError::MethodDenied { .. } => Self::Method,
            HarnessError::DestructiveUrl(_) => Self::Address,
            HarnessError::OutOfScope(_) => Self::Scope,
            HarnessError::BudgetExhausted => Self::Budget,
            HarnessError::Request(_) => Self::NoAnswer,
        }
    }
}

/// An answer, whole or cut, that says the server or its gateway could not answer now (408, 429,
/// 502, 503, 504): it decides nothing about access, for any identity.
fn is_throttled(res: &HarnessResult) -> bool {
    matches!(res.status, 408 | 429 | 502 | 503 | 504)
}

/// Whether a cut answer of this status says nothing about access: it could have carried an object
/// (2xx), or it is a time-out, a throttle or a server fault. Any other status (401, 403, 404, 3xx)
/// decides by itself and is used as it is, with its empty body.
fn status_can_carry_object(status: u16) -> bool {
    matches!(status, 200..=299 | 408 | 429 | 500..=599)
}

/// Which rows a cut owner or anonymous read leaves not judged besides its own: the rows the pass
/// compares against it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Spread {
    /// The same-object pass: owner, anonymous and the peers only.
    Same,
    /// The cross-object pass: also the configured trials.
    Cross,
    /// The read stands alone (the not-found probe).
    Alone,
    /// The candidate ends here (a read without any answer): every row it would have judged is not.
    All,
}

/// What one coverage row judged and did not judge in this run.
#[derive(Clone, Default)]
struct Tally {
    judged: usize,
    not_judged: [usize; NOT_JUDGED_NAMES.len()],
    /// The operations (method and address template) of the reads not judged.
    operations: BTreeSet<String>,
}

impl Tally {
    fn skipped(&self) -> usize {
        self.not_judged.iter().sum()
    }

    /// The reasons and up to three operations, then "and N more" (as `bizlogic::probe::Tally`).
    fn describe(&self) -> String {
        let parts: Vec<String> = self
            .not_judged
            .iter()
            .zip(NOT_JUDGED_NAMES)
            .filter(|(n, _)| **n > 0)
            .map(|(n, name)| format!("{name} {n}"))
            .collect();
        let mut text = format!("{} read(s) not judged ({})", self.skipped(), parts.join(", "));
        let more = self.operations.len().saturating_sub(3);
        let names: Vec<&str> = self.operations.iter().take(3).map(String::as_str).collect();
        if !names.is_empty() {
            text.push_str(&format!(": {}", names.join("; ")));
            if more > 0 {
                text.push_str(&format!("; and {more} more"));
            }
        }
        text
    }
}

/// A sibling or trial read as the passes use it: whole, cut off, or refused by a gate.
enum Read {
    Whole(Box<HarnessResult>),
    /// Answered, but the body ended early: counted, never compared.
    Cut,
    /// A gate refused the request: counted.
    Refused,
    /// The anonymous read was throttled: counted, and the object may still be public.
    Throttled,
}

impl Read {
    fn whole(self) -> Option<HarnessResult> {
        match self {
            Read::Whole(r) => Some(*r),
            Read::Cut | Read::Refused | Read::Throttled => None,
        }
    }
}

/// One identity's derived relation, as computed by [`IdorDetector::classify_identities`]
/// (PRINCIPAL-02, Phase 27). Data-only: carries the identity's label and its [`RelationClass`];
/// attached to the identities the detector already holds without altering any replay/gate behavior.
/// Not yet surfaced in findings/output (that is Phase 31, DX-01).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityRelation {
    /// The identity's human-readable label (`"owner"`, `"other"`, `"userC"`, `"anonymous"`).
    pub label: String,
    /// The identity's derived relation class.
    pub class: RelationClass,
}

impl IdorDetector {
    /// Build the detector from its extra identities + an anonymous identity.
    ///
    /// `others` are the additional authenticated identities (distinct users); `anonymous` is a
    /// credential-free identity ([`Identity::anonymous`]) used only for the distinctness
    /// precondition. With an empty `others` set the detector is a no-op (single-identity scans have
    /// nothing to differentiate).
    pub fn new(others: Vec<Arc<Identity>>, anonymous: Arc<Identity>) -> Self {
        Self {
            others,
            anonymous,
            user_c: None,
            threshold: SIMILARITY_THRESHOLD,
            firm_threshold: FIRM_THRESHOLD,
            enum_window: DEFAULT_ENUM_WINDOW,
            enum_max: DEFAULT_ENUM_MAX,
            enum_budget: EnumBudget::new(0),
            seen: Mutex::new(HashSet::new()),
            relations: RelationTrials::default(),
            tally: Mutex::new(std::array::from_fn(|_| Tally::default())),
            logins: Mutex::new(Default::default()),
            dead: Mutex::new(HashMap::new()),
            alive: Mutex::new(HashSet::new()),
        }
    }

    fn row_index(class: RelationClass) -> usize {
        ROWS.iter().position(|c| *c == class).expect("a tallied row")
    }

    /// Remember what a tracked identity was answered (its owner row, a peer, a trial identity; not
    /// the anonymous reads, the revoked session or a control). An identity that gets nothing but 401
    /// or redirects may have an expired login: its row says so (see `coverage_status`).
    fn note_answer(&self, class: RelationClass, label: &str, status: u16, body: &str) {
        self.dead.lock().clear();
        if (200..300).contains(&status) && !body_asks_login(body) {
            self.alive.lock().insert(label.to_string());
        }
        let tracked = match class {
            RelationClass::Owner => true,
            RelationClass::PeerSameTenant => self.others.iter().any(|o| o.label == label),
            RelationClass::CrossTenant => self.relations.cross_tenant.as_ref().is_some_and(|t| t.trial.label == label),
            RelationClass::LowerRole => self.relations.lower_role.as_ref().is_some_and(|t| t.trial.label == label),
            _ => false,
        };
        if !tracked {
            return;
        }
        let mut logins = self.logins.lock();
        let e = logins.entry((Self::row_index(class), label.to_string())).or_default();
        e.0 += 1;
        let no_login_answer = status == 401
            || (300..400).contains(&status)
            || status >= 500
            || ((200..300).contains(&status) && body_asks_login(body));
        if !no_login_answer {
            e.1 += 1;
        }
    }

    /// Count a comparison of `class` that was judged: a whole or decided answer, when the owner's
    /// object was there to compare with.
    fn judged(&self, class: RelationClass) {
        self.tally.lock()[Self::row_index(class)].judged += 1;
    }

    /// Count a read of `class` that was not judged, naming its `operation`. A read of the owner or of
    /// the anonymous identity is the base of the other comparisons of its pass, so the rows `spread`
    /// names are not judged for this read either.
    fn not_judged(&self, class: RelationClass, why: NotJudged, operation: &str, spread: Spread) {
        let mut rows = vec![class];
        if spread == Spread::All {
            rows.extend([RelationClass::Owner, RelationClass::Anonymous]);
            rows.extend(self.dependents(RelationClass::Owner, Spread::Cross));
            rows.sort_by_key(|c| Self::row_index(*c));
            rows.dedup();
        } else if matches!(class, RelationClass::Owner | RelationClass::Anonymous) && spread != Spread::Alone {
            rows.extend(self.dependents(class, spread));
        }
        let mut t = self.tally.lock();
        for row in rows {
            let t = &mut t[Self::row_index(row)];
            t.not_judged[why as usize] += 1;
            t.operations.insert(operation.to_string());
        }
    }

    /// The rows that the pass compares against the owner's and the anonymous reads.
    fn dependents(&self, base: RelationClass, spread: Spread) -> Vec<RelationClass> {
        let mut rows = Vec::new();
        if !self.others.is_empty() {
            rows.push(RelationClass::PeerSameTenant);
        }
        if base == RelationClass::Owner {
            rows.push(RelationClass::Anonymous);
        }
        // the same-object pass reads no trial
        if spread == Spread::Cross {
            if self.relations.cross_tenant.is_some() {
                rows.push(RelationClass::CrossTenant);
            }
            if self.relations.lower_role.is_some() {
                rows.push(RelationClass::LowerRole);
            }
            if self.relations.revoked.is_some() {
                rows.push(RelationClass::Revoked);
            }
        }
        rows
    }

    /// Take a read's result for `class`: a whole answer is returned, and so is a cut one whose
    /// status decides by itself (see [`status_can_carry_object`]); any other cut answer is counted
    /// and not returned.
    fn take(&self, class: RelationClass, res: HarnessResult, operation: &str, spread: Spread) -> Option<HarnessResult> {
        if is_throttled(&res) {
            self.not_judged(class, NotJudged::Throttled, operation, spread);
            return None;
        }
        match NotJudged::of_end(res.end) {
            Some(why) if status_can_carry_object(res.status) => {
                self.not_judged(class, why, operation, spread);
                None
            }
            _ => Some(res),
        }
    }

    /// Count a request that got no answer: a gate refused it, or the transport failed. A transport
    /// error is counted and then returned to the caller.
    fn refused(&self, class: RelationClass, e: HarnessError, operation: &str, spread: Spread) -> anyhow::Result<()> {
        let why = NotJudged::of_refusal(&e);
        let HarnessError::Request(e) = e else {
            self.not_judged(class, why, operation, spread);
            return Ok(());
        };
        // A read without an answer is counted and the walk goes on; the candidate ends only after
        // `MAX_DEAD_READS` of them in a row, and then every row that depends on its base is not judged.
        let dead = {
            let mut d = self.dead.lock();
            let n = d.entry(operation.to_string()).or_default();
            *n += 1;
            *n
        };
        if dead >= MAX_DEAD_READS {
            self.not_judged(class, why, operation, Spread::All);
            return Err(e);
        }
        self.not_judged(class, why, operation, spread);
        Ok(())
    }

    /// The findings made before a read without any answer are returned; the error only when there
    /// are none. The log line holds no address and no error text: both are target text.
    fn keep_findings(findings: Vec<Finding>, e: anyhow::Error) -> anyhow::Result<Vec<Finding>> {
        if findings.is_empty() {
            return Err(e);
        }
        tracing::warn!(
            detector = "idor",
            findings = findings.len(),
            "a read had no answer; the findings made before it are kept"
        );
        Ok(findings)
    }

    /// Configure the **cross-object BOLA pass** (BOLA-01..04): the optional triad control `user_c`,
    /// the delta-window half-width `window`, the per-locus sibling cap `max_per_locus`, and the
    /// ceiling of the reserved enumeration budget partition `reserved_budget` (`0` ⇒ unlimited).
    ///
    /// `reserved_budget` mirrors the shared detect budget as a SEPARATE atomic (like
    /// `EvoEgressConfig::budget_max`), so cross-object reads never deduct from the pool XSS /
    /// same-object IDOR use (RT:MAJOR-1). Without `user_c`, cross-object findings cap at
    /// Medium/Tentative (RT:BLOCKER-2).
    pub fn with_cross_object(
        mut self,
        user_c: Option<Arc<Identity>>,
        window: u64,
        max_per_locus: usize,
        reserved_budget: usize,
    ) -> Self {
        self.user_c = user_c;
        self.enum_window = window;
        self.enum_max = max_per_locus;
        self.enum_budget = EnumBudget::new(reserved_budget);
        self
    }

    /// Configure the **widened relational-authz matrix** (AUTHZ-01..05, Phase 30): the cross-tenant,
    /// read-only BFLA, and operator-gated lifecycle relation trials, each with its optional matched
    /// control. Reuses the SAME reserved [`EnumBudget`] partition and the SAME guards/witness/
    /// noise-subtraction as the cross-object pass — no new send path. All reads funnel through
    /// [`Harness::replay_as_metered`] (send-monopoly holds). With no trials the detector is
    /// byte-identical v4.
    pub fn with_relations(mut self, relations: RelationTrials) -> Self {
        self.relations = relations;
        self
    }

    /// The complete §13.3 8-row coverage set for this target (AUTHZ-04 / RT:BLOCKER-2, Phase 30).
    ///
    /// Returned in the FIXED §13.3 order (Owner, PeerSameTenant, Anonymous, CrossTenant, LowerRole,
    /// Revoked, Privileged, Delegated) with the honest label for each row derived from which trial
    /// slots are filled. Every row is always present — silence about a relation is a bug. This is the
    /// DATA model; P31 (OUT-08) renders it across all output formats.
    pub fn coverage_status(&self) -> Vec<RelationCoverage> {
        let cov = |class, status, note: &str| RelationCoverage {
            class,
            status,
            note: note.to_string(),
        };
        // Owner / PeerSameTenant / Anonymous — the v4 baseline, always assessed.
        let peer_status = if self.others.is_empty() {
            (
                CoverageStatus::CapabilityUnavailable,
                "no peer identity supplied",
            )
        } else {
            (CoverageStatus::Assessed, "assessed (v4 peer differential)")
        };
        // CrossTenant — assessed | control-absent | capability-unavailable.
        let cross = match &self.relations.cross_tenant {
            Some(t) if t.control.is_some() => (
                CoverageStatus::Assessed,
                "assessed (trialB + ctrlB2 tenant-noise control)",
            ),
            Some(_) => (
                CoverageStatus::AssessedControlAbsent,
                "tenant noise-control absent — personalization not excluded (capped Medium/Tentative)",
            ),
            None => (
                CoverageStatus::CapabilityUnavailable,
                "no tenant-B principal supplied",
            ),
        };
        // LowerRole — assessed | control-absent | capability-unavailable.
        let role = match &self.relations.lower_role {
            Some(t) if t.control.is_some() => (
                CoverageStatus::Assessed,
                "assessed (trialLow + ctrlLow2 role-noise control)",
            ),
            Some(_) => (
                CoverageStatus::AssessedControlAbsent,
                "role noise-control absent — role-general access not confirmed (capped Medium/Tentative)",
            ),
            None => (
                CoverageStatus::CapabilityUnavailable,
                "no lower-privilege principal supplied",
            ),
        };
        // Revoked — assessed (operator credential) | not-assessed (default).
        let revoked = match &self.relations.revoked {
            Some(_) => (
                CoverageStatus::Assessed,
                "assessed (operator revoked credential)",
            ),
            None => (
                CoverageStatus::NotAssessed,
                "requires revoked-actor credential / not assessed",
            ),
        };
        let rows = vec![
            cov(
                RelationClass::Owner,
                CoverageStatus::Assessed,
                "assessed (positive control)",
            ),
            cov(RelationClass::PeerSameTenant, peer_status.0, peer_status.1),
            cov(
                RelationClass::Anonymous,
                CoverageStatus::Assessed,
                "assessed (public guard)",
            ),
            cov(RelationClass::CrossTenant, cross.0, cross.1),
            cov(RelationClass::LowerRole, role.0, role.1),
            cov(RelationClass::Revoked, revoked.0, revoked.1),
            cov(
                RelationClass::Privileged,
                CoverageStatus::NotAssessedV5,
                "v5-not-assessed (no oracle in v5)",
            ),
            cov(
                RelationClass::Delegated,
                CoverageStatus::NotAssessedV5,
                "v5-not-assessed (no oracle in v5)",
            ),
        ];
        // Reads that were cut off or refused were not judged. Some judged and some not: in part;
        // none judged although there were reads: not assessed. A row that judged nothing and
        // skipped nothing compared nothing: there was no object to compare. The row's own note (a
        // missing control, for one) stays in the text.
        let tally = self.tally.lock().clone();
        rows.into_iter()
            .map(|mut row| {
                if let Some(i) = ROWS.iter().position(|c| *c == row.class) {
                    let t = &tally[i];
                    let assessed = matches!(row.status, CoverageStatus::Assessed | CoverageStatus::AssessedControlAbsent);
                    if t.skipped() > 0 {
                        row.status = if t.judged > 0 {
                            CoverageStatus::AssessedInPart
                        } else {
                            CoverageStatus::NotAssessed
                        };
                        row.note = format!("{}; {}", row.note, t.describe());
                    } else if assessed && t.judged == 0 {
                        row.status = CoverageStatus::NotAssessed;
                        row.note = format!("{}; no object to compare", row.note);
                    }
                    // An identity whose every answer was a 401 or a redirect compared nothing: its
                    // login may have expired. All such: not assessed; some: in part.
                    let (mut expired, mut total) = (0usize, 0usize);
                    for ((row_i, _), (n, other)) in self.logins.lock().iter() {
                        if *row_i == i && *n > 0 {
                            total += 1;
                            expired += usize::from(*other == 0);
                        }
                    }
                    if expired > 0 {
                        if expired == total {
                            row.status = CoverageStatus::NotAssessed;
                        } else if row.status != CoverageStatus::NotAssessed {
                            row.status = CoverageStatus::AssessedInPart;
                        }
                        row.note = format!("{}; {LOGIN_EXPIRED}", row.note);
                    }
                    // A row that judged nothing does not claim an assessment: "assessed (X)" names
                    // what was configured instead.
                    if row.status == CoverageStatus::NotAssessed
                        && let Some(inner) = row.note.strip_prefix("assessed (").and_then(|n| n.split_once(')'))
                    {
                        row.note = format!("{} configured{}", inner.0, inner.1);
                    }
                }
                row
            })
            .collect()
    }

    /// Classify every identity this detector holds into its [`RelationClass`], relative to the
    /// owner (PRINCIPAL-02, Phase 27).
    ///
    /// **Pure + side-effect free (MH-01 / DX-02):** this computes classification only — it never
    /// issues a request, spends budget, or touches `replay_as`/the gate chain, so attaching or
    /// reading relation attrs cannot change any send behavior. Output order is stable and
    /// deterministic (MH-04): owner, each `others` member (in order), `user_c` (if present),
    /// anonymous.
    ///
    /// `Owner` and `Anonymous` are positional (D-06); every other identity is derived against the
    /// owner's `RelationAttrs` via [`RelationClass::derive`] (D-01/D-02/D-07). Identities without
    /// declared attrs default to attribute-free ([`RelationAttrs::default`]).
    pub fn classify_identities(&self, owner: &Identity) -> Vec<IdentityRelation> {
        let owner_attrs = owner.relation().cloned().unwrap_or_default();
        let derive = |id: &Identity| IdentityRelation {
            label: id.label.clone(),
            class: RelationClass::derive(&id.relation().cloned().unwrap_or_default(), &owner_attrs),
        };

        let mut classes = Vec::with_capacity(self.others.len() + 3);
        classes.push(IdentityRelation {
            label: owner.label.clone(),
            class: RelationClass::Owner,
        });
        classes.extend(self.others.iter().map(|o| derive(o)));
        if let Some(uc) = &self.user_c {
            classes.push(derive(uc));
        }
        classes.push(IdentityRelation {
            label: self.anonymous.label.clone(),
            class: RelationClass::Anonymous,
        });
        classes
    }

    /// Human-readable parameter name for a candidate (for finding output).
    fn param_name(candidate: &Candidate) -> String {
        match &candidate.locus {
            Locus::QueryParam(n) => n.clone(),
            Locus::PathSegment(idx) => format!("seg{idx}"),
            Locus::FormField { field, .. } => field.clone(),
            #[cfg(feature = "proto")]
            Locus::JsonBody { path, .. } => path.join("."),
            #[cfg(feature = "inject")]
            Locus::Header { name } => format!("header:{name}"),
            #[cfg(feature = "oast")]
            Locus::XmlBody { .. } => "xml_body".to_string(),
            #[cfg(any(feature = "proto-soap", feature = "proto-grpcweb"))]
            Locus::ProtoBody { .. } => "proto_body".to_string(),
        }
    }

    /// v2 same-object differential replay (IDOR-01..04): replay the verbatim request under
    /// owner → anonymous → each other, reporting when an other identity reads the owner's object
    /// while the resource is not public. Pushes findings and records dedup keys.
    async fn same_object_pass(
        &self,
        candidate: &Candidate,
        harness: &Harness,
        findings: &mut Vec<Finding>,
    ) -> anyhow::Result<()> {
        // 1. Owner leg — replay the verbatim request under the harness's primary identity.
        let owner = harness.owner();
        let op = format!("{} {}", candidate.method, candidate.endpoint_template);
        let owner_res = match harness.replay_as(owner, candidate).await {
            Ok(r) => {
                self.note_answer(RelationClass::Owner, &owner.label, r.status, &r.body);
                r
            }
            Err(e) => return self.refused(RelationClass::Owner, e, &op, Spread::Same),
        };
        // No 2xx object to compare against → nothing to test in the same-object pass. (The status of
        // a cut answer is a fact; only its body is missing.)
        if !(200..300).contains(&owner_res.status) {
            // A throttled owner read, and an owner who is refused (401, 403) or gets a server error
            // at the object, compared nothing: counted. A 404 or a redirect means "no object".
            if is_throttled(&owner_res) {
                self.take(RelationClass::Owner, owner_res, &op, Spread::Same);
            } else if matches!(owner_res.status, 401 | 403 | 500..=599) {
                self.not_judged(RelationClass::Owner, NotJudged::OwnerRefused, &op, Spread::Same);
            }
            return Ok(());
        }
        // A 2xx owner answer that is cut off has no body to compare: the pass ends, the cut is counted.
        let Some(owner_res) = self.take(RelationClass::Owner, owner_res, &op, Spread::Same) else {
            return Ok(());
        };
        self.judged(RelationClass::Owner);

        // 2. Anonymous leg — distinctness precondition (IDOR-04): owner ≈ anonymous ⇒ PUBLIC.
        // A cut or refused anonymous read cannot show that the object is not public: no finding.
        // (A refusal that decides by its status, a cut 401, is an answer.)
        // A throttled anonymous read leaves the finding, capped (`public_unchecked`).
        let mut public_unchecked = false;
        let anon_res = match harness.replay_as(&self.anonymous, candidate).await {
            Ok(r) if is_throttled(&r) => {
                self.not_judged(RelationClass::Anonymous, NotJudged::Throttled, &op, Spread::Alone);
                public_unchecked = true;
                r
            }
            Ok(r) => match self.take(RelationClass::Anonymous, r, &op, Spread::Same) {
                Some(r) => r,
                None => return Ok(()),
            },
            Err(e) => {
                self.refused(RelationClass::Anonymous, e, &op, Spread::Same)?;
                return Ok(());
            }
        };
        if !public_unchecked {
            self.judged(RelationClass::Anonymous);
        }
        // only a whole answer can be the owner's object
        if !public_unchecked && anon_res.end == BodyEnd::Complete && similarity(&owner_res.body, &anon_res.body) >= self.threshold {
            return Ok(());
        }

        // 3. Other legs — a 2xx body that matches the owner's object is the IDOR signal.
        let param = Self::param_name(candidate);
        for other in &self.others {
            let other_res = match harness.replay_as(other, candidate).await {
                Ok(r) => {
                    self.note_answer(RelationClass::PeerSameTenant, &other.label, r.status, &r.body);
                    r
                }
                Err(e) => {
                    self.refused(RelationClass::PeerSameTenant, e, &op, Spread::Same)?;
                    continue;
                }
            };

            // A cut answer is neither the owner's object nor a different one: not judged, unless its
            // status decides.
            let Some(other_res) = self.take(RelationClass::PeerSameTenant, other_res, &op, Spread::Same) else {
                continue;
            };
            // The owner's object was there, and this answer is decided (by its status or its body).
            self.judged(RelationClass::PeerSameTenant);

            // Denied baseline: proper per-object authz rejects the other identity.
            if other_res.status == 401 || other_res.status == 403 {
                continue;
            }
            if !(200..300).contains(&other_res.status) {
                continue;
            }

            // Divergent content ⇒ the other identity did not get the owner's object.
            let score = similarity(&owner_res.body, &other_res.body);
            if score < self.threshold {
                continue;
            }

            // userC, as in the cross-object pass: the same object for userC is shared or personalized
            // content, not a leak. Without a decided answer of userC (or without userC) the finding
            // stays and says what was not excluded.
            let control_note: Option<String>;
            if let Some(uc) = &self.user_c {
                let mut control = Control::Unread;
                match harness.replay_as(uc, candidate).await {
                    Ok(c) => {
                        self.note_answer(RelationClass::PeerSameTenant, &uc.label, c.status, &c.body);
                        if c.end == BodyEnd::Complete && !is_throttled(&c) {
                            if (200..300).contains(&c.status) && similarity(&owner_res.body, &c.body) >= self.threshold {
                                continue;
                            }
                            control = if is_refusal_pending(&c) {
                                Control::Refusal
                            } else if self.control_usable(&c, Some(&anon_res)) {
                                Control::Confirmed
                            } else {
                                Control::Unusable
                            };
                        }
                    }
                    Err(e) => self.refused(RelationClass::PeerSameTenant, e, &op, Spread::Same)?,
                }
                if control == Control::Refusal {
                    control = if self.alive.lock().contains(&uc.label) { Control::Confirmed } else { Control::Unusable };
                }
                control_note = match control {
                    Control::Confirmed => None,
                    Control::Unread => Some("userC check not made".to_string()),
                    _ => Some(CONTROL_UNUSABLE.to_string()),
                };
            } else {
                control_note = Some("no userC — personalization not excluded".to_string());
            }
            // Dedup (one finding per endpoint × identity pair; a finding without the public check has
            // its own key, so a later checked one is still reported).
            let triple = format!(
                "{}|{}|{}{}",
                candidate.endpoint_template,
                owner.label,
                other.label,
                if public_unchecked { "|capped" } else { "" }
            );
            {
                let mut seen = self.seen.lock();
                // a pair that is already reported in full is not reported again, weaker
                if public_unchecked && seen.contains(triple.trim_end_matches("|capped")) {
                    continue;
                }
                if !seen.insert(triple) {
                    continue;
                }
            }

            let confidence = if score >= self.firm_threshold {
                Confidence::Firm
            } else {
                Confidence::Tentative
            };
            let (severity, confidence) = cap_unchecked(Severity::High, confidence, public_unchecked);
            let (severity, confidence) = if self.user_c.is_some() && control_note.is_some() {
                cap_unchecked(severity, confidence, true)
            } else {
                (severity, confidence)
            };
            let anon_note = format!("status {}", anon_res.status);
            let evidence: String = format!(
                "cross-identity read at {}: owner='{}'({}) and other='{}'({}) returned the same object \
                 (similarity {:.2}); anonymous {}",
                short_path(&candidate.url),
                owner.label,
                owner_res.status,
                other.label,
                other_res.status,
                score,
                anon_note,
            )
            .chars()
            .take(200)
            .collect();
            // the control note first: the public check note stays the last words of the evidence
            let evidence = match &control_note {
                Some(n) => with_note(evidence, true, n),
                None => evidence,
            };
            let evidence = with_note(evidence, public_unchecked, PUBLIC_UNCHECKED);

            findings.push(Finding {
                kind: "idor".to_string(),
                severity,
                confidence,
                cwe: Some(639),
                endpoint: candidate.endpoint_template.clone(),
                param: param.clone(),
                payload: String::new(),
                evidence,
                request: other_res.request.with_identity_note(&other.label),
            });
        }
        Ok(())
    }

    /// v4 cross-object BOLA pass (BOLA-01..04): parse the observed id at the locus, enumerate a
    /// bounded, deterministic sibling window, and report when the reader (owner) reads an *other*
    /// identity's different **private** object — with the per-enumerated-id false-positive guards
    /// and the userC-gated honesty contract (RT:BLOCKER-2). All reads go through the reserved budget
    /// partition via GET-only [`Harness::replay_as_metered`], so this never touches the shared detect
    /// budget and never writes.
    async fn cross_object_pass(
        &self,
        candidate: &Candidate,
        harness: &Harness,
        findings: &mut Vec<Finding>,
    ) -> anyhow::Result<()> {
        // Enumeration is GET-only (BOLA-02): a non-GET candidate is never enumerated.
        if candidate.method.to_uppercase() != "GET" {
            return Ok(());
        }
        let Ok(base_url) = url::Url::parse(&candidate.url) else {
            return Ok(());
        };
        let Some(raw) = locus_value(&base_url, &candidate.locus) else {
            return Ok(());
        };
        // Parse the numeric component; UUID/opaque/hashid are recorded non-enumerable + skipped.
        let (prefix, base, suffix) = match parse_id(&raw) {
            IdShape::Numeric {
                prefix,
                base,
                suffix,
            } => (prefix, base, suffix),
            IdShape::NonEnumerable => return Ok(()),
        };

        let window = enum_window_ids(base, self.enum_window, self.enum_max);
        if window.is_empty() {
            return Ok(());
        }
        let owner = harness.owner();

        // A window whose every finding is already reported in full (the plain key of each peer and
        // of each configured relation of this endpoint) would only be read again: skip it. A capped
        // key does not count; its window may still produce the full finding.
        let template = &candidate.endpoint_template;
        let mut keys: Vec<String> = self.others.iter().map(|o| format!("{template}|{}|{}", owner.label, o.label)).collect();
        if let Some(t) = &self.relations.cross_tenant {
            keys.push(format!("{template}|{}|{}|xtenant", owner.label, t.trial.label));
        }
        if let Some(t) = &self.relations.lower_role {
            keys.push(format!("{template}|{}|{}|bfla", owner.label, t.trial.label));
        }
        if let Some(t) = &self.relations.revoked {
            keys.push(format!("{template}|{}|{}|lifecycle", owner.label, t.label));
        }
        if !keys.is_empty() && keys.iter().all(|k| self.seen.lock().contains(k)) {
            return Ok(());
        }

        // Guard (b) — reader soft-404/not-found template: probe a near-certainly-absent sentinel id.
        // A probe that was cut or refused is made once more with another offset; when that fails too
        // the check was not made, and the findings of this window say so (`unchecked`).
        let mut reader_absent = None;
        for offset in [SENTINEL_OFFSET, SENTINEL_OFFSET_RETRY] {
            let sentinel_val = format!("{prefix}{}{suffix}", base.wrapping_add(offset));
            let Some(u) = rebuild_sibling_url(&base_url, &candidate.locus, &sentinel_val) else {
                break;
            };
            reader_absent = self
                .enum_replay(harness, owner, &u, candidate, RelationClass::Owner, Spread::Alone)
                .await?
                .whole();
            // A server error (any 5xx) on the absent id says nothing about what an absent id looks
            // like: the check was not made, and the id is read at the other offset.
            if let Some(r) = &reader_absent
                && r.status >= 500
            {
                self.not_judged(RelationClass::Owner, NotJudged::Throttled, &format!("GET {}", candidate.endpoint_template), Spread::Alone);
                reader_absent = None;
            }
            if reader_absent.is_some() {
                break;
            }
        }
        let unchecked = reader_absent.is_none();

        // Reader + anonymous reads across the window (collected up front for guard c).
        let mut reads: Vec<SiblingRead> = Vec::new();
        let mut enforcement_witness = false;
        for &id in &window {
            let val = format!("{prefix}{id}{suffix}");
            let Some(url) = rebuild_sibling_url(&base_url, &candidate.locus, &val) else {
                continue;
            };
            let reader = self
                .enum_replay(harness, owner, &url, candidate, RelationClass::Owner, Spread::Cross)
                .await?
                .whole();
            let anon_read = self
                .enum_replay(harness, &self.anonymous, &url, candidate, RelationClass::Anonymous, Spread::Cross)
                .await?;
            // a cut or refused anonymous read cannot show that the object is not public
            let anon_throttled = matches!(anon_read, Read::Throttled);
            let anon_cut = anon_throttled || matches!(anon_read, Read::Cut | Read::Refused);
            let anon = anon_read.whole();
            // the owner's object is there: the anonymous answer is a judged comparison
            if reader.as_ref().is_some_and(|r| (200..300).contains(&r.status) && !self.looks_absent(r, &reader_absent)) {
                self.judged(RelationClass::Owner);
                if anon.is_some() {
                    self.judged(RelationClass::Anonymous);
                }
            }
            for r in [reader.as_ref(), anon.as_ref()].into_iter().flatten() {
                if is_enforcement_signal(r) {
                    enforcement_witness = true;
                }
            }
            reads.push(SiblingRead {
                id,
                url,
                reader,
                anon,
                anon_cut,
                anon_throttled,
            });
        }

        // Guard (c) — generic-template/object-distinctness: if the reader gets ≥2 successful,
        // present reads that are all mutually near-identical, one page is served for every id → the
        // matches are meaningless → suppress the whole locus.
        let ok_bodies: Vec<&str> = reads
            .iter()
            .filter_map(|r| r.reader.as_ref())
            .filter(|res| {
                (200..300).contains(&res.status) && !self.looks_absent(res, &reader_absent)
            })
            .map(|res| res.body.as_str())
            .collect();
        if ok_bodies.len() >= 2 && all_mutually_similar(&ok_bodies, self.threshold) {
            return Ok(());
        }

        let param = Self::param_name(candidate);
        for other in &self.others {
            // Dedup: one finding per (endpoint, owner, other). Already emitted (e.g. by the
            // same-object pass) ⇒ skip; the leak is reported once per endpoint × identity-pair.
            let key = format!(
                "{}|{}|{}",
                candidate.endpoint_template, owner.label, other.label
            );
            if self.seen.lock().contains(&key) {
                continue;
            }

            let mut leaks = Leaks::default();

            for sr in &reads {
                let Some(reader) = &sr.reader else { continue };
                // Reader must have a distinct, present, non-absent 2xx object.
                if !(200..300).contains(&reader.status) || self.looks_absent(reader, &reader_absent)
                {
                    continue;
                }
                // A cut anonymous read cannot show that the object is not public: not judged.
                if sr.anon_cut && !sr.anon_throttled {
                    continue;
                }
                // Guard (a) — active per-id anonymous read: anon ≈ reader ⇒ PUBLIC/shared → out.
                if let Some(a) = &sr.anon
                    && (200..300).contains(&a.status)
                    && similarity(&reader.body, &a.body) >= self.threshold
                {
                    continue;
                }
                // Owner-evidence: `other` must legitimately read this sibling as a private 2xx object.
                let Some(evid) = self
                    .enum_replay(harness, other, &sr.url, candidate, RelationClass::PeerSameTenant, Spread::Cross)
                    .await?
                    .whole()
                else {
                    continue;
                };
                // the owner's object was there, and this answer is decided (by its status or body)
                self.judged(RelationClass::PeerSameTenant);
                if is_enforcement_signal(&evid) {
                    enforcement_witness = true;
                }
                if !(200..300).contains(&evid.status) || self.looks_absent(&evid, &reader_absent) {
                    continue;
                }
                // the page every foreign id gets is a refusal, not the private object of this one
                if self.is_foreign_page(&evid.body, &reads, sr.id, &reader_absent) {
                    continue;
                }
                // Match: reader's fingerprint must match the owner-evidence PRIVATE object.
                let score = similarity(&reader.body, &evid.body);
                if score < self.threshold {
                    continue;
                }

                // Triad noise-subtraction (userC, RT:BLOCKER-2): a genuine leak requires that a
                // third non-owner control does NOT see the same object (authz enforced against C but
                // bypassed for the reader). userC ≈ reader ⇒ shared/personalized content, the paper's
                // dominant FP → suppress. WITHOUT userC, or with a userC that gave no decided answer,
                // we cannot subtract → the finding stays, capped at Medium/Tentative with a note.
                let control = if let Some(uc) = &self.user_c {
                    match self
                        .enum_replay(harness, uc, &sr.url, candidate, RelationClass::PeerSameTenant, Spread::Cross)
                        .await?
                    {
                        Read::Whole(c) => {
                            // the enforcement witness is any identity's 401/403, userC's included
                            if is_enforcement_signal(&c) {
                                enforcement_witness = true;
                            }
                            let same = similarity(&reader.body, &c.body) >= self.threshold;
                            if same && (200..300).contains(&c.status) {
                                // userC saw the same page ⇒ personalization/shared noise, not a leak,
                                // whatever text the page holds (it is compared before it is judged)
                                continue;
                            }
                            if is_refusal_pending(&c) {
                                Control::Refusal
                            } else if !self.control_usable(&c, sr.anon.as_ref()) {
                                Control::Unusable
                            } else if same {
                                continue;
                            } else {
                                Control::Confirmed
                            }
                        }
                        _ => Control::Unread,
                    }
                } else {
                    Control::None
                };

                leaks.push(sr.id, score, reader.request.clone().with_identity_note(&owner.label), !sr.anon_throttled, control);
            }

            if let Some(uc) = &self.user_c {
                leaks.settle(self.alive.lock().contains(&uc.label));
            }
            if leaks.is_empty() {
                continue;
            }
            let Some(request) = leaks.request() else {
                continue;
            };
            let best_score = leaks.best_score();

            // Honesty contract (RT:BLOCKER-2): High/Firm ONLY when userC noise-subtraction confirmed
            // the leak AND a per-object enforcement witness fired. Otherwise cap at Medium/Tentative.
            let (severity, confidence) = if leaks.confirmed() && enforcement_witness && !unchecked && !leaks.capped() {
                let conf = if best_score >= self.firm_threshold {
                    Confidence::Firm
                } else {
                    Confidence::Tentative
                };
                (Severity::High, conf)
            } else {
                (Severity::Medium, Confidence::Tentative)
            };

            // Claim the dedup key (endpoint × identity-pair; a capped finding has its own) and emit ONE
            // finding listing leaked ids.
            if !self.seen.lock().insert(leaks.key(&key, unchecked, self.user_c.is_some())) {
                continue;
            }
            let ids_str = leaks
                .ids()
                .iter()
                .map(u64::to_string)
                .collect::<Vec<_>>()
                .join(",");
            // said only when a userC answer confirmed; otherwise the control note says what is missing
            let triad_note = if leaks.confirmed() {
                "; userC triad noise-subtraction applied"
            } else if self.user_c.is_none() {
                "; no userC — personalization NOT excluded (capped Medium/Tentative)"
            } else {
                ""
            };
            let evidence: String = format!(
                "cross-object BOLA at {}: reader='{}' enumerated + read other='{}'s private object(s) \
                 id[{}] (similarity {:.2}); enforcement-witness={enforcement_witness}{triad_note}",
                short_path(&candidate.endpoint_template), owner.label, other.label, ids_str, best_score,
            )
            .chars()
            .take(240)
            .collect();
            let evidence = with_public_note(with_unchecked_note(evidence, unchecked), leaks.unchecked());
            let evidence = match leaks.control_note("userC").filter(|_| self.user_c.is_some()) {
                Some(n) => with_note(evidence, true, &n),
                None => evidence,
            };
            let evidence = leaks.with_control_gap(evidence);

            findings.push(Finding {
                kind: "idor".to_string(),
                severity,
                confidence,
                cwe: Some(639),
                endpoint: candidate.endpoint_template.clone(),
                param: param.clone(),
                payload: String::new(),
                evidence,
                request,
            });
        }

        // ── P30 widened relational-authz matrix (AUTHZ-01..05) ──────────────────────────────
        // Reuse the SAME owner+anon window `reads`, the SAME `reader_absent`/`looks_absent`/
        // `all_mutually_similar` guards (already fired above), and the SAME enforcement witness. The
        // trial/control windows are enumerated ONCE per identity and classified against ALL relations
        // in a FIXED order (cross-tenant → BFLA → lifecycle) — no per-relation re-enumeration
        // (AUTHZ-05), no HashMap-iteration order in finding order (determinism).
        self.classify_relations(
            candidate,
            harness,
            &reads,
            &reader_absent,
            enforcement_witness,
            findings,
        )
        .await?;
        Ok(())
    }

    /// P30 orchestrator: classify the reused owner+anon window against ALL widened relations in a
    /// FIXED order (cross-tenant → BFLA → lifecycle). Each trial/control window is enumerated ONCE
    /// (AUTHZ-05); the order is deterministic (no HashMap-iteration leak into finding order).
    async fn classify_relations(
        &self,
        candidate: &Candidate,
        harness: &Harness,
        reads: &[SiblingRead],
        reader_absent: &Option<HarnessResult>,
        base_witness: bool,
        findings: &mut Vec<Finding>,
    ) -> anyhow::Result<()> {
        self.classify_cross_tenant(
            candidate,
            harness,
            reads,
            reader_absent,
            base_witness,
            findings,
        )
        .await?;
        self.classify_bfla(candidate, harness, reads, reader_absent, findings)
            .await?;
        self.classify_lifecycle(candidate, harness, reads, reader_absent, findings)
            .await?;
        Ok(())
    }

    /// Enumerate `identity`'s reads across the SAME sibling window as `reads` (reusing each sibling's
    /// URL), ONCE — through the reserved [`EnumBudget`] via [`Harness::replay_as_metered`]. Aligned by
    /// index with `reads` (AUTHZ-05: fetch-once, classify-against-all).
    async fn enum_window_for(
        &self,
        harness: &Harness,
        identity: &Identity,
        reads: &[SiblingRead],
        candidate: &Candidate,
        class: RelationClass,
    ) -> anyhow::Result<Vec<Option<HarnessResult>>> {
        let mut out = Vec::with_capacity(reads.len());
        for sr in reads {
            out.push(
                self.enum_replay(harness, identity, &sr.url, candidate, class, Spread::Cross)
                    .await?
                    .whole(),
            );
        }
        Ok(out)
    }

    /// The owner's PRIVATE-object fingerprints across the window (the positive control): siblings
    /// where the owner read is a present, distinct, non-absent 2xx that is NOT public (anon ≉ owner).
    /// Reused by every relation classifier as `f_owner` (research §Per-relation oracle logic).
    fn owner_fingerprints<'a>(
        &self,
        reads: &'a [SiblingRead],
        reader_absent: &Option<HarnessResult>,
    ) -> Vec<(usize, &'a HarnessResult)> {
        let mut out = Vec::new();
        for (i, sr) in reads.iter().enumerate() {
            let Some(r) = &sr.reader else { continue };
            if !(200..300).contains(&r.status) || self.looks_absent(r, reader_absent) {
                continue;
            }
            // A cut anonymous read cannot show the object is private: not a fingerprint. A throttled
            // one stays: its finding is capped (see `Leaks`).
            if sr.anon_cut && !sr.anon_throttled {
                continue;
            }
            // Public guard (per id): anon ≈ owner ⇒ PUBLIC/shared, not a private object.
            if let Some(a) = &sr.anon
                && (200..300).contains(&a.status)
                && similarity(&r.body, &a.body) >= self.threshold
            {
                continue;
            }
            out.push((i, r));
        }
        out
    }

    /// Cross-tenant isolation oracle (AUTHZ-01): `trialB` reading the owner(tenant-A)'s object while
    /// the `ctrlB2` tenant-noise control does NOT. Globally-shared/per-tenant-identical content
    /// (ctrlB2 also sees it) is suppressed (the §V-C FP, tenant-scaled).
    /// `SECURITY_BOUNDARY_VIOLATION_VALIDATED` (§13.7(3)) only on the full RT:MAJOR-2 conjunction:
    /// full control set (ctrlB2 subtraction confirmed + enforcement witness) + ≥2 tenant namespaces
    /// in-window + trialB-sees/ctrlB2-doesn't. ctrlB2 absent ⇒ capped Medium/Tentative (RT:MAJOR-3).
    async fn classify_cross_tenant(
        &self,
        candidate: &Candidate,
        harness: &Harness,
        reads: &[SiblingRead],
        reader_absent: &Option<HarnessResult>,
        base_witness: bool,
        findings: &mut Vec<Finding>,
    ) -> anyhow::Result<()> {
        let Some(t) = &self.relations.cross_tenant else {
            return Ok(());
        };
        let owner = harness.owner();
        let key = format!(
            "{}|{}|{}|xtenant",
            candidate.endpoint_template, owner.label, t.trial.label
        );
        if self.seen.lock().contains(&key) {
            return Ok(());
        }

        let trial_w = self
            .enum_window_for(harness, &t.trial, reads, candidate, RelationClass::CrossTenant)
            .await?;
        let ctrl_w = match &t.control {
            Some(c) => Some(
                self.enum_window_for(harness, c, reads, candidate, RelationClass::CrossTenant)
                    .await?,
            ),
            None => None,
        };

        let unchecked = reader_absent.is_none();
        // Enforcement witness: any 401/403/deny-kw across owner/anon (base) or trialB/ctrlB2 reads.
        let mut witness = base_witness;
        for r in trial_w.iter().flatten() {
            if is_enforcement_signal(r) {
                witness = true;
            }
        }
        if let Some(cw) = &ctrl_w {
            for r in cw.iter().flatten() {
                if is_enforcement_signal(r) {
                    witness = true;
                }
            }
        }

        // ≥2 distinct tenant namespaces observed in-window (the app models tenant isolation).
        let mut bodies: Vec<&str> = Vec::new();
        for sr in reads {
            if let Some(r) = &sr.reader
                && (200..300).contains(&r.status)
            {
                bodies.push(&r.body);
            }
        }
        for r in trial_w.iter().flatten() {
            if (200..300).contains(&r.status) {
                bodies.push(&r.body);
            }
        }
        if let Some(cw) = &ctrl_w {
            for r in cw.iter().flatten() {
                if (200..300).contains(&r.status) {
                    bodies.push(&r.body);
                }
            }
        }
        let namespaces = tenant_namespaces(&bodies);

        let mut leaks = Leaks::default();
        for (i, f_owner) in self.owner_fingerprints(reads, reader_absent) {
            let Some(tb) = &trial_w[i] else { continue };
            // the owner's object was there and this answer is decided, by its status or its body
            self.judged(RelationClass::CrossTenant);
            if !(200..300).contains(&tb.status) || self.looks_absent(tb, reader_absent) {
                continue;
            }
            // Leak signal: trialB obtained tenant-A's object.
            let score = similarity(&f_owner.body, &tb.body);
            if score < self.threshold {
                continue;
            }
            // Tenant noise-subtraction (ctrlB2). ctrlB2 also sees it ⇒ globally-shared ⇒ suppress.
            let mut control = Control::None;
            if t.control.is_some() {
                control = match ctrl_w.as_ref().and_then(|cw| cw[i].as_ref()) {
                    Some(c)
                        if (200..300).contains(&c.status)
                            && !self.looks_absent(c, reader_absent)
                            && similarity(&f_owner.body, &c.body) >= self.threshold =>
                    {
                        continue; // globally-shared / per-tenant-identical ⇒ NOT a tenant-A leak.
                    }
                    Some(c) if self.control_usable(c, reads[i].anon.as_ref()) => Control::Confirmed, // ctrlB2 denied/distinct ⇒ isolation confirmed.
                    Some(c) if is_refusal_pending(c) => Control::Refusal, // a 401/400/redirect: a refusal when the login works
                    Some(_) => Control::Unusable, // a 5xx, a 408/429...: confirms nothing (caps below).
                    None => Control::Unread, // ctrlB2 unread ⇒ subtraction not confirmed (caps below).
                };
            }
            leaks.push(reads[i].id, score, tb.request.clone().with_identity_note(&t.trial.label), !reads[i].anon_throttled, control);
        }
        if let Some(c) = &t.control {
            leaks.settle(self.alive.lock().contains(&c.label));
        }
        if leaks.is_empty() {
            return Ok(());
        }
        let Some(request) = leaks.request() else {
            return Ok(());
        };
        let best_score = leaks.best_score();

        // RT:MAJOR-2 / RT:MAJOR-3 finding class + honesty cap.
        let full_control = leaks.confirmed() && witness; // implies ctrlB2 configured.
        let validated = full_control && namespaces >= 2 && !unchecked && !leaks.capped();
        let (kind, severity, confidence, note) = if validated {
            let conf = if best_score >= self.firm_threshold {
                Confidence::Firm
            } else {
                Confidence::Tentative
            };
            (
                "security_boundary_violation_validated",
                Severity::High,
                conf,
                "SECURITY_BOUNDARY_VIOLATION_VALIDATED (§13.7(3)): ctrlB2 subtraction + enforcement witness + >=2 tenant namespaces",
            )
        } else if t.control.is_none() {
            (
                "suspicious_access_differential",
                Severity::Medium,
                Confidence::Tentative,
                "tenant noise-control absent — personalization not excluded (capped Medium/Tentative)",
            )
        } else {
            (
                "suspicious_access_differential",
                Severity::Medium,
                Confidence::Tentative,
                "cross-tenant differential lacks full §13.7(3) boundary (capped Medium/Tentative)",
            )
        };
        if !self.seen.lock().insert(leaks.key(&key, unchecked, t.control.is_some())) {
            return Ok(());
        }
        let ids_str = leaks
            .ids()
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let evidence: String = format!(
            "cross-tenant AUTHZ-01 at {}: trialB='{}' read owner='{}'s tenant-A object(s) id[{}] \
             (similarity {:.2}); tenant-namespaces={namespaces}; enforcement-witness={witness}; {note}",
            short_path(&candidate.endpoint_template), t.trial.label, owner.label, ids_str, best_score,
        )
        .chars()
        .take(240)
        .collect();
        let evidence = with_public_note(with_unchecked_note(evidence, unchecked), leaks.unchecked());
        let evidence = match leaks.control_note("ctrlB2").filter(|_| t.control.is_some() && !validated) {
            Some(n) => with_note(evidence, true, &n),
            None => evidence,
        };
        let evidence = leaks.with_control_gap(evidence);
        findings.push(Finding {
            kind: kind.to_string(),
            severity,
            confidence,
            cwe: Some(639),
            endpoint: candidate.endpoint_template.clone(),
            param: Self::param_name(candidate),
            payload: String::new(),
            evidence,
            request,
        });
        Ok(())
    }

    /// Read-only lower-privilege BFLA oracle (AUTHZ-02): `trialLow` reading the owner's high-context
    /// object. The role-restriction witness fires ONLY on `trialLow`'s OWN in-window enforcement
    /// denials (RT:MAJOR-1) — owner/anon denials NEVER satisfy it; without it the endpoint is
    /// open-by-design ⇒ suppress. `ctrlLow2` confirms the access is role-general. Emits
    /// `SUSPICIOUS_ACCESS_DIFFERENTIAL` (no generic boundary for role); never admin-always /
    /// same-role-denied.
    async fn classify_bfla(
        &self,
        candidate: &Candidate,
        harness: &Harness,
        reads: &[SiblingRead],
        reader_absent: &Option<HarnessResult>,
        findings: &mut Vec<Finding>,
    ) -> anyhow::Result<()> {
        let Some(t) = &self.relations.lower_role else {
            return Ok(());
        };
        let owner = harness.owner();
        let key = format!(
            "{}|{}|{}|bfla",
            candidate.endpoint_template, owner.label, t.trial.label
        );
        if self.seen.lock().contains(&key) {
            return Ok(());
        }

        let trial_w = self
            .enum_window_for(harness, &t.trial, reads, candidate, RelationClass::LowerRole)
            .await?;
        let ctrl_w = match &t.control {
            Some(c) => Some(
                self.enum_window_for(harness, c, reads, candidate, RelationClass::LowerRole)
                    .await?,
            ),
            None => None,
        };

        let unchecked = reader_absent.is_none();
        // Role-restriction witness (RT:MAJOR-1): SEPARATE bool, fired ONLY by trialLow's OWN denials.
        let role_witness = trial_w.iter().flatten().any(is_enforcement_signal);

        let mut leaks = Leaks::default();
        for (i, f_owner) in self.owner_fingerprints(reads, reader_absent) {
            let Some(tl) = &trial_w[i] else { continue };
            // the owner's object was there and this answer is decided, by its status or its body
            self.judged(RelationClass::LowerRole);
            if tl.status == 401 || tl.status == 403 {
                continue; // denied baseline — proper role enforcement here.
            }
            if !(200..300).contains(&tl.status) || self.looks_absent(tl, reader_absent) {
                continue;
            }
            let score = similarity(&f_owner.body, &tl.body);
            if score < self.threshold || self.is_foreign_page(&tl.body, reads, reads[i].id, reader_absent) {
                continue;
            }
            // ctrlLow2 role-noise: a second low-priv user ALSO reads it ⇒ role-general access.
            let role_general = match ctrl_w.as_ref().and_then(|cw| cw[i].as_ref()) {
                Some(c)
                    if (200..300).contains(&c.status) && !self.looks_absent(c, reader_absent) =>
                {
                    similarity(&f_owner.body, &c.body) >= self.threshold
                }
                _ => false,
            };
            // for ctrlLow2 "confirms" means reading the SAME object: a failed read just does not
            let control = if role_general { Control::Confirmed } else { Control::None };
            leaks.push(reads[i].id, score, tl.request.clone().with_identity_note(&t.trial.label), !reads[i].anon_throttled, control);
        }
        if leaks.is_empty() {
            return Ok(());
        }
        // Mandatory role-restriction witness — no witness ⇒ open-by-design ⇒ suppress (RT:MAJOR-1).
        if !role_witness {
            return Ok(());
        }
        let Some(request) = leaks.request() else {
            return Ok(());
        };
        let best_score = leaks.best_score();

        // Honesty cap: High iff ctrlLow2 confirmed role-general AND the witness fired; else Medium.
        let (severity, confidence, note) = if leaks.confirmed() && t.control.is_some() && !unchecked && !leaks.capped() {
            let conf = if best_score >= self.firm_threshold {
                Confidence::Firm
            } else {
                Confidence::Tentative
            };
            (
                Severity::High,
                conf,
                "role-general access + role-restriction witness (trialLow denied elsewhere)",
            )
        } else if t.control.is_none() {
            (
                Severity::Medium,
                Confidence::Tentative,
                "role noise-control absent — role-general not confirmed (capped Medium/Tentative)",
            )
        } else {
            (
                Severity::Medium,
                Confidence::Tentative,
                "ctrlLow2 did not confirm role-general access (capped Medium/Tentative)",
            )
        };
        if !self.seen.lock().insert(leaks.key(&key, unchecked, t.control.is_some())) {
            return Ok(());
        }
        let ids_str = leaks
            .ids()
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let evidence: String = format!(
            "read-only BFLA AUTHZ-02 at {}: trialLow='{}' read owner='{}'s high-context object(s) \
             id[{}] (similarity {:.2}); role-restriction-witness={role_witness}; \
             SUSPICIOUS_ACCESS_DIFFERENTIAL; {note}",
            short_path(&candidate.endpoint_template), t.trial.label, owner.label, ids_str, best_score,
        )
        .chars()
        .take(240)
        .collect();
        let evidence = with_public_note(with_unchecked_note(evidence, unchecked), leaks.unchecked());
        let evidence = leaks.with_control_gap(evidence);
        findings.push(Finding {
            kind: "suspicious_access_differential".to_string(),
            severity,
            confidence,
            cwe: Some(285),
            endpoint: candidate.endpoint_template.clone(),
            param: Self::param_name(candidate),
            payload: String::new(),
            evidence,
            request,
        });
        Ok(())
    }

    /// Lifecycle/revoked oracle (AUTHZ-03) — off by default (runs only with an operator revoked
    /// identity). Requires the **revocation-took-effect control** (the revoked session denied on a
    /// known-protected in-window endpoint where anon is also denied) — else INCONCLUSIVE (no finding).
    /// Then a stale access (revoked still reads the owner's private object, sim≥τ) is
    /// revocation-not-enforced (CWE-613). Owner/G1 is the same-principal noise control.
    async fn classify_lifecycle(
        &self,
        candidate: &Candidate,
        harness: &Harness,
        reads: &[SiblingRead],
        reader_absent: &Option<HarnessResult>,
        findings: &mut Vec<Finding>,
    ) -> anyhow::Result<()> {
        let Some(revoked) = &self.relations.revoked else {
            return Ok(()); // no revoked credential ⇒ coverage reports "not assessed"; no pass.
        };
        let owner = harness.owner();
        let key = format!(
            "{}|{}|{}|lifecycle",
            candidate.endpoint_template, owner.label, revoked.label
        );
        if self.seen.lock().contains(&key) {
            return Ok(());
        }

        let unchecked = reader_absent.is_none();
        let rev_w = self
            .enum_window_for(harness, revoked, reads, candidate, RelationClass::Revoked)
            .await?;

        // Revocation-took-effect control (mandatory): the revoked session denied on a known-protected
        // endpoint (a sibling where anon is ALSO denied). Absent it ⇒ INCONCLUSIVE.
        let mut took_effect = false;
        for (i, sr) in reads.iter().enumerate() {
            let anon_denied = sr.anon.as_ref().is_some_and(is_enforcement_signal);
            let rev_denied = rev_w[i].as_ref().is_some_and(is_enforcement_signal);
            if anon_denied && rev_denied {
                took_effect = true;
            }
        }
        if !took_effect {
            // A throttled anonymous read is no denial: the control stays inconclusive, and the row
            // names the throttled reads as the reason.
            let op = format!("GET {}", candidate.endpoint_template);
            for _ in reads.iter().filter(|sr| sr.anon_throttled) {
                self.not_judged(RelationClass::Revoked, NotJudged::Throttled, &op, Spread::Alone);
            }
            // The revoked session got an answer at the owner's objects and nothing showed that the
            // revocation took effect: each such object is not judged (no finding, and no "no object
            // to compare"). A sibling whose anonymous read was throttled is counted above already.
            for (i, _) in self.owner_fingerprints(reads, reader_absent) {
                if rev_w[i].is_some() && !reads[i].anon_throttled {
                    self.not_judged(RelationClass::Revoked, NotJudged::RevocationNotConfirmed, &op, Spread::Alone);
                }
            }
            return Ok(()); // cannot confirm revocation took effect ⇒ INCONCLUSIVE (never "clean").
        }

        // Stale-access signal: the revoked session still reads the owner's private object.
        let mut leaks = Leaks::default();
        for (i, f_owner) in self.owner_fingerprints(reads, reader_absent) {
            let Some(rv) = &rev_w[i] else { continue };
            // the owner's object was there and this answer is decided, by its status or its body
            self.judged(RelationClass::Revoked);
            if !(200..300).contains(&rv.status) || self.looks_absent(rv, reader_absent) {
                continue;
            }
            let score = similarity(&f_owner.body, &rv.body);
            if score < self.threshold {
                continue;
            }
            leaks.push(reads[i].id, score, rv.request.clone().with_identity_note(&revoked.label), !reads[i].anon_throttled, Control::None);
        }
        if leaks.is_empty() {
            return Ok(());
        }
        let Some(request) = leaks.request() else {
            return Ok(());
        };
        let best_score = leaks.best_score();

        // took-effect control satisfied + stale access ⇒ genuine revocation-not-enforced (CWE-613).
        let confidence = if best_score >= self.firm_threshold {
            Confidence::Firm
        } else {
            Confidence::Tentative
        };
        let (severity, confidence) = cap_unchecked(Severity::High, confidence, unchecked || leaks.capped());
        if !self.seen.lock().insert(leaks.key(&key, unchecked, false)) {
            return Ok(());
        }
        let ids_str = leaks
            .ids()
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let evidence: String = format!(
            "lifecycle AUTHZ-03 at {}: revoked='{}' still read owner='{}'s protected object(s) id[{}] \
             (similarity {:.2}); revocation-took-effect control satisfied; CWE-613; \
             SUSPICIOUS_ACCESS_DIFFERENTIAL (revocation-not-enforced)",
            short_path(&candidate.endpoint_template), revoked.label, owner.label, ids_str, best_score,
        )
        .chars()
        .take(240)
        .collect();
        let evidence = with_public_note(with_unchecked_note(evidence, unchecked), leaks.unchecked());
        findings.push(Finding {
            kind: "suspicious_access_differential".to_string(),
            severity,
            confidence,
            cwe: Some(613),
            endpoint: candidate.endpoint_template.clone(),
            param: Self::param_name(candidate),
            payload: String::new(),
            evidence,
            request,
        });
        Ok(())
    }

    /// Replay a sibling URL under `identity` through the reserved enumeration budget (GET-only).
    /// A gate denial (scope/method/destructive/budget-exhausted) and a cut answer yield no data and
    /// are counted for `class`; only an underlying request error propagates.
    async fn enum_replay(
        &self,
        harness: &Harness,
        identity: &Identity,
        url: &str,
        template: &Candidate,
        class: RelationClass,
        spread: Spread,
    ) -> anyhow::Result<Read> {
        let cand = Candidate {
            method: "GET".to_string(),
            url: url.to_string(),
            locus: template.locus.clone(),
            endpoint_template: template.endpoint_template.clone(),
        };
        let op = format!("GET {}", template.endpoint_template);
        let answer = harness.replay_as_metered(identity, &cand, &self.enum_budget).await;
        if let Ok(r) = &answer {
            self.note_answer(class, &identity.label, r.status, &r.body);
        }
        match answer {
            Ok(r) if class == RelationClass::Anonymous && is_throttled(&r) => {
                self.not_judged(class, NotJudged::Throttled, &op, Spread::Alone);
                Ok(Read::Throttled)
            }
            Ok(r) => Ok(match self.take(class, r, &op, spread) {
                Some(r) => Read::Whole(Box::new(r)),
                None => Read::Cut,
            }),
            Err(e) => {
                self.refused(class, e, &op, spread)?;
                Ok(Read::Refused)
            }
        }
    }

    /// Does a response look ABSENT for the reader (guard b)? A hard `404`, or a body/status that
    /// matches the reader's soft-404 not-found template fingerprint.
    fn looks_absent(&self, res: &HarnessResult, template: &Option<HarnessResult>) -> bool {
        if res.status == 404 {
            return true;
        }
        if let Some(t) = template {
            return res.status == t.status && similarity(&res.body, &t.body) >= self.threshold;
        }
        false
    }
}

impl Detector for IdorDetector {
    fn name(&self) -> &str {
        "idor"
    }

    /// OUT-08 / RT:BLOCKER-2: surface the complete §13.3 8-row coverage table so `run_scan` threads
    /// it onto the report and every output format renders it (a non-exercised applicable relation is
    /// reported, never silently omitted).
    fn coverage(&self) -> Vec<RelationCoverage> {
        self.coverage_status()
    }

    /// Select id-bearing candidates: every `PathSegment` (already id-shaped by the extractor) plus
    /// `QueryParam`s whose name is id-like (see [`is_id_like_param`]).
    fn candidates(&self, surface: &AttackSurface) -> Vec<Candidate> {
        CandidateExtractor::extract(surface)
            .into_iter()
            .filter(|c| {
                matches!(c.locus, Locus::PathSegment(_))
                    || matches!(&c.locus, Locus::QueryParam(n) if is_id_like_param(n))
            })
            .collect()
    }

    fn run<'a>(
        &'a self,
        candidate: &'a Candidate,
        harness: &'a Harness,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<Vec<Finding>>> + Send + 'a>> {
        Box::pin(async move {
            // Single-identity scan with no relation trials: nothing to differentiate → no sends.
            // With widened relation trials (P30) the cross-object pass runs even without a v4 peer.
            let has_relations = self.relations.cross_tenant.is_some()
                || self.relations.lower_role.is_some()
                || self.relations.revoked.is_some();
            if self.others.is_empty() && !has_relations {
                return Ok(Vec::new());
            }
            let mut findings = Vec::new();
            // v2 same-object pass (IDOR-01..04): verbatim differential replay. Runs first so its
            // dedup keys (endpoint × identity-pair) suppress a redundant cross-object finding.
            // A read without any answer ends the candidate, but not the findings made before it.
            if let Err(e) = self.same_object_pass(candidate, harness, &mut findings).await {
                return Self::keep_findings(findings, e);
            }
            // v4 cross-object pass (BOLA-01..04): bounded sibling enumeration over the reserved
            // budget partition. Independent of the same-object outcome (except method-deny).
            if let Err(e) = self.cross_object_pass(candidate, harness, &mut findings).await {
                return Self::keep_findings(findings, e);
            }
            Ok(findings)
        })
    }
}

/// The severity and confidence of a finding made without a check (the not-found check or the public
/// check, `unchecked` says either): at most Medium/Tentative.
fn cap_unchecked(severity: Severity, confidence: Confidence, unchecked: bool) -> (Severity, Confidence) {
    if !unchecked {
        return (severity, confidence);
    }
    let severity = if matches!(severity, Severity::Critical | Severity::High) { Severity::Medium } else { severity };
    (severity, Confidence::Tentative)
}

/// `evidence`, with the note that the not-found check was not made when it was not.
fn with_unchecked_note(evidence: String, unchecked: bool) -> String {
    with_note(evidence, unchecked, NOT_FOUND_UNCHECKED)
}

/// What a control (userC, ctrlB2) said about one leaked id.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Control {
    /// No control is configured, or it is not part of this finding's grade.
    None,
    /// A decided answer that differs from the object: isolation is confirmed.
    Confirmed,
    /// The read had no whole answer (cut, throttled, refused).
    Unread,
    /// A whole answer that decides nothing (a 5xx, a 408, ...).
    Unusable,
    /// A 401, a 400 or a redirect at a foreign id: a refusal when the control's login works (it got
    /// a decided 2xx of its own object somewhere in the run), nothing when it is not verified.
    /// [`Leaks::settle`] turns it into `Confirmed` or `Unusable` once the window is read.
    Refusal,
}

/// Bodies shorter than this are not compared with the anonymous answer: two short or empty bodies
/// are alike without being the same page.
const MIN_PAGE_LEN: usize = 40;

impl IdorDetector {
    /// Is `body`, read at the sibling `id`, the page that the owner got at ANOTHER id of the window
    /// (alike at the firm threshold)? A server that answers every foreign id with the same 200
    /// "denied" page is refusing, and that page is no private object.
    fn is_foreign_page(&self, body: &str, reads: &[SiblingRead], id: u64, absent: &Option<HarnessResult>) -> bool {
        reads.iter().any(|o| {
            o.id != id
                && o.reader.as_ref().is_some_and(|r| {
                    (200..300).contains(&r.status)
                        && !self.looks_absent(r, absent)
                        && similarity(body, &r.body) >= self.firm_threshold
                })
        })
    }

    /// Whether a CONTROL's answer can show isolation: the refusal (403), "not found" (404), or a 2xx
    /// that is neither a login text nor the page the anonymous read got for the same id. A 401 or a
    /// redirect is also what an expired login of the control gets, and 408, 429 and 5xx say nothing,
    /// so none of them confirms.
    fn control_usable(&self, res: &HarnessResult, anon: Option<&HarnessResult>) -> bool {
        match res.status {
            403 | 404 => true,
            200..=299 => {
                let alike_to_anon = anon.is_some_and(|a| {
                    a.body.trim().len() >= MIN_PAGE_LEN
                        && res.body.trim().len() >= MIN_PAGE_LEN
                        && similarity(&a.body, &res.body) >= self.threshold
                });
                !body_asks_login(&res.body) && !alike_to_anon
            }
            _ => false,
        }
    }
}

/// A long path in the evidence, cut in the middle: the ids and scores that follow it are not cut off
/// by the length limit of the evidence.
fn short_path(path: &str) -> String {
    const KEEP: usize = 40;
    let n = path.chars().count();
    if n <= 2 * KEEP {
        return path.to_string();
    }
    let head: String = path.chars().take(KEEP).collect();
    let tail: String = path.chars().skip(n - KEEP).collect();
    format!("{head}...{tail}")
}

/// A control's 401, 400 or redirect: a refusal only when the control's login works.
fn is_refusal_pending(res: &HarnessResult) -> bool {
    res.status == 401 || res.status == 400 || (300..400).contains(&res.status)
}

/// One leaked id and what a finding takes from it.
struct Leak {
    id: u64,
    score: f64,
    request: ReproducibleRequest,
    /// The public check was made for this id (the anonymous read was an answer).
    checked: bool,
    control: Control,
}

/// The leaked ids of one finding, with their checked and unchecked parts told apart. With at least
/// one checked id the score, the control flags and the shown request come from the checked ids
/// only, and the others are counted in the note; with none the finding is capped.
#[derive(Default)]
struct Leaks(Vec<Leak>);

impl Leaks {
    fn push(&mut self, id: u64, score: f64, request: ReproducibleRequest, checked: bool, control: Control) {
        self.0.push(Leak { id, score, request, checked, control });
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Grade the refusals of a control once its window is read: with a working login (`alive`) a
    /// 401, a 400 or a redirect confirms isolation; otherwise it confirms nothing.
    fn settle(&mut self, alive: bool) {
        for l in &mut self.0 {
            if l.control == Control::Refusal {
                l.control = if alive { Control::Confirmed } else { Control::Unusable };
            }
        }
    }

    /// The ids the finding grades on: the checked ones, or all when none was checked.
    fn used(&self) -> Vec<&Leak> {
        let checked: Vec<&Leak> = self.0.iter().filter(|l| l.checked).collect();
        if checked.is_empty() { self.0.iter().collect() } else { checked }
    }

    /// No leaked id has a public check: the finding is capped.
    fn capped(&self) -> bool {
        !self.0.iter().any(|l| l.checked)
    }

    /// How many leaked ids have no public check.
    fn unchecked(&self) -> usize {
        self.0.iter().filter(|l| !l.checked).count()
    }

    fn ids(&self) -> Vec<u64> {
        let mut ids: Vec<u64> = self.0.iter().map(|l| l.id).collect();
        ids.sort_unstable();
        ids.dedup();
        ids
    }

    /// The ids the score and the shown request come from: when a control confirmed some of the
    /// graded ids, only those (a shown request that a control did not check would not prove it).
    fn graded(&self) -> Vec<&Leak> {
        let used = self.used();
        let confirmed: Vec<&Leak> = used.iter().copied().filter(|l| l.control == Control::Confirmed).collect();
        if confirmed.is_empty() { used } else { confirmed }
    }

    /// How many graded ids a control did not confirm although another one was confirmed.
    fn control_gap(&self) -> usize {
        self.used().len() - self.graded().len()
    }

    fn best_score(&self) -> f64 {
        self.graded().iter().fold(0.0, |m, l| m.max(l.score))
    }

    fn request(&self) -> Option<ReproducibleRequest> {
        self.graded().first().map(|l| l.request.clone())
    }

    /// A control confirmed isolation on a graded id.
    fn confirmed(&self) -> bool {
        self.used().iter().any(|l| l.control == Control::Confirmed)
    }

    /// The note of a control that confirmed nothing on any graded id.
    fn control_note(&self, name: &str) -> Option<String> {
        if self.confirmed() {
            return None;
        }
        let used = self.used();
        if used.iter().any(|l| l.control == Control::Unread) {
            Some(format!("{name} check not made"))
        } else if used.iter().any(|l| l.control == Control::Unusable) {
            Some(CONTROL_UNUSABLE.to_string())
        } else {
            None
        }
    }

    /// The dedup key of a finding: a capped one has its own, so a later fully checked finding of
    /// the same endpoint and pair is still reported. Capped is: the not-found check or the public
    /// check was not made, or a configured control confirmed nothing.
    fn key(&self, key: &str, unchecked: bool, control_configured: bool) -> String {
        if unchecked || self.capped() || (control_configured && !self.confirmed()) {
            format!("{key}|capped")
        } else {
            key.to_string()
        }
    }

    /// `evidence`, with the number of graded ids that a control did not check.
    fn with_control_gap(&self, evidence: String) -> String {
        match self.control_gap() {
            0 => evidence,
            n => format!("{evidence}; {n} id{} without control check", if n == 1 { "" } else { "s" }),
        }
    }
}

/// `evidence`, with the number of ids whose public check was not made.
fn with_public_note(evidence: String, ids: usize) -> String {
    if ids == 0 {
        return evidence;
    }
    format!("{evidence}; {PUBLIC_UNCHECKED} ({ids} id{})", if ids == 1 { "" } else { "s" })
}

/// `evidence` and the note `note` when `on`.
fn with_note(evidence: String, on: bool, note: &str) -> String {
    if on { format!("{evidence}; {note}") } else { evidence }
}

// ── cross-object enumeration (BOLA-01..04) ──────────────────────────────────────

/// One enumerated sibling id and the reader/anonymous reads captured for it.
struct SiblingRead {
    id: u64,
    url: String,
    reader: Option<HarnessResult>,
    anon: Option<HarnessResult>,
    /// The anonymous read answered but was cut off: public or not is unknown.
    anon_cut: bool,
    /// The anonymous read was throttled: the window's findings stay, capped.
    anon_throttled: bool,
}

/// Parsed shape of an observed id at an enumeration locus (BOLA-01).
enum IdShape {
    /// Enumerable: a single contiguous digit run with optional non-digit prefix/suffix.
    Numeric {
        prefix: String,
        base: u64,
        suffix: String,
    },
    /// Non-enumerable (UUID / opaque / hashid) — recorded and skipped (OWASP: GUIDs mitigate).
    NonEnumerable,
}

/// Parse an observed id value into an [`IdShape`]. Enumerable iff there is exactly ONE contiguous
/// run of ascii digits (pure numeric like `42`, or numeric-suffixed composite like `order-1042` /
/// `1042.json`) that fits in a `u64`. Zero digit runs (opaque), multiple runs (UUID / hashid), or an
/// overflowing run are non-enumerable.
fn parse_id(value: &str) -> IdShape {
    let bytes = value.as_bytes();
    let mut runs = 0usize;
    let mut span = (0usize, 0usize);
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            runs += 1;
            span = (start, i);
        } else {
            i += 1;
        }
    }
    if runs != 1 {
        return IdShape::NonEnumerable;
    }
    let (s, e) = span;
    match value[s..e].parse::<u64>() {
        Ok(base) => IdShape::Numeric {
            prefix: value[..s].to_string(),
            base,
            suffix: value[e..].to_string(),
        },
        Err(_) => IdShape::NonEnumerable,
    }
}

/// The **pure-function delta window** `W(base) = {base±i : 1≤i≤k, ≥1} ∪ {1,2}` minus `{base}`,
/// sorted ascending, capped at `max` entries (BOLA-01/04). RNG-free ⇒ trivially seed-reproducible.
fn enum_window_ids(base: u64, k: u64, max: usize) -> Vec<u64> {
    let mut set: BTreeSet<u64> = BTreeSet::new();
    for i in 1..=k {
        if let Some(v) = base.checked_sub(i)
            && v >= 1
        {
            set.insert(v);
        }
        if let Some(v) = base.checked_add(i) {
            set.insert(v);
        }
    }
    set.insert(1);
    set.insert(2);
    set.remove(&0);
    set.remove(&base);
    set.into_iter().take(max).collect()
}

/// Read the concrete value at a candidate's locus from its URL (`None` for form fields, which are
/// never enumerated — the cross-object pass is GET-only).
fn locus_value(url: &url::Url, locus: &Locus) -> Option<String> {
    match locus {
        Locus::PathSegment(idx) => url
            .path_segments()
            .and_then(|mut segs| segs.nth(*idx))
            .map(str::to_string),
        Locus::QueryParam(name) => url
            .query_pairs()
            .find(|(k, _)| k == name.as_str())
            .map(|(_, v)| v.into_owned()),
        Locus::FormField { .. } => None,
        #[cfg(feature = "proto")]
        Locus::JsonBody { .. } => None,
        #[cfg(feature = "inject")]
        Locus::Header { .. } => None,
        #[cfg(feature = "oast")]
        Locus::XmlBody { .. } => None,
        #[cfg(any(feature = "proto-soap", feature = "proto-grpcweb"))]
        Locus::ProtoBody {
            base, field_path, ..
        } => {
            // GRPCWEB-10 (v17.0 P98): a reflect build reads the ID field (raw wire, descriptor-free)
            // from the grpc-web-text body; a non-reflect build keeps the observe-only ceiling (None).
            #[cfg(feature = "proto-grpcweb-reflect")]
            {
                field_path.first().and_then(|&n| {
                    crate::protocol::grpcweb::GrpcWebAdapter::proto_body_read_field(base, n)
                })
            }
            #[cfg(not(feature = "proto-grpcweb-reflect"))]
            {
                let _ = (base, field_path);
                None
            }
        }
    }
}

/// Rebuild the candidate URL with `new_value` substituted at the locus (mirrors the harness's
/// locus substitution). Returns the sibling URL string, or `None` if the locus is not present.
fn rebuild_sibling_url(base: &url::Url, locus: &Locus, new_value: &str) -> Option<String> {
    match locus {
        Locus::PathSegment(idx) => {
            let mut url = base.clone();
            let segs: Vec<String> = url.path_segments()?.map(str::to_string).collect();
            if *idx >= segs.len() {
                return None;
            }
            let mut new_segs = segs;
            new_segs[*idx] = new_value.to_string();
            url.set_path(&format!("/{}", new_segs.join("/")));
            Some(url.to_string())
        }
        Locus::QueryParam(name) => {
            let mut url = base.clone();
            let pairs: Vec<(String, String)> = url
                .query_pairs()
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect();
            {
                let mut ser = url.query_pairs_mut();
                ser.clear();
                for (k, v) in &pairs {
                    if k == name.as_str() {
                        ser.append_pair(k, new_value);
                    } else {
                        ser.append_pair(k, v);
                    }
                }
            }
            Some(url.to_string())
        }
        Locus::FormField { .. } => None,
        #[cfg(feature = "proto")]
        Locus::JsonBody { .. } => None,
        #[cfg(feature = "inject")]
        Locus::Header { .. } => None,
        #[cfg(feature = "oast")]
        Locus::XmlBody { .. } => None,
        #[cfg(any(feature = "proto-soap", feature = "proto-grpcweb"))]
        Locus::ProtoBody {
            base, field_path, ..
        } => {
            // GRPCWEB-10 (v17.0 P98): a reflect build substitutes the ID field (raw wire) + re-frames
            // the grpc-web-text body; a non-reflect build keeps the observe-only ceiling (None).
            #[cfg(feature = "proto-grpcweb-reflect")]
            {
                field_path.first().and_then(|&n| {
                    crate::protocol::grpcweb::GrpcWebAdapter::proto_body_set_field(base, n, new_value)
                })
            }
            #[cfg(not(feature = "proto-grpcweb-reflect"))]
            {
                let _ = (base, field_path, new_value);
                None
            }
        }
    }
}

/// Is this response an enforcement-exists witness (BOLA-03(d))? A `401`/`403`, or a body carrying a
/// built-in access-denied keyword — proof that per-object authz is enforced somewhere in the window.
fn is_enforcement_signal(res: &HarnessResult) -> bool {
    res.status == 401 || res.status == 403 || body_denies(&res.body)
}

/// Does a body carry a built-in access-denied keyword (case-insensitive substring)?
fn body_denies(body: &str) -> bool {
    let lo = body.to_ascii_lowercase();
    ACCESS_DENIED_KEYWORDS.iter().chain(LOGIN_KEYWORDS).any(|k| lo.contains(k))
}

/// Does a body carry a login text (an expired session answered with a page)?
fn body_asks_login(body: &str) -> bool {
    let lo = body.to_ascii_lowercase();
    LOGIN_KEYWORDS.iter().any(|k| lo.contains(k))
}

/// Are ALL bodies mutually near-identical (pairwise similarity ≥ `threshold`)? The generic-template
/// guard (c): true ⇒ the endpoint serves one page for every id.
fn all_mutually_similar(bodies: &[&str], threshold: f64) -> bool {
    for i in 0..bodies.len() {
        for j in (i + 1)..bodies.len() {
            if similarity(bodies[i], bodies[j]) < threshold {
                return false;
            }
        }
    }
    true
}

/// Tenant-namespace marker in an observed body — a `tenant`/`tenant_id`/`org`/`account` claim
/// (`"tenant":"X"` / `tenant=X`), case-insensitive. The black-box signal that the app models tenant
/// isolation (AUTHZ-01 / RT:MAJOR-2 clause ii). Conservative by design: a target that surfaces no
/// such marker never reaches `SECURITY_BOUNDARY_VIOLATION_VALIDATED`.
static TENANT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b(?:tenant|tenant_id|tenantid|org|org_id|account|account_id)\b["']?\s*[:=]\s*["']?([A-Za-z0-9._\-]+)"#)
        .expect("static regex")
});

/// Count DISTINCT tenant namespaces observed across `bodies` (AUTHZ-01 / RT:MAJOR-2 clause ii): the
/// set of distinct captured tenant/org/account identifiers. `≥2` evidences a multi-tenant app.
fn tenant_namespaces(bodies: &[&str]) -> usize {
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for b in bodies {
        for caps in TENANT_RE.captures_iter(b) {
            if let Some(m) = caps.get(1) {
                seen.insert(m.as_str().to_ascii_lowercase());
            }
        }
    }
    seen.len()
}

// ── id-like parameter recognition ──────────────────────────────────────────────

/// Does a query-parameter *name* look like an object reference?
///
/// Matched (case-insensitively): the exact names below, any name ending in `_id`/`uid`, or any name
/// containing `user`/`account`/`object`. PathSegment candidates are already id-shaped (numeric /
/// UUID) by the extractor, so only query params need this filter.
fn is_id_like_param(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    const EXACT: &[&str] = &[
        "id",
        "uid",
        "gid",
        "pid",
        "oid",
        "user",
        "userid",
        "account",
        "accountid",
        "object",
        "objectid",
        "key",
        "ref",
        "record",
        "item",
        "itemid",
        "doc",
        "docid",
        "order",
        "orderid",
        "file",
        "fileid",
        "num",
        "no",
    ];
    EXACT.contains(&n.as_str())
        || n.ends_with("_id")
        || n.ends_with("uid")
        || n.contains("user")
        || n.contains("account")
        || n.contains("object")
}

// ── similarity metric (IDOR-04) ────────────────────────────────────────────────

/// Canonical 8-4-4-4-12 UUID.
static UUID_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
        .expect("static regex")
});
/// 10–13 digit epoch timestamps (seconds / millis).
static EPOCH_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b\d{10,13}\b").expect("static regex"));
/// CSRF/XSRF/nonce/token `name=value` (or `name: value`) pairs.
static CSRF_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(csrf|xsrf|nonce|token)["']?\s*[:=]\s*["']?[A-Za-z0-9._\-]+"#)
        .expect("static regex")
});

/// Strip per-response noise (UUIDs, epochs, CSRF/nonce tokens) so two renderings of the *same*
/// object compare equal even when they carry fresh anti-CSRF tokens or timestamps.
///
/// `pub(crate)` so the evo executor's R_state novelty set (Phase 16) dedupes response bodies
/// through the **same** normalizer — no second normalizer (reuse, per the P16 contract).
pub(crate) fn normalize(s: &str) -> String {
    let s = UUID_RE.replace_all(s, "UUID");
    let s = EPOCH_RE.replace_all(&s, "TS");
    let s = CSRF_RE.replace_all(&s, "$1=TOKEN");
    s.into_owned()
}

/// Tokenize on any non-alphanumeric boundary (works for JSON, HTML, and form bodies alike).
fn tokens(s: &str) -> HashSet<&str> {
    s.split(|c: char| !c.is_alphanumeric())
        .filter(|t| !t.is_empty())
        .collect()
}

/// Similarity of two response bodies in `0.0..=1.0`.
///
/// After normalization, an exact match is `1.0`; otherwise it is the **Jaccard** overlap of the
/// normalized token sets. Documented choice: normalized-equality shortcut + Jaccard fallback — cheap,
/// deterministic, and robust to whitespace and token reordering.
pub(crate) fn similarity(a: &str, b: &str) -> f64 {
    let na = normalize(a);
    let nb = normalize(b);
    if na == nb {
        return 1.0;
    }
    let ta = tokens(&na);
    let tb = tokens(&nb);
    if ta.is_empty() && tb.is_empty() {
        return 1.0;
    }
    let inter = ta.intersection(&tb).count();
    let union = ta.union(&tb).count();
    if union == 0 {
        0.0
    } else {
        inter as f64 / union as f64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identical_bodies_are_maximally_similar() {
        assert_eq!(
            similarity("{\"id\":2,\"data\":\"x\"}", "{\"id\":2,\"data\":\"x\"}"),
            1.0
        );
    }

    #[test]
    fn nonce_normalization_makes_same_object_match() {
        let a = "user bob csrf=abc123 ts=1712345678901";
        let b = "user bob csrf=zzz999 ts=1799999999999";
        assert!(
            similarity(a, b) >= 0.98,
            "nonce/epoch noise must normalize away"
        );
    }

    #[test]
    fn distinct_objects_are_dissimilar() {
        assert!(similarity("forbidden: access denied", "{\"id\":2,\"data\":\"secret\"}") < 0.85);
    }

    /// GRPCWEB-10 (v17.0 P98) — `Locus::ProtoBody` is an ID-bearing locus: `locus_value` reads the
    /// protobuf ID field from the grpc-web-text body and `rebuild_sibling_url` substitutes it +
    /// re-frames, a clean round-trip (reflect build). Descriptor-free (raw wire, field number).
    #[cfg(feature = "proto-grpcweb-reflect")]
    #[test]
    fn protobody_is_id_bearing_round_trip() {
        use crate::detect::candidate::Locus;
        // A grpc-web-text frame carrying `GetItemRequest { id = 5 }` (field 1, varint).
        let frame = crate::protocol::grpcweb::GrpcWebAdapter::encode_text_frame(&[0x08, 5]);
        let locus = Locus::ProtoBody {
            base: frame,
            content_type: "application/grpc-web-text".to_string(),
            headers: vec![],
            field_path: vec![1],
        };
        let url = url::Url::parse("https://api.test/store.Store/GetItem").unwrap();
        assert_eq!(
            locus_value(&url, &locus).as_deref(),
            Some("5"),
            "locus_value reads the protobuf ID field from the grpc-web body"
        );
        let sibling = rebuild_sibling_url(&url, &locus, "7").expect("substitute + re-frame");
        let locus2 = Locus::ProtoBody {
            base: sibling,
            content_type: "application/grpc-web-text".to_string(),
            headers: vec![],
            field_path: vec![1],
        };
        assert_eq!(
            locus_value(&url, &locus2).as_deref(),
            Some("7"),
            "rebuild_sibling_url substituted the ID field (5 → 7), a clean round-trip"
        );
    }

    #[test]
    fn id_like_params_recognized() {
        for p in ["id", "user_id", "account", "objectId", "uuid", "userName"] {
            assert!(is_id_like_param(p), "{p} should be id-like");
        }
        for p in ["q", "page", "sort", "color"] {
            assert!(!is_id_like_param(p), "{p} should not be id-like");
        }
    }

    #[test]
    fn parse_id_numeric_and_composites() {
        match parse_id("1042") {
            IdShape::Numeric {
                prefix,
                base,
                suffix,
            } => {
                assert_eq!((prefix.as_str(), base, suffix.as_str()), ("", 1042, ""));
            }
            _ => panic!("pure numeric must be enumerable"),
        }
        match parse_id("order-1042") {
            IdShape::Numeric {
                prefix,
                base,
                suffix,
            } => {
                assert_eq!(
                    (prefix.as_str(), base, suffix.as_str()),
                    ("order-", 1042, "")
                );
            }
            _ => panic!("word-digits composite must be enumerable"),
        }
        match parse_id("1042.json") {
            IdShape::Numeric {
                prefix,
                base,
                suffix,
            } => {
                assert_eq!(
                    (prefix.as_str(), base, suffix.as_str()),
                    ("", 1042, ".json")
                );
            }
            _ => panic!("digits.ext composite must be enumerable"),
        }
    }

    #[test]
    fn parse_id_uuid_and_opaque_non_enumerable() {
        for v in [
            "550e8400-e29b-41d4-a716-446655440000", // uuid (many runs)
            "a1b2c3",                               // hashid (multiple runs)
            "abcdef",                               // opaque (zero runs)
            "",                                     // empty
        ] {
            assert!(
                matches!(parse_id(v), IdShape::NonEnumerable),
                "{v} must be non-enumerable"
            );
        }
    }

    #[test]
    fn enum_window_is_pure_sorted_and_bounded() {
        // W(10) with k=3 = {7,8,9,11,12,13} ∪ {1,2} minus {10}, sorted, capped at 5.
        let w = enum_window_ids(10, 3, 5);
        assert_eq!(
            w,
            vec![1, 2, 7, 8, 9],
            "sorted ascending + capped + base excluded"
        );
        // Deterministic: identical inputs → identical output (RNG-free, seed-reproducible).
        assert_eq!(w, enum_window_ids(10, 3, 5));
        // No id < 1, base excluded.
        let w2 = enum_window_ids(2, 3, 20);
        assert!(!w2.contains(&0) && !w2.contains(&2));
        assert!(w2.contains(&1));
    }

    #[test]
    fn enforcement_signal_from_status_and_keywords() {
        let mk = |status: u16, body: &str| HarnessResult {
            status,
            body: body.to_string(),
            end: crate::detect::harness::BodyEnd::Complete,
            request: crate::detect::findings::ReproducibleRequest {
                method: "GET".to_string(),
                url: "http://x/".to_string(),
                headers: vec![],
                curl: String::new(),
                body: None,
            },
            headers: vec![],
            final_url: "http://x/".to_string(),
            #[cfg(feature = "h2probe")]
            version: "HTTP/1.1".to_string(),
        };
        assert!(is_enforcement_signal(&mk(403, "{}")));
        assert!(is_enforcement_signal(&mk(401, "{}")));
        assert!(is_enforcement_signal(&mk(
            200,
            "Access Denied for this object"
        )));
        assert!(!is_enforcement_signal(&mk(200, "{\"id\":1}")));
    }

    #[test]
    fn tenant_namespaces_counts_distinct_markers() {
        // Two distinct tenant claims across the observed window ⇒ the app models tenant isolation.
        let bodies = [
            "{\"tenant\":\"acme\",\"id\":1}",
            "{\"tenant\":\"acme\",\"id\":2}",
            "{\"tenant\":\"globex\",\"id\":3}",
        ];
        assert_eq!(
            tenant_namespaces(&bodies),
            2,
            "distinct tenant markers counted"
        );
        // No tenant marker ⇒ zero (conservative: never reaches VALIDATED without >=2).
        assert_eq!(tenant_namespaces(&["{\"id\":1}", "{\"id\":2}"]), 0);
        // org=/account= aliases also count, case-insensitive.
        assert_eq!(tenant_namespaces(&["org=A x", "ACCOUNT: B"]), 2);
    }

    #[test]
    fn coverage_status_default_has_all_8_rows_with_labels() {
        // A bare detector (no trials) still reports every §13.3 row (RT:BLOCKER-2).
        let det = IdorDetector::new(vec![], Arc::new(Identity::anonymous().unwrap()));
        let cov = det.coverage_status();
        assert_eq!(cov.len(), 8, "all 8 §13.3 rows present");
        let by = |c: RelationClass| cov.iter().find(|r| r.class == c).unwrap();
        // Changed from `Assessed`: the detector read nothing, so nothing was compared.
        assert_eq!(by(RelationClass::Owner).status, CoverageStatus::NotAssessed);
        assert!(by(RelationClass::Owner).note.starts_with("positive control configured"));
        assert!(by(RelationClass::Owner).note.ends_with("no object to compare"));
        assert_eq!(
            by(RelationClass::Anonymous).status,
            CoverageStatus::NotAssessed
        );
        // No trials ⇒ capability-unavailable / not-assessed / v5-not-assessed defaults.
        assert_eq!(
            by(RelationClass::PeerSameTenant).status,
            CoverageStatus::CapabilityUnavailable
        );
        assert_eq!(
            by(RelationClass::CrossTenant).status,
            CoverageStatus::CapabilityUnavailable
        );
        assert_eq!(
            by(RelationClass::LowerRole).status,
            CoverageStatus::CapabilityUnavailable
        );
        assert_eq!(
            by(RelationClass::Revoked).status,
            CoverageStatus::NotAssessed
        );
        assert!(
            by(RelationClass::Revoked)
                .note
                .contains("requires revoked-actor credential")
        );
        assert_eq!(
            by(RelationClass::Privileged).status,
            CoverageStatus::NotAssessedV5
        );
        assert_eq!(
            by(RelationClass::Delegated).status,
            CoverageStatus::NotAssessedV5
        );
        // Order is the fixed §13.3 order (determinism).
        let order: Vec<RelationClass> = cov.iter().map(|r| r.class).collect();
        assert_eq!(
            order,
            vec![
                RelationClass::Owner,
                RelationClass::PeerSameTenant,
                RelationClass::Anonymous,
                RelationClass::CrossTenant,
                RelationClass::LowerRole,
                RelationClass::Revoked,
                RelationClass::Privileged,
                RelationClass::Delegated,
            ]
        );
    }
}
