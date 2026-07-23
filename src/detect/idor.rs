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

use std::collections::{BTreeSet, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, LazyLock};

use parking_lot::Mutex;
use regex::Regex;

use crate::report::AttackSurface;

use super::Detector;
use super::candidate::{Candidate, CandidateExtractor, Locus};
use super::findings::{Confidence, Finding, Severity};
use super::harness::{EnumBudget, Harness, HarnessError, HarnessResult, Identity};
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
/// Built-in access-denied keyword set complementing 401/403 status detection — the enforcement-
/// exists witness (BOLA-03(d)). Matched case-insensitively as a substring of the response body.
const ACCESS_DENIED_KEYWORDS: &[&str] = &[
    "access denied",
    "permission denied",
    "not authorized",
    "must be logged in",
    "login required",
    "authentication required",
];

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
        }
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
        vec![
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
        ]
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
        let owner_res = match harness.replay_as(owner, candidate).await {
            Ok(r) => r,
            Err(
                HarnessError::OutOfScope(_)
                | HarnessError::MethodDenied { .. }
                | HarnessError::DestructiveUrl(_)
                | HarnessError::BudgetExhausted,
            ) => return Ok(()),
            Err(HarnessError::Request(e)) => return Err(e),
        };
        // No 2xx object to compare against → nothing to test in the same-object pass.
        if !(200..300).contains(&owner_res.status) {
            return Ok(());
        }

        // 2. Anonymous leg — distinctness precondition (IDOR-04): owner ≈ anonymous ⇒ PUBLIC.
        let anon_res = match harness.replay_as(&self.anonymous, candidate).await {
            Ok(r) => Some(r),
            Err(HarnessError::Request(e)) => return Err(e),
            Err(_) => None,
        };
        if let Some(anon) = &anon_res
            && similarity(&owner_res.body, &anon.body) >= self.threshold
        {
            return Ok(());
        }

        // 3. Other legs — a 2xx body that matches the owner's object is the IDOR signal.
        let param = Self::param_name(candidate);
        for other in &self.others {
            let other_res = match harness.replay_as(other, candidate).await {
                Ok(r) => r,
                Err(HarnessError::Request(e)) => return Err(e),
                Err(_) => continue,
            };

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

            // Dedup (one finding per endpoint × identity pair).
            let triple = format!(
                "{}|{}|{}",
                candidate.endpoint_template, owner.label, other.label
            );
            {
                let mut seen = self.seen.lock();
                if !seen.insert(triple) {
                    continue;
                }
            }

            let confidence = if score >= self.firm_threshold {
                Confidence::Firm
            } else {
                Confidence::Tentative
            };
            let anon_note = anon_res
                .as_ref()
                .map(|a| format!("status {}", a.status))
                .unwrap_or_else(|| "gated".to_string());
            let evidence: String = format!(
                "cross-identity read at {}: owner='{}'({}) and other='{}'({}) returned the same object \
                 (similarity {:.2}); anonymous {}",
                candidate.url,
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

            findings.push(Finding {
                kind: "idor".to_string(),
                severity: Severity::High,
                confidence,
                cwe: Some(639),
                endpoint: candidate.endpoint_template.clone(),
                param: param.clone(),
                payload: String::new(),
                evidence,
                request: other_res.request,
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

        // Guard (b) — reader soft-404/not-found template: probe a near-certainly-absent sentinel id.
        let sentinel_val = format!("{prefix}{}{suffix}", base.wrapping_add(SENTINEL_OFFSET));
        let reader_absent = match rebuild_sibling_url(&base_url, &candidate.locus, &sentinel_val) {
            Some(u) => self.enum_replay(harness, owner, &u, candidate).await?,
            None => None,
        };

        // Reader + anonymous reads across the window (collected up front for guard c).
        let mut reads: Vec<SiblingRead> = Vec::new();
        let mut enforcement_witness = false;
        for &id in &window {
            let val = format!("{prefix}{id}{suffix}");
            let Some(url) = rebuild_sibling_url(&base_url, &candidate.locus, &val) else {
                continue;
            };
            let reader = self.enum_replay(harness, owner, &url, candidate).await?;
            let anon = self
                .enum_replay(harness, &self.anonymous, &url, candidate)
                .await?;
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

            let mut leaked_ids: Vec<u64> = Vec::new();
            let mut best_score = 0.0f64;
            let mut high_qualified = false;
            let mut evidence_request = None;

            for sr in &reads {
                let Some(reader) = &sr.reader else { continue };
                // Reader must have a distinct, present, non-absent 2xx object.
                if !(200..300).contains(&reader.status) || self.looks_absent(reader, &reader_absent)
                {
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
                let Some(evid) = self.enum_replay(harness, other, &sr.url, candidate).await? else {
                    continue;
                };
                if is_enforcement_signal(&evid) {
                    enforcement_witness = true;
                }
                if !(200..300).contains(&evid.status) || self.looks_absent(&evid, &reader_absent) {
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
                // dominant FP → suppress. WITHOUT userC we cannot subtract → cap at Medium/Tentative.
                let triad_confirmed = if let Some(uc) = &self.user_c {
                    match self.enum_replay(harness, uc, &sr.url, candidate).await? {
                        Some(c) => {
                            if is_enforcement_signal(&c) {
                                enforcement_witness = true;
                            }
                            similarity(&reader.body, &c.body) < self.threshold
                        }
                        None => false,
                    }
                } else {
                    false
                };
                if self.user_c.is_some() && !triad_confirmed {
                    continue; // userC saw the same content ⇒ personalization/shared noise, not a leak.
                }

                leaked_ids.push(sr.id);
                if score > best_score {
                    best_score = score;
                }
                if triad_confirmed {
                    high_qualified = true;
                }
                if evidence_request.is_none() {
                    evidence_request = Some(reader.request.clone());
                }
            }

            if leaked_ids.is_empty() {
                continue;
            }
            let Some(request) = evidence_request else {
                continue;
            };

            // Honesty contract (RT:BLOCKER-2): High/Firm ONLY when userC noise-subtraction confirmed
            // the leak AND a per-object enforcement witness fired. Otherwise cap at Medium/Tentative.
            let (severity, confidence) = if high_qualified && enforcement_witness {
                let conf = if best_score >= self.firm_threshold {
                    Confidence::Firm
                } else {
                    Confidence::Tentative
                };
                (Severity::High, conf)
            } else {
                (Severity::Medium, Confidence::Tentative)
            };

            // Claim the dedup key (endpoint × identity-pair) and emit ONE finding listing leaked ids.
            if !self.seen.lock().insert(key) {
                continue;
            }
            leaked_ids.sort_unstable();
            leaked_ids.dedup();
            let ids_str = leaked_ids
                .iter()
                .map(u64::to_string)
                .collect::<Vec<_>>()
                .join(",");
            let triad_note = if self.user_c.is_some() {
                "userC triad noise-subtraction applied"
            } else {
                "no userC — personalization NOT excluded (capped Medium/Tentative)"
            };
            let evidence: String = format!(
                "cross-object BOLA at {}: reader='{}' enumerated + read other='{}'s private object(s) \
                 id[{}] (similarity {:.2}); enforcement-witness={enforcement_witness}; {triad_note}",
                candidate.endpoint_template, owner.label, other.label, ids_str, best_score,
            )
            .chars()
            .take(240)
            .collect();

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
    ) -> anyhow::Result<Vec<Option<HarnessResult>>> {
        let mut out = Vec::with_capacity(reads.len());
        for sr in reads {
            out.push(
                self.enum_replay(harness, identity, &sr.url, candidate)
                    .await?,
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
            .enum_window_for(harness, &t.trial, reads, candidate)
            .await?;
        let ctrl_w = match &t.control {
            Some(c) => Some(self.enum_window_for(harness, c, reads, candidate).await?),
            None => None,
        };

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

        let mut leaked_ids: Vec<u64> = Vec::new();
        let mut best_score = 0.0f64;
        let mut ctrl_confirmed_any = false;
        let mut request = None;
        for (i, f_owner) in self.owner_fingerprints(reads, reader_absent) {
            let Some(tb) = &trial_w[i] else { continue };
            if !(200..300).contains(&tb.status) || self.looks_absent(tb, reader_absent) {
                continue;
            }
            // Leak signal: trialB obtained tenant-A's object.
            let score = similarity(&f_owner.body, &tb.body);
            if score < self.threshold {
                continue;
            }
            // Tenant noise-subtraction (ctrlB2). ctrlB2 also sees it ⇒ globally-shared ⇒ suppress.
            if t.control.is_some() {
                match ctrl_w.as_ref().and_then(|cw| cw[i].as_ref()) {
                    Some(c)
                        if (200..300).contains(&c.status)
                            && !self.looks_absent(c, reader_absent)
                            && similarity(&f_owner.body, &c.body) >= self.threshold =>
                    {
                        continue; // globally-shared / per-tenant-identical ⇒ NOT a tenant-A leak.
                    }
                    Some(_) => ctrl_confirmed_any = true, // ctrlB2 denied/distinct ⇒ isolation confirmed.
                    None => {} // ctrlB2 unread ⇒ subtraction not confirmed (caps below).
                }
            }
            leaked_ids.push(reads[i].id);
            if score > best_score {
                best_score = score;
            }
            if request.is_none() {
                request = Some(tb.request.clone());
            }
        }
        if leaked_ids.is_empty() {
            return Ok(());
        }
        let Some(request) = request else {
            return Ok(());
        };

        // RT:MAJOR-2 / RT:MAJOR-3 finding class + honesty cap.
        let full_control = ctrl_confirmed_any && witness; // implies ctrlB2 configured.
        let validated = full_control && namespaces >= 2;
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
        if !self.seen.lock().insert(key) {
            return Ok(());
        }
        leaked_ids.sort_unstable();
        leaked_ids.dedup();
        let ids_str = leaked_ids
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let evidence: String = format!(
            "cross-tenant AUTHZ-01 at {}: trialB='{}' read owner='{}'s tenant-A object(s) id[{}] \
             (similarity {:.2}); tenant-namespaces={namespaces}; enforcement-witness={witness}; {note}",
            candidate.endpoint_template, t.trial.label, owner.label, ids_str, best_score,
        )
        .chars()
        .take(240)
        .collect();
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
            .enum_window_for(harness, &t.trial, reads, candidate)
            .await?;
        let ctrl_w = match &t.control {
            Some(c) => Some(self.enum_window_for(harness, c, reads, candidate).await?),
            None => None,
        };

        // Role-restriction witness (RT:MAJOR-1): SEPARATE bool, fired ONLY by trialLow's OWN denials.
        let role_witness = trial_w.iter().flatten().any(is_enforcement_signal);

        let mut accessed_ids: Vec<u64> = Vec::new();
        let mut best_score = 0.0f64;
        let mut role_general_any = false;
        let mut request = None;
        for (i, f_owner) in self.owner_fingerprints(reads, reader_absent) {
            let Some(tl) = &trial_w[i] else { continue };
            if tl.status == 401 || tl.status == 403 {
                continue; // denied baseline — proper role enforcement here.
            }
            if !(200..300).contains(&tl.status) || self.looks_absent(tl, reader_absent) {
                continue;
            }
            let score = similarity(&f_owner.body, &tl.body);
            if score < self.threshold {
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
            accessed_ids.push(reads[i].id);
            if score > best_score {
                best_score = score;
            }
            if role_general {
                role_general_any = true;
            }
            if request.is_none() {
                request = Some(tl.request.clone());
            }
        }
        if accessed_ids.is_empty() {
            return Ok(());
        }
        // Mandatory role-restriction witness — no witness ⇒ open-by-design ⇒ suppress (RT:MAJOR-1).
        if !role_witness {
            return Ok(());
        }
        let Some(request) = request else {
            return Ok(());
        };

        // Honesty cap: High iff ctrlLow2 confirmed role-general AND the witness fired; else Medium.
        let (severity, confidence, note) = if role_general_any && t.control.is_some() {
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
        if !self.seen.lock().insert(key) {
            return Ok(());
        }
        accessed_ids.sort_unstable();
        accessed_ids.dedup();
        let ids_str = accessed_ids
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let evidence: String = format!(
            "read-only BFLA AUTHZ-02 at {}: trialLow='{}' read owner='{}'s high-context object(s) \
             id[{}] (similarity {:.2}); role-restriction-witness={role_witness}; \
             SUSPICIOUS_ACCESS_DIFFERENTIAL; {note}",
            candidate.endpoint_template, t.trial.label, owner.label, ids_str, best_score,
        )
        .chars()
        .take(240)
        .collect();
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

        let rev_w = self
            .enum_window_for(harness, revoked, reads, candidate)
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
            return Ok(()); // cannot confirm revocation took effect ⇒ INCONCLUSIVE (never "clean").
        }

        // Stale-access signal: the revoked session still reads the owner's private object.
        let mut stale_ids: Vec<u64> = Vec::new();
        let mut best_score = 0.0f64;
        let mut request = None;
        for (i, f_owner) in self.owner_fingerprints(reads, reader_absent) {
            let Some(rv) = &rev_w[i] else { continue };
            if !(200..300).contains(&rv.status) || self.looks_absent(rv, reader_absent) {
                continue;
            }
            let score = similarity(&f_owner.body, &rv.body);
            if score < self.threshold {
                continue;
            }
            stale_ids.push(reads[i].id);
            if score > best_score {
                best_score = score;
            }
            if request.is_none() {
                request = Some(rv.request.clone());
            }
        }
        if stale_ids.is_empty() {
            return Ok(());
        }
        let Some(request) = request else {
            return Ok(());
        };

        // took-effect control satisfied + stale access ⇒ genuine revocation-not-enforced (CWE-613).
        let confidence = if best_score >= self.firm_threshold {
            Confidence::Firm
        } else {
            Confidence::Tentative
        };
        if !self.seen.lock().insert(key) {
            return Ok(());
        }
        stale_ids.sort_unstable();
        stale_ids.dedup();
        let ids_str = stale_ids
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let evidence: String = format!(
            "lifecycle AUTHZ-03 at {}: revoked='{}' still read owner='{}'s protected object(s) id[{}] \
             (similarity {:.2}); revocation-took-effect control satisfied; CWE-613; \
             SUSPICIOUS_ACCESS_DIFFERENTIAL (revocation-not-enforced)",
            candidate.endpoint_template, revoked.label, owner.label, ids_str, best_score,
        )
        .chars()
        .take(240)
        .collect();
        findings.push(Finding {
            kind: "suspicious_access_differential".to_string(),
            severity: Severity::High,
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
    /// A gate denial (scope/method/destructive/budget-exhausted) yields `None` (no data); only an
    /// underlying request error propagates.
    async fn enum_replay(
        &self,
        harness: &Harness,
        identity: &Identity,
        url: &str,
        template: &Candidate,
    ) -> anyhow::Result<Option<HarnessResult>> {
        let cand = Candidate {
            method: "GET".to_string(),
            url: url.to_string(),
            locus: template.locus.clone(),
            endpoint_template: template.endpoint_template.clone(),
        };
        match harness
            .replay_as_metered(identity, &cand, &self.enum_budget)
            .await
        {
            Ok(r) => Ok(Some(r)),
            Err(HarnessError::Request(e)) => Err(e),
            Err(_) => Ok(None),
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
            self.same_object_pass(candidate, harness, &mut findings)
                .await?;
            // v4 cross-object pass (BOLA-01..04): bounded sibling enumeration over the reserved
            // budget partition. Independent of the same-object outcome (except method-deny).
            self.cross_object_pass(candidate, harness, &mut findings)
                .await?;
            Ok(findings)
        })
    }
}

// ── cross-object enumeration (BOLA-01..04) ──────────────────────────────────────

/// One enumerated sibling id and the reader/anonymous reads captured for it.
struct SiblingRead {
    id: u64,
    url: String,
    reader: Option<HarnessResult>,
    anon: Option<HarnessResult>,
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
    ACCESS_DENIED_KEYWORDS.iter().any(|k| lo.contains(k))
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
        assert_eq!(by(RelationClass::Owner).status, CoverageStatus::Assessed);
        assert_eq!(
            by(RelationClass::Anonymous).status,
            CoverageStatus::Assessed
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
