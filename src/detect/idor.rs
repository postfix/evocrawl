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

use super::candidate::{Candidate, CandidateExtractor, Locus};
use super::findings::{Confidence, Finding, Severity};
use super::harness::{EnumBudget, Harness, HarnessError, HarnessResult, Identity};
use super::relation::RelationClass;
use super::Detector;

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
            class: RelationClass::derive(
                &id.relation().cloned().unwrap_or_default(),
                &owner_attrs,
            ),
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
            let triple = format!("{}|{}|{}", candidate.endpoint_template, owner.label, other.label);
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
            IdShape::Numeric { prefix, base, suffix } => (prefix, base, suffix),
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
            let anon = self.enum_replay(harness, &self.anonymous, &url, candidate).await?;
            for r in [reader.as_ref(), anon.as_ref()].into_iter().flatten() {
                if is_enforcement_signal(r) {
                    enforcement_witness = true;
                }
            }
            reads.push(SiblingRead { id, url, reader, anon });
        }

        // Guard (c) — generic-template/object-distinctness: if the reader gets ≥2 successful,
        // present reads that are all mutually near-identical, one page is served for every id → the
        // matches are meaningless → suppress the whole locus.
        let ok_bodies: Vec<&str> = reads
            .iter()
            .filter_map(|r| r.reader.as_ref())
            .filter(|res| (200..300).contains(&res.status) && !self.looks_absent(res, &reader_absent))
            .map(|res| res.body.as_str())
            .collect();
        if ok_bodies.len() >= 2 && all_mutually_similar(&ok_bodies, self.threshold) {
            return Ok(());
        }

        let param = Self::param_name(candidate);
        for other in &self.others {
            // Dedup: one finding per (endpoint, owner, other). Already emitted (e.g. by the
            // same-object pass) ⇒ skip; the leak is reported once per endpoint × identity-pair.
            let key = format!("{}|{}|{}", candidate.endpoint_template, owner.label, other.label);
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
                if !(200..300).contains(&reader.status) || self.looks_absent(reader, &reader_absent) {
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
            let Some(request) = evidence_request else { continue };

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
        match harness.replay_as_metered(identity, &cand, &self.enum_budget).await {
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
            // Single-identity scan: nothing to differentiate against → no sends, no findings.
            if self.others.is_empty() {
                return Ok(Vec::new());
            }
            let mut findings = Vec::new();
            // v2 same-object pass (IDOR-01..04): verbatim differential replay. Runs first so its
            // dedup keys (endpoint × identity-pair) suppress a redundant cross-object finding.
            self.same_object_pass(candidate, harness, &mut findings).await?;
            // v4 cross-object pass (BOLA-01..04): bounded sibling enumeration over the reserved
            // budget partition. Independent of the same-object outcome (except method-deny).
            self.cross_object_pass(candidate, harness, &mut findings).await?;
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
    Numeric { prefix: String, base: u64, suffix: String },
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

// ── id-like parameter recognition ──────────────────────────────────────────────

/// Does a query-parameter *name* look like an object reference?
///
/// Matched (case-insensitively): the exact names below, any name ending in `_id`/`uid`, or any name
/// containing `user`/`account`/`object`. PathSegment candidates are already id-shaped (numeric /
/// UUID) by the extractor, so only query params need this filter.
fn is_id_like_param(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    const EXACT: &[&str] = &[
        "id", "uid", "gid", "pid", "oid", "user", "userid", "account", "accountid", "object",
        "objectid", "key", "ref", "record", "item", "itemid", "doc", "docid", "order", "orderid",
        "file", "fileid", "num", "no",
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
fn similarity(a: &str, b: &str) -> f64 {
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
        assert_eq!(similarity("{\"id\":2,\"data\":\"x\"}", "{\"id\":2,\"data\":\"x\"}"), 1.0);
    }

    #[test]
    fn nonce_normalization_makes_same_object_match() {
        let a = "user bob csrf=abc123 ts=1712345678901";
        let b = "user bob csrf=zzz999 ts=1799999999999";
        assert!(similarity(a, b) >= 0.98, "nonce/epoch noise must normalize away");
    }

    #[test]
    fn distinct_objects_are_dissimilar() {
        assert!(similarity("forbidden: access denied", "{\"id\":2,\"data\":\"secret\"}") < 0.85);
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
            IdShape::Numeric { prefix, base, suffix } => {
                assert_eq!((prefix.as_str(), base, suffix.as_str()), ("", 1042, ""));
            }
            _ => panic!("pure numeric must be enumerable"),
        }
        match parse_id("order-1042") {
            IdShape::Numeric { prefix, base, suffix } => {
                assert_eq!((prefix.as_str(), base, suffix.as_str()), ("order-", 1042, ""));
            }
            _ => panic!("word-digits composite must be enumerable"),
        }
        match parse_id("1042.json") {
            IdShape::Numeric { prefix, base, suffix } => {
                assert_eq!((prefix.as_str(), base, suffix.as_str()), ("", 1042, ".json"));
            }
            _ => panic!("digits.ext composite must be enumerable"),
        }
    }

    #[test]
    fn parse_id_uuid_and_opaque_non_enumerable() {
        for v in [
            "550e8400-e29b-41d4-a716-446655440000", // uuid (many runs)
            "a1b2c3",                                // hashid (multiple runs)
            "abcdef",                                // opaque (zero runs)
            "",                                      // empty
        ] {
            assert!(matches!(parse_id(v), IdShape::NonEnumerable), "{v} must be non-enumerable");
        }
    }

    #[test]
    fn enum_window_is_pure_sorted_and_bounded() {
        // W(10) with k=3 = {7,8,9,11,12,13} ∪ {1,2} minus {10}, sorted, capped at 5.
        let w = enum_window_ids(10, 3, 5);
        assert_eq!(w, vec![1, 2, 7, 8, 9], "sorted ascending + capped + base excluded");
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
        };
        assert!(is_enforcement_signal(&mk(403, "{}")));
        assert!(is_enforcement_signal(&mk(401, "{}")));
        assert!(is_enforcement_signal(&mk(200, "Access Denied for this object")));
        assert!(!is_enforcement_signal(&mk(200, "{\"id\":1}")));
    }
}
