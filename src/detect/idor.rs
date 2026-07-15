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

use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, LazyLock};

use parking_lot::Mutex;
use regex::Regex;

use crate::report::AttackSurface;

use super::candidate::{Candidate, CandidateExtractor, Locus};
use super::findings::{Confidence, Finding, Severity};
use super::harness::{Harness, HarnessError, Identity};
use super::Detector;

/// Similarity at/above which two bodies are treated as "the same object" (default per IDOR-04).
const SIMILARITY_THRESHOLD: f64 = 0.85;
/// Similarity at/above which the cross-identity match is confident enough to report `Firm`.
const FIRM_THRESHOLD: f64 = 0.98;

/// The IDOR/BOLA detector (IDOR-01..04, CWE-639).
pub struct IdorDetector {
    /// Extra authenticated identities to replay each candidate under (the "other owners").
    others: Vec<Arc<Identity>>,
    /// The anonymous identity used for the public-resource distinctness precondition (IDOR-04).
    anonymous: Arc<Identity>,
    /// "Same object" similarity threshold (0.0..=1.0).
    threshold: f64,
    /// Dedup key set: one finding per `(endpoint, owner_label, other_label)`.
    seen: Mutex<HashSet<String>>,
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
            threshold: SIMILARITY_THRESHOLD,
            seen: Mutex::new(HashSet::new()),
        }
    }

    /// Human-readable parameter name for a candidate (for finding output).
    fn param_name(candidate: &Candidate) -> String {
        match &candidate.locus {
            Locus::QueryParam(n) => n.clone(),
            Locus::PathSegment(idx) => format!("seg{idx}"),
            Locus::FormField { field, .. } => field.clone(),
        }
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

            // 1. Owner leg — replay the verbatim request under the harness's primary identity.
            let owner = harness.owner();
            let owner_res = match harness.replay_as(owner, candidate).await {
                Ok(r) => r,
                Err(
                    HarnessError::OutOfScope(_)
                    | HarnessError::MethodDenied { .. }
                    | HarnessError::DestructiveUrl(_)
                    | HarnessError::BudgetExhausted,
                ) => return Ok(Vec::new()),
                Err(HarnessError::Request(e)) => return Err(e),
            };
            // No 2xx object to compare against → nothing to test.
            if !(200..300).contains(&owner_res.status) {
                return Ok(Vec::new());
            }

            // 2. Anonymous leg — distinctness precondition (IDOR-04): if the owner and an
            //    unauthenticated client see essentially the same content, this is a PUBLIC resource.
            let anon_res = match harness.replay_as(&self.anonymous, candidate).await {
                Ok(r) => Some(r),
                Err(HarnessError::Request(e)) => return Err(e),
                // A gate rejection on the anonymous leg just means we lack precondition data.
                Err(_) => None,
            };
            if let Some(anon) = &anon_res
                && similarity(&owner_res.body, &anon.body) >= self.threshold
            {
                return Ok(Vec::new());
            }

            // 3. Other legs — a 2xx body that matches the owner's object is the IDOR signal.
            let param = Self::param_name(candidate);
            let mut findings = Vec::new();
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

                let confidence = if score >= FIRM_THRESHOLD {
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

            Ok(findings)
        })
    }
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
}
