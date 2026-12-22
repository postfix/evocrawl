//! JWT abuse detector (JWT-01 / JWT-02, CWE-347, v9.0).
//!
//! **Send monopoly (ENGINE-02 / REVIEW-03 / [RT:sec-verified])**: never touches the HTTP client
//! directly. Every replay rides `Harness::inject_as` / `replay_as` / `observe`; no `reqwest`/`.send()`/
//! `.execute()` token appears here.
//!
//! ## 3-way differential — zero-crypto (JWT-01, `kind:"jwt"`)
//! Over a protected GET endpoint, replaying tokens through an **auth-suppressed** identity
//! (`Identity::anonymous()` + `inject_as` on `Locus::Header{authorization}`, [RT:jwt-inject]) so exactly
//! ONE `Authorization` header leaves (the identity's real bearer never shadows the injected one):
//! - **no-auth** (`replay_as` anon, no token) — the FP guard: if this is accepted the endpoint is
//!   public ⇒ NotObserved (never a false positive).
//! - **baseline** (the real captured token) — must be accepted, else the token doesn't gate this endpoint.
//! - **alg:none forge** (`{"alg":"none"}` + empty sig — zero crypto): accepted while no-auth is rejected ⇒
//!   **Firm/High** alg:none bypass.
//! - **garbage-sig control** (valid header+payload, corrupted signature — zero crypto): accepted ⇒
//!   **Firm/High** signature-not-verified.
//!
//! ## weak-HMAC-secret — offline crack (JWT-02, the design-fork crate)
//! The captured **HS256** baseline's signature is verified OFFLINE against a bounded weak-secret
//! dictionary using **`ring::hmac`** (the resolved design fork — zero new crate, Cargo.lock
//! byte-unchanged; the RustCrypto `hmac` alternative was NOT taken). A match ⇒ **Firm/High** (the signing
//! secret is guessable); a miss on an HS256 baseline ⇒ `Degraded` (bounded dictionary). No send.
//!
//! ## algorithm-confusion (JWT-02, `kind:"jwt-alg-confusion"`, observational ⇒ Degraded)
//! If an RS* baseline is used and a JWKS endpoint (`/.well-known/jwks.json`) is reachable, the RS→HS
//! confusion surface is present ⇒ `Degraded` (a black-box confirmed forge needs the server's exact key
//! encoding — deferred, [RT:sev]: no High without a real witness). `jku`/`jwk`/`x5u` OOB needs the v8
//! `oast` collaborator ⇒ `Unavailable` here; `kid`-traversal deferred.
//!
//! **SEC-02 (hard):** no baseline / forged token, signature, or cracked secret EVER appears in a finding,
//! log, or output — evidence cites only the *behavior*.

use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use parking_lot::Mutex;
use url::Url;

use super::budget::FamilyBudgets;
use super::coverage::FamilyCoverage;
use crate::capability::CapabilityStatus;
use crate::detect::Detector;
use crate::detect::candidate::{Candidate, Locus};
use crate::detect::findings::{Confidence, Finding, ReproducibleRequest, Severity, Skipped};
use crate::detect::harness::{Harness, HarnessError, HarnessResult, Identity};
use crate::report::AttackSurface;

/// Bounded weak-HMAC-secret dictionary (JWT-02). Small + high-signal; a miss ⇒ honest `Degraded`.
const WEAK_HMAC_SECRETS: &[&str] = &[
    "secret",
    "password",
    "123456",
    "changeme",
    "key",
    "jwt",
    "admin",
    "test",
    "secretkey",
    "your-256-bit-secret",
    "supersecret",
    "jwtsecret",
    "hmac",
    "token",
];

fn accepted(status: u16) -> bool {
    (200..300).contains(&status)
}

fn rejected(status: u16) -> bool {
    status == 401 || status == 403
}

/// Split a compact JWT into `(header_b64, payload_b64, sig_b64)`; `None` if it is not 3-part.
fn split_jwt(jwt: &str) -> Option<(&str, &str, &str)> {
    let mut it = jwt.split('.');
    let (h, p, s) = (it.next()?, it.next()?, it.next()?);
    if it.next().is_some() || h.is_empty() || p.is_empty() {
        return None;
    }
    Some((h, p, s))
}

/// The `alg` header claim of a JWT (upper-cased), if parseable.
fn jwt_alg(header_b64: &str) -> Option<String> {
    let bytes = B64.decode(header_b64).ok()?;
    let v: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    v.get("alg")?.as_str().map(|s| s.to_ascii_uppercase())
}

/// Forge an `alg:none` variant (zero crypto): a `none` header + the original payload + empty signature.
fn forge_alg_none(payload_b64: &str) -> String {
    let header = B64.encode(br#"{"alg":"none","typ":"JWT"}"#);
    format!("{header}.{payload_b64}.")
}

/// Forge a garbage-signature control (zero crypto): original header+payload, a structurally-valid but
/// WRONG signature. A signature-verifying server rejects it; an unverified-sig server accepts it.
fn forge_garbage_sig(header_b64: &str, payload_b64: &str) -> String {
    let garbage = B64.encode(b"evocrawl-invalid-signature-control");
    format!("{header_b64}.{payload_b64}.{garbage}")
}

/// Result of the offline weak-HMAC-secret crack.
enum WeakResult {
    /// A dictionary secret verifies the HS256 baseline signature (the secret is never returned — SEC-02).
    Cracked,
    /// HS256 baseline, no dictionary secret matched (bounded miss ⇒ Degraded).
    DictionaryMiss,
    /// Baseline is not HS256 (weak-secret N/A).
    NotApplicable,
}

/// Offline: does any weak dictionary secret verify the HS256 baseline's signature (`ring::hmac`)?
fn crack_weak_hmac(jwt: &str) -> WeakResult {
    let Some((h, p, s)) = split_jwt(jwt) else {
        return WeakResult::NotApplicable;
    };
    if jwt_alg(h).as_deref() != Some("HS256") {
        return WeakResult::NotApplicable;
    }
    let Ok(sig) = B64.decode(s) else {
        return WeakResult::NotApplicable;
    };
    let msg = format!("{h}.{p}");
    for secret in WEAK_HMAC_SECRETS {
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret.as_bytes());
        if ring::hmac::verify(&key, msg.as_bytes(), &sig).is_ok() {
            return WeakResult::Cracked; // never return the secret (SEC-02)
        }
    }
    WeakResult::DictionaryMiss
}

#[derive(Default)]
struct Obs {
    probed: bool,
    firm: bool,
    degraded: bool,
    /// Addresses where the forged tokens were really sent and answered.
    tested: usize,
    /// Addresses not tested, by reason.
    skipped: NotTested,
    /// Requests a gate refused or that failed (the shared count and wording).
    refusals: Skipped,
}

/// Why an address was not tested with forged tokens, for the reasons that are no refused request (a
/// refused request is counted in `Obs::refusals`, with the shared wording).
#[derive(Default)]
struct NotTested {
    /// The owner's real token was not sent because the owner's scope does not cover the address
    /// (the token belongs to the seed's origin only).
    owner_scope: usize,
    /// The owner's own token was not accepted (expired, wrong, or the request failed), so a forged
    /// one proves nothing.
    baseline_rejected: usize,
    /// The address answers without a token: the signature is not what protects it.
    open: usize,
    /// The owner's token is not a JWT, so nothing can be forged from it.
    not_jwt: usize,
}

impl NotTested {
    fn total(&self) -> usize {
        self.owner_scope + self.baseline_rejected + self.open + self.not_jwt
    }

    fn text(&self) -> String {
        let mut parts = Vec::new();
        for (n, why) in [
            (self.owner_scope, "the owner's token is not valid there"),
            (self.baseline_rejected, "the owner's own token was not accepted"),
            (self.open, "the address answers without a token"),
            (self.not_jwt, "the owner's token is not a JWT"),
        ] {
            if n > 0 {
                parts.push(format!("{n} address(es) not tested: {why}"));
            }
        }
        parts.join("; ")
    }
}

/// JWT abuse detector. `baseline` is the raw captured bearer token (in-process only, never emitted).
pub struct JwtDetector {
    baseline: Option<String>,
    anon: Arc<Identity>,
    budgets: FamilyBudgets,
    obs: Mutex<Obs>,
    seen_url: Mutex<HashSet<String>>,
    weak_done: Mutex<bool>,
    jwks_done: Mutex<bool>,
}

impl JwtDetector {
    /// Construct with the captured baseline bearer token (from `Identity::baseline_bearer_token`) and an
    /// auth-suppressed anonymous identity for the replays ([RT:jwt-inject]).
    pub fn new(baseline: Option<String>, anon: Arc<Identity>) -> Self {
        Self {
            baseline,
            anon,
            budgets: FamilyBudgets::with_defaults(),
            obs: Mutex::new(Obs::default()),
            seen_url: Mutex::new(HashSet::new()),
            weak_done: Mutex::new(false),
            jwks_done: Mutex::new(false),
        }
    }

    /// Count a refused or failed request of a replay (the shared count and wording).
    fn count_error(&self, e: HarnessError) {
        let e: Result<HarnessResult, HarnessError> = Err(e);
        let _ = self.obs.lock().refusals.judge(&e);
    }

    fn spend(&self) -> bool {
        match self.budgets.for_family("jwt") {
            Some(eb) => eb.try_spend_one().is_ok(),
            None => true,
        }
    }

    /// Replay a token as the sole `Authorization` header via the auth-suppressed identity.
    ///
    /// `real` marks the owner's own token (the baseline). It goes out only where the owner's
    /// `AuthScope` allows credentials for the address; elsewhere nothing is sent and the address is
    /// counted as not tested (`Ok(None)`). A forged token carries no real signature and is sent
    /// as before.
    async fn replay_token(
        &self,
        harness: &Harness,
        candidate: &Candidate,
        token: &str,
        real: bool,
    ) -> Result<Option<u16>, HarnessError> {
        if real {
            let allowed = Url::parse(&candidate.url)
                .map(|u| harness.identity.auth_ctx.state_for(&u) != "unauthenticated")
                .unwrap_or(false);
            if !allowed {
                self.obs.lock().skipped.owner_scope += 1;
                return Ok(None);
            }
        }
        let value = format!("Bearer {token}");
        harness
            .inject_as(&self.anon, candidate, &value)
            .await
            .map(|r| Some(r.status))
    }
}

impl Detector for JwtDetector {
    fn name(&self) -> &str {
        "jwt"
    }

    /// One `Locus::Header{authorization}` candidate per protected GET page (auth_state ≠
    /// unauthenticated); falls back to the seed so the offline weak-secret + JWKS checks still run.
    /// Emits nothing when there is no baseline token (⇒ `Unavailable`).
    fn candidates(&self, surface: &AttackSurface) -> Vec<Candidate> {
        if self.baseline.is_none() {
            return Vec::new();
        }
        let mut urls: Vec<String> = surface
            .pages
            .iter()
            .filter(|p| p.auth_state != "unauthenticated")
            .map(|p| p.url.clone())
            .collect();
        if urls.is_empty() {
            urls.push(surface.seed.clone());
        }
        let mut seen = HashSet::new();
        urls.into_iter()
            .filter(|u| seen.insert(u.clone()))
            .map(|u| Candidate {
                method: "GET".to_string(),
                url: u.clone(),
                locus: Locus::Header {
                    name: "authorization".to_string(),
                },
                endpoint_template: u,
            })
            .collect()
    }

    fn run<'a>(
        &'a self,
        candidate: &'a Candidate,
        harness: &'a Harness,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<Vec<Finding>>> + Send + 'a>> {
        Box::pin(async move {
            let Some(baseline) = self.baseline.as_ref() else {
                return Ok(Vec::new());
            };
            {
                self.obs.lock().probed = true;
            }
            let mut findings = Vec::new();

            // ── (a) once: offline weak-HMAC-secret crack (no send, ring::hmac) ──
            {
                let mut done = self.weak_done.lock();
                if !*done {
                    *done = true;
                    drop(done);
                    match crack_weak_hmac(baseline) {
                        WeakResult::Cracked => {
                            self.obs.lock().firm = true;
                            findings.push(Finding {
                                kind: "jwt".to_string(),
                                severity: Severity::High,
                                confidence: Confidence::Firm,
                                cwe: Some(347),
                                endpoint: candidate.endpoint_template.clone(),
                                param: "header:authorization".to_string(),
                                payload: String::new(),
                                evidence: "jwt: the HS256 signing secret is a common weak/guessable value (offline dictionary verify) — tokens can be forged (CWE-347). Secret redacted (SEC-02)."
                                    .to_string(),
                                request: ReproducibleRequest::build("GET", &candidate.url, Vec::new(), None),
                            });
                        }
                        WeakResult::DictionaryMiss => {
                            self.obs.lock().degraded = true;
                        }
                        WeakResult::NotApplicable => {}
                    }
                }
            }

            // ── (b) per-url zero-crypto 3-way differential (alg:none / unverified-sig) ──
            let first_time = self.seen_url.lock().insert(candidate.dedup_key("header:authorization"));
            // An address that is not tested is counted by its reason (the row says what was tested).
            let go = first_time
                && match split_jwt(baseline) {
                    None => {
                        self.obs.lock().skipped.not_jwt += 1;
                        false
                    }
                    Some(_) if !self.spend() => {
                        self.obs.lock().refusals.refusal(&HarnessError::BudgetExhausted);
                        false
                    }
                    Some(_) => true,
                };
            if go && let Some((header_b64, payload_b64, _sig)) = split_jwt(baseline) {
                // no-auth FP guard.
                let sent = harness.replay_as(&self.anon, candidate).await;
                if sent.is_err() {
                    // a refusal or a failed request: counted, with the shared wording
                    let _ = self.obs.lock().refusals.judge(&sent);
                }
                let status_noauth = match sent {
                    Ok(r) => r.status,
                    Err(HarnessError::Request(e)) => return Err(e),
                    Err(_) => return Ok(findings),
                };
                // Only proceed when auth is enforced (public endpoints never fire — the core FP guard).
                if rejected(status_noauth) {
                    let status_baseline = match self.replay_token(harness, candidate, baseline, true).await {
                        Ok(status) => status,
                        Err(e) => {
                            self.count_error(e);
                            None
                        }
                    };
                    // `None` with no refusal counted: the owner's scope refused (counted in `replay_token`).
                    if status_baseline.is_some_and(|s| !accepted(s)) {
                        self.obs.lock().skipped.baseline_rejected += 1;
                    }
                    if status_baseline.map(accepted).unwrap_or(false) {
                        // Whether a forged token was really sent and answered, and the first refusal if not.
                        let mut sent = false;
                        let mut refusal: Option<HarnessError> = None;
                        // alg:none forgery.
                        let algnone = forge_alg_none(payload_b64);
                        let algnone_answer = self.replay_token(harness, candidate, &algnone, false).await;
                        let algnone_accepted = match algnone_answer {
                            Ok(status) => {
                                sent |= status.is_some();
                                status.is_some_and(accepted)
                            }
                            Err(e) => {
                                refusal.get_or_insert(e);
                                false
                            }
                        };
                        if algnone_accepted {
                            self.obs.lock().firm = true;
                            findings.push(Finding {
                                kind: "jwt".to_string(),
                                severity: Severity::High,
                                confidence: Confidence::Firm,
                                cwe: Some(347),
                                endpoint: candidate.endpoint_template.clone(),
                                param: "header:authorization".to_string(),
                                payload: String::new(),
                                evidence: format!(
                                    "jwt: an `alg:none` token is ACCEPTED while an unauthenticated request is rejected (status {status_noauth}) — signature verification is bypassable (CWE-347). Token redacted (SEC-02)."
                                ),
                                request: ReproducibleRequest::build("GET", &candidate.url, Vec::new(), None),
                            });
                        }
                        // garbage-signature (unverified-sig) forgery.
                        let garbage = forge_garbage_sig(header_b64, payload_b64);
                        let garbage_answer = self.replay_token(harness, candidate, &garbage, false).await;
                        let garbage_accepted = match garbage_answer {
                            Ok(status) => {
                                sent |= status.is_some();
                                status.is_some_and(accepted)
                            }
                            Err(e) => {
                                refusal.get_or_insert(e);
                                false
                            }
                        };
                        if garbage_accepted {
                            self.obs.lock().firm = true;
                            findings.push(Finding {
                                kind: "jwt".to_string(),
                                severity: Severity::High,
                                confidence: Confidence::Firm,
                                cwe: Some(347),
                                endpoint: candidate.endpoint_template.clone(),
                                param: "header:authorization".to_string(),
                                payload: String::new(),
                                evidence: format!(
                                    "jwt: a token with a corrupted signature is ACCEPTED while an unauthenticated request is rejected (status {status_noauth}) — the signature is not verified (CWE-347). Token redacted (SEC-02)."
                                ),
                                request: ReproducibleRequest::build("GET", &candidate.url, Vec::new(), None),
                            });
                        }
                        let mut obs = self.obs.lock();
                        if sent {
                            obs.tested += 1;
                        } else if let Some(e) = refusal {
                            let e: Result<HarnessResult, HarnessError> = Err(e);
                            let _ = obs.refusals.judge(&e);
                        }
                    }
                } else {
                    // Public endpoints never fire (the core FP guard); the row says it was not tested.
                    self.obs.lock().skipped.open += 1;
                }
            }

            // ── (c) once: algorithm-confusion surface (RS* baseline + reachable JWKS) ⇒ Degraded ──
            let check_jwks = {
                let mut done = self.jwks_done.lock();
                if *done {
                    false
                } else {
                    *done = true;
                    true
                }
            };
            if check_jwks {
                let alg = split_jwt(baseline).and_then(|(h, _, _)| jwt_alg(h));
                let is_rs = alg.as_deref().map(|a| a.starts_with("RS")).unwrap_or(false);
                if is_rs && let Ok(base) = Url::parse(&candidate.url) {
                    let jwks_url = format!(
                        "{}://{}/.well-known/jwks.json",
                        base.scheme(),
                        base.authority()
                    );
                    if let Ok(r) = harness.observe(&jwks_url).await
                        && accepted(r.status)
                    {
                        self.obs.lock().degraded = true;
                        findings.push(Finding {
                            kind: "jwt-alg-confusion".to_string(),
                            severity: Severity::Low,
                            confidence: Confidence::Tentative,
                            cwe: Some(347),
                            endpoint: candidate.endpoint_template.clone(),
                            param: "header:authorization".to_string(),
                            payload: String::new(),
                            evidence: "jwt-alg-confusion (observational, Degraded): an RS* baseline is used and a JWKS is reachable — the RS→HS algorithm-confusion surface is present. A confirmed forge needs the server's exact key encoding (deferred). Token redacted (SEC-02)."
                                .to_string(),
                            request: ReproducibleRequest::build("GET", &jwks_url, Vec::new(), None),
                        });
                    }
                }
            }

            Ok(findings)
        })
    }

    fn family_coverage(&self) -> Vec<FamilyCoverage> {
        if self.baseline.is_none() {
            return vec![FamilyCoverage::new(
                "jwt",
                CapabilityStatus::Unavailable,
                "no reachable baseline bearer token to forge from (supply --auth-bearer)",
            )];
        }
        let obs = self.obs.lock();
        let (status, note) = if !obs.probed {
            (
                CapabilityStatus::Unavailable,
                "baseline token present but no protected GET endpoint observed to test".to_string(),
            )
        } else if obs.firm {
            (
                CapabilityStatus::Supported,
                "JWT forgery confirmed (alg:none / unverified signature / weak HMAC secret)".to_string(),
            )
        } else if obs.degraded {
            (
                CapabilityStatus::Degraded,
                "weak-secret dictionary miss and/or an observational alg-confusion surface; no forgery confirmed".to_string(),
            )
        } else if obs.skipped.total() + obs.refusals.total() > 0 {
            // The common status table: some tested and some not is Degraded; none tested and every
            // one refused by a rule is PolicyBlocked; none tested for another reason is Unassessed.
            let status = if obs.tested > 0 {
                CapabilityStatus::Degraded
            } else if obs.skipped.total() == 0 && obs.refusals.status(false, CapabilityStatus::NotObserved) == CapabilityStatus::PolicyBlocked {
                CapabilityStatus::PolicyBlocked
            } else {
                CapabilityStatus::Unassessed
            };
            (status, format!("forged tokens were sent to {} address(es)", obs.tested))
        } else {
            (
                CapabilityStatus::NotObserved,
                "probed with alg:none / garbage-sig forgeries; signatures verified and no weak secret found".to_string(),
            )
        };
        // The numbers of untested addresses, by reason, in every row (a finding keeps its status).
        let reasons = obs.skipped.text();
        let note = if reasons.is_empty() { note } else { format!("{note}; {reasons}") };
        let note = obs.refusals.annotate(&note);
        vec![FamilyCoverage::new("jwt", status, note)]
    }
}
