//! v11.0 P67 BIZLOGIC-05 — the non-negative (money/quantity) differential oracle.
//!
//! Detects a NEGATIVE value ACCEPTED on a declared/spec-derived non-negative field, compared via the
//! hand-rolled exact-decimal [`super::dec`] module (**never f64**). The boundary corpus is
//! dec-verified (a negative integer + a DISTINCT negative fraction for the asymmetry guard, both
//! exact-negative and both derived from the random value of the scan).
//! A violation ships **Tentative** (acceptance-only, GET) or **Degraded** (POST + observe readback
//! showing the breach persisted — Firm promotion deferred to v11.x). CWE-681 (improper conversion
//! between numeric types — a negative value accepted where non-negative is required is the textbook
//! sign-conversion / signed↔unsigned wraparound failure; the oracle sends exact-negative sentinels,
//! the sign boundary IS CWE-681's domain).
//!
//! **[FLAG:money-blocked-by-default]:** money-moving endpoints (`/checkout`/`/payment`/`/transfer`/
//! `/refund`) targeting a `SpecDerived` non-negative invariant stay **PolicyBlocked** (a declaration
//! IS the opt-in consent — no declaration ⇒ no probe). Mutating-op (POST/PUT/PATCH/DELETE) targets
//! are method-gated by the harness (gate 2) ⇒ **PolicyBlocked** without `--allow-destructive`. GET
//! query-param probes fire read-safely regardless of the money-moving path.
//!
//! Replaces the P65 reserved `non-negative` detector (honest `Unavailable`) with a real oracle.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;

use parking_lot::Mutex;

use super::coverage::FamilyCoverage;
use super::op_index::OpIndex;
use super::dec::Dec;
use super::probe::{differential_probe_with_whole, LocusKind, ProbeOutcome, ProbeSpec, build_candidate};
use super::reserved::FAMILY_NON_NEGATIVE;
use crate::capability::{CapabilityStatus, honest_status};
use crate::detect::Detector;
use crate::detect::candidate::Candidate;
use crate::detect::findings::{scan_nonce, Confidence, Finding, Severity};
use crate::detect::harness::Harness;
use crate::report::AttackSurface;
use crate::surface::{DeclaredInvariant, InvariantKind, InvariantSource};

/// Deterministic probe counter (SEC-13 hygiene — self-identifying, no captured secret/PII leak).
static PROBE_COUNTER: AtomicUsize = AtomicUsize::new(0);

/// Money-moving path segments — PolicyBlocked for SpecDerived non-negative invariants
/// (declaration = opt-in consent; [FLAG:money-blocked-by-default]).
const MONEY_MOVING_PATHS: &[&str] = &["/checkout", "/payment", "/transfer", "/refund"];

/// Whether the whole address (the server's own path followed by the operation path) is money-moving.
/// The host name does not count: `payment.example` is an ordinary host. The address is compared in
/// the forms a server sees (`crate::destructive::address_forms`: as written and percent-decoded up to
/// three times), after the URL parser's own changes: tab, CR and LF are dropped and `\` is `/`.
/// Callable by the other detectors (`pub(super)`) when the block is extended to them.
pub(super) fn is_money_moving(server: &str, path: &str) -> bool {
    let server_path = match url::Url::parse(server) {
        Ok(u) => u.path().to_string(),
        // No scheme: drop what precedes the first `/` (the host), keep the rest.
        Err(_) => server.find('/').map(|i| server[i..].to_string()).unwrap_or_default(),
    };
    let whole = format!("{}/{}", server_path.trim_end_matches('/'), path.trim_start_matches('/'));
    let whole: String = whole.chars().filter(|c| !matches!(c, '\t' | '\r' | '\n')).map(|c| if c == '\\' { '/' } else { c }).collect();
    // Only the path counts, not a query.
    let whole = whole.split(['?', '#']).next().unwrap_or("");
    crate::destructive::address_forms(whole)
        .iter()
        .map(|form| form.to_ascii_lowercase())
        .any(|form| MONEY_MOVING_PATHS.iter().any(|m| form.contains(m)))
}

/// Whether a method is mutating (POST/PUT/PATCH/DELETE) — the method-gate class. Money-moving
/// PolicyBlocked applies only to mutating targets; a GET is read-safe and fires unconditionally.
fn is_mutating_method(method: &str) -> bool {
    matches!(
        method.to_ascii_uppercase().as_str(),
        "POST" | "PUT" | "PATCH" | "DELETE"
    )
}

/// One oracle's observed coverage state.
#[derive(Default)]
struct Obs {
    /// What the probes concluded (for the coverage row).
    tally: super::probe::Tally,
    has_surface: bool,
    probed: bool,
    fired: bool,
    /// A readback confirmed the breach persisted ⇒ Degraded (effect witness; Firm deferred).
    degraded: bool,
    /// Witness partition exhausted before a readback (capped at Tentative, no Degraded promotion).
    witness_exhausted: bool,
}

/// The non-negative (money/quantity) differential oracle (BIZLOGIC-05).
pub struct NonNegativeDetector {
    /// Each probe with the whole negative number that proves a write on a field of whole numbers.
    specs: Mutex<super::probe::SpecStore<(ProbeSpec, String)>>,
    budgets: OnceLock<super::budget::FamilyBudgets>,
    obs: Mutex<Obs>,
}

impl NonNegativeDetector {
    pub fn new() -> Self {
        Self {
            specs: Mutex::new(Default::default()),
            budgets: OnceLock::new(),
            obs: Mutex::new(Obs::default()),
        }
    }

    fn budgets(&self) -> &super::budget::FamilyBudgets {
        self.budgets.get_or_init(super::budget::FamilyBudgets::with_defaults)
    }

    fn spend_probe(&self) -> bool {
        match self.budgets().probe_budget(FAMILY_NON_NEGATIVE) {
            Some(eb) => eb.try_spend_one().is_ok(),
            None => true,
        }
    }

    /// Spend one witness-budget unit (the [RT:observe-budget-free] option-2 reserved partition) for an
    /// `observe` readback. `false` ⇒ partition exhausted (cap at Tentative, no readback).
    fn spend_witness(&self) -> bool {
        match self.budgets().witness_budget(FAMILY_NON_NEGATIVE) {
            Some(eb) => eb.try_spend_one().is_ok(),
            None => true,
        }
    }
}

impl Default for NonNegativeDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl Detector for NonNegativeDetector {
    fn name(&self) -> &str {
        FAMILY_NON_NEGATIVE
    }

    fn candidates(&self, surface: &AttackSurface) -> Vec<Candidate> {
        let mut cands = Vec::new();
        let mut specs = self.specs.lock();
        #[cfg_attr(not(feature = "proto"), allow(unused_mut))]
        let mut unfilled: Vec<String> = Vec::new();
        let mut blocked_money = 0usize;
        #[cfg_attr(not(feature = "proto"), allow(unused_mut))]
        let mut no_probe: Vec<String> = Vec::new();
        #[cfg(feature = "proto")]
        let index = OpIndex::new(&surface.rest_operations);
        #[cfg(feature = "proto")]
        for inv in &surface.declared_invariants {
            if !matches!(inv.kind, InvariantKind::NonNegative) {
                continue;
            }
            // [FLAG:money-blocked-by-default]: a SPEC-DERIVED non-negative on a money-moving MUTATING
            // endpoint stays PolicyBlocked (no user consent). A DECLARED one = opt-in consent ⇒ probe.
            // A GET (read-safe) fires regardless of the money-moving path (GET is not a money-movement).
            if index.find(inv).is_some_and(|op| is_money_moving(&op.server, &op.path))
                && matches!(inv.source, InvariantSource::SpecDerived)
                && is_mutating_method(&inv.method)
            {
                blocked_money += 1;
                continue;
            }
            let Some((spec, whole)) = build_nonneg_spec(inv, &index) else {
                no_probe.push(format!("{} {}: {}", inv.method.to_uppercase(), inv.path, inv.field));
                continue;
            };
            let url = join_op_url(inv, &index);
            let Some(url) = url else { continue };
            if url.contains('{') {
                // An unfilled variable in the address: no concrete resource, nothing is sent.
                unfilled.push(format!("{} {}", inv.method.to_uppercase(), inv.path));
                continue;
            }
            let candidate = build_candidate(&inv.method, &url, &spec);
            let key = ProbeSpec::key(&inv.method, &url, &candidate.locus);
            specs.insert(key, (spec, whole));
            cands.push(candidate);
        }
        let _ = surface;
        {
            let mut o = self.obs.lock();
            o.has_surface = !cands.is_empty() || blocked_money > 0 || !unfilled.is_empty();
            o.tally.not_sent = unfilled;
            o.tally.money = blocked_money;
            o.tally.no_probe = no_probe;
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
            let (spec, whole) = {
                let mut specs = self.specs.lock();
                match specs.take(&key) {
                    Some(s) => s,
                    None => return Ok(Vec::new()),
                }
            };
            {
                self.obs.lock().probed = true;
            }
            let me: &'a Self = self;
            let spend = move || me.spend_probe();
            let (outcome, proof) = differential_probe_with_whole(harness, candidate, &spec, &whole, Box::new(spend)).await;
            self.obs.lock().tally.record(&outcome);
            match outcome {
                ProbeOutcome::Violation(b) => {
                    let (breach_a, _breach_b) = *b;
                    self.obs.lock().fired = true;
                    let id = PROBE_COUNTER.fetch_add(1, Ordering::Relaxed);
                    // The acceptance-vs-effect witness ladder ([FLAG:read-only-firm-bar]):
                    // - GET query-param (read-safe): acceptance-only ⇒ Tentative (no readback).
                    // - POST/PUT body-field: spend witness_budget; an observe readback showing the
                    //   breach persisted ⇒ Degraded (effect witness; Firm deferred to v11.x).
                    let (confidence, severity, witness_note) = if spec.locus_kind == LocusKind::Body
                        && candidate.method != "GET"
                    {
                        // Only the last value sent (breach_b) proves this write: `-1` may be an old value.
                        let held = |body: &str| field_holds(body, &spec.field, &[proof.as_str()]);
                        // The values of this scan are unique to it, so a field that holds one after the
                        // write got it from this scan: no read before the write is needed.
                        if me.spend_witness() {
                            match harness.observe(&candidate.url).await {
                                Ok(readback) if !(200..300).contains(&readback.status) => (
                                    Confidence::Tentative,
                                    Severity::Low,
                                    "acceptance-only — the readback was not answered with a success status, so persistence is unknown (Tentative)",
                                ),
                                // A cut-off body is empty: it would read as "the breach is not there".
                                Ok(readback) if !super::probe::is_whole(&readback) => (
                                    Confidence::Tentative,
                                    Severity::Low,
                                    "acceptance-only — the readback was cut off (too large, broken off or timed out), so persistence is unknown (Tentative)",
                                ),
                                Ok(readback) => {
                                    let persisted = held(&readback.body);
                                    if persisted {
                                        self.obs.lock().degraded = true;
                                        (
                                            Confidence::Tentative,
                                            Severity::Low,
                                            "the negative value persisted (observe readback; the proof value is from this scan) — Degraded (effect witness; Firm deferred to v11.x)",
                                        )
                                    } else {
                                        (
                                            Confidence::Tentative,
                                            Severity::Low,
                                            "acceptance-only — the breach was not echoed in the \
                                             readback (Tentative)",
                                        )
                                    }
                                }
                                Err(_) => (
                                    Confidence::Tentative,
                                    Severity::Low,
                                    "acceptance-only — the readback failed (Tentative)",
                                ),
                            }
                        } else {
                            self.obs.lock().witness_exhausted = true;
                            (
                                Confidence::Tentative,
                                Severity::Low,
                                "witness partition exhausted — no readback (Tentative)",
                            )
                        }
                    } else {
                        // A query-parameter probe: read-safe only when the method is GET.
                        let how = if candidate.method == "GET" {
                            "acceptance-only (read-safe GET probe) — Tentative; Firm deferred"
                        } else {
                            "acceptance-only (query-parameter probe of a state-changing operation, no readback) — Tentative; Firm deferred"
                        };
                        (Confidence::Tentative, Severity::Medium, how)
                    };
                    Ok(vec![Finding {
                        kind: "non-negative-violation".to_string(),
                        severity,
                        confidence,
                        cwe: Some(681),
                        endpoint: candidate.endpoint_template.clone(),
                        param: format!("non-negative:{}", spec.field),
                        payload: format!(
                            "{} (sentinels {} / {})",
                            spec.boundary_desc, spec.breach_a, proof
                        ),
                        evidence: format!(
                            "non-negative-violation: a NEGATIVE value `{}` was ACCEPTED (2xx) on a \
                             declared/spec-derived non-negative field while the non-negative baseline \
                             behaved; a DISTINCT negative `{}` was also accepted and produced a \
                             DISTINCT response (sentinel-asymmetry — exact-decimal compared via `dec`, \
                             never f64). {witness_note}. CWE-681. [probe#{id:x}]",
                            spec.breach_a, proof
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
        })
    }

    fn family_coverage(&self) -> Vec<FamilyCoverage> {
        let obs = self.obs.lock();
        let refusal = if obs.fired { None } else { obs.tally.refusal_status() };
        let status = if !obs.has_surface {
            honest_status(true, false, false, false) // Unavailable
        } else if let Some(s) = refusal {
            s // the refusal table: Degraded, PolicyBlocked or Unassessed
        } else if obs.degraded || (obs.witness_exhausted && !obs.fired) {
            honest_status(false, false, true, false) // Degraded (effect witness)
        } else if !obs.fired && !obs.tally.complete() {
            CapabilityStatus::Unassessed // some probed candidates could not be tested
        } else {
            honest_status(false, false, false, obs.fired) // Supported | NotObserved
        };
        let note = if !obs.has_surface {
            "no sourced non-negative invariant (no --invariants declaration, no spec-derived \
             non-negative facet) — family Unavailable".to_string()
        } else if refusal.is_some() {
            format!("not every candidate could be tested: {}", obs.tally.summary())
        } else if obs.degraded {
            witness_note(obs.tally.annotate("a negative value was accepted AND persisted (Degraded effect witness; Firm deferred)"), obs.witness_exhausted)
        } else if obs.witness_exhausted && !obs.fired {
            "the witness budget was used up before a violation — remaining readbacks not made".to_string()
        } else if obs.fired {
            witness_note(obs.tally.annotate("a negative value was accepted (acceptance-only Tentative; Firm deferred)"), obs.witness_exhausted)
        } else if !obs.tally.complete() {
            format!("not every probed candidate could be tested: {}", obs.tally.summary())
        } else {
            obs.tally.no_violation_note("probed 0 and negative values; the endpoint enforced non-negativity (no violation)")
        };
        vec![FamilyCoverage::new(FAMILY_NON_NEGATIVE, status, note)]
    }
}

/// `note` with the witness budget named when it ran out: the readbacks after it were not made.
fn witness_note(note: String, exhausted: bool) -> String {
    if exhausted {
        format!("{note}; the reserved witness budget was used up, so later readbacks were not made")
    } else {
        note
    }
}

/// Whether `body` (JSON) holds one of `sentinels` as the value of the field named `field`, anywhere in
/// the document. Only the value of that field counts, compared as an exact decimal: a date such as
/// `2026-12-19` holds the text `-1` and is not the value. A body that is not JSON holds nothing.
fn field_holds(body: &str, field: &str, sentinels: &[&str]) -> bool {
    fn walk(v: &serde_json::Value, field: &str, hit: &dyn Fn(&serde_json::Value) -> bool) -> bool {
        match v {
            serde_json::Value::Object(m) => m.iter().any(|(k, x)| (k == field && hit(x)) || walk(x, field, hit)),
            serde_json::Value::Array(a) => a.iter().any(|x| walk(x, field, hit)),
            _ => false,
        }
    }
    let Ok(doc) = serde_json::from_str::<serde_json::Value>(body) else { return false };
    let wanted: Vec<Dec> = sentinels.iter().filter_map(|s| Dec::parse(s)).collect();
    let hit = |x: &serde_json::Value| {
        let text = match x {
            serde_json::Value::Number(n) => n.to_string(),
            serde_json::Value::String(s) => s.trim().to_string(),
            _ => return false,
        };
        Dec::parse(&text).is_some_and(|d| wanted.iter().any(|w| d.cmp_exact(w) == std::cmp::Ordering::Equal))
    };
    walk(&doc, field, &hit)
}

/// Join a REST operation's server + path into the concrete probe URL.
fn join_op_url(inv: &DeclaredInvariant, ops: &OpIndex<'_>) -> Option<String> {
    let op = ops.find(inv)?;
    Some(format!(
        "{}/{}",
        op.server.trim_end_matches('/'),
        op.path.trim_start_matches('/')
    ))
}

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

fn field_name(inv: &DeclaredInvariant) -> &str {
    inv.field
        .strip_prefix("body.")
        .or_else(|| inv.field.strip_prefix("query."))
        .unwrap_or(&inv.field)
}

/// Build the dec-verified negative boundary corpus. The two breach sentinels are DISTINCT negatives
/// (`-1` and `-0.01`), each verified negative via the exact-decimal `dec` module (never f64). The
/// in-bounds baseline is `0` (zero IS non-negative — the zero-decimal-currency-honest boundary).
fn build_nonneg_spec(inv: &DeclaredInvariant, ops: &OpIndex<'_>) -> Option<(ProbeSpec, String)> {
    let locus_kind = field_locus(inv, ops)?;
    let fname = field_name(inv).to_string();
    // The exact-decimal breach corpus — verified negative via `dec` (never f64). `-1` goes first: a
    // field with a small range (16 bits, a limit of 10,000) accepts it. The second value is sent LAST
    // and alone carries the proof of persistence: `-NN.NN` from the random value of the scan, between
    // 10.01 and 99.99, never a whole number and without a trailing zero, so a money field stores it
    // unchanged. Data an earlier scan left on the target equals it only by chance: about one pair of
    // scans in 9,000 shares it, and the result is then one wrong word ("persisted") in a Tentative
    // finding.
    let mut cents = 1001 + scan_nonce() % 8999;
    while cents.is_multiple_of(10) {
        cents += 1;
    }
    let breach_a = Dec::parse("-1")?;
    let breach_b = Dec::parse(&format!("-{}.{:02}", cents / 100, cents % 100))?;
    debug_assert!(breach_a.is_negative() && breach_b.is_negative(), "breaches negative");
    let in_bounds = Dec::zero(); // 0 is non-negative
    let base_body = if locus_kind == LocusKind::Body {
        // serde_json: a quote in the field name stays text.
        serde_json::json!({ fname.as_str(): 0 }).to_string()
    } else {
        String::new()
    };
    // A field of whole numbers refuses the fraction: this whole negative number, from the scan's random
    // value (1001 to 9999, so a 16-bit field takes it), is then the last value written and the proof.
    let whole = format!("-{}", 1001 + scan_nonce() % 8999);
    Some((
        ProbeSpec {
            field: fname,
            locus_kind,
            base_body,
            in_bounds: in_bounds.to_canonical_string(),
            breach_a: breach_a.to_canonical_string(),
            breach_b: breach_b.to_canonical_string(),
            boundary_desc: format!(
                "non-negative (money/quantity); breaches {} / {} (exact-decimal)",
                breach_a.to_canonical_string(),
                breach_b.to_canonical_string()
            ),
        },
        whole,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::harness::{Identity, ScanConfig};
    use crate::ratelimit::HostRateLimiter;
    use crate::scope::Scope;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A POST endpoint that accepts every write and echoes it, and whose GET shows `stored`. With
    /// `persist` a write replaces `stored`; without it the stored value stays as an earlier scan left it.
    async fn endpoint(stored: &'static str, persist: bool) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let store = Arc::new(Mutex::new(stored.to_string()));
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else { break };
                let store = store.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let text = String::from_utf8_lossy(&buf[..n]).to_string();
                    let body = text.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_default();
                    let reply = if text.starts_with("GET") {
                        store.lock().clone()
                    } else {
                        if persist {
                            *store.lock() = body.clone();
                        }
                        body
                    };
                    let _ = sock
                        .write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}", reply.len()).as_bytes())
                        .await;
                });
            }
        });
        base
    }

    async fn scan(base: &str) -> (Vec<Finding>, NonNegativeDetector) {
        let seed = url::Url::parse(base).unwrap();
        let config = Arc::new(ScanConfig {
            scope: Scope::new(&seed, &[], &[], &[]),
            allow_destructive: true,
            destructive_blocklist: vec![],
            rate_limiter: HostRateLimiter::new(0),
            budget: Arc::new(AtomicUsize::new(1000)),
            budget_max: 1000,
        });
        let harness = Harness { config, identity: Arc::new(Identity::anonymous().unwrap()) };
        let det = NonNegativeDetector::new();
        let spec = ProbeSpec {
            field: "amount".into(),
            locus_kind: LocusKind::Body,
            base_body: "{}".into(),
            in_bounds: "0".into(),
            breach_a: "-7".into(),
            breach_b: "-0.07".into(),
            boundary_desc: "amount >= 0".into(),
        };
        let cand = build_candidate("POST", &format!("{base}/payment"), &spec);
        det.specs.lock().insert(ProbeSpec::key(&cand.method, &cand.url, &cand.locus), (spec, "-4321".to_string()));
        det.obs.lock().has_surface = true;
        let findings = det.run(&cand, &harness).await.unwrap();
        (findings, det)
    }

    /// An earlier scan left `-1` on the target and the write of this scan (`-7`) is ignored: the
    /// readback shows the old value, which is not a value of this scan, so nothing persisted.
    #[tokio::test]
    async fn a_value_of_an_earlier_scan_is_not_called_persisted() {
        let base = endpoint(r#"{"amount":"-1"}"#, false).await;
        let (findings, det) = scan(&base).await;
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(!findings[0].evidence.contains("persisted"), "{}", findings[0].evidence);
        assert!(!findings[0].evidence.contains("already held"), "{}", findings[0].evidence);
        assert_ne!(det.family_coverage()[0].status, CapabilityStatus::Degraded);
    }

    /// The same endpoint on a clean target, where the write is stored: the value was not there
    /// before and is there after, so it persisted (Degraded effect witness stays).
    #[tokio::test]
    async fn a_value_that_the_write_put_there_is_called_persisted() {
        let base = endpoint("{}", true).await;
        let (findings, det) = scan(&base).await;
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(findings[0].evidence.contains("persisted"), "{}", findings[0].evidence);
        assert!(findings[0].evidence.contains("from this scan"), "{}", findings[0].evidence);
        assert_eq!(det.family_coverage()[0].status, CapabilityStatus::Degraded);
    }

    /// The value of the field compared as a number: `-1`, `"-1"`, `-1.0` and `-0.01` hold a sentinel,
    /// `-10`, `1` and a date do not; a nested field is found; a body that is not JSON holds nothing.
    #[test]
    fn the_value_of_the_field_is_compared_exactly() {
        let holds = |b: &str| field_holds(b, "amount", &["-1", "-0.01"]);
        assert!(holds(r#"{"amount":-1}"#));
        assert!(holds(r#"{"amount":"-1"}"#));
        assert!(holds(r#"{"amount":-1.0}"#));
        assert!(holds(r#"{"amount":-0.01}"#));
        assert!(holds(r#"{"order":{"amount":-1}}"#));
        assert!(!holds(r#"{"amount":-10}"#));
        assert!(!holds(r#"{"amount":1}"#));
        assert!(!holds(r#"{"date":"2026-12-19"}"#));
        assert!(!holds("amount=-1"));
    }

    /// detector-v2-9: the probe budget runs out (candidates given to `run` directly keep the default
    /// budget); the first candidate fired, and the note beside the finding says that later ones were
    /// not tested.
    #[tokio::test]
    async fn beside_a_finding_the_note_names_the_budget_that_ran_out() {
        let base = endpoint("{}", true).await;
        let seed = url::Url::parse(&base).unwrap();
        let config = Arc::new(ScanConfig {
            scope: Scope::new(&seed, &[], &[], &[]),
            allow_destructive: true,
            destructive_blocklist: vec![],
            rate_limiter: HostRateLimiter::new(0),
            budget: Arc::new(AtomicUsize::new(10_000)),
            budget_max: 10_000,
        });
        let harness = Harness { config, identity: Arc::new(Identity::anonymous().unwrap()) };
        let det = NonNegativeDetector::new();
        det.obs.lock().has_surface = true;
        for i in 0..20 {
            let spec = ProbeSpec {
                field: "amount".into(),
                locus_kind: LocusKind::Body,
                base_body: "{}".into(),
                in_bounds: "0".into(),
                breach_a: "-1".into(),
                breach_b: "-0.01".into(),
                boundary_desc: "amount >= 0".into(),
            };
            let cand = build_candidate("POST", &format!("{base}/payment{i}"), &spec);
            det.specs.lock().insert(ProbeSpec::key(&cand.method, &cand.url, &cand.locus), (spec, "-4321".to_string()));
            let _ = det.run(&cand, &harness).await;
        }
        let c = det.family_coverage().remove(0);
        assert!(matches!(c.status, CapabilityStatus::Degraded | CapabilityStatus::Supported), "{c:?}");
        assert!(c.note.contains("--injection-budget"), "{c:?}");
    }
}
