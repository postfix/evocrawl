//! NoSQL-injection detector (NOSQLI-01, CWE-943) — operator-injection response differential.
//!
//! **Send monopoly (ENGINE-02 / REVIEW-03)**: this module never touches the HTTP client directly.
//! Every probe rides `Harness::inject` / `Harness::inject_json`; no `reqwest`/`.send()`/`.execute()`
//! token appears here.
//!
//! ## Operator-injection differential (NOSQLI-01, [RT:M4] / pitfalls C2, M5)
//! A NoSQL operator injection is confirmed when an injected **query operator is interpreted by the
//! datastore** — provable in-band with the P40 stability-baselined three-way differential using the
//! `$eq` **preserve/break** contract (which composes
//! [`crate::detect::inject::differential::three_way_differential`] verbatim):
//! - `baseline` = a benign scalar value (the honest page), fetched twice for stability.
//! - `TRUE` = the SAME value injected as an operator object `{field:{"$eq":<benign>}}`. If the server
//!   parses+applies the operator, `$eq` reproduces scalar equality → `sim(TRUE,baseline) ≥ θ`.
//! - `FALSE` = the operator with a random-nonexistent value `{field:{"$eq":<rand>}}` → empty/narrowed
//!   → `sim(TRUE,FALSE) < θ`.
//!
//! Firing therefore requires the operator to be *interpreted* (a server that treats the bracket key /
//! nested object as a literal string yields `sim(TRUE,FALSE) ≥ θ` → no finding — the M5 guard).
//! `$eq` is the sound *confirmation* operator; `$ne`/`$gt` are the exploitation operators (auth
//! bypass), named in the evidence. A non-deterministic endpoint fails `is_stable` → no finding (C2).
//!
//! ## Two planes (honest cap, [RT:M4])
//! - **JSON body (`proto`):** via `Harness::inject_json`, a `path` ending in `$eq` creates a genuine
//!   operator object (`inject_json` sets a string leaf; a ≥2-key path builds the intermediate object).
//! - **Query string:** a synthesized bracketed-key candidate `QueryParam("param[$eq]")` — the harness
//!   percent-encodes the key (`param[$eq]` → `param%5B%24eq%5D`); an Express-`qs`/PHP-array parser
//!   decodes it back to the operator (round-trip fixture-tested).
//!
//! Without `proto` the JSON-body plane is `Unavailable`; the family reports `Degraded` (query-string
//! covered, JSON plane feature-absent) — never a silent claim of full coverage.

use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};

use parking_lot::Mutex;
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha8Rng;
use url::Url;

use super::candidate::{Candidate, CandidateExtractor, Locus};
use super::findings::{Confidence, Finding, ReproducibleRequest, Severity, SendVerdict, Skipped};
use super::harness::{Harness, HarnessError};
use super::inject::budget::FamilyBudgets;
use super::inject::coverage::FamilyCoverage;
use super::inject::differential::{three_way_differential, DEFAULT_THRESHOLD};
use super::inject::param_name;
use super::Detector;
use crate::capability::CapabilityStatus;
use crate::report::AttackSurface;

/// Probe counter — makes every benign-baseline token grep-unique across concurrent runs.
static PROBE_COUNTER: AtomicUsize = AtomicUsize::new(0);

/// Default deterministic seed for the random-nonexistent FALSE token (reproducible tests).
const DEFAULT_SEED: u64 = 0x4E4F_5351; // "NOSQ"

/// Accumulated observation for the honest per-family coverage row.
#[derive(Default)]
struct Obs {
    /// At least one probe confirmed operator injection.
    fired: bool,
    /// At least one candidate was probed (query-string or JSON body).
    probed: bool,
}

/// NoSQL-injection detector (operator-injection three-way differential).
pub struct NosqliDetector {
    /// Reported `endpoint|param` pairs for dedup.
    seen: Mutex<HashSet<String>>,
    /// Seeded source for the random-nonexistent FALSE token (deterministic given the seed).
    rng: Mutex<ChaCha8Rng>,
    /// Reserved per-family probe budget (bounded, non-starving).
    budgets: FamilyBudgets,
    /// Coverage observations for `family_coverage()`.
    obs: Mutex<Obs>,
    /// The fields this run could not test (refused by a gate, or answered with a cut body).
    skipped: Mutex<Skipped>,
}

impl NosqliDetector {
    /// Construct with the default deterministic seed.
    pub fn new() -> Self {
        Self::with_seed(DEFAULT_SEED)
    }

    /// Construct with an explicit seed (deterministic; used by tests).
    pub fn with_seed(seed: u64) -> Self {
        Self {
            seen: Mutex::new(HashSet::new()),
            rng: Mutex::new(ChaCha8Rng::seed_from_u64(seed)),
            budgets: FamilyBudgets::with_defaults(),
            obs: Mutex::new(Obs::default()),
            skipped: Mutex::new(Skipped::default()),
        }
    }

    /// A fresh seeded random-nonexistent token (the FALSE arm's value; deterministic given the seed).
    fn rand_token(&self) -> String {
        let n: u64 = self.rng.lock().random();
        format!("evononexist{n:x}")
    }

    /// Spend one unit of the reserved `nosqli` partition; `false` when exhausted (stop probing).
    fn spend(&self) -> bool {
        match self.budgets.for_family("nosqli") {
            Some(eb) => eb.try_spend_one().is_ok(),
            None => true,
        }
    }

    /// Record the dedup triple and build the single Firm finding.
    fn emit(
        &self,
        candidate: &Candidate,
        param: String,
        payload: String,
        request: ReproducibleRequest,
        evidence: String,
    ) -> anyhow::Result<Vec<Finding>> {
        let triple = candidate.dedup_key(&param);
        {
            let mut seen = self.seen.lock();
            if !seen.insert(triple) {
                return Ok(Vec::new());
            }
        }
        {
            let mut obs = self.obs.lock();
            obs.fired = true;
            obs.probed = true;
        }
        Ok(vec![Finding {
            kind: "nosqli".to_string(),
            severity: Severity::High,
            confidence: Confidence::Firm,
            cwe: Some(943),
            endpoint: candidate.endpoint_template.clone(),
            param,
            payload,
            evidence,
            request,
        }])
    }
}

impl Default for NosqliDetector {
    fn default() -> Self {
        Self::new()
    }
}

/// Return `url` with query parameter `name` removed (so the bracket-key operator candidate carries
/// exactly one representation of the field — no conflicting scalar `param=…` alongside `param[$eq]=…`).
fn strip_query_param(url: &str, name: &str) -> String {
    let Ok(mut parsed) = Url::parse(url) else {
        return url.to_string();
    };
    let pairs: Vec<(String, String)> = parsed
        .query_pairs()
        .filter(|(k, _)| k != name)
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    parsed.set_query(None);
    if !pairs.is_empty() {
        let mut ser = parsed.query_pairs_mut();
        for (k, v) in &pairs {
            ser.append_pair(k, v);
        }
    }
    parsed.to_string()
}

impl Detector for NosqliDetector {
    fn name(&self) -> &str {
        "nosqli"
    }

    fn candidates(&self, surface: &AttackSurface) -> Vec<Candidate> {
        let cands = CandidateExtractor::extract(surface);
        #[cfg(feature = "proto")]
        let cands = {
            let mut cands = cands;
            cands.extend(super::inject::synth::synthesize_protocol_candidates(surface));
            cands
        };
        cands
    }

    fn run<'a>(
        &'a self,
        candidate: &'a Candidate,
        harness: &'a Harness,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<Vec<Finding>>> + Send + 'a>> {
        Box::pin(async move {
            let param = param_name(candidate);
            let triple = candidate.dedup_key(&param);
            {
                let seen = self.seen.lock();
                if seen.contains(&triple) {
                    return Ok(Vec::new());
                }
            }

            match &candidate.locus {
                Locus::QueryParam(name) => self.run_query_string(candidate, name, param, harness).await,
                #[cfg(feature = "proto")]
                Locus::JsonBody { base, path } => {
                    self.run_json_body(candidate, base, path, param, harness).await
                }
                _ => Ok(Vec::new()),
            }
        })
    }

    fn family_coverage(&self) -> Vec<FamilyCoverage> {
        let obs = self.obs.lock();
        let skipped = self.skipped.lock();
        let row = |status: CapabilityStatus, note: &str| vec![FamilyCoverage::new("nosqli", status, skipped.annotate(note))];
        if obs.fired {
            return row(
                CapabilityStatus::Supported,
                "NoSQL operator injection confirmed by a stability-baselined $eq preserve/break differential (Firm)",
            );
        }
        if !obs.probed {
            return row(
                skipped.status(false, CapabilityStatus::NotObserved),
                "no injectable loci observed for NoSQL operator injection",
            );
        }
        // [RT:M4] honest cap: with `proto` both planes were probed → NotObserved; without it the
        // JSON-body operator plane is feature-absent → Degraded (query-string bracket-key covered).
        #[cfg(feature = "proto")]
        {
            row(
                skipped.status(true, CapabilityStatus::NotObserved),
                "probed the $eq operator differential over query-string bracket keys and JSON bodies; no operator interpretation observed",
            )
        }
        #[cfg(not(feature = "proto"))]
        {
            row(
                skipped.status(true, CapabilityStatus::Degraded),
                "query-string bracket-key operator differential covered; JSON-body operator plane requires the `proto` feature (Unavailable) — never claimed silently",
            )
        }
    }
}

/// Judge one send: a refusal or a cut body ends this field (counted in `skipped`, never read as an
/// empty answer); a request error is the caller's error. A send that went out marks the family probed.
macro_rules! gate_or_return {
    ($self:expr, $sent:expr) => {{
        let sent = $sent;
        let (refused, cut) = match $self.skipped.lock().judge(&sent) {
            SendVerdict::Refused(_) => (true, false),
            SendVerdict::Cut(_) => (false, true),
            SendVerdict::Judged(_) | SendVerdict::Failed(_) => (false, false),
        };
        if !refused {
            $self.obs.lock().probed = true;
        }
        if refused || cut {
            return Ok(Vec::new());
        }
        match sent {
            Ok(r) => r,
            Err(HarnessError::Request(e)) => return Err(e),
            Err(_) => unreachable!("a refusal returned above"),
        }
    }};
}

impl NosqliDetector {
    /// Query-string plane: synthesize a bracketed-key operator candidate `param[$eq]` (percent-encoded
    /// by the harness, decoded by an Express-`qs`/PHP-array parser) and run the P40 three-way
    /// differential. The original scalar param is stripped so the operator candidate is unambiguous.
    async fn run_query_string(
        &self,
        candidate: &Candidate,
        name: &str,
        param: String,
        harness: &Harness,
    ) -> anyhow::Result<Vec<Finding>> {
        let bid = PROBE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let benign = format!("evobenign{bid:x}");

        // Two stability baselines: the benign scalar, same request twice (C2).
        if !self.spend() {
            return Ok(Vec::new());
        }
        let baseline_a = gate_or_return!(self, harness.inject(candidate, &benign).await).body;
        if !self.spend() {
            return Ok(Vec::new());
        }
        let baseline_b = gate_or_return!(self, harness.inject(candidate, &benign).await).body;

        // The operator candidate: bracket key on a URL with the original scalar param removed.
        let op_url = strip_query_param(&candidate.url, name);
        let op_candidate = Candidate {
            // the operator probe is sent as the field was: a write candidate stays a write
            method: candidate.method.clone(),
            url: op_url,
            locus: Locus::QueryParam(format!("{name}[$eq]")),
            endpoint_template: candidate.endpoint_template.clone(),
        };

        // TRUE: $eq with the benign value (reproduces equality iff interpreted). FALSE: $eq with a
        // random-nonexistent value (narrows to empty iff interpreted).
        if !self.spend() {
            return Ok(Vec::new());
        }
        let true_resp = gate_or_return!(self, harness.inject(&op_candidate, &benign).await);
        let rand = self.rand_token();
        if !self.spend() {
            return Ok(Vec::new());
        }
        let false_body = gate_or_return!(self, harness.inject(&op_candidate, &rand).await).body;

        if three_way_differential(
            &baseline_a,
            &baseline_b,
            &true_resp.body,
            &false_body,
            DEFAULT_THRESHOLD,
        ) {
            return self.emit(
                candidate,
                param,
                format!("{name}[$eq]={benign}"),
                true_resp.request,
                "nosqli: operator:$eq interpreted at a query-string bracket key (TRUE reproduced the baseline, FALSE with a nonexistent value diverged); $ne/$gt are exploitable".to_string(),
            );
        }
        Ok(Vec::new())
    }

    /// JSON-body plane (`proto`): inject a `{field:{"$eq":…}}` operator object via `inject_json` (a
    /// ≥2-key path builds the operator object) and run the P40 three-way differential.
    #[cfg(feature = "proto")]
    async fn run_json_body(
        &self,
        candidate: &Candidate,
        base: &str,
        path: &[String],
        param: String,
        harness: &Harness,
    ) -> anyhow::Result<Vec<Finding>> {
        let bid = PROBE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let benign = format!("evobenign{bid:x}");
        let id = &harness.identity;
        let url = &candidate.url;
        let method = &candidate.method;

        // Stability baselines: benign scalar leaf at `path`, twice.
        if !self.spend() {
            return Ok(Vec::new());
        }
        let baseline_a = gate_or_return!(
            self,
            harness.inject_json(id, url, method, base, path, &benign).await
        )
        .body;
        if !self.spend() {
            return Ok(Vec::new());
        }
        let baseline_b = gate_or_return!(
            self,
            harness.inject_json(id, url, method, base, path, &benign).await
        )
        .body;

        // Operator object: append the `$eq` key so `inject_json` builds `{field:{"$eq":value}}`.
        let mut op_path = path.to_vec();
        op_path.push("$eq".to_string());

        if !self.spend() {
            return Ok(Vec::new());
        }
        let true_resp = gate_or_return!(
            self,
            harness.inject_json(id, url, method, base, &op_path, &benign).await
        );
        let rand = self.rand_token();
        if !self.spend() {
            return Ok(Vec::new());
        }
        let false_body = gate_or_return!(
            self,
            harness.inject_json(id, url, method, base, &op_path, &rand).await
        )
        .body;

        if three_way_differential(
            &baseline_a,
            &baseline_b,
            &true_resp.body,
            &false_body,
            DEFAULT_THRESHOLD,
        ) {
            return self.emit(
                candidate,
                param,
                eq_payload_text(path, &benign),
                true_resp.request,
                "nosqli: operator:$eq interpreted in a JSON request body (TRUE reproduced the baseline, FALSE with a nonexistent value diverged); $ne/$gt are exploitable".to_string(),
            );
        }
        Ok(Vec::new())
    }
}

/// The text of the finding's payload: `{"<path>":{"$eq":"<value>"}}`, as JSON whatever the field
/// name holds (a quote or a backslash in a name from the target stays valid JSON).
#[cfg(feature = "proto")]
fn eq_payload_text(path: &[String], value: &str) -> String {
    serde_json::json!({ path.join("."): { "$eq": value } }).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "proto")]
    #[test]
    fn the_payload_text_is_json_for_a_field_name_with_a_quote() {
        let text = eq_payload_text(&["user".to_string(), "a\"b\\".to_string()], "v");
        let parsed: serde_json::Value = serde_json::from_str(&text).expect("valid JSON");
        assert_eq!(parsed, serde_json::json!({"user.a\"b\\": {"$eq": "v"}}));
        assert_eq!(eq_payload_text(&["q".to_string()], "x"), r#"{"q":{"$eq":"x"}}"#, "an ordinary name reads as before");
    }

    /// A minimal Express-`qs`/PHP-array-style parser for the bracket-key round-trip fixture (SC6):
    /// percent-decode each key, then parse `field[$op]` into `(field, op, value)`. Proves the harness's
    /// percent-encode of `param[$eq]` round-trips to an interpretable operator.
    fn qs_parse_operator(query: &str) -> Option<(String, String, String)> {
        for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
            let k = k.into_owned();
            if let Some(open) = k.find('[')
                && k.ends_with(']')
            {
                let field = k[..open].to_string();
                let op = k[open + 1..k.len() - 1].to_string();
                if op.starts_with('$') {
                    return Some((field, op, v.into_owned()));
                }
            }
        }
        None
    }

    /// SC6 [RT:M4]: the harness percent-encodes `q[$eq]` → `q%5B%24eq%5D`; a qs-style parser decodes it
    /// back to the operator — the round-trip that makes the query-string arm viable.
    #[test]
    fn bracket_key_percent_encode_round_trips() {
        // Emulate the harness `query_pairs_mut().append_pair` key encoding.
        let mut url = Url::parse("http://h/s").unwrap();
        url.query_pairs_mut().append_pair("q[$eq]", "widget");
        let query = url.query().unwrap();
        assert!(
            query.contains("q%5B%24eq%5D"),
            "the harness must percent-encode the bracket key: {query}"
        );
        let parsed = qs_parse_operator(query).expect("qs parser recovers the operator");
        assert_eq!(parsed, ("q".to_string(), "$eq".to_string(), "widget".to_string()));
    }

    /// Stripping the original scalar param leaves a clean URL for the bracket-key candidate.
    #[test]
    fn strip_query_param_removes_target_only() {
        let out = strip_query_param("http://h/s?q=abc&keep=1", "q");
        assert!(!out.contains("q=abc"));
        assert!(out.contains("keep=1"));
    }

    /// A fresh detector (no probes) reports its family present but NotObserved (never omitted).
    #[test]
    fn fresh_detector_reports_not_observed() {
        let d = NosqliDetector::new();
        let cov = d.family_coverage();
        assert_eq!(cov.len(), 1);
        assert_eq!(cov[0].family, "nosqli");
        assert_eq!(cov[0].status, CapabilityStatus::NotObserved);
    }
}
