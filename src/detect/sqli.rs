//! SQL-injection detector (SQLI-01, CWE-89) — in-band error-fingerprint + boolean differential.
//!
//! **Send monopoly (ENGINE-02 / REVIEW-03)**: this module never touches the HTTP client directly.
//! Every probe rides `Harness::inject`; no `reqwest`/`.send()`/`.execute()` token appears here.
//!
//! ## Two in-band sub-oracles (SQLI-01, [RT:M3] / pitfall H2)
//! A generic `500` or the word "error" is NEVER a finding. Confirmation is one of:
//! - **Error fingerprint:** a syntax-break char (`'` `"` `)` `` ` `` `\`) elicits a DBMS-specific error
//!   string from a curated per-engine `regex` corpus (MySQL/Postgres/MSSQL/Oracle/SQLite, sqlmap
//!   `errors.xml`). Fires **Firm** only when the regex matches the trial response, is **absent from a
//!   same-locus benign baseline** (differential — kills a homepage/WAF page that prints SQL prose,
//!   H2), AND the matched string is **not a substring of the injected payload** (not reflection).
//! - **Boolean differential:** composes the P40 stability-baselined
//!   [`crate::detect::inject::differential::three_way_differential`]: a stable baseline (same request
//!   twice ≥ θ), then `sim(TRUE,FALSE) < θ ∧ sim(TRUE,baseline) ≥ θ` with **seeded randomized
//!   operands** (`AND r=r` vs `AND r=r+1`). A non-deterministic endpoint (CSRF/nonce/timestamp noise)
//!   fails `is_stable` → no finding (pitfall C2).
//!
//! Time-based / blind SQLi is **excluded** (non-deterministic, → v8 OAST); no `SLEEP`/timing payloads.

use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::LazyLock;

use parking_lot::Mutex;
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha8Rng;
use regex::Regex;

use super::candidate::{Candidate, CandidateExtractor, Locus};
use super::findings::{Confidence, Finding, ReproducibleRequest, SendVerdict, Severity, Skipped};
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

/// Default deterministic operand seed (see `SstiDetector`; keeps seeded canaries reproducible).
const DEFAULT_SEED: u64 = 0x5351_4C49; // "SQLI"

/// Syntax-break characters that provoke a DBMS parse error when concatenated into an unquoted or
/// quoted SQL context. Read-safe (no stacked/mutating payloads). Fixed order → deterministic tests.
const SYNTAX_BREAKERS: &[&str] = &["'", "\"", ")", "`", "\\"];

/// Curated per-engine DBMS error fingerprints (sqlmap `data/xml/errors.xml`; HackTricks SQLi error
/// list). Anchored/structured so a generic 500 or `NullReferenceException` cannot match (H2). Compiled
/// once. The engine label rides the finding evidence.
static SQL_ERRORS: LazyLock<Vec<(&'static str, Regex)>> = LazyLock::new(|| {
    let pats: &[(&str, &str)] = &[
        ("mysql", r"You have an error in your SQL syntax"),
        ("mysql", r"check the manual that corresponds to your (MySQL|MariaDB) server version"),
        ("mysql", r"com\.mysql\.jdbc"),
        ("mysql", r"MySqlException"),
        ("mysql", r"valid MySQL result"),
        ("postgres", r"PSQLException"),
        ("postgres", r"ERROR:\s+syntax error at or near"),
        ("postgres", r"unterminated quoted string"),
        ("postgres", r"pg_query\(\)"),
        ("mssql", r"Unclosed quotation mark after the character string"),
        ("mssql", r"Incorrect syntax near"),
        ("mssql", r"System\.Data\.SqlClient\.SqlException"),
        ("mssql", r"Microsoft OLE DB Provider for SQL Server"),
        ("oracle", r"ORA-\d{5}"),
        ("oracle", r"quoted string not properly terminated"),
        ("sqlite", r"SQLITE_ERROR"),
        ("sqlite", r"unrecognized token"),
        ("sqlite", r"sqlite3\.OperationalError"),
        ("sqlite", r"SQLite3::"),
    ];
    pats.iter()
        .map(|(eng, p)| (*eng, Regex::new(p).expect("static regex")))
        .collect()
});

/// Accumulated observation for the honest per-family coverage row.
#[derive(Default)]
struct Obs {
    /// At least one probe confirmed SQLi (error or boolean).
    fired: bool,
    /// At least one candidate was probed.
    probed: bool,
}

/// SQL-injection detector (error-based + boolean-differential; no time-based).
pub struct SqliDetector {
    /// Reported `endpoint|param` pairs for dedup.
    seen: Mutex<HashSet<String>>,
    /// Seeded operand source (deterministic given the seed).
    rng: Mutex<ChaCha8Rng>,
    /// Reserved per-family probe budget (bounded, non-starving).
    budgets: FamilyBudgets,
    /// Coverage observations for `family_coverage()`.
    obs: Mutex<Obs>,
    /// The fields this run could not test (refused by a gate, or answered with a cut body).
    skipped: Mutex<Skipped>,
}

impl SqliDetector {
    /// Construct with the default deterministic seed.
    pub fn new() -> Self {
        Self::with_seed(DEFAULT_SEED)
    }

    /// Construct with an explicit operand seed (deterministic; used by tests).
    pub fn with_seed(seed: u64) -> Self {
        Self {
            seen: Mutex::new(HashSet::new()),
            rng: Mutex::new(ChaCha8Rng::seed_from_u64(seed)),
            budgets: FamilyBudgets::with_defaults(),
            obs: Mutex::new(Obs::default()),
            skipped: Mutex::new(Skipped::default()),
        }
    }

    /// Draw a fresh seeded operand (4-digit), used as the boolean `r` in `AND r=r`.
    fn operand(&self) -> u32 {
        self.rng.lock().random_range(1000..10000)
    }

    /// Spend one unit of the reserved `sqli` partition; `false` when exhausted (stop probing).
    fn spend(&self) -> bool {
        match self.budgets.for_family("sqli") {
            Some(eb) => eb.try_spend_one().is_ok(),
            None => true,
        }
    }

    /// The original concrete value at the candidate's locus (for a boolean prefix), or `"1"`.
    fn original_value(candidate: &Candidate) -> String {
        match &candidate.locus {
            Locus::QueryParam(name) => url::Url::parse(&candidate.url)
                .ok()
                .and_then(|u| {
                    u.query_pairs()
                        .find(|(k, _)| k == name)
                        .map(|(_, v)| v.into_owned())
                })
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| "1".to_string()),
            Locus::PathSegment(idx) => url::Url::parse(&candidate.url)
                .ok()
                .and_then(|u| {
                    u.path_segments()
                        .and_then(|mut segs| segs.nth(*idx).map(str::to_string))
                })
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| "1".to_string()),
            _ => "1".to_string(),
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
            kind: "sqli".to_string(),
            severity: Severity::High,
            confidence: Confidence::Firm,
            cwe: Some(89),
            endpoint: candidate.endpoint_template.clone(),
            param,
            payload,
            evidence,
            request,
        }])
    }
}

impl Default for SqliDetector {
    fn default() -> Self {
        Self::new()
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

impl Detector for SqliDetector {
    fn name(&self) -> &str {
        "sqli"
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
            let orig = Self::original_value(candidate);

            // ── Error arm ─────────────────────────────────────────────────────
            // Benign baseline for this locus (differential): a normal value, no SQL metacharacters.
            if !self.spend() {
                return Ok(Vec::new());
            }
            let bid = PROBE_COUNTER.fetch_add(1, Ordering::Relaxed);
            let benign = format!("{orig}evobenign{bid:x}");
            let baseline_err = gate_or_return!(self, harness.inject(candidate, &benign).await).body;

            for breaker in SYNTAX_BREAKERS {
                if !self.spend() {
                    return Ok(Vec::new());
                }
                let payload = format!("{orig}{breaker}");
                let result = gate_or_return!(self, harness.inject(candidate, &payload).await);
                for (engine, re) in SQL_ERRORS.iter() {
                    if let Some(m) = re.find(&result.body) {
                        // Differential (absent from benign baseline) AND not a substring of the
                        // injected payload (not reflection): the H2 / [RT:M3] guard.
                        if !re.is_match(&baseline_err) && !payload.contains(m.as_str()) {
                            return self.emit(
                                candidate,
                                param,
                                payload,
                                result.request,
                                format!(
                                    "sqli: error:{engine} DBMS error fingerprint present in the trial and absent from the benign baseline (differential, not a substring of the payload)"
                                ),
                            );
                        }
                    }
                }
            }

            // ── Boolean arm (P40 three-way differential; C2-safe) ───────────────
            // Two stability baselines: the same benign request twice.
            if !self.spend() {
                return Ok(Vec::new());
            }
            let baseline_a = gate_or_return!(self, harness.inject(candidate, &orig).await).body;
            if !self.spend() {
                return Ok(Vec::new());
            }
            let baseline_b = gate_or_return!(self, harness.inject(candidate, &orig).await).body;

            let r = self.operand();
            let s = r + 1;
            // (payload, context-label) pairs — numeric then single-quoted string context.
            let variants = [
                (
                    format!("{orig} AND {r}={r}"),
                    format!("{orig} AND {r}={s}"),
                    "numeric",
                ),
                (
                    format!("{orig}' AND '{r}'='{r}"),
                    format!("{orig}' AND '{r}'='{s}"),
                    "quoted",
                ),
            ];
            for (true_payload, false_payload, ctx) in variants {
                if !self.spend() {
                    return Ok(Vec::new());
                }
                let true_resp = gate_or_return!(self, harness.inject(candidate, &true_payload).await);
                if !self.spend() {
                    return Ok(Vec::new());
                }
                let false_resp = gate_or_return!(self, harness.inject(candidate, &false_payload).await).body;
                if three_way_differential(
                    &baseline_a,
                    &baseline_b,
                    &true_resp.body,
                    &false_resp,
                    DEFAULT_THRESHOLD,
                ) {
                    return self.emit(
                        candidate,
                        param,
                        true_payload,
                        true_resp.request,
                        format!(
                            "sqli: boolean differential ({ctx} context) — stable baseline, TRUE (AND {r}={r}) tracks the baseline and FALSE (AND {r}={s}) diverges below θ"
                        ),
                    );
                }
            }

            Ok(Vec::new())
        })
    }

    fn family_coverage(&self) -> Vec<FamilyCoverage> {
        let obs = self.obs.lock();
        let skipped = self.skipped.lock();
        let (status, note) = if obs.fired {
            (
                CapabilityStatus::Supported,
                "SQLi confirmed by a differential DBMS error fingerprint or a stability-baselined boolean differential (Firm)".to_string(),
            )
        } else if obs.probed {
            (
                skipped.status(true, CapabilityStatus::NotObserved),
                "probed syntax-breaker error fingerprints + a boolean differential; no DBMS error nor stable boolean divergence observed (time-based excluded → v8)".to_string(),
            )
        } else {
            (
                skipped.status(false, CapabilityStatus::NotObserved),
                "no injectable loci observed for SQLi".to_string(),
            )
        };
        let note = skipped.annotate(&note);
        vec![FamilyCoverage::new("sqli", status, note)]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Seeded operands are deterministic given a fixed seed (SC6: deterministic canaries).
    #[test]
    fn seeded_operands_are_deterministic() {
        let a = SqliDetector::with_seed(42);
        let b = SqliDetector::with_seed(42);
        for _ in 0..8 {
            assert_eq!(a.operand(), b.operand());
        }
    }

    /// The error corpus is precise: a genuine MySQL error matches; a generic 500 body does NOT (H2).
    #[test]
    fn error_corpus_is_precise() {
        let mysql = "You have an error in your SQL syntax; check the manual";
        assert!(SQL_ERRORS.iter().any(|(_, re)| re.is_match(mysql)));
        let ora = "ORA-00933: SQL command not properly ended";
        assert!(SQL_ERRORS.iter().any(|(e, re)| *e == "oracle" && re.is_match(ora)));
        let generic = "HTTP 500 Internal Server Error\nNullReferenceException at line 3";
        assert!(
            !SQL_ERRORS.iter().any(|(_, re)| re.is_match(generic)),
            "a generic 500 / framework exception must not match the DBMS corpus"
        );
    }

    /// A fresh detector (no probes) reports its family present but NotObserved (never omitted).
    #[test]
    fn fresh_detector_reports_not_observed() {
        let d = SqliDetector::new();
        let cov = d.family_coverage();
        assert_eq!(cov.len(), 1);
        assert_eq!(cov[0].family, "sqli");
        assert_eq!(cov[0].status, CapabilityStatus::NotObserved);
    }
}
