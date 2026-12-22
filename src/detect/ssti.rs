//! Server-Side Template Injection detector (SSTI-01, CWE-1336).
//!
//! **Send monopoly (ENGINE-02 / REVIEW-03)**: this module never touches the HTTP client directly.
//! Every probe rides `Harness::inject`; no `reqwest`/`.send()`/`.execute()` token appears here.
//!
//! ## Materialization oracle (SSTI-01, [RT:C1])
//! A substring match is NEVER a finding. Each probe injects an engine-arithmetic expression
//! (`{{a*b}}`, `${a*b}`, …) with **seeded random operands** (`rand_chacha`), wrapped between two
//! per-probe unique markers `prefix{expr}suffix`. The response body is inspected:
//! - `prefix{product}suffix` present → the engine *evaluated* the arithmetic → **Firm** finding
//!   (the product is only producible by a template engine that ran the expression).
//! - `prefix{expr}suffix` present verbatim → the payload was merely *echoed* (reflection, not
//!   evaluation) → **no finding** — this is exactly what makes the echo negative control provably
//!   distinguishable from a naive `body.contains(product)`.
//! - `prefix{}suffix` (markers adjacent, tag consumed but no product) → a **logicless** template
//!   engine (Handlebars/Mustache) swallowed the tag without evaluating → the arithmetic oracle is
//!   inapplicable → the family reports `CapabilityStatus::Unavailable`, never "clean".
//!
//! On a `{{}}`-family hit the engine is fingerprinted with the `{{7*'7'}}` string-repeat probe
//! (Jinja2/Nunjucks → `7777777`; Twig → `49`).

use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;

use parking_lot::Mutex;
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha8Rng;

use super::candidate::{Candidate, CandidateExtractor};
use super::findings::{next_marker_counters, scan_marker, scan_nonce, Confidence, Finding, Severity, SendVerdict, Skipped};
use super::harness::{Harness, HarnessError};
use super::inject::budget::FamilyBudgets;
use super::inject::coverage::FamilyCoverage;
use super::inject::param_name;
use super::Detector;
use crate::capability::CapabilityStatus;
use crate::report::AttackSurface;

/// Default deterministic operand seed. A fixed seed makes the seeded canaries reproducible across
/// runs (family tests assert determinism), while the random operands defeat a page that happens to
/// contain a fixed product like `49`.
const DEFAULT_SEED: u64 = 0x5354_4931; // "STI1"

/// One template-engine arithmetic polyglot. `expr_tmpl` carries `%A%`/`%B%` operand placeholders.
struct EnginePolyglot {
    /// Engine family label used in the finding evidence when this syntax evaluates.
    family: &'static str,
    /// Arithmetic expression template with `%A%`/`%B%` operand slots.
    expr_tmpl: &'static str,
    /// Whether the `{{7*'7'}}` string-repeat fingerprint refinement applies (Jinja2 vs Twig).
    brace_family: bool,
}

/// Engine arithmetic polyglots, one per expression-syntax family (tplmap / PayloadsAllTheThings).
const ENGINE_POLYGLOTS: &[EnginePolyglot] = &[
    EnginePolyglot { family: "jinja2/twig/nunjucks", expr_tmpl: "{{%A%*%B%}}", brace_family: true },
    EnginePolyglot { family: "freemarker/mako/thymeleaf", expr_tmpl: "${%A%*%B%}", brace_family: false },
    EnginePolyglot { family: "erb/ejs", expr_tmpl: "<%= %A%*%B% %>", brace_family: false },
    EnginePolyglot { family: "smarty", expr_tmpl: "{%A%*%B%}", brace_family: false },
    EnginePolyglot { family: "velocity", expr_tmpl: "#set($e=%A%*%B%)$e", brace_family: false },
];

/// Accumulated observation for the honest per-family coverage row.
#[derive(Default)]
struct Obs {
    /// At least one probe confirmed arithmetic evaluation.
    fired: bool,
    /// A logicless engine consumed a template tag without evaluating it (→ `Unavailable`).
    logicless: bool,
    /// At least one candidate was probed.
    probed: bool,
}

/// Server-side template injection detector.
pub struct SstiDetector {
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

impl SstiDetector {
    /// Construct with the default deterministic seed.
    pub fn new() -> Self {
        Self::with_seed(DEFAULT_SEED)
    }

    /// Construct with an explicit operand seed (deterministic canaries; used by tests).
    pub fn with_seed(seed: u64) -> Self {
        Self {
            seen: Mutex::new(HashSet::new()),
            rng: Mutex::new(ChaCha8Rng::seed_from_u64(seed)),
            budgets: FamilyBudgets::with_defaults(),
            obs: Mutex::new(Obs::default()),
            skipped: Mutex::new(Skipped::default()),
        }
    }

    /// Draw a fresh seeded operand pair (3-digit each → 5-6-digit product).
    fn operands(&self) -> (u32, u32) {
        let mut rng = self.rng.lock();
        (rng.random_range(100..1000), rng.random_range(100..1000))
    }

    /// Spend one unit of the reserved `ssti` partition; `false` when exhausted (stop probing).
    fn spend(&self) -> bool {
        match self.budgets.for_family("ssti") {
            Some(eb) => eb.try_spend_one().is_ok(),
            None => true,
        }
    }

    /// Fingerprint a `{{}}`-family engine with the `{{7*'7'}}` string-repeat probe. `7777777` is
    /// Python/JS string repetition (Jinja2/Nunjucks); `49` is PHP numeric coercion (Twig).
    async fn fingerprint_brace(&self, candidate: &Candidate, harness: &Harness) -> String {
        if !self.spend() {
            return "{{}} engine".to_string();
        }
        let first = next_marker_counters(2);
        let prefix = scan_marker("evo", first, scan_nonce());
        let suffix = scan_marker("evo", first + 1, scan_nonce());
        let payload = format!("{prefix}{}{suffix}", "{{7*'7'}}");
        let body = match harness.inject(candidate, &payload).await {
            Ok(r) => r.body,
            Err(_) => return "{{}} engine".to_string(),
        };
        if body.contains(&format!("{prefix}7777777{suffix}")) {
            "jinja2/nunjucks".to_string()
        } else if body.contains(&format!("{prefix}49{suffix}")) {
            "twig".to_string()
        } else {
            "{{}} engine".to_string()
        }
    }
}

impl Default for SstiDetector {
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

impl Detector for SstiDetector {
    fn name(&self) -> &str {
        "ssti"
    }

    fn candidates(&self, surface: &AttackSurface) -> Vec<Candidate> {
        let cands = CandidateExtractor::extract(surface);
        // Protocol surface (JSON-body loci) when `proto` is on (P40 synthesis helper).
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

            let mut logicless_here = false;
            for pg in ENGINE_POLYGLOTS {
                // Bounded per-family probing (INJ-01): stop when the partition is spent.
                if !self.spend() {
                    break;
                }

                let (a, b) = self.operands();
                let product = (u64::from(a) * u64::from(b)).to_string();
                let first = next_marker_counters(2);
                let prefix = scan_marker("evo", first, scan_nonce());
                let suffix = scan_marker("evo", first + 1, scan_nonce());
                let expr = pg
                    .expr_tmpl
                    .replace("%A%", &a.to_string())
                    .replace("%B%", &b.to_string());
                let payload = format!("{prefix}{expr}{suffix}");

                let result = gate_or_return!(self, harness.inject(candidate, &payload).await);
                let body = &result.body;

                if body.contains(&format!("{prefix}{product}{suffix}")) {
                    // Arithmetic materialized between our markers → evaluation confirmed.
                    let engine = if pg.brace_family {
                        self.fingerprint_brace(candidate, harness).await
                    } else {
                        pg.family.to_string()
                    };
                    {
                        let mut seen = self.seen.lock();
                        if !seen.insert(triple.clone()) {
                            return Ok(Vec::new());
                        }
                    }
                    {
                        let mut obs = self.obs.lock();
                        obs.fired = true;
                    }
                    let evidence = format!(
                        "ssti: engine={engine} evaluated {a}*{b}={product} (materialized between unique markers, literal payload absent)"
                    );
                    return Ok(vec![Finding {
                        kind: "ssti".to_string(),
                        severity: Severity::High,
                        confidence: Confidence::Firm,
                        cwe: Some(1336),
                        endpoint: candidate.endpoint_template.clone(),
                        param,
                        payload,
                        evidence,
                        request: result.request,
                    }]);
                } else if body.contains(&payload) {
                    // The payload came back verbatim: reflection/echo, NOT evaluation. Not a finding.
                    continue;
                } else if body.contains(&format!("{prefix}{suffix}")) {
                    // Markers survived but the template tag was consumed with no product: the engine
                    // is logicless (rendered the tag to nothing) → arithmetic oracle inapplicable.
                    logicless_here = true;
                }
            }

            {
                let mut obs = self.obs.lock();
                if logicless_here {
                    obs.logicless = true;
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
                "arithmetic materialization oracle confirmed template evaluation (Firm)".to_string(),
            )
        } else if obs.logicless {
            (
                CapabilityStatus::Unavailable,
                "logicless template engine consumed the tag without evaluation — arithmetic oracle inapplicable".to_string(),
            )
        } else {
            (
                skipped.status(obs.probed, CapabilityStatus::NotObserved),
                if obs.probed {
                    "probed with arithmetic polyglots; no template evaluation observed"
                } else {
                    "no injectable loci observed for template injection"
                }
                .to_string(),
            )
        };
        let note = skipped.annotate(&note);
        vec![FamilyCoverage::new("ssti", status, note)]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Seeded operands are deterministic given a fixed seed (SC5: deterministic canaries).
    #[test]
    fn seeded_operands_are_deterministic() {
        let d1 = SstiDetector::with_seed(1234);
        let d2 = SstiDetector::with_seed(1234);
        for _ in 0..8 {
            assert_eq!(d1.operands(), d2.operands());
        }
    }

    /// Distinct seeds diverge (the operands are genuinely seed-driven, not constant).
    #[test]
    fn distinct_seeds_diverge() {
        let a = SstiDetector::with_seed(1);
        let b = SstiDetector::with_seed(2);
        // At least one of the first few draws must differ.
        let mut differ = false;
        for _ in 0..8 {
            if a.operands() != b.operands() {
                differ = true;
                break;
            }
        }
        assert!(differ, "distinct seeds should yield distinct operand streams");
    }

    /// A fresh detector (no probes) reports its family present but NotObserved (never omitted).
    #[test]
    fn fresh_detector_reports_not_observed() {
        let d = SstiDetector::new();
        let cov = d.family_coverage();
        assert_eq!(cov.len(), 1);
        assert_eq!(cov[0].family, "ssti");
        assert_eq!(cov[0].status, CapabilityStatus::NotObserved);
    }
}
