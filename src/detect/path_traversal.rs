//! Path-traversal / LFI detector (TRAV-01, CWE-22).
//!
//! **Send monopoly (ENGINE-02 / REVIEW-03)**: this module never touches the HTTP client directly.
//! Every probe rides `Harness::inject`; no `reqwest`/`.send()`/`.execute()` token appears here.
//!
//! ## Signature + differential oracle (TRAV-01, [RT:m2])
//! A naive `body.contains("/etc/passwd")` is NEVER a finding — that fires on an error page quoting the
//! path or a param that merely reflects its value. Confirmation is **line-anchored structured file
//! content** that is **absent from a benign baseline** for the same locus:
//! - POSIX `/etc/passwd` → `(?m)^root:.*:0:0:` (multi-field passwd line, not the bare word "root").
//! - Windows `win.ini` → `(?mi)^\[(fonts|extensions)\]` (an INI section header).
//! - `/proc/self/environ` → `([A-Z_][A-Z0-9_]*=[^\x00]*\x00){2,}` (≥2 NUL-separated env assignments).
//!
//! For each candidate the detector first fetches a benign baseline; a signature is confirmed only when
//! it matches the traversal trial AND does NOT match the baseline (kills docs pages that legitimately
//! show `/etc/passwd`, reflect-only params, and path-quoting error pages).
//!
//! ## Detector-local candidate widening ([RT:B2] / D42-1)
//! Traversal needs EVERY path segment, but `CandidateExtractor::extract` yields `PathSegment` only for
//! `is_id_like` segments. Widening the shared extractor would silently change the shipped XSS/IDOR
//! candidate sets AND the default binary, so this detector rolls its OWN `candidates()`:
//! `CandidateExtractor::extract` (query/id-path/form/JSON) **plus** a widened enumeration of every path
//! segment parsed from `surface.pages`. `CandidateExtractor::{extract,is_id_like}` stay byte-frozen.

use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::LazyLock;

use parking_lot::Mutex;
use regex::Regex;
use url::Url;

use super::candidate::{Candidate, CandidateExtractor, Locus};
use super::findings::{Confidence, Finding, SendVerdict, Severity, Skipped};
use super::harness::{Harness, HarnessError};
use super::inject::budget::FamilyBudgets;
use super::inject::coverage::FamilyCoverage;
use super::inject::param_name;
use super::Detector;
use crate::capability::CapabilityStatus;
use crate::report::AttackSurface;

/// Probe counter — makes every benign-baseline token grep-unique across concurrent runs.
static PROBE_COUNTER: AtomicUsize = AtomicUsize::new(0);

/// Traversal encoding prefixes (PayloadsAllTheThings Directory-Traversal): plain, single/double
/// percent-encoded, dot-truncation, and Windows backslash. Each is repeated across the depth ladder.
const ENCODINGS: &[&str] = &["../", "..%2f", "%2e%2e%2f", "....//", "..\\"];

/// Maximum traversal depth in the ladder (`../` × {1..=MAX_DEPTH}).
const MAX_DEPTH: usize = 8;

/// A known server file: the relative target appended after the traversal ladder + a line-anchored
/// structured signature that only that file's real content produces.
struct KnownFile {
    /// The relative file path appended after the traversal prefix (forward-slash form).
    target: &'static str,
    /// Line-anchored structured content signature.
    sig: Regex,
    /// Short label for the finding evidence.
    label: &'static str,
}

/// Known-file signatures, compiled once. Line-anchored + structured so a path-quoting error page or a
/// reflect-only param cannot match.
static KNOWN_FILES: LazyLock<Vec<KnownFile>> = LazyLock::new(|| {
    vec![
        KnownFile {
            target: "etc/passwd",
            sig: Regex::new(r"(?m)^root:.*:0:0:").expect("static regex"),
            label: "/etc/passwd (root:…:0:0:)",
        },
        KnownFile {
            target: "windows/win.ini",
            sig: Regex::new(r"(?mi)^\[(fonts|extensions)\]").expect("static regex"),
            label: "win.ini ([fonts]/[extensions])",
        },
        KnownFile {
            target: "proc/self/environ",
            sig: Regex::new(r"([A-Z_][A-Z0-9_]*=[^\x00]*\x00){2,}").expect("static regex"),
            label: "/proc/self/environ (NUL-separated env assignments)",
        },
    ]
});

/// Accumulated observation for the honest per-family coverage row.
#[derive(Default)]
struct Obs {
    /// At least one probe confirmed a known-file signature differentially (→ `Supported`).
    fired: bool,
    /// At least one candidate was probed.
    probed: bool,
}

/// Path-traversal / LFI detector.
pub struct PathTraversalDetector {
    /// Reported `endpoint|param` pairs for dedup.
    seen: Mutex<HashSet<String>>,
    /// Reserved per-family probe budget (bounded, non-starving).
    budgets: FamilyBudgets,
    /// Coverage observations for `family_coverage()`.
    obs: Mutex<Obs>,
    /// The fields this run could not test (refused by a gate, or answered with a cut body).
    skipped: Mutex<Skipped>,
}

impl PathTraversalDetector {
    /// Construct a fresh path-traversal detector.
    pub fn new() -> Self {
        Self {
            seen: Mutex::new(HashSet::new()),
            budgets: FamilyBudgets::with_defaults(),
            obs: Mutex::new(Obs::default()),
            skipped: Mutex::new(Skipped::default()),
        }
    }

    /// Spend one unit of the reserved `path-traversal` partition; `false` when exhausted.
    fn spend(&self) -> bool {
        match self.budgets.for_family("path-traversal") {
            Some(eb) => eb.try_spend_one().is_ok(),
            None => true,
        }
    }

    /// Build the deterministic traversal payload list targeting `kf`: `enc × depth` ladder plus a
    /// plain absolute path. Order is fixed so the family tests are deterministic.
    fn payloads_for(kf: &KnownFile) -> Vec<String> {
        let mut out = Vec::new();
        for enc in ENCODINGS {
            for depth in 1..=MAX_DEPTH {
                out.push(format!("{}{}", enc.repeat(depth), kf.target));
            }
        }
        // Absolute path (no traversal ladder) — some apps concatenate an absolute path directly.
        out.push(format!("/{}", kf.target));
        out
    }

    /// Record the dedup triple and build the single Firm finding.
    fn emit(
        &self,
        candidate: &Candidate,
        param: String,
        payload: String,
        request: super::findings::ReproducibleRequest,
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
            kind: "path-traversal".to_string(),
            severity: Severity::High,
            confidence: Confidence::Firm,
            cwe: Some(22),
            endpoint: candidate.endpoint_template.clone(),
            param,
            payload,
            evidence,
            request,
        }])
    }
}

impl Default for PathTraversalDetector {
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

impl Detector for PathTraversalDetector {
    fn name(&self) -> &str {
        "path-traversal"
    }

    /// Detector-local candidate widening ([RT:B2] / D42-1). Reuses `CandidateExtractor::extract`
    /// (query params, id-like path segments, form fields, `proto` JSON) and ADDS a `PathSegment`
    /// candidate for EVERY path segment of every page URL not already covered. The shared extractor is
    /// never edited; the widening lives entirely here.
    fn candidates(&self, surface: &AttackSurface) -> Vec<Candidate> {
        let mut cands = CandidateExtractor::extract(surface);

        #[cfg(feature = "proto")]
        cands.extend(super::inject::synth::synthesize_protocol_candidates(surface));

        // Dedup key mirrors CandidateExtractor: (METHOD:url:locus.key()).
        let mut seen: HashSet<String> = cands
            .iter()
            .map(|c| format!("{}:{}:{}", c.method, c.url, c.locus.key()))
            .collect();

        for page in &surface.pages {
            let Ok(url) = Url::parse(&page.url) else {
                continue;
            };
            let segs: Vec<&str> = url.path_segments().map(Iterator::collect).unwrap_or_default();
            let tmpl = template_for_page(&url);
            for (idx, seg) in segs.iter().enumerate() {
                if seg.is_empty() {
                    continue;
                }
                let locus = Locus::PathSegment(idx);
                let dedup = format!("GET:{}:{}", page.url, locus.key());
                if seen.insert(dedup) {
                    cands.push(Candidate {
                        method: "GET".to_string(),
                        url: page.url.clone(),
                        locus,
                        endpoint_template: tmpl.clone(),
                    });
                }
            }
        }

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
            // Benign baseline for this locus (differential): inject an innocuous non-traversing token.
            if !self.spend() {
                return Ok(Vec::new());
            }
            let bid = PROBE_COUNTER.fetch_add(1, Ordering::Relaxed);
            let benign = format!("evobenign{bid:x}");
            let baseline_body = gate_or_return!(self, harness.inject(candidate, &benign).await).body;

            for kf in KNOWN_FILES.iter() {
                // Differential: if the benign baseline ALREADY carries this signature, the endpoint
                // legitimately serves that structured content — never attribute it to traversal.
                if kf.sig.is_match(&baseline_body) {
                    continue;
                }

                for payload in Self::payloads_for(kf) {
                    if !self.spend() {
                        return Ok(Vec::new());
                    }
                    let result = gate_or_return!(self, harness.inject(candidate, &payload).await);
                    if kf.sig.is_match(&result.body) && !kf.sig.is_match(&baseline_body) {
                        return self.emit(
                            candidate,
                            param,
                            payload,
                            result.request,
                            format!(
                                "path-traversal: {} signature present in the traversal response and absent from the benign baseline (differential, line-anchored)",
                                kf.label
                            ),
                        );
                    }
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
                "known-file traversal confirmed by a line-anchored signature absent from the benign baseline (Firm)".to_string(),
            )
        } else {
            (
                skipped.status(obs.probed, CapabilityStatus::NotObserved),
                if obs.probed {
                    "probed query/path loci with a ../ depth ladder + encodings; no known-file signature observed"
                } else {
                    "no query/path locus was probed"
                }
                .to_string(),
            )
        };
        let note = skipped.annotate(&note);
        vec![FamilyCoverage::new("path-traversal", status, note)]
    }
}

/// Minimal endpoint template for a page URL (id-like segments → `{id}`, query values dropped). A
/// detector-local mirror of the reporting template so the widened path-segment candidates carry a
/// stable `endpoint_template` without touching `candidate.rs`.
fn template_for_page(url: &Url) -> String {
    let mut path = String::new();
    if let Some(segs) = url.path_segments() {
        for seg in segs {
            path.push('/');
            if !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()) {
                path.push_str("{id}");
            } else {
                path.push_str(seg);
            }
        }
    }
    if path.is_empty() {
        path.push('/');
    }
    let host = url.host_str().unwrap_or("");
    let scheme = url.scheme();
    format!("{scheme}://{host}{path}")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The passwd signature is line-anchored + structured: it matches a real passwd line but NOT the
    /// bare word "root", an echoed path, or a path-quoting error page (SC4).
    #[test]
    fn passwd_signature_is_structured_not_reflection() {
        let sig = &KNOWN_FILES[0].sig;
        assert!(sig.is_match("root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:"));
        assert!(!sig.is_match("please contact root for access"));
        assert!(!sig.is_match("File ../../../etc/passwd not found"));
        assert!(!sig.is_match("your input was: root"));
    }

    /// The win.ini signature matches an INI section header, not an echoed filename.
    #[test]
    fn winini_signature_matches_section_header() {
        let sig = &KNOWN_FILES[1].sig;
        assert!(sig.is_match("; for 16-bit app support\n[fonts]\n[extensions]\n"));
        assert!(!sig.is_match("could not open windows/win.ini"));
    }

    /// The environ signature matches ≥2 NUL-separated env assignments, not a normal HTML body.
    #[test]
    fn environ_signature_matches_nul_separated_env() {
        let sig = &KNOWN_FILES[2].sig;
        assert!(sig.is_match("PATH=/usr/bin:/bin\x00HOME=/root\x00USER=root\x00"));
        assert!(!sig.is_match("<html><body>PATH=/x is nice</body></html>"));
    }

    /// The payload ladder is deterministic and bounded (enc × depth + one absolute).
    #[test]
    fn payload_ladder_is_deterministic_and_bounded() {
        let a = PathTraversalDetector::payloads_for(&KNOWN_FILES[0]);
        let b = PathTraversalDetector::payloads_for(&KNOWN_FILES[0]);
        assert_eq!(a, b);
        assert_eq!(a.len(), ENCODINGS.len() * MAX_DEPTH + 1);
        assert_eq!(a[0], "../etc/passwd");
        assert!(a.contains(&"/etc/passwd".to_string()));
    }

    /// A fresh detector (no probes) reports its family present but NotObserved (never omitted).
    #[test]
    fn fresh_detector_reports_not_observed() {
        let d = PathTraversalDetector::new();
        let cov = d.family_coverage();
        assert_eq!(cov.len(), 1);
        assert_eq!(cov[0].family, "path-traversal");
        assert_eq!(cov[0].status, CapabilityStatus::NotObserved);
    }
}
