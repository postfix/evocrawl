//! Test-only detector: EchoDetector probes query params for reflection (ENGINE-01..04 exercise).
//!
//! This module is **not for production use** — it is a public test utility so integration tests
//! in `tests/detect_integration.rs` can import `EchoDetector` via
//! `evocrawl::detect::test_detector::EchoDetector` without a feature flag.
//!
//! The `send-monopoly` invariant still holds: EchoDetector only calls `harness.inject()`,
//! never reqwest directly.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::report::AttackSurface;

use super::Detector;
use super::candidate::{Candidate, CandidateExtractor, Locus};
use super::findings::{Confidence, Finding, Severity};
use super::harness::{Harness, HarnessError};

/// Probe counter — ensures each probe string is unique across concurrent test runs.
static PROBE_COUNTER: AtomicUsize = AtomicUsize::new(0);

/// A test detector that injects a unique marker into query parameters and looks for reflection.
///
/// If the response body contains the probe string → emits a `Finding { kind: "test-echo",
/// severity: Informational, confidence: Firm }`.
pub struct EchoDetector;

impl Detector for EchoDetector {
    fn name(&self) -> &str {
        "echo"
    }

    /// Extract all `QueryParam` candidates from the surface (EchoDetector probes query strings).
    fn candidates(&self, surface: &AttackSurface) -> Vec<Candidate> {
        CandidateExtractor::extract(surface)
            .into_iter()
            .filter(|c| matches!(c.locus, Locus::QueryParam(_)))
            .collect()
    }

    fn run<'a>(
        &'a self,
        candidate: &'a Candidate,
        harness: &'a Harness,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<Vec<Finding>>> + Send + 'a>> {
        Box::pin(async move {
            let id = PROBE_COUNTER.fetch_add(1, Ordering::Relaxed);
            let probe = format!("EVOCRAWL-PROBE-{id:x}");

            let result = match harness.inject(candidate, &probe).await {
                Ok(r) => r,
                // Non-fatal gate rejections: skip this candidate silently.
                Err(
                    HarnessError::OutOfScope(_)
                    | HarnessError::MethodDenied { .. }
                    | HarnessError::DestructiveUrl(_),
                ) => return Ok(Vec::new()),
                Err(HarnessError::BudgetExhausted) => return Ok(Vec::new()),
                Err(HarnessError::Request(e)) => return Err(e),
            };

            if !result.body.contains(&probe) {
                return Ok(Vec::new());
            }

            let param = match &candidate.locus {
                Locus::QueryParam(name) => name.clone(),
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
            };

            // Snippet: up to 200 chars of body context around the reflection
            let evidence: String = result.body.chars().take(200).collect();

            let finding = Finding {
                kind: "test-echo".to_string(),
                severity: Severity::Informational,
                confidence: Confidence::Firm,
                cwe: None,
                endpoint: candidate.endpoint_template.clone(),
                param,
                payload: probe,
                evidence,
                request: result.request,
            };

            Ok(vec![finding])
        })
    }
}
