//! Detection engine: pluggable Detector trait, registry, and scan orchestration (ENGINE-01..04a).
//!
//! The detection pipeline:
//! 1. Each registered [`Detector`] extracts its relevant [`Candidate`]s from the frozen surface.
//! 2. The harness enforces gates (scope → method → destructive → budget → rate) before each inject.
//! 3. Findings are collected into a [`ScanReport`] alongside the original surface.
//!
//! **ENGINE-04a**: the surface is frozen before scanning; no re-crawl occurs during a scan.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::report::AttackSurface;

pub mod candidate;
pub mod findings;
pub mod harness;
pub mod idor;
pub mod sarif;
pub mod test_detector;
pub mod xss;

use self::candidate::Candidate;
use self::findings::Finding;
use self::harness::{Harness, Identity, ScanConfig};

// ── Detector trait ────────────────────────────────────────────────────────────

/// A pluggable vulnerability detector.
///
/// Implement this trait to add new detection capabilities. Each detector:
/// - Declares which candidates from the surface it cares about (`candidates`)
/// - Receives those candidates one at a time via the shared `Harness` (`run`)
/// - Returns zero or more `Finding`s per candidate
///
/// Boxed-future return lets us use async in the trait body on stable Rust without `async-trait`.
pub trait Detector: Send + Sync {
    /// Unique detector name (used for `--scan` filtering).
    fn name(&self) -> &str;

    /// Extract injection candidates relevant to this detector from the frozen surface.
    fn candidates(&self, surface: &AttackSurface) -> Vec<Candidate>;

    /// Run against one candidate via the shared harness; return any findings.
    ///
    /// The harness enforces all safety gates (scope, budget, rate) before sending. Detectors
    /// MUST NOT issue HTTP requests directly; they MUST go through `harness.inject()`.
    fn run<'a>(
        &'a self,
        candidate: &'a Candidate,
        harness: &'a Harness,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<Vec<Finding>>> + Send + 'a>>;
}

// ── DetectorRegistry ──────────────────────────────────────────────────────────

/// Ordered, toggleable registry of detectors.
pub struct DetectorRegistry {
    detectors: Vec<Box<dyn Detector>>,
}

impl DetectorRegistry {
    /// Create an empty registry.
    pub fn new() -> Self {
        Self {
            detectors: Vec::new(),
        }
    }

    /// Register a detector (appended; run in registration order).
    pub fn register(&mut self, detector: Box<dyn Detector>) {
        self.detectors.push(detector);
    }

    /// Return a registry containing only detectors whose names are in `names`.
    /// If `names` is empty, all detectors are kept.
    pub fn filter_by_names(self, names: &[&str]) -> Self {
        if names.is_empty() {
            return self;
        }
        Self {
            detectors: self
                .detectors
                .into_iter()
                .filter(|d| names.contains(&d.name()))
                .collect(),
        }
    }
}

impl Default for DetectorRegistry {
    fn default() -> Self {
        Self::new()
    }
}

// ── ScanReport ────────────────────────────────────────────────────────────────

/// The full scan report: original attack surface + all findings from all detectors (OUT-03).
#[derive(Debug, Serialize, Deserialize)]
pub struct ScanReport {
    /// The frozen attack surface (all surface fields inlined at the top level in JSON output).
    #[serde(flatten)]
    pub surface: AttackSurface,
    /// All findings emitted by all registered detectors.
    pub findings: Vec<Finding>,
}

// ── run_scan ──────────────────────────────────────────────────────────────────

/// Run all registered detectors against the frozen surface (ENGINE-04a: no re-crawl).
///
/// Each detector receives the candidates it requested, one at a time, through the shared harness.
/// All harness gates (scope, method, destructive, budget, rate) are enforced on every inject.
pub async fn run_scan(
    surface: AttackSurface,
    registry: DetectorRegistry,
    config: Arc<ScanConfig>,
    identity: Arc<Identity>,
) -> anyhow::Result<ScanReport> {
    let harness = Arc::new(Harness {
        config: config.clone(),
        identity: identity.clone(),
    });

    let mut findings: Vec<Finding> = Vec::new();

    for detector in &registry.detectors {
        let candidates = detector.candidates(&surface);
        for candidate in &candidates {
            // Per-candidate fault tolerance: a single request failure (host down, timeout,
            // connection refused) or detector error must NOT abort the whole scan. Log it and
            // continue so the scan completes and partial findings are flushed (ENGINE-03 spirit).
            match detector.run(candidate, &harness).await {
                Ok(mut detector_findings) => findings.append(&mut detector_findings),
                Err(e) => {
                    tracing::warn!(
                        detector = detector.name(),
                        url = %candidate.url,
                        error = %e,
                        "detector error on candidate; skipping"
                    );
                }
            }
        }
    }

    Ok(ScanReport { surface, findings })
}
