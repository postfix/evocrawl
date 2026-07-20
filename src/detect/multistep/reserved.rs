//! Reserved multi-step family detectors + the taint-chain registry (BUILD-23, v12.0 P70/P71).
//!
//! P70 reserved ALL 6 family `name()`s; P71 replaced `workflow-bypass` with a REAL oracle
//! ([`crate::detect::multistep::WorkflowBypassDetector`]). The 5 remaining reserved `chain-*`
//! families are still honest `Unavailable` until P72:
//! - `chain-sqli` (CWE-89), `chain-cmdi` (CWE-78), `chain-ssrf` (CWE-918),
//!   `chain-redirect` (CWE-601), `chain-authz` (CWE-639) — P72 lands the source-to-sink oracles.
//!
//! **`chain-xss` is DROPPED** per [RT:storedxss-double-report-real] — the v2 `xss.rs` detector owns
//! stored-XSS plant→observe; the chain registry's XSS-class correlation is an internal delegation,
//! never a separate finding. 6 family names total; 5 still reserved.
//!
//! Each reserved detector honestly reports its family `Unavailable` until the family phase replaces
//! it with a real oracle (no sourced flows ⇒ precondition absent ⇒ `Unavailable`, never clean).
//!
//! ## TaintChainRegistry ([RT:taintchainregistry-mintedtoken-mismatch])
//!
//! A SYNCHRONOUS sibling to `oast/pending.rs` (`DashMap<String, PendingChain>` + `take`-on-correlate
//! dedup), NOT a reuse of `MintedToken`/`drain_and_correlate` (those are async + OOB-callback
//! shaped). [`ChainToken`] carries ONLY a `marker` (no callback host). [`drain_and_correlate_chains`]
//! is a NEW synchronous function (observes via `Harness::observe`, no async poll, no Collaborator).

use std::future::Future;
use std::pin::Pin;

use dashmap::DashMap;

use super::coverage::FamilyCoverage;
use crate::capability::{honest_status, CapabilityStatus};
use crate::detect::candidate::Candidate;
use crate::detect::findings::{Confidence, Finding};
use crate::detect::harness::Harness;
use crate::detect::Detector;

// ── Family-name constants ─────────────────────────────────────────────────────

/// The `workflow-bypass` family name (P71 oracle). CWE-841 (Improper Enforcement of Behavioral
/// Workflow) + CWE-837 (Single Unique Action, for replay) — NEVER CWE-840 (PROHIBITED category).
pub const FAMILY_WORKFLOW_BYPASS: &str = "workflow-bypass";
/// The `chain-sqli` family name (P72 oracle). CWE-89.
pub const FAMILY_CHAIN_SQLI: &str = "chain-sqli";
/// The `chain-cmdi` family name (P72 oracle). CWE-78.
pub const FAMILY_CHAIN_CMDI: &str = "chain-cmdi";
/// The `chain-ssrf` family name (P72 oracle). CWE-918.
pub const FAMILY_CHAIN_SSRF: &str = "chain-ssrf";
/// The `chain-redirect` family name (P72 oracle). CWE-601.
pub const FAMILY_CHAIN_REDIRECT: &str = "chain-redirect";
/// The `chain-authz` family name (P72 oracle). CWE-639.
pub const FAMILY_CHAIN_AUTHZ: &str = "chain-authz";

/// The CWE record for each STILL-RESERVED family. After P71 `workflow-bypass` is a real oracle,
/// so this holds only the 5 `chain-*` families (P72 ships them). **NEVER CWE-840** (MITRE
/// PROHIBITED mapping — a CATEGORY, not a Base/Class weakness). v12 binds CWE-841/837 (workflow,
/// on the real detector) + 89/78/918/601/639 (chains) ONLY.
pub const RESERVED_FAMILY_CWES: &[(&str, u32)] = &[
    (FAMILY_CHAIN_SQLI, 89),
    (FAMILY_CHAIN_CMDI, 78),
    (FAMILY_CHAIN_SSRF, 918),
    (FAMILY_CHAIN_REDIRECT, 601),
    (FAMILY_CHAIN_AUTHZ, 639),
];

// ── Reserved detector ─────────────────────────────────────────────────────────

/// A reserved-name detector: honest no-op that reports its family `Unavailable` until the family
/// phase replaces it with a real oracle. Extracts no candidates and emits no findings. The
/// `Unavailable` status is the honest-spine decision (`honest_status(precondition_absent=true, …)`):
/// with no sourced flows the family precondition is absent, so the family is `Unavailable`, never
/// silently clean.
pub struct ReservedMultistepDetector {
    name: &'static str,
    cwe: u32,
}

impl ReservedMultistepDetector {
    /// Construct a reserved detector for `name` (its future `--scan` selector) with its CWE.
    pub fn new(name: &'static str, cwe: u32) -> Self {
        Self { name, cwe }
    }
}

impl Detector for ReservedMultistepDetector {
    fn name(&self) -> &str {
        self.name
    }

    fn candidates(&self, _surface: &crate::report::AttackSurface) -> Vec<Candidate> {
        // Reserved: the family phase supplies real candidate extraction. No probes in P70.
        Vec::new()
    }

    fn run<'a>(
        &'a self,
        _candidate: &'a Candidate,
        _harness: &'a Harness,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<Vec<Finding>>> + Send + 'a>> {
        // Never invoked (no candidates). Reserved until the family oracle lands.
        Box::pin(async { Ok(Vec::new()) })
    }

    fn family_coverage(&self) -> Vec<FamilyCoverage> {
        // No sourced flows in P70 ⇒ precondition absent ⇒ Unavailable (honest, never clean).
        let status = honest_status(true, false, false, false);
        debug_assert_eq!(
            status,
            CapabilityStatus::Unavailable,
            "reserved multistep family must be Unavailable"
        );
        vec![FamilyCoverage::new(
            self.name,
            status,
            format!(
                "no sourced flows (no --flows declarations, no spec-derived facets) — \
                 family Unavailable; CWE-{} oracle lands in a later v12 phase",
                self.cwe,
            ),
        )]
    }
}

/// Build the reserved family detectors for every family whose real oracle has NOT yet landed.
/// After P71 `workflow-bypass` is a real oracle ([`crate::detect::multistep::WorkflowBypassDetector`]),
/// so this returns only the 5 `chain-*` reserved detectors. P72 will replace those with real
/// oracles too. `main.rs` registers the real `WorkflowBypassDetector` + this (5-entry) set under
/// `#[cfg(feature="multistep")]`.
pub fn reserved_detectors() -> Vec<Box<dyn Detector>> {
    RESERVED_FAMILY_CWES
        .iter()
        .map(|&(name, cwe)| Box::new(ReservedMultistepDetector::new(name, cwe)) as Box<dyn Detector>)
        .collect()
}

// ── TaintChainRegistry ─────────────────────────────────────────────────────────
//
// Sibling to `oast/pending.rs` (the DashMap + take-on-correlate discipline), but SYNCHRONOUS:
// source-to-sink chains observe the sink on a LATER request via `Harness::observe`, NOT via an
// async collaborator poll. `ChainToken` carries ONLY a marker (no callback host) per
// [RT:taintchainregistry-mintedtoken-mismatch].

/// A run-scoped correlation token for a planted source-to-sink sentinel. Carries ONLY the `marker`
/// string (the sentinel planted at the source endpoint) — NOT a `MintedToken` (which carries a
/// callback `host` for OOB interaction). The marker is the exact key into [`TaintChainRegistry`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainToken {
    /// The planted sentinel marker (e.g. `EVOCHAIN{id}z-SSRF`), also the registry key.
    pub marker: String,
}

impl ChainToken {
    /// Mint a token for `marker`.
    pub fn new(marker: impl Into<String>) -> Self {
        Self {
            marker: marker.into(),
        }
    }
}

/// One planted-but-not-yet-confirmed source-to-sink chain probe, keyed by its marker. Carries
/// everything a synchronous drain needs to build a [`Finding`] on correlation — so the drain is
/// fully generic (no family-specific code). P70 ships the registry + the record shape; P72 lands
/// the plant→observe oracle that populates it.
#[derive(Debug, Clone)]
pub struct PendingChain {
    /// The planted sentinel marker (also the [`TaintChainRegistry`] key).
    pub marker: String,
    /// The chain family this probe belongs to (its detector `name()`, e.g. `"chain-ssrf"`).
    pub family: String,
    /// The finding `kind` emitted on a hit (e.g. `"chain-ssrf"`).
    pub kind: String,
    /// CWE of the emitted finding.
    pub cwe: u32,
    /// Confidence of the emitted finding (P72's effect-witness ladder decides at correlation time).
    pub confidence: Confidence,
    /// Endpoint template of the source (plant) endpoint.
    pub source_endpoint: String,
    /// The sink endpoint URL to re-observe on the later request.
    pub sink_url: String,
    /// Evidence prefix describing the oracle (the observation detail is appended at correlation).
    pub note: String,
}

/// The result of correlating one chain sentinel: the marker that surfaced + where it was observed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainCorrelation {
    /// The marker that surfaced at the sink.
    pub marker: String,
    /// The sink URL where it was observed.
    pub sink_url: String,
    /// The body snippet (or marker context) proving surfacing (P72 supplies this from observe).
    pub evidence: String,
}

/// The shared registry of pending source-to-sink chain probes (MULTISTEP-05, P70 substrate).
///
/// Keyed by exact marker. Correlation is exact-key; a stale prior-run marker carries a different
/// (run-scoped, unguessable) marker and so never matches; [`TaintChainRegistry::take`] removes on
/// correlate so a duplicate observation reports the finding at most once (dedup, mirroring
/// `PendingRegistry::take`). Sibling to `oast/pending.rs`; does NOT use `MintedToken`.
pub struct TaintChainRegistry {
    pending: DashMap<String, PendingChain>,
}

impl TaintChainRegistry {
    /// A fresh, empty registry.
    pub fn new() -> Self {
        Self {
            pending: DashMap::new(),
        }
    }

    /// Record a planted chain probe. The marker is the correlation key.
    pub fn record(&self, probe: PendingChain) {
        self.pending.insert(probe.marker.clone(), probe);
    }

    /// Correlate + dedup: remove and return the pending probe for `marker`, if any. A second
    /// observation for the same marker finds nothing (reports at most once).
    pub fn take(&self, marker: &str) -> Option<PendingChain> {
        self.pending.remove(marker).map(|(_, p)| p)
    }

    /// Count of still-pending (un-correlated) probes.
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// The markers of all still-pending (un-correlated) probes (observability / tests).
    pub fn pending_markers(&self) -> Vec<String> {
        self.pending.iter().map(|e| e.key().clone()).collect()
    }
}

impl Default for TaintChainRegistry {
    fn default() -> Self {
        Self::new()
    }
}

/// Synchronously drain a [`TaintChainRegistry`] and correlate each pending marker via `observe`.
///
/// For each pending probe, calls `observe(marker, &probe)` — a caller-supplied SYNCHRONOUS closure
/// (P72 wires this to `Harness::observe` over the sink URL). When the closure returns a
/// [`ChainCorrelation`], the probe is removed + the correlation is collected. When it returns
/// `None`, the probe stays pending (NOT removed — a later drain may still correlate it).
///
/// This is a NEW synchronous function: NO async, NO `Collaborator`, NO `drain_and_correlate` reuse
/// (per [RT:taintchainregistry-mintedtoken-mismatch]). The `take`-on-correlate discipline mirrors
/// `PendingRegistry::take` (dedup: a correlated marker is consumed).
#[allow(clippy::collapsible_if)] // Intentional nesting: must drop the DashMap read guard before
                                 // take() acquires a write lock (deadlock avoidance — load-bearing).
pub fn drain_and_correlate_chains<F>(
    registry: &TaintChainRegistry,
    mut observe: F,
) -> Vec<ChainCorrelation>
where
    F: FnMut(&str, &PendingChain) -> Option<ChainCorrelation>,
{
    let markers: Vec<String> = registry.pending_markers();
    let mut correlated = Vec::new();
    for marker in markers {
        if let Some(probe) = registry.pending.get(&marker) {
            if let Some(corr) = observe(&marker, &probe) {
                // Drop the read lock before take (avoid deadlock: take acquires a write lock).
                drop(probe);
                if registry.take(&marker).is_some() {
                    correlated.push(corr);
                }
            }
        }
    }
    correlated
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn five_chain_reserved_detectors_after_p71() {
        // P71 shipped the real workflow-bypass oracle; only 5 chain-* reserved remain.
        let dets = reserved_detectors();
        assert_eq!(dets.len(), 5);
        let names: Vec<&str> = dets.iter().map(|d| d.name()).collect();
        assert_eq!(
            names,
            &[
                "chain-sqli",
                "chain-cmdi",
                "chain-ssrf",
                "chain-redirect",
                "chain-authz",
            ]
        );
        // workflow-bypass must NOT be in the reserved set (it's a real oracle now).
        assert!(!names.contains(&"workflow-bypass"));
    }

    #[test]
    fn never_cwe_840() {
        // CWE-840 is MITRE-PROHIBITED (a CATEGORY, not a weakness). v12 NEVER binds it.
        for &(_, cwe) in RESERVED_FAMILY_CWES {
            assert_ne!(cwe, 840, "CWE-840 is PROHIBITED — never bind it");
        }
    }

    #[test]
    fn reserved_detectors_all_unavailable() {
        for det in reserved_detectors() {
            for row in det.family_coverage() {
                assert_eq!(
                    row.status,
                    CapabilityStatus::Unavailable,
                    "family {} must be Unavailable (no sourced flows)",
                    det.name()
                );
            }
        }
    }

    #[test]
    fn chain_token_has_marker_only() {
        let t = ChainToken::new("EVOCHAIN42z-SSRF");
        assert_eq!(t.marker, "EVOCHAIN42z-SSRF");
    }

    #[test]
    fn registry_record_take_dedup() {
        let reg = TaintChainRegistry::new();
        let probe = PendingChain {
            marker: "M1".to_string(),
            family: "chain-ssrf".to_string(),
            kind: "chain-ssrf".to_string(),
            cwe: 918,
            confidence: Confidence::Tentative,
            source_endpoint: "/profile".to_string(),
            sink_url: "/admin/fetch".to_string(),
            note: "test".to_string(),
        };
        reg.record(probe);
        assert_eq!(reg.pending_len(), 1);
        // First take correlates + removes.
        let taken = reg.take("M1");
        assert!(taken.is_some());
        assert_eq!(taken.unwrap().family, "chain-ssrf");
        assert_eq!(reg.pending_len(), 0);
        // Second take finds nothing (dedup).
        assert!(reg.take("M1").is_none());
    }

    #[test]
    fn drain_and_correlate_chains_synchronous() {
        let reg = TaintChainRegistry::new();
        reg.record(PendingChain {
            marker: "A".to_string(),
            family: "chain-sqli".to_string(),
            kind: "chain-sqli".to_string(),
            cwe: 89,
            confidence: Confidence::Firm,
            source_endpoint: "/comment".to_string(),
            sink_url: "/search".to_string(),
            note: "test".to_string(),
        });
        reg.record(PendingChain {
            marker: "B".to_string(),
            family: "chain-cmdi".to_string(),
            kind: "chain-cmdi".to_string(),
            cwe: 78,
            confidence: Confidence::Firm,
            source_endpoint: "/comment".to_string(),
            sink_url: "/ping".to_string(),
            note: "test".to_string(),
        });
        // Correlate only marker A; B stays pending.
        let correlated = drain_and_correlate_chains(&reg, |marker, _probe| {
            if marker == "A" {
                Some(ChainCorrelation {
                    marker: marker.to_string(),
                    sink_url: "/search".to_string(),
                    evidence: "found A".to_string(),
                })
            } else {
                None
            }
        });
        assert_eq!(correlated.len(), 1);
        assert_eq!(correlated[0].marker, "A");
        assert_eq!(reg.pending_len(), 1, "B stays pending");
        assert_eq!(reg.pending_markers(), vec!["B".to_string()]);
    }
}
