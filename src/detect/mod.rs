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

use crate::report::{AttackSurface, FindingFidelity};

pub mod candidate;
pub mod findings;
pub mod harness;
pub mod idor;
pub mod relation;
pub mod sarif;
pub mod test_detector;
pub mod xss;
/// v7.0 injection oracle suite substrate (INJ-01..05, BUILD-13): the budget model, the per-family
/// coverage row + hook, the proto-gated protocol-candidate synthesis helper, the stability/
/// differential helper, and the reserved family detectors. Gated `inject` (OFF by default) so the
/// default single-static-musl binary neither compiles nor links any of it.
#[cfg(feature = "inject")]
pub mod inject;
/// v7.0 reflection-family oracles (P41): SSTI (`ssti`) and reflected command injection (`cmdi`).
/// Both are additive `inject`-gated `Detector` impls reusing the `xss.rs` materialization/canary
/// discipline; they replace their reserved slots in `main.rs`.
#[cfg(feature = "inject")]
pub mod cmdi;
#[cfg(feature = "inject")]
pub mod ssti;
/// v7.0 strongest-signal oracles (P42): open-redirect (`open-redirect`) and path-traversal
/// (`path-traversal`). Additive `inject`-gated `Detector` impls; they replace their reserved slots in
/// `main.rs`. Path-traversal widens path-segment candidates in its OWN `candidates()` ([RT:B2]).
#[cfg(feature = "inject")]
pub mod open_redirect;
#[cfg(feature = "inject")]
pub mod path_traversal;
/// v7.0 differential oracles (P43): SQLi (`sqli`) and NoSQLi (`nosqli`). Additive `inject`-gated
/// `Detector` impls composing the P40 stability-baselined `three_way_differential`; they replace
/// their reserved slots in `main.rs`. NoSQLi's JSON-body operator plane is additionally `proto`-gated.
#[cfg(feature = "inject")]
pub mod nosqli;
#[cfg(feature = "inject")]
pub mod sqli;
/// v7.0 header / host injection oracle (P44): the seventh (last) family — honestly `Degraded`.
/// Host-header reflection (`kind:"host-injection"`, CWE-644) + CRLF response-splitting
/// (`kind:"header-injection"`, CWE-113) confirmable via retained Set-Cookie / body-split; generic
/// novel-header split bounded by `retain_headers`; reset/cache poisoning Unassessed → v8. Consumes
/// `Locus::Header` (P40); replaces the reserved `host-injection` slot in `main.rs`.
#[cfg(feature = "inject")]
pub mod header_injection;
/// v8.0 time-based blind injection oracle (P47, SQLI-02/CMDI-02): one generic `BlindTimeDetector`
/// carrying `sqli-blind-time` (CWE-89) + `cmdi-blind-time` (CWE-78), confirming injection by a
/// calibrated response-time dose-response over the P46 `Clock` seam (collaborator-free). `oast`-gated.
#[cfg(feature = "oast")]
pub mod blind_time;
/// v8.0 out-of-band blind injection oracle (P49 SQLi/cmdi; P50 SSRF; P51 XXE/RFI): the generic
/// collaborator-correlated `OobDetector` (mint→plant-through-harness→record→drain-correlate).
/// `oast`-gated.
#[cfg(feature = "oast")]
pub mod blind_oob;
/// v9.0 auth & session-integrity vulnerability families (AUTHVULN-01..03, BUILD-17): the shared
/// substrate (per-family budget, the canonical honest-coverage mapping, the six reserved family
/// detectors) + the `_authvuln_bypass_direct_send` grandchild send-monopoly control. Gated `authvuln`
/// (which pulls `inject`+`proto`) so the default single-static-musl binary neither compiles nor links
/// any of it. Family oracles land in P54–P58; P53 reserves the six family `name()`s (`NotObserved`).
#[cfg(feature = "authvuln")]
pub mod authvuln;
/// v11.0 typed-invariant business-logic detection families (BUILD-21, P65): the shared substrate
/// (per-family probe+witness budget partitions, the re-exported FamilyCoverage row + the shared
/// honest_status decision, the four reserved family detectors) + the `_bizlogic_bypass_direct_send`
/// grandchild send-monopoly control. Gated `bizlogic` (which pulls `inject`+`proto`+`proto-openapi`+
/// `proto-soap`) so the default single-static-musl binary neither compiles nor links any of it. Family
/// oracles land in P67 (numeric-bounds/non-negative) and P68 (enum-role/cross-field); P65 reserves the
/// four family `name()`s (honest `Unavailable` — no sourced invariants yet, never a false clean).
#[cfg(feature = "bizlogic")]
pub mod bizlogic;
/// v12.0 multi-step business-logic detection families (BUILD-23, P70): the shared substrate
/// (per-family probe+witness budget partitions, the re-exported FamilyCoverage row + the shared
/// honest_status decision, the six reserved family detectors, the synchronous TaintChainRegistry +
/// drain_and_correlate_chains) + the `_multistep_bypass_direct_send` grandchild send-monopoly
/// control. Gated `multistep` (= `["bizlogic","authvuln"]`, composition-only, zero new dep) so the
/// default single-static-musl binary neither compiles nor links any of it. Family oracles land in
/// P71 (workflow-bypass) and P72 (chain-*); P70 reserves all six family `name()`s (honest
/// `Unavailable` — no sourced flows yet, never a false clean).
#[cfg(feature = "multistep")]
pub mod multistep;
#[cfg(feature = "race")]
pub mod race;
/// v16.0 HTTP/2 safe-detection family (H2-03, H2DESYNC-01, SEC-18): the `h2desync` module skeleton +
/// honesty spine. Everything here is `h2probe`-gated (the parent `pub mod h2desync` is
/// `#[cfg(feature = "h2probe")]`), so the default single-static-musl binary neither compiles nor links
/// any of it (nm cfg-coverage gate + no-source-diff guard prove it). Ships the two well-formed
/// read-safe discovery oracles that survive the P91 wall — [`h2desync::HiddenH2Detector`] (hidden-h2
/// surface, `DiscoveryOnly`) + [`h2desync::DowngradeDetector`] (h2-vs-h1 downgrade fingerprint,
/// `DiscoveryOnly`/`Degraded`) — the reserved honest-`Unavailable` detector for every remaining family
/// name, and the `_h2desync_bypass_direct_send` grandchild send-monopoly control.
#[cfg(feature = "h2probe")]
pub mod h2desync;
/// v17.0 schema-aware gRPC-Web cross-tenant BOLA/IDOR oracle (GRPCWEB-10, P98) — the honest
/// `Supported`. Lives in the `Command::Scan` detect path where the P97 reflection-recovered
/// `DescriptorPool`s, the operator `trialB` identity, and the gated `Harness::inject_proto` door
/// coexist. Gated `all(proto-grpcweb-reflect, discover)` ⇒ absent from the default binary and from a
/// non-reflect build (observe-only ceiling preserved).
#[cfg(all(feature = "proto-grpcweb-reflect", feature = "discover"))]
pub mod grpcweb_oracle;
/// v18.0 Leg-3 protobuf-body mutation/fuzzing engine (proto-grpcweb-mutate, P103) — reserved
/// skeleton at P101 (no behavior yet). Composes `proto-grpcweb-reflect + discover`; every send rides
/// the EXISTING destructive `inject_proto` door (covered by the recursive `src/detect/**`
/// send-monopoly scan). Gated `proto-grpcweb-mutate` ⇒ absent from the default binary and from a
/// non-mutate build (nm cfg-coverage gate proves it).
#[cfg(feature = "proto-grpcweb-mutate")]
pub mod grpcweb_mutate;

use self::candidate::Candidate;
use self::findings::Finding;
use self::harness::{Harness, Identity, ScanConfig};
use self::relation::RelationCoverage;
#[cfg(feature = "proto")]
use crate::protocol::AdapterCapability;
#[cfg(feature = "inject")]
use self::inject::coverage::FamilyCoverage;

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

    /// The per-relation §13.3 coverage this detector assessed (OUT-08, RT:BLOCKER-2). Defaults to
    /// empty; the [`idor::IdorDetector`] overrides it to return the complete 8-row set so a
    /// non-exercised applicable relation is reported, never silently omitted. `run_scan` threads it
    /// onto the [`ScanReport`].
    fn coverage(&self) -> Vec<RelationCoverage> {
        Vec::new()
    }

    /// The per-family §9.3 injection-coverage this detector assessed (INJ-04, [RT:m6], v7.0).
    /// Defaults to empty (shipped XSS/IDOR return nothing); an `inject` family detector overrides it
    /// to return its honest [`FamilyCoverage`] row so a never-fired-but-applicable family is reported,
    /// never silently omitted. `run_scan` threads it onto the [`ScanReport`]. `inject`-gated so the
    /// default trait surface is unchanged.
    #[cfg(feature = "inject")]
    fn family_coverage(&self) -> Vec<FamilyCoverage> {
        Vec::new()
    }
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
///
/// The flattened `surface` carries the top-level evo-run fidelity block (`evo_fidelity`, OUT-06)
/// when the run was evo-derived; `finding_fidelity` adds the per-finding self-label, aligned by
/// index with `findings`. Both are report-layer annotations — the `Detector` impls are untouched.
#[derive(Debug, Serialize, Deserialize)]
pub struct ScanReport {
    /// The frozen attack surface (all surface fields inlined at the top level in JSON output).
    #[serde(flatten)]
    pub surface: AttackSurface,
    /// All findings emitted by all registered detectors.
    pub findings: Vec<Finding>,
    /// Per-finding fidelity self-labelling (OUT-06), aligned by index with `findings`. Populated
    /// only for an evo-derived run (empty ⇒ omitted, so non-evo scan JSON is byte-identical).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub finding_fidelity: Vec<FindingFidelity>,
    /// The per-relation §13.3 coverage table (OUT-08 / RT:BLOCKER-2): the complete 8-row set from
    /// the IDOR detector (Privileged + Delegated = v5-not-assessed). `#[serde(default,
    /// skip_serializing_if)]` keeps default output back-compat — a `--scan xss` / pre-v5 run with no
    /// IDOR detector emits an empty vec, omitted from JSON, so old consumers/golden tests are
    /// unaffected.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub coverage: Vec<RelationCoverage>,
    /// The §9.3 per-adapter capability table (P38, OUT-09/ADAPTER-02). Gated on `proto` +
    /// `skip_serializing_if` (default output byte-identical; omitted when empty). Set by `main` from
    /// `protocol::adapter_capability_table()` after `run_scan`. Never partial — every known adapter
    /// has a row (a feature-disabled one reports `unavailable`).
    #[cfg(feature = "proto")]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub adapter_capabilities: Vec<AdapterCapability>,
    /// The v7.0 per-family §9.3 injection-coverage table (INJ-04, [RT:m6]). Gated on `inject` +
    /// `skip_serializing_if` (default output byte-identical; omitted when empty). Filled by `run_scan`
    /// from each detector's [`Detector::family_coverage`]. A never-fired-but-applicable family is
    /// present with its honest [`FamilyCoverage`] status, never omitted.
    #[cfg(feature = "inject")]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub family_coverage: Vec<FamilyCoverage>,
    /// The v13.0 discovered protocol operations (OUT-16) — `RecoveredOperation`s surfaced by the
    /// discovery loop, each carrying the TWO honesty axes separately: `provenance` (SOURCING) +
    /// `evidence_status` (EVIDENCE-STATUS). Gated on `discover` + `skip_serializing_if` (default
    /// output byte-identical; omitted when empty). Ghost-ops are RETAINED here as `Unconfirmed`,
    /// never silently dropped (§9.3 absence-is-a-status). The `inferred_schema` carrier holds the
    /// per-endpoint schema (with the RT-06 `conflicted` marker inside).
    #[cfg(feature = "discover")]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub discovered_operations: Vec<crate::protocol::RecoveredOperation>,
    /// The v13.0 correlated producer-consumer `EffectLink`s (OUT-16, DISCOVER-02). Gated on
    /// `discover` + `skip_serializing_if` (default output byte-identical; omitted when empty).
    #[cfg(feature = "discover")]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub discovery_links: Vec<crate::protocol::EffectLink>,
    /// The v13.0 per-family §9.3 discovery-capability table (OUT-16). Gated on `discover` +
    /// `skip_serializing_if` (default output byte-identical; omitted when empty). Set by `main`
    /// from `evo::discovery_coverage_table()` after `run_scan` (mirrors `adapter_capabilities`).
    /// Every §9.3 status is present, never silently omitted, never "clean".
    #[cfg(feature = "discover")]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub discovery_coverage: Vec<AdapterCapability>,
    /// The v18.0 RUNTIME per-endpoint gRPC-Web protobuf-body-mutation status axis (P103 MUTATE-05 /
    /// P106 OUT-20) — the honest per-endpoint mutation verdict (`supported` / `not_observed` /
    /// `degraded` / `policy_blocked`), SEPARATE from the STATIC `adapter_capabilities` `mutate` row
    /// (which stays its honest `PolicyBlocked` ceiling). Gated on `proto-grpcweb-mutate` +
    /// `skip_serializing_if` (default + non-mutate output byte-identical; omitted when empty). Set by
    /// `main` from the mutation family's runtime statuses after `run_scan`. Never silently omitted,
    /// never a false clean (OUT-20).
    #[cfg(feature = "proto-grpcweb-mutate")]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub grpcweb_mutate_status: Vec<crate::detect::grpcweb_mutate::GrpcWebMutateStatus>,
}

impl ScanReport {
    /// A concise human-readable scan summary (OUT-06): finding counts + the honest evo-run fidelity
    /// block + each finding's per-finding fidelity self-label. Empty of fidelity for a non-evo run.
    pub fn summary(&self) -> String {
        let mut s = String::new();
        s.push_str(&format!(
            "scan of {seed} — {n} finding(s)\n",
            seed = self.surface.seed,
            n = self.findings.len(),
        ));
        if let Some(fid) = &self.surface.evo_fidelity {
            let xss_note = if fid.xss == crate::report::SignalFidelity::Execution {
                "xss EXECUTION-confirmed (Tier-5 sidecar)"
            } else {
                "xss STRUCTURAL not execution"
            };
            s.push_str(&format!(
                "  evo-run fidelity: submission={:?} state={:?} surface={:?} xss={:?} \
                 (black-box proxies; submission INFERRED, {xss_note})\n",
                fid.submission, fid.state, fid.surface, fid.xss,
            ));
        }
        for (f, ff) in self.findings.iter().zip(self.finding_fidelity.iter()) {
            let via = ff
                .reached_via_submission
                .map(|v| format!(" via-submission={v:?}"))
                .unwrap_or_default();
            s.push_str(&format!(
                "  - {kind} {endpoint} [{sev:?}/{conf:?}] fidelity: confirmation={confirm:?} \
                 evo_derived={evo}{via}\n",
                kind = f.kind,
                endpoint = f.endpoint,
                sev = f.severity,
                conf = f.confidence,
                confirm = ff.confirmation,
                evo = ff.evo_derived,
            ));
        }
        s
    }

    /// Stream the full scan report as newline-delimited JSON (OUT-08): the surface records, then one
    /// `kind:"finding"` record per finding, then one `kind:"coverage"` record per §13.3 relation row.
    /// Single source of truth for the NDJSON scan path (main.rs + tests). The coverage rows preserve
    /// the detector's fixed §13.3 order (deterministic), and the 8-row table is never truncated.
    pub fn write_ndjson<W: std::io::Write>(&self, w: &mut W) -> anyhow::Result<()> {
        self.surface.write_ndjson(w)?;
        for finding in &self.findings {
            let mut v = serde_json::to_value(finding)?;
            if let serde_json::Value::Object(m) = &mut v {
                m.insert(
                    "kind".to_string(),
                    serde_json::Value::String("finding".to_string()),
                );
            }
            writeln!(w, "{}", serde_json::to_string(&v)?)?;
        }
        for cov in &self.coverage {
            let mut v = serde_json::to_value(cov)?;
            if let serde_json::Value::Object(m) = &mut v {
                m.insert(
                    "kind".to_string(),
                    serde_json::Value::String("coverage".to_string()),
                );
            }
            writeln!(w, "{}", serde_json::to_string(&v)?)?;
        }
        #[cfg(feature = "proto")]
        for cap in &self.adapter_capabilities {
            let mut v = serde_json::to_value(cap)?;
            if let serde_json::Value::Object(m) = &mut v {
                m.insert(
                    "kind".to_string(),
                    serde_json::Value::String("adapter_capability".to_string()),
                );
            }
            writeln!(w, "{}", serde_json::to_string(&v)?)?;
        }
        #[cfg(feature = "inject")]
        for fc in &self.family_coverage {
            let mut v = serde_json::to_value(fc)?;
            if let serde_json::Value::Object(m) = &mut v {
                m.insert(
                    "kind".to_string(),
                    serde_json::Value::String("family_coverage".to_string()),
                );
            }
            writeln!(w, "{}", serde_json::to_string(&v)?)?;
        }
        #[cfg(feature = "discover")]
        {
            for op in &self.discovered_operations {
                let mut v = serde_json::to_value(op)?;
                if let serde_json::Value::Object(m) = &mut v {
                    m.insert(
                        "kind".to_string(),
                        serde_json::Value::String("discovered_operation".to_string()),
                    );
                }
                writeln!(w, "{}", serde_json::to_string(&v)?)?;
            }
            for link in &self.discovery_links {
                let mut v = serde_json::to_value(link)?;
                if let serde_json::Value::Object(m) = &mut v {
                    m.insert(
                        "kind".to_string(),
                        serde_json::Value::String("discovery_link".to_string()),
                    );
                }
                writeln!(w, "{}", serde_json::to_string(&v)?)?;
            }
            for cap in &self.discovery_coverage {
                let mut v = serde_json::to_value(cap)?;
                if let serde_json::Value::Object(m) = &mut v {
                    m.insert(
                        "kind".to_string(),
                        serde_json::Value::String("discovery_coverage".to_string()),
                    );
                }
                writeln!(w, "{}", serde_json::to_string(&v)?)?;
            }
        }
        // P106 (OUT-20): the RUNTIME per-endpoint gRPC-Web protobuf-body-mutation status axis — one
        // record per endpoint's honest verdict, so the mutate runtime axis round-trips in NDJSON too
        // (never silently omitted). Gated ⇒ default + non-mutate NDJSON byte-identical.
        #[cfg(feature = "proto-grpcweb-mutate")]
        for st in &self.grpcweb_mutate_status {
            let mut v = serde_json::to_value(st)?;
            if let serde_json::Value::Object(m) = &mut v {
                m.insert(
                    "kind".to_string(),
                    serde_json::Value::String("grpcweb_mutate_status".to_string()),
                );
            }
            writeln!(w, "{}", serde_json::to_string(&v)?)?;
        }
        Ok(())
    }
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

    // Per-finding fidelity self-labelling (OUT-06), computed HERE at report emission — the
    // detectors are untouched. Only for an evo-derived run (non-empty provenance); a plain BFS
    // scan gets an empty vec (omitted from JSON ⇒ byte-identical to pre-P18).
    let finding_fidelity: Vec<FindingFidelity> = if surface.evo.is_empty() {
        Vec::new()
    } else {
        findings
            .iter()
            .map(|f| FindingFidelity::derive(&f.kind, &f.endpoint, &f.request.url, &surface.evo))
            .collect()
    };

    let coverage: Vec<RelationCoverage> = registry
        .detectors
        .iter()
        .flat_map(|d| d.coverage())
        .collect();

    // v7.0 per-family injection coverage (INJ-04): each detector reports its honest family status so
    // an applicable-but-never-fired family is present in the table, never omitted. Shipped XSS/IDOR
    // return empty (default trait impl), so a non-inject build is unaffected.
    #[cfg(feature = "inject")]
    let family_coverage: Vec<FamilyCoverage> = {
        let mut fc: Vec<FamilyCoverage> = registry
            .detectors
            .iter()
            .flat_map(|d| d.family_coverage())
            .collect();
        // INJ-05 / OUT-10 / [RT:M5]: the protocol injection planes (JSON-body / REST / GraphQL / WS)
        // render their honest reachability alongside the per-family rows — `NotObserved`/
        // `PolicyBlocked` under `proto`, `Unavailable` (feature absent) without it. Present in the
        // table, never `NotObserved`-when-absent, never omitted.
        fc.extend(self::inject::synth::protocol_plane_coverage());
        fc
    };

    Ok(ScanReport {
        surface,
        findings,
        finding_fidelity,
        coverage,
        #[cfg(feature = "proto")]
        adapter_capabilities: Vec::new(),
        #[cfg(feature = "inject")]
        family_coverage,
        #[cfg(feature = "discover")]
        discovered_operations: Vec::new(),
        #[cfg(feature = "discover")]
        discovery_links: Vec::new(),
        #[cfg(feature = "discover")]
        discovery_coverage: Vec::new(),
        #[cfg(feature = "proto-grpcweb-mutate")]
        grpcweb_mutate_status: Vec::new(),
    })
}
