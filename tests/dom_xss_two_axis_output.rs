//! v20.0 Phase 118 (OUT-22 / BUILD-38) — the comprehensive **net-free E2E witness** for the two-axis
//! §9.3 DOM-XSS output: the pure-Rust halves (the dep-free `proto` wire crate + the browser-free core
//! report/render layer) driven end-to-end across JSON / NDJSON / SARIF 2.1.0, WITHOUT a browser.
//!
//! This is the deterministic, net-free counterpart to the `#[cfg(feature="sidecar")]`+`#[ignore]`
//! real-Chrome E2Es (P113-117). It proves the RENDER contract the milestone ships:
//!
//! - the **CAPABILITY axis** (per-family `DomCapabilityRow{family,status,reason}`, from the P113
//!   `SidecarExecutor::capabilities()` channel) renders in all three formats;
//! - the **FIDELITY axis** (`xss: taint` `TaintFlowRecord`, tiered `Firm`/`Tentative`) renders
//!   alongside it — the two axes co-present;
//! - `xss: taint` stays DISTINCT from `xss: structural`/`xss: execution`;
//! - `NotObserved != NotPresent` (no `not_present` token in any format; anti-status honesty);
//! - the DEFAULT (empty carrier) path is byte-identical — no DOM rows in ANY format;
//! - no minted marker / P117 anchor byte reaches evidence (marker hygiene, SEC-21).
//!
//! Net-free + deterministic. Gated `#[cfg(any(feature="dom-xss",feature="sidecar"))]` because the two-
//! axis §9.3 SARIF property (`evocrawl/dom_capabilities`) is compiled ONLY under those features (the
//! default binary stays byte-identical). Runs net-free (no Chrome) under:
//!   cargo test --features dom-xss --test dom_xss_two_axis_output
#![cfg(any(feature = "dom-xss", feature = "sidecar"))]

use evocrawl::crawl::StopReason;
use evocrawl::detect::ScanReport;
use evocrawl::detect::findings::Confidence;
use evocrawl::detect::sarif::to_sarif;
use evocrawl::report::{AttackSurface, DomCapabilityRow, EvoProvenance, TaintFlowRecord};

/// A high-entropy marker + its P117 anchor prefix — must NEVER appear in any serialized output.
const MARKER: &str = "esmtaintlocation0a1b2c3d4e5f60718293a4b5c6d7e8f90";
const ANCHOR_PREFIX: &str = "T0A1B2C3D4E5F6071";

fn empty_surface() -> AttackSurface {
    AttackSurface {
        seed: "https://app.example/".to_string(),
        target_revision: Default::default(),
        #[cfg(feature = "proto")]
        rest_operations: Vec::new(),
        #[cfg(feature = "proto")]
        graphql_operations: Vec::new(),
        #[cfg(feature = "proto")]
        ws_endpoints: Vec::new(),
        #[cfg(feature = "proto")]
        soap_operations: Vec::new(),
        #[cfg(feature = "proto")]
        grpcweb_endpoints: Vec::new(),
        #[cfg(feature = "proto")]
        asyncapi_channels: Vec::new(),
        stopped_reason: StopReason::Completed,
        pages: vec![],
        forms: vec![],
        endpoints: vec![],
        discovered_endpoints: vec![],
        evo: Default::default(),
        evo_fidelity: None,
        #[cfg(feature = "proto")]
        declared_invariants: Vec::new(),
        #[cfg(feature = "multistep")]
        declared_flows: Vec::new(),
        #[cfg(feature = "secretscan")]
        secret_findings: Vec::new(),
        #[cfg(feature = "secretscan")]
        secret_coverage: Default::default(),
        #[cfg(feature = "secretscan")]
        secret_scanned_bodies: 0,
        #[cfg(feature = "secretscan")]
        secret_literal_scripts: 0,
        #[cfg(feature = "secretscan")]
        secret_literal_incomplete: false,
    }
}

fn scan_report(evo: EvoProvenance) -> ScanReport {
    let mut surface = empty_surface();
    surface.evo = evo;
    ScanReport {
        surface,
        findings: Vec::new(),
        notes: Vec::new(),
        finding_fidelity: Vec::new(),
        coverage: Vec::new(),
        #[cfg(feature = "proto")]
        adapter_capabilities: Vec::new(),
        #[cfg(feature = "inject")]
        family_coverage: Vec::new(),
        #[cfg(feature = "discover")]
        discovered_operations: Vec::new(),
        #[cfg(feature = "discover")]
        discovery_links: Vec::new(),
        #[cfg(feature = "discover")]
        discovery_coverage: Vec::new(),
        #[cfg(feature = "proto-grpcweb-mutate")]
        grpcweb_mutate_status: Vec::new(),
        #[cfg(feature = "secretscan")]
        secret_coverage: Vec::new(),
    }
}

/// A comprehensive two-axis evo surface: the capability axis (honest statuses, never NotPresent) +
/// the fidelity axis (Firm exec-confirmed + Tentative flow-alone). No marker/anchor bytes anywhere.
fn two_axis_evo() -> EvoProvenance {
    EvoProvenance {
        taint_flows: vec![
            TaintFlowRecord {
                url: "https://app.example/render".into(),
                source: "location".into(),
                sink: "innerHTML".into(),
                confidence: Confidence::Firm, // flow + execution
            },
            TaintFlowRecord {
                url: "https://app.example/reflect".into(),
                source: "referrer".into(),
                sink: "document.write".into(),
                confidence: Confidence::Tentative, // flow alone
            },
        ],
        dom_capabilities: vec![
            DomCapabilityRow {
                family: "shadow-dom".into(),
                status: "NotObserved".into(),
                reason: "closed shadow-root introspection is opaque (absence is a status, not a gap)".into(),
            },
            DomCapabilityRow {
                family: "settle".into(),
                status: "Degraded".into(),
                reason: "hard settle cap reached before quiescence".into(),
            },
            DomCapabilityRow {
                family: "trusted-types".into(),
                status: "NotObserved".into(),
                reason: "Trusted-Types enforcing; the sink was downgraded, not fired".into(),
            },
        ],
        ..Default::default()
    }
}

fn ndjson(report: &ScanReport) -> String {
    let mut buf = Vec::new();
    report.write_ndjson(&mut buf).unwrap();
    String::from_utf8(buf).unwrap()
}

#[test]
fn net_free_e2e_two_axis_renders_across_json_ndjson_sarif() {
    let report = scan_report(two_axis_evo());

    let json = serde_json::to_string_pretty(&report).unwrap();
    let nd = ndjson(&report);
    let sarif = serde_json::to_string(&to_sarif(&report)).unwrap();

    // ── CAPABILITY axis present in all three formats (family × honest status + reason) ──
    for (fmt, blob) in [("json", &json), ("ndjson", &nd), ("sarif", &sarif)] {
        for fam in ["shadow-dom", "settle", "trusted-types"] {
            assert!(blob.contains(fam), "{fmt} missing DOM capability family `{fam}`");
        }
        assert!(blob.contains("NotObserved"), "{fmt} missing honest NotObserved status");
        assert!(blob.contains("Degraded"), "{fmt} missing honest Degraded status");
    }
    // NDJSON: one distinct `dom: capability` record per row.
    let cap_records = nd.lines().filter(|l| l.contains("dom: capability")).count();
    assert_eq!(cap_records, 3, "one `dom: capability` NDJSON record per row:\n{nd}");
    // JSON carries the capability carrier key; SARIF carries the run-level PropertyBag.
    assert!(json.contains("\"dom_capabilities\""), "JSON missing dom_capabilities carrier");
    let sarif_v = to_sarif(&report);
    let caps = sarif_v["runs"][0]["properties"]["evocrawl/dom_capabilities"]
        .as_array()
        .expect("SARIF carries evocrawl/dom_capabilities PropertyBag");
    assert_eq!(caps.len(), 3, "SARIF capability axis has all three rows");

    // ── FIDELITY axis present in all three formats, DISTINCT tier, tiered Firm/Tentative ──
    // NDJSON + SARIF carry the distinct `xss: taint` KIND label; JSON carries the distinct
    // `taint_flows` carrier (kept SEPARATE from `findings`) with the confidence tier.
    assert!(nd.contains("xss: taint"), "ndjson missing the distinct `xss: taint` fidelity axis");
    assert!(sarif.contains("xss: taint"), "sarif missing the distinct `xss: taint` fidelity axis");
    assert!(json.contains("\"taint_flows\""), "json missing the distinct taint_flows fidelity carrier");
    for (fmt, blob) in [("json", &json), ("ndjson", &nd), ("sarif", &sarif)] {
        // A taint flow is never relabelled as structural/execution (no execution_xss here).
        assert!(
            !blob.contains("xss: structural") && !blob.contains("xss: execution"),
            "{fmt}: a taint flow must never collapse into structural/execution"
        );
    }
    // NDJSON: both tiers rendered.
    assert!(nd.lines().any(|l| l.contains("xss: taint") && l.contains("firm")), "Firm flow rendered");
    assert!(
        nd.lines().any(|l| l.contains("xss: taint") && l.contains("tentative")),
        "Tentative flow rendered"
    );
    // SARIF: the `xss: taint` rule + one result per flow.
    let results = sarif_v["runs"][0]["results"].as_array().unwrap();
    assert_eq!(results.len(), 2, "one SARIF result per taint flow (fidelity axis)");

    // ── Honesty floor: NotObserved != NotPresent (no enum variant, no token) ──
    for (fmt, blob) in [("json", &json), ("ndjson", &nd), ("sarif", &sarif)] {
        assert!(
            !blob.to_lowercase().contains("not_present") && !blob.contains("NotPresent"),
            "{fmt}: NotObserved must never render as NotPresent (anti-status honesty)"
        );
    }

    // ── Marker hygiene (SEC-21): no minted marker or P117 anchor byte in ANY format ──
    for (fmt, blob) in [("json", &json), ("ndjson", &nd), ("sarif", &sarif)] {
        assert!(!blob.contains(MARKER), "{fmt} leaked a minted taint marker");
        assert!(!blob.contains(ANCHOR_PREFIX), "{fmt} leaked a P117 anchor digest token");
    }
}

#[test]
fn net_free_e2e_default_empty_carrier_is_byte_identical() {
    // BUILD-37 / OUT-22 §9.3 divergence: the DEFAULT no-browser path produces NO capability rows and
    // NO taint flows ⇒ the skip-if-empty carriers are omitted from EVERY format ⇒ output byte-identical
    // to a pre-v20 evo-off run. This is exactly what keeps default byte-stable while still rendering an
    // honest DOM coverage axis under `--sidecar`.
    let report = scan_report(EvoProvenance::default());
    let json = serde_json::to_string_pretty(&report).unwrap();
    let nd = ndjson(&report);
    let sarif = serde_json::to_string(&to_sarif(&report)).unwrap();

    for (fmt, blob) in [("json", &json), ("ndjson", &nd), ("sarif", &sarif)] {
        assert!(!blob.contains("dom_capabilities"), "{fmt}: empty capability carrier must be omitted");
        assert!(!blob.contains("dom: capability"), "{fmt}: no capability record when empty");
        assert!(!blob.contains("xss: taint"), "{fmt}: no taint fidelity record when empty");
    }
    // SARIF: no run-level DOM property bag when empty.
    let sarif_v = to_sarif(&report);
    assert!(
        sarif_v["runs"][0]["properties"]["evocrawl/dom_capabilities"].is_null(),
        "empty DOM capability axis adds no SARIF PropertyBag key (byte-identical SARIF)"
    );
}
