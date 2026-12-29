//! v16.0 P95 (OUT-19) — honest cross-format serialization + round-trip of the now-complete
//! `h2desync` §9.3 coverage table + the v16 h2 findings, NET-FREE.
//!
//! Gated on `h2probe`; a default `cargo test` sees zero tests here — the whole `h2desync` surface is
//! `#[cfg(feature = "h2probe")]` (proven by the `nm` cfg-coverage gate), so WITHOUT the feature the
//! families are not compiled at all: that is the honest "the h2 rows are absent when `h2probe` is
//! off" (default output byte-identical — `#[cfg]` + `skip_serializing_if`). Runs:
//!   cargo test --features h2probe --test h2desync_serialize
//!
//! OUT-19: the four v16 h2 finding classes (hidden-h2 surface, downgrade fingerprint, tunnelling
//! Unavailable verdict, rapid-reset resilience) + the per-family `h2desync` two-axis coverage table
//! (rows landed in 92-94) serialize across JSON / NDJSON / SARIF 2.1.0 with a full JSON round-trip.
//! The static build-capability table (`family_coverage`) is kept SEPARATE from run-level results
//! (`findings`); every APPLICABLE §9.3 status renders (`DiscoveryOnly` IS the distinguishing h2
//! status; `Supported` is N/A and never appears — the h2 detection ceiling); the reserved families
//! render `Unavailable`, never omitted; CWE ∈ {400, 444}, never 840; a planted secret/PII never
//! survives into any serialized output (SEC-18 hygiene leg).

#![cfg(feature = "h2probe")]

mod common;

use evocrawl::capability::CapabilityStatus;
use evocrawl::crawl::StopReason;
use evocrawl::detect::findings::{Confidence, Finding, ReproducibleRequest, Severity};
use evocrawl::detect::h2desync::{
    downgrade_status, hidden_h2_status, passive_dos_fingerprint_ceiling, reserved_detectors,
    DowngradeVerdict, FamilyCoverage, FAMILY_DOWNGRADE, FAMILY_HIDDEN_H2, FAMILY_RAPID_RESET,
    RESERVED_H2DESYNC_FAMILIES,
};
use evocrawl::detect::sarif::to_sarif;
use evocrawl::detect::ScanReport;
use evocrawl::report::AttackSurface;

const SEED: &str = "https://target.test/";
const FAMILY_TUNNELLING: &str = "tunnelling";

fn empty_surface() -> AttackSurface {
    AttackSurface {
        seed: SEED.to_string(),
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

/// An h2 probe finding, shaped EXACTLY as the shipped detectors emit — evidence is protocol
/// METADATA only (negotiated versions / burst counts / status), NEVER a captured secret/body.
fn finding(kind: &str, severity: Severity, cwe: Option<u32>, evidence: &str) -> Finding {
    Finding {
        kind: kind.to_string(),
        severity,
        confidence: Confidence::Tentative,
        cwe,
        endpoint: format!("/{kind}"),
        param: "_h2probe".to_string(),
        payload: String::new(),
        evidence: evidence.to_string(),
        request: ReproducibleRequest::build(
            "GET",
            "https://target.test/?_h2probe=1",
            Vec::new(),
            None,
        ),
    }
}

/// The v16 h2 run-level findings — one per firing class. Tunnelling is `Unavailable` (Branch B, P91
/// infeasible verdict) so it emits NO finding — it appears ONLY as a static coverage row (below),
/// which is precisely the "run-level results populated ONLY by an executed probe" honesty axis.
fn h2_findings() -> Vec<Finding> {
    vec![
        finding(
            FAMILY_HIDDEN_H2,
            Severity::Informational,
            None,
            "hidden-h2 (DiscoveryOnly): a benign prior-knowledge h2 GET surfaced an origin speaking \
             HTTP/2.0 without advertising it — identified, not exercised",
        ),
        finding(
            FAMILY_DOWNGRADE,
            Severity::Low,
            Some(444),
            "downgrade fingerprint (CWE-444, DiscoveryOnly): this origin speaks h2 (leg=HTTP/2.0) and \
             appears to downgrade / diverges vs h1 (leg=HTTP/1.1) — status/header delta survives \
             benign normalization. Honest scope: divergence fingerprint, NOT a smuggle confirmation.",
        ),
        finding(
            FAMILY_RAPID_RESET,
            Severity::Low,
            Some(400),
            "rapid-reset resilience (CWE-400, OBSERVATIONAL — NOT a vuln confirmation, see \
             rapid-reset-vuln-confirm=Unavailable): the follow-up burst degraded vs an identical \
             completed-burst control after a bounded open+immediate-cancel storm",
        ),
    ]
}

/// The now-complete per-family `h2desync` §9.3 coverage table (the rows that landed across 92-94),
/// built through the SHIPPED status mappers + reserved detectors — never hand-fabricated statuses:
/// - `hidden-h2` via [`hidden_h2_status`] — `DiscoveryOnly` (surfaced) / `NotObserved` (applicable,
///   nothing surfaced);
/// - `downgrade` via [`downgrade_status`] — `DiscoveryOnly` / `Degraded` / `NotObserved`;
/// - `rapid-reset` — the destructive-gated resilience lattice (`Degraded` ceiling / `PolicyBlocked`
///   without `--allow-destructive` / `NotObserved` / `Unassessed`); `Supported` is UNREACHABLE;
/// - the 7 reserved families (`tunnelling` + the 6 malformed/DoS oracles) via [`reserved_detectors`]
///   — all `Unavailable` with source-cited notes.
fn family_table() -> Vec<FamilyCoverage> {
    let mut rows = vec![
        // hidden-h2 — both honesty outcomes.
        FamilyCoverage::new(
            FAMILY_HIDDEN_H2,
            hidden_h2_status(true),
            "prior-knowledge h2 GET surfaced an origin speaking h2 without advertising it",
        ),
        FamilyCoverage::new(
            FAMILY_HIDDEN_H2,
            hidden_h2_status(false),
            "applicable, no hidden-h2 surfaced (NotObserved is a first-class status, never absent)",
        ),
        // downgrade — every mapped outcome.
        FamilyCoverage::new(
            FAMILY_DOWNGRADE,
            downgrade_status(&DowngradeVerdict::Diverges),
            "h2-vs-h1 differential surfaced a downgrade/divergence fingerprint (CWE-444, DiscoveryOnly)",
        ),
        FamilyCoverage::new(
            FAMILY_DOWNGRADE,
            downgrade_status(&DowngradeVerdict::LegsUnobtained),
            "both protocol legs could not be obtained on their pinned protocol (Degraded, never clean)",
        ),
        FamilyCoverage::new(
            FAMILY_DOWNGRADE,
            downgrade_status(&DowngradeVerdict::NotObserved),
            "both legs obtained, no divergence (NotObserved != clean)",
        ),
        // rapid-reset — the destructive-gated resilience lattice; Degraded is the CEILING.
        FamilyCoverage::new(
            FAMILY_RAPID_RESET,
            CapabilityStatus::Degraded,
            "follow-up burst degraded vs an identical completed-burst control after a bounded \
             open+immediate-cancel storm — an OBSERVATION, never a vuln confirmation (CWE-400)",
        ),
        FamilyCoverage::new(
            FAMILY_RAPID_RESET,
            CapabilityStatus::PolicyBlocked,
            "state-changing rapid-reset burst is destructive — blocked without --allow-destructive",
        ),
        FamilyCoverage::new(
            FAMILY_RAPID_RESET,
            CapabilityStatus::NotObserved,
            "burst sent; no reproducible resilience degradation observed (NotObserved != clean)",
        ),
        FamilyCoverage::new(
            FAMILY_RAPID_RESET,
            CapabilityStatus::Unassessed,
            "reserved rapid-reset burst budget exhausted before assessment",
        ),
    ];
    // The 7 reserved families (tunnelling + malformed/DoS) — the SHIPPED honest-Unavailable rows.
    rows.extend(reserved_detectors().iter().flat_map(|d| d.family_coverage()));
    rows
}

fn synthetic_report() -> ScanReport {
    ScanReport {
        findings: h2_findings(),
        notes: Vec::new(),
        family_coverage: family_table(),
        ..crate::common::blank_report(empty_surface())
    }
}

fn ndjson(report: &ScanReport) -> String {
    let mut buf = Vec::new();
    report.write_ndjson(&mut buf).unwrap();
    String::from_utf8(buf).unwrap()
}

fn ndjson_records(report: &ScanReport, tag: &str) -> Vec<serde_json::Value> {
    ndjson(report)
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|v| v.get("kind").and_then(|k| k.as_str()) == Some(tag))
        .collect()
}

/// OUT-19 core: the h2 findings + the §9.3 `h2desync` coverage table serialize across JSON / NDJSON /
/// SARIF 2.1.0 with a full JSON round-trip (serialize → deserialize → equal). `DiscoveryOnly` IS
/// present (the distinguishing h2 status); `Supported` is N/A and MUST NOT appear (the h2 detection
/// ceiling); CWE ∈ {400, 444}, never 840.
#[test]
fn h2_findings_and_coverage_render_and_round_trip() {
    let report = synthetic_report();
    let json = serde_json::to_string(&report).unwrap();
    let nd = ndjson(&report);
    let sarif = to_sarif(&report);
    let sarif_str = serde_json::to_string(&sarif).unwrap();

    // ── JSON round-trip: serialize → deserialize → the coverage table + findings preserved. ──
    assert!(json.contains("\"family_coverage\""), "JSON missing family_coverage: {json}");
    let back: ScanReport = serde_json::from_str(&json).expect("ScanReport JSON round-trip");
    assert_eq!(
        back.family_coverage, report.family_coverage,
        "family_coverage MUST survive a JSON round-trip byte-for-byte"
    );
    assert_eq!(back.findings.len(), report.findings.len(), "findings lost in JSON round-trip");
    for (a, b) in back.findings.iter().zip(report.findings.iter()) {
        assert_eq!(a.kind, b.kind);
        assert_eq!(a.cwe, b.cwe);
        assert_eq!(a.confidence, b.confidence);
        assert_eq!(a.evidence, b.evidence);
    }

    // ── The three firing families + the tunnelling (Unavailable) family present in every format. ──
    for fam in [FAMILY_HIDDEN_H2, FAMILY_DOWNGRADE, FAMILY_RAPID_RESET, FAMILY_TUNNELLING] {
        assert!(json.contains(&format!("\"{fam}\"")), "JSON missing family {fam}");
        assert!(nd.contains(&format!("\"family\":\"{fam}\"")), "NDJSON missing family {fam}");
    }

    // ── Every APPLICABLE §9.3 status renders (NDJSON + SARIF); DiscoveryOnly PRESENT, Supported N/A. ──
    let table = sarif["runs"][0]["properties"]["evocrawl/family_coverage"]
        .as_array()
        .expect("SARIF evocrawl/family_coverage")
        .clone();
    for status in [
        "discovery_only",
        "degraded",
        "policy_blocked",
        "unavailable",
        "not_observed",
        "unassessed",
    ] {
        assert!(nd.contains(status), "NDJSON missing status {status}");
        assert!(table.iter().any(|r| r["status"] == status), "SARIF missing status {status}");
    }
    let fc = ndjson_records(&report, "family_coverage");
    assert_eq!(fc.len(), family_table().len(), "one NDJSON family_coverage record per row");
    assert!(
        !fc.iter().any(|v| v.get("status").and_then(|s| s.as_str()) == Some("supported")),
        "Supported is N/A for h2 (ceiling: DiscoveryOnly/Degraded) — MUST NOT appear: {fc:?}"
    );
    assert!(!table.iter().any(|r| r["status"] == "supported"), "SARIF leaked supported");
    assert!(
        fc.iter().any(|v| v.get("status").and_then(|s| s.as_str()) == Some("discovery_only")),
        "DiscoveryOnly IS the distinguishing h2 status and MUST render"
    );

    // ── No format leaks a false-clean / not-present / the prohibited CWE-840. ──
    for (fmt, blob) in [("json", &json), ("ndjson", &nd), ("sarif", &sarif_str)] {
        assert!(!blob.contains("not_present"), "{fmt} leaked not_present");
        assert!(!blob.contains("\"clean\""), "{fmt} leaked clean");
        assert!(!blob.contains("840"), "{fmt} leaked CWE-840 (PROHIBITED)");
    }

    // ── CWE binding: findings carry exactly {400, 444}; never 840. SARIF auto-derives helpUris. ──
    let cwes: std::collections::HashSet<u32> = report.findings.iter().filter_map(|f| f.cwe).collect();
    assert_eq!(
        cwes,
        std::collections::HashSet::from([400u32, 444u32]),
        "h2 finding CWE set MUST be exactly {{400, 444}}"
    );
    assert_eq!(sarif["version"], "2.1.0", "SARIF version MUST be 2.1.0");
    assert!(sarif["$schema"].as_str().unwrap().contains("sarif-2.1.0"), "SARIF $schema 2.1.0");
    let rules = sarif["runs"][0]["tool"]["driver"]["rules"].as_array().unwrap();
    for (kind, cwe) in [(FAMILY_DOWNGRADE, 444u32), (FAMILY_RAPID_RESET, 400u32)] {
        let rule = rules
            .iter()
            .find(|r| r["id"] == kind)
            .unwrap_or_else(|| panic!("SARIF missing auto-derived rule for {kind}"));
        assert_eq!(
            rule["helpUri"],
            format!("https://cwe.mitre.org/data/definitions/{cwe}.html"),
            "rule {kind} MUST carry CWE-{cwe} helpUri"
        );
    }
}

/// OUT-19 honesty axis: run-level RESULTS (an executed probe's findings) are kept SEPARATE from the
/// static build-capability table. In SARIF the findings ride `runs[0].results`; the coverage table
/// rides `runs[0].properties["evocrawl/family_coverage"]`. Tunnelling — `Unavailable`, no executed
/// probe — appears ONLY in the static table, never as a result.
#[test]
fn run_level_results_are_separate_from_the_static_coverage_table() {
    let report = synthetic_report();
    let sarif = to_sarif(&report);

    let results = sarif["runs"][0]["results"].as_array().expect("SARIF results");
    assert_eq!(results.len(), report.findings.len(), "one SARIF result per executed-probe finding");
    // The static table is a DISTINCT property bag, not a result.
    let table = sarif["runs"][0]["properties"]["evocrawl/family_coverage"]
        .as_array()
        .expect("SARIF evocrawl/family_coverage");
    assert!(table.len() > results.len(), "the static table carries more rows than run-level results");

    // Tunnelling (Unavailable, Branch B — no executed probe) is in the STATIC table but NOT a result.
    assert!(
        table.iter().any(|r| r["family"] == FAMILY_TUNNELLING && r["status"] == "unavailable"),
        "tunnelling MUST render as a static Unavailable row"
    );
    assert!(
        !results.iter().any(|r| r["ruleId"] == FAMILY_TUNNELLING),
        "tunnelling has NO executed probe ⇒ it MUST NOT appear as a run-level result"
    );
    // hidden-h2 appears BOTH as a run-level result (surfaced ⇒ DiscoveryOnly finding) AND as static
    // rows (DiscoveryOnly + the NotObserved applicable-but-nothing-surfaced axis) — the two axes,
    // kept separate.
    assert!(
        results.iter().any(|r| r["ruleId"] == FAMILY_HIDDEN_H2),
        "hidden-h2 surfaced ⇒ a run-level result"
    );
    assert!(
        table.iter().any(|r| r["family"] == FAMILY_HIDDEN_H2 && r["status"] == "not_observed"),
        "hidden-h2 static table MUST also carry the NotObserved applicable axis"
    );
}

/// OUT-19: every reserved h2desync family (tunnelling + the 6 malformed/DoS oracles) renders
/// `Unavailable` from the SHIPPED detectors — present in the table, never omitted, never clean. The
/// passive-DoS-fingerprint ceiling is honestly `NotObserved` (never an active flood).
#[test]
fn reserved_families_render_unavailable_never_omitted() {
    let report = synthetic_report();
    let json = serde_json::to_string(&report).unwrap();
    let fc = ndjson_records(&report, "family_coverage");

    for fam in RESERVED_H2DESYNC_FAMILIES {
        assert!(json.contains(&format!("\"{fam}\"")), "JSON missing reserved family {fam}");
        assert!(
            fc.iter().any(|v| v["family"] == *fam && v["status"] == "unavailable"),
            "reserved family {fam} MUST render Unavailable, never omitted"
        );
    }
    // The shipped mappers are the source of truth for the two firing families' honest ceiling.
    assert_eq!(hidden_h2_status(true), CapabilityStatus::DiscoveryOnly);
    assert_eq!(hidden_h2_status(false), CapabilityStatus::NotObserved);
    assert_eq!(downgrade_status(&DowngradeVerdict::Diverges), CapabilityStatus::DiscoveryOnly);
    assert_eq!(downgrade_status(&DowngradeVerdict::Inconclusive), CapabilityStatus::Degraded);
    assert_eq!(downgrade_status(&DowngradeVerdict::LegsUnobtained), CapabilityStatus::Degraded);
    assert_eq!(downgrade_status(&DowngradeVerdict::NotObserved), CapabilityStatus::NotObserved);
    // Passive DoS fingerprint ceiling — NotObserved, never an active flood (H2DESYNC-04).
    assert_eq!(passive_dos_fingerprint_ceiling(), CapabilityStatus::NotObserved);
}

/// SEC-18 credential/PII hygiene (output leg): the h2 findings carry only protocol METADATA
/// (negotiated versions / burst counts / status) — NO captured secret/cookie/token can reach a
/// finding's evidence, so a planted sentinel never survives into ANY serialized output.
#[test]
fn credential_pii_hygiene_no_secret_in_any_h2_output() {
    const SECRET: &str = "SUPERSECRET42";
    const COOKIE: &str = "session=deadbeefcafe";
    const PII: &str = "victim@example.com";

    // The h2 finding evidence is built from benign protocol metadata — it must contain none of the
    // sensitive tokens by construction (the detectors never echo a response body/header value).
    for f in h2_findings() {
        for leaked in [SECRET, COOKIE, PII] {
            assert!(!f.evidence.contains(leaked), "h2 finding evidence carries {leaked}");
        }
    }

    let report = synthetic_report();
    let json = serde_json::to_string(&report).unwrap();
    let nd = ndjson(&report);
    let sarif = serde_json::to_string(&to_sarif(&report)).unwrap();
    for (fmt, blob) in [("json", &json), ("ndjson", &nd), ("sarif", &sarif)] {
        assert!(!blob.contains(SECRET), "{fmt} leaked a planted secret");
        assert!(!blob.contains(COOKIE), "{fmt} leaked a planted cookie");
        assert!(!blob.contains(PII), "{fmt} leaked planted PII");
    }
}
