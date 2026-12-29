//! v14.0 honest race output + §9.3 coverage (OUT-17, P83 close).
//!
//! Gated on `race`; a default `cargo test` sees zero tests here (default output byte-untouched —
//! the whole `race` surface is `#[cfg(feature="race")]`, proven by the `nm` cfg-coverage gate, so
//! WITHOUT the feature the race families are not compiled at all: that is the honest "`Unavailable`
//! when `race` off"). Runs:
//!   cargo test --features race        --test race_output
//!   cargo test --features race,proto  --test race_output
//!
//! OUT-17: the two race finding classes (`race-limit-overrun` / CWE-367, `race-duplicate-resource`
//! / CWE-362 — including the Tentative balance-TOCTOU leg, which rides the `race-duplicate-resource`
//! kind) + the §9.3 race coverage row serialize across JSON / NDJSON / SARIF 2.1.0 with a full JSON
//! round-trip. Every applicable §9.3 status renders (`DiscoveryOnly` is N/A for race and never
//! appears); `Degraded` is keyed on OBSERVABLE proxies (`< K identities` / rate-limit) with the
//! distinct-connection count declared NON-observable; CWE ∈ {362, 367}, NEVER 840; the balance-TOCTOU
//! coverage honestly reflects its Declared-only / proto-gated composition; and a planted
//! secret/PII never survives into any serialized output (credential/PII hygiene, SEC-16 leg).

#![cfg(feature = "race")]

mod common;

use evocrawl::capability::CapabilityStatus;
use evocrawl::crawl::StopReason;
use evocrawl::detect::findings::{Confidence, Finding, ReproducibleRequest, Severity};
use evocrawl::detect::inject::coverage::FamilyCoverage;
use evocrawl::detect::race::{
    redact_evidence, RaceDuplicateResourceDetector, RaceKnobs, RaceLimitOverrunDetector,
};
use evocrawl::detect::sarif::to_sarif;
use evocrawl::detect::Detector;
use evocrawl::detect::ScanReport;
use evocrawl::report::AttackSurface;

const SEED: &str = "https://target.test/";

/// The two race finding `kind`s + their CWEs, exactly as the oracles emit them. CWE-367 (TOCTOU
/// limit-overrun), CWE-362 (duplicate-resource uniqueness violation AND the Declared balance-TOCTOU
/// leg). NEVER CWE-840 (MITRE-PROHIBITED category).
const KIND_CWE: [(&str, u32); 2] = [("race-limit-overrun", 367), ("race-duplicate-resource", 362)];

/// The two race families' detector `name()`s.
const FAMILIES: [&str; 2] = ["race-limit-overrun", "race-duplicate-resource"];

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

fn finding(kind: &str, cwe: u32, confidence: Confidence, evidence: &str) -> Finding {
    let severity = match confidence {
        Confidence::Firm => Severity::High,
        Confidence::Tentative => Severity::Medium,
    };
    Finding {
        kind: kind.to_string(),
        severity,
        confidence,
        cwe: Some(cwe),
        endpoint: format!("/{kind}"),
        param: "coupon".to_string(),
        payload: "evorace-b-1a2b3c4d0".to_string(),
        evidence: evidence.to_string(),
        request: ReproducibleRequest::build(
            "POST",
            "https://target.test/redeem",
            Vec::new(),
            Some("coupon=evorace-b-1a2b3c4d0".to_string()),
        ),
    }
}

/// A race coverage table exercising the honest lattice: every APPLICABLE §9.3 status. `DiscoveryOnly`
/// is N/A for race (constraint 7) and is deliberately absent. The `Degraded` note keys ONLY on the
/// observable proxies and declares the distinct-connection count non-observable (MA-2); a dedicated
/// row states the balance-TOCTOU Declared-only / proto-gated composition honestly.
fn family_table() -> Vec<FamilyCoverage> {
    vec![
        FamilyCoverage::new(
            "race-limit-overrun",
            CapabilityStatus::Supported,
            "limit-overrun burst confirmed a reproducible over-limit (CWE-367 TOCTOU)",
        ),
        FamilyCoverage::new(
            "race-limit-overrun",
            CapabilityStatus::Degraded,
            "burst weakened via observable proxies (< K supplied identities and/or a non-trivial \
             --rate-limit); distinct-connection count is non-observable",
        ),
        FamilyCoverage::new(
            "race-limit-overrun",
            CapabilityStatus::PolicyBlocked,
            "state-changing burst is destructive — blocked without --allow-destructive",
        ),
        FamilyCoverage::new(
            "race-limit-overrun",
            CapabilityStatus::Unassessed,
            "reserved race burst budget exhausted before assessment",
        ),
        FamilyCoverage::new(
            "race-duplicate-resource",
            CapabilityStatus::Unavailable,
            "no state-changing single-endpoint race candidate on the surface; multi-endpoint/sub-state \
             (CWE-841) + sub-ms + deferred races are Degraded/Unavailable by construction (HTTP/1.1 ceiling)",
        ),
        FamilyCoverage::new(
            "race-duplicate-resource",
            CapabilityStatus::NotObserved,
            "burst sent; no reproducible uniqueness violation observed (NotObserved != clean)",
        ),
        FamilyCoverage::new(
            "race-duplicate-resource",
            CapabilityStatus::Supported,
            "concurrent create produced reproducible duplicate resource ids (CWE-362)",
        ),
        FamilyCoverage::new(
            "race-duplicate-resource",
            CapabilityStatus::Degraded,
            "balance-TOCTOU leg is Declared-only (never inferred): it emits a Tentative signal ONLY \
             behind a user --invariants declaration via the proto-gated declared-invariants carrier; \
             dormant under bare `race`, full behavior under race,proto",
        ),
    ]
}

fn synthetic_report() -> ScanReport {
    ScanReport {
        notes: Vec::new(),
        findings: vec![
            finding(
                "race-limit-overrun",
                367,
                Confidence::Firm,
                "limit-overrun (TOCTOU, CWE-367): baseline redeemed 1/8; burst redeemed 5/8 on 2/3 rounds",
            ),
            finding(
                "race-duplicate-resource",
                362,
                Confidence::Firm,
                "duplicate resource ids from a concurrent create burst (CWE-362 uniqueness violation)",
            ),
            finding(
                "race-duplicate-resource",
                362,
                Confidence::Tentative,
                "balance-TOCTOU (Declared): a concurrent over-draw past the declared ceiling",
            ),
        ],
        family_coverage: family_table(),
        ..crate::common::blank_report(empty_surface())
    }
}

fn ndjson_records(report: &ScanReport, tag: &str) -> Vec<serde_json::Value> {
    let mut buf = Vec::new();
    report.write_ndjson(&mut buf).unwrap();
    String::from_utf8(buf)
        .unwrap()
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|v| v.get("kind").and_then(|k| k.as_str()) == Some(tag))
        .collect()
}

/// OUT-17 core: race finding classes + the §9.3 race coverage row serialize across JSON / NDJSON /
/// SARIF 2.1.0, with a full JSON round-trip (serialize → deserialize → equal), every applicable
/// status present, `DiscoveryOnly` absent (N/A), and CWE ∈ {362, 367} — never 840.
#[test]
fn race_findings_and_coverage_render_and_round_trip() {
    let report = synthetic_report();
    let json = serde_json::to_string(&report).unwrap();
    let nd = {
        let mut buf = Vec::new();
        report.write_ndjson(&mut buf).unwrap();
        String::from_utf8(buf).unwrap()
    };
    let sarif = to_sarif(&report);
    let sarif_str = serde_json::to_string(&sarif).unwrap();

    // ── JSON round-trip: serialize → deserialize → the coverage table + findings are preserved. ──
    assert!(json.contains("\"family_coverage\""), "JSON missing family_coverage: {json}");
    let back: ScanReport = serde_json::from_str(&json).expect("ScanReport JSON round-trip");
    assert_eq!(
        back.family_coverage,
        report.family_coverage,
        "family_coverage MUST survive a JSON round-trip byte-for-byte"
    );
    assert_eq!(back.findings.len(), report.findings.len(), "findings lost in JSON round-trip");
    for (a, b) in back.findings.iter().zip(report.findings.iter()) {
        assert_eq!(a.kind, b.kind);
        assert_eq!(a.cwe, b.cwe);
        assert_eq!(a.confidence, b.confidence);
    }

    // ── Both families present in every format. ──
    for fam in FAMILIES {
        assert!(json.contains(&format!("\"{fam}\"")), "JSON missing family {fam}");
        assert!(nd.contains(&format!("\"family\":\"{fam}\"")), "NDJSON missing family {fam}");
    }

    // ── Every applicable §9.3 status renders (NDJSON + SARIF); DiscoveryOnly is N/A → absent. ──
    let table = sarif["runs"][0]["properties"]["evocrawl/family_coverage"]
        .as_array()
        .expect("SARIF evocrawl/family_coverage")
        .clone();
    for status in ["supported", "degraded", "policy_blocked", "unavailable", "not_observed", "unassessed"] {
        assert!(nd.contains(status), "NDJSON missing status {status}");
        assert!(table.iter().any(|r| r["status"] == status), "SARIF missing status {status}");
    }
    let fc = ndjson_records(&report, "family_coverage");
    assert_eq!(fc.len(), family_table().len(), "one NDJSON family_coverage record per row: {fc:?}");
    assert!(
        !fc.iter().any(|v| v.get("status").and_then(|s| s.as_str()) == Some("discovery_only")),
        "DiscoveryOnly is N/A for race — MUST NOT appear: {fc:?}"
    );
    assert!(!table.iter().any(|r| r["status"] == "discovery_only"), "SARIF leaked discovery_only");

    // ── No format leaks a false-clean / not-present / the prohibited CWE-840. ──
    for (fmt, blob) in [("json", &json), ("ndjson", &nd), ("sarif", &sarif_str)] {
        assert!(!blob.contains("not_present"), "{fmt} leaked not_present");
        assert!(!blob.contains("\"clean\""), "{fmt} leaked clean");
        assert!(!blob.contains("840"), "{fmt} leaked CWE-840 (PROHIBITED)");
    }

    // ── CWE binding: exactly {362, 367}; never 840. SARIF auto-derives each rule's CWE helpUri. ──
    let cwes: std::collections::HashSet<u32> =
        report.findings.iter().filter_map(|f| f.cwe).collect();
    assert_eq!(
        cwes,
        std::collections::HashSet::from([362u32, 367u32]),
        "race CWE set MUST be exactly {{362, 367}}"
    );
    assert!(!cwes.contains(&840), "CWE-840 is MITRE-PROHIBITED");
    assert_eq!(sarif["version"], "2.1.0");
    let rules = sarif["runs"][0]["tool"]["driver"]["rules"].as_array().unwrap();
    for (kind, cwe) in KIND_CWE {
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

    // ── Honesty notes: the observable-proxy Degraded declares distinct-connection count non-observable. ──
    assert!(nd.contains("non-observable"), "Degraded note MUST declare distinct-connection count non-observable");
    // ── The balance-TOCTOU coverage reflects its Declared-only / proto-gated composition honestly. ──
    for (fmt, blob) in [("json", &json), ("ndjson", &nd), ("sarif", &sarif_str)] {
        assert!(blob.contains("balance-TOCTOU"), "{fmt} missing balance-TOCTOU coverage note");
        assert!(blob.contains("Declared-only"), "{fmt} balance note MUST state Declared-only");
        assert!(blob.contains("race,proto"), "{fmt} balance note MUST state the proto-gated composition");
    }
}

/// OUT-17 honesty ground: BEFORE any burst a real race detector reports the honest `Unavailable`
/// status (no race-able candidate / precondition absent) — never a false clean, never omitted. This
/// ties the synthetic round-trip table above to what the shipped detectors actually emit; combined
/// with the `nm` cfg-coverage gate (race symbols absent from the default rlib) it realizes the full
/// "`Unavailable` when `race` off / no candidate" contract.
#[test]
fn real_detectors_report_unavailable_before_any_burst() {
    for cov in [
        RaceLimitOverrunDetector::new(RaceKnobs::default(), Vec::new()).family_coverage(),
        RaceDuplicateResourceDetector::new(RaceKnobs::default(), Vec::new()).family_coverage(),
    ] {
        assert_eq!(cov.len(), 1);
        let v = serde_json::to_value(&cov[0]).unwrap();
        assert_eq!(v["status"], "unavailable", "honest default MUST be unavailable, never clean");
        assert_ne!(v["status"], "not_present");
        assert_ne!(v["status"], "clean");
    }
}

/// SEC-16 (credential/PII hygiene, output leg): a planted secret / cookie / email that a target
/// echoes back and that rides a finding's evidence is `redact_evidence`-scrubbed BEFORE it enters
/// the report, so it never survives into ANY serialized output (JSON / NDJSON / SARIF).
#[test]
fn planted_secret_never_reaches_serialized_output() {
    let raw = "accepted; Set-Cookie: session=SUPERSECRET42; contact=victim@example.com; token=abc123deadbeef";
    let evidence = redact_evidence(raw);
    assert!(evidence.contains("REDACTED"), "redaction must fire");
    assert!(!evidence.contains("SUPERSECRET42"));
    assert!(!evidence.contains("victim@example.com"));

    let mut report = synthetic_report();
    report.findings.push(finding("race-limit-overrun", 367, Confidence::Firm, &evidence));

    let json = serde_json::to_string(&report).unwrap();
    let nd = {
        let mut buf = Vec::new();
        report.write_ndjson(&mut buf).unwrap();
        String::from_utf8(buf).unwrap()
    };
    let sarif = serde_json::to_string(&to_sarif(&report)).unwrap();
    for (fmt, blob) in [("json", &json), ("ndjson", &nd), ("sarif", &sarif)] {
        assert!(!blob.contains("SUPERSECRET42"), "{fmt} leaked a planted secret");
        assert!(!blob.contains("victim@example.com"), "{fmt} leaked planted PII");
        assert!(!blob.contains("abc123deadbeef"), "{fmt} leaked a planted token");
    }
}
