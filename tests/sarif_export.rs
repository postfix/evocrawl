//! OUT-05: SARIF 2.1.0 export tests — structure, level mapping, security-severity, CWE,
//! stable fingerprints, and an end-to-end CLI smoke through the real binary.

use evocrawl::crawl::StopReason;
use evocrawl::detect::ScanReport;
use evocrawl::detect::findings::{Confidence, Finding, ReproducibleRequest, Severity};
use evocrawl::detect::sarif::to_sarif;
use evocrawl::report::{AttackSurface, EvoProvenance, TaintFlowRecord};

fn empty_surface(seed: &str) -> AttackSurface {
    AttackSurface {
        seed: seed.to_string(),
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
    }
}

fn finding(
    kind: &str,
    severity: Severity,
    cwe: Option<u32>,
    endpoint: &str,
    param: &str,
) -> Finding {
    Finding {
        kind: kind.to_string(),
        severity,
        confidence: Confidence::Firm,
        cwe,
        endpoint: endpoint.to_string(),
        param: param.to_string(),
        payload: "<payload>".to_string(),
        evidence: "reflected in response".to_string(),
        request: ReproducibleRequest {
            method: "GET".to_string(),
            url: format!("https://example.test{endpoint}?{param}=<payload>"),
            headers: vec![],
            curl: "curl ...".to_string(),
            body: None,
        },
    }
}

fn report_with(findings: Vec<Finding>) -> ScanReport {
    ScanReport {
        surface: empty_surface("https://example.test/"),
        findings,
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

#[test]
fn sarif_valid_structure() {
    let report = report_with(vec![
        finding("xss", Severity::High, Some(79), "/search", "q"),
        finding("idor", Severity::High, Some(639), "/item/{id}", "id"),
        // second xss → rule must dedupe by kind (2 distinct kinds ⇒ 2 rules)
        finding("xss", Severity::Medium, Some(79), "/profile", "name"),
    ]);
    let v = to_sarif(&report);

    assert_eq!(
        v["$schema"],
        "https://json.schemastore.org/sarif-2.1.0.json"
    );
    assert_eq!(v["version"], "2.1.0");

    let driver = &v["runs"][0]["tool"]["driver"];
    assert_eq!(driver["name"], "evocrawl");
    assert_eq!(
        driver["informationUri"],
        "https://github.com/postfix/evocrawl"
    );
    assert_eq!(driver["version"], env!("CARGO_PKG_VERSION"));

    // results: one per finding.
    let results = v["runs"][0]["results"].as_array().unwrap();
    assert_eq!(results.len(), 3);

    // rules: deduped by kind (xss, idor) ⇒ 2.
    let rules = driver["rules"].as_array().unwrap();
    assert_eq!(rules.len(), 2);
    let ids: Vec<&str> = rules.iter().map(|r| r["id"].as_str().unwrap()).collect();
    assert!(ids.contains(&"xss"));
    assert!(ids.contains(&"idor"));

    // A result has the required SARIF fields.
    let r0 = &results[0];
    assert_eq!(r0["ruleId"], "xss");
    assert!(r0["message"]["text"].is_string());
    assert_eq!(
        r0["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "https://example.test/search?q=<payload>"
    );
}

#[test]
fn sarif_level_mapping() {
    let report = report_with(vec![
        finding("xss", Severity::High, Some(79), "/a", "p"),
        finding("info", Severity::Informational, None, "/b", "q"),
        finding("csrf", Severity::Medium, None, "/c", "r"),
        finding("weak", Severity::Low, None, "/d", "s"),
        finding("crit", Severity::Critical, None, "/e", "t"),
    ]);
    let v = to_sarif(&report);
    let results = v["runs"][0]["results"].as_array().unwrap();
    assert_eq!(results[0]["level"], "error"); // High
    assert_eq!(results[1]["level"], "note"); // Informational
    assert_eq!(results[2]["level"], "warning"); // Medium
    assert_eq!(results[3]["level"], "note"); // Low
    assert_eq!(results[4]["level"], "error"); // Critical
}

#[test]
fn sarif_security_severity() {
    let report = report_with(vec![finding("xss", Severity::High, Some(79), "/a", "p")]);
    let v = to_sarif(&report);
    let r0 = &v["runs"][0]["results"][0];
    assert_eq!(r0["properties"]["security-severity"], "7.0");
    // string, not number (GitHub code-scanning convention)
    assert!(r0["properties"]["security-severity"].is_string());
    // rule carries it too
    assert_eq!(
        v["runs"][0]["tool"]["driver"]["rules"][0]["properties"]["security-severity"],
        "7.0"
    );
}

#[test]
fn sarif_cwe_present() {
    let report = report_with(vec![finding("xss", Severity::High, Some(79), "/a", "p")]);
    let v = to_sarif(&report);
    let r0 = &v["runs"][0]["results"][0];
    assert_eq!(r0["properties"]["cwe"], "CWE-79");
    // helpUri on the rule points to the CWE definition.
    assert_eq!(
        v["runs"][0]["tool"]["driver"]["rules"][0]["helpUri"],
        "https://cwe.mitre.org/data/definitions/79.html"
    );

    // A finding without a CWE omits the property.
    let no_cwe = report_with(vec![finding("info", Severity::Low, None, "/b", "q")]);
    let v2 = to_sarif(&no_cwe);
    assert!(v2["runs"][0]["results"][0]["properties"]["cwe"].is_null());
}

#[test]
fn sarif_fingerprint_stable() {
    let f = finding("xss", Severity::High, Some(79), "/search", "q");
    let v1 = to_sarif(&report_with(vec![f.clone()]));
    let v2 = to_sarif(&report_with(vec![f]));
    let fp1 = &v1["runs"][0]["results"][0]["partialFingerprints"]["evocrawl/v1"];
    let fp2 = &v2["runs"][0]["results"][0]["partialFingerprints"]["evocrawl/v1"];
    assert!(fp1.is_string());
    assert_eq!(fp1, fp2);

    // A different (kind|endpoint|param) yields a different fingerprint.
    let other = to_sarif(&report_with(vec![finding(
        "xss",
        Severity::High,
        Some(79),
        "/other",
        "q",
    )]));
    assert_ne!(
        fp1,
        &other["runs"][0]["results"][0]["partialFingerprints"]["evocrawl/v1"]
    );
}

#[test]
fn sarif_cli_smoke() {
    use std::process::Command;

    // Write a minimal (findings-free) attack surface the binary can scan.
    let surface = AttackSurface {
        seed: "https://example.test/".to_string(),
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
    };
    let dir = std::env::temp_dir();
    let path = dir.join(format!("evocrawl_sarif_smoke_{}.json", std::process::id()));
    std::fs::write(&path, serde_json::to_string(&surface).unwrap()).unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_evocrawl"))
        .arg("scan")
        .arg(&path)
        .arg("--format")
        .arg("sarif")
        .output()
        .expect("run evocrawl scan");

    let _ = std::fs::remove_file(&path);
    assert!(
        out.status.success(),
        "scan failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let v: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("stdout parses as JSON (SARIF)");
    assert_eq!(v["version"], "2.1.0");
    assert_eq!(
        v["$schema"],
        "https://json.schemastore.org/sarif-2.1.0.json"
    );
    assert_eq!(v["runs"][0]["tool"]["driver"]["name"], "evocrawl");
    assert!(v["runs"][0]["results"].is_array());
}

// ── OUT-07: v4 honest-label output (cross-object BOLA + `xss: taint`) ────────────────────────────

/// A cross-object BOLA finding as the IDOR detector actually emits it (kind `idor`, CWE-639) — the
/// evidence names the reader / owner-evidence / leaked-id triple.
fn bola_cross_object_finding() -> Finding {
    let mut f = finding("idor", Severity::High, Some(639), "/order/{id}", "id");
    f.evidence = "cross-object BOLA at /order/{id}: reader='userA' enumerated + read \
                  other='userB's private object(s) id[1041,1043] (similarity 0.99); \
                  enforcement-witness=true; userC-confirmed"
        .to_string();
    f
}

/// A ScanReport whose surface carries DOM-taint flows (the sidecar path), plus arbitrary findings.
fn report_with_taint(findings: Vec<Finding>, taint: Vec<TaintFlowRecord>) -> ScanReport {
    let mut surface = empty_surface("https://example.test/");
    surface.evo = EvoProvenance {
        taint_flows: taint,
        ..Default::default()
    };
    ScanReport {
        surface,
        findings,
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

#[test]
fn sarif_bola_cross_object_renders_as_idor_cwe639_with_triad() {
    let report = report_with(vec![bola_cross_object_finding()]);
    let v = to_sarif(&report);

    // Rule: idor, CWE-639 helpUri.
    let rules = v["runs"][0]["tool"]["driver"]["rules"].as_array().unwrap();
    let idor_rule = rules.iter().find(|r| r["id"] == "idor").expect("idor rule");
    assert_eq!(
        idor_rule["helpUri"],
        "https://cwe.mitre.org/data/definitions/639.html"
    );

    // Result: ruleId idor, CWE-639, and the reader/owner-evidence/leaked-id triple in the message.
    let r0 = &v["runs"][0]["results"][0];
    assert_eq!(r0["ruleId"], "idor");
    assert_eq!(r0["properties"]["cwe"], "CWE-639");
    let msg = r0["message"]["text"].as_str().unwrap();
    assert!(
        msg.contains("cross-object BOLA"),
        "triad evidence in message: {msg}"
    );
    assert!(msg.contains("reader='userA'"), "reader named: {msg}");
    assert!(msg.contains("other='userB'"), "owner-evidence named: {msg}");
    assert!(msg.contains("id[1041,1043]"), "leaked ids named: {msg}");
}

#[test]
fn sarif_dom_taint_renders_as_distinct_xss_taint_rule_and_result() {
    let taint = vec![
        TaintFlowRecord {
            url: "https://example.test/render".to_string(),
            source: "location".to_string(),
            sink: "innerHTML".to_string(),
            confidence: Confidence::Tentative,
        },
        TaintFlowRecord {
            url: "https://example.test/eval".to_string(),
            source: "referrer".to_string(),
            sink: "eval".to_string(),
            confidence: Confidence::Firm,
        },
    ];
    // Mix an xss detector finding in to prove taint is a DISTINCT kind, not folded into `xss`.
    let report = report_with_taint(
        vec![finding("xss", Severity::High, Some(79), "/search", "q")],
        taint,
    );
    let v = to_sarif(&report);

    // Schema envelope.
    assert_eq!(
        v["$schema"],
        "https://json.schemastore.org/sarif-2.1.0.json"
    );
    assert_eq!(v["version"], "2.1.0");

    // A distinct `xss: taint` rule exists alongside `xss`, with the CWE-79 helpUri.
    let rules = v["runs"][0]["tool"]["driver"]["rules"].as_array().unwrap();
    let ids: Vec<&str> = rules.iter().map(|r| r["id"].as_str().unwrap()).collect();
    assert!(ids.contains(&"xss"), "structural xss rule present: {ids:?}");
    assert!(
        ids.contains(&"xss: taint"),
        "distinct taint rule present: {ids:?}"
    );
    let taint_rule = rules.iter().find(|r| r["id"] == "xss: taint").unwrap();
    assert_eq!(
        taint_rule["helpUri"],
        "https://cwe.mitre.org/data/definitions/79.html"
    );

    // Two taint results (Tentative + Firm), each honestly labelled, warning level, CWE-79.
    let results = v["runs"][0]["results"].as_array().unwrap();
    let taint_results: Vec<&serde_json::Value> = results
        .iter()
        .filter(|r| r["ruleId"] == "xss: taint")
        .collect();
    assert_eq!(taint_results.len(), 2, "one result per flow");
    for r in &taint_results {
        assert_eq!(r["level"], "warning");
        assert_eq!(r["properties"]["cwe"], "CWE-79");
        assert_eq!(r["properties"]["fidelity"], "dom-taint-marker");
        let msg = r["message"]["text"].as_str().unwrap();
        assert!(msg.contains("xss: taint"), "distinct label: {msg}");
        assert!(msg.contains("→"), "source→sink arrow: {msg}");
        // Honesty guard (OUT-07): never presented as server-truth execution.
        assert!(
            msg.contains("NOT server-truth") && msg.contains("black-box"),
            "honest fidelity note: {msg}"
        );
    }
    // Firm/Tentative tiers preserved.
    let confs: Vec<&str> = taint_results
        .iter()
        .map(|r| r["properties"]["confidence"].as_str().unwrap())
        .collect();
    assert!(
        confs.contains(&"tentative") && confs.contains(&"firm"),
        "both tiers: {confs:?}"
    );
}

#[test]
fn sarif_no_taint_flows_adds_no_taint_rule() {
    // Default no-browser path: no taint flows ⇒ no `xss: taint` rule/result (byte-identical SARIF).
    let report = report_with(vec![finding("xss", Severity::High, Some(79), "/a", "p")]);
    let v = to_sarif(&report);
    let rules = v["runs"][0]["tool"]["driver"]["rules"].as_array().unwrap();
    assert!(
        rules.iter().all(|r| r["id"] != "xss: taint"),
        "no taint rule when no flows"
    );
    let results = v["runs"][0]["results"].as_array().unwrap();
    assert!(
        results.iter().all(|r| r["ruleId"] != "xss: taint"),
        "no taint results when no flows"
    );
}

// ── OUT-08: v5 relation finding kinds + coverage property bag render honestly ────────────────────

/// A cross-tenant `SECURITY_BOUNDARY_VIOLATION_VALIDATED` finding as the IDOR detector emits it
/// (High, CWE-639) renders with the correct rule id, SARIF level `error`, and CWE.
#[test]
fn sarif_v5_boundary_violation_renders_high_cwe639() {
    let f = finding(
        "security_boundary_violation_validated",
        Severity::High,
        Some(639),
        "/orders/{id}",
        "id",
    );
    let v = to_sarif(&report_with(vec![f]));
    let rule = v["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == "security_boundary_violation_validated")
        .expect("v5 boundary-violation rule present");
    assert!(rule["helpUri"].as_str().unwrap().contains("639.html"));
    let res = &v["runs"][0]["results"][0];
    assert_eq!(res["ruleId"], "security_boundary_violation_validated");
    assert_eq!(res["level"], "error"); // High → error
    assert_eq!(res["properties"]["cwe"], "CWE-639");
}

/// A read-only BFLA `SUSPICIOUS_ACCESS_DIFFERENTIAL` finding (Medium, CWE-285) renders with the
/// correct rule id, SARIF level `warning`, confidence, and CWE.
#[test]
fn sarif_v5_suspicious_access_differential_renders_cwe285() {
    let mut f = finding(
        "suspicious_access_differential",
        Severity::Medium,
        Some(285),
        "/admin/{id}",
        "id",
    );
    f.confidence = Confidence::Tentative;
    let v = to_sarif(&report_with(vec![f]));
    let res = &v["runs"][0]["results"][0];
    assert_eq!(res["ruleId"], "suspicious_access_differential");
    assert_eq!(res["level"], "warning"); // Medium → warning
    assert_eq!(res["properties"]["cwe"], "CWE-285");
    assert_eq!(res["properties"]["confidence"], "tentative");
}

/// A report WITHOUT coverage (empty) adds NO `properties` bag to the run (SARIF back-compat).
#[test]
fn sarif_no_coverage_adds_no_properties() {
    let v = to_sarif(&report_with(vec![finding(
        "idor",
        Severity::High,
        Some(639),
        "/a",
        "id",
    )]));
    assert!(
        v["runs"][0].get("properties").is_none(),
        "empty coverage ⇒ no run properties (byte-identical SARIF)"
    );
}

/// A capped idor finding (a check was not made) and a later checked one of the same endpoint are two
/// alerts: their `partialFingerprints` differ, and each stays stable.
#[test]
fn sarif_capped_idor_fingerprint_differs_from_the_checked_one() {
    let fp = |evidence: &str| {
        let mut f = finding("idor", Severity::Medium, Some(639), "/api/order/{id}", "seg2");
        f.evidence = evidence.to_string();
        let v = to_sarif(&report_with(vec![f]));
        v["runs"][0]["results"][0]["partialFingerprints"]["evocrawl/v1"].clone()
    };
    let checked = fp("cross-object BOLA at /api/order/{id}: id[1002] (similarity 1.00)");
    for note in ["public check not made", "not-found check not made", "control gave no usable answer", "userC check not made", "ctrlB2 check not made"] {
        let capped = fp(&format!("cross-object BOLA at /api/order/{{id}}: id[1002] (similarity 1.00); {note}"));
        assert_ne!(capped, checked, "{note}");
        assert_eq!(capped, fp(&format!("another text; {note}")), "{note}: stable");
    }
    // a note about an absent control is not a capped check
    assert_eq!(checked, fp("id[1003]; no userC — personalization not excluded"));
}

/// A GET and a POST of one kind, endpoint and parameter are two findings: their fingerprints differ.
#[test]
fn sarif_fingerprint_differs_by_request_method() {
    let fp = |method: &str| {
        let mut f = finding("sqli", Severity::High, Some(89), "/search", "q");
        f.request.method = method.to_string();
        let v = to_sarif(&report_with(vec![f]));
        v["runs"][0]["results"][0]["partialFingerprints"]["evocrawl/v1"].clone()
    };
    assert_ne!(fp("GET"), fp("POST"));
    assert_eq!(fp("POST"), fp("POST"), "stable");
}

/// A capped idor finding still differs from the checked one when the method is in the fingerprint.
#[test]
fn sarif_capped_idor_still_differs_with_the_method_in_the_fingerprint() {
    let fp = |evidence: &str| {
        let mut f = finding("idor", Severity::Medium, Some(639), "/api/order/{id}", "seg2");
        f.evidence = evidence.to_string();
        let v = to_sarif(&report_with(vec![f]));
        v["runs"][0]["results"][0]["partialFingerprints"]["evocrawl/v1"].clone()
    };
    assert_ne!(fp("id[1002]; public check not made"), fp("id[1002]"));
}
