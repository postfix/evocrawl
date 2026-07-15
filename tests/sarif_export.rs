//! OUT-05: SARIF 2.1.0 export tests — structure, level mapping, security-severity, CWE,
//! stable fingerprints, and an end-to-end CLI smoke through the real binary.

use evocrawl::crawl::StopReason;
use evocrawl::detect::findings::{Confidence, Finding, ReproducibleRequest, Severity};
use evocrawl::detect::sarif::to_sarif;
use evocrawl::detect::ScanReport;
use evocrawl::report::AttackSurface;

fn empty_surface(seed: &str) -> AttackSurface {
    AttackSurface {
        seed: seed.to_string(),
        stopped_reason: StopReason::Completed,
        pages: vec![],
        forms: vec![],
        endpoints: vec![],
        discovered_endpoints: vec![],
        evo: Default::default(),
        evo_fidelity: None,
    }
}

fn finding(kind: &str, severity: Severity, cwe: Option<u32>, endpoint: &str, param: &str) -> Finding {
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
        finding_fidelity: Vec::new(),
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

    assert_eq!(v["$schema"], "https://json.schemastore.org/sarif-2.1.0.json");
    assert_eq!(v["version"], "2.1.0");

    let driver = &v["runs"][0]["tool"]["driver"];
    assert_eq!(driver["name"], "evocrawl");
    assert_eq!(driver["informationUri"], "https://github.com/postfix/evocrawl");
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
    assert_ne!(fp1, &other["runs"][0]["results"][0]["partialFingerprints"]["evocrawl/v1"]);
}

#[test]
fn sarif_cli_smoke() {
    use std::process::Command;

    // Write a minimal (findings-free) attack surface the binary can scan.
    let surface = AttackSurface {
        seed: "https://example.test/".to_string(),
        stopped_reason: StopReason::Completed,
        pages: vec![],
        forms: vec![],
        endpoints: vec![],
        discovered_endpoints: vec![],
        evo: Default::default(),
        evo_fidelity: None,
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
    assert_eq!(v["$schema"], "https://json.schemastore.org/sarif-2.1.0.json");
    assert_eq!(v["runs"][0]["tool"]["driver"]["name"], "evocrawl");
    assert!(v["runs"][0]["results"].is_array());
}
