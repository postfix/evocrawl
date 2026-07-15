//! SARIF 2.1.0 export for scan reports (OUT-05).
//!
//! [`to_sarif`] reshapes an in-memory [`ScanReport`] into the SARIF 2.1.0 log shape consumed by
//! standard static-analysis / code-scanning tools (e.g. GitHub code scanning). It sends no
//! requests and pulls in no new dependencies — it only maps the report via `serde_json::json!`,
//! so the send-monopoly invariant (ENGINE-02 / REVIEW-03) is preserved (no `reqwest` here).

use serde_json::{json, Value};

use super::findings::{Confidence, Finding, Severity};
use super::ScanReport;

/// SARIF `level` enum value for a severity. The SARIF enum is exactly `none|note|warning|error`.
fn sarif_level(sev: Severity) -> &'static str {
    match sev {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low | Severity::Informational => "note",
    }
}

/// GitHub code-scanning `security-severity` numeric score, as a STRING (their convention).
fn security_severity(sev: Severity) -> &'static str {
    match sev {
        Severity::Critical => "9.0",
        Severity::High => "7.0",
        Severity::Medium => "5.0",
        Severity::Low => "3.0",
        Severity::Informational => "1.0",
    }
}

/// Confidence rendered for `properties.confidence` (`firm|tentative`).
fn confidence_str(c: Confidence) -> &'static str {
    match c {
        Confidence::Firm => "firm",
        Confidence::Tentative => "tentative",
    }
}

/// The CWE MITRE definition URL used as a rule `helpUri`, when the kind carries a CWE.
fn cwe_help_uri(cwe: Option<u32>) -> Option<String> {
    cwe.map(|n| format!("https://cwe.mitre.org/data/definitions/{n}.html"))
}

/// Stable 64-bit FNV-1a hash of `kind|endpoint|param`, hex-encoded, for `partialFingerprints`.
/// Deterministic across runs so CI de-dupes the same logical finding.
fn fingerprint(f: &Finding) -> String {
    let key = format!("{}|{}|{}", f.kind, f.endpoint, f.param);
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325; // FNV offset basis
    for b in key.as_bytes() {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3); // FNV prime
    }
    format!("{hash:016x}")
}

/// Build one SARIF `reportingDescriptor` (rule) from a representative finding of its kind.
fn rule_for(f: &Finding) -> Value {
    let mut rule = json!({
        "id": f.kind,
        "name": f.kind,
        "shortDescription": {
            "text": format!("{} vulnerability detected by evocrawl", f.kind)
        },
        "properties": { "security-severity": security_severity(f.severity) },
    });
    if let Some(uri) = cwe_help_uri(f.cwe) {
        rule["helpUri"] = json!(uri);
    }
    rule
}

/// Build one SARIF `result` from a [`Finding`].
fn result_for(f: &Finding) -> Value {
    let mut props = json!({
        "security-severity": security_severity(f.severity),
        "confidence": confidence_str(f.confidence),
    });
    if let Some(n) = f.cwe {
        props["cwe"] = json!(format!("CWE-{n}"));
    }
    json!({
        "ruleId": f.kind,
        "level": sarif_level(f.severity),
        "message": {
            "text": format!("{} in {} at {}: {}", f.kind, f.param, f.endpoint, f.evidence)
        },
        "locations": [{
            "physicalLocation": {
                "artifactLocation": { "uri": f.request.url }
            }
        }],
        "properties": props,
        "partialFingerprints": { "evocrawl/v1": fingerprint(f) },
    })
}

/// Map a [`ScanReport`] into a valid SARIF 2.1.0 log document.
///
/// Emits a single run whose `tool.driver.rules` are deduped by `finding.kind` (first-seen order),
/// with one `result` per finding.
pub fn to_sarif(report: &ScanReport) -> Value {
    // Dedup rules by kind, preserving first-seen order.
    let mut seen: Vec<&str> = Vec::new();
    let mut rules: Vec<Value> = Vec::new();
    for f in &report.findings {
        if seen.iter().any(|k| *k == f.kind.as_str()) {
            continue;
        }
        seen.push(f.kind.as_str());
        rules.push(rule_for(f));
    }

    let results: Vec<Value> = report.findings.iter().map(result_for).collect();

    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "evocrawl",
                    "informationUri": "https://github.com/postfix/evocrawl",
                    "version": env!("CARGO_PKG_VERSION"),
                    "rules": rules,
                }
            },
            "results": results,
        }],
    })
}
