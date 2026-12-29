//! SARIF 2.1.0 export for scan reports (OUT-05).
//!
//! [`to_sarif`] reshapes an in-memory [`ScanReport`] into the SARIF 2.1.0 log shape consumed by
//! standard static-analysis / code-scanning tools (e.g. GitHub code scanning). It sends no
//! requests and pulls in no new dependencies — it only maps the report via `serde_json::json!`,
//! so the send-monopoly invariant (ENGINE-02 / REVIEW-03) is preserved (no `reqwest` here).

use serde_json::{Value, json};

use super::ScanReport;
use super::findings::{Confidence, Finding, Severity};
use crate::report::TaintFlowRecord;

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

/// Stable 64-bit FNV-1a hash of `key`, hex-encoded, for `partialFingerprints`. Deterministic across
/// runs so CI de-dupes the same logical finding.
fn fnv1a(key: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325; // FNV offset basis
    for b in key.as_bytes() {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3); // FNV prime
    }
    format!("{hash:016x}")
}

/// Is this an idor finding that was made without a check (the not-found, public or control check
/// was not made, or a control gave no usable answer)? Such a finding is capped, and the detector
/// reports a later fully checked finding of the same endpoint beside it.
fn is_capped_idor(f: &Finding) -> bool {
    f.kind == "idor" && (f.evidence.contains("check not made") || f.evidence.contains("control gave no usable answer"))
}

/// Is this a stored-XSS finding (the evidence of the stored pass of `xss.rs` starts so)?
fn is_stored_xss(f: &Finding) -> bool {
    f.kind == "xss" && f.evidence.starts_with("stored xss")
}

/// Fingerprint a finding by `kind|method|endpoint|param`; a capped idor finding (`|capped`) and a
/// stored-XSS finding (`|stored`) have their own, so code scanning keeps each apart from the checked
/// or reflected finding of the same endpoint.
fn fingerprint(f: &Finding) -> String {
    let variant = if is_capped_idor(f) {
        "|capped"
    } else if is_stored_xss(f) {
        "|stored"
    } else {
        ""
    };
    fnv1a(&format!("{}|{}|{}|{}{variant}", f.kind, f.request.method, f.endpoint, f.param))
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

/// CWE for DOM-based cross-site scripting — the class the `xss: taint` flow evidences.
const TAINT_CWE: u32 = 79;
/// GitHub code-scanning `security-severity` for a DOM-taint flow (medium; CVSS 6.1 base for
/// reflected/DOM XSS). Kept as a STRING per GitHub's convention.
const TAINT_SECURITY_SEVERITY: &str = "6.1";

/// Build the single SARIF `reportingDescriptor` (rule) for the distinct `xss: taint` finding kind
/// (OUT-07). Emitted once when the report carries any DOM-taint flow.
fn taint_rule() -> Value {
    json!({
        "id": TaintFlowRecord::KIND,
        "name": TaintFlowRecord::KIND,
        "shortDescription": {
            "text": "DOM taint flow (black-box marker/substring source→sink) surfaced by evocrawl"
        },
        "helpUri": cwe_help_uri(Some(TAINT_CWE)),
        "properties": { "security-severity": TAINT_SECURITY_SEVERITY },
    })
}

/// Build one SARIF `result` from a [`TaintFlowRecord`] (OUT-07). Rendered HONESTLY: a black-box
/// marker/substring source→sink flow, tiered Firm (flow+execution) / Tentative (flow-alone), and
/// NEVER presented as server-truth execution.
fn taint_result(t: &TaintFlowRecord) -> Value {
    json!({
        "ruleId": TaintFlowRecord::KIND,
        "level": "warning",
        "message": {
            "text": format!(
                "{kind}: DOM taint flow {src} → {sink} ({conf}); black-box marker/substring, \
                 NOT server-truth execution",
                kind = TaintFlowRecord::KIND,
                src = t.source,
                sink = t.sink,
                conf = confidence_str(t.confidence),
            )
        },
        "locations": [{
            "physicalLocation": {
                "artifactLocation": { "uri": t.url }
            }
        }],
        "properties": {
            "security-severity": TAINT_SECURITY_SEVERITY,
            "confidence": confidence_str(t.confidence),
            "cwe": format!("CWE-{TAINT_CWE}"),
            "fidelity": "dom-taint-marker",
        },
        "partialFingerprints": {
            "evocrawl/v1": fnv1a(&format!(
                "{}|{}|{}|{}", TaintFlowRecord::KIND, t.url, t.source, t.sink
            )),
        },
    })
}

/// Map a [`ScanReport`] into a valid SARIF 2.1.0 log document.
///
/// Emits a single run whose `tool.driver.rules` are deduped by `finding.kind` (first-seen order),
/// with one `result` per finding, plus the distinct `xss: taint` rule + one result per DOM-taint
/// flow on the surface (OUT-07). Taint flows live on `surface.evo.taint_flows` (the ScanReport
/// path), so they render here HONESTLY — never as a server-truth finding.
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

    let mut results: Vec<Value> = report.findings.iter().map(result_for).collect();

    // v4 DOM-taint (OUT-07): one `xss: taint` rule + a result per flow, when the surface carries
    // any. Empty on the default no-browser path ⇒ no rule/result added (byte-identical SARIF).
    let taint = &report.surface.evo.taint_flows;
    if !taint.is_empty() {
        rules.push(taint_rule());
        results.extend(taint.iter().map(taint_result));
    }

    // OUT-08: the per-relation §13.3 coverage table (RT:BLOCKER-2) rides as a run-level property bag
    // (`runs[0].properties`) — a freeform PropertyBag, 2.1.0-valid. `RelationCoverage: Serialize`
    // renders each row as {relation, status, note} in the detector's fixed §13.3 order. Empty (no
    // IDOR detector / pre-v5 run) ⇒ no `properties` key added (byte-identical SARIF).
    let mut run = json!({
        "tool": {
            "driver": {
                "name": "evocrawl",
                "informationUri": "https://github.com/postfix/evocrawl",
                "version": env!("CARGO_PKG_VERSION"),
                "rules": rules,
            }
        },
        "results": results,
    });
    // Run-level PropertyBag (`runs[0].properties`) — freeform, 2.1.0-valid: the §13.3 coverage table
    // (OUT-08) and the §9.3 adapter capability table (OUT-09, P38). Each key added only when
    // non-empty; no non-empty key ⇒ no `properties` (byte-identical SARIF for a pre-v6 run).
    let mut props = serde_json::Map::new();
    if !report.coverage.is_empty() {
        props.insert("evocrawl/coverage".to_string(), json!(report.coverage));
    }
    #[cfg(feature = "proto")]
    if !report.adapter_capabilities.is_empty() {
        props.insert(
            "evocrawl/adapter_capabilities".to_string(),
            json!(report.adapter_capabilities),
        );
    }
    // P99 (GRPCWEB-12): the RUNTIME per-endpoint gRPC-Web status axis (§9.3) — DISTINCT from the
    // STATIC `adapter_capabilities` axis. Each covered endpoint's runtime `schema_coverage`
    // (degraded → supported after reflection; PolicyBlocked / NotObserved / Supported / Degraded)
    // rides as its OWN run-level PropertyBag, added only when non-empty ⇒ byte-identical SARIF for a
    // run with no gRPC-Web surface.
    #[cfg(feature = "proto")]
    if !report.surface.grpcweb_endpoints.is_empty() {
        props.insert(
            "evocrawl/grpcweb_runtime_status".to_string(),
            json!(report.surface.grpcweb_endpoints),
        );
    }
    // P106 (OUT-20): the RUNTIME per-endpoint gRPC-Web protobuf-body-mutation status axis (§9.3
    // mutate runtime axis) — DISTINCT from the STATIC `adapter_capabilities` `mutate` row (which
    // stays PolicyBlocked) and from the reflection/import `grpcweb_runtime_status` axis. Rides its
    // OWN run-level PropertyBag, added only when non-empty ⇒ byte-identical SARIF for a run with no
    // mutation family (default + non-mutate builds).
    #[cfg(feature = "proto-grpcweb-mutate")]
    if !report.grpcweb_mutate_status.is_empty() {
        props.insert(
            "evocrawl/grpcweb_mutate_status".to_string(),
            json!(report.grpcweb_mutate_status),
        );
    }
    #[cfg(feature = "secretscan")]
    if !report.surface.secret_coverage.is_complete() {
        props.insert(
            "evocrawl/secret_coverage".to_string(),
            json!(report.surface.secret_coverage),
        );
    }
    #[cfg(feature = "secretscan")]
    if !report.secret_coverage.is_empty() {
        props.insert(
            "evocrawl/secret_coverage_table".to_string(),
            json!(report.secret_coverage),
        );
    }
    #[cfg(feature = "inject")]
    if !report.family_coverage.is_empty() {
        props.insert(
            "evocrawl/family_coverage".to_string(),
            json!(report.family_coverage),
        );
    }
    // v20.0 two-axis §9.3 CAPABILITY axis (OUT-22): the DOM-XSS per-family capability-coverage table
    // (from the P113 `SidecarExecutor::capabilities()` channel) rides as its OWN run-level PropertyBag
    // — the complement of the `xss: taint` fidelity results above. `#[cfg(any(dom-xss,sidecar))]`-gated
    // so this SARIF property is compiled OUT of the default single-static-musl binary (default SARIF
    // byte-identical, proven by the `no_always_compiled_source_diff` guard which strips this cfg), AND
    // a skip-if-empty carrier within a feature build (empty ⇒ no key ⇒ the documented §9.3 divergence;
    // see `report::DomCapabilityRow`).
    #[cfg(any(feature = "dom-xss", feature = "sidecar"))]
    if !report.surface.evo.dom_capabilities.is_empty() {
        props.insert(
            "evocrawl/dom_capabilities".to_string(),
            json!(report.surface.evo.dom_capabilities),
        );
    }
    // v13.0 discovery inventory (OUT-16): discovered operations (two honesty axes: provenance +
    // evidence_status), correlated EffectLinks, and the per-family §9.3 discovery-coverage table —
    // each as a run-level PropertyBag, added only when non-empty ⇒ byte-identical SARIF when
    // discovery is empty. Discovered ops are SURFACE facts, not findings (never a SARIF result).
    #[cfg(feature = "discover")]
    {
        if !report.discovered_operations.is_empty() {
            props.insert(
                "evocrawl/discovered_operations".to_string(),
                json!(report.discovered_operations),
            );
        }
        if !report.discovery_links.is_empty() {
            props.insert(
                "evocrawl/discovery_links".to_string(),
                json!(report.discovery_links),
            );
        }
        if !report.discovery_coverage.is_empty() {
            props.insert(
                "evocrawl/discovery_coverage".to_string(),
                json!(report.discovery_coverage),
            );
        }
    }
    if !props.is_empty() {
        run["properties"] = Value::Object(props);
    }
    // What a detector could not test (`ScanReport::notes`) is one run-level notification of the
    // run's single invocation, which did run to the end. No note ⇒ no `invocations` key
    // (byte-identical SARIF).
    if !report.notes.is_empty() {
        let notifications: Vec<Value> =
            report.notes.iter().map(|n| json!({"level": "note", "message": {"text": n}})).collect();
        run["invocations"] = json!([{"executionSuccessful": true, "toolExecutionNotifications": notifications}]);
    }

    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [run],
    })
}
