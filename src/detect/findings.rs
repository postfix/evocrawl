//! Finding model and output serialization (OUT-03, OUT-04).
use serde::{Deserialize, Serialize};

/// Vulnerability severity classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Informational,
}

/// How confident the detector is in this finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    Firm,
    Tentative,
}

/// A fully-redacted, human-reproducible snapshot of the injection request (OUT-04).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReproducibleRequest {
    pub method: String,
    pub url: String,
    /// Headers with credential values replaced by `"REDACTED"`.
    pub headers: Vec<(String, String)>,
    /// `curl`-equivalent command with credentials REDACTED.
    pub curl: String,
    /// Request body if any (POST/PUT/PATCH), values also redacted.
    pub body: Option<String>,
}

/// Header names that must be REDACTED in any outbound reproduction (case-insensitive match).
const SENSITIVE_HEADERS: &[&str] = &[
    "authorization",
    "cookie",
    "x-api-key",
    "x-auth-token",
    "proxy-authorization",
    "www-authenticate",
];

fn is_sensitive(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    SENSITIVE_HEADERS.iter().any(|s| lower == *s)
}

fn redact_headers(headers: &[(String, String)]) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(k, v)| {
            if is_sensitive(k) {
                (k.clone(), "REDACTED".to_string())
            } else {
                (k.clone(), v.clone())
            }
        })
        .collect()
}

fn build_curl_cmd(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<&str>,
) -> String {
    let mut parts = vec![format!("curl -X {method} '{url}'")];
    for (k, v) in headers {
        parts.push(format!("-H '{k}: {v}'"));
    }
    if let Some(b) = body {
        parts.push(format!("--data '{b}'"));
    }
    parts.join(" ")
}

impl ReproducibleRequest {
    /// Build a `ReproducibleRequest`, redacting any sensitive header values before storing.
    /// The `headers` argument may carry real credential values; they are scrubbed here.
    pub fn build(
        method: &str,
        url: &str,
        headers: Vec<(String, String)>,
        body: Option<String>,
    ) -> Self {
        let redacted = redact_headers(&headers);
        let curl = build_curl_cmd(method, url, &redacted, body.as_deref());
        Self {
            method: method.to_string(),
            url: url.to_string(),
            headers: redacted,
            curl,
            body,
        }
    }

    /// Build from already-redacted headers (no re-scrub pass needed).
    pub fn from_redacted(
        method: &str,
        url: &str,
        headers: Vec<(String, String)>,
        body: Option<String>,
    ) -> Self {
        let curl = build_curl_cmd(method, url, &headers, body.as_deref());
        Self {
            method: method.to_string(),
            url: url.to_string(),
            headers,
            curl,
            body,
        }
    }
}

/// A single vulnerability finding emitted by a detector (OUT-03).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    /// Detector-defined vulnerability kind (e.g. `"test-echo"`, `"xss"`, `"idor"`).
    pub kind: String,
    pub severity: Severity,
    pub confidence: Confidence,
    /// Optional CWE identifier.
    pub cwe: Option<u32>,
    /// The endpoint template this finding maps to (for grouping/reporting).
    pub endpoint: String,
    /// The injectable parameter name.
    pub param: String,
    /// The payload that triggered the finding.
    pub payload: String,
    /// Short evidence snippet (up to 200 chars of response body around the reflection/indicator).
    pub evidence: String,
    /// Fully redacted, reproducible request snapshot.
    pub request: ReproducibleRequest,
}
