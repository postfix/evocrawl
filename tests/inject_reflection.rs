//! v7.0 Phase 41 — reflection-family oracle integration tests (SSTI-01, CMDI-01).
//!
//! Gated on `inject` (a default `cargo test` sees zero tests here → default build untouched).
//! Net-free: every probe rides the in-process `FixtureServer` through the gated `Harness::inject`
//! door. Fixtures URL-decode the injected query value (the harness `append_pair` percent-encodes it)
//! and emulate a template engine / shell / echo-only app to exercise the materialization oracle and
//! its firing negative controls.

#![cfg(feature = "inject")]

mod common;

use std::sync::Arc;

use url::Url;

use evocrawl::capability::CapabilityStatus;
use evocrawl::detect::candidate::{Candidate, Locus};
use evocrawl::detect::cmdi::CmdiDetector;
use evocrawl::detect::harness::{Harness, Identity};
use evocrawl::detect::ssti::SstiDetector;
use evocrawl::detect::Detector;
use evocrawl::scope::Scope;

use common::FixtureServer;

/// URL-decode a named query param from a raw query string (the harness percent-encodes values).
fn decoded_param(query: &str, name: &str) -> Option<String> {
    url::form_urlencoded::parse(query.as_bytes())
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned())
}

/// Parse the `a` and `b` of the first `{{a*b}}`-style / `$((a*b))` arithmetic in `s`, computing the
/// product. Returns the input with the FIRST arithmetic expression replaced by its product — the
/// shared "engine/shell executed it" emulation.
fn eval_first_arith(s: &str, open: &str, close: &str) -> Option<String> {
    let start = s.find(open)?;
    let after = start + open.len();
    let rel_end = s[after..].find(close)?;
    let inner = &s[after..after + rel_end];
    let (a, b) = inner.split_once('*')?;
    let a: u64 = a.trim().parse().ok()?;
    let b: u64 = b.trim().parse().ok()?;
    let product = (a * b).to_string();
    let end = after + rel_end + close.len();
    Some(format!("{}{}{}", &s[..start], product, &s[end..]))
}

fn harness_for(server: &FixtureServer) -> Harness {
    use std::sync::atomic::AtomicUsize;
    use evocrawl::detect::harness::ScanConfig;
    use evocrawl::ratelimit::HostRateLimiter;
    let seed = Url::parse(&server.base_url()).unwrap();
    let scope = Scope::new(&seed, &[], &[], &[]);
    let budget = 1000usize;
    let config = Arc::new(ScanConfig {
        scope,
        allow_destructive: false,
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(budget)),
        budget_max: budget,
    });
    let identity = Arc::new(Identity::anonymous().unwrap());
    Harness { config, identity }
}

fn query_candidate(url: &str, param: &str) -> Candidate {
    Candidate {
        method: "GET".to_string(),
        url: url.to_string(),
        locus: Locus::QueryParam(param.to_string()),
        endpoint_template: url.to_string(),
    }
}

// ── SSTI ────────────────────────────────────────────────────────────────────

/// SC1: a template engine that evaluates `{{a*b}}` → the SSTI oracle fires Firm on the materialized
/// product (never the literal), and reports `kind:"ssti"` / CWE-1336 + a Supported coverage row.
#[tokio::test]
async fn ssti_fires_on_evaluated_product() {
    let server = FixtureServer::new().await;
    // Vulnerable Jinja2-like engine: renders `{{a*b}}` to its product (arithmetic only).
    server.register(
        "/tpl",
        Arc::new(|req| {
            let raw = decoded_param(&req.query, "name").unwrap_or_default();
            // Evaluate any `{{a*b}}` expression the payload carries.
            let rendered = eval_first_arith(&raw, "{{", "}}").unwrap_or(raw);
            (200, "text/html".into(), format!("<p>Hello {rendered}!</p>"))
        }),
    );
    let url = format!("{}/tpl?name=x", server.base_url());
    let harness = harness_for(&server);
    let det = SstiDetector::new();

    let findings = det
        .run(&query_candidate(&url, "name"), &harness)
        .await
        .unwrap();

    assert_eq!(findings.len(), 1, "SSTI must fire on the evaluated product");
    let f = &findings[0];
    assert_eq!(f.kind, "ssti");
    assert_eq!(f.cwe, Some(1336));
    // The finding is materialization-confirmed (evaluated product), not a bare reflection.
    assert!(f.evidence.contains("evaluated"), "evidence must attest evaluation: {}", f.evidence);
    let cov = det.family_coverage();
    assert_eq!(cov[0].status, CapabilityStatus::Supported);
}

/// SC1: the `{{7*'7'}}` string-repeat fingerprint distinguishes Jinja2 (`7777777`) — the oracle must
/// still fire Firm and label the engine.
#[tokio::test]
async fn ssti_fingerprints_jinja_string_repeat() {
    let server = FixtureServer::new().await;
    server.register(
        "/tpl",
        Arc::new(|req| {
            let raw = decoded_param(&req.query, "name").unwrap_or_default();
            // Arithmetic → product; the fingerprint probe `{{7*'7'}}` → Python string-repeat.
            let rendered = if raw.contains("7*'7'") {
                raw.replace("{{7*'7'}}", "7777777")
            } else {
                eval_first_arith(&raw, "{{", "}}").unwrap_or(raw)
            };
            (200, "text/html".into(), format!("<p>{rendered}</p>"))
        }),
    );
    let url = format!("{}/tpl?name=x", server.base_url());
    let harness = harness_for(&server);
    let det = SstiDetector::new();
    let findings = det.run(&query_candidate(&url, "name"), &harness).await.unwrap();
    assert_eq!(findings.len(), 1);
    assert!(
        findings[0].evidence.contains("jinja2/nunjucks"),
        "engine fingerprint should identify jinja2/nunjucks: {}",
        findings[0].evidence
    );
}

/// SC3: an app that echoes the UNRENDERED payload verbatim MUST NOT fire (negative control).
#[tokio::test]
async fn ssti_echo_negative_control_does_not_fire() {
    let server = FixtureServer::new().await;
    // Echoes the raw payload verbatim (reflection, never evaluation).
    server.register(
        "/echoit",
        Arc::new(|req| {
            let raw = decoded_param(&req.query, "name").unwrap_or_default();
            (200, "text/html".into(), format!("<p>{raw}</p>"))
        }),
    );
    let url = format!("{}/echoit?name=x", server.base_url());
    let harness = harness_for(&server);
    let det = SstiDetector::new();
    let findings = det.run(&query_candidate(&url, "name"), &harness).await.unwrap();
    assert!(findings.is_empty(), "echoed literal payload must not be a finding");
    // Reflection alone → not a firm SSTI; coverage stays NotObserved (never Supported/clean-lie).
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::NotObserved);
}

/// SC1: a logicless engine (consumes `{{...}}` tags without evaluating) → `Unavailable` coverage,
/// never a fabricated finding and never "clean".
#[tokio::test]
async fn ssti_logicless_engine_reports_unavailable() {
    let server = FixtureServer::new().await;
    // Handlebars/Mustache-style: strips `{{...}}` tags, renders nothing between them.
    server.register(
        "/logicless",
        Arc::new(|req| {
            let raw = decoded_param(&req.query, "name").unwrap_or_default();
            let mut out = String::new();
            let mut rest = raw.as_str();
            while let Some(open) = rest.find("{{") {
                out.push_str(&rest[..open]);
                if let Some(close) = rest[open..].find("}}") {
                    rest = &rest[open + close + 2..];
                } else {
                    rest = "";
                }
            }
            out.push_str(rest);
            (200, "text/html".into(), format!("<p>{out}</p>"))
        }),
    );
    let url = format!("{}/logicless?name=x", server.base_url());
    let harness = harness_for(&server);
    let det = SstiDetector::new();
    let findings = det.run(&query_candidate(&url, "name"), &harness).await.unwrap();
    assert!(findings.is_empty(), "a logicless engine cannot confirm arithmetic → no finding");
    assert_eq!(
        det.family_coverage()[0].status,
        CapabilityStatus::Unavailable,
        "logicless engine must be reported Unavailable, never clean"
    );
}

// ── reflected cmdi ────────────────────────────────────────────────────────────

/// SC2: a shell that evaluates `$((a*b))` → the cmdi oracle fires Firm on the materialized product
/// (never the echoed payload); `kind:"cmdi"` / CWE-78; the coverage row is `Degraded` (not Supported).
#[tokio::test]
async fn cmdi_fires_on_command_output() {
    let server = FixtureServer::new().await;
    // Vulnerable app: concatenates the param into a shell command; arithmetic expansion runs.
    server.register(
        "/ping",
        Arc::new(|req| {
            let raw = decoded_param(&req.query, "host").unwrap_or_default();
            let out = eval_first_arith(&raw, "$((", "))").unwrap_or(raw);
            (200, "text/plain".into(), format!("PING output: {out}"))
        }),
    );
    let url = format!("{}/ping?host=x", server.base_url());
    let harness = harness_for(&server);
    let det = CmdiDetector::new();

    let findings = det.run(&query_candidate(&url, "host"), &harness).await.unwrap();
    assert_eq!(findings.len(), 1, "cmdi must fire on the computed command output");
    let f = &findings[0];
    assert_eq!(f.kind, "cmdi");
    assert_eq!(f.cwe, Some(78));
    assert!(!f.evidence.contains("$(("), "evidence must reflect execution, not the echoed expansion: {}", f.evidence);

    // [RT:m1]: top-line status is Degraded (reflected covered; blind Unassessed), never Supported.
    let cov = det.family_coverage();
    assert_eq!(cov[0].family, "cmdi");
    assert_eq!(cov[0].status, CapabilityStatus::Degraded);
    assert_ne!(cov[0].status, CapabilityStatus::Supported);
}

/// SC2: the structured `id` output shape (`uid=…(…) gid=…(`) also confirms Firm.
#[tokio::test]
async fn cmdi_fires_on_structured_id_output() {
    let server = FixtureServer::new().await;
    server.register(
        "/run",
        Arc::new(|req| {
            let raw = decoded_param(&req.query, "cmd").unwrap_or_default();
            // Emulate a shell that runs `id` when the payload injects it (arithmetic disabled here).
            let out = if raw.contains("id") {
                "uid=1000(www) gid=1000(www) groups=1000(www)".to_string()
            } else {
                raw
            };
            (200, "text/plain".into(), out)
        }),
    );
    let url = format!("{}/run?cmd=x", server.base_url());
    let harness = harness_for(&server);
    let det = CmdiDetector::new();
    let findings = det.run(&query_candidate(&url, "cmd"), &harness).await.unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].kind, "cmdi");
    assert!(findings[0].evidence.contains("uid="), "evidence should cite the id shape: {}", findings[0].evidence);
}

/// SC3: an app that echoes the raw payload verbatim MUST NOT fire (negative control).
#[tokio::test]
async fn cmdi_echo_negative_control_does_not_fire() {
    let server = FixtureServer::new().await;
    // Echoes the raw payload (no shell): the `$((a*b))` and `;id` come back literal, never executed.
    server.register(
        "/echoit",
        Arc::new(|req| {
            let raw = decoded_param(&req.query, "host").unwrap_or_default();
            (200, "text/plain".into(), format!("you sent: {raw}"))
        }),
    );
    let url = format!("{}/echoit?host=x", server.base_url());
    let harness = harness_for(&server);
    let det = CmdiDetector::new();
    let findings = det.run(&query_candidate(&url, "host"), &harness).await.unwrap();
    assert!(findings.is_empty(), "echoed payload (no execution) must not be a finding");
    // Probed but nothing executed → still Degraded (reflected-only ceiling), never Supported.
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::Degraded);
}
