//! A rule that a user declares for a described path still applies after fusion has merged that
//! operation into the observed one, through the built binary.

#![cfg(feature = "bizlogic")]

mod common;

use evocrawl::report::PageEntry;

use common::FixtureServer;

/// `--invariants` names `/users/{id}` as the description does; the surface holds the page `/users/7`,
/// so fusion gives the operation the observed path. The rule must follow it and be probed there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_user_rule_for_a_described_path_follows_it_to_the_observed_path() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    // accepts any amount, negative ones too, and echoes it
    server.register(
        "/users/7",
        std::sync::Arc::new(|request: &common::FixtureRequest| {
            let amount = common::query_param(&request.query, "amount").unwrap_or_default();
            (200, "application/json".to_string(), format!(r#"{{"amount":"{amount}"}}"#))
        }),
    );

    let mut surface = common::blank_surface(&base);
    surface.pages.push(PageEntry { url: format!("{base}/users/7"), status: 200, auth_state: "anonymous".into() });
    let description = serde_json::json!({ "openapi": "3.1.0", "info": { "title": "t", "version": "1" },
        "servers": [{ "url": base }],
        "paths": { "/users/{id}": { "get": {
            "parameters": [
                { "name": "id", "in": "path", "required": true, "schema": { "type": "string" } },
                { "name": "amount", "in": "query", "schema": { "type": "integer" } }],
            "responses": { "200": { "description": "ok" } } } } } });
    let rules = serde_json::json!({ "invariants": [
        { "method": "GET", "path": "/users/{id}", "field": "amount", "kind": "non-negative" }] });

    let dir = std::env::temp_dir();
    let file = |name: &str| dir.join(format!("rule_follows_fusion_{}_{name}.json", std::process::id()));
    let (input, spec, declared, output) = (file("surface"), file("spec"), file("rules"), file("report"));
    std::fs::write(&input, serde_json::to_string(&surface).unwrap()).unwrap();
    std::fs::write(&spec, description.to_string()).unwrap();
    std::fs::write(&declared, rules.to_string()).unwrap();
    let argv = [
        "scan".into(), input.clone().into_os_string(), "--scan".into(), "non-negative".into(),
        "--openapi-spec".into(), spec.clone().into_os_string(), "--invariants".into(), declared.clone().into_os_string(),
        "--format".into(), "json".into(), "-o".into(), output.clone().into_os_string(),
    ] as [std::ffi::OsString; 12];
    let bin = env!("CARGO_BIN_EXE_evocrawl");
    let run = tokio::task::spawn_blocking(move || {
        std::process::Command::new(bin).args(&argv).env("RUST_LOG", "off").output().expect("spawn evocrawl")
    })
    .await
    .unwrap();
    assert!(run.status.success(), "scan failed: {}", String::from_utf8_lossy(&run.stderr));
    let report: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&output).unwrap()).unwrap();
    let _ = [input, spec, declared, output].map(std::fs::remove_file);

    let findings = report["findings"].as_array().expect("findings");
    assert!(
        findings.iter().any(|f| f.to_string().contains("non-negative-violation") && f.to_string().contains("/users/7")),
        "the rule found no operation: findings {findings:?}, coverage {}",
        report["vuln_family_coverage"]
    );
}
