//! code-review c6-1: `scan` stops for "no address to test" only after the enrichment passes
//! (`--openapi-spec`, `--soap-wsdl`, ...) have added what they recover, and over every list of the
//! surface that a detector draws its candidates from. Runs the built binary against an in-process
//! fixture server (offline) and looks at the exit status and at what the server received.

mod common;

use std::sync::Arc;

use common::FixtureServer;

type Hits = Arc<parking_lot::Mutex<Vec<(String, String)>>>;

/// A server that answers every path with 200 and records `(method, path)`; with `wsdl`, `/calc?wsdl` is
/// a WSDL whose endpoint is `/calc/service` on this server.
async fn server(wsdl: bool) -> (FixtureServer, Hits) {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    let doc = format!(
        r#"<?xml version="1.0"?><wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/" xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/">
<wsdl:portType name="Calc"><wsdl:operation name="Add"/></wsdl:portType>
<wsdl:binding name="B" type="Calc"><soap:binding style="document" transport="http://schemas.xmlsoap.org/soap/http"/><wsdl:operation name="Add"><soap:operation soapAction="urn:Add"/></wsdl:operation></wsdl:binding>
<wsdl:service name="S"><wsdl:port name="P" binding="B"><soap:address location="{base}/calc/service"/></wsdl:port></wsdl:service></wsdl:definitions>"#
    );
    let hits: Hits = Arc::default();
    let seen = hits.clone();
    server.register_fallback(Arc::new(move |req| {
        seen.lock().push((req.method.clone(), req.path.clone()));
        if wsdl && req.path == "/calc" && req.query.contains("wsdl") {
            (200, "text/xml".to_string(), doc.clone())
        } else {
            (200, "text/html".to_string(), "<html>ok</html>".to_string())
        }
    }));
    (server, hits)
}

/// A surface with one page, at `/` (no address a `--include /api/` filter lets through).
fn surface_json(base: &str) -> String {
    serde_json::json!({
        "seed": base,
        "stopped_reason": "max_pages",
        "pages": [{ "url": format!("{base}/"), "status": 200, "auth_state": "unauthenticated" }],
        "forms": [], "endpoints": [], "discovered_endpoints": []
    })
    .to_string()
}

/// A private directory under `TMPDIR` for the files of one test.
fn dir(name: &str) -> std::path::PathBuf {
    let d = std::path::PathBuf::from(std::env::var("TMPDIR").unwrap()).join(format!("scan_empty_after_enrich_{}_{name}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Run `evocrawl scan <surface> --scan xss <args>`; the exit status and stderr.
async fn scan(base: &str, name: &str, args: &[&str]) -> (std::process::ExitStatus, String) {
    let d = dir(name);
    let surface = d.join("surface.json");
    std::fs::write(&surface, surface_json(base)).unwrap();
    let mut argv: Vec<String> = ["scan", surface.to_str().unwrap(), "--scan", "xss", "--format", "json", "-o", d.join("out.json").to_str().unwrap()]
        .iter()
        .map(|s| s.to_string())
        .collect();
    argv.extend(args.iter().map(|a| a.to_string()));
    let bin = env!("CARGO_BIN_EXE_evocrawl").to_string();
    let output = tokio::task::spawn_blocking(move || {
        std::process::Command::new(bin).args(&argv).env("RUST_LOG", "off").env("TOKIO_WORKER_THREADS", "4").output().unwrap()
    })
    .await
    .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let _ = std::fs::remove_dir_all(&d);
    (output.status, stderr)
}

#[cfg(feature = "proto-openapi")]
fn write_spec(base: &str, name: &str) -> String {
    let spec = serde_json::json!({
        "openapi": "3.0.0", "info": { "title": "t", "version": "1" },
        "servers": [{ "url": base }],
        "paths": { "/api/items": { "get": { "responses": { "200": { "description": "ok" } } } } }
    });
    let path = dir(name).join("spec.json");
    std::fs::write(&path, spec.to_string()).unwrap();
    path.to_str().unwrap().to_string()
}

/// The only address of the scan is one the description names: it is tested, not refused.
#[cfg(feature = "proto-openapi")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_address_from_the_openapi_spec_passes_the_include_filter() {
    let (server, hits) = server(false).await;
    let base = server.base_url();
    let spec = write_spec(&base, "spec_ok");
    let (status, stderr) = scan(&base, "spec_ok_run", &["--include", "/api/", "--openapi-spec", &spec]).await;
    assert!(status.success(), "{stderr}");
    assert!(!stderr.contains("no address"), "{stderr}");
    assert!(hits.lock().iter().any(|(m, p)| m == "GET" && p == "/api/items"), "{:?}", hits.lock());
}

/// A filter that really leaves nothing, with the same spec, is still the error.
#[cfg(feature = "proto-openapi")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_filter_that_leaves_nothing_after_the_spec_is_still_an_error() {
    let (server, hits) = server(false).await;
    let base = server.base_url();
    let spec = write_spec(&base, "spec_none");
    let (status, stderr) = scan(&base, "spec_none_run", &["--include", "/no-such-prefix/", "--openapi-spec", &spec]).await;
    assert!(!status.success(), "{stderr}");
    assert_eq!(stderr.lines().filter(|l| l.contains("leave no address")).count(), 1, "{stderr}");
    assert!(hits.lock().is_empty(), "{:?}", hits.lock());
}

/// The same for an address from a WSDL (`soap_operations`, folded into `discovered_endpoints`).
#[cfg(feature = "proto-soap")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_address_from_the_wsdl_passes_the_include_filter() {
    let (server, hits) = server(true).await;
    let base = server.base_url();
    let (status, stderr) = scan(&base, "wsdl_run", &["--include", "/calc", "--soap-wsdl", &format!("{base}/calc?wsdl")]).await;
    assert!(status.success(), "{stderr}");
    assert!(!stderr.contains("no address"), "{stderr}");
    assert!(hits.lock().iter().any(|(_, p)| p == "/calc"), "{:?}", hits.lock());
}

/// Without any enrichment the check is as before: an error, no request.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_enrichment_a_filter_that_leaves_nothing_is_an_error_with_no_request() {
    let (server, hits) = server(false).await;
    let (status, stderr) = scan(&server.base_url(), "plain", &["--include", "/api/"]).await;
    assert!(!status.success(), "{stderr}");
    assert_eq!(stderr.lines().filter(|l| l.contains("leave no address")).count(), 1, "{stderr}");
    assert!(hits.lock().is_empty(), "{:?}", hits.lock());
}
