//! Follow-ups of `src/main.rs`, through the built binary: the coverage row of a native-h2
//! reflection that was not tried, and the start line of `--allow-destructive`.

mod common;

use evocrawl::crawl::StopReason;
use evocrawl::report::AttackSurface;

/// A surface with the page `{base}/page` and the given further pages (a gRPC-Web path among them
/// is recovered as an endpoint by the scan).
fn surface(base: &str, more_pages: Vec<String>) -> AttackSurface {
    AttackSurface {
        seed: base.to_string(),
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
        stopped_reason: StopReason::MaxPages,
        pages: std::iter::once(format!("{base}/page")).chain(more_pages).map(|url| evocrawl::report::PageEntry { url, status: 200, auth_state: "anonymous".into() }).collect(),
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

/// Run `evocrawl scan` on `surface`; returns (stderr, the JSON report).
async fn scan(name: &str, surface: &AttackSurface, args: &[&str]) -> (String, serde_json::Value) {
    let dir = std::env::temp_dir();
    let input = dir.join(format!("main_followups_{}_{name}.json", std::process::id()));
    let output = dir.join(format!("main_followups_{}_{name}.out.json", std::process::id()));
    std::fs::write(&input, serde_json::to_string(surface).unwrap()).unwrap();
    let mut argv: Vec<String> = vec!["scan".into(), input.to_string_lossy().into(), "--format".into(), "json".into(), "-o".into(), output.to_string_lossy().into()];
    argv.extend(args.iter().map(|s| s.to_string()));
    let bin = env!("CARGO_BIN_EXE_evocrawl").to_string();
    let out = tokio::task::spawn_blocking(move || {
        std::process::Command::new(bin).args(&argv).env("RUST_LOG", "off").output().expect("spawn evocrawl")
    })
    .await
    .unwrap();
    assert!(out.status.success(), "scan failed: {}", String::from_utf8_lossy(&out.stderr));
    let report = serde_json::from_str(&std::fs::read_to_string(&output).expect("report")).expect("json");
    let _ = (std::fs::remove_file(&input), std::fs::remove_file(&output));
    (String::from_utf8_lossy(&out.stderr).into_owned(), report)
}

/// The native-h2 reflection of a service whose reflection path is excluded is not tried: a row says
/// so, with the reason. (The service address itself stays in the surface.)
#[cfg(feature = "proto-h2-reflect")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_native_reflection_that_was_not_tried_has_its_row_in_the_report() {
    let server = common::FixtureServer::new().await;
    let base = server.base_url();
    let (stderr, report) = scan("native", &surface(&base, vec![format!("{base}/pkg.Svc/Echo")]), &["--scan", "xss", "--exclude", "ServerReflection"]).await;
    let rows = report["adapter_capabilities"].as_array().expect("adapter_capabilities");
    let row = rows.iter().find(|r| r["capability"] == "reflect-native-h2").unwrap_or_else(|| panic!("no reflect-native-h2 row; stderr: {stderr}; grpcweb rows: {:?}", rows.iter().filter(|r| r["adapter"] == "grpcweb").collect::<Vec<_>>()));
    let note = row["note"].as_str().unwrap();
    assert!(note.contains("not tried") && note.contains("out of scope") && note.contains("pkg.Svc"), "{note}");
}

/// The start line of `--allow-destructive` names this scan's marker prefix: `evo` and the 4 tag
/// characters that every marker of the scan carries.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_start_line_of_allow_destructive_shows_the_scan_tag_and_nothing_more() {
    let server = common::FixtureServer::new().await;
    let base = server.base_url();
    let (stderr, _) = scan("tag", &surface(&base, vec![]), &["--scan", "xss", "--allow-destructive"]).await;
    let line = stderr.lines().find(|l| l.contains("marks what it writes")).unwrap_or_else(|| panic!("no start line: {stderr}"));
    let tag = line.split("with the characters ").nth(1).unwrap().split_whitespace().next().unwrap();
    assert!(tag.len() == 4 && tag.chars().all(|c| c.is_ascii_digit() || c.is_ascii_lowercase()), "{line}");
    assert_eq!(line, format!("evocrawl: this scan marks what it writes with the characters {tag} (usually evo{tag}); markup it stores on the website is not removed."));
}
