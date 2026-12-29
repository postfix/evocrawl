//! End-to-end CLI test for scan-time identity configuration (Phase 12 gap-closure, IDOR-01).
//!
//! Proves that `evocrawl scan ... --scan idor --auth-bearer <owner> --idor-auth-bearer <other>`
//! wires two real identities through the actual binary and produces an `idor` finding — and that
//! omitting the second identity yields no IDOR finding (single-identity no-op).
//!
//! Deterministic + network-free: the `FixtureServer` runs in-process on loopback; the built binary
//! (`CARGO_BIN_EXE_evocrawl`) connects to it over 127.0.0.1 as a subprocess.

mod common;

use std::sync::Arc;

use evocrawl::crawl::StopReason;
use evocrawl::report::{AttackSurface, PageEntry};

use common::{FixtureRequest, FixtureServer, Handler};

const JSON: &str = "application/json";

/// VULNERABLE object endpoint: any authenticated bearer gets the object; no bearer → 401.
/// No per-object ownership check → cross-identity read succeeds → IDOR.
fn object_handler(id: u32) -> Handler {
    Arc::new(move |req: &FixtureRequest| {
        let has_bearer = req.headers.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("authorization")
                && v.trim().to_ascii_lowercase().starts_with("bearer ")
        });
        if has_bearer {
            (
                200,
                JSON.to_string(),
                format!("{{\"id\":{id},\"data\":\"secret-{id}\"}}"),
            )
        } else {
            (
                401,
                JSON.to_string(),
                "{\"error\":\"unauthorized\"}".to_string(),
            )
        }
    })
}

/// Write a minimal attack-surface JSON (a single id-shaped page) to a unique temp file.
fn write_surface(base: &str, page: &str) -> std::path::PathBuf {
    let surface = AttackSurface {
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
        pages: vec![PageEntry {
            url: page.to_string(),
            status: 200,
            auth_state: "authenticated".to_string(),
        }],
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
    let json = serde_json::to_string(&surface).unwrap();
    let path = std::env::temp_dir().join(format!(
        "evocrawl_idor_cli_{}_{}.json",
        std::process::id(),
        base.rsplit(':').next().unwrap_or("0"),
    ));
    std::fs::write(&path, json).unwrap();
    path
}

/// Run the built binary's `scan` subcommand, writing findings to a temp `-o` file (so tracing logs
/// on stdout never contaminate the JSON), and return the parsed report value.
async fn run_scan_cli(surface: &std::path::Path, extra_args: &[&str]) -> serde_json::Value {
    let out_path = surface.with_extension("out.json");
    let mut args: Vec<String> = vec![
        "scan".to_string(),
        surface.to_string_lossy().to_string(),
        "--scan".to_string(),
        "idor".to_string(),
        "--format".to_string(),
        "json".to_string(),
        "-o".to_string(),
        out_path.to_string_lossy().to_string(),
    ];
    args.extend(extra_args.iter().map(|s| s.to_string()));

    // std::process (blocking) on the blocking pool so the runtime keeps driving the fixture server.
    let bin = env!("CARGO_BIN_EXE_evocrawl").to_string();
    let status = tokio::task::spawn_blocking(move || {
        std::process::Command::new(bin)
            .args(&args)
            .env("RUST_LOG", "off")
            .status()
            .expect("failed to spawn evocrawl binary")
    })
    .await
    .expect("spawn_blocking join failed");
    assert!(
        status.success(),
        "evocrawl scan exited non-zero: {status:?}"
    );

    let data = std::fs::read_to_string(&out_path).expect("scan output file missing");
    let _ = std::fs::remove_file(&out_path);
    let _ = std::fs::remove_file(surface);
    serde_json::from_str(&data).expect("scan output is not valid JSON")
}

fn idor_findings(report: &serde_json::Value) -> Vec<&serde_json::Value> {
    report
        .get("findings")
        .and_then(|f| f.as_array())
        .map(|arr| {
            arr.iter()
                .filter(|f| f.get("kind").and_then(|k| k.as_str()) == Some("idor"))
                .collect()
        })
        .unwrap_or_default()
}

/// Positive: two bearer identities via the CLI → an `idor` finding appears in the JSON output.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn idor_cli_two_identities_fires() {
    let server = FixtureServer::new().await;
    server.register("/idor/object/1", object_handler(1));
    server.register("/idor/object/2", object_handler(2));
    let base = server.base_url();

    // Owner (owner-a) replays object/2 (owner-b's object) → cross-identity read succeeds → IDOR.
    let page = format!("{base}/idor/object/2");
    let surface = write_surface(&base, &page);

    let report = run_scan_cli(
        &surface,
        &["--auth-bearer", "owner-a", "--idor-auth-bearer", "owner-b"],
    )
    .await;

    let findings = idor_findings(&report);
    assert_eq!(
        findings.len(),
        1,
        "expected exactly one idor finding, report: {report}"
    );
    let f = findings[0];
    assert_eq!(f.get("kind").and_then(|k| k.as_str()), Some("idor"));
    assert_eq!(f.get("cwe").and_then(|c| c.as_u64()), Some(639));
}

/// Negative: no second identity → IDOR is a single-identity no-op → zero idor findings.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn idor_cli_single_identity_no_finding() {
    let server = FixtureServer::new().await;
    server.register("/idor/object/1", object_handler(1));
    server.register("/idor/object/2", object_handler(2));
    let base = server.base_url();

    let page = format!("{base}/idor/object/2");
    let surface = write_surface(&base, &page);

    let report = run_scan_cli(&surface, &["--auth-bearer", "owner-a"]).await;

    let findings = idor_findings(&report);
    assert!(
        findings.is_empty(),
        "expected no idor finding without a second identity, got: {findings:?}"
    );
}

/// Run the built binary's `scan` and return only the process exit status (does not assert success).
/// Used to prove a bad `--*-lifecycle` value is rejected.
async fn scan_cli_status(
    surface: &std::path::Path,
    extra_args: &[&str],
) -> std::process::ExitStatus {
    let out_path = surface.with_extension("out.json");
    let mut args: Vec<String> = vec![
        "scan".to_string(),
        surface.to_string_lossy().to_string(),
        "--scan".to_string(),
        "idor".to_string(),
        "-o".to_string(),
        out_path.to_string_lossy().to_string(),
    ];
    args.extend(extra_args.iter().map(|s| s.to_string()));
    let bin = env!("CARGO_BIN_EXE_evocrawl").to_string();
    let status = tokio::task::spawn_blocking(move || {
        std::process::Command::new(bin)
            .args(&args)
            .env("RUST_LOG", "off")
            .status()
            .expect("failed to spawn evocrawl binary")
    })
    .await
    .expect("spawn_blocking join failed");
    let _ = std::fs::remove_file(&out_path);
    let _ = std::fs::remove_file(surface);
    status
}

/// PRINCIPAL-01 / SC2 end-to-end: the new relation flags (`--tenant`, `--idor-role`,
/// `--idor-tenant`, `--idor-lifecycle`) are accepted by the CLI and change NO scan behavior — the
/// same cross-identity IDOR finding still fires, identical to the attribute-free run.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn idor_cli_relation_flags_accepted_and_finding_unchanged() {
    let server = FixtureServer::new().await;
    server.register("/idor/object/1", object_handler(1));
    server.register("/idor/object/2", object_handler(2));
    let base = server.base_url();

    let page = format!("{base}/idor/object/2");
    let surface = write_surface(&base, &page);

    let report = run_scan_cli(
        &surface,
        &[
            "--auth-bearer",
            "owner-a",
            "--tenant",
            "A",
            "--idor-auth-bearer",
            "owner-b",
            "--idor-tenant",
            "B",
            "--idor-role",
            "low",
            "--idor-lifecycle",
            "active",
        ],
    )
    .await;

    let findings = idor_findings(&report);
    assert_eq!(
        findings.len(),
        1,
        "relation attrs must not change the finding set, report: {report}"
    );
    assert_eq!(findings[0].get("cwe").and_then(|c| c.as_u64()), Some(639));
}

/// The `--idor-lifecycle` value is validated: an unrecognized value is rejected (non-zero exit),
/// while `active`/`revoked` (case-insensitive) are accepted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn idor_cli_invalid_lifecycle_is_rejected() {
    let server = FixtureServer::new().await;
    server.register("/idor/object/1", object_handler(1));
    server.register("/idor/object/2", object_handler(2));
    let base = server.base_url();
    let page = format!("{base}/idor/object/2");
    let surface = write_surface(&base, &page);

    let status = scan_cli_status(
        &surface,
        &[
            "--auth-bearer",
            "owner-a",
            "--idor-auth-bearer",
            "owner-b",
            "--idor-lifecycle",
            "bogus",
        ],
    )
    .await;
    assert!(
        !status.success(),
        "an invalid --idor-lifecycle value must be rejected (non-zero exit)"
    );
}
