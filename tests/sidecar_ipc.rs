//! Deterministic P19 sidecar-IPC tests — run in the DEFAULT `cargo test` gate (no Chrome).
//!
//! These prove the two halves of the protocol WITHOUT a browser:
//!   1. `proto_round_trip_*`: the wire DTOs (`SidecarRequest`/`SidecarResponse`) serialize as
//!      single-line JSON and round-trip (the request the client sends is well-formed).
//!   2. `sidecar_ipc_*`: the core [`SidecarExecutor`] speaks the protocol against a STUB sidecar
//!      (a tiny shell echo, NOT Chrome), maps the canned response 1:1 into a `SequenceOutcome`,
//!      records the reveal map + execution-XSS + discovered URLs, and degrades GRACEFULLY (neutral,
//!      no panic) when the child crashes.
//!
//! The real-Chrome execution-XSS acceptance is the SEPARATE, `#[ignore]`d, `--features sidecar`
//! integration test (tests/sidecar_exec_xss.rs).

use std::path::PathBuf;

use evocrawl::evo::{Action, ElementRef, Executor, Gene, Sequence};
use evocrawl::sidecar_proto::{
    SidecarRequest, SidecarResponse, WireGene, WirePolicy, WireRevealEdge,
};

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

/// A two-fill + one-submit sequence (the shape a form page yields).
fn sample_sequence() -> Sequence {
    Sequence::new(vec![
        Gene::new(
            ElementRef::new("msg"),
            Action::TypeText,
            Some("<img src=x onerror=window.__xss(1)>".to_string()),
        ),
        Gene::new(ElementRef::new("go"), Action::Click, None),
        Gene::new(ElementRef::new("submit#0"), Action::Submit, None),
    ])
}

#[test]
fn proto_round_trip_request_is_single_line() {
    let req = SidecarRequest {
        url: "http://127.0.0.1:8080/app".to_string(),
        genes: vec![
            WireGene {
                element: "msg".to_string(),
                action: "typeText".to_string(),
                value: Some("payload".to_string()),
            },
            WireGene {
                element: "go".to_string(),
                action: "click".to_string(),
                value: None,
            },
        ],
        policy: WirePolicy {
            allowed_hosts: vec!["127.0.0.1:8080".to_string()],
            allow_destructive: true,
            destructive_blocklist: vec!["logout".to_string()],
            rate_per_sec: 3,
        },
        taint_seed: 9,
        taint_markers: vec![],
    };
    let line = serde_json::to_string(&req).unwrap();
    assert!(
        !line.contains('\n'),
        "wire request must be single-line JSON"
    );
    let back: SidecarRequest = serde_json::from_str(&line).unwrap();
    assert_eq!(req, back);
}

#[test]
fn proto_round_trip_response_and_empty_defaults() {
    let resp = SidecarResponse {
        filled: 2,
        submitted: true,
        xss_execution: true,
        xss_detail: vec!["pwned".to_string()],
        reveal_edges: vec![WireRevealEdge {
            trigger: "go".to_string(),
            revealed: vec!["secret".to_string()],
        }],
        ..Default::default()
    };
    let line = serde_json::to_string(&resp).unwrap();
    let back: SidecarResponse = serde_json::from_str(&line).unwrap();
    assert_eq!(resp, back);
    // Forward-compat: a bare `{}` deserializes to all-defaults.
    let empty: SidecarResponse = serde_json::from_str("{}").unwrap();
    assert_eq!(empty, SidecarResponse::default());
}

#[tokio::test]
async fn sidecar_ipc_client_maps_canned_response() {
    let stub = fixture("stub_sidecar.sh");
    // (The fixture is committed executable; re-assert the mode for a fresh checkout.)
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perm = std::fs::metadata(&stub).unwrap().permissions();
        perm.set_mode(0o755);
        std::fs::set_permissions(&stub, perm).unwrap();
    }

    let mut exec = evocrawl::evo::SidecarExecutor::spawn(
        stub.to_str().unwrap(),
        "http://127.0.0.1:8080/app",
        WirePolicy {
            allowed_hosts: vec!["127.0.0.1:8080".to_string()],
            allow_destructive: true,
            ..Default::default()
        },
        7,
    )
    .expect("spawn stub sidecar");

    let seq = sample_sequence();
    let outcome = exec.evaluate(&seq).await;

    // SequenceOutcome mapped 1:1 from the canned wire response.
    assert_eq!(outcome.filled, 2);
    assert!(outcome.submitted);
    assert!(outcome.submit_signals.canary_echo, "PRIMARY signal mapped");
    assert!(outcome.submit_signals.success_2xx);
    assert!(outcome.submit_signals.created_surface);
    assert!(!outcome.submit_signals.redirect_3xx);
    assert_eq!(outcome.new_surface, 1);
    assert!(outcome.state_novel);
    assert_eq!(outcome.invalid, 0);
    assert_eq!(outcome.revealed, vec![ElementRef::new("secret")]);

    // observed_reveal() carries the MutationObserver-derived edge (go → secret).
    let reveal = exec.observed_reveal().expect("reveal map present");
    let edges = reveal.edges();
    assert_eq!(edges.len(), 1);
    assert_eq!(edges[0].0.as_str(), "go");
    assert_eq!(
        edges[0].1.iter().map(|e| e.as_str()).collect::<Vec<_>>(),
        vec!["secret"]
    );

    // Execution-confirmed XSS + frontier feed accumulated.
    assert_eq!(exec.execution_xss().len(), 1);
    assert_eq!(exec.execution_xss()[0].detail, vec!["pwned".to_string()]);
    assert_eq!(
        exec.discovered_urls(),
        &["http://127.0.0.1:9/deep".to_string()]
    );
    assert!(!exec.failed());

    // TAINT (P24): the canned taint_flows maps to a distinct `xss: taint` finding; because the same
    // response also confirmed execution, the honesty tier is Firm (flow+execution).
    assert_eq!(exec.taint_findings().len(), 1);
    let tf = &exec.taint_findings()[0];
    assert_eq!(
        (tf.source.as_str(), tf.sink.as_str()),
        ("location", "innerHTML")
    );
    assert_eq!(tf.confidence, evocrawl::detect::findings::Confidence::Firm);

    // A second evaluation proves the line-delimited loop keeps working.
    let outcome2 = exec.evaluate(&seq).await;
    assert_eq!(outcome2.filled, 2);
    assert!(!exec.failed());

    exec.shutdown().await;
}

#[tokio::test]
async fn sidecar_ipc_client_degrades_gracefully_on_crash() {
    // `/bin/true` exits immediately, closing stdout before replying → the client must surface a
    // NEUTRAL outcome + `failed()`, never a panic.
    let mut exec = evocrawl::evo::SidecarExecutor::spawn(
        "/bin/true",
        "http://127.0.0.1/",
        WirePolicy::default(),
        0,
    )
    .expect("spawn /bin/true");

    let outcome = exec.evaluate(&sample_sequence()).await;
    assert_eq!(
        outcome,
        evocrawl::evo::SequenceOutcome::default(),
        "a crashed sidecar yields a fully neutral outcome"
    );
    assert!(
        exec.failed(),
        "the executor marks itself failed after a crash"
    );

    // A subsequent evaluation stays neutral (no panic, no hang).
    let again = exec.evaluate(&sample_sequence()).await;
    assert_eq!(again, evocrawl::evo::SequenceOutcome::default());
    exec.shutdown().await;
}

#[test]
fn sidecar_spawn_missing_binary_is_err() {
    let err = evocrawl::evo::SidecarExecutor::spawn(
        "/nonexistent/evocrawl-sidecar-xyzzy-404",
        "http://127.0.0.1/",
        WirePolicy::default(),
        0,
    );
    assert!(
        err.is_err(),
        "missing binary spawn is a graceful Err (coordinator falls back)"
    );
}
