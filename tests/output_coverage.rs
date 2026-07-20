//! OUT-08 — the §13.3 relation coverage table renders honestly across JSON / NDJSON / SARIF.
//!
//! RT:BLOCKER-2: EXACTLY the 8 §13.3 rows appear in EVERY format (Privileged + Delegated =
//! `v5_not_assessed`); a non-exercised applicable relation (e.g. CrossTenant with no tenant-B
//! principal) is reported as `capability_unavailable`, never silently omitted. Net-free: `run_scan`
//! over an empty surface makes no requests but still threads the detector's coverage onto the report.

use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use url::Url;

use evocrawl::auth::{Auth, AuthScope};
use evocrawl::crawl::StopReason;
use evocrawl::detect::harness::{Identity, ScanConfig};
use evocrawl::detect::idor::{IdorDetector, RelationTrial, RelationTrials};
use evocrawl::detect::sarif::to_sarif;
use evocrawl::detect::{DetectorRegistry, ScanReport, run_scan};
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::report::AttackSurface;
use evocrawl::scope::Scope;

const SEED: &str = "http://target.test:8080/";

fn empty_surface() -> AttackSurface {
    AttackSurface {
        seed: SEED.to_string(),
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
        stopped_reason: StopReason::Completed,
        pages: vec![],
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

fn config() -> Arc<ScanConfig> {
    let seed = Url::parse(SEED).unwrap();
    Arc::new(ScanConfig {
        scope: Scope::new(&seed, &[], &[], &[]),
        allow_destructive: false,
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(10_000)),
        budget_max: 10_000,
    })
}

fn authed(label: &str) -> Arc<Identity> {
    let seed = Url::parse(SEED).unwrap();
    Arc::new(
        Identity::authenticated(
            label,
            Auth::Bearer(format!("{label}-t")),
            AuthScope::new(&seed),
            Default::default(),
            None,
        )
        .unwrap(),
    )
}

/// Run a scan over an empty surface with an IDOR detector configured with `relations`.
async fn scan_with(relations: RelationTrials) -> ScanReport {
    let mut registry = DetectorRegistry::new();
    registry.register(Box::new(
        IdorDetector::new(vec![], Arc::new(Identity::anonymous().unwrap()))
            .with_cross_object(None, 5, 10, 10_000)
            .with_relations(relations),
    ));
    run_scan(empty_surface(), registry, config(), authed("owner"))
        .await
        .unwrap()
}

/// Look up a coverage row's `status` string in a serde_json value array of {relation,status,note}.
fn status_of<'a>(cov: &'a serde_json::Value, relation: &str) -> &'a str {
    cov.as_array()
        .unwrap()
        .iter()
        .find(|r| r["relation"] == relation)
        .unwrap_or_else(|| panic!("relation {relation} missing from coverage"))["status"]
        .as_str()
        .unwrap()
}

// ── JSON ────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn json_carries_exactly_8_rows_with_default_labels() {
    let report = scan_with(RelationTrials {
        cross_tenant: None,
        lower_role: None,
        revoked: None,
    })
    .await;
    let v = serde_json::to_value(&report).unwrap();
    let cov = &v["coverage"];
    let rows = cov.as_array().expect("coverage array present in JSON");
    assert_eq!(rows.len(), 8, "exactly the 8 §13.3 rows (RT:BLOCKER-2)");

    // Baseline v4 relations always assessed.
    assert_eq!(status_of(cov, "owner"), "assessed");
    assert_eq!(status_of(cov, "anonymous"), "assessed");
    // Privileged + Delegated ALWAYS v5-not-assessed.
    assert_eq!(status_of(cov, "privileged"), "v5_not_assessed");
    assert_eq!(status_of(cov, "delegated"), "v5_not_assessed");
    // A non-exercised APPLICABLE relation is reported (capability_unavailable), NEVER omitted.
    assert_eq!(status_of(cov, "cross_tenant"), "capability_unavailable");
    assert_eq!(status_of(cov, "lower_role"), "capability_unavailable");
    assert_eq!(status_of(cov, "peer_same_tenant"), "capability_unavailable");
    // Revoked defaults to not-assessed (operator-gated), never "clean".
    assert_eq!(status_of(cov, "revoked"), "not_assessed");

    // Every row carries a human-readable note.
    for r in rows {
        assert!(
            r["note"].as_str().is_some_and(|s| !s.is_empty()),
            "row missing note: {r}"
        );
    }
}

#[tokio::test]
async fn json_reflects_assessed_labels_when_trials_configured() {
    let relations = RelationTrials {
        cross_tenant: Some(RelationTrial {
            trial: authed("trialB"),
            control: Some(authed("ctrlB2")),
        }),
        lower_role: Some(RelationTrial {
            trial: authed("trialLow"),
            control: Some(authed("ctrlLow2")),
        }),
        revoked: Some(authed("revoked")),
    };
    let report = scan_with(relations).await;
    let v = serde_json::to_value(&report).unwrap();
    let cov = &v["coverage"];
    assert_eq!(cov.as_array().unwrap().len(), 8);
    assert_eq!(status_of(cov, "cross_tenant"), "assessed");
    assert_eq!(status_of(cov, "lower_role"), "assessed");
    assert_eq!(status_of(cov, "revoked"), "assessed");
    // Privileged/Delegated remain v5-not-assessed regardless of trials.
    assert_eq!(status_of(cov, "privileged"), "v5_not_assessed");
    assert_eq!(status_of(cov, "delegated"), "v5_not_assessed");
}

#[tokio::test]
async fn default_report_without_idor_detector_omits_coverage() {
    // An empty registry (no IDOR detector) ⇒ empty coverage ⇒ omitted from JSON (back-compat).
    let registry = DetectorRegistry::new();
    let report = run_scan(empty_surface(), registry, config(), authed("owner"))
        .await
        .unwrap();
    let v = serde_json::to_value(&report).unwrap();
    assert!(
        v.get("coverage").is_none(),
        "coverage must be omitted when empty (skip_serializing_if)"
    );
}

// ── NDJSON ──────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn ndjson_emits_8_coverage_records() {
    let report = scan_with(RelationTrials {
        cross_tenant: None,
        lower_role: None,
        revoked: None,
    })
    .await;
    let mut buf = Vec::new();
    report.write_ndjson(&mut buf).unwrap();
    let text = String::from_utf8(buf).unwrap();

    let cov_rows: Vec<serde_json::Value> = text
        .lines()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
        .filter(|v| v["kind"] == "coverage")
        .collect();
    assert_eq!(
        cov_rows.len(),
        8,
        "exactly 8 coverage NDJSON records (RT:BLOCKER-2)"
    );

    let relations: Vec<&str> = cov_rows
        .iter()
        .map(|r| r["relation"].as_str().unwrap())
        .collect();
    for expected in [
        "owner",
        "peer_same_tenant",
        "anonymous",
        "cross_tenant",
        "lower_role",
        "revoked",
        "privileged",
        "delegated",
    ] {
        assert!(
            relations.contains(&expected),
            "NDJSON missing coverage row {expected}"
        );
    }
    // Every coverage record carries relation/status/note + the kind tag.
    for r in &cov_rows {
        assert!(r["status"].as_str().is_some());
        assert!(r["note"].as_str().is_some());
    }
}

// ── SARIF 2.1.0 ───────────────────────────────────────────────────────────────

#[tokio::test]
async fn sarif_carries_coverage_property_bag() {
    let report = scan_with(RelationTrials {
        cross_tenant: None,
        lower_role: None,
        revoked: None,
    })
    .await;
    let sarif = to_sarif(&report);

    // 2.1.0 envelope intact.
    assert_eq!(sarif["version"], "2.1.0");
    let run = &sarif["runs"][0];
    let cov = &run["properties"]["evocrawl/coverage"];
    let rows = cov.as_array().expect("coverage property bag on the run");
    assert_eq!(rows.len(), 8, "exactly 8 §13.3 rows in SARIF property bag");
    assert_eq!(status_of(cov, "privileged"), "v5_not_assessed");
    assert_eq!(status_of(cov, "delegated"), "v5_not_assessed");
    assert_eq!(status_of(cov, "cross_tenant"), "capability_unavailable");
}

// ── BUILD-10: coverage rendering is deterministic (fixed §13.3 order, byte-identical) ─────────

#[tokio::test]
async fn coverage_rendering_is_deterministic() {
    let a = scan_with(RelationTrials {
        cross_tenant: None,
        lower_role: None,
        revoked: None,
    })
    .await;
    let b = scan_with(RelationTrials {
        cross_tenant: None,
        lower_role: None,
        revoked: None,
    })
    .await;

    // Fixed §13.3 order across runs.
    let order = |r: &ScanReport| -> Vec<String> {
        serde_json::to_value(r).unwrap()["coverage"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x["relation"].as_str().unwrap().to_string())
            .collect()
    };
    assert_eq!(
        order(&a),
        vec![
            "owner",
            "peer_same_tenant",
            "anonymous",
            "cross_tenant",
            "lower_role",
            "revoked",
            "privileged",
            "delegated",
        ]
    );
    assert_eq!(order(&a), order(&b), "coverage order must be deterministic");

    // Byte-identical JSON + SARIF coverage across runs.
    let ja = serde_json::to_string(&serde_json::to_value(&a).unwrap()["coverage"]).unwrap();
    let jb = serde_json::to_string(&serde_json::to_value(&b).unwrap()["coverage"]).unwrap();
    assert_eq!(ja, jb);
    assert_eq!(
        to_sarif(&a)["runs"][0]["properties"]["evocrawl/coverage"],
        to_sarif(&b)["runs"][0]["properties"]["evocrawl/coverage"],
    );
}
