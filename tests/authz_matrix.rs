//! Integration tests for the Phase-30 widened relational-authz matrix (AUTHZ-01..05).
//!
//! All tests are deterministic and in-process (`FixtureServer` — no external network), each fixture
//! registered per test. The FP-defeating discipline mirrors `bola_integration.rs`: the harness
//! `owner` is the positive-control legitimate owner (tenant A / high-context) whose objects are
//! fingerprinted; the widened trials (`trialB`/`trialLow`/`revoked`) are the attackers. A relation
//! finding is EARNED — matched noise/isolation control + enforcement/took-effect witness, else it is
//! capped or suppressed. No fabricated policy: absent a satisfied §13.7(3) boundary the verdict is
//! `SUSPICIOUS_ACCESS_DIFFERENTIAL`, not `POLICY_VIOLATION`.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use url::Url;

use evocrawl::auth::{Auth, AuthScope};
use evocrawl::crawl::StopReason;
use evocrawl::detect::candidate::{Candidate, Locus};
use evocrawl::detect::findings::{Confidence, Finding, Severity};
use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
use evocrawl::detect::idor::{IdorDetector, RelationTrial, RelationTrials};
use evocrawl::detect::relation::{CoverageStatus, RelationClass};
use evocrawl::detect::{Detector, DetectorRegistry, run_scan};
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::report::{AttackSurface, PageEntry};
use evocrawl::scope::Scope;

use common::{FixtureRequest, FixtureServer};

const JSON: &str = "application/json";

// ── Helpers ───────────────────────────────────────────────────────────────────

fn surface_from_urls(seed: &str, pages: &[&str]) -> AttackSurface {
    AttackSurface {
        seed: seed.to_string(),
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
        pages: pages
            .iter()
            .map(|u| PageEntry {
                url: u.to_string(),
                status: 200,
                auth_state: "authenticated".to_string(),
            })
            .collect(),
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

fn scan_config(scope: Scope, budget: usize) -> Arc<ScanConfig> {
    Arc::new(ScanConfig {
        scope,
        allow_destructive: false,
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(budget)),
        budget_max: budget,
    })
}

fn authed(label: &str, token: &str, seed: &Url) -> Arc<Identity> {
    Arc::new(
        Identity::authenticated(
            label,
            Auth::Bearer(token.to_string()),
            AuthScope::new(seed),
            Default::default(),
            None,
        )
        .unwrap(),
    )
}

fn anon() -> Arc<Identity> {
    Arc::new(Identity::anonymous().unwrap())
}

fn bearer_of(req: &FixtureRequest) -> Option<String> {
    req.headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
        .and_then(|(_, v)| {
            v.trim()
                .strip_prefix("Bearer ")
                .or_else(|| v.trim().strip_prefix("bearer "))
                .map(str::to_string)
        })
}

/// A tenant-namespaced private object body, distinct per id (a genuine leak = the trial sees these
/// exact bytes). Carries a `"tenant"` marker so the ≥2-namespace RT:MAJOR-2 clause can observe it.
fn tenant_obj(tenant: &str, id: u64) -> String {
    let blob: String = (0..30)
        .map(|i| format!("s{id}t{i}"))
        .collect::<Vec<_>>()
        .join(" ");
    format!("{{\"tenant\":\"{tenant}\",\"doc\":{id},\"blob\":\"{blob}\"}}")
}

/// A generic private object (no tenant marker), distinct per id — for the BFLA / lifecycle fixtures.
fn obj(tag: &str, id: u64) -> String {
    let blob: String = (0..30)
        .map(|i| format!("s{id}t{i}"))
        .collect::<Vec<_>>()
        .join(" ");
    format!("{{\"tag\":\"{tag}\",\"obj\":{id},\"blob\":\"{blob}\"}}")
}

fn forbidden() -> (u16, String, String) {
    (
        403,
        JSON.to_string(),
        "{\"error\":\"forbidden\"}".to_string(),
    )
}
fn unauthorized() -> (u16, String, String) {
    (
        401,
        JSON.to_string(),
        "{\"error\":\"unauthorized\"}".to_string(),
    )
}

#[allow(clippy::too_many_arguments)]
async fn scan_relations(
    server: &FixtureServer,
    owner: Arc<Identity>,
    pages: &[&str],
    relations: RelationTrials,
    reserved_budget: usize,
) -> Vec<Finding> {
    let seed = Url::parse(&server.base_url()).unwrap();
    let scope = Scope::new(&seed, &[], &[], &[]);
    let surface = surface_from_urls(&server.base_url(), pages);
    let config = scan_config(scope, 10_000);

    let mut registry = DetectorRegistry::new();
    registry.register(Box::new(
        IdorDetector::new(vec![], anon())
            .with_cross_object(None, 5, 10, reserved_budget)
            .with_relations(relations),
    ));

    run_scan(surface, registry, config, owner)
        .await
        .unwrap()
        .findings
}

/// Cross-tenant leak fixture at `prefix` (`{prefix}/2001` base): `2002` is owner(tenant A)'s private
/// object that `trialB`(B) also reads (LEAK); `2004` is a tenant-B object (namespace evidence).
/// `ctrlb2_sees` toggles the globally-shared variant (ctrlB2 also reads A's object at 2002).
fn register_xtenant_leak(server: &FixtureServer, prefix: &str, ctrlb2_sees: bool) {
    server.register(
        &format!("{prefix}/2001"),
        Arc::new(|req: &FixtureRequest| match bearer_of(req).as_deref() {
            Some("A") => (200, JSON.to_string(), tenant_obj("A", 2001)),
            Some(_) => forbidden(),
            None => unauthorized(),
        }),
    );
    server.register(
        &format!("{prefix}/2002"),
        Arc::new(
            move |req: &FixtureRequest| match bearer_of(req).as_deref() {
                // A owns it; B leaks it (reads A's exact bytes).
                Some("A") | Some("B") => (200, JSON.to_string(), tenant_obj("A", 2002)),
                // ctrlB2 (C): sees it only in the globally-shared variant; else isolated (403).
                Some("C") if ctrlb2_sees => (200, JSON.to_string(), tenant_obj("A", 2002)),
                Some(_) => forbidden(),
                None => unauthorized(),
            },
        ),
    );
    server.register(
        &format!("{prefix}/2004"),
        Arc::new(|req: &FixtureRequest| match bearer_of(req).as_deref() {
            // tenant-B object: trialB + ctrlB2 read their own tenant, owner denied. Namespace = B.
            Some("B") | Some("C") => (200, JSON.to_string(), tenant_obj("B", 2004)),
            Some(_) => forbidden(),
            None => unauthorized(),
        }),
    );
}

fn xtenant_relations(seed: &Url, with_ctrlb2: bool) -> RelationTrials {
    RelationTrials {
        cross_tenant: Some(RelationTrial {
            trial: authed("trialB", "B", seed),
            control: with_ctrlb2.then(|| authed("ctrlB2", "C", seed)),
        }),
        ..Default::default()
    }
}

// ── AUTHZ-01: cross-tenant leak (positive) → SECURITY_BOUNDARY_VIOLATION_VALIDATED ──────────

#[tokio::test]
async fn xtenant_leak_validated_high_firm() {
    let server = FixtureServer::new().await;
    register_xtenant_leak(&server, "/api/doc", false);
    let seed = Url::parse(&server.base_url()).unwrap();
    let owner = authed("A", "A", &seed);
    let base = format!("{}/api/doc/2001", server.base_url());

    let findings =
        scan_relations(&server, owner, &[&base], xtenant_relations(&seed, true), 0).await;

    let f = findings
        .iter()
        .find(|f| f.kind == "security_boundary_violation_validated")
        .unwrap_or_else(|| panic!("expected a validated cross-tenant finding: {findings:?}"));
    assert_eq!(
        f.severity,
        Severity::High,
        "full RT:MAJOR-2 conjunction ⇒ High"
    );
    assert_eq!(
        f.confidence,
        Confidence::Firm,
        "similarity 1.0 ≥ FIRM_THRESHOLD ⇒ Firm"
    );
    assert_eq!(f.cwe, Some(639));
    assert!(
        f.evidence.contains("2002"),
        "leaked id listed: {}",
        f.evidence
    );
    assert!(
        f.evidence.contains("tenant-namespaces=2"),
        "≥2 namespaces: {}",
        f.evidence
    );
}

// ── AUTHZ-01: globally-shared resource (ctrlB2 also sees) → suppressed (no High/Firm) ───────

#[tokio::test]
async fn xtenant_globally_shared_suppressed() {
    let server = FixtureServer::new().await;
    register_xtenant_leak(&server, "/api/doc", true); // ctrlB2 ALSO sees A's object at 2002.
    let seed = Url::parse(&server.base_url()).unwrap();
    let owner = authed("A", "A", &seed);
    let base = format!("{}/api/doc/2001", server.base_url());

    let findings =
        scan_relations(&server, owner, &[&base], xtenant_relations(&seed, true), 0).await;

    assert!(
        findings
            .iter()
            .all(|f| f.kind != "security_boundary_violation_validated"
                && f.severity != Severity::High),
        "globally-shared / per-tenant-identical content must be suppressed (no High/Firm): {findings:?}"
    );
}

// ── AUTHZ-01 / RT:MAJOR-3: ctrlB2 absent → capped Medium/Tentative, coverage note ───────────

#[tokio::test]
async fn xtenant_ctrlb2_absent_capped_medium() {
    let server = FixtureServer::new().await;
    register_xtenant_leak(&server, "/api/doc", false);
    let seed = Url::parse(&server.base_url()).unwrap();
    let owner = authed("A", "A", &seed);
    let base = format!("{}/api/doc/2001", server.base_url());

    // No ctrlB2 tenant-noise control.
    let findings =
        scan_relations(&server, owner, &[&base], xtenant_relations(&seed, false), 0).await;

    let f = findings
        .iter()
        .find(|f| f.kind == "suspicious_access_differential" && f.cwe == Some(639))
        .unwrap_or_else(|| panic!("expected a capped cross-tenant differential: {findings:?}"));
    assert_eq!(
        f.severity,
        Severity::Medium,
        "RT:MAJOR-3: no High without ctrlB2"
    );
    assert_eq!(f.confidence, Confidence::Tentative);
    assert!(
        f.evidence.contains("tenant noise-control absent"),
        "coverage note attached: {}",
        f.evidence
    );
    assert!(
        findings.iter().all(|f| f.severity != Severity::High),
        "no High/Firm cross-tenant finding without ctrlB2: {findings:?}"
    );
}

// ── AUTHZ-02 / RT:MAJOR-1: BFLA role-restriction witness needs trialLow's OWN denial ───────

/// owner+anon 403 on a sibling while trialLow gets 2xx everywhere (never its OWN denial) ⇒ NO finding.
#[tokio::test]
async fn bfla_witness_needs_triallow_own_denial() {
    let server = FixtureServer::new().await;
    // 3002: trialLow reads owner's high-context object (access signal).
    server.register(
        "/api/admin/3002",
        Arc::new(|req: &FixtureRequest| match bearer_of(req).as_deref() {
            Some("A") | Some("L") | Some("M") => (200, JSON.to_string(), obj("hi", 3002)),
            Some(_) => forbidden(),
            None => unauthorized(),
        }),
    );
    // 3003: owner AND anon denied, but trialLow gets a 2xx (never denied ⇒ NO role witness).
    server.register(
        "/api/admin/3003",
        Arc::new(|req: &FixtureRequest| match bearer_of(req).as_deref() {
            Some("A") => forbidden(),
            Some("L") => (200, JSON.to_string(), obj("open", 3003)),
            Some(_) => forbidden(),
            None => forbidden(),
        }),
    );
    let seed = Url::parse(&server.base_url()).unwrap();
    let owner = authed("A", "A", &seed);
    let base = format!("{}/api/admin/3001", server.base_url());
    let relations = RelationTrials {
        lower_role: Some(RelationTrial {
            trial: authed("trialLow", "L", &seed),
            control: Some(authed("ctrlLow2", "M", &seed)),
        }),
        ..Default::default()
    };

    let findings = scan_relations(&server, owner, &[&base], relations, 0).await;
    assert!(
        findings.iter().all(|f| f.cwe != Some(285)),
        "an owner/anon 403 must NOT satisfy the role-restriction witness (RT:MAJOR-1): {findings:?}"
    );
}

/// trialLow's OWN in-window denial fires the witness → SUSPICIOUS_ACCESS_DIFFERENTIAL.
#[tokio::test]
async fn bfla_triallow_own_denial_fires_finding() {
    let server = FixtureServer::new().await;
    // 3002: trialLow + ctrlLow2 both read owner's high-context object (role-general access).
    server.register(
        "/api/admin/3002",
        Arc::new(|req: &FixtureRequest| match bearer_of(req).as_deref() {
            Some("A") | Some("L") | Some("M") => (200, JSON.to_string(), obj("hi", 3002)),
            Some(_) => forbidden(),
            None => unauthorized(),
        }),
    );
    // 3004: trialLow's OWN denial (the role-restriction witness) — owner still owns it.
    server.register(
        "/api/admin/3004",
        Arc::new(|req: &FixtureRequest| match bearer_of(req).as_deref() {
            Some("A") => (200, JSON.to_string(), obj("hi", 3004)),
            Some("L") => forbidden(),
            Some(_) => forbidden(),
            None => unauthorized(),
        }),
    );
    let seed = Url::parse(&server.base_url()).unwrap();
    let owner = authed("A", "A", &seed);
    let base = format!("{}/api/admin/3001", server.base_url());
    let relations = RelationTrials {
        lower_role: Some(RelationTrial {
            trial: authed("trialLow", "L", &seed),
            control: Some(authed("ctrlLow2", "M", &seed)),
        }),
        ..Default::default()
    };

    let findings = scan_relations(&server, owner, &[&base], relations, 0).await;
    let f = findings
        .iter()
        .find(|f| f.kind == "suspicious_access_differential" && f.cwe == Some(285))
        .unwrap_or_else(|| panic!("expected a BFLA differential: {findings:?}"));
    assert!(
        f.evidence.contains("role-restriction-witness=true"),
        "witness fired by trialLow's own denial: {}",
        f.evidence
    );
    assert!(
        f.evidence.contains("SUSPICIOUS_ACCESS_DIFFERENTIAL"),
        "no fabricated policy — differential class: {}",
        f.evidence
    );
}

// ── AUTHZ-03: lifecycle — not-assessed / took-effect / inconclusive ─────────────────────────

/// No revoked credential ⇒ coverage "requires revoked-actor credential / not assessed", NO finding.
#[tokio::test]
async fn lifecycle_no_revoked_credential_not_assessed() {
    let server = FixtureServer::new().await;
    server.register(
        "/api/acct/4002",
        Arc::new(|req: &FixtureRequest| match bearer_of(req).as_deref() {
            Some("A") => (200, JSON.to_string(), obj("acct", 4002)),
            Some(_) => forbidden(),
            None => unauthorized(),
        }),
    );
    let seed = Url::parse(&server.base_url()).unwrap();
    let owner = authed("A", "A", &seed);
    let base = format!("{}/api/acct/4001", server.base_url());

    let findings = scan_relations(&server, owner, &[&base], RelationTrials::default(), 0).await;
    assert!(
        findings.iter().all(|f| f.cwe != Some(613)),
        "lifecycle must not fire without a revoked credential: {findings:?}"
    );

    // Coverage: Revoked is reported "not assessed", never "clean".
    let det = IdorDetector::new(vec![], anon());
    let cov = det.coverage_status();
    let rev = cov
        .iter()
        .find(|r| r.class == RelationClass::Revoked)
        .unwrap();
    assert_eq!(rev.status, CoverageStatus::NotAssessed);
    assert!(rev.note.contains("requires revoked-actor credential"));
}

/// Revoked credential + revocation-took-effect control + stale access ⇒ finding (CWE-613).
#[tokio::test]
async fn lifecycle_took_effect_and_stale_access_fires() {
    let server = FixtureServer::new().await;
    // 4002: stale access — the revoked session still reads the owner's private object.
    server.register(
        "/api/acct/4002",
        Arc::new(|req: &FixtureRequest| match bearer_of(req).as_deref() {
            Some("A") | Some("R") => (200, JSON.to_string(), obj("acct", 4002)),
            Some(_) => forbidden(),
            None => unauthorized(),
        }),
    );
    // 4003: known-protected endpoint where the revoked session IS denied (revocation took effect).
    server.register(
        "/api/acct/4003",
        Arc::new(|req: &FixtureRequest| match bearer_of(req).as_deref() {
            Some("R") => forbidden(),
            Some(_) => forbidden(),
            None => unauthorized(),
        }),
    );
    let seed = Url::parse(&server.base_url()).unwrap();
    let owner = authed("A", "A", &seed);
    let base = format!("{}/api/acct/4001", server.base_url());
    let relations = RelationTrials {
        revoked: Some(authed("revoked", "R", &seed)),
        ..Default::default()
    };

    let findings = scan_relations(&server, owner, &[&base], relations, 0).await;
    let f = findings
        .iter()
        .find(|f| f.cwe == Some(613))
        .unwrap_or_else(|| panic!("expected a lifecycle finding: {findings:?}"));
    assert_eq!(f.kind, "suspicious_access_differential");
    assert!(
        f.evidence.contains("revocation-took-effect"),
        "took-effect noted: {}",
        f.evidence
    );
    assert!(
        f.evidence.contains("4002"),
        "stale id listed: {}",
        f.evidence
    );
}

/// Revoked credential but NO took-effect control (revoked never denied on a protected endpoint)
/// ⇒ INCONCLUSIVE, NO finding — even though the revoked session reads the owner's object.
#[tokio::test]
async fn lifecycle_missing_took_effect_is_inconclusive() {
    let server = FixtureServer::new().await;
    // 4002: revoked reads the owner's object (stale-looking).
    server.register(
        "/api/acct/4002",
        Arc::new(|req: &FixtureRequest| match bearer_of(req).as_deref() {
            Some("A") | Some("R") => (200, JSON.to_string(), obj("acct", 4002)),
            Some(_) => forbidden(),
            None => unauthorized(),
        }),
    );
    // 4003: known-protected (anon denied) BUT the revoked session is NOT denied ⇒ revocation never
    // took effect ⇒ we cannot confirm anything ⇒ INCONCLUSIVE.
    server.register(
        "/api/acct/4003",
        Arc::new(|req: &FixtureRequest| match bearer_of(req).as_deref() {
            Some("R") => (200, JSON.to_string(), obj("acct", 4003)),
            Some(_) => forbidden(),
            None => unauthorized(),
        }),
    );
    let seed = Url::parse(&server.base_url()).unwrap();
    let owner = authed("A", "A", &seed);
    let base = format!("{}/api/acct/4001", server.base_url());
    let relations = RelationTrials {
        revoked: Some(authed("revoked", "R", &seed)),
        ..Default::default()
    };

    let findings = scan_relations(&server, owner, &[&base], relations, 0).await;
    assert!(
        findings.iter().all(|f| f.cwe != Some(613)),
        "no took-effect control ⇒ INCONCLUSIVE, never a finding: {findings:?}"
    );
}

// ── AUTHZ-04: honesty contract — all 8 §13.3 rows present with correct labels ───────────────

#[tokio::test]
async fn coverage_status_all_8_rows_with_trials() {
    let seed = Url::parse("http://127.0.0.1:1").unwrap();
    let det = IdorDetector::new(vec![authed("other", "B", &seed)], anon()).with_relations(
        RelationTrials {
            cross_tenant: Some(RelationTrial {
                trial: authed("trialB", "B", &seed),
                control: Some(authed("ctrlB2", "C", &seed)),
            }),
            lower_role: Some(RelationTrial {
                trial: authed("trialLow", "L", &seed),
                control: None, // control absent ⇒ AssessedControlAbsent.
            }),
            revoked: Some(authed("revoked", "R", &seed)),
        },
    );
    let cov = det.coverage_status();
    assert_eq!(
        cov.len(),
        8,
        "all 8 §13.3 rows present (RT:BLOCKER-2): {cov:?}"
    );
    let status = |c: RelationClass| cov.iter().find(|r| r.class == c).unwrap().status;
    let note = |c: RelationClass| cov.iter().find(|r| r.class == c).unwrap().note.clone();
    // Changed from `Assessed` / `AssessedControlAbsent`: this detector read nothing, so no row
    // compared anything (security-v6-44). The note names what was configured (it must not claim an
    // assessment) and ends with "no object to compare"; a missing control stays named.
    for (class, label) in [
        (RelationClass::Owner, "positive control configured"),
        (RelationClass::PeerSameTenant, "v4 peer differential configured"),
        (RelationClass::Anonymous, "public guard configured"),
        (RelationClass::CrossTenant, "trialB + ctrlB2 tenant-noise control configured"), // trialB + ctrlB2
        (RelationClass::LowerRole, "role noise-control absent"), // no ctrlLow2
        (RelationClass::Revoked, "operator revoked credential configured"), // operator credential
    ] {
        assert_eq!(status(class), CoverageStatus::NotAssessed, "{class:?}");
        let n = note(class);
        assert!(n.starts_with(label) && n.ends_with("no object to compare"), "{class:?}: {n}");
    }
    assert_eq!(
        status(RelationClass::Privileged),
        CoverageStatus::NotAssessedV5
    );
    assert_eq!(
        status(RelationClass::Delegated),
        CoverageStatus::NotAssessedV5
    );
}

// ── AUTHZ-05: budget — single partition not starved + shared detect pool untouched ─────────

/// (a) With all v5 identities on a 10-candidate fixture the reserved partition is NOT exhausted
/// before all candidates are classified — every candidate yields its cross-tenant finding.
#[tokio::test]
async fn budget_partition_not_starved_over_ten_candidates() {
    let server = FixtureServer::new().await;
    let mut pages: Vec<String> = Vec::new();
    for n in 0..10 {
        let prefix = format!("/api/t{n}");
        register_xtenant_leak(&server, &prefix, false);
        pages.push(format!("{}{prefix}/2001", server.base_url()));
    }
    let seed = Url::parse(&server.base_url()).unwrap();
    let owner = authed("A", "A", &seed);
    // All v5 identities (owner/anon + trialB/ctrlB2 + trialLow/ctrlLow2 + revoked): ~70 GETs/candidate.
    let relations = RelationTrials {
        cross_tenant: Some(RelationTrial {
            trial: authed("trialB", "B", &seed),
            control: Some(authed("ctrlB2", "C", &seed)),
        }),
        lower_role: Some(RelationTrial {
            trial: authed("trialLow", "L", &seed),
            control: Some(authed("ctrlLow2", "M", &seed)),
        }),
        revoked: Some(authed("revoked", "R", &seed)),
    };
    let page_refs: Vec<&str> = pages.iter().map(String::as_str).collect();

    // Reserved partition sized for the worst case (~700 reads); calibrated, not starved.
    let findings = scan_relations(&server, owner, &page_refs, relations, 2000).await;
    let validated = findings
        .iter()
        .filter(|f| f.kind == "security_boundary_violation_validated")
        .count();
    assert_eq!(
        validated,
        10,
        "all 10 candidates classified — reserved partition not exhausted early: {}",
        findings.len()
    );
}

/// (b) The shared detect budget is NEVER decremented by an enumeration read — every relation read
/// draws from the reserved [`EnumBudget`] partition via `replay_as_metered`.
#[tokio::test]
async fn shared_detect_pool_never_decremented_by_enumeration() {
    let server = FixtureServer::new().await;
    register_xtenant_leak(&server, "/api/doc", false);
    let seed = Url::parse(&server.base_url()).unwrap();
    let owner = authed("A", "A", &seed);
    let base = format!("{}/api/doc/2001", server.base_url());

    let scope = Scope::new(&seed, &[], &[], &[]);
    let config = scan_config(scope, 10_000);
    let shared = config.budget.clone();
    let harness = Harness {
        config: config.clone(),
        identity: owner,
    };

    let candidate = Candidate {
        method: "GET".to_string(),
        url: base.clone(),
        locus: Locus::PathSegment(2), // /api/doc/2001 → seg[2] = "2001"
        endpoint_template: "/api/doc/{id}".to_string(),
    };
    let detector = IdorDetector::new(vec![], anon())
        .with_cross_object(None, 5, 10, 2000)
        .with_relations(xtenant_relations(&seed, true));

    let out = detector.run(&candidate, &harness).await.unwrap();
    assert!(
        out.iter()
            .any(|f| f.kind == "security_boundary_violation_validated"),
        "the leak fired (enumeration ran): {out:?}"
    );
    // Same-object base legs (owner replay_as + anon) touch the shared pool a handful of times; the
    // ~70 enumeration reads drew from the reserved partition (2000), NOT the shared pool.
    let remaining = shared.load(Ordering::Acquire);
    assert!(
        remaining >= 10_000 - 5,
        "shared detect budget must not be decremented by enumeration reads (remaining={remaining})"
    );
}

// ── Determinism: identical fixtures ⇒ identical findings + ordering (no HashMap-order leak) ──

#[tokio::test]
async fn findings_and_ordering_are_deterministic() {
    async fn run() -> Vec<(String, String, Severity)> {
        let server = FixtureServer::new().await;
        let mut pages: Vec<String> = Vec::new();
        for n in 0..4 {
            let prefix = format!("/api/z{n}");
            register_xtenant_leak(&server, &prefix, false);
            pages.push(format!("{}{prefix}/2001", server.base_url()));
        }
        let seed = Url::parse(&server.base_url()).unwrap();
        let owner = authed("A", "A", &seed);
        let page_refs: Vec<&str> = pages.iter().map(String::as_str).collect();
        let findings = scan_relations(
            &server,
            owner,
            &page_refs,
            xtenant_relations(&seed, true),
            0,
        )
        .await;
        // The finding IDENTITY tuple (endpoint host/port varies per run; strip it via endpoint template).
        findings
            .into_iter()
            .map(|f| {
                // Strip the ephemeral origin (scheme://host:port) so only the stable path is compared.
                let path = f
                    .endpoint
                    .split_once("://")
                    .and_then(|(_, rest)| rest.split_once('/'))
                    .map(|(_, p)| format!("/{p}"))
                    .unwrap_or(f.endpoint);
                (f.kind, path, f.severity)
            })
            .collect()
    }

    let a = run().await;
    let b = run().await;
    assert!(!a.is_empty(), "fixture must produce findings");
    assert_eq!(
        a, b,
        "identical fixtures ⇒ identical findings + ordering (EVO-03 determinism)"
    );
}
