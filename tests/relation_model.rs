//! Integration tests for the Phase-27 principal & relation model (PRINCIPAL-01/02).
//!
//! Two observable contracts are defended here:
//!  - **MH-01 / SC2 (byte-identical):** attaching `RelationAttrs` to an identity changes NO send
//!    behavior — an identity with `relation: None` and one with `role`/`tenant`/`lifecycle` set make
//!    the SAME request (same method/url/headers, byte-for-byte) through the SAME gate chain, and the
//!    harness emits the SAME `ReproducibleRequest`.
//!  - **PRINCIPAL-02 / SC3 (classification attaches):** the `IdorDetector` classifies the four
//!    identities it already holds (owner/others/userC/anonymous) into their `RelationClass`.
//!
//! Deterministic and in-process (`FixtureServer`, no external network).

mod common;

use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use parking_lot::Mutex;
use url::Url;

use evocrawl::auth::{Auth, AuthScope};
use evocrawl::detect::candidate::{Candidate, Locus};
use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
use evocrawl::detect::idor::IdorDetector;
use evocrawl::detect::relation::{Lifecycle, RelationAttrs, RelationClass, RoleClass, TenantId};
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::scope::Scope;

use common::{FixtureRequest, FixtureServer, Handler};

const JSON: &str = "application/json";

/// A canonical, order-preserving snapshot of a server-received request — the byte-identical unit.
type ReqSnapshot = (String, String, String, Vec<(String, String)>);

/// A handler that records the full (method, path, query, headers) of each request it serves.
fn recording_handler(id: u32, rec: Arc<Mutex<Vec<ReqSnapshot>>>) -> Handler {
    Arc::new(move |req: &FixtureRequest| {
        rec.lock().push((
            req.method.clone(),
            req.path.clone(),
            req.query.clone(),
            req.headers.clone(),
        ));
        (
            200,
            JSON.to_string(),
            format!("{{\"id\":{id},\"data\":\"secret-{id}\"}}"),
        )
    })
}

fn scan_config(scope: Scope) -> Arc<ScanConfig> {
    Arc::new(ScanConfig {
        scope,
        allow_destructive: false,
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(1000)),
        budget_max: 1000,
    })
}

fn bearer_identity(label: &str, token: &str, seed: &Url) -> Identity {
    Identity::authenticated(
        label,
        Auth::Bearer(token.to_string()),
        AuthScope::new(seed),
        Default::default(),
        None,
    )
    .unwrap()
}

fn get_candidate(url: &str) -> Candidate {
    Candidate {
        method: "GET".to_string(),
        url: url.to_string(),
        locus: Locus::PathSegment(2),
        endpoint_template: "/rel/object/{id}".to_string(),
    }
}

/// MH-01 / SC2: same-credential identities WITH vs WITHOUT `RelationAttrs` make byte-identical
/// requests through the same gate chain, and the harness emits the same `ReproducibleRequest`.
#[tokio::test]
async fn relation_attrs_do_not_change_the_emitted_request() {
    let server = FixtureServer::new().await;
    let rec: Arc<Mutex<Vec<ReqSnapshot>>> = Arc::new(Mutex::new(Vec::new()));
    server.register("/rel/object/1", recording_handler(1, rec.clone()));
    let seed = Url::parse(&server.base_url()).unwrap();
    let url = format!("{}/rel/object/1", server.base_url());
    let candidate = get_candidate(&url);

    // A harness whose owner is irrelevant here (replay_as takes the identity explicitly).
    let harness = Harness {
        config: scan_config(Scope::new(&seed, &[], &[], &[])),
        identity: Arc::new(bearer_identity("owner", "owner-tok", &seed)),
    };

    // Identity A: attribute-free (relation: None) — the v4 baseline.
    let plain = bearer_identity("trial", "trial-tok", &seed);
    assert!(
        plain.relation().is_none(),
        "baseline identity must be attribute-free"
    );

    // Identity B: SAME credentials, but WITH role/tenant/lifecycle attrs attached.
    let with_attrs = bearer_identity("trial", "trial-tok", &seed).with_relation(RelationAttrs {
        role: Some(RoleClass("low".into())),
        tenant: Some(TenantId("tenant-B".into())),
        lifecycle: Lifecycle::Active,
    });
    assert!(
        with_attrs.relation().is_some(),
        "attrs identity must carry attrs"
    );

    let res_plain = harness
        .replay_as(&plain, &candidate)
        .await
        .expect("plain replay");
    let res_attrs = harness
        .replay_as(&with_attrs, &candidate)
        .await
        .expect("attrs replay");

    // (1) The server received two byte-identical requests (method/path/query/headers, in order).
    let captured = rec.lock();
    assert_eq!(captured.len(), 2, "expected exactly two recorded requests");
    assert_eq!(
        captured[0], captured[1],
        "attaching RelationAttrs must not change the wire request:\n plain={:?}\n attrs={:?}",
        captured[0], captured[1]
    );

    // (2) The harness emitted the same ReproducibleRequest for both (ReproducibleRequest has no
    //     PartialEq — compare its Debug repr, which covers method/url/headers/body).
    assert_eq!(
        format!("{:?}", res_plain.request),
        format!("{:?}", res_attrs.request),
        "ReproducibleRequest must be identical with vs without RelationAttrs"
    );

    // (3) Same gate outcome: both reached the server and returned the same status.
    assert_eq!(res_plain.status, 200);
    assert_eq!(res_attrs.status, res_plain.status);
}

/// A minimal surface builder is unnecessary here; classification is a pure accessor over the
/// identities the detector holds. PRINCIPAL-02 / SC3: owner→Owner, cross-tenant other→CrossTenant,
/// revoked userC→Revoked, anonymous→Anonymous.
#[test]
fn idor_detector_classifies_its_four_identities() {
    let seed = Url::parse("http://example.test/").unwrap();

    // Owner declares tenant A — the reference frame (D-06).
    let owner = bearer_identity("owner", "owner-tok", &seed).with_relation(RelationAttrs {
        tenant: Some(TenantId("A".into())),
        ..Default::default()
    });

    // `other` is in tenant B → CrossTenant (both tenants known and differ).
    let other = Arc::new(bearer_identity("other", "other-tok", &seed).with_relation(
        RelationAttrs {
            tenant: Some(TenantId("B".into())),
            ..Default::default()
        },
    ));
    // `userC` has a revoked credential → Revoked (precedence top).
    let user_c = Arc::new(bearer_identity("userC", "userc-tok", &seed).with_relation(
        RelationAttrs {
            lifecycle: Lifecycle::Revoked,
            ..Default::default()
        },
    ));
    let anonymous = Arc::new(Identity::anonymous().unwrap());

    let detector =
        IdorDetector::new(vec![other], anonymous).with_cross_object(Some(user_c), 5, 10, 0);

    let classes = detector.classify_identities(&owner);
    // Stable order: owner, others…, userC, anonymous.
    let by_label: Vec<(String, RelationClass)> =
        classes.iter().map(|c| (c.label.clone(), c.class)).collect();

    assert_eq!(
        by_label,
        vec![
            ("owner".to_string(), RelationClass::Owner),
            ("other".to_string(), RelationClass::CrossTenant),
            ("userC".to_string(), RelationClass::Revoked),
            ("anonymous".to_string(), RelationClass::Anonymous),
        ]
    );
}

/// SC3 continued: peer + lower-role classification, and the no-fabricated-CrossTenant honesty guard.
#[test]
fn classification_peer_lowerrole_and_no_fabricated_cross_tenant() {
    let seed = Url::parse("http://example.test/").unwrap();

    // Case A — owner tenant A; peer (tenant A, no low tag) → PeerSameTenant; low trial → LowerRole.
    let owner_a = bearer_identity("owner", "o", &seed).with_relation(RelationAttrs {
        tenant: Some(TenantId("A".into())),
        ..Default::default()
    });
    let peer = Arc::new(
        bearer_identity("peer", "p", &seed).with_relation(RelationAttrs {
            tenant: Some(TenantId("A".into())),
            ..Default::default()
        }),
    );
    let low = Arc::new(
        bearer_identity("low", "l", &seed).with_relation(RelationAttrs {
            role: Some(RoleClass("LOW".into())),
            tenant: Some(TenantId("A".into())),
            ..Default::default()
        }),
    );
    let det_a = IdorDetector::new(vec![peer, low], Arc::new(Identity::anonymous().unwrap()));
    let a: Vec<(String, RelationClass)> = det_a
        .classify_identities(&owner_a)
        .iter()
        .map(|c| (c.label.clone(), c.class))
        .collect();
    assert_eq!(a[1], ("peer".to_string(), RelationClass::PeerSameTenant));
    assert_eq!(a[2], ("low".to_string(), RelationClass::LowerRole));

    // Case B — owner has NO tenant; a tenant-B trial must NOT fabricate CrossTenant (D-07) → Peer.
    let owner_none = bearer_identity("owner", "o", &seed); // relation: None
    let trial_b = Arc::new(
        bearer_identity("trial", "t", &seed).with_relation(RelationAttrs {
            tenant: Some(TenantId("B".into())),
            ..Default::default()
        }),
    );
    let det_b = IdorDetector::new(vec![trial_b], Arc::new(Identity::anonymous().unwrap()));
    let b = det_b.classify_identities(&owner_none);
    assert_eq!(
        b[1].class,
        RelationClass::PeerSameTenant,
        "owner tenant unknown must NOT fabricate CrossTenant (D-07)"
    );
}
