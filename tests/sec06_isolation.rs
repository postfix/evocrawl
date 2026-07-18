//! SEC-06 — identity isolation for the P30 widened relational-authz matrix.
//!
//! Every NEW relation identity (trialB / ctrlB2 / trialLow / ctrlLow2 / revoked) is built exactly as
//! the scan builds it — `Identity::authenticated` with its own `OriginScopedJar` + an `AuthContext`
//! whose credentials are gated on the seed-origin `AuthScope`. These tests prove, net-free and
//! deterministically, that a tenant-B (or any relation) identity CANNOT leak the target's
//! cookies/headers cross-origin: credentials are attached ONLY to the authenticated seed origin, and
//! the origin-scoped jar returns no cookies off that origin.

use std::sync::Arc;

use reqwest::cookie::CookieStore;
use reqwest::header::HeaderValue;
use url::Url;

use evocrawl::auth::{Auth, AuthScope, OriginScopedJar, build_jar};
use evocrawl::detect::harness::Identity;
use evocrawl::detect::relation::{Lifecycle, RelationAttrs, RoleClass, TenantId};

/// The target (owner / tenant-A) seed origin the scan authenticates against.
fn seed() -> Url {
    Url::parse("http://target.test:8080/").unwrap()
}

/// A wholly foreign origin (different host AND port) — a tenant-B identity must send it nothing.
fn foreign() -> Url {
    Url::parse("http://evil.test:9999/steal").unwrap()
}

/// The RelationAttrs for each new P30 identity, mirroring `build_relation_attrs` in the binary.
fn relation_specs() -> Vec<(&'static str, RelationAttrs)> {
    vec![
        (
            "trialB",
            RelationAttrs {
                role: None,
                tenant: Some(TenantId("B".into())),
                lifecycle: Lifecycle::Active,
            },
        ),
        (
            "ctrlB2",
            RelationAttrs {
                role: None,
                tenant: Some(TenantId("C".into())),
                lifecycle: Lifecycle::Active,
            },
        ),
        (
            "trialLow",
            RelationAttrs {
                role: Some(RoleClass("low".into())),
                tenant: None,
                lifecycle: Lifecycle::Active,
            },
        ),
        (
            "ctrlLow2",
            RelationAttrs {
                role: Some(RoleClass("low".into())),
                tenant: None,
                lifecycle: Lifecycle::Active,
            },
        ),
        (
            "revoked",
            RelationAttrs {
                role: None,
                tenant: None,
                lifecycle: Lifecycle::Revoked,
            },
        ),
    ]
}

/// SEC-06: each new relation identity attaches its credentials ONLY to the authenticated seed
/// origin; off-origin it is `"unauthenticated"` — no Authorization/header leak cross-origin.
#[test]
fn new_relation_identities_attach_no_credentials_cross_origin() {
    let seed = seed();
    let scope = AuthScope::new(&seed);
    let same_origin = Url::parse("http://target.test:8080/orders/1").unwrap();
    let foreign = foreign();
    // A same-host / different-port origin is ALSO a distinct origin (SEC-02 boundary): no creds.
    let sibling_port = Url::parse("http://target.test:9090/orders/1").unwrap();

    for (label, attrs) in relation_specs() {
        let id = Identity::authenticated(
            label,
            Auth::Bearer(format!("{label}-secret")),
            scope.clone(),
            reqwest::header::HeaderMap::new(),
            None,
        )
        .expect("build identity")
        .with_relation(attrs);

        // Sanity: the identity DOES authenticate its own seed origin (test is non-vacuous).
        assert_eq!(
            id.auth_ctx.state_for(&same_origin),
            "bearer",
            "{label} must authenticate its own seed origin"
        );
        // The isolation guarantee: nothing off the authenticated origin carries credentials.
        assert_eq!(
            id.auth_ctx.state_for(&foreign),
            "unauthenticated",
            "{label} leaked credentials to a foreign origin"
        );
        assert_eq!(
            id.auth_ctx.state_for(&sibling_port),
            "unauthenticated",
            "{label} leaked credentials to a same-host different-port origin"
        );
    }
}

/// SEC-06: an origin-scoped cookie jar (as every relation identity carries) serves a stored cookie
/// to its authenticated origin but NEVER off-origin — a tenant-B identity cannot send the target's
/// cookies to a foreign host.
#[test]
fn origin_scoped_jar_never_serves_cookies_cross_origin() {
    let seed = seed();
    let scoped = OriginScopedJar::new(build_jar(None, None).unwrap(), AuthScope::new(&seed));

    // Store a session cookie for the authenticated target origin.
    let set_cookie = HeaderValue::from_static("sid=SECRET; Path=/");
    let mut headers = std::iter::once(&set_cookie);
    scoped.set_cookies(&mut headers, &seed);

    // On the authenticated origin the cookie IS served (non-vacuous).
    let same_origin = Url::parse("http://target.test:8080/orders/1").unwrap();
    let served = scoped.cookies(&same_origin);
    assert!(
        served.is_some_and(|v| v.to_str().unwrap_or("").contains("sid=SECRET")),
        "the jar must serve its cookie to the authenticated origin"
    );

    // Off-origin the jar serves NOTHING — no cross-origin cookie leak (SEC-06 / SEC-02).
    assert!(
        scoped.cookies(&foreign()).is_none(),
        "origin-scoped jar leaked a cookie to a foreign origin"
    );
    // Same host, different port is also off-origin.
    assert!(
        scoped
            .cookies(&Url::parse("http://target.test:9090/x").unwrap())
            .is_none(),
        "origin-scoped jar leaked a cookie to a same-host different-port origin"
    );
}

/// SEC-06: an anonymous identity (no relation credential configured) never authenticates any origin
/// — the `AuthScope::none()` floor holds for the widened matrix's credential-free reads too.
#[test]
fn anonymous_identity_authenticates_nothing() {
    let anon: Arc<Identity> = Arc::new(Identity::anonymous().unwrap());
    for url in [
        seed(),
        foreign(),
        Url::parse("http://target.test:8080/x").unwrap(),
    ] {
        assert_eq!(anon.auth_ctx.state_for(&url), "unauthenticated");
    }
}
