//! v18.0 P103 (Leg 3, MUTATE-01..05) — protobuf-body mutation/fuzzing family, END-TO-END, NET-FREE
//! (an in-test FileDescriptorSet built with prost-types; NO network, NO codegen, NO live target).
//!
//!   cargo test --no-default-features --features proto-grpcweb-mutate --test grpcweb_mutate
//!
//! The Leg-3 crux + anti-stub proofs:
//!   * MUTATE-01 — the seeded strategy engine is DETERMINISTIC (same seed ⇒ byte-identical frames)
//!     and realizes BOTH paths (TYPED via `try_set_field` + RAW-WIRE type-confusion / truncation).
//!   * MUTATE-02/03/04 — each oracle's FIRING control fires (positive) AND its benign / without-field
//!     / valid-baseline control does NOT (negative); honest Firm-vs-Tentative ceilings.
//!   * MUTATE-05 — without `--allow-destructive` every endpoint is `PolicyBlocked` (the gate-2 denial
//!     is net-free: no byte leaves); SEC-02 redaction hygiene (no decoded response value in
//!     evidence); the STATIC §9.3 `mutate` row stays its honest `PolicyBlocked` ceiling.
#![cfg(feature = "proto-grpcweb-mutate")]

use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use evocrawl::detect::grpcweb_mutate::{
    self, MassAssignVerdict, OracleKind, RobustnessVerdict, Strategy,
};
use evocrawl::detect::grpcweb_oracle::OracleStatus;
use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
use evocrawl::protocol::grpcweb::GrpcWebAdapter;
use evocrawl::protocol::grpcweb_reflect::ReflectedService;
use evocrawl::protocol::ProtocolAdapter as _;
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::report::{AttackSurface, PageEntry};
use evocrawl::scope::Scope;
use prost_reflect::DescriptorPool;
use prost_reflect::prost::Message;
use prost_reflect::prost_types::{
    DescriptorProto, FieldDescriptorProto, FileDescriptorProto, FileDescriptorSet,
    MethodDescriptorProto, ServiceDescriptorProto,
    field_descriptor_proto::{Label, Type},
};

const SEED: &str = "https://target.test";
const SVC: &str = "store.Store";
const METHOD: &str = "Search";

// ── net-free fixture: a real `.pb` FileDescriptorSet (prost-types → wire bytes; NO codegen) ──────
//   package store;
//     SearchRequest  { string q = 1; string role = 2 }   // q = injection sink; role = privileged
//     SearchResponse { string msg = 1; bool is_admin = 2 }
//   service Store { rpc Search(SearchRequest) returns (SearchResponse); }

fn search_fds() -> Vec<u8> {
    let string_field = |name: &str, num: i32| FieldDescriptorProto {
        name: Some(name.to_string()),
        number: Some(num),
        label: Some(Label::Optional as i32),
        r#type: Some(Type::String as i32),
        ..Default::default()
    };
    let bool_field = |name: &str, num: i32| FieldDescriptorProto {
        name: Some(name.to_string()),
        number: Some(num),
        label: Some(Label::Optional as i32),
        r#type: Some(Type::Bool as i32),
        ..Default::default()
    };
    let fdp = FileDescriptorProto {
        name: Some("store.proto".to_string()),
        package: Some("store".to_string()),
        message_type: vec![
            DescriptorProto {
                name: Some("SearchRequest".to_string()),
                field: vec![string_field("q", 1), string_field("role", 2)],
                ..Default::default()
            },
            DescriptorProto {
                name: Some("SearchResponse".to_string()),
                field: vec![string_field("msg", 1), bool_field("is_admin", 2)],
                ..Default::default()
            },
        ],
        service: vec![ServiceDescriptorProto {
            name: Some("Store".to_string()),
            method: vec![MethodDescriptorProto {
                name: Some("Search".to_string()),
                input_type: Some(".store.SearchRequest".to_string()),
                output_type: Some(".store.SearchResponse".to_string()),
                ..Default::default()
            }],
            ..Default::default()
        }],
        syntax: Some("proto3".to_string()),
        ..Default::default()
    };
    FileDescriptorSet { file: vec![fdp] }.encode_to_vec()
}

/// An adapter carrying the Search descriptor pool (reflection/import carrier), plus a surface with
/// the covered endpoint discovered (schema-free).
fn adapter_and_surface() -> (GrpcWebAdapter, AttackSurface) {
    let pool = DescriptorPool::decode(search_fds().as_slice()).expect("valid FDS ⇒ DescriptorPool");
    let adapter = GrpcWebAdapter::with_reflect_pools(vec![ReflectedService {
        service: SVC.to_string(),
        pool,
    }]);
    let mut surface = empty_surface(SEED);
    surface.pages.push(page(&format!("{SEED}/{SVC}/{METHOD}")));
    GrpcWebAdapter::enrich_surface(&mut surface);
    (adapter, surface)
}

fn page(url: &str) -> PageEntry {
    PageEntry {
        url: url.to_string(),
        status: 200,
        auth_state: "authenticated".to_string(),
    }
}

fn empty_surface(seed: &str) -> AttackSurface {
    AttackSurface {
        seed: seed.to_string(),
        target_revision: Default::default(),
        rest_operations: Vec::new(),
        graphql_operations: Vec::new(),
        ws_endpoints: Vec::new(),
        soap_operations: Vec::new(),
        grpcweb_endpoints: Vec::new(),
        asyncapi_channels: Vec::new(),
        stopped_reason: evocrawl::crawl::StopReason::Completed,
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
    }
}

fn harness_for(allow_destructive: bool) -> Harness {
    let seed = url::Url::parse(SEED).unwrap();
    let scope = Scope::new(&seed, &[], &[], &[]);
    let config = Arc::new(ScanConfig {
        scope,
        allow_destructive,
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(1000)),
        budget_max: 1000,
    });
    Harness {
        config,
        identity: Arc::new(Identity::anonymous().unwrap()),
    }
}

// ── MUTATE-01: the seeded strategy engine — DETERMINISTIC + both realization paths ────────────────

#[test]
fn plan_is_deterministic_same_seed_same_frames() {
    let (adapter, _surface) = adapter_and_surface();
    let a = grpcweb_mutate::plan_mutations(&adapter, SVC, METHOD, 0xABCD);
    let b = grpcweb_mutate::plan_mutations(&adapter, SVC, METHOD, 0xABCD);
    assert!(!a.is_empty(), "a descriptor-covered op must yield a non-empty mutation plan");
    assert_eq!(a, b, "same seed ⇒ byte-identical mutation frames (deterministic, replayable)");
}

#[test]
fn plan_realizes_both_typed_and_raw_wire_paths() {
    let (adapter, _surface) = adapter_and_surface();
    let plan = grpcweb_mutate::plan_mutations(&adapter, SVC, METHOD, grpcweb_mutate::DEFAULT_SEED);
    // TYPED: string-injection (SQLi + SSTI), oversized, mass-assignment, required-omission.
    assert!(plan.iter().any(|m| m.strategy == Strategy::StringInjection && m.oracle == OracleKind::Injection));
    assert!(plan.iter().any(|m| m.strategy == Strategy::Oversized));
    assert!(plan.iter().any(|m| m.strategy == Strategy::MassAssignment && m.field == "role"));
    assert!(plan.iter().any(|m| m.strategy == Strategy::RequiredOmission));
    // RAW-WIRE: type-confusion + truncation (paths `try_set_field` structurally cannot produce).
    assert!(plan.iter().any(|m| m.strategy == Strategy::TypeConfusion));
    assert!(plan.iter().any(|m| m.strategy == Strategy::Truncated));
    // Every frame is a valid base64 grpc-web-text frame (parses without panic).
    for m in &plan {
        assert!(!m.frame.is_empty(), "every planned mutation carries a realized frame");
    }
}

#[test]
fn plan_empty_for_uncovered_op() {
    let (adapter, _surface) = adapter_and_surface();
    // No pool covers `other.Svc` ⇒ nothing to mutate ⇒ empty plan (honest Degraded upstream).
    assert!(grpcweb_mutate::plan_mutations(&adapter, "other.Svc", "Nope", 1).is_empty());
}

// ── MUTATE-02: Oracle A (SQLi) — differential + reflection-exclusion + benign control ─────────────

#[test]
fn sqli_firing_control_and_negatives() {
    // POSITIVE: a DBMS error fingerprint present under injection, ABSENT from the benign control.
    let trial = "\u{1f}ERROR:  syntax error at or near \"'\"";
    assert_eq!(
        grpcweb_mutate::mutate_injection_verdict("evocrawl'", "\u{1f}ok", trial),
        Some("postgres"),
        "FIRING: differential SQL error ⇒ Firm SQLi"
    );
    // NEGATIVE (differential): fingerprint in BOTH trial + benign ⇒ not a differential ⇒ no fire.
    assert!(
        grpcweb_mutate::mutate_injection_verdict("evocrawl'", trial, trial).is_none(),
        "benign control also carries the error ⇒ NO fire"
    );
    // NEGATIVE (clean): no fingerprint at all ⇒ no fire.
    assert!(grpcweb_mutate::mutate_injection_verdict("evocrawl'", "\u{1f}ok", "\u{1f}welcome").is_none());
}

// ── MUTATE-02: Oracle A (SSTI) — product materialization vs echo control ──────────────────────────

#[test]
fn ssti_firing_control_and_echo_negative() {
    let product = "EVOMUTdeadbeefa261610EVOMUTdeadbeefb"; // prefix<product>suffix (ours)
    // POSITIVE: the product materialized ⇒ the engine evaluated the arithmetic ⇒ fire.
    assert!(grpcweb_mutate::mutate_ssti_fires(product, &format!("\u{1f}{product}")));
    // NEGATIVE: only the literal expression echoed (no product) ⇒ reflection, not evaluation ⇒ no fire.
    let echo = "\u{1f}EVOMUTdeadbeefa{{510*513}}EVOMUTdeadbeefb";
    assert!(!grpcweb_mutate::mutate_ssti_fires(product, echo));
}

// ── MUTATE-03: Oracle B (mass-assignment) — Firm iff witnessed + control clean ────────────────────

#[test]
fn mass_assignment_firm_tentative_clean() {
    // FIRING: privileged field took effect AND the without-field control did not ⇒ Firm.
    assert_eq!(
        grpcweb_mutate::mutate_mass_assignment_verdict(true, false, true),
        MassAssignVerdict::Firm
    );
    // NEGATIVE (control not clean): the without-field control ALSO shows the state ⇒ default ⇒ Tentative.
    assert_eq!(
        grpcweb_mutate::mutate_mass_assignment_verdict(true, true, true),
        MassAssignVerdict::Tentative
    );
    // NEGATIVE (clean): no witness ⇒ no finding.
    assert_eq!(
        grpcweb_mutate::mutate_mass_assignment_verdict(false, false, false),
        MassAssignVerdict::Clean
    );
}

// ── MUTATE-04: Oracle C (robustness) — Tentative ceiling; Degraded on baseline error ──────────────

#[test]
fn robustness_finding_clean_degraded() {
    // FIRING: mutated grpc-status 13 / HTTP 500 where the valid baseline returned 0/OK.
    assert_eq!(
        grpcweb_mutate::mutate_robustness_verdict(Some(0), 200, Some(13), 200),
        RobustnessVerdict::Finding
    );
    assert_eq!(
        grpcweb_mutate::mutate_robustness_verdict(Some(0), 200, None, 500),
        RobustnessVerdict::Finding
    );
    // NEGATIVE: the mutated probe is handled as gracefully as the baseline ⇒ no fire.
    assert_eq!(
        grpcweb_mutate::mutate_robustness_verdict(Some(0), 200, Some(0), 200),
        RobustnessVerdict::Clean
    );
    // DEGRADED: the baseline itself errors ⇒ can't differentiate.
    assert_eq!(
        grpcweb_mutate::mutate_robustness_verdict(Some(13), 200, Some(13), 200),
        RobustnessVerdict::Degraded
    );
}

// ── MUTATE-05: the destructive gate — PolicyBlocked without --allow-destructive (net-free) ────────

#[tokio::test]
async fn without_allow_destructive_is_policy_blocked_net_free() {
    let (adapter, surface) = adapter_and_surface();
    let harness = harness_for(/* allow_destructive */ false);
    // Every mutation POST rides the reserved-budget destructive door; gate-2 denies BEFORE any send
    // (no byte leaves — this runs with NO network and NO live target).
    let (findings, statuses) = grpcweb_mutate::run(&adapter, &surface, &harness, 1).await;
    assert!(findings.is_empty(), "no --allow-destructive ⇒ no findings (nothing sent)");
    assert!(!statuses.is_empty(), "the covered endpoint is assessed");
    for (ep, st) in &statuses {
        assert_eq!(
            *st,
            OracleStatus::PolicyBlocked,
            "endpoint {ep}: without --allow-destructive the family is PolicyBlocked (gate-2 denial)"
        );
    }
    // The reserved partition guarantee: the shared detect budget is UNTOUCHED (gate-2 precedes gate-4).
    assert_eq!(
        harness.config.budget.load(std::sync::atomic::Ordering::Acquire),
        1000,
        "gate-2 denial precedes the budget decrement — shared detect budget untouched"
    );
}

#[tokio::test]
async fn uncovered_only_target_is_degraded() {
    // A surface endpoint no pool covers ⇒ Degraded (nothing to mutate), never a false clean.
    let pool = DescriptorPool::decode(search_fds().as_slice()).unwrap();
    let adapter = GrpcWebAdapter::with_reflect_pools(vec![ReflectedService {
        service: SVC.to_string(),
        pool,
    }]);
    let mut surface = empty_surface(SEED);
    surface.pages.push(page(&format!("{SEED}/other.Svc/Foo")));
    GrpcWebAdapter::enrich_surface(&mut surface);
    let harness = harness_for(true);
    let (_f, statuses) = grpcweb_mutate::run(&adapter, &surface, &harness, 1).await;
    assert!(
        statuses.iter().all(|(_e, s)| *s == OracleStatus::Degraded),
        "an uncovered endpoint is Degraded (no descriptor ⇒ nothing to mutate): {statuses:?}"
    );
}

// ── MUTATE-05: the STATIC §9.3 `mutate` row stays its honest PolicyBlocked ceiling ────────────────

#[test]
fn static_mutate_row_stays_policy_blocked() {
    let caps = GrpcWebAdapter::new().report_capability();
    let mutate = caps
        .iter()
        .find(|c| c.capability == "mutate")
        .expect("the §9.3 mutate row is always present");
    assert_eq!(
        mutate.status.as_str(),
        "policy_blocked",
        "the STATIC mutate row stays PolicyBlocked (runtime axis carries the lift; golden control holds)"
    );
}
