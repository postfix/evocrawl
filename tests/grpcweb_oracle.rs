//! v17.0 P98 (GRPCWEB-09/10, SEC-18) — the schema-aware gRPC-Web BOLA/IDOR oracle, END-TO-END
//! through the PRODUCTION Scan detect path, net-controlled (in-process `FixtureServer`), net-free.
//!
//!   cargo test --features discover,proto-grpcweb-reflect --test grpcweb_oracle
//!
//! The milestone crux + anti-stub proof: this drives the REAL production flow — reflection recon
//! (`enrich_surface_reflect`, the path `main.rs` Command::Scan runs) → recovered `DescriptorPool` →
//! `synthesize` a peer-identity message from the INPUT descriptor → send it under owner/`trialB`/
//! `ctrlB2` through the EXISTING gated destructive door `Harness::inject_proto` → decode-compare →
//! FIRE on a decoded cross-tenant witness → `Supported` + one `Finding`. The oracle is invoked here
//! exactly as `main.rs` invokes `grpcweb_oracle::run`, so a synthesized grpc-web message really
//! leaves via the gated door — not a unit-test-only mechanism.
//!
//! Legs:
//!   (SC1/SC2) oracle_fires_end_to_end_through_scan_path — recon→pool→synthesize→gated send→decoded
//!             cross-tenant witness→Supported+Finding (the honest `Supported`).
//!   (SC1)     oracle_policyblocked_without_destructive — no `--allow-destructive` ⇒ the gated door
//!             denies the send neutrally (no byte leaves) ⇒ PolicyBlocked, no finding.
//!   (SC2)     oracle_firing_negative_control_permission_denied — a `PERMISSION_DENIED` endpoint the
//!             control proves the oracle does NOT fire on.
//!   (SEC-18)  oracle_decoded_value_never_enters_findings + leaky non-vacuity control.
#![cfg(all(feature = "discover", feature = "proto-grpcweb-reflect"))]

mod common;

use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use url::Url;

use evocrawl::auth::{Auth, AuthScope};
use evocrawl::detect::grpcweb_oracle::{self, OracleStatus};
use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
use evocrawl::detect::idor::{RelationTrial, RelationTrials};
use evocrawl::protocol::grpcweb::GrpcWebAdapter;
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::report::{AttackSurface, PageEntry};
use evocrawl::scope::Scope;

use prost_reflect::prost::Message;
use prost_reflect::prost_types::{
    DescriptorProto, FieldDescriptorProto, FileDescriptorProto, MethodDescriptorProto,
    ServiceDescriptorProto,
    field_descriptor_proto::{Label, Type},
};

use common::{FixtureRequest, FixtureServer};

const V1_PATH: &str = "/grpc.reflection.v1.ServerReflection/ServerReflectionInfo";
const GETITEM_PATH: &str = "/store.Store/GetItem";
/// A planted secret in the decoded RESPONSE (`Item.owner`) — SEC-02: it must reach NONE of the
/// findings/output. Never a request value (we synthesize only the numeric id).
const PLANTED_SECRET: &str = "victim-secret-token-9f3a@corp.example";

// ── fixture schema: package store; GetItemRequest{int64 id=1}; Item{int64 id=1; string owner=2};
//    service Store { rpc GetItem(GetItemRequest) returns (Item); } ────────────────────────────────

fn store_file_descriptor_proto_bytes() -> Vec<u8> {
    let fdp = FileDescriptorProto {
        name: Some("store.proto".to_string()),
        package: Some("store".to_string()),
        message_type: vec![
            DescriptorProto {
                name: Some("GetItemRequest".to_string()),
                field: vec![FieldDescriptorProto {
                    name: Some("id".to_string()),
                    number: Some(1),
                    label: Some(Label::Optional as i32),
                    r#type: Some(Type::Int64 as i32),
                    ..Default::default()
                }],
                ..Default::default()
            },
            DescriptorProto {
                name: Some("Item".to_string()),
                field: vec![
                    FieldDescriptorProto {
                        name: Some("id".to_string()),
                        number: Some(1),
                        label: Some(Label::Optional as i32),
                        r#type: Some(Type::Int64 as i32),
                        ..Default::default()
                    },
                    FieldDescriptorProto {
                        name: Some("owner".to_string()),
                        number: Some(2),
                        label: Some(Label::Optional as i32),
                        r#type: Some(Type::String as i32),
                        ..Default::default()
                    },
                ],
                ..Default::default()
            },
        ],
        service: vec![ServiceDescriptorProto {
            name: Some("Store".to_string()),
            method: vec![MethodDescriptorProto {
                name: Some("GetItem".to_string()),
                input_type: Some(".store.GetItemRequest".to_string()),
                output_type: Some(".store.Item".to_string()),
                ..Default::default()
            }],
            ..Default::default()
        }],
        syntax: Some("proto3".to_string()),
        ..Default::default()
    };
    fdp.encode_to_vec()
}

// ── wire helpers (response side) ──────────────────────────────────────────────────────

fn put_varint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let byte = (value & 0x7F) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            break;
        }
        out.push(byte | 0x80);
    }
}

fn put_len_field(out: &mut Vec<u8>, tag: u8, bytes: &[u8]) {
    out.push(tag);
    put_varint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

/// A protobuf `Item { id = <id>; owner = <owner> }` message body.
fn item_body(id: u64, owner: &str) -> Vec<u8> {
    let mut v = Vec::new();
    v.push(0x08); // field 1 (id), wire 0 (varint)
    put_varint(&mut v, id);
    put_len_field(&mut v, 0x12, owner.as_bytes()); // field 2 (owner), wire 2 (len)
    v
}

/// `ServerReflectionResponse { file_descriptor_response { file_descriptor_proto = [..] } }`.
fn reflection_response(fdps: &[Vec<u8>]) -> Vec<u8> {
    let mut fdr = Vec::new();
    for fdp in fdps {
        put_len_field(&mut fdr, 0x0A, fdp);
    }
    let mut resp = Vec::new();
    put_len_field(&mut resp, 0x22, &fdr); // field 4 = file_descriptor_response
    resp
}

/// A grpc-go-style `-text` reply: one DATA frame + one TRAILER frame with `grpc-status`, base64.
fn grpc_web_text_reply(data_payload: &[u8], grpc_status: i64) -> String {
    let mut framed = Vec::new();
    framed.push(0x00);
    framed.extend_from_slice(&(data_payload.len() as u32).to_be_bytes());
    framed.extend_from_slice(data_payload);
    let trailer = format!("grpc-status:{grpc_status}\r\ngrpc-message:\r\n");
    framed.push(0x80);
    framed.extend_from_slice(&(trailer.len() as u32).to_be_bytes());
    framed.extend_from_slice(trailer.as_bytes());
    B64.encode(framed)
}

/// A trailers-only `-text` body: NO data frame, only a trailer with a non-zero grpc-status.
fn grpc_web_text_denied(grpc_status: i64) -> String {
    let trailer = format!("grpc-status:{grpc_status}\r\ngrpc-message:permission denied\r\n");
    let mut framed = vec![0x80];
    framed.extend_from_slice(&(trailer.len() as u32).to_be_bytes());
    framed.extend_from_slice(trailer.as_bytes());
    B64.encode(framed)
}

// ── fixture registration ──────────────────────────────────────────────────────────────

fn authorization(req: &FixtureRequest) -> String {
    req.headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
        .map(|(_, v)| v.clone())
        .unwrap_or_default()
}

/// Register the grpc-go permissive reflection handler (returns the store schema).
fn register_reflection(server: &FixtureServer) {
    let reply = grpc_web_text_reply(&reflection_response(&[store_file_descriptor_proto_bytes()]), 0);
    server.register(
        V1_PATH,
        Arc::new(move |_req: &FixtureRequest| {
            (200, "application/grpc-web-text".to_string(), reply.clone())
        }),
    );
}

/// Register the `GetItem` RPC. `leak_to_trial`: when true the server returns tenant-A's object to
/// BOTH owner + trialB (a cross-tenant IDOR leak) and DENIES ctrlB2 (the tenant-noise control);
/// when false it DENIES trialB (`PERMISSION_DENIED`) — the firing negative control.
fn register_getitem(server: &FixtureServer, leak_to_trial: bool) {
    // Tenant-A's object (with the planted secret in the decoded `owner` field).
    let object = grpc_web_text_reply(&item_body(1, PLANTED_SECRET), 0);
    let denied = grpc_web_text_denied(7); // PERMISSION_DENIED
    server.register(
        GETITEM_PATH,
        Arc::new(move |req: &FixtureRequest| {
            let auth = authorization(req);
            let body = if auth.contains("ownerTok") {
                object.clone()
            } else if auth.contains("trialTok") {
                if leak_to_trial { object.clone() } else { denied.clone() }
            } else {
                // ctrlB2 (or anyone else) is denied ⇒ isolation confirmed (validates the leak).
                denied.clone()
            };
            (200, "application/grpc-web-text".to_string(), body)
        }),
    );
}

// ── surface + identity + harness builders ───────────────────────────────────────────────

fn surface_with_store_endpoint(base: &str) -> AttackSurface {
    let mut surface = empty_surface(base);
    surface.pages.push(PageEntry {
        url: format!("{base}/store.Store/GetItem"),
        status: 200,
        auth_state: "authenticated".to_string(),
    });
    GrpcWebAdapter::enrich_surface(&mut surface); // schema-free discovery (schema_coverage=degraded)
    surface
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

fn identity_with_bearer(label: &str, token: &str, base: &str) -> Arc<Identity> {
    let seed = Url::parse(base).unwrap();
    Arc::new(
        Identity::authenticated(
            label,
            Auth::Bearer(token.to_string()),
            AuthScope::new(&seed),
            Default::default(),
            None,
        )
        .unwrap(),
    )
}

fn config_for(base: &str, allow_destructive: bool) -> Arc<ScanConfig> {
    let seed = Url::parse(base).unwrap();
    Arc::new(ScanConfig {
        scope: Scope::new(&seed, &[], &[], &[]),
        allow_destructive,
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(1000)),
        budget_max: 1000,
    })
}

/// Recon → pool-carrying adapter (the production `enrich_surface_reflect` path) + the lifted surface.
async fn recon(base: &str, surface: &mut AttackSurface, owner: Arc<Identity>) -> GrpcWebAdapter {
    let reflect_harness = Harness {
        config: config_for(base, false),
        identity: owner,
    };
    GrpcWebAdapter::enrich_surface_reflect(surface, &reflect_harness).await
}

fn cross_tenant_relations(trial: Arc<Identity>, control: Option<Arc<Identity>>) -> RelationTrials {
    RelationTrials {
        cross_tenant: Some(RelationTrial { trial, control }),
        lower_role: None,
        revoked: None,
    }
}

// ══ SC1/SC2: the honest Supported — the oracle FIRES end-to-end through the Scan path ═══════════

#[tokio::test]
async fn oracle_fires_end_to_end_through_scan_path() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let server = FixtureServer::new().await;
    let base = server.base_url();
    register_reflection(&server);
    register_getitem(&server, /* leak_to_trial */ true);

    let owner = identity_with_bearer("owner", "ownerTok", &base);
    let trial = identity_with_bearer("trialB", "trialTok", &base);
    let ctrl = identity_with_bearer("ctrlB2", "ctrlTok", &base);

    // Production recon: recover the descriptor pool + lift schema_coverage degraded→supported.
    let mut surface = surface_with_store_endpoint(&base);
    let adapter = recon(&base, &mut surface, owner.clone()).await;
    assert!(
        surface
            .grpcweb_endpoints
            .iter()
            .any(|e| e.schema_coverage == "supported"),
        "recon must lift the covered endpoint to supported (pool recovered)"
    );

    // The gated DESTRUCTIVE door is open (--allow-destructive) so the synthesized send leaves.
    let harness = Harness {
        config: config_for(&base, /* allow_destructive */ true),
        identity: owner,
    };
    let relations = cross_tenant_relations(trial, Some(ctrl));
    let (findings, statuses) = grpcweb_oracle::run(&adapter, &surface, &relations, &harness).await;

    assert_eq!(findings.len(), 1, "the cross-tenant witness fires exactly one finding");
    let f = &findings[0];
    assert_eq!(f.kind, "security_boundary_violation_validated");
    assert_eq!(f.cwe, Some(639));
    assert_eq!(f.param, "id", "the schema-typed ID field is the injectable param");
    assert!(
        statuses.iter().any(|(_, s)| *s == OracleStatus::Supported),
        "the endpoint renders runtime Supported on the fired hit (§9.3 GRPCWEB-12)"
    );
}

// ══ SC1: PolicyBlocked without --allow-destructive (a NEUTRAL gate deny, no byte leaves) ════════

#[tokio::test]
async fn oracle_policyblocked_without_destructive() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let server = FixtureServer::new().await;
    let base = server.base_url();
    register_reflection(&server);
    register_getitem(&server, true);

    let owner = identity_with_bearer("owner", "ownerTok", &base);
    let trial = identity_with_bearer("trialB", "trialTok", &base);
    let ctrl = identity_with_bearer("ctrlB2", "ctrlTok", &base);

    let mut surface = surface_with_store_endpoint(&base);
    let adapter = recon(&base, &mut surface, owner.clone()).await;

    // allow_destructive = false ⇒ gate 2 denies the grpc-web POST neutrally.
    let harness = Harness {
        config: config_for(&base, /* allow_destructive */ false),
        identity: owner,
    };
    let relations = cross_tenant_relations(trial, Some(ctrl));
    let (findings, statuses) = grpcweb_oracle::run(&adapter, &surface, &relations, &harness).await;

    assert!(findings.is_empty(), "a PolicyBlocked (gate-denied) oracle recovers nothing");
    assert!(
        statuses.iter().any(|(_, s)| *s == OracleStatus::PolicyBlocked),
        "the endpoint renders runtime PolicyBlocked without --allow-destructive"
    );
}

// ══ SC2: firing negative control — PERMISSION_DENIED to trialB ⇒ NO fire ═══════════════════════

#[tokio::test]
async fn oracle_firing_negative_control_permission_denied() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let server = FixtureServer::new().await;
    let base = server.base_url();
    register_reflection(&server);
    register_getitem(&server, /* leak_to_trial */ false); // trialB is DENIED

    let owner = identity_with_bearer("owner", "ownerTok", &base);
    let trial = identity_with_bearer("trialB", "trialTok", &base);
    let ctrl = identity_with_bearer("ctrlB2", "ctrlTok", &base);

    let mut surface = surface_with_store_endpoint(&base);
    let adapter = recon(&base, &mut surface, owner.clone()).await;
    let harness = Harness {
        config: config_for(&base, true),
        identity: owner,
    };
    let relations = cross_tenant_relations(trial, Some(ctrl));
    let (findings, statuses) = grpcweb_oracle::run(&adapter, &surface, &relations, &harness).await;

    assert!(
        findings.is_empty(),
        "the firing control (PERMISSION_DENIED to trialB) must NOT fire the oracle"
    );
    assert!(
        statuses.iter().any(|(_, s)| *s == OracleStatus::NotObserved),
        "an applicable-but-enforced endpoint renders runtime NotObserved (not Supported)"
    );
}

// ══ SEC-18: decoded field VALUES never enter findings/output + leaky-oracle non-vacuity ═════════

#[tokio::test]
async fn oracle_decoded_value_never_enters_findings() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let server = FixtureServer::new().await;
    let base = server.base_url();
    register_reflection(&server);
    register_getitem(&server, true);

    let owner = identity_with_bearer("owner", "ownerTok", &base);
    let trial = identity_with_bearer("trialB", "trialTok", &base);
    let ctrl = identity_with_bearer("ctrlB2", "ctrlTok", &base);

    let mut surface = surface_with_store_endpoint(&base);
    let adapter = recon(&base, &mut surface, owner.clone()).await;
    let harness = Harness {
        config: config_for(&base, true),
        identity: owner,
    };
    let relations = cross_tenant_relations(trial, Some(ctrl));
    let (findings, _statuses) = grpcweb_oracle::run(&adapter, &surface, &relations, &harness).await;
    assert_eq!(findings.len(), 1, "positive fires (so the redaction assertion is non-vacuous)");

    // SEC-02: the planted secret lives ONLY in the decoded RESPONSE (Item.owner) — it must reach
    // NONE of the serialized finding (JSON/NDJSON/SARIF all derive from `Finding`).
    let serialized = serde_json::to_string(&findings).unwrap();
    assert!(
        !serialized.contains(PLANTED_SECRET),
        "SEC-02: a decoded response field VALUE must never enter the findings output"
    );

    // LEAKY-ORACLE NON-VACUITY CONTROL: a hand-built finding that DOES carry the secret proves the
    // scan above would have caught a leak (the assertion is not vacuously true).
    let mut leaky = findings.clone();
    leaky[0].evidence = format!("leaked decoded value: {PLANTED_SECRET}");
    let leaky_serialized = serde_json::to_string(&leaky).unwrap();
    assert!(
        leaky_serialized.contains(PLANTED_SECRET),
        "non-vacuity: a leaky finding WOULD surface the secret — the redaction check is real"
    );
}
