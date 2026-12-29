//! v18.0 P102 (Leg 2, IMPORT-01/02/03) — local `.pb`/FileDescriptorSet descriptor import,
//! END-TO-END, NET-FREE (an in-test FileDescriptorSet built with prost-types; NO network, NO
//! codegen, NO live target).
//!
//!   cargo test --features proto-grpcweb-import --test grpcweb_import
//!
//! The Leg-2 crux + anti-stub proof: an imported FDS covering `store.Store` lifts that endpoint's
//! RUNTIME per-endpoint `schema_coverage` `degraded`→`supported` (IMPORT-02) and populates the
//! adapter's reflect-pool carrier so `normalize` enriches the reflection-OFF op's `inferred_schema`
//! (IMPORT-02). The FIRING controls prove the ceiling is honest: an uncovered-only endpoint
//! (`other.Svc`) is NOT lifted, and a no-descriptor import lifts NOTHING (IMPORT-03). The STATIC
//! §9.3 `import` row is deliberately UNTOUCHED here (runtime-only lift — the recommended honest
//! resolution); `discover_grpcweb.rs` still asserts it stays `Degraded`.
#![cfg(feature = "proto-grpcweb-import")]

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;

use evocrawl::protocol::grpcweb::GrpcWebAdapter;
use evocrawl::protocol::grpcweb_import;
use evocrawl::protocol::{ProtocolAdapter as _, ProtocolObservation};
use evocrawl::report::{AttackSurface, PageEntry};

use prost_reflect::prost::Message;
use prost_reflect::prost_types::{
    DescriptorProto, FieldDescriptorProto, FileDescriptorProto, FileDescriptorSet,
    MethodDescriptorProto, ServiceDescriptorProto,
    field_descriptor_proto::{Label, Type},
};

const SEED: &str = "https://target.test";

// ── net-free fixture: a real `.pb` FileDescriptorSet (prost-types → wire bytes; NO codegen) ──────
//   package store;
//     GetItemRequest { int64 id = 1 }
//     Item           { int64 id = 1; string owner = 2 }
//   service Store { rpc GetItem(GetItemRequest) returns (Item); }

fn store_file_descriptor_set() -> Vec<u8> {
    let int64 = |name: &str| FieldDescriptorProto {
        name: Some(name.to_string()),
        number: Some(1),
        label: Some(Label::Optional as i32),
        r#type: Some(Type::Int64 as i32),
        ..Default::default()
    };
    let fdp = FileDescriptorProto {
        name: Some("store.proto".to_string()),
        package: Some("store".to_string()),
        message_type: vec![
            DescriptorProto {
                name: Some("GetItemRequest".to_string()),
                field: vec![int64("id")],
                ..Default::default()
            },
            DescriptorProto {
                name: Some("Item".to_string()),
                field: vec![
                    int64("id"),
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
    // The exact wire shape `protoc --descriptor_set_out` / `buf build -o` writes.
    FileDescriptorSet { file: vec![fdp] }.encode_to_vec()
}

/// A grpc-web-text body with one empty DATA frame + a `grpc-status:0` TRAILER frame (base64) —
/// enough for `normalize` to yield ONE observed op (it never decodes the message body).
fn grpc_web_text_status0() -> String {
    let mut framed = Vec::new();
    framed.push(0x00); // data frame, len 0
    framed.extend_from_slice(&0u32.to_be_bytes());
    let trailer = "grpc-status:0\r\ngrpc-message:\r\n";
    framed.push(0x80); // trailer frame
    framed.extend_from_slice(&(trailer.len() as u32).to_be_bytes());
    framed.extend_from_slice(trailer.as_bytes());
    B64.encode(framed)
}

/// A surface with a COVERED (`store.Store/GetItem`) and an UNCOVERED (`other.Svc/Foo`) gRPC-Web
/// endpoint, both schema-free-discovered (`schema_coverage = degraded`).
fn surface_two_endpoints() -> AttackSurface {
    let mut surface = empty_surface(SEED);
    surface.pages.push(page(&format!("{SEED}/store.Store/GetItem")));
    surface.pages.push(page(&format!("{SEED}/other.Svc/Foo")));
    GrpcWebAdapter::enrich_surface(&mut surface);
    surface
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

fn coverage_of(surface: &AttackSurface, service: &str) -> String {
    surface
        .grpcweb_endpoints
        .iter()
        .find(|e| e.service == service)
        .unwrap_or_else(|| panic!("endpoint for {service} not discovered"))
        .schema_coverage
        .clone()
}

// ── IMPORT-01: the decode chokepoint reuse (descriptor_pool_from_bytes) ───────────────────────────

#[test]
fn descriptor_pool_from_bytes_builds_pool_for_covered_service() {
    let pool = grpcweb_import::descriptor_pool_from_bytes(&[store_file_descriptor_set()])
        .expect("a valid FileDescriptorSet builds a DescriptorPool with NO codegen");
    assert!(
        pool.get_service_by_name("store.Store").is_some(),
        "the imported pool must cover the FDS's service"
    );
    assert!(
        pool.get_service_by_name("other.Svc").is_none(),
        "the pool must NOT invent a service the FDS never declared"
    );
}

#[test]
fn descriptor_pool_from_bytes_honest_none_on_empty_or_malformed() {
    assert!(
        grpcweb_import::descriptor_pool_from_bytes(&[]).is_none(),
        "no files ⇒ None (honest, no fabricated pool)"
    );
    assert!(
        grpcweb_import::descriptor_pool_from_bytes(&[vec![0xff, 0xff, 0xff, 0x7f]]).is_none(),
        "malformed FDS bytes ⇒ None (bounds-checked, panic-free)"
    );
}

// ── IMPORT-02: covered endpoint lifts degraded→supported; the pool feeds normalize ────────────────

#[test]
fn import_lifts_covered_endpoint_and_populates_carrier() {
    let mut surface = surface_two_endpoints();
    assert_eq!(coverage_of(&surface, "store.Store"), "degraded");
    assert_eq!(coverage_of(&surface, "other.Svc"), "degraded");

    let adapter = GrpcWebAdapter::new()
        .enrich_with_imported_descriptors(&mut surface, &[store_file_descriptor_set()]);

    // (IMPORT-02) the COVERED endpoint lifts.
    assert_eq!(
        coverage_of(&surface, "store.Store"),
        "supported",
        "a descriptor-covered service must lift degraded→supported on the runtime axis"
    );

    // (IMPORT-02) the carrier is populated ⇒ `normalize` enriches the reflection-OFF op's schema.
    let obs = ProtocolObservation {
        endpoint: format!("{SEED}/store.Store/GetItem"),
        status: 200,
        body: grpc_web_text_status0(),
    };
    let ops = adapter.normalize(&obs);
    let schema = ops
        .iter()
        .find_map(|op| op.inferred_schema.as_deref())
        .expect("imported descriptors must feed normalize (inferred_schema present)");
    assert!(
        schema.contains("GetItem") && schema.contains("owner"),
        "the schema names the imported method + field NAMES (never values): {schema}"
    );
    assert!(
        !schema.contains("victim") && !schema.contains("secret"),
        "SEC-02: field NAMES/TYPES only — never a decoded value"
    );
}

// ── IMPORT-03 / RT-BLOCKER-A: the FIRING controls — uncovered / no-descriptor do NOT lift ─────────

#[test]
fn uncovered_only_import_does_not_lift() {
    let mut surface = surface_two_endpoints();
    // Import a pool covering ONLY `store.Store`; `other.Svc` is uncovered.
    let _ = GrpcWebAdapter::new()
        .enrich_with_imported_descriptors(&mut surface, &[store_file_descriptor_set()]);
    assert_eq!(
        coverage_of(&surface, "other.Svc"),
        "degraded",
        "FIRING CONTROL: an uncovered service must STAY degraded (no false lift)"
    );
}

#[test]
fn no_descriptor_import_lifts_nothing() {
    let mut surface = surface_two_endpoints();
    let _ = GrpcWebAdapter::new().enrich_with_imported_descriptors(&mut surface, &[]);
    assert_eq!(
        coverage_of(&surface, "store.Store"),
        "degraded",
        "no descriptor ⇒ NO lift (honest Degraded)"
    );
    assert_eq!(coverage_of(&surface, "other.Svc"), "degraded");
}
