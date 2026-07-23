//! v17.0 P99 (GRPCWEB-11, SEC-02) — the Scan-path, NAMES-ONLY gRPC-Web `correlate`.
//!
//!   cargo test --features discover,proto-grpcweb-reflect --test grpcweb_correlate
//!
//! Under reflection the observe-only ceiling lifts: `correlate` decodes the reflection-covered ops'
//! request/response field NAMES from the cached `DescriptorPool`(s) and emits a producer→consumer
//! `EffectLink` when a response field NAME of op A equals a request field NAME of op B. Only NAMES
//! ever enter the link (`identifier` = the shared field NAME) — a decoded VALUE never does (SEC-02).
//! The link is produced through the SAME trait `correlate` entry `main.rs` invokes in the Scan path
//! (over a pool-carrying adapter), so it is exercised as reachable production code, not dead code.
#![cfg(all(feature = "discover", feature = "proto-grpcweb-reflect"))]

use evocrawl::protocol::grpcweb::GrpcWebAdapter;
use evocrawl::protocol::grpcweb_reflect::{ReflectedService, descriptor_pool_from_files};
use evocrawl::protocol::{ProtocolAdapter, ProtocolObservation};

use prost_reflect::prost::Message;
use prost_reflect::prost_types::{
    DescriptorProto, FieldDescriptorProto, FileDescriptorProto, MethodDescriptorProto,
    ServiceDescriptorProto,
    field_descriptor_proto::{Label, Type},
};

/// A planted secret in the decoded RESPONSE (`Item.owner`). SEC-02: it must reach NONE of the
/// emitted `EffectLink`s (the link carries the shared field NAME `id` only, never a value).
const PLANTED_SECRET: &str = "victim-secret-token-9f3a@corp.example";

// ── net-free fixture schema (no codegen; built from prost_types + descriptor_pool_from_files) ──
// package store;
//   CreateItemRequest { string name = 1 }
//   GetItemRequest    { int64  id   = 1 }
//   Item              { int64  id   = 1; string owner = 2 }
//   service Store {
//     rpc CreateItem(CreateItemRequest) returns (Item);   // OUTPUT Item carries {id, owner}
//     rpc GetItem(GetItemRequest)       returns (Item);   // INPUT consumes {id}
//   }
fn store_fdp_bytes() -> Vec<u8> {
    let f = |name: &str, number: i32, ty: Type| FieldDescriptorProto {
        name: Some(name.to_string()),
        number: Some(number),
        label: Some(Label::Optional as i32),
        r#type: Some(ty as i32),
        ..Default::default()
    };
    let fdp = FileDescriptorProto {
        name: Some("store.proto".to_string()),
        package: Some("store".to_string()),
        message_type: vec![
            DescriptorProto {
                name: Some("CreateItemRequest".to_string()),
                field: vec![f("name", 1, Type::String)],
                ..Default::default()
            },
            DescriptorProto {
                name: Some("GetItemRequest".to_string()),
                field: vec![f("id", 1, Type::Int64)],
                ..Default::default()
            },
            DescriptorProto {
                name: Some("Item".to_string()),
                field: vec![f("id", 1, Type::Int64), f("owner", 2, Type::String)],
                ..Default::default()
            },
        ],
        service: vec![ServiceDescriptorProto {
            name: Some("Store".to_string()),
            method: vec![
                MethodDescriptorProto {
                    name: Some("CreateItem".to_string()),
                    input_type: Some(".store.CreateItemRequest".to_string()),
                    output_type: Some(".store.Item".to_string()),
                    ..Default::default()
                },
                MethodDescriptorProto {
                    name: Some("GetItem".to_string()),
                    input_type: Some(".store.GetItemRequest".to_string()),
                    output_type: Some(".store.Item".to_string()),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }],
        syntax: Some("proto3".to_string()),
        ..Default::default()
    };
    fdp.encode_to_vec()
}

// ── protobuf wire helpers (response side, hand-rolled — no codegen) ──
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

/// A protobuf `Item { id = <id>; owner = <owner> }` message body.
fn item_body(id: u64, owner: &str) -> Vec<u8> {
    let mut v = Vec::new();
    v.push(0x08); // field 1 (id), wire 0 (varint)
    put_varint(&mut v, id);
    v.push(0x12); // field 2 (owner), wire 2 (len-delimited)
    put_varint(&mut v, owner.len() as u64);
    v.extend_from_slice(owner.as_bytes());
    v
}

fn adapter_with_store_pool() -> GrpcWebAdapter {
    let pool = descriptor_pool_from_files(&[store_fdp_bytes()]).expect("pool builds from FDP");
    GrpcWebAdapter::with_reflect_pools(vec![ReflectedService {
        service: "store.Store".to_string(),
        pool,
    }])
}

fn obs(endpoint: &str, body: &str) -> ProtocolObservation {
    ProtocolObservation {
        endpoint: endpoint.to_string(),
        status: 200,
        body: body.to_string(),
    }
}

const CREATE_EP: &str = "https://api.test/store.Store/CreateItem";
const GET_EP: &str = "https://api.test/store.Store/GetItem";

// ══ GRPCWEB-11: positive — a NAMES-ONLY producer→consumer EffectLink ══════════════════════════

#[test]
fn correlate_emits_names_only_producer_consumer_link() {
    let a = adapter_with_store_pool();
    // CreateItem returns an Item whose OUTPUT carries {id, owner}; the decoded body is a REAL
    // message with a VALUE in `owner`. GetItem consumes {id}. ⇒ CreateItem →(id)→ GetItem.
    let create_resp = GrpcWebAdapter::encode_text_frame(&item_body(42, PLANTED_SECRET));
    let links = a.correlate(&[obs(CREATE_EP, &create_resp), obs(GET_EP, "")]);

    assert_eq!(links.len(), 1, "exactly one producer→consumer link on the shared `id` NAME");
    let link = &links[0];
    assert_eq!(link.producer, "grpcweb store.Store/CreateItem");
    assert_eq!(link.consumer, "grpcweb store.Store/GetItem");
    assert_eq!(
        link.identifier, "id",
        "identifier is the shared field NAME only (never a value)"
    );
}

// ══ GRPCWEB-11: determinism — dedup + deterministic sort (P100 determinism leg) ═══════════════

#[test]
fn correlate_is_deterministic_and_deduped() {
    let a = adapter_with_store_pool();
    let create_resp = GrpcWebAdapter::encode_text_frame(&item_body(7, "x"));
    // Repeated observations for the same ops must NOT multiply the links.
    let run = || {
        a.correlate(&[
            obs(GET_EP, ""),
            obs(CREATE_EP, &create_resp),
            obs(CREATE_EP, &create_resp),
            obs(GET_EP, ""),
        ])
    };
    let first = run();
    let second = run();
    assert_eq!(first.len(), 1, "duplicate observations dedup to one link");
    assert_eq!(first, second, "correlate output is byte-stable across repeated runs");
}

// ══ SEC-02: value-redaction control (non-vacuous) ═════════════════════════════════════════════

#[test]
fn correlate_never_leaks_a_decoded_value() {
    let a = adapter_with_store_pool();
    let create_resp = GrpcWebAdapter::encode_text_frame(&item_body(42, PLANTED_SECRET));
    let links = a.correlate(&[obs(CREATE_EP, &create_resp), obs(GET_EP, "")]);

    // The decoded VALUE (`owner = PLANTED_SECRET`) reaches NONE of producer/consumer/identifier.
    for l in &links {
        assert!(!l.producer.contains(PLANTED_SECRET));
        assert!(!l.consumer.contains(PLANTED_SECRET));
        assert!(!l.identifier.contains(PLANTED_SECRET));
    }

    // NON-VACUITY: the very same response body IS decodable to that value — proving the redaction
    // above is meaningful, not merely that the value was never present.
    let pool = descriptor_pool_from_files(&[store_fdp_bytes()]).unwrap();
    let item_desc = pool
        .get_message_by_name("store.Item")
        .expect("Item descriptor present");
    let decoded = evocrawl::protocol::grpcweb_reflect::decode_message(&item_desc, &item_body(42, PLANTED_SECRET))
        .expect("Item body decodes");
    let owner = decoded
        .get_field_by_name("owner")
        .expect("owner field present");
    assert_eq!(
        owner.as_str(),
        Some(PLANTED_SECRET),
        "the planted secret IS decodable from the same body (redaction control is non-vacuous)"
    );
}

// ══ GRPCWEB-11: an uncovered op contributes nothing (the honest observe-only ceiling) ═════════

#[test]
fn correlate_yields_nothing_for_uncovered_service() {
    let a = adapter_with_store_pool();
    // A well-formed gRPC-Web path whose service is NOT in any cached pool ⇒ no link (never guessed).
    let links = a.correlate(&[
        obs("https://api.test/other.Svc/DoThing", ""),
        obs("https://api.test/other.Svc/DoOther", ""),
    ]);
    assert!(links.is_empty(), "uncovered services expose no field binding ⇒ no EffectLink");
}
