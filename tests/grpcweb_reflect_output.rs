//! v17.0 P100 (OUT-19, BUILD-32) — the OUTPUT-layer finalization proofs for reflection-recovered
//! gRPC-Web schema. Net-free (an in-tree `DescriptorPool` built from canned FDP bytes; NO server):
//!
//!   cargo test --features discover,proto-grpcweb-reflect --test grpcweb_reflect_output
//!
//! Complements `tests/grpcweb_reflect_recon.rs` (which proves SEC-02 at the schema-DERIVATION layer)
//! by carrying the recovered schema all the way THROUGH the three report serializers:
//!
//!   (OUT-19 shape) the recovered service/method + field NAMES + TYPE labels render across JSON,
//!         NDJSON, and SARIF 2.1.0.
//!   (SEC-02 non-vacuity) a decoded field VALUE — planted in a real message body and proven decodable
//!         (the control) — appears in NONE of the three serialized outputs.
//!   (§9.3 two axes) the STATIC capability ceiling (`evocrawl/adapter_capabilities`) and the RUNTIME
//!         per-endpoint status (`evocrawl/grpcweb_runtime_status`) render as SEPARATE SARIF axes.
//!   (BUILD-32 determinism) decode+serialize twice ⇒ byte-identical JSON, NDJSON, and SARIF.
#![cfg(all(feature = "discover", feature = "proto-grpcweb-reflect"))]

mod common;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;

use evocrawl::crawl::StopReason;
use evocrawl::detect::ScanReport;
use evocrawl::detect::sarif::to_sarif;
use evocrawl::protocol::grpcweb::GrpcWebAdapter;
use evocrawl::protocol::grpcweb_reflect::{self, ReflectedService};
use evocrawl::protocol::{adapter_capability_table, ProtocolAdapter, ProtocolObservation};
use evocrawl::report::AttackSurface;
use evocrawl::surface::GrpcWebEndpoint;

use prost_reflect::prost::Message;
use prost_reflect::prost_types::{
    field_descriptor_proto::{Label, Type},
    DescriptorProto, FieldDescriptorProto, FileDescriptorProto, MethodDescriptorProto,
    ServiceDescriptorProto,
};

const SEED: &str = "https://target.test/";
const ENDPOINT: &str = "https://target.test/echo.EchoService/Echo";
/// A decodable field VALUE planted in the message body — MUST never reach any serialized output.
const SECRET: &str = "hunter2-super-secret-token@example.com";

// ── canned fixture (prost-types → FileDescriptorProto wire bytes; NO codegen, NO network) ────────

/// `package echo; message EchoRequest{string message=1;} message EchoReply{string reply=1;}
/// service EchoService{rpc Echo(EchoRequest) returns (EchoReply);}`.
fn echo_file_descriptor_proto_bytes() -> Vec<u8> {
    let string_field = |name: &str| FieldDescriptorProto {
        name: Some(name.to_string()),
        number: Some(1),
        label: Some(Label::Optional as i32),
        r#type: Some(Type::String as i32),
        ..Default::default()
    };
    let fdp = FileDescriptorProto {
        name: Some("echo.proto".to_string()),
        package: Some("echo".to_string()),
        message_type: vec![
            DescriptorProto {
                name: Some("EchoRequest".to_string()),
                field: vec![string_field("message")],
                ..Default::default()
            },
            DescriptorProto {
                name: Some("EchoReply".to_string()),
                field: vec![string_field("reply")],
                ..Default::default()
            },
        ],
        service: vec![ServiceDescriptorProto {
            name: Some("EchoService".to_string()),
            method: vec![MethodDescriptorProto {
                name: Some("Echo".to_string()),
                input_type: Some(".echo.EchoRequest".to_string()),
                output_type: Some(".echo.EchoReply".to_string()),
                ..Default::default()
            }],
            ..Default::default()
        }],
        syntax: Some("proto3".to_string()),
        ..Default::default()
    };
    fdp.encode_to_vec()
}

/// A protobuf-encoded `EchoReply { reply = <value> }` message body (field 1, string).
fn echo_reply_body(value: &str) -> Vec<u8> {
    let mut v = vec![0x0A];
    v.push(value.len() as u8);
    v.extend_from_slice(value.as_bytes());
    v
}

/// A grpc-go-style `-text` reply body carrying `data` in a DATA frame + a trailers frame
/// (`grpc-status:0`), base64-encoded — the wire shape `normalize` observes.
fn grpc_web_text_reply(data: &[u8]) -> String {
    let mut framed = Vec::new();
    framed.push(0x00);
    framed.extend_from_slice(&(data.len() as u32).to_be_bytes());
    framed.extend_from_slice(data);
    let trailer = b"grpc-status:0\r\ngrpc-message:\r\n";
    framed.push(0x80);
    framed.extend_from_slice(&(trailer.len() as u32).to_be_bytes());
    framed.extend_from_slice(trailer);
    B64.encode(framed)
}

fn echo_pool() -> prost_reflect::DescriptorPool {
    grpcweb_reflect::descriptor_pool_from_files(&[echo_file_descriptor_proto_bytes()])
        .expect("pool builds from echo FDP (no codegen)")
}

fn empty_surface() -> AttackSurface {
    AttackSurface {
        seed: SEED.to_string(),
        target_revision: Default::default(),
        rest_operations: Vec::new(),
        graphql_operations: Vec::new(),
        ws_endpoints: Vec::new(),
        soap_operations: Vec::new(),
        grpcweb_endpoints: Vec::new(),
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

/// Build the report the way the reflect path would: the observation body carries the planted SECRET
/// in a DATA frame; `normalize` (over a descriptor-covered pool) enriches `inferred_schema` with
/// NAMES + TYPES only. The endpoint's runtime `schema_coverage` is lifted to `supported` (the P97
/// runtime axis), the static ceiling comes from `adapter_capability_table()`.
fn reflect_output_report() -> ScanReport {
    let adapter = GrpcWebAdapter::with_reflect_pools(vec![ReflectedService {
        service: "echo.EchoService".to_string(),
        pool: echo_pool(),
    }]);
    let obs = ProtocolObservation {
        endpoint: ENDPOINT.to_string(),
        status: 200,
        body: grpc_web_text_reply(&echo_reply_body(SECRET)),
    };
    let ops = adapter.normalize(&obs);
    assert_eq!(ops.len(), 1, "one Observed grpc-web op");
    assert!(
        ops[0].inferred_schema.is_some(),
        "descriptor-covered op carries a recovered schema"
    );

    let mut surface = empty_surface();
    surface.grpcweb_endpoints.push(GrpcWebEndpoint {
        service: "echo.EchoService".to_string(),
        method: "Echo".to_string(),
        endpoint: ENDPOINT.to_string(),
        content_subtype: "grpc-web-text".to_string(),
        // RUNTIME per-endpoint axis lifted degraded→supported by reflection (P97).
        schema_coverage: "supported".to_string(),
        reachable: false,
        reflect_transport: String::new(),
    });

    ScanReport {
        adapter_capabilities: adapter_capability_table(),
        discovered_operations: ops,
        ..crate::common::blank_report(surface)
    }
}

fn ndjson(report: &ScanReport) -> String {
    let mut buf = Vec::new();
    report.write_ndjson(&mut buf).unwrap();
    String::from_utf8(buf).unwrap()
}

// ── OUT-19 shape + SEC-02 non-vacuity, per format ────────────────────────────────────────────────

#[test]
fn control_planted_value_is_decodable() {
    // Non-vacuity control: the SECRET IS decodable from the message body, so its ABSENCE from the
    // outputs below is a real redaction property — not a value that was simply never present.
    let pool = echo_pool();
    let reply = grpcweb_reflect::resolve_message(&pool, "echo.EchoReply").expect("EchoReply");
    let msg = grpcweb_reflect::decode_message(&reply, &echo_reply_body(SECRET))
        .expect("EchoReply body decodes");
    assert_eq!(
        msg.get_field_by_name("reply").and_then(|v| v.as_str().map(str::to_string)),
        Some(SECRET.to_string()),
        "control: the planted VALUE is genuinely decodable from the wire body"
    );
}

#[test]
fn recovered_schema_shape_and_sec02_in_json() {
    let report = reflect_output_report();
    let json = serde_json::to_string_pretty(&report).unwrap();

    // Shape: service/method + field NAMES + a TYPE label all present.
    for token in ["echo.EchoService", "Echo", "message", "reply", "string"] {
        assert!(json.contains(token), "JSON missing recovered-schema token {token:?}");
    }
    // SEC-02: the decoded field VALUE never appears.
    assert!(!json.contains(SECRET) && !json.contains("hunter2"), "JSON leaked a decoded VALUE");
}

#[test]
fn recovered_schema_shape_and_sec02_in_ndjson() {
    let report = reflect_output_report();
    let nd = ndjson(&report);

    for token in ["echo.EchoService", "Echo", "message", "reply", "string"] {
        assert!(nd.contains(token), "NDJSON missing recovered-schema token {token:?}");
    }
    // The recovered op rides its own tagged line.
    assert!(nd.contains("\"grpcweb_endpoint\""), "NDJSON missing tagged grpcweb_endpoint record");
    assert!(!nd.contains(SECRET) && !nd.contains("hunter2"), "NDJSON leaked a decoded VALUE");
}

#[test]
fn recovered_schema_shape_and_sec02_in_sarif() {
    let report = reflect_output_report();
    let sarif = to_sarif(&report);
    let blob = serde_json::to_string(&sarif).unwrap();

    for token in ["echo.EchoService", "Echo", "message", "reply", "string"] {
        assert!(blob.contains(token), "SARIF missing recovered-schema token {token:?}");
    }
    assert!(!blob.contains(SECRET) && !blob.contains("hunter2"), "SARIF leaked a decoded VALUE");
}

// ── §9.3 two axes: static ceiling vs runtime per-endpoint, SEPARATE ───────────────────────────────

#[test]
fn static_ceiling_and_runtime_status_render_on_separate_sarif_axes() {
    let report = reflect_output_report();
    let sarif = to_sarif(&report);
    let props = &sarif["runs"][0]["properties"];

    // Two DISTINCT PropertyBag keys — the static build-capability ceiling and the runtime
    // per-endpoint status are never conflated.
    let static_axis = props["evocrawl/adapter_capabilities"]
        .as_array()
        .expect("static adapter_capabilities axis present");
    let runtime_axis = props["evocrawl/grpcweb_runtime_status"]
        .as_array()
        .expect("runtime grpcweb_runtime_status axis present");
    assert!(!static_axis.is_empty(), "static ceiling axis non-empty");
    assert_eq!(runtime_axis.len(), 1, "one runtime per-endpoint row");

    // STATIC axis: the grpc-web `import` ceiling stays Degraded even under reflect (never lifted on
    // the static axis — only the runtime axis lifts).
    assert!(
        static_axis.iter().any(|r| r["adapter"] == "grpcweb"
            && r["capability"] == "import"
            && r["status"] == "degraded"),
        "static grpcweb import ceiling must stay degraded"
    );
    // RUNTIME axis: the covered endpoint is lifted to supported.
    assert_eq!(
        runtime_axis[0]["schema_coverage"], "supported",
        "runtime per-endpoint status is the lifted axis"
    );
    // The runtime rows carry NO static `capability` field and the static rows carry NO per-endpoint
    // `schema_coverage` field — structurally distinct, never merged.
    assert!(runtime_axis[0].get("capability").is_none(), "runtime row is not a capability row");
    assert!(
        static_axis.iter().all(|r| r.get("schema_coverage").is_none()),
        "static ceiling row is not a per-endpoint runtime row"
    );
}

// ── BUILD-32 determinism: decode+serialize twice ⇒ byte-identical across all three formats ─────────

#[test]
fn reflect_output_serialization_is_deterministic() {
    let r1 = reflect_output_report();
    let r2 = reflect_output_report();

    assert_eq!(
        serde_json::to_string_pretty(&r1).unwrap(),
        serde_json::to_string_pretty(&r2).unwrap(),
        "JSON output is non-deterministic"
    );
    assert_eq!(ndjson(&r1), ndjson(&r2), "NDJSON output is non-deterministic");
    assert_eq!(
        serde_json::to_string(&to_sarif(&r1)).unwrap(),
        serde_json::to_string(&to_sarif(&r2)).unwrap(),
        "SARIF output is non-deterministic"
    );
}
