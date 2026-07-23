//! gRPC-Web server-reflection schema recovery (GRPCWEB-05/06/07) — v17.0 P96 SEED.
//!
//! This module is compiled ONLY under `#[cfg(feature = "proto-grpcweb-reflect")]` (the `pub mod`
//! declaration in `src/protocol/mod.rs` is feature-gated), so every symbol here is absent from the
//! default single-static-musl rlib — the `nm` cfg-coverage gate (`tests/grpcweb_reflect_cfg_coverage.rs`)
//! proves it locally.
//!
//! ## What it does
//! gRPC server reflection (`grpc.reflection.v1.ServerReflection/ServerReflectionInfo`) lets a client
//! recover the SCHEMA (a `FileDescriptorSet`) of a running service at runtime. Recovering that schema
//! is the ONLY way to lift the gRPC-Web adapter above its observe-only `Degraded` ceiling: with a real
//! `MessageDescriptor` in hand, a protobuf response body decodes to typed fields instead of staying
//! opaque bytes.
//!
//! Two halves, both pure (no I/O — the ONLY egress is the caller routing a request through the gated
//! [`crate::detect::harness::Harness::inject_proto_read`] door):
//! 1. **Hand-rolled wire codec (GRPCWEB-06, the SEED carried into P97):** [`encode_server_reflection_request`]
//!    builds the minimal `ServerReflectionRequest` protobuf (a `list_services: "*"` or
//!    `file_containing_symbol: <pkg.Service>` query) and wraps it in the EXISTING
//!    [`super::grpcweb::GrpcWebAdapter::encode_text_frame`] (`-text` base64, `0x00` data-frame flag).
//!    [`decode_server_reflection_response`] is a **bounds-checked, panic-free, skip-unknown** protobuf
//!    field walk that extracts the repeated `FileDescriptorProto` bytes from a `FileDescriptorResponse`
//!    (or reads a `ListServiceResponse` / `ErrorResponse`). Any malformed field ⇒ `None` (never a
//!    panic, never a partial-fabricated descriptor).
//! 2. **Runtime decode (GRPCWEB-07):** [`descriptor_pool_from_files`] feeds the extracted
//!    `FileDescriptorProto` bytes to `prost-reflect`'s `DescriptorPool` with **NO codegen**
//!    (no protoc/prost-build), and [`decode_message`] decodes a grpc-web-text response body to a
//!    `DynamicMessage` whose fields can be read back. A decode miss returns `None` (fail-safe
//!    `Degraded`, never a fabricated witness).
//!
//! ## Transport reality (GRPCWEB-05, the FORK 1 decider)
//! `ServerReflectionInfo` is a **bidi-streaming** RPC. gRPC-Web structurally supports only unary +
//! server-streaming (no client/bidi streaming), so a spec-compliant grpc-web front-end (Envoy's
//! grpc-web filter, grpcwebproxy/traefik) CANNOT invoke it. It works ONLY against a permissive
//! wrapper (grpc-go's built-in grpc-web handler) that accepts a single-frame client stream +
//! half-close. The codec + door here are correct and net-free-provable; whether the transport
//! carries them is per-server-surface and recorded as a `gate_result` matrix in the phase SUMMARY.

use prost_reflect::{DescriptorPool, DynamicMessage, Kind, MessageDescriptor};

use super::grpcweb::GrpcWebAdapter;

// ── protobuf wire field tags (grpc.reflection.v1, proto3) ────────────────────────
// tag = (field_number << 3) | wire_type; wire_type 0 = varint, 2 = length-delimited.

/// `ServerReflectionRequest.list_services` — field 7, string. tag `(7<<3)|2 = 0x3A`.
const TAG_REQ_LIST_SERVICES: u8 = 0x3A;
/// `ServerReflectionRequest.file_containing_symbol` — field 4, string. tag `(4<<3)|2 = 0x22`.
const TAG_REQ_FILE_CONTAINING_SYMBOL: u8 = 0x22;

/// `ServerReflectionResponse.file_descriptor_response` — field 4, message. tag `(4<<3)|2 = 0x22`.
const FIELD_RESP_FILE_DESCRIPTOR: u64 = 4;
/// `ServerReflectionResponse.list_services_response` — field 6, message. tag `(6<<3)|2 = 0x32`.
const FIELD_RESP_LIST_SERVICES: u64 = 6;
/// `ServerReflectionResponse.error_response` — field 7, message. tag `(7<<3)|2 = 0x3A`.
const FIELD_RESP_ERROR: u64 = 7;

/// `FileDescriptorResponse.file_descriptor_proto` — field 1, repeated bytes. tag `(1<<3)|2 = 0x0A`.
const FIELD_FDR_FILE_DESCRIPTOR_PROTO: u64 = 1;
/// `ListServiceResponse.service` — field 1, repeated message. `ServiceResponse.name` — field 1, string.
const FIELD_LSR_SERVICE: u64 = 1;
const FIELD_SVC_NAME: u64 = 1;
/// `ErrorResponse.error_code` — field 1, int32 (varint). `ErrorResponse.error_message` — field 2, string.
const FIELD_ERR_CODE: u64 = 1;
const FIELD_ERR_MESSAGE: u64 = 2;

/// A `ServerReflectionRequest` query variant this spike can build (the two P97 recon needs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReflectionQuery<'a> {
    /// `list_services: "*"` — enumerate every service the server exposes.
    ListServices,
    /// `file_containing_symbol: <pkg.Service>` — fetch the descriptor(s) defining a symbol.
    FileContainingSymbol(&'a str),
}

/// The decoded, honest view of a `ServerReflectionResponse` (only the fields this spike reads).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerReflectionResponse {
    /// Raw `FileDescriptorProto` bytes (from a `FileDescriptorResponse`) — the schema payload.
    pub file_descriptor_protos: Vec<Vec<u8>>,
    /// Service names (from a `ListServiceResponse`).
    pub services: Vec<String>,
    /// `(error_code, error_message)` (from an `ErrorResponse`) — the honest negative.
    pub error: Option<(i32, String)>,
}

impl ServerReflectionResponse {
    /// Did the response carry NO usable schema and NO service list (an empty / error-only reply)?
    /// The caller treats this as `Degraded` — never a fabricated descriptor.
    pub fn is_empty(&self) -> bool {
        self.file_descriptor_protos.is_empty() && self.services.is_empty()
    }
}

// ── encode ───────────────────────────────────────────────────────────────────────

/// Append a base-128 varint (LEB128, unsigned) to `out`. Panic-free.
pub(crate) fn put_varint(out: &mut Vec<u8>, mut value: u64) {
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

/// Encode a length-delimited (wire-type 2) field: `[tag][varint len][bytes]`. Panic-free.
fn put_len_field(out: &mut Vec<u8>, tag: u8, bytes: &[u8]) {
    out.push(tag);
    put_varint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

/// Build the raw `ServerReflectionRequest` protobuf wire (no frame). Pure, panic-free.
pub fn encode_server_reflection_request_bytes(query: &ReflectionQuery) -> Vec<u8> {
    let mut out = Vec::new();
    // `host` (field 1) is intentionally omitted (empty string default).
    match query {
        ReflectionQuery::ListServices => {
            put_len_field(&mut out, TAG_REQ_LIST_SERVICES, b"*");
        }
        ReflectionQuery::FileContainingSymbol(symbol) => {
            put_len_field(&mut out, TAG_REQ_FILE_CONTAINING_SYMBOL, symbol.as_bytes());
        }
    }
    out
}

/// Build a `ServerReflectionRequest` and wrap it in the existing gRPC-Web `-text` frame
/// (`[0x00][BE u32 len][payload]`, base64). Reuses [`GrpcWebAdapter::encode_text_frame`] — the spike
/// adds only the protobuf payload codec, NOT a new frame codec. Pure, panic-free.
pub fn encode_server_reflection_request(query: &ReflectionQuery) -> String {
    let payload = encode_server_reflection_request_bytes(query);
    GrpcWebAdapter::encode_text_frame(&payload)
}

// ── decode (bounds-checked, panic-free, skip-unknown) ─────────────────────────────

/// Read a base-128 varint from `buf` starting at `*pos`, advancing `*pos`. Returns `None` on a
/// truncated / over-long (>10 byte) varint — never panics, never reads past the end.
pub(crate) fn read_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let mut result: u64 = 0;
    let mut shift: u32 = 0;
    loop {
        if shift >= 64 {
            return None; // varint longer than 10 bytes ⇒ malformed
        }
        let byte = *buf.get(*pos)?;
        *pos += 1;
        result |= u64::from(byte & 0x7F) << shift;
        if byte & 0x80 == 0 {
            return Some(result);
        }
        shift += 7;
    }
}

/// Read a length-delimited field's payload (a varint length + that many bytes) starting at `*pos`,
/// advancing `*pos` past it. `None` if the declared length runs past the buffer. Bounds-checked.
pub(crate) fn read_len_payload<'a>(buf: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    let len = read_varint(buf, pos)? as usize;
    let start = *pos;
    let end = start.checked_add(len)?;
    if end > buf.len() {
        return None;
    }
    *pos = end;
    Some(&buf[start..end])
}

/// Advance `*pos` past ONE field of the given `wire_type` whose tag was already consumed (used to
/// skip UNKNOWN fields for forward-compat). Returns `None` on a truncated field or an unsupported
/// wire-type (groups, wire-type 3/4, are not used in proto3 reflection ⇒ malformed). Bounds-checked.
pub(crate) fn skip_field(buf: &[u8], pos: &mut usize, wire_type: u8) -> Option<()> {
    match wire_type {
        0 => {
            read_varint(buf, pos)?;
            Some(())
        }
        1 => {
            // fixed64
            let end = pos.checked_add(8)?;
            if end > buf.len() {
                return None;
            }
            *pos = end;
            Some(())
        }
        2 => {
            read_len_payload(buf, pos)?;
            Some(())
        }
        5 => {
            // fixed32
            let end = pos.checked_add(4)?;
            if end > buf.len() {
                return None;
            }
            *pos = end;
            Some(())
        }
        _ => None, // 3/4 (groups) or unknown wire-type ⇒ malformed
    }
}

/// Read the next field tag (a varint) into `(field_number, wire_type)`, advancing `*pos`. `None` at
/// end-of-buffer (clean stop) is disambiguated by the caller checking `*pos < buf.len()` first.
pub(crate) fn read_tag(buf: &[u8], pos: &mut usize) -> Option<(u64, u8)> {
    let tag = read_varint(buf, pos)?;
    let field_number = tag >> 3;
    let wire_type = (tag & 0x07) as u8;
    Some((field_number, wire_type))
}

/// Decode a `ServerReflectionResponse` protobuf message, extracting the schema payload, service list,
/// or error. **Bounds-checked, panic-free, skip-unknown.** Any malformed field (bad varint, length
/// past the buffer, unexpected wire-type) ⇒ `None` (never a panic, never a partial fabrication).
///
/// `bytes` is the RAW protobuf message body (a single gRPC-Web DATA frame's payload, already frame-
/// stripped by [`GrpcWebAdapter::parse_frames`]).
pub fn decode_server_reflection_response(bytes: &[u8]) -> Option<ServerReflectionResponse> {
    let mut out = ServerReflectionResponse::default();
    let mut pos = 0usize;
    while pos < bytes.len() {
        let (field, wire) = read_tag(bytes, &mut pos)?;
        match (field, wire) {
            (FIELD_RESP_FILE_DESCRIPTOR, 2) => {
                let sub = read_len_payload(bytes, &mut pos)?;
                out.file_descriptor_protos = decode_file_descriptor_response(sub)?;
            }
            (FIELD_RESP_LIST_SERVICES, 2) => {
                let sub = read_len_payload(bytes, &mut pos)?;
                out.services = decode_list_service_response(sub)?;
            }
            (FIELD_RESP_ERROR, 2) => {
                let sub = read_len_payload(bytes, &mut pos)?;
                out.error = Some(decode_error_response(sub)?);
            }
            // Every other field (valid_host, original_request, all_extension_numbers_response, …) is
            // skipped for forward-compat.
            (_, w) => skip_field(bytes, &mut pos, w)?,
        }
    }
    Some(out)
}

/// `FileDescriptorResponse { repeated bytes file_descriptor_proto = 1; }`. Extracts the repeated
/// descriptor payloads. Panic-free, bounds-checked, skip-unknown.
fn decode_file_descriptor_response(bytes: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut files = Vec::new();
    let mut pos = 0usize;
    while pos < bytes.len() {
        let (field, wire) = read_tag(bytes, &mut pos)?;
        if field == FIELD_FDR_FILE_DESCRIPTOR_PROTO && wire == 2 {
            files.push(read_len_payload(bytes, &mut pos)?.to_vec());
        } else {
            skip_field(bytes, &mut pos, wire)?;
        }
    }
    Some(files)
}

/// `ListServiceResponse { repeated ServiceResponse service = 1; }`,
/// `ServiceResponse { string name = 1; }`. Panic-free, bounds-checked, skip-unknown.
fn decode_list_service_response(bytes: &[u8]) -> Option<Vec<String>> {
    let mut services = Vec::new();
    let mut pos = 0usize;
    while pos < bytes.len() {
        let (field, wire) = read_tag(bytes, &mut pos)?;
        if field == FIELD_LSR_SERVICE && wire == 2 {
            let svc = read_len_payload(bytes, &mut pos)?;
            if let Some(name) = decode_service_name(svc) {
                services.push(name);
            }
        } else {
            skip_field(bytes, &mut pos, wire)?;
        }
    }
    Some(services)
}

/// `ServiceResponse { string name = 1; }`. Returns the first `name` field. Panic-free.
fn decode_service_name(bytes: &[u8]) -> Option<String> {
    let mut pos = 0usize;
    while pos < bytes.len() {
        let (field, wire) = read_tag(bytes, &mut pos)?;
        if field == FIELD_SVC_NAME && wire == 2 {
            let raw = read_len_payload(bytes, &mut pos)?;
            return Some(String::from_utf8_lossy(raw).into_owned());
        }
        skip_field(bytes, &mut pos, wire)?;
    }
    None
}

/// `ErrorResponse { int32 error_code = 1; string error_message = 2; }`. Panic-free, bounds-checked.
fn decode_error_response(bytes: &[u8]) -> Option<(i32, String)> {
    let mut code: i32 = 0;
    let mut message = String::new();
    let mut pos = 0usize;
    while pos < bytes.len() {
        let (field, wire) = read_tag(bytes, &mut pos)?;
        match (field, wire) {
            (FIELD_ERR_CODE, 0) => {
                code = read_varint(bytes, &mut pos)? as i32;
            }
            (FIELD_ERR_MESSAGE, 2) => {
                let raw = read_len_payload(bytes, &mut pos)?;
                message = String::from_utf8_lossy(raw).into_owned();
            }
            (_, w) => skip_field(bytes, &mut pos, w)?,
        }
    }
    Some((code, message))
}

// ── runtime decode via prost-reflect (NO codegen) ─────────────────────────────────

/// Build a `DescriptorPool` from the raw `FileDescriptorProto` bytes recovered from reflection, with
/// NO codegen (no protoc / prost-build). The repeated per-file descriptors are re-framed into a
/// `FileDescriptorSet` (`repeated FileDescriptorProto file = 1;`) wire and handed to
/// `DescriptorPool::decode`. A malformed / unresolvable descriptor set ⇒ `None` (fail-safe). Panic-free.
pub fn descriptor_pool_from_files(file_descriptor_protos: &[Vec<u8>]) -> Option<DescriptorPool> {
    if file_descriptor_protos.is_empty() {
        return None;
    }
    // Wrap each FileDescriptorProto as field 1 (LEN) of a FileDescriptorSet.
    let mut set = Vec::new();
    for fdp in file_descriptor_protos {
        put_len_field(&mut set, 0x0A, fdp);
    }
    DescriptorPool::decode(set.as_slice()).ok()
}

/// Resolve a `MessageDescriptor` by fully-qualified name (`pkg.Message`) from the pool. `None` if
/// absent. Panic-free.
pub fn resolve_message(pool: &DescriptorPool, name: &str) -> Option<MessageDescriptor> {
    pool.get_message_by_name(name)
}

/// Decode a protobuf message body to a `DynamicMessage` against a resolved descriptor (NO codegen).
/// A decode miss ⇒ `None` (fail-safe `Degraded`, never a fabricated witness). Panic-free.
pub fn decode_message(desc: &MessageDescriptor, body: &[u8]) -> Option<DynamicMessage> {
    DynamicMessage::decode(desc.clone(), body).ok()
}

// ── P97 schema-aware discovery (GRPCWEB-08) — field NAMES + TYPES only, NEVER values ──────────────

/// A schema recovered for one service via read-safe reflection recon: the fully-qualified service
/// name + the `DescriptorPool` that covers it. Cached on [`GrpcWebAdapter`] (gated) so the trait
/// `normalize` can enrich `RecoveredOperation.inferred_schema` with decoded method I/O field
/// NAMES + TYPES. Owned + `Clone` (the pool is cheap-clone, `Arc`-backed).
#[derive(Debug, Clone)]
pub struct ReflectedService {
    /// The fully-qualified `pkg.Service` this pool covers.
    pub service: String,
    /// The `prost-reflect` `DescriptorPool` (NO codegen) covering `service`.
    pub pool: DescriptorPool,
}

/// Serialize a method's input + output field NAMES + protobuf TYPE labels as a JSON `InferredSchema`
/// string, resolved from `pool` for `<service>/<method>`. `None` when the service/method is not
/// covered by the pool.
///
/// **SEC-02 (value redaction begins here):** ONLY descriptor-derived field names + type labels are
/// emitted — this function never touches a decoded message *body*, so no decoded value can enter the
/// schema string. A `Kind::Message`/`Kind::Enum` field is labelled by its TYPE name (`message:<fqn>`
/// / `enum:<fqn>`), never a value. Panic-free.
pub fn method_io_schema(pool: &DescriptorPool, service: &str, method: &str) -> Option<String> {
    let svc = pool.get_service_by_name(service)?;
    let m = svc.methods().find(|m| m.name() == method)?;
    let field_types = |md: &MessageDescriptor| -> Vec<serde_json::Value> {
        md.fields()
            .map(|f| serde_json::json!({ "name": f.name(), "type": kind_label(&f.kind()) }))
            .collect()
    };
    let schema = serde_json::json!({
        "service": service,
        "method": method,
        "input": field_types(&m.input()),
        "output": field_types(&m.output()),
    });
    Some(schema.to_string())
}

/// Map a protobuf field `Kind` to a stable, value-free type label. Message/enum fields are labelled
/// by their fully-qualified TYPE name (never a value).
fn kind_label(kind: &Kind) -> String {
    match kind {
        Kind::Double => "double".to_string(),
        Kind::Float => "float".to_string(),
        Kind::Int32 => "int32".to_string(),
        Kind::Int64 => "int64".to_string(),
        Kind::Uint32 => "uint32".to_string(),
        Kind::Uint64 => "uint64".to_string(),
        Kind::Sint32 => "sint32".to_string(),
        Kind::Sint64 => "sint64".to_string(),
        Kind::Fixed32 => "fixed32".to_string(),
        Kind::Fixed64 => "fixed64".to_string(),
        Kind::Sfixed32 => "sfixed32".to_string(),
        Kind::Sfixed64 => "sfixed64".to_string(),
        Kind::Bool => "bool".to_string(),
        Kind::String => "string".to_string(),
        Kind::Bytes => "bytes".to_string(),
        Kind::Message(md) => format!("message:{}", md.full_name()),
        Kind::Enum(ed) => format!("enum:{}", ed.full_name()),
    }
}
