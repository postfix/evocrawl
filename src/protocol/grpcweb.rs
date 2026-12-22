//! gRPC-Web adapter (GRPCWEB-01, GRPCWEB-02) — v10.0 P62.
//!
//! gRPC-Web is HTTP/1.1 with the gRPC framing carried *in the body*. Discovery is schema-free
//! (content-type `application/grpc-web*` + `/pkg.Service/Method` path structure); the wire frame codec
//! is **hand-rolled** (5-byte prefix = 1 flag byte + 4-byte big-endian length; the flag MSB `0x80`
//! marks the trailer frame carrying `grpc-status`). Per the P62 design-fork resolution
//! ([FORK:grpcweb-crate], co-driver): **no protobuf crate** — message fields are NEVER decoded (a
//! guessed field is an FP factory), so descriptor `import`/reflection report honest `Degraded`; only
//! schema-free facts (paths, `grpc-status`, presence) are reported.
//!
//! **`-text` is FORCED, not a convenience ([RT:grpcweb-binary]):** the harness read path is
//! `from_utf8_lossy`, so a binary `application/grpc-web` body is mangled before this adapter sees it.
//! We therefore always request `application/grpc-web-text` (base64) and treat any body that fails
//! base64-decode as `Degraded` (never parse it as a frame). `grpc-status` is read from the body
//! trailer frame OR — for a trailers-only error (auth failure / unknown method: HTTP 200, no body
//! frame) — from the retained `grpc-status`/`grpc-message` HTTP headers ([RT:grpcweb-status]).
//!
//! **Send monopoly (§9.2):** discovery/framing/synthesis are PURE; the ONLY egress is
//! [`ProtocolAdapter::execute`]/[`GrpcWebAdapter::exercise`] calling the shared gated POST-body door
//! [`Harness::inject_proto`] (`x-grpc-web`, no `te:trailers`, destructive-gated). This file
//! constructs no client; the `#[cfg(feature = "test-bypass")]` [`_bypass_direct_send`] control makes
//! the source-scan FIRE on a deliberate bypass. All frame parsing is **bounds-checked, panic-free**.

use std::collections::BTreeSet;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;

use super::capability::{AdapterCapability, CapabilityStatus};
use super::{DiscoveryPolicy, ProtocolAdapter, ProtocolObservation, RecoveredOperation};
use crate::detect::harness::Harness;
use crate::report::AttackSurface;
use crate::surface::{DiscoveredEndpoint, GrpcWebEndpoint};
#[cfg(feature = "discover")]
use super::EffectLink;
#[cfg(feature = "proto-grpcweb-reflect")]
use super::grpcweb_reflect;
#[cfg(all(feature = "proto-grpcweb-reflect", feature = "discover"))]
use super::grpcweb_reflect::ReflectedService;
#[cfg(feature = "proto-grpcweb-reflect")]
use prost_reflect::DescriptorPool;
#[cfg(all(feature = "proto-grpcweb-reflect", feature = "discover"))]
use super::ExecutableMessage;
#[cfg(all(feature = "proto-grpcweb-reflect", feature = "discover"))]
use prost::Message as _;
#[cfg(all(feature = "proto-grpcweb-reflect", feature = "discover"))]
use prost_reflect::{DynamicMessage, Kind, MessageDescriptor, Value};
#[cfg(all(feature = "proto-grpcweb-reflect", feature = "discover"))]
use std::future::Future;
#[cfg(all(feature = "proto-grpcweb-reflect", feature = "discover"))]
use std::pin::Pin;

/// A parsed gRPC-Web frame: the flag byte + the payload bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrpcFrame {
    pub flag: u8,
    pub data: Vec<u8>,
}

impl GrpcFrame {
    /// Is this the trailer frame? (flag MSB `0x80` set.)
    pub fn is_trailer(&self) -> bool {
        self.flag & 0x80 != 0
    }
}

/// The normalized outcome of a gRPC-Web response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrpcWebOutcome {
    /// `grpc-status` (decimal; `0` = OK) when recoverable — from the trailer frame or HTTP headers.
    pub grpc_status: Option<i64>,
    /// The response was structurally opaque (binary body / not decodable / no descriptor) ⇒ Degraded.
    pub degraded: bool,
}

/// The gRPC-Web protocol adapter.
///
/// P97 (GRPCWEB-08, gated): optionally carries descriptor pools recovered via read-safe reflection
/// recon (one per covered grpc-go-class service), consulted by the trait `normalize` to enrich
/// `RecoveredOperation.inferred_schema` with decoded method I/O field NAMES + TYPES (never values).
/// The field is ABSENT — and the struct byte-identical to the P96 unit struct — under any build
/// without `proto-grpcweb-reflect` (byte-unchanged default).
#[derive(Debug, Default)]
pub struct GrpcWebAdapter {
    #[cfg(all(feature = "proto-grpcweb-reflect", feature = "discover"))]
    reflect_pools: Vec<ReflectedService>,
    /// The services whose native-h2 reflection was not tried or failed at the door, with the reason.
    #[cfg(feature = "proto-h2-reflect")]
    h2_refused: Vec<H2Refusal>,
}

/// One native-h2 reflection that the gated door did not carry out: the service, the kind of
/// refusal, and the text of the reason (the address that was refused, or the transport error).
#[cfg(feature = "proto-h2-reflect")]
#[derive(Debug, Clone)]
struct H2Refusal {
    service: String,
    kind: H2RefusalKind,
    reason: String,
}

#[cfg(feature = "proto-h2-reflect")]
impl H2Refusal {
    fn of(service: &str, error: &crate::detect::harness::HarnessError) -> Self {
        use crate::detect::harness::HarnessError;
        let (kind, reason) = match error {
            HarnessError::OutOfScope(address) => (H2RefusalKind::OutOfScope, address.clone()),
            HarnessError::DestructiveUrl(address) => (H2RefusalKind::BlockedWord, address.clone()),
            HarnessError::BudgetExhausted => (H2RefusalKind::RequestLimit, "--injection-budget".to_string()),
            HarnessError::MethodDenied { method } => (H2RefusalKind::BlockedWord, format!("method {method}")),
            HarnessError::Request(e) => (H2RefusalKind::Transport, format!("{e:#}")),
        };
        Self { service: service.to_string(), kind, reason }
    }
}

#[cfg(feature = "proto-h2-reflect")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum H2RefusalKind {
    OutOfScope,
    BlockedWord,
    RequestLimit,
    /// A connect, TLS or h2 failure: the attempt was made.
    Transport,
}

impl GrpcWebAdapter {
    /// The adapter identity used across the capability table + operation provenance.
    pub const CAPABILITY_ID: &'static str = "grpcweb";

    /// Construct the adapter.
    pub fn new() -> Self {
        Self::default()
    }

    /// Encode a request payload into the base64 `application/grpc-web-text` wire body (GRPCWEB-02):
    /// one uncompressed frame `[0x00][BE u32 len][payload]`, base64-encoded. Pure; panic-free.
    pub fn encode_text_frame(payload: &[u8]) -> String {
        let mut framed = Vec::with_capacity(5 + payload.len());
        framed.push(0x00); // flag: uncompressed data frame
        framed.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        framed.extend_from_slice(payload);
        B64.encode(framed)
    }

    /// Parse length-prefixed gRPC-Web frames from raw (already base64-decoded) bytes,
    /// **bounds-checked and panic-free** (GRPCWEB-02): a frame whose declared length exceeds the
    /// remaining buffer stops parsing (returns `truncated = true`) rather than slicing past the end.
    /// Returns `(frames, truncated)`.
    pub fn parse_frames(raw: &[u8]) -> (Vec<GrpcFrame>, bool) {
        let mut frames = Vec::new();
        let mut i = 0usize;
        while i + 5 <= raw.len() {
            let flag = raw[i];
            let len = u32::from_be_bytes([raw[i + 1], raw[i + 2], raw[i + 3], raw[i + 4]]) as usize;
            let start = i + 5;
            let Some(end) = start.checked_add(len) else {
                return (frames, true);
            };
            if end > raw.len() {
                return (frames, true); // declared length past the buffer — bail, no panic
            }
            frames.push(GrpcFrame {
                flag,
                data: raw[start..end].to_vec(),
            });
            i = end;
        }
        // Trailing bytes that don't form a full 5-byte header ⇒ truncated.
        (frames, i != raw.len())
    }

    /// Extract `grpc-status` (decimal ASCII) from a trailer frame's `grpc-status:<n>` line. Pure.
    pub fn grpc_status_from_trailer(data: &[u8]) -> Option<i64> {
        let text = String::from_utf8_lossy(data);
        for line in text.split(['\r', '\n']) {
            let line = line.trim();
            if let Some(rest) = line
                .strip_prefix("grpc-status:")
                .or_else(|| line.strip_prefix("grpc-status"))
            {
                let val = rest.trim_start_matches(':').trim();
                if let Ok(n) = val.parse::<i64>() {
                    return Some(n);
                }
            }
        }
        None
    }

    /// Normalize a gRPC-Web response body (`-text`, base64) + retained headers into an outcome
    /// (GRPCWEB-02). A body that fails base64-decode ⇒ `Degraded` (binary body to a `-text` request,
    /// [RT:grpcweb-binary]); otherwise the trailer frame's `grpc-status` is read, falling back to the
    /// retained `grpc-status` HTTP header for a trailers-only error ([RT:grpcweb-status]). Pure,
    /// panic-free.
    pub fn normalize_response(body_text: &str, headers: &[(String, String)]) -> GrpcWebOutcome {
        // Header fallback first (trailers-only errors: grpc-status in an HTTP header under HTTP 200).
        let header_status = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("grpc-status"))
            .and_then(|(_, v)| v.trim().parse::<i64>().ok());

        let trimmed = body_text.trim();
        if trimmed.is_empty() {
            // No body: a trailers-only response — the header status is authoritative.
            return GrpcWebOutcome {
                grpc_status: header_status,
                degraded: header_status.is_none(),
            };
        }

        let Ok(raw) = B64.decode(trimmed) else {
            // Binary (or otherwise non-base64) body to a -text request ⇒ opaque, Degraded (never
            // parse it as a frame). Header status, if any, is still honored.
            return GrpcWebOutcome {
                grpc_status: header_status,
                degraded: true,
            };
        };

        let (frames, truncated) = Self::parse_frames(&raw);
        let trailer_status = frames
            .iter()
            .find(|f| f.is_trailer())
            .and_then(|f| Self::grpc_status_from_trailer(&f.data));

        let grpc_status = trailer_status.or(header_status);
        GrpcWebOutcome {
            grpc_status,
            // Message-data frames are never field-decoded (no descriptor) ⇒ Degraded whenever a
            // data frame is present but no status is known, or the framing was truncated.
            degraded: truncated || grpc_status.is_none(),
        }
    }

    /// Schema-free endpoint discovery (GRPCWEB-01): recover `/pkg.Service/Method` endpoints from the
    /// observed surface. gRPC-Web paths have a penultimate `pkg.Service` segment (contains a `.` and a
    /// leading-uppercase service) + a leading-uppercase `Method` last segment. Always honest
    /// (`schema_coverage = degraded` — fields are never decoded without a descriptor). Deduped.
    pub fn discover_from_surface(surface: &AttackSurface) -> Vec<GrpcWebEndpoint> {
        let mut out: Vec<GrpcWebEndpoint> = Vec::new();
        let mut seen: BTreeSet<String> = BTreeSet::new();
        for url in surface
            .pages
            .iter()
            .map(|p| p.url.as_str())
            .chain(surface.discovered_endpoints.iter().map(|d| d.url.as_str()))
        {
            if let Some((service, method)) = grpcweb_path_parts(url)
                && seen.insert(url.to_string())
            {
                out.push(GrpcWebEndpoint {
                    service,
                    method,
                    endpoint: url.to_string(),
                    content_subtype: "grpc-web-text".to_string(),
                    schema_coverage: CapabilityStatus::Degraded.as_str().to_string(),
                    reachable: false,
                    // Schema-free discovery: no reflection lift yet ⇒ no achieving transport.
                    reflect_transport: String::new(),
                });
            }
        }
        out
    }

    /// Exercise a gRPC-Web endpoint (GRPCWEB-02): send an empty request frame as base64
    /// `application/grpc-web-text` through the gated door [`Harness::inject_proto`] (`x-grpc-web`,
    /// destructive-gated), and normalize the response. A gate-denied/failed send ⇒ EMPTY (neutral, no
    /// fabricated observation, never a panic). NO byte leaves here.
    pub async fn exercise(endpoint: &str, harness: &Harness) -> Vec<ProtocolObservation> {
        if endpoint.is_empty() {
            return Vec::new();
        }
        let body = Self::encode_text_frame(&[]);
        let headers = vec![("x-grpc-web".to_string(), "1".to_string())];
        match harness
            .inject_proto(
                harness.owner(),
                endpoint,
                "application/grpc-web-text",
                &headers,
                &body,
            )
            .await
        {
            Ok(res) => vec![ProtocolObservation {
                endpoint: endpoint.to_string(),
                status: res.status,
                body: res.body,
            }],
            Err(_) => Vec::new(),
        }
    }

    /// Pre-scan surface enrichment (GRPCWEB-01 integration): discover gRPC-Web endpoints from the
    /// surface, fold each into `discovered_endpoints` (POST visibility; NOT a GET injection locus,
    /// [RT:detect-fold]), and record them on `surface.grpcweb_endpoints`. Recovery only — no exercise
    /// here (gRPC-Web POSTs are destructive-gated).
    pub fn enrich_surface(surface: &mut AttackSurface) {
        let eps = Self::discover_from_surface(surface);
        for ep in &eps {
            if !surface
                .discovered_endpoints
                .iter()
                .any(|d| d.url == ep.endpoint && d.method == "POST")
            {
                surface.discovered_endpoints.push(DiscoveredEndpoint {
                    url: ep.endpoint.clone(),
                    method: "POST".to_string(),
                    source: "grpcweb".to_string(),
                });
            }
        }
        surface.grpcweb_endpoints = eps;
    }
}

/// The honest outcome of one `ServerReflectionRequest` round-trip (P97, GRPCWEB-05). Private to the
/// reflect recon path.
#[cfg(feature = "proto-grpcweb-reflect")]
enum ReflectOutcome {
    /// A `FileDescriptorResponse` carrying ≥1 `FileDescriptorProto` — the recovered schema.
    Files(Vec<Vec<u8>>),
    /// The reflection service is UNIMPLEMENTED (grpc-status 12 / `ErrorResponse` code 12) ⇒ retry the
    /// `v1alpha` package (v1→v1alpha fallback).
    Unimplemented,
    /// No usable descriptor: gate-deny / transport error / non-reflecting / spec-compliant wall /
    /// non-grpc-go / decode miss. The honest negative — NEVER a fabricated descriptor.
    None,
}

#[cfg(feature = "proto-grpcweb-reflect")]
impl GrpcWebAdapter {
    /// H2GRPC-04 transport-label for the v17 grpc-web-text read door (the first-socket lift).
    const TRANSPORT_GRPC_WEB_TEXT: &'static str = "grpc-web-text";
    /// H2GRPC-04 transport-label for the walled native-h2 SECOND physical egress (the second-socket
    /// lift). Recorded on the endpoint so the disclosed second-egress delta is auditable.
    #[cfg(feature = "proto-h2-reflect")]
    const TRANSPORT_NATIVE_H2: &'static str = "native-h2";
    /// Construct an adapter pre-loaded with reflection-recovered descriptor pools (P97, GRPCWEB-08).
    /// The trait `normalize` consults these to enrich `RecoveredOperation.inferred_schema`.
    #[cfg(feature = "discover")]
    pub fn with_reflect_pools(reflect_pools: Vec<ReflectedService>) -> Self {
        Self {
            reflect_pools,
            #[cfg(feature = "proto-h2-reflect")]
            h2_refused: Vec::new(),
        }
    }

    /// GRPCWEB-05 (v17.0 P97) — the PRODUCTION read-safe reflection recon path. Issue a
    /// `ServerReflectionRequest` (`file_containing_symbol <service>`) to
    /// `<authority>/grpc.reflection.v1.ServerReflection/ServerReflectionInfo`, framed as base64
    /// grpc-web-text via the P96 seed ([`grpcweb_reflect::encode_server_reflection_request`]), sent
    /// through the gated read door [`Harness::inject_proto_read`] (gate 2 skipped — reflection is a
    /// read; gates 1/3/4/5 + the sole `send()` kept). On a `grpc-status` UNIMPLEMENTED (the reflection
    /// service is absent under the `v1` package) it retries the `…v1alpha…` package (v1→v1alpha
    /// fallback). Recovers the `FileDescriptorProto` bytes and builds a NO-codegen `DescriptorPool`.
    ///
    /// Returns `None` on ANY of {gate-denied `Err`, transport error, non-reflecting / empty reply,
    /// spec-compliant grpc-web wall (Envoy/grpcwebproxy: trailers-only non-zero status / no data
    /// frame), non-grpc-go, decode miss} — the honest fail-safe, NEVER a fabricated descriptor
    /// (FORK 1 Option A: only a grpc-go-class permissive wrapper yields a real pool). Routes ALL
    /// egress through the SINGLE existing gated door — NO new client, NO 2nd egress.
    pub async fn reflect_service(
        &self,
        harness: &Harness,
        base_url: &str,
        service: &str,
    ) -> Option<DescriptorPool> {
        for version in ["v1", "v1alpha"] {
            let url = Self::reflection_url(base_url, version);
            match self.reflect_query(harness, &url, service).await {
                ReflectOutcome::Files(fdps) => {
                    return grpcweb_reflect::descriptor_pool_from_files(&fdps);
                }
                // UNIMPLEMENTED under v1 ⇒ try v1alpha; under v1alpha ⇒ loop ends ⇒ honest None.
                ReflectOutcome::Unimplemented => continue,
                // Non-reflecting / error / wall ⇒ honest None (v1alpha fallback fires ONLY on
                // UNIMPLEMENTED, never on a substantive error).
                ReflectOutcome::None => return None,
            }
        }
        None
    }

    /// Derive `<scheme>://<host>[:<port>]/grpc.reflection.<version>.ServerReflection/ServerReflectionInfo`
    /// from an observed endpoint URL (which may itself be a `/pkg.Service/Method` path). Falls back to
    /// a trimmed base on a parse error.
    fn reflection_url(base_url: &str, version: &str) -> String {
        let authority = match url::Url::parse(base_url) {
            Ok(u) => u.origin().ascii_serialization(),
            Err(_) => base_url.trim_end_matches('/').to_string(),
        };
        format!("{authority}/grpc.reflection.{version}.ServerReflection/ServerReflectionInfo")
    }

    /// One `file_containing_symbol` reflection round-trip through the gated read door. Reads the
    /// `grpc-status` from the body TRAILER frame OR the retained `grpc-status` header (trailers-only),
    /// strips the DATA frame, and decodes it via the P96 seed. Bounds-checked, panic-free.
    async fn reflect_query(&self, harness: &Harness, url: &str, service: &str) -> ReflectOutcome {
        let body = grpcweb_reflect::encode_server_reflection_request(
            &grpcweb_reflect::ReflectionQuery::FileContainingSymbol(service),
        );
        let headers = [("x-grpc-web".to_string(), "1".to_string())];
        let res = match harness
            .inject_proto_read(harness.owner(), url, "application/grpc-web-text", &headers, &body)
            .await
        {
            Ok(r) => r,
            Err(_) => return ReflectOutcome::None, // gate-deny / transport error ⇒ honest None
        };
        let header_status = res
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("grpc-status"))
            .and_then(|(_, v)| v.trim().parse::<i64>().ok());
        // A base64 `-text` body: parse frames, decode the DATA frame's ServerReflectionResponse.
        if let Ok(raw) = B64.decode(res.body.trim()) {
            let (frames, _truncated) = Self::parse_frames(&raw);
            let trailer_status = frames
                .iter()
                .find(|f| f.is_trailer())
                .and_then(|f| Self::grpc_status_from_trailer(&f.data));
            if let Some(data) = frames.iter().find(|f| !f.is_trailer())
                && let Some(resp) = grpcweb_reflect::decode_server_reflection_response(&data.data)
            {
                if !resp.file_descriptor_protos.is_empty() {
                    return ReflectOutcome::Files(resp.file_descriptor_protos);
                }
                if matches!(resp.error, Some((12, _))) {
                    return ReflectOutcome::Unimplemented;
                }
            }
            if trailer_status.or(header_status) == Some(12) {
                return ReflectOutcome::Unimplemented;
            }
            return ReflectOutcome::None;
        }
        // Non-base64 body (reflection-off HTML error, or a trailers-only error carried in headers).
        if header_status == Some(12) {
            return ReflectOutcome::Unimplemented;
        }
        ReflectOutcome::None
    }

    /// GRPCWEB-08 (v17.0 P97) — read-safe reflection enrichment over the discovered surface. For each
    /// discovered gRPC-Web endpoint, drive [`GrpcWebAdapter::reflect_service`] through the gated read
    /// door; when a `DescriptorPool` covers the endpoint's service, lift its `schema_coverage` from
    /// `degraded` → `supported` (the RUNTIME per-endpoint axis) and cache the pool. Endpoints whose
    /// server does not permissively reflect (Envoy/grpcwebproxy/traefik/reflection-off/non-grpc-go)
    /// stay `degraded` — honest degradation by construction (FORK 1 Option A). Returns an adapter
    /// carrying the recovered pools so the op-loop's `normalize` can enrich `inferred_schema`.
    /// Recovery only — the recon rides the read door; NO destructive send.
    ///
    /// **STATIC axis untouched:** this lifts ONLY the per-endpoint runtime `schema_coverage`; the
    /// static `report_capability` `import` row stays `Degraded`.
    pub async fn enrich_surface_reflect(surface: &mut AttackSurface, harness: &Harness) -> Self {
        let adapter = Self::new();
        // The recovered pools are only READ by the `discover`-gated trait `normalize`; carry them
        // ONLY under `discover` (byte-neutral for a reflect-without-discover build).
        #[cfg(feature = "discover")]
        let mut pools: Vec<ReflectedService> = Vec::new();
        for ep in &mut surface.grpcweb_endpoints {
            if ep.service.is_empty() {
                continue;
            }
            // Reuse an already-recovered pool covering this service (one recon per distinct service).
            #[cfg(feature = "discover")]
            if pools.iter().any(|rp| rp.service == ep.service) {
                ep.schema_coverage = CapabilityStatus::Supported.as_str().to_string();
                if ep.reflect_transport.is_empty() {
                    ep.reflect_transport = Self::TRANSPORT_GRPC_WEB_TEXT.to_string();
                }
                continue;
            }
            if let Some(pool) = adapter.reflect_service(harness, &ep.endpoint, &ep.service).await
                && pool.get_service_by_name(&ep.service).is_some()
            {
                ep.schema_coverage = CapabilityStatus::Supported.as_str().to_string();
                if ep.reflect_transport.is_empty() {
                    ep.reflect_transport = Self::TRANSPORT_GRPC_WEB_TEXT.to_string();
                }
                #[cfg(feature = "discover")]
                pools.push(ReflectedService {
                    service: ep.service.clone(),
                    pool,
                });
            }
        }
        #[cfg(feature = "discover")]
        {
            Self::with_reflect_pools(pools)
        }
        #[cfg(not(feature = "discover"))]
        {
            adapter
        }
    }

    /// **H2GRPC-04 (v18.0 P105, Leg 1) — native-h2 reflection enrichment over the discovered surface.**
    /// The runtime per-endpoint reach lift via the walled SECOND physical egress socket. For each
    /// distinct service whose endpoint is still `degraded` (i.e. the v17 grpc-web-text pass did NOT
    /// already lift it — this is the OR-merge), drive one native-h2 `ServerReflectionInfo` recon
    /// through the gated read door [`Harness::inject_h2_reflect`]; when a `DescriptorPool` covers the
    /// service, lift its endpoints `degraded`→`supported` and RECORD `reflect_transport = "native-h2"`
    /// (second-socket auditability). Origins that do NOT answer native `application/grpc` + reflect
    /// (grpc-web-only-proxy / reflection-off / reflection-behind-auth / transport-unreachable) recover
    /// nothing ⇒ stay `degraded` by construction (never faked). Returns an adapter carrying the
    /// native-h2-recovered pools (under `discover`) so the caller can merge them for `normalize`.
    ///
    /// **STATIC axis untouched:** this lifts ONLY the per-endpoint RUNTIME `schema_coverage`; the
    /// static `report_capability` rows are unchanged (H2GRPC-04 is a runtime-axis observation).
    #[cfg(feature = "proto-h2-reflect")]
    pub async fn enrich_surface_reflect_h2(surface: &mut AttackSurface, harness: &Harness) -> Self {
        // Distinct still-degraded services (OR-merge: skip anything the grpc-web-text pass lifted).
        let mut seen: BTreeSet<String> = BTreeSet::new();
        let targets: Vec<(String, String)> = surface
            .grpcweb_endpoints
            .iter()
            .filter(|e| {
                !e.service.is_empty()
                    && e.schema_coverage != CapabilityStatus::Supported.as_str()
                    && seen.insert(e.service.clone())
            })
            .map(|e| (e.service.clone(), e.endpoint.clone()))
            .collect();
        #[cfg(feature = "discover")]
        let mut pools: Vec<ReflectedService> = Vec::new();
        let mut refused: Vec<H2Refusal> = Vec::new();
        for (service, endpoint) in targets {
            match Self::reflect_service_h2(harness, &endpoint, &service).await {
                Ok(Some(pool)) => {
                    Self::lift_native_h2(surface, &pool);
                    #[cfg(feature = "discover")]
                    pools.push(ReflectedService { service, pool });
                }
                Ok(None) => {}
                // The door refused or the transport failed: keep why, for the coverage row.
                Err(error) => refused.push(H2Refusal::of(&service, &error)),
            }
        }
        #[cfg(feature = "discover")]
        let mut adapter = Self::with_reflect_pools(pools);
        #[cfg(not(feature = "discover"))]
        let mut adapter = Self::new();
        adapter.h2_refused = refused;
        adapter
    }

    /// One native-h2 reflection recon for `service`, deriving the connect authority SOLELY from the
    /// endpoint URL's origin (NO redirect / alt-svc following) and routing through the gated read door.
    /// Returns a `DescriptorPool` when the origin answered native `application/grpc` AND reflected a
    /// covering descriptor set; `None` on gate-deny / transport error / non-reflecting / empty reply /
    /// decode miss — the honest fail-safe, NEVER a fabricated descriptor. `Err` carries the door's
    /// refusal or the transport failure, so the caller can say why nothing was recovered.
    #[cfg(feature = "proto-h2-reflect")]
    async fn reflect_service_h2(
        harness: &Harness,
        base_url: &str,
        service: &str,
    ) -> Result<Option<DescriptorPool>, crate::detect::harness::HarnessError> {
        let authority = match url::Url::parse(base_url) {
            Ok(u) => u.origin().ascii_serialization(),
            Err(_) => base_url.trim_end_matches('/').to_string(),
        };
        let resp = harness.inject_h2_reflect(&authority, service).await?;
        if resp.file_descriptor_protos.is_empty() {
            return Ok(None); // reflection-off / UNIMPLEMENTED / error ⇒ honest None (no fabrication)
        }
        Ok(grpcweb_reflect::descriptor_pool_from_files(&resp.file_descriptor_protos))
    }

    /// Apply a native-h2-recovered `pool` to the surface (the net-free-testable lift MECHANISM):
    /// every endpoint whose service the pool COVERS lifts `degraded`→`supported` and — if not already
    /// tagged by an earlier transport (OR-merge) — records `reflect_transport = "native-h2"`. Returns
    /// the count of endpoints NEWLY lifted (was not `supported`). Uncovered endpoints are untouched.
    #[cfg(feature = "proto-h2-reflect")]
    pub fn lift_native_h2(surface: &mut AttackSurface, pool: &DescriptorPool) -> usize {
        let mut lifted = 0usize;
        for ep in &mut surface.grpcweb_endpoints {
            if ep.service.is_empty() || pool.get_service_by_name(&ep.service).is_none() {
                continue;
            }
            if ep.schema_coverage != CapabilityStatus::Supported.as_str() {
                lifted += 1;
            }
            ep.schema_coverage = CapabilityStatus::Supported.as_str().to_string();
            if ep.reflect_transport.is_empty() {
                ep.reflect_transport = Self::TRANSPORT_NATIVE_H2.to_string();
            }
        }
        lifted
    }

    /// The coverage rows for the native-h2 reflections that were not carried out: one row
    /// `reflect-native-h2` for each kind of reason (out of scope, blocked word, request limit,
    /// transport failure), naming up to three services and the refused address or error. Empty
    /// when every attempt reached the transport and answered. The static `report_capability` rows
    /// stay as they are (this is a runtime observation); the caller adds these to the report.
    #[cfg(feature = "proto-h2-reflect")]
    pub fn native_reflect_capability(&self) -> Vec<AdapterCapability> {
        let mut kinds: Vec<H2RefusalKind> = self.h2_refused.iter().map(|r| r.kind).collect();
        kinds.sort();
        kinds.dedup();
        kinds
            .into_iter()
            .map(|kind| {
                let of_kind: Vec<&H2Refusal> = self.h2_refused.iter().filter(|r| r.kind == kind).collect();
                let (status, what) = match kind {
                    H2RefusalKind::OutOfScope => (CapabilityStatus::PolicyBlocked, "not tried, out of scope (the scan scope or an --exclude pattern refuses the address)"),
                    H2RefusalKind::BlockedWord => (CapabilityStatus::PolicyBlocked, "not tried, destructive-gated (the address holds a blocked word)"),
                    H2RefusalKind::RequestLimit => (CapabilityStatus::Unassessed, "not tried, the request limit was reached"),
                    H2RefusalKind::Transport => (CapabilityStatus::Degraded, "tried, transport failure (connect, TLS or HTTP/2)"),
                };
                let mut named: Vec<String> = of_kind.iter().map(|r| format!("{} ({})", r.service, r.reason)).collect();
                let more = named.len().saturating_sub(3);
                named.truncate(3);
                let mut note = format!("native-h2 reflection for {} service(s) {what}: {}", of_kind.len(), named.join("; "));
                if more > 0 {
                    note.push_str(&format!("; and {more} more"));
                }
                AdapterCapability::new(Self::CAPABILITY_ID, "reflect-native-h2", status, note)
            })
            .collect()
    }

    /// Merge the native-h2-recovered pools from `other` into `self` (dedup by service), so a single
    /// adapter carries BOTH transports' recovered descriptors for the trait `normalize` / the oracle.
    /// Under a build without `discover` the adapter carries no pools ⇒ this returns `self` unchanged.
    #[cfg(feature = "proto-h2-reflect")]
    pub fn merged_with(mut self, other: Self) -> Self {
        self.h2_refused.extend(other.h2_refused);
        #[cfg(feature = "discover")]
        {
            let refused = self.h2_refused;
            let mut pools = self.reflect_pools;
            for rp in other.reflect_pools {
                if !pools.iter().any(|p| p.service == rp.service) {
                    pools.push(rp);
                }
            }
            let mut merged = Self::with_reflect_pools(pools);
            merged.h2_refused = refused;
            merged
        }
        #[cfg(not(feature = "discover"))]
        {
            self
        }
    }

    /// IMPORT-02/IMPORT-03 (v18.0 P102, Leg 2) — fold locally-imported `FileDescriptorSet` bytes
    /// (`--grpc-descriptor <PATH.pb>`) into this adapter's reflect-pool carrier, lifting the RUNTIME
    /// per-endpoint `schema_coverage` `degraded`→`supported` ONLY for services the imported pool
    /// COVERS (IMPORT-02 ceiling). Uncovered services — and every endpoint when no descriptor decodes
    /// (empty / malformed / unresolvable input) — stay `degraded`, honest by construction. The
    /// imported pool is cached alongside any reflection-recovered pools so the trait `normalize`,
    /// `synthesize`, and the v17 BOLA oracle light up for **reflection-OFF** targets (IMPORT-02). NO
    /// network egress (the local file read happened upstream in `main`).
    ///
    /// **STATIC axis untouched (IMPORT-03 recommended resolution):** this lifts ONLY the per-endpoint
    /// runtime `schema_coverage`; the stateless `report_capability` `import` §9.3 row stays its honest
    /// `Degraded` ceiling — the runtime axis carries the truth.
    #[cfg(feature = "proto-grpcweb-import")]
    pub fn enrich_with_imported_descriptors(
        mut self,
        surface: &mut AttackSurface,
        file_bytes: &[Vec<u8>],
    ) -> Self {
        let Some(pool) = super::grpcweb_import::descriptor_pool_from_bytes(file_bytes) else {
            return self; // no readable / decodable descriptor ⇒ NO lift (honest Degraded)
        };
        for ep in &mut surface.grpcweb_endpoints {
            if ep.service.is_empty() {
                continue;
            }
            // Lift ONLY services the imported pool actually covers (uncovered stays degraded).
            if pool.get_service_by_name(&ep.service).is_some() {
                ep.schema_coverage = CapabilityStatus::Supported.as_str().to_string();
                if !self.reflect_pools.iter().any(|rp| rp.service == ep.service) {
                    self.reflect_pools.push(ReflectedService {
                        service: ep.service.clone(),
                        pool: pool.clone(),
                    });
                }
            }
        }
        self
    }

    /// Resolve a JSON `InferredSchema` (method I/O field NAMES + TYPES, NEVER values) for
    /// `<service>/<method>` from the cached reflection pools. `None` when no cached pool covers it.
    #[cfg(feature = "discover")]
    fn schema_for(&self, service: &str, method: &str) -> Option<String> {
        self.reflect_pools
            .iter()
            .find_map(|rp| grpcweb_reflect::method_io_schema(&rp.pool, service, method))
    }

    /// GRPCWEB-10 (v17.0 P98) — read the top-level protobuf field `field_num` from a base64
    /// `application/grpc-web-text` body, DESCRIPTOR-FREE (raw wire). Returns the value as a decimal
    /// string (varint fields) or a UTF-8 string (length-delimited fields). `None` on any frame/wire
    /// decode miss (bounds-checked, panic-free). Makes `Locus::ProtoBody` an ID-bearing locus.
    pub(crate) fn proto_body_read_field(base64_frame: &str, field_num: u32) -> Option<String> {
        let raw = B64.decode(base64_frame.trim()).ok()?;
        let (frames, _truncated) = Self::parse_frames(&raw);
        let payload = &frames.iter().find(|f| !f.is_trailer())?.data;
        let mut pos = 0usize;
        while pos < payload.len() {
            let (field, wire) = grpcweb_reflect::read_tag(payload, &mut pos)?;
            if field == u64::from(field_num) {
                return match wire {
                    0 => grpcweb_reflect::read_varint(payload, &mut pos).map(|v| v.to_string()),
                    2 => grpcweb_reflect::read_len_payload(payload, &mut pos)
                        .map(|b| String::from_utf8_lossy(b).into_owned()),
                    _ => None,
                };
            }
            grpcweb_reflect::skip_field(payload, &mut pos, wire)?;
        }
        None
    }

    /// GRPCWEB-10 (v17.0 P98) — substitute the top-level protobuf field `field_num` with `new_value`
    /// in a base64 grpc-web-text body, DESCRIPTOR-FREE (raw wire re-encode), re-framing the result.
    /// A varint field takes `new_value.parse::<u64>()`; a length-delimited field takes the raw bytes.
    /// `None` on decode miss / type mismatch / absent field (bounds-checked, panic-free).
    pub(crate) fn proto_body_set_field(
        base64_frame: &str,
        field_num: u32,
        new_value: &str,
    ) -> Option<String> {
        let raw = B64.decode(base64_frame.trim()).ok()?;
        let (frames, _truncated) = Self::parse_frames(&raw);
        let payload = &frames.iter().find(|f| !f.is_trailer())?.data;
        let mut out: Vec<u8> = Vec::with_capacity(payload.len() + new_value.len());
        let mut pos = 0usize;
        let mut replaced = false;
        while pos < payload.len() {
            let tag_start = pos;
            let (field, wire) = grpcweb_reflect::read_tag(payload, &mut pos)?;
            let after_tag = pos;
            if field == u64::from(field_num) && !replaced {
                match wire {
                    0 => {
                        grpcweb_reflect::read_varint(payload, &mut pos)?; // consume old
                        out.extend_from_slice(&payload[tag_start..after_tag]); // tag
                        grpcweb_reflect::put_varint(&mut out, new_value.parse::<u64>().ok()?);
                    }
                    2 => {
                        grpcweb_reflect::read_len_payload(payload, &mut pos)?; // consume old
                        out.extend_from_slice(&payload[tag_start..after_tag]); // tag
                        let nb = new_value.as_bytes();
                        grpcweb_reflect::put_varint(&mut out, nb.len() as u64);
                        out.extend_from_slice(nb);
                    }
                    _ => return None,
                }
                replaced = true;
            } else {
                grpcweb_reflect::skip_field(payload, &mut pos, wire)?;
                out.extend_from_slice(&payload[tag_start..pos]); // whole field verbatim
            }
        }
        replaced.then(|| Self::encode_text_frame(&out))
    }

    /// Resolve the INPUT `MessageDescriptor` for `<service>/<method>` from the cached reflection
    /// pools (GRPCWEB-09). `None` when no cached pool covers it. Panic-free.
    #[cfg(feature = "discover")]
    pub(crate) fn input_descriptor(&self, service: &str, method: &str) -> Option<MessageDescriptor> {
        self.reflect_pools.iter().find_map(|rp| {
            let svc = rp.pool.get_service_by_name(service)?;
            let m = svc.methods().find(|m| m.name() == method)?;
            Some(m.input())
        })
    }

    /// Resolve the OUTPUT `MessageDescriptor` for `<service>/<method>` from the cached reflection
    /// pools (GRPCWEB-10 oracle decode). `None` when no cached pool covers it. Panic-free.
    #[cfg(feature = "discover")]
    pub(crate) fn output_descriptor(&self, service: &str, method: &str) -> Option<MessageDescriptor> {
        self.reflect_pools.iter().find_map(|rp| {
            let svc = rp.pool.get_service_by_name(service)?;
            let m = svc.methods().find(|m| m.name() == method)?;
            Some(m.output())
        })
    }

    /// GRPCWEB-09 (v17.0 P98) — build a well-typed grpc-web-text request frame for `<service>/
    /// <method>` from the recovered INPUT descriptor, setting each `bindings` field on a fresh
    /// `DynamicMessage` (name → schema-typed [`Value`]) and re-encoding. `None` when no pool covers
    /// the op. The ONLY message-body builder — reused by both the trait `synthesize` and the BOLA
    /// oracle so the peer-identity message is byte-identical to the discovery message. Panic-free.
    #[cfg(feature = "discover")]
    pub(crate) fn synthesize_frame(
        &self,
        service: &str,
        method: &str,
        bindings: &[(String, String)],
    ) -> Option<String> {
        let input = self.input_descriptor(service, method)?;
        let mut msg = DynamicMessage::new(input.clone());
        for (k, v) in bindings {
            if let Some(fd) = input.get_field_by_name(k)
                && let Some(val) = value_for_kind(&fd.kind(), v)
            {
                msg.set_field(&fd, val);
            }
        }
        Some(Self::encode_text_frame(&msg.encode_to_vec()))
    }
}

impl ProtocolAdapter for GrpcWebAdapter {
    fn capability_id(&self) -> &str {
        Self::CAPABILITY_ID
    }

    fn report_capability(&self) -> Vec<AdapterCapability> {
        // §9.3 honest report — all rows present. Fields are NEVER decoded without a descriptor
        // ([FORK:grpcweb-crate] resolution), so `import` is honestly Degraded (schema-free facts only).
        let id = Self::CAPABILITY_ID;
        vec![
            AdapterCapability::new(
                id,
                "discover",
                CapabilityStatus::Supported,
                "schema-free endpoint recovery from application/grpc-web* + /pkg.Service/Method paths",
            ),
            AdapterCapability::new(
                id,
                "import",
                CapabilityStatus::Degraded,
                "no protobuf descriptor decode in v10 (no guessed fields); paths + grpc-status only",
            ),
            AdapterCapability::new(
                id,
                "execute",
                CapabilityStatus::Supported,
                "gated grpc-web-text POST via Harness::inject_proto (destructive-gated; panic-free framing)",
            ),
            AdapterCapability::new(
                id,
                "mutate",
                CapabilityStatus::PolicyBlocked,
                "protobuf message-field fuzzing is a destructive future family (never sent)",
            ),
        ]
    }

    fn discover(
        &self,
        surface: &AttackSurface,
        _policy: &DiscoveryPolicy,
    ) -> Vec<RecoveredOperation> {
        Self::discover_from_surface(surface)
            .iter()
            .map(|e| RecoveredOperation {
                adapter: Self::CAPABILITY_ID.to_string(),
                id: format!("grpcweb {}/{}", e.service, e.method),
                method: "POST".to_string(),
                endpoint: e.endpoint.clone(),
                evidence: vec!["observed".to_string()],
                reachable: e.reachable,
                ..Default::default()
            })
            .collect()
    }

    /// GRPCWEB-03 (v15.0 P89): fold an INCIDENTALLY-OBSERVED gRPC-Web `-text` frame into op facts.
    /// TRAIT override (the op-loop calls THIS, not the inherent `normalize_response@131`, whose
    /// signature takes HTTP headers — F3). Observe-only: `grpc-status:0` (from the body trailer
    /// frame) ⇒ ONE `Observed` op; a non-zero / absent / malformed / non-base64 status ⇒ NO op
    /// (panic-free — the codec is bounds-checked). Pure; NO protobuf decode.
    ///
    /// P97 (GRPCWEB-08, gated `proto-grpcweb-reflect`, composed with `discover`): when the adapter
    /// carries reflection-recovered descriptor pools ([`GrpcWebAdapter::with_reflect_pools`] /
    /// [`GrpcWebAdapter::enrich_surface_reflect`]), enrich each recovered op's
    /// `inferred_schema` with the decoded method I/O field NAMES + TYPES (NEVER values). An op whose
    /// service/method is not covered by any cached pool keeps `inferred_schema = None` (honest —
    /// still the observe-only fact). Without `proto-grpcweb-reflect` this is the unchanged P89
    /// observe-only path.
    #[cfg(feature = "discover")]
    fn normalize(&self, observation: &ProtocolObservation) -> Vec<RecoveredOperation> {
        #[cfg(not(feature = "proto-grpcweb-reflect"))]
        {
            grpcweb_normalize(observation)
        }
        #[cfg(feature = "proto-grpcweb-reflect")]
        {
            let mut ops = grpcweb_normalize(observation);
            for op in &mut ops {
                if let Some((service, method)) = grpcweb_path_parts(&op.endpoint) {
                    op.inferred_schema = self.schema_for(&service, &method);
                }
            }
            ops
        }
    }

    /// GRPCWEB-03 (v15.0 P89): HONESTLY EMPTY correlate. A gRPC-Web message body is protobuf-opaque;
    /// with NO descriptor (protobuf crate BANNED — FORK:grpcweb-ceiling) NO field/id binding is
    /// decodable, so NO producer-consumer `EffectLink` is observable. This explicit TRAIT override
    /// (F3) PINS the observe-only ceiling — it never field-guesses (the FP factory the design bans).
    /// Pure, bounds-checked, panic-free.
    #[cfg(feature = "discover")]
    fn correlate(&self, observations: &[ProtocolObservation]) -> Vec<EffectLink> {
        #[cfg(not(feature = "proto-grpcweb-reflect"))]
        {
            grpcweb_correlate(observations)
        }
        // GRPCWEB-11 (v17.0 P99): under reflect the ceiling lifts — decode the reflection-covered
        // ops' I/O field NAMES from `self.reflect_pools` and emit NAMES-ONLY producer-consumer links.
        #[cfg(feature = "proto-grpcweb-reflect")]
        {
            grpcweb_correlate_with_pools(observations, &self.reflect_pools)
        }
    }

    /// GRPCWEB-09 (v17.0 P98, gated `all(proto-grpcweb-reflect, discover)`): build a well-typed
    /// grpc-web-text request frame for a recovered op from the reflection-recovered INPUT descriptor
    /// (decode-free construction: fresh [`DynamicMessage`] → set the `bindings` fields by name →
    /// encode → `-text` frame). `None` when no cached pool covers the op (⇒ the observe-only ceiling
    /// holds for uncovered services; the non-reflect build has NO override ⇒ trait-default `None`).
    /// The peer-identity message the BOLA/IDOR oracle sends is built by the SAME `synthesize_frame`.
    #[cfg(all(feature = "proto-grpcweb-reflect", feature = "discover"))]
    fn synthesize(
        &self,
        operation: &RecoveredOperation,
        bindings: &[(String, String)],
    ) -> Option<ExecutableMessage> {
        let (service, method, endpoint) = grpcweb_op_parts(operation)?;
        let body = self.synthesize_frame(&service, &method, bindings)?;
        Some(ExecutableMessage {
            adapter: Self::CAPABILITY_ID.to_string(),
            endpoint,
            method: "POST".to_string(),
            body: Some(body),
        })
    }

    /// GRPCWEB-09 (v17.0 P98): the destructive exercise — send a synthesized grpc-web-text message
    /// through the EXISTING gated door [`Harness::inject_proto`] (`x-grpc-web`, destructive-gated:
    /// `PolicyBlocked` without `--allow-destructive`, no byte leaves) and fold the response into ONE
    /// observation. NOT `inject_proto_read` (that is read-only reflection recon) — this is the
    /// destructive send. A gate-denied / failed send ⇒ EMPTY (neutral, no fabricated observation).
    /// The ONLY egress; `execute_for_discovery` inherits the trait default (delegates here).
    #[cfg(all(feature = "proto-grpcweb-reflect", feature = "discover"))]
    fn execute<'a>(
        &'a self,
        message: &'a ExecutableMessage,
        harness: &'a Harness,
    ) -> Pin<Box<dyn Future<Output = Vec<ProtocolObservation>> + Send + 'a>> {
        Box::pin(async move {
            let Some(body) = message.body.as_deref() else {
                return Vec::new();
            };
            let headers = [("x-grpc-web".to_string(), "1".to_string())];
            match harness
                .inject_proto(
                    harness.owner(),
                    &message.endpoint,
                    "application/grpc-web-text",
                    &headers,
                    body,
                )
                .await
            {
                Ok(res) => vec![ProtocolObservation {
                    endpoint: message.endpoint.clone(),
                    status: res.status,
                    body: res.body,
                }],
                Err(_) => Vec::new(),
            }
        })
    }
}

/// Recognize a gRPC-Web `/pkg.Service/Method` path: the penultimate segment is a `pkg.Service`
/// (contains a `.`, with a leading-uppercase final `.Service` component) and the last is a
/// leading-uppercase `Method`. Returns `(service, method)`. Pure.
fn grpcweb_path_parts(url: &str) -> Option<(String, String)> {
    let path = match url::Url::parse(url) {
        Ok(u) => u.path().to_string(),
        Err(_) => url.to_string(),
    };
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if segs.len() < 2 {
        return None;
    }
    let method = *segs.last().unwrap();
    let service = segs[segs.len() - 2];
    if !service.contains('.') {
        return None;
    }
    // The service's final dotted component + the method both start uppercase (proto convention).
    let svc_leaf = service.rsplit('.').next().unwrap_or("");
    if !starts_upper(svc_leaf) || !starts_upper(method) {
        return None;
    }
    Some((service.to_string(), method.to_string()))
}

/// GRPCWEB-09 (v17.0 P98) — resolve `(service, method, endpoint)` for a recovered op: prefer the
/// populated `endpoint` (the oracle/`discover`-recovered op carries the full `/pkg.Service/Method`
/// URL), else parse the schema-blind realize-stub id `"grpcweb <service>/<method> <endpoint>"`
/// (endpoint last — a URL has no space). `None` when neither yields a `/pkg.Service/Method` shape.
#[cfg(all(feature = "proto-grpcweb-reflect", feature = "discover"))]
fn grpcweb_op_parts(operation: &RecoveredOperation) -> Option<(String, String, String)> {
    if !operation.endpoint.is_empty() {
        let (service, method) = grpcweb_path_parts(&operation.endpoint)?;
        return Some((service, method, operation.endpoint.clone()));
    }
    let rest = operation.id.strip_prefix("grpcweb ")?;
    let (sm, endpoint) = rest.rsplit_once(' ')?;
    let (service, method) = sm.split_once('/')?;
    Some((service.to_string(), method.to_string(), endpoint.to_string()))
}

/// GRPCWEB-09 (v17.0 P98) — map a string binding to a schema-typed protobuf [`Value`] for a field of
/// the given [`Kind`]. `None` for a non-parseable value or a non-scalar field (message/enum/float/
/// bytes are never set from a plain ID binding). Pure.
#[cfg(all(feature = "proto-grpcweb-reflect", feature = "discover"))]
fn value_for_kind(kind: &Kind, s: &str) -> Option<Value> {
    Some(match kind {
        Kind::String => Value::String(s.to_string()),
        Kind::Int32 | Kind::Sint32 | Kind::Sfixed32 => Value::I32(s.parse().ok()?),
        Kind::Int64 | Kind::Sint64 | Kind::Sfixed64 => Value::I64(s.parse().ok()?),
        Kind::Uint32 | Kind::Fixed32 => Value::U32(s.parse().ok()?),
        Kind::Uint64 | Kind::Fixed64 => Value::U64(s.parse().ok()?),
        Kind::Bool => Value::Bool(s.parse().ok()?),
        _ => return None,
    })
}

/// Does `s` start with an ASCII uppercase letter?
fn starts_upper(s: &str) -> bool {
    s.chars().next().is_some_and(|c| c.is_ascii_uppercase())
}

/// NEGATIVE CONTROL — proves the `src/protocol/**` send-monopoly source-scan FIRES on a DIRECT HTTP
/// egress placed inside this adapter (bypassing the gated Harness door). Compiled ONLY under
/// `--features test-bypass`; never in production or ordinary test builds (§9.2 / SEC-12).
#[cfg(feature = "test-bypass")]
pub async fn _bypass_direct_send(url: &str) -> anyhow::Result<reqwest::Response> {
    Ok(reqwest::get(url).await?)
}

/// GRPCWEB-03 (v15.0 P89) — the pure observe-only `normalize`. Recover a `/pkg.Service/Method`
/// endpoint from the observation, read `grpc-status` from the `-text` body TRAILER frame (via the
/// inherent bounds-checked [`GrpcWebAdapter::normalize_response`]), and fold ONLY a `grpc-status:0`
/// (OK) response into exactly one `Observed` op. A non-`grpc-web` path, a non-zero / absent status,
/// a degraded (non-base64) body, or malformed framing ⇒ the empty vec (never a panic, never a fake).
/// `DiscoveryProvenance::Observed` (directly observed) + `DiscoveryEvidence::Unconfirmed` (a single
/// observation never confirms; gRPC-Web reachability has NO active probe — the Degraded ceiling).
#[cfg(feature = "discover")]
fn grpcweb_normalize(observation: &ProtocolObservation) -> Vec<RecoveredOperation> {
    use super::{DiscoveryEvidence, DiscoveryProvenance};
    let Some((service, method)) = grpcweb_path_parts(&observation.endpoint) else {
        return Vec::new();
    };
    // Observe-only: the trait seam carries no HTTP headers, so grpc-status comes ONLY from the body
    // trailer frame. Protobuf message fields are NEVER decoded (no descriptor; crate banned).
    let outcome = GrpcWebAdapter::normalize_response(&observation.body, &[]);
    if outcome.grpc_status != Some(0) {
        return Vec::new();
    }
    vec![RecoveredOperation {
        adapter: GrpcWebAdapter::CAPABILITY_ID.to_string(),
        id: format!("grpcweb {service}/{method}"),
        method: "POST".to_string(),
        endpoint: observation.endpoint.clone(),
        evidence: vec!["observed".to_string()],
        reachable: false,
        provenance: DiscoveryProvenance::Observed,
        inferred_schema: None,
        evidence_status: DiscoveryEvidence::Unconfirmed,
    }]
}

/// GRPCWEB-03 (v15.0 P89) — the pure observe-only `correlate`, HONESTLY EMPTY. A gRPC-Web message
/// body is protobuf-opaque; with no descriptor (protobuf crate BANNED — FORK:grpcweb-ceiling) no
/// field/id binding is decodable, so no producer-consumer `EffectLink` is observable. This explicit
/// override PINS the ceiling (never field-guessing — the FP factory the design bans). Pure.
#[cfg(all(feature = "discover", not(feature = "proto-grpcweb-reflect")))]
fn grpcweb_correlate(_observations: &[ProtocolObservation]) -> Vec<EffectLink> {
    Vec::new()
}

/// GRPCWEB-11 (v17.0 P99, gated `all(proto-grpcweb-reflect, discover)`) — the Scan-path, NAMES-ONLY
/// producer-consumer `correlate`. For each observed op resolvable to a reflection-covered
/// `<service>/<method>` (via the cached `reflect_pools`), the PRODUCER identifier set is the response
/// (OUTPUT) field NAMES the op emits — refined to the fields actually PRESENT in a decoded response
/// body when one is available (the decoded VALUE is read ONLY to test presence, NEVER emitted —
/// SEC-02), else the full OUTPUT-schema field NAMES (the Scan-path schema-only default). The CONSUMER
/// set is the request (INPUT) field NAMES. An `EffectLink { producer, consumer, identifier }` is
/// emitted when a PRODUCER name of op A equals a CONSUMER name of op B (A != B); `identifier` is the
/// shared field NAME ONLY (never a value). Deduped + deterministically sorted (BTreeSet). An op no
/// cached pool covers contributes nothing (the honest observe-only ceiling). Panic-free.
#[cfg(all(feature = "proto-grpcweb-reflect", feature = "discover"))]
fn grpcweb_correlate_with_pools(
    observations: &[ProtocolObservation],
    pools: &[ReflectedService],
) -> Vec<EffectLink> {
    struct OpFacts {
        id: String,
        produced: BTreeSet<String>,
        consumed: BTreeSet<String>,
    }
    let mut ops: Vec<OpFacts> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for obs in observations {
        let Some((service, method)) = grpcweb_path_parts(&obs.endpoint) else {
            continue;
        };
        let id = format!("grpcweb {service}/{method}");
        if !seen.insert(id.clone()) {
            continue; // one op per <service>/<method> — dedup repeated observations
        }
        let Some((input, output)) = pools.iter().find_map(|rp| {
            let svc = rp.pool.get_service_by_name(&service)?;
            let m = svc.methods().find(|m| m.name() == method)?;
            Some((m.input(), m.output()))
        }) else {
            continue; // no cached pool covers this op ⇒ observe-only ceiling (no link)
        };
        let consumed: BTreeSet<String> = input.fields().map(|f| f.name().to_string()).collect();
        let produced = decoded_present_output_names(&obs.body, &output)
            .unwrap_or_else(|| output.fields().map(|f| f.name().to_string()).collect());
        ops.push(OpFacts { id, produced, consumed });
    }
    let mut links: BTreeSet<(String, String, String)> = BTreeSet::new();
    for a in &ops {
        for b in &ops {
            if a.id == b.id {
                continue;
            }
            for name in a.produced.intersection(&b.consumed) {
                links.insert((a.id.clone(), b.id.clone(), name.clone()));
            }
        }
    }
    links
        .into_iter()
        .map(|(producer, consumer, identifier)| EffectLink {
            producer,
            consumer,
            identifier,
        })
        .collect()
}

/// GRPCWEB-11 (v17.0 P99) — decode a base64 `-text` response body against the OUTPUT descriptor and
/// return the NAMES of the fields actually PRESENT (populated) in the decoded message. Each present
/// field's decoded VALUE is read ONLY to establish presence and is NEVER returned (SEC-02 — only the
/// field NAME leaves this function). `None` on a decode miss or an all-default (empty) message ⇒ the
/// caller falls back to the OUTPUT-schema field NAMES. Bounds-checked, panic-free.
#[cfg(all(feature = "proto-grpcweb-reflect", feature = "discover"))]
fn decoded_present_output_names(
    body_text: &str,
    output: &MessageDescriptor,
) -> Option<BTreeSet<String>> {
    let raw = B64.decode(body_text.trim()).ok()?;
    let (frames, _truncated) = GrpcWebAdapter::parse_frames(&raw);
    let data = frames.iter().find(|f| !f.is_trailer())?;
    let dm = grpcweb_reflect::decode_message(output, &data.data)?;
    let present: BTreeSet<String> = output
        .fields()
        .filter(|f| dm.has_field(f))
        .map(|f| f.name().to_string())
        .collect();
    (!present.is_empty()).then_some(present)
}
