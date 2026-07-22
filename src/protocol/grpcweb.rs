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
#[derive(Debug, Default)]
pub struct GrpcWebAdapter;

impl GrpcWebAdapter {
    /// The adapter identity used across the capability table + operation provenance.
    pub const CAPABILITY_ID: &'static str = "grpcweb";

    /// Construct the adapter.
    pub fn new() -> Self {
        Self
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
    #[cfg(feature = "discover")]
    fn normalize(&self, observation: &ProtocolObservation) -> Vec<RecoveredOperation> {
        grpcweb_normalize(observation)
    }

    /// GRPCWEB-03 (v15.0 P89): HONESTLY EMPTY correlate. A gRPC-Web message body is protobuf-opaque;
    /// with NO descriptor (protobuf crate BANNED — FORK:grpcweb-ceiling) NO field/id binding is
    /// decodable, so NO producer-consumer `EffectLink` is observable. This explicit TRAIT override
    /// (F3) PINS the observe-only ceiling — it never field-guesses (the FP factory the design bans).
    /// Pure, bounds-checked, panic-free.
    #[cfg(feature = "discover")]
    fn correlate(&self, observations: &[ProtocolObservation]) -> Vec<EffectLink> {
        grpcweb_correlate(observations)
    }

    // NB: NO `synthesize` / `execute` / `execute_for_discovery` override (GRPCWEB-04). The observe-
    // only ceiling: with no descriptor + protobuf banned, no valid message body is synthesizable, so
    // the default `synthesize` returns `None` ⇒ the op-loop (`realize_invoke`/`_metered`, the
    // `adapter.synthesize(...)?` short-circuit) builds/sends NOTHING for gRPC-Web on the discovery
    // path. gRPC-Web reachability derives ONLY from `normalize` of incidentally observed frames.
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
#[cfg(feature = "discover")]
fn grpcweb_correlate(_observations: &[ProtocolObservation]) -> Vec<EffectLink> {
    Vec::new()
}
