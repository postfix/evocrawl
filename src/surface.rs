//! Attack-surface domain model + normalized parameter/endpoint inventory (EXTRACT-02, EXTRACT-03).
//!
//! Two concerns live here:
//!
//! 1. **Form model** — [`Form`]/[`Input`]/[`PageForm`]: the form/input attack surface produced by
//!    [`crate::extract::extract_forms`] and carried through the crawl report into the output layer.
//! 2. **Endpoint inventory** — [`SurfaceInventory`] canonicalizes each observed URL into an
//!    *endpoint template* that collapses dynamic values so near-duplicate URLs group together:
//!    dynamic path segments (numeric ids, UUIDs, long hex tokens) become `{id}`, and query values
//!    are dropped so `?id=1` and `?id=2` share one endpoint whose observed parameter names are
//!    tracked. This borrows the POC's `clusterURL`/`replaceRandom` idea (numeric-segment + random-
//!    value normalization) without its per-app hardcoded name maps.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use url::Url;

/// A single form control (`<input>`/`<select>`/`<textarea>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Input {
    /// The control's `name` attribute (empty string when unnamed).
    pub name: String,
    /// The control type: an `<input type>` (default `text`), or `select`/`textarea`.
    #[serde(rename = "type")]
    pub kind: String,
    /// The control's `value` attribute, when present (EVO-04 value heuristic seed).
    #[serde(default)]
    pub value: Option<String>,
    /// The control's `placeholder` attribute, when present (EVO-04 value heuristic hint).
    #[serde(default)]
    pub placeholder: Option<String>,
}

/// A form discovered on a page: method, resolved action, and its controls (EXTRACT-02).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Form {
    /// HTTP method, upper-cased; defaults to `GET` when unspecified.
    pub method: String,
    /// The form `action`, resolved against the page URL (empty action → the page URL itself).
    pub action: String,
    /// The form's controls in document order.
    pub inputs: Vec<Input>,
    /// The form `enctype` attribute (lower-cased), when present (UPLOAD-02). `multipart/form-data`
    /// marks a file-upload form. `#[serde(default)]` keeps report back-compat with pre-P22 JSON.
    #[serde(default)]
    pub enctype: Option<String>,
}

impl Form {
    /// Whether this form should be sent as `multipart/form-data` (UPLOAD-02): the `enctype`
    /// attribute names multipart, OR any control is a file input (the reliable signal — a file
    /// field cannot be urlencoded). Text-only urlencoded forms return `false` (unchanged path).
    pub fn is_multipart(&self) -> bool {
        self.enctype
            .as_deref()
            .is_some_and(|e| e.to_ascii_lowercase().contains("multipart/form-data"))
            || self
                .inputs
                .iter()
                .any(|i| i.kind.eq_ignore_ascii_case("file"))
    }
}

/// A [`Form`] tagged with the page URL it was found on (report entry shape).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageForm {
    /// The page the form appears on.
    pub url: String,
    /// The form itself (flattened into the same JSON object as `url`).
    #[serde(flatten)]
    pub form: Form,
}

/// A normalized endpoint: a canonical template plus the set of parameter names observed for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Endpoint {
    /// Canonical template — `scheme://authority/path` with dynamic path segments collapsed to
    /// `{id}` and, if any query keys were seen, `?name&name` (sorted, values dropped).
    pub template: String,
    /// Sorted union of observed parameter names (path-derived + query keys).
    pub params: Vec<String>,
}

/// An endpoint synthesized by the analysis ladder (Tier 2 static-JS / Tier 3 handlers) with the
/// provenance of how it was found. Unlike [`Endpoint`] (a normalized inventory entry), this is the
/// raw discovery record carried through the crawl report so JS-only endpoints reach the surface even
/// when they are never fetched (e.g. a POST-only or unreachable API endpoint).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredEndpoint {
    /// The discovered URL (absolute where resolvable; a templated form keeps `{param}` placeholders).
    pub url: String,
    /// HTTP method (upper-cased); defaults to `GET` when the source implies no method.
    pub method: String,
    /// How it was discovered, e.g. `jstier2:fetch`, `jstier2:axios.get`, `jstier3:route-manifest`.
    pub source: String,
}

/// A single query/path/header/cookie parameter of a recovered [`RestOperation`] (P35, OPENAPI-01).
/// Owned data only (RT:B1) so `AttackSurface` keeps `derive(Eq)`.
#[cfg(feature = "proto")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestParam {
    /// Parameter name.
    pub name: String,
    /// Location: `"query"` | `"path"` | `"header"` | `"cookie"`.
    pub location: String,
    /// Whether the parameter is required (path params are always required).
    pub required: bool,
}

/// A recovered REST operation (P35, OPENAPI-01..04). Produced by the OpenAPI adapter from a spec
/// (`import`) and/or observed signals (`discover`), fused under §9.1 (evidence, not precedence).
/// Owned `String`/`Vec<String>` only (RT:B1) so `AttackSurface` keeps `derive(Eq)`.
#[cfg(feature = "proto")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestOperation {
    /// HTTP method (upper-cased).
    pub method: String,
    /// Path template (e.g. `/users/{id}`), or a concrete observed path.
    pub path: String,
    /// Base server URL (spec `servers[0]` or the observed origin); joined with `path` to execute.
    pub server: String,
    /// Declared parameters (name + location + required).
    pub params: Vec<RestParam>,
    /// Whether the operation declares a request body.
    pub has_request_body: bool,
    /// Request-body media types (e.g. `application/json`); empty when none.
    pub request_body_media_types: Vec<String>,
    /// Required security-scheme names (operation `security[]`); empty = none declared.
    pub security: Vec<String>,
    /// §9.1 evidence-fusion provenance tags, deduplicated + sorted: `"openapi-spec"` | `"observed"`
    /// | `"js-callsite"` | `"route-template"`. Multiple tags = the same operation seen by multiple
    /// sources (competing/corroborating evidence retained, never collapsed).
    pub provenance: Vec<String>,
    /// Confirmed-reachable ONLY after a controlled discriminator probe (§9.1, H3): a spec-only op is
    /// `false` until proven; an observed op is `true` (it was seen live). Never inferred from a spec.
    pub reachable: bool,
    /// Mutating (non-idempotent) operation — reported `POLICY_BLOCKED` and NEVER auto-fired without
    /// `allow_destructive` (SC6, read-only default). GET/HEAD/OPTIONS are non-mutating.
    pub mutating: bool,
    /// v11.0 P66 BIZLOGIC-02 ([RT:cross-field-body-shape]): the recovered `application/json` body
    /// shape (its properties + their facets), threaded so the P68 cross-field oracle can walk the
    /// body skeleton without a separate carrier add. Additive + `#[serde(default,
    /// skip_serializing_if="Option::is_none")]` so default output is byte-identical (skipped when
    /// `None`: spec-only-no-body / observed-recovery / pre-P66 serialized output all stay unchanged).
    /// `None` ⇒ the P68 cross-field family reports `Unavailable` for this op (body-absent ⇒ no
    /// skeleton ⇒ no probe target). Owned `BodyFieldSchema` keeps `AttackSurface: Eq`.
    #[cfg(feature = "proto")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_body_schema: Option<BodyFieldSchema>,
}

/// One field of a recovered body schema (v11.0 P66 BIZLOGIC-02). Captures a single property's type,
/// its facets, and (for arrays/objects) its nested shape — enough for the P68 cross-field oracle to
/// walk the body skeleton and for the P67 numeric/enum oracles to read body-field facets. Numeric
/// bounds are stored as `String` (RT:dec-precision-bridge: declared exact to authoring text;
/// spec-derived exact to f64 precision via `serde_json::Number::to_string()` — ryu
/// shortest-round-trip, NOT the source literal; integer bounds are exact under both). Enum values
/// are stringified for `Eq`. Gated on `proto` (byte-unchanged default) so both the OpenAPI adapter
/// (BIZLOGIC-02) and the bizlogic detectors can name it.
#[cfg(feature = "proto")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BodyFieldSchema {
    /// JSON-Schema type tag (`"integer"`/`"number"`/`"string"`/`"boolean"`/`"object"`/`"array"`,
    /// or empty when the spec gave none).
    pub field_type: String,
    /// Whether the field is in the schema's `required` list.
    pub required: bool,
    /// Inclusive minimum (`minimum`); stored as the source's textual form.
    pub min: Option<String>,
    /// Inclusive maximum (`maximum`).
    pub max: Option<String>,
    /// Exclusive minimum (`exclusiveMinimum`).
    pub exclusive_min: Option<String>,
    /// Exclusive maximum (`exclusiveMaximum`).
    pub exclusive_max: Option<String>,
    /// `multipleOf` (stored as text; the oracle divides textually).
    pub multiple_of: Option<String>,
    /// `pattern` (carried for completeness; v11 does NOT probe regex — out of scope, future work).
    pub pattern: Option<String>,
    /// `enum` allowlist (stringified; the enum/role oracle probes these).
    pub enum_values: Vec<String>,
    /// For `"array"`: the element schema. `None` when absent / unresolvable.
    pub items: Option<Box<BodyFieldSchema>>,
    /// For `"object"`: nested properties (deterministic `BTreeMap` ordering).
    pub properties: BTreeMap<String, BodyFieldSchema>,
}

/// An argument of a recovered [`GraphQlOperation`] (P36, GRAPHQL-01). Owned data only (RT:B1).
#[cfg(feature = "proto")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphQlArg {
    /// Argument name.
    pub name: String,
    /// GraphQL type name (e.g. `String`, `ID!`).
    pub type_name: String,
    /// Whether the argument is required (non-null, `!`).
    pub required: bool,
}

/// A recovered GraphQL operation (P36, GRAPHQL-01..03). Recovered via introspection OR the §9.5
/// fallback ladder; exercised (queries only) through the P34 JSON door. Owned `String`/`Vec` only
/// (RT:B1) so `AttackSurface` keeps `derive(Eq)`.
///
/// **Four-way distinction (§9.5, M1):** `schema_existence` (layer 1 — the op exists in the recovered
/// schema) and `operation_reachable` (layer 2 — a query for it actually executed) are tracked as
/// DISTINCT evidence and never collapsed. Field-authorization (layer 3) and resource-authorization
/// (layer 4) are NOT booleans here — they are differential evidence the existing IDOR/BOLA detectors
/// produce across identities; a recovered/reachable field is NEVER by itself an authz finding.
#[cfg(feature = "proto")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphQlOperation {
    /// Operation (root-field) name.
    pub name: String,
    /// `"query"` | `"mutation"` | `"subscription"`.
    pub op_type: String,
    /// GraphQL endpoint URL.
    pub endpoint: String,
    /// Declared arguments.
    pub args: Vec<GraphQlArg>,
    /// Return (output) type name.
    pub return_type: String,
    /// How the operation was recovered (§9.5 evidence): `"introspection"` | `"observed"` |
    /// `"embedded"` | `"persisted-query"` | `"validation-error"` | `"typename-probe"`.
    pub recovery: String,
    /// Layer 1 — the operation exists in the recovered schema (introspection or a ladder source).
    pub schema_existence: bool,
    /// Layer 2 — an actual query for this operation executed successfully (reachability), distinct
    /// from schema existence. `false` until a real execution confirms it (never inferred).
    pub operation_reachable: bool,
    /// Mutating operation (`op_type != "query"`) — reported `POLICY_BLOCKED`, never sent (read-only).
    pub mutating: bool,
}

/// A normalized observed WebSocket message (P37, WS-01). Owned data only (RT:B1).
#[cfg(feature = "proto")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WsMessage {
    /// `"send"` (client→server) or `"recv"` (server→client).
    pub direction: String,
    /// Frame type: `"text"` | `"binary"` | `"ping"` | `"pong"` | `"close"`.
    pub frame_type: String,
    /// Envelope shape recognized from the payload: `"json"` | `"stomp"` | `"socketio"` | `"raw"`.
    pub envelope: String,
    /// Correlation id extracted from the envelope (e.g. a JSON `id`), or empty when none.
    pub correlation_id: String,
}

/// A recovered WebSocket endpoint (P37, WS-01/WS-02). Discovered statically from HTML/JS (jstier2)
/// and/or from the dynamic recorder; observed frames normalized into `messages`. Owned data only
/// (RT:B1) so `AttackSurface` keeps `derive(Eq)`.
#[cfg(feature = "proto")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WsEndpoint {
    /// The `ws://`/`wss://` endpoint URL.
    pub url: String,
    /// How discovered: `"jstier2:literal"` | `"jstier2:new-websocket"` | `"qjs:recorder"` |
    /// `"observed"`.
    pub discovery: String,
    /// Negotiated/observed subprotocol (`Sec-WebSocket-Protocol`), or empty.
    pub subprotocol: String,
    /// Normalized observed messages (direction/frame-type/envelope/correlation-id).
    pub messages: Vec<WsMessage>,
}

/// A recovered SOAP operation (P61, SOAP-01/02). Produced by the SOAP adapter from a fetched WSDL
/// (`import_wsdl`) and/or observed `?wsdl`-style surface signals (`recover_from_surface`). Owned
/// `String`/`Vec<String>` only (RT:B1) so `AttackSurface` keeps `derive(Eq)`. Gated on `proto` like
/// the other recovered-operation records (byte-unchanged default).
#[cfg(feature = "proto")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoapOperation {
    /// Operation (portType/interface) name; empty for an endpoint-only description-free recovery.
    pub name: String,
    /// The `SOAPAction` value from the binding (may be empty).
    pub soap_action: String,
    /// The service port `address` endpoint URL.
    pub endpoint: String,
    /// The binding style (`document`/`rpc`/empty).
    pub binding_style: String,
    /// SOAP version (`1.1`/`1.2`) inferred from the WSDL namespaces.
    pub soap_version: String,
    /// Evidence-fusion provenance tags (§9.1): `"wsdl"` (parsed) / `"observed"` (surface signal).
    pub provenance: Vec<String>,
    /// Confirmed reachable only after a live `exercise`; recovery alone is never reachability (H3).
    pub reachable: bool,
}

/// A recovered gRPC-Web service/method endpoint (P62, GRPCWEB-01/02). Discovered schema-free from
/// `application/grpc-web*` content-types + `/pkg.Service/Method` path structure; message fields are
/// NEVER decoded without a real descriptor (honest `schema_coverage`). Owned data only (RT:B1) so
/// `AttackSurface` keeps `derive(Eq)`. Gated on `proto` (byte-unchanged default).
#[cfg(feature = "proto")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrpcWebEndpoint {
    /// The `pkg.Service` (may be empty when only the path was observed).
    pub service: String,
    /// The RPC `Method` name.
    pub method: String,
    /// The full endpoint URL (`.../pkg.Service/Method`).
    pub endpoint: String,
    /// Observed/assumed content subtype (`grpc-web-text`/`grpc-web`).
    pub content_subtype: String,
    /// Honest schema coverage wire label (`degraded`/`discovery_only`/`unavailable`) — never a
    /// guessed field decode without a descriptor.
    pub schema_coverage: String,
    /// Confirmed reachable only after a live `exercise` (H3).
    pub reachable: bool,
    /// H2GRPC-04 (v18.0 P105) second-socket auditability: WHICH transport recovered the schema that
    /// lifted `schema_coverage` to `supported` — `"native-h2"` (the walled second physical egress) or
    /// `"grpc-web-text"` (the v17 read door). Empty when no reflection lift occurred (still
    /// `degraded`). The native-h2 and grpc-web-text lifts are OR-merged on the same per-endpoint axis;
    /// this records which one won, so the disclosed second-egress delta is auditable. `#[serde(default,
    /// skip_serializing_if)]` ⇒ omitted when empty (non-h2 / pre-reflection output is byte-unchanged).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reflect_transport: String,
}

/// A recovered AsyncAPI channel/operation (P63, ASYNCAPI-01/02). Recovered from a 2.6/3.0 doc; ws/wss
/// channels are exercised via the reused WS door, broker (kafka/mqtt/amqp/nats) bindings are honest
/// `Unavailable`. Owned data only (RT:B1) so `AttackSurface` keeps `derive(Eq)`. Gated on `proto`.
#[cfg(feature = "proto")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsyncApiChannel {
    /// Channel name/id (2.x channel key / 3.0 channel object name).
    pub name: String,
    /// Channel address (3.0 `address`, else the channel key).
    pub address: String,
    /// Binding protocol (`ws`/`wss`/`http`/`kafka`/`mqtt`/`amqp`/`nats`/empty).
    pub protocol: String,
    /// Operation action (`send`/`receive` in 3.0; `publish`/`subscribe` in 2.x; empty if none).
    pub action: String,
    /// Honest per-binding coverage wire label (`unavailable` for brokers, `degraded` for SSE, etc.).
    pub binding_coverage: String,
    /// Confirmed reachable only after a live exercise (H3).
    pub reachable: bool,
}

/// Provenance of a sourced typed invariant — the v11 honesty spine (BIZLOGIC-08, [RT:M-honesty]).
///
/// Only `Declared` (user `--invariants`) and `SpecDerived` (recovered OpenAPI/SOAP facets) may drive
/// a probe target. Trace-inferred / Daikon-style invariants are an explicit ANTI-FEATURE for black-box
/// (Waler FP evidence) and are therefore **non-constructible**: there is no variant for them, so the
/// type system forbids an inferred invariant from ever entering a [`DeclaredInvariant`]. BIZLOGIC-08's
/// firing guard (P66) asserts this at the type boundary; this enum IS that boundary.
#[cfg(feature = "proto")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum InvariantSource {
    /// User-declared (`--invariants <path>` JSON) — exact to authoring text.
    Declared,
    /// Recovered from a spec (OpenAPI `minimum`/`maximum`/…; SOAP/WSDL `xs:restriction` facets).
    SpecDerived,
}

/// The four v11 typed-invariant families (scope-locked: workflow bypass / source-to-sink / race-TOCTOU
/// are OUT). P66 expands each variant with its constraint payload (the facet values); P65 ships the
/// family discriminator only as the carrier scaffold.
#[cfg(feature = "proto")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum InvariantKind {
    /// Numeric bounds (`min`/`max`/`exclusiveMin`/`exclusiveMax`/`multipleOf`).
    NumericBounds,
    /// Non-negative money/quantity.
    NonNegative,
    /// Enum-allowlist or role-gated field.
    EnumOrRole,
    /// Cross-field consistency (e.g. `quantity * unitPrice == totalPrice`).
    CrossField,
}

/// One sourced typed invariant, keyed by endpoint, carried on [`crate::report::AttackSurface`] as the
/// additive `declared_invariants` field ([FORK:surface-carrier], P65 carrier). P66 (BIZLOGIC-01/02/03)
/// POPULATES this carrier (declaration parse + OpenAPI/SOAP facet threading); P65 ships the empty
/// carrier + the provenance spine only. Owned `String` only (RT:B1) so `AttackSurface` keeps `Eq`.
/// Gated on `proto` (byte-unchanged default) so both the proto adapters (BIZLOGIC-02/03) and the
/// bizlogic detectors can name it.
#[cfg(feature = "proto")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeclaredInvariant {
    /// HTTP method of the endpoint the invariant constrains (uppercased).
    pub method: String,
    /// Path template of the endpoint (e.g. `/items/{id}`); for SOAP, the operation name.
    pub path: String,
    /// The field/parameter the invariant constrains (query/path/header/body field name). For a body
    /// property this is `body.<property>`; for SOAP it is the XSD element/field local name.
    pub field: String,
    /// The invariant family.
    pub kind: InvariantKind,
    /// Provenance — the honesty spine. NEVER trace-inferred (no such variant exists).
    pub source: InvariantSource,
    /// v11.0 P66 — the constraint payload, family-specific. Carried as a JSON value (Eq-owned) so
    /// P67/P68 oracles can parse what they need without reshaping the carrier per family:
    /// - `NumericBounds`: `{"min","max","exclusiveMin","exclusiveMax","multipleOf"}` — any subset;
    ///   values are strings (RT:dec-precision-bridge — declared exact, spec-derived f64-floor).
    /// - `NonNegative`: `{}` (the kind itself is the constraint; the field is the non-negative one).
    /// - `EnumOrRole`: `{"allowed":[…]}` for an enum allowlist OR `{"roles":[…]}` for role-gated.
    /// - `CrossField`: `{"relation":"…"}` (the declared expression, e.g.
    ///   `"quantity * unitPrice == totalPrice"`).
    ///
    /// `Null` when the carrier is identity-only (P65 shape). The `#[serde(default,
    /// skip_serializing_if="Value::is_null")]` pair keeps serialized output byte-identical to the
    /// P65 carrier (default-Null + skip-if-null); no test constructs a `DeclaredInvariant` at HEAD.
    #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
    pub constraint: serde_json::Value,
}
/// Provenance of a sourced multi-step workflow flow — the v12 anti-inference spine (MULTISTEP-08).
///
/// Only `Declared` (user `--flows`) and `SpecDerived` (recovered spec structure) may drive a probe
/// target. Trace-inferred state machines are an explicit ANTI-FEATURE for black-box (the v11
/// BIZLOGIC-08 hard rule, carried verbatim): a black-box crawler cannot gather normal-behavior
/// traces, so a trace-inferred state machine can never become a probe target. There is NO variant
/// for it, so the type system forbids an inferred flow from ever entering a [`DeclaredFlow`].
#[cfg(feature = "multistep")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FlowSource {
    /// User-declared (`--flows <path>` JSON, MULTISTEP-01) — exact to authoring text.
    Declared,
    /// Recovered from a machine-readable spec (deferred to v12.x; the variant exists so the
    /// type-level guard is precise about what IS allowed — never trace-inferred).
    SpecDerived,
}

/// One sourced multi-step workflow flow, carried on [`crate::report::AttackSurface`] as the additive
/// `declared_flows` field. P70 shipped the empty carrier (id + source only); P71 (MULTISTEP-01)
/// POPULATES it with the full `Step`/`FlowVariant` model + the `--flows` JSON parser. Owned `String`
/// only (RT:B1) so `AttackSurface` keeps `Eq`. Gated on `multistep` (byte-unchanged default).
#[cfg(feature = "multistep")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeclaredFlow {
    /// Stable flow identifier (e.g. `"checkout"`), used in findings/coverage.
    pub id: String,
    /// Provenance — the honesty spine. NEVER trace-inferred (no such variant exists on
    /// [`FlowSource`]).
    pub source: FlowSource,
    /// Ordered steps in the declared flow (MULTISTEP-01). Each step has an `order` index;
    /// the oracle probes out-of-order transitions against this sequence.
    #[serde(default)]
    pub steps: Vec<Step>,
    /// Declared alternative orderings (variants) — a legitimate re-ordering the application
    /// supports (e.g. guest checkout skips login). The oracle does NOT probe against a variant's
    /// ordering (it IS a valid path); variants are documentation + future spec-derived input.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub variants: Vec<FlowVariant>,
}

/// One ordered step in a declared [`DeclaredFlow`] (MULTISTEP-01). The step's `order` gives its
/// declared position; `prerequisites` lists step IDs that MUST precede it. A `privileged` step is
/// a state-changing action whose execution without prerequisites is the workflow-bypass signal.
/// The oracle probes each privileged step via the EXISTING `Harness::inject` doors (NOT
/// `replay_flow` — auth-transition-only per [RT:replay-flow-not-generalizable]).
#[cfg(feature = "multistep")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Step {
    /// Stable step identifier (e.g. `"checkout"`), referenced by `prerequisites`.
    pub id: String,
    /// Declared position in the flow (0-based). Steps are probed in this order.
    pub order: usize,
    /// HTTP method (GET/POST/PUT/PATCH/DELETE), upper-cased by the parser.
    pub method: String,
    /// The step's endpoint URL (absolute or path; joined against the surface seed by the oracle).
    pub url: String,
    /// The injectable field name (the parameter the oracle substitutes its probe marker into).
    /// For a form step, this is a form field name; for a JSON-body step, a body key path
    /// (single segment unless `json` is set, in which case this is the leaf key in `body`).
    pub field: String,
    /// Optional JSON base body (when present, the locus is `JsonBody` with `path: [field]`;
    /// when absent, the locus is `FormField`). Enables both form-based and JSON-based steps.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    /// Whether this step is a privileged/state-changing action (the workflow-bypass target).
    /// Non-privileged steps are context only (not probed for skip/replay/reorder).
    #[serde(default)]
    pub privileged: bool,
    /// Step IDs that MUST precede this step (the prerequisites the oracle skips for the SKIP
    /// probe and re-orders for the REORDER probe).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prerequisites: Vec<String>,
    /// Whether this step is an auth transition (login/session-establishment). Recorded for
    /// documentation + future `replay_flow` integration; the oracle does NOT call `replay_flow`
    /// (session state is assumed established by the baseline identity).
    #[serde(default)]
    pub auth_transition: bool,
    /// Optional effect-witness spec: the read-back URL + whether to check for the probe marker.
    /// When present, the oracle reads `readback_url` after the step and checks for the marker ⇒
    /// Firm (CWE-841 emitted ONLY when the effect witness fires). When absent, acceptance-only
    /// ships Tentative (cwe: None).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub witness: Option<WitnessSpec>,
}

/// The effect-witness specification for a privileged [`Step`] (MULTISTEP-03/04/07) OR a source-to-sink
/// chain (MULTISTEP-05/06). For workflow-bypass, the oracle reads `readback_url` via `Harness::observe`
/// (rate-limited by `witness_budget`) and checks whether the probe marker surfaced — confirming the
/// privileged action's side-effect (Firm, CWE-841 emitted). Generalizes the mass_assignment
/// inject-canary-then-readback ladder. For source-to-sink chains (P72), `readback_url` is the SINK
/// endpoint observed on a LATER request; `sink_class` (when present) tells the corresponding `chain-*`
/// detector which execution witness to check (SQLi/cmdi/SSRF/redirect/authz). When `sink_class` is
/// absent, only marker reflection is checked (Degraded).
#[cfg(feature = "multistep")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessSpec {
    /// The state-bearing endpoint to read back (e.g. `/orders` — a GET confirming the side-effect),
    /// or for chains, the SINK endpoint to observe for marker surfacing.
    pub readback_url: String,
    /// The sink class to check for at the readback URL (MULTISTEP-06, P72). When present, the
    /// corresponding `chain-*` detector checks its per-class execution witness for Firm. Values:
    /// `"sqli"` | `"cmdi"` | `"ssrf"` | `"redirect"` | `"authz"`. When absent, only marker
    /// reflection is checked (Degraded). Owned `String` (RT:B1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sink_class: Option<String>,
}

/// A declared alternative ordering of steps (MULTISTEP-01). A legitimate re-ordering the
/// application supports (e.g. guest checkout). The oracle does NOT probe against a variant's
/// ordering; variants are documentation. Each variant lists step IDs in its order.
#[cfg(feature = "multistep")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowVariant {
    /// Stable variant identifier (e.g. `"guest"`).
    pub id: String,
    /// Step IDs in this variant's order.
    pub steps: Vec<String>,
}

/// Accumulates observed URLs into a deduplicated endpoint inventory (EXTRACT-03).
#[derive(Debug, Default)]
pub struct SurfaceInventory {
    /// endpoint template → union of observed parameter names.
    map: BTreeMap<String, BTreeSet<String>>,
}

impl SurfaceInventory {
    /// Create an empty inventory.
    pub fn new() -> Self {
        Self::default()
    }

    /// Record one URL: canonicalize it to a template and merge its parameter names.
    pub fn observe(&mut self, url: &Url) {
        let (template, params) = canonical(url);
        let entry = self.map.entry(template).or_default();
        for p in params {
            entry.insert(p);
        }
    }

    /// Number of distinct endpoint templates seen.
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// Whether no endpoints have been observed.
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Consume the inventory into a sorted, deterministic list of endpoints.
    pub fn into_endpoints(self) -> Vec<Endpoint> {
        self.map
            .into_iter()
            .map(|(template, params)| Endpoint {
                template,
                params: params.into_iter().collect(),
            })
            .collect()
    }
}

/// Canonicalize a URL into `(endpoint_template, param_names)`.
///
/// - Path: dynamic segments → `{id}`; each contributes a param named after the preceding static
///   segment (`/item/1` → `item`), or `seg{index}` when there is none.
/// - Query: keys collected (values dropped); appended to the template as sorted `?a&b`.
pub(crate) fn canonical(url: &Url) -> (String, Vec<String>) {
    let origin = url.origin().ascii_serialization();

    let mut path = String::new();
    let mut params: Vec<String> = Vec::new();
    let mut prev_static: Option<String> = None;
    let mut idx = 0usize;

    if let Some(segments) = url.path_segments() {
        for seg in segments {
            if seg.is_empty() {
                continue;
            }
            path.push('/');
            if is_dynamic(seg) {
                path.push_str("{id}");
                let name = prev_static.clone().unwrap_or_else(|| format!("seg{idx}"));
                params.push(name);
            } else {
                path.push_str(seg);
                prev_static = Some(seg.to_string());
            }
            idx += 1;
        }
    }
    if path.is_empty() {
        path.push('/');
    }

    let mut query_names: BTreeSet<String> = BTreeSet::new();
    if let Some(q) = url.query() {
        for (k, _) in url::form_urlencoded::parse(q.as_bytes()) {
            if !k.is_empty() {
                query_names.insert(k.into_owned());
            }
        }
    }

    let mut template = format!("{origin}{path}");
    if !query_names.is_empty() {
        template.push('?');
        template.push_str(&query_names.iter().cloned().collect::<Vec<_>>().join("&"));
    }
    params.extend(query_names);

    (template, params)
}

/// Does a path segment look like a dynamic value (id/uuid/token) that should collapse?
fn is_dynamic(seg: &str) -> bool {
    // Purely numeric — the common `/item/1` case.
    if !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    // UUID (8-4-4-4-12 hex).
    if is_uuid(seg) {
        return true;
    }
    // Long hex token (>= 8 hex chars containing at least one digit — avoids flagging plain words).
    if seg.len() >= 8
        && seg.bytes().all(|b| b.is_ascii_hexdigit())
        && seg.bytes().any(|b| b.is_ascii_digit())
    {
        return true;
    }
    false
}

/// Recognize the canonical 8-4-4-4-12 UUID shape (hex + dashes).
fn is_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (i, &c) in b.iter().enumerate() {
        match i {
            8 | 13 | 18 | 23 => {
                if c != b'-' {
                    return false;
                }
            }
            _ => {
                if !c.is_ascii_hexdigit() {
                    return false;
                }
            }
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    fn form(enctype: Option<&str>, kinds: &[&str]) -> Form {
        Form {
            method: "POST".into(),
            action: "http://ex.com/upload".into(),
            inputs: kinds
                .iter()
                .map(|k| Input {
                    name: "f".into(),
                    kind: (*k).into(),
                    value: None,
                    placeholder: None,
                })
                .collect(),
            enctype: enctype.map(str::to_string),
        }
    }

    #[test]
    fn form_is_multipart_by_enctype_or_file_input() {
        // enctype names multipart → multipart.
        assert!(form(Some("multipart/form-data"), &["text"]).is_multipart());
        // any file input → multipart even without an enctype (the reliable signal).
        assert!(form(None, &["text", "file"]).is_multipart());
        // text-only, no enctype → urlencoded (unchanged path).
        assert!(!form(None, &["text", "email"]).is_multipart());
        // an unrelated enctype (e.g. text/plain) with no file input → not multipart.
        assert!(!form(Some("text/plain"), &["text"]).is_multipart());
    }

    #[test]
    fn form_deserializes_legacy_json_without_enctype() {
        // Pre-P22 reports have no enctype — serde(default) must fill None (report back-compat).
        let legacy = r#"{"method":"GET","action":"http://ex.com/","inputs":[]}"#;
        let got: Form = serde_json::from_str(legacy).unwrap();
        assert_eq!(got.enctype, None);
        assert!(!got.is_multipart());
    }

    #[test]
    fn input_deserializes_legacy_json_without_value_placeholder() {
        // Old reports (pre-EVO-04) have no value/placeholder — serde(default) must fill None.
        let legacy = r#"{"name":"user","type":"text"}"#;
        let got: Input = serde_json::from_str(legacy).unwrap();
        assert_eq!(
            got,
            Input {
                name: "user".into(),
                kind: "text".into(),
                value: None,
                placeholder: None,
            }
        );

        // Round-trip a fully-populated input.
        let full = Input {
            name: "email".into(),
            kind: "email".into(),
            value: Some("a@b.com".into()),
            placeholder: Some("you@example.com".into()),
        };
        let json = serde_json::to_string(&full).unwrap();
        assert_eq!(serde_json::from_str::<Input>(&json).unwrap(), full);
    }

    #[test]
    fn numeric_path_segments_collapse() {
        let mut inv = SurfaceInventory::new();
        inv.observe(&u("http://ex.com/item/1"));
        inv.observe(&u("http://ex.com/item/2"));
        inv.observe(&u("http://ex.com/item/9999"));
        let eps = inv.into_endpoints();
        assert_eq!(
            eps.len(),
            1,
            "numeric ids must collapse to one endpoint: {eps:?}"
        );
        assert_eq!(eps[0].template, "http://ex.com/item/{id}");
        assert_eq!(eps[0].params, vec!["item".to_string()]);
    }

    #[test]
    fn query_values_collapse_but_names_tracked() {
        // Same path + same key set, differing only in value → one endpoint (values dropped).
        let mut inv = SurfaceInventory::new();
        inv.observe(&u("http://ex.com/p?id=1"));
        inv.observe(&u("http://ex.com/p?id=2"));
        let eps = inv.into_endpoints();
        assert_eq!(eps.len(), 1, "same path+keys collapse: {eps:?}");
        assert_eq!(eps[0].template, "http://ex.com/p?id");
        assert_eq!(eps[0].params, vec!["id".to_string()]);

        // A differing key set (adds `sort`) is a genuinely distinct endpoint.
        let mut inv = SurfaceInventory::new();
        inv.observe(&u("http://ex.com/p?id=1"));
        inv.observe(&u("http://ex.com/p?id=3&sort=asc"));
        let eps = inv.into_endpoints();
        assert_eq!(eps.len(), 2, "different key sets stay distinct: {eps:?}");
    }

    #[test]
    fn distinct_paths_stay_distinct() {
        let mut inv = SurfaceInventory::new();
        inv.observe(&u("http://ex.com/a"));
        inv.observe(&u("http://ex.com/b"));
        inv.observe(&u("http://ex.com/item/1"));
        assert_eq!(inv.len(), 3);
    }

    #[test]
    fn uuid_and_hex_tokens_are_dynamic() {
        assert!(is_dynamic("550e8400-e29b-41d4-a716-446655440000"));
        assert!(is_dynamic("0a1b2c3d")); // 8 hex with a digit
        assert!(is_dynamic("42"));
        assert!(!is_dynamic("deadbeef")); // all-hex but no digit → a word, not an id
        assert!(!is_dynamic("products"));
        assert!(!is_dynamic("v2ish")); // not all-hex
    }

    #[test]
    fn root_and_default_port_normalize() {
        let mut inv = SurfaceInventory::new();
        inv.observe(&u("http://ex.com/"));
        inv.observe(&u("http://ex.com:80/")); // default port dropped by origin serialization
        assert_eq!(inv.len(), 1);
        let eps = inv.into_endpoints();
        assert_eq!(eps[0].template, "http://ex.com/");
    }
}
