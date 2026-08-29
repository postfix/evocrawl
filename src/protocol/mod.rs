//! Uniform protocol-adapter contract (§9.2, ADAPTER-01) + the §9.3 honest capability registry.
//!
//! **Feature-gated in full**: the entire `protocol` module tree is declared in `lib.rs` behind
//! `#[cfg(any(feature = "proto-graphql", feature = "proto-openapi", feature = "proto-ws"))]`, so the
//! default single-static-musl binary neither compiles nor links any of it (RT:B2 — byte-unchanged
//! default). Per-adapter submodules are additionally gated on their own feature.
//!
//! ## Send monopoly (§9.2 "no adapter may bypass the universal execution service")
//!
//! No file under `src/protocol/**` may reach an HTTP/WS client directly. Recovery, parsing, and
//! synthesis are pure (no I/O); the ONE place an adapter's [`ProtocolAdapter::execute`] may cause a
//! byte to leave the process is by calling the sanctioned sender in
//! [`crate::detect::harness::Harness`] (the JSON door lands in P34, the WS door in P37). This is
//! enforced at build time by the `src/protocol/**` source-scan in `tests/sec_regression.rs`, whose
//! `test-bypass` negative control fires on a direct `reqwest` use placed in an adapter module.
//!
//! ## §9.2 method vocabulary
//!
//! [`ProtocolAdapter`] declares `capability_id` + the 8 §9.2 methods. The recovery/transform methods
//! (`discover`/`import`/`normalize`/`synthesize`/`mutate`/`correlate`) are synchronous and pure; only
//! `execute` performs I/O (through the harness). Every method except `capability_id` and
//! `report_capability` has a **default implementation returning empty** (the established
//! [`crate::detect::Detector::coverage`] convention), so a stub adapter implements only its identity
//! and its honest capability report. Real adapters (P35/36/37) override what they implement.

use std::pin::Pin;

use serde::{Deserialize, Serialize};
use crate::detect::harness::Harness;
use crate::report::AttackSurface;

// §9.3 capability registry relocated to `crate::capability` (v7.0, INJ-03/[RT:M2]). Re-export the
// module so `protocol::capability` and the adapters' `super::capability::…` paths keep resolving.
pub use crate::capability;

#[cfg(feature = "proto-graphql")]
pub mod graphql;
#[cfg(feature = "proto-openapi")]
pub mod openapi;
#[cfg(feature = "proto-ws")]
pub mod ws;
#[cfg(feature = "proto-soap")]
pub mod soap;
#[cfg(feature = "proto-grpcweb")]
pub mod grpcweb;
#[cfg(feature = "proto-grpcweb-reflect")]
pub mod grpcweb_reflect;
/// v18.0 Leg-2 local descriptor-import shim (proto-grpcweb-import, P102) — reserved skeleton at P101
/// (no behavior yet). Read-from-disk FileDescriptorSet import reusing the shipped reflect decode
/// path; no network egress, zero new crate. Gated `proto-grpcweb-import` ⇒ absent from the default
/// binary (nm cfg-coverage gate).
#[cfg(feature = "proto-grpcweb-import")]
pub mod grpcweb_import;
#[cfg(feature = "proto-asyncapi")]
pub mod asyncapi;

pub use capability::{AdapterCapability, CapabilityStatus};

/// The complete §9.3 capability table for the six known protocol adapters (ADAPTER-02/03, OUT-09/13).
///
/// Honest + feature-complete: a compiled adapter contributes its real [`ProtocolAdapter::report_capability`];
/// a feature-disabled adapter (this `proto` build with that adapter's own feature OFF) contributes a
/// single [`CapabilityStatus::Unavailable`] row — present in the table, never silently omitted (§9.3:
/// absence is a status, not a gap). Deterministic order: openapi, graphql, websocket, soap, grpcweb,
/// asyncapi (the v6 three keep their golden order; v10 appends soap→grpcweb→asyncapi — ADAPTER-03).
#[allow(clippy::vec_init_then_push)]
pub fn adapter_capability_table() -> Vec<AdapterCapability> {
    #[allow(unused_mut)]
    let mut caps: Vec<AdapterCapability> = Vec::new();

    #[cfg(feature = "proto-openapi")]
    caps.extend(openapi::OpenApiAdapter::new().report_capability());
    #[cfg(not(feature = "proto-openapi"))]
    caps.push(AdapterCapability::new(
        "openapi",
        "adapter",
        CapabilityStatus::Unavailable,
        "proto-openapi feature not enabled in this build",
    ));

    #[cfg(feature = "proto-graphql")]
    caps.extend(graphql::GraphQlAdapter::new().report_capability());
    #[cfg(not(feature = "proto-graphql"))]
    caps.push(AdapterCapability::new(
        "graphql",
        "adapter",
        CapabilityStatus::Unavailable,
        "proto-graphql feature not enabled in this build",
    ));

    #[cfg(feature = "proto-ws")]
    caps.extend(ws::WsAdapter::new().report_capability());
    #[cfg(not(feature = "proto-ws"))]
    caps.push(AdapterCapability::new(
        "websocket",
        "adapter",
        CapabilityStatus::Unavailable,
        "proto-ws feature not enabled in this build",
    ));

    #[cfg(feature = "proto-soap")]
    caps.extend(soap::SoapAdapter::new().report_capability());
    #[cfg(not(feature = "proto-soap"))]
    caps.push(AdapterCapability::new(
        "soap",
        "adapter",
        CapabilityStatus::Unavailable,
        "proto-soap feature not enabled in this build",
    ));

    #[cfg(feature = "proto-grpcweb")]
    caps.extend(grpcweb::GrpcWebAdapter::new().report_capability());
    #[cfg(not(feature = "proto-grpcweb"))]
    caps.push(AdapterCapability::new(
        "grpcweb",
        "adapter",
        CapabilityStatus::Unavailable,
        "proto-grpcweb feature not enabled in this build",
    ));

    #[cfg(feature = "proto-asyncapi")]
    caps.extend(asyncapi::AsyncApiAdapter::new().report_capability());
    #[cfg(not(feature = "proto-asyncapi"))]
    caps.push(AdapterCapability::new(
        "asyncapi",
        "adapter",
        CapabilityStatus::Unavailable,
        "proto-asyncapi feature not enabled in this build",
    ));

    caps
}

/// Policy governing a discovery/recovery pass (§9.2 `discover(input, policy)`).
///
/// Minimal + owned-data by design (guardrail 4 — grow only when a finding earns it). `allow_active_probe`
/// gates any controlled discriminator probe (§9.1); `enum_budget` bounds bounded enumeration so a
/// recovery pass can never decrement the shared detect budget (mirrors `EnumBudget`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiscoveryPolicy {
    /// Whether a controlled active discriminator probe is permitted (else recovery is passive-only).
    pub allow_active_probe: bool,
    /// Reserved enumeration budget (0 = none/unbounded-forbidden); never draws from the detect budget.
    pub enum_budget: usize,
}

/// Discovery sourcing provenance — the v13 anti-inference type guard (DISCOVER-06, RT-07).
///
/// Closed enum with **NO `TraceInferred` variant** — the discovery tree's analog of v12's
/// [`crate::surface::FlowSource`] (which also has no `TraceInferred` variant). A black-box
/// crawler cannot gather normal-behavior traces, so a trace-inferred state machine can never
/// become a probe target — the type system forbids it. Operation/schema/dependency inference
/// IS allowed (it is the milestone's point); learning a state machine and probing it is NOT.
///
/// Carried as a typed field alongside [`RecoveredOperation::evidence`] (which stays a
/// free-form bag). A probe target whose provenance would be `TraceInferred` is rejected at
/// the boundary — there is no variant to construct.
#[cfg(feature = "discover")]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum DiscoveryProvenance {
    /// User-declared (future `--discover-spec` flag).
    Declared,
    /// Recovered from a machine-readable spec (OpenAPI / GraphQL introspection).
    SpecDerived,
    /// Inferred from observed traffic (DISCOVER-01 `normalize` output). The default sourcing
    /// for a recovered op — the safest non-declared provenance.
    #[default]
    Observed,
    /// Inferred by correlation / heuristics, not directly observed (DISCOVER-02 `correlate`).
    Inferred,
    /// Confirmed by a controlled discriminator probe (DISCOVER-03 `discover` active-probe).
    Probed,
    /// v19.0 UNDOC-01 (✎RT-M3): a GA-minted UNDOCUMENTED candidate — a GUESS, not observed/probed/
    /// spec-derived. The SOURCING tag distinguishing guessed surface from spec/observed surface so a
    /// confirmed-and-folded guessed op cannot silently collide with a spec op under
    /// `fold_ops_into_surface`'s `(method,path)` dedup (UNDOC-05). The companion free-form evidence
    /// string is `crate::evo::GUESSED_EVIDENCE_TAG`. NOT a new evidence/lattice variant.
    Guessed,
    // NO `TraceInferred` variant — anti-inference hard rule (RT-07).
}

/// The EVIDENCE-STATUS axis (DISCOVER-06) — HOW STRONG the evidence is for a recovered fact.
///
/// Orthogonal to SOURCING (`DiscoveryProvenance`, WHERE the fact came from). These two axes
/// are the honesty matrix; do NOT conflate them. `Confirmed` requires the ≥2-of-3
/// discriminator-probe witness (DISCOVER-03); anything weaker is honestly labeled.
///
/// Closed enum with **NO `TraceInferred` variant** (anti-inference guard, RT-07 — mirrors
/// `DiscoveryProvenance`). `#[default] Unconfirmed` so every default/`..Default::default()`
/// construction site is a ghost-op until a probe confirms it (single-observation never
/// confirms). Carried as a typed field alongside `provenance` + `evidence` (the free-form bag).
#[cfg(feature = "discover")]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum DiscoveryEvidence {
    /// ≥2-of-3 discriminator-probe echo of the run-scoped token (DISCOVER-03) — the witness.
    Confirmed,
    /// Probed but <2-of-3 echoes (partial evidence; NOT a confirmation).
    Probed,
    /// Schema/edge inferred from observation (P75 normalize/correlate output).
    Inferred,
    /// Ghost-op / single-observation / probe-failed / passive-only (no probe issued). The
    /// default — absence is a status, never silently dropped (§9.3).
    #[default]
    Unconfirmed,
    /// Non-idempotent/mutating/budget-exhausted ⇒ never probed (DISCOVER-07 / SEC-15). The
    /// destructive-gate for the repeated-trial discriminator.
    PolicyBlocked,
    /// No discovery source exists for this op/capability (§9.3 absence-is-a-status).
    Unavailable,
    // NO `TraceInferred` variant — anti-inference hard rule (RT-07).
}

/// A recovered protocol operation fact (`discover`/`import`/`normalize` output).
///
/// Owned `String` only (RT:B1) so any `AttackSurface` field carrying these keeps `derive(Eq)`.
/// `Default` derives unconditionally (all fields are `Default`; the cfg-gated `provenance` field
/// defaults to `DiscoveryProvenance::Observed` under `discover`) so adapter construction sites
/// can use `..Default::default()` without enumerating every field.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveredOperation {
    /// Producing adapter's `capability_id`.
    pub adapter: String,
    /// Stable operation id (e.g. `"GET /users/{id}"`, `"query users"`, `"ws:/live"`).
    pub id: String,
    /// HTTP method, GraphQL operation type, or WS direction.
    pub method: String,
    /// Endpoint: absolute URL / GraphQL endpoint / WS URL.
    pub endpoint: String,
    /// Evidence-fusion provenance tags (§9.1): e.g. `"openapi-spec"`, `"observed"`, `"js-callsite"`.
    pub evidence: Vec<String>,
    /// Confirmed-reachable only after a controlled discriminator probe (§9.1) — never from a spec
    /// alone. `false` = recovered-but-unconfirmed (competing/stale evidence retained).
    pub reachable: bool,
    /// Typed sourcing provenance (DISCOVER-06, RT-07). `#[serde(default)]` so a `discover`-written
    /// record is tolerable by a `proto`-only reader (RT-03 cross-feature compat). The field is
    /// absent under `default` (no `discover` feature) — byte-unchanged.
    #[cfg(feature = "discover")]
    #[serde(default)]
    pub provenance: DiscoveryProvenance,
    /// The inferred parameter schema (DISCOVER-01, P75) as a JSON `InferredSchema` string.
    /// `#[serde(default, skip_serializing_if = "Option::is_none")]` so a default (no-schema)
    /// operation serializes byte-neutrally (RT-03) and a `proto`-only reader tolerates the field.
    /// `None` ⇒ schema-blind (the P74 behavior). Absent under `default` — byte-unchanged.
    #[cfg(feature = "discover")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inferred_schema: Option<String>,
    /// The typed EVIDENCE-STATUS axis (DISCOVER-06, P76) — orthogonal to `provenance`
    /// (SOURCING). `Confirmed` requires the ≥2-of-3 discriminator-probe witness (DISCOVER-03).
    /// `#[serde(default)]` so a `discover`-written record is tolerable by a `proto`-only reader
    /// (RT-03 cross-feature compat); default `Unconfirmed` serializes as a present field (the
    /// status IS the signal — absence is `Unavailable`, never a missing field). Absent under
    /// `default` (no `discover` feature) — byte-unchanged.
    #[cfg(feature = "discover")]
    #[serde(default)]
    pub evidence_status: DiscoveryEvidence,
}

/// A synthesized, executable protocol message (`synthesize`/`mutate` output; `execute` input).
///
/// The concrete send is performed by the harness; this is the adapter-level intent it hands over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutableMessage {
    /// Producing adapter's `capability_id`.
    pub adapter: String,
    /// Target endpoint (absolute URL / WS URL).
    pub endpoint: String,
    /// HTTP method or WS direction.
    pub method: String,
    /// Canonical request body (JSON string / GraphQL document / WS frame), owned (RT:B1).
    pub body: Option<String>,
}

/// One execution observation (`execute` output).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolObservation {
    /// Endpoint the observation came from.
    pub endpoint: String,
    /// HTTP/WS status (0 when not applicable / send was gate-denied).
    pub status: u16,
    /// Observed response/message body (capped upstream by the harness).
    pub body: String,
}

/// A correlated producer-consumer / invocation-effect link (`correlate` output, §9.4 DEPS-01).
///
/// `Default` added in v13.0 (RT-03 hygiene — so `Vec<EffectLink>::default()` and
/// `#[serde(default)]` on containers compose cleanly; `EffectLink::default()` itself is
/// empty-string fields). `Serialize`/`Deserialize` added so the v13.0 `SequenceOutcome` can
/// carry `Vec<EffectLink>` as a serde field (the proto module is already `proto`-gated, so
/// this derive change does not touch the default build).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectLink {
    /// Operation id that produces an identifier/effect.
    pub producer: String,
    /// Operation id that consumes it.
    pub consumer: String,
    /// The correlated identifier name/token.
    pub identifier: String,
}

/// The uniform §9.2 protocol-adapter contract (ADAPTER-01).
///
/// Every adapter (GraphQL/REST-OpenAPI/WebSocket) implements this one seam. All sends caused by
/// [`ProtocolAdapter::execute`] MUST flow through [`Harness`] — no adapter reaches a client directly.
pub trait ProtocolAdapter: Send + Sync {
    /// Stable adapter identity used in the capability table + operation provenance.
    fn capability_id(&self) -> &str;

    /// §9.3 honest capability report — the adapter's status across the 7-status lattice.
    ///
    /// A feature-disabled/dependency-missing adapter reports [`CapabilityStatus::Unavailable`];
    /// a capability with no evidence reports [`CapabilityStatus::NotObserved`] — never omitted, never
    /// `NOT_PRESENT`.
    fn report_capability(&self) -> Vec<AdapterCapability>;

    /// §9.2 `discover(input, policy) -> candidates`: recover operations from the observed surface.
    fn discover(
        &self,
        _surface: &AttackSurface,
        _policy: &DiscoveryPolicy,
    ) -> Vec<RecoveredOperation> {
        Vec::new()
    }

    /// §9.2 `import(description) -> candidates`: recover operations from a description document
    /// (OpenAPI spec / GraphQL introspection document), passed as an owned string.
    fn import(&self, _description: &str) -> Vec<RecoveredOperation> {
        Vec::new()
    }

    /// §9.2 `normalize(observation) -> operation/message facts`: fold an observed message/response
    /// into operation facts.
    fn normalize(&self, _observation: &ProtocolObservation) -> Vec<RecoveredOperation> {
        Vec::new()
    }

    /// §9.2 `synthesize(operation, bindings) -> executable message`: build a concrete message from a
    /// recovered operation and id/field bindings.
    fn synthesize(
        &self,
        _operation: &RecoveredOperation,
        _bindings: &[(String, String)],
    ) -> Option<ExecutableMessage> {
        None
    }

    /// §9.2 `execute(message, envelope) -> observations`: the ONLY I/O method. Real adapters send by
    /// calling the sanctioned [`Harness`] doors (`inject_json` P34 / WS send P37) — never a direct
    /// client. Default returns no observations (stub).
    fn execute<'a>(
        &'a self,
        _message: &'a ExecutableMessage,
        _harness: &'a Harness,
    ) -> Pin<Box<dyn Future<Output = Vec<ProtocolObservation>> + Send + 'a>> {
        Box::pin(async { Vec::new() })
    }

    /// §9.2 discovery execute (DISCOVER-03 / RT-13 / locked-constraint #7) — like
    /// [`ProtocolAdapter::execute`] but gate 4 spends from the supplied RESERVED
    /// [`EnumBudget`](crate::detect::harness::EnumBudget) partition instead of the shared detect
    /// budget, so the K=3 repeated discriminator probes can NEVER starve XSS/IDOR/BOLA detection.
    /// The discovery active-probe path ([`probe_with_token`](crate::evo::probe_with_token)) calls
    /// THIS method (not `execute`), passing the reserved [`DiscoveryBudget`](crate::evo::
    /// DiscoveryBudget) partition. Same sanctioned send doors as `execute` (extend-never-bypass;
    /// NO new send-class / NO new Harness door) — the ONLY difference is gate 4's budget source.
    ///
    /// **Default:** delegates to [`ProtocolAdapter::execute`] — for adapters without a metered
    /// override (e.g. ws, which is `PolicyBlocked` upstream and never reaches the discovery probe
    /// path; stub adapters in tests). NB: the default does NOT charge the reserved partition;
    /// adapters that CAN probe (openapi GET via [`Harness::replay_as_metered`], graphql query via
    /// [`Harness::inject_json_read_metered`]) override this to route through the metered door.
    #[cfg(feature = "discover")]
    fn execute_for_discovery<'a>(
        &'a self,
        message: &'a ExecutableMessage,
        harness: &'a Harness,
        _budget: &'a crate::detect::harness::EnumBudget,
    ) -> Pin<Box<dyn Future<Output = Vec<ProtocolObservation>> + Send + 'a>> {
        self.execute(message, harness)
    }

    /// §9.2 `mutate(seed, campaign) -> candidate messages`: derive candidate messages from a seed
    /// (read-only variants by default; mutating variants stay behind the destructive gate).
    fn mutate(&self, _seed: &ExecutableMessage) -> Vec<ExecutableMessage> {
        Vec::new()
    }

    /// §9.2 `correlate(observations) -> invocation/effect links`: derive producer-consumer edges
    /// (DEPS-01) from a batch of observations.
    fn correlate(&self, _observations: &[ProtocolObservation]) -> Vec<EffectLink> {
        Vec::new()
    }
}
