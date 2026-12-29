//! EvoCrawl foundation library.
//!
//! Phase 1 exposes the scaffold (CLI, layered config, typed errors), a single rustls HTTPS
//! fetch, and — behind the `jstier4_qjs` feature — the QuickJS-bounding risk spike. Later
//! phases build the crawl engine, extraction, auth, and the analysis ladder on this surface.

pub mod auth;
pub mod cli;
pub mod config;
pub mod crawl;
pub mod destructive;
pub mod error;
pub mod evo;

/// The dep-free JSON-over-stdio wire protocol shared with the opt-in Tier-5 `evocrawl-sidecar`
/// (P19). Re-exported so callers + tests can name the wire types (e.g. `WirePolicy`) without a
/// separate dependency. Pure serde — carries NO browser code.
pub use evocrawl_sidecar_proto as sidecar_proto;
pub mod detect;
pub mod extract;
pub mod fetch;
pub mod frontier;
pub mod handlers;
pub mod ladder;
pub mod login;
pub mod normalize;
pub mod oauth;
pub mod ratelimit;
pub mod report;
pub mod revision;
pub mod robots;
pub mod scope;
pub mod session;
pub mod state;
pub mod surface;

/// Resumable, durable frontier via redb (PERSIST-01..05). OFF by default — the entire module is
/// `persist`-feature-gated, so the default single-static-musl binary neither links redb nor
/// compiles any persistence code (byte-identical default build).
#[cfg(feature = "persist")]
pub mod persist;

/// Protocol adapters (§9.2 uniform `ProtocolAdapter` contract) + the §9.3 honest capability
/// registry (v6.0). Gated behind the internal umbrella `proto` feature (enabled iff any `proto-*`
/// adapter feature is; all OFF by default) — so the default single-static-musl binary compiles/links
/// none of it: the default graph + codegen are byte-unchanged (RT:B2). Individual adapters gate on
/// their own feature inside the tree.
#[cfg(feature = "proto")]
pub mod protocol;

/// §9.3 honest capability registry (`CapabilityStatus` 7-status lattice + `AdapterCapability`),
/// relocated here from `protocol::capability` (v7.0, INJ-03/[RT:M2]) so it compiles under EITHER the
/// v6 `proto` adapters OR the v7 `inject` oracle suite. Gated `any(proto, inject)` — absent from the
/// default single-static-musl build (byte-unchanged). `protocol` re-exports it unchanged. The passive
/// secret scan (`secretscan`) also uses it for its coverage table.
#[cfg(any(feature = "proto", feature = "inject", feature = "secretscan"))]
pub mod capability;

/// v8.0 OAST (out-of-band application security testing) foundation: the object-safe `Collaborator`
/// trait + `MockCollaborator`, the deferred plant→harvest→correlate infra (`PendingRegistry` +
/// `drain_and_correlate`), and the injectable `Clock`/RTT seam. Gated behind the OFF-by-default
/// `oast` umbrella feature (= `inject`) — absent from the default single-static-musl build
/// (byte-unchanged). Crypto (interactsh client) lands under `oast-interactsh`, the listener under
/// `oast-listener` (both P48). The collaborator's OWN outbound is the ONE audited send-monopoly
/// carve-out, confined to this module (`src/oast/interactsh.rs`, P48) and gated by a dedicated
/// `src/oast/` source-scan.
#[cfg(feature = "oast")]
pub mod oast;

/// v18.0 Leg-1 native-h2 gRPC reflection transport (proto-h2-reflect, P104/P105). The tonic-free raw
/// `h2` reflection client — a walled SECOND physical egress socket, disclosed (not hidden), living
/// OUTSIDE `src/detect/**` so the `no_smuggle` ban on raw h2 framing in detect:: never touches it.
/// Reached ONLY through the gated `Harness::inject_h2_reflect` read door (finalized P105); the
/// caller-scope scan + the `src/transport/**` send-monopoly coverage extension machine-enforce it.
/// Gated `proto-h2-reflect` (OFF by default) ⇒ the default single-static-musl binary neither compiles
/// nor links any of it (nm cfg-coverage gate proves it). Reserved skeleton at P101 (no behavior yet).
#[cfg(feature = "proto-h2-reflect")]
pub mod transport;

#[cfg(feature = "jstier4_qjs")]
pub mod qjs;

#[cfg(feature = "jstier2")]
pub mod jsanalyze;

#[cfg(feature = "secretscan")]
pub mod secretscan;
