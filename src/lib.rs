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
pub mod detect;

/// Resumable, durable frontier via redb (PERSIST-01..05). OFF by default — the entire module is
/// `persist`-feature-gated, so the default single-static-musl binary neither links redb nor
/// compiles any persistence code (byte-identical default build).
#[cfg(feature = "persist")]
pub mod persist;

#[cfg(feature = "jstier4_qjs")]
pub mod qjs;

#[cfg(feature = "jstier2")]
pub mod jsanalyze;
