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
pub mod robots;
pub mod scope;
pub mod session;
pub mod surface;
pub mod detect;

#[cfg(feature = "jstier4_qjs")]
pub mod qjs;

#[cfg(feature = "jstier2")]
pub mod jsanalyze;
