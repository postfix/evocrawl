//! Typed error surface for EvoCrawl.
//!
//! `EvoError` is the precise, matchable error type; `Result` defaults its error to
//! `anyhow::Error` so ordinary call sites stay short while precise sites can name `EvoError`.

use thiserror::Error;

/// Precise, matchable errors produced by the crawler foundation.
#[derive(Debug, Error)]
pub enum EvoError {
    /// Configuration could not be loaded or was invalid.
    #[error("configuration error: {0}")]
    Config(String),

    /// A URL failed to parse.
    #[error("invalid URL {url:?}: {source}")]
    Url {
        /// The offending URL text.
        url: String,
        /// Underlying parse error.
        #[source]
        source: url::ParseError,
    },

    /// TLS/crypto provider setup failed.
    #[error("TLS setup error: {0}")]
    Tls(String),

    /// An HTTP request failed.
    #[error("HTTP request failed: {0}")]
    Http(#[from] reqwest::Error),
}

/// Crate-wide result alias. The error type defaults to [`anyhow::Error`] for short call
/// sites, but any function may name a precise error (e.g. `Result<T, EvoError>`).
pub type Result<T, E = anyhow::Error> = std::result::Result<T, E>;
