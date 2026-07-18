//! v9.0 auth & session-integrity vulnerability families — shared substrate (AUTHVULN-01..03, BUILD-17).
//!
//! Everything here is `authvuln`-gated (the parent `pub mod authvuln` in `detect/mod.rs` is
//! `#[cfg(feature="authvuln")]`), so the default single-static-musl binary neither compiles nor links any
//! of it. P53 lands ONLY the shared foundation — no family oracle detection logic:
//!
//! - [`budget`]   — the per-family reserved-partition budget model (mirrors `inject::budget`).
//! - [`coverage`] — re-exports the shipped [`FamilyCoverage`] row + the canonical AUTHVULN-03 honest
//!   status mapping ([RT:M5]).
//! - [`reserved`] — the six reserved family detectors, `--scan`-selectable; family phases P54-P58 replace
//!   each with a real oracle.
//!
//! Because `authvuln` PULLS `proto` + `inject`, `Locus::JsonBody`/`inject_json` (proto) and `Locus::Header`
//! (inject) are already active — no exhaustive-match widening ([RT:locus]). The six oracles live INSIDE the
//! `detect::` send-monopoly scope, so the shipped recursive `review03` source-scan covers `authvuln/**` by
//! construction ([RT:sec-verified]); the [`_authvuln_bypass_direct_send`] control below proves it empirically.

pub mod budget;
pub mod coverage;
/// v9.0 CORS misconfiguration oracle (CORS-01, P54).
pub mod cors;
/// v9.0 CSRF oracle (CSRF-01, P54).
pub mod csrf;
/// v9.0 session-fixation oracle (SESSFIX-01, P55).
pub mod session_fixation;
/// v9.0 OAuth2-flow abuse oracle (OAUTH-01/02, P56).
pub mod oauth;
/// v9.0 JWT abuse oracle (JWT-01/02, P57).
pub mod jwt;
/// v9.0 mass-assignment oracle (MASSASGN-01, P58).
pub mod mass_assignment;
pub mod reserved;

pub use coverage::FamilyCoverage;
pub use cors::CorsDetector;
pub use csrf::CsrfDetector;
pub use jwt::JwtDetector;
pub use mass_assignment::MassAssignmentDetector;
pub use oauth::OAuthDetector;
pub use reserved::{reserved_detectors, ReservedAuthvulnDetector};
pub use session_fixation::SessionFixationDetector;

// ── Negative control (test-bypass feature only) ────────────────────────────────

/// NEGATIVE CONTROL ([RT:sec-verified], SEC-10 grandchild proof) — exists only to prove the shipped
/// `review03` send-monopoly source-scan (which recurses `src/detect/**` via `collect_rs_files`) catches a
/// rogue direct-send inside a `detect::` GRANDCHILD directory (`src/detect/authvuln/`), not just a
/// top-level detect file.
///
/// Compiled only under `--features authvuln,test-bypass` (never in production/regular test builds). The
/// attribute line is EXACTLY `#[cfg(feature = "test-bypass")]` so the source-scanner recognizes it as a
/// control (not a real violation) on the default `cargo test`.
#[cfg(feature = "test-bypass")]
pub async fn _authvuln_bypass_direct_send(url: &str) -> anyhow::Result<()> {
    let _client = reqwest::Client::new();
    let _ = url;
    Ok(())
}
