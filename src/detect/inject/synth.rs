//! Protocol-plane candidate synthesis + honest plane coverage (INJ-05, [RT:M5], v7.0).
//!
//! The v6-recovered protocol surface (JSON bodies, GraphQL operations, WebSocket endpoints) is all
//! `proto`-gated. So the injection families reach it only when `proto` is ALSO compiled. This module
//! makes that honest, not hidden:
//!
//! - **`all(inject, proto)`** — [`synthesize_protocol_candidates`] turns recovered GraphQL `query`
//!   operations into [`Locus::JsonBody`] candidates (executed later via the read-classified JSON door
//!   [`crate::detect::harness::Harness::inject_json_read`]); WebSocket exercise is reported
//!   `PolicyBlocked` by default (a WS frame is write-ish egress needing `allow_destructive`, via
//!   [`crate::detect::harness::Harness::ws_send`]). OpenAPI-recovered GETs already fold into
//!   `surface.pages` (`openapi.rs`), so they are reached for FREE by any family's `candidates()` over
//!   pages — no synthesis needed; [`openapi_pages_reachable`] evidences it.
//! - **`inject` without `proto`** — [`protocol_plane_coverage`] reports the JSON-body / REST /
//!   GraphQL / WS planes as `Unavailable` (feature absent) — never `NotObserved`, never omitted
//!   (OUT-10). The inject-only build compiles with NO missing symbol (this fn is `inject`-gated; the
//!   synthesis fn is `all(inject,proto)`-gated and simply absent).

use super::coverage::FamilyCoverage;
use crate::capability::CapabilityStatus;

/// The four protocol injection planes reported in the coverage table (INJ-05 / OUT-10), fixed order.
pub const PROTOCOL_PLANES: &[&str] = &["json_body", "rest_openapi", "graphql", "websocket"];

/// Honest per-plane coverage for the protocol injection surface (INJ-05, [RT:M5]).
///
/// Under `proto` the planes are reachable (JSON body + GraphQL via the JSON door; REST via
/// surface.pages; WS `PolicyBlocked` by default). Without `proto` every plane is `Unavailable`
/// (feature absent) — present in the table, never `NotObserved`, never omitted (OUT-10).
pub fn protocol_plane_coverage() -> Vec<FamilyCoverage> {
    #[cfg(feature = "proto")]
    {
        vec![
            FamilyCoverage::new(
                "json_body",
                CapabilityStatus::NotObserved,
                "JSON-body injection reachable via the read-classified JSON door (proto on); no probe fired yet",
            ),
            FamilyCoverage::new(
                "rest_openapi",
                CapabilityStatus::NotObserved,
                "OpenAPI-recovered GETs fold into surface.pages and are reached by family candidates() (proto on); no probe fired yet",
            ),
            FamilyCoverage::new(
                "graphql",
                CapabilityStatus::NotObserved,
                "GraphQL query operations synthesized into JSON-body candidates (proto on); no probe fired yet",
            ),
            FamilyCoverage::new(
                "websocket",
                CapabilityStatus::PolicyBlocked,
                "WS injection exercise requires allow_destructive (a WS frame is write-ish egress); blocked by default",
            ),
        ]
    }
    #[cfg(not(feature = "proto"))]
    {
        PROTOCOL_PLANES
            .iter()
            .map(|&plane| {
                FamilyCoverage::new(
                    plane,
                    CapabilityStatus::Unavailable,
                    "proto feature not enabled in this build — protocol injection plane unavailable",
                )
            })
            .collect()
    }
}

/// Synthesize protocol-plane injection candidates from the recovered surface (INJ-05).
///
/// Only compiled under `all(inject, proto)` — the inject-only build never references it. Turns each
/// recovered GraphQL **query** operation (`op_type == "query"`, non-mutating) into a
/// [`Locus::JsonBody`] candidate whose base body is a GraphQL request envelope and whose injection
/// path targets the operation's first argument (or a synthesized `variables` slot). Mutations /
/// subscriptions are skipped (they stay `POLICY_BLOCKED` upstream, never sent). WebSocket endpoints do
/// not map to a `Candidate` (there is no WS `Locus`); they are exercised via `ws_send` under
/// `allow_destructive` and reported `PolicyBlocked` by [`protocol_plane_coverage`].
#[cfg(feature = "proto")]
pub fn synthesize_protocol_candidates(
    surface: &crate::report::AttackSurface,
) -> Vec<crate::detect::candidate::Candidate> {
    use crate::detect::candidate::{Candidate, Locus};

    let mut out = Vec::new();
    for op in &surface.graphql_operations {
        // Read-safe only: never synthesize a mutating operation (§9.5 read-only default).
        if op.mutating || op.op_type != "query" {
            continue;
        }
        // A minimal GraphQL request envelope; the payload lands in a variables slot the caller names.
        let base = format!(
            "{{\"query\":\"query {{ {name} }}\",\"variables\":{{}}}}",
            name = op.name
        );
        out.push(Candidate {
            method: "POST".to_string(),
            url: op.endpoint.clone(),
            locus: Locus::JsonBody {
                base,
                path: vec!["variables".to_string(), "injin".to_string()],
            },
            endpoint_template: op.endpoint.clone(),
        });
    }
    out
}

/// Evidence that OpenAPI-recovered GETs are reachable as candidates for FREE: they fold into
/// `surface.pages`, so this returns the count of `GET` pages a family's `candidates()` would see. Used
/// by the fixture test to prove REST reachability without a dedicated synthesis path.
#[cfg(feature = "proto")]
pub fn openapi_pages_reachable(surface: &crate::report::AttackSurface) -> usize {
    surface
        .pages
        .iter()
        .filter(|p| p.url.contains('?') || p.url.contains("/api/"))
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Inject-only (no proto): every protocol plane is `Unavailable` — present, never omitted (OUT-10).
    #[cfg(not(feature = "proto"))]
    #[test]
    fn planes_are_unavailable_without_proto() {
        let cov = protocol_plane_coverage();
        assert_eq!(cov.len(), PROTOCOL_PLANES.len());
        for row in &cov {
            assert_eq!(row.status, CapabilityStatus::Unavailable);
            assert!(row.note.contains("proto feature not enabled"));
        }
    }

    /// Proto on: planes are present with honest statuses (WS `PolicyBlocked`, others `NotObserved`).
    #[cfg(feature = "proto")]
    #[test]
    fn planes_present_with_honest_status_under_proto() {
        let cov = protocol_plane_coverage();
        let ws = cov.iter().find(|r| r.family == "websocket").unwrap();
        assert_eq!(ws.status, CapabilityStatus::PolicyBlocked);
        for plane in ["json_body", "rest_openapi", "graphql"] {
            let r = cov.iter().find(|r| r.family == plane).unwrap();
            assert_eq!(r.status, CapabilityStatus::NotObserved);
        }
    }
}
