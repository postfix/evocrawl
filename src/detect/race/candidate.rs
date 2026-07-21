//! Candidate-exclusion FP spine (RACE-05, constraint 5(a) — "predict collisions first").
//!
//! A race candidate is a **state-changing single-endpoint action** with something to race. The FIRST
//! FP defence (PRIOR-ART 8-mode table, mode a) is to EXCLUDE endpoints that cannot collide:
//! read-only / idempotent safe methods (GET / HEAD / OPTIONS — no state to change), append-only
//! endpoints (each request adds a fresh row; concurrency creates N rows, which is correct, not a
//! violation), and endpoints keyed on a distinct record per request (no shared resource to contend).
//!
//! Pure + net-free: the P81 `race-limit-overrun` detector calls [`is_race_candidate`] during
//! candidate extraction, so an idempotent GET never becomes a burst target.

/// The observable traits of an endpoint that decide whether it can host a race (RACE-05).
///
/// `append_only` / `distinct_record_keyed` are set from the recovered operation semantics (spec /
/// declared, never inferred from a live response — anti-inference, mirrors v11/v12). Absent
/// evidence, both default `false` (the endpoint is a candidate — the differential oracle then TESTS
/// for a real limit, per RACE-03: the enforced limit is what the oracle tests for, not a precondition).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointTraits {
    /// The HTTP method (any case).
    pub method: String,
    /// The endpoint only ever APPENDS (each call creates an independent record) — no shared state to
    /// race, so concurrent creates are expected, not a violation.
    pub append_only: bool,
    /// The endpoint is keyed on a distinct record per request (e.g. `POST /orders/{fresh-uuid}`) —
    /// no contended resource.
    pub distinct_record_keyed: bool,
}

impl EndpointTraits {
    /// A plain state-changing endpoint with no exclusion hint (the common candidate case).
    pub fn state_changing(method: impl Into<String>) -> Self {
        Self {
            method: method.into(),
            append_only: false,
            distinct_record_keyed: false,
        }
    }
}

/// Safe (read-only / idempotent-by-HTTP-semantics) methods that cannot host a state-race candidate.
const SAFE_METHODS: &[&str] = &["GET", "HEAD", "OPTIONS", "TRACE"];

/// Is this endpoint a race candidate (RACE-05 exclusion, constraint 5(a))?
///
/// `false` (no candidate) for: a safe/idempotent method (GET/HEAD/OPTIONS/TRACE), an append-only
/// endpoint, or a distinct-record-keyed endpoint. `true` for a plain state-changing action
/// (POST/PUT/PATCH/DELETE against a shared resource) — the burst oracle then tests whether a limit
/// is actually over-run.
pub fn is_race_candidate(t: &EndpointTraits) -> bool {
    let method = t.method.trim().to_uppercase();
    if SAFE_METHODS.contains(&method.as_str()) {
        return false;
    }
    if t.append_only || t.distinct_record_keyed {
        return false;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idempotent_get_yields_no_candidate() {
        // RACE-05 headline: an idempotent GET is excluded — no state to race.
        assert!(!is_race_candidate(&EndpointTraits::state_changing("GET")));
        assert!(!is_race_candidate(&EndpointTraits::state_changing("head")));
        assert!(!is_race_candidate(&EndpointTraits::state_changing("OPTIONS")));
    }

    #[test]
    fn state_changing_post_is_a_candidate() {
        assert!(is_race_candidate(&EndpointTraits::state_changing("POST")));
        assert!(is_race_candidate(&EndpointTraits::state_changing("delete")));
        assert!(is_race_candidate(&EndpointTraits::state_changing("PATCH")));
    }

    #[test]
    fn append_only_excluded_even_if_post() {
        let t = EndpointTraits {
            method: "POST".to_string(),
            append_only: true,
            distinct_record_keyed: false,
        };
        assert!(!is_race_candidate(&t));
    }

    #[test]
    fn distinct_record_keyed_excluded_even_if_post() {
        let t = EndpointTraits {
            method: "POST".to_string(),
            append_only: false,
            distinct_record_keyed: true,
        };
        assert!(!is_race_candidate(&t));
    }
}
