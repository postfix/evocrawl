//! §9.3 honest capability registry (ADAPTER-02) — the shared honesty vocabulary for protocol
//! adapters (v6.0) AND the v7.0 injection oracle suite (INJ-03).
//!
//! **Relocated (v7.0, INJ-03/[RT:M2]):** this module lived at `src/protocol/capability.rs` (wholly
//! `proto`-gated). It is now `src/capability.rs`, gated `#[cfg(any(feature="proto",feature="inject",feature="secretscan"))]`,
//! so the §9.3 `CapabilityStatus` 7-status lattice compiles in an `inject`-only build and the seven
//! injection families can reuse it verbatim as their honest per-family status. `protocol` re-exports
//! it unchanged (`pub use crate::capability;`), so `protocol::{CapabilityStatus,AdapterCapability}`
//! and the adapters' `super::capability::…` paths keep resolving. The wire encoding is byte-identical
//! to the pre-move module (a golden-output test enforces it).
//!
//! A **new** 7-status lattice — deliberately NOT the v5 5-variant
//! [`crate::detect::relation::CoverageStatus`], which encodes the §13.3 relational-authz coverage
//! vocabulary. This one encodes the §9.3 *adapter* capability vocabulary. What is reused is the v5
//! **rendering pattern**: a manual `Serialize`/`Deserialize` with stable snake_case wire labels
//! (mirroring [`crate::detect::relation::RelationCoverage`]) so the P38 output layer renders the
//! capability table across JSON/NDJSON/SARIF exactly as it renders the coverage table.
//!
//! ## Honesty contract (§9.3, hard)
//!
//! There is deliberately **no `NotPresent` variant**. Absence-of-evidence is [`CapabilityStatus::NotObserved`]
//! — a first-class *status that appears in the table*, never a silent omission and never conflated
//! with "the capability does not exist". A feature-disabled adapter reports
//! [`CapabilityStatus::Unavailable`] (present in the table), never omitted.

/// The seven §9.3 capability statuses, most-capable to least-informative.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapabilityStatus {
    /// Discovery, execution, mutation, and oracle path implemented.
    Supported,
    /// Operations can be identified but not fully exercised.
    DiscoveryOnly,
    /// Limited message types or features (e.g. GraphQL introspection disabled → fallback ladder).
    Degraded,
    /// Implementation exists but current policy disables it (e.g. mutating op without
    /// `allow_destructive`).
    PolicyBlocked,
    /// Adapter absent or a required dependency/feature is missing.
    Unavailable,
    /// No evidence the capability applies. **Never** `NOT_PRESENT` — the capability may exist on the
    /// target; nothing has been observed for it.
    NotObserved,
    /// Budget or reachability prevented assessment.
    Unassessed,
}

impl CapabilityStatus {
    /// Stable snake_case wire label for output (§9.3 / OUT-09). Matches the v5 coverage-table casing
    /// convention so a consumer sees `not_observed`, `discovery_only`, etc.
    pub fn as_str(&self) -> &'static str {
        match self {
            CapabilityStatus::Supported => "supported",
            CapabilityStatus::DiscoveryOnly => "discovery_only",
            CapabilityStatus::Degraded => "degraded",
            CapabilityStatus::PolicyBlocked => "policy_blocked",
            CapabilityStatus::Unavailable => "unavailable",
            CapabilityStatus::NotObserved => "not_observed",
            CapabilityStatus::Unassessed => "unassessed",
        }
    }

    /// Parse a wire label back to a [`CapabilityStatus`] (output round-trip, OUT-09).
    pub fn from_wire(s: &str) -> Option<CapabilityStatus> {
        Some(match s {
            "supported" => CapabilityStatus::Supported,
            "discovery_only" => CapabilityStatus::DiscoveryOnly,
            "degraded" => CapabilityStatus::Degraded,
            "policy_blocked" => CapabilityStatus::PolicyBlocked,
            "unavailable" => CapabilityStatus::Unavailable,
            "not_observed" => CapabilityStatus::NotObserved,
            "unassessed" => CapabilityStatus::Unassessed,
            _ => return None,
        })
    }
}

/// One row in an adapter's §9.3 capability report: which adapter, which capability, its honest
/// status, and a human-readable note.
///
/// All fields are owned `String` (RT:B1) — no `serde_json::Value` — so any `AttackSurface`/report
/// struct that later carries these keeps its `derive(Eq)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterCapability {
    /// The producing adapter's `capability_id` (e.g. `"graphql"`, `"openapi"`, `"websocket"`).
    pub adapter: String,
    /// The capability being reported (e.g. `"discover"`, `"introspection"`, `"execute"`).
    pub capability: String,
    /// The honest §9.3 status.
    pub status: CapabilityStatus,
    /// Human-readable note (why this status; never presents `not_observed` as "clean"/"not present").
    pub note: String,
}

impl AdapterCapability {
    /// Construct a capability row.
    pub fn new(
        adapter: impl Into<String>,
        capability: impl Into<String>,
        status: CapabilityStatus,
        note: impl Into<String>,
    ) -> Self {
        Self {
            adapter: adapter.into(),
            capability: capability.into(),
            status,
            note: note.into(),
        }
    }
}

// §9.3 / OUT-09: `AdapterCapability` serializes with stable snake_case labels for every output
// format (JSON/NDJSON/SARIF), MANUALLY — mirroring `RelationCoverage` — so the capability status
// enum's wire encoding is owned by this module and never leaks a Rust variant name.
impl serde::Serialize for AdapterCapability {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = s.serialize_struct("AdapterCapability", 4)?;
        st.serialize_field("adapter", &self.adapter)?;
        st.serialize_field("capability", &self.capability)?;
        st.serialize_field("status", self.status.as_str())?;
        st.serialize_field("note", &self.note)?;
        st.end()
    }
}

impl<'de> serde::Deserialize<'de> for AdapterCapability {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(serde::Deserialize)]
        struct Wire {
            adapter: String,
            capability: String,
            status: String,
            note: String,
        }
        let w = Wire::deserialize(d)?;
        Ok(AdapterCapability {
            adapter: w.adapter,
            capability: w.capability,
            status: CapabilityStatus::from_wire(&w.status).ok_or_else(|| {
                serde::de::Error::custom(format!("unknown capability status: {}", w.status))
            })?,
            note: w.note,
        })
    }
}

// ── Canonical honest-status decision (v9 AUTHVULN-03 + v11 bizlogic, the ONE shared impl) ──────

/// The canonical honest-status decision — the ONE shared implementation reused by every v9 authvuln
/// family AND every v11 bizlogic family (ADD + DELEGATE per [FORK:honest-status-shared] /
/// [RT:honest-status-not-in-capability]; `authvuln::coverage::honest_status` delegates here so there
/// is exactly one impl and bizlogic does NOT pull `authvuln`).
///
/// Precedence, most-informative gate first (test-enforced):
/// - `precondition_absent` (no configured auth flow / baseline token / CORS-reflecting surface; OR —
///   for bizlogic — no sourced invariants: neither a user declaration nor a recoverable spec) ⇒
///   [`CapabilityStatus::Unavailable`].
/// - `destructive_gated_off` (a confirm that would mutate state, blocked by the method+destructive
///   gate) ⇒ [`CapabilityStatus::PolicyBlocked`].
/// - `observational` (partial / config-only signal) ⇒ [`CapabilityStatus::Degraded`].
/// - `fired_hit` (a probe fired and the oracle confirmed) ⇒ [`CapabilityStatus::Supported`].
/// - otherwise (applicable + fired, no hit) ⇒ [`CapabilityStatus::NotObserved`] — NEVER conflated
///   with "not present".
///
/// Never returns a status omitted from the table; never a false-clean. (Body lifted verbatim from the
/// former `authvuln::coverage::honest_status`; the authvuln cfg-coverage `honest_status` marker stays
/// valid because this whole module is `#[cfg(any(feature="proto",feature="inject",feature="secretscan"))]`-gated at
/// `lib.rs:55-57`, so the DEFAULT build does NOT compile it and the symbol is absent there.)
pub fn honest_status(
    precondition_absent: bool,
    destructive_gated_off: bool,
    observational: bool,
    fired_hit: bool,
) -> CapabilityStatus {
    if precondition_absent {
        CapabilityStatus::Unavailable
    } else if destructive_gated_off {
        CapabilityStatus::PolicyBlocked
    } else if observational {
        CapabilityStatus::Degraded
    } else if fired_hit {
        CapabilityStatus::Supported
    } else {
        CapabilityStatus::NotObserved
    }
}
