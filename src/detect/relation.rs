//! Data-only principal relation attributes + the derived relation class (PRINCIPAL-01/02, Phase 27).
//!
//! This module is **pure data + a pure derivation function** (DX-02): it never performs I/O and is
//! never coupled to the send path. Attaching [`RelationAttrs`] to an [`crate::detect::harness::Identity`]
//! changes **no** request behavior (MH-01 / RT:MINOR-4) — an identity whose `relation` is `None`
//! behaves byte-identically to v4, and an identity *with* attrs makes the SAME requests through the
//! SAME gate chain. Attributes influence only post-response relation classification.
//!
//! ## Conservative classification (the phase lens)
//! Classify a relation only when the evidence grounds it. Never assert a boundary from an absence:
//! - no `CrossTenant` without the **owner's** tenant as the reference frame (D-07);
//! - no `LowerRole` from a bare role *difference* — only from an explicit low-privilege trial tag
//!   (`role == "low"`, case-insensitive) (D-01); the scanner never ranks roles (§13.3/F5).
//!
//! `Privileged` and `Delegated` are members of the enum (the §13.3 rows are encoded verbatim,
//! PRINCIPAL-02) but are **never auto-derived** in v5.

/// A role tag on an identity (e.g. `"admin"`, `"user"`, `"low"`).
///
/// Opaque by design: the scanner NEVER ranks roles (§13.3/F5, AUTHZ-ORACLES open-Q#4). Only the
/// explicit low-privilege trial tag (`"low"`, case-insensitive) participates in derivation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleClass(pub String);

/// A tenant identifier, used only for the structural cross-tenant comparison against the owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantId(pub String);

/// Credential lifecycle state. `Active` is the byte-identical default (an `Active`, role-less,
/// tenant-less [`RelationAttrs`] is equivalent to attribute-free).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Lifecycle {
    /// Credential is live (default).
    #[default]
    Active,
    /// Credential has been revoked by the operator (declared, not observed).
    Revoked,
}

/// Data-only relation attributes attachable to an [`crate::detect::harness::Identity`] (PRINCIPAL-01).
///
/// All fields optional; a fully default value (`role: None`, `tenant: None`, `lifecycle: Active`) is
/// equivalent to attribute-free. On `Identity`, `relation: None` is the clean byte-identical-v4
/// anchor.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RelationAttrs {
    /// Optional role tag (only the explicit `"low"` trial tag maps to [`RelationClass::LowerRole`]).
    pub role: Option<RoleClass>,
    /// Optional tenant id (compared to the owner's tenant for [`RelationClass::CrossTenant`]).
    pub tenant: Option<TenantId>,
    /// Credential lifecycle; `Revoked` maps to [`RelationClass::Revoked`].
    pub lifecycle: Lifecycle,
}

/// The §13.3 relational-authz matrix rows (PRINCIPAL-02), encoded **verbatim and in order**.
///
/// `Owner` and `Anonymous` are assigned **positionally** by the caller (the owner identity → `Owner`,
/// the anonymous identity → `Anonymous`) — never via [`RelationClass::derive`] (D-06). `Privileged`
/// and `Delegated` exist here to encode the matrix in full but are never auto-derived in v5.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "persist", derive(serde::Serialize, serde::Deserialize))]
pub enum RelationClass {
    /// The resource owner (positional; the harness's primary identity).
    Owner,
    /// A distinct authenticated identity in the **same** tenant as the owner (the honest default).
    PeerSameTenant,
    /// A distinct authenticated identity in a **different** tenant than the owner (both known).
    CrossTenant,
    /// The explicit low-privilege trial identity (tagged `role = "low"`).
    LowerRole,
    /// The credential-free identity (positional).
    Anonymous,
    /// A higher-privilege identity (v5: never auto-derived).
    Privileged,
    /// A delegated / impersonating identity (v5: never auto-derived).
    Delegated,
    /// An identity whose credential lifecycle is revoked.
    Revoked,
}

impl RelationClass {
    /// Derive the class of a **non-owner, non-anonymous** identity relative to the owner's attrs.
    ///
    /// Owner/Anonymous are positional (D-06) and are NEVER produced here. `Privileged`/`Delegated`
    /// are never auto-derived in v5. Fixed, documented precedence (D-02):
    /// `Revoked > CrossTenant > LowerRole > PeerSameTenant`.
    ///
    /// **No-fabricated-CrossTenant (D-07):** cross-tenant is asserted only when BOTH the subject's
    /// and the owner's tenant are known AND differ. If the owner has no tenant, cross-tenant cannot
    /// be proven — fall through to the honest default `PeerSameTenant` and let the downstream oracle
    /// carry the "owner tenant unknown" coverage status. This function is pure and RNG-free (MH-04):
    /// identical attrs ⇒ identical class across runs.
    pub fn derive(subject: &RelationAttrs, owner: &RelationAttrs) -> RelationClass {
        // (a) Revoked lifecycle wins outright (top of the precedence order).
        if subject.lifecycle == Lifecycle::Revoked {
            return RelationClass::Revoked;
        }
        // (b) Cross-tenant: provable ONLY when both tenants are known and differ (D-07).
        if let (Some(subject_tenant), Some(owner_tenant)) = (&subject.tenant, &owner.tenant)
            && subject_tenant.0 != owner_tenant.0
        {
            return RelationClass::CrossTenant;
        }
        // (c) Lower-role: ONLY the explicit low-privilege trial tag, never a role hierarchy (D-01).
        if let Some(role) = &subject.role
            && role.0.eq_ignore_ascii_case("low")
        {
            return RelationClass::LowerRole;
        }
        // (d) Honest conservative default.
        RelationClass::PeerSameTenant
    }
}

/// Per-relation coverage status (§22.2 / AUTHZ-04, Phase 30). Data-only — the honest label attached
/// to every §13.3 row in a target report so silence about a relation is never mistaken for "clean".
///
/// P31 (OUT-08) renders these across JSON/NDJSON/SARIF; here they are the DATA model + the value the
/// [`crate::detect::idor::IdorDetector::coverage_status`] computation produces (RT:BLOCKER-2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoverageStatus {
    /// The relation was exercised with its full required control set.
    Assessed,
    /// The relation was exercised but a required noise/isolation control was absent, so the finding
    /// (if any) is capped at Medium/Tentative.
    AssessedControlAbsent,
    /// Some comparisons of the relation were judged and some were not (an answer cut off by the size
    /// or time limit, a broken transfer, or a request a gate refused). The note gives the number of
    /// reads not judged, by reason; a missing control stays named in it.
    AssessedInPart,
    /// The relation is applicable but no principal/credential was supplied to exercise it.
    CapabilityUnavailable,
    /// The relation was not run (revoked lifecycle with no revoked credential), or it ran and no
    /// comparison could be judged although there were objects (every read cut off or refused).
    NotAssessed,
    /// No oracle ships for this relation in v5 (`Privileged` / `Delegated`).
    NotAssessedV5,
}

/// One §13.3 row's coverage in a target report (AUTHZ-04 / RT:BLOCKER-2, Phase 30). Data-only.
///
/// The complete 8-row set (every [`RelationClass`]) MUST appear in every v5 target report — omitting
/// a row is a bug. `note` carries the human-readable §22 coverage string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelationCoverage {
    /// The §13.3 row this coverage entry describes.
    pub class: RelationClass,
    /// The honest coverage status label.
    pub status: CoverageStatus,
    /// Human-readable §22 coverage note.
    pub note: String,
}

impl RelationClass {
    /// Stable snake_case wire label for output (OUT-08). Matches `finding.kind` casing so a
    /// consumer sees `cross_tenant` / `peer_same_tenant`, not the Rust variant name.
    pub fn as_str(&self) -> &'static str {
        match self {
            RelationClass::Owner => "owner",
            RelationClass::PeerSameTenant => "peer_same_tenant",
            RelationClass::CrossTenant => "cross_tenant",
            RelationClass::LowerRole => "lower_role",
            RelationClass::Anonymous => "anonymous",
            RelationClass::Privileged => "privileged",
            RelationClass::Delegated => "delegated",
            RelationClass::Revoked => "revoked",
        }
    }

    /// Parse a wire label back to a [`RelationClass`] (output round-trip, OUT-08).
    pub fn from_wire(s: &str) -> Option<RelationClass> {
        Some(match s {
            "owner" => RelationClass::Owner,
            "peer_same_tenant" => RelationClass::PeerSameTenant,
            "cross_tenant" => RelationClass::CrossTenant,
            "lower_role" => RelationClass::LowerRole,
            "anonymous" => RelationClass::Anonymous,
            "privileged" => RelationClass::Privileged,
            "delegated" => RelationClass::Delegated,
            "revoked" => RelationClass::Revoked,
            _ => return None,
        })
    }
}

impl CoverageStatus {
    /// Stable snake_case wire label for output (OUT-08).
    pub fn as_str(&self) -> &'static str {
        match self {
            CoverageStatus::Assessed => "assessed",
            CoverageStatus::AssessedControlAbsent => "assessed_control_absent",
            CoverageStatus::AssessedInPart => "assessed_in_part",
            CoverageStatus::CapabilityUnavailable => "capability_unavailable",
            CoverageStatus::NotAssessed => "not_assessed",
            CoverageStatus::NotAssessedV5 => "v5_not_assessed",
        }
    }

    /// Parse a wire label back to a [`CoverageStatus`] (output round-trip, OUT-08).
    pub fn from_wire(s: &str) -> Option<CoverageStatus> {
        Some(match s {
            "assessed" => CoverageStatus::Assessed,
            "assessed_control_absent" => CoverageStatus::AssessedControlAbsent,
            "assessed_in_part" => CoverageStatus::AssessedInPart,
            "capability_unavailable" => CoverageStatus::CapabilityUnavailable,
            "not_assessed" => CoverageStatus::NotAssessed,
            "v5_not_assessed" => CoverageStatus::NotAssessedV5,
            _ => return None,
        })
    }
}

// OUT-08: `RelationCoverage` serializes with stable snake_case labels for every output format
// (JSON/NDJSON/SARIF). Implemented MANUALLY so `RelationClass`'s own serde stays
// `#[cfg_attr(feature = "persist", …)]`-gated (RT:MINOR-6 / STATE-04 default-graph invariant): the
// output layer never depends on the persist-checkpoint enum encoding.
impl serde::Serialize for RelationCoverage {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = s.serialize_struct("RelationCoverage", 3)?;
        st.serialize_field("relation", self.class.as_str())?;
        st.serialize_field("status", self.status.as_str())?;
        st.serialize_field("note", &self.note)?;
        st.end()
    }
}

impl<'de> serde::Deserialize<'de> for RelationCoverage {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(serde::Deserialize)]
        struct Wire {
            relation: String,
            status: String,
            note: String,
        }
        let w = Wire::deserialize(d)?;
        Ok(RelationCoverage {
            class: RelationClass::from_wire(&w.relation).ok_or_else(|| {
                serde::de::Error::custom(format!("unknown relation class: {}", w.relation))
            })?,
            status: CoverageStatus::from_wire(&w.status).ok_or_else(|| {
                serde::de::Error::custom(format!("unknown coverage status: {}", w.status))
            })?,
            note: w.note,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owner_with_tenant(t: &str) -> RelationAttrs {
        RelationAttrs {
            tenant: Some(TenantId(t.to_string())),
            ..Default::default()
        }
    }

    /// The enum encodes exactly the 8 §13.3 rows, verbatim and in order (MH-02 / PRINCIPAL-02).
    #[test]
    fn relation_class_has_exactly_eight_rows_in_order() {
        let all = [
            RelationClass::Owner,
            RelationClass::PeerSameTenant,
            RelationClass::CrossTenant,
            RelationClass::LowerRole,
            RelationClass::Anonymous,
            RelationClass::Privileged,
            RelationClass::Delegated,
            RelationClass::Revoked,
        ];
        assert_eq!(
            all.len(),
            8,
            "RelationClass must encode exactly the 8 §13.3 rows"
        );
        // Debug names, in §13.3 order — a rename or reorder breaks this golden.
        let names: Vec<String> = all.iter().map(|c| format!("{c:?}")).collect();
        assert_eq!(
            names,
            vec![
                "Owner",
                "PeerSameTenant",
                "CrossTenant",
                "LowerRole",
                "Anonymous",
                "Privileged",
                "Delegated",
                "Revoked",
            ]
        );
    }

    /// Table-driven golden coverage of every derivable class + the D-02 precedence (MH-04, SC1/SC3).
    #[test]
    fn derive_golden_table() {
        struct Case {
            name: &'static str,
            subject: RelationAttrs,
            owner: RelationAttrs,
            want: RelationClass,
        }
        let cases = vec![
            // Peer: same tenant, no low tag, active → the honest default.
            Case {
                name: "same-tenant peer",
                subject: owner_with_tenant("A"),
                owner: owner_with_tenant("A"),
                want: RelationClass::PeerSameTenant,
            },
            // Peer: no attrs at all (both default) → Peer, never a fabricated boundary.
            Case {
                name: "attr-free subject vs attr-free owner",
                subject: RelationAttrs::default(),
                owner: RelationAttrs::default(),
                want: RelationClass::PeerSameTenant,
            },
            // CrossTenant: both tenants known and differ.
            Case {
                name: "cross-tenant (A vs B)",
                subject: owner_with_tenant("B"),
                owner: owner_with_tenant("A"),
                want: RelationClass::CrossTenant,
            },
            // LowerRole: explicit low trial tag (case-insensitive), same tenant.
            Case {
                name: "lower-role via role=low",
                subject: RelationAttrs {
                    role: Some(RoleClass("low".into())),
                    tenant: Some(TenantId("A".into())),
                    ..Default::default()
                },
                owner: owner_with_tenant("A"),
                want: RelationClass::LowerRole,
            },
            Case {
                name: "lower-role via role=LOW (case-insensitive)",
                subject: RelationAttrs {
                    role: Some(RoleClass("LOW".into())),
                    ..Default::default()
                },
                owner: RelationAttrs::default(),
                want: RelationClass::LowerRole,
            },
            // Revoked: lifecycle revoked.
            Case {
                name: "revoked lifecycle",
                subject: RelationAttrs {
                    lifecycle: Lifecycle::Revoked,
                    ..Default::default()
                },
                owner: RelationAttrs::default(),
                want: RelationClass::Revoked,
            },
            // Precedence: Revoked > CrossTenant (revoked cross-tenant → Revoked).
            Case {
                name: "precedence revoked+cross-tenant → Revoked",
                subject: RelationAttrs {
                    tenant: Some(TenantId("B".into())),
                    lifecycle: Lifecycle::Revoked,
                    ..Default::default()
                },
                owner: owner_with_tenant("A"),
                want: RelationClass::Revoked,
            },
            // Precedence: CrossTenant > LowerRole (cross-tenant + low → CrossTenant).
            Case {
                name: "precedence cross-tenant+low → CrossTenant",
                subject: RelationAttrs {
                    role: Some(RoleClass("low".into())),
                    tenant: Some(TenantId("B".into())),
                    ..Default::default()
                },
                owner: owner_with_tenant("A"),
                want: RelationClass::CrossTenant,
            },
            // No-fabricated-CrossTenant (D-07): owner has NO tenant, trial tenant=B → Peer, not Cross.
            Case {
                name: "no-fabricated-cross-tenant (owner tenant unknown)",
                subject: owner_with_tenant("B"),
                owner: RelationAttrs::default(),
                want: RelationClass::PeerSameTenant,
            },
            // A bare role DIFFERENCE (not "low") never yields LowerRole — Peer instead.
            Case {
                name: "role differs but not low → Peer",
                subject: RelationAttrs {
                    role: Some(RoleClass("editor".into())),
                    tenant: Some(TenantId("A".into())),
                    ..Default::default()
                },
                owner: RelationAttrs {
                    role: Some(RoleClass("admin".into())),
                    tenant: Some(TenantId("A".into())),
                    ..Default::default()
                },
                want: RelationClass::PeerSameTenant,
            },
        ];

        for c in cases {
            let got = RelationClass::derive(&c.subject, &c.owner);
            assert_eq!(
                got, c.want,
                "case '{}': got {got:?}, want {:?}",
                c.name, c.want
            );
        }
    }

    /// Determinism (MH-04): identical inputs ⇒ identical class across repeated calls.
    #[test]
    fn derive_is_deterministic() {
        let subject = RelationAttrs {
            role: Some(RoleClass("low".into())),
            tenant: Some(TenantId("B".into())),
            lifecycle: Lifecycle::Active,
        };
        let owner = owner_with_tenant("A");
        let first = RelationClass::derive(&subject, &owner);
        for _ in 0..100 {
            assert_eq!(RelationClass::derive(&subject, &owner), first);
        }
        // (B vs A) cross-tenant beats the low tag by precedence.
        assert_eq!(first, RelationClass::CrossTenant);
    }

    /// Lifecycle default is `Active` (the byte-identical anchor).
    #[test]
    fn lifecycle_default_is_active() {
        assert_eq!(Lifecycle::default(), Lifecycle::Active);
        assert_eq!(RelationAttrs::default().lifecycle, Lifecycle::Active);
    }
}
