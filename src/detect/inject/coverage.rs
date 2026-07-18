//! Per-family §9.3 injection-coverage row (INJ-04, [RT:m6], v7.0).
//!
//! The honest per-family status the v7 output layer renders for every applicable injection family, so
//! silence about a family is never mistaken for "clean" (§9.3: absence is a status, not a gap). This
//! is a **small v7 row struct** — deliberately NOT [`crate::capability::AdapterCapability`] (whose
//! `adapter` field is semantically wrong for an injection family) and NEVER the authz-specific
//! [`crate::detect::relation::CoverageStatus`] enum ([RT:m7]). It reuses the §9.3
//! [`CapabilityStatus`] 7-status lattice **verbatim** as the status vocabulary.
//!
//! Wire encoding mirrors [`crate::detect::relation::RelationCoverage`] and
//! [`crate::capability::AdapterCapability`]: a MANUAL serde with stable snake_case labels
//! (`family` / `status` / `note`) so the status enum's wire label is owned here and never leaks a Rust
//! variant name. The NDJSON tag is `kind:"family_coverage"`.

use crate::capability::CapabilityStatus;

/// One injection family's honest coverage in a scan report (INJ-04). Data-only.
///
/// All fields owned `String` (RT:B1) so any report struct carrying these keeps `derive(Eq)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FamilyCoverage {
    /// The injection family this row describes (its detector `name()`, e.g. `"ssti"`, `"sqli"`).
    pub family: String,
    /// The honest §9.3 status. `NotObserved` is never conflated with "not present".
    pub status: CapabilityStatus,
    /// Human-readable note (why this status; never presents `not_observed` as "clean"/"not present").
    pub note: String,
}

impl FamilyCoverage {
    /// Construct a family-coverage row.
    pub fn new(
        family: impl Into<String>,
        status: CapabilityStatus,
        note: impl Into<String>,
    ) -> Self {
        Self {
            family: family.into(),
            status,
            note: note.into(),
        }
    }
}

// INJ-04 / OUT-10: `FamilyCoverage` serializes with stable snake_case labels for every output format
// (JSON/NDJSON/SARIF), MANUALLY — mirroring `RelationCoverage`/`AdapterCapability` — so the status
// enum's wire encoding is owned here and never leaks a Rust variant name.
impl serde::Serialize for FamilyCoverage {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = s.serialize_struct("FamilyCoverage", 3)?;
        st.serialize_field("family", &self.family)?;
        st.serialize_field("status", self.status.as_str())?;
        st.serialize_field("note", &self.note)?;
        st.end()
    }
}

impl<'de> serde::Deserialize<'de> for FamilyCoverage {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(serde::Deserialize)]
        struct Wire {
            family: String,
            status: String,
            note: String,
        }
        let w = Wire::deserialize(d)?;
        Ok(FamilyCoverage {
            family: w.family,
            status: CapabilityStatus::from_wire(&w.status).ok_or_else(|| {
                serde::de::Error::custom(format!("unknown capability status: {}", w.status))
            })?,
            note: w.note,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The wire label is snake_case and `not_observed` is DISTINCT from any "not present" string
    /// (§9.3 honesty: absence-of-evidence is a first-class status, never `NOT_PRESENT`).
    #[test]
    fn not_observed_renders_distinctly_from_not_present() {
        let row = FamilyCoverage::new("ssti", CapabilityStatus::NotObserved, "never exercised");
        let v = serde_json::to_value(&row).unwrap();
        assert_eq!(v["status"], "not_observed");
        assert_ne!(v["status"], "not_present");
        assert_ne!(v["status"], "notpresent");
        // The wire form carries the family name + note, never omitting the row.
        assert_eq!(v["family"], "ssti");
        assert_eq!(v["note"], "never exercised");
    }

    /// Round-trips through the manual serde with byte-stable snake_case labels.
    #[test]
    fn family_coverage_round_trips() {
        for st in [
            CapabilityStatus::Supported,
            CapabilityStatus::Degraded,
            CapabilityStatus::Unavailable,
            CapabilityStatus::NotObserved,
            CapabilityStatus::Unassessed,
            CapabilityStatus::PolicyBlocked,
            CapabilityStatus::DiscoveryOnly,
        ] {
            let row = FamilyCoverage::new("sqli", st, "n");
            let json = serde_json::to_string(&row).unwrap();
            let back: FamilyCoverage = serde_json::from_str(&json).unwrap();
            assert_eq!(row, back);
        }
    }
}
