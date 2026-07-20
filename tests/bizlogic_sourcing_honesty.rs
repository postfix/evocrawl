//! v11.0 P66 BIZLOGIC-08 — sourcing-honesty firing guard.
//!
//! The type-level anti-inference guard IS the [`evocrawl::surface::InvariantSource`] enum: it has
//! only `Declared` and `SpecDerived` variants. There is NO `Inferred` variant, so a trace-inferred
//! constraint CANNOT be constructed as a probe target — the type system forbids it. This file
//! proves that boundary at three levels:
//!
//! 1. **Exhaustive match compiles** — `provenance_label` covers every variant; a future author
//!    adding `Inferred` would face a non-exhaustive-match compile error here (the type boundary).
//! 2. **Runtime source-set check** — every invariant produced by `parse_declarations` AND
//!    `OpenApiAdapter::import_invariants` AND `SoapAdapter::import_invariants` resolves to one of
//!    the two allowed labels (the function CANNOT return a third value — there is no third value
//!    to construct).
//! 3. **Unavailable coverage** — when neither source supplies an invariant for an endpoint, the
//!    family `family_coverage()` row resolves to `Unavailable` via the shared `honest_status`
//!    decision (P65 reserved detectors already do this; P66 does not regress it).
//!
//!   cargo test --features bizlogic --test bizlogic_sourcing_honesty
#![cfg(feature = "bizlogic")]

use evocrawl::capability::{honest_status, CapabilityStatus};
use evocrawl::detect::bizlogic::parse_declarations;
use evocrawl::protocol::openapi::OpenApiAdapter;
use evocrawl::protocol::soap::SoapAdapter;
use evocrawl::surface::InvariantSource;

/// The exhaustive-match proof. Compiles ONLY because `InvariantSource` has exactly two variants;
/// adding a third (`Inferred`) would force a widen here or fail with non-exhaustive-match. This
/// function is the type boundary — a trace-inferred invariant has no constructor.
fn provenance_label(s: &InvariantSource) -> &'static str {
    match s {
        InvariantSource::Declared => "declared",
        InvariantSource::SpecDerived => "spec-derived",
    }
}

#[test]
fn invariant_source_has_exactly_two_variants_no_inferred() {
    // Compile-time proof: an exhaustive match over `InvariantSource` resolves every variant to a
    // label. There is NO third variant — adding `InvariantSource::Inferred` would break this match
    // and force the author to confront the BIZLOGIC-08 anti-inference rule.
    assert_eq!(provenance_label(&InvariantSource::Declared), "declared");
    assert_eq!(provenance_label(&InvariantSource::SpecDerived), "spec-derived");
}

#[test]
fn every_declared_invariant_has_a_valid_source() {
    // A multi-kind declaration file: every parsed invariant's source must resolve to a valid
    // label (never panics — the third value is non-constructible).
    let json = r#"{"invariants":[
        {"method":"POST","path":"/x","field":"f1","kind":"non-negative"},
        {"method":"POST","path":"/x","field":"f2","kind":"numeric-bounds","min":0,"max":10},
        {"method":"POST","path":"/x","field":"f3","kind":"enum-allowlist","allowed":["a","b"]},
        {"method":"POST","path":"/x","field":"f4","kind":"role-gated","roles":["admin"]},
        {"method":"POST","path":"/x","field":"f5","kind":"cross-field","relation":"a + b == c"}
    ]}"#;
    let invs = parse_declarations(json).unwrap();
    assert_eq!(invs.len(), 5);
    for inv in &invs {
        let label = provenance_label(&inv.source);
        assert!(
            label == "declared" || label == "spec-derived",
            "declared invariant has an invalid source label: {label}"
        );
        assert_eq!(
            inv.source,
            InvariantSource::Declared,
            "parse_declarations MUST stamp Declared regardless of user input"
        );
    }
}

#[test]
fn every_openapi_spec_derived_invariant_has_a_valid_source() {
    let spec = r#"{
        "openapi":"3.1.0",
        "info":{"title":"x","version":"1.0.0"},
        "paths":{"/n":{"post":{
            "requestBody":{"content":{"application/json":{"schema":{
                "type":"object","properties":{"q":{"type":"integer","minimum":0,"maximum":10}}}
            }}},
            "responses":{"200":{"description":"ok"}}
        }}}
    }"#;
    let invs = OpenApiAdapter::import_invariants(spec).unwrap();
    assert!(!invs.is_empty(), "test fixture should yield invariants");
    for inv in &invs {
        let label = provenance_label(&inv.source);
        assert!(
            label == "declared" || label == "spec-derived",
            "spec-derived invariant has an invalid source label: {label}"
        );
        assert_eq!(
            inv.source,
            InvariantSource::SpecDerived,
            "import_invariants MUST stamp SpecDerived"
        );
    }
}

#[test]
fn every_soap_spec_derived_invariant_has_a_valid_source() {
    let wsdl = r#"<?xml version="1.0"?>
<wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/" xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:tns="urn:x">
  <wsdl:types><xs:schema xmlns:tns="urn:x">
    <xs:element name="Req"><xs:complexType><xs:sequence>
      <xs:element name="q" type="xs:int"><xs:simpleType><xs:restriction base="xs:int">
        <xs:minInclusive value="0"/><xs:maxInclusive value="10"/>
      </xs:restriction></xs:simpleType></xs:element>
    </xs:sequence></xs:complexType></xs:element>
  </xs:schema></wsdl:types>
  <wsdl:message name="ReqMsg"><wsdl:part element="tns:Req"/></wsdl:message>
  <wsdl:portType name="P"><wsdl:operation name="Op"><wsdl:input message="tns:ReqMsg"/></wsdl:operation></wsdl:portType>
</wsdl:definitions>"#;
    let invs = SoapAdapter::import_invariants(wsdl);
    assert!(!invs.is_empty(), "test fixture should yield invariants");
    for inv in &invs {
        let label = provenance_label(&inv.source);
        assert!(
            label == "declared" || label == "spec-derived",
            "SOAP spec-derived invariant has an invalid source label: {label}"
        );
        assert_eq!(
            inv.source,
            InvariantSource::SpecDerived,
            "SoapAdapter::import_invariants MUST stamp SpecDerived"
        );
    }
}

#[test]
fn no_source_yields_unavailable_never_a_false_clean() {
    // BIZLOGIC-08 `Unavailable` coverage path: when neither a declaration nor a recoverable spec
    // supplies an invariant for an endpoint, the family reports `Unavailable` via the shared
    // `honest_status` decision (precondition absent ⇒ Unavailable, NEVER a false clean).
    let status = honest_status(true, false, false, false);
    assert_eq!(status, CapabilityStatus::Unavailable);
    // The P65 reserved detectors emit this row directly; P66 does not change that. Sanity-check
    // the wire label renders as "unavailable" (NOT "not_present" — a §9.3 honesty invariant).
    assert_eq!(status.as_str(), "unavailable");
}

#[test]
fn sourced_invariant_flips_status_away_from_unavailable() {
    // The inverse: when a source IS present (precondition_absent=false), the family is no longer
    // `Unavailable`. (The exact status depends on the family's probe outcome — Supported/NotObserved/
    // Degraded/PolicyBlocked — but it is NEVER Unavailable once a source exists.) This is the
    // contract P67/P68 oracles depend on: "I have a target to probe."
    let with_source = honest_status(false, false, false, false);
    assert_ne!(with_source, CapabilityStatus::Unavailable);
    assert_eq!(with_source, CapabilityStatus::NotObserved); // fired, no hit yet
}
