//! v11.0 P66 BIZLOGIC-03 — SOAP/WSDL XSD facet-derived invariant tests (net-free parse).
//!
//! Asserts the structural XSD walk: nested cursor state + the 4-level operation→message→part→
//! element JOIN for WSDL 1.1 + the 3-level inline operation→input→element JOIN for WSDL 2.0; no
//! `<types>` ⇒ ∅ invariants (BIZLOGIC-08 Unavailable path); no XSD `ref=` resolution
//! (recover-and-degrade); XXE-safety holds (a billion-laughs entity bomb yields ∅ invariants).
//!
//!   cargo test --features bizlogic --test soap_invariants
#![cfg(feature = "bizlogic")]

mod common;

use evocrawl::protocol::soap::SoapAdapter;
use evocrawl::surface::{InvariantKind, InvariantSource};

/// A WSDL 1.1 with two operations whose input element is a wrapper complexType carrying two typed
/// fields (`quantity` with inline min/max + `status` referencing a named simpleType with enum).
fn wsdl_11_with_types(endpoint: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/"
                  xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/"
                  xmlns:xs="http://www.w3.org/2001/XMLSchema"
                  xmlns:tns="urn:calc">
  <wsdl:types>
    <xs:schema targetNamespace="urn:calc" xmlns:tns="urn:calc">
      <xs:simpleType name="Status">
        <xs:restriction base="xs:string">
          <xs:enumeration value="pending"/>
          <xs:enumeration value="shipped"/>
        </xs:restriction>
      </xs:simpleType>
      <xs:element name="AddRequest">
        <xs:complexType>
          <xs:sequence>
            <xs:element name="quantity" type="xs:int">
              <xs:simpleType>
                <xs:restriction base="xs:int">
                  <xs:minInclusive value="0"/>
                  <xs:maxInclusive value="100"/>
                </xs:restriction>
              </xs:simpleType>
            </xs:element>
            <xs:element name="status" type="tns:Status"/>
          </xs:sequence>
        </xs:complexType>
      </xs:element>
    </xs:schema>
  </wsdl:types>
  <wsdl:message name="AddRequest">
    <wsdl:part name="parameters" element="tns:AddRequest"/>
  </wsdl:message>
  <wsdl:portType name="Calc">
    <wsdl:operation name="Add">
      <wsdl:input message="tns:AddRequest"/>
    </wsdl:operation>
  </wsdl:portType>
  <wsdl:binding name="CalcBinding" type="tns:Calc">
    <soap:binding style="document" transport="http://schemas.xmlsoap.org/soap/http"/>
    <wsdl:operation name="Add"><soap:operation soapAction="urn:Add"/></wsdl:operation>
  </wsdl:binding>
  <wsdl:service name="CalcService">
    <wsdl:port name="CalcPort" binding="tns:CalcBinding">
      <soap:address location="{endpoint}"/>
    </wsdl:port>
  </wsdl:service>
</wsdl:definitions>"#
    )
}

/// WSDL 2.0 shape — `interface/operation/input element` (no message/part indirection).
fn wsdl_20_inline() -> String {
    r#"<?xml version="1.0" encoding="UTF-8"?>
<description xmlns="http://www.w3.org/ns/wsdl"
             xmlns:xs="http://www.w3.org/2001/XMLSchema"
             xmlns:tns="urn:calc">
  <types>
    <xs:schema targetNamespace="urn:calc" xmlns:tns="urn:calc">
      <xs:element name="AddElement">
        <xs:complexType>
          <xs:sequence>
            <xs:element name="qty" type="xs:int">
              <xs:simpleType>
                <xs:restriction base="xs:int">
                  <xs:minInclusive value="1"/>
                  <xs:maxInclusive value="10"/>
                </xs:restriction>
              </xs:simpleType>
            </xs:element>
          </xs:sequence>
        </xs:complexType>
      </xs:element>
    </xs:schema>
  </types>
  <interface name="Calc">
    <operation name="Add">
      <input element="tns:AddElement"/>
    </operation>
  </interface>
</description>"#
    .to_string()
}

#[test]
fn wsdl_11_joins_operation_to_element_via_message_part_indirection() {
    let wsdl = wsdl_11_with_types("http://soap.example.com/calc");
    let invs = SoapAdapter::import_invariants(&wsdl);
    // The 4-level join: operation "Add" → message "AddRequest" → part element "AddRequest" → its
    // fields. The element's complexType has fields `quantity` (inline min/max) + `status` (typed).
    let qty_nb = invs
        .iter()
        .find(|i| i.field == "quantity" && i.kind == InvariantKind::NumericBounds)
        .expect("quantity NumericBounds invariant");
    assert_eq!(qty_nb.method, "POST");
    assert_eq!(qty_nb.path, "Add"); // the SOAP operation name is the routing key.
    assert_eq!(qty_nb.source, InvariantSource::SpecDerived);
    assert_eq!(qty_nb.constraint.get("min").and_then(|v| v.as_str()), Some("0"));
    assert_eq!(qty_nb.constraint.get("max").and_then(|v| v.as_str()), Some("100"));
    // `min==0` ⇒ also a NonNegative invariant.
    assert!(invs.iter().any(|i| i.field == "quantity"
        && i.kind == InvariantKind::NonNegative));
}

#[test]
fn wsdl_11_resolves_named_simpletype_via_type_attribute_single_level() {
    let wsdl = wsdl_11_with_types("http://soap.example.com/calc");
    let invs = SoapAdapter::import_invariants(&wsdl);
    // `status` has `type="tns:Status"` referencing the named simpleType with two enum values —
    // single-level lookup (NO chain following per [RT:wsdl-xsd-walk]).
    let status_enum = invs
        .iter()
        .find(|i| i.field == "status" && i.kind == InvariantKind::EnumOrRole)
        .expect("status EnumOrRole invariant from named simpleType");
    let allowed = status_enum.constraint.get("allowed").unwrap().as_array().unwrap();
    let strs: Vec<&str> = allowed.iter().filter_map(|v| v.as_str()).collect();
    assert!(strs.contains(&"pending"));
    assert!(strs.contains(&"shipped"));
}

#[test]
fn wsdl_20_joins_operation_to_inline_input_element() {
    let invs = SoapAdapter::import_invariants(&wsdl_20_inline());
    // The 3-level WSDL 2.0 join: interface/operation "Add" → input element "AddElement" → its
    // `qty` field with inline min/max.
    let qty = invs
        .iter()
        .find(|i| i.field == "qty" && i.kind == InvariantKind::NumericBounds)
        .expect("qty NumericBounds invariant (WSDL 2.0 inline join)");
    assert_eq!(qty.path, "Add");
    assert_eq!(qty.constraint.get("min").and_then(|v| v.as_str()), Some("1"));
    assert_eq!(qty.constraint.get("max").and_then(|v| v.as_str()), Some("10"));
}

#[test]
fn no_types_section_yields_zero_invariants_unavailable_path() {
    // BIZLOGIC-08 `Unavailable` path: no `<types>` ⇒ zero sourced SOAP invariants. The family
    // stays Unavailable, never a false clean.
    let wsdl = r#"<?xml version="1.0"?>
<wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/"
                  xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/">
  <wsdl:portType name="X">
    <wsdl:operation name="Ping"/>
  </wsdl:portType>
</wsdl:definitions>"#;
    let invs = SoapAdapter::import_invariants(wsdl);
    assert!(invs.is_empty(), "no <types> ⇒ no invariants; got {invs:?}");
}

#[test]
fn ref_attribute_does_not_resolve_recover_and_degrade() {
    // A child `<xs:element ref="tns:Other"/>` references an external element. Per [RT:wsdl-xsd-walk]
    // we DO NOT follow ref= indirection — the field name is recovered (local-name) but its type is
    // `None`, so no facets are emitted for it. No crash, no phantom facets.
    let wsdl = r#"<?xml version="1.0"?>
<wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/"
                  xmlns:xs="http://www.w3.org/2001/XMLSchema"
                  xmlns:tns="urn:x">
  <wsdl:types>
    <xs:schema xmlns:tns="urn:x">
      <xs:element name="Req">
        <xs:complexType>
          <xs:sequence>
            <xs:element ref="tns:Other"/>
          </xs:sequence>
        </xs:complexType>
      </xs:element>
    </xs:schema>
  </wsdl:types>
  <wsdl:message name="Req"><wsdl:part element="tns:Req"/></wsdl:message>
  <wsdl:portType name="P"><wsdl:operation name="Op"><wsdl:input message="tns:Req"/></wsdl:operation></wsdl:portType>
</wsdl:definitions>"#;
    let invs = SoapAdapter::import_invariants(wsdl);
    // No facets anywhere ⇒ ∅ invariants (the ref= field has type=None).
    assert!(invs.is_empty(), "ref= not followed; no facets ⇒ ∅; got {invs:?}");
}

#[test]
fn xxe_safety_holds_billion_laughs_yields_no_invariants() {
    // A hostile WSDL carrying a billion-laughs nested-entity bomb. The parse is XXE-safe by
    // construction (quick-xml never resolves entities/DTDs) ⇒ no OOM, no expansion, and the new
    // walker inherits that safety. Yields ∅ invariants (no `<types>` worth walking).
    let wsdl = r#"<?xml version="1.0"?>
<!DOCTYPE wsdl:definitions [
  <!ENTITY a "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA">
  <!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">
  <!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;">
  <!ENTITY d "&c;&c;&c;&c;&c;&c;&c;&c;&c;&c;">
]>
<wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/">&d;</wsdl:definitions>"#;
    let invs = SoapAdapter::import_invariants(wsdl);
    assert!(invs.is_empty(), "XXE-safe parse ⇒ ∅ invariants");
}

#[test]
fn output_is_deterministic_across_runs() {
    let wsdl = wsdl_11_with_types("http://soap.example.com/calc");
    let a = SoapAdapter::import_invariants(&wsdl);
    let b = SoapAdapter::import_invariants(&wsdl);
    assert_eq!(a, b, "spec-derived SOAP output must be deterministic (sorted)");
}

/// A rule that a WSDL declares is for a SOAP operation, which these detectors do not probe: the
/// coverage row of its family names the rule and says why.
#[test]
fn a_wsdl_rule_is_reported_as_found_and_not_probed() {
    use evocrawl::detect::Detector;
    use evocrawl::detect::bizlogic::{EnumRoleDetector, NonNegativeDetector, NumericBoundsDetector};

    let wsdl = wsdl_11_with_types("http://fixture.invalid/calc");
    let mut surface = common::blank_surface("http://fixture.invalid");
    surface.soap_operations = SoapAdapter::import_wsdl(&wsdl);
    surface.declared_invariants = SoapAdapter::import_invariants(&wsdl);
    let detectors: [Box<dyn Detector>; 3] = [
        Box::new(NumericBoundsDetector::new()),
        Box::new(NonNegativeDetector::new()),
        Box::new(EnumRoleDetector::new(Vec::new())),
    ];
    for detector in detectors {
        assert!(detector.candidates(&surface).is_empty(), "nothing is sent for a WSDL rule");
        let row = &detector.family_coverage()[0];
        assert!(
            row.note.contains("rule(s) gave no probe") && row.note.contains("SOAP operation, which is not probed"),
            "{}: {}",
            row.family,
            row.note
        );
    }
}
