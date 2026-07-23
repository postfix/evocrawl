//! Schema-aware cross-tenant BOLA/IDOR oracle for gRPC-Web (GRPCWEB-10, v17.0 P98).
//!
//! The milestone crux: turn the P97 reflection-recovered schema into a real detection `Supported`.
//! This oracle lives in the `Command::Scan` detect path (where the recovered `DescriptorPool`s, the
//! operator-supplied 2nd identity `trialB`, and the gated [`Harness::inject_proto`] door all
//! coexist — the evo op-loop, `Command::Crawl`-only, has none of these). It reuses ONLY the v5
//! cross-tenant METHODOLOGY (`RelationTrials.cross_tenant` = `trialB` + `ctrlB2` noise-subtraction,
//! mirroring [`crate::detect::idor::IdorDetector`]'s `classify_cross_tenant`) — NOT the v2 GET-URL
//! `locus_value`/`rebuild_sibling_url` machinery (which is GET-only, `ProtoBody => None`).
//!
//! Flow per covered endpoint: pick a schema-typed ID field from the recovered INPUT descriptor →
//! [`GrpcWebAdapter::synthesize_frame`] a peer-identity message (a bounded, deterministic ID window)
//! → send it under owner / `trialB` / `ctrlB2` through the EXISTING gated destructive door
//! [`Harness::inject_proto`] → decode each response against the OUTPUT descriptor → FIRE ONLY on a
//! decoded cross-tenant witness (schema-typed ID-field match + byte-identical distinct-tenant data +
//! `ctrlB2` subtraction). A `PERMISSION_DENIED` / identical-across-all-tenants response does NOT
//! fire (the firing negative control). `Supported` requires the fired hit; applicable-but-no-hit ⇒
//! `NotObserved`; a gate-denied send ⇒ `PolicyBlocked`; an uncovered/undecodable op ⇒ `Degraded`.
//!
//! **SEC-02 (decoded VALUE redaction):** decoded response field VALUES are read TRANSIENTLY here for
//! the cross-tenant comparison and are NEVER stored — the emitted [`Finding`] cites only field NAMES
//! + protobuf TYPE labels + `grpc-status` + a boolean cross-tenant verdict. The ONLY egress is the
//! shared gated door; this module constructs no client.

use crate::detect::findings::{Confidence, Finding, ReproducibleRequest, Severity};
use crate::detect::harness::{Harness, Identity};
use crate::detect::idor::RelationTrials;
use crate::protocol::grpcweb::GrpcWebAdapter;
use crate::protocol::{ProtocolAdapter, RecoveredOperation};
use crate::report::AttackSurface;

/// The per-endpoint RUNTIME detection status (§9.3 GRPCWEB-12) — orthogonal to the STATIC
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OracleStatus {
    /// A destructive send was denied (no `--allow-destructive`) — no byte left the process.
    PolicyBlocked,
    /// Applicable + exercised, but no cross-tenant witness — the honest clean result.
    NotObserved,
    /// No covering descriptor / undecodable response — the observe-only ceiling.
    Degraded,
    /// A fired oracle: a decoded cross-tenant witness — the honest `Supported`.
    Supported,
}

/// The bounded, deterministic ID window the oracle probes (RNG-free ⇒ seed-reproducible). Mirrors
/// the v5 BOLA seed ids — the owner's object is commonly at a low id, and the cross-tenant witness
/// fires when `trialB` reads it.
const ID_WINDOW: &[u64] = &[1, 2];

/// One identity's transient probe outcome. **Every VALUE-bearing field here is transient** (read for
/// the comparison, dropped with the struct) — nothing here reaches a [`Finding`], a log, or output.
struct Probe {
    /// `grpc-status` from the trailer frame / retained header (`0` = OK).
    grpc_status: Option<i64>,
    /// The response decoded against the OUTPUT descriptor (schema-typed).
    decoded_ok: bool,
    /// The schema-typed ID field echoed in the decoded response (TRANSIENT — never stored).
    id_echo: Option<String>,
    /// The raw base64 `-text` response body (TRANSIENT — used only for the byte-identity compare).
    body: String,
    /// The reproducible REQUEST we sent (our own synthesized frame; safe to surface).
    request: ReproducibleRequest,
    /// The gated door denied the send (`PolicyBlocked`) ⇒ no observation.
    gate_denied: bool,
}

/// Run the gRPC-Web BOLA/IDOR oracle over every reflection-covered endpoint. Returns the emitted
/// findings (one per fired endpoint) plus the per-endpoint runtime status (for §9.3 rendering).
pub async fn run(
    adapter: &GrpcWebAdapter,
    surface: &AttackSurface,
    relations: &RelationTrials,
    harness: &Harness,
) -> (Vec<Finding>, Vec<(String, OracleStatus)>) {
    let mut findings = Vec::new();
    let mut statuses = Vec::new();
    for ep in &surface.grpcweb_endpoints {
        if ep.service.is_empty() || ep.method.is_empty() {
            continue;
        }
        let status = scan_endpoint(adapter, relations, harness, &ep.service, &ep.method, &ep.endpoint, &mut findings)
            .await;
        statuses.push((ep.endpoint.clone(), status));
    }
    (findings, statuses)
}

/// Oracle for one endpoint; pushes at most one finding and returns the runtime status.
async fn scan_endpoint(
    adapter: &GrpcWebAdapter,
    relations: &RelationTrials,
    harness: &Harness,
    service: &str,
    method: &str,
    endpoint: &str,
    findings: &mut Vec<Finding>,
) -> OracleStatus {
    // Degraded: no covering descriptor (reflection-off / non-grpc-go / undecodable) ⇒ observe-only.
    let Some(input) = adapter.input_descriptor(service, method) else {
        return OracleStatus::Degraded;
    };
    let Some((id_field, _kind_label)) = pick_id_field(&input) else {
        return OracleStatus::Degraded;
    };
    // No 2nd identity ⇒ a cross-tenant differential cannot be assessed (honest NotObserved).
    let Some(cross) = &relations.cross_tenant else {
        return OracleStatus::NotObserved;
    };

    let op = RecoveredOperation {
        adapter: GrpcWebAdapter::CAPABILITY_ID.to_string(),
        id: format!("grpcweb {service}/{method}"),
        method: "POST".to_string(),
        endpoint: endpoint.to_string(),
        ..Default::default()
    };
    let mut policy_blocked = false;
    let mut observed_any = false;
    for &id in ID_WINDOW {
        let bindings = [(id_field.clone(), id.to_string())];
        // Reuse the ONE message builder so the peer-identity frame is byte-identical to discovery.
        let Some(msg) = adapter.synthesize(&op, &bindings) else {
            return OracleStatus::Degraded;
        };
        let Some(body) = msg.body.as_deref() else {
            return OracleStatus::Degraded;
        };
        let id_str = id.to_string();
        let owner = probe(adapter, harness, harness.owner(), endpoint, service, method, body, &id_field, &id_str).await;
        let trial = probe(adapter, harness, &cross.trial, endpoint, service, method, body, &id_field, &id_str).await;
        if owner.gate_denied || trial.gate_denied {
            policy_blocked = true;
            continue;
        }
        observed_any = true;
        let ctrl = match &cross.control {
            Some(c) => Some(probe(adapter, harness, c, endpoint, service, method, body, &id_field, &id_str).await),
            None => None,
        };
        if let Some(finding) = classify(
            endpoint,
            service,
            method,
            &id_field,
            &id_str,
            &owner,
            &trial,
            ctrl.as_ref(),
            cross.control.is_some(),
            &cross.trial.label,
            &harness.owner().label,
        ) {
            findings.push(finding);
            return OracleStatus::Supported;
        }
    }
    if !observed_any && policy_blocked {
        OracleStatus::PolicyBlocked
    } else {
        OracleStatus::NotObserved
    }
}

/// Pick a schema-typed ID field from the INPUT descriptor: the first scalar field whose name
/// contains `id` (case-insensitive), else the first scalar field. Returns `(name, type_label)`.
/// `None` when the message has no settable scalar field (⇒ Degraded — nothing to differentiate on).
fn pick_id_field(input: &prost_reflect::MessageDescriptor) -> Option<(String, String)> {
    let is_scalar = |k: &prost_reflect::Kind| {
        use prost_reflect::Kind::*;
        matches!(
            k,
            Int32 | Int64 | Uint32 | Uint64 | Sint32 | Sint64 | Fixed32 | Fixed64 | Sfixed32
                | Sfixed64 | String | Bool
        )
    };
    let scalars: Vec<_> = input.fields().filter(|f| is_scalar(&f.kind())).collect();
    let chosen = scalars
        .iter()
        .find(|f| f.name().to_ascii_lowercase().contains("id"))
        .or_else(|| scalars.first())?;
    Some((chosen.name().to_string(), kind_type_label(&chosen.kind())))
}

/// A value-free protobuf TYPE label for a field (SEC-02: type, never value).
fn kind_type_label(kind: &prost_reflect::Kind) -> String {
    use prost_reflect::Kind::*;
    match kind {
        Int32 | Sint32 | Sfixed32 => "int32",
        Int64 | Sint64 | Sfixed64 => "int64",
        Uint32 | Fixed32 => "uint32",
        Uint64 | Fixed64 => "uint64",
        String => "string",
        Bool => "bool",
        _ => "scalar",
    }
    .to_string()
}

/// Send one synthesized peer-identity message under `identity` through the gated destructive door and
/// decode the response TRANSIENTLY. A gate-denied send ⇒ `gate_denied` (neutral, no byte left).
#[allow(clippy::too_many_arguments)]
async fn probe(
    adapter: &GrpcWebAdapter,
    harness: &Harness,
    identity: &Identity,
    endpoint: &str,
    service: &str,
    method: &str,
    body: &str,
    id_field: &str,
    expected_id: &str,
) -> Probe {
    let headers = [("x-grpc-web".to_string(), "1".to_string())];
    match harness
        .inject_proto(identity, endpoint, "application/grpc-web-text", &headers, body)
        .await
    {
        Ok(res) => {
            let outcome = GrpcWebAdapter::normalize_response(&res.body, &res.headers);
            let mut decoded_ok = false;
            let mut id_echo = None;
            if let Some(out_desc) = adapter.output_descriptor(service, method)
                && let Some(dm) = decode_data_frame(&res.body, &out_desc)
            {
                decoded_ok = true;
                id_echo = read_field_string(&dm, id_field);
            }
            // `expected_id` participates only in the transient comparison (never stored).
            let _ = expected_id;
            Probe {
                grpc_status: outcome.grpc_status,
                decoded_ok,
                id_echo,
                body: res.body,
                request: res.request,
                gate_denied: false,
            }
        }
        Err(_) => Probe {
            grpc_status: None,
            decoded_ok: false,
            id_echo: None,
            body: String::new(),
            request: ReproducibleRequest::build("POST", endpoint, Vec::new(), None),
            gate_denied: true,
        },
    }
}

/// Decode the DATA frame of a base64 `-text` response body against the OUTPUT descriptor. `None` on
/// any frame/decode miss (bounds-checked, panic-free).
fn decode_data_frame(
    body_text: &str,
    out_desc: &prost_reflect::MessageDescriptor,
) -> Option<prost_reflect::DynamicMessage> {
    use base64::Engine as _;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(body_text.trim())
        .ok()?;
    let (frames, _truncated) = GrpcWebAdapter::parse_frames(&raw);
    let data = frames.iter().find(|f| !f.is_trailer())?;
    crate::protocol::grpcweb_reflect::decode_message(out_desc, &data.data)
}

/// Read one field's value as a string TRANSIENTLY (for the ID-field cross-tenant match). The returned
/// string is used only inside [`classify`] and dropped — it never reaches a [`Finding`] or output.
fn read_field_string(dm: &prost_reflect::DynamicMessage, field: &str) -> Option<String> {
    use prost_reflect::Value;
    let v = dm.get_field_by_name(field)?;
    Some(match v.as_ref() {
        Value::String(s) => s.clone(),
        Value::I32(n) => n.to_string(),
        Value::I64(n) => n.to_string(),
        Value::U32(n) => n.to_string(),
        Value::U64(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        _ => return None,
    })
}

/// Two responses carry the SAME object iff their raw `-text` bodies are byte-identical + non-empty —
/// a strong cross-tenant witness (byte-identical protobuf ⇒ same object). Pure.
fn same_object(a: &str, b: &str) -> bool {
    !a.trim().is_empty() && a == b
}

/// The v5 cross-tenant classifier, gRPC-Web edition (pure, unit-testable). FIRE iff `trialB` decoded
/// tenant-A's object: owner OK + trialB OK + schema-typed ID-field match + byte-identical
/// distinct-tenant data, with `ctrlB2` noise-subtraction. `ctrlB2` also seeing it ⇒ globally-shared
/// ⇒ suppress. A non-zero `grpc-status` (`PERMISSION_DENIED`) / distinct data ⇒ no fire.
#[allow(clippy::too_many_arguments)]
fn classify(
    endpoint: &str,
    service: &str,
    method: &str,
    id_field: &str,
    expected_id: &str,
    owner: &Probe,
    trial: &Probe,
    ctrl: Option<&Probe>,
    ctrl_configured: bool,
    trial_label: &str,
    owner_label: &str,
) -> Option<Finding> {
    // Owner must actually hold their tenant-A object at this id (baseline).
    if owner.grpc_status != Some(0) || !owner.decoded_ok {
        return None;
    }
    // Firing negative control: PERMISSION_DENIED (or any non-OK) to trialB ⇒ enforced ⇒ no fire.
    if trial.grpc_status != Some(0) || !trial.decoded_ok {
        return None;
    }
    // Schema-typed ID-field match: the decoded response is FOR the requested tenant-A id.
    if trial.id_echo.as_deref() != Some(expected_id) || owner.id_echo.as_deref() != Some(expected_id) {
        return None;
    }
    // Distinct-tenant leak: trialB obtained byte-identical data to the owner's object.
    if !same_object(&owner.body, &trial.body) {
        return None;
    }
    // ctrlB2 noise-subtraction: a different tenant ALSO seeing identical data ⇒ globally-shared ⇒
    // NOT a cross-tenant leak ⇒ suppress (the firing negative control for shared/public objects).
    let validated = match ctrl {
        Some(c) if c.grpc_status == Some(0) && c.decoded_ok && same_object(&owner.body, &c.body) => {
            return None;
        }
        Some(_) => true, // ctrlB2 denied / distinct ⇒ isolation confirmed.
        None => false,   // ctrlB2 unconfigured ⇒ personalization not excluded (capped).
    };

    let (kind, severity, confidence, note) = if validated {
        (
            "security_boundary_violation_validated",
            Severity::High,
            Confidence::Firm,
            "ctrlB2 subtraction + schema-typed ID match confirmed",
        )
    } else if ctrl_configured {
        (
            "suspicious_access_differential",
            Severity::Medium,
            Confidence::Tentative,
            "cross-tenant differential lacks full boundary (capped Medium/Tentative)",
        )
    } else {
        (
            "suspicious_access_differential",
            Severity::Medium,
            Confidence::Tentative,
            "tenant noise-control absent — personalization not excluded (capped Medium/Tentative)",
        )
    };
    // SEC-02: evidence carries only field NAME + grpc-status + boolean verdict — NEVER a decoded value.
    let evidence = format!(
        "cross-tenant gRPC-Web BOLA at {service}/{method}: trialB='{trial_label}' read owner='{owner_label}'s \
         object via schema-typed id field '{id_field}' (grpc-status=0; cross-tenant=true); {note}"
    )
    .chars()
    .take(240)
    .collect();
    Some(Finding {
        kind: kind.to_string(),
        severity,
        confidence,
        cwe: Some(639),
        endpoint: endpoint.to_string(),
        param: id_field.to_string(),
        payload: String::new(),
        evidence,
        request: trial.request.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn probe(status: Option<i64>, decoded_ok: bool, id_echo: Option<&str>, body: &str) -> Probe {
        Probe {
            grpc_status: status,
            decoded_ok,
            id_echo: id_echo.map(str::to_string),
            body: body.to_string(),
            request: ReproducibleRequest::build("POST", "https://api.test/svc.S/M", Vec::new(), None),
            gate_denied: false,
        }
    }

    // A cross-tenant leak: owner + trialB both decode id=1 with byte-identical data; ctrlB2 denied.
    #[test]
    fn classify_fires_on_cross_tenant_witness() {
        let owner = probe(Some(0), true, Some("1"), "AAAA-tenantA-object");
        let trial = probe(Some(0), true, Some("1"), "AAAA-tenantA-object");
        let ctrl = probe(Some(7), false, None, "");
        let f = classify(
            "https://api.test/svc.S/M", "svc.S", "M", "id", "1", &owner, &trial, Some(&ctrl), true,
            "trialB", "owner",
        );
        let f = f.expect("cross-tenant witness must fire");
        assert_eq!(f.kind, "security_boundary_violation_validated");
        assert_eq!(f.param, "id");
        assert_eq!(f.cwe, Some(639));
        // SEC-02: the decoded body VALUE never enters the evidence/param.
        assert!(!f.evidence.contains("tenantA-object"), "decoded value must never enter evidence");
    }

    // Firing negative control: PERMISSION_DENIED to trialB ⇒ enforced ⇒ NO fire.
    #[test]
    fn classify_does_not_fire_on_permission_denied() {
        let owner = probe(Some(0), true, Some("1"), "AAAA-tenantA-object");
        let trial = probe(Some(7), false, None, "");
        let ctrl = probe(Some(7), false, None, "");
        assert!(
            classify("e", "s", "m", "id", "1", &owner, &trial, Some(&ctrl), true, "trialB", "owner").is_none(),
            "PERMISSION_DENIED to trialB must NOT fire"
        );
    }

    // Firing negative control: identical data across ALL tenants (ctrlB2 too) ⇒ globally-shared ⇒
    // suppressed.
    #[test]
    fn classify_suppresses_globally_shared() {
        let owner = probe(Some(0), true, Some("1"), "shared-public-object");
        let trial = probe(Some(0), true, Some("1"), "shared-public-object");
        let ctrl = probe(Some(0), true, Some("1"), "shared-public-object");
        assert!(
            classify("e", "s", "m", "id", "1", &owner, &trial, Some(&ctrl), true, "trialB", "owner").is_none(),
            "globally-shared object (ctrlB2 sees it too) must NOT fire"
        );
    }

    // Distinct-tenant data (trialB sees its OWN object, not the owner's) ⇒ NO fire.
    #[test]
    fn classify_does_not_fire_on_distinct_data() {
        let owner = probe(Some(0), true, Some("1"), "AAAA-tenantA-object");
        let trial = probe(Some(0), true, Some("1"), "BBBB-tenantB-object");
        let ctrl = probe(Some(7), false, None, "");
        assert!(
            classify("e", "s", "m", "id", "1", &owner, &trial, Some(&ctrl), true, "trialB", "owner").is_none(),
            "trialB seeing its own distinct object must NOT fire"
        );
    }
}
