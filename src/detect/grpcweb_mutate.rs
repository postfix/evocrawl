//! Protobuf-body mutation/fuzzing detection family for gRPC-Web (MUTATE-01..05, v18.0 P103, Leg 3).
//!
//! The milestone crux: turn the honest `mutate = PolicyBlocked` §9.3 row into a REAL destructive-
//! gated detection family with firing oracles + discriminating negative controls. Runs in the
//! `Command::Scan` detect path where the recovered / imported `DescriptorPool`s (v17 reflection OR
//! P102 `--grpc-descriptor` import), the gated destructive door, and `--allow-destructive` coexist.
//!
//! ## Two realization paths (MUTATE-01, ✎MAJOR-4 — `try_set_field` REJECTS a wrong-variant Value so
//! it cannot alone produce type-confusion/truncation)
//! - **TYPED:** [`GrpcWebAdapter::input_descriptor`] → [`DynamicMessage`] → `try_set_field(strategy)`
//!   (non-panicking, `SetFieldError` handled — NEVER `.unwrap`) → `encode_to_vec` →
//!   [`GrpcWebAdapter::encode_text_frame`] → [`Harness::inject_proto_metered`]. Strategies 1–6:
//!   string-injection corpus, boundary scalars, enum-out-of-range, required-field omission,
//!   oversized[capped], mass-assignment.
//! - **RAW-WIRE:** [`GrpcWebAdapter::proto_body_set_field`] / a hand-built frame + post-encode byte
//!   truncation for type-confusion & truncated (whose robustness verdict lands in Oracle C).
//!
//! ## Reuse, not duplication (feature-graph boundary)
//! `proto-grpcweb-mutate = ["proto-grpcweb-reflect","discover"]` does NOT enable `inject`, and
//! `src/detect/sqli.rs`/`ssti.rs` are `#[cfg(feature = "inject")]`-gated (adding `inject` would break
//! the "zero new crate over reflect+discover" pin). So — exactly as [`crate::detect::grpcweb_oracle`]
//! reuses ONLY the v5 cross-tenant METHODOLOGY — the injection oracle here reuses the sqli.rs/ssti.rs
//! METHODOLOGY + curated corpus (DBMS error-fingerprint differential; arithmetic-product
//! materialization). `regex`/`rand`/`rand_chacha` are non-optional DEFAULT-graph crates, so the
//! ported logic adds ZERO crate to the mutate graph.
//!
//! ## Safety + honesty
//! Every send rides [`Harness::inject_proto_metered`] — the reserved-[`EnumBudget`] sibling of the
//! EXISTING destructive `inject_proto` door (SAME `Locus::ProtoBody`, SAME 5-gate chain with gate-2
//! destructive ENFORCED). `PolicyBlocked` without `--allow-destructive` (gate-2 denies pre-send, no
//! byte leaves); the reserved partition never starves the shared detect budget; probes are
//! ChaCha-seeded DETERMINISTIC + bounded (capped payloads, one-shot). `no_smuggle` untouched (this
//! module names no h2 token). The runtime per-family status is a [`OracleStatus`] verdict; the STATIC
//! §9.3 `mutate` row stays its honest `PolicyBlocked` ceiling.
//!
//! **SEC-02 (decoded VALUE redaction):** decoded response field VALUES are read TRANSIENTLY here for
//! the differential match and are NEVER stored — the emitted [`Finding`] cites only field NAMES,
//! `grpc-status`, the boolean verdict, and our OWN authored payload / computed product.

use std::sync::LazyLock;

use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha8Rng;
use regex::Regex;

use prost_reflect::bytes::Bytes;
use prost_reflect::prost::Message as _;
use prost_reflect::{DynamicMessage, FieldDescriptor, Kind, MessageDescriptor, ReflectMessage, Value};

use crate::detect::findings::{Confidence, Finding, ReproducibleRequest, Severity};
use crate::detect::grpcweb_oracle::OracleStatus;
use crate::detect::harness::{EnumBudget, Harness, HarnessError};
use crate::protocol::grpcweb::GrpcWebAdapter;
use crate::report::AttackSurface;

/// Default deterministic seed — a fixed seed makes the seeded mutation frames reproducible across
/// runs (the determinism test asserts same seed ⇒ same frames), while random operands defeat a page
/// that happens to contain a fixed product. `"MUT3"`.
pub const DEFAULT_SEED: u64 = 0x4D55_5433;

/// The reserved mutation-probe budget partition ceiling (bounded, non-starving: draws from an OWN
/// [`EnumBudget`], never the shared detect budget — MUTATE-01). Capped so a mutation pass never
/// amplifies traffic against the target.
const MUTATE_BUDGET: usize = 128;

/// One row of the RUNTIME per-endpoint gRPC-Web protobuf-body-mutation status axis (§9.3 mutate
/// runtime axis, OUT-20). SEPARATE from the STATIC `adapter_capabilities` `mutate` row, which stays
/// its honest `PolicyBlocked` ceiling. Surfaced on [`crate::detect::ScanReport`] after `run_scan` so
/// the mutate runtime verdict round-trips across JSON/NDJSON/SARIF — never silently omitted, never a
/// false clean. Carries engine facts ONLY (the endpoint URL + the honest [`OracleStatus`] label),
/// NEVER a decoded response value (SEC-02).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct GrpcWebMutateStatus {
    /// The gRPC-Web endpoint URL the mutation family exercised.
    pub endpoint: String,
    /// The honest runtime verdict in the shared §9.3 vocabulary: `supported` (a fired oracle) /
    /// `not_observed` (applicable, exercised, no hit) / `degraded` (no covering descriptor —
    /// nothing to mutate) / `policy_blocked` (no `--allow-destructive`; gate-2 denied, no byte left).
    pub status: String,
}

impl GrpcWebMutateStatus {
    /// Build a row from a `(endpoint, OracleStatus)` verdict, mapping the status through the shared
    /// §9.3 label vocabulary so the mutate runtime axis reads identically to the reflection/import
    /// runtime `schema_coverage` axis.
    pub fn new(endpoint: String, status: OracleStatus) -> Self {
        Self { endpoint, status: oracle_status_label(status).to_string() }
    }
}

/// The honest §9.3 wire label for an [`OracleStatus`] (matches the `CapabilityStatus::as_str`
/// vocabulary the runtime reflection/import `schema_coverage` axis uses).
fn oracle_status_label(status: OracleStatus) -> &'static str {
    match status {
        OracleStatus::PolicyBlocked => "policy_blocked",
        OracleStatus::NotObserved => "not_observed",
        OracleStatus::Degraded => "degraded",
        OracleStatus::Supported => "supported",
    }
}

/// Oversized payload cap (bytes) — bounded, NO amplification (MUTATE-01 capped payloads).
const OVERSIZED_CAP: usize = 4096;

/// Read-safe syntax-break characters that provoke a DBMS parse error when concatenated into a SQL
/// context — the sqli.rs corpus, ported (feature-graph boundary). Fixed order ⇒ deterministic.
const SQLI_SYNTAX_BREAKERS: &[&str] = &["'", "\"", ")", "`", "\\"];

/// Curated per-engine DBMS error fingerprints — the sqli.rs `SQL_ERRORS` corpus (sqlmap
/// `errors.xml` / HackTricks), ported here because `sqli.rs` is `inject`-gated and unavailable in the
/// mutate graph. Anchored/structured so a generic 500 cannot match. Compiled once; the engine label
/// rides the finding evidence (our-side classification — never a decoded response value).
static SQL_ERRORS: LazyLock<Vec<(&'static str, Regex)>> = LazyLock::new(|| {
    let pats: &[(&str, &str)] = &[
        ("mysql", r"You have an error in your SQL syntax"),
        ("mysql", r"check the manual that corresponds to your (MySQL|MariaDB) server version"),
        ("mysql", r"com\.mysql\.jdbc"),
        ("mysql", r"MySqlException"),
        ("mysql", r"valid MySQL result"),
        ("postgres", r"PSQLException"),
        ("postgres", r"ERROR:\s+syntax error at or near"),
        ("postgres", r"unterminated quoted string"),
        ("postgres", r"pg_query\(\)"),
        ("mssql", r"Unclosed quotation mark after the character string"),
        ("mssql", r"Incorrect syntax near"),
        ("mssql", r"System\.Data\.SqlClient\.SqlException"),
        ("mssql", r"Microsoft OLE DB Provider for SQL Server"),
        ("oracle", r"ORA-\d{5}"),
        ("oracle", r"quoted string not properly terminated"),
        ("sqlite", r"SQLITE_ERROR"),
        ("sqlite", r"unrecognized token"),
        ("sqlite", r"sqlite3\.OperationalError"),
        ("sqlite", r"SQLite3::"),
    ];
    pats.iter()
        .map(|(eng, p)| (*eng, Regex::new(p).expect("static regex")))
        .collect()
});

/// The privileged field-name fragments Oracle B *sets* (mass-assignment / field-level authz). A field
/// whose lowercased name contains any of these is a candidate privileged sink (CWE-915/639).
const PRIVILEGED_FIELDS: &[&str] = &["is_admin", "isadmin", "admin", "role", "owner_id", "tenant_id"];

// ── Strategy engine (MUTATE-01) ──────────────────────────────────────────────────

/// A realized mutation strategy (§9 MUTATE-01). The TYPED strategies ride `try_set_field`; the
/// RAW-WIRE strategies (`TypeConfusion`/`Truncated`) ride the hand-built-frame path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Strategy {
    /// Strategy 1 — schema-aware injection payloads into a `String`/`Bytes` field (Oracle A).
    StringInjection,
    /// Strategy 2 — boundary scalars (`i32::MAX`, `i64::MIN`, `u64::MAX`, `0`) (Oracle C).
    BoundaryScalar,
    /// Strategy 3 — enum-out-of-range (`try_set_field` accepts any i32 for an enum) (Oracle C).
    EnumOutOfRange,
    /// Strategy 4 — required-field omission (build the message WITHOUT a field) (Oracle C).
    RequiredOmission,
    /// Strategy 5 — oversized[capped] string (Oracle C).
    Oversized,
    /// Strategy 6 — mass-assignment: set a privileged field the client omits (Oracle B).
    MassAssignment,
    /// RAW-WIRE — type-confusion: encode a field with the WRONG wire type (Oracle C).
    TypeConfusion,
    /// RAW-WIRE — truncated: a valid frame with the trailing bytes chopped off (Oracle C).
    Truncated,
}

/// Which oracle interprets a mutation's response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OracleKind {
    /// Oracle A — schema-aware injection (SQLi/SSTI).
    Injection,
    /// Oracle B — mass-assignment / field-level authz.
    MassAssignment,
    /// Oracle C — robustness / 500-differential fuzz.
    Robustness,
}

/// The injection sub-kind (Oracle A).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InjectionKind {
    /// SQLi (CWE-89) — DBMS error-fingerprint differential.
    Sqli,
    /// SSTI (CWE-1336) — arithmetic-product materialization.
    Ssti,
}

/// One planned, realized mutation — its authored payload + the exact grpc-web-text frame to send.
/// Deterministic given the seed (the determinism test asserts same seed ⇒ same `frame`s).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedMutation {
    pub strategy: Strategy,
    pub oracle: OracleKind,
    /// The mutated field NAME (empty for whole-message raw-wire mutations).
    pub field: String,
    /// OUR authored payload / marker (safe to surface — never a decoded value). For SSTI this is
    /// `prefix|product|suffix` so the oracle can look for the materialized product.
    pub payload: String,
    /// The base64 `application/grpc-web-text` frame to send through the gated door.
    pub frame: String,
    /// Injection sub-kind (only meaningful for [`OracleKind::Injection`]).
    pub injection: Option<InjectionKind>,
}

/// A benign, type-valid [`Value`] for a scalar field kind — the baseline the mutations depart from.
/// `None` for message/group fields (never baseline-set). Pure.
fn benign_value(kind: &Kind) -> Option<Value> {
    Some(match kind {
        Kind::String => Value::String("evocrawl".to_string()),
        Kind::Bytes => Value::Bytes(Bytes::from_static(b"evocrawl")),
        Kind::Bool => Value::Bool(true),
        Kind::Int32 | Kind::Sint32 | Kind::Sfixed32 => Value::I32(1),
        Kind::Int64 | Kind::Sint64 | Kind::Sfixed64 => Value::I64(1),
        Kind::Uint32 | Kind::Fixed32 => Value::U32(1),
        Kind::Uint64 | Kind::Fixed64 => Value::U64(1),
        Kind::Float => Value::F32(1.0),
        Kind::Double => Value::F64(1.0),
        Kind::Enum(_) => Value::EnumNumber(0),
        Kind::Message(_) => return None,
    })
}

/// Build the valid baseline message: every scalar field set to a benign, type-valid value. Uses
/// `try_set_field` (NEVER `.unwrap`); a `SetFieldError` skips that field (honest, panic-free). Pure.
pub fn baseline_message(input: &MessageDescriptor) -> DynamicMessage {
    let mut msg = DynamicMessage::new(input.clone());
    for f in input.fields() {
        if f.is_list() || f.is_map() {
            continue;
        }
        if let Some(v) = benign_value(&f.kind()) {
            let _ = msg.try_set_field(&f, v); // graceful: never panics on a rejected variant
        }
    }
    msg
}

/// Encode a [`DynamicMessage`] to a base64 grpc-web-text frame (TYPED path terminal step). Pure.
fn frame_of(msg: &DynamicMessage) -> String {
    GrpcWebAdapter::encode_text_frame(&msg.encode_to_vec())
}

/// The boundary scalars for a numeric field kind (Oracle C strategy 2). Empty for non-numeric.
fn boundary_values(kind: &Kind) -> Vec<Value> {
    match kind {
        Kind::Int32 | Kind::Sint32 | Kind::Sfixed32 => {
            vec![Value::I32(i32::MAX), Value::I32(i32::MIN), Value::I32(0)]
        }
        Kind::Int64 | Kind::Sint64 | Kind::Sfixed64 => {
            vec![Value::I64(i64::MAX), Value::I64(i64::MIN)]
        }
        Kind::Uint32 | Kind::Fixed32 => vec![Value::U32(u32::MAX), Value::U32(0)],
        Kind::Uint64 | Kind::Fixed64 => vec![Value::U64(u64::MAX)],
        _ => Vec::new(),
    }
}

/// The first field number (proto tag) for a field name, for the RAW-WIRE path. Pure.
fn field_number(input: &MessageDescriptor, name: &str) -> Option<u32> {
    input.get_field_by_name(name).map(|f| f.number())
}

/// RAW-WIRE type-confusion (MUTATE-01 raw path): hand-build a frame that encodes field `field_num`
/// with the WRONG protobuf wire type (a numeric/varint field emitted length-delimited, or a
/// string/bytes field emitted as a varint) — a decode error `try_set_field` structurally cannot
/// express. Pure, panic-free.
pub fn type_confusion_frame(field_num: u32, was_varint: bool) -> String {
    let mut payload: Vec<u8> = Vec::new();
    if was_varint {
        // Numeric field emitted as wire-type 2 (length-delimited) — wrong type on the wire.
        crate::protocol::grpcweb_reflect::put_varint(&mut payload, (u64::from(field_num) << 3) | 2);
        let junk = b"xx";
        crate::protocol::grpcweb_reflect::put_varint(&mut payload, junk.len() as u64);
        payload.extend_from_slice(junk);
    } else {
        // String/bytes field emitted as wire-type 0 (varint) — wrong type on the wire.
        crate::protocol::grpcweb_reflect::put_varint(&mut payload, u64::from(field_num) << 3);
        crate::protocol::grpcweb_reflect::put_varint(&mut payload, 123);
    }
    GrpcWebAdapter::encode_text_frame(&payload)
}

/// RAW-WIRE truncation (MUTATE-01 raw path): take a valid encoded protobuf body and chop off the
/// trailing byte, then re-frame — a partial message the server must reject cleanly. Pure.
pub fn truncated_frame(valid_body: &[u8]) -> String {
    let end = valid_body.len().saturating_sub(1);
    GrpcWebAdapter::encode_text_frame(&valid_body[..end])
}

/// Build the deterministic, bounded mutation plan for `<service>/<method>` (MUTATE-01). Returns the
/// realized frames (TYPED via `try_set_field` + RAW-WIRE) for every applicable strategy, seeded by
/// `seed` (same seed ⇒ identical `frame`s — the determinism guarantee). `None`-covered ops yield an
/// empty plan (honest — nothing to mutate). Pure + net-free (no send here).
pub fn plan_mutations(
    adapter: &GrpcWebAdapter,
    service: &str,
    method: &str,
    seed: u64,
) -> Vec<PlannedMutation> {
    let Some(input) = adapter.input_descriptor(service, method) else {
        return Vec::new();
    };
    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    let mut out: Vec<PlannedMutation> = Vec::new();
    let baseline = baseline_message(&input);
    let baseline_body = baseline.encode_to_vec();

    let scalar_fields: Vec<FieldDescriptor> = input
        .fields()
        .filter(|f| !f.is_list() && !f.is_map() && !matches!(f.kind(), Kind::Message(_)))
        .collect();

    for f in &scalar_fields {
        let name = f.name().to_string();
        let kind = f.kind();

        // Strategy 1 — schema-aware injection into String/Bytes fields (Oracle A).
        if matches!(kind, Kind::String | Kind::Bytes) {
            // SQLi: benign base + each read-safe syntax breaker.
            for br in SQLI_SYNTAX_BREAKERS {
                let payload = format!("evocrawl{br}");
                if let Some(frame) = typed_string_frame(&baseline, f, &payload) {
                    out.push(PlannedMutation {
                        strategy: Strategy::StringInjection,
                        oracle: OracleKind::Injection,
                        field: name.clone(),
                        payload,
                        frame,
                        injection: Some(InjectionKind::Sqli),
                    });
                }
            }
            // SSTI: arithmetic-product polyglot with seeded operands + per-probe markers.
            let (a, b) = (rng.random_range(100..1000u32), rng.random_range(100..1000u32));
            let tag = rng.random::<u32>();
            let prefix = format!("EVOMUT{tag:x}a");
            let suffix = format!("EVOMUT{tag:x}b");
            let expr = format!("{prefix}{{{{{a}*{b}}}}}{suffix}");
            let product = format!("{prefix}{}{suffix}", a * b);
            if let Some(frame) = typed_string_frame(&baseline, f, &expr) {
                out.push(PlannedMutation {
                    strategy: Strategy::StringInjection,
                    oracle: OracleKind::Injection,
                    field: name.clone(),
                    payload: product, // the materialized product the oracle looks for (ours)
                    frame,
                    injection: Some(InjectionKind::Ssti),
                });
            }
            // Strategy 5 — oversized[capped] (Oracle C).
            let big = "A".repeat(OVERSIZED_CAP);
            if let Some(frame) = typed_string_frame(&baseline, f, &big) {
                out.push(PlannedMutation {
                    strategy: Strategy::Oversized,
                    oracle: OracleKind::Robustness,
                    field: name.clone(),
                    payload: format!("<oversized:{OVERSIZED_CAP}B>"),
                    frame,
                    injection: None,
                });
            }
        }

        // Strategy 2 — boundary scalars (Oracle C).
        for bv in boundary_values(&kind) {
            let mut m = baseline.clone();
            if m.try_set_field(f, bv.clone()).is_ok() {
                out.push(PlannedMutation {
                    strategy: Strategy::BoundaryScalar,
                    oracle: OracleKind::Robustness,
                    field: name.clone(),
                    payload: format!("{bv:?}"),
                    frame: frame_of(&m),
                    injection: None,
                });
            }
        }

        // Strategy 3 — enum-out-of-range (try_set_field accepts any i32 for an enum; Oracle C).
        if matches!(kind, Kind::Enum(_)) {
            let mut m = baseline.clone();
            if m.try_set_field(f, Value::EnumNumber(2_147_483_647)).is_ok() {
                out.push(PlannedMutation {
                    strategy: Strategy::EnumOutOfRange,
                    oracle: OracleKind::Robustness,
                    field: name.clone(),
                    payload: "enum=2147483647".to_string(),
                    frame: frame_of(&m),
                    injection: None,
                });
            }
        }

        // Strategy 4 — required-field omission (Oracle C): baseline WITHOUT this one field.
        {
            let mut m = baseline.clone();
            m.clear_field(f);
            out.push(PlannedMutation {
                strategy: Strategy::RequiredOmission,
                oracle: OracleKind::Robustness,
                field: name.clone(),
                payload: format!("<omit:{name}>"),
                frame: frame_of(&m),
                injection: None,
            });
        }

        // Strategy 6 — mass-assignment (Oracle B): set a privileged field the client omits.
        if is_privileged(&name) {
            let mut m = baseline.clone();
            if let Some(v) = privileged_value(&kind)
                && m.try_set_field(f, v).is_ok()
            {
                out.push(PlannedMutation {
                    strategy: Strategy::MassAssignment,
                    oracle: OracleKind::MassAssignment,
                    field: name.clone(),
                    payload: format!("<set-privileged:{name}>"),
                    frame: frame_of(&m),
                    injection: None,
                });
            }
        }

        // RAW-WIRE — type-confusion (Oracle C).
        if let Some(num) = field_number(&input, &name) {
            let was_varint = matches!(
                kind,
                Kind::Int32
                    | Kind::Sint32
                    | Kind::Sfixed32
                    | Kind::Int64
                    | Kind::Sint64
                    | Kind::Sfixed64
                    | Kind::Uint32
                    | Kind::Fixed32
                    | Kind::Uint64
                    | Kind::Fixed64
                    | Kind::Bool
                    | Kind::Enum(_)
            );
            out.push(PlannedMutation {
                strategy: Strategy::TypeConfusion,
                oracle: OracleKind::Robustness,
                field: name.clone(),
                payload: format!("<wire-confusion:{name}>"),
                frame: type_confusion_frame(num, was_varint),
                injection: None,
            });
        }
    }

    // RAW-WIRE — truncated (Oracle C): one whole-message truncation of the valid baseline body.
    if !baseline_body.is_empty() {
        out.push(PlannedMutation {
            strategy: Strategy::Truncated,
            oracle: OracleKind::Robustness,
            field: String::new(),
            payload: "<truncated-frame>".to_string(),
            frame: truncated_frame(&baseline_body),
            injection: None,
        });
    }

    out
}

/// Set one string/bytes field to `payload` on a clone of the baseline (TYPED path). `Bytes` fields
/// take the payload's raw bytes. `None` on a rejected variant (graceful; never `.unwrap`). Pure.
fn typed_string_frame(baseline: &DynamicMessage, f: &FieldDescriptor, payload: &str) -> Option<String> {
    let mut m = baseline.clone();
    let v = match f.kind() {
        Kind::String => Value::String(payload.to_string()),
        Kind::Bytes => Value::Bytes(Bytes::copy_from_slice(payload.as_bytes())),
        _ => return None,
    };
    m.try_set_field(f, v).ok()?;
    Some(frame_of(&m))
}

/// A privileged-elevation [`Value`] for a field kind (Oracle B): the "elevated" state a mass-
/// assignment attempts to set. Pure.
fn privileged_value(kind: &Kind) -> Option<Value> {
    Some(match kind {
        Kind::Bool => Value::Bool(true),
        Kind::String => Value::String("admin".to_string()),
        Kind::Int32 | Kind::Sint32 | Kind::Sfixed32 => Value::I32(1),
        Kind::Int64 | Kind::Sint64 | Kind::Sfixed64 => Value::I64(1),
        Kind::Uint32 | Kind::Fixed32 => Value::U32(1),
        Kind::Uint64 | Kind::Fixed64 => Value::U64(1),
        Kind::Enum(_) => Value::EnumNumber(1),
        _ => return None,
    })
}

/// Does a lowercased field name look privileged (mass-assignment sink)? Pure.
fn is_privileged(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    PRIVILEGED_FIELDS.iter().any(|p| lower.contains(p))
}

// ── Oracle A — schema-aware injection (MUTATE-02, CWE-89 / CWE-1336) ──────────────

/// **Firm SQLi (CWE-89)** iff a DBMS error fingerprint matches the trial's (transiently-decoded)
/// response text, is ABSENT from the benign-value control response (differential — kills a page that
/// merely prints SQL prose), AND does NOT match our own payload (reflection-exclusion). Returns the
/// ENGINE LABEL (our-side classification) — never a decoded response value (SEC-02). Pure.
#[inline(never)]
pub fn mutate_injection_verdict(
    payload: &str,
    benign_resp: &str,
    trial_resp: &str,
) -> Option<&'static str> {
    let engine = match_sql_error(trial_resp)?;
    // Differential: the same fingerprint must NOT appear in the benign control.
    if match_sql_error(benign_resp).is_some() {
        return None;
    }
    // Reflection-exclusion: our payload must not itself carry a SQL-error string.
    if match_sql_error(payload).is_some() {
        return None;
    }
    Some(engine)
}

/// Match the curated DBMS error corpus against `text`, returning the first engine label. Pure.
fn match_sql_error(text: &str) -> Option<&'static str> {
    SQL_ERRORS
        .iter()
        .find(|(_, re)| re.is_match(text))
        .map(|(eng, _)| *eng)
}

/// **Firm SSTI (CWE-1336)** iff the materialized `product` marker (`prefix<a*b>suffix`) is present in
/// the (transiently-decoded) response — the engine EVALUATED the arithmetic. The echo control (the
/// literal `prefix{{a*b}}suffix` reflected verbatim) does NOT fire, because the seeded product
/// differs from the literal expression. `product` is OUR computed value (safe to surface). Pure.
pub fn mutate_ssti_fires(product_marker: &str, resp: &str) -> bool {
    !product_marker.is_empty() && resp.contains(product_marker)
}

// ── Oracle B — mass-assignment / field-level authz (MUTATE-03, CWE-915/639) ───────

/// The mass-assignment verdict (Oracle B).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MassAssignVerdict {
    /// Witnessed the privileged field took effect AND the without-field control did not — the
    /// decoded schema-typed witness. **Firm.**
    Firm,
    /// A weaker signal (witnessed but the control also shows it, or accepted-status only) — capped
    /// **Tentative** (personalization / shared-default not excluded).
    Tentative,
    /// No witness — the honest clean result.
    Clean,
}

/// **Firm** iff a decoded schema-typed field proves the privileged mutation took effect
/// (`with_witnessed`) AND the without-field control does NOT (`control_witnessed == false`); else
/// **Tentative** when the with-field probe was accepted but the witness is not exclusive; else
/// **Clean**. Pure — takes only booleans (never a decoded value). Pure.
#[inline(never)]
pub fn mutate_mass_assignment_verdict(
    with_witnessed: bool,
    control_witnessed: bool,
    with_accepted: bool,
) -> MassAssignVerdict {
    if with_witnessed && !control_witnessed {
        MassAssignVerdict::Firm
    } else if with_witnessed || (with_accepted && !control_witnessed) {
        MassAssignVerdict::Tentative
    } else {
        MassAssignVerdict::Clean
    }
}

// ── Oracle C — robustness / 500-differential fuzz (MUTATE-04, CWE-20/248) ─────────

/// The robustness verdict (Oracle C).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RobustnessVerdict {
    /// A `grpc-status 13` / HTTP 500 where the valid baseline returned `0`/OK — a **Tentative**
    /// finding (a 500 is a symptom, never Firm from a status code alone).
    Finding,
    /// The mutated probe was handled as gracefully as the baseline — clean.
    Clean,
    /// The baseline ITSELF errored — the differential cannot be assessed. **Degraded.**
    Degraded,
}

/// Robustness differential (Oracle C). `Degraded` when the baseline itself is not a clean `0`/OK.
/// Otherwise a mutated `grpc-status 13` OR HTTP 500 ⇒ `Finding` (Tentative ceiling); else `Clean`.
/// Pure.
#[inline(never)]
pub fn mutate_robustness_verdict(
    baseline_status: Option<i64>,
    baseline_http: u16,
    mutated_status: Option<i64>,
    mutated_http: u16,
) -> RobustnessVerdict {
    let baseline_ok = baseline_status == Some(0) && (200..300).contains(&baseline_http);
    if !baseline_ok {
        return RobustnessVerdict::Degraded;
    }
    let mutated_error = mutated_status == Some(13) || mutated_http >= 500;
    if mutated_error {
        RobustnessVerdict::Finding
    } else {
        RobustnessVerdict::Clean
    }
}

// ── Transient response reader (SEC-02: values read, never emitted) ────────────────

/// Concatenate the response's decoded string/bytes field VALUES + the trailer `grpc-message` into a
/// transient search string for the injection differential. **SEC-02:** the returned string is used
/// ONLY inside the pure verdicts and dropped by the caller — it NEVER reaches a [`Finding`] or
/// output. `None` on an undecodable body. Bounds-checked, panic-free.
fn response_search_text(
    adapter: &GrpcWebAdapter,
    service: &str,
    method: &str,
    body_text: &str,
) -> Option<String> {
    use base64::Engine as _;
    let mut text = String::new();
    // Trailer grpc-message (where a gRPC error string commonly surfaces).
    if let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(body_text.trim()) {
        let (frames, _t) = GrpcWebAdapter::parse_frames(&raw);
        if let Some(tr) = frames.iter().find(|f| f.is_trailer()) {
            text.push_str(&String::from_utf8_lossy(&tr.data));
        }
        // Decoded DATA-frame string fields (transient).
        if let Some(out_desc) = adapter.output_descriptor(service, method)
            && let Some(data) = frames.iter().find(|f| !f.is_trailer())
            && let Some(dm) = crate::protocol::grpcweb_reflect::decode_message(&out_desc, &data.data)
        {
            append_string_values(&dm, &mut text);
        }
    }
    if text.is_empty() { None } else { Some(text) }
}

/// Append every String/Bytes field value of a decoded message to `sink` (TRANSIENT — SEC-02: the
/// caller drops `sink`; nothing here reaches a Finding). Pure.
fn append_string_values(dm: &DynamicMessage, sink: &mut String) {
    for f in dm.descriptor().fields() {
        if let Some(v) = dm.get_field_by_name(f.name()) {
            match v.as_ref() {
                Value::String(s) => {
                    sink.push('\u{1f}');
                    sink.push_str(s);
                }
                Value::Bytes(b) => {
                    sink.push('\u{1f}');
                    sink.push_str(&String::from_utf8_lossy(b));
                }
                _ => {}
            }
        }
    }
}

/// Witness a privileged field's decoded state (Oracle B): TRUE iff the decoded response carries the
/// field set to a non-default (elevated) value. **SEC-02:** the value is read TRANSIENTLY to compute
/// the boolean and dropped — never emitted. Bounds-checked, panic-free.
fn witness_privileged(
    adapter: &GrpcWebAdapter,
    service: &str,
    method: &str,
    body_text: &str,
    field: &str,
) -> bool {
    use base64::Engine as _;
    let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(body_text.trim()) else {
        return false;
    };
    let (frames, _t) = GrpcWebAdapter::parse_frames(&raw);
    let Some(out_desc) = adapter.output_descriptor(service, method) else {
        return false;
    };
    let Some(data) = frames.iter().find(|f| !f.is_trailer()) else {
        return false;
    };
    let Some(dm) = crate::protocol::grpcweb_reflect::decode_message(&out_desc, &data.data) else {
        return false;
    };
    let Some(v) = dm.get_field_by_name(field) else {
        return false;
    };
    // Elevated iff a non-default value (transient boolean; the value itself never leaves).
    match v.as_ref() {
        Value::Bool(b) => *b,
        Value::String(s) => !s.is_empty(),
        Value::I32(n) => *n != 0,
        Value::I64(n) => *n != 0,
        Value::U32(n) => *n != 0,
        Value::U64(n) => *n != 0,
        Value::EnumNumber(n) => *n != 0,
        _ => false,
    }
}

// ── Send + orchestration ──────────────────────────────────────────────────────────

/// The outcome of one gated send.
enum Sent {
    Ok(Box<crate::detect::harness::HarnessResult>),
    /// The gate denied the send (`PolicyBlocked` — no `--allow-destructive`) or a bounded stop.
    GateDenied,
    /// A transport error (neutral — no observation).
    Failed,
}

/// Send one mutation frame through the RESERVED-budget destructive door (gate-2 enforced). No byte
/// leaves without `--allow-destructive`.
async fn send(harness: &Harness, budget: &EnumBudget, endpoint: &str, frame: &str) -> Sent {
    let headers = [("x-grpc-web".to_string(), "1".to_string())];
    match harness
        .inject_proto_metered(
            harness.owner(),
            endpoint,
            "application/grpc-web-text",
            &headers,
            frame,
            budget,
        )
        .await
    {
        Ok(r) => Sent::Ok(Box::new(r)),
        Err(HarnessError::MethodDenied { .. }) => Sent::GateDenied,
        Err(_) => Sent::Failed,
    }
}

/// The status-bearing summary the trailer/header `grpc-status` + HTTP code of a response.
fn status_of(res: &crate::detect::harness::HarnessResult) -> (Option<i64>, u16) {
    let outcome = GrpcWebAdapter::normalize_response(&res.body, &res.headers);
    (outcome.grpc_status, res.status)
}

/// Run the gRPC-Web protobuf-body mutation family over every descriptor-covered endpoint
/// (MUTATE-01..05). Returns the emitted findings + the per-endpoint RUNTIME status (§9.3 mutate
/// runtime axis). Every send rides the reserved-budget destructive door; without
/// `--allow-destructive` each endpoint is `PolicyBlocked` (gate-2 denies, no byte leaves).
pub async fn run(
    adapter: &GrpcWebAdapter,
    surface: &AttackSurface,
    harness: &Harness,
    seed: u64,
) -> (Vec<Finding>, Vec<(String, OracleStatus)>) {
    let mut findings = Vec::new();
    let mut statuses = Vec::new();
    let budget = EnumBudget::new(MUTATE_BUDGET);
    for ep in &surface.grpcweb_endpoints {
        if ep.service.is_empty() || ep.method.is_empty() {
            continue;
        }
        let status = scan_endpoint(
            adapter, harness, &budget, &ep.service, &ep.method, &ep.endpoint, seed, &mut findings,
        )
        .await;
        statuses.push((ep.endpoint.clone(), status));
    }
    (findings, statuses)
}

/// Mutate one endpoint; pushes findings and returns the runtime status.
#[allow(clippy::too_many_arguments)]
async fn scan_endpoint(
    adapter: &GrpcWebAdapter,
    harness: &Harness,
    budget: &EnumBudget,
    service: &str,
    method: &str,
    endpoint: &str,
    seed: u64,
    findings: &mut Vec<Finding>,
) -> OracleStatus {
    // Degraded: no covering descriptor (reflection-off / import-off / undecodable) ⇒ can't mutate.
    let Some(input) = adapter.input_descriptor(service, method) else {
        return OracleStatus::Degraded;
    };
    let plan = plan_mutations(adapter, service, method, seed);
    if plan.is_empty() {
        return OracleStatus::Degraded;
    }

    // Baseline valid send (the injection / mass-assignment control + the robustness reference).
    let baseline = baseline_message(&input);
    let baseline_frame = frame_of(&baseline);
    let (baseline_status, baseline_http, mut policy_blocked) = match send(harness, budget, endpoint, &baseline_frame).await {
        Sent::Ok(r) => {
            let (s, h) = status_of(&r);
            (s, h, false)
        }
        Sent::GateDenied => (None, 0, true),
        Sent::Failed => (None, 0, false),
    };
    let baseline_search = if policy_blocked {
        None
    } else {
        // Baseline decoded text (benign control for the injection differential).
        // (A gate-denied baseline never gets here.)
        send_and_search(adapter, harness, budget, service, method, endpoint, &baseline_frame).await
    };

    let mut observed_any = !policy_blocked;

    // The without-field mass-assignment control (built once): baseline WITHOUT any privileged field.
    let control_witness = mass_assignment_control(adapter, harness, budget, service, method, endpoint, &input, &mut policy_blocked).await;

    for m in &plan {
        match send(harness, budget, endpoint, &m.frame).await {
            Sent::GateDenied => {
                policy_blocked = true;
                continue;
            }
            Sent::Failed => continue,
            Sent::Ok(res) => {
                observed_any = true;
                match m.oracle {
                    OracleKind::Injection => {
                        if let Some(f) = classify_injection(adapter, service, method, endpoint, m, &res, baseline_search.as_deref()) {
                            findings.push(f);
                            return OracleStatus::Supported;
                        }
                    }
                    OracleKind::MassAssignment => {
                        if let Some(f) = classify_mass_assignment(adapter, service, method, endpoint, m, &res, control_witness) {
                            findings.push(f);
                            return OracleStatus::Supported;
                        }
                    }
                    OracleKind::Robustness => {
                        let (ms, mh) = status_of(&res);
                        if let Some(f) = classify_robustness(endpoint, m, baseline_status, baseline_http, ms, mh) {
                            findings.push(f);
                            return OracleStatus::Supported;
                        }
                    }
                }
            }
        }
    }

    if !observed_any && policy_blocked {
        OracleStatus::PolicyBlocked
    } else {
        OracleStatus::NotObserved
    }
}

/// Send a frame and return its transient decoded search text (for the injection differential).
#[allow(clippy::too_many_arguments)]
async fn send_and_search(
    adapter: &GrpcWebAdapter,
    harness: &Harness,
    budget: &EnumBudget,
    service: &str,
    method: &str,
    endpoint: &str,
    frame: &str,
) -> Option<String> {
    match send(harness, budget, endpoint, frame).await {
        Sent::Ok(r) => response_search_text(adapter, service, method, &r.body),
        _ => None,
    }
}

/// The without-field mass-assignment control: send the baseline WITHOUT any privileged field and
/// witness whether the privileged state STILL appears (a default/personalization — NOT a leak).
#[allow(clippy::too_many_arguments)]
async fn mass_assignment_control(
    adapter: &GrpcWebAdapter,
    harness: &Harness,
    budget: &EnumBudget,
    service: &str,
    method: &str,
    endpoint: &str,
    input: &MessageDescriptor,
    policy_blocked: &mut bool,
) -> bool {
    // Find a privileged field to witness in the OUTPUT (if any); else the control is vacuously clean.
    let Some(field) = input
        .fields()
        .map(|f| f.name().to_string())
        .find(|n| is_privileged(n))
    else {
        return false;
    };
    let mut m = baseline_message(input);
    if let Some(fd) = input.get_field_by_name(&field) {
        m.clear_field(&fd);
    }
    match send(harness, budget, endpoint, &frame_of(&m)).await {
        Sent::Ok(r) => witness_privileged(adapter, service, method, &r.body, &field),
        Sent::GateDenied => {
            *policy_blocked = true;
            false
        }
        Sent::Failed => false,
    }
}

// ── Finding builders (SEC-02: names + status + verdict + OUR payload/product ONLY) ─

/// Oracle A — build a SQLi/SSTI finding (Firm). SEC-02: evidence carries the field NAME, the ENGINE
/// LABEL (SQLi) / OUR product (SSTI), and a boolean verdict — never a decoded response value.
fn classify_injection(
    adapter: &GrpcWebAdapter,
    service: &str,
    method: &str,
    endpoint: &str,
    m: &PlannedMutation,
    res: &crate::detect::harness::HarnessResult,
    baseline_search: Option<&str>,
) -> Option<Finding> {
    let trial = response_search_text(adapter, service, method, &res.body)?;
    let benign = baseline_search.unwrap_or("");
    let (s, _h) = status_of(res);
    match m.injection? {
        InjectionKind::Sqli => {
            let engine = mutate_injection_verdict(&m.payload, benign, &trial)?;
            let evidence = format!(
                "gRPC-Web protobuf-body SQLi at {service}/{method}: field '{}' — DBMS error \
                 fingerprint ({engine}) present under injection, ABSENT from the benign control \
                 (differential + reflection-excluded); grpc-status={}; verdict=firm",
                m.field,
                s.map(|n| n.to_string()).unwrap_or_else(|| "?".to_string()),
            )
            .chars()
            .take(240)
            .collect();
            Some(Finding {
                kind: "grpcweb-mutate-sqli".to_string(),
                severity: Severity::High,
                confidence: Confidence::Firm,
                cwe: Some(89),
                endpoint: endpoint.to_string(),
                param: m.field.clone(),
                payload: m.payload.clone(),
                evidence,
                request: res.request.clone(),
            })
        }
        InjectionKind::Ssti => {
            if !mutate_ssti_fires(&m.payload, &trial) {
                return None;
            }
            let evidence = format!(
                "gRPC-Web protobuf-body SSTI at {service}/{method}: field '{}' — the arithmetic \
                 product materialized in the decoded response (engine evaluated the expression, not \
                 an echo); grpc-status={}; verdict=firm",
                m.field,
                s.map(|n| n.to_string()).unwrap_or_else(|| "?".to_string()),
            )
            .chars()
            .take(240)
            .collect();
            Some(Finding {
                kind: "grpcweb-mutate-ssti".to_string(),
                severity: Severity::High,
                confidence: Confidence::Firm,
                cwe: Some(1336),
                endpoint: endpoint.to_string(),
                param: m.field.clone(),
                payload: m.payload.clone(), // our product marker (safe to surface)
                evidence,
                request: res.request.clone(),
            })
        }
    }
}

/// Oracle B — build a mass-assignment finding. Firm iff witnessed + control clean; else Tentative.
/// SEC-02: field NAME + grpc-status + verdict only.
fn classify_mass_assignment(
    adapter: &GrpcWebAdapter,
    service: &str,
    method: &str,
    endpoint: &str,
    m: &PlannedMutation,
    res: &crate::detect::harness::HarnessResult,
    control_witnessed: bool,
) -> Option<Finding> {
    let (s, _h) = status_of(res);
    let with_accepted = s == Some(0);
    let with_witnessed = witness_privileged(adapter, service, method, &res.body, &m.field);
    let verdict = mutate_mass_assignment_verdict(with_witnessed, control_witnessed, with_accepted);
    let (severity, confidence, note) = match verdict {
        MassAssignVerdict::Firm => (
            Severity::High,
            Confidence::Firm,
            "privileged field took effect in the decoded response AND the without-field control did not",
        ),
        MassAssignVerdict::Tentative => (
            Severity::Medium,
            Confidence::Tentative,
            "privileged field accepted but witness not exclusive (personalization/default not excluded)",
        ),
        MassAssignVerdict::Clean => return None,
    };
    let evidence = format!(
        "gRPC-Web protobuf mass-assignment at {service}/{method}: privileged field '{}' set by the \
         client — {note}; grpc-status={}",
        m.field,
        s.map(|n| n.to_string()).unwrap_or_else(|| "?".to_string()),
    )
    .chars()
    .take(240)
    .collect();
    Some(Finding {
        kind: "grpcweb-mutate-mass-assignment".to_string(),
        severity,
        confidence,
        cwe: Some(915),
        endpoint: endpoint.to_string(),
        param: m.field.clone(),
        payload: m.payload.clone(),
        evidence,
        request: res.request.clone(),
    })
}

/// Oracle C — build a robustness finding (Tentative ceiling). SEC-02: strategy + field + status only.
fn classify_robustness(
    endpoint: &str,
    m: &PlannedMutation,
    baseline_status: Option<i64>,
    baseline_http: u16,
    mutated_status: Option<i64>,
    mutated_http: u16,
) -> Option<Finding> {
    match mutate_robustness_verdict(baseline_status, baseline_http, mutated_status, mutated_http) {
        RobustnessVerdict::Finding => {
            let cwe = 20;
            let evidence = format!(
                "gRPC-Web protobuf robustness at {endpoint}: {:?} of field '{}' elicited \
                 grpc-status={}/http={} where the valid baseline returned 0/OK — server-side fault \
                 (Tentative: a status is a symptom, never Firm)",
                m.strategy,
                m.field,
                mutated_status.map(|n| n.to_string()).unwrap_or_else(|| "?".to_string()),
                mutated_http,
            )
            .chars()
            .take(240)
            .collect();
            Some(Finding {
                kind: "grpcweb-mutate-robustness".to_string(),
                severity: Severity::Low,
                confidence: Confidence::Tentative,
                cwe: Some(cwe),
                endpoint: endpoint.to_string(),
                param: m.field.clone(),
                payload: m.payload.clone(),
                evidence,
                request: ReproducibleRequest::build("POST", endpoint, Vec::new(), None),
            })
        }
        RobustnessVerdict::Clean | RobustnessVerdict::Degraded => None,
    }
}

// ── SEC-19 caller-scope negative control (test-bypass feature only) ───────────────

/// NEGATIVE CONTROL — proves the SEC-19 caller-scope scan in `tests/sec_regression.rs` FIRES on any
/// out-of-door reach to the walled native-h2 transport. The scan bans the bare `h2grpc` identifier
/// across `src/**` EXCEPT {`src/detect/harness.rs`, `src/transport/**`}; this module is a NON-exempt
/// caller, so the planted reference below is counted ONLY under `--features test-bypass`. The
/// transport is reachable solely through `Harness::inject_h2_reflect` (finalized P105 — returns a
/// NON-transport type); a direct caller reference is the exact bypass this control models.
#[cfg(feature = "test-bypass")]
pub fn _h2grpc_caller_scope_control() -> &'static str {
    let _walled = "h2grpc";
    _walled
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── Oracle A (SQLi) — differential + reflection-exclusion ────────────────────
    #[test]
    fn sqli_fires_on_differential_error() {
        let trial = "\u{1f}ERROR:  syntax error at or near \"'\"";
        let benign = "\u{1f}ok";
        assert_eq!(mutate_injection_verdict("evocrawl'", benign, trial), Some("postgres"));
    }

    #[test]
    fn sqli_control_does_not_fire_when_baseline_also_errors() {
        // FIRING CONTROL: the fingerprint appears in BOTH ⇒ not a differential ⇒ no fire.
        let both = "\u{1f}ORA-00933: SQL command not properly ended";
        assert!(mutate_injection_verdict("evocrawl'", both, both).is_none());
    }

    #[test]
    fn sqli_control_does_not_fire_on_clean_response() {
        assert!(mutate_injection_verdict("evocrawl'", "\u{1f}ok", "\u{1f}welcome").is_none());
    }

    // ── Oracle A (SSTI) — product materialization vs echo ────────────────────────
    #[test]
    fn ssti_fires_on_materialized_product() {
        let product = "EVOMUT7fa439476EVOMUT7fb"; // prefix<product>suffix
        assert!(mutate_ssti_fires(product, &format!("\u{1f}{product}")));
    }

    #[test]
    fn ssti_control_does_not_fire_on_echo() {
        // FIRING CONTROL: the literal expression echoed verbatim (no product) ⇒ no fire.
        let product = "EVOMUT7fa439476EVOMUT7fb";
        let echo = "\u{1f}EVOMUT7fa{{659*666}}EVOMUT7fb";
        assert!(!mutate_ssti_fires(product, echo));
    }

    // ── Oracle B (mass-assignment) ───────────────────────────────────────────────
    #[test]
    fn mass_assignment_firm_when_witnessed_and_control_clean() {
        assert_eq!(mutate_mass_assignment_verdict(true, false, true), MassAssignVerdict::Firm);
    }

    #[test]
    fn mass_assignment_tentative_when_control_also_witnesses() {
        // FIRING CONTROL: the without-field control ALSO shows the state ⇒ default ⇒ capped Tentative.
        assert_eq!(mutate_mass_assignment_verdict(true, true, true), MassAssignVerdict::Tentative);
    }

    #[test]
    fn mass_assignment_clean_when_not_witnessed() {
        assert_eq!(mutate_mass_assignment_verdict(false, false, false), MassAssignVerdict::Clean);
    }

    // ── Oracle C (robustness) ────────────────────────────────────────────────────
    #[test]
    fn robustness_finding_on_500_differential() {
        assert_eq!(mutate_robustness_verdict(Some(0), 200, Some(13), 200), RobustnessVerdict::Finding);
        assert_eq!(mutate_robustness_verdict(Some(0), 200, None, 500), RobustnessVerdict::Finding);
    }

    #[test]
    fn robustness_clean_when_mutation_handled() {
        // FIRING CONTROL: the mutated probe is handled as gracefully as the baseline ⇒ no fire.
        assert_eq!(mutate_robustness_verdict(Some(0), 200, Some(0), 200), RobustnessVerdict::Clean);
    }

    #[test]
    fn robustness_degraded_when_baseline_errors() {
        assert_eq!(mutate_robustness_verdict(Some(13), 200, Some(13), 200), RobustnessVerdict::Degraded);
    }

    // ── SEC-02 redaction hygiene — a decoded response VALUE never enters evidence ─────
    /// Build a net-free descriptor pool covering `store.Store/Search`:
    ///   SearchRequest { string q = 1 }  SearchResponse { string msg = 1 }
    fn sec02_pool() -> prost_reflect::DescriptorPool {
        use prost_reflect::prost::Message as _;
        use prost_reflect::prost_types::{
            DescriptorProto, FieldDescriptorProto, FileDescriptorProto, FileDescriptorSet,
            MethodDescriptorProto, ServiceDescriptorProto,
            field_descriptor_proto::{Label, Type},
        };
        let sfield = |name: &str| FieldDescriptorProto {
            name: Some(name.to_string()),
            number: Some(1),
            label: Some(Label::Optional as i32),
            r#type: Some(Type::String as i32),
            ..Default::default()
        };
        let fdp = FileDescriptorProto {
            name: Some("store.proto".to_string()),
            package: Some("store".to_string()),
            message_type: vec![
                DescriptorProto { name: Some("SearchRequest".to_string()), field: vec![sfield("q")], ..Default::default() },
                DescriptorProto { name: Some("SearchResponse".to_string()), field: vec![sfield("msg")], ..Default::default() },
            ],
            service: vec![ServiceDescriptorProto {
                name: Some("Store".to_string()),
                method: vec![MethodDescriptorProto {
                    name: Some("Search".to_string()),
                    input_type: Some(".store.SearchRequest".to_string()),
                    output_type: Some(".store.SearchResponse".to_string()),
                    ..Default::default()
                }],
                ..Default::default()
            }],
            syntax: Some("proto3".to_string()),
            ..Default::default()
        };
        prost_reflect::DescriptorPool::decode(FileDescriptorSet { file: vec![fdp] }.encode_to_vec().as_slice())
            .expect("valid FDS ⇒ pool")
    }

    #[test]
    fn sec02_injection_finding_never_carries_decoded_response_value() {
        // A response whose decoded `msg` field carries a DBMS error fingerprint AND a secret sentinel.
        const SECRET: &str = "SECRET_TENANT_VALUE_XYZ";
        let pool = sec02_pool();
        let out = pool
            .get_message_by_name("store.SearchResponse")
            .expect("output descriptor");
        let mut resp = DynamicMessage::new(out);
        let msg_field = resp.descriptor().get_field_by_name("msg").unwrap();
        resp.set_field(
            &msg_field,
            Value::String(format!("ORA-00933: SQL command not properly ended -- {SECRET}")),
        );
        let body = frame_of(&resp);

        let adapter = GrpcWebAdapter::with_reflect_pools(vec![
            crate::protocol::grpcweb_reflect::ReflectedService { service: "store.Store".to_string(), pool },
        ]);
        let res = crate::detect::harness::HarnessResult {
            status: 200,
            body,
            request: ReproducibleRequest::build("POST", "https://t/store.Store/Search", Vec::new(), None),
            headers: Vec::new(),
            final_url: "https://t/store.Store/Search".to_string(),
        };
        let m = PlannedMutation {
            strategy: Strategy::StringInjection,
            oracle: OracleKind::Injection,
            field: "q".to_string(),
            payload: "evocrawl'".to_string(),
            frame: String::new(),
            injection: Some(InjectionKind::Sqli),
        };
        // benign control is clean ⇒ the differential fires (Firm SQLi).
        let finding = classify_injection(&adapter, "store.Store", "Search", "https://t/store.Store/Search", &m, &res, Some("\u{1f}ok"))
            .expect("differential SQL error ⇒ a Firm finding");
        assert_eq!(finding.confidence, Confidence::Firm);
        assert_eq!(finding.cwe, Some(89));
        // SEC-02: the decoded response VALUE (the secret) is NEVER in the evidence / payload / param.
        assert!(!finding.evidence.contains(SECRET), "SEC-02: decoded value leaked into evidence");
        assert!(!finding.payload.contains(SECRET), "SEC-02: decoded value leaked into payload");
        assert!(!finding.param.contains(SECRET), "SEC-02: decoded value leaked into param");
        // The evidence carries only our-side facts: the field NAME + the engine LABEL + verdict.
        assert!(finding.evidence.contains("oracle") && finding.evidence.contains("'q'"));
    }
}
