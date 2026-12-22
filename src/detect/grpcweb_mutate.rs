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
use crate::detect::grpcweb_oracle::{is_throttled, CountedStatus, names_admin_role_or_rights, names_owner_or_place, Gap, OracleStatus, Untested};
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
    /// The honest runtime verdict, one fixed label of the shared §9.3 vocabulary: `supported` (a fired
    /// oracle) / `not_observed` (applicable, exercised, no hit) / `degraded` (something was not
    /// tested, or no covering descriptor) / `policy_blocked` (everything refused by the method or
    /// address rule) / `unassessed` (nothing could be judged). The numbers are in `note`.
    pub status: String,
    /// What was not tested, by reason, e.g. `2 of 5 mutations not tested (2 answer cut)`; left out
    /// when everything was tested.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
    /// Which check the row belongs to: empty for the mutation family, [`BOLA_CHECK`] for the
    /// cross-tenant oracle. Left out when empty, so the mutation rows are written as they were.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub check: String,
}

/// The `check` of the rows of the cross-tenant (BOLA/IDOR) oracle; also its `--scan` name.
pub const BOLA_CHECK: &str = "grpcweb-bola";

impl GrpcWebMutateStatus {
    /// Build a row from a `(endpoint, OracleStatus)` verdict: the label in `status`, the numbers in
    /// `note`, so the mutate runtime axis reads like the reflection/import `schema_coverage` axis.
    pub fn new(endpoint: String, status: OracleStatus) -> Self {
        Self { endpoint, status: status.label().to_string(), note: status.note(), check: String::new() }
    }

    /// [`Self::new`] with the tally of the run: `policy_blocked` names how many were refused.
    pub fn with_counts(endpoint: String, status: OracleStatus, tally: &Untested) -> Self {
        Self { endpoint, status: status.label().to_string(), note: status.note_with(tally), check: String::new() }
    }

    /// The rows of the cross-tenant oracle: one for each endpoint it ran on, or, when `--scan` left
    /// it out and the surface holds a gRPC-Web endpoint, the one row that says so. Nothing for a
    /// surface without an endpoint.
    pub fn bola_rows(statuses: Vec<CountedStatus>, selected: bool, has_endpoints: bool) -> Vec<Self> {
        let tag = |mut row: Self| {
            row.check = BOLA_CHECK.to_string();
            row
        };
        if !selected {
            return if has_endpoints { vec![tag(Self::not_selected())] } else { Vec::new() };
        }
        statuses.into_iter().map(|(ep, st, tally)| tag(Self::with_counts(ep, st, &tally))).collect()
    }

    /// The row of a check that `--scan` left out.
    pub fn not_selected() -> Self {
        Self { endpoint: "*".to_string(), status: "unassessed".to_string(), note: "not selected by --scan".to_string(), check: String::new() }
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

/// The marker of this scan, used in place of a fixed text in every message the family sends: the same
/// for the whole scan (so the plan is repeatable within it), different from the markers of other
/// scans and of other detectors (one process-wide counter), always 10 characters.
fn scan_text() -> &'static str {
    static MARKER: LazyLock<String> = LazyLock::new(|| {
        crate::detect::findings::scan_marker(
            "evo",
            crate::detect::findings::next_marker_counters(1),
            crate::detect::findings::scan_nonce(),
        )
    });
    &MARKER
}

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
        Kind::String => Value::String(scan_text().to_string()),
        Kind::Bytes => Value::Bytes(Bytes::copy_from_slice(scan_text().as_bytes())),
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

/// Build the valid baseline message: every scalar field set to a benign, type-valid value, EXCEPT the
/// privileged fields, which stay unset (only the mass-assignment message sets them). Uses
/// `try_set_field` (NEVER `.unwrap`); a `SetFieldError` skips that field (honest, panic-free). Pure.
pub fn baseline_message(input: &MessageDescriptor) -> DynamicMessage {
    let mut msg = DynamicMessage::new(input.clone());
    for f in input.fields() {
        if f.is_list() || f.is_map() || is_privileged(f.name()) {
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
///
/// Order: the mass-assignment messages first (few), then the injections (Oracle A), then the
/// robustness messages (Oracle C), so that a small request limit tests the most valuable first. The
/// order inside each group is the field order of the descriptor.
pub fn plan_mutations(
    adapter: &GrpcWebAdapter,
    service: &str,
    method: &str,
    seed: u64,
) -> Vec<PlannedMutation> {
    let Some(input) = adapter.input_descriptor(service, method) else {
        return Vec::new();
    };
    plan_from(&input, &baseline_message(&input), seed)
}

/// The plan departing from `baseline` (the plain baseline, or [`ids_baseline`] for a server that
/// refused the plain one).
fn plan_from(input: &MessageDescriptor, baseline: &DynamicMessage, seed: u64) -> Vec<PlannedMutation> {
    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    let mut out: Vec<PlannedMutation> = Vec::new();
    let baseline_body = baseline.encode_to_vec();

    let scalar_fields: Vec<FieldDescriptor> = input
        .fields()
        .filter(|f| !f.is_list() && !f.is_map() && !matches!(f.kind(), Kind::Message(_)))
        .collect();

    for f in &scalar_fields {
        let name = f.name().to_string();
        let kind = f.kind();
        // The baseline leaves every privileged field unset, so a mutation of a privileged field sets
        // that field and no other.
        let privileged = is_privileged(&name);

        // Strategy 1 — schema-aware injection into String/Bytes fields (Oracle A).
        if matches!(kind, Kind::String | Kind::Bytes) {
            // SQLi: benign base + each read-safe syntax breaker.
            for br in SQLI_SYNTAX_BREAKERS {
                let payload = format!("{}{br}", scan_text());
                if let Some(frame) = typed_string_frame(baseline, f, &payload) {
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
            // the marker of the scan leads both ends: a value that an earlier scan stored (same seed,
            // so the same operands) never holds this scan's product
            let prefix = format!("{}{tag:x}a", scan_text());
            let suffix = format!("{}{tag:x}b", scan_text());
            let expr = format!("{prefix}{{{{{a}*{b}}}}}{suffix}");
            let product = format!("{prefix}{}{suffix}", a * b);
            if let Some(frame) = typed_string_frame(baseline, f, &expr) {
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
            if let Some(frame) = typed_string_frame(baseline, f, &big) {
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

        // Strategy 4 — required-field omission (Oracle C): baseline WITHOUT this one field (a privileged
        // field is already absent from the baseline: the frame would repeat it).
        if !privileged {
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

        // Strategy 6 — mass-assignment (Oracle B): set this privileged field, and only it.
        if privileged {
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
        if let Some(num) = field_number(input, &name) {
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

    // RAW-WIRE — truncated (Oracle C): one whole-message truncation of the valid baseline body. A
    // message whose fields are all privileged has an empty baseline, so it has no truncated frame (it
    // had one before the privileged fields left the baseline).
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

    // stable: the order inside a group stays the field order. An accepted mass assignment can change
    // the object or the account, so the injections into ordinary fields go first and the injections
    // into privileged text fields after it (they can depend on the state it changed).
    out.sort_by_key(|m| match m.oracle {
        OracleKind::Injection if is_privileged(&m.field) => 2,
        OracleKind::Injection => 0,
        OracleKind::MassAssignment => 1,
        OracleKind::Robustness => 3,
    });
    out
}

/// The baseline for a server that REFUSED the plain baseline: the plain baseline plus the ids that
/// name an owner or a place ([`names_owner_or_place`]: `owner_id`, `tenant_id`, `group_id`,
/// `org_id`) set to 1, because many servers refuse every message without them. `None` when the
/// message has no such field.
///
/// This is a deliberate exception to "a privileged field is set only when it is under test": it
/// writes only ids that the version before wrote into EVERY message, it never sets a name for admin
/// or role (or any other right, even when the name also names an owner or a place), and it is sent once, only after the plain baseline was refused.
fn ids_baseline(input: &MessageDescriptor) -> Option<DynamicMessage> {
    let mut msg = baseline_message(input);
    let mut any = false;
    for f in input.fields() {
        if f.is_list() || f.is_map() || !names_owner_or_place(f.name()) || names_admin_role_or_rights(f.name()) {
            continue;
        }
        let v = match f.kind() {
            Kind::String => Value::String("1".to_string()),
            Kind::Int32 | Kind::Sint32 | Kind::Sfixed32 => Value::I32(1),
            Kind::Int64 | Kind::Sint64 | Kind::Sfixed64 => Value::I64(1),
            Kind::Uint32 | Kind::Fixed32 => Value::U32(1),
            Kind::Uint64 | Kind::Fixed64 => Value::U64(1),
            _ => continue,
        };
        any |= msg.try_set_field(&f, v).is_ok();
    }
    any.then_some(msg)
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

/// Does a field name look privileged (mass-assignment sink)? Word rule: a word that starts with
/// `admin` (not `administ...`), ends with `admin(s)`, holds `administrator`, ends with `role(s)`
/// (not `parole`) or is `rolename`/`roleid(s)`; the words `superuser`, `staff`, `root`,
/// `permission(s)`, `privilege(s)`, `access level`; and owner or place ids, see
/// [`names_owner_or_place`] (`owner`, `tenant`, `group`, `org`, `organization` followed by `id`,
/// `ids`, `identifier`). `badminton`, `administration_address`, `roleplay`, `controller`, `parole`,
/// `owner`, `tenant` are ordinary. Pure.
pub fn is_privileged(name: &str) -> bool {
    names_owner_or_place(name) || names_admin_role_or_rights(name)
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
    /// A whole answer.
    Ok(Box<crate::detect::harness::HarnessResult>),
    /// The method rule or the address rule refused the send (no byte left).
    Refused,
    /// The request limit was used up.
    Limit,
    /// The target was not reached or did not answer.
    Failed,
    /// The answer was cut (too large, broken, timed out): its body is never read, only its status.
    Cut(Box<crate::detect::harness::HarnessResult>),
}

impl Sent {
    /// The reason this send gave no answer to judge, or `None` for a whole answer.
    fn gap(&self) -> Option<Gap> {
        match self {
            Sent::Ok(_) => None,
            Sent::Refused => Some(Gap::Refused),
            Sent::Limit => Some(Gap::Limit),
            Sent::Failed => Some(Gap::Failed),
            Sent::Cut(_) => Some(Gap::Cut),
        }
    }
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
        Ok(r) if r.end != crate::detect::harness::BodyEnd::Complete => Sent::Cut(Box::new(r)),
        Ok(r) => Sent::Ok(Box::new(r)),
        Err(HarnessError::MethodDenied { .. } | HarnessError::OutOfScope(_) | HarnessError::DestructiveUrl(_)) => Sent::Refused,
        Err(HarnessError::BudgetExhausted) => Sent::Limit,
        Err(HarnessError::Request(_)) => Sent::Failed,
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
    let (findings, rows) = run_counted(adapter, surface, harness, seed).await;
    (findings, rows.into_iter().map(|(ep, st, _)| (ep, st)).collect())
}

/// [`run`] with the tally of each endpoint beside its status (the numbers of the report row).
pub async fn run_counted(
    adapter: &GrpcWebAdapter,
    surface: &AttackSurface,
    harness: &Harness,
    seed: u64,
) -> (Vec<Finding>, Vec<CountedStatus>) {
    let mut findings = Vec::new();
    let mut statuses = Vec::new();
    // the request limit of the family: at most MUTATE_BUDGET, and at most `--injection-budget` when set
    let limit = match harness.config.budget_max {
        0 => MUTATE_BUDGET,
        max => max.min(MUTATE_BUDGET),
    };
    let budget = EnumBudget::new(limit);
    for ep in &surface.grpcweb_endpoints {
        if ep.service.is_empty() || ep.method.is_empty() {
            continue;
        }
        let mut counts = Untested::default();
        let status = scan_endpoint(
            adapter, harness, &budget, &ep.service, &ep.method, &ep.endpoint, seed, &mut findings, &mut counts,
        )
        .await;
        statuses.push((ep.endpoint.clone(), status, counts));
    }
    (findings, statuses)
}

/// Send the baseline: once, and once more when the answer was not whole (cut, not reached) or was
/// "try later". `None` when no whole answer came.
async fn send_baseline(harness: &Harness, budget: &EnumBudget, endpoint: &str, frame: &str) -> Option<Box<crate::detect::harness::HarnessResult>> {
    let first = send(harness, budget, endpoint, frame).await;
    let again = match &first {
        Sent::Ok(r) => {
            let (s, h) = status_of(r);
            is_throttled(s, h)
        }
        Sent::Cut(_) | Sent::Failed => true,
        Sent::Refused | Sent::Limit => false,
    };
    let last = if again { send(harness, budget, endpoint, frame).await } else { first };
    match last {
        Sent::Ok(r) => Some(r),
        _ => None,
    }
}

/// The finding kind a mutation can make (with its field it is the key of "one finding per kind and
/// field").
fn finding_kind(m: &PlannedMutation) -> &'static str {
    match (m.oracle, m.injection) {
        (OracleKind::Injection, Some(InjectionKind::Ssti)) => "grpcweb-mutate-ssti",
        (OracleKind::Injection, _) => "grpcweb-mutate-sqli",
        (OracleKind::MassAssignment, _) => "grpcweb-mutate-mass-assignment",
        (OracleKind::Robustness, _) => "grpcweb-mutate-robustness",
    }
}

/// Mutate one endpoint; pushes findings and returns the runtime status.
///
/// One baseline request (again only when its answer was not whole) serves three purposes: the benign
/// control of the SQLi differential, the without-field control of the mass-assignment test (the
/// baseline holds no privileged field), and the reference of the robustness test. When the server
/// REFUSED the baseline, it is sent once more with only the ids that name an owner or a place set
/// ([`ids_baseline`]) and used as the base of every message when the server accepts it.
///
/// The scan goes on after a finding, with at most one finding per kind and field; the row is
/// `supported` and names what was not tested.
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
    counts: &mut Untested,
) -> OracleStatus {
    // Degraded: no covering descriptor (reflection-off / import-off / undecodable) ⇒ can't mutate.
    let Some(input) = adapter.input_descriptor(service, method) else {
        return OracleStatus::Degraded;
    };
    let mut plan = plan_mutations(adapter, service, method, seed);
    if plan.is_empty() {
        return OracleStatus::Degraded;
    }

    let baseline = baseline_message(&input);
    // the message that every mutation departs from (the plain baseline, or the one with the ids)
    let mut base_frame = frame_of(&baseline);
    let mut answer = send_baseline(harness, budget, endpoint, &base_frame).await;
    let ok_of = |a: &Option<Box<crate::detect::harness::HarnessResult>>| {
        a.as_ref().is_some_and(|r| {
            let (s, h) = status_of(r);
            s == Some(0) && (200..300).contains(&h)
        })
    };
    // Refused (a whole answer that is neither OK nor "try later"): once more with the owner/place ids.
    let refused = answer.as_ref().is_some_and(|r| {
        let (s, h) = status_of(r);
        !is_throttled(s, h) && !ok_of(&answer)
    });
    if refused
        && let Some(with_ids) = ids_baseline(&input)
    {
        // the retry too is sent again once when its answer was not whole or "try later"
        let retry = send_baseline(harness, budget, endpoint, &frame_of(&with_ids)).await;
        if ok_of(&retry) {
            answer = retry;
            plan = plan_from(&input, &with_ids, seed);
            base_frame = frame_of(&with_ids);
        }
    }
    let mut baseline_ok = ok_of(&answer);
    let (baseline_status, baseline_http) = answer.as_deref().map_or((None, 0), status_of);
    // transient text of the baseline answer (the benign control of the SQLi differential)
    let baseline_text = answer.as_ref().and_then(|r| response_search_text(adapter, service, method, &r.body));
    // the privileged fields whose state shows in the baseline answer anyway (personalization)
    let control_of = |answer: &Option<Box<crate::detect::harness::HarnessResult>>| -> Vec<String> {
        match answer {
            Some(r) => input
                .fields()
                .filter(|f| is_privileged(f.name()) && privileged_value(&f.kind()).is_some())
                .map(|f| f.name().to_string())
                .filter(|n| witness_privileged(adapter, service, method, &r.body, n))
                .collect(),
            None => Vec::new(),
        }
    };
    let mut control_fields = control_of(&answer);
    // owner and place ids that were accepted without proof in the answer: one finding for the endpoint
    let mut weak_ids: Vec<Finding> = Vec::new();

    let mut tally = Untested::new("mutations");
    let mut found: std::collections::HashSet<(&'static str, String)> = std::collections::HashSet::new();
    for (i, m) in plan.iter().enumerate() {
        let key = (finding_kind(m), m.field.clone());
        if found.contains(&key) {
            continue; // a finding of this kind exists for this field
        }
        let (res, whole) = match send(harness, budget, endpoint, &m.frame).await {
            Sent::Ok(res) => (res, true),
            // a cut answer: only a robustness test reads its status, from 500 on
            Sent::Cut(res) if m.oracle == OracleKind::Robustness && baseline_ok && res.status >= 500 => (res, false),
            Sent::Limit => {
                // the limit is used up for every later send too: count them without sending
                tally.limit += plan[i..].iter().filter(|x| !found.contains(&(finding_kind(x), x.field.clone()))).count();
                break;
            }
            gap => {
                tally.add(gap.gap());
                continue;
            }
        };
        let can_judge = match m.oracle {
            // SQLi compares with the baseline answer; SSTI needs no baseline (the product is computed
            // for each probe); a cut baseline gives no control at all.
            OracleKind::Injection => m.injection == Some(InjectionKind::Ssti) || answer.is_some(),
            OracleKind::MassAssignment => answer.is_some(),
            OracleKind::Robustness => baseline_ok,
        };
        if !can_judge {
            tally.other += 1;
            continue;
        }
        let (ms, mh) = status_of(&res);
        let accepted_write = m.oracle == OracleKind::MassAssignment && ms == Some(0);
        let found_one = match m.oracle {
            OracleKind::Injection => {
                classify_injection(adapter, service, method, endpoint, m, &res, baseline_text.as_deref(), baseline_ok)
            }
            OracleKind::MassAssignment => {
                classify_mass_assignment(adapter, service, method, endpoint, m, &res, control_fields.contains(&m.field), baseline_ok)
            }
            OracleKind::Robustness => classify_robustness(endpoint, m, baseline_status, baseline_http, ms, mh),
        };
        if let Some(f) = found_one {
            // the message that made the finding was tested
            tally.add(None);
            if f.confidence == Confidence::Tentative && m.oracle == OracleKind::MassAssignment && names_owner_or_place(&m.field) {
                weak_ids.push(f);
            } else {
                findings.push(f);
            }
            found.insert(key);
        } else if m.oracle == OracleKind::Injection && !baseline_ok {
            tally.other += 1; // no finding against a refused baseline: no usable control
        } else if whole && m.oracle != OracleKind::Robustness && is_throttled(ms, mh) {
            tally.throttled += 1;
        } else {
            tally.add(None);
        }
        if accepted_write {
            // the accepted write can have changed the object or the account: the base message once
            // more is the control from now on, and when it is not OK the rest has no usable control
            answer = send_baseline(harness, budget, endpoint, &base_frame).await;
            baseline_ok = ok_of(&answer);
            control_fields = control_of(&answer);
        }
    }
    findings.extend(one_finding_for_the_ids(weak_ids));
    *counts = tally.clone();
    if !found.is_empty() {
        tally.found_status()
    } else {
        tally.status()
    }
}

/// Accepted ids of an owner or a place with no proof in the answer: one finding for the endpoint that
/// names all of the fields (names only); a single field keeps its own finding.
fn one_finding_for_the_ids(mut weak: Vec<Finding>) -> Option<Finding> {
    if weak.len() < 2 {
        return weak.pop();
    }
    let names: Vec<&str> = weak.iter().map(|f| f.param.as_str()).collect();
    let evidence = format!(
        "gRPC-Web protobuf mass-assignment: the ids of an owner or a place were accepted without proof in the answer: {} (accepted status only; the effect is not shown)",
        names.join(", ")
    )
    .chars()
    .take(240)
    .collect();
    let mut one = weak[0].clone();
    one.param = names.join(",");
    one.evidence = evidence;
    Some(one)
}

// ── Finding builders (SEC-02: names + status + verdict + OUR payload/product ONLY) ─

/// Oracle A — build a SQLi/SSTI finding (Firm). SEC-02: evidence carries the field NAME, the ENGINE
/// LABEL (SQLi) / OUR product (SSTI), and a boolean verdict — never a decoded response value.
#[allow(clippy::too_many_arguments)]
fn classify_injection(
    adapter: &GrpcWebAdapter,
    service: &str,
    method: &str,
    endpoint: &str,
    m: &PlannedMutation,
    res: &crate::detect::harness::HarnessResult,
    baseline_search: Option<&str>,
    control_ok: bool,
) -> Option<Finding> {
    let trial = response_search_text(adapter, service, method, &res.body)?;
    let benign = baseline_search.unwrap_or("");
    let (s, _h) = status_of(res);
    match m.injection? {
        InjectionKind::Sqli => {
            let engine = mutate_injection_verdict(&m.payload, benign, &trial)?;
            // Firm only against a control that answered 2xx with grpc-status 0
            let (severity, confidence, verdict) =
                if control_ok { (Severity::High, Confidence::Firm, "firm") } else { (Severity::Medium, Confidence::Tentative, "tentative: the baseline was not answered OK") };
            let evidence = format!(
                "gRPC-Web protobuf-body SQLi at {service}/{method}: field '{}' — DBMS error \
                 fingerprint ({engine}) present under injection, ABSENT from the benign control \
                 (differential + reflection-excluded); grpc-status={}; verdict={verdict}",
                m.field,
                s.map(|n| n.to_string()).unwrap_or_else(|| "?".to_string()),
            )
            .chars()
            .take(240)
            .collect();
            Some(Finding {
                kind: "grpcweb-mutate-sqli".to_string(),
                severity,
                confidence,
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
#[allow(clippy::too_many_arguments)]
fn classify_mass_assignment(
    adapter: &GrpcWebAdapter,
    service: &str,
    method: &str,
    endpoint: &str,
    m: &PlannedMutation,
    res: &crate::detect::harness::HarnessResult,
    control_witnessed: bool,
    control_ok: bool,
) -> Option<Finding> {
    let (s, _h) = status_of(res);
    let with_accepted = s == Some(0);
    let with_witnessed = witness_privileged(adapter, service, method, &res.body, &m.field);
    let mut verdict = mutate_mass_assignment_verdict(with_witnessed, control_witnessed, with_accepted);
    // Firm only against a control that answered 2xx with grpc-status 0
    if verdict == MassAssignVerdict::Firm && !control_ok {
        verdict = MassAssignVerdict::Tentative;
    }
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
    "h2grpc"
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
            end: crate::detect::harness::BodyEnd::Complete,
            request: ReproducibleRequest::build("POST", "https://t/store.Store/Search", Vec::new(), None),
            headers: Vec::new(),
            final_url: "https://t/store.Store/Search".to_string(),
            #[cfg(feature = "h2probe")]
            version: "HTTP/1.1".to_string(),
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
        let finding = classify_injection(&adapter, "store.Store", "Search", "https://t/store.Store/Search", &m, &res, Some("\u{1f}ok"), true)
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
