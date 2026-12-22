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
use crate::detect::harness::{BodyEnd, EnumBudget, Harness, HarnessError, Identity};
use crate::detect::idor::RelationTrials;
use crate::protocol::grpcweb::GrpcWebAdapter;
use crate::protocol::{ProtocolAdapter, RecoveredOperation};
use crate::report::AttackSurface;

/// The per-endpoint RUNTIME detection status (§9.3 GRPCWEB-12) — orthogonal to the STATIC
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OracleStatus {
    /// A destructive send was denied (no `--allow-destructive`) — no byte left the process.
    PolicyBlocked,
    /// Applicable + exercised, but no cross-tenant witness — the honest clean result.
    NotObserved,
    /// No covering descriptor / undecodable response — the observe-only ceiling.
    Degraded,
    /// A fired oracle: a decoded cross-tenant witness — the honest `Supported`.
    Supported,
    /// Some probes were tested and some were not (`degraded`): the numbers by reason.
    Partial(Untested),
    /// Nothing was tested, and not only because the method or address rule refused it (`unassessed`):
    /// the numbers by reason.
    Unassessed(Untested),
    /// A fired oracle, with something not tested: `supported` with the numbers by reason.
    SupportedPartial(Untested),
}

/// An endpoint with its status and its tally (the numbers of the report row).
pub type CountedStatus = (String, OracleStatus, Untested);

/// What was not tested, by reason (the common status table). `unit` names what is counted.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Untested {
    pub unit: &'static str,
    /// Tested and judged.
    pub tested: usize,
    /// Refused by the method rule or the address rule.
    pub refused: usize,
    /// Not sent because the request limit was used up.
    pub limit: usize,
    /// Not sent or no answer: the target was not reachable.
    pub failed: usize,
    /// The answer was cut (too large, broken, timed out): not read, never "the same" or "different".
    pub cut: usize,
    /// The server answered "try later" (HTTP 408, 429, 502, 503, 504, grpc-status 8 or 14): nothing was tested.
    pub throttled: usize,
    /// The answer could not be judged: the control of the test was missing or unusable.
    pub other: usize,
    /// Not compared: no second identity was given.
    pub no_second_identity: usize,
}

impl Untested {
    /// Count one probe: tested, or by the reason it gave no answer.
    pub(crate) fn add(&mut self, gap: Option<Gap>) {
        match gap {
            None => self.tested += 1,
            Some(Gap::Refused) => self.refused += 1,
            Some(Gap::Limit) => self.limit += 1,
            Some(Gap::Failed) => self.failed += 1,
            Some(Gap::Cut) => self.cut += 1,
            Some(Gap::Throttled) => self.throttled += 1,
        }
    }

    pub fn new(unit: &'static str) -> Self {
        Self { unit, ..Self::default() }
    }

    pub fn untested(&self) -> usize {
        self.refused + self.limit + self.failed + self.cut + self.throttled + self.other + self.no_second_identity
    }

    /// The status of a family that found nothing: as today when everything was tested, `degraded` when
    /// some was, `policy_blocked` when everything was refused, `unassessed` otherwise.
    pub fn status(self) -> OracleStatus {
        if self.untested() == 0 {
            OracleStatus::NotObserved
        } else if self.tested > 0 {
            OracleStatus::Partial(self)
        } else if self.refused == self.untested() {
            OracleStatus::PolicyBlocked
        } else {
            OracleStatus::Unassessed(self)
        }
    }

    /// The status of a family that fired: `supported`, with the numbers when something was not tested.
    pub fn found_status(self) -> OracleStatus {
        if self.untested() == 0 { OracleStatus::Supported } else { OracleStatus::SupportedPartial(self) }
    }

    /// `N of M <unit> not tested (reasons)`.
    pub(crate) fn text(&self) -> String {
        let reasons: Vec<String> = [
            (self.refused, "refused by the method or address rule (--allow-destructive lifts the method rule)"),
            (self.limit, "not sent, the request limit was used up"),
            (self.failed, "not reachable"),
            (self.cut, "answer cut"),
            (self.throttled, "throttled or unavailable"),
            (self.other, "no usable control"),
            (self.no_second_identity, "no second identity given"),
        ]
        .into_iter()
        .filter(|(n, _)| *n > 0)
        .map(|(n, what)| format!("{n} {what}"))
        .collect();
        format!("{} of {} {} not tested ({})", self.untested(), self.tested + self.untested(), self.unit, reasons.join(", "))
    }
}

impl OracleStatus {
    /// The wire label of the status in the shared §9.3 vocabulary.
    pub fn label(&self) -> &'static str {
        match self {
            OracleStatus::PolicyBlocked => "policy_blocked",
            OracleStatus::NotObserved => "not_observed",
            OracleStatus::Degraded => "degraded",
            OracleStatus::Supported | OracleStatus::SupportedPartial(_) => "supported",
            OracleStatus::Partial(_) => "degraded",
            OracleStatus::Unassessed(_) => "unassessed",
        }
    }

    /// The numbers behind the label with the tally of the run: `policy_blocked` carries no numbers of
    /// its own, so its note comes from the tally (how many were refused, and by which rule).
    pub fn note_with(&self, tally: &Untested) -> String {
        if *self == OracleStatus::PolicyBlocked && tally.untested() > 0 { tally.text() } else { self.note() }
    }

    /// The numbers behind the label, by reason; empty when everything was tested.
    pub fn note(&self) -> String {
        match self {
            OracleStatus::Partial(u) | OracleStatus::Unassessed(u) | OracleStatus::SupportedPartial(u) => u.text(),
            _ => String::new(),
        }
    }
}

/// The bounded, deterministic ID window the oracle probes (RNG-free ⇒ seed-reproducible). Mirrors
/// the v5 BOLA seed ids — the owner's object is commonly at a low id, and the cross-tenant witness
/// fires when `trialB` reads it.
const ID_WINDOW: &[u64] = &[1, 2];

/// The request ceiling of the access test (the same as the mutation family's).
const ACCESS_BUDGET: usize = 128;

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
    /// The HTTP status of a whole answer (`0` when there is none).
    http: u16,
    /// Why there is no usable answer, or `None` for a whole answer.
    gap: Option<Gap>,
}

/// The server answered "try later": HTTP 408, 429, 502, 503 or 504, or grpc-status 8 or 14. Such a whole
/// answer has tested nothing. Shared with the mutation family.
pub(crate) fn is_throttled(status: Option<i64>, http: u16) -> bool {
    matches!(http, 408 | 429 | 502 | 503 | 504) || matches!(status, Some(8 | 14))
}

/// A control answer that DECIDED the isolation question: a refusal (HTTP 401, 403, 404; grpc-status
/// 5, 7) or an OK answer (the caller has already excluded "the same object"). "Try later" and
/// server faults (HTTP 5xx, grpc-status 2, 4, 13) prove nothing.
fn control_decided(c: &Probe) -> bool {
    // 401 and grpc-status 16 are no refusal of the object: an expired login of the control gives them too
    let refusal = matches!(c.http, 403 | 404) || matches!(c.grpc_status, Some(5 | 7));
    let ok = c.grpc_status == Some(0) && c.decoded_ok && (200..300).contains(&c.http);
    c.gap.is_none() && (refusal || ok)
}

/// Why a probe gave no answer that can be judged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Gap {
    /// The method rule or the address rule refused the send (no byte left).
    Refused,
    /// The request limit was used up.
    Limit,
    /// The target was not reached or did not answer.
    Failed,
    /// The answer was cut.
    Cut,
    /// The server answered "try later" ([`is_throttled`]).
    Throttled,
}

// ── Field names (shared with the mutation family) ─────────────────────────────────

/// The words of a field name: split at every non-alphanumeric, at lower-to-upper steps (`isAdmin`) and
/// before the last capital of an acronym (`HTTPRole` -> `http role`; `isADMIN` -> `is admin`; `userID`
/// -> `user id`), lowercased. `badminton` stays one word. Pure.
pub(crate) fn name_words(name: &str) -> Vec<String> {
    let chars: Vec<char> = name.chars().collect();
    let mut words: Vec<String> = Vec::new();
    for (i, &c) in chars.iter().enumerate() {
        if !c.is_alphanumeric() {
            words.push(String::new());
            continue;
        }
        let prev = i.checked_sub(1).map(|k| chars[k]);
        let next = chars.get(i + 1).copied();
        let lower_to_upper = c.is_uppercase() && prev.is_some_and(|p| p.is_lowercase() || p.is_ascii_digit());
        let acronym_end = c.is_uppercase() && prev.is_some_and(char::is_uppercase) && next.is_some_and(char::is_lowercase);
        if words.is_empty() || lower_to_upper || acronym_end {
            words.push(String::new());
        }
        words.last_mut().expect("a word was pushed").extend(c.to_lowercase());
    }
    words.retain(|w| !w.is_empty());
    words
}

/// A word without its trailing digits (`admin2` -> `admin`, `id2` -> `id`).
fn bare(word: &str) -> &str {
    word.trim_end_matches(|c: char| c.is_ascii_digit())
}

/// The word is an id: `id`, `ids` or `identifier`.
fn is_id_word(w: &str) -> bool {
    matches!(bare(w), "id" | "ids" | "identifier")
}

/// Does the name name an owner or a place by id (`owner_id`, `tenant_ids`, `group_id`, `org_id`,
/// `organization_id`, `ownerId`, `accountownerid`)? These are ids that many servers require, so the
/// retry of a refused baseline sets them (see `grpcweb_mutate`). Pure.
pub(crate) fn names_owner_or_place(name: &str) -> bool {
    let words = name_words(name);
    const OWNERS: [&str; 6] = ["owner", "tenant", "group", "org", "organization", "organisation"];
    words.iter().any(|w| {
        let w = bare(w);
        OWNERS.iter().any(|o| ["id", "ids"].iter().any(|i| w.ends_with(&format!("{o}{i}"))))
    }) || words.windows(2).any(|p| OWNERS.contains(&bare(&p[0])) && is_id_word(&p[1]))
}

/// A name for admin, role or other rights (not an owner/place id). Pure.
pub(crate) fn names_admin_role_or_rights(name: &str) -> bool {
    name_words(name).iter().any(|w| {
        let w = bare(w);
        // `admin...` but not `administration`, `administrative`; `...admin(s)`; `...administrator(s)`
        (w.starts_with("admin") && !w.starts_with("administ"))
            || w.ends_with("admin")
            || w.ends_with("admins")
            || w.contains("administrator")
            // `role`, `userrole`, `roles`, `rolename`, `roleid(s)`; not `parole`
            || (w != "parole" && (w.ends_with("role") || w.ends_with("roles")))
            || matches!(w, "rolename" | "roleid" | "roleids")
            // other names for rights
            || w.ends_with("superuser")
            || w == "accesslevel"
    }) || name_words(name).last().is_some_and(|w| matches!(bare(w), "staff" | "root" | "permission" | "permissions" | "privilege" | "privileges"))
        // `staff_id`, `root_folder_id` and `permission_id` are ordinary ids: these words count only last
        || name_words(name).windows(2).any(|p| bare(&p[0]) == "access" && bare(&p[1]) == "level")
}

/// Run the gRPC-Web BOLA/IDOR oracle over every reflection-covered endpoint. Returns the emitted
/// findings (one per fired endpoint) plus the per-endpoint runtime status (for §9.3 rendering).
pub async fn run(
    adapter: &GrpcWebAdapter,
    surface: &AttackSurface,
    relations: &RelationTrials,
    harness: &Harness,
) -> (Vec<Finding>, Vec<(String, OracleStatus)>) {
    let (findings, rows) = run_counted(adapter, surface, relations, harness).await;
    (findings, rows.into_iter().map(|(ep, st, _)| (ep, st)).collect())
}

/// [`run`] with the tally of each endpoint beside its status (the numbers of the report row).
pub async fn run_counted(
    adapter: &GrpcWebAdapter,
    surface: &AttackSurface,
    relations: &RelationTrials,
    harness: &Harness,
) -> (Vec<Finding>, Vec<CountedStatus>) {
    let mut findings = Vec::new();
    let mut statuses = Vec::new();
    // the access test counts its own requests, as the mutation family does: the smaller of 128 and
    // the request limit, so many id fields never use up the limit of the other detectors
    let budget = EnumBudget::new(match harness.config.budget_max {
        0 => ACCESS_BUDGET,
        max => max.min(ACCESS_BUDGET),
    });
    for ep in &surface.grpcweb_endpoints {
        if ep.service.is_empty() || ep.method.is_empty() {
            continue;
        }
        let mut counts = Untested::default();
        let status = scan_endpoint(adapter, relations, harness, &budget, &ep.service, &ep.method, &ep.endpoint, &mut findings, &mut counts)
            .await;
        statuses.push((ep.endpoint.clone(), status, counts));
    }
    (findings, statuses)
}

/// Oracle for one endpoint; pushes at most one finding per id field and returns the runtime status.
///
/// One comparison per id field and id (`ID_WINDOW`): the owner's answer first, the second identity
/// only after a usable owner answer, the control only after both. A comparison that got no usable
/// answer is counted once, with the reason of the first request that gave none.
#[allow(clippy::too_many_arguments)]
async fn scan_endpoint(
    adapter: &GrpcWebAdapter,
    relations: &RelationTrials,
    harness: &Harness,
    budget: &EnumBudget,
    service: &str,
    method: &str,
    endpoint: &str,
    findings: &mut Vec<Finding>,
    counts: &mut Untested,
) -> OracleStatus {
    // Degraded: no covering descriptor (reflection-off / non-grpc-go / undecodable) ⇒ observe-only.
    let Some(input) = adapter.input_descriptor(service, method) else {
        return OracleStatus::Degraded;
    };
    let id_fields = pick_id_fields(&input);
    if id_fields.is_empty() {
        return OracleStatus::Degraded;
    }
    // No 2nd identity ⇒ a cross-tenant differential cannot be assessed (a row that says nothing was compared, never a clean one).
    let Some(cross) = &relations.cross_tenant else {
        let planned = id_fields.len() * ID_WINDOW.len();
        return OracleStatus::Unassessed(Untested { unit: "comparisons", no_second_identity: planned, ..Untested::default() });
    };

    let op = RecoveredOperation {
        adapter: GrpcWebAdapter::CAPABILITY_ID.to_string(),
        id: format!("grpcweb {service}/{method}"),
        method: "POST".to_string(),
        endpoint: endpoint.to_string(),
        ..Default::default()
    };
    let mut tally = Untested::new("comparisons");
    let mut found = false;
    for id_field in &id_fields {
        for &id in ID_WINDOW {
            // ONE id field is set, every other field stays unset
            let bindings = [(id_field.clone(), id.to_string())];
            // Reuse the ONE message builder so the peer-identity frame is byte-identical to discovery.
            let Some(msg) = adapter.synthesize(&op, &bindings) else {
                return OracleStatus::Degraded;
            };
            let Some(body) = msg.body.as_deref() else {
                return OracleStatus::Degraded;
            };
            let id_str = id.to_string();
            let owner = probe(adapter, harness, budget, harness.owner(), endpoint, service, method, body, id_field, &id_str).await;
            if owner.gap.is_some() {
                tally.add(owner.gap);
                continue;
            }
            // an owner who gets no object (refused, failing) gives nothing to compare with
            if owner.grpc_status != Some(0) || !owner.decoded_ok {
                tally.other += 1;
                continue;
            }
            let trial = probe(adapter, harness, budget, &cross.trial, endpoint, service, method, body, id_field, &id_str).await;
            if trial.gap.is_some() {
                tally.add(trial.gap);
                continue;
            }
            let ctrl = match &cross.control {
                Some(c) => Some(probe(adapter, harness, budget, c, endpoint, service, method, body, id_field, &id_str).await),
                None => None,
            };
            // a control that gave no usable answer confirms no isolation, but the comparison of the
            // owner and the second identity was decided: `classify` caps the finding (Medium/Tentative)
            // and without a finding no control was needed
            tally.add(None);
            if let Some(finding) = classify(
                endpoint,
                service,
                method,
                id_field,
                &id_str,
                &owner,
                &trial,
                ctrl.as_ref(),
                cross.control.is_some(),
                &cross.trial.label,
                &harness.owner().label,
            ) {
                findings.push(finding);
                found = true;
                break; // one finding per id field
            }
        }
    }
    *counts = tally.clone();
    if found { tally.found_status() } else { tally.status() }
}

/// Ordinary words that end with `id` or `ids` and name no id.
const NOT_IDS: &[&str] = &[
    "paid", "unpaid", "prepaid", "valid", "invalid", "void", "avoid", "grid", "hybrid", "solid", "fluid", "android", "bid", "bids", "mid",
    "kid", "kids", "lid", "aid", "covid", "rapid", "said",
];

/// A word of the name is an id word (`id`, `ids`, `identifier`, `uid`, `uuid`, `guid`, or any word that
/// ends with `id` or `ids`, such as `orderid`, but not the ordinary words of [`NOT_IDS`]), or the name
/// names an owner or a place by id.
fn has_id_word(name: &str) -> bool {
    name_words(name).iter().any(|w| {
        let w = bare(w);
        matches!(w, "id" | "ids" | "identifier" | "uid" | "uuid" | "guid") || ((w.ends_with("id") || w.ends_with("ids")) && !NOT_IDS.contains(&w))
    }) || names_owner_or_place(name)
}

/// The schema-typed ID fields of the INPUT descriptor, each tested on its own. The first scalar whose
/// name contains `id` (case-insensitive), else the first scalar, is the field of the old rule; it
/// stays, so no test is lost, unless it holds no id WORD and another field does (`{paid, id}` tests
/// `id`, not `paid`). Further fields are added only when a word of the name is an id word (see
/// [`has_id_word`]): `paid`, `hidden`, `valid`, `width` contain "id" but are not ids, and each tested
/// field is written with 1 and 2 under three identities. A name for admin, role or other rights
/// ([`names_admin_role_or_rights`]) is taken as an id only when it holds an id word and the message has
/// no other id field. Empty when no other scalar field exists
/// (⇒ Degraded — nothing to differentiate on).
fn pick_id_fields(input: &prost_reflect::MessageDescriptor) -> Vec<String> {
    let is_scalar = |k: &prost_reflect::Kind| {
        use prost_reflect::Kind::*;
        matches!(
            k,
            Int32 | Int64 | Uint32 | Uint64 | Sint32 | Sint64 | Fixed32 | Fixed64 | Sfixed32
                | Sfixed64 | String | Bool
        )
    };
    // a name for rights that holds an id word (`role_id`, `staff_id`) is tested only when the message has
    // no other id field; `role` alone never
    let no_other_id = !input.fields().any(|f| is_scalar(&f.kind()) && !names_admin_role_or_rights(f.name()) && has_id_word(f.name()));
    let scalars: Vec<String> = input
        .fields()
        .filter(|f| is_scalar(&f.kind()) && (!names_admin_role_or_rights(f.name()) || (has_id_word(f.name()) && no_other_id)))
        .map(|f| f.name().to_string())
        .collect();
    let Some(old) = scalars.iter().find(|n| n.to_ascii_lowercase().contains("id")).or_else(|| scalars.first()) else {
        return Vec::new();
    };
    let with_word: Vec<String> = scalars.iter().filter(|n| has_id_word(n)).cloned().collect();
    if has_id_word(old) || with_word.is_empty() {
        let mut out = vec![old.clone()];
        out.extend(with_word.into_iter().filter(|n| n != old));
        // keep the descriptor order
        out.sort_by_key(|n| scalars.iter().position(|x| x == n));
        out
    } else {
        with_word
    }
}

/// Send one synthesized peer-identity message under `identity` through the gated destructive door and
/// decode the response TRANSIENTLY. A gate-denied send ⇒ `gate_denied` (neutral, no byte left).
#[allow(clippy::too_many_arguments)]
async fn probe(
    adapter: &GrpcWebAdapter,
    harness: &Harness,
    budget: &EnumBudget,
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
        .inject_proto_metered(identity, endpoint, "application/grpc-web-text", &headers, body, budget)
        .await
    {
        Ok(res) if res.end != BodyEnd::Complete => Probe {
            grpc_status: None,
            decoded_ok: false,
            id_echo: None,
            body: String::new(),
            request: res.request,
            http: res.status,
            gap: Some(Gap::Cut),
        },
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
            let gap = is_throttled(outcome.grpc_status, res.status).then_some(Gap::Throttled);
            Probe {
                grpc_status: outcome.grpc_status,
                decoded_ok,
                id_echo,
                body: res.body,
                request: res.request,
                http: res.status,
                gap,
            }
        }
        Err(e) => Probe {
            grpc_status: None,
            decoded_ok: false,
            id_echo: None,
            body: String::new(),
            request: ReproducibleRequest::build("POST", endpoint, Vec::new(), None),
            http: 0,
            gap: Some(match e {
                HarnessError::BudgetExhausted => Gap::Limit,
                HarnessError::Request(_) => Gap::Failed,
                HarnessError::OutOfScope(_) | HarnessError::MethodDenied { .. } | HarnessError::DestructiveUrl(_) => Gap::Refused,
            }),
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
        Some(c) if c.gap.is_none() && c.grpc_status == Some(0) && c.decoded_ok && same_object(&owner.body, &c.body) => {
            return None;
        }
        // ctrlB2 refused, or answered OK with a different object ⇒ isolation confirmed. Anything
        // else (cut, not reached, "try later", a server fault) decided nothing: capped, like no control.
        Some(c) => control_decided(c),
        None => false, // ctrlB2 unconfigured ⇒ personalization not excluded (capped).
    };
    let control_unusable = ctrl.is_some_and(|c| !control_decided(c));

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
            if control_unusable {
                "the control gave no usable answer — isolation not confirmed (capped Medium/Tentative)"
            } else {
                "cross-tenant differential lacks full boundary (capped Medium/Tentative)"
            },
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
            http: 200,
            gap: None,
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
