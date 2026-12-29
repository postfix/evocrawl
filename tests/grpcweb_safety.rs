//! What the gRPC-Web write tests do to the target (security-v6-34, -35, -37) and what their status
//! rows say (the common status table). Net-free: an in-process server that decodes the frames.
//!
//!   cargo test --features proto-grpcweb-mutate --test grpcweb_safety
#![cfg(feature = "proto-grpcweb-mutate")]

#[path = "cut_server/mod.rs"]
mod cut_server;

use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use prost_reflect::prost::Message as _;
use prost_reflect::prost_types::{
    DescriptorProto, EnumDescriptorProto, EnumValueDescriptorProto, FieldDescriptorProto, FileDescriptorProto, FileDescriptorSet,
    MethodDescriptorProto, ServiceDescriptorProto,
    field_descriptor_proto::{Label, Type},
};
use prost_reflect::{DescriptorPool, DynamicMessage, Value};

use cut_server::{Req, Resp};
use evocrawl::detect::grpcweb_mutate::{self, GrpcWebMutateStatus};
use evocrawl::detect::grpcweb_oracle::{self, OracleStatus, Untested};
use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
use evocrawl::detect::idor::{RelationTrial, RelationTrials};
use evocrawl::protocol::grpcweb::GrpcWebAdapter;
use evocrawl::protocol::grpcweb_reflect::ReflectedService;
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::report::{AttackSurface, PageEntry};
use evocrawl::scope::Scope;

const SVC: &str = "store.Store";

fn field(name: &str, number: i32, kind: Type) -> FieldDescriptorProto {
    FieldDescriptorProto { name: Some(name.into()), number: Some(number), label: Some(Label::Optional as i32), r#type: Some(kind as i32), ..Default::default() }
}

/// `UpdateUser{ string id; string name; bool is_admin; Role role }` -> `UpdateUserResponse{ string msg; bool is_admin; Role role }`
/// and `GetItem{ int64 id }` -> `Item{ int64 id; string owner }`.
fn pool_with(extra_request_fields: Vec<FieldDescriptorProto>) -> DescriptorPool {
    let mut role = field("role", 4, Type::Enum);
    role.type_name = Some(".store.Role".into());
    let mut request_fields = vec![field("id", 1, Type::String), field("name", 2, Type::String), field("is_admin", 3, Type::Bool), role.clone()];
    request_fields.extend(extra_request_fields);
    let mut response_role = role;
    response_role.number = Some(3);
    response_role.name = Some("role".into());
    let method = |name: &str, input: &str, output: &str| MethodDescriptorProto {
        name: Some(name.into()),
        input_type: Some(format!(".store.{input}")),
        output_type: Some(format!(".store.{output}")),
        ..Default::default()
    };
    let fdp = FileDescriptorProto {
        name: Some("store.proto".into()),
        package: Some("store".into()),
        enum_type: vec![EnumDescriptorProto {
            name: Some("Role".into()),
            value: vec![
                EnumValueDescriptorProto { name: Some("USER".into()), number: Some(0), ..Default::default() },
                EnumValueDescriptorProto { name: Some("ADMIN".into()), number: Some(1), ..Default::default() },
            ],
            ..Default::default()
        }],
        message_type: vec![
            DescriptorProto { name: Some("UpdateUserRequest".into()), field: request_fields, ..Default::default() },
            DescriptorProto {
                name: Some("UpdateUserResponse".into()),
                field: vec![field("msg", 1, Type::String), field("is_admin", 2, Type::Bool), response_role],
                ..Default::default()
            },
            DescriptorProto { name: Some("GetItemRequest".into()), field: vec![field("id", 1, Type::Int64)], ..Default::default() },
            DescriptorProto { name: Some("Item".into()), field: vec![field("id", 1, Type::Int64), field("owner", 2, Type::String)], ..Default::default() },
        ],
        service: vec![ServiceDescriptorProto {
            name: Some("Store".into()),
            method: vec![method("UpdateUser", "UpdateUserRequest", "UpdateUserResponse"), method("GetItem", "GetItemRequest", "Item")],
            ..Default::default()
        }],
        syntax: Some("proto3".into()),
        ..Default::default()
    };
    DescriptorPool::decode(FileDescriptorSet { file: vec![fdp] }.encode_to_vec().as_slice()).unwrap()
}

fn adapter_for(pool: DescriptorPool, base: &str, method: &str) -> (GrpcWebAdapter, AttackSurface) {
    let adapter = GrpcWebAdapter::with_reflect_pools(vec![ReflectedService { service: SVC.into(), pool }]);
    let mut surface = AttackSurface {
        seed: base.into(),
        target_revision: Default::default(),
        rest_operations: Vec::new(),
        graphql_operations: Vec::new(),
        ws_endpoints: Vec::new(),
        soap_operations: Vec::new(),
        grpcweb_endpoints: Vec::new(),
        asyncapi_channels: Vec::new(),
        stopped_reason: evocrawl::crawl::StopReason::Completed,
        pages: vec![PageEntry { url: format!("{base}/{SVC}/{method}"), status: 200, auth_state: "authenticated".into() }],
        forms: vec![],
        endpoints: vec![],
        discovered_endpoints: vec![],
        evo: Default::default(),
        evo_fidelity: None,
        #[cfg(feature = "proto")]
        declared_invariants: Vec::new(),
        #[cfg(feature = "multistep")]
        declared_flows: Vec::new(),
        #[cfg(feature = "secretscan")]
        secret_findings: Vec::new(),
        #[cfg(feature = "secretscan")]
        secret_coverage: Default::default(),
        #[cfg(feature = "secretscan")]
        secret_scanned_bodies: 0,
        #[cfg(feature = "secretscan")]
        secret_literal_scripts: 0,
        #[cfg(feature = "secretscan")]
        secret_literal_incomplete: false,
    };
    GrpcWebAdapter::enrich_surface(&mut surface);
    (adapter, surface)
}

fn harness(base: &str, allow_destructive: bool, limit: usize) -> Harness {
    let seed = url::Url::parse(base).unwrap();
    Harness {
        config: Arc::new(ScanConfig {
            scope: Scope::new(&seed, &[], &[], &[]),
            allow_destructive,
            destructive_blocklist: vec![],
            rate_limiter: HostRateLimiter::new(0),
            budget: Arc::new(AtomicUsize::new(if limit == 0 { usize::MAX } else { limit })),
            budget_max: limit,
        }),
        identity: Arc::new(Identity::anonymous().unwrap()),
    }
}

/// One grpc-web-text answer: a data frame and a trailer frame.
fn answer(message: &[u8], status: u32, text: &str) -> String {
    let mut raw = vec![0u8];
    raw.extend((message.len() as u32).to_be_bytes());
    raw.extend(message);
    let trailer = format!("grpc-status: {status}\r\ngrpc-message: {text}\r\n");
    raw.push(0x80);
    raw.extend((trailer.len() as u32).to_be_bytes());
    raw.extend(trailer.as_bytes());
    B64.encode(raw)
}

/// The message in a request body (grpc-web-text), decoded against `desc`; `None` for a frame that is no
/// message of this type (the raw-wire mutations).
fn decoded(body: &str, desc: &prost_reflect::MessageDescriptor) -> Option<DynamicMessage> {
    let raw = B64.decode(body.trim()).ok()?;
    let payload = raw.get(5..)?;
    DynamicMessage::decode(desc.clone(), payload).ok()
}

fn holds_privileged_value(msg: &DynamicMessage) -> bool {
    msg.get_field_by_name("is_admin").is_some_and(|v| v.as_bool() == Some(true))
        || msg.get_field_by_name("role").is_some_and(|v| matches!(v.as_ref(), Value::EnumNumber(n) if *n != 0))
}

/// The privileged fields a message sets (a value other than the default).
fn privileged_set(msg: &DynamicMessage) -> Vec<String> {
    msg.fields().map(|(f, _)| f.name().to_string()).filter(|n| grpcweb_mutate::is_privileged(n)).collect()
}

/// `UpdateUser{ string id; string name; string role; string owner_id }`: the privileged fields are texts.
fn pool_text_privileged() -> DescriptorPool {
    let mut pool = pool_with(vec![]);
    let mut fdp = pool.file_descriptor_protos().next().unwrap().clone();
    fdp.message_type[0].field = vec![field("id", 1, Type::String), field("name", 2, Type::String), field("role", 3, Type::String), field("owner_id", 4, Type::String)];
    pool = DescriptorPool::decode(FileDescriptorSet { file: vec![fdp] }.encode_to_vec().as_slice()).unwrap();
    pool
}

type Log = Arc<Mutex<Vec<String>>>;

/// Serve UpdateUser: record every request body, answer with `reply`.
async fn serve_update(reply: impl Fn(&Req, Option<&DynamicMessage>) -> Resp + Send + Sync + 'static) -> (String, Log, prost_reflect::MessageDescriptor) {
    serve_pool(pool_with(vec![]), reply).await
}

async fn serve_pool(pool: DescriptorPool, reply: impl Fn(&Req, Option<&DynamicMessage>) -> Resp + Send + Sync + 'static) -> (String, Log, prost_reflect::MessageDescriptor) {
    let desc = pool.get_message_by_name("store.UpdateUserRequest").unwrap();
    let log: Log = Arc::default();
    let (seen, d) = (log.clone(), desc.clone());
    let base = cut_server::spawn(move |req: &Req| {
        seen.lock().unwrap().push(req.body.clone());
        reply(req, decoded(&req.body, &d).as_ref())
    })
    .await;
    (base, log, desc)
}

/// Status 0 for every message but the one that holds a privileged value (denied): no oracle fires.
fn ok(_: &Req, msg: Option<&DynamicMessage>) -> Resp {
    let status = if msg.is_some_and(holds_privileged_value) { 7 } else { 0 };
    cut_server::whole(&answer(&[], status, ""))
}

/// The row as one text, `label: note`: the assertions below read the label and the numbers together.
fn row(status: OracleStatus) -> String {
    let row = GrpcWebMutateStatus::new("e".into(), status);
    if row.note.is_empty() { row.status } else { format!("{}: {}", row.status, row.note) }
}

// ── security-v6-34: privileged fields stay unset ─────────────────────────────────────────────────

#[tokio::test]
async fn a_frame_sets_at_most_one_privileged_field() {
    for limit in [0, 500] {
        let (base, log, desc) = serve_update(ok).await;
        let (adapter, surface) = adapter_for(pool_with(vec![]), &base, "UpdateUser");
        let (findings, _) = grpcweb_mutate::run(&adapter, &surface, &harness(&base, true, limit), 1).await;
        assert!(findings.is_empty(), "{findings:?}");
        let bodies = log.lock().unwrap().clone();
        let mut with_one = 0;
        for (i, b) in bodies.iter().enumerate() {
            let Some(m) = decoded(b, &desc) else { continue };
            let set = privileged_set(&m);
            assert!(set.len() <= 1, "limit {limit}, request {i}: {set:?}");
            assert!(i >= 1 || set.is_empty(), "the baseline (and the control) sets no privileged field");
            with_one += set.len();
        }
        assert!(with_one >= 2, "each privileged field is still tested (is_admin and role)");
    }
}

#[tokio::test]
async fn the_control_message_has_no_privileged_field_set() {
    // the control is the baseline, the first request: it sets no privileged field
    let (base, log, desc) = serve_update(ok).await;
    let (adapter, surface) = adapter_for(pool_with(vec![]), &base, "UpdateUser");
    let _ = grpcweb_mutate::run(&adapter, &surface, &harness(&base, true, 0), 1).await;
    let bodies = log.lock().unwrap().clone();
    let control = decoded(&bodies[0], &desc).expect("the control message is the baseline");
    assert!(!holds_privileged_value(&control));
    assert!(control.get_field_by_name("id").is_some_and(|v| !v.as_str().unwrap_or("").is_empty()), "the control keeps the other fields");
}

/// One mass-assignment message per privileged field; ordinary names stay out.
#[test]
fn the_name_test_is_not_a_substring_test() {
    let extra = vec![
        field("admin_flag", 6, Type::Bool),
        field("badminton", 7, Type::Bool),
        field("administration_address", 8, Type::String),
        field("roleplay", 9, Type::String),
        field("ownerId", 10, Type::String),
        field("tenant_id", 11, Type::String),
    ];
    let (adapter, _) = adapter_for(pool_with(extra), "http://t.test", "UpdateUser");
    let plan = grpcweb_mutate::plan_mutations(&adapter, SVC, "UpdateUser", 1);
    let names: Vec<&str> = plan.iter().filter(|m| m.strategy == grpcweb_mutate::Strategy::MassAssignment).map(|m| m.field.as_str()).collect();
    let mut sorted = names.clone();
    sorted.sort_unstable();
    assert_eq!(sorted, ["admin_flag", "is_admin", "ownerId", "role", "tenant_id"], "one message per privileged field");
}

#[test]
fn the_name_table() {
    // names for admin, role, owner and place ids, and other rights
    for yes in [
        "isAdmin", "is-admin", "is_admin", "isadmin", "isADMIN", "admin_flag", "admin", "superadmin", "sysadmin", "administrator",
        "is_administrator", "role", "Role", "roles", "user_roles", "userRole", "owner_id", "ownerId", "ownerID", "ownerid", "tenant_id",
        "tenantID", "admins", "isadministrator", "is_administrators", "superadministrator", "adminuser", "adminlevel", "adminLevelX",
        "admin1", "is_admin2", "admin_flag2", "userrole", "userroles", "user_role", "rolename", "role_name2", "roleid", "role_id2",
        "role1", "accessrole", "adminaccess", "owner_ids", "accountownerid", "account_owner_id2", "tenant_ids", "tenant_identifier",
        "parenttenantid", "ROLE_ADMIN", "ISADMIN", "ISADMINISTRATOR", "ADMINUSER2",
        "is_superuser", "is_staff", "access_level", "accessLevel", "permissions", "permission", "privilege", "privileges", "is_root",
        "group_id", "groupId", "org_id", "orgId", "organization_id", "organizationId",
    ] {
        assert!(grpcweb_mutate::is_privileged(yes), "{yes} is privileged");
    }
    for no in [
        "badminton", "administration_address", "roleplay", "owner", "tenant", "id", "name", "userID", "user_id", "idle", "administrative",
        "administration", "administered_by", "owner_identity", "controller", "enrolled", "parole", "scroller", "scope", "is_owner",
        "verified", "group", "org", "staff_id", "root_folder_id", "permission_id",
    ] {
        assert!(!grpcweb_mutate::is_privileged(no), "{no} is ordinary");
    }
}

#[tokio::test]
async fn an_injection_in_a_privileged_text_field_is_found() {
    // `role` and `owner_id` are texts: an SQL error on a quote in `role` is a finding, and the frame
    // sets no other privileged field
    let reply = |_: &Req, msg: Option<&DynamicMessage>| {
        if msg.is_some_and(|m| m.get_field_by_name("role").is_some_and(|v| v.as_str().is_some_and(|s| s.ends_with('\'')))) {
            return cut_server::whole(&answer(&[], 13, "You have an error in your SQL syntax"));
        }
        // the answer to a message with a privileged field is a refusal: no mass-assignment finding
        let status = if msg.is_some_and(|m| !privileged_set(m).is_empty()) { 7 } else { 0 };
        cut_server::whole(&answer(&[], status, ""))
    };
    let (base, log, desc) = serve_pool(pool_text_privileged(), reply).await;
    let (adapter, surface) = adapter_for(pool_text_privileged(), &base, "UpdateUser");
    let (findings, _) = grpcweb_mutate::run(&adapter, &surface, &harness(&base, true, 0), 1).await;
    let f = findings.iter().find(|f| f.kind == "grpcweb-mutate-sqli").expect("the injection in role is found");
    assert_eq!(f.param, "role");
    for b in log.lock().unwrap().iter() {
        if let Some(m) = decoded(b, &desc) {
            assert!(privileged_set(&m).len() <= 1);
        }
    }
}

#[tokio::test]
async fn a_refused_owner_id_does_not_hide_is_admin_and_an_always_present_role_does_not_lower_it() {
    let extra = vec![field("owner_id", 5, Type::String)];
    let pool = pool_with(extra);
    let reply = |_: &Req, msg: Option<&DynamicMessage>| {
        let Some(m) = msg else { return cut_server::whole(&answer(&[], 0, "")) };
        if m.get_field_by_name("owner_id").is_some_and(|v| v.as_str().is_some_and(|s| !s.is_empty())) {
            return cut_server::whole(&answer(&[], 7, "denied"));
        }
        // `role` (field 3 of the answer) is always in the answer; `is_admin` (field 2) follows the request
        let mut out = vec![0x18, 0x01];
        if m.get_field_by_name("is_admin").is_some_and(|v| v.as_bool() == Some(true)) {
            out.extend([0x10, 0x01]);
        }
        cut_server::whole(&answer(&out, 0, ""))
    };
    let (base, _, _) = serve_pool(pool.clone(), reply).await;
    let (adapter, surface) = adapter_for(pool, &base, "UpdateUser");
    let (findings, _) = grpcweb_mutate::run(&adapter, &surface, &harness(&base, true, 0), 1).await;
    let f = findings.iter().find(|f| f.kind == "grpcweb-mutate-mass-assignment").expect("is_admin took effect");
    assert_eq!(f.param, "is_admin");
    assert_eq!(f.confidence, evocrawl::detect::findings::Confidence::Firm, "the role in the control does not lower is_admin");
}

#[tokio::test]
async fn injections_and_a_baseline_without_text_or_cut() {
    // the SQL error and the template product are what the server answers for a text of the probe
    fn reply(whole_baseline: bool) -> impl Fn(&Req, Option<&DynamicMessage>) -> Resp + Send + Sync + 'static {
        move |req, msg| {
            if req.post_idx < 2 {
                return if whole_baseline { Resp::Whole(500, String::new()) } else { Resp::Cut(200) };
            }
            let Some(m) = msg else { return cut_server::whole(&answer(&[], 0, "")) };
            let texts: Vec<String> = ["id", "name"].iter().filter_map(|f| m.get_field_by_name(f).and_then(|v| v.as_str().map(str::to_owned))).collect();
            if texts.iter().any(|t| t.ends_with('\'')) {
                return cut_server::whole(&answer(&[], 13, "You have an error in your SQL syntax"));
            }
            for t in &texts {
                if let (Some(open), Some(close)) = (t.find("{{"), t.find("}}")) {
                    let (a, b) = t[open + 2..close].split_once('*').unwrap();
                    let product = a.parse::<u32>().unwrap() * b.parse::<u32>().unwrap();
                    return cut_server::whole(&answer(&[], 0, &format!("{}{product}{}", &t[..open], &t[close + 2..])));
                }
            }
            let status = if privileged_set(m).is_empty() { 0 } else { 7 };
            cut_server::whole(&answer(&[], status, ""))
        }
    }
    // a whole baseline answer without text: the SQL injection is judged against no text
    let (base, _, _) = serve_update(reply(true)).await;
    let (adapter, surface) = adapter_for(pool_with(vec![]), &base, "UpdateUser");
    let (findings, _) = grpcweb_mutate::run(&adapter, &surface, &harness(&base, true, 0), 1).await;
    assert!(findings.iter().any(|f| f.kind == "grpcweb-mutate-sqli"), "{findings:?}");
    // a cut baseline: the product is found, the SQL error is not judged and is counted
    let (base, _, _) = serve_update(reply(false)).await;
    let (adapter, surface) = adapter_for(pool_with(vec![]), &base, "UpdateUser");
    let (findings, _) = grpcweb_mutate::run(&adapter, &surface, &harness(&base, true, 0), 1).await;
    assert!(findings.iter().any(|f| f.kind == "grpcweb-mutate-ssti"), "{findings:?}");
    assert!(findings.iter().all(|f| f.kind != "grpcweb-mutate-sqli"));
}

// ── security-v6-35: the limit ────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn the_limit_bounds_the_requests_and_the_row_names_the_rest() {
    let pool = pool_with(vec![]);
    let (adapter, _) = adapter_for(pool.clone(), "http://t.test", "UpdateUser");
    let planned = grpcweb_mutate::plan_mutations(&adapter, SVC, "UpdateUser", 1).len();
    // the plan of the baseline tree has 26 messages here; the only ones missing are the omissions of
    // the privileged fields is_admin and role (they repeat the baseline byte by byte)
    assert_eq!(planned, 26 - 2);
    // limit 10: the baseline once, then 9 mutations
    let (base, log, _) = serve_update(ok).await;
    let (adapter, surface) = adapter_for(pool.clone(), &base, "UpdateUser");
    let (_, statuses) = grpcweb_mutate::run(&adapter, &surface, &harness(&base, true, 10), 1).await;
    eprintln!("limit 10: {} requests; row: {}", log.lock().unwrap().len(), row(statuses[0].1.clone()));
    assert_eq!(log.lock().unwrap().len(), 10, "at most 10 requests");
    let text = row(statuses[0].1.clone());
    assert!(text.starts_with("degraded"), "some tested, some not: {text}");
    assert!(text.contains(&format!("{} of {planned}", planned - 9)) && text.contains("not tested") && text.contains("limit"), "{text}");
    // limits 0 and 500: the requests of the whole plan, the same frames
    let mut frames = Vec::new();
    for limit in [0, 500] {
        let (base, log, _) = serve_update(ok).await;
        let (adapter, surface) = adapter_for(pool.clone(), &base, "UpdateUser");
        let (_, statuses) = grpcweb_mutate::run(&adapter, &surface, &harness(&base, true, limit), 1).await;
        let sent = log.lock().unwrap().clone();
        eprintln!("limit {limit}: {} requests (plan {planned})", sent.len());
        assert_eq!(sent.len(), 1 + planned, "limit {limit}: the baseline once, and the plan");
        assert_eq!(row(statuses[0].1.clone()), "not_observed", "limit {limit}");
        frames.push(sent);
    }
    assert_eq!(frames[0], frames[1], "limits 0 and 500 send the same frames");
}

#[tokio::test]
async fn a_limit_that_ends_before_any_mutation_is_unassessed() {
    // the baseline uses the only request
    let (base, log, _) = serve_update(ok).await;
    let (adapter, surface) = adapter_for(pool_with(vec![]), &base, "UpdateUser");
    let (_, statuses) = grpcweb_mutate::run(&adapter, &surface, &harness(&base, true, 1), 1).await;
    assert_eq!(log.lock().unwrap().len(), 1);
    let text = row(statuses[0].1.clone());
    eprintln!("limit 1: 1 request; row: {text}");
    assert!(text.starts_with("unassessed") && text.contains("limit"), "{text}");
}

// ── security-v6-37: the marker of this scan ──────────────────────────────────────────────────────

#[tokio::test]
async fn texts_carry_the_marker_of_this_scan_not_the_constant() {
    let (base, log, desc) = serve_update(ok).await;
    let (adapter, surface) = adapter_for(pool_with(vec![]), &base, "UpdateUser");
    let _ = grpcweb_mutate::run(&adapter, &surface, &harness(&base, true, 0), 1).await;
    let bodies = log.lock().unwrap().clone();
    // every marker of this scan is its prefix, the scan tag, and a counter: the shape of a marker
    let shape = evocrawl::detect::findings::scan_marker("evo", 0, evocrawl::detect::findings::scan_nonce());
    let prefix = format!("evo{}", evocrawl::detect::findings::scan_tag());
    let baseline = decoded(&bodies[0], &desc).unwrap();
    let id = baseline.get_field_by_name("id").unwrap().as_str().unwrap().to_owned();
    assert!(id.starts_with(&prefix) && id.len() == shape.len(), "the baseline text is a marker of this scan: {id}");
    assert!(bodies.iter().all(|b| !String::from_utf8_lossy(&B64.decode(b.trim()).unwrap_or_default()).contains("evocrawl")), "the constant is gone");
}

// ── the status table: nothing untested is "not observed" ─────────────────────────────────────────

#[tokio::test]
async fn an_unreachable_target_is_unassessed_not_observed() {
    let (base, _log, _) = serve_update(ok).await;
    let (adapter, surface) = adapter_for(pool_with(vec![]), &base, "UpdateUser");
    // nothing listens on this port
    let dead = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        format!("http://{}", l.local_addr().unwrap())
    };
    let mut surface = surface;
    surface.grpcweb_endpoints.iter_mut().for_each(|e| e.endpoint = format!("{dead}/{SVC}/UpdateUser"));
    let (findings, statuses) = grpcweb_mutate::run(&adapter, &surface, &harness(&dead, true, 0), 1).await;
    assert!(findings.is_empty());
    let text = row(statuses[0].1.clone());
    assert!(text.starts_with("unassessed") && text.contains("not reachable"), "{text}");
}

#[tokio::test]
async fn a_cut_baseline_does_not_make_an_injection_finding() {
    // every request with a quote at the end of a text gets a DBMS error; the two baseline sends are cut
    let sqli = |req: &Req, msg: Option<&DynamicMessage>| {
        if req.post_idx < 2 {
            return Resp::Cut(200);
        }
        if msg.is_some_and(holds_privileged_value) {
            return cut_server::whole(&answer(&[], 7, ""));
        }
        let quoted = msg.is_some_and(|m| ["id", "name"].iter().any(|f| m.get_field_by_name(f).is_some_and(|v| v.as_str().is_some_and(|s| s.ends_with('\'')))));
        if quoted { cut_server::whole(&answer(&[], 13, "You have an error in your SQL syntax")) } else { cut_server::whole(&answer(&[], 0, "")) }
    };
    let (base, _log, _) = serve_update(sqli).await;
    let (adapter, surface) = adapter_for(pool_with(vec![]), &base, "UpdateUser");
    let (findings, statuses) = grpcweb_mutate::run(&adapter, &surface, &harness(&base, true, 0), 1).await;
    assert!(findings.iter().all(|f| f.kind != "grpcweb-mutate-sqli"), "a baseline that was cut is no control: {findings:?}");
    let text = row(statuses[0].1.clone());
    assert!(text.contains("no usable control"), "the injections that had no control are counted: {text}");
}

#[tokio::test]
async fn a_cut_control_does_not_make_a_firm_mass_assignment() {
    // the mass-assignment message is answered with the privileged state, the baseline (the control) is cut
    let reply = |req: &Req, msg: Option<&DynamicMessage>| {
        if req.post_idx < 2 {
            return Resp::Cut(200);
        }
        let mut out = Vec::new();
        if msg.is_some_and(holds_privileged_value) {
            out.extend([0x10, 0x01]); // is_admin = true
        }
        cut_server::whole(&answer(&out, 0, ""))
    };
    let (base, _log, _) = serve_update(reply).await;
    let (adapter, surface) = adapter_for(pool_with(vec![]), &base, "UpdateUser");
    let (findings, _) = grpcweb_mutate::run(&adapter, &surface, &harness(&base, true, 0), 1).await;
    assert!(findings.iter().all(|f| f.kind != "grpcweb-mutate-mass-assignment"), "{findings:?}");
}

#[tokio::test]
async fn refused_by_the_method_rule_is_policy_blocked() {
    let (base, log, _) = serve_update(ok).await;
    let (adapter, surface) = adapter_for(pool_with(vec![]), &base, "UpdateUser");
    let (_, statuses) = grpcweb_mutate::run(&adapter, &surface, &harness(&base, false, 0), 1).await;
    assert_eq!(statuses[0].1, OracleStatus::PolicyBlocked);
    assert!(log.lock().unwrap().is_empty());
}

// ── the BOLA oracle ─────────────────────────────────────────────────────────────────────────────

/// GetItem: owner (first), trial (second), control (third) of each id. `script` gets the index mod 3.
async fn serve_item(script: impl Fn(usize, &[u8]) -> Resp + Send + Sync + 'static) -> (String, Log) {
    let log: Log = Arc::default();
    let seen = log.clone();
    let base = cut_server::spawn(move |req: &Req| {
        seen.lock().unwrap().push(req.body.clone());
        let id = B64.decode(req.body.trim()).ok().and_then(|raw| raw.get(5..).map(<[u8]>::to_vec)).unwrap_or_default();
        script(req.post_idx % 3, &id)
    })
    .await;
    (base, log)
}

fn item_for(request: &[u8]) -> Resp {
    // Item{ id = the requested id (field 1 varint), owner = "x" }
    let mut msg = request.to_vec();
    msg.extend([0x12, 0x01, b'x']);
    cut_server::whole(&answer(&msg, 0, ""))
}

fn relations(control: bool) -> RelationTrials {
    let id = || Arc::new(Identity::anonymous().unwrap());
    RelationTrials { cross_tenant: Some(RelationTrial { trial: id(), control: control.then(id) }), lower_role: None, revoked: None }
}

/// The owner and the second identity read the same object; the control (slot 2) answers `control`.
type Control = fn(&[u8]) -> Resp;

async fn bola_with_control(control: Control) -> (Vec<evocrawl::detect::findings::Finding>, String) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let (base, _) = serve_item(move |slot, request| if slot == 2 { control(request) } else { item_for(request) }).await;
    let (adapter, surface) = adapter_for(pool_with(vec![]), &base, "GetItem");
    let (findings, statuses) = grpcweb_oracle::run(&adapter, &surface, &relations(true), &harness(&base, true, 0)).await;
    (findings, row(statuses[0].1.clone()))
}

fn kind_conf(f: &evocrawl::detect::findings::Finding) -> String {
    format!("{} {:?}/{:?}", f.kind, f.severity, f.confidence)
}

#[tokio::test]
async fn a_control_that_decided_nothing_caps_the_finding_but_does_not_lose_it() {
    // cut, "try later" and server faults: Medium/Tentative, as with no control at all
    let capped: [(&str, Control); 6] = [
        ("cut", |_| Resp::Cut(200)),
        ("http 503", |_| Resp::Whole(503, "busy".into())),
        ("grpc 14", |_| ans(&[], 14, "unavailable")),
        ("grpc 13", |_| ans(&[], 13, "internal")),
        ("http 500", |_| Resp::Whole(500, String::new())),
        ("grpc 8", |_| ans(&[], 8, "quota")),
    ];
    let mut bad: Vec<String> = Vec::new();
    for (tag, control) in capped {
        let (findings, text) = bola_with_control(control).await;
        let kinds: Vec<String> = findings.iter().map(kind_conf).collect();
        if kinds != ["suspicious_access_differential Medium/Tentative"] || !findings[0].evidence.contains("control gave no usable answer") {
            bad.push(format!("{tag}: {kinds:?} ({text})"));
        }
    }
    // a control that really refused: High/Firm
    let decided: [(&str, Control); 3] = [
        ("http 403", |_| Resp::Whole(403, String::new())),
        ("grpc 7", |_| ans(&[], 7, "denied")),
        ("grpc 5", |_| ans(&[], 5, "not found")),
    ];
    for (tag, control) in decided {
        let (findings, text) = bola_with_control(control).await;
        let kinds: Vec<String> = findings.iter().map(kind_conf).collect();
        if kinds != ["security_boundary_violation_validated High/Firm"] {
            bad.push(format!("{tag}: {kinds:?} ({text})"));
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

#[tokio::test]
async fn a_throttled_owner_or_second_identity_is_not_a_clean_comparison() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    // every answer "try later": nothing was tested
    let (base, _) = serve_item(|_, _| Resp::Whole(429, "slow".into())).await;
    let (adapter, surface) = adapter_for(pool_with(vec![]), &base, "GetItem");
    let (findings, statuses) = grpcweb_oracle::run(&adapter, &surface, &relations(true), &harness(&base, true, 0)).await;
    let text = row(statuses[0].1.clone());
    assert!(findings.is_empty() && text.starts_with("unassessed: 2 of 2") && text.contains("throttled or unavailable"), "{text}");
    // only the second request (the second identity of the first id) is answered "try later"
    let n = Arc::new(AtomicUsize::new(0));
    let (base, _) = serve_item(move |_, request| {
        if n.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 1 { Resp::Whole(503, "busy".into()) } else { item_for(request) }
    })
    .await;
    let (adapter, surface) = adapter_for(pool_with(vec![]), &base, "GetItem");
    let (_, statuses) = grpcweb_oracle::run(&adapter, &surface, &relations(true), &harness(&base, true, 0)).await;
    let text = row(statuses[0].1.clone());
    assert!(text.contains("1 of 2 comparisons not tested (1 throttled or unavailable)"), "{text}");
}

#[tokio::test]
async fn two_cut_answers_are_not_equal() {
    let (base, _) = serve_item(|_, _| Resp::Cut(200)).await;
    let (adapter, surface) = adapter_for(pool_with(vec![]), &base, "GetItem");
    let (findings, statuses) = grpcweb_oracle::run(&adapter, &surface, &relations(true), &harness(&base, true, 0)).await;
    assert!(findings.is_empty());
    let text = row(statuses[0].1.clone());
    assert!(text.starts_with("unassessed") && text.contains("cut"), "{text}");
}

#[tokio::test]
async fn the_oracle_names_a_limit_and_an_unreachable_target() {
    let (base, log) = serve_item(|_, request| item_for(request)).await;
    let (adapter, surface) = adapter_for(pool_with(vec![]), &base, "GetItem");
    // the limit allows 4 requests: the first id (owner, trial, control) and one of the second
    let (_, statuses) = grpcweb_oracle::run(&adapter, &surface, &relations(true), &harness(&base, true, 4)).await;
    assert_eq!(log.lock().unwrap().len(), 4);
    let text = row(statuses[0].1.clone());
    assert!(text.starts_with("degraded") && text.contains("limit"), "{text}");
    // nothing listens
    let dead = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        format!("http://{}", l.local_addr().unwrap())
    };
    let (adapter, mut surface) = adapter_for(pool_with(vec![]), &dead, "GetItem");
    surface.grpcweb_endpoints.iter_mut().for_each(|e| e.endpoint = format!("{dead}/{SVC}/GetItem"));
    let (_, statuses) = grpcweb_oracle::run(&adapter, &surface, &relations(true), &harness(&dead, true, 0)).await;
    assert!(row(statuses[0].1.clone()).starts_with("unassessed"), "{}", row(statuses[0].1.clone()));
}

// ══ grpcweb-safety-2 ═════════════════════════════════════════════════════════════════════════════

fn fld(name: &str, n: i32, k: Type) -> FieldDescriptorProto {
    field(name, n, k)
}

/// methods M0..Mn, all `In` -> `Out`; `In` and `Out` hold the given fields.
fn pool_of(input: Vec<FieldDescriptorProto>, output: Vec<FieldDescriptorProto>, methods: &[&str]) -> DescriptorPool {
    let fdp = FileDescriptorProto {
        name: Some("store.proto".into()),
        package: Some("store".into()),
        message_type: vec![
            DescriptorProto { name: Some("In".into()), field: input, ..Default::default() },
            DescriptorProto { name: Some("Out".into()), field: output, ..Default::default() },
        ],
        service: vec![ServiceDescriptorProto {
            name: Some("Store".into()),
            method: methods
                .iter()
                .map(|m| MethodDescriptorProto {
                    name: Some(m.to_string()),
                    input_type: Some(".store.In".into()),
                    output_type: Some(".store.Out".into()),
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        }],
        syntax: Some("proto3".into()),
        ..Default::default()
    };
    DescriptorPool::decode(FileDescriptorSet { file: vec![fdp] }.encode_to_vec().as_slice()).unwrap()
}

fn out_fields() -> Vec<FieldDescriptorProto> {
    vec![fld("msg", 1, Type::String), fld("is_admin", 2, Type::Bool), fld("role", 3, Type::String)]
}

fn text_of(m: Option<&DynamicMessage>, name: &str) -> String {
    m.and_then(|m| m.get_field_by_name(name).and_then(|v| v.as_str().map(str::to_owned))).unwrap_or_default()
}

fn bool_of(m: Option<&DynamicMessage>, name: &str) -> bool {
    m.and_then(|m| m.get_field_by_name(name).and_then(|v| v.as_bool())).unwrap_or(false)
}

const SQL_ERROR: &str = "You have an error in your SQL syntax";

/// Serve `pool` (message `In`), run the mutation family on method M0, return (findings, rows, log, decoder).
async fn mutate_run(
    pool: DescriptorPool,
    limit: usize,
    reply: impl Fn(&Req, Option<&DynamicMessage>) -> Resp + Send + Sync + 'static,
) -> (Vec<evocrawl::detect::findings::Finding>, Vec<String>, Vec<Option<DynamicMessage>>) {
    let desc = pool.get_message_by_name("store.In").unwrap();
    let log: Log = Arc::default();
    let (seen, d) = (log.clone(), desc.clone());
    let base = cut_server::spawn(move |req: &Req| {
        seen.lock().unwrap().push(req.body.clone());
        reply(req, decoded(&req.body, &d).as_ref())
    })
    .await;
    let (adapter, surface) = adapter_for(pool, &base, "M0");
    let (findings, statuses) = grpcweb_mutate::run(&adapter, &surface, &harness(&base, true, limit), 1).await;
    let sent = log.lock().unwrap().iter().map(|b| decoded(b, &desc)).collect();
    (findings, statuses.iter().map(|s| row(s.1.clone())).collect(), sent)
}

fn kinds(findings: &[evocrawl::detect::findings::Finding]) -> Vec<String> {
    findings.iter().map(|f| format!("{} {} {:?}/{:?}", f.kind, f.param, f.severity, f.confidence)).collect()
}

fn upd_pool() -> DescriptorPool {
    pool_of(vec![fld("id", 1, Type::String), fld("name", 2, Type::String), fld("is_admin", 3, Type::Bool), fld("role", 4, Type::String)], out_fields(), &["M0"])
}

fn ans(m: &[u8], status: u32, text: &str) -> Resp {
    cut_server::whole(&answer(m, status, text))
}

// v1-1: a name for a right that the first version found is found again, and tested

#[tokio::test]
async fn a_userrole_that_takes_effect_is_a_firm_finding() {
    let pool = pool_of(
        vec![fld("id", 1, Type::String), fld("userrole", 2, Type::String)],
        vec![fld("msg", 1, Type::String), fld("userrole", 2, Type::String)],
        &["M0"],
    );
    let (findings, _, sent) = mutate_run(pool, 0, |_, m| {
        let r = text_of(m, "userrole");
        let mut o = Vec::new();
        if !r.is_empty() {
            o.push(0x12);
            o.push(r.len().min(100) as u8);
            o.extend(&r.as_bytes()[..r.len().min(100)]);
        }
        ans(&o, 0, "")
    })
    .await;
    assert!(kinds(&findings).contains(&"grpcweb-mutate-mass-assignment userrole High/Firm".to_string()), "{:?}", kinds(&findings));
    // and the baseline holds no userrole
    assert!(text_of(sent[0].as_ref(), "userrole").is_empty());
}

// v1-2: a server that needs tenant_id refuses the plain baseline

fn tenant_pool(order_name_first: bool) -> DescriptorPool {
    let (a, b) = if order_name_first { (fld("name", 1, Type::String), fld("tenant_id", 2, Type::Int64)) } else { (fld("tenant_id", 1, Type::Int64), fld("name", 2, Type::String)) };
    pool_of(vec![a, b], out_fields(), &["M0"])
}

fn has_tenant(m: Option<&DynamicMessage>) -> bool {
    m.is_some_and(|m| m.get_field_by_name("tenant_id").is_some_and(|v| v.as_i64() == Some(1)))
}

#[tokio::test]
async fn a_server_that_needs_tenant_id_is_tested_with_the_id_set() {
    for order in [true, false] {
        let reply = |_: &Req, m: Option<&DynamicMessage>| {
            if !has_tenant(m) {
                ans(&[], 3, "tenant_id required")
            } else if text_of(m, "name").ends_with('\'') {
                ans(&[], 13, SQL_ERROR)
            } else if text_of(m, "name").len() > 1000 {
                ans(&[], 13, "crash")
            } else {
                ans(&[], 0, "")
            }
        };
        let (findings, _, sent) = mutate_run(tenant_pool(order), 0, reply).await;
        let k = kinds(&findings);
        assert!(k.contains(&"grpcweb-mutate-sqli name High/Firm".to_string()), "{k:?}");
        assert!(k.iter().any(|x| x.starts_with("grpcweb-mutate-robustness name")), "{k:?}");
        // the plain baseline, then the baseline with the id; no frame holds an admin or role value
        assert!(!has_tenant(sent[0].as_ref()) && has_tenant(sent[1].as_ref()));
    }
}

#[tokio::test]
async fn a_server_that_refuses_everything_counts_its_injections_as_not_tested() {
    let reply = |_: &Req, m: Option<&DynamicMessage>| if bool_of(m, "tenant_id") { ans(&[], 7, "denied") } else { ans(&[], 3, "tenant_id required") };
    let (findings, rows, sent) = mutate_run(tenant_pool(true), 0, reply).await;
    assert!(findings.is_empty(), "{:?}", kinds(&findings));
    // the plain baseline, the baseline with the id, then the plan
    assert!(sent.len() > 2);
    assert!(rows[0].contains("no usable control"), "{}", rows[0]);
    assert!(!rows[0].starts_with("not_observed"), "{}", rows[0]);
}

#[tokio::test]
async fn the_id_baseline_never_sets_admin_or_role() {
    let pool = pool_of(
        vec![fld("org_id", 1, Type::String), fld("is_admin", 2, Type::Bool), fld("role", 3, Type::String), fld("name", 4, Type::String)],
        out_fields(),
        &["M0"],
    );
    let reply = |_: &Req, m: Option<&DynamicMessage>| if text_of(m, "org_id").is_empty() { ans(&[], 3, "org_id required") } else { ans(&[], 0, "") };
    let (_, _, sent) = mutate_run(pool, 0, reply).await;
    assert!(text_of(sent[0].as_ref(), "org_id").is_empty());
    assert_eq!(text_of(sent[1].as_ref(), "org_id"), "1");
    // every frame sets at most the field under test; org_id is the base of every frame after the second
    for (i, m) in sent.iter().skip(2).flatten().enumerate() {
        let set: Vec<String> = privileged_set(m).into_iter().filter(|n| n != "org_id").collect();
        assert!(set.len() <= 1, "frame {i}: {set:?}");
    }
    assert!(!sent[1].as_ref().unwrap().get_field_by_name("is_admin").unwrap().as_bool().unwrap());
}

// v1-3: the scan goes on after a finding

#[tokio::test]
async fn a_tentative_finding_does_not_hide_a_later_injection() {
    let pool = pool_of(vec![fld("is_admin", 1, Type::Bool), fld("q", 2, Type::String)], out_fields(), &["M0"]);
    let reply = |_: &Req, m: Option<&DynamicMessage>| if text_of(m, "q").ends_with('\'') { ans(&[], 13, SQL_ERROR) } else { ans(&[], 0, "") };
    let (findings, rows, _) = mutate_run(pool, 0, reply).await;
    let k = kinds(&findings);
    assert!(k.iter().any(|x| x.starts_with("grpcweb-mutate-mass-assignment is_admin")), "{k:?}");
    assert!(k.contains(&"grpcweb-mutate-sqli q High/Firm".to_string()), "{k:?}");
    assert_eq!(k.iter().filter(|x| x.starts_with("grpcweb-mutate-sqli")).count(), 1, "one finding per kind and field");
    assert_eq!(rows[0], "supported");
}

#[tokio::test]
async fn a_finding_with_a_small_limit_names_what_was_not_sent() {
    let reply = |_: &Req, m: Option<&DynamicMessage>| if text_of(m, "name").ends_with('\'') { ans(&[], 13, SQL_ERROR) } else { ans(&[], 0, "") };
    let (findings, rows, sent) = mutate_run(tenant_pool(true), 10, reply).await;
    assert_eq!(sent.len(), 10);
    assert!(!findings.is_empty());
    assert!(rows[0].starts_with("supported: ") && rows[0].contains("not tested") && rows[0].contains("limit"), "{}", rows[0]);
}

#[test]
fn the_plan_puts_injection_and_mass_assignment_before_robustness() {
    use grpcweb_mutate::OracleKind::{Injection, MassAssignment, Robustness};
    let (adapter, _) = adapter_for(upd_pool(), "http://t.test", "M0");
    let plan = grpcweb_mutate::plan_mutations(&adapter, SVC, "M0", 1);
    let first_robust = plan.iter().position(|m| m.oracle == Robustness).unwrap();
    assert!(plan[first_robust..].iter().all(|m| m.oracle == Robustness));
    // v2-1: injections into ordinary fields, mass assignment, injections into privileged text fields, robustness
    let group = |m: &grpcweb_mutate::PlannedMutation| match m.oracle {
        Injection if grpcweb_mutate::is_privileged(&m.field) => 2,
        Injection => 0,
        MassAssignment => 1,
        Robustness => 3,
    };
    let groups: Vec<u8> = plan.iter().map(group).collect();
    assert!(groups.windows(2).all(|w| w[0] <= w[1]), "{groups:?}");
    assert!(groups.contains(&0) && groups.contains(&1) && groups.contains(&2), "{groups:?}");
}

// v1-4: a 500 whose body is cut is a robustness finding; another cut answer is cut

#[tokio::test]
async fn a_500_with_a_cut_body_is_a_robustness_finding_and_a_cut_200_is_not() {
    let two = || pool_of(vec![fld("id", 1, Type::String), fld("name", 2, Type::String)], out_fields(), &["M0"]);
    let (findings, _, _) = mutate_run(two(), 0, |_, m| if text_of(m, "name").len() > 1000 { Resp::Cut(500) } else { ans(&[], 0, "") }).await;
    assert!(kinds(&findings).contains(&"grpcweb-mutate-robustness name Low/Tentative".to_string()), "{:?}", kinds(&findings));
    let (findings, rows, _) = mutate_run(two(), 0, |_, m| if text_of(m, "name").len() > 1000 { Resp::Cut(200) } else { ans(&[], 0, "") }).await;
    assert!(findings.is_empty());
    assert!(rows[0].contains("answer cut"), "{}", rows[0]);
}

// v1-5: one baseline, again only when the answer was not whole

#[tokio::test]
async fn one_baseline_request_and_a_second_only_after_a_cut() {
    let two = || pool_of(vec![fld("id", 1, Type::String), fld("name", 2, Type::String)], out_fields(), &["M0"]);
    let (_, _, sent) = mutate_run(two(), 0, |_, _| ans(&[], 0, "")).await;
    let first = sent[0].as_ref().unwrap().encode_to_vec();
    let same = sent.iter().take_while(|m| m.as_ref().is_some_and(|m| m.encode_to_vec() == first)).count();
    assert_eq!(same, 1, "a healthy server gets the baseline once");
    // the first baseline answer is cut: the second one serves, and the SQLi test is judged
    let reply = |r: &Req, m: Option<&DynamicMessage>| {
        if r.post_idx == 0 {
            Resp::Cut(200)
        } else if text_of(m, "name").ends_with('\'') {
            ans(&[], 13, SQL_ERROR)
        } else {
            ans(&[], 0, "")
        }
    };
    let (findings, _, _) = mutate_run(two(), 0, reply).await;
    assert!(kinds(&findings).contains(&"grpcweb-mutate-sqli name High/Firm".to_string()), "{:?}", kinds(&findings));
}

// v1-6: a refused control is no clean control

#[tokio::test]
async fn a_throttled_baseline_gives_tentative_findings_only() {
    // the baseline (twice) is answered "busy": mass assignment against an always-admin account
    let reply = |r: &Req, _: Option<&DynamicMessage>| if r.post_idx < 2 { Resp::Whole(503, "busy".into()) } else { ans(&[0x10, 1], 0, "") };
    let (findings, _, _) = mutate_run(upd_pool(), 0, reply).await;
    assert!(
        kinds(&findings).iter().any(|k| k.starts_with("grpcweb-mutate-mass-assignment is_admin") && k.ends_with("Medium/Tentative")),
        "{:?}",
        kinds(&findings)
    );
    assert!(findings.iter().all(|f| f.confidence != evocrawl::detect::findings::Confidence::Firm), "{:?}", kinds(&findings));
    // the same for a baseline that answered grpc-status 14
    let reply = |r: &Req, _: Option<&DynamicMessage>| if r.post_idx < 2 { ans(&[], 14, "unavailable") } else { ans(&[0x10, 1], 0, "") };
    let (findings, _, _) = mutate_run(upd_pool(), 0, reply).await;
    assert!(findings.iter().all(|f| f.confidence != evocrawl::detect::findings::Confidence::Firm), "{:?}", kinds(&findings));
    // an SQL text that is always there, with a baseline that was "busy"
    let one = pool_of(vec![fld("id", 1, Type::String)], out_fields(), &["M0"]);
    let reply = |r: &Req, _: Option<&DynamicMessage>| if r.post_idx < 2 { Resp::Whole(503, "busy".into()) } else { ans(&[], 0, "ORA-00001 help page") };
    let (findings, _, _) = mutate_run(one, 0, reply).await;
    assert!(findings.iter().all(|f| f.confidence != evocrawl::detect::findings::Confidence::Firm), "{:?}", kinds(&findings));
}

// throttled answers

#[tokio::test]
async fn a_throttled_answer_has_tested_nothing_unless_it_holds_the_evidence() {
    let two = || pool_of(vec![fld("id", 1, Type::String), fld("name", 2, Type::String)], out_fields(), &["M0"]);
    // every message of the plan is answered 429
    let (findings, rows, _) = mutate_run(two(), 0, |r, _| if r.post_idx == 0 { ans(&[], 0, "") } else { Resp::Whole(429, "slow down".into()) }).await;
    assert!(findings.iter().all(|f| f.kind == "grpcweb-mutate-robustness"), "{:?}", kinds(&findings));
    assert!(rows[0].contains("throttled or unavailable"), "{}", rows[0]);
    // 503 that holds the SQL error stays a finding
    let reply = |r: &Req, m: Option<&DynamicMessage>| {
        if r.post_idx > 0 && text_of(m, "name").ends_with('\'') { ans(&[], 14, SQL_ERROR) } else { ans(&[], 0, "") }
    };
    let (findings, _, _) = mutate_run(two(), 0, reply).await;
    assert!(kinds(&findings).iter().any(|k| k.starts_with("grpcweb-mutate-sqli name")), "{:?}", kinds(&findings));
}

// v1-10: the ceiling of 128

#[tokio::test]
async fn the_ceiling_of_128_holds_for_limits_0_100_and_500() {
    let methods = ["M0", "M1", "M2", "M3", "M4", "M5", "M6"];
    for (limit, want) in [(0, 128), (100, 100), (500, 128)] {
        let pool = pool_of(vec![fld("a", 1, Type::String), fld("b", 2, Type::String), fld("c", 3, Type::String)], out_fields(), &methods);
        let log: Log = Arc::default();
        let seen = log.clone();
        let base = cut_server::spawn(move |r: &Req| {
            seen.lock().unwrap().push(r.body.clone());
            ans(&[], 0, "")
        })
        .await;
        let (adapter, mut surface) = adapter_for(pool, &base, "M0");
        for m in &methods[1..] {
            let mut e = surface.grpcweb_endpoints[0].clone();
            e.method = m.to_string();
            e.endpoint = format!("{base}/{SVC}/{m}");
            surface.grpcweb_endpoints.push(e);
        }
        let _ = grpcweb_mutate::run(&adapter, &surface, &harness(&base, true, limit), 1).await;
        assert_eq!(log.lock().unwrap().len(), want, "limit {limit}");
    }
}

// v1-7 and v1-8: the BOLA oracle

#[tokio::test]
async fn all_owner_answers_cut_is_unassessed_with_two_requests() {
    let (base, log) = serve_item(|_, _| Resp::Cut(200)).await;
    let (adapter, surface) = adapter_for(pool_with(vec![]), &base, "GetItem");
    let (findings, statuses) = grpcweb_oracle::run(&adapter, &surface, &relations(true), &harness(&base, true, 0)).await;
    assert!(findings.is_empty());
    assert_eq!(log.lock().unwrap().len(), 2, "one owner request for each id; the second identity is not sent");
    assert!(row(statuses[0].1.clone()).starts_with("unassessed: 2 of 2"), "{}", row(statuses[0].1.clone()));
}

async fn bola_frames(input: Vec<FieldDescriptorProto>) -> (Vec<String>, String) {
    let pool = pool_of(input, vec![fld("id", 1, Type::Int64)], &["M0"]);
    let desc = pool.get_message_by_name("store.In").unwrap();
    let log: Log = Arc::default();
    let seen = log.clone();
    let base = cut_server::spawn(move |r: &Req| {
        seen.lock().unwrap().push(r.body.clone());
        ans(&[], 0, "")
    })
    .await;
    let (adapter, surface) = adapter_for(pool, &base, "M0");
    let (_, statuses) = grpcweb_oracle::run(&adapter, &surface, &relations(true), &harness(&base, true, 0)).await;
    let sent = log.lock().unwrap().iter().map(|b| decoded(b, &desc).map(|m| m.fields().map(|(f, _)| f.name().to_string()).collect::<Vec<_>>().join("+")).unwrap_or_default()).collect();
    (sent, row(statuses[0].1.clone()))
}

#[tokio::test]
async fn the_oracle_does_not_write_role_as_an_id_and_tests_each_id_field_on_its_own() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let (sent, _) = bola_frames(vec![fld("role", 1, Type::String), fld("name", 2, Type::String)]).await;
    assert!(sent.iter().all(|f| f == "name"), "{sent:?}");
    let (sent, status) = bola_frames(vec![fld("role", 1, Type::Int32)]).await;
    assert!(sent.is_empty() && status == "degraded", "{sent:?} {status}");
    let (sent, _) = bola_frames(vec![fld("tenant_id", 1, Type::Int64), fld("id", 2, Type::Int64), fld("name", 3, Type::String)]).await;
    assert_eq!(sent.iter().filter(|f| *f == "tenant_id").count(), 6, "{sent:?}");
    assert_eq!(sent.iter().filter(|f| *f == "id").count(), 6, "{sent:?}");
    assert_eq!(sent.len(), 12, "no frame sets two id fields");
}

/// The request counts of the four-field fixture `upd_pool` (plan of 30) for the limits 0, 3, 10, 500, and for a server that
/// refuses the baseline.
#[tokio::test]
async fn request_counts_of_the_fixture() {
    for (limit, want) in [(0, 31), (3, 3), (10, 10), (500, 31)] {
        let (_, rows, sent) = mutate_run(upd_pool(), limit, |_, m| ans(&[], if m.is_some_and(|m| !privileged_set(m).is_empty()) { 7 } else { 0 }, "")).await;
        eprintln!("COUNT limit {limit}: {} requests, row: {}", sent.len(), rows[0]);
        assert_eq!(sent.len(), want, "limit {limit}");
    }
    let refuse = |_: &Req, m: Option<&DynamicMessage>| if bool_of(m, "tenant_id") { ans(&[], 7, "denied") } else { ans(&[], 3, "tenant_id required") };
    let (_, rows, sent) = mutate_run(tenant_pool(true), 0, refuse).await;
    eprintln!("COUNT refused baseline: {} requests, row: {}", sent.len(), rows[0]);
    // the baseline, the baseline with the id, and the plan of the id baseline
    assert_eq!(sent.len(), 2 + 14);
}

#[tokio::test]
async fn the_id_fields_that_are_tested() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let b = |n: &str, k: Type| fld(n, 1, k);
    let tested = |frames: Vec<String>| {
        let mut f: Vec<String> = frames.into_iter().collect::<std::collections::BTreeSet<_>>().into_iter().collect();
        f.sort();
        f.join(",")
    };
    let mut bad: Vec<String> = Vec::new();
    // {paid, id}: `paid` holds "id" but no id word: only `id`
    let (sent, _) = bola_frames(vec![fld("paid", 1, Type::Bool), fld("id", 2, Type::Int64)]).await;
    let got = tested(sent);
    if got != "id" {
        bad.push(format!("want {}, got {got}", "id"));
    }
    // {tenant_id, id, name}: both
    let (sent, _) = bola_frames(vec![fld("tenant_id", 1, Type::Int64), fld("id", 2, Type::Int64), fld("name", 3, Type::String)]).await;
    let got = tested(sent);
    if got != "id,tenant_id" {
        bad.push(format!("want {}, got {got}", "id,tenant_id"));
    }
    // {userid, hidden}: the old rule keeps `userid` (no test is lost), `hidden` is not added
    let (sent, _) = bola_frames(vec![fld("userid", 1, Type::Int64), fld("hidden", 2, Type::Bool)]).await;
    let got = tested(sent);
    if got != "userid" {
        bad.push(format!("want {}, got {got}", "userid"));
    }
    // {video_url}: the old rule's field stays
    let (sent, _) = bola_frames(vec![b("video_url", Type::String)]).await;
    let got = tested(sent);
    if got != "video_url" {
        bad.push(format!("want {}, got {got}", "video_url"));
    }
    // further id words
    let (sent, _) = bola_frames(vec![fld("uuid", 1, Type::String), fld("width", 2, Type::Int32), fld("org_id", 3, Type::String)]).await;
    let got = tested(sent);
    if got != "org_id,uuid" {
        bad.push(format!("want {}, got {got}", "org_id,uuid"));
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

// grpcweb-rows: HTTP 502 and 504 are "try later", like 408, 429 and 503

/// The same gRPC-Web answer under another HTTP status.
fn with_http(code: u16, answer: Resp) -> Resp {
    match answer {
        Resp::Whole(_, body) => Resp::Whole(code, body),
        other => other,
    }
}

#[tokio::test]
async fn http_502_and_504_are_try_later_for_the_baseline() {
    for code in [502u16, 504] {
        // the baseline (twice) is answered with the gateway error: mass assignment against an always-admin account
        let reply = move |r: &Req, _: Option<&DynamicMessage>| if r.post_idx < 2 { Resp::Whole(code, "gateway".into()) } else { ans(&[0x10, 1], 0, "") };
        let (findings, _, _) = mutate_run(upd_pool(), 0, reply).await;
        assert!(
            kinds(&findings).iter().any(|k| k.starts_with("grpcweb-mutate-mass-assignment is_admin") && k.ends_with("Medium/Tentative")),
            "{code}: {:?}",
            kinds(&findings)
        );
        assert!(findings.iter().all(|f| f.confidence != evocrawl::detect::findings::Confidence::Firm), "{code}: {:?}", kinds(&findings));
    }
}

#[tokio::test]
async fn http_502_and_504_answers_are_not_tested_injection_answers() {
    let two = || pool_of(vec![fld("id", 1, Type::String), fld("name", 2, Type::String)], out_fields(), &["M0"]);
    for code in [502u16, 504] {
        // every message of the plan is answered with the gateway error
        let (findings, rows, _) = mutate_run(two(), 0, move |r, _| if r.post_idx == 0 { ans(&[], 0, "") } else { Resp::Whole(code, "gateway".into()) }).await;
        assert!(findings.iter().all(|f| f.kind == "grpcweb-mutate-robustness"), "{code}: {:?}", kinds(&findings));
        assert!(rows[0].contains("throttled or unavailable"), "{code}: {}", rows[0]);
        // an answer that holds the SQL error stays a finding
        let reply = move |r: &Req, m: Option<&DynamicMessage>| {
            if r.post_idx > 0 && text_of(m, "name").ends_with('\'') { with_http(code, ans(&[], 14, SQL_ERROR)) } else { ans(&[], 0, "") }
        };
        let (findings, _, _) = mutate_run(two(), 0, reply).await;
        assert!(kinds(&findings).iter().any(|k| k.starts_with("grpcweb-mutate-sqli name")), "{code}: {:?}", kinds(&findings));
    }
}

#[tokio::test]
async fn http_502_and_504_from_the_control_cap_the_finding() {
    for (tag, control) in [("http 502", (|_: &[u8]| Resp::Whole(502, "gateway".into())) as Control), ("http 504", |_| Resp::Whole(504, "gateway".into()))] {
        let (findings, text) = bola_with_control(control).await;
        let kinds: Vec<String> = findings.iter().map(kind_conf).collect();
        assert!(kinds == ["suspicious_access_differential Medium/Tentative"] && findings[0].evidence.contains("control gave no usable answer"), "{tag}: {kinds:?} ({text})");
    }
}

// grpcweb-rows: the rows of the access test reach the report in the same form as the mutation rows

fn bola_row_of(statuses: Vec<(String, OracleStatus, Untested)>) -> GrpcWebMutateStatus {
    let mut rows = GrpcWebMutateStatus::bola_rows(statuses, true, true);
    assert_eq!(rows.len(), 1, "{rows:?}");
    let row = rows.remove(0);
    assert_eq!(row.check, "grpcweb-bola", "{row:?}");
    row
}

#[tokio::test]
async fn bola_row_when_every_owner_answer_is_cut() {
    let (base, _) = serve_item(|_, _| Resp::Cut(200)).await;
    let (adapter, surface) = adapter_for(pool_with(vec![]), &base, "GetItem");
    let (_, statuses) = grpcweb_oracle::run_counted(&adapter, &surface, &relations(true), &harness(&base, true, 0)).await;
    let row = bola_row_of(statuses);
    assert_eq!((row.status.as_str(), row.note.as_str()), ("unassessed", "2 of 2 comparisons not tested (2 answer cut)"), "{row:?}");
    assert!(row.endpoint.ends_with("/GetItem"), "{row:?}");
}

#[tokio::test]
async fn bola_row_without_a_second_identity_says_nothing_was_compared() {
    let (base, log) = serve_item(|_, request| item_for(request)).await;
    let (adapter, surface) = adapter_for(pool_with(vec![]), &base, "GetItem");
    let none = RelationTrials { cross_tenant: None, lower_role: None, revoked: None };
    let (findings, statuses) = grpcweb_oracle::run_counted(&adapter, &surface, &none, &harness(&base, true, 0)).await;
    assert!(findings.is_empty() && log.lock().unwrap().is_empty(), "no request without a second identity");
    let row = bola_row_of(statuses);
    assert_eq!((row.status.as_str(), row.note.as_str()), ("unassessed", "2 of 2 comparisons not tested (2 no second identity given)"), "{row:?}");
}

#[tokio::test]
async fn bola_row_when_the_request_limit_is_used_up() {
    let (base, _) = serve_item(|_, request| item_for(request)).await;
    let (adapter, surface) = adapter_for(pool_with(vec![]), &base, "GetItem");
    let (_, statuses) = grpcweb_oracle::run_counted(&adapter, &surface, &relations(true), &harness(&base, true, 1)).await;
    let row = bola_row_of(statuses);
    assert_eq!((row.status.as_str(), row.note.as_str()), ("unassessed", "2 of 2 comparisons not tested (2 not sent, the request limit was used up)"), "{row:?}");
}

#[test]
fn bola_row_when_the_test_was_not_selected() {
    let rows = GrpcWebMutateStatus::bola_rows(Vec::new(), false, true);
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!((rows[0].endpoint.as_str(), rows[0].status.as_str(), rows[0].note.as_str(), rows[0].check.as_str()), ("*", "unassessed", "not selected by --scan", "grpcweb-bola"));
    assert!(GrpcWebMutateStatus::bola_rows(Vec::new(), false, false).is_empty(), "no endpoint, no row");
}

#[test]
fn a_refused_family_is_policy_blocked_with_the_number_and_the_flag() {
    let tally = Untested { unit: "mutations", refused: 3, ..Untested::default() };
    assert_eq!(tally.clone().status(), OracleStatus::PolicyBlocked);
    let b = GrpcWebMutateStatus::with_counts("e".into(), tally.clone().status(), &tally);
    assert_eq!(b.status, "policy_blocked");
    assert_eq!(b.note, "3 of 3 mutations not tested (3 refused by the method or address rule (--allow-destructive lifts the method rule))");
}

// ── the second review (grpcweb-v2-*) ─────────────────────────────────────────────────────────────

fn int_of(m: Option<&DynamicMessage>, name: &str) -> i64 {
    m.and_then(|m| {
        m.get_field_by_name(name).map(|v| match v.as_ref() {
            Value::I64(x) => *x,
            Value::I32(x) => i64::from(*x),
            _ => 0,
        })
    })
    .unwrap_or(0)
}

/// An answer that echoes `is_admin` (field 2) and `role` (field 3).
fn echo(admin: bool, role: &str) -> Vec<u8> {
    let mut o = vec![];
    if admin {
        o.extend([0x10, 1]);
    }
    if !role.is_empty() {
        o.push(0x1a);
        o.push(role.len() as u8);
        o.extend(role.as_bytes());
    }
    o
}

fn sqli_name_firm(findings: &[evocrawl::detect::findings::Finding]) -> bool {
    kinds(findings).contains(&"grpcweb-mutate-sqli name High/Firm".to_string())
}

// v2-1: an accepted mass assignment changes the state for the later messages

#[tokio::test]
async fn an_accepted_mass_assignment_does_not_cost_the_injection_findings() {
    use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
    // `tenant_id = 1` moves the object to another tenant: every later request is denied
    for first in [true, false] {
        let fs = if first { vec![fld("name", 1, Type::String), fld("tenant_id", 2, Type::Int64)] } else { vec![fld("tenant_id", 1, Type::Int64), fld("name", 2, Type::String)] };
        let moved = AtomicBool::new(false);
        let (findings, _, _) = mutate_run(pool_of(fs, out_fields(), &["M0"]), 0, move |_, m| {
            if moved.load(SeqCst) {
                return ans(&[], 7, "denied");
            }
            if int_of(m, "tenant_id") == 1 {
                moved.store(true, SeqCst);
                return ans(&[], 0, "");
            }
            if text_of(m, "name").ends_with('\'') { ans(&[], 13, SQL_ERROR) } else { ans(&[], 0, "") }
        })
        .await;
        assert!(sqli_name_firm(&findings), "name first: {first}: {:?}", kinds(&findings));
    }
    // `role = "admin"` is no valid role here: the account loses its rights
    let lost = AtomicBool::new(false);
    let pool = pool_of(vec![fld("name", 1, Type::String), fld("role", 2, Type::String)], out_fields(), &["M0"]);
    let (findings, _, _) = mutate_run(pool, 0, move |_, m| {
        if lost.load(SeqCst) {
            return ans(&[], 7, "denied");
        }
        if !text_of(m, "role").is_empty() {
            lost.store(true, SeqCst);
            return ans(&[], 0, "");
        }
        if text_of(m, "name").ends_with('\'') { ans(&[], 13, SQL_ERROR) } else { ans(&[], 0, "") }
    })
    .await;
    assert!(sqli_name_firm(&findings), "{:?}", kinds(&findings));
}

#[tokio::test]
async fn a_role_that_the_server_derives_from_is_admin_is_not_a_firm_role_finding() {
    use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
    let adm = AtomicBool::new(false);
    let pool = pool_of(vec![fld("id", 1, Type::String), fld("is_admin", 2, Type::Bool), fld("role", 3, Type::String)], out_fields(), &["M0"]);
    let (findings, _, _) = mutate_run(pool, 0, move |_, m| {
        if bool_of(m, "is_admin") {
            adm.store(true, SeqCst);
        }
        let a = adm.load(SeqCst);
        ans(&echo(a, if a { "admin" } else { "" }), 0, "")
    })
    .await;
    assert!(!kinds(&findings).contains(&"grpcweb-mutate-mass-assignment role High/Firm".to_string()), "{:?}", kinds(&findings));
    assert!(kinds(&findings).contains(&"grpcweb-mutate-mass-assignment is_admin High/Firm".to_string()), "{:?}", kinds(&findings));
}

// v2-4, v2-5: the retry with the ids

fn needs_tenant(m: Option<&DynamicMessage>) -> bool {
    int_of(m, "tenant_id") == 1
}

#[tokio::test]
async fn the_retry_sets_no_name_for_admin_role_or_rights() {
    let fields = vec![
        fld("name", 1, Type::String),
        fld("tenant_id", 2, Type::Int64),
        fld("admin_group_id", 3, Type::Int64),
        fld("role_group_id", 4, Type::Int64),
        fld("superuser_org_id", 5, Type::String),
    ];
    let (_, _, sent) = mutate_run(pool_of(fields, out_fields(), &["M0"]), 0, |_, m| if needs_tenant(m) { ans(&[], 0, "") } else { ans(&[], 3, "tenant_id required") }).await;
    let retry = sent[1].as_ref().expect("the retry");
    assert_eq!(int_of(Some(retry), "tenant_id"), 1);
    assert_eq!((int_of(Some(retry), "admin_group_id"), int_of(Some(retry), "role_group_id"), text_of(Some(retry), "superuser_org_id")), (0, 0, String::new()), "{retry}");
}

#[tokio::test]
async fn one_try_later_answer_to_the_retry_does_not_lose_the_injection_tests() {
    let pool = pool_of(vec![fld("name", 1, Type::String), fld("tenant_id", 2, Type::Int64)], out_fields(), &["M0"]);
    let (findings, _, _) = mutate_run(pool, 0, |r, m| {
        if r.post_idx == 1 {
            Resp::Whole(503, "busy".into())
        } else if !needs_tenant(m) {
            ans(&[], 3, "missing")
        } else if text_of(m, "name").ends_with('\'') {
            ans(&[], 13, SQL_ERROR)
        } else {
            ans(&[], 0, "")
        }
    })
    .await;
    assert!(sqli_name_firm(&findings), "{:?}", kinds(&findings));
}

#[tokio::test]
async fn a_healthy_server_gets_the_tenant_id_only_in_the_message_that_tests_it() {
    let pool = pool_of(vec![fld("name", 1, Type::String), fld("tenant_id", 2, Type::Int64)], out_fields(), &["M0"]);
    let (_, _, sent) = mutate_run(pool, 0, |_, _| ans(&[], 0, "")).await;
    let with: Vec<_> = sent.iter().filter(|m| needs_tenant(m.as_ref())).collect();
    assert_eq!(with.len(), 1, "only the mass-assignment message sets tenant_id");
}

// v2-3: the new words for rights count only as the last word

#[tokio::test]
async fn an_ordinary_id_with_staff_root_or_permission_in_its_name_is_set_in_the_baseline() {
    for n in ["staff_id", "root_folder_id", "permission_id"] {
        let pool = pool_of(vec![fld(n, 1, Type::Int64), fld("name", 2, Type::String)], out_fields(), &["M0"]);
        let (findings, _, _) = mutate_run(pool, 0, move |_, m| {
            if int_of(m, n) != 1 {
                ans(&[], 3, "missing")
            } else if text_of(m, "name").ends_with('\'') {
                ans(&[], 13, SQL_ERROR)
            } else {
                ans(&[], 0, "")
            }
        })
        .await;
        assert!(sqli_name_firm(&findings), "{n}: {:?}", kinds(&findings));
    }
}

// v2-6, v2-11: the numbers

#[tokio::test]
async fn a_server_that_refuses_every_message_is_unassessed_without_an_exception_for_ssti() {
    let pool = pool_of(vec![fld("name", 1, Type::String)], out_fields(), &["M0"]);
    let (_, rows, _) = mutate_run(pool, 0, |_, _| ans(&[], 7, "denied")).await;
    let n = rows[0].strip_prefix("unassessed: ").and_then(|t| t.split_once(" of ")).map(|(a, t)| (a.to_string(), t.split(' ').next().unwrap().to_string()));
    assert!(n.as_ref().is_some_and(|(a, b)| a == b), "{}", rows[0]);
}

#[tokio::test]
async fn the_message_that_made_a_finding_counts_as_tested() {
    let pool = pool_of(vec![fld("q", 1, Type::String)], out_fields(), &["M0"]);
    let reply = |_: &Req, m: Option<&DynamicMessage>| if text_of(m, "q").ends_with(['\'', '"', ')', '`', '\\']) { ans(&[], 13, SQL_ERROR) } else { ans(&[], 0, "") };
    let (findings, rows, _) = mutate_run(pool, 2, reply).await;
    assert!(!findings.is_empty());
    assert!(rows[0].starts_with("supported: ") && !rows[0].starts_with("supported: 5 of 5"), "{}", rows[0]);
    assert!(rows[0].contains(" of 6 mutations not tested"), "{}", rows[0]);
}

#[tokio::test]
async fn two_quotes_that_both_give_the_sql_error_make_one_finding() {
    let pool = pool_of(vec![fld("q", 1, Type::String)], out_fields(), &["M0"]);
    let reply = |_: &Req, m: Option<&DynamicMessage>| if text_of(m, "q").ends_with(['\'', '"']) { ans(&[], 13, SQL_ERROR) } else { ans(&[], 0, "") };
    let (findings, _, _) = mutate_run(pool, 0, reply).await;
    assert_eq!(kinds(&findings).iter().filter(|k| k.starts_with("grpcweb-mutate-sqli q ")).count(), 1, "{:?}", kinds(&findings));
}

// v2-10: owner and place ids

#[tokio::test]
async fn accepted_owner_and_place_ids_without_proof_give_one_finding_naming_all_of_them() {
    let fields = vec![fld("org_id", 1, Type::Int64), fld("group_id", 2, Type::Int64), fld("tenant_id", 3, Type::Int64), fld("owner_id", 4, Type::Int64), fld("page", 5, Type::Int32)];
    let (findings, _, _) = mutate_run(pool_of(fields.clone(), vec![fld("msg", 1, Type::String)], &["M0"]), 0, |_, _| ans(&[], 0, "")).await;
    let weak: Vec<_> = findings.iter().filter(|f| f.kind == "grpcweb-mutate-mass-assignment").collect();
    assert_eq!(weak.len(), 1, "{:?}", kinds(&findings));
    assert!(weak[0].confidence == evocrawl::detect::findings::Confidence::Tentative, "{:?}", kinds(&findings));
    for n in ["org_id", "group_id", "tenant_id", "owner_id"] {
        assert!(weak[0].evidence.contains(n), "{}: {}", n, weak[0].evidence);
    }
    // a field with proof in the answer keeps its own finding: `tenant_id` is echoed (field 2), the others are not
    let out = vec![fld("msg", 1, Type::String), fld("tenant_id", 2, Type::Int64)];
    let (findings, _, _) = mutate_run(pool_of(fields, out, &["M0"]), 0, |_, m| ans(&if int_of(m, "tenant_id") == 1 { vec![0x10, 1] } else { vec![] }, 0, "")).await;
    let k = kinds(&findings);
    assert!(k.iter().any(|k| k.starts_with("grpcweb-mutate-mass-assignment tenant_id High/Firm")), "{k:?}");
    assert_eq!(k.iter().filter(|k| k.starts_with("grpcweb-mutate-mass-assignment")).count(), 2, "{k:?}");
}

// lead: the template marker is the marker of the scan

#[tokio::test]
async fn a_stored_product_of_an_earlier_scan_is_not_the_proof_of_this_one() {
    let pool = pool_of(vec![fld("name", 1, Type::String)], out_fields(), &["M0"]);
    // the server renders nothing, but its answer always holds the products that an earlier scan with the
    // same seed (so the same operands) planted: `EVOMUT<tag>a<product>EVOMUT<tag>b`
    let reply = |_: &Req, m: Option<&DynamicMessage>| {
        let v = text_of(m, "name");
        let Some((head, rest)) = v.split_once("{{") else { return ans(&[], 0, "") };
        let Some((expr, tail)) = rest.split_once("}}") else { return ans(&[], 0, "") };
        let (a, b) = expr.split_once('*').unwrap();
        let product = a.parse::<u64>().unwrap() * b.parse::<u64>().unwrap();
        let tag = |s: &str| s.strip_prefix("EVOMUT").map(str::to_owned).unwrap_or_else(|| s[10..].to_owned());
        let stored = format!("EVOMUT{}{product}EVOMUT{}", tag(head), tag(tail));
        let mut o = vec![0x0a, stored.len() as u8];
        o.extend(stored.as_bytes());
        ans(&o, 0, "")
    };
    let (findings, _, _) = mutate_run(pool, 0, reply).await;
    assert!(findings.iter().all(|f| f.kind != "grpcweb-mutate-ssti"), "{:?}", kinds(&findings));
}

// ── the second review: the access test ───────────────────────────────────────────────────────────

/// What the oracle did with an input message: (findings, row text, id fields that were written, requests).
async fn bola_run(
    input: Vec<FieldDescriptorProto>,
    output: Vec<FieldDescriptorProto>,
    limit: usize,
    reply: impl Fn(&Req, Option<&DynamicMessage>) -> Resp + Send + Sync + 'static,
) -> (Vec<evocrawl::detect::findings::Finding>, String, Vec<String>, usize, usize) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let pool = pool_of(input, output, &["M0"]);
    let desc = pool.get_message_by_name("store.In").unwrap();
    let log: Log = Arc::default();
    let (seen, d) = (log.clone(), desc.clone());
    let base = cut_server::spawn(move |req: &Req| {
        seen.lock().unwrap().push(req.body.clone());
        reply(req, decoded(&req.body, &d).as_ref())
    })
    .await;
    let (adapter, surface) = adapter_for(pool, &base, "M0");
    let h = harness(&base, true, limit);
    let (findings, statuses) = grpcweb_oracle::run(&adapter, &surface, &relations(true), &h).await;
    let mut fields: Vec<String> = log
        .lock()
        .unwrap()
        .iter()
        .filter_map(|b| decoded(b, &desc))
        .flat_map(|m| m.fields().map(|(f, _)| f.name().to_string()).collect::<Vec<_>>())
        .collect();
    fields.sort();
    fields.dedup();
    let sent = log.lock().unwrap().len();
    let common_left = h.config.budget.load(std::sync::atomic::Ordering::SeqCst);
    (findings, row(statuses[0].1.clone()), fields, sent, common_left)
}

/// The owner and the second identity get the object, the control (every third request) is refused.
fn leaking(id_field: &'static str) -> impl Fn(&Req, Option<&DynamicMessage>) -> Resp + Send + Sync + 'static {
    move |r, m| {
        let v = int_of(m, id_field);
        if v == 0 {
            ans(&[], 3, "")
        } else if r.post_idx % 3 == 2 {
            ans(&[], 7, "")
        } else {
            ans(&[8, v as u8], 0, "")
        }
    }
}

#[tokio::test]
async fn an_id_field_without_a_separate_id_word_or_with_a_right_in_its_name_is_still_tested() {
    for (a, c) in [("orderid", "request_id"), ("accountid", "uid"), ("staff_id", "name"), ("role_id", "name"), ("order_id", "request_id")] {
        let (findings, text, _, _, _) = bola_run(vec![fld(a, 1, Type::Int64), fld(c, 2, Type::Int64)], vec![fld(a, 1, Type::Int64)], 0, leaking(a)).await;
        let k: Vec<String> = findings.iter().map(kind_conf).collect();
        assert_eq!(k, ["security_boundary_violation_validated High/Firm"], "{{{a},{c}}}: {text}");
    }
}

#[tokio::test]
async fn the_id_field_choice() {
    let tested = |fields: &[(&'static str, Type)]| {
        let input: Vec<_> = fields.iter().enumerate().map(|(i, (n, t))| fld(n, i as i32 + 1, *t)).collect();
        async move { bola_run(input, vec![fld("x", 1, Type::Int64)], 0, |_, _| ans(&[], 7, "")).await.2 }
    };
    // `paid` holds no id word: `id` is tested; `role` alone never; a name for rights with an id word only without another id
    assert_eq!(tested(&[("paid", Type::Int64), ("id", Type::Int64)]).await, ["id"]);
    assert_eq!(tested(&[("role", Type::String), ("name", Type::String)]).await, ["name"]);
    assert_eq!(tested(&[("role_id", Type::Int64), ("user_id", Type::Int64)]).await, ["user_id"]);
    assert_eq!(tested(&[("userId", Type::Int64), ("name", Type::String)]).await, ["userId"]);
}

#[tokio::test]
async fn a_control_that_is_not_logged_in_decides_nothing() {
    // HTTP 401 and grpc-status 16 are also the answer to an expired login of the control
    let capped: [(&str, Control); 2] = [("http 401", |_| Resp::Whole(401, "login".into())), ("grpc 16", |_| ans(&[], 16, "unauthenticated"))];
    for (tag, control) in capped {
        let (findings, text) = bola_with_control(control).await;
        let k: Vec<String> = findings.iter().map(kind_conf).collect();
        assert!(k == ["suspicious_access_differential Medium/Tentative"] && findings[0].evidence.contains("control gave no usable answer"), "{tag}: {k:?} ({text})");
    }
}

#[tokio::test]
async fn the_access_test_has_its_own_counter() {
    let ten: Vec<_> = ["order", "user", "item", "cart", "shop", "tenant", "org", "owner", "group", "file"].iter().enumerate().map(|(i, n)| fld(&format!("{n}_id"), i as i32 + 1, Type::Int64)).collect();
    let (_, _, _, sent, left) = bola_run(ten.clone(), vec![fld("x", 1, Type::Int64)], 500, |_, _| ans(&[], 0, "")).await;
    assert_eq!((sent, left), (60, 500), "ten id fields: 60 requests, none from the common counter");
    // the request limit is the ceiling: `--injection-budget 10` allows ten requests, and 0 allows 128
    let (_, text, _, sent, _) = bola_run(ten.clone(), vec![fld("x", 1, Type::Int64)], 10, |_, _| ans(&[], 0, "")).await;
    assert_eq!(sent, 10, "{text}");
    let many: Vec<_> = (0..30).map(|i| fld(&format!("k{i}_id"), i + 1, Type::Int64)).collect();
    let (_, _, _, sent, _) = bola_run(many, vec![fld("x", 1, Type::Int64)], 0, |_, _| ans(&[], 0, "")).await;
    assert_eq!(sent, 128);
}

#[tokio::test]
async fn an_owner_who_gets_no_object_ends_the_comparison() {
    for status in [13u32, 16, 5] {
        let (_, text, _, sent, _) = bola_run(vec![fld("id", 1, Type::Int64)], vec![fld("id", 1, Type::Int64)], 0, move |_, _| ans(&[], status, "")).await;
        assert_eq!(sent, 2, "grpc {status}: one request for each id");
        assert!(text.starts_with("unassessed: 2 of 2") && text.contains("no usable control"), "grpc {status}: {text}");
    }
}
