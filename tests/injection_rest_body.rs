//! Injection points in the JSON bodies of learned and described REST writes.

mod common;

/// Without `proto` there is no JSON-body locus: a surface with a REST write gives no candidate.
#[cfg(all(feature = "inject", not(feature = "proto")))]
#[test]
fn the_default_build_is_unchanged() {
    use evocrawl::detect::Detector;
    let surface = common::blank_surface("http://t.example");
    assert!(evocrawl::detect::xss::XssDetector::new().candidates(&surface).is_empty());
}

#[cfg(all(feature = "inject", feature = "proto"))]
mod proto {
    use super::common;
    use evocrawl::capability::CapabilityStatus;
    use evocrawl::detect::candidate::{Candidate, Locus};
    use evocrawl::detect::inject::synth::{protocol_plane_coverage_for, synthesize_protocol_candidates};
    use evocrawl::report::AttackSurface;
    use evocrawl::surface::{BodyFieldSchema, RestOperation};
    use serde_json::{json, Value};

    const SERVER: &str = "http://t.example";

    /// A schema as the learned model gives it: a type, nothing required.
    fn node(given: Value) -> BodyFieldSchema {
        let mut node = json!({"field_type": "", "required": false, "min": null, "max": null, "exclusive_min": null,
            "exclusive_max": null, "multiple_of": null, "pattern": null, "enum_values": [], "items": null, "properties": {}});
        node.as_object_mut().unwrap().extend(given.as_object().unwrap().clone());
        serde_json::from_value(node).unwrap()
    }

    fn string() -> BodyFieldSchema {
        node(json!({"field_type": "string"}))
    }

    fn object(fields: &[(&str, BodyFieldSchema)]) -> BodyFieldSchema {
        let mut root = node(json!({"field_type": "object"}));
        root.properties = fields.iter().map(|(n, f)| (n.to_string(), f.clone())).collect();
        root
    }

    fn write(server: &str, method: &str, path: &str, schema: BodyFieldSchema) -> RestOperation {
        RestOperation {
            method: method.to_string(),
            path: path.to_string(),
            server: server.to_string(),
            params: Vec::new(),
            has_request_body: true,
            request_body_media_types: vec!["application/json".to_string()],
            security: Vec::new(),
            provenance: vec!["js-callsite".to_string()],
            reachable: true,
            mutating: true,
            request_body_schema: Some(schema),
            answer_fields: Default::default(),
        }
    }

    fn surface(ops: Vec<RestOperation>) -> AttackSurface {
        let mut s = common::blank_surface(SERVER);
        s.rest_operations = ops;
        s
    }

    fn post(path: &str, schema: BodyFieldSchema) -> AttackSurface {
        surface(vec![write(SERVER, "POST", path, schema)])
    }

    fn body_of(c: &Candidate) -> (Value, Vec<String>) {
        let Locus::JsonBody { base, path } = &c.locus else { panic!("not a JSON body: {c:?}") };
        (serde_json::from_str(base).unwrap(), path.clone())
    }

    fn paths(cands: &[Candidate]) -> Vec<String> {
        cands.iter().map(|c| body_of(c).1.join(".")).collect()
    }

    fn row(s: &AttackSurface) -> evocrawl::detect::inject::coverage::FamilyCoverage {
        protocol_plane_coverage_for(s).into_iter().find(|r| r.family == "json_body").unwrap()
    }

    #[test]
    fn a_learned_json_body_yields_one_injection_candidate_per_string_leaf() {
        let s = post("/api/notes", object(&[("title", string()), ("meta", object(&[("text", node(json!({})))]))]));
        let cands = synthesize_protocol_candidates(&s);
        assert_eq!(paths(&cands), ["meta.text", "title"], "{cands:?}");
        for c in &cands {
            assert_eq!((c.method.as_str(), c.url.as_str()), ("POST", "http://t.example/api/notes"));
            let (base, path) = body_of(c);
            // the base holds our own text at every string leaf
            assert!(base["title"].as_str().unwrap().starts_with("evo"), "{base}");
            assert!(base["meta"]["text"].as_str().unwrap().starts_with("evo"), "{base} {path:?}");
        }
        // the same bodies on a second call
        assert_eq!(body_of(&synthesize_protocol_candidates(&s)[0]), body_of(&cands[0]));
        // an operation that is listed twice is planned once
        let mut twice = s.clone();
        twice.rest_operations.push(s.rest_operations[0].clone());
        assert_eq!(synthesize_protocol_candidates(&twice).len(), 2);
    }

    #[test]
    fn a_numeric_or_boolean_leaf_is_not_an_injection_candidate() {
        let mut list = node(json!({"field_type": "array"}));
        list.items = Some(Box::new(object(&[("inner", string())])));
        let s = post(
            "/api/notes",
            object(&[
                ("count", node(json!({"field_type": "integer"}))),
                ("ratio", node(json!({"field_type": "number"}))),
                ("flag", node(json!({"field_type": "boolean"}))),
                ("none", node(json!({"field_type": "null"}))),
                ("list", list),
                ("empty", node(json!({"field_type": "object"}))),
                ("text", string()),
            ]),
        );
        assert_eq!(paths(&synthesize_protocol_candidates(&s)), ["text"]);
    }

    fn forty() -> AttackSurface {
        let names: Vec<String> = (0..40).map(|i| format!("f{i:02}")).collect();
        let fields: Vec<(&str, BodyFieldSchema)> = names.iter().map(|n| (n.as_str(), string())).collect();
        post("/api/notes", object(&fields))
    }

    #[test]
    fn json_body_injection_is_capped_at_32_per_operation() {
        let s = forty();
        let cands = synthesize_protocol_candidates(&s);
        assert_eq!(cands.len(), 32);
        assert_eq!(paths(&cands).first().unwrap(), "f00");
        assert_eq!(paths(&cands).last().unwrap(), "f31");
        let row = row(&s);
        assert_eq!(row.status, CapabilityStatus::Degraded, "{row:?}");
        assert!(row.note.contains("8 string field(s) beyond the limit of 32 per operation were NOT sent"), "{}", row.note);
    }

    #[test]
    fn the_json_body_plane_reports_what_it_sent() {
        let s = post("/api/notes", object(&[("title", string()), ("text", string())]));
        let row_ = row(&s);
        assert_eq!(row_.status, CapabilityStatus::Supported, "{row_:?}");
        assert!(row_.note.contains("2 string field(s) of 1 REST write operation(s)"), "{}", row_.note);
        // nothing to send: the row stays as it was
        let none = row(&common::blank_surface(SERVER));
        assert_eq!(none.status, CapabilityStatus::NotObserved, "{none:?}");
    }

    // ── safety ───────────────────────────────────────────────────────────────────────────────────

    fn required(field_type: &str) -> BodyFieldSchema {
        node(json!({"field_type": field_type, "required": true}))
    }

    #[test]
    fn an_injection_base_holds_no_guessed_id_credential_or_email() {
        let email = node(json!({"field_type": "string", "format": "email"}));
        let fields = [
            ("id", node(json!({"field_type": "integer"}))),
            ("ownerId", node(json!({"field_type": "integer"}))),
            ("password", string()),
            ("apiToken", string()),
            ("contact", email),
            ("role", string()),
            ("status", string()),
            ("name", string()),
        ];
        let s = surface(vec![write(SERVER, "PUT", "/api/users/5", object(&fields))]);
        let cands = synthesize_protocol_candidates(&s);
        assert_eq!(paths(&cands), ["name"]);
        let base = body_of(&cands[0]).0;
        assert_eq!(base.as_object().unwrap().keys().collect::<Vec<_>>(), ["name"], "{base}");
    }

    #[test]
    fn a_dangerous_write_gets_no_injection_candidate() {
        let text = || object(&[("note", string())]);
        let ops = vec![
            write(SERVER, "DELETE", "/api/notes/1", text()),
            write(SERVER, "POST", "/api/payment", text()),
            write("http://t.example/transfer", "POST", "/new", text()),
            write(SERVER, "POST", "/api/password/reset", text()),
            write(SERVER, "PUT", "/api/users/5", object(&[("mail", required("string"))])),
            write(SERVER, "POST", "/api/items", object(&[("note", string()), ("user_id", required("integer"))])),
            write(SERVER, "POST", "/api/things/{id}", text()),
        ];
        let s = surface(ops);
        let cands = synthesize_protocol_candidates(&s);
        assert!(cands.is_empty(), "{cands:?}");
        let row = row(&s);
        assert_eq!(row.status, CapabilityStatus::Degraded, "{row:?}");
        assert!(row.note.contains("7 REST write operation(s) NOT sent"), "{}", row.note);
    }

    #[test]
    fn a_required_right_or_state_of_an_update_is_not_injected() {
        let fields = [("name", string()), ("role", required("string")), ("status", required("string"))];
        let s = surface(vec![write(SERVER, "PATCH", "/api/users/5", object(&fields))]);
        assert_eq!(paths(&synthesize_protocol_candidates(&s)), ["name"]);
    }

    // ── the families, against a server ───────────────────────────────────────────────────────────

    use std::sync::atomic::AtomicUsize;
    use std::sync::{Arc, Mutex};

    use common::{FixtureRequest, FixtureServer};
    use evocrawl::detect::harness::{Identity, ScanConfig};
    use evocrawl::detect::sqli::SqliDetector;
    use evocrawl::detect::xss::XssDetector;
    use evocrawl::detect::{Detector, DetectorRegistry, ScanReport, run_scan};
    use evocrawl::ratelimit::HostRateLimiter;
    use evocrawl::scope::Scope;

    /// `/api/notes`: a POST of a JSON note. A `'` in the title gives an SQL error; the title is shown
    /// as HTML. The bodies that arrive are kept.
    async fn notes() -> (FixtureServer, Arc<Mutex<Vec<String>>>) {
        let server = FixtureServer::new().await;
        let arrived: Arc<Mutex<Vec<String>>> = Arc::default();
        let kept = arrived.clone();
        server.register(
            "/api/notes",
            Arc::new(move |req: &FixtureRequest| {
                kept.lock().unwrap().push(req.body.clone());
                let body: Value = serde_json::from_str(&req.body).unwrap_or_default();
                let title = body["title"].as_str().unwrap_or_default().to_string();
                if title.matches('\'').count() % 2 == 1 {
                    let error = "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version";
                    return (500, "text/html".to_string(), error.to_string());
                }
                (200, "text/html".to_string(), format!("<html><body><div>{title}</div></body></html>"))
            }),
        );
        (server, arrived)
    }

    fn notes_surface(server: &FixtureServer) -> AttackSurface {
        let base = server.base_url();
        let mut s = surface(vec![write(&base, "POST", "/api/notes", object(&[("title", string()), ("subscribe_to", string())]))]);
        s.seed = base;
        s
    }

    async fn scan(s: AttackSurface, detector: Box<dyn Detector>, allow_destructive: bool, blocklist: &[&str]) -> ScanReport {
        let seed = url::Url::parse(&s.seed).unwrap();
        let config = Arc::new(ScanConfig {
            scope: Scope::new(&seed, &[], &[], &[]),
            allow_destructive,
            destructive_blocklist: blocklist.iter().map(|w| w.to_string()).collect(),
            rate_limiter: HostRateLimiter::new(0),
            budget: Arc::new(AtomicUsize::new(usize::MAX)),
            budget_max: 0,
        });
        let mut registry = DetectorRegistry::new();
        registry.register(detector);
        run_scan(s, registry, config, Arc::new(Identity::anonymous().unwrap())).await.unwrap()
    }

    #[tokio::test]
    async fn xss_and_sqli_find_the_defects_of_a_learned_body() {
        let (server, _) = notes().await;
        for (detector, kind) in [
            (Box::new(XssDetector::new()) as Box<dyn Detector>, "xss"),
            (Box::new(SqliDetector::new()) as Box<dyn Detector>, "sqli"),
        ] {
            let report = scan(notes_surface(&server), detector, true, &[]).await;
            assert!(report.findings.iter().any(|f| f.kind == kind && f.param == "title"), "{kind}: {:?}", report.findings);
        }
    }

    fn report_row(report: &ScanReport) -> &evocrawl::detect::inject::coverage::FamilyCoverage {
        report.family_coverage.iter().find(|r| r.family == "json_body").unwrap()
    }

    #[tokio::test]
    async fn without_allow_destructive_the_plane_is_policy_blocked_and_nothing_is_sent() {
        let (server, arrived) = notes().await;
        let report = scan(notes_surface(&server), Box::new(SqliDetector::new()), false, &[]).await;
        assert!(arrived.lock().unwrap().is_empty());
        let row = report_row(&report);
        assert_eq!(row.status, CapabilityStatus::PolicyBlocked, "{row:?}");
        assert!(row.note.contains("nothing was sent"), "{}", row.note);
    }

    #[tokio::test]
    async fn a_body_with_a_blocked_word_of_the_user_is_not_sent() {
        for detector in [Box::new(XssDetector::new()) as Box<dyn Detector>, Box::new(SqliDetector::new())] {
            let (server, arrived) = notes().await;
            let mut s = notes_surface(&server);
            s.pages = vec![serde_json::from_value(json!({"url": format!("{}/safe", server.base_url()), "status": 200,
                "auth_state": "anonymous"})).unwrap()];
            let report = scan(s, detector, true, &["subscribe"]).await;
            assert!(arrived.lock().unwrap().is_empty(), "{:?}", arrived.lock().unwrap());
            let row = report_row(&report);
            assert_eq!(row.status, CapabilityStatus::Degraded, "{row:?}");
            assert!(row.note.contains("a blocked word"), "{}", row.note);
        }
    }

    /// A required `format: "email"` field, under a name that holds none of [`is_credential`]'s own
    /// words — so it is excluded only through the schema's `format`, never through its name.
    fn required_email() -> BodyFieldSchema {
        node(json!({"field_type": "string", "format": "email", "required": true}))
    }

    /// partB-1 (Major, amendment-B-2.md): a non-create write must not inject into a credential-named
    /// leaf (`password`) or an email-format leaf (`contact`, named so its exclusion is proved by
    /// `format`, not by a credential word in its name) — only the benign `name` leaf is a candidate.
    #[test]
    fn a_required_credential_or_email_leaf_of_a_non_create_write_is_not_injected() {
        let fields = [("name", string()), ("contact", required_email()), ("password", required("string"))];
        // a PUT to a record id: no-create, and not an account address (so it is not `bare`)
        let s = surface(vec![write(SERVER, "PUT", "/api/users/5", object(&fields))]);
        let cands = synthesize_protocol_candidates(&s);
        assert_eq!(paths(&cands), ["name"], "{cands:?}");
        let row = row(&s);
        assert!(row.note.contains("2 role, right, state, credential or email field(s)"), "{}", row.note);
    }

    /// A create write (sign-up) is unchanged: its credential-named and email-format leaves of the
    /// NEW record are still injection candidates.
    #[test]
    fn a_create_write_still_injects_into_its_credential_and_email_leaves() {
        let fields = [("name", string()), ("contact", required_email()), ("password", required("string"))];
        let s = surface(vec![write(SERVER, "POST", "/api/users", object(&fields))]);
        assert_eq!(paths(&synthesize_protocol_candidates(&s)), ["contact", "name", "password"]);
    }

    /// partB-2 (Nit): the leaf walk is bounded by the same node budget as `body_skeleton`'s
    /// `object()`, so a hostile very-wide schema cannot drive it unbounded.
    #[test]
    fn the_leaf_walk_is_bounded_on_a_wide_schema() {
        let names: Vec<String> = (0..400).map(|i| format!("g{i:04}")).collect();
        let fields: Vec<(&str, BodyFieldSchema)> = names.iter().map(|n| (n.as_str(), string())).collect();
        let s = post("/api/notes", object(&fields));
        // the skeleton itself already bounds the body to MAX_NODES (256) fields, and the cap then
        // takes the first 32 of those — the walk must not visit more than the node budget either.
        let cands = synthesize_protocol_candidates(&s);
        assert_eq!(cands.len(), 32);
        let row = row(&s);
        assert!(row.note.contains("beyond the limit of 32"), "{}", row.note);
    }
}
