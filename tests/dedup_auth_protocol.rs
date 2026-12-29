//! method-in-dedup-keys, group dedup-auth-protocol: what the JWT, OAuth, workflow-bypass and chain
//! detectors and the SOAP and AsyncAPI importers say about requests that were refused and answers that
//! were cut off. A refused or cut field is counted in the coverage row (never "validated" or "no
//! violation"), and a cut readback or sink body is not an empty answer. Net-free: in-process servers.

#![cfg(any(feature = "authvuln", feature = "multistep", feature = "proto-soap", feature = "proto-asyncapi"))]
#![allow(dead_code)]

mod common;
#[path = "cut_server/mod.rs"]
mod cut_server;

use std::sync::atomic::AtomicUsize;
use std::sync::Arc;

use url::Url;

use evocrawl::crawl::StopReason;
#[allow(unused_imports)]
use evocrawl::detect::Detector;
use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::report::{AttackSurface, PageEntry};
use evocrawl::scope::Scope;

fn harness(base: &str, allow_destructive: bool, blocklist: Vec<String>, identity: Identity) -> Harness {
    let seed = Url::parse(base).unwrap();
    Harness {
        config: Arc::new(ScanConfig {
            scope: Scope::new(&seed, &[], &[], &[]),
            allow_destructive,
            destructive_blocklist: blocklist,
            rate_limiter: HostRateLimiter::new(0),
            budget: Arc::new(AtomicUsize::new(1000)),
            budget_max: 1000,
        }),
        identity: Arc::new(identity),
    }
}

fn surface(seed: &str, pages: &[(&str, &str)]) -> AttackSurface {
    AttackSurface {
        seed: seed.to_string(),
        stopped_reason: StopReason::Completed,
        pages: pages.iter().map(|(u, a)| PageEntry { url: u.to_string(), status: 200, auth_state: a.to_string() }).collect(),
        forms: vec![],
        endpoints: vec![],
        discovered_endpoints: vec![],
        evo: Default::default(),
        evo_fidelity: None,
        target_revision: Default::default(),
        #[cfg(feature = "proto")]
        rest_operations: vec![],
        #[cfg(feature = "proto")]
        graphql_operations: vec![],
        #[cfg(feature = "proto")]
        ws_endpoints: vec![],
        #[cfg(feature = "proto")]
        soap_operations: vec![],
        #[cfg(feature = "proto")]
        grpcweb_endpoints: vec![],
        #[cfg(feature = "proto")]
        asyncapi_channels: vec![],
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
    }
}

async fn run_all(det: &dyn evocrawl::detect::Detector, s: &AttackSurface, h: &Harness) -> Vec<evocrawl::detect::findings::Finding> {
    let mut out = Vec::new();
    for c in det.candidates(s) {
        out.extend(det.run(&c, h).await.unwrap());
    }
    out
}

// ── OAuth ─────────────────────────────────────────────────────────────────────

#[cfg(feature = "authvuln")]
mod oauth {
    use super::*;
    use evocrawl::capability::CapabilityStatus;
    use evocrawl::detect::authvuln::oauth::OAuthDetector;

    /// An authorize URL (state and PKCE present: no flow-integrity finding) that is out of scope: the
    /// redirect_uri probe is refused, so nothing was tested. The row must not say "validated".
    #[tokio::test]
    async fn a_refused_redirect_probe_is_counted_and_is_not_validated() {
        let base = cut_server::spawn(|_| cut_server::whole("{}")).await;
        let authz = "http://elsewhere.invalid/authorize?response_type=code&client_id=a&redirect_uri=http://elsewhere.invalid/cb&state=x&code_challenge=c".to_string();
        let det = OAuthDetector::new();
        let findings = run_all(&det, &surface(&base, &[(&authz, "unauthenticated")]), &harness(&base, false, vec![], Identity::anonymous().unwrap())).await;
        assert!(findings.is_empty(), "{findings:?}");
        let row = det.family_coverage().remove(0);
        assert_ne!(row.status, CapabilityStatus::NotObserved, "{row:?}");
        assert!(row.note.contains("1 field not tested") && row.note.contains("out of scope"), "{row:?}");
        assert!(!row.note.contains("validated"), "{row:?}");
    }
}

// ── JWT ───────────────────────────────────────────────────────────────────────

#[cfg(feature = "authvuln")]
mod jwt {
    use super::*;
    use evocrawl::detect::authvuln::jwt::JwtDetector;

    const HS256: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhbGljZSIsInJvbGUiOiJ1c2VyIn0.ERERERERERERERERERERERERERERERERERERERERERE";

    /// A protected page whose address holds a blocked word is not sent; the row counts it with the
    /// shared wording.
    #[tokio::test]
    async fn an_address_with_a_blocked_word_is_counted_with_the_shared_wording() {
        let base = cut_server::spawn(|_| cut_server::whole("{}")).await;
        let page = format!("{base}/delete-account");
        let det = JwtDetector::new(Some(HS256.to_string()), Arc::new(Identity::anonymous().unwrap()));
        let h = harness(&base, false, evocrawl::destructive::default_blocklist(), Identity::anonymous().unwrap());
        let _ = run_all(&det, &surface(&base, &[(&page, "bearer")]), &h).await;
        let row = det.family_coverage().remove(0);
        assert!(row.note.contains("1 field not tested: 1 refused by the destructive-URL gate"), "{row:?}");
    }
}

// ── workflow bypass and chain ─────────────────────────────────────────────────

#[cfg(feature = "multistep")]
mod multistep {
    use super::*;
    use cut_server::{spawn, whole, Resp};
    use evocrawl::capability::CapabilityStatus;
    use evocrawl::detect::multistep::{ChainClass, ChainDetector, WorkflowBypassDetector};
    use evocrawl::surface::{DeclaredFlow, FlowSource, Step, WitnessSpec};

    fn step(id: &str, url: &str, privileged: bool, prereq: &[&str], witness: Option<WitnessSpec>) -> Step {
        Step {
            id: id.to_string(),
            order: 0,
            method: "POST".to_string(),
            url: url.to_string(),
            field: "item".to_string(),
            body: None,
            privileged,
            prerequisites: prereq.iter().map(|s| s.to_string()).collect(),
            auth_transition: false,
            witness,
        }
    }

    fn flow_surface(base: &str, sink_class: Option<&str>) -> AttackSurface {
        let mut s = surface(base, &[]);
        s.declared_flows.push(DeclaredFlow {
            id: "checkout".to_string(),
            source: FlowSource::Declared,
            steps: vec![
                step("cart", "/cart", false, &[], None),
                step(
                    "pay",
                    "/pay",
                    true,
                    &["cart"],
                    Some(WitnessSpec { readback_url: "/orders".to_string(), sink_class: sink_class.map(str::to_string) }),
                ),
            ],
            variants: vec![],
        });
        s
    }

    /// Every write is accepted; the readback of the effect is cut off (11 MB announced, none sent).
    async fn cut_readback_base() -> String {
        spawn(|r| if r.method == "GET" { Resp::Cut(200) } else { whole("{}") }).await
    }

    #[tokio::test]
    async fn a_step_the_method_gate_refused_is_counted_by_the_workflow_row() {
        let base = spawn(|_| whole("{}")).await;
        let det = WorkflowBypassDetector::new();
        let _ = run_all(&det, &flow_surface(&base, None), &harness(&base, false, vec![], Identity::anonymous().unwrap())).await;
        let row = det.family_coverage().remove(0);
        assert_eq!(row.status, CapabilityStatus::PolicyBlocked, "{row:?}");
        assert!(row.note.contains("3 fields not tested: 3 refused by the method gate"), "{row:?}");
    }

    #[tokio::test]
    async fn a_cut_readback_is_not_read_as_the_marker_not_surfacing() {
        let base = cut_readback_base().await;
        let det = WorkflowBypassDetector::new();
        let findings = run_all(&det, &flow_surface(&base, None), &harness(&base, true, vec![], Identity::anonymous().unwrap())).await;
        assert!(!findings.is_empty(), "the writes were accepted, so there are Tentative findings");
        for f in &findings {
            assert!(!f.evidence.contains("did NOT surface"), "a cut readback was judged: {}", f.evidence);
            assert!(f.evidence.contains("not judged"), "{}", f.evidence);
        }
        let row = det.family_coverage().remove(0);
        assert!(row.note.contains("body over the size limit"), "{row:?}");
    }

    #[tokio::test]
    async fn a_cut_sink_is_not_an_empty_answer() {
        let base = cut_readback_base().await;
        let det = ChainDetector::new(ChainClass::Sqli);
        let findings = run_all(&det, &flow_surface(&base, Some("sqli")), &harness(&base, true, vec![], Identity::anonymous().unwrap())).await;
        assert!(findings.is_empty(), "{findings:?}");
        let row = det.family_coverage().remove(0);
        assert_eq!(row.status, CapabilityStatus::Unassessed, "{row:?}");
        assert!(row.note.contains("body over the size limit") && !row.note.contains("did NOT surface"), "{row:?}");
    }

    #[tokio::test]
    async fn a_plant_the_method_gate_refused_is_counted_by_the_chain_row() {
        let base = spawn(|_| whole("{}")).await;
        let det = ChainDetector::new(ChainClass::Sqli);
        let _ = run_all(&det, &flow_surface(&base, Some("sqli")), &harness(&base, false, vec![], Identity::anonymous().unwrap())).await;
        let row = det.family_coverage().remove(0);
        assert_eq!(row.status, CapabilityStatus::PolicyBlocked, "{row:?}");
        assert!(row.note.contains("1 field not tested: 1 refused by the method gate"), "{row:?}");
    }
}

// ── SOAP and AsyncAPI: an explicit description that came back cut ─────────────

#[cfg(any(feature = "proto-soap", feature = "proto-asyncapi"))]
mod cut_description {
    use super::*;

    #[derive(Clone, Default)]
    struct Sink(Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for Sink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Sink {
        type Writer = Sink;
        fn make_writer(&'a self) -> Sink {
            self.clone()
        }
    }

    /// The log of one run of `f`, on this thread.
    async fn log_of<F: std::future::Future<Output = ()>>(f: F) -> String {
        let sink = Sink::default();
        let subscriber = tracing_subscriber::fmt().with_writer(sink.clone()).with_ansi(false).finish();
        crate::common::init_tracing();
        let guard = tracing::subscriber::set_default(subscriber);
        f.await;
        drop(guard);
        String::from_utf8(sink.0.lock().unwrap().clone()).unwrap()
    }

    #[cfg(feature = "proto-soap")]
    #[tokio::test]
    async fn a_cut_wsdl_given_explicitly_warns_that_it_was_cut() {
        use evocrawl::protocol::soap::SoapAdapter;
        let base = cut_server::spawn(|_| cut_server::Resp::Cut(200)).await;
        let h = harness(&base, false, vec![], Identity::anonymous().unwrap());
        let mut s = surface(&base, &[]);
        let url = format!("{base}/calc?wsdl");
        let log = log_of(async { SoapAdapter::enrich_surface(&mut s, Some(&url), &h, false).await }).await;
        let warning = log.lines().find(|l| l.contains("WARN")).unwrap_or_else(|| panic!("no warning: {log}"));
        assert!(warning.contains("cut"), "{warning}");
        // a document that is not a WSDL is still told as before
        let base = cut_server::spawn(|_| cut_server::whole("<html/>")).await;
        let h = harness(&base, false, vec![], Identity::anonymous().unwrap());
        let url = format!("{base}/calc?wsdl");
        let log = log_of(async { SoapAdapter::enrich_surface(&mut s, Some(&url), &h, false).await }).await;
        assert!(log.contains("WARN") && !log.contains("cut"), "{log}");
    }

    #[cfg(feature = "proto-asyncapi")]
    #[tokio::test]
    async fn a_cut_asyncapi_document_given_explicitly_warns_that_it_was_cut() {
        use evocrawl::protocol::asyncapi::AsyncApiAdapter;
        let base = cut_server::spawn(|_| cut_server::Resp::Cut(200)).await;
        let h = harness(&base, false, vec![], Identity::anonymous().unwrap());
        let mut s = surface(&base, &[]);
        let url = format!("{base}/asyncapi.json");
        let log = log_of(async { AsyncApiAdapter::enrich_surface(&mut s, Some(&url), &h, false).await }).await;
        let warning = log.lines().find(|l| l.contains("WARN")).unwrap_or_else(|| panic!("no warning: {log}"));
        assert!(warning.contains("cut"), "{warning}");
        let base = cut_server::spawn(|_| cut_server::whole("{}")).await;
        let h = harness(&base, false, vec![], Identity::anonymous().unwrap());
        let url = format!("{base}/asyncapi.json");
        let log = log_of(async { AsyncApiAdapter::enrich_surface(&mut s, Some(&url), &h, false).await }).await;
        assert!(log.contains("WARN") && !log.contains("cut"), "{log}");
    }
}
