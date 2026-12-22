//! The forms of a page whose action is the address of the page share ONE allocation with it
//! (5,000 forms under a 60,000-byte address held 300 MB, in the crawl and again when a report was
//! read back). Pointer equality is compared through `as_ptr`, whatever the type of the action.

mod common;

use std::sync::Arc;

use evocrawl::auth::Auth;
use evocrawl::crawl::{CrawlOptions, crawl};
use evocrawl::report::AttackSurface;
use evocrawl::surface::PageForm;
use url::Url;

fn same_allocation(a: &str, b: &str) -> bool {
    std::ptr::eq(a.as_ptr(), b.as_ptr())
}

/// 1,000 forms without an action on a page with a 10,000-character address.
#[test]
fn the_forms_of_one_page_extract_to_one_allocation_for_an_empty_action() {
    let base = Url::parse(&format!("http://t.test/{}", "p".repeat(10_000))).unwrap();
    let html = format!("<html><body>{}</body></html>", "<form method=post><input name=a></form>".repeat(1000));
    let forms = evocrawl::extract::extract_forms(&html, &base);
    assert_eq!(forms.len(), 1000);
    assert!(forms.iter().all(|f| &*f.action == base.as_str()), "the action is the address of the page");
    assert!(forms.iter().all(|f| same_allocation(&f.action, &forms[0].action)), "one allocation for 1,000 actions");
}

#[test]
fn an_action_that_is_not_the_page_is_its_own_text() {
    let base = Url::parse("http://t.test/page").unwrap();
    let forms = evocrawl::extract::extract_forms("<form action='/x'></form><form action=''></form>", &base);
    assert_eq!(&*forms[0].action, "http://t.test/x");
    assert_eq!(&*forms[1].action, "http://t.test/page");
}

/// A report read back: an action that was left out (it is the page address) shares the allocation
/// of the address of its page.
#[test]
fn a_report_read_back_shares_the_page_address_with_the_actions() {
    let page = format!("http://t.test/{}", "p".repeat(10_000));
    let json = format!(
        r#"{{"seed":"http://t.test/","stopped_reason":"completed","pages":[],"endpoints":[],"discovered_endpoints":[],
        "forms":[{{"url":"{page}","method":"GET","inputs":[]}},{{"method":"GET","inputs":[]}},{{"method":"POST","inputs":[]}}]}}"#
    );
    let back: AttackSurface = serde_json::from_str(&json).unwrap();
    assert_eq!(back.forms.len(), 3);
    for f in &back.forms {
        assert_eq!(&*f.form.action, page);
        assert!(same_allocation(&f.form.action, &f.url), "the action is the allocation of the page address");
    }
}

/// The same through the crawl: the forms of a fetched page.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_crawl_report_shares_the_page_address_with_the_actions() {
    let server = common::FixtureServer::new().await;
    let page = format!("<html><body>{}</body></html>", "<form method=post><input name=a></form>".repeat(50));
    server.register("/", Arc::new(move |_| (200, "text/html".to_string(), page.clone())));
    let base = server.base_url();
    let opts = CrawlOptions {
        concurrency: 1,
        max_depth: 0,
        max_pages: 3,
        crawl_timeout: None,
        request_timeout: std::time::Duration::from_secs(5),
        max_redirects: 5,
        scope_hosts: Vec::new(),
        includes: Vec::new(),
        excludes: Vec::new(),
        rate_per_sec: 0,
        respect_robots: false,
        destructive_filter: true,
        destructive_blocklist: evocrawl::destructive::default_blocklist(),
        user_agent: "evocrawl-test/0.1".to_string(),
        auth: Auth::None,
        cookies_txt: None,
        cookies_json: None,
        headers_file: None,
        relogin_max_attempts: 1,
        relogin_backoff: std::time::Duration::from_millis(1),
        relogin_markers: Vec::new(),
        ladder: evocrawl::ladder::LadderConfig::default(),
        evo: None,
        deployment_id: None,
    };
    let _ = rustls::crypto::ring::default_provider().install_default();
    let report = crawl(&format!("{base}/"), opts).await.unwrap();
    let forms: Vec<&PageForm> = report.forms.iter().collect();
    assert_eq!(forms.len(), 50);
    for f in forms {
        assert!(same_allocation(&f.form.action, &f.url), "{} vs {}", f.form.action, f.url);
    }
}
