//! Redacting the forms of a report costs time in proportion to the forms, not to forms x pages
//! (security-v6-2: every form searched the list of all pages seen so far). Measured by scaling in
//! memory: 4 times the pages must cost far less than the 16 times of a quadratic search.
#![cfg(feature = "secretscan")]

use std::sync::Arc;
use std::time::{Duration, Instant};

use evocrawl::crawl::StopReason;
use evocrawl::report::AttackSurface;
use evocrawl::surface::{Form, Input, PageForm};

fn form(n: usize) -> Form {
    Form {
        method: "POST".into(),
        action: "/a".into(),
        inputs: vec![Input { name: format!("f{n}"), kind: "text".into(), value: None, placeholder: None }],
        enctype: None,
    }
}

fn surface(forms: Vec<PageForm>) -> AttackSurface {
    AttackSurface {
        seed: "http://t.test/".into(),
        target_revision: Default::default(),
        #[cfg(feature = "proto")]
        rest_operations: Vec::new(),
        #[cfg(feature = "proto")]
        graphql_operations: Vec::new(),
        #[cfg(feature = "proto")]
        ws_endpoints: Vec::new(),
        #[cfg(feature = "proto")]
        soap_operations: Vec::new(),
        #[cfg(feature = "proto")]
        grpcweb_endpoints: Vec::new(),
        #[cfg(feature = "proto")]
        asyncapi_channels: Vec::new(),
        secret_findings: Vec::new(),
        secret_coverage: Default::default(),
        secret_scanned_bodies: 0,
        secret_literal_scripts: 0,
        secret_literal_incomplete: false,
        stopped_reason: StopReason::Completed,
        pages: vec![],
        forms,
        endpoints: vec![],
        discovered_endpoints: vec![],
        evo: Default::default(),
        evo_fidelity: None,
        #[cfg(feature = "proto")]
        declared_invariants: Vec::new(),
        #[cfg(feature = "multistep")]
        declared_flows: Vec::new(),
    }
}

/// `pages` pages with `per_page` forms each; the forms of a page share one address `Arc`.
fn pages_of_forms(pages: usize, per_page: usize) -> Vec<PageForm> {
    (0..pages)
        .flat_map(|p| {
            let url: Arc<str> = Arc::from(format!("http://t.test/page/{p}"));
            (0..per_page).map(move |n| PageForm { url: url.clone(), form: form(n) })
        })
        .collect()
}

fn best_of_three(pages: usize) -> Duration {
    (0..3)
        .map(|_| {
            let mut s = surface(pages_of_forms(pages, 1));
            let start = Instant::now();
            s.redact_secret_locations();
            start.elapsed()
        })
        .min()
        .unwrap()
}

#[test]
fn redaction_time_grows_with_the_forms_not_with_forms_times_pages() {
    let (small, large) = (best_of_three(10_000), best_of_three(40_000));
    let ratio = large.as_secs_f64() / small.as_secs_f64().max(1e-6);
    // linear: about 4; a search of all pages for every form: about 16
    assert!(ratio < 8.0, "4x the pages cost {ratio:.1}x the time ({small:?} -> {large:?})");
}

#[test]
fn the_forms_of_a_page_still_share_one_redacted_address() {
    let mut s = surface(pages_of_forms(3, 4));
    s.redact_secret_locations();
    for page in s.forms.chunks(4) {
        assert!(page.iter().all(|f| Arc::ptr_eq(&f.url, &page[0].url)), "one allocation for the forms of a page");
    }
    assert!(!Arc::ptr_eq(&s.forms[0].url, &s.forms[4].url), "two pages stay two addresses");
    assert_eq!(&*s.forms[4].url, "http://t.test/page/1");
}
