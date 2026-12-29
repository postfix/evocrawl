//! The report holds the address of a page once, not once per form (found 2026-12-22: 200 pages
//! of 5,000 forms under 60,000-character addresses made 60 GB). Sizes are measured in memory only.

use std::sync::Arc;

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

/// 1,000 forms on one page whose address has 10,000 characters; the forms share one `Arc`.
fn one_long_page() -> AttackSurface {
    let url: Arc<str> = Arc::from(format!("http://t.test/{}", "p".repeat(10_000)));
    surface((0..1000).map(|n| PageForm { url: url.clone(), form: form(n) }).collect())
}

#[test]
fn a_page_address_is_written_once_in_json() {
    let mut out = Vec::new();
    serde_json::to_writer_pretty(&mut out, &one_long_page()).unwrap();
    assert!(out.len() < 1_000_000, "the JSON report of 1 page x 1,000 forms is {} bytes", out.len());
}

#[test]
fn a_page_address_is_written_once_in_ndjson() {
    let mut out = Vec::new();
    one_long_page().write_ndjson(&mut out).unwrap();
    assert!(out.len() < 1_000_000, "the NDJSON report of 1 page x 1,000 forms is {} bytes", out.len());
}

#[test]
fn the_json_report_reads_back_with_one_arc_per_address() {
    let original = one_long_page();
    let mut out = Vec::new();
    serde_json::to_writer_pretty(&mut out, &original).unwrap();
    let back: AttackSurface = serde_json::from_slice(&out).unwrap();
    assert_eq!(back.forms, original.forms, "every form and its address come back");
    assert!(back.forms.iter().all(|f| Arc::ptr_eq(&f.url, &back.forms[0].url)), "one allocation for the page address");
}

/// Two pages that alternate: the order and the addresses stay as they were, and a page that comes
/// back after another is one allocation again.
#[test]
fn forms_of_alternating_pages_keep_their_order_and_addresses() {
    let (a, b): (Arc<str>, Arc<str>) = (Arc::from("http://t.test/a"), Arc::from("http://t.test/b"));
    let forms: Vec<PageForm> = [&a, &b, &b, &a].iter().enumerate().map(|(n, u)| PageForm { url: (*u).clone(), form: form(n) }).collect();
    let original = surface(forms);
    let mut out = Vec::new();
    serde_json::to_writer(&mut out, &original).unwrap();
    let back: AttackSurface = serde_json::from_slice(&out).unwrap();
    assert_eq!(back.forms, original.forms);
    assert!(Arc::ptr_eq(&back.forms[0].url, &back.forms[3].url) && Arc::ptr_eq(&back.forms[1].url, &back.forms[2].url));
}

/// A report written before this change (each form with its own address) still reads, and its
/// repeated addresses come back as one allocation.
#[test]
fn a_report_with_the_address_on_every_form_still_reads() {
    let json = r#"{"seed":"http://t.test/","stopped_reason":"completed","pages":[],"endpoints":[],"discovered_endpoints":[],
        "forms":[{"url":"http://t.test/x","method":"GET","action":"/a","inputs":[]},{"url":"http://t.test/x","method":"POST","action":"/b","inputs":[]}]}"#;
    let back: AttackSurface = serde_json::from_str(json).unwrap();
    assert_eq!(back.forms.len(), 2);
    assert_eq!(&*back.forms[1].url, "http://t.test/x");
    assert!(Arc::ptr_eq(&back.forms[0].url, &back.forms[1].url));
}

/// Every NDJSON form line still names its page the first time, and a line that continues a page
/// does not repeat it; the form fields are all there.
#[test]
fn ndjson_keeps_every_field_of_every_form() {
    let mut out = Vec::new();
    surface(vec![
        PageForm { url: Arc::from("http://t.test/x"), form: form(1) },
        PageForm { url: Arc::from("http://t.test/x"), form: form(2) },
    ])
    .write_ndjson(&mut out)
    .unwrap();
    let lines: Vec<serde_json::Value> = String::from_utf8(out).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    let forms: Vec<&serde_json::Value> = lines.iter().filter(|l| l["kind"] == "form").collect();
    assert_eq!(forms.len(), 2);
    assert_eq!(forms[0]["url"], "http://t.test/x");
    assert!(forms[1].get("url").is_none(), "the second form of the page does not repeat the address");
    assert_eq!(forms[1]["inputs"][0]["name"], "f2");
}

// ── forms with an empty action: the action is the page address ───────────────────────────────────

/// 1,000 forms with no `action` on one page of a 10,000-character address: the extractor gives
/// each the address of the page as its action.
fn empty_action_page() -> AttackSurface {
    let url: Arc<str> = Arc::from(format!("http://t.test/{}", "p".repeat(10_000)));
    surface(
        (0..1000)
            .map(|n| PageForm { url: url.clone(), form: Form { action: url.clone(), ..form(n) } })
            .collect(),
    )
}

#[test]
fn an_action_that_is_the_page_address_is_not_written_again_in_json() {
    let mut out = Vec::new();
    serde_json::to_writer_pretty(&mut out, &empty_action_page()).unwrap();
    assert!(out.len() < 1_000_000, "the JSON report of 1,000 empty-action forms is {} bytes", out.len());
}

#[test]
fn an_action_that_is_the_page_address_is_not_written_again_in_ndjson() {
    let mut out = Vec::new();
    empty_action_page().write_ndjson(&mut out).unwrap();
    assert!(out.len() < 1_000_000, "the NDJSON report of 1,000 empty-action forms is {} bytes", out.len());
}

#[test]
fn the_evo_forms_are_small_too() {
    let mut s = empty_action_page();
    s.evo.discovered_forms = std::mem::take(&mut s.forms);
    let mut out = Vec::new();
    serde_json::to_writer_pretty(&mut out, &s).unwrap();
    assert!(out.len() < 1_000_000, "{} bytes", out.len());
    let back: AttackSurface = serde_json::from_slice(&out).unwrap();
    assert_eq!(back.evo.discovered_forms, s.evo.discovered_forms);
}

/// Every action comes back as it was: the address of the page, a different address, and an empty
/// string (which is not the address of the page).
#[test]
fn every_action_survives_the_round_trip() {
    let page: Arc<str> = Arc::from("http://t.test/page");
    let other: Arc<str> = Arc::from("http://t.test/other");
    let actions = ["http://t.test/page", "http://t.test/submit", "", "http://t.test/page"];
    let forms: Vec<PageForm> = actions
        .iter()
        .enumerate()
        .map(|(n, a)| PageForm { url: if n == 3 { other.clone() } else { page.clone() }, form: Form { action: Arc::from(*a), ..form(n) } })
        .collect();
    let original = surface(forms);
    for pretty in [false, true] {
        let mut out = Vec::new();
        if pretty { serde_json::to_writer_pretty(&mut out, &original) } else { serde_json::to_writer(&mut out, &original) }.unwrap();
        let back: AttackSurface = serde_json::from_slice(&out).unwrap();
        assert_eq!(back.forms, original.forms);
    }
}

#[test]
fn the_ndjson_line_of_an_empty_action_form_leaves_the_action_out_and_keeps_the_rest() {
    let mut out = Vec::new();
    surface(vec![PageForm { url: Arc::from("http://t.test/x"), form: Form { action: "http://t.test/x".into(), ..form(1) } }])
        .write_ndjson(&mut out)
        .unwrap();
    let lines: Vec<serde_json::Value> = String::from_utf8(out).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    let line = lines.iter().find(|l| l["kind"] == "form").unwrap();
    assert!(line.get("action").is_none() && line["url"] == "http://t.test/x" && line["method"] == "POST" && line["inputs"][0]["name"] == "f1");
}
