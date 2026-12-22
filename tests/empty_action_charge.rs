//! A form without an action shares the address of its page (one allocation for all of them), so
//! the budgets charge that address once per page, not once per form (code-review c6-2). A form
//! with an action of its own is charged for it as before.
//!
//! Every check holds the whole pool of the process, so that a page has its guaranteed share
//! (`ADDRESS_BYTES_GUARANTEED`) and nothing more: a charge that is too large shows as forms that
//! were left out. The analysis by the ladder would wait for the pool, so that test also sets the
//! crawl deadline to now (a parse is cut after a short grace past it: its page is small).
use std::sync::Mutex;

use url::Url;

use evocrawl::extract::extract_page;
use evocrawl::ladder::{Ladder, LadderConfig, ResponseCtx};
use evocrawl::normalize::{
    ADDRESS_BYTES_GUARANTEED, ADDRESS_POOL_BYTES, PoolBytes, set_permit_deadline,
};

/// The pool is one value of the process: one test at a time.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

const FORMS: usize = 5_000;

/// The page address: 60,000 bytes.
fn long_base() -> Url {
    Url::parse(&format!("http://ex.com/{}", "p".repeat(59_980))).unwrap()
}

fn page_of_forms(attrs: impl Fn(usize) -> String) -> String {
    let forms: String = (0..FORMS)
        .map(|i| format!("<form{}><input name=a></form>", attrs(i)))
        .collect();
    format!("<html><body>{forms}</body></html>")
}

/// The pool held by others: a page keeps its guaranteed share.
fn guaranteed_share_only() -> Vec<PoolBytes> {
    vec![PoolBytes::try_take(ADDRESS_POOL_BYTES).expect("a free pool")]
}

#[test]
fn forms_without_an_action_are_charged_the_page_address_once_in_the_extraction() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let _held = guaranteed_share_only();
    assert!(long_base().as_str().len() * FORMS > 50 * ADDRESS_BYTES_GUARANTEED);
    let page = extract_page(&page_of_forms(|_| String::new()), &long_base());
    assert_eq!(page.forms.len(), FORMS, "{} forms left out", page.left_out);
    assert_eq!(page.left_out, 0);
}

#[test]
fn forms_without_an_action_are_charged_the_page_address_once_in_the_ladder() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let _held = guaranteed_share_only();
    let _deadline = set_permit_deadline(Some(std::time::Instant::now()));
    let ctx = ResponseCtx {
        url: long_base(),
        status: 200,
        content_type: "text/html".to_string(),
        body: page_of_forms(|_| String::new()),
    };
    let out = Ladder::new(LadderConfig::default()).run(&ctx);
    assert_eq!(
        out.discovered.forms.len(),
        FORMS,
        "{} left out",
        out.discovered.left_out()
    );
    assert_eq!(out.discovered.left_out(), 0);
}

#[test]
fn forms_with_distinct_long_actions_are_still_limited() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let _held = guaranteed_share_only();
    // 3,000 actions of 2,000 bytes each: 6 MB of addresses against a share of 4 MiB
    let base = Url::parse("http://ex.com/").unwrap();
    let html = {
        let forms: String = (0..3_000)
            .map(|i| format!("<form action='/{i:0>1999}'><input name=a></form>"))
            .collect();
        format!("<html><body>{forms}</body></html>")
    };
    let page = extract_page(&html, &base);
    assert!(
        page.forms.len() < 3_000 && page.left_out > 0,
        "{} forms",
        page.forms.len()
    );
    assert!(page.forms.len() * 2_000 <= ADDRESS_BYTES_GUARANTEED);
}
