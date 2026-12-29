//! HTML extraction must take time linear in the body, whatever its nesting.
//!
//! html5ever scans its stack of open elements for many start and end tags (a `<div>` looks for an
//! open `<p>`, an end tag looks for its start tag), so a body of 10 MiB that only opens elements
//! costs time quadratic in its size. Each hostile body below carries a link, a form and scripts
//! before and after the hostile part; they must still be found. Each time bound is a fixed limit on
//! the CPU time of the thread that does the work (`/proc/thread-self/schedstat`), not on the wall
//! clock: a busy machine does not make a test fail, and a limit is at least four times the CPU
//! time of a correct parse (a shared core makes CPU time longer too) and well below that of the
//! defect it is there to catch.
//!
//! Offline and deterministic: no server, only strings.

mod common;

use std::time::{Duration, Instant};

use evocrawl::extract::{MAX_TAG_ATTRS, extract_forms, extract_links, extract_page, parse_page};
use url::Url;

const TEN_MIB: usize = 10 * 1024 * 1024;

fn base() -> Url {
    Url::parse("http://ex.com/dir/page?token=secret").unwrap()
}

const BEFORE: &str = "<html><body><a href='/before'>b</a>\
    <form method='post' action='/f-before'><input name='u1' type='text'></form>\
    <script src='/before.js'></script><script>var before=1;</script>";
const AFTER: &str = "<a href='/after'>a</a>\
    <form method='post' action='/f-after'><input name='u2' type='password'></form>\
    <script src='/after.js'></script><script>var after=1;</script></body></html>";

fn page(hostile: &str) -> String {
    format!("{BEFORE}{hostile}{AFTER}")
}

/// Last guard of a test that has no seconds limit (the cost limit ends its parse).
const LAST_GUARD: Duration = Duration::from_secs(600);
/// Limits of CPU time (a debug build): each is at least four times what a correct parse needs
/// (a shared core makes CPU time longer too) and below what the defect it catches needs; the
/// table of both is in the evidence of the task `test-timing-2`.
const fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}
/// A tag with 60 000 attributes is cut after a few of them (at most 10 ms of CPU time in a debug
/// build). Cut late, after a wrong start of the tag, it takes 0.18 s; not cut, 73 s.
const FLOODED_TAG: Duration = Duration::from_millis(100);

/// CPU time used so far by the calling thread, in nanoseconds of `/proc/thread-self/schedstat`.
/// The work of a test runs on that thread (`extract_page`, `parse_page` and the others are
/// synchronous and spawn nothing). A missing file or a time of 0 fails the test: it must never
/// pass because it measured nothing.
fn cpu() -> Duration {
    // The kernel adds the running time of a thread to this counter when the thread is switched
    // out or on a timer tick; a yield makes it current (a new thread reads 0 before its first tick).
    std::thread::yield_now();
    let s = std::fs::read_to_string("/proc/thread-self/schedstat").expect(
        "cannot read /proc/thread-self/schedstat: these tests measure thread CPU time (Linux only)",
    );
    let ns: u64 = s
        .split_whitespace()
        .next()
        .and_then(|f| f.parse().ok())
        .unwrap_or_else(|| panic!("/proc/thread-self/schedstat has no CPU time: {s:?}"));
    assert!(
        ns > 0,
        "/proc/thread-self/schedstat reports 0 ns of CPU time for this thread: nothing measured"
    );
    Duration::from_nanos(ns)
}

/// Run `f` and return the CPU time it took on this thread.
fn cpu_of<T>(f: impl FnOnce() -> T) -> (Duration, T) {
    let before = cpu();
    let value = f();
    (cpu() - before, value)
}

/// Fail when `took` (CPU time) is not under `limit`; always print it, for choosing limits.
fn assert_cpu(label: &str, limit: Duration, took: Duration) {
    eprintln!("cpu {label}: {took:?} (limit {limit:?})");
    assert!(
        took < limit,
        "{label}: {took:?} of CPU time, limit {limit:?}"
    );
}

/// Extract with every entry point once and check that the content around the hostile part is found.
fn verify(label: &str, html: &str, p: &evocrawl::extract::PageExtract) {
    let keys: Vec<&str> = p.links.iter().map(|n| n.key.as_str()).collect();
    for want in ["http://ex.com/before", "http://ex.com/after"] {
        assert!(
            keys.contains(&want),
            "{label}: link {want} lost; got {} links",
            keys.len()
        );
    }
    let actions: Vec<&str> = p.forms.iter().map(|f| &*f.action).collect();
    for want in ["http://ex.com/f-before", "http://ex.com/f-after"] {
        assert!(
            actions.contains(&want),
            "{label}: form {want} lost: {actions:?}"
        );
    }
    let srcs: Vec<&str> = p.script_srcs.iter().map(|n| n.key.as_str()).collect();
    for want in ["http://ex.com/before.js", "http://ex.com/after.js"] {
        assert!(srcs.contains(&want), "{label}: script src {want} lost");
    }
    for want in ["var before=1", "var after=1"] {
        assert!(
            p.scripts.iter().any(|s| s.contains(want)),
            "{label}: inline script {want} lost"
        );
    }
    let links = extract_links(html, &base());
    let forms = extract_forms(html, &base());
    assert!(
        links.iter().any(|n| n.key == "http://ex.com/after"),
        "{label}: extract_links"
    );
    assert_eq!(forms.len(), p.forms.len(), "{label}: extract_forms");
}

/// CPU time of one `extract_page` and its result.
fn extract_once(html: &str) -> (Duration, evocrawl::extract::PageExtract) {
    cpu_of(|| extract_page(html, &base()))
}

/// Parse `page(hostile)`: the content around the hostile part is found and the CPU time of the
/// parse is under `limit`.
fn check_cpu(label: &str, limit: Duration, hostile: &str) {
    let html = page(hostile);
    let (took, p) = extract_once(&html);
    verify(label, &html, &p);
    assert_cpu(label, limit, took);
}

fn nested(open: &str, close: &str, bytes: usize) -> String {
    let n = bytes / (open.len() + close.len());
    format!(
        "{}{}{}",
        open.repeat(n),
        "<a href='/inner'>i</a>",
        close.repeat(n)
    )
}

#[test]
fn nested_div_one_mib_keeps_content_and_stays_linear() {
    check_cpu("div 1 MiB", secs(3), &nested("<div>", "</div>", 1 << 20));
}

#[test]
fn nested_div_ten_mib_keeps_content_and_stays_linear() {
    check_cpu("div 10 MiB", secs(28), &nested("<div>", "</div>", TEN_MIB));
}

#[test]
fn unclosed_openers_of_many_kinds_stay_linear() {
    // Not `<form>`: the HTML parser ignores a form inside an open form, so a form after unclosed
    // ones is never reported, with or without the nesting bound.
    for tag in [
        "div",
        "section",
        "ul",
        "blockquote",
        "p",
        "li",
        "button",
        "a",
        "b",
        "span",
        "table",
        "h1",
        "pre",
        "select",
    ] {
        let open = format!("<{tag}>");
        check_cpu(&format!("unclosed <{tag}>"), secs(8), &open.repeat(200_000));
    }
}

#[test]
fn end_tags_that_match_nothing_stay_linear() {
    for (open, close) in [
        ("<div>", "</section>"),
        ("<b>", "</i>"),
        ("<span>", "</p>"),
        ("<div>", "</a>"),
    ] {
        let n = TEN_MIB / (open.len() + close.len());
        let hostile = format!("{}{}", open.repeat(n), close.repeat(n));
        check_cpu(&format!("{open} then {close}"), secs(32), &hostile);
    }
}

#[test]
fn many_tags_below_a_deep_stack_stay_linear() {
    // A deep stack, then a flood of tags that each scan it.
    for flood in ["<p>", "<hr>", "<li>", "<a href='/x'>x</a>", "<div></div>"] {
        // 5 000 open elements, then 1/16 of ten MiB of tags that each scan the stack: without the
        // nesting bound the time is quadratic in the size; with it, linear. An eighth of the old
        // flood, because `verify` parses the page twice more.
        let hostile = format!(
            "{}{}",
            "<div>".repeat(5_000),
            flood.repeat(TEN_MIB / 16 / flood.len())
        );
        check_cpu(&format!("deep stack then {flood}"), secs(17), &hostile);
    }
}

#[test]
fn content_inside_the_hostile_part_is_still_found() {
    let html = page(&nested("<div>", "</div>", 1 << 20));
    let links = extract_links(&html, &base());
    assert!(
        links.iter().any(|n| n.key == "http://ex.com/inner"),
        "link inside nested divs lost"
    );
}

#[test]
fn ordinary_deep_page_is_unchanged() {
    // 80 nested divs, a link and a form at every 10th level, in the order html5ever gives them.
    let mut html = String::from("<html><body>");
    for i in 0..80 {
        html.push_str("<div>");
        if i % 10 == 0 {
            html.push_str(&format!(
                "<a href='/l{i}'>l</a><form action='/f{i}'><input name='n{i}'></form>"
            ));
        }
    }
    html.push_str(&"</div>".repeat(80));
    html.push_str("</body></html>");
    let p = extract_page(&html, &base());
    let keys: Vec<String> = p.links.iter().map(|n| n.key.clone()).collect();
    let want: Vec<String> = (0..80)
        .step_by(10)
        .map(|i| format!("http://ex.com/l{i}"))
        .collect();
    assert_eq!(keys, want);
    assert_eq!(p.forms.len(), 8);
    assert!(p.forms.iter().all(|f| f.inputs.len() == 1));
}

#[test]
fn many_unclosed_list_items_and_cells_are_unchanged() {
    // Unclosed <li>, <p>, <tr>, <td> are ordinary HTML and must never count as nesting.
    let mut html = String::from("<html><body><ul>");
    for i in 0..3000 {
        html.push_str(&format!("<li><p><a href='/i{i}'>x</a>"));
    }
    html.push_str("</ul><table>");
    for i in 0..3000 {
        html.push_str(&format!("<tr><td><a href='/t{i}'>x</a><td>y"));
    }
    html.push_str("</table></body></html>");
    let links = extract_links(&html, &base());
    assert_eq!(links.len(), 6000);
}

#[test]
fn many_tags_just_below_the_nesting_limit_stay_fast() {
    // Not cut (the stack stays under the limit), so every tag scans up to 99 open elements
    // (about 13 s per 5 MiB parse in a debug build; 128 KiB here keeps the suite short).
    for flood in ["<p>", "<hr>", "<div></div>", "</section>"] {
        let flood_units = TEN_MIB / 80 / flood.len();
        let hostile = format!("{}{}", "<div>".repeat(99), flood.repeat(flood_units));
        check_cpu(&format!("shallow stack then {flood}"), secs(8), &hostile);
    }
}

#[test]
fn markers_deep_in_hostile_nesting_are_still_reported() {
    for (marker, spa, data, json) in [
        ("<div id=\"root\">", true, false, false),
        ("<div class=x data-reactroot>", true, false, false),
        ("<span data-endpoint='/api/x'>", false, true, false),
        (
            "<script type=\"application/json\">{}</script>",
            false,
            false,
            true,
        ),
    ] {
        let html = format!("{}{marker}<a href='/in'>i</a>", "<div>".repeat(5_000));
        let m = extract_page(&html, &base()).markers;
        assert_eq!(
            (m.spa, m.data_endpoints, m.json_scripts),
            (spa, data, json),
            "{marker}"
        );
    }
}

#[test]
fn a_flood_of_marker_tags_stays_linear() {
    let flood = |n: usize| {
        format!(
            "{}{}",
            "<div>".repeat(5_000 * n / 200_000),
            "<div data-url='/x'>".repeat(n)
        )
    };
    check_cpu("marker flood", secs(9), &flood(200_000));
    let hostile = flood(200_000);
    assert!(
        extract_page(&page(&hostile), &base())
            .markers
            .data_endpoints
    );
}

// ---- robust-html: the parser itself is bounded, there is no second tag scanner ----

#[test]
fn elements_the_scan_did_not_count_stay_fast() {
    // robustness2-1: `<rt>` outside `<ruby>`, `<li><h1>` and `<option><h1>` nest without limit.
    for unit in ["<rt>", "<li><h1>", "<option><h1>"] {
        check_cpu(
            &format!("{unit} flood"),
            secs(2),
            &unit.repeat(100_000 / unit.len()),
        );
    }
}

#[test]
fn tags_the_scan_read_as_text_do_not_let_nesting_through() {
    // robustness2-1: after each prefix a scan that is not the tokenizer sees no more tags.
    for prefix in [
        "<!-->",
        "<!-- --!>",
        "<i a=b=\">",
        "<noscript><!--</noscript>",
        "<svg><style></svg>",
    ] {
        let hostile = format!("{prefix}{}", "<div>".repeat(20_000));
        check_cpu(&format!("{prefix} then divs"), secs(2), &hostile);
    }
}

/// What the unbounded parser finds: the oracle for pages that lose nothing.
fn unbounded_links(html: &str) -> Vec<String> {
    let doc = scraper::Html::parse_document(html);
    let sel = scraper::Selector::parse("a[href]").unwrap();
    doc.select(&sel)
        .filter_map(|a| a.value().attr("href").map(str::to_string))
        .collect()
}

#[test]
fn tag_syntax_tricks_below_the_limit_hide_nothing() {
    // robustness2-3, evidence A: 100 open divs, then a trick, then a link, a form and two scripts.
    let tail = "<a href='/t-link'>l</a><form action='/t-form'><input name=tn></form>\
        <script src='/t.js'></script><script>var t=1;</script>";
    for trick in [
        "<i class=>",
        "</i x=>",
        "<i a=b=\">",
        "<i =\">",
        "<svg><title/></svg>",
        "<svg><style/></svg>",
        "<noscript><!--</noscript>",
        "<svg><script/></svg>",
        "<script><!--<script>--></script>",
    ] {
        let html = format!("{}{trick}{tail}", "<div>".repeat(100));
        assert!(
            unbounded_links(&html).contains(&"/t-link".to_string()),
            "{trick}: oracle"
        );
        let p = extract_page(&html, &base());
        let keys: Vec<&str> = p.links.iter().map(|n| n.key.as_str()).collect();
        assert!(keys.contains(&"http://ex.com/t-link"), "{trick}: link lost");
        assert!(
            p.forms
                .iter()
                .any(|f| &*f.action == "http://ex.com/t-form" && f.inputs.len() == 1),
            "{trick}: form lost"
        );
        assert!(
            p.script_srcs.iter().any(|n| n.key == "http://ex.com/t.js"),
            "{trick}: script src lost"
        );
        assert!(
            p.scripts.iter().any(|s| s.contains("var t=1")),
            "{trick}: inline script lost"
        );
    }
}

#[test]
fn shallow_rows_with_an_empty_attribute_lose_no_link() {
    // robustness2-3, evidence B: real nesting is 2; the old scan counted 100 levels after 100 rows.
    let mut html = String::from("<html><body><ul>");
    for i in 0..150 {
        html.push_str(&format!(
            "<li><span><img src=x alt=><a href='/r{i}'>r</a></li>"
        ));
    }
    html.push_str("</ul></body></html>");
    assert_eq!(extract_links(&html, &base()).len(), 150);
}

#[test]
fn formatting_element_flood_is_cut_and_fast() {
    // robustness2-2: a `<p>`, 90 different open `<b>`, then `<p>x`: each paragraph re-opens all 90
    // (about 20 KB each; with 99 the nesting limit leaves the `<p>` out and nothing is re-opened). The `<p>` first matters: without it the `<b>` stay in the
    // paragraph's stack and nothing is re-opened. The page must finish, cut at the cost limit:
    // the link after it is not read, which also shows that the limit is what stopped the parse.
    let mut hostile = String::from("<p>");
    for i in 0..90 {
        hostile.push_str(&format!("<b x={i}>"));
    }
    hostile.push_str(&"<p>x".repeat(50_000));
    let html = format!("{BEFORE}{hostile}{AFTER}");
    // Not a time: the cost limit is what ends the parse, so the link after the flood is not read.
    // (Its absence also proves that the parse stopped long before 50 000 paragraphs were built.)
    let (took, p) = extract_once(&html);
    assert!(took < LAST_GUARD, "took {took:?}");
    assert!(p.links.iter().any(|n| n.key == "http://ex.com/before"));
    assert!(
        !p.links.iter().any(|n| n.key == "http://ex.com/after"),
        "the page was not cut"
    );
}

#[test]
fn distinct_links_and_scripts_are_not_compared_pairwise() {
    // robustness2-7: 200 000 different links and script sources. Every second link compared with
    // the earlier ones takes 120 s of CPU time (a debug build) instead of 10 s; the limit is 45 s.
    const N: usize = 200_000;
    let build = |n: usize| {
        let mut html = String::from("<html><body>");
        for i in 0..n {
            html.push_str(&format!(
                "<a href='/l{i}'>x</a><script src='/s{i}.js'></script>"
            ));
        }
        html
    };
    let html = build(N);
    let (took, p) = extract_once(&html);
    assert_cpu("distinct links and scripts", secs(45), took);
    assert_eq!((p.links.len(), p.script_srcs.len()), (N, N));
    assert_eq!(p.links[N - 1].key, format!("http://ex.com/l{}", N - 1));
}

#[test]
fn forms_keep_their_inputs_beyond_the_limit() {
    // robustness2-9: the left-out `<object>`, `<table>` or `<template>` was what kept the form open.
    for inner in [
        "<select><object><form action='/q'><input name=n></form></object></select>",
        "<select><table><tr><td><form action='/q'><input name=n></form></table></select>",
        "<form action='/o'><template><form action='/q'><input name=n></form></template></form>",
        // html-v1-6: the cell of a table header and the caption of a table kept the form too.
        "<table><tr><th><form action='/q'><input name=n></form></table>",
        "<table><caption><form action='/q'><input name=n></form></table>",
    ] {
        let html = format!("{}{inner}", "<div>".repeat(100));
        let want: Vec<(String, usize)> = {
            let doc = scraper::Html::parse_document(&html);
            let f = scraper::Selector::parse("form").unwrap();
            let i = scraper::Selector::parse("input, select, textarea").unwrap();
            doc.select(&f)
                .map(|f| {
                    (
                        f.value().attr("action").unwrap().to_string(),
                        // An input belongs to its nearest form.
                        f.select(&i)
                            .filter(|c| {
                                c.ancestors()
                                    .filter_map(scraper::ElementRef::wrap)
                                    .find(|a| a.value().name() == "form")
                                    .is_some_and(|a| a.id() == f.id())
                            })
                            .count(),
                    )
                })
                .collect()
        };
        let got: Vec<(String, usize)> = extract_forms(&html, &base())
            .into_iter()
            .map(|f| (f.action.replace("http://ex.com", ""), f.inputs.len()))
            .collect();
        assert_eq!(got, want, "{inner}");
    }
}

#[test]
fn self_closing_text_elements_beyond_the_limit_do_not_end_the_process() {
    // html-v1-1: HTML ignores the slash, so `<iframe/>` opens an element that reads text until
    // `</iframe>`. The guard must not leave that end tag out: the tree builder would then meet the
    // next tag while it still expects text and abort (the release profile aborts on a panic).
    for (start, name) in [
        ("<iframe src=/a />", "iframe"),
        ("<script src=/a.js />", "script"),
        ("<style/>", "style"),
        ("<title/>", "title"),
        ("<textarea/>", "textarea"),
        ("<xmp/>", "xmp"),
        ("<noembed/>", "noembed"),
        ("<noframes/>", "noframes"),
        ("<noscript/>", "noscript"),
    ] {
        let html = format!("{}{start}</{name}><a href=/b>x</a>", "<div>".repeat(100));
        assert!(
            unbounded_links(&html).contains(&"/b".to_string()),
            "{name}: oracle"
        );
        let links = extract_links(&html, &base());
        assert!(
            links.iter().any(|n| n.key == "http://ex.com/b"),
            "{name}: link after the element lost"
        );
    }
}

/// Attributes of the first `<tag ...>` element of `doc`.
fn attr_count(doc: &scraper::Html, tag: &str) -> usize {
    let sel = scraper::Selector::parse(tag).unwrap();
    doc.select(&sel)
        .next()
        .expect("element")
        .value()
        .attrs()
        .count()
}

#[test]
fn one_tag_with_very_many_attributes_keeps_a_bounded_number_and_the_rest_of_the_page() {
    // html-v1-3: html5ever compares each new attribute name with all earlier ones of the tag, so
    // the time for one tag grows with the square of its attributes (800 KB: a minute). Counted
    // here, not timed: how many attributes the element keeps and that the page goes on after it.
    for tag in ["div", "body"] {
        // 60 000 attributes, 400 KB: the unguarded tokenizer needs minutes for it.
        let attrs: String = (0..60_000).map(|i| format!(" {i}z")).collect();
        let html = format!("{BEFORE}<{tag}{attrs}>{AFTER}");
        // Twice the attributes cost 4 times as much in the tokenizer's comparison of names
        // without the guard; the CPU time of the parse has a fixed limit.
        let (took, doc) = cpu_of(|| parse_page(&html, &base()));
        assert_cpu(&format!("<{tag}> with attributes"), FLOODED_TAG, took);
        assert_eq!(attr_count(&doc, tag), MAX_TAG_ATTRS, "<{tag}>");
        let p = extract_page(&html, &base());
        assert!(
            p.links.iter().any(|n| n.key == "http://ex.com/after"),
            "<{tag}>: the page after the tag is lost"
        );
    }
}

#[test]
fn large_ordinary_values_and_text_that_look_like_tags_stay_whole() {
    // html-v1-3: what is not a tag with many attributes is not cut: one attribute of several MB (a
    // `data:` URI), an SVG path full of spaces, a long comment, and the text of elements that read
    // raw text, all with words that would be attributes in a tag.
    let words: String = (0..3_000).map(|i| format!(" w{i}")).collect();
    let data = format!("data:image/png;base64,{}", "A".repeat(5 << 20));
    let path = format!("M 0 0{}", " L 1 1".repeat(200_000));
    for (label, html) in [
        ("data: URI", format!("<img src=\"{data}\"><a href=/z>z</a>")),
        (
            "svg path",
            format!("<svg><path d=\"{path}\"/></svg><a href=/z>z</a>"),
        ),
        (
            "comment",
            format!(
                "<!-- <div{words}> -->{}<a href=/z>z</a>",
                "x".repeat(5 << 20)
            ),
        ),
        (
            "textarea",
            format!("<textarea><div{words}></textarea><a href=/z>z</a>"),
        ),
        (
            "script",
            format!("<script>var s='<div{words}>';</script><a href=/z>z</a>"),
        ),
        (
            "script end tag",
            format!("<script>var a=1;</script{words}><a href=/z>z</a>"),
        ),
        (
            "title",
            format!("<title><i{words}></title><a href=/z>z</a>"),
        ),
        (
            "plaintext",
            format!("<plaintext><div{words}><a href=/z>z</a>"),
        ),
        (
            "cdata",
            format!("<svg><![CDATA[ <a{words}> ]]></svg><a href=/z>z</a>"),
        ),
        (
            "many words as text",
            format!("<p>{words}</p><a href=/z>z</a>"),
        ),
    ] {
        assert_eq!(
            parse_page(&html, &base()).html(),
            scraper::Html::parse_document(&html).html(),
            "{label}"
        );
    }
}

#[test]
fn a_flooded_tag_after_a_byte_order_mark_is_cut_too() {
    let attrs: String = (0..8_000).map(|i| format!(" {i}z")).collect();
    let html = format!("{}<div{attrs}><a href=/after>a</a>", '\u{feff}');
    let doc = parse_page(&html, &base());
    assert_eq!(attr_count(&doc, "div"), MAX_TAG_ATTRS);
    assert!(
        extract_page(&html, &base())
            .links
            .iter()
            .any(|n| n.key == "http://ex.com/after")
    );
}

#[test]
fn links_forms_and_scripts_beyond_twice_the_nesting_limit_are_found() {
    // html-v1-7: 200 unclosed `<object>` (1.7 KB) used to hide the rest of the page, because the
    // elements that are kept stop at 200 open elements. A link, a form, an input and a script
    // do not nest in HTML, so they pass at any depth.
    for open in [
        "<object>",
        "<table><tr><td>",
        "<template>",
        "<select><object>",
    ] {
        let html = format!(
            "{}<a href='/deep'>d</a><form action='/deep-f'><input name=n></form>\
             <script src='/deep.js'></script><script>var deep=1;</script>",
            open.repeat(200)
        );
        let p = extract_page(&html, &base());
        assert!(
            p.links.iter().any(|n| n.key == "http://ex.com/deep"),
            "{open}: link"
        );
        assert!(
            p.forms
                .iter()
                .any(|f| &*f.action == "http://ex.com/deep-f" && f.inputs.len() == 1),
            "{open}: form"
        );
        assert!(
            p.script_srcs
                .iter()
                .any(|n| n.key == "http://ex.com/deep.js"),
            "{open}: src"
        );
        assert!(
            p.scripts.iter().any(|s| s.contains("var deep=1")),
            "{open}: inline script"
        );
    }
}

#[test]
fn an_input_belongs_to_its_nearest_form_only() {
    // html-v1-4: inside `<svg>` and `<template>` forms nest, and each input was reported once for
    // each form around it (90 forms, 10 000 inputs: 900 000 inputs; at 3 MB, 4 GB).
    let svg = format!(
        "<svg>{}{}",
        "<form action=/f>".repeat(90),
        "<input/>".repeat(10_000)
    );
    let tpl = format!(
        "<form action=/o><template>{}{}</template></form>",
        "<form action=/f>".repeat(90),
        "<input name=i>".repeat(10_000)
    );
    for (label, html) in [("svg", svg), ("template", tpl)] {
        let forms = extract_page(&html, &base()).forms;
        let total: usize = forms.iter().map(|f| f.inputs.len()).sum();
        assert_eq!(total, 10_000, "{label}: every input once");
    }
}

#[test]
fn ordinary_forms_keep_the_inputs_they_had() {
    // Outside `<template>` and `<svg>` a form cannot hold a form, so the nearest form is the only
    // one around: the result is what every enclosing form gave before.
    let html = "<input name=lone><form action=/a><input name=a1><table><tr><td><input name=a2>\
                <select name=a3></select></table><textarea name=a4></textarea></form>\
                <form action=/b><div><input name=b1></div></form><input name=late>";
    let forms = extract_page(html, &base()).forms;
    let names: Vec<(String, Vec<String>)> = forms
        .iter()
        .map(|f| {
            (
                f.action.to_string(),
                f.inputs.iter().map(|i| i.name.clone()).collect(),
            )
        })
        .collect();
    assert_eq!(
        names,
        vec![
            (
                "http://ex.com/a".to_string(),
                ["a1", "a2", "a3", "a4"].map(String::from).to_vec()
            ),
            ("http://ex.com/b".to_string(), vec!["b1".to_string()]),
        ]
    );
}

#[test]
fn nested_scripts_report_their_own_text_once() {
    // html-v1-4: `inner_html` of 90 nested `<script>` in `<svg>` copied the text into each one.
    let text = "var x = 1;\n".repeat(20_000); // 240 KB
    let html = format!("<svg>{}{text}", "<script>".repeat(90));
    let p = extract_page(&html, &base());
    let bytes: usize = p.scripts.iter().map(String::len).sum();
    assert!(
        bytes <= 2 * text.len(),
        "{bytes} bytes of script text for {} of text",
        text.len()
    );
}

// ---- memory checks: each runs in a process of its own, so that the peak is its own ----

const CASE_VAR: &str = "EXTRACT_DEEP_CASE";

/// The test `name` runs its body in a child process of this test binary (this function returns
/// `true` there) so that the peak resident memory it reads belongs to that body alone. In the
/// parent it starts the child, requires its success and returns `false`.
fn in_own_process(name: &str) -> bool {
    if std::env::var(CASE_VAR).as_deref() == Ok(name) {
        return true;
    }
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", name, "--nocapture", "--test-threads=1"])
        .env(CASE_VAR, name)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{name} failed ({}): {}{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    false
}

#[test]
fn reopened_elements_with_many_attributes_stay_in_memory() {
    // html-v1-2: `<p>`, 90 open `<b>` with 100 attributes each, then `<p>x` repeated: every
    // paragraph makes the parser re-open all 90 with copies of their attributes (about 4 KB for
    // each element). A limit on the number of elements does not bound that memory.
    if !in_own_process("reopened_elements_with_many_attributes_stay_in_memory") {
        return;
    }
    let mut hostile = String::from("<p>");
    for i in 0..90 {
        hostile.push_str("<b");
        for j in 0..100 {
            hostile.push_str(&format!(" a{j}={i}"));
        }
        hostile.push('>');
    }
    hostile.push_str(&"<p>x".repeat(8_000));
    let html = page(&hostile);
    assert!(html.len() < 120_000, "{} bytes", html.len());
    let p = extract_page(&html, &base());
    assert!(
        p.links.iter().any(|n| n.key == "http://ex.com/before"),
        "the part before the flood is lost"
    );
    assert!(
        !p.links.iter().any(|n| n.key == "http://ex.com/after"),
        "the page was not cut"
    );
    assert!(peak_rss_mib() < 1024, "peak {} MiB", peak_rss_mib());
}

// ---- closing checks, by hand: `cargo test --release --test extract_deep_html -- --ignored --nocapture`
// Each prints its time and the peak resident memory of the process (Linux). Run each in its own
// process and scope with a memory cap (MemoryMax=4G, MemorySwapMax=0) so that a failure stays small.

fn peak_rss_mib() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmHWM:"))
                .and_then(|l| l.split_whitespace().nth(1)?.parse::<u64>().ok())
        })
        .map_or(0, |kib| kib / 1024)
}

fn timed(label: &str, html: &str) -> (Duration, evocrawl::extract::PageExtract) {
    let t = Instant::now();
    let p = extract_page(html, &base());
    let took = t.elapsed();
    println!(
        "{label}: {} bytes, {took:?}, {} links, {} forms, peak {} MiB",
        html.len(),
        p.links.len(),
        p.forms.len(),
        peak_rss_mib()
    );
    (took, p)
}

#[test]
#[ignore = "closing check, 10 MiB: run by hand in a release build"]
fn closing_ten_mib_inputs_finish_in_seconds() {
    let mut inputs: Vec<(String, String)> = Vec::new();
    for unit in ["<rt>", "<li><h1>", "<option><h1>"] {
        inputs.push((unit.into(), unit.repeat(TEN_MIB / unit.len())));
    }
    for prefix in [
        "<!-->",
        "<!-- --!>",
        "<i a=b=\">",
        "<noscript><!--</noscript>",
        "<svg><style></svg>",
    ] {
        inputs.push((
            format!("{prefix} then divs"),
            format!("{prefix}{}", "<div>".repeat(TEN_MIB / 5)),
        ));
    }
    for (label, hostile) in inputs {
        let html = page(&hostile);
        let (took, p) = timed(&label, &html);
        assert!(took < Duration::from_secs(30), "{label}: {took:?}");
        assert!(
            p.links.iter().any(|n| n.key == "http://ex.com/before"),
            "{label}: before link lost"
        );
    }
}

#[test]
#[ignore = "closing check, 3 MB: run by hand in a release build"]
fn closing_three_mb_of_reopened_formatting_elements_stays_in_memory() {
    // A `<p>`, then 99 or 90 open `<b>`: each later `<p>` re-opens them, and the paragraphs are
    // built until the cost limit cuts the page.
    for open in [99, 90] {
        let mut hostile = String::from("<p>");
        for i in 0..open {
            hostile.push_str(&format!("<b x={i}>"));
        }
        hostile.push_str(&"<p>x".repeat(10 * 1024 * 1024 / 4));
        let (took, p) = timed(&format!("{open} <b x=N> then <p>x"), &page(&hostile));
        assert!(took < Duration::from_secs(30), "{took:?}");
        assert!(p.links.iter().any(|n| n.key == "http://ex.com/before"));
        assert!(peak_rss_mib() < 1024, "peak {} MiB", peak_rss_mib());
    }
}

#[test]
#[ignore = "closing check, 10 MiB: run by hand in a release build"]
fn closing_ten_mib_of_distinct_links_finishes_in_seconds() {
    let mut html = String::from("<html><body>");
    let mut i = 0;
    while html.len() < TEN_MIB {
        html.push_str(&format!("<a href='/l{i}'>x</a>"));
        i += 1;
    }
    let (took, p) = timed("distinct links", &html);
    assert_eq!(p.links.len(), i);
    assert!(took < Duration::from_secs(30), "{took:?}");
}

// ---- html-limits-3: the second review (html-v2-1 to -8) and the safety net of triage-11 ----

fn flood_attrs(n: usize) -> String {
    (0..n).map(|i| format!(" {i}z")).collect()
}

fn link_keys(html: &str) -> Vec<String> {
    let mut keys: Vec<String> = extract_links(html, &base())
        .into_iter()
        .map(|n| n.key)
        .collect();
    keys.sort();
    keys
}

fn unbounded_keys(html: &str) -> Vec<String> {
    let doc = scraper::Html::parse_document(html);
    let sel = scraper::Selector::parse("a[href], area[href]").unwrap();
    let mut keys: Vec<String> = doc
        .select(&sel)
        .filter_map(|a| a.value().attr("href"))
        .filter_map(|h| evocrawl::normalize::normalize(&base(), h).map(|n| n.key))
        .collect();
    keys.sort();
    keys.dedup();
    keys
}

/// CPU time of one parse of `prefix`, a tag with `n` attributes and a link after it; the link must be
/// found and the tag keep [`MAX_TAG_ATTRS`] of them.
fn flooded_tag_parse(prefix: &str, n: usize, limit: Duration) {
    let html = format!("{prefix}<div{}><a href=/after>a</a>", flood_attrs(n));
    let (took, doc) = cpu_of(|| parse_page(&html, &base()));
    assert_cpu(&format!("{prefix:?} then a flooded tag"), limit, took);
    assert_eq!(attr_count(&doc, "div"), MAX_TAG_ATTRS, "{prefix:?}");
    assert!(
        link_keys(&html).contains(&"http://ex.com/after".to_string()),
        "{prefix:?}"
    );
}

#[test]
fn a_flooded_tag_after_a_crlf_line_end_is_cut() {
    // html-v2-1: after CR LF the tokenizer reports the end of the line at the CR; the tag that
    // follows starts one byte later. The unguarded tokenizer needs time quadratic in the attributes.
    for prefix in ["x\r\n", "\r\n", "<p>\r\n\r\n", "x\r\ny\r\n"] {
        flooded_tag_parse(prefix, 60_000, FLOODED_TAG);
    }
}

#[test]
fn a_flooded_tag_after_a_lone_less_than_sign_is_cut() {
    // html-v2-1: for `<<div` the tokenizer reports the first `<` after it has read the second.
    for prefix in ["x<", "<", "<p><", "a < b <"] {
        flooded_tag_parse(prefix, 60_000, FLOODED_TAG);
    }
}

#[test]
fn a_flooded_tag_after_an_empty_end_tag_is_cut() {
    // The tokenizer drops `</>` without a token, so the tag after it starts later than where the
    // last token ended (found by a random search for slow pages).
    for prefix in ["</>", "x</></>", "</>\r\n"] {
        flooded_tag_parse(prefix, 60_000, FLOODED_TAG);
    }
}

#[test]
fn text_in_a_cdata_section_is_never_read_as_a_tag() {
    // html-v2-2: a NUL inside `<svg><![CDATA[` ends a token in the middle of the section; the text
    // after it is not a tag, whatever it looks like. Shifted over every position in a chunk.
    let words = " a".repeat(256);
    for shift in 0..520 {
        let html = format!(
            "{}<svg><![CDATA[ \0 <d{words}{}b=\"]]></svg><a href='/hidden'>h</a><p title=\">\"><a href='/t'>t</a>",
            "x".repeat(shift),
            " ".repeat(600)
        );
        assert_eq!(link_keys(&html), unbounded_keys(&html), "shift {shift}");
    }
}

#[test]
fn a_value_that_the_limit_cuts_is_not_a_shortened_address() {
    // html-v2-3: with 256 attributes before it, `href` is kept whole; one more attribute is
    // dropped as a whole, never shortened, and the parse says that it left something out.
    let long = "p".repeat(3_000);
    let pre = |n: usize| (0..n).map(|i| format!(" a{i}=1")).collect::<String>();
    let kept = format!("<a{} href='/{long}'>x</a>", pre(MAX_TAG_ATTRS - 1));
    assert_eq!(link_keys(&kept), unbounded_keys(&kept));
    assert_eq!(link_keys(&kept).len(), 1);
    let over = format!(
        "<a{} href='/{long}'>x</a><a href=/after>a</a>",
        pre(MAX_TAG_ATTRS)
    );
    assert_eq!(link_keys(&over), vec!["http://ex.com/after".to_string()]);
    let (_, complete) = evocrawl::extract::parse_page_checked(&over, &base(), &[]);
    assert!(
        !complete,
        "a page that left an attribute out is reported as complete"
    );
    // Repeated names are one attribute for the tokenizer, but the guard counts them all: what it
    // cuts then is still never a shortened value.
    let dups = format!(
        "<a{} href='/{long}'>x</a><a href=/after>a</a>",
        " a".repeat(400)
    );
    let found = link_keys(&dups);
    assert!(
        found.iter().all(|k| unbounded_keys(&dups).contains(k)),
        "{found:?}"
    );
    assert!(!evocrawl::extract::parse_page_checked(&dups, &base(), &[]).1);
}

#[test]
fn parse_errors_are_not_stored() {
    // html-v2-4: a NUL byte makes two parse errors; 10 MiB of them took 1.4 GB.
    let doc = parse_page(&"\0".repeat(1 << 20), &base());
    assert!(doc.errors.is_empty(), "{} errors stored", doc.errors.len());
}

#[test]
fn a_byte_order_mark_at_a_chunk_border_stays_text() {
    // html-v2-5: `<` and U+FEFF is text, not the start of a tag; the guard feeds the page in pieces.
    for shift in 0..520 {
        let html = format!(
            "{}<\u{feff}a href='/live'>x</a><a href=/t>t</a>",
            "x".repeat(shift)
        );
        assert_eq!(link_keys(&html), unbounded_keys(&html), "shift {shift}");
    }
}

#[test]
fn the_closing_slash_of_a_flooded_tag_is_kept_or_not_as_on_the_page() {
    // html-v2-6: `<svg ... />` is closed, `<svg ... >` is not, and the style that follows is text
    // in the first case and markup in the second.
    for slash in ["/", ""] {
        for shift in 0..520 {
            let html = format!(
                "{}<svg{}{slash}><style><a href='/inv'>x</a></style><a href=/after>a</a>",
                "x".repeat(shift),
                flood_attrs(600)
            );
            let want = if slash.is_empty() { 2 } else { 1 };
            assert_eq!(
                link_keys(&html).len(),
                want,
                "slash {slash:?} shift {shift}"
            );
        }
    }
}

#[test]
fn a_flooded_tag_in_a_cdata_section_after_a_nul_is_text() {
    // The first text token of the section ends at the NUL, in the same chunk as `<![CDATA[`: the
    // guard must know that the section is open without having seen its start between two chunks.
    let attrs = flood_attrs(3_000);
    for shift in 0..520 {
        let html = format!(
            "{}<svg><![CDATA[\0<div{attrs}> ]]></svg><a href=/after>a</a>",
            "x".repeat(shift)
        );
        assert_eq!(link_keys(&html), unbounded_keys(&html), "shift {shift}");
        let (_, complete) = evocrawl::extract::parse_page_checked(&html, &base(), &[]);
        assert!(complete, "shift {shift}: text of a CDATA section was cut");
    }
}

#[test]
fn a_form_before_a_frameset_is_still_reported() {
    // html-v2-7: the parser removes the form from the document; links of such a part are
    // reported, so are its forms.
    let html =
        "<form action=/x><input type=hidden name=a></form><frameset><frame src=/f></frameset>";
    let forms = extract_forms(html, &base());
    assert_eq!(forms.len(), 1);
    assert_eq!(forms[0].inputs.len(), 1);
}

#[test]
fn many_different_tag_names_stay_linear() {
    // html-v2-8: ten MiB of different unclosed names took 23 s: the names that the guard kept
    // alive stayed in the global name table.
    // Two sizes are compared, not one with a number of seconds: a slow machine then changes both
    // times alike. Three times the names take three times as long; with the defect (13 s against
    // 91 s at 1 600 000 names) they take more than six times as long. The larger page stays far
    // from the CPU limit of one parse (30 s), also on a machine that is three times slower.
    let page_of = |n: usize| page(&(0..n).map(|i| format!("<tagname{i}>")).collect::<String>());
    let timed = |n: usize| {
        let html = page_of(n);
        let (took, p) = extract_once(&html);
        verify("different tag names", &html, &p);
        eprintln!("cpu {n} different tag names: {took:?}");
        took
    };
    let (small, large) = (timed(300_000), timed(900_000));
    assert!(large < small * 9 / 2, "three times the names: {large:?} against {small:?}");
}

#[test]
fn a_page_of_empty_end_tags_is_read_in_linear_time() {
    // html-v3-1: the tokenizer gives no token for `</>`, so the guard looked at all of them again
    // after every piece: 2.5 MiB took 8 s, 10 MiB did not finish.
    check_cpu("</> repeated", secs(5), &"</>".repeat(TEN_MIB / 4 / 3));
}

#[test]
fn elements_that_leave_a_marker_in_the_formatting_list_stay_linear() {
    // html-v3-2: a new `<table>` closes the old one but not the marker that `<applet>`, `<object>`
    // and `<marquee>` leave in the list of active formatting elements; the guard reads that list
    // for each new node.
    for (open, then) in [
        ("<applet>", "<table>"),
        ("<object>", "<table>"),
        ("<marquee>", "<table>"),
        ("<table>", "<marquee>"),
    ] {
        let n = TEN_MIB / 8 / (open.len() + then.len());
        let hostile = format!("{open}{then}").repeat(n);
        check_cpu(&format!("{open}{then} repeated"), secs(7), &hostile);
    }
}

/// A page of `attrs` different attribute names, as `0z 1z ...`.
fn words(n: usize) -> String {
    (0..n).map(|i| format!(" {i}z")).collect()
}

#[test]
fn a_second_cdata_section_in_a_chunk_hides_no_link() {
    // html-v3-3: the guard closed its CDATA state at the first `]]>` it saw between two chunks,
    // although a second section was open; a NUL in it then showed its text as a tag, and the
    // safety net or the flood cut the page. Also after `</>`, which moves where a start is looked
    // for.
    let attrs = words(600);
    for lead in ["", "</>", "</></>"] {
        for shift in 0..520 {
            let html = format!(
                "{}<svg><![CDATA[a]]>{lead}<![CDATA[\0<d{attrs} b=\"]]></svg><a href='/hidden'>h</a><form action=/f><input name=i></form><p title=\">\"><a href='/t'>t</a>",
                "x".repeat(shift)
            );
            let want = unbounded_keys(&html);
            assert_eq!(link_keys(&html), want, "lead {lead:?} shift {shift}");
            assert_eq!(want.len(), 2, "lead {lead:?} shift {shift}");
            assert_eq!(
                extract_forms(&html, &base()).len(),
                1,
                "lead {lead:?} shift {shift}"
            );
        }
    }
}

#[test]
fn the_end_tag_of_a_long_custom_element_closes_what_it_opened() {
    // html-v3-4: a name longer than 7 bytes that the tree builder does not know was never counted
    // as open, so from 100 open elements on its end tag was always left out: the element stayed
    // open and `outside` went into the form, and the parse said it was incomplete.
    let name = "my-very-long-component-name";
    for divs in [91, 92, 93, 94, 95] {
        let html = format!(
            "{}<{name}><form action=/search><{name}><div><div><div><input name=q></div></div></div></{name}></form><input name=outside>",
            "<div>".repeat(divs)
        );
        let forms = extract_forms(&html, &base());
        let inputs: Vec<&str> = forms
            .iter()
            .filter(|f| f.action.ends_with("/search"))
            .flat_map(|f| f.inputs.iter().map(|i| i.name.as_str()))
            .collect();
        assert_eq!(inputs, ["q"], "{divs} divs");
        // With 91 divs nothing is left out (the page has 97 open elements at most); with more,
        // the inner divs are, and the parse is rightly reported as incomplete.
        let complete = evocrawl::extract::parse_page_checked(&html, &base(), &[]).1;
        assert!(
            complete || divs > 91,
            "{divs} divs: nothing was left out, the parse is reported as incomplete"
        );
    }
}

#[test]
fn the_closing_slash_after_a_slash_between_attributes_is_kept_or_not_as_on_the_page() {
    // html-v3-6: attributes written as `/0z/1z` end a piece right after a `/`, where the tokenizer
    // is in its "self-closing start tag" state; the closer must then not add a second slash.
    let attrs: String = (0..600).map(|i| format!("/{i}z")).collect();
    for slash in ["/", ""] {
        for shift in 0..520 {
            let html = format!(
                "{}<svg{attrs}{slash}><style><a href='/inv'>x</a></style><a href=/after>a</a>",
                "x".repeat(shift)
            );
            assert_eq!(
                link_keys(&html),
                unbounded_keys(&html),
                "slash {slash:?} shift {shift}"
            );
        }
    }
}

// ---- closing check: 10 MiB of the bytes that the reviews found ----

/// The hostile pages of the closing check, by name.
const HOSTILE: &[&str] = &[
    "crlf then one tag with 1.5 million attributes",
    "lt lt then one tag with 1.5 million attributes",
    "empty end tag then one tag with 1.5 million attributes",
    "nul bytes",
    "byte order marks",
    "cdata with nul and attributes",
    "crlf only",
    "lt lt only",
    "tags of 100 attributes each",
    "different tag names",
    "unclosed `<a =>`",
];

fn hostile_page(name: &str) -> String {
    let attrs = |bytes: usize| -> String {
        let mut s = String::new();
        let mut i = 0;
        while s.len() < bytes {
            s.push_str(&format!(" {i}z"));
            i += 1;
        }
        s
    };
    let hostile = match name {
        n if n.starts_with("crlf then") => format!("x\r\n<div{}>", attrs(TEN_MIB)),
        n if n.starts_with("lt lt then") => format!("x<<div{}>", attrs(TEN_MIB)),
        n if n.starts_with("empty end tag then") => format!("x</><div{}>", attrs(TEN_MIB)),
        "nul bytes" => "\0".repeat(TEN_MIB),
        "byte order marks" => "\u{feff}".repeat(TEN_MIB / 3),
        "cdata with nul and attributes" => {
            format!(
                "<svg>{}</svg>",
                "<![CDATA[\0 <d a=b c d e f]]>".repeat(TEN_MIB / 28)
            )
        }
        "crlf only" => "\r\n".repeat(TEN_MIB / 2),
        "lt lt only" => "<<".repeat(TEN_MIB / 2),
        "tags of 100 attributes each" => {
            let tag = format!("<p{}>", " a=1".repeat(100));
            tag.repeat(TEN_MIB / tag.len())
        }
        "different tag names" => (0..TEN_MIB / 14).map(|i| format!("<tagname{i}>")).collect(),
        "unclosed `<a =>`" => "<a =>".repeat(TEN_MIB / 5),
        other => panic!("{other}"),
    };
    page(&hostile)
}

#[test]
#[ignore = "closing check, 10 MiB each: run by hand in a release build"]
fn closing_ten_mib_hostile_bytes_finish_and_stay_in_memory() {
    // Each page in a process of its own, so that the peak memory belongs to it.
    for name in HOSTILE {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "closing_ten_mib_hostile_case",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("HOSTILE_CASE", name)
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned()
            + &String::from_utf8_lossy(&out.stderr);
        for line in text.lines().filter(|l| l.starts_with("HOSTILE")) {
            println!("{line}");
        }
        assert!(out.status.success(), "{name}: {text}");
    }
}

#[test]
#[ignore = "child of closing_ten_mib_hostile_bytes_finish_and_stay_in_memory"]
fn closing_ten_mib_hostile_case() {
    let Ok(name) = std::env::var("HOSTILE_CASE") else {
        return;
    };
    let html = hostile_page(&name);
    let (took, p) = timed(&name, &html);
    println!(
        "HOSTILE {name}: {} bytes, {took:?}, peak {} MiB",
        html.len(),
        peak_rss_mib()
    );
    assert!(took < Duration::from_secs(60), "{name}: {took:?}");
    assert!(peak_rss_mib() < 1024, "{name}: peak {} MiB", peak_rss_mib());
    assert!(
        p.links.iter().any(|n| n.key == "http://ex.com/before"),
        "{name}: before link lost"
    );
}

// ---- random comparison with the unbounded tokenizer ----

/// xorshift64*: a fixed generator, so that a run is replayed from its seed.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// One piece of a random page: the bytes that the reviews found to matter (CR LF, `<<`, NUL, byte
/// order marks, CDATA, floods of attributes in many shapes, comments, raw text, foreign content).
fn random_piece(r: &mut Rng, n: &mut usize) -> String {
    *n += 1;
    let i = *n;
    let attrs = |r: &mut Rng| -> String {
        let count = match r.below(5) {
            0 => r.below(8),
            1 => 250 + r.below(12),
            2 => 255 + r.below(3),
            _ => r.below(900),
        };
        let shape = r.below(5);
        (0..count)
            .map(|k| match shape {
                0 => format!(" {k}z"),
                1 => " a".to_string(),
                2 => format!(" a{k}=\"{k}\""),
                3 => format!(" a{k}='{k}'b{k}=c"),
                _ => format!("\r\n{k}z=y"),
            })
            .collect()
    };
    match r.below(34) {
        0 => "\r\n".into(),
        1 => "\r".into(),
        2 => "<".into(),
        3 => "<<".into(),
        4 => "\0".into(),
        5 => "\u{feff}".into(),
        6 => "<![CDATA[".into(),
        7 => "]]>".into(),
        8 => "<svg".to_string() + &attrs(r) + if r.below(2) == 0 { "/>" } else { ">" },
        9 => "<math>".into(),
        10 => "</svg>".into(),
        11 => format!("<div{}>", attrs(r)),
        12 => format!("<div{}", attrs(r)),
        13 => format!("<a href='/h{i}'{}>x</a>", attrs(r)),
        14 => format!(
            "<a{} href='/long{i}{}'>x</a>",
            attrs(r),
            "p".repeat(r.below(3000))
        ),
        15 => format!("<form action='/f{i}'><input name=n{i}></form>"),
        16 => "<!--".into(),
        17 => "-->".into(),
        18 => "<script>".into(),
        19 => "</script>".into(),
        20 => "<style>".into(),
        21 => "</style>".into(),
        22 => " ".repeat(r.below(700)),
        23 => "\"".into(),
        24 => "'".into(),
        25 => ">".into(),
        26 => "/".into(),
        27 => "=".into(),
        28 => format!("<!DOCTYPE{}>", attrs(r)),
        29 => format!("</div{}>", attrs(r)),
        30 => "&amp;".into(),
        31 => "é日本".into(),
        32 => format!("<img src=x data-evo=m{i}>"),
        _ => format!("w{i} "),
    }
}

fn random_page(r: &mut Rng) -> String {
    let mut n = 0;
    let pieces = 3 + r.below(40);
    (0..pieces).map(|_| random_piece(r, &mut n)).collect()
}

/// The unbounded parse, as `Html::parse_document` makes it but for one thing: it drops a byte order
/// mark at the start of every piece it is given, also after a `</script>`, where browsers keep it.
/// The bounded parse drops the one at the start of the page only.
fn unbounded_parse(html: &str) -> scraper::Html {
    use html5ever::tendril::TendrilSink;
    let html = html.strip_prefix('\u{feff}').unwrap_or(html);
    let opts = html5ever::ParseOpts {
        tokenizer: html5ever::tokenizer::TokenizerOpts {
            discard_bom: false,
            ..Default::default()
        },
        ..Default::default()
    };
    html5ever::parse_document(
        scraper::HtmlTreeSink::new(scraper::Html::new_document()),
        opts,
    )
    .one(html)
}

/// Links (`a` and `area`), by key, of a parsed document.
fn doc_keys(doc: &scraper::Html) -> Vec<String> {
    let sel = scraper::Selector::parse("a[href], area[href]").unwrap();
    let mut keys: Vec<String> = doc
        .select(&sel)
        .filter_map(|a| a.value().attr("href"))
        .filter_map(|h| evocrawl::normalize::normalize(&base(), h).map(|n| n.key))
        .collect();
    keys.sort();
    keys.dedup();
    keys
}

/// Collects the log lines of one parse (see [`parse_logged`]).
#[derive(Clone, Default)]
struct LogBuf(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for LogBuf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogBuf {
    type Writer = LogBuf;
    fn make_writer(&'a self) -> LogBuf {
        self.clone()
    }
}

/// `parse_page_checked` and the warnings that it logged.
fn parse_logged(html: &str) -> (scraper::Html, bool, String) {
    let buf = LogBuf::default();
    let sub = tracing_subscriber::fmt()
        .with_writer(buf.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .finish();
    common::init_tracing();
    let (doc, ok) = tracing::subscriber::with_default(sub, || {
        evocrawl::extract::parse_page_checked(html, &base(), &[])
    });
    let log = String::from_utf8_lossy(&buf.0.lock().unwrap()).into_owned();
    (doc, ok, log)
}

/// Name a page that differs: the start of it, and all of it in the directory named by
/// `EXTRACT_RANDOM_DUMP` if set.
fn report(n: usize, what: &str, html: &str) {
    let head: String = html.chars().take(160).collect();
    eprintln!("{what} (case {n}, {} bytes): {head:?}", html.len());
    if let Ok(dir) = std::env::var("EXTRACT_RANDOM_DUMP") {
        std::fs::write(format!("{dir}/case-{n}.html"), html).unwrap();
    }
}

#[test]
#[ignore = "closing check: 100,000 random pages, run by hand in a release build (EXTRACT_RANDOM_PAGES, EXTRACT_RANDOM_SEED)"]
fn random_pages_agree_with_the_unbounded_tokenizer() {
    let pages: usize = std::env::var("EXTRACT_RANDOM_PAGES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(100_000);
    let seed: u64 = std::env::var("EXTRACT_RANDOM_SEED")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(20_261_219);
    let mut r = Rng(seed);
    let (mut complete, mut incomplete, mut cases, mut bad) = (0, 0, 0, 0);
    let (mut cut_by_net, mut small_but_incomplete) = (0, 0);
    for _ in 0..pages {
        let whole = random_page(&mut r);
        // Whole, and cut at a random place (a page that ends inside a tag).
        let mut cut = r.below(whole.len().max(1));
        while !whole.is_char_boundary(cut) {
            cut += 1;
        }
        for html in [whole.clone(), whole[..cut].to_string()] {
            cases += 1;
            let (doc, ok, log) = parse_logged(&html);
            let want = unbounded_parse(&html);
            // The page was said to be cut where no tag with attributes is: the safety net cut it.
            if log.contains("could not be read as markup") {
                cut_by_net += 1;
                if cut_by_net <= 3 {
                    report(cases, "cut by the safety net", &html);
                }
            }
            // Said to be incomplete, with nothing left out in the unbounded tree.
            let widest = want
                .tree
                .nodes()
                .filter_map(|n| n.value().as_element().map(|e| e.attrs().count()))
                .max()
                .unwrap_or(0);
            if !ok && widest < 200 && !log.contains("could not be read as markup") {
                small_but_incomplete += 1;
            }
            if ok {
                complete += 1;
                // A parse that says it left nothing out is the unbounded parse, tree for tree.
                if doc.html() != want.html() {
                    bad += 1;
                    report(bad, "complete but different", &html);
                }
            } else {
                incomplete += 1;
                // Nothing is invented: every link found is on the page.
                let have = doc_keys(&doc);
                let all = doc_keys(&want);
                if let Some(extra) = have.iter().find(|k| !all.contains(k)) {
                    bad += 1;
                    report(bad, &format!("link {extra:.60} invented"), &html);
                }
            }
            if bad > 20 {
                panic!("{bad} differences in {cases} pages");
            }
        }
    }
    eprintln!(
        "seed {seed}: {cases} pages, {complete} complete, {incomplete} incomplete, {cut_by_net} cut by the safety net, {small_but_incomplete} incomplete without a wide tag, {bad} differences"
    );
    assert_eq!(bad, 0);
}
