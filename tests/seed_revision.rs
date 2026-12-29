//! The start page is parsed once for its links, forms and asset paths, and the revision of an
//! ordinary page stays what it was.
//!
//! The parse count is read from the one warning that a cut parse logs: a page nested deeper than
//! the limit logs it once per parse.

mod common;

use std::io::Write;
use std::sync::{Arc, Mutex};

use url::Url;

use evocrawl::revision::{TargetRevision, extract_asset_paths, seed_signals};

#[derive(Clone, Default)]
struct LogBuf(Arc<Mutex<Vec<u8>>>);

impl Write for LogBuf {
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

/// Run `f` with a log capture; returns the number of warnings about a cut parse.
fn cut_parse_warnings(f: impl FnOnce()) -> usize {
    let buf = LogBuf::default();
    let sub = tracing_subscriber::fmt()
        .with_writer(buf.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .finish();
    common::init_tracing();
    tracing::subscriber::with_default(sub, f);
    let text = String::from_utf8_lossy(&buf.0.lock().unwrap()).into_owned();
    text.lines().filter(|l| l.contains("WARN")).count()
}

fn deep_page() -> String {
    format!(
        "<html><body>{}<a href='/x'>x</a><form action='/f'><input name=q></form>\
         <script src='/a.js'></script></body></html>",
        "<div>".repeat(400)
    )
}

#[test]
fn the_start_page_is_parsed_once_for_links_forms_and_assets() {
    let base = Url::parse("http://ex.com/").unwrap();
    let html = deep_page();
    let warned = cut_parse_warnings(|| {
        let s = seed_signals(&html, &base);
        assert_eq!(s.links.len(), 1);
        assert_eq!(s.forms.len(), 1);
        assert_eq!(s.assets, ["http://ex.com/a.js"]);
    });
    assert_eq!(warned, 1, "one parse logs one warning");
}

#[test]
fn the_revision_of_an_ordinary_page_is_what_the_three_separate_extractions_give() {
    let base = Url::parse("https://app.example/dir/").unwrap();
    let html = "<html><head><link rel=stylesheet href='/s.css?v=2'><script src='a.js'></script></head>\
        <body><a href='/p/1'>1</a><a href='/p/2?x=1&utm_source=z'>2</a><area href='/m'>\
        <img src='i.png'><form method=post action='/login'><input name=u><input type=password name=p>\
        <select name=s><option>1</option></select></form></body></html>";
    let s = seed_signals(html, &base);
    let links = evocrawl::extract::extract_links(html, &base);
    let forms = evocrawl::extract::extract_forms(html, &base);
    let assets = extract_asset_paths(html, &base);
    let keys =
        |v: &[evocrawl::normalize::Normalized]| v.iter().map(|n| n.key.clone()).collect::<Vec<_>>();
    assert_eq!(keys(&s.links), keys(&links));
    assert_eq!(s.forms, forms);
    assert_eq!(s.assets, assets);
    let a = TargetRevision::compute(&s.links, &s.forms, s.assets, Default::default(), None, 1);
    let b = TargetRevision::compute(&links, &forms, assets, Default::default(), None, 1);
    assert_eq!(a.revision_id, b.revision_id);
    assert_eq!(a.schema_fingerprint, b.schema_fingerprint);
    assert_eq!(a.asset_fingerprints, b.asset_fingerprints);
}
