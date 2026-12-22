//! Static script analysis must survive hostile nesting.
//!
//! A stack overflow cannot be caught: it aborts the whole process (and every crawl result with it).
//! So each hostile input runs in a CHILD process: this test binary re-invoked with the exact test
//! name `child_probe` and the case in `JSDEPTH_CASE` (the child never spawns anything but the
//! analysis children under test; the parent tests do nothing when `JSDEPTH_CASE` is set). The
//! parent reports which case failed. A case runs on a 2 MiB thread, like a tokio blocking-pool
//! worker, in one of two modes: `lib` (a library caller: children off, so a script above the token
//! limit takes the degraded scan) and `iso` (what `main` does: such a script goes to a child of the
//! real `evocrawl` binary).
//!
//! Offline and deterministic: the only server is the in-process fixture of `tests/common`.

mod common;

use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Grace time after the crawl deadline for tests that are about what is analyzed, not about how
/// long the grace time is: it is real time, so a short one makes the result depend on the load.
const LONG_GRACE: Duration = Duration::from_secs(3600);
/// Last guard of a test of an exponential or minutes-long defect: not a measure of speed.
const LAST_GUARD: Duration = Duration::from_secs(300);

use evocrawl::jsanalyze::{
    CHILD_LIMIT_EXIT, CHILD_LIMITS_VAR, CHILD_MARKER, MAX_TOKENS, big_parse_count, child_stats,
    disable_child_isolation, enable_child_isolation_with, set_crawl_deadline,
    set_crawl_deadline_with_grace,
};
use evocrawl::ladder::{Discovered, Ladder, LadderConfig, ResponseCtx};
use url::Url;

const CASE: &str = "JSDEPTH_CASE";
const MODE: &str = "JSDEPTH_MODE";
const EVOCRAWL: &str = env!("CARGO_BIN_EXE_evocrawl");
const BEFORE: &str = "var ok=1;fetch('/api/before');axios.post('/api/orders',{});\n";
const AFTER: &str = "\n;fetch('/api/after');";
/// A script with more tokens than the in-process limit, with a method-precise call.
fn large_ordinary(tag: &str) -> String {
    format!("axios.post('/api/{tag}',{{}});{}", "var a=1;".repeat(6000))
}

/// `(head, unit, tail, closer)`: the hostile part is `head + unit*n + tail + closer*n`.
type Shape = (&'static str, &'static str, &'static str, &'static str);

fn shapes() -> Vec<(&'static str, Shape)> {
    vec![
        ("brace", ("", "{", "", "}")),
        ("paren", ("x=", "(", "1", ")")),
        ("bracket", ("x=", "[", "1", "]")),
        ("template", ("x=", "`${", "1", "}`")),
        ("function", ("", "function f(){", "", "}")),
        ("arrow", ("x=", "a=>", "1", "")),
        ("arrow_block", ("x=", "()=>{", "", "}")),
        ("jsx", ("x=", "<a>", "t", "</a>")),
        ("object", ("x=", "{a:", "1", "}")),
        ("call_fn", ("", "a(function(){", "", "})")),
        ("bang", ("x=", "!", "1", "")),
        ("minus", ("x=", "- ", "1", "")),
        ("typeof", ("x=", "typeof ", "1", "")),
        ("new", ("x=", "new ", "a", "")),
        ("await", ("x=", "await ", "1", "")),
        ("if", ("", "if(1)", "x;", "")),
        ("else_if", ("if(0)x;", "else if(1)x;", "", "")),
        ("label", ("", "a:", "x;", "")),
        ("cond", ("x=", "a?b:", "c", "")),
        ("assign", ("", "a=", "1;", "")),
        ("pow", ("x=", "a**", "a", "")),
        ("plus", ("x=", "'a'+", "'b'", "")),
        ("and", ("x=", "a&&", "b", "")),
        ("member", ("x=", "a.", "b", "")),
        ("call_chain", ("x=a", "()", "", "")),
        ("index", ("x=a", "[0]", "", "")),
        ("tagged", ("x=a", "`q`", "", "")),
        ("comma", ("", "a,", "b;", "")),
    ]
}

fn hostile(shape: Shape, bytes: usize, closed: bool) -> String {
    let (head, unit, tail, closer) = shape;
    let n = bytes / (unit.len() + if closed { closer.len() } else { 0 }).max(1);
    let mut s = String::with_capacity(bytes + 64);
    s.push_str(head);
    s.push_str(&unit.repeat(n));
    if closed {
        s.push_str(tail);
        s.push_str(&closer.repeat(n));
        s.push(';');
    }
    s
}

/// Inputs that fooled an earlier design (a scanner that guessed how the script nests) and others of
/// the same kind. `scale` is the number of nesting tokens: small ones stay under the in-process
/// limit, large ones go to a child.
fn probe(name: &str, scale: usize) -> String {
    let p = "(".repeat(scale);
    match name {
        "control" => format!("x=1;{p}"),
        "let" => format!("let/1;{p}/1;"),
        "debugger" => format!("debugger\n/\"/;{p}"),
        "break" => format!("break\n/\"/;{p}"),
        "incr" => format!("a\n++/\"/.x;{p}"),
        "number" => format!("x=1./1;{p}/1;"),
        "jsx_space" => format!("x=< a>\"</a>;{p}"),
        "html_close" => format!("x\n--> `\n;{p}"),
        "do_while" => format!("{}x;while(function(){{", "do ".repeat(100)).repeat(scale / 100),
        "if_else" => format!("{}x;else (function(){{", "if(1)".repeat(100)).repeat(scale / 250),
        s if s.starts_with("space_") => {
            // `new` + a non-ASCII space, repeated: not one word.
            let c = char::from_u32(u32::from_str_radix(&s[6..], 16).unwrap()).unwrap();
            format!("new{c}").repeat(scale / 2)
        }
        _ => unreachable!("{name}"),
    }
}

const PROBES: [&str; 10] = [
    "control",
    "let",
    "debugger",
    "break",
    "incr",
    "number",
    "jsx_space",
    "html_close",
    "do_while",
    "if_else",
];
/// Non-ASCII whitespace and line terminators of ECMAScript.
const SPACES: [&str; 10] = [
    "00a0", "1680", "2000", "2003", "2028", "2029", "202f", "205f", "3000", "feff",
];

/// `x=(a=(a=…1)…)`: the parser tries each level as arrow parameters, fails and parses the inside
/// again, so its time and memory grow faster than the size. `levels` of `(a=`; closed or cut off.
fn reparse_bomb(levels: usize, closed: bool) -> String {
    let tail = if closed {
        format!("1{}", ")".repeat(levels))
    } else {
        String::new()
    };
    format!("x={}{tail};", "(a=".repeat(levels))
}

/// Peak resident memory of this process (`VmHWM`), in bytes.
fn peak_rss() -> usize {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let kb = status
        .lines()
        .find_map(|l| l.strip_prefix("VmHWM:"))
        .unwrap();
    kb.trim()
        .trim_end_matches("kB")
        .trim()
        .parse::<usize>()
        .unwrap()
        * 1024
}

fn js_response(body: String) -> ResponseCtx {
    ResponseCtx {
        url: Url::parse("http://ex.com/app/main.js").unwrap(),
        status: 200,
        content_type: "application/javascript".into(),
        body,
    }
}

fn run(body: String) -> Discovered {
    Ladder::new(LadderConfig::default())
        .run(&js_response(body))
        .discovered
}

fn has(acc: &Discovered, suffix: &str) -> bool {
    acc.endpoints.iter().any(|e| e.url.ends_with(suffix))
}

/// `/api/orders` was found with the full (AST) analysis: a method-precise result from the oxc call
/// visitor, not a degraded GET from the regex/tree-sitter sweep.
fn full_post_of(acc: &Discovered, path: &str) -> bool {
    acc.endpoints.iter().any(|e| {
        e.url.ends_with(path) && e.method == "POST" && e.source.starts_with("jstier2:axios")
    })
}

fn full_post(acc: &Discovered) -> bool {
    full_post_of(acc, "/api/orders")
}

fn degraded_get_of(acc: &Discovered, path: &str) -> bool {
    acc.endpoints
        .iter()
        .any(|e| e.url.ends_with(path) && e.method == "GET" && e.source == "jstier2:regex-fallback")
}

/// An HTML page with one inline script per item.
fn page_of(scripts: impl IntoIterator<Item = String>) -> ResponseCtx {
    let body: String = scripts
        .into_iter()
        .map(|s| format!("<script>{s}</script>"))
        .collect();
    ResponseCtx {
        url: Url::parse("http://ex.com/").unwrap(),
        status: 200,
        content_type: "text/html".into(),
        body: format!("<html><body>{body}</body></html>"),
    }
}

/// The text of the `tracing` events of this process, from the point `install` was called.
#[derive(Clone, Default)]
struct LogBuf(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl Write for LogBuf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl LogBuf {
    fn install() -> Self {
        let buf = Self::default();
        let sink = buf.clone();
        tracing::subscriber::set_global_default(
            tracing_subscriber::fmt()
                .with_writer(move || sink.clone())
                .with_ansi(false)
                .finish(),
        )
        .expect("one subscriber per case process");
        buf
    }

    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

fn on_small_stack<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    std::thread::Builder::new()
        .stack_size(2 * 1024 * 1024)
        .spawn(f)
        .unwrap()
        .join()
        .unwrap()
}

// ---------------------------------------------------------------------------------------------
// Child side
// ---------------------------------------------------------------------------------------------

/// Set the process up for `mode`: `lib`, `iso`, or `stub:<path>` (children are that executable,
/// killed after two seconds).
fn configure(mode: &str) {
    match mode {
        "lib" => {}
        "iso" => assert!(enable_child_isolation_with(
            PathBuf::from(EVOCRAWL),
            Duration::from_secs(120)
        )),
        stub if stub.starts_with("stub:") => {
            assert!(enable_child_isolation_with(
                PathBuf::from(&stub[5..]),
                Duration::from_secs(2)
            ))
        }
        // Children are that executable, killed after a minute: only the crawl deadline or the
        // document budget can end the waiting sooner.
        slow if slow.starts_with("slow:") => {
            assert!(enable_child_isolation_with(
                PathBuf::from(&slow[5..]),
                Duration::from_secs(60)
            ))
        }
        // A document may use 50 ms of parse time in all.
        "tiny" => assert!(enable_child_isolation_with(
            PathBuf::from(EVOCRAWL),
            Duration::from_millis(50)
        )),
        // A document may use 700 ms of parse time in all: more than its own parse of 800 tokens
        // needs with a small share of one core, less than the 8 hostile parses of the holders.
        "doc700" => assert!(enable_child_isolation_with(
            PathBuf::from(EVOCRAWL),
            Duration::from_millis(700)
        )),
        // The child marker is in this process's environment: enabling must refuse.
        "marker" => assert!(!enable_child_isolation_with(
            PathBuf::from(EVOCRAWL),
            Duration::from_secs(60)
        )),
        _ => panic!("unknown mode {mode}"),
    }
}

fn spawns_expected(mode: &str, large: bool) -> bool {
    mode == "iso" && large
}

/// Child entry point. A no-op unless `JSDEPTH_CASE` is set. Prints `PROGRESS` lines so the parent
/// can name the failing step.
#[test]
fn child_probe() {
    let Ok(case) = std::env::var(CASE) else {
        return;
    };
    let mode = std::env::var(MODE).unwrap();
    on_small_stack(move || {
        configure(&mode);
        let parts: Vec<&str> = case.split(':').collect();
        match parts[0] {
            // shape:<name>:<size,size,...>
            "shape" => {
                let (_, shape) = *shapes()
                    .iter()
                    .find(|(n, _)| *n == parts[1])
                    .expect("known shape");
                for size in parts[2].split(',').map(|s| s.parse::<usize>().unwrap()) {
                    for closed in [false, true] {
                        println!("PROGRESS {} size={size} closed={closed}", parts[1]);
                        let acc = run(format!("{BEFORE}{}{AFTER}", hostile(shape, size, closed)));
                        assert!(has(&acc, "/api/before"), "lost /api/before");
                        // Text after an unclosed JSX element is markup, not code: the tree-sitter
                        // scan (feature `jstier2_ts`) correctly sees no string literal there.
                        let after_is_code =
                            !(parts[1] == "jsx" && !closed && cfg!(feature = "jstier2_ts"));
                        assert!(!after_is_code || has(&acc, "/api/after"), "lost /api/after");
                    }
                }
            }
            // probe:<name>:<scale>
            "probe" => {
                let scale: usize = parts[2].parse().unwrap();
                println!("PROGRESS probe {} scale={scale}", parts[1]);
                let acc = run(format!("{BEFORE}{}{AFTER}", probe(parts[1], scale)));
                assert!(has(&acc, "/api/before"), "lost /api/before");
                assert!(has(&acc, "/api/after"), "lost /api/after");
                let (spawned, _) = child_stats();
                assert_eq!(
                    spawned > 0,
                    spawns_expected(&mode, scale > MAX_TOKENS),
                    "children used: {spawned}"
                );
            }
            // An ordinary script above the limit: full analysis through a child, degraded otherwise.
            "large" => {
                let acc = run(large_ordinary("orders"));
                match mode.as_str() {
                    "iso" => assert!(
                        full_post_of(&acc, "/api/orders"),
                        "{:?}",
                        acc.endpoints.len()
                    ),
                    _ => assert!(degraded_get_of(&acc, "/api/orders")),
                }
                assert!(spawns_expected(&mode, true) == (child_stats().0 > 0));
            }
            // A child that crashes, hangs, prints garbage or reads nothing: the degraded scan.
            "badchild" => {
                let t = Instant::now();
                let acc = run(format!("{}{}", large_ordinary("orders"), AFTER));
                assert!(degraded_get_of(&acc, "/api/orders"), "no degraded result");
                assert!(has(&acc, "/api/after"));
                assert!(
                    t.elapsed() < Duration::from_secs(30),
                    "took {:?}",
                    t.elapsed()
                );
                assert_eq!(child_stats().0, 1, "the stub was not started");
            }
            // The marker is in the environment: no child, however large the script.
            "marker" => {
                let acc = run(large_ordinary("orders"));
                assert!(degraded_get_of(&acc, "/api/orders"));
                assert_eq!(
                    child_stats().0,
                    0,
                    "a process with the marker started a child"
                );
            }
            // Four workers, 50 large scripts each, on one page each.
            "fifty" => {
                let scripts: String = (0..50)
                    .map(|i| format!("<script>{}</script>", large_ordinary(&format!("o{i}"))))
                    .collect();
                let html = format!("<html><body>{scripts}</body></html>");
                std::thread::scope(|sc| {
                    for _ in 0..4 {
                        let html = html.clone();
                        sc.spawn(move || {
                            let resp = ResponseCtx {
                                url: Url::parse("http://ex.com/").unwrap(),
                                status: 200,
                                content_type: "text/html".into(),
                                body: html,
                            };
                            let acc = Ladder::new(LadderConfig::default()).run(&resp).discovered;
                            for i in 0..50 {
                                assert!(
                                    full_post_of(&acc, &format!("/api/o{i}")),
                                    "script {i}: {} endpoints, first {:?}",
                                    acc.endpoints.len(),
                                    acc.endpoints
                                        .first()
                                        .map(|e| (&e.url, &e.method, &e.source))
                                );
                            }
                        });
                    }
                });
                let (spawned, peak) = child_stats();
                assert_eq!(spawned, 200);
                assert!(peak <= 4, "{peak} children at once");
            }
            // Longer chains than fit the in-process limit keep their analysis through a child.
            "chains" => {
                let plus = vec!["'x'"; 20_000].join("+");
                let else_if = "else if(a)b();".repeat(5000);
                for (name, body) in [
                    ("plus", format!("{BEFORE}var s={plus};fetch('/api/end');")),
                    (
                        "else_if",
                        format!("{BEFORE}if(c)d();{else_if}fetch('/api/end');"),
                    ),
                ] {
                    let acc = run(body);
                    assert!(full_post(&acc), "{name}: lost the method-precise result");
                    assert!(has(&acc, "/api/end"), "{name}");
                }
                assert!(child_stats().0 >= 2);
            }
            // The worst known shape that is still parsed in this process, at the token limit.
            "worst" => {
                for closed in [false, true] {
                    // 3 tokens a level cut off, 4 closed; BEFORE has fewer than 100.
                    let levels = (MAX_TOKENS - 100) / if closed { 4 } else { 3 };
                    let t = Instant::now();
                    let acc = run(format!("{BEFORE}{}", reparse_bomb(levels, closed)));
                    // A cut-off script is a fatal parse error: only the closed one yields a tree.
                    assert!(!closed || full_post(&acc), "not parsed in this process");
                    println!(
                        "PROGRESS worst closed={closed} {:?} {} MB",
                        t.elapsed(),
                        peak_rss() >> 20
                    );
                    assert!(t.elapsed() < LAST_GUARD, "took {:?}", t.elapsed());
                }
                // The most expensive shape found (robustness3-5): `(`, `{`, `[` in turn, 175 MB and
                // 0.8 to 1.0 s at the limit in a release build, more than `(a=`.
                for closed in [false, true] {
                    let levels = (MAX_TOKENS - 100) / if closed { 6 } else { 3 };
                    let tail = if closed { "1" } else { "" };
                    let closer = if closed {
                        "]})".repeat(levels)
                    } else {
                        String::new()
                    };
                    let t = Instant::now();
                    let acc = run(format!("{BEFORE}x={}{tail}{closer};", "({[".repeat(levels)));
                    assert!(has(&acc, "/api/before"), "lost /api/before");
                    println!(
                        "PROGRESS worst ({{[ closed={closed} {:?} {} MB",
                        t.elapsed(),
                        peak_rss() >> 20
                    );
                    assert!(t.elapsed() < LAST_GUARD, "took {:?}", t.elapsed());
                }
                let peak = peak_rss();
                assert!(peak < 300 << 20, "peak memory {} MB", peak >> 20);
            }
            // Scripts that outlast the child's time (a stub that sleeps), one page: the document's
            // child budget, or the crawl deadline in two seconds, ends the waiting.
            "budget" | "deadline" => {
                let _deadline = (parts[0] == "deadline")
                    .then(|| set_crawl_deadline(Some(Instant::now() + Duration::from_secs(1))));
                let scripts: String = (0..12)
                    .map(|i| format!("<script>{}</script>", large_ordinary(&format!("o{i}"))))
                    .collect();
                let resp = ResponseCtx {
                    url: Url::parse("http://ex.com/").unwrap(),
                    status: 200,
                    content_type: "text/html".into(),
                    body: format!("<html><body>{scripts}</body></html>"),
                };
                let t = Instant::now();
                let acc = Ladder::new(LadderConfig::default()).run(&resp).discovered;
                // `budget`: children are killed after 2 s, so 12 of them would take 24 s; the document's
                // child budget (2 s) lets one child start. `deadline`: children run for a minute
                // (`slow:`), so only the crawl deadline in a second ends the waiting; the second
                // child is the one that runs in the grace time. The count is what shows that the
                // budget or the deadline worked: a time limit would pass without them.
                assert!(
                    t.elapsed() < Duration::from_secs(45),
                    "12 hostile scripts took {:?}",
                    t.elapsed()
                );
                let limit = if parts[0] == "budget" { 1 } else { 2 };
                assert!(
                    child_stats().0 <= limit,
                    "{} children started, at most {limit} expected",
                    child_stats().0
                );
                for i in 0..12 {
                    assert!(
                        degraded_get_of(&acc, &format!("/api/o{i}")),
                        "script {i} lost"
                    );
                }
            }
            // The crawl deadline has passed and no grace time is left (none given): no script of
            // the page is parsed any more, whether it fits the in-process limit or not. Each takes
            // the regex sweep. (With the default grace time the same page keeps its full analysis:
            // case `grace`.)
            "spent" => {
                let _deadline = set_crawl_deadline_with_grace(
                    Some(Instant::now()),
                    Duration::ZERO,
                    Duration::ZERO,
                );
                let acc = Ladder::new(LadderConfig::default())
                    .run(&page_of(
                        (0..20).map(|i| format!("axios.post('/api/o{i}',{{}});")),
                    ))
                    .discovered;
                for i in 0..20 {
                    assert!(
                        degraded_get_of(&acc, &format!("/api/o{i}")),
                        "script {i} was parsed after the deadline"
                    );
                }
            }
            // The grace time of one document: after the first expensive script of 760 tokens it is
            // spent (1 ms), and the rest of that page takes the regex sweep.
            "grace_document" => {
                let _deadline = set_crawl_deadline_with_grace(
                    Some(Instant::now()),
                    Duration::from_millis(1),
                    Duration::from_secs(60),
                );
                let acc = Ladder::new(LadderConfig::default())
                    .run(&page_of([
                        reparse_bomb(240, false),
                        "axios.post('/api/a',{});".to_string(),
                        "axios.post('/api/b',{});".to_string(),
                    ]))
                    .discovered;
                assert!(
                    degraded_get_of(&acc, "/api/a"),
                    "the document grace is not bounded"
                );
                assert!(degraded_get_of(&acc, "/api/b"));
            }
            // The grace time of all documents together: one page spends it, the next page, which
            // would have a whole second of its own, takes the regex sweep from the start.
            "grace_total" => {
                let _deadline = set_crawl_deadline_with_grace(
                    Some(Instant::now()),
                    Duration::from_secs(60),
                    Duration::from_millis(1),
                );
                let ladder = Ladder::new(LadderConfig::default());
                ladder.run(&page_of([reparse_bomb(240, false)]));
                let acc = ladder
                    .run(&page_of(["axios.post('/api/next',{});".to_string()]))
                    .discovered;
                assert!(
                    degraded_get_of(&acc, "/api/next"),
                    "the grace time of all documents together is not bounded"
                );
            }
            // Children that sleep for a minute, deadline passed, one second of grace for the page:
            // exactly one child is started (it is stopped after the grace time), the page's other
            // large scripts get no child.
            "grace_children" => {
                let _deadline = set_crawl_deadline(Some(Instant::now()));
                let before = child_stats().0;
                let t = Instant::now();
                let acc = Ladder::new(LadderConfig::default())
                    .run(&page_of((0..6).map(|i| large_ordinary(&format!("c{i}")))))
                    .discovered;
                assert_eq!(child_stats().0 - before, 1, "children after the grace time");
                // A child that is not stopped after the grace time runs for a minute.
                assert!(
                    t.elapsed() < Duration::from_secs(45),
                    "took {:?}",
                    t.elapsed()
                );
                for i in 0..6 {
                    assert!(degraded_get_of(&acc, &format!("/api/c{i}")), "script {i}");
                }
            }
            // Many hostile scripts that each fit the in-process limit, then an ordinary one. The
            // deadline is one second away and no grace time is given: the hostile scripts used it
            // up, so the last script takes the regex sweep, and the page does not need the sum of
            // all their parse times. With the default grace time the last script is still parsed
            // (it needs no large stack), and the hostile ones, which do, are not: `hostile_grace`.
            "hostile_many" | "hostile_grace" => {
                // `hostile_grace`: the deadline has passed and the grace time is long, so that a
                // busy machine cannot use it up before the last script; the hostile scripts are
                // just above the token limit for the grace time (768 tokens: 260 levels of three
                // tokens), so they are not parsed in it, and none of them is parsed before the
                // deadline, whose cost would depend on the CPU share.
                let hostile_many = parts[0] == "hostile_many";
                let (grace, ahead) = if hostile_many {
                    (Duration::ZERO, Duration::from_secs(1))
                } else {
                    (LONG_GRACE, Duration::ZERO)
                };
                let _deadline =
                    set_crawl_deadline_with_grace(Some(Instant::now() + ahead), grace, grace);
                let levels = if hostile_many {
                    (MAX_TOKENS - 100) / 3
                } else {
                    260
                };
                let hostile = reparse_bomb(levels, false);
                let scripts = (0..100)
                    .map(|_| hostile.clone())
                    .chain(std::iter::once("axios.post('/api/last',{});".to_string()));
                let t = Instant::now();
                let acc = Ladder::new(LadderConfig::default())
                    .run(&page_of(scripts))
                    .discovered;
                println!("PROGRESS {} {:?}", parts[0], t.elapsed());
                if parts[0] == "hostile_many" {
                    assert!(
                        degraded_get_of(&acc, "/api/last"),
                        "the last script was parsed after the deadline"
                    );
                } else {
                    assert!(
                        full_post_of(&acc, "/api/last"),
                        "the last, ordinary script lost its full analysis in the grace time"
                    );
                }
                assert!(
                    t.elapsed() < Duration::from_secs(300),
                    "100 hostile scripts took {:?}",
                    t.elapsed()
                );
            }
            // The time that in-process parses use counts against the same document budget as the
            // time of children (50 ms in this mode): after one expensive script, the rest of the
            // page takes the regex sweep.
            "docbudget" => {
                let levels = (MAX_TOKENS - 100) / 3;
                let acc = Ladder::new(LadderConfig::default())
                    .run(&page_of([
                        reparse_bomb(levels, false),
                        "axios.post('/api/second',{});".to_string(),
                    ]))
                    .discovered;
                assert!(
                    degraded_get_of(&acc, "/api/second"),
                    "the document budget did not cover the in-process parse"
                );
            }
            // robustness4-1: the crawl deadline has passed, children are on (as `main` does). A page
            // still in flight keeps the full analysis of ordinary scripts: a small one (in this
            // process), one of 1,500 tokens (a child, past the deadline) and a large one.
            "grace" => {
                // The grace time is real time, and a busy machine can use it up: give the page an
                // hour. What is tested is that a page past the deadline is still analyzed in full
                // (which sizes go to a child), not how long the grace time is.
                let _deadline =
                    set_crawl_deadline_with_grace(Some(Instant::now()), LONG_GRACE, LONG_GRACE);
                let mid = format!("axios.post('/api/mid',{{}});{}", "var a=1;".repeat(300));
                let acc = Ladder::new(LadderConfig::default())
                    .run(&page_of([
                        "axios.post('/api/small',{});".to_string(),
                        mid,
                        large_ordinary("big"),
                    ]))
                    .discovered;
                for p in ["/api/small", "/api/mid", "/api/big"] {
                    assert!(
                        full_post_of(&acc, p),
                        "{p}: lost the full analysis after the deadline"
                    );
                }
                // The WebSocket address of a script (a build with `proto-ws`) is found as well.
                #[cfg(feature = "proto-ws")]
                {
                    let acc = Ladder::new(LadderConfig::default())
                        .run(&page_of([
                            "new WebSocket('ws://127.0.0.1/live');".to_string()
                        ]))
                        .discovered;
                    assert!(
                        acc.ws.iter().any(|w| w.url == "ws://127.0.0.1/live"),
                        "lost the WebSocket address after the deadline"
                    );
                }
            }
            // robustness4-1, end to end: a page that answers after the crawl deadline (1 s) still
            // yields `POST /api/order` (children are off, as for a library caller).
            "late_page" => {
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .build()
                    .unwrap();
                let report = rt.block_on(async {
                    let srv = common::FixtureServer::new().await;
                    srv.register(
                        "/",
                        std::sync::Arc::new(|_| {
                            std::thread::sleep(Duration::from_millis(1500));
                            (
                                200,
                                "text/html".into(),
                                "<html><body><script>axios.post('/api/order',{});</script>\
                                 </body></html>"
                                    .into(),
                            )
                        }),
                    );
                    let opts = evocrawl::crawl::CrawlOptions {
                        crawl_timeout: Some(Duration::from_secs(1)),
                        request_timeout: Duration::from_secs(10),
                        ..base_opts()
                    };
                    evocrawl::crawl::crawl(&format!("{}/", srv.base_url()), opts)
                        .await
                        .expect("crawl completes")
                });
                assert!(
                    report
                        .discovered_endpoints
                        .iter()
                        .any(|e| e.url.ends_with("/api/order") && e.method == "POST"),
                    "{:?}",
                    report.discovered_endpoints
                );
            }
            // robustness4-1: ordinary pages give the same result whether or not the deadline has
            // passed when they are analyzed. 30 generated pages (fixed seed) of 1 to 4 scripts of 10
            // to 12,000 tokens, with request calls, URL strings and one route table.
            "grace_equal" => {
                let mut x = 20_261_219u64;
                let mut next = move |n: u64| {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    x % n
                };
                let pages: Vec<Vec<String>> = (0..30)
                    .map(|p| {
                        (0..1 + next(4))
                            .map(|i| {
                                let filler = 1 + next(1500) as usize * next(2) as usize;
                                format!(
                                    "axios.post('/api/p{p}s{i}',{{}});fetch('/api/g{p}s{i}');\
                                     var routes=[{{path:'/r{p}s{i}',component:A}}];{}",
                                    "var a=1;".repeat(filler)
                                )
                            })
                            .collect()
                    })
                    .collect();
                let analyze = |deadline: Option<Instant>| {
                    // An hour of grace: the default 500 ms per page is real time and ran out on a
                    // busy machine, which changes the result for a reason this test does not test.
                    let _d = set_crawl_deadline_with_grace(deadline, LONG_GRACE, LONG_GRACE);
                    pages
                        .iter()
                        .map(|scripts| {
                            let out = Ladder::new(LadderConfig::default())
                                .run(&page_of(scripts.clone()))
                                .discovered;
                            out.endpoints
                                .iter()
                                .map(|e| format!("{} {} {}", e.method, e.url, e.source))
                                .collect::<Vec<_>>()
                        })
                        .collect::<Vec<_>>()
                };
                let before = analyze(None);
                let after = analyze(Some(Instant::now()));
                assert_eq!(before, after, "a page analyzed after the deadline differs");
                assert!(before.iter().all(|e| e.len() >= 3));
            }
            // robustness4-2: pages that wait for a large-stack permit while the deadline passes
            // parse nothing after the wait. 24 hostile scripts of about 2,000 tokens start at once;
            // 8 permits exist, the deadline is 30 ms away.
            "big_gate" => {
                let _deadline =
                    set_crawl_deadline(Some(Instant::now() + Duration::from_millis(30)));
                let levels = 650;
                let hostile = reparse_bomb(levels, false);
                let threads: Vec<_> = (0..24)
                    .map(|_| {
                        let page = page_of([hostile.clone()]);
                        std::thread::Builder::new()
                            .stack_size(2 * 1024 * 1024)
                            .spawn(move || {
                                Ladder::new(LadderConfig::default()).run(&page);
                            })
                            .unwrap()
                    })
                    .collect();
                for t in threads {
                    t.join().unwrap();
                }
                let parsed = big_parse_count();
                println!("PROGRESS big_gate parsed={parsed}");
                assert!(parsed <= 8, "{parsed} of 24 pages parsed after waiting");
            }
            // robustness4-2: a page is not charged for waiting on other pages. 8 hostile pages hold
            // all large-stack permits (each far longer than the 700 ms document budget); a ninth
            // page waits, then parses a script of 800 tokens and a small one. Its second script
            // must still be parsed.
            "wait_not_charged" => {
                let levels = (MAX_TOKENS - 100) / 3;
                let hostile = reparse_bomb(levels, false);
                let holders: Vec<_> = (0..8)
                    .map(|_| {
                        let page = page_of([hostile.clone()]);
                        std::thread::Builder::new()
                            .stack_size(2 * 1024 * 1024)
                            .spawn(move || {
                                Ladder::new(LadderConfig::default()).run(&page);
                            })
                            .unwrap()
                    })
                    .collect();
                while big_parse_count() < 8 {
                    std::thread::sleep(Duration::from_millis(1));
                }
                let mid = format!("axios.post('/api/mid',{{}});{}", "var a=1;".repeat(160));
                let acc = Ladder::new(LadderConfig::default())
                    .run(&page_of([mid, "axios.post('/api/second',{});".to_string()]))
                    .discovered;
                for t in holders {
                    t.join().unwrap();
                }
                assert!(
                    full_post_of(&acc, "/api/second"),
                    "the wait for a permit was charged to the page"
                );
            }
            // robustness4-5: 50 scripts that cannot be parsed (children off) give one warning for
            // the page, with their number.
            "warn_once" => {
                let log = LogBuf::install();
                let acc = Ladder::new(LadderConfig::default())
                    .run(&page_of((0..50).map(|i| large_ordinary(&format!("w{i}")))))
                    .discovered;
                assert!(degraded_get_of(&acc, "/api/w49"));
                let text = log.text();
                let warns: Vec<&str> = text.lines().filter(|l| l.contains("WARN")).collect();
                assert_eq!(warns.len(), 1, "{text}");
                assert!(warns[0].contains("50"), "{}", warns[0]);
            }
            // A crawl whose deadline is one second away, a page of larger scripts, and children
            // that sleep for a minute: the crawl must end near its deadline, not after the
            // children's own limit. Fails when `crawl()` does not pass its deadline on.
            "crawl_deadline" => {
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .build()
                    .unwrap();
                let took = rt.block_on(async {
                    let srv = common::FixtureServer::new().await;
                    let scripts: String = (0..8)
                        .map(|i| format!("<script>{}</script>", large_ordinary(&format!("o{i}"))))
                        .collect();
                    let page = format!("<html><body>{scripts}</body></html>");
                    srv.register(
                        "/",
                        std::sync::Arc::new(move |_| (200, "text/html".into(), page.clone())),
                    );
                    let opts = evocrawl::crawl::CrawlOptions {
                        crawl_timeout: Some(Duration::from_secs(1)),
                        ..base_opts()
                    };
                    let t = Instant::now();
                    evocrawl::crawl::crawl(&format!("{}/", srv.base_url()), opts)
                        .await
                        .expect("crawl completes");
                    t.elapsed()
                });
                assert!(took < Duration::from_secs(30), "the crawl took {took:?}");
            }
            // The chains that used to be parsed in this process, now in a child, with the same
            // assertions: a 4,000-part `+` chain and a 2,000-part else-if chain.
            "chains_small" => {
                let plus = vec!["'x'"; 4000].join("+");
                let else_if = "else if(a)b();".repeat(2000);
                for (name, body) in [
                    (
                        "plus",
                        format!("{BEFORE}var s={plus};fetch('/api/after-chain');"),
                    ),
                    (
                        "else_if",
                        format!("{BEFORE}if(c)d();{else_if}fetch('/api/end');"),
                    ),
                ] {
                    let acc = run(body);
                    assert!(
                        full_post(&acc),
                        "{name}: lost the method-precise AST result"
                    );
                    assert!(name != "plus" || has(&acc, "/api/after-chain"));
                }
                assert!(child_stats().0 >= 2, "the chains did not go to a child");
            }
            other => panic!("unknown case {other}"),
        }
        println!("DONE");
    });
}

// ---------------------------------------------------------------------------------------------
// Parent side
// ---------------------------------------------------------------------------------------------

/// Run one case in a child process of this test binary; panic naming the case on failure.
fn case(case: &str, mode: &str) {
    case_env(case, mode, &[]);
}

fn case_env(case: &str, mode: &str, env: &[(&str, &str)]) {
    if std::env::var(CASE).is_ok() {
        return; // never re-spawn from the child
    }
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    cmd.args(["--exact", "child_probe", "--nocapture", "--test-threads=1"])
        .env(CASE, case)
        .env(MODE, mode)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in env {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().unwrap();
    let start = Instant::now();
    let status = loop {
        if let Some(st) = child.try_wait().unwrap() {
            break st;
        }
        if start.elapsed() > Duration::from_secs(600) {
            child.kill().ok();
            child.wait().ok();
            panic!("case `{case}` ({mode}): timed out after 600s");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let (mut out, mut err) = (String::new(), String::new());
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut out)
        .unwrap();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut err)
        .unwrap();
    let last = out
        .lines()
        .rev()
        .find(|l| l.contains("PROGRESS"))
        .unwrap_or("(none)");
    let tail: String = err
        .lines()
        .filter(|l| !l.is_empty())
        .take(4)
        .collect::<Vec<_>>()
        .join(" | ");
    assert!(
        status.success() && out.contains("DONE"),
        "case `{case}` in mode `{mode}` failed ({status}); last: {last}; stderr: {tail}"
    );
}

const SIZES: &str = "10000,100000,1048576";
const ISO_SIZES: &str = "100000,1048576";

macro_rules! shape_tests {
    ($($name:ident),* $(,)?) => {$(
        #[test]
        fn $name() {
            let shape = stringify!($name).trim_end_matches('_');
            case(&format!("shape:{shape}:{SIZES}"), "lib");
        }
    )*};
}

shape_tests!(
    brace,
    paren,
    bracket,
    template,
    function,
    arrow,
    arrow_block,
    jsx,
    object,
    call_fn,
    bang,
    minus,
    typeof_,
    new,
    await_,
    if_,
    else_if,
    label,
    cond,
    assign,
    pow,
    plus,
    and,
    member,
    call_chain,
    index,
    tagged,
    comma,
);

macro_rules! iso_shape_tests {
    ($($name:ident = $shape:literal),* $(,)?) => {$(
        #[test]
        fn $name() {
            case(&format!("shape:{}:{ISO_SIZES}", $shape), "iso");
        }
    )*};
}

iso_shape_tests!(
    iso_brace = "brace",
    iso_paren = "paren",
    iso_bracket = "bracket",
    iso_template = "template",
    iso_function = "function",
    iso_arrow = "arrow",
    iso_arrow_block = "arrow_block",
    iso_jsx = "jsx",
    iso_object = "object",
    iso_call_fn = "call_fn",
    iso_bang = "bang",
    iso_minus = "minus",
    iso_typeof = "typeof",
    iso_new = "new",
    iso_await = "await",
    iso_if = "if",
    iso_else_if = "else_if",
    iso_label = "label",
    iso_cond = "cond",
    iso_assign = "assign",
    iso_pow = "pow",
    iso_plus = "plus",
    iso_and = "and",
    iso_member = "member",
    iso_call_chain = "call_chain",
    iso_index = "index",
    iso_tagged = "tagged",
    iso_comma = "comma",
);

#[test]
fn ten_mib_brace() {
    case("shape:brace:10485760", "lib");
}

#[test]
fn ten_mib_prefix_chain() {
    case("shape:bang:10485760", "lib");
}

#[test]
fn iso_ten_mib_brace() {
    case("shape:brace:10485760", "iso");
}

#[test]
fn iso_ten_mib_prefix_chain() {
    case("shape:bang:10485760", "iso");
}

/// Every probe, small (parsed in this process: the token count proves it safe) and large (a child,
/// or the degraded scan without children).
#[test]
fn probes_in_process_and_degraded() {
    for name in PROBES {
        for scale in [2_000, 10_000, 100_000] {
            case(&format!("probe:{name}:{scale}"), "lib");
        }
    }
}

#[test]
fn probes_in_process_and_child() {
    for name in PROBES {
        for scale in [2_000, 10_000, 100_000] {
            case(&format!("probe:{name}:{scale}"), "iso");
        }
    }
}

#[test]
fn non_ascii_spaces_in_process_and_degraded() {
    for sp in SPACES {
        for scale in [2_000, 10_000, 100_000] {
            case(&format!("probe:space_{sp}:{scale}"), "lib");
        }
    }
}

#[test]
fn non_ascii_spaces_in_process_and_child() {
    for sp in SPACES {
        for scale in [2_000, 10_000, 100_000] {
            case(&format!("probe:space_{sp}:{scale}"), "iso");
        }
    }
}

// ---------------------------------------------------------------------------------------------
// The child
// ---------------------------------------------------------------------------------------------

#[test]
fn ordinary_script_above_the_limit_keeps_its_result_through_a_child() {
    case("large", "iso");
    case("large", "lib");
}

#[test]
fn long_chains_keep_their_analysis_through_a_child() {
    case("chains", "iso");
}

fn stub(name: &str, body: &str) -> String {
    use std::os::unix::fs::PermissionsExt;
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    let path = dir.join(format!("jsdepth-stub-{name}-{}.sh", std::process::id()));
    std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path.to_string_lossy().into_owned()
}

#[test]
fn a_child_that_crashes_hangs_or_prints_garbage_leads_to_the_degraded_scan() {
    for (name, body) in [
        ("exit", "exit 3"),
        ("segv", "kill -SEGV $$"),
        // Never reads its input: the parent's write must not block, and the stub must be killed.
        ("hang", "exec sleep 1000"),
        ("garbage", "cat >/dev/null; printf 'not json at all'"),
        ("wrong_shape", "cat >/dev/null; printf '{\"x\":1}'"),
        ("empty", "cat >/dev/null"),
        ("noisy", "cat >/dev/null; yes garbage | head -c 70000000"),
    ] {
        let path = stub(name, body);
        case(&format!("badchild:{name}"), &format!("stub:{path}"));
        std::fs::remove_file(&path).ok();
    }
}

/// The worst shape still parsed in this process costs little memory and time, so no number of
/// scripts below the token limit can end the crawl.
#[test]
fn the_worst_script_at_the_in_process_limit_is_cheap() {
    case("worst", "lib");
}

#[test]
fn one_document_cannot_keep_children_busy_beyond_one_child_time_limit() {
    let path = stub("budget", "cat >/dev/null & exec sleep 1000");
    case("budget", &format!("stub:{path}"));
    std::fs::remove_file(&path).ok();
}

#[test]
fn the_crawl_deadline_ends_the_waiting_for_children() {
    let path = stub("deadline", "cat >/dev/null & exec sleep 1000");
    case("deadline", &format!("slow:{path}"));
    std::fs::remove_file(&path).ok();
}

/// Once the crawl deadline has passed and its grace time is spent (none here), no script is parsed:
/// each takes the regex sweep.
#[test]
fn no_script_is_parsed_after_the_crawl_deadline() {
    case("spent", "lib");
}

/// A page of many hostile scripts below the in-process limit ends with the crawl deadline.
#[test]
fn many_hostile_in_process_scripts_end_with_the_crawl_deadline() {
    case("hostile_many", "lib");
}

/// In-process parse time counts against the document budget.
#[test]
fn in_process_parse_time_counts_against_the_document_budget() {
    case("docbudget", "tiny");
}

/// `crawl()` passes its deadline on to the script analysis (the line in `crawl.rs` that does it).
#[test]
fn the_crawl_passes_its_deadline_to_script_analysis() {
    let path = stub("crawl_deadline", "cat >/dev/null & exec sleep 1000");
    case("crawl_deadline", &format!("slow:{path}"));
    std::fs::remove_file(&path).ok();
}

/// robustness4-1: scripts of a page that is still in flight at the crawl deadline keep their full
/// analysis (a short grace time for each page, bounded over all pages together).
#[test]
fn a_page_in_flight_at_the_crawl_deadline_keeps_the_full_analysis_of_ordinary_scripts() {
    case("grace", "iso");
}

/// robustness4-1, end to end: a page that answers after the crawl deadline still yields its POST.
#[test]
fn a_page_that_answers_after_the_crawl_deadline_still_yields_its_method() {
    case("late_page", "lib");
}

/// robustness4-1: the result of ordinary pages does not depend on the deadline having passed.
#[test]
fn ordinary_pages_analyzed_after_the_deadline_equal_those_before_it() {
    case("grace_equal", "iso");
}

/// robustness4-1: the grace time of one document is bounded.
#[test]
fn the_grace_time_of_one_document_is_bounded() {
    case("grace_document", "lib");
}

/// robustness4-1: the grace time of all documents together is bounded.
#[test]
fn the_grace_time_of_all_documents_together_is_bounded() {
    case("grace_total", "lib");
}

/// robustness4-1: after the deadline a child is stopped when the grace time of the page is spent.
#[test]
fn after_the_deadline_children_run_only_within_the_grace_time() {
    let path = stub("grace_children", "cat >/dev/null & exec sleep 1000");
    case("grace_children", &format!("slow:{path}"));
    std::fs::remove_file(&path).ok();
}

/// robustness4-1: hostile scripts of a page do not use the grace time of its ordinary script.
#[test]
fn hostile_scripts_after_the_deadline_leave_the_grace_time_to_ordinary_ones() {
    case("hostile_grace", "lib");
}

/// robustness4-2: the deadline is checked again after the wait for a large-stack permit.
#[test]
fn pages_that_waited_for_a_permit_past_the_deadline_parse_nothing() {
    case("big_gate", "lib");
}

/// robustness4-2: a page is not charged for the wait.
#[test]
fn waiting_for_a_permit_is_not_charged_to_the_document_budget() {
    case("wait_not_charged", "doc700");
}

/// robustness4-5: one warning for a page, with the number of scripts it skipped.
#[test]
fn a_page_of_skipped_scripts_logs_one_warning() {
    case("warn_once", "lib");
}

/// A child that is started with the exact marker and a limit string, script on stdin.
fn real_child(limits: &str) -> std::process::Child {
    Command::new(EVOCRAWL)
        .arg(CHILD_MARKER)
        .env_clear()
        .env(CHILD_MARKER, CHILD_MARKER)
        .env(CHILD_LIMITS_VAR, limits)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap()
}

/// Feeds `script` to `child` on a thread (a child that dies early must not block the test).
fn feed(child: &mut std::process::Child, script: String) {
    let mut stdin = child.stdin.take().unwrap();
    std::thread::spawn(move || {
        let _ = stdin.write_all(script.as_bytes());
    });
}

#[test]
fn a_child_over_its_memory_limit_ends_by_itself() {
    if std::env::var(CASE).is_ok() {
        return;
    }
    // 12,000 levels need about 9 GB; the limit is 100 MB, the time limit (30 s at most) far away:
    // a child without the memory check ends at 30 s with the same exit code, so give up at 20 s.
    let mut child = real_child(&format!("120000:{}", 100 << 20));
    feed(&mut child, reparse_bomb(12_000, false));
    let start = Instant::now();
    let status = loop {
        if let Some(st) = child.try_wait().unwrap() {
            break st;
        }
        if start.elapsed() > Duration::from_secs(20) {
            child.kill().ok();
            child.wait().ok();
            panic!("the child kept running past 20 s over its memory limit");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(status.code(), Some(CHILD_LIMIT_EXIT), "{status}");
}

#[test]
fn a_child_whose_parent_is_gone_ends_by_itself() {
    if std::env::var(CASE).is_ok() {
        return;
    }
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    let script = dir.join(format!("jsdepth-orphan-{}.js", std::process::id()));
    std::fs::write(&script, reparse_bomb(12_000, false)).unwrap();
    // The shell starts the child in the background and ends at once: the child has no parent
    // left. The memory limit is out of reach, so only the one-second time limit can stop it.
    let out = Command::new("sh")
        .arg("-c")
        .arg(format!(
            "env -i {CHILD_MARKER}={CHILD_MARKER} {CHILD_LIMITS_VAR}=1000:{} '{EVOCRAWL}' {CHILD_MARKER} \
             <'{}' >/dev/null 2>&1 & echo $!",
            1usize << 40,
            script.display()
        ))
        .output()
        .unwrap();
    let pid: u32 = String::from_utf8_lossy(&out.stdout).trim().parse().unwrap();
    let alive = |pid: u32| {
        std::fs::read_to_string(format!("/proc/{pid}/stat"))
            .ok()
            .and_then(|s| {
                s.rsplit_once(')')
                    .map(|(_, r)| r.trim_start().starts_with(|c| c != 'Z'))
            })
            .unwrap_or(false)
    };
    assert!(alive(pid), "the child was not running");
    let start = Instant::now();
    while alive(pid) && start.elapsed() < Duration::from_secs(60) {
        std::thread::sleep(Duration::from_millis(50));
    }
    let still = alive(pid);
    if still {
        Command::new("kill")
            .arg("-9")
            .arg(pid.to_string())
            .status()
            .ok();
    }
    std::fs::remove_file(&script).ok();
    assert!(!still, "the orphaned child ran past its 1 s time limit");
}

/// The child does not start a worker thread for each core: its parent asks for one.
#[test]
fn a_child_gets_one_runtime_worker() {
    let seen = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("jsdepth-env-{}", std::process::id()));
    let path = stub(
        "env",
        &format!(
            "echo \"${{TOKIO_WORKER_THREADS-unset}}\" >'{}'; cat >/dev/null; exit 3",
            seen.display()
        ),
    );
    case("badchild:env", &format!("stub:{path}"));
    let value = std::fs::read_to_string(&seen).unwrap();
    std::fs::remove_file(&path).ok();
    std::fs::remove_file(&seen).ok();
    assert_eq!(value.trim(), "1");
}

#[test]
fn the_marker_in_the_environment_never_starts_a_child() {
    case_env("marker", "marker", &[(CHILD_MARKER, CHILD_MARKER)]);
    case_env("marker", "marker", &[(CHILD_MARKER, "anything")]);
}

#[test]
fn fifty_large_scripts_on_one_page_stay_within_the_child_limit() {
    case("fifty", "iso");
}

/// The real child: marker as variable and argument, a large script on stdin. It answers with JSON
/// and starts no process of its own (looked for in /proc while it runs).
#[test]
fn the_child_answers_and_starts_no_grandchild() {
    if std::env::var(CASE).is_ok() {
        return;
    }
    let script = format!(
        "{}x=({}1{});",
        large_ordinary("orders"),
        "(".repeat(5000),
        ")".repeat(5000)
    );
    let mut child = Command::new(EVOCRAWL)
        .arg(CHILD_MARKER)
        .env_clear()
        .env(CHILD_MARKER, CHILD_MARKER)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let pid = child.id();
    let mut stdin = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || {
        let _ = stdin.write_all(script.as_bytes());
    });
    let mut stdout = child.stdout.take().unwrap();
    let reader = std::thread::spawn(move || {
        let mut s = Vec::new();
        stdout.read_to_end(&mut s).ok();
        s
    });
    let mut grandchildren = 0;
    let status = loop {
        grandchildren += children_of(pid);
        if let Some(st) = child.try_wait().unwrap() {
            break st;
        }
        std::thread::sleep(Duration::from_millis(2));
    };
    writer.join().unwrap();
    let out = reader.join().unwrap();
    assert_eq!(grandchildren, 0, "the child started a process");
    // Deeply nested, yet well within the child's stack: the child answers with the parse.
    assert!(status.success(), "{status}");
    let v: serde_json::Value = serde_json::from_slice(&out).expect("one JSON document");
    assert!(v["hits"].as_array().is_some_and(|h| !h.is_empty()), "{v}");
}

/// Processes whose parent is `pid`, read from /proc.
fn children_of(pid: u32) -> usize {
    let Ok(dir) = std::fs::read_dir("/proc") else {
        return 0;
    };
    dir.filter_map(Result::ok)
        .filter_map(|e| std::fs::read_to_string(e.path().join("stat")).ok())
        .filter(|stat| {
            // `pid (comm) state ppid ...`: comm may hold spaces and parentheses.
            stat.rsplit_once(')')
                .and_then(|(_, rest)| rest.split_whitespace().nth(1))
                .is_some_and(|ppid| ppid == pid.to_string())
        })
        .count()
}

/// The marker alone does not turn a process into a child: it needs the exact argument as well, and
/// anything else starts the program normally (here `--help`, which must not read stdin).
#[test]
fn the_marker_without_the_argument_does_not_make_a_child() {
    if std::env::var(CASE).is_ok() {
        return;
    }
    for (var, arg) in [(CHILD_MARKER, "--help"), (CHILD_MARKER, "other")] {
        let out = Command::new(EVOCRAWL)
            .arg(arg)
            .env_clear()
            .env(CHILD_MARKER, var)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout).to_string()
            + &String::from_utf8_lossy(&out.stderr);
        assert!(
            text.contains("Usage") || text.contains("usage") || text.contains("error"),
            "{text}"
        );
        assert!(!text.contains("\"hits\""), "answered as a child: {text}");
    }
}

// ---------------------------------------------------------------------------------------------
// In-process behaviour of ordinary input (library callers, children off)
// ---------------------------------------------------------------------------------------------

#[test]
fn moderate_nesting_keeps_full_analysis() {
    if std::env::var(CASE).is_ok() {
        return;
    }
    let src = format!(
        "{BEFORE}{}fetch('/api/deep');{}",
        "{".repeat(200),
        "}".repeat(200)
    );
    let acc = on_small_stack(move || run(src));
    assert!(
        full_post(&acc),
        "nesting of 200 lost the method-precise AST result"
    );
    assert!(
        acc.endpoints
            .iter()
            .any(|e| e.url.ends_with("/api/deep") && e.source == "jstier2:fetch")
    );
}

#[test]
fn eight_hundred_part_plus_chain_keeps_full_analysis_in_process() {
    if std::env::var(CASE).is_ok() {
        return;
    }
    let chain = vec!["'x'"; 800].join("+");
    let src = format!("{BEFORE}var s={chain};fetch('/api/after-chain');");
    let acc = on_small_stack(move || run(src));
    assert!(
        full_post(&acc),
        "an 800-part + chain lost the method-precise AST result"
    );
    assert!(has(&acc, "/api/after-chain"));
}

#[test]
fn three_hundred_part_else_if_chain_keeps_full_analysis_in_process() {
    if std::env::var(CASE).is_ok() {
        return;
    }
    let chain = "else if(a)b();".repeat(300);
    let src = format!("{BEFORE}if(c)d();{chain}fetch('/api/end');");
    let acc = on_small_stack(move || run(src));
    assert!(
        full_post(&acc),
        "a 300-part else-if chain lost the AST result"
    );
}

/// Above the in-process limit (4,000 tokens) these chains keep their analysis through a child.
#[test]
fn the_four_thousand_part_chain_and_two_thousand_else_ifs_keep_full_analysis_through_a_child() {
    case("chains_small", "iso");
}

#[test]
fn hostile_script_does_not_degrade_its_neighbour() {
    if std::env::var(CASE).is_ok() {
        return;
    }
    // Two inline scripts in one page: a hostile one and an ordinary one.
    let hostile_script = format!(
        "fetch('/api/hostile');{}{}",
        "{".repeat(200_000),
        "}".repeat(200_000)
    );
    let html = format!(
        "<html><body><script>{hostile_script}</script><script>axios.post('/api/orders',{{}});</script></body></html>"
    );
    let resp = ResponseCtx {
        url: Url::parse("http://ex.com/").unwrap(),
        status: 200,
        content_type: "text/html".into(),
        body: html,
    };
    let acc = on_small_stack(move || Ladder::new(LadderConfig::default()).run(&resp).discovered);
    assert!(has(&acc, "/api/hostile"));
    assert!(
        full_post(&acc),
        "the ordinary neighbour lost its method-precise result"
    );
}

// ---------------------------------------------------------------------------------------------
// End to end: the crawl completes and later pages are still fetched
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn crawl_survives_hostile_page_and_fetches_later_pages() {
    if std::env::var(CASE).is_ok() {
        return;
    }
    use common::FixtureServer;
    use evocrawl::crawl::crawl;
    use std::sync::Arc;

    disable_child_isolation();
    let srv = FixtureServer::new().await;
    let hostile = format!("var ok=1;{}{}", "{".repeat(200_000), "}".repeat(200_000));
    let index =
        format!("<html><body><a href='/after'>after</a><script>{hostile}</script></body></html>");
    srv.register(
        "/",
        Arc::new(move |_| (200, "text/html".into(), index.clone())),
    );
    srv.register(
        "/after",
        Arc::new(|_| {
            (
                200,
                "text/html".into(),
                "<html><body>later page</body></html>".into(),
            )
        }),
    );
    let report = crawl(&format!("{}/", srv.base_url()), base_opts())
        .await
        .expect("crawl completes");
    assert!(
        report
            .fetched
            .iter()
            .any(|p| p.url.ends_with("/after") && p.status == 200),
        "later page not fetched: {:?}",
        report.fetched.iter().map(|p| &p.url).collect::<Vec<_>>()
    );
}

fn base_opts() -> evocrawl::crawl::CrawlOptions {
    use evocrawl::crawl::CrawlOptions;
    CrawlOptions {
        concurrency: 4,
        max_depth: 10,
        max_pages: 10,
        crawl_timeout: None,
        request_timeout: Duration::from_secs(10),
        max_redirects: 10,
        scope_hosts: Vec::new(),
        includes: Vec::new(),
        excludes: Vec::new(),
        rate_per_sec: 0,
        respect_robots: false,
        destructive_filter: true,
        destructive_blocklist: evocrawl::destructive::default_blocklist(),
        user_agent: "evocrawl-test/0.1".to_string(),
        auth: evocrawl::auth::Auth::None,
        cookies_txt: None,
        cookies_json: None,
        headers_file: None,
        relogin_max_attempts: 3,
        relogin_backoff: Duration::from_millis(1),
        relogin_markers: Vec::new(),
        ladder: LadderConfig::default(),
        evo: None,
        deployment_id: None,
    }
}

// ---------------------------------------------------------------------------------------------
// Closing check, by hand: real scripts, with and without the deadline having passed.
// `JSDEPTH_FILES=a.js:b.js cargo test --release --test jsanalyze_depth -- --ignored --nocapture closing_real`
// ---------------------------------------------------------------------------------------------

#[test]
#[ignore = "closing check: run by hand in a release build, with JSDEPTH_FILES"]
fn closing_real_scripts_after_the_deadline() {
    if std::env::var(CASE).is_ok() {
        return;
    }
    let files = std::env::var("JSDEPTH_FILES").expect("JSDEPTH_FILES=a.js:b.js");
    on_small_stack(move || {
        configure("iso");
        for file in files.split(':') {
            let body = std::fs::read_to_string(file).unwrap();
            let run_with = |deadline: Option<Instant>| {
                let _d = set_crawl_deadline(deadline);
                let (spawned, t) = (child_stats().0, Instant::now());
                let acc = run(body.clone());
                let took = t.elapsed();
                let found: Vec<String> = acc
                    .endpoints
                    .iter()
                    .map(|e| format!("{} {} {}", e.method, e.url, e.source))
                    .collect();
                (found, took, child_stats().0 - spawned)
            };
            let (before, t0, c0) = run_with(None);
            let (after, t1, c1) = run_with(Some(Instant::now()));
            println!(
                "{file}: {} bytes, {} words; no deadline {t0:?} ({c0} children, {} endpoints); \
                 deadline passed {t1:?} ({c1} children, {} endpoints), equal: {}",
                body.len(),
                body.split_whitespace().count(),
                before.len(),
                after.len(),
                before == after
            );
        }
    });
}

#[test]
#[ignore = "closing check: run by hand in a release build"]
fn closing_worst_script_parsed_in_the_grace_time() {
    if std::env::var(CASE).is_ok() {
        return;
    }
    on_small_stack(|| {
        configure("iso");
        // The worst known shapes at the largest size that is still parsed in this process after
        // the deadline (768 tokens).
        for (name, body) in [
            ("(a=", format!("x={};", "(a=".repeat(255))),
            ("({[", format!("x={};", "({[".repeat(254))),
        ] {
            let _d = set_crawl_deadline(Some(Instant::now()));
            let t = Instant::now();
            run(body);
            println!(
                "{name} 768 tokens after the deadline: {:?}, peak {} MB",
                t.elapsed(),
                peak_rss() >> 20
            );
        }
    });
}
