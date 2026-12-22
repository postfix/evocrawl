//! Tier 2 — static JavaScript analysis (RENDER-02).
//!
//! Parses inline `<script>` bodies and linked/bundled `.js` **without executing them** and walks the
//! oxc AST to harvest the client-side attack surface:
//!
//! - `fetch(...)`, `axios.get/post/...(...)`, `XMLHttpRequest.open(method, url)` call URLs (with the
//!   HTTP method where the call implies one),
//! - URL string literals and template literals (`` `/api/users/${id}` `` → `/api/users/{id}`),
//! - client route tables (heuristic signal to escalate to the Tier-3 handlers).
//!
//! Concrete GET URLs feed the crawl frontier; every discovery is recorded on the attack surface via
//! [`crate::ladder::record_discovered`]. For minified / truncated / otherwise unparseable chunks the
//! oxc parse is skipped or supplemented by a **regex fallback** URL scan, so a broken bundle still
//! yields endpoints instead of being dropped.
//!
//! Parsing is CPU-bound + synchronous; the ladder (and thus this tier) runs inside the crawl
//! engine's `spawn_blocking`.
//!
//! **Hostile nesting.** The parser and the AST walk recurse once per nesting level, and a stack
//! overflow aborts the process. A script of at most [`MAX_TOKENS`] tokens cannot nest deeper than
//! its token count, so it is parsed in-process on a stack sized for that count. A larger script is
//! parsed in a child process of the same executable (turned on by `main` through [`init_process`]);
//! if the child overflows, fails or times out, the script takes the regex sweep. A library caller
//! that did not turn children on gets the regex sweep for larger scripts.
//!
//! **Hostile cost.** Nesting also costs time and memory, quadratic for some shapes (`(a=(a=…`: the
//! parser tries each level as arrow parameters, fails, and parses the inside again). So
//! [`MAX_TOKENS`] is small enough that the worst known shape at the limit is cheap, and a child
//! limits itself: a watchdog thread ends it at its time limit or when its resident memory passes
//! [`CHILD_MEMORY`], even when its parent is gone. The crawl deadline and a per-document time
//! budget bound the parsing of a page full of hostile scripts, in this process and in children: once
//! either is spent, the remaining scripts of the page take the regex sweep (a parse that has
//! begun is not stopped: at the deadline one per worker may be running, each of at most
//! [`MAX_TOKENS`] tokens).
//!
//! **Waiting for a child.** Only [`MAX_CHILDREN`] children run at once. A document waits for a free
//! one for up to half of the time left to the crawl deadline ([`child_wait`]); after that it takes
//! a child only if one is free at once, and its other scripts take the regex sweep (one warning
//! per page). Without this bound a page of hundreds of hostile scripts holds its worker for
//! minutes, and the ordinary pages behind it in the queue are not fetched before the crawl
//! deadline.
//!
//! **Grace after the crawl deadline.** A page still in flight when the crawl deadline passes keeps
//! the full analysis of its ordinary scripts: for [`GRACE_DOCUMENT`] per page, and [`GRACE_TOTAL`]
//! over all pages together, scripts of at most [`GRACE_TOKENS`] tokens parse in this process and
//! larger ones in a child. Only a parse that begins after the deadline uses up grace. A script
//! that still waits for a permit after the deadline is not parsed (the wait is not charged to its
//! page). What can still be lost: the scripts of a page whose grace or the shared grace is spent,
//! and, without child processes (library use), scripts above [`GRACE_TOKENS`]; they take the
//! regex sweep, and one warning per page reports how many.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::LazyLock;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

#[cfg(feature = "proto-ws")]
use crate::surface::WsEndpoint;
use oxc_allocator::Allocator;
#[cfg(feature = "proto-ws")]
use oxc_ast::ast::NewExpression;
use oxc_ast::ast::{Argument, CallExpression, Expression, StringLiteral, TemplateLiteral};
use oxc_ast_visit::{Visit, walk};
use oxc_parser::Parser;
use oxc_span::SourceType;
use regex::Regex;
use url::Url;

use crate::ladder::{
    Discovered, ResponseCtx, Signals, Tier, TierId, looks_like_url, record_discovered,
};

/// Tier 2 — static JS analysis via oxc (no execution).
pub struct StaticJsTier;

impl Tier for StaticJsTier {
    fn id(&self) -> TierId {
        TierId::StaticJs
    }

    fn analyze(&self, resp: &ResponseCtx, acc: &mut Discovered) -> Signals {
        let mut route_tables = false;
        let mut used = Used::default();
        let scripts;
        if resp.is_javascript() {
            // The whole response body is a JS bundle/module.
            scripts = 1;
            route_tables |= analyze_source(&resp.body, &resp.url, acc, &mut used);
        } else {
            // HTML page: consume the inline scripts Tier 1 stashed.
            let chunks = std::mem::take(&mut acc.scripts);
            scripts = chunks.len();
            for chunk in &chunks {
                route_tables |= analyze_source(&chunk.source, &resp.url, acc, &mut used);
            }
        }
        // The regex sweep is silent otherwise: say that some scripts lost their full analysis, once
        // for the page (a page can have hundreds of thousands of scripts). Never the script text,
        // and the page without its query (it may carry a credential).
        if let Some((reason, tokens)) = &used.first_skip {
            tracing::warn!(
                page = %crate::extract::page_for_log(&resp.url),
                skipped_scripts = used.skipped,
                scripts,
                first_reason = %reason,
                first_script_tokens = tokens,
                "scripts analyzed by the regex sweep only"
            );
        }
        Signals {
            // A route table found here justifies escalating to the Tier-3 handlers.
            route_manifest: route_tables,
            unresolved_routes: route_tables,
            ..Signals::default()
        }
    }
}

/// Analyze one JS source string against `base`, recording discoveries. Returns whether it looks like
/// it contains a client route table (escalation signal).
fn analyze_source(src: &str, base: &Url, acc: &mut Discovered, used: &mut Used) -> bool {
    // The parser and the AST walk recurse once per nesting level, and a stack overflow cannot be
    // caught: it aborts the process and every crawl result with it. Nothing here guesses how deep
    // a script nests. The token count is an upper bound on that depth for any input, so a script
    // within `MAX_TOKENS` is parsed in this process on a stack sized for the count. A larger one is
    // parsed in a child process (see `parse_in_child`), where an overflow costs only the child.
    // `used` is what this document has used so far. The one place that decides whether a script may
    // still be parsed is `time_left`: once the document budget is spent, or the crawl deadline and
    // its grace time have passed, a script is not parsed at all (a page of many hostile scripts
    // would otherwise outlast the crawl). After the deadline only what costs little is parsed: a
    // script of at most `GRACE_TOKENS` tokens in this process, a larger one in a child, which can be
    // stopped.
    let tokens = token_count(src);
    let mut skipped = None;
    let mut parsed = None;
    if time_left(used).is_zero() {
        skipped = Some(ChildFailure::NoTimeLeft);
    } else {
        let here = tokens <= MAX_TOKENS && (!past_deadline() || tokens <= GRACE_TOKENS);
        let mut in_child = !here;
        if here {
            match parse_on_sized_stack(src, tokens, used) {
                Stack::Parsed(p) => parsed = p,
                // The wait for a permit ended after the deadline: a child, as for a late script.
                Stack::TooLate => in_child = true,
                Stack::NoTimeLeft => skipped = Some(ChildFailure::NoTimeLeft),
            }
        }
        if in_child {
            match parse_in_child(src, used) {
                Ok(p) => parsed = Some(p),
                Err(why) => skipped = Some(why),
            }
        }
    }
    if let Some(why) = &skipped {
        used.skip(why, tokens);
    }
    // No trustworthy parse of a script that was skipped or is larger than the in-process limit: the
    // plain regex sweep, never tree-sitter, which can need memory quadratic in the nesting of a
    // hostile script.
    let regex_only = parsed.is_none() && (tokens > MAX_TOKENS || skipped.is_some());
    let Some(parsed) = parsed else {
        degraded_scan(src, base, acc, regex_only);
        return has_route_table(src);
    };

    if parsed.panicked {
        // Unrecoverable parse → degrade instead of dropping the chunk: a URL sweep (regex) plus,
        // under `jstier2_ts`, an error-tolerant tree-sitter CST scan.
        degraded_scan(src, base, acc, false);
        return has_route_table(src);
    }

    for hit in &parsed.hits {
        record_discovered(
            acc,
            base,
            &hit.url,
            &hit.method,
            &format!("jstier2:{}", hit.kind),
        );
    }

    // WS endpoints (P37, WS-01) ride a dedicated `proto`-gated channel — `ws://`/`wss://` are not
    // http(s) links so they never reach `record_discovered`/the frontier.
    #[cfg(feature = "proto-ws")]
    for (url, discovery) in &parsed.ws_hits {
        acc.push_ws(WsEndpoint {
            url: url.clone(),
            discovery: discovery.clone(),
            subprotocol: String::new(),
            messages: Vec::new(),
        });
    }

    // A partial parse (diagnostics but no panic) may have skipped a broken region — supplement with
    // the regex sweep so we do not lose URLs from the unparsed part. Dedup collapses the overlap.
    if parsed.has_diagnostics {
        degraded_scan(src, base, acc, false);
    }

    has_route_table(src)
}

/// Largest token count parsed in this process.
#[doc(hidden)]
///
/// Cost of one script of this size, worst known shape, measured in a release build with the
/// process's own resident memory: `x=({[({[…` cut off, 175 MB and 0.8 to 1.0 s; `x=(a=(a=…` cut
/// off, 124 MB and 0.4 to 0.5 s. A parse in this process cannot be interrupted, so this bound limits
/// one script; the sum over a page is limited by the document budget and the crawl deadline (see
/// [`time_left`]).
pub const MAX_TOKENS: usize = 4_000;
/// Stack bytes for a script of no tokens: the parser and walk of ordinary, shallow code.
const STACK_BASE: usize = 2 * 1024 * 1024;
/// Stack bytes per token. Measured worst case over 41 recursive shapes (a `(` repeated): 3.3 KiB
/// unoptimized, 2.9 KiB optimized; this is about 2.5 times that.
const STACK_PER_TOKEN: usize = 8 * 1024;
/// Stacks up to this size may be taken by any number of workers at once.
const SMALL_STACK: usize = 8 * 1024 * 1024;
/// In-process stacks larger than `SMALL_STACK` that may exist at once.
const MAX_BIG_STACKS: usize = 8;
/// Stack of the parsing thread in a child process: the largest nesting that is still analyzed.
const CHILD_STACK: usize = 256 * 1024 * 1024;
/// Child processes that may run at once.
const MAX_CHILDREN: usize = 4;
/// How long a child may run before it is killed, and the total parse time of one document.
const CHILD_TIMEOUT: Duration = Duration::from_secs(30);
/// The least time that all the scripts of one document together may wait for a free child when a
/// crawl deadline is set; the document may wait for half of the time left to the deadline if that
/// is more (see [`child_wait`]).
const CHILD_WAIT_FLOOR: Duration = Duration::from_secs(3);
/// The part of the time left to the crawl deadline that one document may wait for a child. The
/// pages that run together in the hostile mix (8 pages of 330 scripts through 4 children) wait for
/// about 10 to 15 s when the machine is fast; with a quarter, a 30 s crawl lost those scripts that a
/// crawl without the bound kept, with a half it keeps them. A half still lets the workers reach the
/// rest of the queue of a crawl that is nearly over (a 15 s crawl waits 7.5 s).
const CHILD_WAIT_SHARE: u32 = 2;
/// Resident memory a child may hold before it ends itself.
#[doc(hidden)]
pub const CHILD_MEMORY: usize = 1 << 30;
/// Largest script sent to a child, and largest answer read from one.
const MAX_CHILD_IO: usize = 64 * 1024 * 1024;

/// Largest script that is still parsed in this process after the crawl deadline: one that needs no
/// large-stack permit. The cost grows with the square of the token count in the worst known shape,
/// so at this size one parse takes tens of milliseconds, and the page is cheap to bound.
const GRACE_TOKENS: usize = (SMALL_STACK - STACK_BASE) / STACK_PER_TOKEN;
/// Parse time that one document may still use after the crawl deadline, so that a page in flight
/// at the deadline keeps the full analysis of its ordinary scripts.
const GRACE_DOCUMENT: Duration = Duration::from_millis(500);
/// Parse time that all documents together may use after the crawl deadline: the bound of the
/// time that parses begun after it may add, whatever the concurrency. The children of every page
/// together spend it, and a child costs tens of milliseconds, so 2 s covered only 4 pages that use
/// their whole share of [`GRACE_DOCUMENT`] (measured at concurrency 64: up to 186 of 320 scripts
/// lost the full analysis); at 8 s it covers 16 pages, twice the default concurrency of 8.
const GRACE_TOTAL: Duration = Duration::from_secs(8);

/// An upper bound on the depth of any parse of `src`, and so on the recursion of the parser, the
/// AST walk and the drop of the tree. Every nesting level or chain link consumes at least one token,
/// and a token is an ASCII punctuation byte, a non-ASCII character, or lies in a run of ASCII
/// letters, digits, `_` and `$`. The count assumes nothing about strings, comments, regular
/// expressions, templates or JSX, so no input can make the parser see more than it. It is far above
/// the depth for ordinary code (about one level in ten tokens), which is why a script above
/// [`MAX_TOKENS`] is checked by a child process and not rejected.
fn token_count(src: &str) -> usize {
    let (mut n, mut in_word) = (0usize, false);
    for &c in src.as_bytes() {
        if c.is_ascii_alphanumeric() || c == b'_' || c == b'$' {
            n += usize::from(!in_word);
            in_word = true;
        } else {
            in_word = false;
            // Whitespace separates tokens; any other byte starts one (a UTF-8 continuation byte
            // does not start a character).
            n += usize::from(!c.is_ascii_whitespace() && (c & 0xC0) != 0x80);
        }
    }
    n
}

/// What the parse + walk of one script yields. Owned, so it can leave the parsing thread (or the
/// child process, as JSON).
#[derive(Serialize, Deserialize)]
struct Parsed {
    panicked: bool,
    has_diagnostics: bool,
    hits: Vec<Hit>,
    #[cfg(feature = "proto-ws")]
    ws_hits: Vec<(String, String)>,
}

/// Parse and walk `src` (the recursive part). Must only run on a stack sized for its token count.
fn parse_script(src: &str) -> Parsed {
    let allocator = Allocator::default();
    // Accept modules + JSX so ESM bundles and React route tables parse.
    let source_type = SourceType::mjs().with_jsx(true);
    let ret = Parser::new(&allocator, src, source_type).parse();
    let mut visitor = UrlVisitor::default();
    if !ret.panicked {
        visitor.visit_program(&ret.program);
    }
    Parsed {
        panicked: ret.panicked,
        has_diagnostics: !ret.diagnostics.is_empty(),
        hits: visitor.hits,
        #[cfg(feature = "proto-ws")]
        ws_hits: visitor.ws_hits,
    }
}

/// Run [`parse_script`] on a scoped thread with `stack` bytes of stack. `None` when the thread
/// cannot be started, or panics in a build that unwinds: the caller then degrades, it never panics
/// itself. The release profile sets `panic = "abort"`: there a panic in the parser ends the
/// process, and only a child keeps it away from the crawler (no input is known that panics).
fn parse_with_stack(src: &str, stack: usize) -> Option<Parsed> {
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .stack_size(stack)
            .spawn_scoped(scope, || parse_script(src))
            .ok()?
            .join()
            .ok()
    })
}

type SmallJob = (String, std::sync::mpsc::Sender<Option<Parsed>>);

thread_local! {
    /// The thread that parses the small scripts of the pages analysed on this thread: one thread
    /// for all of them, not one per script (a page of 40,000 tiny scripts took 24 s with a thread
    /// each). It ends when the analysing thread ends and drops the sender.
    static SMALL_PARSER: std::cell::RefCell<Option<std::sync::mpsc::Sender<SmallJob>>> =
        const { std::cell::RefCell::new(None) };
}

/// Parse a script that fits [`SMALL_STACK`] on the shared small thread of this thread. A panic in
/// the parser (in a build that unwinds) loses this script only: the thread goes on with the next.
/// `None` as [`parse_with_stack`]: the thread cannot be started, or the parse panicked.
fn parse_on_small_thread(src: &str) -> Option<Parsed> {
    SMALL_PARSER.with(|cell| {
        for _ in 0..2 {
            let mut slot = cell.borrow_mut();
            if slot.is_none() {
                let (tx, rx) = std::sync::mpsc::channel::<SmallJob>();
                SMALL_THREADS.fetch_add(1, Ordering::SeqCst);
                std::thread::Builder::new()
                    .stack_size(SMALL_STACK)
                    .spawn(move || {
                        for (src, back) in rx {
                            let parsed = std::panic::catch_unwind(|| parse_script(&src)).ok();
                            let _ = back.send(parsed);
                        }
                    })
                    .ok()?;
                *slot = Some(tx);
            }
            let (back, answer) = std::sync::mpsc::channel();
            let sent = slot
                .as_ref()
                .is_some_and(|tx| tx.send((src.to_owned(), back)).is_ok());
            if sent {
                // a closed channel means the thread died while parsing: that script is lost
                return answer.recv().ok().flatten();
            }
            *slot = None; // the thread is gone: start another
        }
        None
    })
}

/// A counting semaphore: at most `limit` permits at once, the rest wait.
struct Gate {
    taken: Mutex<usize>,
    freed: Condvar,
    limit: usize,
}

struct Permit<'a>(&'a Gate);

impl Gate {
    const fn new(limit: usize) -> Self {
        Self {
            taken: Mutex::new(0),
            freed: Condvar::new(),
            limit,
        }
    }

    fn enter(&self) -> Permit<'_> {
        let mut taken = self.taken.lock().unwrap_or_else(|e| e.into_inner());
        while *taken >= self.limit {
            taken = self.freed.wait(taken).unwrap_or_else(|e| e.into_inner());
        }
        *taken += 1;
        Permit(self)
    }

    /// As [`Gate::enter`], but gives up (`None`) when no permit is free within `wait` (`None`: no
    /// limit).
    fn enter_within(&self, wait: Option<Duration>) -> Option<Permit<'_>> {
        let Some(wait) = wait else {
            return Some(self.enter());
        };
        let end = Instant::now() + wait;
        let mut taken = self.taken.lock().unwrap_or_else(|e| e.into_inner());
        while *taken >= self.limit {
            let left = end.checked_duration_since(Instant::now())?;
            if left.is_zero() {
                return None;
            }
            taken = self
                .freed
                .wait_timeout(taken, left)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
        *taken += 1;
        Some(Permit(self))
    }
}

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        *self.0.taken.lock().unwrap_or_else(|e| e.into_inner()) -= 1;
        self.0.freed.notify_one();
    }
}

/// The outcome of [`parse_on_sized_stack`].
enum Stack {
    /// The parse ran (`None`: its thread could not be started or panicked).
    Parsed(Option<Parsed>),
    /// The wait for a large-stack permit ended after the crawl deadline, and the script is too large
    /// for the grace time in this process.
    TooLate,
    /// The wait used up the time that remained.
    NoTimeLeft,
}

/// Parse in this process on a stack of `STACK_BASE + tokens * STACK_PER_TOKEN` bytes.
///
/// Memory: a stack is address space the kernel commits only as it is touched, and it is released
/// when the thread ends. At most `MAX_BIG_STACKS` stacks above `SMALL_STACK` exist at once, so the
/// reserved address space of concurrent workers is bounded. Waiting for such a permit can outlast
/// the crawl deadline, so the time is decided again after it, and the wait is not charged to `used`.
fn parse_on_sized_stack(src: &str, tokens: usize, used: &mut Used) -> Stack {
    static BIG_STACKS: Gate = Gate::new(MAX_BIG_STACKS);
    let stack = STACK_BASE.saturating_add(tokens.saturating_mul(STACK_PER_TOKEN));
    let big = stack > SMALL_STACK;
    let _permit = big.then(|| BIG_STACKS.enter());
    if big {
        if time_left(used).is_zero() {
            return Stack::NoTimeLeft;
        }
        if past_deadline() && tokens > GRACE_TOKENS {
            return Stack::TooLate;
        }
        BIG_PARSES.fetch_add(1, Ordering::SeqCst);
    }
    let started = Instant::now();
    let parsed = if big {
        parse_with_stack(src, stack)
    } else {
        parse_on_small_thread(src)
    };
    used.charge(started);
    Stack::Parsed(parsed)
}

// ---------------------------------------------------------------------------------------------
// Child process
// ---------------------------------------------------------------------------------------------

/// The child's marker: it is both the environment variable's name and value, and the one argument.
/// A process acts as a child only when all three are exactly this, and a child never starts one.
#[doc(hidden)]
pub const CHILD_MARKER: &str = "EVOCRAWL_JSANALYZE_CHILD_V1";

struct Isolation {
    exe: PathBuf,
    timeout: Duration,
    memory: usize,
}

/// Where larger scripts are parsed. `None` (the default, and always in a child) means they are not.
static ISOLATION: Mutex<Option<Isolation>> = Mutex::new(None);
static CHILDREN: Gate = Gate::new(MAX_CHILDREN);
/// When the crawl ends. After it a parse begins only within the grace time, and no child is
/// started past the deadline plus the grace left. A parse that has begun runs to its own end: one
/// per worker at most, so the crawl returns later by the longest of those (a script of at most
/// [`MAX_TOKENS`] tokens takes 1.2 s of CPU in the worst shape measured).
static DEADLINE: Mutex<Option<Instant>> = Mutex::new(None);
/// `(per document, in all)` grace time after the deadline, and the part of the total already used,
/// in microseconds.
static GRACE: Mutex<(Duration, Duration)> = Mutex::new((GRACE_DOCUMENT, GRACE_TOTAL));
static GRACE_USED: AtomicU64 = AtomicU64::new(0);
static SPAWNED: AtomicUsize = AtomicUsize::new(0);
static RUNNING: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
/// In-process parses of scripts that need a large stack, started since the process began.
static BIG_PARSES: AtomicUsize = AtomicUsize::new(0);
/// Threads started for the small scripts, since the process began (one per analysing thread).
static SMALL_THREADS: AtomicUsize = AtomicUsize::new(0);

fn is_child_environment() -> bool {
    std::env::var_os(CHILD_MARKER).is_some()
}

/// Called first thing in `main`. In a child process (exact marker in the environment AND as the
/// only argument) it reads one script from stdin, writes the parse as JSON to stdout and exits.
/// Anywhere else it turns on child processes for larger scripts, using this executable.
///
/// It cannot start a child from a child: the child exits here, never reaches the crawler, and
/// [`enable_child_isolation_with`] refuses while the marker is in the environment.
pub fn init_process() {
    let mut args = std::env::args_os();
    args.next();
    let marked = std::env::var_os(CHILD_MARKER).is_some_and(|v| v == CHILD_MARKER);
    if marked && args.next().is_some_and(|a| a == CHILD_MARKER) && args.next().is_none() {
        std::process::exit(child_main());
    }
    if let Ok(exe) = std::env::current_exe() {
        enable_child_isolation_with(exe, CHILD_TIMEOUT);
    }
}

/// Parse larger scripts in children of `exe`, killing one after `timeout`. Returns false, and does
/// nothing, in a process that has the child marker in its environment.
#[doc(hidden)]
pub fn enable_child_isolation_with(exe: PathBuf, timeout: Duration) -> bool {
    enable_child_isolation_limited(exe, timeout, CHILD_MEMORY)
}

/// Like [`enable_child_isolation_with`], and a child that holds more than `memory` bytes resident
/// ends itself.
#[doc(hidden)]
pub fn enable_child_isolation_limited(exe: PathBuf, timeout: Duration, memory: usize) -> bool {
    if is_child_environment() {
        return false;
    }
    *ISOLATION.lock().unwrap_or_else(|e| e.into_inner()) = Some(Isolation {
        exe,
        timeout,
        memory,
    });
    true
}

/// The child's limits, as `<milliseconds>:<bytes>` in this environment variable.
#[doc(hidden)]
pub const CHILD_LIMITS_VAR: &str = "EVOCRAWL_JSANALYZE_CHILD_LIMITS";
/// Exit code of a child that ended itself at a limit.
#[doc(hidden)]
pub const CHILD_LIMIT_EXIT: i32 = 6;

/// The grace time that one document may use after the crawl deadline.
#[doc(hidden)]
pub fn grace_document() -> Duration {
    GRACE_DOCUMENT
}

/// The grace time that all documents together may use after the crawl deadline.
#[doc(hidden)]
pub fn grace_total() -> Duration {
    GRACE_TOTAL
}

/// Where the crawl ends: after it only the grace time is used for parsing (see `GRACE_DOCUMENT`). One deadline
/// exists per process (a crawl sets it, and the program runs one crawl at a time): a second
/// deadline replaces the first, and the first guard to drop clears it for both.
#[doc(hidden)]
/// The deadline is cleared again when the returned guard drops.
#[must_use]
pub fn set_crawl_deadline(deadline: Option<Instant>) -> DeadlineGuard {
    set_crawl_deadline_with_grace(deadline, GRACE_DOCUMENT, GRACE_TOTAL)
}

/// [`set_crawl_deadline`] with the grace time after the deadline: how long one document, and all
/// documents together, may still parse once it has passed.
#[doc(hidden)]
#[must_use]
pub fn set_crawl_deadline_with_grace(
    deadline: Option<Instant>,
    per_document: Duration,
    in_all: Duration,
) -> DeadlineGuard {
    *GRACE.lock().unwrap_or_else(|e| e.into_inner()) = (per_document, in_all);
    GRACE_USED.store(0, Ordering::SeqCst);
    *DEADLINE.lock().unwrap_or_else(|e| e.into_inner()) = deadline;
    DeadlineGuard
}

/// Clears the crawl deadline on drop.
#[doc(hidden)]
pub struct DeadlineGuard;

impl Drop for DeadlineGuard {
    fn drop(&mut self) {
        *DEADLINE.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

/// Back to the default: larger scripts take the degraded scan.
#[doc(hidden)]
pub fn disable_child_isolation() {
    *ISOLATION.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

/// Threads started for small scripts since the process began: one per analysing thread, not one
/// per script.
#[doc(hidden)]
pub fn small_thread_count() -> usize {
    SMALL_THREADS.load(Ordering::SeqCst)
}

/// Parses started in this process on a large stack (scripts of more than 768 tokens), since the
/// process began.
#[doc(hidden)]
pub fn big_parse_count() -> usize {
    BIG_PARSES.load(Ordering::SeqCst)
}

/// `(children started, most running at once)` since the process began.
#[doc(hidden)]
pub fn child_stats() -> (usize, usize) {
    (SPAWNED.load(Ordering::SeqCst), PEAK.load(Ordering::SeqCst))
}

/// The child: stdin is the script, stdout the JSON of its [`Parsed`]. Exit code 0 only on success.
fn child_main() -> i32 {
    // First, before any input is read: from here on the child cannot outlive its limits.
    if !start_watchdog() {
        return 7;
    }
    let mut input = Vec::new();
    let read = std::io::stdin()
        .lock()
        .take(MAX_CHILD_IO as u64 + 1)
        .read_to_end(&mut input);
    let Ok(src) = String::from_utf8(input) else {
        return 2;
    };
    if read.is_err() || src.len() > MAX_CHILD_IO {
        return 2;
    }
    let Some(parsed) = parse_with_stack(&src, CHILD_STACK) else {
        return 3;
    };
    let Ok(json) = serde_json::to_vec(&parsed) else {
        return 4;
    };
    let mut out = std::io::stdout().lock();
    if out.write_all(&json).and_then(|()| out.flush()).is_err() {
        return 5;
    }
    0
}

/// The limits of this child: those its parent passed in [`CHILD_LIMITS_VAR`] as
/// `<milliseconds>:<bytes>`, never above the defaults (the variable can only tighten them).
fn child_limits() -> (Duration, usize) {
    let given = std::env::var(CHILD_LIMITS_VAR).ok().and_then(|v| {
        let (ms, bytes) = v.split_once(':')?;
        Some((ms.parse::<u64>().ok()?, bytes.parse::<usize>().ok()?))
    });
    given.map_or((CHILD_TIMEOUT, CHILD_MEMORY), |(ms, bytes)| {
        (
            Duration::from_millis(ms).min(CHILD_TIMEOUT),
            bytes.min(CHILD_MEMORY),
        )
    })
}

/// Resident memory of this process, from `/proc/self/statm`. `None` without /proc (not Linux): then
/// only the time limit holds.
fn resident_bytes() -> Option<usize> {
    let statm = std::fs::read_to_string("/proc/self/statm").ok()?;
    let pages: usize = statm.split_whitespace().nth(1)?.parse().ok()?;
    // ponytail: 4 KiB pages assumed (no libc dependency); a 16/64 KiB-page kernel reads 4x/16x
    // low, so the limit is then 4x/16x higher. Use sysconf when a dependency on libc exists.
    Some(pages.saturating_mul(4096))
}

/// Start the thread that ends this process at its time limit or memory limit. It depends on no
/// pipe and no parent, so it also ends a child whose parent is dead. False if it cannot start.
fn start_watchdog() -> bool {
    let (time, memory) = child_limits();
    let start = Instant::now();
    std::thread::Builder::new()
        .name("watchdog".into())
        .spawn(move || {
            loop {
                let left = time.saturating_sub(start.elapsed());
                if left.is_zero() || resident_bytes().is_some_and(|r| r > memory) {
                    std::process::exit(CHILD_LIMIT_EXIT);
                }
                std::thread::sleep(left.min(Duration::from_millis(20)));
            }
        })
        .is_ok()
}

/// What one document has used: parse time (in this process and in children), the part of it that
/// fell after the crawl deadline, and the scripts it could not parse.
#[derive(Default)]
struct Used {
    parse: Duration,
    /// Time spent waiting for a free child (see `child_wait`).
    waited: Duration,
    grace: Duration,
    skipped: usize,
    /// Why, and with how many tokens, the first skipped script was.
    first_skip: Option<(String, usize)>,
}

impl Used {
    /// Charge the parse that began at `started` (never the wait before it). Its time counts as grace
    /// time only when it began after the crawl deadline: a parse that began before it is one of
    /// the pages in flight (at most one for each), and does not take the grace time of its page's
    /// later scripts.
    fn charge(&mut self, started: Instant) {
        let ran = started.elapsed();
        self.parse += ran;
        let begun_late = DEADLINE
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some_and(|end| started >= end);
        let late = if begun_late { ran } else { Duration::ZERO };
        self.grace += late;
        GRACE_USED.fetch_add(
            u64::try_from(late.as_micros()).unwrap_or(u64::MAX),
            Ordering::SeqCst,
        );
    }

    fn skip(&mut self, why: &dyn std::fmt::Display, tokens: usize) {
        self.skipped += 1;
        self.first_skip
            .get_or_insert_with(|| (why.to_string(), tokens));
    }
}

/// Has the crawl deadline passed? Never without one.
fn past_deadline() -> bool {
    DEADLINE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .is_some_and(|end| Instant::now() >= end)
}

/// How much longer a document that has used `used` may parse: what remains of the document budget
/// (one child timeout, 30 s unless children were set up with another) and of the time until the
/// crawl deadline plus the grace time after it (what one document and all documents together have
/// left of it). Zero: parse nothing more, take the regex sweep. Every parse, in this process or in
/// a child, is decided by this function.
fn time_left(used: &Used) -> Duration {
    let budget = ISOLATION
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .map_or(CHILD_TIMEOUT, |iso| iso.timeout);
    let left = budget.saturating_sub(used.parse);
    let Some(end) = *DEADLINE.lock().unwrap_or_else(|e| e.into_inner()) else {
        return left;
    };
    let (per_document, in_all) = *GRACE.lock().unwrap_or_else(|e| e.into_inner());
    let all_used = Duration::from_micros(GRACE_USED.load(Ordering::SeqCst));
    let grace = per_document
        .saturating_sub(used.grace)
        .min(in_all.saturating_sub(all_used));
    left.min(end.saturating_duration_since(Instant::now()) + grace)
}

/// How much longer a document that has already waited `used.waited` for a child may wait: without a
/// crawl deadline, as long as it takes (`None`). With one, a document may wait for
/// `1 / CHILD_WAIT_SHARE` of the time left to the deadline, and for [`CHILD_WAIT_FLOOR`] at least.
/// A page that waits holds its worker, so a crawl with time left keeps the full analysis of its
/// pages, and one that is nearly over lets the workers reach the rest of its queue.
fn child_wait(used: &Used) -> Option<Duration> {
    let end = (*DEADLINE.lock().unwrap_or_else(|e| e.into_inner()))?;
    let left = end.saturating_duration_since(Instant::now());
    Some(
        (left / CHILD_WAIT_SHARE)
            .max(CHILD_WAIT_FLOOR)
            .saturating_sub(used.waited),
    )
}

/// Why a script got no parse: it was skipped, or a child process could not provide one.
#[derive(Debug)]
enum ChildFailure {
    Off,
    TooLarge,
    CouldNotStart,
    TimedOut,
    NoTimeLeft,
    NoChildFree,
    Ended(std::process::ExitStatus),
    Unreadable,
}

impl std::fmt::Display for ChildFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Off => f.write_str("child processes are off"),
            Self::TooLarge => f.write_str("script larger than the child limit"),
            Self::CouldNotStart => f.write_str("child could not be started"),
            Self::TimedOut => f.write_str("child exceeded its time limit"),
            Self::NoTimeLeft => f.write_str("parse time of this document or crawl is spent"),
            Self::NoChildFree => f.write_str("no child process was free in time"),
            // `ExitStatus` prints as `exit status: N` or `signal: N (NAME)`.
            Self::Ended(status) => write!(f, "child failed ({status})"),
            Self::Unreadable => f.write_str("child answer unreadable"),
        }
    }
}

/// Parse `src` in a child process. An error when children are off, or the child cannot start, fails,
/// overflows its stack, outlives its time limit or prints anything but one [`Parsed`] as JSON.
///
/// The child runs for at most [`time_left`] (`used` is what the document has used so far, and the
/// child's time is added to it).
fn parse_in_child(src: &str, used: &mut Used) -> Result<Parsed, ChildFailure> {
    let (exe, memory) = {
        let iso = ISOLATION.lock().unwrap_or_else(|e| e.into_inner());
        let iso = iso.as_ref().ok_or(ChildFailure::Off)?;
        (iso.exe.clone(), iso.memory)
    };
    if is_child_environment() {
        return Err(ChildFailure::Off);
    }
    if src.len() > MAX_CHILD_IO {
        return Err(ChildFailure::TooLarge);
    }
    // The wait is bounded for the whole document (see `child_wait`) and is not parse time.
    let waiting = Instant::now();
    let permit = CHILDREN.enter_within(child_wait(used));
    used.waited += waiting.elapsed();
    let Some(_permit) = permit else {
        return Err(ChildFailure::NoChildFree);
    };
    // Decided after the wait for a permit, which may have used up the crawl.
    let allowed = time_left(used);
    if allowed.is_zero() {
        return Err(ChildFailure::NoTimeLeft);
    }
    SPAWNED.fetch_add(1, Ordering::SeqCst);
    PEAK.fetch_max(RUNNING.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
    let started = Instant::now();
    let parsed = run_child(&exe, allowed, memory, src);
    used.charge(started);
    RUNNING.fetch_sub(1, Ordering::SeqCst);
    parsed
}

fn run_child(
    exe: &Path,
    timeout: Duration,
    memory: usize,
    src: &str,
) -> Result<Parsed, ChildFailure> {
    let mut child = Command::new(exe)
        .arg(CHILD_MARKER)
        .env_clear()
        .env(CHILD_MARKER, CHILD_MARKER)
        // The child needs no runtime worker for each core: it answers once and exits.
        .env("TOKIO_WORKER_THREADS", "1")
        .env(
            CHILD_LIMITS_VAR,
            format!("{}:{memory}", timeout.as_millis().max(1)),
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| ChildFailure::CouldNotStart)?;
    let (Some(mut stdin), Some(mut stdout)) = (child.stdin.take(), child.stdout.take()) else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(ChildFailure::CouldNotStart);
    };
    let answer = std::thread::scope(|scope| {
        // Input and output move on their own threads: a child that dies, or never reads, cannot
        // block the wait below, and killing it closes both pipes.
        let writer = std::thread::Builder::new()
            .spawn_scoped(scope, move || {
                let _ = stdin.write_all(src.as_bytes());
            })
            .ok();
        let reader = std::thread::Builder::new()
            .spawn_scoped(scope, move || {
                let mut out = Vec::new();
                stdout
                    .by_ref()
                    .take(MAX_CHILD_IO as u64 + 1)
                    .read_to_end(&mut out)
                    .ok()?;
                Some(out)
            })
            .ok();
        let deadline = Instant::now() + timeout;
        let mut nap = Duration::from_millis(1);
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Ok(status),
                Ok(None) if writer.is_some() && reader.is_some() && Instant::now() < deadline => {
                    std::thread::sleep(nap);
                    nap = (nap * 2).min(Duration::from_millis(10));
                }
                other => {
                    let _ = child.kill();
                    let _ = child.wait();
                    // Killed here: out of time, or the pipes (or the wait) could not be served.
                    break Err(
                        if matches!(other, Ok(None)) && reader.is_some() && writer.is_some() {
                            ChildFailure::TimedOut
                        } else {
                            ChildFailure::CouldNotStart
                        },
                    );
                }
            }
        };
        if let Some(writer) = writer {
            let _ = writer.join();
        }
        let out = reader.and_then(|r| r.join().ok()).flatten();
        let status = status?;
        if status.success() {
            out.ok_or(ChildFailure::Unreadable)
        } else {
            Err(ChildFailure::Ended(status))
        }
    });
    let answer = answer?;
    if answer.len() > MAX_CHILD_IO {
        return Err(ChildFailure::Unreadable);
    }
    serde_json::from_slice(&answer).map_err(|_| ChildFailure::Unreadable)
}

/// A single URL discovery from the AST walk.
#[derive(Serialize, Deserialize)]
struct Hit {
    url: String,
    method: String,
    kind: String,
}

/// Visits the AST collecting URL-shaped string/template literals and request-call URLs.
#[derive(Default)]
struct UrlVisitor {
    hits: Vec<Hit>,
    /// Spans of literal arguments already consumed by a request call (fetch/axios/xhr) so the
    /// generic string/template sweep does not re-record them as a spurious GET.
    consumed: std::collections::HashSet<(u32, u32)>,
    /// `ws://`/`wss://` endpoints harvested from `new WebSocket(...)` callsites + bare WS-URL
    /// literals (P37, WS-01). `(url, discovery-tag)`; deduped by URL, first-seen tag wins.
    #[cfg(feature = "proto-ws")]
    ws_hits: Vec<(String, String)>,
    /// The addresses of `ws_hits`, to test for one in constant time.
    #[cfg(feature = "proto-ws")]
    ws_seen: std::collections::HashSet<String>,
}

impl UrlVisitor {
    fn push(&mut self, url: String, method: &str, kind: &str) {
        if looks_like_url(&url) {
            self.hits.push(Hit {
                url,
                method: method.to_string(),
                kind: kind.to_string(),
            });
        }
    }

    /// Record the URL argument of a request call with its method, marking the argument literal as
    /// consumed so the generic sweep skips it.
    fn record_call_arg(&mut self, arg: Option<&Argument>, method: &str, kind: &str) {
        let Some(arg) = arg else { return };
        if let Some(span) = arg_span(arg) {
            self.consumed.insert(span);
        }
        if let Some(u) = arg_to_url(arg) {
            self.push(u, method, kind);
        }
    }

    /// Record a `ws://`/`wss://` URL as a WS endpoint hit (deduped by URL). Non-WS URLs are ignored
    /// (the http(s) sweep owns those).
    #[cfg(feature = "proto-ws")]
    fn push_ws_if_url(&mut self, url: &str, discovery: &str) {
        if is_ws_url(url) && self.ws_seen.insert(url.to_string()) {
            self.ws_hits.push((url.to_string(), discovery.to_string()));
        }
    }
}

impl<'a> Visit<'a> for UrlVisitor {
    fn visit_string_literal(&mut self, it: &StringLiteral<'a>) {
        // Every URL-shaped string literal is a GET candidate (route-table paths, config URLs, …),
        // unless it was already recorded as a specific request call's URL argument.
        if !self.consumed.contains(&(it.span.start, it.span.end)) {
            self.push(it.value.as_str().to_string(), "GET", "string-literal");
            #[cfg(feature = "proto-ws")]
            self.push_ws_if_url(it.value.as_str(), "jstier2:literal");
        }
        walk::walk_string_literal(self, it);
    }

    fn visit_template_literal(&mut self, it: &TemplateLiteral<'a>) {
        if !self.consumed.contains(&(it.span.start, it.span.end)) {
            self.push(template_to_string(it), "GET", "template-literal");
            #[cfg(feature = "proto-ws")]
            self.push_ws_if_url(&template_to_string(it), "jstier2:literal");
        }
        walk::walk_template_literal(self, it);
    }

    /// `new WebSocket(<url>)` / `new WebSocket(<url>, <proto>)` — the constructor's first string/
    /// template argument is a WS endpoint (P37, WS-01). Gated: WS types only exist under `proto`.
    #[cfg(feature = "proto-ws")]
    fn visit_new_expression(&mut self, it: &NewExpression<'a>) {
        if let Expression::Identifier(id) = &it.callee
            && id.name == "WebSocket"
            && let Some(u) = it.arguments.first().and_then(arg_to_url)
        {
            self.push_ws_if_url(&u, "jstier2:new-websocket");
        }
        walk::walk_new_expression(self, it);
    }

    fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
        // Mark consumed args BEFORE walking children so the arg literals are skipped by the sweep.
        if let Some(name) = it.callee_name() {
            match name {
                // fetch(url, ...) — GET by default (method in an options object is left to Tier 4).
                "fetch" => self.record_call_arg(it.arguments.first(), "GET", "fetch"),
                // XMLHttpRequest#open(method, url)
                "open" => {
                    let method = it
                        .arguments
                        .first()
                        .and_then(arg_string)
                        .unwrap_or_else(|| "GET".to_string());
                    self.record_call_arg(it.arguments.get(1), &method, "xhr.open");
                }
                // axios.get/post/... / $.get/post / http.get(...) — the method is the callee name.
                "get" | "post" | "put" | "delete" | "patch" | "head" | "options" | "request" => {
                    let method = if name == "request" {
                        "GET".to_string()
                    } else {
                        name.to_ascii_uppercase()
                    };
                    self.record_call_arg(it.arguments.first(), &method, &format!("axios.{name}"));
                }
                _ => {}
            }
        }
        walk::walk_call_expression(self, it);
    }
}

/// Does `s` look like a WebSocket URL (`ws://`/`wss://`, no embedded whitespace)?
#[cfg(feature = "proto-ws")]
fn is_ws_url(s: &str) -> bool {
    let s = s.trim();
    (s.starts_with("ws://") || s.starts_with("wss://")) && !s.contains(char::is_whitespace)
}

/// The source span (start, end) of a string/template literal argument.
fn arg_span(arg: &Argument) -> Option<(u32, u32)> {
    match arg.as_expression()? {
        Expression::StringLiteral(s) => Some((s.span.start, s.span.end)),
        Expression::TemplateLiteral(t) => Some((t.span.start, t.span.end)),
        _ => None,
    }
}

/// Extract the URL string from a call argument that is a string or template literal.
fn arg_to_url(arg: &Argument) -> Option<String> {
    match arg.as_expression()? {
        Expression::StringLiteral(s) => Some(s.value.as_str().to_string()),
        Expression::TemplateLiteral(t) => Some(template_to_string(t)),
        _ => None,
    }
}

/// Extract a plain string-literal argument value (used for the XHR method arg).
fn arg_string(arg: &Argument) -> Option<String> {
    match arg.as_expression()? {
        Expression::StringLiteral(s) => Some(s.value.as_str().to_string()),
        _ => None,
    }
}

/// Reconstruct a template literal into a path with `{param}` placeholders for each `${…}` slot.
fn template_to_string(t: &TemplateLiteral) -> String {
    let mut s = String::new();
    for (i, q) in t.quasis.iter().enumerate() {
        let part = q
            .value
            .cooked
            .as_ref()
            .map(|a| a.as_str())
            .unwrap_or_else(|| q.value.raw.as_str());
        s.push_str(part);
        if i < t.expressions.len() {
            s.push_str("{param}");
        }
    }
    s
}

/// Heuristic: does this source look like it declares a client route table?
fn has_route_table(src: &str) -> bool {
    src.contains("path:")
        || src.contains("routes")
        || src.contains("createBrowserRouter")
        || src.contains("createRouter")
        || src.contains("<Route")
}

/// Compiled once: a quoted URL/path literal (`'…'`, `"…"`, or a backtick template).
static URL_LITERAL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"['"`]((?:https?://|/)[^'"`\s]+)['"`]"#).expect("static regex"));

/// Degraded-mode scan for URL-shaped literals when the AST parse is unavailable/incomplete.
fn regex_fallback(src: &str, base: &Url, acc: &mut Discovered) {
    for cap in URL_LITERAL.captures_iter(src) {
        if let Some(m) = cap.get(1) {
            record_discovered(acc, base, m.as_str(), "GET", "jstier2:regex-fallback");
        }
    }
}

/// The degraded (unparseable / partially-parsed) path. Recovers URLs from a chunk the oxc parse
/// could not fully handle. Default build → a cheap regex URL sweep (GET candidates). The `jstier2_ts`
/// build instead walks an **error-tolerant tree-sitter CST**, which supersedes the regex sweep: it
/// recovers the same URL literals *plus* request-call method precision, and its consumed-argument
/// de-dup avoids recording a POST-only endpoint as a spurious GET link.
///
/// `regex_only` (a script above [`MAX_TOKENS`] that no child could parse, or one that the deadline,
/// the grace time or the time budget of its page left no time to parse) always takes the regex sweep: tree-sitter needs memory
/// quadratic in the nesting of some inputs (1 GB for 100 000 nested `${`, measured) and reads
/// unclosed JSX text as markup, so on hostile nesting it would trade a crash for an out-of-memory.
fn degraded_scan(src: &str, base: &Url, acc: &mut Discovered, regex_only: bool) {
    #[cfg(feature = "jstier2_ts")]
    if !regex_only {
        return treesitter_fallback(src, base, acc);
    }
    let _ = regex_only;
    regex_fallback(src, base, acc);
}

/// Tier-2 error-tolerant CST fallback (feature `jstier2_ts`).
///
/// tree-sitter parses even syntactically broken JS into a lossy CST (ERROR nodes are localized, the
/// rest of the tree survives), so on minified/truncated/obfuscated bundles — exactly where the oxc
/// parse panics — we still recover: (a) request-call URLs with their HTTP method
/// (`fetch`/`axios.<m>`/`$.get`/`XMLHttpRequest.open`), mirroring the oxc [`UrlVisitor`], and
/// (b) bare URL-shaped string/template literals as GET candidates — de-duplicated by argument byte
/// range so a POST-only URL is never double-recorded as a spurious GET.
#[cfg(feature = "jstier2_ts")]
fn treesitter_fallback(src: &str, base: &Url, acc: &mut Discovered) {
    use std::collections::HashSet;
    use tree_sitter::Parser as TsParser;

    let mut parser = TsParser::new();
    if parser
        .set_language(&tree_sitter_javascript::LANGUAGE.into())
        .is_err()
    {
        return;
    }
    let Some(tree) = parser.parse(src, None) else {
        return;
    };
    let bytes = src.as_bytes();
    // (start_byte, method, url) for request calls; (start_byte, url) for bare literals.
    let mut calls: Vec<(usize, String, String)> = Vec::new();
    let mut lits: Vec<(usize, String)> = Vec::new();
    let mut consumed: HashSet<usize> = HashSet::new();
    ts_collect(
        tree.root_node(),
        bytes,
        &mut calls,
        &mut lits,
        &mut consumed,
    );

    for (_, method, url) in &calls {
        record_discovered(acc, base, url, method, "jstier2:treesitter");
    }
    for (start, url) in &lits {
        if consumed.contains(start) {
            continue; // already recorded (with a method) as a request-call argument
        }
        record_discovered(acc, base, url, "GET", "jstier2:treesitter");
    }
}

/// Text of a `string`/`template_string` CST node with the surrounding quotes/backticks trimmed.
#[cfg(feature = "jstier2_ts")]
fn ts_literal(node: tree_sitter::Node, bytes: &[u8]) -> Option<(usize, String)> {
    match node.kind() {
        "string" | "template_string" => {
            let raw = node.utf8_text(bytes).ok()?;
            let val = raw
                .trim_matches(|c| c == '\'' || c == '"' || c == '`')
                .to_string();
            Some((node.start_byte(), val))
        }
        _ => None,
    }
}

/// The method name a call implies, by the callee's last identifier (mirrors oxc `callee_name`):
/// `fetch`→GET, `open`→(from arg), `get/post/put/delete/patch/head/options`→that verb,
/// `request`→GET. Returns `None` for non-request calls.
#[cfg(feature = "jstier2_ts")]
fn ts_call_method(name: &str) -> Option<&'static str> {
    match name {
        "fetch" => Some("GET"),
        "open" => Some("__xhr_open"), // method taken from the first string arg
        "get" | "request" => Some("GET"),
        "post" => Some("POST"),
        "put" => Some("PUT"),
        "delete" => Some("DELETE"),
        "patch" => Some("PATCH"),
        "head" => Some("HEAD"),
        "options" => Some("OPTIONS"),
        _ => None,
    }
}

/// Walk the CST (pre-order) collecting request-call URLs (with method) and bare URL literals. An
/// explicit stack replaces recursion: a hostile script can nest a CST as deep as the source is long.
#[cfg(feature = "jstier2_ts")]
fn ts_collect(
    root: tree_sitter::Node,
    bytes: &[u8],
    calls: &mut Vec<(usize, String, String)>,
    lits: &mut Vec<(usize, String)>,
    consumed: &mut std::collections::HashSet<usize>,
) {
    let mut pending = vec![root];
    while let Some(node) = pending.pop() {
        ts_visit(node, bytes, calls, lits, consumed);
        let mut cursor = node.walk();
        let children: Vec<_> = node.children(&mut cursor).collect();
        pending.extend(children.into_iter().rev());
    }
}

/// Handle one CST node: a request call (URL + method) or a bare URL-shaped literal.
#[cfg(feature = "jstier2_ts")]
fn ts_visit(
    node: tree_sitter::Node,
    bytes: &[u8],
    calls: &mut Vec<(usize, String, String)>,
    lits: &mut Vec<(usize, String)>,
    consumed: &mut std::collections::HashSet<usize>,
) {
    if node.kind() == "call_expression" {
        if let Some(func) = node.child_by_field_name("function") {
            // Last identifier of the callee: the whole `identifier`, or a member's `property`.
            let callee = match func.kind() {
                "member_expression" => func.child_by_field_name("property"),
                _ => Some(func),
            }
            .and_then(|n| n.utf8_text(bytes).ok())
            .unwrap_or("");
            if let Some(method) = ts_call_method(callee)
                && let Some(args) = node.child_by_field_name("arguments")
            {
                let mut c = args.walk();
                let str_args: Vec<(usize, String)> = args
                    .named_children(&mut c)
                    .filter_map(|n| ts_literal(n, bytes))
                    .collect();
                if method == "__xhr_open" {
                    // open(method, url): first literal is the method, second is the URL.
                    if str_args.len() >= 2 {
                        let m = str_args[0].1.to_ascii_uppercase();
                        consumed.insert(str_args[1].0);
                        calls.push((str_args[1].0, m, str_args[1].1.clone()));
                    }
                } else if let Some((start, url)) = str_args.first() {
                    consumed.insert(*start);
                    calls.push((*start, method.to_string(), url.clone()));
                }
            }
        }
    } else if let Some((start, url)) = ts_literal(node, bytes) {
        lits.push((start, url));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> Url {
        Url::parse("http://ex.com/app/").unwrap()
    }

    fn analyze(src: &str) -> Discovered {
        let mut acc = Discovered::default();
        analyze_source(src, &base(), &mut acc, &mut Used::default());
        acc
    }

    fn eps(acc: &Discovered) -> Vec<String> {
        acc.endpoints.iter().map(|e| e.url.clone()).collect()
    }

    #[test]
    fn extracts_fetch_and_string_literals() {
        let acc = analyze("const u='/api/config'; fetch('/api/ping'); doThing('/api/data');");
        let e = eps(&acc);
        assert!(e.contains(&"http://ex.com/api/ping".to_string()));
        assert!(e.contains(&"http://ex.com/api/config".to_string()));
        assert!(e.contains(&"http://ex.com/api/data".to_string()));
        // concrete GET URLs also feed the frontier
        assert!(acc.links.iter().any(|l| l.key == "http://ex.com/api/ping"));
    }

    #[test]
    fn extracts_axios_method_and_xhr_open() {
        let acc = analyze(
            "axios.post('/api/orders', {}); \
             const x=new XMLHttpRequest(); x.open('PUT','/api/user/5');",
        );
        let post = acc
            .endpoints
            .iter()
            .find(|e| e.url.ends_with("/api/orders"))
            .unwrap();
        assert_eq!(post.method, "POST");
        let put = acc.endpoints.iter().find(|e| e.method == "PUT").unwrap();
        assert_eq!(put.url, "http://ex.com/api/user/5");
        // POST endpoint is surface-only (not enqueued as a GET link).
        assert!(!acc.links.iter().any(|l| l.key.contains("/api/orders")));
    }

    #[test]
    fn extracts_template_literal_as_param_endpoint() {
        let acc = analyze("const id=1; fetch(`/api/users/${id}/profile`);");
        // placeholder substituted → concrete, inventory-observable, but NOT enqueued.
        assert!(eps(&acc).contains(&"http://ex.com/api/users/1/profile".to_string()));
        assert!(!acc.links.iter().any(|l| l.key.contains("/api/users")));
    }

    #[test]
    fn ignores_non_url_strings() {
        let acc = analyze("const s='hello world'; const t='useState'; log('done');");
        assert!(acc.endpoints.is_empty());
    }

    #[test]
    fn regex_fallback_handles_broken_js() {
        // Deliberately unparseable (dangling brace) → oxc panics/errors → regex sweep still finds it.
        let acc = analyze("function( { fetch('/api/broken'  <<< ;;; garbage");
        assert!(eps(&acc).iter().any(|u| u.ends_with("/api/broken")));
    }

    // The `jstier2_ts` degraded path uses tree-sitter, which recovers method-precise request calls
    // from broken bundles that oxc cannot parse — beyond what the regex sweep (GET-only) can do.
    #[cfg(feature = "jstier2_ts")]
    #[test]
    fn treesitter_recovers_method_from_broken_js() {
        // Dangling brace / stray tokens → oxc parse panics → degraded_scan → tree-sitter CST.
        let acc = analyze("function( { axios.post('/api/orders', body) ;;; <<< garbage");
        let post = acc
            .endpoints
            .iter()
            .find(|e| e.url.ends_with("/api/orders"))
            .expect("tree-sitter recovered the endpoint from broken JS");
        // Method precision the regex fallback cannot provide, and the tree-sitter provenance.
        assert_eq!(post.method, "POST");
        assert_eq!(post.source, "jstier2:treesitter");
        // POST-only endpoint is surface-only — NOT enqueued as a spurious GET link.
        assert!(!acc.links.iter().any(|l| l.key.contains("/api/orders")));
    }

    // ----- token count / stack sizing -----

    #[test]
    fn token_count_counts_punctuation_words_and_non_ascii_characters() {
        assert_eq!(token_count(""), 0);
        assert_eq!(token_count("  \n\t "), 0);
        assert_eq!(token_count("a b"), 2);
        assert_eq!(token_count("a+b"), 3);
        assert_eq!(token_count("(("), 2);
        assert_eq!(token_count("abc_$1 def"), 2);
        // A non-ASCII space is a token of its own: `new<U+00A0>new` must not be one word.
        assert_eq!(token_count("new\u{a0}new"), 3);
        assert_eq!(token_count("new\u{2028}new\u{3000}new"), 5);
        // One character, not one per UTF-8 byte.
        assert_eq!(token_count("\u{1F600}"), 1);
    }

    /// `(head, unit, tail, closer)`: the hostile part is `head + unit*n + tail + closer*n`.
    const SHAPES: &[(&str, &str, &str, &str)] = &[
        ("", "{", "", "}"),
        ("x=", "(", "1", ")"),
        ("x=", "[", "1", "]"),
        ("x=", "`${", "1", "}`"),
        ("", "function f(){", "", "}"),
        ("x=", "a=>", "1", ""),
        ("x=", "()=>{", "", "}"),
        ("x=", "{a:", "1", "}"),
        ("", "a(function(){", "", "})"),
        ("x=", "!", "1", ""),
        ("x=", "typeof ", "1", ""),
        ("x=", "new ", "a", ""),
        ("x=", "await ", "1", ""),
        ("x=", "yield ", "1", ""),
        ("x=", "async ", "a", ""),
        ("x=", "~", "1", ""),
        ("x=", "...", "a", ""),
        ("x=", "<a>", "t", "</a>"),
        ("x=class{}", " extends class{}", "", ""),
        ("x=", "class extends ", "a{}", ""),
        ("var ", "[", "a", "]=1"),
        ("var ", "{a:", "b", "}=1"),
        ("x=", "((", "a", "))=>1"),
        ("", "if(1)", "x;", ""),
        ("if(0)x;", "else if(1)x;", "", ""),
        ("", "a:", "x;", ""),
        ("", "do ", "x;while(0)", ""),
        ("x=", "a?b:", "c", ""),
        ("", "a=", "1;", ""),
        ("x=", "a**", "a", ""),
        ("x=", "'a'+", "'b'", ""),
        ("x=", "a&&", "b", ""),
        ("x=", "a.", "b", ""),
        ("x=", "a?.", "b", ""),
        ("x=a", "()", "", ""),
        ("x=a", "[0]", "", ""),
        ("x=a", "`q`", "", ""),
        ("x=", "import(", "a", ")"),
        ("", "label: for(;;)", "x;", ""),
        ("", "try{", "x", "}catch(e){}"),
        ("", "switch(1){case 1:", "x", "}"),
    ];

    fn shape_src(shape: (&str, &str, &str, &str), n: usize) -> String {
        let (head, unit, tail, closer) = shape;
        format!("{head}{}{tail}{}", unit.repeat(n), closer.repeat(n))
    }

    /// Largest unit count whose token count is at most `MAX_TOKENS`.
    fn largest_accepted(shape: (&str, &str, &str, &str)) -> usize {
        let (mut lo, mut hi) = (1usize, 2usize);
        while token_count(&shape_src(shape, hi)) <= MAX_TOKENS {
            lo = hi;
            hi *= 2;
        }
        while hi - lo > 1 {
            let mid = (lo + hi) / 2;
            if token_count(&shape_src(shape, mid)) <= MAX_TOKENS {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        lo
    }

    /// The largest script parsed in-process is parsed and walked without overflowing the stack
    /// that was sized for its count (an overflow aborts this test binary).
    #[test]
    fn accepted_at_the_limit_fits_its_stack() {
        for shape in SHAPES {
            let n = largest_accepted(*shape);
            let src = shape_src(*shape, n);
            let tokens = token_count(&src);
            writeln!(
                std::io::stderr(),
                "limit {:?}: {n} units, {tokens} tokens",
                shape.1
            )
            .ok();
            let Stack::Parsed(Some(parsed)) =
                parse_on_sized_stack(&src, tokens, &mut Used::default())
            else {
                panic!("thread ran")
            };
            // Truncated shapes (no closer) and `{a:b}=1` style ones may not parse; surviving is the claim.
            let _ = parsed;
        }
    }

    /// A small deterministic generator (fixed seed) of valid programs; for each, the token count
    /// is not below the depth of the AST that oxc builds.
    #[test]
    fn token_count_is_not_below_the_ast_depth() {
        struct Depth {
            now: usize,
            max: usize,
        }
        impl<'a> Visit<'a> for Depth {
            fn enter_node(&mut self, _: oxc_ast::AstKind<'a>) {
                self.now += 1;
                self.max = self.max.max(self.now);
            }
            fn leave_node(&mut self, _: oxc_ast::AstKind<'a>) {
                self.now -= 1;
            }
        }
        struct Rng(u64);
        impl Rng {
            fn next(&mut self, n: usize) -> usize {
                self.0 = self
                    .0
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                ((self.0 >> 33) as usize) % n
            }
        }
        fn expr(r: &mut Rng, depth: usize) -> String {
            if depth == 0 {
                return ["a", "1", "'s'", "`t`", "/re/", "null"][r.next(6)].to_string();
            }
            let d = depth - 1;
            match r.next(16) {
                0 => format!("({})", expr(r, d)),
                1 => format!("[{},{}]", expr(r, d), expr(r, d)),
                2 => format!("{{k:{}}}", expr(r, d)),
                3 => format!("(!{})", expr(r, d)),
                4 => format!("({}+{})", expr(r, d), expr(r, d)),
                5 => format!("({}?{}:{})", expr(r, d), expr(r, d), expr(r, d)),
                6 => format!("f({})", expr(r, d)),
                7 => format!("(a=>{})", expr(r, d)),
                8 => format!("(function(){{return {}}})()", expr(r, d)),
                9 => format!("({}).p", expr(r, d)),
                10 => format!("({})[{}]", expr(r, d), expr(r, d)),
                11 => format!("`x${{{}}}`", expr(r, d)),
                12 => format!("(typeof {})", expr(r, d)),
                13 => format!("new F({})", expr(r, d)),
                14 => format!("({}&&{})", expr(r, d), expr(r, d)),
                _ => format!("({}**{})", expr(r, d), expr(r, d)),
            }
        }
        let mut rng = Rng(0x5eed_1234_abcd_ef01);
        let mut worst = 0.0f64;
        for round in 0..300 {
            let depth = 2 + round % 7;
            let src = format!("x={};", expr(&mut rng, depth));
            let ast = std::thread::scope(|sc| {
                std::thread::Builder::new()
                    .stack_size(256 << 20)
                    .spawn_scoped(sc, || {
                        let allocator = Allocator::default();
                        let ret =
                            Parser::new(&allocator, &src, SourceType::mjs().with_jsx(true)).parse();
                        assert!(!ret.panicked, "generated program must parse: {src}");
                        let mut d = Depth { now: 0, max: 0 };
                        d.visit_program(&ret.program);
                        d.max
                    })
                    .unwrap()
                    .join()
                    .unwrap()
            });
            let tokens = token_count(&src);
            assert!(
                tokens >= ast,
                "token count {tokens} below AST depth {ast}: {src}"
            );
            worst = worst.max(ast as f64 / tokens as f64);
        }
        assert!(worst > 0.0);
    }

    #[test]
    fn a_stack_that_cannot_be_reserved_falls_back_without_panicking() {
        // 8 TiB of stack: the thread cannot start, which must yield `None`, not a panic.
        assert!(parse_with_stack("var a=1;", 8usize << 40).is_none());
    }

    #[test]
    fn gate_limits_concurrency() {
        static G: Gate = Gate::new(2);
        let (now, peak) = (AtomicUsize::new(0), AtomicUsize::new(0));
        std::thread::scope(|sc| {
            for _ in 0..8 {
                sc.spawn(|| {
                    let _p = G.enter();
                    peak.fetch_max(now.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(20));
                    now.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
        assert!(peak.load(Ordering::SeqCst) <= 2);
    }

    #[test]
    fn children_are_off_by_default() {
        // A larger script without `init_process` takes the regex sweep: found, but a plain GET.
        let filler = "var a=1;".repeat(MAX_TOKENS);
        let acc = analyze(&format!("axios.post('/api/orders',{{}});{filler}"));
        let ep = acc
            .endpoints
            .iter()
            .find(|e| e.url.ends_with("/api/orders"))
            .unwrap();
        assert_eq!(
            (ep.method.as_str(), ep.source.as_str()),
            ("GET", "jstier2:regex-fallback")
        );
    }
    /// What `tracing::warn!` wrote while `f` ran on this thread.
    fn logged(f: impl FnOnce()) -> String {
        #[derive(Clone, Default)]
        struct Buf(std::sync::Arc<Mutex<Vec<u8>>>);
        impl Write for Buf {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let buf = Buf::default();
        let sink = buf.clone();
        let sub = tracing_subscriber::fmt()
            .with_writer(move || sink.clone())
            .with_ansi(false)
            .finish();
        tracing::subscriber::with_default(sub, || {
            // Another test may have hit the log callsite first, while no subscriber existed, and
            // left it cached as disabled: recompute that for this thread's subscriber.
            tracing::callsite::rebuild_interest_cache();
            f();
        });
        let bytes = buf.0.lock().unwrap().clone();
        String::from_utf8(bytes).unwrap()
    }

    #[test]
    fn a_large_script_without_children_logs_why_it_lost_the_full_analysis() {
        let secret = "sk_live_NOT_FOR_LOGS";
        let src = format!("var k='{secret}';{}", "var a=1;".repeat(MAX_TOKENS));
        let tokens = token_count(&src);
        let base = Url::parse("http://ex.com/app/page?token=hunter2#frag").unwrap();
        // `tracing` can lose a callsite's first registration when another test thread registers it
        // at the same moment (it then stays disabled for the process): that only drops the line, so
        // run again until it shows.
        let log = (0..50)
            .map(|_| {
                logged(|| {
                    let mut acc = Discovered::default();
                    let resp = ResponseCtx {
                        url: base.clone(),
                        status: 200,
                        content_type: "application/javascript".into(),
                        body: src.clone(),
                    };
                    StaticJsTier.analyze(&resp, &mut acc);
                })
            })
            .find(|log| !log.is_empty())
            .unwrap_or_default();
        assert_eq!(log.matches("WARN").count(), 1, "one line expected: {log}");
        #[cfg(not(feature = "secretscan"))]
        assert!(log.contains("page=http://ex.com/app/page "), "{log}");
        #[cfg(feature = "secretscan")]
        assert!(
            log.contains(crate::secretscan::REDACTED_LOCATION) && !log.contains("ex.com"),
            "{log}"
        );
        assert!(
            log.contains(&format!("first_script_tokens={tokens}")),
            "{log}"
        );
        assert!(log.contains("skipped_scripts=1"), "{log}");
        assert!(log.contains("child processes are off"), "{log}");
        for leak in ["hunter2", "frag", secret] {
            assert!(!log.contains(leak), "{leak} leaked: {log}");
        }
    }

    #[test]
    fn a_script_within_the_limit_logs_nothing() {
        let log = logged(|| {
            analyze("fetch('/api/ping');");
        });
        assert!(log.is_empty(), "{log}");
    }
    /// Run `run_child` against a shell script that stands in for the child.
    fn child_reason(body: Option<&str>, timeout: Duration) -> String {
        use std::os::unix::fs::PermissionsExt;
        let exe = match body {
            None => std::env::temp_dir().join("evocrawl-no-such-child"),
            Some(body) => {
                let dir =
                    std::env::temp_dir().join(format!("evocrawl-child-{}", std::process::id()));
                std::fs::create_dir_all(&dir).unwrap();
                let path = dir.join(format!("stub-{}", body.len()));
                std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
                path
            }
        };
        let why = run_child(&exe, timeout, CHILD_MEMORY, "x=1;")
            .err()
            .expect("the stub must fail");
        if body.is_some() {
            let _ = std::fs::remove_dir_all(exe.parent().unwrap());
        }
        why.to_string()
    }

    #[test]
    fn each_way_a_child_can_fail_has_its_own_reason() {
        let long = Duration::from_secs(10);
        assert_eq!(child_reason(None, long), "child could not be started");
        assert_eq!(
            child_reason(Some("exit 3"), long),
            "child failed (exit status: 3)"
        );
        assert_eq!(
            child_reason(Some("kill -9 $$"), long),
            "child failed (signal: 9 (SIGKILL))"
        );
        assert_eq!(
            child_reason(Some("echo not-json"), long),
            "child answer unreadable"
        );
        assert_eq!(
            child_reason(Some("exec sleep 30"), Duration::from_millis(200)),
            "child exceeded its time limit"
        );
    }

    /// robustness4-6: WebSocket addresses are not compared one by one. 200,000 different addresses
    /// in one script are all reported, in the time of a linear pass (the comparison needed more than
    /// ten minutes in a debug build).
    #[cfg(feature = "proto-ws")]
    #[test]
    fn two_hundred_thousand_websocket_addresses_are_all_reported_in_linear_time() {
        let list: Vec<String> = (0..200_000)
            .map(|i| format!("'ws://127.0.0.1/p{i}'"))
            .collect();
        let src = format!("var a=[{}];", list.join(","));
        let started = Instant::now();
        let parsed = parse_with_stack(&src, 64 * 1024 * 1024).expect("parses");
        assert_eq!(parsed.ws_hits.len(), 200_000);
        assert_eq!(parsed.ws_hits[199_999].0, "ws://127.0.0.1/p199999");
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "{:?}",
            started.elapsed()
        );
    }
}
