//! HTML link + form extraction (EXTRACT-01, EXTRACT-02).
//!
//! Parse fetched HTML and pull (a) navigable links (`<a href>`, `<area href>`), resolved +
//! normalized against the page base, and (b) forms — method, action (resolved against the page
//! URL), and each `<input>`/`<select>`/`<textarea>`'s name + type (the form/input attack surface).
//! Scope/destructive filtering happens in the crawl engine; this module only harvests. Parsing is
//! CPU-bound and synchronous — the engine calls [`extract_page`] inside `tokio::task::spawn_blocking`.

use std::borrow::Cow;
use std::cell::{Cell, Ref, RefCell};
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use html5ever::TokenizerResult;
use html5ever::buffer_queue::BufferQueue;
use html5ever::tendril::StrTendril;
use html5ever::tokenizer::{TagKind, Token, TokenSink, TokenSinkResult, Tokenizer, TokenizerOpts};
use html5ever::tree_builder::{
    ElementFlags, NodeOrText, QuirksMode, Tracer, TreeBuilder, TreeSink,
};
use html5ever::{Attribute, LocalName, QualName};
use scraper::{Html, HtmlTreeSink, Selector};
use url::Url;

use crate::normalize::{AddressBudget, KeyIndex, Normalized, normalize};
use crate::surface::{Form, Input};

/// Cheap structural markers detected during the single HTML parse — used by the ladder's escalation
/// policy to decide (without re-parsing) whether a page justifies a higher analysis tier.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HtmlMarkers {
    /// SPA mount point / framework marker present (`#root`/`#app`, `data-reactroot`, `ng-app`, …).
    pub spa: bool,
    /// At least one `<script type="application/json">` block (a candidate route/data manifest).
    pub json_scripts: bool,
    /// At least one element carrying a `data-endpoint`/`data-url`/`data-api` attribute.
    pub data_endpoints: bool,
}

/// Everything harvested from one page in a single parse pass.
pub struct PageExtract {
    /// Navigable links, normalized + in-page deduped (EXTRACT-01).
    pub links: Vec<Normalized>,
    /// Forms with their controls (EXTRACT-02).
    pub forms: Vec<Form>,
    /// Inline `<script>` bodies (non-empty), in document order — Tier-2 static-JS input (RENDER-02).
    pub scripts: Vec<String>,
    /// Resolved `<script src>` URLs — enqueued so bundles are fetched and re-enter the ladder as JS.
    pub script_srcs: Vec<Normalized>,
    /// Cheap escalation markers from this parse.
    pub markers: HtmlMarkers,
    /// Links, forms and script addresses left out because the page reached its limit for
    /// addresses ([`crate::normalize::MAX_ADDRESS_BYTES`]).
    pub left_out: usize,
    /// Credentials of the data scripts, and what of the page's scripts no walk reads.
    #[cfg(feature = "secretscan")]
    pub(crate) secret_data: crate::secretscan::LiteralScan,
}

/// Open elements (see [`Guard`]) from which start tags are left out of the parse. Browsers stop at
/// 512 and ordinary pages stay far below 100. 256 was measured and refused: a flood of `<hr>` just
/// below it took 12.6 s per 5 MiB parse in a release build (5.4 s at 99), because every tag the
/// parser still sees scans up to this many open elements.
const MAX_NESTING: usize = 100;

/// Estimated bytes of the tree after which the rest of the page is not parsed: [`NODE_COST`] for
/// each node (element, text, comment) and [`ATTR_COST`] plus the value for each attribute, counted
/// where the tree builder creates them. A page can make the parser create many nodes for few bytes
/// (`<p>`, 90 open `<b x=N>` and `<p>x` repeated: it re-opens all 90 for each paragraph, each with
/// a copy of its attributes), so a count of nodes does not bound the memory: 100 attributes make a
/// node 4 KB. 340 MB is the memory of 2 000 000 plain nodes, about 350 MiB for one parse (measured
/// in a release build: 1 000 000 nodes, 174 MiB peak for the process). An ordinary page of 10 MiB
/// holds below it (441 536 different links with text are 883 072 nodes, 150 MB).
const MAX_COST: usize = 340_000_000;
/// CPU time of its own thread that the parse of one page may use. A net under every other limit:
/// three rounds of review each found a page that takes quadratic time in a way the limits did not
/// see. Above every page that the parse before the limits finished here (25 s for the slowest of
/// 62 kinds at 10 MiB, release build), so an ordinary page never reaches it. When it is reached no
/// more of the page is fed, the parse is reported as incomplete, and the warning says why. CPU time,
/// not wall-clock time, so that a loaded machine cuts nothing.
const MAX_CPU: Duration = Duration::from_secs(30);
thread_local! {
    /// The scope of the page being analysed on this thread, if any: how many are open, and the
    /// CPU time that is left to the parses of the page.
    static PAGE: RefCell<(usize, Duration)> = const { RefCell::new((0, MAX_CPU)) };
}

/// Marks the analysis of one page on this thread: the parses of its body (Tier 1, Tier 3, the
/// script tier, an evo step) share one [`MAX_CPU`], and what one uses is no longer there for the
/// next. Outside a scope each parse has the whole of it. Scopes nest: the outermost one counts.
#[must_use]
pub struct ParseScope(());

impl ParseScope {
    /// Begin the analysis of a page on this thread.
    pub fn enter() -> Self {
        Self::enter_with(PAGE_BUDGET.with(Cell::get))
    }

    /// [`ParseScope::enter`] with another budget, for a test that cannot wait for 30 s.
    #[doc(hidden)]
    pub fn enter_with(budget: Duration) -> Self {
        PAGE.with(|p| {
            let mut p = p.borrow_mut();
            if p.0 == 0 {
                p.1 = budget;
            }
            p.0 += 1;
        });
        Self(())
    }
}

impl Drop for ParseScope {
    fn drop(&mut self) {
        PAGE.with(|p| p.borrow_mut().0 -= 1);
    }
}

thread_local! {
    /// The budget of a scope made by [`ParseScope::enter`] on this thread: [`MAX_CPU`], and another
    /// value only in a test (see [`set_page_budget`]); on this thread only, so that other tests
    /// are not changed.
    static PAGE_BUDGET: Cell<Duration> = const { Cell::new(MAX_CPU) };
}

/// Give the scopes that `enter` opens on this thread another budget, for a test that cannot wait
/// for 30 s. The default is back when the returned guard drops.
#[doc(hidden)]
#[must_use]
pub fn set_page_budget(budget: Duration) -> PageBudgetGuard {
    PAGE_BUDGET.with(|b| b.set(budget));
    PageBudgetGuard
}

#[doc(hidden)]
pub struct PageBudgetGuard;

impl Drop for PageBudgetGuard {
    fn drop(&mut self) {
        PAGE_BUDGET.with(|b| b.set(MAX_CPU));
    }
}

/// The CPU time that a parse on this thread may use now.
fn cpu_left() -> Duration {
    PAGE.with(|p| {
        let p = p.borrow();
        if p.0 == 0 { MAX_CPU } else { p.1 }
    })
}

/// A parse used `spent`; inside a scope, that much less is left to the next one.
fn charge(spent: Duration) {
    PAGE.with(|p| {
        let mut p = p.borrow_mut();
        if p.0 > 0 {
            p.1 = p.1.saturating_sub(spent);
        }
    });
}

/// How long one parse may go on after the crawl deadline, so that a page in flight at the deadline
/// is not cut to its first bytes. Half of the grace time of one document for script analysis
/// (`jsanalyze::GRACE_DOCUMENT`): what the parse reads is then extracted, which takes about as
/// long again.
const DEADLINE_GRACE: Duration = Duration::from_millis(250);
/// Bytes of the page between two looks at the clock.
const CPU_CHECK: usize = 16 * 1024;

/// What a parse has used of its [`MAX_CPU`]: the CPU time of the thread (`schedstat`, Linux), or
/// the wall clock where there is none (another system, a file that is missing, or one that reads
/// 0 because the kernel keeps no times). Reading it never fails a parse. The counter is brought up
/// to date by the kernel at each timer tick and each switch, so it lags by a few milliseconds:
/// read every 16 KiB against a limit of seconds, that needs no `yield` (a test that measures
/// milliseconds on a new thread does, and does one).
struct CpuClock {
    wall: std::time::Instant,
    cpu: Option<Duration>,
}

impl CpuClock {
    fn start() -> Self {
        Self::with_reader(thread_cpu)
    }

    fn with_reader(read: impl Fn() -> Option<Duration>) -> Self {
        CpuClock {
            wall: std::time::Instant::now(),
            cpu: read(),
        }
    }

    fn spent(&self) -> Duration {
        self.spent_with(thread_cpu)
    }

    fn spent_with(&self, read: impl Fn() -> Option<Duration>) -> Duration {
        match (self.cpu, read()) {
            (Some(from), Some(now)) if now > Duration::ZERO && now >= from => now - from,
            _ => self.wall.elapsed(),
        }
    }
}

/// CPU time used so far by the calling thread: the first field of `/proc/thread-self/schedstat`,
/// in nanoseconds.
fn thread_cpu() -> Option<Duration> {
    let text = std::fs::read_to_string("/proc/thread-self/schedstat").ok()?;
    let ns: u64 = text.split_whitespace().next()?.parse().ok()?;
    Some(Duration::from_nanos(ns))
}

/// Estimated bytes of a node of the tree (an element with a few attributes, a text node).
const NODE_COST: usize = 170;
/// Estimated bytes of an attribute, without its value (a qualified name and a text handle). A value
/// of 8 bytes or less lives in the handle; the estimate counts all its bytes, which is the more
/// careful side.
const ATTR_COST: usize = 48;
/// Attributes of one element that are kept. Ordinary tags have less than 100. See [`parse_with`].
#[doc(hidden)]
pub const MAX_TAG_ATTRS: usize = 256;

/// Open elements of one of [`MARKER_ELEMENTS`] (by the guard's count) from which further start tags
/// of that name are left out. Each leaves a marker in the tree builder's list of active formatting
/// elements that a new `<table>` does not remove, and the guard reads that list for each new node:
/// `<applet><table>` repeated took 26 s per 2.5 MiB. A page with more unclosed ones loses the
/// element (not its content), and the parse is reported as incomplete.
const MAX_MARKER_ELEMENTS: usize = 1_000;
/// Elements that put a marker into the list of active formatting elements (see
/// [`MAX_MARKER_ELEMENTS`]).
const MARKER_ELEMENTS: &[&str] = &["applet", "marquee", "object"];

/// A stretch of the page without a token that is not a tag, a comment, a doctype or a CDATA
/// section, from which the safety net looks at the separators (see [`Guard::flood`]). Ordinary
/// text, raw text and CDATA sections end a token in each chunk, so they never reach it.
const NET_STRETCH: usize = 16 * 1024;
/// Separators (white space and quotes) in such a stretch that make it look like a tag with
/// attributes.
const NET_SEPARATORS: usize = 2_048;

/// Elements without an end tag.
const VOID: &[&str] = &[
    "area", "base", "basefont", "bgsound", "br", "col", "embed", "frame", "hr", "img", "input",
    "keygen", "link", "meta", "param", "source", "track", "wbr",
];
/// Elements that nest in HTML, and that still reach the tree builder between [`MAX_NESTING`] and
/// twice that many open elements: what holds a form, a table or a script of the page, and the
/// elements that change how the tokenizer reads what follows (leaving out `<svg>`, `<math>` or
/// `<template>` would turn markup into text or the reverse). Beyond twice the limit none passes.
const NESTING_WHEN_DEEP: &[&str] = &[
    "object", "table", "tr", "td", "th", "caption", "template", "svg", "math",
];
/// The parts of a table. In HTML they close the part that is open instead of nesting inside it, so
/// they pass a few levels beyond twice the limit, enough to finish the row and cell of the last
/// `<table>` that passed: a table without its cell would send the content that follows (a form, its
/// inputs) out of the table in front of it.
const TABLE_PARTS: &[&str] = &["tr", "td", "th", "caption"];
/// Start tags of [`LEAF_WHEN_DEEP`] that pass beyond twice the nesting limit, for one page. Each
/// scans the open elements (about 200 of them), so an unlimited number is a quadratic cost: 275 000
/// links below 5 000 `<div>` took a minute. A page that wants more than this beyond depth 200
/// loses the rest of them, and the parse is reported as incomplete.
const DEEP_LEAF_BUDGET: usize = 20_000;
/// Levels above twice the limit that [`TABLE_PARTS`] may reach (`tbody`, `tr`, `td` below a table).
const TABLE_PART_ROOM: usize = 4;
/// Elements that do not nest in HTML (a second `<a>` closes the first, a second `<form>` is
/// ignored, a raw text element holds text only), so they pass at any depth as long as the current
/// element is in the HTML namespace; this is what harvesting needs after 200 unclosed `<object>`.
/// `<form>` also needs room below the limit: inside `<template>` forms do nest. Inside `<svg>` an
/// `<a>` does nest, hence the namespace check.
const LEAF_WHEN_DEEP: &[&str] = &[
    "a", "area", "form", "input", "select", "textarea", "script", "style", "title", "xmp",
    "iframe", "noembed", "noframes", "plaintext", "noscript",
];

struct Limits<'a> {
    nesting: usize,
    /// See [`MAX_CPU`].
    cpu: Duration,
    /// Where the crawl ends, plus the grace time of one document (as for script analysis): the
    /// parse stops there as at its CPU limit (wall-clock time, since the crawl waits for the clock,
    /// not for the CPU).
    deadline: Option<std::time::Instant>,
    /// See [`MAX_COST`].
    cost: usize,
    /// Names kept beyond `nesting` in addition to [`NESTING_WHEN_DEEP`] and [`LEAF_WHEN_DEEP`].
    keep: &'a [&'a str],
}

type Handle = <HtmlTreeSink as TreeSink>::Handle;

/// The tree sink of `scraper` that also adds up what the tree costs where it is built: the tree
/// builder copies the attributes of an element each time it re-opens it, and adds the attributes of
/// a repeated `<html>` or `<body>` to the one element, so the number of nodes alone does not bound
/// memory (see [`MAX_COST`]). It also keeps an element to [`MAX_TAG_ATTRS`] attributes: the sink
/// inserts each new attribute into a sorted list, so the time of many repeated `<body Nz>` tags
/// grows with the square of their number.
struct Costed {
    inner: HtmlTreeSink,
    /// Estimated bytes of all attributes given to the tree.
    attr_cost: Cell<usize>,
    /// Attributes of tags that the tree did not keep, beyond [`MAX_TAG_ATTRS`].
    attrs_cut: Cell<usize>,
}

impl Costed {
    fn charge(&self, attrs: &[Attribute]) {
        let bytes: usize = attrs.iter().map(|a| ATTR_COST + a.value.len()).sum();
        self.attr_cost.set(self.attr_cost.get().saturating_add(bytes));
    }

    /// Estimated bytes of the tree so far.
    fn cost(&self) -> usize {
        let nodes = self.inner.0.borrow().tree.nodes().len();
        nodes
            .saturating_mul(NODE_COST)
            .saturating_add(self.attr_cost.get())
    }
}

impl TreeSink for Costed {
    type Output = Html;
    type Handle = <HtmlTreeSink as TreeSink>::Handle;
    type ElemName<'a> = Ref<'a, QualName>;

    fn finish(self) -> Html {
        self.inner.finish()
    }
    /// Stores nothing: scraper keeps every error in a list, a NUL byte makes two, and 10 MiB of
    /// them took 1.4 GB. Nothing in this crate reads the list.
    fn parse_error(&self, _msg: Cow<'static, str>) {}
    fn get_document(&self) -> Handle {
        self.inner.get_document()
    }
    fn elem_name<'a>(&'a self, target: &'a Handle) -> Ref<'a, QualName> {
        self.inner.elem_name(target)
    }
    fn create_element(
        &self,
        name: QualName,
        mut attrs: Vec<Attribute>,
        flags: ElementFlags,
    ) -> Handle {
        self.attrs_cut
            .set(self.attrs_cut.get() + attrs.len().saturating_sub(MAX_TAG_ATTRS));
        attrs.truncate(MAX_TAG_ATTRS);
        self.charge(&attrs);
        self.inner.create_element(name, attrs, flags)
    }
    fn create_comment(&self, text: StrTendril) -> Handle {
        self.inner.create_comment(text)
    }
    fn create_pi(&self, target: StrTendril, data: StrTendril) -> Handle {
        self.inner.create_pi(target, data)
    }
    fn append(&self, parent: &Handle, child: NodeOrText<Handle>) {
        self.inner.append(parent, child)
    }
    fn append_based_on_parent_node(
        &self,
        element: &Handle,
        prev_element: &Handle,
        child: NodeOrText<Handle>,
    ) {
        self.inner
            .append_based_on_parent_node(element, prev_element, child)
    }
    fn append_doctype_to_document(
        &self,
        name: StrTendril,
        public_id: StrTendril,
        system_id: StrTendril,
    ) {
        self.inner
            .append_doctype_to_document(name, public_id, system_id)
    }
    fn mark_script_already_started(&self, node: &Handle) {
        self.inner.mark_script_already_started(node)
    }
    fn get_template_contents(&self, target: &Handle) -> Handle {
        self.inner.get_template_contents(target)
    }
    fn same_node(&self, x: &Handle, y: &Handle) -> bool {
        self.inner.same_node(x, y)
    }
    fn set_quirks_mode(&self, mode: QuirksMode) {
        self.inner.set_quirks_mode(mode)
    }
    fn append_before_sibling(&self, sibling: &Handle, new_node: NodeOrText<Handle>) {
        self.inner.append_before_sibling(sibling, new_node)
    }
    fn add_attrs_if_missing(&self, target: &Handle, mut attrs: Vec<Attribute>) {
        let have = self
            .inner
            .0
            .borrow()
            .tree
            .get(*target)
            .and_then(|n| n.value().as_element().map(|e| e.attrs.len()))
            .unwrap_or(0);
        let room = MAX_TAG_ATTRS.saturating_sub(have);
        self.attrs_cut
            .set(self.attrs_cut.get() + attrs.len().saturating_sub(room));
        attrs.truncate(room);
        self.charge(&attrs);
        self.inner.add_attrs_if_missing(target, attrs)
    }
    fn remove_from_parent(&self, target: &Handle) {
        self.inner.remove_from_parent(target)
    }
    fn reparent_children(&self, node: &Handle, new_parent: &Handle) {
        self.inner.reparent_children(node, new_parent)
    }
}

/// Collects every handle the tree builder holds (the open elements, the active formatting elements
/// and a few pointers), see [`Guard::stack_depth`].
struct Collect(RefCell<Vec<Handle>>);

impl Tracer for Collect {
    type Handle = Handle;
    fn trace_handle(&self, node: &Handle) {
        self.0.borrow_mut().push(*node);
    }
}

#[derive(Default)]
struct State {
    /// Open elements after the last token that changed them (see [`Guard::stack_depth`]).
    depth: usize,
    nodes: usize,
    /// An end tag may have closed elements since `depth` was measured: it is measured again before
    /// it decides about a start tag, and only when it could make a difference.
    stale: bool,
    /// Start tags passed on, by name, less the end tags passed on: an end tag of a name with none
    /// open is left out beyond the limit (the tree builder would insert an empty element for a
    /// stray `</p>` or `</br>`, and scan its stack for the others). Only an estimate: the tree
    /// builder closes elements by itself, which leaves the count too high, never too low.
    open: HashMap<LocalName, usize>,
    /// Start tags left out, by name: their end tags are left out too, so they cannot close a
    /// real element.
    left_out: HashMap<LocalName, usize>,
    dropped: usize,
    /// The tree builder answered the last start tag it was given with "read raw text now" (the
    /// tokenizer switched to text for `<script>`, `<iframe>`, `<textarea>` and the like): the next
    /// tag the tokenizer produces is the end tag that ends that text. It always reaches the tree
    /// builder: left out, the next tag would meet a tree builder that still expects text, which
    /// aborts the process.
    awaiting_text_end: Option<LocalName>,
    /// `<plaintext>` was passed on: the tokenizer reads nothing but text to the end.
    plaintext: bool,
    /// The name of the last start tag passed on.
    last_start: Option<LocalName>,
    /// Where the last token ended in the page, as a byte offset (see [`Guard::note_token_end`]).
    last_end: usize,
    /// The tag that the tokenizer is reading, if it is a tag with attributes (see [`TagLex`]).
    lex: Option<TagLex>,
    /// Attributes of tags that were left out of the input (see [`Guard::flood`]).
    attrs_skipped: usize,
    /// The page was read by the lexer up to here.
    lex_seen: usize,
    /// A CDATA section of foreign content is open (see [`Guard::flood`]), and the page was
    /// searched for its end up to here.
    cdata: bool,
    cdata_seen: usize,
    /// The safety net (see [`Guard::stalled`]): where the stretch without a token that it counts
    /// starts, how far it has counted, and how many separators it has seen.
    net: (usize, usize, usize),
    /// The page was cut by the safety net, not by the cost limit.
    stalled: bool,
    /// The page was cut because the parse used up its CPU time (see [`MAX_CPU`]).
    timed_out: bool,
    /// The guard ended a tag in the middle of an attribute: the tokenizer will hand over that
    /// attribute with a value that the cut shortened, as the last one of the next tag. It is
    /// dropped.
    drop_last_attr: bool,
    /// Scratch for [`Guard::remaining`].
    parts: Vec<StrTendril>,
    seen_spa: bool,
    seen_data: bool,
    /// Start tags that passed beyond twice the nesting limit (see [`DEEP_LEAF_BUDGET`]).
    deep_leaf: usize,
    /// The cost limit was reached: nothing but the end of the document passes any more.
    cut: bool,
    handles: Vec<Handle>,
}

/// A token sink between the html5ever tokenizer and its tree builder. The tree builder scans its
/// stack of open elements for most tags (a `<div>` looks for an open `<p>`, an end tag for its
/// start tag), so time grows with the square of the nesting, and a page can make it create many
/// elements for few bytes. The guard asks the tree builder what is really open and in the tree
/// (not a second tag scanner that could disagree with the tokenizer) and:
///
/// - from [`Limits::nesting`] open elements on, leaves out every start tag but [`NESTING_WHEN_DEEP`] and [`LEAF_WHEN_DEEP`]
///   and the first tag per escalation marker kind (see [`HtmlMarkers`]), and the end tag of each
///   left-out start tag. The content between the tags stays, so links, forms and scripts inside
///   and after the hostile part are still found. Elements of the kept list are not left out
///   before twice the limit (a chain of `<a>` inside `<svg>`);
/// - from [`Limits::cost`] on, passes nothing but the end of the document: the page is cut.
///
/// Below both limits every token passes unchanged, so the tree equals an unbounded parse.
struct Guard<'a> {
    tb: TreeBuilder<Handle, Costed>,
    /// The input that the tokenizer has not read yet, and how much of the page has been put in it.
    queue: Rc<BufferQueue>,
    fed: Cell<usize>,
    limits: Limits<'a>,
    st: RefCell<State>,
    /// The page that is parsed, to look at the bytes of the token that the tokenizer is reading.
    html: &'a str,
}

impl<'a> Guard<'a> {
    fn new(html: &'a str, limits: Limits<'a>, queue: Rc<BufferQueue>) -> Self {
        Guard {
            html,
            queue,
            fed: Cell::new(0),
            tb: TreeBuilder::new(
                Costed {
                    inner: HtmlTreeSink::new(Html::new_document()),
                    attr_cost: Cell::new(0),
                    attrs_cut: Cell::new(0),
                },
                Default::default(),
            ),
            limits,
            st: RefCell::default(),
        }
    }

    /// Open elements as the tree builder holds them: the distinct handles of its open elements,
    /// active formatting elements, head and form pointer, without the document. Never less than
    /// the stack; more by the formatting elements already closed, at most a few.
    fn stack_depth(&self, st: &mut State) -> usize {
        let mut handles = std::mem::take(&mut st.handles);
        handles.clear();
        let collect = Collect(RefCell::new(handles));
        self.tb.trace_handles(&collect);
        let mut handles = collect.0.into_inner();
        handles.sort_unstable();
        handles.dedup();
        let depth = handles.len().saturating_sub(1);
        st.handles = handles;
        depth
    }

    /// Does this start tag reach the tree builder?
    fn admit(&self, st: &mut State, name: &LocalName, attrs: &[Attribute]) -> bool {
        let n = self.limits.nesting;
        if MARKER_ELEMENTS.contains(&&**name)
            && st.open.get(name).copied().unwrap_or(0) >= MAX_MARKER_ELEMENTS
        {
            st.dropped += 1;
            *st.left_out.entry(name.clone()).or_insert(0) += 1;
            return false;
        }
        if st.depth < n {
            return true;
        }
        if st.stale {
            st.stale = false;
            st.depth = self.stack_depth(st);
            if st.depth < n {
                return true;
            }
        }
        let (spa, data) = marker_kinds(attrs);
        let keeps_marker = (spa && !st.seen_spa) || (data && !st.seen_data);
        st.seen_spa |= spa;
        st.seen_data |= data;
        let nests = NESTING_WHEN_DEEP.contains(&&**name);
        let leaf = LEAF_WHEN_DEEP.contains(&&**name) || self.limits.keep.contains(&&**name);
        let below = st.depth < 2 * n;
        let in_html = !self.tb.adjusted_current_node_present_but_not_in_html_namespace();
        let kept = if !below && in_html && TABLE_PARTS.contains(&&**name) {
            st.depth < 2 * n + TABLE_PART_ROOM
        } else if below {
            nests || leaf
        } else {
            // Beyond twice the limit only what cannot add a level: in the HTML namespace, and a
            // form only while no more than `n` are open (inside `<template>` they nest).
            leaf && in_html
                && st.deep_leaf < DEEP_LEAF_BUDGET
                && (&**name != "form" || st.open.get(name).copied().unwrap_or(0) < n)
        };
        if kept {
            st.deep_leaf += usize::from(!below && !TABLE_PARTS.contains(&&**name));
            return true;
        }
        if keeps_marker && below {
            return true;
        }
        st.dropped += 1;
        // A slash on a start tag means nothing in HTML (`<div/>` opens a `div`), so only the void
        // elements have no end tag to leave out. In foreign content the slash is honoured, which
        // counts one end tag too many: harmless, it only leaves out an end tag that matches nothing.
        // A name that the tree builder does not know (a dynamic atom, that is, a long one) is kept
        // only when an element of that name is open (its end tag must not close that one): a name
        // kept for each left-out tag would stay in the global table of names, which grows with each
        // different name and slows every lookup (10 MiB of different names took 23 s). The end tag
        // of any other left-out name is left out because none of that name is open (see
        // `process_token`).
        if !VOID.contains(&&**name) && (!name.is_dynamic() || st.open.contains_key(name)) {
            *st.left_out.entry(name.clone()).or_insert(0) += 1;
        }
        false
    }
}

impl TokenSink for Guard<'_> {
    type Handle = Handle;

    fn process_token(&self, mut token: Token, line: u64) -> TokenSinkResult<Handle> {
        let mut st = self.st.borrow_mut();
        if let Token::TagToken(tag) = &mut token
            && std::mem::take(&mut st.drop_last_attr)
        {
            // See `State::drop_last_attr`. (A duplicate of an earlier name was never added, so this
            // may take an attribute that the tag had; the parse is reported as incomplete.)
            tag.attrs.pop();
        }
        if !matches!(token, Token::ParseError(_)) {
            // (A parse error is reported in the middle of a tag, not at the end of a token.)
            let before = st.last_end;
            st.last_end = self.fed.get().saturating_sub(self.remaining(&mut st));
            // The first text token of a CDATA section starts where `<![CDATA[` starts: from there
            // on nothing in it is a tag (see `Guard::in_cdata`). A NUL ends the token inside the
            // section, so the section can be open before the guard looks at the page.
            if !st.cdata && matches!(token, Token::CharacterTokens(_) | Token::NullCharacterToken) {
                let bytes = self.html.as_bytes();
                let start = Self::skip_empty_end_tags(
                    bytes,
                    Self::tag_start(bytes, before),
                    self.fed.get(),
                );
                if self.html.as_bytes()[start.min(self.html.len())..].starts_with(b"<![CDATA[")
                    && self
                        .tb
                        .adjusted_current_node_present_but_not_in_html_namespace()
                {
                    st.cdata = true;
                    st.cdata_seen = start;
                }
            }
            // The section ends at the first `]]>` before the end of this token. Looked for here as
            // well as between two chunks (see `Guard::in_cdata`): a second section can start in
            // the same chunk, and the end of the first must not close the state of the second.
            if st.cdata {
                let from = st.cdata_seen.saturating_sub(2);
                let to = st.last_end.min(self.html.len());
                if from < to
                    && self.html.as_bytes()[from..to]
                        .windows(3)
                        .any(|w| w == b"]]>")
                {
                    st.cdata = false;
                } else {
                    st.cdata_seen = st.cdata_seen.max(to);
                }
            }
        }
        let ends_text = matches!(token, Token::TagToken(_)) && st.awaiting_text_end.take().is_some();
        let is_end_tag = match &token {
            Token::EOFToken => false,
            _ if st.cut => return TokenSinkResult::Continue,
            Token::TagToken(tag) if tag.kind == TagKind::EndTag => {
                if ends_text {
                    if let Some(n) = st.open.get_mut(&tag.name).filter(|n| **n > 0) {
                        *n -= 1;
                    }
                    return self.pass(&mut st, token, line, true);
                }
                if let Some(n) = st.left_out.get_mut(&tag.name).filter(|n| **n > 0) {
                    *n -= 1;
                    st.dropped += 1;
                    return TokenSinkResult::Continue;
                }
                let open = st.open.get(&tag.name).copied().unwrap_or(0);
                if open == 0 && st.depth >= self.limits.nesting {
                    st.dropped += 1;
                    return TokenSinkResult::Continue;
                }
                match open {
                    0 => {}
                    // (No entry at zero: the name is not kept for nothing, see `admit`.)
                    1 => {
                        st.open.remove(&tag.name);
                    }
                    _ => {
                        st.open.insert(tag.name.clone(), open - 1);
                    }
                }
                true
            }
            Token::TagToken(tag) => {
                if !self.admit(&mut st, &tag.name, &tag.attrs) {
                    return TokenSinkResult::Continue;
                }
                st.last_start = Some(tag.name.clone());
                if !VOID.contains(&&*tag.name) {
                    *st.open.entry(tag.name.clone()).or_insert(0) += 1;
                }
                false
            }
            _ => false,
        };
        self.pass(&mut st, token, line, is_end_tag)
    }

    fn end(&self) {
        self.tb.end();
    }

    fn adjusted_current_node_present_but_not_in_html_namespace(&self) -> bool {
        self.tb
            .adjusted_current_node_present_but_not_in_html_namespace()
    }
}

impl Guard<'_> {
    /// Give `token` to the tree builder and update what the guard knows about the tree.
    fn pass(
        &self,
        st: &mut State,
        token: Token,
        line: u64,
        is_end_tag: bool,
    ) -> TokenSinkResult<Handle> {
        let result = self.tb.process_token(token, line);
        match result {
            TokenSinkResult::Continue
            | TokenSinkResult::Script(_)
            | TokenSinkResult::EncodingIndicator(_) => {}
            TokenSinkResult::Plaintext => st.plaintext = true,
            TokenSinkResult::RawData(_) => st.awaiting_text_end = st.last_start.clone(),
        }
        let nodes = self.tb.sink.inner.0.borrow().tree.nodes().len();
        if nodes != st.nodes {
            st.nodes = nodes;
            st.stale = false;
            st.depth = self.stack_depth(st);
        } else if is_end_tag {
            st.stale = true;
        }
        st.cut = st.stalled || st.timed_out || self.tb.sink.cost() >= self.limits.cost;
        result
    }

    /// Called between two chunks of the page, `fed` bytes of which the tokenizer has read. If it is
    /// in the middle of a tag that already has more than [`MAX_TAG_ATTRS`] attributes, returns what
    /// to give it instead of the rest of the tag: the text that ends the tag, and the offset where
    /// the page goes on. The attributes in between are left out (see [`parse_with`]).
    ///
    /// The tokenizer is known to be inside a tag when no token has ended since a `<` that starts a
    /// tag: the page from the end of the last token on is `<` and a letter (or `</` and a letter),
    /// and the tokenizer was reading ordinary text (not the text of `<script>` and the like, where
    /// only the end tag of that element is a tag). Comments, doctypes and the like start with `<!`
    /// or `<?`, so they are never taken for a tag. Where the last token ended is not always where
    /// the tag starts ([`Guard::tag_start`]), and in a CDATA section nothing is a tag.
    ///
    /// When no token has ended for a long stretch that is not a tag, a comment, a doctype or a
    /// CDATA section, and the stretch has many separators, the guard has lost the tokenizer: the
    /// page is cut there (see [`Guard::stalled`]).
    fn flood(&self, html: &str, fed: usize) -> Option<(String, usize)> {
        let mut st = self.st.borrow_mut();
        if st.plaintext || st.cut {
            return None;
        }
        let bytes = html.as_bytes();
        if self.in_cdata(&mut st, bytes, fed) {
            return None;
        }
        let first = Self::tag_start(bytes, st.last_end);
        let start = Self::skip_empty_end_tags(bytes, first, fed);
        if start != first {
            // The tokenizer gave no token for these: where the last token ended is the start of the
            // next tag from here on, or the next call would read all of them again.
            st.last_end = start;
        }
        if st.lex.as_ref().is_none_or(|lex| lex.start != start) {
            st.lex = None;
            let rest = bytes.get(start..fed)?;
            let skip = match rest {
                [b'<', c, ..] if c.is_ascii_alphabetic() => 1,
                [b'<', b'/', c, ..] if c.is_ascii_alphabetic() => 2,
                // Too short to tell, or a comment, a doctype, a processing instruction or a bogus
                // comment (they cost no more than their length), or a CDATA section.
                [] | [b'<'] | [b'<', b'/'] => return None,
                [b'<', b'!', ..] | [b'<', b'?', ..] | [b'<', b'/', ..] => {
                    if rest.starts_with(b"<![CDATA[")
                        && self
                            .tb
                            .adjusted_current_node_present_but_not_in_html_namespace()
                    {
                        st.cdata = true;
                        st.cdata_seen = start;
                    }
                    return None;
                }
                _ => return self.stalled(&mut st, bytes, start, fed),
            };
            if let Some(name) = &st.awaiting_text_end {
                // Only the end tag of the element whose text this is.
                let end = skip + name.len();
                let named = skip == 2
                    && rest.len() > end
                    && rest[2..end].eq_ignore_ascii_case(name.as_bytes())
                    && matches!(rest[end], b' ' | b'\t' | b'\n' | b'\r' | 0x0c | b'/' | b'>');
                if !named {
                    return None;
                }
            }
            let mut lex = TagLex {
                start,
                state: TagState::Name,
                attrs: 0,
            };
            if lex.advance(&rest[skip..]).is_some() {
                // The tokenizer disagrees: it has not ended this tag.
                return self.stalled(&mut st, bytes, start, fed);
            }
            st.lex = Some(lex);
            return self.skip_attrs(&mut st, html, fed);
        }
        let seen = st.lex_seen;
        let lex = st.lex.as_mut()?;
        if lex.advance(bytes.get(seen..fed)?).is_some() {
            st.lex = None;
            return self.stalled(&mut st, bytes, start, fed);
        }
        self.skip_attrs(&mut st, html, fed)
    }

    /// `start`, moved past each `</>` that follows: the tokenizer drops it without a token, like
    /// the text of a tag it has read.
    fn skip_empty_end_tags(bytes: &[u8], mut start: usize, fed: usize) -> usize {
        while bytes
            .get(start..fed)
            .is_some_and(|rest| rest.starts_with(b"</>"))
        {
            start += 3;
        }
        start
    }

    /// Where the tag that the tokenizer is reading starts, given where its last token ended. The
    /// tokenizer reports the end of a token a little off in two cases: after a CR it reports the
    /// CR and drops the LF that follows later, so the end points at the LF; and for `<<div` it
    /// reports the first `<` as text after it has read the second, so the end points past it.
    fn tag_start(bytes: &[u8], last_end: usize) -> usize {
        match (bytes.get(last_end.wrapping_sub(1)), bytes.get(last_end)) {
            (Some(b'\r'), Some(b'\n')) => last_end + 1,
            (Some(b'<'), Some(c)) if c.is_ascii_alphabetic() || matches!(c, b'/' | b'!' | b'?') => {
                last_end - 1
            }
            _ => last_end,
        }
    }

    /// Is the tokenizer inside a CDATA section of foreign content? There no `<` starts a tag, and
    /// a NUL ends a token in the middle of the section. The section is open from the `<![CDATA[`
    /// that the tokenizer read in foreign content (it asks the tree builder, as the tokenizer
    /// does) to the next `]]>`.
    fn in_cdata(&self, st: &mut State, bytes: &[u8], fed: usize) -> bool {
        if !st.cdata {
            return false;
        }
        // `<![CDATA[` itself ends with `[`, so no `]]>` can overlap its start.
        let from = st.cdata_seen.saturating_sub(2).min(fed);
        if bytes[from..fed].windows(3).any(|w| w == b"]]>") {
            st.cdata = false;
        }
        st.cdata_seen = fed;
        st.cdata
    }

    /// The safety net. The guard found no tag where the tokenizer is reading something that does
    /// not end: nothing that costs more than its length (text, comments, doctypes, CDATA and raw
    /// text end a token at least every chunk or never have attributes). When the stretch since the
    /// last token is long and full of separators, it may be a tag whose start the guard did not
    /// find, with attributes that the tokenizer compares pairwise: the page is cut here and the
    /// parse is reported as incomplete. A wrong start can cost content, with the warning, but no
    /// longer time.
    fn stalled(
        &self,
        st: &mut State,
        bytes: &[u8],
        start: usize,
        fed: usize,
    ) -> Option<(String, usize)> {
        if st.net.0 != start {
            st.net = (start, start, 0);
        }
        let from = st.net.1.min(fed);
        let separators = bytes[from..fed]
            .iter()
            .filter(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0c | b'"' | b'\''))
            .count();
        st.net.1 = fed;
        st.net.2 += separators;
        if fed - start >= NET_STRETCH && st.net.2 >= NET_SEPARATORS {
            st.cut = true;
            st.stalled = true;
        }
        None
    }

    /// The tag is cut off at more than [`MAX_TAG_ATTRS`] attributes: read on without giving the
    /// tokenizer anything, to the `>` that ends it. The attribute that the tokenizer is in the
    /// middle of is the one beyond the limit; the tree keeps only the first [`MAX_TAG_ATTRS`], so
    /// a value that the cut shortened is never kept.
    fn skip_attrs(&self, st: &mut State, html: &str, fed: usize) -> Option<(String, usize)> {
        st.lex_seen = fed;
        let lex = st.lex.as_ref()?;
        if lex.attrs <= MAX_TAG_ATTRS {
            return None;
        }
        let at = lex.state;
        let mut rest = lex.clone();
        let before = rest.attrs;
        let found = rest.advance(&html.as_bytes()[fed..]);
        // The tag ends as it ends on the page: `/>` closes the element of foreign content, `>`
        // does not. What the tokenizer has read of the tag decides how to leave its state.
        let slash = found.is_some() && rest.state == TagState::SelfClosing;
        let (prefix, suffix) = match (at, slash) {
            (TagState::DoubleQuoted, _) => ("\"", if slash { "/>" } else { ">" }),
            (TagState::SingleQuoted, _) => ("'", if slash { "/>" } else { ">" }),
            (TagState::Unquoted, _) => (" ", if slash { "/>" } else { ">" }),
            (TagState::BeforeAttrValue, _) => ("\"\" ", if slash { "/>" } else { ">" }),
            (TagState::SelfClosing, true) => ("", ">"),
            (TagState::SelfClosing, false) => (" ", ">"),
            (_, _) => ("", if slash { "/>" } else { ">" }),
        };
        // At least one: the attribute that was cut.
        st.attrs_skipped += (rest.attrs - before).max(1);
        st.drop_last_attr = matches!(
            at,
            TagState::AttrName
                | TagState::BeforeAttrValue
                | TagState::DoubleQuoted
                | TagState::SingleQuoted
                | TagState::Unquoted
        );
        st.lex = None;
        Some(match found {
            Some(i) => (format!("{prefix}{suffix}"), fed + i + 1),
            None => (String::new(), html.len()),
        })
    }

    /// Bytes of the page that the tokenizer has not read yet. The queue holds the unread part of
    /// the chunk, and a little text that the tokenizer gave back, in one or more pieces.
    fn remaining(&self, st: &mut State) -> usize {
        let mut total = 0;
        while let Some(part) = self.queue.pop_front() {
            total += part.len();
            st.parts.push(part);
        }
        while let Some(part) = st.parts.pop() {
            self.queue.push_front(part);
        }
        total
    }
}

/// The states of the HTML tokenizer inside a tag, after its name starts (HTML Standard, tokenizer
/// states "tag name" to "self-closing start tag").
#[derive(Clone, Copy, PartialEq, Eq)]
enum TagState {
    Name,
    BeforeAttrName,
    AttrName,
    AfterAttrName,
    BeforeAttrValue,
    DoubleQuoted,
    SingleQuoted,
    Unquoted,
    AfterQuoted,
    SelfClosing,
}

enum Step {
    Next,
    Reconsume,
    End,
}

/// Counts the attributes of the tag that the tokenizer is reading, by the same states. html5ever
/// compares each attribute name with all earlier names of its tag, and hands the tag over only at
/// its end, so a tag of many attributes costs time quadratic in their number before the guard sees
/// it (see [`Guard::flood`]). The lexer starts only where the tokenizer is known to start a tag
/// (see [`Guard::flood`]), so it needs no knowledge of comments, text or scripts.
#[derive(Clone)]
struct TagLex {
    /// Offset of the `<` in the page.
    start: usize,
    state: TagState,
    attrs: usize,
}

impl TagLex {
    fn step(&mut self, b: u8) -> Step {
        use TagState::*;
        let ws = matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0c);
        match self.state {
            Name => {
                if ws {
                    self.state = BeforeAttrName;
                } else if b == b'/' {
                    self.state = SelfClosing;
                } else if b == b'>' {
                    return Step::End;
                }
            }
            BeforeAttrName => {
                if ws {
                } else if b == b'/' || b == b'>' {
                    self.state = AfterAttrName;
                    return Step::Reconsume;
                } else {
                    self.attrs += 1;
                    self.state = AttrName;
                }
            }
            AttrName => {
                if ws || b == b'/' || b == b'>' {
                    self.state = AfterAttrName;
                    return Step::Reconsume;
                } else if b == b'=' {
                    self.state = BeforeAttrValue;
                }
            }
            AfterAttrName => {
                if ws {
                } else if b == b'/' {
                    self.state = SelfClosing;
                } else if b == b'=' {
                    self.state = BeforeAttrValue;
                } else if b == b'>' {
                    return Step::End;
                } else {
                    self.attrs += 1;
                    self.state = AttrName;
                }
            }
            BeforeAttrValue => {
                if ws {
                } else if b == b'"' {
                    self.state = DoubleQuoted;
                } else if b == b'\'' {
                    self.state = SingleQuoted;
                } else if b == b'>' {
                    return Step::End;
                } else {
                    self.state = Unquoted;
                }
            }
            DoubleQuoted => {
                if b == b'"' {
                    self.state = AfterQuoted;
                }
            }
            SingleQuoted => {
                if b == b'\'' {
                    self.state = AfterQuoted;
                }
            }
            Unquoted => {
                if ws {
                    self.state = BeforeAttrName;
                } else if b == b'>' {
                    return Step::End;
                }
            }
            AfterQuoted => {
                if ws {
                    self.state = BeforeAttrName;
                } else if b == b'/' {
                    self.state = SelfClosing;
                } else if b == b'>' {
                    return Step::End;
                } else {
                    self.state = BeforeAttrName;
                    return Step::Reconsume;
                }
            }
            SelfClosing => {
                if b == b'>' {
                    return Step::End;
                }
                self.state = BeforeAttrName;
                return Step::Reconsume;
            }
        }
        Step::Next
    }

    /// Read `bytes`; the index of the `>` that ends the tag, if it is among them.
    fn advance(&mut self, bytes: &[u8]) -> Option<usize> {
        let mut i = 0;
        while i < bytes.len() {
            match self.step(bytes[i]) {
                Step::Next => i += 1,
                Step::Reconsume => {}
                Step::End => return Some(i),
            }
        }
        None
    }
}

/// Which escalation markers of [`HtmlMarkers`] the start tag with `attrs` carries: `(spa, data
/// endpoint)`, the attributes that `markers_from_doc` selects.
fn marker_kinds(attrs: &[Attribute]) -> (bool, bool) {
    let (mut spa, mut data) = (false, false);
    for a in attrs {
        match &*a.name.local {
            "id" => spa |= matches!(&*a.value, "root" | "app"),
            "data-reactroot"
            | "ng-app"
            | "data-ng-app"
            | "data-server-rendered"
            | "data-vue"
            | "data-v-app"
            | "data-turbo" => spa = true,
            "data-endpoint" | "data-url" | "data-api" => data = true,
            _ => {}
        }
    }
    (spa, data)
}

/// Parse `html` like [`Html::parse_document`], bounded by [`Guard`]. Every place that parses page
/// text of unknown origin must call this and not the unbounded parse. `page` only names the page in
/// the one warning that a cut parse logs (see [`page_for_log`]).
pub fn parse_page(html: &str, page: &Url) -> Html {
    parse_page_keeping(html, page, &[])
}

/// What a bounded parse left out. Nothing is left out below the limits.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Report {
    /// The cost limit was reached: the rest of the page was not parsed.
    cut: bool,
    /// Start tags that did not reach the tree builder (nesting limit).
    tags: usize,
    /// Attributes of tags that were not kept (limit per tag).
    attrs: usize,
    /// Attributes that the guard took out of the page before the tokenizer read them.
    attrs_skipped: usize,
}

impl Report {
    fn complete(&self) -> bool {
        !self.cut && self.tags == 0 && self.attrs == 0
    }
}

/// [`parse_page`] for a caller that reads elements beyond what this module harvests: the start tags
/// named in `keep` (lower case) are not left out of a deeply nested page either.
pub fn parse_page_keeping(html: &str, page: &Url, keep: &[&str]) -> Html {
    parse_page_checked(html, page, keep).0
}

/// [`parse_page_keeping`], and whether the parse left nothing out: no tag beyond the nesting limit,
/// no attribute beyond the limit per tag, no part of the page beyond the cost limit. A reader that
/// states how sure it is (a verdict that something is not on the page) must lower it when this is
/// false.
pub fn parse_page_checked(html: &str, page: &Url, keep: &[&str]) -> (Html, bool) {
    let (doc, report) = parse_with(
        html,
        page,
        Limits {
            nesting: MAX_NESTING,
            cost: MAX_COST,
            keep,
            cpu: cpu_left(),
            deadline: crate::normalize::permit_deadline().map(|end| end + DEADLINE_GRACE),
        },
    );
    (doc, report.complete())
}

/// Bytes of the page given to the tokenizer at a time. The guard looks at the tokenizer between two
/// chunks (see [`Guard::flood`]): the larger the chunk, the more attributes a tag can collect
/// before that. 512 bytes hold at most 256 attributes.
const CHUNK: usize = 512;

fn parse_with(html: &str, page: &Url, limits: Limits<'_>) -> (Html, Report) {
    // One byte order mark at the start is dropped, as the tokenizer would; it must not drop one at
    // the start of every piece (`<` and U+FEFF is text, and the pieces cut a page anywhere).
    let html = html.strip_prefix('\u{feff}').unwrap_or(html);
    let queue = Rc::new(BufferQueue::default());
    let tokenizer = Tokenizer::new(
        Guard::new(html, limits, Rc::clone(&queue)),
        TokenizerOpts {
            discard_bom: false,
            ..Default::default()
        },
    );
    let guard = &tokenizer.sink;
    let clock = CpuClock::start();
    let mut checked = 0;
    let mut pos = 0;
    while pos < html.len() {
        let mut end = (pos + CHUNK).min(html.len());
        while !html.is_char_boundary(end) {
            end += 1;
        }
        guard.fed.set(end);
        queue.push_back(StrTendril::from(&html[pos..end]));
        while !matches!(tokenizer.feed(&queue), TokenizerResult::Done) {}
        pos = end;
        if guard.st.borrow().cut {
            break; // the rest of the page would not be passed on anyway
        }
        // A tag with more attributes than are kept: it ends here instead, and the page goes on
        // after its real end.
        if let Some((closer, resume)) = guard.flood(html, end) {
            guard.fed.set(resume);
            queue.push_back(StrTendril::from(closer.as_str()));
            while !matches!(tokenizer.feed(&queue), TokenizerResult::Done) {}
            pos = resume;
        }
        if guard.st.borrow().cut {
            break; // the safety net cut the page
        }
        if pos - checked >= CPU_CHECK {
            checked = pos;
            if clock.spent() >= guard.limits.cpu
                || guard
                    .limits
                    .deadline
                    .is_some_and(|end| std::time::Instant::now() >= end)
            {
                let mut st = guard.st.borrow_mut();
                st.cut = true;
                st.timed_out = true;
                break;
            }
        }
    }
    tokenizer.end();
    charge(clock.spent());
    let doc = guard.tb.sink.inner.0.replace(Html::new_document());
    let st = guard.st.borrow();
    let report = Report {
        cut: st.cut,
        tags: st.dropped,
        attrs: st.attrs_skipped + guard.tb.sink.attrs_cut.get(),
        attrs_skipped: st.attrs_skipped,
    };
    let left_out_attrs = report.attrs;
    if st.timed_out {
        tracing::warn!(
            page = %page_for_log(page),
            left_out_bytes = html.len() - pos.min(html.len()),
            cpu_limit_secs = guard.limits.cpu.as_secs_f64(),
            "html that took too much CPU time to parse: the page was cut there, the rest was not parsed"
        );
    } else if st.stalled {
        tracing::warn!(
            page = %page_for_log(page),
            left_out_bytes = html.len() - pos.min(html.len()),
            "html that could not be read as markup: the page was cut there"
        );
    } else if st.cut {
        tracing::warn!(
            page = %page_for_log(page),
            cost = guard.limits.cost,
            "html larger than the limit: the page was cut, the rest was not parsed"
        );
    } else if st.dropped > 0 {
        tracing::warn!(
            page = %page_for_log(page),
            left_out_tags = st.dropped,
            max_nesting = guard.limits.nesting,
            "html nested deeper than the limit: tags beyond it were left out of the parse"
        );
    } else if left_out_attrs > 0 {
        tracing::warn!(
            page = %page_for_log(page),
            left_out_attributes = left_out_attrs,
            max_attributes = MAX_TAG_ATTRS,
            "tag with more attributes than the limit: the rest of its attributes were left out"
        );
    }
    (doc, report)
}

/// The page for a log line. With `secretscan` the fixed redacted location, as `crawl.rs` logs it:
/// a page URL can itself be the secret. Otherwise the URL without credentials, query and fragment.
#[cfg(feature = "secretscan")]
pub(crate) fn page_for_log(_page: &Url) -> String {
    crate::secretscan::REDACTED_LOCATION.to_string()
}

#[cfg(not(feature = "secretscan"))]
pub(crate) fn page_for_log(page: &Url) -> String {
    let mut page = page.clone();
    let _ = page.set_username("");
    let _ = page.set_password(None);
    page.set_query(None);
    page.set_fragment(None);
    page.to_string()
}

/// Parse `html` once and harvest links, forms, inline/linked scripts, and escalation markers.
pub fn extract_page(html: &str, base: &Url) -> PageExtract {
    #[cfg(not(feature = "secretscan"))]
    let doc = parse_page(html, base);
    #[cfg(feature = "secretscan")]
    let (doc, complete) = parse_page_checked(html, base, &[]);
    // what a cut parse left out holds scripts that no walk reads
    #[cfg(feature = "secretscan")]
    let mut secret_data = crate::secretscan::LiteralScan { incomplete: !complete, ..Default::default() };
    // One limit for the addresses of all three (see `AddressBudget`).
    let mut budget = AddressBudget::default();
    let (scripts, script_srcs) = scripts_in(&doc, base, &mut budget, #[cfg(feature = "secretscan")] &mut secret_data);
    let links = links_in(&doc, base, &mut budget);
    let forms = forms_in(&doc, base, &mut budget);
    PageExtract {
        links,
        forms,
        scripts,
        script_srcs,
        markers: markers_from_doc(&doc),
        left_out: budget.left_out(),
        #[cfg(feature = "secretscan")]
        secret_data,
    }
}

/// Extract navigable links from `html`, resolved against `base`, deduped within the page by key.
pub fn extract_links(html: &str, base: &Url) -> Vec<Normalized> {
    links_from_doc(&parse_page(html, base), base)
}

/// Extract forms from `html`, resolving each `action` against `base` (EXTRACT-02).
pub fn extract_forms(html: &str, base: &Url) -> Vec<Form> {
    forms_from_doc(&parse_page(html, base), base)
}

pub(crate) fn links_from_doc(doc: &Html, base: &Url) -> Vec<Normalized> {
    links_in(doc, base, &mut AddressBudget::default())
}

fn links_in(doc: &Html, base: &Url, budget: &mut AddressBudget) -> Vec<Normalized> {
    // Selector is a constant literal → the parse cannot fail; unwrap is total.
    let selector = Selector::parse("a[href], area[href]").expect("static selector");

    let mut out: Vec<Normalized> = Vec::new();
    let mut seen = KeyIndex::default();
    for el in doc.select(&selector) {
        let Some(href) = el.value().attr("href") else {
            continue;
        };
        if let Some(n) = normalize(base, href)
            && !seen.contains(&n.key, |i| out[i].key == n.key)
            && budget.admit(n.fetch_url.as_str().len() + n.key.len())
        {
            seen.add(&n.key, out.len());
            out.push(n);
        }
    }
    out
}

pub(crate) fn forms_from_doc(doc: &Html, base: &Url) -> Vec<Form> {
    forms_in(doc, base, &mut AddressBudget::default())
}

#[cfg(test)]
thread_local! {
    /// The elements that [`forms_in`] looked at above inputs on this thread: its cost, which a
    /// test counts instead of timing it.
    static ANCESTOR_STEPS: Cell<usize> = const { Cell::new(0) };
}

fn forms_in(doc: &Html, base: &Url, budget: &mut AddressBudget) -> Vec<Form> {
    use scraper::Node;

    let mut out: Vec<Form> = Vec::new();
    let mut page_address: Option<Arc<str>> = None;
    let mut page_address_charged = false;
    // Index in `out` of each form. An input belongs to the nearest form around it, as a browser
    // assigns it: forms nest inside `<svg>` and `<template>`, and counting the input for each of
    // them multiplies the result by the depth. Every node the parser made is looked at, also one
    // that it took out of the document (a form before a `<frameset>`, as links are found there):
    // the forms first, so that every parent is known before its inputs.
    let mut index: HashMap<Handle, usize> = HashMap::new();
    // The form around an element that is no form (None: there is none): see below.
    let mut nearest: HashMap<Handle, Option<usize>> = HashMap::new();
    for node in doc.tree.nodes() {
        let Node::Element(el) = node.value() else {
            continue;
        };
        if el.name() != "form" {
            continue;
        }
        let method = el
            .attr("method")
            .map(|m| m.trim().to_ascii_uppercase())
            // a browser submits a form with any other method as GET (HTML standard)
            .filter(|m| matches!(m.as_str(), "GET" | "POST" | "DIALOG"))
            .unwrap_or_else(|| "GET".to_string());
        let action_raw = el.attr("action").unwrap_or("").trim();
        let action: Arc<str> = if action_raw.is_empty() {
            // An empty/absent action submits back to the page itself: one allocation for them all.
            page_address.get_or_insert_with(|| Arc::from(base.as_str())).clone()
        } else {
            base.join(action_raw)
                .map(|u| Arc::from(u.as_str()))
                .unwrap_or_else(|_| Arc::from(action_raw))
        };
        // The address of the page is one allocation for all the forms that share it: it is charged
        // with the first of them that is kept, a form with an action of its own with that action.
        let shares = action_raw.is_empty();
        let cost = if shares && page_address_charged {
            0
        } else {
            action.len()
        };
        if !budget.admit(cost) {
            continue;
        }
        page_address_charged |= shares;
        // `enctype` (lower-cased) — the multipart-form marker (UPLOAD-02). Absent → None.
        let enctype = el
            .attr("enctype")
            .map(|e| e.trim().to_ascii_lowercase())
            .filter(|e| !e.is_empty());
        index.insert(node.id(), out.len());
        out.push(Form {
            method,
            action,
            inputs: Vec::new(),
            enctype,
        });
    }
    for node in doc.tree.nodes() {
        let Node::Element(el) = node.value() else {
            continue;
        };
        if !matches!(el.name(), "input" | "select" | "textarea") {
            continue;
        }
        // The nearest form above, found once for each element between: a page of inputs under
        // 100 open elements is not 100 steps for each input.
        let mut chain = Vec::new();
        let mut found = None;
        for a in node.ancestors() {
            #[cfg(test)]
            ANCESTOR_STEPS.set(ANCESTOR_STEPS.get() + 1);
            if let Some(&form) = index.get(&a.id()) {
                found = Some(form);
                break;
            }
            if let Some(&known) = nearest.get(&a.id()) {
                found = known;
                break;
            }
            chain.push(a.id());
        }
        for id in chain {
            nearest.insert(id, found);
        }
        let Some(form) = found else {
            continue;
        };
        let kind = match el.name() {
            "select" => "select".to_string(),
            "textarea" => "textarea".to_string(),
            // <input> — the `type` attribute, defaulting to `text` per HTML.
            _ => el
                .attr("type")
                .map(|t| t.trim().to_ascii_lowercase())
                .filter(|t| !t.is_empty())
                .unwrap_or_else(|| "text".to_string()),
        };
        out[form].inputs.push(Input {
            name: el.attr("name").unwrap_or("").to_string(),
            kind,
            value: el.attr("value").map(str::to_string),
            placeholder: el.attr("placeholder").map(str::to_string),
        });
    }
    out
}

/// Harvest inline `<script>` bodies (non-empty) and resolved `<script src>` URLs in one pass.
fn scripts_in(
    doc: &Html,
    base: &Url,
    budget: &mut AddressBudget,
    #[cfg(feature = "secretscan")] data: &mut crate::secretscan::LiteralScan,
) -> (Vec<String>, Vec<Normalized>) {
    let sel = Selector::parse("script").expect("static selector");
    let mut inline: Vec<String> = Vec::new();
    let mut srcs: Vec<Normalized> = Vec::new();
    let mut seen = KeyIndex::default();
    for el in doc.select(&sel) {
        // A JSON/data manifest is not executable JS — leave it to the Tier-3 handlers.
        let ty = el
            .value()
            .attr("type")
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let is_data = ty.contains("json") || ty == "text/template" || ty == "application/ld+json";
        if let Some(src) = el.value().attr("src") {
            if let Some(n) = normalize(base, src)
                && !seen.contains(&n.key, |i| srcs[i].key == n.key)
                && budget.admit(n.fetch_url.as_str().len() + n.key.len())
            {
                seen.add(&n.key, srcs.len());
                srcs.push(n);
            }
            continue;
        }
        if is_data {
            // the script walk does not get it, so its text is read for credentials here
            #[cfg(feature = "secretscan")]
            {
                let text: String = el.children().filter_map(|c| c.value().as_text().map(|t| &**t)).collect();
                data.add_data_script(ty.contains("json"), &text, base.as_str());
            }
            continue;
        }
        // The text of this script alone: scripts nest inside `<svg>`, and the markup of the inner
        // ones is not what this one runs.
        let body: String = el
            .children()
            .filter_map(|c| c.value().as_text().map(|t| &**t))
            .collect();
        if !body.trim().is_empty() {
            inline.push(body);
        }
    }
    (inline, srcs)
}

/// Detect cheap escalation markers (SPA mount points, JSON manifests, data-endpoint attrs).
fn markers_from_doc(doc: &Html) -> HtmlMarkers {
    // A single combined selector per marker family; all literals → parse cannot fail.
    let spa_sel = Selector::parse(
        "#root, #app, [data-reactroot], [ng-app], [data-ng-app], [data-server-rendered], [data-vue], [data-v-app], [data-turbo]",
    )
    .expect("static selector");
    let json_sel = Selector::parse(r#"script[type="application/json"]"#).expect("static selector");
    let data_sel =
        Selector::parse("[data-endpoint], [data-url], [data-api]").expect("static selector");
    HtmlMarkers {
        spa: doc.select(&spa_sel).next().is_some(),
        json_scripts: doc.select(&json_sel).next().is_some(),
        data_endpoints: doc.select(&data_sel).next().is_some(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "secretscan")]
    fn secrets_of(html: &str) -> crate::secretscan::LiteralScan {
        extract_page(html, &Url::parse("https://fixture.invalid/page").unwrap()).secret_data
    }

    #[cfg(feature = "secretscan")]
    #[test]
    fn many_data_scripts_stay_within_one_pages_budget() {
        let html: String = (0..1000)
            .map(|n| {
                let token = ["ghp", "_", "Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op", &format!("{n:06}")].concat();
                format!(r#"<script type="application/json">{{"k":"{token}"}}</script>"#)
            })
            .collect();
        let found = secrets_of(&html);
        let base = "https://fixture.invalid/page";
        let cost: usize = found.hits.iter().map(|h| crate::secretscan::cost_of(&h.provider, base, h.value.expose().len())).sum();
        assert!(!found.hits.is_empty() && found.hits.len() < 1000);
        assert!(cost <= crate::secretscan::WORKER_BUDGET);
        assert!(found.partial && found.scripts == 0);
    }

    #[cfg(feature = "secretscan")]
    #[test]
    fn a_page_whose_parse_is_cut_is_noted() {
        let html = format!("{}<script>var a = 1;</script>", "<div>".repeat(MAX_NESTING * 3));
        assert!(secrets_of(&html).incomplete);
        assert!(!secrets_of("<div><script>var a = 1;</script></div>").incomplete);
    }

    /// A guard with nothing in it, for the rules that look at bytes only.
    fn guard_for(html: &str) -> Guard<'_> {
        Guard::new(
            html,
            Limits {
                nesting: MAX_NESTING,
                cost: MAX_COST,
                keep: &[],
                cpu: MAX_CPU,
            deadline: None,
            },
            Rc::new(BufferQueue::default()),
        )
    }

    #[test]
    fn the_safety_net_cuts_a_long_stretch_with_many_separators() {
        let html = " a".repeat(NET_STRETCH);
        let g = guard_for(&html);
        let mut st = State::default();
        g.stalled(&mut st, html.as_bytes(), 0, html.len());
        assert!(st.cut && st.stalled);
    }

    #[test]
    fn the_safety_net_counts_across_chunks() {
        let html = " a".repeat(NET_STRETCH);
        let g = guard_for(&html);
        let mut st = State::default();
        for fed in (CHUNK..=html.len()).step_by(CHUNK) {
            g.stalled(&mut st, html.as_bytes(), 0, fed);
        }
        assert!(st.stalled);
    }

    #[test]
    fn the_safety_net_leaves_long_values_and_short_stretches_alone() {
        // 5 MB of a data address: no separators. A short stretch with many: not long enough.
        for html in [
            "A".repeat(5 << 20),
            " a".repeat(NET_SEPARATORS),
            "a ".repeat(NET_STRETCH / 4),
        ] {
            let g = guard_for(&html);
            let mut st = State::default();
            g.stalled(&mut st, html.as_bytes(), 0, html.len());
            assert!(!st.cut && !st.stalled, "{}", html.len());
        }
    }

    #[test]
    fn extracts_and_normalizes_anchor_and_area_links() {
        let base = Url::parse("http://ex.com/dir/").unwrap();
        let html = r#"
            <html><body>
              <a href="a">rel</a>
              <a href="/b#frag">abs frag</a>
              <a href="mailto:x@y.com">mail</a>
              <a href="javascript:void(0)">js</a>
              <map><area href="../c?utm_source=z"></map>
              <a href="a">dup</a>
            </body></html>
        "#;
        let links = extract_links(html, &base);
        let keys: Vec<&str> = links.iter().map(|n| n.key.as_str()).collect();
        assert!(keys.contains(&"http://ex.com/dir/a"));
        assert!(keys.contains(&"http://ex.com/b")); // fragment stripped
        assert!(keys.contains(&"http://ex.com/c")); // relative resolved, tracking stripped
        assert!(!keys.iter().any(|k| k.contains("mailto")));
        assert!(!keys.iter().any(|k| k.contains("javascript")));
        // "a" appears twice but dedupes within the page.
        assert_eq!(
            keys.iter().filter(|k| **k == "http://ex.com/dir/a").count(),
            1
        );
    }

    #[test]
    fn a_form_with_another_method_is_submitted_as_get() {
        let base = Url::parse("http://ex.com/page").unwrap();
        let html = r#"<form method="delete" action="/a"></form><form method="put" action="/b"></form>
            <form method="patch" action="/c"></form><form method="dialog"></form><form method=" Post "></form>"#;
        let methods: Vec<String> = extract_page(html, &base).forms.into_iter().map(|f| f.method).collect();
        assert_eq!(methods, ["GET", "GET", "GET", "DIALOG", "POST"]);
    }

    #[test]
    fn extracts_form_method_action_and_typed_inputs() {
        let base = Url::parse("http://ex.com/page").unwrap();
        let html = r#"
            <form method="post" action="/submit">
              <input type="text" name="user">
              <input type="password" name="pass">
              <input type="hidden" name="csrf">
              <input name="noattrtype">
              <select name="role"><option>a</option></select>
              <textarea name="bio"></textarea>
            </form>
            <form action=""><input type="search" name="q"></form>
        "#;
        let forms = extract_page(html, &base).forms;
        assert_eq!(forms.len(), 2);

        let f = &forms[0];
        assert_eq!(f.method, "POST");
        assert_eq!(&*f.action, "http://ex.com/submit"); // resolved against page base
        let got: Vec<(&str, &str)> = f
            .inputs
            .iter()
            .map(|i| (i.name.as_str(), i.kind.as_str()))
            .collect();
        assert_eq!(
            got,
            vec![
                ("user", "text"),
                ("pass", "password"),
                ("csrf", "hidden"),
                ("noattrtype", "text"), // <input> with no type defaults to text
                ("role", "select"),
                ("bio", "textarea"),
            ]
        );

        // Missing method → GET; empty action → the page URL itself.
        assert_eq!(forms[1].method, "GET");
        assert_eq!(&*forms[1].action, "http://ex.com/page");
        assert_eq!(
            forms[1].inputs,
            vec![Input {
                name: "q".into(),
                kind: "search".into(),
                value: None,
                placeholder: None,
            }]
        );
    }

    #[test]
    fn extracts_input_value_and_placeholder_attrs() {
        let base = Url::parse("http://ex.com/page").unwrap();
        let html = r#"
            <form method="post" action="/submit">
              <input type="text" name="user" value="preset">
              <input type="email" name="email" placeholder="you@example.com">
              <input type="text" name="bare">
            </form>
        "#;
        let inputs = &extract_page(html, &base).forms[0].inputs;
        assert_eq!(inputs[0].value.as_deref(), Some("preset"));
        assert_eq!(inputs[0].placeholder, None);
        assert_eq!(inputs[1].placeholder.as_deref(), Some("you@example.com"));
        assert_eq!(inputs[1].value, None);
        assert_eq!(inputs[2].value, None);
        assert_eq!(inputs[2].placeholder, None);
    }
    #[test]
    fn cutting_nesting_logs_one_line_without_the_query() {
        use std::io::Write;
        use std::sync::{Arc, Mutex};
        #[derive(Clone, Default)]
        struct Buf(Arc<Mutex<Vec<u8>>>);
        impl Write for Buf {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let base = Url::parse("http://ex.com/p?token=hunter2").unwrap();
        let html = format!("{}<a href='/x'>x</a>", "<div>".repeat(5 * MAX_NESTING));
        // A callsite that another test thread registers at the same moment can stay disabled for
        // the process; that only drops the line, so retry until it shows.
        let log = (0..50)
            .map(|_| {
                let buf = Buf::default();
                let sink = buf.clone();
                let sub = tracing_subscriber::fmt()
                    .with_writer(move || sink.clone())
                    .with_ansi(false)
                    .finish();
                tracing::subscriber::with_default(sub, || {
                    assert_eq!(extract_links(&html, &base).len(), 1);
                });
                let bytes = buf.0.lock().unwrap().clone();
                String::from_utf8(bytes).unwrap()
            })
            .find(|log| !log.is_empty())
            .unwrap_or_default();
        assert_eq!(log.matches("WARN").count(), 1, "{log}");
        #[cfg(not(feature = "secretscan"))]
        assert!(log.contains("page=http://ex.com/p "), "{log}");
        #[cfg(feature = "secretscan")]
        assert!(
            log.contains(crate::secretscan::REDACTED_LOCATION) && !log.contains("ex.com"),
            "{log}"
        );
        assert!(!log.contains("hunter2"), "{log}");
    }

    /// An ordinary page: random mix of structure, formatting, misnesting, raw text and comments,
    /// at most about 40 open elements. xorshift with a fixed seed, so the pages are the same on every run.
    fn ordinary_page(seed: u64) -> String {
        let mut x = seed | 1;
        let mut next = move |n: usize| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x % n as u64) as usize
        };
        const OPEN: &[&str] = &[
            "<div>",
            "<span>",
            "<b>",
            "<i>",
            "<p>",
            "<ul>",
            "<li>",
            "<table>",
            "<tr>",
            "<td>",
            "<a href='/a'>",
            "<form action='/f'>",
            "<svg>",
            "<select>",
            "<h2>",
            "<em>",
            "<font x=1>",
        ];
        const LEAF: &[&str] = &[
            "text ",
            "<br>",
            "<img src=x alt=>",
            "<!-- c -->",
            "<input name=n>",
            "<hr>",
            "<script>var a='<b>';</script>",
            "<textarea><i></textarea>",
            "<style>a>b{}</style>",
            "<noscript><!--</noscript>",
            "&amp; &lt;",
            "<title>t</title>",
            "<a href=/l>l</a>",
        ];
        const CLOSE: &[&str] = &[
            "</b>", "</p>", "</i>", "</div>", "</a>", "</td>", "</li>", "</form>",
        ];
        let mut out = String::from("<html><body>");
        let mut open = 0usize;
        for _ in 0..400 {
            match next(6) {
                0 | 1 if open < 40 => {
                    out.push_str(OPEN[next(OPEN.len())]);
                    open += 1;
                }
                2 | 3 => out.push_str(LEAF[next(LEAF.len())]),
                4 => out.push_str(CLOSE[next(CLOSE.len())]),
                _ if open > 0 => {
                    out.push_str("</div>");
                    open -= 1;
                }
                _ => {}
            }
        }
        out
    }

    #[test]
    fn ordinary_pages_give_the_tree_of_an_unbounded_parse() {
        let base = Url::parse("http://ex.com/").unwrap();
        for seed in 1..=300u64 {
            let html = ordinary_page(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
            assert_eq!(
                parse_page(&html, &base).html(),
                Html::parse_document(&html).html(),
                "seed {seed}: {html}"
            );
        }
    }

    #[test]
    fn a_page_over_the_node_limit_is_cut_and_the_warning_says_so() {
        let base = Url::parse("http://ex.com/").unwrap();
        let html = format!("{}<a href='/late'>l</a>", "<p>x".repeat(1_000));
        let limits = |nodes: usize| Limits {
            nesting: MAX_NESTING,
            cost: nodes.saturating_mul(NODE_COST),
            keep: &[],
            cpu: MAX_CPU,
            deadline: None,
        };
        // Without the limit the late link is found; with it the parse stops and keeps what it built.
        let whole = parse_with(&html, &base, limits(usize::MAX)).0;
        let cut = parse_with(&html, &base, limits(100)).0;
        let sel = Selector::parse("a[href]").unwrap();
        assert_eq!(whole.select(&sel).count(), 1);
        assert_eq!(cut.select(&sel).count(), 0);
        let p = Selector::parse("p").unwrap();
        let built = cut.select(&p).count();
        assert!((40..=100).contains(&built), "{built} paragraphs built");
        let log = capture_log(|| {
            parse_with(&html, &base, limits(100));
        });
        assert_eq!(log.matches("WARN").count(), 1, "{log}");
        assert!(log.contains("the page was cut"), "{log}");
    }

    /// A page that takes seconds to parse below the limits: 90 open `<div>`, then `<hr>` (each
    /// scans the open elements), and a link after it.
    fn slow_page() -> String {
        format!(
            "{}{}<a href='/late'>l</a>",
            "<div>".repeat(90),
            "<hr>".repeat(100_000)
        )
    }

    #[test]
    fn a_parse_that_uses_up_its_cpu_time_is_cut_and_the_warning_says_so() {
        let base = Url::parse("http://ex.com/").unwrap();
        let html = slow_page();
        let limits = |cpu: Duration| Limits {
            nesting: MAX_NESTING,
            cost: MAX_COST,
            keep: &[],
            cpu,
            deadline: None,
        };
        let sel = Selector::parse("a[href]").unwrap();
        let (whole, report) = parse_with(&html, &base, limits(Duration::from_secs(600)));
        assert!(report.complete());
        assert_eq!(whole.select(&sel).count(), 1);
        let (cut, report) = parse_with(&html, &base, limits(Duration::from_millis(30)));
        assert!(!report.complete() && report.cut);
        assert_eq!(cut.select(&sel).count(), 0, "the late link was read");
        // What was read stays: the `<div>` of the page are in the tree.
        let div = Selector::parse("div").unwrap();
        assert!(
            cut.select(&div).count() >= 90,
            "the part that was read is gone"
        );
        let log = capture_log(|| {
            parse_with(&html, &base, limits(Duration::from_millis(30)));
        });
        assert_eq!(log.matches("WARN").count(), 1, "{log}");
        assert!(log.contains("CPU time"), "{log}");
    }

    #[test]
    fn the_cpu_clock_falls_back_to_the_wall_clock_and_never_fails() {
        // A clock that has no CPU time (a missing file, or 0) counts wall-clock time.
        let clock = CpuClock::with_reader(|| None);
        std::thread::sleep(Duration::from_millis(20));
        assert!(clock.spent_with(|| None) >= Duration::from_millis(20));
        let clock = CpuClock::with_reader(|| Some(Duration::ZERO));
        std::thread::sleep(Duration::from_millis(20));
        assert!(clock.spent_with(|| Some(Duration::ZERO)) >= Duration::from_millis(20));
        // A clock that has it counts the difference, whatever the wall clock says.
        let clock = CpuClock::with_reader(|| Some(Duration::from_secs(5)));
        assert_eq!(
            clock.spent_with(|| Some(Duration::from_secs(7))),
            Duration::from_secs(2)
        );
        // The first read of a new thread is 0 and the thread has used nothing yet: not a failure.
        let clock = CpuClock::with_reader(|| Some(Duration::ZERO));
        assert_eq!(
            clock.spent_with(|| Some(Duration::from_millis(3))),
            Duration::from_millis(3)
        );
    }

    /// A random sequence of `tokens` pieces of markup: start tags (also self-closing and with
    /// attributes), end tags, text, comments and CDATA, over the names that change how the
    /// tokenizer or the tree builder read what follows (raw text and RCDATA elements, `plaintext`,
    /// `noscript`, `template`, foreign content, `select`, tables, `frameset`). xorshift with a fixed
    /// seed, so the pages are the same on every run.
    fn random_markup(seed: u64, tokens: usize) -> String {
        const NAMES: &[&str] = &[
            "div", "span", "p", "b", "i", "a", "form", "input", "select", "option", "optgroup",
            "textarea", "script", "style", "title", "xmp", "iframe", "noembed", "noframes",
            "plaintext", "noscript", "template", "svg", "math", "mi", "annotation-xml",
            "foreignObject", "desc", "path", "table", "caption", "colgroup", "col", "tbody",
            "tr", "td", "th", "frameset", "frame", "object", "ruby", "rt", "li", "h1", "button",
            "img", "br", "hr", "body", "html", "head", "base", "link", "meta", "marquee", "font",
        ];
        let mut x = seed | 1;
        let mut next = move |n: usize| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x % n as u64) as usize
        };
        let mut out = String::new();
        for _ in 0..tokens {
            let name = NAMES[next(NAMES.len())];
            match next(14) {
                0..=4 => out.push_str(&format!("<{name}>")),
                5 => out.push_str(&format!("<{name}/>")),
                6 => out.push_str(&format!("<{name} href=/h{} id=i{}>", next(9), next(9))),
                7 | 8 => out.push_str(&format!("</{name}>")),
                9 => out.push_str("text "),
                10 => out.push_str("<!-- c -->"),
                11 => out.push_str("<![CDATA[x]]>"),
                12 => out.push_str(&format!("<{name} a=1 b='2' c>")),
                _ => out.push_str("&amp;<"),
            }
        }
        out
    }

    #[test]
    fn random_markup_below_the_limit_gives_the_tree_of_an_unbounded_parse() {
        let base = Url::parse("http://ex.com/").unwrap();
        for seed in 1..=3000u64 {
            let html = random_markup(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15), 60);
            assert_eq!(
                parse_page(&html, &base).html(),
                Html::parse_document(&html).html(),
                "seed {seed}: {html}"
            );
        }
    }

    /// The tokenizer and the tree builder must agree on what the guard leaves out. A panic of the
    /// tree builder ends the process in a release build, and with it every report of the crawl.
    #[test]
    fn random_markup_above_the_limit_never_panics() {
        let base = Url::parse("http://ex.com/").unwrap();
        for nesting in [1, 3, 6] {
            for seed in 1..=4000u64 {
                let html = random_markup(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15), 150);
                let limits = Limits {
                    nesting,
                    cost: MAX_COST,
                    keep: &["img"],
                    cpu: MAX_CPU,
            deadline: None,
                };
                let done = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    parse_with(&html, &base, limits);
                }));
                assert!(done.is_ok(), "nesting {nesting}, seed {seed}: {html}");
            }
        }
    }

    /// html-v1-7 and its cost: harvested tags beyond twice the nesting limit pass, but only
    /// [`DEEP_LEAF_BUDGET`] of them, counted rather than timed.
    #[test]
    fn leaf_tags_beyond_twice_the_nesting_limit_are_limited_in_number() {
        let base = Url::parse("http://ex.com/").unwrap();
        let extra = 500;
        let html = format!(
            "{}{}<p id=tail>",
            "<object>".repeat(2 * MAX_NESTING + 5),
            "<a href=/x>x</a>".repeat(DEEP_LEAF_BUDGET + extra)
        );
        let (doc, report) = parse_with(&html, &base, default_limits(&[]));
        let a = Selector::parse("a").unwrap();
        assert_eq!(doc.select(&a).count(), DEEP_LEAF_BUDGET);
        assert!(report.tags >= 2 * extra, "start and end tags of the links left out: {}", report.tags);
        assert!(!report.complete());
    }

    /// Elements (by name) and text of `doc`, in document order, without attributes.
    fn skeleton(doc: &Html) -> Vec<String> {
        doc.tree
            .root()
            .descendants()
            .filter_map(|n| match n.value() {
                scraper::Node::Element(e) => Some(format!("<{}>", e.name())),
                scraper::Node::Text(t) => Some(t.to_string()),
                _ => None,
            })
            .collect()
    }

    /// One attribute of a tag, in one of the syntaxes of the tokenizer states, and the text that
    /// separates it from the next.
    fn random_attribute(i: usize, next: &mut impl FnMut(usize) -> usize) -> String {
        let (attr, quoted) = match next(7) {
            0 => (format!("n{i}"), false),
            1 => (format!("n{i}=v"), false),
            2 => (format!("n{i}=\"a > b / c = d <e> 'f'\""), true),
            3 => (format!("n{i}='x \"y\" > z'"), true),
            4 => (format!("n{i}=a/b?c=d"), false),
            5 => (format!("n{i} = \"sp\""), true),
            _ => (format!("n{i}=\"\""), true),
        };
        // Whitespace, or after a quoted value also a slash or nothing at all.
        let sep = [" ", "\n", "\t", "  ", "/", ""][next(if quoted { 6 } else { 4 })];
        format!("{attr}{sep}")
    }

    /// A tag with more attributes than are kept, in every syntax, at every offset to the chunks of
    /// the page: the rest of the page must be what an unbounded parse gives, and the element keeps
    /// the first [`MAX_TAG_ATTRS`] attributes (the lexer ends the tag where the tokenizer does).
    #[test]
    fn a_tag_with_too_many_attributes_ends_where_the_tokenizer_ends_it() {
        let base = Url::parse("http://ex.com/").unwrap();
        let mut skipped_before_the_tokenizer = 0;
        for seed in 1..=600u64 {
            let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
            let mut next = move |n: usize| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x % n as u64) as usize
            };
            let prefix = match next(3) {
                0 => String::new(),
                1 => "x".repeat(next(1500)),
                _ => "<p>t</p>".repeat(next(200)),
            };
            let end_tag = next(4) == 0;
            let n = MAX_TAG_ATTRS + 1 + next(300);
            let attrs: String = (0..n).map(|i| random_attribute(i, &mut next)).collect();
            let tag = if end_tag {
                format!("</i {attrs}>")
            } else {
                format!("<i id=flood {attrs}>")
            };
            let html = format!("{prefix}{tag}<p id=tail>tail</p><a href=/z>z</a>");
            let (ours, report) = parse_with(&html, &base, default_limits(&[]));
            skipped_before_the_tokenizer += usize::from(report.attrs_skipped > 0);
            let whole = Html::parse_document(&html);
            assert_eq!(skeleton(&ours), skeleton(&whole), "seed {seed}: {html}");
            let sel = Selector::parse("i[id=flood]").unwrap();
            if let (Some(a), Some(b)) = (ours.select(&sel).next(), whole.select(&sel).next()) {
                // The last attribute kept (`id` is the first, then `n0`..`n254`) may be cut short
                // where the guard ended the tag: its name can be a prefix (`n`, or a name that
                // exists and so is dropped) and its value a prefix of the real one.
                let last = format!("n{}", MAX_TAG_ATTRS - 2);
                let want = b.value().attrs().count().min(MAX_TAG_ATTRS);
                let got = a.value().attrs().count();
                assert!(got == want || got + 1 == want, "seed {seed}: {got} of {want}");
                for (name, value) in a.value().attrs() {
                    match b.value().attr(name) {
                        Some(whole) => assert!(
                            whole == value || (name == last && whole.starts_with(value)),
                            "seed {seed}: {name}"
                        ),
                        None => assert!(last.starts_with(name), "seed {seed}: {name}"),
                    }
                }
            }
        }
        // The guard took attributes out of the page itself in a good part of the cases (the rest
        // ended inside the chunk in which they passed the limit).
        assert!(
            skipped_before_the_tokenizer > 100,
            "{skipped_before_the_tokenizer} of 600"
        );
    }

    fn default_limits<'a>(keep: &'a [&'a str]) -> Limits<'a> {
        Limits {
            nesting: MAX_NESTING,
            cost: MAX_COST,
            keep,
            cpu: MAX_CPU,
            deadline: None,
        }
    }

    /// The inputs of a form are assigned with work that grows with their number, not with their
    /// number times their depth (7-11): the same 60,000 inputs, once at depth 1 and once under 95
    /// open elements. The work is counted as the ancestor steps of `forms_in`, so the load of the
    /// machine cannot change the result.
    #[test]
    fn the_inputs_of_a_form_cost_no_more_for_being_deep() {
        let base = Url::parse("http://ex.com/").unwrap();
        let inputs = "<input name=a>".repeat(60_000);
        let shallow = format!("<form>{inputs}</form>");
        let deep = format!("<form>{}{inputs}", "<div>".repeat(95));
        let steps = |html: &str| {
            let doc = parse_page(html, &base);
            ANCESTOR_STEPS.set(0);
            let forms = forms_from_doc(&doc, &base);
            assert_eq!(forms.len(), 1);
            assert_eq!(forms[0].inputs.len(), 60_000);
            ANCESTOR_STEPS.get()
        };
        // At depth 1 the form is the first step of each input. Under the 95 elements the first
        // input walks up to the form in 96 steps, and every later one stops at its parent.
        assert_eq!((steps(&shallow), steps(&deep)), (60_000, 96 + 59_999));
    }

    /// The text that `tracing` events of `f` write, retried because a callsite that another test
    /// thread registers at the same moment can stay disabled for the process.
    fn capture_log(f: impl Fn()) -> String {
        use std::io::Write;
        use std::sync::{Arc, Mutex};
        #[derive(Clone, Default)]
        struct Buf(Arc<Mutex<Vec<u8>>>);
        impl Write for Buf {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        (0..50)
            .map(|_| {
                let buf = Buf::default();
                let sink = buf.clone();
                let sub = tracing_subscriber::fmt()
                    .with_writer(move || sink.clone())
                    .with_ansi(false)
                    .finish();
                tracing::subscriber::with_default(sub, &f);
                let bytes = buf.0.lock().unwrap().clone();
                String::from_utf8(bytes).unwrap()
            })
            .find(|log| !log.is_empty())
            .unwrap_or_default()
    }
}
