//! No-browser default executor + guarded multi-field egress (EVO-04, EVO-09).
//!
//! The [`DefaultExecutor`] is the ESM's real, network-capable backend for the default (no
//! sidecar) build. It builds a gene pool from the discovered [`Form`]s (and, when the Tier-4
//! `jstier4_qjs` feature is on, from captured request endpoints), assigns each input a value via
//! the paper's value heuristics with **unique per-input tags** (EVO-04), and — when the GA hands
//! it a submit-bearing sequence — issues **one** multi-field form submit through the shared
//! [`Harness`] gate chain ([`Harness::submit_form_multi`]).
//!
//! **Send monopoly (ENGINE-02 / EVO-09).** This module never touches `reqwest` directly: every
//! request goes through `harness.submit_form_multi`, so all sends still originate in
//! `detect::harness`. The `send-monopoly` SMTC spec + the `evo_send_monopoly` source scan enforce
//! this (the only exception is the `#[cfg(feature = "test-bypass")]` control in `execute.rs`).
//!
//! **Gate-denied = NEUTRAL (EVO-09 / RT:BLOCKER-3).** On ANY `Err` from the gate chain (scope /
//! method / destructive / budget denial) the executor returns [`SequenceOutcome::default`] — a
//! fully neutral outcome (nothing submitted / revealed) with no request sent, so a denied
//! submission is never rewarded or penalized and never enters the Phase-16 dependency map.
//!
//! **Black-box R_submit oracle (Phase 16, EVO-05).** `evaluate` produces the raw five-proxy
//! [`SequenceOutcome`] observation vector — canary-echo (PRIMARY), redirect_3xx, success_2xx,
//! R_surface (novel forms/links, reusing [`extract_forms`]/[`extract_links`]) and R_state
//! (normalized-body novelty via the shared [`idor::normalize`]) — from the retained response.
//! Weighting into a scalar lives in [`super::fitness`]; all submission evidence is *inferred*
//! (black-box only — never the target DB/coverage).

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use url::Url;

use crate::detect::harness::{Harness, MultipartFile, ScanConfig};
use crate::detect::idor;
use crate::extract::{extract_forms, extract_links};
use crate::ratelimit::HostRateLimiter;
use crate::scope::Scope;
use crate::surface::{Form, Input};

use super::NavObservation;
use super::deps::ObservedRevealMap;
use super::execute::{Executor, SequenceOutcome, SubmitSignals};
use super::gene::{Action, ElementRef, Gene, Sequence};

// ── Egress policy ───────────────────────────────────────────────────────────────

/// Evo egress policy, populated from the CLI flags (`--evo-submit-forms`, `--evo-max-requests`).
///
/// `submit_forms` maps to the harness `allow_destructive` gate (POST/form-submission is
/// default-deny), and `max_requests` becomes evo's distinct `budget_max` sub-ceiling (0 =
/// unlimited) so evo egress cannot starve the detect budget (RT:MAJOR-12).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EvoEgressConfig {
    /// Permit POST/form submission (maps to `ScanConfig::allow_destructive`). Default `false`.
    pub submit_forms: bool,
    /// Evo request sub-ceiling (`ScanConfig::budget_max`); `0` = unlimited. Default `0`.
    pub max_requests: usize,
}

impl EvoEgressConfig {
    /// Build the evo-specific [`ScanConfig`]: `allow_destructive` follows `submit_forms`, and
    /// `budget_max` is the distinct evo sub-ceiling `max_requests` (0 = unlimited). Reuses the
    /// crawl scope, destructive blocklist, and a rate limiter (the same gate module as detect).
    pub fn to_scan_config(
        &self,
        scope: Scope,
        destructive_blocklist: Vec<String>,
        rate_limiter: HostRateLimiter,
    ) -> ScanConfig {
        let budget_max = self.max_requests;
        let initial = if budget_max == 0 {
            usize::MAX
        } else {
            budget_max
        };
        ScanConfig {
            scope,
            allow_destructive: self.submit_forms,
            destructive_blocklist,
            rate_limiter,
            budget: Arc::new(AtomicUsize::new(initial)),
            budget_max,
        }
    }
}

// ── Captured endpoints (feature-agnostic core input) ────────────────────────────

/// A submittable endpoint distilled from a Tier-4 capture — the feature-agnostic input to gene
/// building, so the core stays independent of the `jstier4_qjs` feature (which gates `qjs`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedEndpoint {
    /// HTTP method the captured call implied (upper-cased by the caller; default `GET`).
    pub method: String,
    /// The (possibly runtime-constructed) request URL.
    pub url: String,
}

impl CapturedEndpoint {
    /// Distil a Tier-4 `qjs::CapturedRequest` into a feature-agnostic endpoint. This is the ONLY
    /// place the qjs type is touched, gated behind the feature so the core stays feature-free.
    #[cfg(feature = "jstier4_qjs")]
    pub fn from_captured(c: &crate::qjs::CapturedRequest) -> Self {
        Self {
            method: c.method.clone(),
            url: c.url.clone(),
        }
    }
}

// ── Value heuristics (EVO-04) ───────────────────────────────────────────────────

/// The value class an input is filled with (the paper's `value`/`placeholder`/URL/email heuristic).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Class {
    Email,
    Url,
    Number,
    Generic,
}

/// Unique per-input value generator (EVO-04): each input consumes a monotonically increasing tag
/// `n`, so every filled value carries a distinct canary the Phase-16 reveal oracle can key on.
#[derive(Debug, Default)]
pub struct ValueGen {
    counter: usize,
}

impl ValueGen {
    /// Fresh generator starting at tag `0`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Classify an input by kind first, then placeholder/name hints (all lower-cased).
    fn classify(input: &Input) -> Class {
        let kind = input.kind.to_ascii_lowercase();
        if kind == "email" {
            return Class::Email;
        }
        if kind == "url" {
            return Class::Url;
        }
        if kind == "number" || kind == "tel" || kind == "range" {
            return Class::Number;
        }
        let hint = format!(
            "{} {}",
            input.name.to_ascii_lowercase(),
            input
                .placeholder
                .as_deref()
                .unwrap_or("")
                .to_ascii_lowercase()
        );
        // A placeholder that looks like an email address (`@`) is an email-typed guess.
        if hint.contains("email") || hint.contains("e-mail") || hint.contains('@') {
            Class::Email
        } else if hint.contains("url")
            || hint.contains("website")
            || hint.contains("http")
            || hint.contains("link")
        {
            Class::Url
        } else if hint.contains("phone")
            || hint.contains("number")
            || hint.contains("amount")
            || hint.contains("qty")
            || hint.contains("quantity")
            || hint.contains("age")
            || hint.contains("zip")
        {
            Class::Number
        } else {
            Class::Generic
        }
    }

    /// Next value for one input by precedence: existing non-empty `value` attribute →
    /// placeholder/name/kind class → generic tag. `{n}` is unique per input (EVO-04). Public so the
    /// P19 [`crate::evo::SidecarExecutor`] reuses the identical value heuristics + canary tags.
    pub fn value_for(&mut self, input: &Input) -> String {
        // 1. An existing `value` attribute wins verbatim (do not consume a tag).
        if let Some(v) = input.value.as_deref()
            && !v.is_empty()
        {
            return v.to_string();
        }
        let n = self.counter;
        self.counter += 1;
        // 2..4. Class-based value carrying a unique per-input tag.
        match Self::classify(input) {
            Class::Email => format!("esm{n}@example.com"),
            Class::Url => format!("http://example.com/esm{n}"),
            Class::Number => format!("{n}"),
            Class::Generic => format!("esm{n}"),
        }
    }
}

// ── Upload payload synthesis (UPLOAD-04) ─────────────────────────────────────────

/// A synthesized benign upload payload: fixed content + an `esm_upload{n}` canary filename.
///
/// Benign, non-executable (`.txt`), size-bounded ([`SynthUpload::MAX_BYTES`]), non-traversing
/// (no `../`, null byte, or double extension), and seed-deterministic — a pure function of the
/// file index `n`. The filename doubles as a **reveal canary** (full-token matched, like
/// [`ValueGen`]'s `esm{n}` tags); the content embeds the same token so a body-reflected upload
/// also echoes. No EICAR/webshell/attack payloads (out of scope for the black-box crawler).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SynthUpload {
    /// Synthesized filename, e.g. `esm_upload0.txt`.
    pub filename: String,
    /// Fixed benign file bytes.
    pub content: Vec<u8>,
    /// MIME derived from the filename via `mime_guess` (deterministic).
    pub mime: String,
}

impl SynthUpload {
    /// Hard cap on synthesized upload size — a REQUEST-side bound, distinct from the response-side
    /// [`crate::detect::harness`] `MAX_INJECTION_BODY_BYTES`. The fixed payload is tiny; the cap is
    /// asserted, never exceeded.
    pub const MAX_BYTES: usize = 4096;

    /// The pure, deterministic payload for a synthesized filename — reconstructs the bytes + MIME
    /// from an [`Action::Upload`] gene's stored filename at evaluate time (UPLOAD-04).
    pub fn for_filename(filename: &str) -> Self {
        let content = format!("evocrawl benign upload {filename}\n").into_bytes();
        debug_assert!(
            content.len() <= Self::MAX_BYTES,
            "synthesized upload exceeds the request cap"
        );
        let mime = mime_guess::from_path(filename)
            .first_or_octet_stream()
            .to_string();
        Self {
            filename: filename.to_string(),
            content,
            mime,
        }
    }
}

/// Monotonic, seed-deterministic synthesized-upload generator (mirrors [`ValueGen`]; UPLOAD-04).
///
/// Each file consumes a monotonically increasing tag `n`, yielding a distinct `esm_upload{n}.txt`
/// canary. Content + MIME are pure functions of `n`, so a fixed gene-pool traversal order yields
/// byte-identical payloads across runs.
#[derive(Debug, Default)]
pub struct UploadGen {
    counter: usize,
}

impl UploadGen {
    /// Fresh generator starting at tag `0`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Mint the next synthesized upload filename (the `esm_upload{n}` canary). The bytes/MIME are
    /// reconstructed from it deterministically via [`SynthUpload::for_filename`].
    pub fn next_filename(&mut self) -> String {
        let n = self.counter;
        self.counter += 1;
        format!("esm_upload{n}.txt")
    }

    /// Mint the next full synthesized payload (filename + bytes + MIME).
    pub fn next_upload(&mut self) -> SynthUpload {
        SynthUpload::for_filename(&self.next_filename())
    }
}

// ── Client-side taint markers (TAINT-01/04) ──────────────────────────────────────

/// The canonical client-side taint **sources** the sidecar seeds + tracks (TAINT-01), in a FIXED
/// order so marker minting is deterministic. The sidecar's `INIT_SCRIPT` switches on these exact
/// names when seeding each source; the core mints one high-entropy marker per name here.
pub const TAINT_SOURCES: &[&str] = &[
    "location",
    "referrer",
    "postMessage",
    "storage",
    "windowName",
];

/// v20.0 P114 (DOMSINK-01, ✎RT-M4 / ✎I-B1): the client-side taint **sources** that exist ONLY under
/// the off-by-default `dom-xss` feature — chained onto [`TAINT_SOURCES`] in [`mint_markers`]. It is a
/// NAMED, `#[cfg]`-gated `static` (NOT cfg-attributed literals inside the anonymous-`.rodata`
/// `TAINT_SOURCES` const, which would be nm-invisible AND would change default `.rodata`): a `static`
/// emits an `nm` data symbol whereas a `const` is inlined and emits none (empirically verified), so
/// the nm cfg-coverage gate can enroll `DOM_XSS_TAINT_SOURCES` as PRESENT under `--features dom-xss`
/// and ABSENT from the default rlib — keeping the default `TAINT_SOURCES` a byte-unchanged 5-entry
/// const. The sidecar's `taint_seed_script`/`taint_nav_url` switch on these exact names.
#[cfg(feature = "dom-xss")]
pub static DOM_XSS_TAINT_SOURCES: &[&str] = &["cookie", "opener", "searchParams"];

/// A deterministic 64-bit mix (SplitMix64) — the same fixed constants Rust's own `SmallRng` uses.
/// Pure + portable (no platform hash), so a fixed seed yields identical marker bytes everywhere.
fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = x;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Seed-deterministic, high-entropy client-side **taint-marker** generator (TAINT-01/04; mirrors
/// [`ValueGen`]/[`UploadGen`]'s monotonic-canary discipline). Each canonical source consumes a
/// monotonically increasing index `n`; the marker is a pure function of `(seed, n)`, so a fixed run
/// seed yields byte-identical markers across runs. The token is `esmtaint{source}{n}` + 32 hex chars
/// of entropy — long enough that a sink match against the FULL marker can never be a short/low-entropy
/// substring collision (RT:MINOR-4).
#[derive(Debug)]
pub struct TaintGen {
    seed: u64,
    counter: usize,
}

impl TaintGen {
    /// A minted marker's high-entropy hex tail is 32 chars (two 64-bit words). A candidate flow
    /// match must contain the whole token, whose length always exceeds this floor (RT:MINOR-4).
    pub const MIN_ENTROPY_HEX: usize = 32;

    /// Fresh generator keyed on the run `seed` (EVO-03 determinism source).
    pub fn new(seed: u64) -> Self {
        Self { seed, counter: 0 }
    }

    /// Mint the next high-entropy marker for `source` — a pure function of `(seed, index)`.
    pub fn next_marker(&mut self, source: &str) -> String {
        let n = self.counter;
        self.counter += 1;
        let a = splitmix64(
            self.seed
                ^ (n as u64)
                    .wrapping_add(1)
                    .wrapping_mul(0x9E37_79B9_7F4A_7C15),
        );
        let b = splitmix64(a ^ 0xD1B5_4A32_D192_ED03);
        format!("esmtaint{source}{n}{a:016x}{b:016x}")
    }

    /// Mint the full seed-derived marker set: one marker per canonical [`TAINT_SOURCES`] entry, in
    /// order. This is the request-side taint channel the core hands the sidecar (TAINT-03).
    pub fn mint_markers(seed: u64) -> Vec<(String, String)> {
        let mut tg = Self::new(seed);
        // DEFAULT: the 5-entry shipped source set (byte-unchanged). Under `dom-xss`, chain the NAMED
        // `DOM_XSS_TAINT_SOURCES` extension (✎I-B1) — one marker minted per source, in fixed order.
        #[cfg(not(feature = "dom-xss"))]
        let sources: &[&str] = TAINT_SOURCES;
        #[cfg(feature = "dom-xss")]
        let sources: Vec<&str> = TAINT_SOURCES
            .iter()
            .copied()
            .chain(DOM_XSS_TAINT_SOURCES.iter().copied())
            .collect();
        sources
            .iter()
            .map(|src| (src.to_string(), tg.next_marker(src)))
            .collect()
    }
}

// ── Default executor ─────────────────────────────────────────────────────────────

/// The submit target (method + URL) a submit gene resolves to, keyed by the submit gene's ref.
#[derive(Debug, Clone)]
struct SubmitTarget {
    method: String,
    url: String,
    /// Whether this target is submitted as `multipart/form-data` (a file-upload form; UPLOAD-02).
    multipart: bool,
}

/// Response signals retained after a successful submit — the input to the Phase-16 R_submit /
/// reveal oracle. Black-box only (status / headers / final URL / body); never DB or coverage.
#[derive(Debug, Clone, Default)]
pub struct RetainedResponse {
    /// HTTP status of the submit response.
    pub status: u16,
    /// Retained response headers (see [`crate::detect::harness::HarnessResult::headers`]).
    pub headers: Vec<(String, String)>,
    /// Final request URL (see [`crate::detect::harness::HarnessResult::final_url`]).
    pub final_url: String,
    /// Response body (needed for canary-echo, R_surface extraction, and R_state novelty).
    pub body: String,
}

/// The no-browser executor: builds genes from forms/captures and drives multi-field form submits
/// through the shared harness gate chain.
pub struct DefaultExecutor {
    harness: Arc<Harness>,
    forms: Vec<Form>,
    value_gen: ValueGen,
    /// Seed-deterministic synthesized-upload generator for file inputs (UPLOAD-04).
    upload_gen: UploadGen,
    /// submit-gene ref → (method, url), populated by [`DefaultExecutor::gene_pool`].
    submit_targets: HashMap<String, SubmitTarget>,
    /// Last successful submit's retained response (stash for the oracle).
    last_response: Option<RetainedResponse>,
    /// Run-scoped surface-novelty set (form/URL keys already seen this run) → R_surface.
    seen_surface: HashSet<String>,
    /// Run-scoped state-novelty set (normalized response bodies seen this run) → R_state.
    seen_bodies: HashSet<String>,
    /// Reveal-map accumulated from observed side-effects (EVO-06), populated during evaluation.
    reveal_map: ObservedRevealMap,
    /// URLs surfaced in submit responses this run (extracted links), deduped in first-seen order
    /// (the P17 frontier feed). Distinct from `seen_surface` (which is a novelty *count* set).
    discovered_urls: Vec<String>,
    /// Forms surfaced in submit responses this run, deduped by (method, action) in first-seen order
    /// (P17 evo provenance for the enriched surface).
    discovered_forms: Vec<Form>,
    /// Per-submit navigation observations (EVO / paper §III-B-3) feeding `eliminate_navigating_genes`.
    nav_observations: Vec<NavObservation>,
    /// v15.0 DISCOVER-08: adapter registry (`capability_id` → adapter) for `Action::Invoke`
    /// realization at runtime. Empty by default; populated by [`register_adapter`]. The crawl
    /// coordinator builds + owns the registry (P85); P84 exposes it so the executor/engine path
    /// is independently testable.
    #[cfg(feature = "discover")]
    adapters: HashMap<String, Arc<dyn crate::protocol::ProtocolAdapter>>,
    /// v15.0 DISCOVER-08 (RT-13 / locked-constraint #7): the RESERVED discovery-budget partition
    /// realized `Action::Invoke` sends spend at the metered door — NEVER the shared detect budget.
    /// `new(0)` = unlimited by default (P84 coordinator-independent; the SCAN-SCOPED shared budget
    /// is P85). Installed per-instance via [`set_discovery_budget`].
    #[cfg(feature = "discover")]
    discovery_budget: super::discover::DiscoveryBudget,
    /// v15.0 DISCOVER-09: op-level reveal map accumulated from realize→`correlate` `EffectLink`s
    /// this run, exposed via [`Executor::observed_op_reveal`] to feed `Engine::run`'s op-pass.
    #[cfg(feature = "discover")]
    op_reveal_map: super::discover::ObservedOpRevealMap,
    /// v15.0 DISCOVER-10 (P85): the `RecoveredOperation` records `normalize`d from live
    /// realization observations this run (P84 counted them; the coordinator fold-back needs the
    /// actual records). Exposed via [`recovered_operations`](Self::recovered_operations). Deduped
    /// by `(adapter, id)` on insert so repeated realizations across generations don't inflate it.
    #[cfg(feature = "discover")]
    recovered_ops_detail: Vec<crate::protocol::RecoveredOperation>,
}

impl DefaultExecutor {
    /// Build an executor over `forms`, driving egress through `harness` (built with the
    /// evo-specific [`ScanConfig`] via [`EvoEgressConfig::to_scan_config`]).
    pub fn new(harness: Arc<Harness>, forms: Vec<Form>) -> Self {
        Self {
            harness,
            forms,
            value_gen: ValueGen::new(),
            upload_gen: UploadGen::new(),
            submit_targets: HashMap::new(),
            last_response: None,
            seen_surface: HashSet::new(),
            seen_bodies: HashSet::new(),
            reveal_map: ObservedRevealMap::new(),
            discovered_urls: Vec::new(),
            discovered_forms: Vec::new(),
            nav_observations: Vec::new(),
            #[cfg(feature = "discover")]
            adapters: HashMap::new(),
            #[cfg(feature = "discover")]
            discovery_budget: super::discover::DiscoveryBudget::new(0),
            #[cfg(feature = "discover")]
            op_reveal_map: super::discover::ObservedOpRevealMap::new(),
            #[cfg(feature = "discover")]
            recovered_ops_detail: Vec::new(),
        }
    }

    /// v15.0 DISCOVER-08: register a protocol adapter for `Action::Invoke` realization, keyed by
    /// its `capability_id`. The crawl coordinator builds + owns the registry (P85); P84 exposes
    /// this so the executor/engine realization path is independently testable.
    #[cfg(feature = "discover")]
    pub fn register_adapter(&mut self, adapter: Arc<dyn crate::protocol::ProtocolAdapter>) {
        self.adapters
            .insert(adapter.capability_id().to_string(), adapter);
    }

    /// v15.0 DISCOVER-08 (RT-13): install the RESERVED discovery-budget partition realized sends
    /// spend at the metered door (`0` ⇒ unlimited). Never draws from the shared detect budget.
    #[cfg(feature = "discover")]
    pub fn set_discovery_budget(&mut self, budget: super::discover::DiscoveryBudget) {
        self.discovery_budget = budget;
    }

    /// v15.0 DISCOVER-09: the op-level reveal map accumulated this run (from realize→`correlate`
    /// `EffectLink`s) — observability for tests + the coordinator.
    #[cfg(feature = "discover")]
    pub fn op_reveal_map(&self) -> &super::discover::ObservedOpRevealMap {
        &self.op_reveal_map
    }

    /// v15.0 DISCOVER-10 (P85): the operations `normalize`d from live realization observations
    /// this run — the coordinator folds these into the crawl frontier + detect-engine surface
    /// (`rest_operations` / `concrete_get_endpoints`). Read-only borrow.
    #[cfg(feature = "discover")]
    pub fn recovered_operations(&self) -> &[crate::protocol::RecoveredOperation] {
        &self.recovered_ops_detail
    }

    /// Build the gene pool (EVO-04): a `TypeText`/`Select` gene per named form input (value from
    /// the heuristics), a trailing `Submit` gene per form, plus a `Submit` gene per captured
    /// endpoint. Records each submit gene's `(method, url)` so [`Executor::evaluate`] can resolve
    /// the submit target. Feature-agnostic — the qjs path converts captures at the call boundary.
    pub fn gene_pool(&mut self, captures: &[CapturedEndpoint]) -> Vec<Gene> {
        self.submit_targets.clear();
        let mut genes: Vec<Gene> = Vec::new();

        for (i, form) in self.forms.iter().enumerate() {
            for input in &form.inputs {
                if input.name.is_empty() {
                    continue; // an unnamed control cannot be a submittable field
                }
                if input.kind.eq_ignore_ascii_case("file") {
                    // File input → an `Action::Upload` gene carrying the synthesized `esm_upload{n}`
                    // canary filename (UPLOAD-02). File inputs are NEVER mis-filled as urlencoded
                    // text; the bytes/MIME are reconstructed from the filename at evaluate time.
                    let filename = self.upload_gen.next_filename();
                    genes.push(Gene::new(
                        ElementRef::new(input.name.clone()),
                        Action::Upload,
                        Some(filename),
                    ));
                } else {
                    let action = if input.kind.eq_ignore_ascii_case("select") {
                        Action::Select
                    } else {
                        Action::TypeText
                    };
                    let value = self.value_gen.value_for(input);
                    genes.push(Gene::new(
                        ElementRef::new(input.name.clone()),
                        action,
                        Some(value),
                    ));
                }
            }
            let sref = format!("submit#{i}");
            self.submit_targets.insert(
                sref.clone(),
                SubmitTarget {
                    method: form.method.clone(),
                    url: form.action.to_string(),
                    multipart: form.is_multipart(),
                },
            );
            genes.push(Gene::new(ElementRef::new(sref), Action::Submit, None));
        }

        for (j, cap) in captures.iter().enumerate() {
            let sref = format!("capture#{j}");
            self.submit_targets.insert(
                sref.clone(),
                SubmitTarget {
                    method: cap.method.clone(),
                    url: cap.url.clone(),
                    // Tier-4 captured endpoints have no file-input concept → urlencoded path.
                    multipart: false,
                },
            );
            genes.push(Gene::new(ElementRef::new(sref), Action::Submit, None));
        }

        genes
    }

    /// The last successful submit's retained response signals (oracle stash), if any.
    pub fn last_response(&self) -> Option<&RetainedResponse> {
        self.last_response.as_ref()
    }

    /// The reveal-map accumulated from observed side-effects this run (EVO-06). Feeds
    /// [`super::dependency_ordered`]/[`super::mutate`]; live PM↔ESM wiring is Phase 17.
    pub fn reveal_map(&self) -> &ObservedRevealMap {
        &self.reveal_map
    }

    /// URLs surfaced in submit responses this run (deduped, first-seen order) — the frontier feed.
    pub fn discovered_urls(&self) -> &[String] {
        &self.discovered_urls
    }

    /// Forms surfaced in submit responses this run (deduped by method+action) — evo provenance.
    pub fn discovered_forms(&self) -> &[Form] {
        &self.discovered_forms
    }

    /// Per-submit navigation observations for `eliminate_navigating_genes` (paper §III-B-3).
    pub fn nav_observations(&self) -> &[NavObservation] {
        &self.nav_observations
    }

    /// R_surface: extract forms + links from a response `body` (reusing the shared
    /// [`extract_forms`]/[`extract_links`] harvesters — no second extractor) and count those not
    /// yet in the run-scoped `seen_surface` set. Returns `(new_surface, revealed)` where `revealed`
    /// is the newly-appeared interactable elements (new forms' named inputs) — the reveal-map edge.
    fn observe_surface(&mut self, body: &str, base: &Url) -> (usize, Vec<ElementRef>) {
        let mut new_surface = 0usize;
        let mut revealed: Vec<ElementRef> = Vec::new();
        // The forms and the links parse the same body: one budget for both.
        let _parse = crate::extract::ParseScope::enter();

        for form in extract_forms(body, base) {
            let key = format!("form\u{1f}{}\u{1f}{}", form.method, form.action);
            if self.seen_surface.insert(key) {
                new_surface += 1;
                // Retain the surfaced form as evo provenance (first-seen order).
                self.discovered_forms.push(form.clone());
                for input in &form.inputs {
                    if input.name.is_empty() {
                        continue;
                    }
                    let er = ElementRef::new(input.name.clone());
                    if !revealed.contains(&er) {
                        revealed.push(er);
                    }
                }
            }
        }
        for link in extract_links(body, base) {
            if self.seen_surface.insert(format!("url\u{1f}{}", link.key)) {
                new_surface += 1;
                // Retain the surfaced link URL as a frontier-feed seed (first-seen order).
                self.discovered_urls.push(link.fetch_url.to_string());
            }
        }
        (new_surface, revealed)
    }

    /// v15.0 DISCOVER-08/09: realize each `Action::Invoke` gene through the METERED discovery
    /// door and fold the discovery signal into the sequence outcome. For each Invoke:
    /// `realize_invoke_metered` (adapter TRAIT `synthesize` → `execute_for_discovery` → the
    /// metered `Harness` door, spending the RESERVED `DiscoveryBudget` — NEVER the shared detect
    /// budget, BLOCKER B1 fix) → observations; `adapter.normalize` → `recovered_ops` (+
    /// `inferred_schemas`); `adapter.correlate` → `EffectLink`s folded into `correlated_links`
    /// AND `self.op_reveal_map` (feeding `Engine::run`'s op-pass, DISCOVER-09). A realized op is
    /// CALIBRATED (FIT-01 primary — the Firm subset) iff a sent binding canary echoes full-token
    /// in a response. A gate-denied realization yields no observations ⇒ a NEUTRAL (zero)
    /// contribution. Net-free-testable; no concurrency.
    #[cfg(feature = "discover")]
    async fn realize_invokes(&mut self, invokes: &[Gene]) -> DiscoveryTally {
        let mut tally = DiscoveryTally::default();
        let mut miss_cache = std::collections::HashMap::new();
        for gene in invokes {
            let Some((adapter_id, _op_id)) = super::discover::parse_op_ref(&gene.element_ref)
            else {
                continue;
            };
            let Some(adapter) = self.adapters.get(adapter_id).cloned() else {
                continue;
            };
            let adapter_id = adapter_id.to_string();
            // v19.0 UNDOC-03/04a (P108/P109): a guessed candidate is routed to the Confirmed-witness
            // oracle — the REST calibrated differential (openapi) or the GraphQL type-error
            // differential (P109). Confirmed ⇒ the P107 quarantine LIFTS (credit calibrated_ops + fold
            // as a Guessed-tagged recovered op); UNCONFIRMED/DEGRADED ⇒ the P107 zero-credit path
            // (contributes nothing — a soft-404 / masked-error target must NOT false-confirm a guess).
            // Each oracle issues its OWN read-classified probes on the reserved DiscoveryBudget (the
            // SAME metered door), so a guessed gene is NOT sent through realize_invoke_metered here.
            if super::discover::gene_is_guessed(gene) {
                let confirmed = if adapter_id == "graphql" {
                    super::discover::undoc_graphql_oracle_confirm(
                        gene,
                        adapter.as_ref(),
                        &self.harness,
                        &self.discovery_budget,
                    )
                    .await
                } else {
                    super::discover::undoc_oracle_confirm(
                        gene,
                        &adapter_id,
                        &self.harness,
                        &self.discovery_budget,
                        &mut miss_cache,
                    )
                    .await
                };
                // UNDOC-02: a realized guessed probe is a novel-surface reveal (honest count, NOT
                // rewarded — the reward reads confirmed_undoc_ops only, so the B1 quarantine holds).
                tally.novel_undoc_ops += 1;
                if let Some(op) = confirmed {
                    tally.calibrated_ops += 1;
                    // UNDOC-02: the CONFIRMED-undocumented subset — the ONLY quantity w_novel_ops
                    // rewards (additive to w_discover's calibrated_ops steering).
                    tally.confirmed_undoc_ops += 1;
                    if !self
                        .recovered_ops_detail
                        .iter()
                        .any(|e| e.adapter == op.adapter && e.id == op.id)
                    {
                        tally.recovered_ops += 1;
                        self.recovered_ops_detail.push(op);
                    }
                }
                continue;
            }
            let observations = match super::discover::realize_invoke_metered(
                gene,
                adapter.as_ref(),
                &self.harness,
                &self.discovery_budget,
            )
            .await
            {
                Some(obs) => obs,
                None => continue,
            };
            // normalize → recovered ops (+ inferred schemas). P85: retain the op records (deduped
            // by (adapter, id)) so the coordinator can fold them into the detect surface + frontier.
            for obs in &observations {
                for op in adapter.normalize(obs) {
                    tally.recovered_ops += 1;
                    if op.inferred_schema.is_some() {
                        tally.inferred_schemas += 1;
                    }
                    if !self
                        .recovered_ops_detail
                        .iter()
                        .any(|e| e.adapter == op.adapter && e.id == op.id)
                    {
                        self.recovered_ops_detail.push(op);
                    }
                }
            }
            // correlate → EffectLinks: fold into the outcome AND the op-reveal map (DISCOVER-09).
            let links = adapter.correlate(&observations);
            if !links.is_empty() {
                self.op_reveal_map.observe_links(&adapter_id, &links);
            }
            tally.correlated_links.extend(links);
            // Calibration witness (FIT-01 primary): a sent binding canary echoed full-token.
            let bindings = super::discover::parse_bindings(gene);
            let sent: Vec<&str> = bindings.iter().map(|(_, v)| v.as_str()).collect();
            if observations.iter().any(|o| canary_echo(&sent, &o.body)) {
                tally.calibrated_ops += 1;
            }
        }
        tally
    }
}

/// v15.0 DISCOVER-08: the discovery contribution a sequence's realized `Action::Invoke` genes
/// fold into its [`SequenceOutcome`] — recovered/inferred/correlated/calibrated counts.
#[cfg(feature = "discover")]
#[derive(Debug, Default)]
struct DiscoveryTally {
    recovered_ops: usize,
    inferred_schemas: usize,
    correlated_links: Vec<crate::protocol::EffectLink>,
    calibrated_ops: usize,
    novel_undoc_ops: usize,
    confirmed_undoc_ops: usize,
}

impl Executor for DefaultExecutor {
    fn evaluate<'a>(
        &'a mut self,
        seq: &'a Sequence,
    ) -> Pin<Box<dyn Future<Output = SequenceOutcome> + Send + 'a>> {
        Box::pin(async move {
            let mut fields: Vec<(String, String)> = Vec::new();
            let mut files: Vec<MultipartFile> = Vec::new();
            let mut invalid = 0usize;
            let mut submit_ref: Option<String> = None;
            // v15.0 DISCOVER-08: `Action::Invoke` genes realized through the metered door below.
            #[cfg(feature = "discover")]
            let mut invoke_genes: Vec<Gene> = Vec::new();

            for gene in seq.genes() {
                match gene.action {
                    Action::TypeText | Action::Select => match &gene.value {
                        Some(v) => fields.push((gene.element_ref.as_str().to_string(), v.clone())),
                        // A value-less type/select is an invalid interaction (P_invalid proxy).
                        None => invalid += 1,
                    },
                    // A file input: reconstruct the synthesized payload from the gene's canary
                    // filename and attach it as a multipart file part (UPLOAD-02/04). A value-less
                    // upload gene is an invalid interaction (mirrors value-less type/select).
                    Action::Upload => match &gene.value {
                        Some(fname) => {
                            let up = SynthUpload::for_filename(fname);
                            files.push(MultipartFile {
                                field: gene.element_ref.as_str().to_string(),
                                filename: up.filename,
                                content: up.content,
                                mime: up.mime,
                            });
                        }
                        None => invalid += 1,
                    },
                    Action::Submit => {
                        if submit_ref.is_none() {
                            submit_ref = Some(gene.element_ref.as_str().to_string());
                        }
                    }
                    // A click is navigational, not a fill (no R_fill credit).
                    Action::Click => {}
                    // v13.0 DISCOVER-04: an Invoke gene names a discovered operation
                    // (`op:<adapter>:<op-id>`); the default executor does NOT realize it here —
                    // realization (`realize_invoke` → synthesize → execute → Harness) is the
                    // discovery module's job, called from the crawl coordinator (P77 wiring).
                    // The match arm exists for exhaustiveness under `--features discover`.
                    // v15.0 DISCOVER-08: realize the Invoke through the METERED door (below), not
                    // here — collect it now; `realize_invokes` spends the reserved partition.
                    #[cfg(feature = "discover")]
                    Action::Invoke => invoke_genes.push(gene.clone()),
                }
            }
            let filled = fields.len();
            let uploaded = files.len();
            // v15.0 DISCOVER-08: realize collected Invoke genes through the metered door; the
            // discovery signal folds into the returned outcome at every exit below.
            #[cfg(feature = "discover")]
            let disc = self.realize_invokes(&invoke_genes).await;

            // No submit gene → nothing is sent; report the fills/attachments as raw signal only.
            let Some(sref) = submit_ref else {
                #[allow(unused_mut)]
                let mut out = SequenceOutcome {
                    filled,
                    uploaded,
                    invalid,
                    ..Default::default()
                };
                #[cfg(feature = "discover")]
                {
                    out.recovered_ops = disc.recovered_ops;
                    out.inferred_schemas = disc.inferred_schemas;
                    out.correlated_links = disc.correlated_links.clone();
                    out.calibrated_ops = disc.calibrated_ops;
                    out.novel_undoc_ops = disc.novel_undoc_ops;
                    out.confirmed_undoc_ops = disc.confirmed_undoc_ops;
                }
                return out;
            };

            // Submit gene not from this executor's pool → neutral, no send.
            let Some(target) = self.submit_targets.get(&sref).cloned() else {
                #[allow(unused_mut)]
                let mut neutral = SequenceOutcome::default();
                #[cfg(feature = "discover")]
                {
                    neutral.recovered_ops = disc.recovered_ops;
                    neutral.inferred_schemas = disc.inferred_schemas;
                    neutral.correlated_links = disc.correlated_links.clone();
                    neutral.calibrated_ops = disc.calibrated_ops;
                    neutral.novel_undoc_ops = disc.novel_undoc_ops;
                    neutral.confirmed_undoc_ops = disc.confirmed_undoc_ops;
                }
                return neutral;
            };

            // A multipart form (a file field is present or `enctype=multipart/form-data`) uploads
            // via `submit_form_multipart`; every other form keeps the unchanged urlencoded path.
            let result = if target.multipart || !files.is_empty() {
                self.harness
                    .submit_form_multipart(self.harness.owner(), &target.url, &fields, &files)
                    .await
            } else {
                self.harness
                    .submit_form_multi(self.harness.owner(), &target.url, &target.method, &fields)
                    .await
            };
            match result {
                Ok(res) => {
                    // Base for surface resolution: the final URL, falling back to the submit target.
                    let base = Url::parse(&res.final_url)
                        .or_else(|_| Url::parse(&target.url))
                        .ok();

                    // R_submit evidence bag (all INFERRED, black-box; canary-echo is PRIMARY).
                    // canary-echo pool: text field values + synthesized file names (full-token).
                    let mut sent: Vec<&str> = fields.iter().map(|(_, v)| v.as_str()).collect();
                    sent.extend(files.iter().map(|f| f.filename.as_str()));
                    let canary_echo = canary_echo(&sent, &res.body);
                    let redirect_3xx = (300..400).contains(&res.status)
                        || res
                            .headers
                            .iter()
                            .any(|(k, _)| k.eq_ignore_ascii_case("location"));
                    let success_2xx =
                        (200..300).contains(&res.status) && !has_validation_error(&res.body);

                    // R_surface + the reveal-map edge (novel forms/links vs the run-scoped set).
                    let (new_surface, revealed) = match &base {
                        Some(b) => self.observe_surface(&res.body, b),
                        None => (0, Vec::new()),
                    };
                    let created_surface = new_surface > 0;

                    // R_state: normalized-body novelty, deduped via the shared idor::normalize.
                    let state_novel = self.seen_bodies.insert(idor::normalize(&res.body));

                    // Record the observed reveal edge (trigger submit gene → revealed elements).
                    if !revealed.is_empty() {
                        self.reveal_map
                            .observe(&ElementRef::new(sref.clone()), &revealed);
                    }

                    // Per-submit navigation observation (paper §III-B-3): a redirect resets page
                    // state; its Location (resolved) is the discovered URL. Feeds the coordinator's
                    // `eliminate_navigating_genes` call (P17 frontier feed).
                    let discovered_url = res
                        .headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("location"))
                        .and_then(|(_, v)| base.as_ref().and_then(|b| b.join(v).ok()))
                        .map(|u| u.to_string());
                    self.nav_observations.push(NavObservation {
                        gene: Gene::new(ElementRef::new(sref.clone()), Action::Submit, None),
                        navigated: redirect_3xx,
                        discovered_url,
                    });

                    self.last_response = Some(RetainedResponse {
                        status: res.status,
                        headers: res.headers,
                        final_url: res.final_url,
                        body: res.body,
                    });

                    SequenceOutcome {
                        filled,
                        uploaded,
                        submitted: true,
                        submit_signals: SubmitSignals {
                            canary_echo,
                            redirect_3xx,
                            success_2xx,
                            created_surface,
                        },
                        new_surface,
                        state_novel,
                        invalid,
                        revealed,
                        #[cfg(feature = "discover")]
                        recovered_ops: disc.recovered_ops,
                        #[cfg(feature = "discover")]
                        inferred_schemas: disc.inferred_schemas,
                        #[cfg(feature = "discover")]
                        correlated_links: disc.correlated_links.clone(),
                        #[cfg(feature = "discover")]
                        calibrated_ops: disc.calibrated_ops,
                        #[cfg(feature = "discover")]
                        novel_undoc_ops: disc.novel_undoc_ops,
                        #[cfg(feature = "discover")]
                        confirmed_undoc_ops: disc.confirmed_undoc_ops,
                        #[cfg(feature = "dom-xss")]
                        taint_flow_count: 0,
                        #[cfg(feature = "dom-xss")]
                        gadget_flow_count: 0,
                    }
                }
                // ANY gate denial (scope/method/destructive/budget) → fully NEUTRAL (RT:BLOCKER-3);
                // the (metered, reserved-budget) discovery signal still folds in honestly.
                Err(_) => {
                    #[allow(unused_mut)]
                    let mut neutral = SequenceOutcome::default();
                    #[cfg(feature = "discover")]
                    {
                        neutral.recovered_ops = disc.recovered_ops;
                        neutral.inferred_schemas = disc.inferred_schemas;
                        neutral.correlated_links = disc.correlated_links.clone();
                        neutral.calibrated_ops = disc.calibrated_ops;
                        neutral.novel_undoc_ops = disc.novel_undoc_ops;
                        neutral.confirmed_undoc_ops = disc.confirmed_undoc_ops;
                    }
                    neutral
                }
            }
        })
    }

    /// Expose the run-accumulated reveal map so [`super::Engine::run`] feeds it into each
    /// generation's dependency-ordered mutation (PM↔ESM loop, P17). Cloned so the engine holds no
    /// borrow across the next `&mut` evaluation.
    fn observed_reveal(&self) -> Option<ObservedRevealMap> {
        if self.reveal_map.is_empty() {
            None
        } else {
            Some(self.reveal_map.clone())
        }
    }

    /// v15.0 DISCOVER-09: expose the op-level reveal map accumulated this run (from
    /// realize→`correlate` `EffectLink`s) so [`super::Engine::run`]'s cfg-gated op-level pass
    /// emits consumer `Action::Invoke` genes in the next generation (closing the recovery→GA loop
    /// at the OPERATION level). Cloned by value so the engine holds no borrow across the next
    /// `&mut` evaluation — mirrors [`observed_reveal`]. Empty ⇒ `None` (op-pass dormant ⇒
    /// byte-identical to the no-op-reveal run).
    #[cfg(feature = "discover")]
    fn observed_op_reveal(&self) -> Option<super::discover::ObservedOpRevealMap> {
        if self.op_reveal_map.is_empty() {
            None
        } else {
            Some(self.op_reveal_map.clone())
        }
    }
}

// ── Black-box R_submit oracle helpers ─────────────────────────────────────────────

/// Split `s` into tokens on any char that is NOT alphanumeric / `_` / `@` / `.` — the canary match
/// boundary. Keeps `esm3@example.com` and `esm3` whole so a reflected canary matches as a FULL
/// token, never a raw substring (avoids partial-echo false positives).
fn canary_tokens(s: &str) -> impl Iterator<Item = &str> {
    s.split(|c: char| !(c.is_alphanumeric() || c == '_' || c == '@' || c == '.'))
        .filter(|t| !t.is_empty())
}

/// Whether `token` carries a minted canary marker: the [`ValueGen`] text tag `esm` immediately
/// followed by an ASCII digit (`esm3`, `esm3@example.com`), OR the [`UploadGen`] filename tag
/// `esm_upload` followed by a digit (`esm_upload0.txt`). Numeric-only / preset values carry no
/// marker and are deliberately excluded (low-entropy → false-positive prone).
fn is_canary_marker(token: &str) -> bool {
    let bytes = token.as_bytes();
    // UploadGen filename canary: `esm_upload` + digit (checked first — it also contains "esm").
    let upload = token.match_indices("esm_upload").any(|(i, _)| {
        bytes
            .get(i + "esm_upload".len())
            .is_some_and(u8::is_ascii_digit)
    });
    // ValueGen text canary: `esm` immediately followed by a digit.
    let text = token
        .match_indices("esm")
        .any(|(i, _)| bytes.get(i + 3).is_some_and(u8::is_ascii_digit));
    upload || text
}

/// canary-echo (PRIMARY R_submit signal): a minted per-input tag among `sent` values appears as a
/// full token in the response `body`. Full-token match only — never a substring.
fn canary_echo(sent: &[&str], body: &str) -> bool {
    let body_tokens: HashSet<&str> = canary_tokens(body).collect();
    sent.iter()
        .any(|v| canary_tokens(v).any(|t| is_canary_marker(t) && body_tokens.contains(t)))
}

/// Case-insensitive validation-error markers that suppress the `success_2xx` inference: a 2xx body
/// carrying one of these is treated as a *rejected* submit, not a success. A small, documented list
/// (over-broad markers deliberately avoided — `success_2xx` is already the noisiest signal).
const VALIDATION_ERROR_MARKERS: &[&str] = &[
    "invalid",
    "required",
    "error",
    "failed",
    "not allowed",
    "denied",
];

/// Whether `body` contains any validation-error marker (case-insensitive).
fn has_validation_error(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    VALIDATION_ERROR_MARKERS.iter().any(|m| lower.contains(m))
}

// ── Run-header ceilings (criterion 5) ────────────────────────────────────────────

/// Format the run-header line advertising BOTH the detect injection budget and the evo
/// request sub-ceiling (RT:MAJOR-12). `0` renders as `unlimited`. Pure + unit-tested so the
/// binary can log a single, consistent line.
pub fn log_run_ceilings(detect_budget: usize, evo_max_requests: usize) -> String {
    fn fmt(n: usize) -> String {
        if n == 0 {
            "unlimited".to_string()
        } else {
            n.to_string()
        }
    }
    format!(
        "run ceilings: detect_injection_budget={} ({}), evo_max_requests={} ({})",
        detect_budget,
        fmt(detect_budget),
        evo_max_requests,
        fmt(evo_max_requests)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(name: &str, kind: &str) -> Input {
        Input {
            name: name.to_string(),
            kind: kind.to_string(),
            value: None,
            placeholder: None,
        }
    }

    #[test]
    fn value_gen_classes_and_unique_tags() {
        let mut vg = ValueGen::new();
        // email by kind, url by name hint, number by kind, generic fallback — each a unique tag.
        assert_eq!(vg.value_for(&input("e", "email")), "esm0@example.com");
        assert_eq!(
            vg.value_for(&input("website", "text")),
            "http://example.com/esm1"
        );
        assert_eq!(vg.value_for(&input("qty", "number")), "2");
        assert_eq!(vg.value_for(&input("comment", "text")), "esm3");
    }

    #[test]
    fn value_gen_existing_value_wins_and_does_not_consume_tag() {
        let mut vg = ValueGen::new();
        let mut with_val = input("user", "text");
        with_val.value = Some("preset".to_string());
        assert_eq!(vg.value_for(&with_val), "preset");
        // The generic input still gets tag 0 (the preset did not consume one).
        assert_eq!(vg.value_for(&input("other", "text")), "esm0");
    }

    #[test]
    fn value_gen_placeholder_hint_classifies() {
        let mut vg = ValueGen::new();
        let mut ph = input("field", "text");
        ph.placeholder = Some("you@example.com".to_string());
        assert_eq!(vg.value_for(&ph), "esm0@example.com");
    }

    #[test]
    fn ceilings_header_contains_both() {
        let h = log_run_ceilings(500, 10);
        assert!(h.contains("detect_injection_budget=500"), "{h}");
        assert!(h.contains("evo_max_requests=10"), "{h}");
        // 0 renders as unlimited.
        let z = log_run_ceilings(0, 0);
        assert!(z.contains("detect_injection_budget=0 (unlimited)"), "{z}");
        assert!(z.contains("evo_max_requests=0 (unlimited)"), "{z}");
    }

    #[test]
    fn egress_config_maps_to_scan_config() {
        use crate::scope::Scope;
        let seed = url::Url::parse("http://ex.com/").unwrap();
        let scope = Scope::new(&seed, &[], &[], &[]);
        let egress = EvoEgressConfig {
            submit_forms: true,
            max_requests: 7,
        };
        let cfg = egress.to_scan_config(scope, vec![], HostRateLimiter::new(0));
        assert!(cfg.allow_destructive);
        assert_eq!(cfg.budget_max, 7);

        // Default (submit_forms=false, unlimited) maps to deny + unlimited.
        let seed2 = url::Url::parse("http://ex.com/").unwrap();
        let scope2 = Scope::new(&seed2, &[], &[], &[]);
        let cfg2 =
            EvoEgressConfig::default().to_scan_config(scope2, vec![], HostRateLimiter::new(0));
        assert!(!cfg2.allow_destructive);
        assert_eq!(cfg2.budget_max, 0);
    }

    #[test]
    fn gene_pool_builds_field_and_submit_genes() {
        let form = Form {
            method: "POST".to_string(),
            action: "http://ex.com/submit".into(),
            inputs: vec![input("user", "text"), input("role", "select")],
            enctype: None,
        };
        // Anonymous harness — no egress in this test, only pool shape is checked.
        let identity = Arc::new(crate::detect::harness::Identity::anonymous().unwrap());
        let seed = url::Url::parse("http://ex.com/").unwrap();
        let scope = Scope::new(&seed, &[], &[], &[]);
        let cfg = EvoEgressConfig::default().to_scan_config(scope, vec![], HostRateLimiter::new(0));
        let harness = Arc::new(Harness {
            config: Arc::new(cfg),
            identity,
        });
        let mut exec = DefaultExecutor::new(harness, vec![form]);
        let genes = exec.gene_pool(&[]);
        // 2 field genes + 1 submit gene.
        assert_eq!(genes.len(), 3);
        assert_eq!(genes[0].action, Action::TypeText);
        assert_eq!(genes[1].action, Action::Select);
        assert_eq!(genes[2].action, Action::Submit);
        assert_eq!(genes[2].element_ref.as_str(), "submit#0");
    }

    #[cfg(feature = "jstier4_qjs")]
    #[test]
    fn qjs_captures_add_submit_genes_via_boundary() {
        // The qjs::CapturedRequest → CapturedEndpoint conversion is the ONLY feature-gated path;
        // the core gene builder is feature-agnostic (takes &[CapturedEndpoint]).
        let captured = crate::qjs::CapturedRequest {
            kind: "fetch".to_string(),
            method: "POST".to_string(),
            url: "http://ex.com/api".to_string(),
            body: None,
        };
        let ep = CapturedEndpoint::from_captured(&captured);
        assert_eq!(ep.method, "POST");
        assert_eq!(ep.url, "http://ex.com/api");

        let identity = Arc::new(crate::detect::harness::Identity::anonymous().unwrap());
        let seed = url::Url::parse("http://ex.com/").unwrap();
        let scope = Scope::new(&seed, &[], &[], &[]);
        let cfg = EvoEgressConfig::default().to_scan_config(scope, vec![], HostRateLimiter::new(0));
        let harness = Arc::new(Harness {
            config: Arc::new(cfg),
            identity,
        });
        // No forms — only the captured endpoint contributes a submit gene.
        let mut exec = DefaultExecutor::new(harness, vec![]);
        let genes = exec.gene_pool(&[ep]);
        assert_eq!(genes.len(), 1);
        assert_eq!(genes[0].action, Action::Submit);
        assert_eq!(genes[0].element_ref.as_str(), "capture#0");
    }
    /// A response is one page: the forms and the links that R_surface reads from it are parsed on
    /// one budget (400 ms here; one parse of this page takes seconds).
    #[test]
    fn the_surface_of_a_response_is_read_on_one_budget() {
        use crate::scope::Scope;
        let identity = Arc::new(crate::detect::harness::Identity::anonymous().unwrap());
        let seed = url::Url::parse("http://ex.com/").unwrap();
        let scope = Scope::new(&seed, &[], &[], &[]);
        let cfg = EvoEgressConfig::default().to_scan_config(scope, vec![], HostRateLimiter::new(0));
        let harness = Arc::new(Harness {
            config: Arc::new(cfg),
            identity,
        });
        let mut exec = DefaultExecutor::new(harness, vec![]);
        let body: String = (0..150_000)
            .map(|i| format!("<div><a href='/p/{i}'>l</a></div>"))
            .collect();
        // The control: the response on the whole budget. (The tests of this crate run side by side,
        // so the bound is a share of this time, not a number of milliseconds.)
        let started = std::time::Instant::now();
        let _ = exec.observe_surface(&body, &seed);
        let whole = started.elapsed();
        let _budget = crate::extract::set_page_budget(std::time::Duration::from_millis(400));
        let started = std::time::Instant::now();
        let _ = exec.observe_surface(&body, &seed);
        let took = started.elapsed();
        assert!(
            took < whole / 2,
            "{took:?} for a page budget of 400 ms; the whole page took {whole:?}"
        );
    }

    // ── Black-box oracle helpers (EVO-05) ───────────────────────────────────────
    #[test]
    fn canary_echo_matches_full_token_not_substring() {
        // Exact minted tag reflected as a full token → echo.
        assert!(canary_echo(&["esm0"], "<p>esm0</p>"));
        // Email/URL canaries carry the marker and match when reflected whole.
        assert!(canary_echo(&["esm3@example.com"], "value=esm3@example.com"));
        assert!(canary_echo(&["http://example.com/esm7"], "go to esm7 now"));
        // Partial/embedded reflection is NOT a match (avoids partial-echo false positives).
        assert!(!canary_echo(&["esm0"], "<p>esm0extra</p>"));
        assert!(!canary_echo(&["esm0"], "<p>xesm0</p>"));
        // Low-entropy values (numeric / preset, no marker) never fire the canary.
        assert!(!canary_echo(&["2"], "count is 2"));
        assert!(!canary_echo(&["preset"], "you sent preset"));
    }

    #[test]
    fn validation_error_markers_suppress_success() {
        assert!(has_validation_error("Error: field is required"));
        assert!(has_validation_error("INVALID input"));
        assert!(has_validation_error("permission denied"));
        assert!(!has_validation_error("thanks, your comment was posted"));
    }

    // ── UploadGen / file-input handling (UPLOAD-02 / UPLOAD-04) ─────────────────
    #[test]
    fn upload_gen_is_deterministic_monotonic_and_benign() {
        let mut a = UploadGen::new();
        let mut b = UploadGen::new();
        // Monotonic + seed-free deterministic: two fresh generators agree token-for-token.
        let ua0 = a.next_upload();
        let ua1 = a.next_upload();
        assert_eq!(ua0.filename, "esm_upload0.txt");
        assert_eq!(ua1.filename, "esm_upload1.txt");
        assert_eq!(b.next_upload(), ua0);
        assert_eq!(b.next_upload(), ua1);
        // Content is fixed benign text; MIME derived from the filename via mime_guess.
        assert_eq!(ua0.content, b"evocrawl benign upload esm_upload0.txt\n");
        assert_eq!(ua0.mime, "text/plain");
    }

    #[test]
    fn upload_payload_is_bounded_and_non_traversing() {
        // A generous stress of the monotonic space stays benign + within the request cap.
        let mut ug = UploadGen::new();
        for _ in 0..2000 {
            let up = ug.next_upload();
            assert!(
                up.content.len() <= SynthUpload::MAX_BYTES,
                "over request cap: {}",
                up.filename
            );
            assert!(
                !up.filename.contains(".."),
                "traversal token in {}",
                up.filename
            );
            assert!(!up.filename.contains('/') && !up.filename.contains('\\'));
            assert!(!up.filename.contains('\0'));
            assert_eq!(
                up.filename.matches('.').count(),
                1,
                "double extension in {}",
                up.filename
            );
            // Non-executable: a plain `.txt`.
            assert!(up.filename.ends_with(".txt"));
        }
    }

    #[test]
    fn upload_filename_is_a_full_token_reveal_canary() {
        // The synthesized filename is matched as a FULL token (never a substring), like ValueGen.
        assert!(is_canary_marker("esm_upload0.txt"));
        assert!(is_canary_marker("esm_upload42"));
        assert!(canary_echo(
            &["esm_upload0.txt"],
            "stored as esm_upload0.txt ok"
        ));
        // Embedded / partial reflection does NOT match.
        assert!(!canary_echo(&["esm_upload0.txt"], "esm_upload0.txtEXTRA"));
        // The bare `esm_upload` prefix without a digit is not a marker (low entropy).
        assert!(!is_canary_marker("esm_upload"));
    }

    #[test]
    fn gene_pool_routes_file_input_to_upload_gene_not_text() {
        let form = Form {
            method: "POST".to_string(),
            action: "http://ex.com/upload".into(),
            inputs: vec![input("note", "text"), input("avatar", "file")],
            enctype: Some("multipart/form-data".to_string()),
        };
        let identity = Arc::new(crate::detect::harness::Identity::anonymous().unwrap());
        let seed = url::Url::parse("http://ex.com/").unwrap();
        let scope = Scope::new(&seed, &[], &[], &[]);
        let cfg = EvoEgressConfig::default().to_scan_config(scope, vec![], HostRateLimiter::new(0));
        let harness = Arc::new(Harness {
            config: Arc::new(cfg),
            identity,
        });
        let mut exec = DefaultExecutor::new(harness, vec![form]);
        let genes = exec.gene_pool(&[]);
        // note→TypeText, avatar→Upload (NOT TypeText), submit#0→Submit.
        assert_eq!(genes.len(), 3);
        assert_eq!(genes[0].action, Action::TypeText);
        assert_eq!(genes[1].action, Action::Upload);
        assert_eq!(genes[1].value.as_deref(), Some("esm_upload0.txt"));
        assert_eq!(genes[2].action, Action::Submit);
    }

    // ── TaintGen / client-side taint markers (TAINT-01 / TAINT-04) ──────────────
    #[test]
    fn taint_markers_are_seed_deterministic_distinct_and_high_entropy() {
        // Deterministic: two independent mints at the same seed are byte-identical.
        let a = TaintGen::mint_markers(4242);
        let b = TaintGen::mint_markers(4242);
        assert_eq!(
            a, b,
            "marker minting must be a pure function of the run seed"
        );
        // One marker per canonical source, in the fixed source order. Under `dom-xss` the NAMED
        // `DOM_XSS_TAINT_SOURCES` extension is chained on (✎I-B1); default stays the 5-entry set.
        let sources: Vec<&str> = a.iter().map(|(s, _)| s.as_str()).collect();
        #[cfg(not(feature = "dom-xss"))]
        let expected: Vec<&str> = TAINT_SOURCES.to_vec();
        #[cfg(feature = "dom-xss")]
        let expected: Vec<&str> = TAINT_SOURCES
            .iter()
            .copied()
            .chain(DOM_XSS_TAINT_SOURCES.iter().copied())
            .collect();
        assert_eq!(sources, expected);
        // A different seed diverges (the markers actually depend on the seed).
        assert_ne!(TaintGen::mint_markers(1), TaintGen::mint_markers(2));
        // High-entropy + distinct per source: each marker carries its source, a 32-hex tail, and no
        // two sources collide (so a full-token sink match can never be a low-entropy substring).
        let mut seen = std::collections::HashSet::new();
        for (src, marker) in &a {
            assert!(marker.starts_with(&format!("esmtaint{src}")), "{marker}");
            assert!(
                marker.len() > TaintGen::MIN_ENTROPY_HEX,
                "too short: {marker}"
            );
            assert!(seen.insert(marker.clone()), "duplicate marker: {marker}");
        }
    }
}
