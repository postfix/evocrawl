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

use crate::detect::harness::{Harness, ScanConfig};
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
            input.placeholder.as_deref().unwrap_or("").to_ascii_lowercase()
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

// ── Default executor ─────────────────────────────────────────────────────────────

/// The submit target (method + URL) a submit gene resolves to, keyed by the submit gene's ref.
#[derive(Debug, Clone)]
struct SubmitTarget {
    method: String,
    url: String,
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
}

impl DefaultExecutor {
    /// Build an executor over `forms`, driving egress through `harness` (built with the
    /// evo-specific [`ScanConfig`] via [`EvoEgressConfig::to_scan_config`]).
    pub fn new(harness: Arc<Harness>, forms: Vec<Form>) -> Self {
        Self {
            harness,
            forms,
            value_gen: ValueGen::new(),
            submit_targets: HashMap::new(),
            last_response: None,
            seen_surface: HashSet::new(),
            seen_bodies: HashSet::new(),
            reveal_map: ObservedRevealMap::new(),
            discovered_urls: Vec::new(),
            discovered_forms: Vec::new(),
            nav_observations: Vec::new(),
        }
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
            let sref = format!("submit#{i}");
            self.submit_targets.insert(
                sref.clone(),
                SubmitTarget {
                    method: form.method.clone(),
                    url: form.action.clone(),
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
}

impl Executor for DefaultExecutor {
    fn evaluate<'a>(
        &'a mut self,
        seq: &'a Sequence,
    ) -> Pin<Box<dyn Future<Output = SequenceOutcome> + Send + 'a>> {
        Box::pin(async move {
            let mut fields: Vec<(String, String)> = Vec::new();
            let mut invalid = 0usize;
            let mut submit_ref: Option<String> = None;

            for gene in seq.genes() {
                match gene.action {
                    Action::TypeText | Action::Select => match &gene.value {
                        Some(v) => fields.push((gene.element_ref.as_str().to_string(), v.clone())),
                        // A value-less type/select is an invalid interaction (P_invalid proxy).
                        None => invalid += 1,
                    },
                    Action::Submit => {
                        if submit_ref.is_none() {
                            submit_ref = Some(gene.element_ref.as_str().to_string());
                        }
                    }
                    // A click is navigational, not a fill (no R_fill credit).
                    Action::Click => {}
                }
            }
            let filled = fields.len();

            // No submit gene → nothing is sent; report the fills as raw signal only.
            let Some(sref) = submit_ref else {
                return SequenceOutcome {
                    filled,
                    invalid,
                    ..Default::default()
                };
            };

            // Submit gene not from this executor's pool → neutral, no send.
            let Some(target) = self.submit_targets.get(&sref).cloned() else {
                return SequenceOutcome::default();
            };

            match self
                .harness
                .submit_form_multi(self.harness.owner(), &target.url, &target.method, &fields)
                .await
            {
                Ok(res) => {
                    // Base for surface resolution: the final URL, falling back to the submit target.
                    let base = Url::parse(&res.final_url)
                        .or_else(|_| Url::parse(&target.url))
                        .ok();

                    // R_submit evidence bag (all INFERRED, black-box; canary-echo is PRIMARY).
                    let sent: Vec<&str> = fields.iter().map(|(_, v)| v.as_str()).collect();
                    let canary_echo = canary_echo(&sent, &res.body);
                    let redirect_3xx = (300..400).contains(&res.status)
                        || res.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("location"));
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
                    }
                }
                // ANY gate denial (scope/method/destructive/budget) → fully NEUTRAL (RT:BLOCKER-3).
                Err(_) => SequenceOutcome::default(),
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
}

// ── Black-box R_submit oracle helpers ─────────────────────────────────────────────

/// Split `s` into tokens on any char that is NOT alphanumeric / `_` / `@` / `.` — the canary match
/// boundary. Keeps `esm3@example.com` and `esm3` whole so a reflected canary matches as a FULL
/// token, never a raw substring (avoids partial-echo false positives).
fn canary_tokens(s: &str) -> impl Iterator<Item = &str> {
    s.split(|c: char| !(c.is_alphanumeric() || c == '_' || c == '@' || c == '.'))
        .filter(|t| !t.is_empty())
}

/// Whether `token` carries a minted [`ValueGen`] canary marker: the literal `esm` immediately
/// followed by an ASCII digit. Numeric-only / preset values carry no marker and are deliberately
/// excluded (low-entropy → false-positive prone).
fn is_canary_marker(token: &str) -> bool {
    let bytes = token.as_bytes();
    token
        .match_indices("esm")
        .any(|(i, _)| bytes.get(i + 3).is_some_and(u8::is_ascii_digit))
}

/// canary-echo (PRIMARY R_submit signal): a minted per-input tag among `sent` values appears as a
/// full token in the response `body`. Full-token match only — never a substring.
fn canary_echo(sent: &[&str], body: &str) -> bool {
    let body_tokens: HashSet<&str> = canary_tokens(body).collect();
    sent.iter().any(|v| {
        canary_tokens(v).any(|t| is_canary_marker(t) && body_tokens.contains(t))
    })
}

/// Case-insensitive validation-error markers that suppress the `success_2xx` inference: a 2xx body
/// carrying one of these is treated as a *rejected* submit, not a success. A small, documented list
/// (over-broad markers deliberately avoided — `success_2xx` is already the noisiest signal).
const VALIDATION_ERROR_MARKERS: &[&str] =
    &["invalid", "required", "error", "failed", "not allowed", "denied"];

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
        assert_eq!(vg.value_for(&input("website", "text")), "http://example.com/esm1");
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
            action: "http://ex.com/submit".to_string(),
            inputs: vec![input("user", "text"), input("role", "select")],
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
}
