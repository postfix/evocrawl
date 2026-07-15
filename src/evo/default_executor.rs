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
//! **No fitness here (Phase 16).** `evaluate` produces raw `SequenceOutcome` signals only; the
//! retained response headers / final URL are stashed on the executor for the Phase-16 oracle.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use crate::detect::harness::{Harness, ScanConfig};
use crate::ratelimit::HostRateLimiter;
use crate::scope::Scope;
use crate::surface::{Form, Input};

use super::execute::{Executor, SequenceOutcome};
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
    /// placeholder/name/kind class → generic tag. `{n}` is unique per input (EVO-04).
    fn value_for(&mut self, input: &Input) -> String {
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

/// Response signals retained after a successful submit — stashed for the Phase-16 fitness/reveal
/// oracle. NOT used to compute fitness in Phase 15.
#[derive(Debug, Clone, Default)]
pub struct RetainedResponse {
    /// HTTP status of the submit response.
    pub status: u16,
    /// Retained response headers (see [`crate::detect::harness::HarnessResult::headers`]).
    pub headers: Vec<(String, String)>,
    /// Final request URL (see [`crate::detect::harness::HarnessResult::final_url`]).
    pub final_url: String,
}

/// The no-browser executor: builds genes from forms/captures and drives multi-field form submits
/// through the shared harness gate chain.
pub struct DefaultExecutor {
    harness: Arc<Harness>,
    forms: Vec<Form>,
    value_gen: ValueGen,
    /// submit-gene ref → (method, url), populated by [`DefaultExecutor::gene_pool`].
    submit_targets: HashMap<String, SubmitTarget>,
    /// Last successful submit's retained response (stash for Phase 16).
    last_response: Option<RetainedResponse>,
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

    /// The last successful submit's retained response signals (Phase-16 stash), if any.
    pub fn last_response(&self) -> Option<&RetainedResponse> {
        self.last_response.as_ref()
    }
}

impl Executor for DefaultExecutor {
    fn evaluate<'a>(
        &'a mut self,
        seq: &'a Sequence,
    ) -> Pin<Box<dyn Future<Output = SequenceOutcome> + Send + 'a>> {
        Box::pin(async move {
            let mut fields: Vec<(String, String)> = Vec::new();
            let mut applied = 0usize;
            let mut invalid = 0usize;
            let mut submit_ref: Option<String> = None;

            for gene in seq.genes() {
                match gene.action {
                    Action::TypeText | Action::Select => match &gene.value {
                        Some(v) => {
                            fields.push((gene.element_ref.as_str().to_string(), v.clone()));
                            applied += 1;
                        }
                        // A value-less type/select is an invalid interaction (paper's w5 proxy).
                        None => invalid += 1,
                    },
                    Action::Submit => {
                        if submit_ref.is_none() {
                            submit_ref = Some(gene.element_ref.as_str().to_string());
                        }
                    }
                    Action::Click => applied += 1,
                }
            }

            // No submit gene → nothing is sent; report the fills as raw signal only.
            let Some(sref) = submit_ref else {
                return SequenceOutcome {
                    applied_genes: applied,
                    submitted: false,
                    revealed: Vec::new(),
                    invalid_genes: invalid,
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
                    // Retain raw response signals for the Phase-16 oracle (no fitness here).
                    self.last_response = Some(RetainedResponse {
                        status: res.status,
                        headers: res.headers,
                        final_url: res.final_url,
                    });
                    SequenceOutcome {
                        applied_genes: applied + 1, // the submit gene applied too
                        submitted: true,
                        revealed: Vec::new(), // real reveal-map is Phase 16
                        invalid_genes: invalid,
                    }
                }
                // ANY gate denial (scope/method/destructive/budget) → fully NEUTRAL (RT:BLOCKER-3).
                Err(_) => SequenceOutcome::default(),
            }
        })
    }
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
}
