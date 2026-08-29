//! Executor contract + a deterministic stub — the ESM's only view of a backend (EVO-01).
//!
//! The evolutionary search module (ESM) drives sequences **only** through the [`Executor`]
//! trait, so the same GA runs over the default no-browser backend (Phase 15) and the opt-in
//! Tier-5 sidecar (Phase 19) without change. Phase 14 ships the trait, the minimal outcome
//! type it returns, and a network-free [`EchoExecutor`] stub — mirroring
//! `detect::test_detector::EchoDetector` — so the GA core can be proven in isolation.
//!
//! Phase 14 issues **no** network requests: the stub derives its outcome purely from the
//! sequence. The real black-box proxy signals (`R_submit`/`R_surface`/`R_state`/`P_invalid`)
//! land in Phase 16 on top of this contract.

use std::future::Future;
use std::pin::Pin;

use serde::{Deserialize, Serialize};

use super::deps::ObservedRevealMap;
use super::gene::{Action, ElementRef, Sequence};
#[cfg(feature = "discover")]
use crate::protocol::EffectLink;

/// The observable result of executing one [`Sequence`] — the paper's objective vector `oᵢ`
/// (§III-B-4): the FIVE black-box proxies' RAW observations. [`super::fitness`] weights them.
///
/// Every field is a pure function of (seed + canned/stub responses), so a fixed seed yields a
/// byte-identical outcome (EVO-03). All submission evidence is **inferred** — black-box only,
/// never the target DB/coverage; the honesty label is a hard requirement, not a footnote.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SequenceOutcome {
    /// `R_fill` — count of text inputs actually filled (client-side action). Folded with
    /// [`SequenceOutcome::uploaded`] into the paper's `R_fill` reward (UPLOAD-03).
    pub filled: usize,
    /// Paper **w3** — count of files actually attached to a multipart submit (a client-side
    /// action, black-box). Folded into `R_fill` alongside `filled`, reusing `w_fill` (UPLOAD-03).
    pub uploaded: usize,
    /// Whether a submit was actually sent (gate-passed). `false` on gate denial / no submit gene.
    pub submitted: bool,
    /// `R_submit` evidence bag — the inferred-submission signals (canary-echo is PRIMARY).
    pub submit_signals: SubmitSignals,
    /// `R_surface` — count of novel URLs/forms/endpoints in the response not seen earlier this run.
    pub new_surface: usize,
    /// `R_state` — the normalized response body was never seen before this run (novelty).
    pub state_novel: bool,
    /// `P_invalid` — count of invalid interactions (element not currently reachable in the model).
    pub invalid: usize,
    /// Element refs revealed by executing the sequence (feeds the reveal-map + dependency mutation).
    pub revealed: Vec<ElementRef>,
    // ── v13.0 discovery fields (DISCOVER-05 type-substrate; `discover` feature only) ──────
    // Loop closure is P77 — these fields are the TYPE SUBSTRATE only. Each carries
    // `#[serde(default, skip_serializing_if)]` (RT-03): absent under `default`; omitted from
    // the serialized form when default under `discover` ⇒ a default reader tolerates a
    // discover-written outcome AND a discover-written zero-discovery outcome is byte-identical
    // to v12.
    /// Count of recovered operations this sequence surfaced (DISCOVER-01 normalize output).
    #[cfg(feature = "discover")]
    #[serde(default, skip_serializing_if = "usize_is_default")]
    pub recovered_ops: usize,
    /// Count of inferred parameter schemas (DISCOVER-01 normalize output).
    #[cfg(feature = "discover")]
    #[serde(default, skip_serializing_if = "usize_is_default")]
    pub inferred_schemas: usize,
    /// Correlated producer-consumer `EffectLink`s (DISCOVER-02 correlate output).
    #[cfg(feature = "discover")]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub correlated_links: Vec<EffectLink>,
    /// Count of discovery claims CALIBRATED by a canary-echo witness (FIT-01 calibration
    /// primary; the Firm subset of `recovered_ops`). A ghost-op is counted in `recovered_ops`
    /// (retained `Unconfirmed` for OUT-16 honesty) but NOT here ⇒ zero `w_discover` reward
    /// (Degraded — no false Firm). The fitness term reads ONLY this calibrated count.
    #[cfg(feature = "discover")]
    #[serde(default, skip_serializing_if = "usize_is_default")]
    pub calibrated_ops: usize,
    /// v19.0 UNDOC-02: count of undocumented candidates REALIZED (probed) this sequence — the
    /// honest novel-surface reveal count. Distinct provenance from `confirmed_undoc_ops`: this
    /// includes unconfirmed probes and is NOT rewarded (the B1 quarantine holds in the reward path);
    /// kept for honest output. Absent under `default`; skip-if-zero.
    #[cfg(feature = "discover")]
    #[serde(default, skip_serializing_if = "usize_is_default")]
    pub novel_undoc_ops: usize,
    /// v19.0 UNDOC-02: count of undocumented ops/params/fields CONFIRMED by the P108/P109 FP-guarded
    /// oracle this sequence (the subset of `novel_undoc_ops` with a witness). The ONLY quantity the
    /// `w_novel_ops` fitness term rewards — an unconfirmed guessed probe contributes zero. Absent
    /// under `default`; skip-if-zero.
    #[cfg(feature = "discover")]
    #[serde(default, skip_serializing_if = "usize_is_default")]
    pub confirmed_undoc_ops: usize,
    /// v20.0 DOMFIT-02: per-eval delta of NEW `Firm`-tier client-side taint flows this evaluation
    /// surfaced (flow + real JS execution on the SAME run — `sidecar_executor::absorb` snapshots the
    /// Firm-filtered count BEFORE the flow loop and writes the post-loop delta). A `Tentative`
    /// flow-alone contributes ZERO (✎I-M1). The ONLY quantity the `w_dom` fitness term rewards.
    /// Reuses the shipped wire `taint_flows` — NO wire change. Absent under `default`; skip-if-zero.
    #[cfg(feature = "dom-xss")]
    #[serde(default, skip_serializing_if = "usize_is_default")]
    pub taint_flow_count: usize,
    /// v20.0 P116 (DOMFIT-01 completion, ✎RT-B1): per-eval delta of NEW PER-CANDIDATE-CONFIRMED
    /// client-side gadget executions this evaluation surfaced (a `Firm` gadget-CHAIN finding —
    /// clobbering P115 or prototype-pollution P116 — whose `gadget_chain` step `executed`).
    /// `sidecar_executor::absorb` snapshots the gadget-Firm count (`gadget_firm_count`, the exact
    /// complement of the `taint_flow_count` base count) BEFORE the flow loop and writes the post-loop
    /// delta. The ONLY quantity the `w_dom` gadget sub-term rewards — SEPARATE from `taint_flow_count`
    /// (✎RT-B1); a consumed-but-unexecuted (Tentative) chain contributes ZERO (never reachability-only).
    /// Absent under `default`; skip-if-zero.
    #[cfg(feature = "dom-xss")]
    #[serde(default, skip_serializing_if = "usize_is_default")]
    pub gadget_flow_count: usize,
}

/// Serde helper: true when a `usize` is its `Default` (0) — for `skip_serializing_if` (RT-03).
#[cfg(any(feature = "discover", feature = "dom-xss"))]
#[inline]
fn usize_is_default(v: &usize) -> bool {
    *v == 0
}

/// The `R_submit` evidence bag: the black-box signals that *infer* a submission "took".
///
/// `R_submit` fires when [`SubmitSignals::any`] holds; **`canary_echo` is the PRIMARY** signal (a
/// high-entropy per-input tag reflected post-submit — the strongest evidence). All flags inferred.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct SubmitSignals {
    /// PRIMARY: a minted per-input canary tag reflected as a full token in the response body.
    pub canary_echo: bool,
    /// The submit response was a 3xx redirect (or carried a `location` header) — the PRG pattern.
    pub redirect_3xx: bool,
    /// 2xx status with no validation-error marker in the body.
    pub success_2xx: bool,
    /// The submit response introduced new surface (created a resource / new form/endpoint).
    pub created_surface: bool,
}

impl SubmitSignals {
    /// Whether a submission is **inferred** — any signal fires (canary-echo is primary).
    pub fn any(&self) -> bool {
        self.canary_echo || self.redirect_3xx || self.success_2xx || self.created_surface
    }
}

/// A backend the ESM can drive. The ESM talks **only** through this trait.
///
/// `&mut self` lets a real backend hold connection/session state and lets the stub count
/// calls. The boxed-future return mirrors the `detect::Detector` convention verbatim (async in
/// the trait body on stable Rust without an `async-trait` dep): the default executor issues real
/// async HTTP egress (Phase 15) and the later crawl coordinator / sidecar IPC are async, so a
/// sync executor that `block_on`s would panic inside an async coordinator.
pub trait Executor: Send {
    /// Execute `seq` and report the observable outcome.
    fn evaluate<'a>(
        &'a mut self,
        seq: &'a Sequence,
    ) -> Pin<Box<dyn Future<Output = SequenceOutcome> + Send + 'a>>;

    /// The reveal map accumulated from observed side-effects so far (EVO-06). Default: `None`.
    ///
    /// When a backend returns `Some`, [`super::Engine::run`] feeds it into each generation's
    /// dependency-ordered mutation — closing the paper's PM↔ESM loop across generations (P17).
    /// Returned BY VALUE (an owned clone) so the engine holds no borrow while it re-borrows the
    /// executor `&mut` for the next evaluation. Stub/echo backends keep the default (`None`), so
    /// the engine falls back to the reveal map passed into `run` — behavior unchanged for them.
    fn observed_reveal(&self) -> Option<ObservedRevealMap> {
        None
    }
    /// The **op-level** reveal map accumulated from observed `EffectLink`s (P77, DISCOVER-05;
    /// `discover` feature only). The op-level analog of [`observed_reveal`](Self::observed_reveal):
    /// when a backend returns `Some(non-empty)`, [`super::Engine::run`]'s cfg-gated op-level
    /// dependency-ordered pass ([`super::discover::dependency_ordered_op`]) emits consumer
    /// `Action::Invoke` genes in the next generation — closing the GA ↔ recovery loop at the
    /// OPERATION level (RT-01). Default `None` ⇒ the op-level pass is dormant ⇒ byte-identical v3.
    /// Returned by value (owned clone) so the engine holds no borrow across the next `&mut`
    /// evaluation.
    #[cfg(feature = "discover")]
    fn observed_op_reveal(&self) -> Option<super::discover::ObservedOpRevealMap> {
        None
    }
}

/// A deterministic, network-free stub executor (mirrors `detect::test_detector::EchoDetector`).
///
/// Its outcome is a pure function of the sequence, so a fixed seed + this executor yields a
/// byte-identical population/decision log across runs (EVO-03). Used by the GA unit +
/// determinism tests and by any later test that needs a backend without egress.
#[derive(Debug, Default, Clone)]
pub struct EchoExecutor {
    /// Number of times [`Executor::evaluate`] has been called (observability for tests).
    pub calls: usize,
}

impl EchoExecutor {
    /// Fresh stub with a zero call count.
    pub fn new() -> Self {
        Self::default()
    }
}

impl Executor for EchoExecutor {
    fn evaluate<'a>(
        &'a mut self,
        seq: &'a Sequence,
    ) -> Pin<Box<dyn Future<Output = SequenceOutcome> + Send + 'a>> {
        Box::pin(async move {
            self.calls += 1;
            let mut filled = 0usize;
            let mut uploaded = 0usize;
            let mut invalid = 0usize;
            let mut submitted = false;
            let mut revealed = Vec::new();

            for gene in seq.genes() {
                match gene.action {
                    Action::Submit => {
                        submitted = true;
                    }
                    Action::TypeText | Action::Select => {
                        // A value-less type/select is treated as an invalid interaction (proxy
                        // for interacting with an unreachable/empty element, the paper's P_invalid).
                        if gene.value.is_some() {
                            filled += 1;
                            // Canned reveal: a filled field deterministically "reveals" a
                            // derived element — a stand-in surface signal for the GA.
                            revealed.push(ElementRef::new(format!(
                                "{}#echo",
                                gene.element_ref.as_str()
                            )));
                        } else {
                            invalid += 1;
                        }
                    }
                    // A synthesized file attachment (fill-class, paper w3): counted as uploaded.
                    Action::Upload => {
                        if gene.value.is_some() {
                            uploaded += 1;
                        } else {
                            invalid += 1;
                        }
                    }
                    // A click is navigational, not a fill (no R_fill credit).
                    Action::Click => {}
                    // v13.0 DISCOVER-04: an Invoke gene is submit-class (counted as submitted);
                    // the echo stub does not perform adapter realization (that's the real
                    // executor's job via `realize_invoke`). No fill/upload credit.
                    #[cfg(feature = "discover")]
                    Action::Invoke => {
                        submitted = true;
                    }
                }
            }

            // Deterministic stub proxies (no real response): revealed count stands in for new
            // surface, and a sent submit is treated as a 2xx "success" + a state transition so the
            // fitness skeleton still differentiates sequences under the stub executor.
            let new_surface = revealed.len();
            let submit_signals = SubmitSignals {
                canary_echo: false,
                redirect_3xx: false,
                success_2xx: submitted,
                created_surface: submitted && new_surface > 0,
            };
            SequenceOutcome {
                filled,
                uploaded,
                submitted,
                submit_signals,
                new_surface,
                state_novel: submitted,
                invalid,
                revealed,
                #[cfg(feature = "discover")]
                recovered_ops: 0,
                #[cfg(feature = "discover")]
                inferred_schemas: 0,
                #[cfg(feature = "discover")]
                correlated_links: Vec::new(),
                #[cfg(feature = "discover")]
                calibrated_ops: 0,
                #[cfg(feature = "discover")]
                novel_undoc_ops: 0,
                #[cfg(feature = "discover")]
                confirmed_undoc_ops: 0,
                #[cfg(feature = "dom-xss")]
                taint_flow_count: 0,
                #[cfg(feature = "dom-xss")]
                gadget_flow_count: 0,
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evo::gene::Gene;

    fn typed(name: &str, v: Option<&str>) -> Gene {
        Gene::new(ElementRef::new(name), Action::TypeText, v.map(String::from))
    }

    #[tokio::test]
    async fn echo_outcome_is_deterministic_and_pure() {
        let seq = Sequence::new(vec![
            typed("user", Some("esm0")),
            typed("pass", Some("esm1")),
            Gene::new(ElementRef::new("go"), Action::Submit, None),
        ]);
        let mut a = EchoExecutor::new();
        let mut b = EchoExecutor::new();
        // Same sequence → identical outcome across independent executors.
        assert_eq!(a.evaluate(&seq).await, b.evaluate(&seq).await);
    }

    #[tokio::test]
    async fn echo_counts_filled_submitted_invalid_and_revealed() {
        let seq = Sequence::new(vec![
            typed("user", Some("esm0")), // filled + revealed
            typed("empty", None),        // invalid
            Gene::new(ElementRef::new("go"), Action::Submit, None), // submitted
        ]);
        let mut ex = EchoExecutor::new();
        let out = ex.evaluate(&seq).await;
        assert_eq!(out.filled, 1); // only "user" carried a value; submit is not a fill
        assert_eq!(out.invalid, 1);
        assert!(out.submitted);
        assert_eq!(out.new_surface, 1); // one canned reveal
        assert!(out.state_novel); // stub: a sent submit is a state transition
        assert!(out.submit_signals.any()); // stub: submitted ⇒ success_2xx
        assert_eq!(out.revealed, vec![ElementRef::new("user#echo")]);
        assert_eq!(ex.calls, 1);
    }
}

// ── Negative control (test-bypass feature only) ───────────────────────────────

/// NEGATIVE CONTROL — exists only to prove the send-monopoly spec/scan fires on an evo bypass.
///
/// Mirrors `detect::harness::_bypass_direct_send`. It is **never** compiled in production or
/// regular test builds; only `--features test-bypass` enables it, which should happen solely when
/// verifying the `send-monopoly` SMTC spec / `evo_send_monopoly` source scan can catch a direct
/// `reqwest` path inside `evo::`. Every real evo request goes through `Harness::submit_form_multi`.
#[cfg(feature = "test-bypass")]
pub async fn _evo_bypass_direct_send(url: &str) -> anyhow::Result<reqwest::Response> {
    let client = reqwest::Client::new();
    Ok(client.get(url).send().await?)
}
