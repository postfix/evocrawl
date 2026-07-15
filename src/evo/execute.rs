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

use super::gene::{Action, ElementRef, Sequence};

/// The observable result of executing one [`Sequence`] against a backend.
///
/// Deliberately a small, backend-agnostic signal bag for Phase 14 — enough to drive the
/// fitness *skeleton* and keep the GA core backend-blind. Phase 16 enriches this (retained
/// response headers / final URL / canary-echo) once the default executor + egress exist.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SequenceOutcome {
    /// Count of genes the executor actually applied (proxy for the paper's "filled inputs").
    pub applied_genes: usize,
    /// Whether a submit gene was executed and inferred to "take" (Phase 16 refines the oracle).
    pub submitted: bool,
    /// Element refs revealed by executing the sequence (feeds the reveal-map + surface reward).
    pub revealed: Vec<ElementRef>,
    /// Count of genes that targeted an unreachable element (invalid-interaction penalty proxy).
    pub invalid_genes: usize,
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
            let mut applied = 0usize;
            let mut invalid = 0usize;
            let mut submitted = false;
            let mut revealed = Vec::new();

            for gene in seq.genes() {
                match gene.action {
                    Action::Submit => {
                        submitted = true;
                        applied += 1;
                    }
                    Action::TypeText | Action::Select => {
                        // A value-less type/select is treated as an invalid interaction (proxy
                        // for interacting with an unreachable/empty element, the paper's w5).
                        if gene.value.is_some() {
                            applied += 1;
                            // Canned reveal: a typed field deterministically "reveals" a
                            // derived element — a stand-in surface signal for the GA.
                            revealed
                                .push(ElementRef::new(format!("{}#echo", gene.element_ref.as_str())));
                        } else {
                            invalid += 1;
                        }
                    }
                    Action::Click => {
                        applied += 1;
                    }
                }
            }

            SequenceOutcome {
                applied_genes: applied,
                submitted,
                revealed,
                invalid_genes: invalid,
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
    async fn echo_counts_applied_submitted_invalid_and_revealed() {
        let seq = Sequence::new(vec![
            typed("user", Some("esm0")),   // applied + revealed
            typed("empty", None),          // invalid
            Gene::new(ElementRef::new("go"), Action::Submit, None), // submitted + applied
        ]);
        let mut ex = EchoExecutor::new();
        let out = ex.evaluate(&seq).await;
        assert_eq!(out.applied_genes, 2);
        assert_eq!(out.invalid_genes, 1);
        assert!(out.submitted);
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
