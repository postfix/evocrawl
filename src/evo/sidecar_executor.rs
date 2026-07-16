//! Opt-in Tier-5 sidecar IPC client — a musl-clean [`Executor`] over a separate browser process.
//!
//! [`SidecarExecutor`] is the CORE-crate half of the opt-in Tier-5 browser sidecar (EVO-10). It
//! holds **NO browser dependency**: it spawns the separate `evocrawl-sidecar` binary as a child
//! ([`tokio::process`]) and drives it over **line-delimited JSON on stdio** (the dep-free
//! [`evocrawl_sidecar_proto`] wire crate + `serde_json`, both already core deps). Chrome / CDP /
//! chromiumoxide live ONLY in the sidecar crate, so the default `evocrawl` musl binary can offer
//! `--sidecar` while staying browser/OpenSSL/`*-sys`-free (BUILD-06).
//!
//! It implements the SAME async [`Executor`] trait as [`super::DefaultExecutor`], so the GA engine
//! drives faithful DOM-interaction genes with no change. Each [`Executor::evaluate`] writes one
//! request line and reads one response line, mapping the sidecar's outcome (enriched with
//! execution-confirmed XSS + MutationObserver reveals) into a [`SequenceOutcome`] +
//! [`ObservedRevealMap`].
//!
//! **Send monopoly (EVO-09).** This module never touches `reqwest` and issues no HTTP itself — the
//! only egress is the browser's, which the sidecar gates client-side via CDP interception. The
//! `evo_send_monopoly` source scan therefore still passes for `src/evo/`.
//!
//! **Graceful degradation.** A spawn failure surfaces as an `Err` from [`SidecarExecutor::spawn`]
//! (the coordinator falls back to the default path); a mid-run child crash / IO / parse error marks
//! the executor `failed` and yields a NEUTRAL [`SequenceOutcome::default`] — never a panic.

use std::pin::Pin;
use std::process::Stdio;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};

use evocrawl_sidecar_proto as proto;

use super::deps::ObservedRevealMap;
use super::execute::{Executor, SequenceOutcome, SubmitSignals};
use super::gene::{Action, ElementRef, Gene, Sequence};
use super::default_executor::ValueGen;
use crate::surface::Form;

/// An execution-confirmed XSS observation reported by the sidecar (the `xss: execution` tier).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionXss {
    /// The page URL the sidecar drove when the payload executed.
    pub url: String,
    /// The fired sentinel tag(s) / dialog message(s) proving REAL JS execution (not reflection).
    pub detail: Vec<String>,
}

/// A thin IPC client over the separate `evocrawl-sidecar` browser process (musl-clean; no browser
/// dep). Implements the async [`Executor`] trait via one request/response JSON line per evaluation.
pub struct SidecarExecutor {
    child: Child,
    /// `None` after shutdown (dropping stdin signals EOF so the sidecar exits + closes Chrome).
    stdin: Option<ChildStdin>,
    stdout: Lines<BufReader<ChildStdout>>,
    /// The page URL every sequence is executed against (one page per ESM task).
    url: String,
    /// The egress policy handed to the sidecar for CDP interception (scope/destructive/rate).
    policy: proto::WirePolicy,
    /// Per-input value generator (EVO-04) — shared heuristic with the default executor.
    value_gen: ValueGen,
    /// Reveal map accumulated from the sidecar's MutationObserver reveal edges (EVO-06).
    reveal_map: ObservedRevealMap,
    /// Execution-confirmed XSS observations accumulated this run (EVO-10).
    execution_xss: Vec<ExecutionXss>,
    /// URLs the sidecar surfaced this run, deduped in first-seen order (the frontier feed).
    discovered_urls: Vec<String>,
    /// Set once the child crashed / an IO or parse error occurred — subsequent evals are neutral.
    failed: bool,
}

impl SidecarExecutor {
    /// Spawn the sidecar binary at `bin`, wiring its stdin/stdout for JSON IPC. `url` is the page
    /// each sequence runs against; `policy` is the egress policy the sidecar enforces. Returns an
    /// `Err` on spawn failure so the coordinator can fall back to the default no-browser path.
    ///
    /// `kill_on_drop` guarantees the sidecar (and the Chrome it owns) is reaped if this executor is
    /// dropped without an explicit [`SidecarExecutor::shutdown`].
    pub fn spawn(
        bin: &str,
        url: impl Into<String>,
        policy: proto::WirePolicy,
    ) -> std::io::Result<Self> {
        let mut child = Command::new(bin)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true)
            .spawn()?;
        let stdin = child.stdin.take().ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::BrokenPipe, "sidecar stdin unavailable")
        })?;
        let stdout = child.stdout.take().ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::BrokenPipe, "sidecar stdout unavailable")
        })?;
        Ok(Self {
            child,
            stdin: Some(stdin),
            stdout: BufReader::new(stdout).lines(),
            url: url.into(),
            policy,
            value_gen: ValueGen::new(),
            reveal_map: ObservedRevealMap::new(),
            execution_xss: Vec::new(),
            discovered_urls: Vec::new(),
            failed: false,
        })
    }

    /// Build the evo gene pool from `forms` (EVO-04): a `TypeText`/`Select` gene per named input
    /// (value from the shared heuristics) plus a trailing `Submit` gene per form. The sidecar
    /// resolves each element ref to a live DOM node and drives the faithful interaction.
    pub fn gene_pool(&mut self, forms: &[Form]) -> Vec<Gene> {
        let mut genes: Vec<Gene> = Vec::new();
        for (i, form) in forms.iter().enumerate() {
            for input in &form.inputs {
                if input.name.is_empty() {
                    continue;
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
            genes.push(Gene::new(
                ElementRef::new(format!("submit#{i}")),
                Action::Submit,
                None,
            ));
        }
        genes
    }

    /// The reveal map accumulated from the sidecar's MutationObserver edges this run (EVO-06).
    pub fn reveal_map(&self) -> &ObservedRevealMap {
        &self.reveal_map
    }

    /// Execution-confirmed XSS observations this run (`xss: execution` tier, EVO-10).
    pub fn execution_xss(&self) -> &[ExecutionXss] {
        &self.execution_xss
    }

    /// URLs the sidecar surfaced this run (deduped, first-seen order) — the frontier feed.
    pub fn discovered_urls(&self) -> &[String] {
        &self.discovered_urls
    }

    /// Whether the child crashed / an IO or parse error occurred (subsequent evals are neutral).
    pub fn failed(&self) -> bool {
        self.failed
    }

    /// Gracefully stop the sidecar: drop stdin (EOF → the sidecar loop exits and closes Chrome),
    /// then await the child. Best-effort; `kill_on_drop` is the backstop.
    pub async fn shutdown(mut self) {
        self.stdin = None; // drop → EOF on the child's stdin
        let _ = self.child.wait().await;
    }

    /// Map a core [`Sequence`] to the wire request for this executor's page + policy.
    fn to_request(&self, seq: &Sequence) -> proto::SidecarRequest {
        let genes = seq
            .genes()
            .iter()
            .map(|g| proto::WireGene {
                element: g.element_ref.as_str().to_string(),
                action: action_wire(g.action).to_string(),
                value: g.value.clone(),
            })
            .collect();
        proto::SidecarRequest {
            url: self.url.clone(),
            genes,
            policy: self.policy.clone(),
        }
    }

    /// Exchange one request/response line with the sidecar. Any IO/parse error (a crashed child, a
    /// truncated line, malformed JSON) is reported so the caller can degrade to a neutral outcome.
    async fn exchange(
        &mut self,
        req: &proto::SidecarRequest,
    ) -> std::io::Result<proto::SidecarResponse> {
        let stdin = self.stdin.as_mut().ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::BrokenPipe, "sidecar stdin closed")
        })?;
        let mut line = serde_json::to_string(req).map_err(std::io::Error::other)?;
        line.push('\n');
        stdin.write_all(line.as_bytes()).await?;
        stdin.flush().await?;

        match self.stdout.next_line().await? {
            Some(resp_line) => {
                serde_json::from_str(&resp_line).map_err(std::io::Error::other)
            }
            None => Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "sidecar closed stdout before replying",
            )),
        }
    }

    /// Fold one wire response into `self` (reveal map, execution XSS, discovered URLs) and produce
    /// the core [`SequenceOutcome`].
    fn absorb(&mut self, resp: proto::SidecarResponse) -> SequenceOutcome {
        // Real MutationObserver dependency edges → the accumulated reveal map (EVO-06).
        for edge in &resp.reveal_edges {
            let revealed: Vec<ElementRef> =
                edge.revealed.iter().map(ElementRef::new).collect();
            if !revealed.is_empty() {
                self.reveal_map
                    .observe(&ElementRef::new(edge.trigger.clone()), &revealed);
            }
        }
        // Execution-confirmed XSS (the differentiator over the default `structural` tier).
        if resp.xss_execution {
            self.execution_xss.push(ExecutionXss {
                url: self.url.clone(),
                detail: resp.xss_detail.clone(),
            });
        }
        // Frontier feed: newly-surfaced URLs, deduped first-seen.
        for u in &resp.discovered_urls {
            if !self.discovered_urls.contains(u) {
                self.discovered_urls.push(u.clone());
            }
        }
        SequenceOutcome {
            filled: resp.filled,
            // The Tier-5 sidecar does not synthesize file uploads in v4 (default-executor only).
            uploaded: 0,
            submitted: resp.submitted,
            submit_signals: SubmitSignals {
                canary_echo: resp.canary_echo,
                redirect_3xx: resp.redirect_3xx,
                success_2xx: resp.success_2xx,
                created_surface: resp.created_surface,
            },
            new_surface: resp.new_surface,
            state_novel: resp.state_novel,
            invalid: resp.invalid,
            revealed: resp.revealed.into_iter().map(ElementRef::new).collect(),
        }
    }
}

impl Executor for SidecarExecutor {
    fn evaluate<'a>(
        &'a mut self,
        seq: &'a Sequence,
    ) -> Pin<Box<dyn Future<Output = SequenceOutcome> + Send + 'a>> {
        Box::pin(async move {
            // Once the child has failed, every further evaluation is a neutral no-op (no panic).
            if self.failed {
                return SequenceOutcome::default();
            }
            let req = self.to_request(seq);
            match self.exchange(&req).await {
                Ok(resp) => self.absorb(resp),
                Err(_) => {
                    // Child crash / IO / parse error → mark failed + return a NEUTRAL outcome.
                    self.failed = true;
                    SequenceOutcome::default()
                }
            }
        })
    }

    /// Expose the sidecar-accumulated reveal map so the engine feeds it into each generation's
    /// dependency-ordered mutation (PM↔ESM loop). Cloned by value — no borrow held across evals.
    fn observed_reveal(&self) -> Option<ObservedRevealMap> {
        if self.reveal_map.is_empty() {
            None
        } else {
            Some(self.reveal_map.clone())
        }
    }
}

/// Map a core [`Action`] to its wire verb (matching the core's `#[serde(rename_all = "camelCase")]`).
fn action_wire(action: Action) -> &'static str {
    match action {
        Action::TypeText => "typeText",
        Action::Click => "click",
        Action::Select => "select",
        Action::Upload => "upload",
        Action::Submit => "submit",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn action_wire_matches_core_serde_names() {
        // These must equal the core `Action` camelCase serde names so the sidecar can round-trip.
        assert_eq!(action_wire(Action::TypeText), "typeText");
        assert_eq!(action_wire(Action::Click), "click");
        assert_eq!(action_wire(Action::Select), "select");
        assert_eq!(action_wire(Action::Upload), "upload");
        assert_eq!(action_wire(Action::Submit), "submit");
    }

    #[test]
    fn spawn_missing_binary_is_graceful_err_not_panic() {
        let err = SidecarExecutor::spawn(
            "/nonexistent/evocrawl-sidecar-xyzzy",
            "http://127.0.0.1/",
            proto::WirePolicy::default(),
        );
        assert!(err.is_err(), "spawning a missing binary must be a graceful Err");
    }
}
