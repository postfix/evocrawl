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

use super::default_executor::{TaintGen, ValueGen};
use super::deps::ObservedRevealMap;
use super::execute::{Executor, SequenceOutcome, SubmitSignals};
use super::gene::{Action, ElementRef, Gene, Sequence};
use crate::detect::findings::Confidence;
use crate::surface::Form;

/// An execution-confirmed XSS observation reported by the sidecar (the `xss: execution` tier).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionXss {
    /// The page URL the sidecar drove when the payload executed.
    pub url: String,
    /// The fired sentinel tag(s) / dialog message(s) proving REAL JS execution (not reflection).
    pub detail: Vec<String>,
}

/// A confirmed source→sink **taint flow** surfaced as the distinct `xss: taint` finding (TAINT-02),
/// separate from the `xss: execution` / `xss: structural` tiers. A core-minted source marker reached
/// a hooked sink in the sidecar's browser (full-marker match, RT:MINOR-4). The confidence encodes
/// the honesty contract: `Firm` when real JS execution was ALSO confirmed on the same run
/// (flow+execution), `Tentative` for a flow alone — marker-taint is not byte-precise (see the
/// fidelity-ceiling note on [`SidecarExecutor::absorb`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaintFinding {
    /// The page URL the sidecar drove when the flow was observed.
    pub url: String,
    /// The canonical client-side source the marker tagged (`location`/`referrer`/…).
    pub source: String,
    /// The canonical sink the tainted value reached (`innerHTML`/`eval`/…).
    pub sink: String,
    /// `Firm` = flow + execution on the same run; `Tentative` = flow alone (RT:MINOR-4).
    pub confidence: Confidence,
}

impl TaintFinding {
    /// The distinct finding kind this record surfaces as (separate from execution/structural).
    pub const KIND: &'static str = "xss: taint";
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
    /// Core-minted, seed-derived taint markers handed to the sidecar each request (TAINT-03).
    taint_markers: Vec<proto::WireTaintMarker>,
    /// The run seed the markers were minted from (TAINT-04 determinism provenance).
    taint_seed: u64,
    /// Confirmed `xss: taint` findings accumulated this run (TAINT-02), tiered Firm/Tentative.
    taint_findings: Vec<TaintFinding>,
    /// URLs the sidecar surfaced this run, deduped in first-seen order (the frontier feed).
    discovered_urls: Vec<String>,
    /// Set once the child crashed / an IO or parse error occurred — subsequent evals are neutral.
    failed: bool,
}

impl SidecarExecutor {
    /// Spawn the sidecar binary at `bin`, wiring its stdin/stdout for JSON IPC. `url` is the page
    /// each sequence runs against; `policy` is the egress policy the sidecar enforces; `taint_seed`
    /// is the run seed the taint markers are minted from (TAINT-04). Returns an `Err` on spawn
    /// failure so the coordinator can fall back to the default no-browser path.
    ///
    /// `kill_on_drop` guarantees the sidecar (and the Chrome it owns) is reaped if this executor is
    /// dropped without an explicit [`SidecarExecutor::shutdown`].
    pub fn spawn(
        bin: &str,
        url: impl Into<String>,
        policy: proto::WirePolicy,
        taint_seed: u64,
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
        let taint_markers = TaintGen::mint_markers(taint_seed)
            .into_iter()
            .map(|(source, marker)| proto::WireTaintMarker { source, marker })
            .collect();
        Ok(Self {
            child,
            stdin: Some(stdin),
            stdout: BufReader::new(stdout).lines(),
            url: url.into(),
            policy,
            value_gen: ValueGen::new(),
            reveal_map: ObservedRevealMap::new(),
            execution_xss: Vec::new(),
            taint_markers,
            taint_seed,
            taint_findings: Vec::new(),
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

    /// Confirmed `xss: taint` findings this run (TAINT-02) — a source→sink flow, tiered Firm
    /// (flow+execution) / Tentative (flow-alone). Distinct from [`execution_xss`](Self::execution_xss).
    pub fn taint_findings(&self) -> &[TaintFinding] {
        &self.taint_findings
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
            taint_seed: self.taint_seed,
            taint_markers: self.taint_markers.clone(),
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
            Some(resp_line) => serde_json::from_str(&resp_line).map_err(std::io::Error::other),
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
            let revealed: Vec<ElementRef> = edge.revealed.iter().map(ElementRef::new).collect();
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
        // Confirmed source→sink taint flows → the distinct `xss: taint` findings (TAINT-02).
        //
        // Fidelity ceiling (documented, RT:MINOR-4): this is MARKER (substring) taint, not
        // byte-precise engine taint — a flow that base64/hash/split-rejoin TRANSFORMS the marker is
        // MISSED (the full token no longer appears at the sink). Honesty tiering: a flow corroborated
        // by real JS execution on the SAME run is `Firm` (flow+execution); a flow alone is
        // `Tentative`. Only sources the core actually minted a marker for are accepted (defensive).
        let flow_confidence = if resp.xss_execution {
            Confidence::Firm
        } else {
            Confidence::Tentative
        };
        for flow in &resp.taint_flows {
            let minted = self.taint_markers.iter().any(|m| m.source == flow.source);
            if !minted {
                continue; // drop a flow for a source we never seeded (spurious / drift guard)
            }
            let finding = TaintFinding {
                url: self.url.clone(),
                source: flow.source.clone(),
                sink: flow.sink.clone(),
                confidence: flow_confidence,
            };
            if !self.taint_findings.contains(&finding) {
                self.taint_findings.push(finding);
            }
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
            #[cfg(feature = "discover")]
            recovered_ops: 0,
            #[cfg(feature = "discover")]
            inferred_schemas: 0,
            #[cfg(feature = "discover")]
            correlated_links: Vec::new(),
            #[cfg(feature = "discover")]
            calibrated_ops: 0,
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
        // v13.0 DISCOVER-04: an Invoke gene is never sent to the sidecar (it's a protocol-op
        // invocation, not a DOM interaction). The arm exists for match exhaustiveness under
        // `--features discover` and round-trip safety (serde's camelCase name).
        #[cfg(feature = "discover")]
        Action::Invoke => "invoke",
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
            0,
        );
        assert!(
            err.is_err(),
            "spawning a missing binary must be a graceful Err"
        );
    }

    /// Spawn `cat` as a stand-in child so we can exercise the pure `absorb` / `to_request` folding
    /// (which never touch the child's stdio) without the real browser sidecar binary. Requires a
    /// tokio runtime because `tokio::process` registers the child's pipes with the reactor.
    fn cat_executor(seed: u64) -> SidecarExecutor {
        SidecarExecutor::spawn(
            "cat",
            "http://127.0.0.1:8080/page",
            proto::WirePolicy::default(),
            seed,
        )
        .expect("spawn `cat` as a stand-in child for absorb unit tests")
    }

    #[tokio::test]
    async fn request_carries_seed_derived_taint_markers() {
        let exec = cat_executor(1234);
        let seq = Sequence::new(vec![Gene::new(
            ElementRef::new("q".to_string()),
            Action::TypeText,
            Some("esm0".to_string()),
        )]);
        let req = exec.to_request(&seq);
        assert_eq!(req.taint_seed, 1234);
        // One marker per canonical source, in the fixed source order (TAINT-01/03).
        let sources: Vec<&str> = req
            .taint_markers
            .iter()
            .map(|m| m.source.as_str())
            .collect();
        assert_eq!(
            sources,
            super::super::default_executor::TAINT_SOURCES.to_vec()
        );
        // Deterministic: a second executor at the same seed mints byte-identical markers.
        let exec2 = cat_executor(1234);
        assert_eq!(exec2.to_request(&seq).taint_markers, req.taint_markers);
    }

    #[tokio::test]
    async fn absorb_maps_taint_flows_to_tiered_xss_taint_findings() {
        let mut exec = cat_executor(7);
        // Flow alone (no execution confirmed on this run) → Tentative (RT:MINOR-4).
        let _ = exec.absorb(proto::SidecarResponse {
            taint_flows: vec![proto::WireTaintFlow {
                source: "location".to_string(),
                sink: "innerHTML".to_string(),
            }],
            ..Default::default()
        });
        assert_eq!(exec.taint_findings().len(), 1);
        let f = &exec.taint_findings()[0];
        assert_eq!(
            (f.source.as_str(), f.sink.as_str()),
            ("location", "innerHTML")
        );
        assert_eq!(f.confidence, Confidence::Tentative);
        assert_eq!(TaintFinding::KIND, "xss: taint");

        // Flow + execution on the SAME run → Firm (flow+execution).
        let _ = exec.absorb(proto::SidecarResponse {
            xss_execution: true,
            xss_detail: vec!["sentinel:1".to_string()],
            taint_flows: vec![proto::WireTaintFlow {
                source: "referrer".to_string(),
                sink: "eval".to_string(),
            }],
            ..Default::default()
        });
        let firm = exec
            .taint_findings()
            .iter()
            .find(|f| f.source == "referrer")
            .expect("referrer flow recorded");
        assert_eq!(firm.confidence, Confidence::Firm);
    }

    #[tokio::test]
    async fn absorb_drops_unminted_source_and_dedups_flows() {
        let mut exec = cat_executor(3);
        let _ = exec.absorb(proto::SidecarResponse {
            taint_flows: vec![
                // A source the core never minted a marker for → dropped (drift/spurious guard).
                proto::WireTaintFlow {
                    source: "bogusSource".to_string(),
                    sink: "innerHTML".to_string(),
                },
                proto::WireTaintFlow {
                    source: "location".to_string(),
                    sink: "innerHTML".to_string(),
                },
                // Exact duplicate → collapsed.
                proto::WireTaintFlow {
                    source: "location".to_string(),
                    sink: "innerHTML".to_string(),
                },
            ],
            ..Default::default()
        });
        assert_eq!(exec.taint_findings().len(), 1);
        assert_eq!(exec.taint_findings()[0].source, "location");
    }

    /// BUILD-08 — the taint `absorb` decision stream is byte-identical across two runs at a fixed
    /// seed. `absorb` is a pure fold of (seed-minted markers, canned `SidecarResponse`s) → tiered
    /// `TaintFinding`s; feeding two same-seed executors the SAME canned response sequence must yield
    /// a byte-identical finding decision log (network-free: the responses are canned, no browser).
    #[tokio::test]
    async fn absorb_taint_decision_stream_is_byte_identical_across_two_runs() {
        fn canned() -> Vec<proto::SidecarResponse> {
            vec![
                // Flow alone → Tentative.
                proto::SidecarResponse {
                    taint_flows: vec![proto::WireTaintFlow {
                        source: "location".to_string(),
                        sink: "innerHTML".to_string(),
                    }],
                    ..Default::default()
                },
                // Flow + execution on the same run → Firm; plus an unminted source (dropped) and an
                // exact duplicate (collapsed) to exercise the full decision logic deterministically.
                proto::SidecarResponse {
                    xss_execution: true,
                    xss_detail: vec!["sentinel:1".to_string()],
                    taint_flows: vec![
                        proto::WireTaintFlow {
                            source: "referrer".to_string(),
                            sink: "eval".to_string(),
                        },
                        proto::WireTaintFlow {
                            source: "bogusSource".to_string(),
                            sink: "innerHTML".to_string(),
                        },
                        proto::WireTaintFlow {
                            source: "location".to_string(),
                            sink: "innerHTML".to_string(),
                        },
                    ],
                    ..Default::default()
                },
            ]
        }

        let run = || {
            let mut exec = cat_executor(0xBEEF);
            for resp in canned() {
                let _ = exec.absorb(resp);
            }
            // The decision log = the ordered, tiered taint findings, rendered byte-for-byte.
            format!("{:?}", exec.taint_findings())
        };

        let a = run();
        let b = run();
        assert!(
            a.contains("Firm") && a.contains("Tentative"),
            "both tiers must appear: {a}"
        );
        assert_eq!(
            a, b,
            "taint absorb decision stream must be byte-identical across two runs"
        );
    }

    /// RT:MINOR-4 — the Rust mirror of the sidecar's JS sink predicate
    /// (`value.indexOf(fullMarker) !== -1`): a flow requires the WHOLE high-entropy marker to appear
    /// at the sink; a short/low-entropy substring of it must NOT count. Kept in lock-step with the
    /// `taintCheck` matcher in `sidecar/src/main.rs` INIT_SCRIPT.
    fn js_sink_marker_hit(sink_value: &str, marker: &str) -> bool {
        !marker.is_empty() && sink_value.contains(marker)
    }

    #[test]
    fn taint_flow_requires_full_marker_match_not_substring() {
        let markers = TaintGen::mint_markers(99);
        let (_src, marker) = &markers[0];
        // Markers are high-entropy and long (prefix + index + 32 hex tail) so a full match is safe.
        assert!(marker.len() > TaintGen::MIN_ENTROPY_HEX);
        // The FULL marker reaching a sink → a flow.
        let full = format!("<div>{marker}</div>");
        assert!(js_sink_marker_hit(&full, marker));
        // A SHORT prefix substring of the marker → NO flow (never a low-entropy substring match).
        let short = &marker[..8];
        assert!(!js_sink_marker_hit(&format!("<div>{short}</div>"), marker));
    }
}
