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
#[derive(Debug, Clone)]
pub struct TaintFinding {
    /// The page URL the sidecar drove when the flow was observed.
    pub url: String,
    /// The canonical client-side source the marker tagged (`location`/`referrer`/…), or
    /// `domClobbering` for an oracle-attributed client-side gadget flow (DOMSINK-03).
    pub source: String,
    /// The canonical sink the tainted value reached (`innerHTML`/`eval`/…).
    pub sink: String,
    /// `Firm` = flow + execution; `Tentative` = flow alone (RT:MINOR-4). For a GADGET flow
    /// (non-empty [`gadget_chain`](Self::gadget_chain)) this is set PER-CANDIDATE from the chain's
    /// own `executed` observation — DECOUPLED from the per-run `xss_execution` stamp (✎RT-B1).
    pub confidence: Confidence,
    /// v20.0 P115 (DOMSINK-03, ✎RT-B1/✎RT-m4): the per-candidate DOM-gadget chain that produced this
    /// flow (empty for a plain marker flow). EXCLUDED from the `Eq`/dedup key `(url, source, sink,
    /// confidence)` — see the manual `PartialEq` below — so it never splits an otherwise-identical
    /// finding into two.
    pub gadget_chain: Vec<proto::WireGadgetStep>,
    /// v20.0 P117 (DOMTAINT-01): this flow is a char/substring (partial) provenance match — a
    /// high-entropy sub-window of the marker reached the sink, but not the full marker. Always
    /// `Tentative` (never `Firm`). EXCLUDED from the `Eq`/dedup key.
    pub partial: bool,
    /// v20.0 P117 (DOMTAINT-02): a sanitizer-bypass witness — the tainted value reached an
    /// HTML/JS-executing sink AND the bypass payload actually EXECUTED on this run (the core asserts
    /// this ONLY when execution is confirmed, so it is always paired with `Firm`). EXCLUDED from the
    /// `Eq`/dedup key.
    pub sanitizer_bypassed: bool,
}

// ✎RT-m4: dedup identity is `(url, source, sink, confidence)`; the per-candidate `gadget_chain` is
// enrichment, NOT identity. A derived `Eq` would fold it into the key.
impl PartialEq for TaintFinding {
    fn eq(&self, other: &Self) -> bool {
        self.url == other.url
            && self.source == other.source
            && self.sink == other.sink
            && self.confidence == other.confidence
    }
}
impl Eq for TaintFinding {}

impl TaintFinding {
    /// The distinct finding kind this record surfaces as (separate from execution/structural).
    pub const KIND: &'static str = "xss: taint";
}

/// A confirmed client-side **prototype-pollution SOURCE** finding (DOMSINK-04 kind (a), ✎I-m5): the
/// sidecar's per-candidate PP oracle observed the app's pollution PRIMITIVE writing `Object.prototype[key]`
/// LIVE (an accessor sentinel caught the write). A DISTINCT finding KIND from [`TaintFinding`]
/// (`xss: taint`) — it is NOT rendered as an XSS finding: it records that the app HAS a
/// prototype-pollution sink (the primitive fired), not that a script executed. `Firm` = the sentinel
/// fired for THIS candidate's probe (per-candidate, DECOUPLED from the per-run `xss_execution`); the
/// kind (b) gadget CHAIN rides [`TaintFinding::gadget_chain`] instead. Never feeds the `w_dom` gadget
/// reward (DEC-116-3 — only gadget-CHAIN executions do).
#[derive(Debug, Clone, PartialEq)]
pub struct ProtoPollutionFinding {
    /// The page URL the sidecar drove when the pollution primitive was observed.
    pub url: String,
    /// The `Object.prototype` property key the pollution primitive wrote (the canary the oracle probed).
    pub key: String,
    /// `Firm` = the accessor sentinel observed the live write for this candidate; `Tentative` reserved
    /// for a defensively-mapped unobserved record (the oracle only emits observed = `Firm`).
    pub confidence: Confidence,
}

impl ProtoPollutionFinding {
    /// The distinct finding kind this record surfaces as — NOT `xss: taint`, NOT an execution finding.
    pub const KIND: &'static str = "dom: prototype-pollution-source";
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
    /// Sidecar-only capability-status rows accumulated this run (OUT-22, ✎RT-M2): reasons the
    /// browser-free core cannot itself infer (closed-shadow introspection opacity, settle-timeout),
    /// deduped across evals and rendered at close (P118).
    capabilities: Vec<proto::WireCapability>,
    /// Confirmed `dom: prototype-pollution-source` findings this run (DOMSINK-04 kind (a)): a pollution
    /// primitive the per-candidate oracle observed writing `Object.prototype` live. A DISTINCT kind
    /// from [`taint_findings`](Self::taint_findings) — never rendered as XSS, never feeds `w_dom`.
    proto_pollution_findings: Vec<ProtoPollutionFinding>,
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
            .map(|(source, marker)| proto::WireTaintMarker {
                anchor: Some(proto::WireTaintAnchor::for_marker(&marker)),
                source,
                marker,
            })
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
            capabilities: Vec::new(),
            proto_pollution_findings: Vec::new(),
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

    /// Sidecar-only capability-status rows accumulated this run (OUT-22): closed-shadow-root
    /// introspection opacity, settle-timeout, un-traversed framework — carried from the sidecar so
    /// the close-time §9.3 renderer (P118) can surface reasons the core cannot observe.
    pub fn capabilities(&self) -> &[proto::WireCapability] {
        &self.capabilities
    }

    /// Confirmed `dom: prototype-pollution-source` findings this run (DOMSINK-04 kind (a)) — the app's
    /// pollution PRIMITIVE observably wrote `Object.prototype`. Distinct from
    /// [`taint_findings`](Self::taint_findings); the kind (b) gadget chain rides a `TaintFinding`.
    pub fn proto_pollution_findings(&self) -> &[ProtoPollutionFinding] {
        &self.proto_pollution_findings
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

    /// v20.0 DOMFIT-02: count of `Firm`-tier MARKER-flow (`flow + execution`) taint findings so far.
    /// `absorb` reads this twice — a pre-loop snapshot and a post-loop re-read — so the per-eval
    /// `taint_flow_count` is exactly the delta of NEW Firm marker flows this evaluation added
    /// (dedup'd). A `Tentative` finding never increments it, so a flow-alone contributes zero
    /// (✎I-M1). A NAMED, nm-enrollable `dom-xss`-only symbol (absent from the default rlib).
    ///
    /// **✎RT-B1 (load-bearing, DEC-115-3):** GADGET findings (non-empty `gadget_chain`) are
    /// EXCLUDED — their per-candidate `Firm` must NOT leak into the coarse per-run w_dom base reward.
    /// The gadget reward is a SEPARATE per-candidate counter P116 wires; here the gadget signal is
    /// merely INTRODUCED (recorded on `TaintFinding.gadget_chain`), never rewarded.
    #[cfg(feature = "dom-xss")]
    fn firm_flow_count(&self) -> usize {
        self.taint_findings
            .iter()
            .filter(|f| f.confidence == Confidence::Firm && f.gadget_chain.is_empty())
            .count()
    }

    /// v20.0 P116 (DOMFIT-01 completion, ✎RT-B1): count of PER-CANDIDATE-CONFIRMED gadget executions —
    /// `Firm` gadget-CHAIN findings (`gadget_chain` non-empty AND at least one step `executed`). This is
    /// the EXACT complement of [`firm_flow_count`](Self::firm_flow_count) (`Firm && gadget_chain.is_empty()`):
    /// the two partition the Firm findings, so neither double-counts. `absorb` reads it twice (a pre-loop
    /// snapshot + a post-loop re-read), so `SequenceOutcome::gadget_flow_count` is exactly the per-eval
    /// delta of NEW confirmed gadget executions. A consumed-but-unexecuted chain is `Tentative` ⇒ NEVER
    /// counted (reachability-only earns ZERO — ✎RT-B1). This feeds `w_dom` on a path SEPARATE from the
    /// coarse per-run `taint_flow_count` Firm delta. A NAMED, nm-enrollable `dom-xss`-only symbol.
    #[cfg(feature = "dom-xss")]
    fn gadget_firm_count(&self) -> usize {
        self.taint_findings
            .iter()
            .filter(|f| f.confidence == Confidence::Firm && !f.gadget_chain.is_empty())
            .count()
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
        // v20.0 DOMFIT-02: snapshot the Firm-tier count BEFORE the loop so the per-eval delta counts
        // ONLY NEW Firm flows this absorb added (dedup'd); a Tentative flow-alone adds zero.
        #[cfg(feature = "dom-xss")]
        let firm_pre_len = self.firm_flow_count();
        // v20.0 P116 (✎RT-B1): snapshot the per-candidate gadget-Firm count BEFORE the loop on a path
        // SEPARATE from firm_flow_count — its post-loop delta is the ONLY quantity the w_dom gadget
        // sub-term rewards (per-candidate-confirmed gadget executions, never reachability-only).
        #[cfg(feature = "dom-xss")]
        let gadget_pre_len = self.gadget_firm_count();
        for flow in &resp.taint_flows {
            // A GADGET flow (non-empty gadget_chain) is attributed by the per-candidate ORACLE, not
            // by a core-minted source marker, so it bypasses the minted-source drift guard
            // (DEC-115-4); a plain marker flow still requires a source the core actually seeded.
            let attributed = !flow.gadget_chain.is_empty()
                || self.taint_markers.iter().any(|m| m.source == flow.source);
            if !attributed {
                continue; // drop a flow for a source we never seeded (spurious / drift guard)
            }
            // ✎RT-B1: a gadget flow's confidence is PER-CANDIDATE (from the chain's own `executed`
            // observation), DECOUPLED from the per-run `xss_execution`: any executed step ⇒ `Firm`
            // (a real gadget ran for that candidate); a consumed-but-unexecuted chain ⇒ `Tentative`
            // (surface fact). A plain marker flow keeps the legacy per-run `flow_confidence`.
            let confidence = if !flow.gadget_chain.is_empty() {
                // ✎RT-B1: a gadget flow's confidence is PER-CANDIDATE (from the chain's own
                // `executed` observation), DECOUPLED from the per-run `xss_execution`.
                if flow.gadget_chain.iter().any(|g| g.executed) {
                    Confidence::Firm
                } else {
                    Confidence::Tentative
                }
            } else if flow.partial {
                // v20.0 P117 (DOMTAINT-01): char/substring provenance is NEVER `Firm` — a partial
                // flow is `Tentative` regardless of execution (never `Firm` on a partial flow).
                Confidence::Tentative
            } else {
                // Full marker flow: `Firm` iff real JS execution on the same run (the base honesty
                // tier). A DOMTAINT-02 sanitizer-bypass witness reaches `Firm` ONLY via this gate.
                flow_confidence
            };
            let finding = TaintFinding {
                url: self.url.clone(),
                source: flow.source.clone(),
                sink: flow.sink.clone(),
                confidence,
                gadget_chain: flow.gadget_chain.clone(),
                partial: flow.partial,
                // v20.0 P117 (DOMTAINT-02): a sanitizer-bypass witness is asserted ONLY when the
                // bypass payload ACTUALLY executed (Firm gate) — reaching an executing sink alone is
                // not enough (never `Firm` on a partial/char-provenance flow without execution).
                sanitizer_bypassed: flow.sanitizer_bypassed && resp.xss_execution,
            };
            if !self.taint_findings.contains(&finding) {
                self.taint_findings.push(finding);
            }
        }
        // v20.0 DOMFIT-02: the per-eval delta of NEW Firm-tier flows — the ONLY quantity w_dom rewards.
        #[cfg(feature = "dom-xss")]
        let taint_flow_count = self.firm_flow_count() - firm_pre_len;
        // v20.0 P116 (✎RT-B1): the per-eval delta of NEW per-candidate-confirmed gadget executions —
        // SEPARATE from `taint_flow_count`; the ONLY quantity the w_dom gadget sub-term rewards.
        #[cfg(feature = "dom-xss")]
        let gadget_flow_count = self.gadget_firm_count() - gadget_pre_len;
        // Frontier feed: newly-surfaced URLs, deduped first-seen.
        for u in &resp.discovered_urls {
            if !self.discovered_urls.contains(u) {
                self.discovered_urls.push(u.clone());
            }
        }
        // v20.0 DOMSPA-01: client-side routes the page reached (pushState/replaceState/hash) are
        // frontier feed too — already scope-filtered sidecar-side through the SAME gate as
        // discovered_urls (DEC-113-2); merge them deduped first-seen alongside the surfaced links.
        for u in &resp.spa_routes {
            if !self.discovered_urls.contains(u) {
                self.discovered_urls.push(u.clone());
            }
        }
        // v20.0 OUT-22: accumulate sidecar-only capability-status rows (closed-shadow introspection
        // opacity, settle-timeout, …), deduped across evals, so P118 can render reasons the
        // browser-free core cannot itself observe.
        for cap in &resp.capabilities {
            if !self.capabilities.contains(cap) {
                self.capabilities.push(cap.clone());
            }
        }
        // v20.0 P116 (DOMSINK-04 kind (a)): map prototype-pollution SOURCE primitives the oracle
        // observed executing to a DISTINCT finding kind (NOT xss: taint). Firm iff the accessor
        // sentinel caught the live write for this candidate (per-candidate, decoupled from the per-run
        // xss_execution). Deduped on (url, key, confidence). Never feeds w_dom (DEC-116-3).
        for pp in &resp.proto_pollution {
            let finding = ProtoPollutionFinding {
                url: self.url.clone(),
                key: pp.key.clone(),
                confidence: if pp.executed {
                    Confidence::Firm
                } else {
                    Confidence::Tentative
                },
            };
            if !self.proto_pollution_findings.contains(&finding) {
                self.proto_pollution_findings.push(finding);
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
            #[cfg(feature = "discover")]
            novel_undoc_ops: 0,
            #[cfg(feature = "discover")]
            confirmed_undoc_ops: 0,
            #[cfg(feature = "dom-xss")]
            taint_flow_count,
            #[cfg(feature = "dom-xss")]
            gadget_flow_count,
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
        // One marker per canonical source, in the fixed source order (TAINT-01/03). Under `dom-xss`
        // the NAMED `DOM_XSS_TAINT_SOURCES` extension is chained on (✎I-B1, P114).
        let sources: Vec<&str> = req
            .taint_markers
            .iter()
            .map(|m| m.source.as_str())
            .collect();
        use super::super::default_executor::TAINT_SOURCES;
        #[cfg(not(feature = "dom-xss"))]
        let expected: Vec<&str> = TAINT_SOURCES.to_vec();
        #[cfg(feature = "dom-xss")]
        let expected: Vec<&str> = TAINT_SOURCES
            .iter()
            .copied()
            .chain(super::super::default_executor::DOM_XSS_TAINT_SOURCES.iter().copied())
            .collect();
        assert_eq!(sources, expected);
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
                gadget_chain: Vec::new(),
                partial: false,
                sanitizer_bypassed: false,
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
                gadget_chain: Vec::new(),
                partial: false,
                sanitizer_bypassed: false,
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
                    gadget_chain: Vec::new(),
                    partial: false,
                    sanitizer_bypassed: false,
                },
                proto::WireTaintFlow {
                    source: "location".to_string(),
                    sink: "innerHTML".to_string(),
                    gadget_chain: Vec::new(),
                    partial: false,
                    sanitizer_bypassed: false,
                },
                // Exact duplicate → collapsed.
                proto::WireTaintFlow {
                    source: "location".to_string(),
                    sink: "innerHTML".to_string(),
                    gadget_chain: Vec::new(),
                    partial: false,
                    sanitizer_bypassed: false,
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
                        gadget_chain: Vec::new(),
                        partial: false,
                        sanitizer_bypassed: false,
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
                            gadget_chain: Vec::new(),
                            partial: false,
                            sanitizer_bypassed: false,
                        },
                        proto::WireTaintFlow {
                            source: "bogusSource".to_string(),
                            sink: "innerHTML".to_string(),
                            gadget_chain: Vec::new(),
                            partial: false,
                            sanitizer_bypassed: false,
                        },
                        proto::WireTaintFlow {
                            source: "location".to_string(),
                            sink: "innerHTML".to_string(),
                            gadget_chain: Vec::new(),
                            partial: false,
                            sanitizer_bypassed: false,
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

    /// v20.0 P117 (DOMTAINT-01) — Rust mirror of the sidecar `hasMarkerSubwindow` predicate: a
    /// contiguous run (>= 16 chars) of the marker's high-entropy hex tail is a PARTIAL match; a
    /// shorter run (or a low-entropy-prefix-only run) is below threshold => NotObserved. Kept in
    /// lock-step with `taintCheck` in `sidecar/src/main.rs` INIT_SCRIPT.
    fn js_sink_partial_hit(sink_value: &str, marker: &str) -> bool {
        const MIN: usize = 16;
        const TAIL: usize = 32;
        let l = marker.len();
        let start = if l > TAIL { l - TAIL } else { 0 };
        if l - start < MIN {
            return sink_value.contains(&marker[start..]);
        }
        (start..=l - MIN).any(|o| sink_value.contains(&marker[o..o + MIN]))
    }

    #[test]
    fn taint_partial_requires_high_entropy_subwindow_above_threshold() {
        let markers = TaintGen::mint_markers(99);
        let (_src, marker) = &markers[0];
        // A >= 16-char slice of the HIGH-ENTROPY hex tail (but not the full marker) => partial hit.
        let tail24 = &marker[marker.len() - 24..];
        assert!(js_sink_partial_hit(&format!("<div>{tail24}</div>"), marker));
        assert!(!js_sink_marker_hit(&format!("<div>{tail24}</div>"), marker), "not a FULL match");
        // A 12-char tail slice is below the 16-char threshold => NotObserved (no partial).
        let tail12 = &marker[marker.len() - 12..];
        assert!(!js_sink_partial_hit(&format!("<div>{tail12}</div>"), marker));
        // A benign string near a sink => no match at all (the firing-control shape).
        assert!(!js_sink_partial_hit("hello benign content", marker));
    }

    #[tokio::test]
    async fn absorb_partial_flow_is_tentative_never_firm() {
        // v20.0 P117 (DOMTAINT-01): a partial (char/substring) flow is ALWAYS Tentative — even when
        // an unrelated execution XSS fired on the same run (never Firm on a partial flow).
        let mut exec = cat_executor(41);
        let _ = exec.absorb(proto::SidecarResponse {
            xss_execution: true,
            xss_detail: vec!["sentinel:unrelated".to_string()],
            taint_flows: vec![proto::WireTaintFlow {
                source: "location".to_string(),
                sink: "innerHTML".to_string(),
                gadget_chain: Vec::new(),
                partial: true,
                sanitizer_bypassed: false,
            }],
            ..Default::default()
        });
        let f = exec
            .taint_findings()
            .iter()
            .find(|f| f.source == "location")
            .expect("partial flow recorded");
        assert!(f.partial, "the partial flag is preserved on the finding");
        assert_eq!(
            f.confidence,
            Confidence::Tentative,
            "a partial flow is NEVER Firm, even with xss_execution=true"
        );
        assert!(!f.sanitizer_bypassed, "a partial flow carries no sanitizer-bypass witness");
    }

    #[tokio::test]
    async fn absorb_sanitizer_bypass_is_firm_only_on_execution() {
        // v20.0 P117 (DOMTAINT-02): a full flow reaching an executing sink is a sanitizer-bypass
        // WITNESS (Firm) ONLY when execution is ALSO confirmed; the SAME flow WITHOUT execution
        // stays Tentative with NO witness (the firing-control boundary).
        let mut exec = cat_executor(42);
        // (1) bypass: full flow at innerHTML + execution => Firm + witness.
        let _ = exec.absorb(proto::SidecarResponse {
            xss_execution: true,
            xss_detail: vec!["sentinel:bypass".to_string()],
            taint_flows: vec![proto::WireTaintFlow {
                source: "location".to_string(),
                sink: "innerHTML".to_string(),
                gadget_chain: Vec::new(),
                partial: false,
                sanitizer_bypassed: true,
            }],
            ..Default::default()
        });
        let firm = exec
            .taint_findings()
            .iter()
            .find(|f| f.source == "location")
            .expect("bypass flow recorded");
        assert_eq!(firm.confidence, Confidence::Firm);
        assert!(firm.sanitizer_bypassed, "the bypass witness is asserted only because execution fired");
        // (2) correct neutralization: full flow at innerHTML but NO execution => Tentative, NO witness.
        let mut exec2 = cat_executor(43);
        let _ = exec2.absorb(proto::SidecarResponse {
            xss_execution: false,
            taint_flows: vec![proto::WireTaintFlow {
                source: "referrer".to_string(),
                sink: "innerHTML".to_string(),
                gadget_chain: Vec::new(),
                partial: false,
                sanitizer_bypassed: true,
            }],
            ..Default::default()
        });
        let t = exec2
            .taint_findings()
            .iter()
            .find(|f| f.source == "referrer")
            .expect("neutralized flow recorded");
        assert_eq!(
            t.confidence,
            Confidence::Tentative,
            "no execution => not a Firm bypass witness"
        );
        assert!(!t.sanitizer_bypassed, "the witness is NOT asserted without execution (Firm gate)");
    }

    #[tokio::test]
    async fn absorb_folds_spa_routes_into_discovered_urls_deduped() {
        // v20.0 DOMSPA-01: SPA routes the page reached are frontier feed too — merged into
        // discovered_urls deduped. Set-membership assertion (never order — the frontier is a set).
        let mut exec = cat_executor(11);
        let _ = exec.absorb(proto::SidecarResponse {
            discovered_urls: vec!["http://127.0.0.1:8080/a".to_string()],
            spa_routes: vec![
                "http://127.0.0.1:8080/spa/x".to_string(),
                // A route that coincides with a surfaced link → collapsed (idempotent dedup).
                "http://127.0.0.1:8080/a".to_string(),
            ],
            ..Default::default()
        });
        let got: std::collections::HashSet<&str> =
            exec.discovered_urls().iter().map(|s| s.as_str()).collect();
        assert!(got.contains("http://127.0.0.1:8080/a"), "surfaced link in frontier");
        assert!(got.contains("http://127.0.0.1:8080/spa/x"), "SPA route in frontier");
        // Deduped: the shared URL is present exactly once (two inputs collapsed to one).
        assert_eq!(exec.discovered_urls().len(), 2);

        // A second eval repeating a route does not double-add it (cross-eval idempotence).
        let _ = exec.absorb(proto::SidecarResponse {
            spa_routes: vec!["http://127.0.0.1:8080/spa/x".to_string()],
            ..Default::default()
        });
        assert_eq!(exec.discovered_urls().len(), 2);
    }

    #[tokio::test]
    async fn absorb_accumulates_capability_channel_deduped() {
        // v20.0 OUT-22: the sidecar-only capability-status rows are plumbed into the core, deduped
        // within a response AND across evals, for the close-time §9.3 renderer (P118).
        let mut exec = cat_executor(12);
        let cap = proto::WireCapability {
            family: "shadow-dom".to_string(),
            status: "NotObserved".to_string(),
            reason: "closed shadow-root introspection / per-root sink discovery is opaque".to_string(),
        };
        let _ = exec.absorb(proto::SidecarResponse {
            // A duplicate within one response is collapsed.
            capabilities: vec![cap.clone(), cap.clone()],
            ..Default::default()
        });
        // The SAME row in a later eval is not double-counted.
        let _ = exec.absorb(proto::SidecarResponse {
            capabilities: vec![cap.clone()],
            ..Default::default()
        });
        assert_eq!(exec.capabilities().len(), 1);
        assert_eq!(exec.capabilities()[0].family, "shadow-dom");
        assert_eq!(exec.capabilities()[0].status, "NotObserved");
        // A distinct family accumulates as a separate row.
        let _ = exec.absorb(proto::SidecarResponse {
            capabilities: vec![proto::WireCapability {
                family: "settle".to_string(),
                status: "Degraded".to_string(),
                reason: "hard settle cap reached before quiescence".to_string(),
            }],
            ..Default::default()
        });
        let fams: std::collections::HashSet<&str> =
            exec.capabilities().iter().map(|c| c.family.as_str()).collect();
        assert!(fams.contains("shadow-dom") && fams.contains("settle"));
        assert_eq!(exec.capabilities().len(), 2);
    }

    /// v20.0 P115 (DOMSINK-03, ✎RT-B1) — the LOAD-BEARING decoupling proof. A DOM-clobbering GADGET
    /// flow earns its confidence PER-CANDIDATE from `gadget_chain[].executed`, NOT from the per-run
    /// `xss_execution` stamp, and a gadget-`Firm` finding is EXCLUDED from the per-run w_dom base
    /// reward (`taint_flow_count`). Net-free (canned response, `cat` stand-in child).
    #[tokio::test]
    async fn gadget_chain_confidence_is_per_candidate_and_excluded_from_w_dom() {
        let mut exec = cat_executor(21);

        // (1) A gadget candidate that EXECUTED for its own probe → Firm, EVEN THOUGH the per-run
        // `xss_execution` is FALSE. This is the ✎RT-B1 decoupling: the Firm comes from the
        // per-candidate `executed`, never the global stamp. The gadget flow bypasses the
        // minted-source drift guard (domClobbering is oracle-attributed, not core-minted).
        let outcome = exec.absorb(proto::SidecarResponse {
            xss_execution: false,
            taint_flows: vec![proto::WireTaintFlow {
                source: "domClobbering".to_string(),
                sink: "innerHTML".to_string(),
                gadget_chain: vec![proto::WireGadgetStep {
                    family: "dom-clobbering".to_string(),
                    name: "appTemplate".to_string(),
                    sink: "innerHTML".to_string(),
                    executed: true,
                }],
                partial: false,
                sanitizer_bypassed: false,
            }],
            ..Default::default()
        });
        let g = exec
            .taint_findings()
            .iter()
            .find(|f| f.source == "domClobbering")
            .expect("gadget flow recorded despite unminted source");
        assert_eq!(
            g.confidence,
            Confidence::Firm,
            "a per-candidate executed gadget is Firm even with xss_execution=false (decoupled)"
        );
        assert!(!g.gadget_chain.is_empty(), "the gadget chain is preserved on the finding");
        // The gadget Firm is NOT counted into the per-run w_dom base reward (DEC-115-3): P116 wires
        // the separate per-candidate gadget counter; here the delta stays zero.
        #[cfg(feature = "dom-xss")]
        assert_eq!(
            outcome.taint_flow_count, 0,
            "a gadget-Firm finding must NOT leak into the per-run taint_flow_count (w_dom base)"
        );
        #[cfg(not(feature = "dom-xss"))]
        let _ = &outcome;

        // (2) A gadget candidate that was CONSUMED to a sink but did NOT execute → Tentative (surface
        // fact, never Firm) — even if the per-run xss_execution is TRUE (some unrelated payload ran).
        let _ = exec.absorb(proto::SidecarResponse {
            xss_execution: true,
            xss_detail: vec!["sentinel:unrelated".to_string()],
            taint_flows: vec![proto::WireTaintFlow {
                source: "domClobbering".to_string(),
                sink: "document.write".to_string(),
                gadget_chain: vec![proto::WireGadgetStep {
                    family: "dom-clobbering".to_string(),
                    name: "cfgName".to_string(),
                    sink: "document.write".to_string(),
                    executed: false,
                }],
                partial: false,
                sanitizer_bypassed: false,
            }],
            ..Default::default()
        });
        let t = exec
            .taint_findings()
            .iter()
            .find(|f| f.sink == "document.write")
            .expect("consumed-but-unexecuted gadget flow recorded");
        assert_eq!(
            t.confidence,
            Confidence::Tentative,
            "a consumed-but-unexecuted gadget stays Tentative even when the per-run xss_execution is true"
        );
    }

    /// v20.0 P116 (DOMSINK-04 kind (a)) — a WireProtoPollution the oracle recorded as OBSERVABLY
    /// EXECUTING maps to a `ProtoPollutionFinding` of the DISTINCT `dom: prototype-pollution-source`
    /// kind (Firm, per-candidate), deduped, and NEVER rendered as an `xss: taint` finding. Net-free.
    #[tokio::test]
    async fn absorb_maps_proto_pollution_to_distinct_source_finding_kind() {
        let mut exec = cat_executor(31);
        let _ = exec.absorb(proto::SidecarResponse {
            proto_pollution: vec![
                proto::WireProtoPollution { key: "template".to_string(), executed: true },
                // Exact duplicate → collapsed on (url, key, confidence).
                proto::WireProtoPollution { key: "template".to_string(), executed: true },
            ],
            ..Default::default()
        });
        assert_eq!(exec.proto_pollution_findings().len(), 1, "deduped on (url,key,confidence)");
        let f = &exec.proto_pollution_findings()[0];
        assert_eq!(f.key, "template");
        assert_eq!(
            f.confidence,
            Confidence::Firm,
            "an observably-executed pollution primitive is Firm (per-candidate)"
        );
        assert_eq!(ProtoPollutionFinding::KIND, "dom: prototype-pollution-source");
        // Kind (a) is a DISTINCT finding kind — NOT rendered as an xss: taint finding.
        assert!(
            exec.taint_findings().is_empty(),
            "the prototype-pollution SOURCE kind is NOT an xss: taint finding"
        );
    }

    /// v20.0 P116 (DOMFIT-01 completion, ✎RT-B1) — the LOAD-BEARING w_dom gadget-wiring proof: the
    /// per-candidate gadget-execution counter (`gadget_flow_count`) counts ONLY `Firm` gadget-CHAIN
    /// confirmations, on a path SEPARATE from `taint_flow_count`; a Tentative (reachability-only) chain
    /// earns ZERO; a plain marker Firm flow touches ONLY the base counter. Net-free (canned + `cat`).
    #[tokio::test]
    async fn gadget_flow_count_counts_only_per_candidate_gadget_firm_separate_from_taint() {
        let mut exec = cat_executor(32);

        // (1) A per-candidate EXECUTED prototype-pollution gadget chain (xss_execution=false) →
        // gadget_flow_count 1, taint_flow_count 0 (SEPARATE; the gadget Firm never leaks into the base).
        let o1 = exec.absorb(proto::SidecarResponse {
            xss_execution: false,
            taint_flows: vec![proto::WireTaintFlow {
                source: "prototypePollution".to_string(),
                sink: "innerHTML".to_string(),
                gadget_chain: vec![proto::WireGadgetStep {
                    family: "prototype-pollution".to_string(),
                    name: "template".to_string(),
                    sink: "innerHTML".to_string(),
                    executed: true,
                }],
                partial: false,
                sanitizer_bypassed: false,
            }],
            ..Default::default()
        });
        #[cfg(feature = "dom-xss")]
        {
            assert_eq!(o1.gadget_flow_count, 1, "an executed gadget increments the SEPARATE gadget counter");
            assert_eq!(o1.taint_flow_count, 0, "a gadget Firm must NOT leak into the per-run taint_flow_count base");
        }
        #[cfg(not(feature = "dom-xss"))]
        let _ = &o1;

        // (2) A consumed-but-unexecuted chain (Tentative) → gadget_flow_count 0 even with an unrelated
        // per-run xss_execution=true. Reachability-only is NEVER rewarded (✎RT-B1).
        let o2 = exec.absorb(proto::SidecarResponse {
            xss_execution: true,
            xss_detail: vec!["sentinel:unrelated".to_string()],
            taint_flows: vec![proto::WireTaintFlow {
                source: "prototypePollution".to_string(),
                sink: "document.write".to_string(),
                gadget_chain: vec![proto::WireGadgetStep {
                    family: "prototype-pollution".to_string(),
                    name: "content".to_string(),
                    sink: "document.write".to_string(),
                    executed: false,
                }],
                partial: false,
                sanitizer_bypassed: false,
            }],
            ..Default::default()
        });
        #[cfg(feature = "dom-xss")]
        assert_eq!(o2.gadget_flow_count, 0, "a Tentative (reachability-only) gadget chain is NEVER counted");
        #[cfg(not(feature = "dom-xss"))]
        let _ = &o2;

        // (3) A plain Firm MARKER flow → taint_flow_count 1, gadget_flow_count 0 (base path only).
        let o3 = exec.absorb(proto::SidecarResponse {
            xss_execution: true,
            xss_detail: vec!["sentinel:1".to_string()],
            taint_flows: vec![proto::WireTaintFlow {
                source: "location".to_string(),
                sink: "eval".to_string(),
                gadget_chain: Vec::new(),
                partial: false,
                sanitizer_bypassed: false,
            }],
            ..Default::default()
        });
        #[cfg(feature = "dom-xss")]
        {
            assert_eq!(o3.taint_flow_count, 1, "a plain Firm marker flow increments the base counter");
            assert_eq!(o3.gadget_flow_count, 0, "a plain marker flow never touches the gadget counter");
        }
        #[cfg(not(feature = "dom-xss"))]
        let _ = &o3;
    }

    /// v20.0 P118 (OUT-22 / BUILD-38) — the CORE-half net-free E2E: drive the real `absorb` (the core
    /// half) over synthetic `proto` `SidecarResponse`s (the wire half) and prove the two output axes
    /// come out honest, WITHOUT a browser. The render half is exercised end-to-end in
    /// `tests/dom_xss_two_axis_output.rs`; together they are the comprehensive net-free E2E witness.
    #[tokio::test]
    async fn net_free_core_half_absorbs_both_axes_and_maps_honestly() {
        let mut exec = cat_executor(918);
        // Eval 1: capability channel (honest statuses) + a Firm exec-confirmed marker flow.
        let _ = exec.absorb(proto::SidecarResponse {
            xss_execution: true,
            xss_detail: vec!["sentinel:pwn".to_string()],
            taint_flows: vec![proto::WireTaintFlow {
                source: "location".to_string(),
                sink: "innerHTML".to_string(),
                gadget_chain: Vec::new(),
                partial: false,
                sanitizer_bypassed: false,
            }],
            capabilities: vec![
                proto::WireCapability {
                    family: "shadow-dom".to_string(),
                    status: "NotObserved".to_string(),
                    reason: "closed shadow-root introspection is opaque".to_string(),
                },
                proto::WireCapability {
                    family: "trusted-types".to_string(),
                    status: "NotObserved".to_string(),
                    reason: "Trusted-Types enforcing; sink downgraded not fired".to_string(),
                },
            ],
            ..Default::default()
        });
        // Eval 2 (same context, no execution): a flow-alone → Tentative; a duplicate capability row is
        // collapsed; a new `settle` Degraded row accumulates.
        let _ = exec.absorb(proto::SidecarResponse {
            xss_execution: false,
            taint_flows: vec![proto::WireTaintFlow {
                source: "referrer".to_string(),
                sink: "document.write".to_string(),
                gadget_chain: Vec::new(),
                partial: false,
                sanitizer_bypassed: false,
            }],
            capabilities: vec![
                proto::WireCapability {
                    family: "shadow-dom".to_string(),
                    status: "NotObserved".to_string(),
                    reason: "closed shadow-root introspection is opaque".to_string(),
                },
                proto::WireCapability {
                    family: "settle".to_string(),
                    status: "Degraded".to_string(),
                    reason: "hard settle cap reached".to_string(),
                },
            ],
            ..Default::default()
        });

        // CORE half: the capability channel accumulated deduped across evals (3 distinct families).
        let caps = exec.capabilities();
        assert_eq!(caps.len(), 3, "capabilities dedup across evals: {caps:?}");
        // FIDELITY: the exec-confirmed flow is Firm, the flow-alone is Tentative.
        let firm = exec.taint_findings().iter().find(|f| f.source == "location").unwrap();
        let tent = exec.taint_findings().iter().find(|f| f.source == "referrer").unwrap();
        assert_eq!(firm.confidence, Confidence::Firm, "flow+execution ⇒ Firm");
        assert_eq!(tent.confidence, Confidence::Tentative, "flow-alone ⇒ Tentative");

        // The crawl.rs contract map: capabilities() → DomCapabilityRow, taint_findings() → TaintFlowRecord.
        let cap_rows: Vec<crate::report::DomCapabilityRow> = caps
            .iter()
            .map(|c| crate::report::DomCapabilityRow {
                family: c.family.clone(),
                status: c.status.clone(),
                reason: c.reason.clone(),
            })
            .collect();
        // Honesty: every mapped status is a real §9.3 label, never NotPresent.
        assert!(
            cap_rows.iter().all(|r| r.status != "NotPresent"),
            "no capability row may read NotPresent (NotObserved != NotPresent)"
        );
        assert!(cap_rows.iter().any(|r| r.family == "settle" && r.status == "Degraded"));
        // Serialize the mapped capability axis and prove no minted marker/anchor byte leaks into it.
        let blob = serde_json::to_string(&cap_rows).unwrap();
        assert!(!blob.to_lowercase().contains("esmtaint"), "no minted marker in the capability axis");
        assert!(!blob.to_lowercase().contains("not_present"));
    }
}
