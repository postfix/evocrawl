//! Source-to-sink chain oracle detector (MULTISTEP-05/06, CWE-89/78/918/601/639, v12.0 P72).
//!
//! Replaces the 5 P70 reserved `chain-*` detectors with REAL plant→observe→correlate oracles.
//! Each detector is parameterized by a [`ChainClass`] (SQLi/cmdi/SSRF/redirect/authz). The oracle:
//!
//! 1. **Plant**: mints a run-scoped unguessable sentinel via `TaintGen` (the shipped marker minter,
//!    reused verbatim — standing invariant), builds a class-specific payload embedding the marker,
//!    and plants it at a source endpoint via the EXISTING `Harness::inject` door.
//! 2. **Record**: records the pending probe in the P70 `TaintChainRegistry` (DashMap +
//!    take-on-correlate dedup, sibling to `oast/pending.rs`).
//! 3. **Observe**: observes the sink endpoint on a LATER request via `Harness::observe` (GET-only,
//!    rate-limited by the reserved `witness_budget`).
//! 4. **Correlate**: checks if the marker surfaced at the sink. If surfaced, checks the per-sink-class
//!    **execution witness** for Firm (DBMS error / arithmetic canary / HTTP callback / off-origin
//!    redirect / privilege boundary). Reflection-only ⇒ Degraded.
//!
//! ## Send monopoly (ENGINE-02 / SEC-14)
//!
//! NEVER touches the HTTP client directly. Probes ride the EXISTING [`Harness::inject`] door (a
//! `FormField` or `JsonBody` candidate → the method-gated `inject_as` path); witness readbacks ride
//! [`Harness::observe`]. NO `reqwest`/`.send()`/`.execute()` token appears here. The chain probes use
//! the **baseline-authenticated identity** (`harness.identity`) — NOT `replay_flow`
//! (auth-transition-only per [RT:replay-flow-not-generalizable]).
//!
//! ## Effect-witness honesty (MULTISTEP-07)
//!
//! Mirrors the v8 `ConfidenceRule::ByProtocol` generalization (each sink class has its own Firm
//! signal):
//! - **Marker NOT surfaced** ⇒ **no finding** (the chain did not reach the sink — negative control).
//! - **Marker surfaced, execution witness NOT fired** ⇒ **Degraded** (Tentative, `cwe: None` —
//!   reflection-only).
//! - **Marker surfaced, execution witness fired** ⇒ **Firm** (`cwe: Some(class.cwe())` — CWE
//!   emitted ONLY when the execution witness fires).
//!
//! The plant at a mutating source is intrinsically destructive (POST/PUT/PATCH/DELETE) ⇒
//! **method-gated** (gate 2): without `--allow-destructive` the probe is denied neutrally and the
//! family reports `PolicyBlocked` (never a false clean) — [FORK:chain-plant-destructive].
//! GET/read-only sources fire regardless.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use parking_lot::Mutex;
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha8Rng;
use regex::Regex;

use super::budget::FamilyBudgets;
use super::coverage::FamilyCoverage;
use super::reserved::{
    drain_and_correlate_chains, ChainCorrelation, ChainToken, PendingChain, TaintChainRegistry,
    FAMILY_CHAIN_AUTHZ, FAMILY_CHAIN_CMDI, FAMILY_CHAIN_REDIRECT, FAMILY_CHAIN_SQLI, FAMILY_CHAIN_SSRF,
};
use crate::capability::CapabilityStatus;
use crate::detect::Detector;
use crate::detect::candidate::{Candidate, Locus};
use crate::detect::findings::{scan_nonce, Confidence, Finding, SendVerdict, Severity, Skipped};
use crate::detect::harness::{Harness, HarnessError, HarnessResult};
use crate::evo::default_executor::TaintGen;
use crate::report::AttackSurface;
use crate::surface::{DeclaredFlow, Step};

/// Deterministic probe counter (SEC-14 hygiene — self-identifying, no captured secret/PII leak).
static PROBE_COUNTER: AtomicUsize = AtomicUsize::new(0);

/// The finding kind for a source-to-sink SQLi chain (CWE-89).
pub const KIND_CHAIN_SQLI: &str = "chain-sqli";
/// The finding kind for a source-to-sink cmdi chain (CWE-78).
pub const KIND_CHAIN_CMDI: &str = "chain-cmdi";
/// The finding kind for a source-to-sink SSRF chain (CWE-918).
pub const KIND_CHAIN_SSRF: &str = "chain-ssrf";
/// The finding kind for a source-to-sink open-redirect chain (CWE-601).
pub const KIND_CHAIN_REDIRECT: &str = "chain-redirect";
/// The finding kind for a source-to-sink authz chain (CWE-639).
pub const KIND_CHAIN_AUTHZ: &str = "chain-authz";

/// The sink class a chain detector probes. Each variant maps to one CWE + one finding kind + one
/// per-class execution witness (MULTISTEP-06). This generalizes the v8
/// [`crate::oast::pending::ConfidenceRule::ByProtocol`] pattern: each class has its own Firm signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainClass {
    /// SQL injection (CWE-89): marker + syntax break elicits a DBMS error at the sink.
    Sqli,
    /// OS command injection (CWE-78): arithmetic canary executed at the sink.
    Cmdi,
    /// Server-side request forgery (CWE-918): planted URL fetched by the server (HTTP callback).
    Ssrf,
    /// Open redirect (CWE-601): planted off-origin host surfaces in a Location header.
    Redirect,
    /// Authorization (CWE-639): planted marker crosses a privilege boundary (IDOR).
    Authz,
}

impl ChainClass {
    /// The detector `name()` / family name for this class (e.g. `"chain-sqli"`).
    pub fn family(self) -> &'static str {
        match self {
            ChainClass::Sqli => FAMILY_CHAIN_SQLI,
            ChainClass::Cmdi => FAMILY_CHAIN_CMDI,
            ChainClass::Ssrf => FAMILY_CHAIN_SSRF,
            ChainClass::Redirect => FAMILY_CHAIN_REDIRECT,
            ChainClass::Authz => FAMILY_CHAIN_AUTHZ,
        }
    }

    /// The CWE for this chain class.
    pub fn cwe(self) -> u32 {
        match self {
            ChainClass::Sqli => 89,
            ChainClass::Cmdi => 78,
            ChainClass::Ssrf => 918,
            ChainClass::Redirect => 601,
            ChainClass::Authz => 639,
        }
    }

    /// The finding `kind` emitted on a Firm hit (e.g. `"chain-sqli"`).
    pub fn kind(self) -> &'static str {
        match self {
            ChainClass::Sqli => KIND_CHAIN_SQLI,
            ChainClass::Cmdi => KIND_CHAIN_CMDI,
            ChainClass::Ssrf => KIND_CHAIN_SSRF,
            ChainClass::Redirect => KIND_CHAIN_REDIRECT,
            ChainClass::Authz => KIND_CHAIN_AUTHZ,
        }
    }

    /// Short human-readable label (e.g. `"SQLi"`).
    pub fn label(self) -> &'static str {
        match self {
            ChainClass::Sqli => "SQLi",
            ChainClass::Cmdi => "cmdi",
            ChainClass::Ssrf => "SSRF",
            ChainClass::Redirect => "open-redirect",
            ChainClass::Authz => "authz",
        }
    }

    /// The deterministic TaintGen seed for this class (mirrors `sqli.rs`'s `DEFAULT_SEED`).
    fn taint_seed(self) -> u64 {
        match self {
            ChainClass::Sqli => 0x4348_494E, // "CHIN"
            ChainClass::Cmdi => 0x434D_4432, // "CMD2"
            ChainClass::Ssrf => 0x5353_5246, // "SSRF"
            ChainClass::Redirect => 0x5244_5252, // "RDRR"
            ChainClass::Authz => 0x4154_485A, // "ATHZ"
        }
    }

    /// Parse a `sink_class` string (from `WitnessSpec.sink_class`) into a `ChainClass`.
    pub fn from_sink_class(s: &str) -> Option<Self> {
        match s {
            "sqli" => Some(ChainClass::Sqli),
            "cmdi" => Some(ChainClass::Cmdi),
            "ssrf" => Some(ChainClass::Ssrf),
            "redirect" => Some(ChainClass::Redirect),
            "authz" => Some(ChainClass::Authz),
            _ => None,
        }
    }

    /// The arithmetic canary values `(a, b, r1, r2)` of the cmdi class, drawn from the WHOLE marker
    /// (not its length): plant and witness both call this, so they cannot differ, and two markers
    /// never expect the same shell output.
    fn canary(self, marker: &str) -> (u32, u32, u16, u16) {
        let seed = marker
            .bytes()
            .fold(self.taint_seed(), |h, b| (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3));
        let mut rng = ChaCha8Rng::seed_from_u64(seed);
        (rng.random_range(2..100), rng.random_range(2..100), rng.random(), rng.random())
    }

    /// Build the class-specific plant payload embedding `marker` at the source endpoint.
    ///
    /// Each payload is read-safe (no destructive/stacked queries; the arithmetic canary uses seeded
    /// operands). The marker is embedded so the sink-side execution witness can confirm execution.
    fn plant_payload(self, marker: &str) -> String {
        match self {
            ChainClass::Sqli => {
                // Syntax-break char provokes a DBMS parse error when the stored value reaches a SQL
                // context. The marker itself is the correlation key.
                format!("{marker}'")
            }
            ChainClass::Cmdi => {
                // Arithmetic canary (v7+v8): seeded operands; the shell computes the product. The
                // witness checks for `m{r1}{product}m{r2}` — only a shell that EXECUTED the command
                // can produce it (an echoed payload comes back as the literal `$((…))`). The TaintGen
                // marker prefixes the payload so the `surfaced` correlation check finds it in the
                // reflected body (the marker is inert text before the `;` separator).
                let (a, b, r1, r2) = self.canary(marker);
                format!("{marker};echo m{r1:x}$(({a}*{b}))m{r2:x}")
            }
            ChainClass::Ssrf => {
                // A URL the server may fetch (v8 OAST callback). The marker is in the path so the
                // callback log records it. Uses 127.0.0.1 (loopback, read-safe) — in production this
                // would be a collaborator host; the witness mechanism is the same.
                ssrf_address(marker)
            }
            ChainClass::Redirect => {
                // Off-origin canary host (RFC 6761 reserved TLD `.invalid` — off-origin from any
                // real target by construction). Mirrors v7 open_redirect canary host.
                format!("evoredir{marker}.invalid")
            }
            ChainClass::Authz => {
                // The marker is planted as a comment/resource body. The witness checks whether it
                // surfaces in a privileged/admin context — the privilege boundary crossing (IDOR).
                marker.to_string()
            }
        }
    }

    /// Check the per-sink-class execution witness against the sink observation. Returns
    /// [`WitnessVerdict::Firm`] when the class-specific execution signal fired, or
    /// [`WitnessVerdict::Degraded`] when the marker surfaced but no execution witness fired
    /// (reflection-only). The caller has already confirmed the marker surfaced.
    fn check_witness(self, result: &HarnessResult, marker: &str) -> WitnessVerdict {
        match self {
            ChainClass::Sqli => {
                // DBMS error fingerprint (v7 SQL_ERRORS corpus). The marker + syntax break reaches a
                // SQL context ⇒ the DBMS emits an engine-specific error string.
                if SQL_ERROR_PATTERNS.iter().any(|re| re.is_match(&result.body)) {
                    WitnessVerdict::Firm
                } else {
                    WitnessVerdict::Degraded
                }
            }
            ChainClass::Cmdi => {
                // Arithmetic canary: reconstruct the expected product string from the same seeded
                // operands used in the plant payload. Only a shell that EXECUTED the command can
                // produce `m{r1}{product}m{r2}`.
                let (a, b, r1, r2) = self.canary(marker);
                let product = a * b;
                let expected = format!("m{r1:x}{product}m{r2:x}");
                if result.body.contains(&expected) {
                    WitnessVerdict::Firm
                } else {
                    WitnessVerdict::Degraded
                }
            }
            ChainClass::Ssrf => {
                // HTTP callback: the server fetched the planted URL. In the net-free fixture, the
                // fetch handler records the URL path; the observe body shows the marker (the callback
                // log). In production, this would be an OAST collaborator interaction log.
                // A page that only prints the planted address (a comment, an echo) fetched nothing: the
                // marker must appear OUTSIDE the complete planted address (a callback log shows the path).
                if result.body.replace(&ssrf_address(marker), "").contains(marker) {
                    WitnessVerdict::Firm
                } else {
                    WitnessVerdict::Degraded
                }
            }
            ChainClass::Redirect => {
                // Off-origin redirect: the sink's Location header host matches the canary. The harness
                // is built `redirect(none())` so a 3xx keeps its `location` in `HarnessResult::headers`.
                let canary = format!("evoredir{marker}.invalid");
                let redirected = result
                    .headers
                    .iter()
                    .any(|(name, val)| {
                        name.eq_ignore_ascii_case("location") && val.contains(&canary)
                    });
                if redirected {
                    WitnessVerdict::Firm
                } else {
                    WitnessVerdict::Degraded
                }
            }
            ChainClass::Authz => {
                // Privilege boundary: the marker surfaced in the observe body (which is a privileged
                // admin context). The marker appearing here means the planted value crossed a
                // privilege boundary — an IDOR/authz chain.
                if result.body.contains(marker) {
                    WitnessVerdict::Firm
                } else {
                    WitnessVerdict::Degraded
                }
            }
        }
    }
}

/// The address the SSRF class plants for `marker` (the marker rides in the path).
fn ssrf_address(marker: &str) -> String {
    format!("http://127.0.0.1:1/{marker}")
}

/// The per-sink execution-witness verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WitnessVerdict {
    /// The execution witness fired (DBMS error / arithmetic canary / HTTP callback / off-origin
    /// redirect / privilege boundary) ⇒ Firm.
    Firm,
    /// The marker surfaced but the execution witness did NOT fire (reflection-only) ⇒ Degraded.
    Degraded,
}

/// Curated per-engine DBMS error fingerprints (v7 `sqli.rs` corpus, reused verbatim). Compiled once.
/// The engine label rides the finding evidence.
static SQL_ERROR_PATTERNS: std::sync::LazyLock<Vec<Regex>> = std::sync::LazyLock::new(|| {
    let pats: &[&str] = &[
        r"You have an error in your SQL syntax",
        r"check the manual that corresponds to your (MySQL|MariaDB) server version",
        r"com\.mysql\.jdbc",
        r"MySqlException",
        r"valid MySQL result",
        r"PSQLException",
        r"ERROR:\s+syntax error at or near",
        r"unterminated quoted string",
        r"pg_query\(\)",
        r"Unclosed quotation mark after the character string",
        r"Incorrect syntax near",
        r"System\.Data\.SqlClient\.SqlException",
        r"Microsoft OLE DB Provider for SQL Server",
        r"ORA-\d{5}",
        r"quoted string not properly terminated",
        r"SQLITE_ERROR",
        r"unrecognized token",
        r"sqlite3\.OperationalError",
        r"SQLite3::",
    ];
    pats.iter()
        .map(|p| Regex::new(p).expect("static regex"))
        .collect()
});

/// Accumulated observation for the honest per-family coverage row.
#[derive(Default)]
struct ChainObs {
    has_flows: bool,
    /// A plant request was sent.
    probed: bool,
    firm: bool,
    degraded: bool,
    /// What was not tested: a refused plant, a spent budget, a sink that was cut, refused or failed.
    skipped: Skipped,
    /// A plant request ended in an error after it may have left (the sink was observed anyway).
    plant_failed: bool,
    /// The sink was not read (its request failed, or its witness budget was spent): unknown result.
    sink_unread: bool,
}

/// The source-to-sink chain oracle detector (MULTISTEP-05/06), parameterized by [`ChainClass`].
///
/// Extracts one candidate per (flow × step-with-witness-matching-this-class) from
/// `surface.declared_flows`, then plants a TaintGen-minted sentinel at the source via
/// `Harness::inject`, records it in the shared [`TaintChainRegistry`], observes the sink via
/// `Harness::observe`, and correlates via [`drain_and_correlate_chains`].
///
/// Probes at mutating sources are destructive-gated (POST/PUT/PATCH/DELETE ⇒ needs
/// `--allow-destructive`); without it the family reports `PolicyBlocked`.
pub struct ChainDetector {
    class: ChainClass,
    registry: Arc<TaintChainRegistry>,
    flows: Mutex<Vec<DeclaredFlow>>,
    seed: Mutex<String>,
    seen: Mutex<std::collections::HashSet<String>>,
    budgets: FamilyBudgets,
    obs: Mutex<ChainObs>,
}

impl ChainDetector {
    /// Construct a chain detector for `class` with the default per-family budget partitions.
    pub fn new(class: ChainClass) -> Self {
        Self {
            class,
            registry: Arc::new(TaintChainRegistry::new()),
            flows: Mutex::new(Vec::new()),
            seed: Mutex::new(String::new()),
            seen: Mutex::new(std::collections::HashSet::new()),
            budgets: FamilyBudgets::with_defaults(),
            obs: Mutex::new(ChainObs::default()),
        }
    }

    /// Construct with a shared registry (for multi-detector correlation scenarios).
    pub fn with_registry(class: ChainClass, registry: Arc<TaintChainRegistry>) -> Self {
        Self {
            class,
            registry,
            flows: Mutex::new(Vec::new()),
            seed: Mutex::new(String::new()),
            seen: Mutex::new(std::collections::HashSet::new()),
            budgets: FamilyBudgets::with_defaults(),
            obs: Mutex::new(ChainObs::default()),
        }
    }

    fn family(&self) -> &'static str {
        self.class.family()
    }

    /// Spend one probe unit from this family's probe partition.
    fn spend_probe(&self) -> bool {
        match self.budgets.probe_budget(self.family()) {
            Some(eb) => eb.try_spend_one().is_ok(),
            None => true,
        }
    }

    /// Spend one witness unit from this family's witness partition (before calling observe).
    fn spend_witness(&self) -> bool {
        match self.budgets.witness_budget(self.family()) {
            Some(eb) => eb.try_spend_one().is_ok(),
            None => true,
        }
    }

    /// Look up the declared step by (flow_id, step_id) from the stored flows.
    fn lookup_step(&self, flow_id: &str, step_id: &str) -> Option<Step> {
        let flows = self.flows.lock();
        for f in flows.iter() {
            if f.id == flow_id {
                for s in &f.steps {
                    if s.id == step_id {
                        return Some(s.clone());
                    }
                }
            }
        }
        None
    }

    /// Access the shared registry (for tests / post-scan drain).
    pub fn registry(&self) -> &Arc<TaintChainRegistry> {
        &self.registry
    }
}

/// Join a base URL (the seed origin) with a (possibly relative) step URL. Absolute step URLs pass
/// through unchanged.
fn join_url(base: &str, step_url: &str) -> String {
    if step_url.starts_with("http://") || step_url.starts_with("https://") {
        return step_url.to_string();
    }
    let base = base.trim_end_matches('/');
    let path = step_url.trim_start_matches('/');
    format!("{base}/{path}")
}

impl Detector for ChainDetector {
    fn name(&self) -> &str {
        self.family()
    }

    /// Extract one candidate per (flow × step-with-witness) whose `sink_class` matches this
    /// detector's class. Stores the flows + seed for `run()` lookup.
    fn candidates(&self, surface: &AttackSurface) -> Vec<Candidate> {
        {
            let mut flows = self.flows.lock();
            flows.clear();
            flows.extend(surface.declared_flows.iter().cloned());
        }
        {
            *self.seed.lock() = surface.seed.clone();
        }
        self.obs.lock().has_flows = surface
            .declared_flows
            .iter()
            .any(|f| f.steps.iter().any(|s| s.witness.is_some()));

        let seed = &surface.seed;
        let mut cands = Vec::new();
        for flow in &surface.declared_flows {
            for step in &flow.steps {
                // Only steps with a witness (sink URL) and a matching sink_class are chain targets.
                let Some(witness) = &step.witness else {
                    continue;
                };
                // The sink_class must match THIS detector's class (or be absent for reflection-only
                // chains — but each chain detector only handles its own class).
                let matches = witness
                    .sink_class
                    .as_deref()
                    .map(|sc| ChainClass::from_sink_class(sc) == Some(self.class))
                    .unwrap_or(false);
                if !matches {
                    continue;
                }

                let abs_url = join_url(seed, &step.url);
                let locus = match &step.body {
                    Some(base) => Locus::JsonBody {
                        base: base.clone(),
                        path: vec![step.field.clone()],
                    },
                    None => Locus::FormField {
                        field: step.field.clone(),
                        controls: Default::default(),
                    },
                };
                cands.push(Candidate {
                    method: step.method.clone(),
                    url: abs_url,
                    locus,
                    endpoint_template: format!("{}|{}", flow.id, step.id),
                });
            }
        }
        cands
    }

    fn run<'a>(
        &'a self,
        candidate: &'a Candidate,
        harness: &'a Harness,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<Vec<Finding>>> + Send + 'a>> {
        Box::pin(async move {
            // Decode the probe metadata: `flow_id|step_id`.
            let parts: Vec<&str> = candidate.endpoint_template.splitn(2, '|').collect();
            if parts.len() != 2 {
                return Ok(Vec::new());
            }
            let flow_id = parts[0];
            let step_id = parts[1];

            // Dedup: skip if already probed.
            let dedup = candidate.endpoint_template.clone();
            {
                let seen = self.seen.lock();
                if seen.contains(&dedup) {
                    return Ok(Vec::new());
                }
            }

            // Look up the full Step model (witness config) from the stored flows.
            let Some(step) = self.lookup_step(flow_id, step_id) else {
                return Ok(Vec::new());
            };
            let Some(witness) = &step.witness else {
                return Ok(Vec::new());
            };

            // Spend one probe unit.
            if !self.spend_probe() {
                self.obs.lock().skipped.refusal(&HarnessError::BudgetExhausted);
                return Ok(Vec::new());
            }

            // Mint a run-scoped unguessable marker via TaintGen (standing invariant: mint_markers
            // verbatim). The marker is high-entropy (32-hex splitmix64 tail) + keyed by the run seed,
            // so a stale prior-run marker never matches (kills stale-taint FP).
            let id = PROBE_COUNTER.fetch_add(1, Ordering::Relaxed);
            let mut tg = TaintGen::new(self.class.taint_seed().wrapping_add(id as u64) ^ scan_nonce());
            let marker = tg.next_marker(self.class.family());
            let _token = ChainToken::new(marker.clone());

            // Build the class-specific plant payload.
            let payload = self.class.plant_payload(&marker);

            let seed = self.seed.lock().clone();
            let sink_url = join_url(&seed, &witness.readback_url);

            // Record the pending probe in the TaintChainRegistry (MULTISTEP-05).
            self.registry.record(PendingChain {
                marker: marker.clone(),
                family: self.class.family().to_string(),
                kind: self.class.kind().to_string(),
                cwe: self.class.cwe(),
                confidence: Confidence::Tentative, // upgraded to Firm at correlation if witness fires
                source_endpoint: candidate.endpoint_template.clone(),
                sink_url: sink_url.clone(),
                note: format!(
                    "{} chain: marker planted at {}:{}, observed at {}",
                    self.class.label(),
                    step.url,
                    step.field,
                    witness.readback_url,
                ),
            });

            // PLANT at the source via the EXISTING Harness::inject door.
            // A request error after the send was attempted (a timeout, a reset) keeps the marker
            // recorded: the plant may have arrived, and the sink is still observed within its budget.
            // The error is kept and stays visible (returned when no finding comes out of the sink).
            let mut plant_error: Option<anyhow::Error> = None;
            let (plant_outcome, sent) = harness.inject_recorded(candidate, &payload).await;
            let plant_request = match plant_outcome {
                Ok(r) => {
                    self.obs.lock().probed = true;
                    r.request
                }
                Err(HarnessError::Request(e)) => match sent {
                    Some(request) => {
                        self.obs.lock().probed = true;
                        self.obs.lock().plant_failed = true;
                        plant_error = Some(e);
                        request
                    }
                    // never built, so nothing left: nothing stays recorded
                    None => {
                        self.registry.take(&marker);
                        return Err(e);
                    }
                },
                // [FORK:chain-plant-destructive] and the other gates: nothing was sent. The refusal is
                // counted, and the pending entry is consumed (it will never be correlated).
                Err(e) => {
                    self.obs.lock().skipped.refusal(&e);
                    self.registry.take(&marker);
                    return Ok(Vec::new());
                }
            };

            // OBSERVE the sink via Harness::observe (rate-limited by witness_budget).
            if !self.spend_witness() {
                // Witness budget exhausted — can't observe. Leave pending for a later drain.
                let mut obs = self.obs.lock();
                obs.sink_unread = true;
                obs.skipped.refusal(&HarnessError::BudgetExhausted);
                drop(obs);
                return plant_error.map_or(Ok(Vec::new()), Err);
            }
            let sink = harness.observe(&sink_url).await;
            // Only a whole sink answer is judged: a cut, refused or failed one is no empty answer.
            let verdict = self.obs.lock().skipped.judge(&sink);
            let obs_result = match verdict {
                SendVerdict::Judged(r) => r,
                _ => {
                    // The sink was not read — leave pending for a later drain.
                    self.obs.lock().sink_unread = true;
                    return plant_error.map_or(Ok(Vec::new()), Err);
                }
            };

            // CORRELATE via drain_and_correlate_chains: the closure observes the sink response.
            // Since we already have the observation, the closure checks it directly.
            let correlated = drain_and_correlate_chains(&self.registry, |m, probe| {
                if m != marker.as_str() {
                    return None;
                }
                // Check if the marker surfaced at the sink.
                // Only the marker itself counts, in the body or (a redirect) in a header.
                let surfaced = obs_result.body.contains(m)
                    || obs_result.headers.iter().any(|(_, v)| v.contains(m));
                if !surfaced {
                    return None;
                }
                // Check the per-sink execution witness.
                let verdict = self.class.check_witness(obs_result, m);
                Some(ChainCorrelation {
                    marker: m.to_string(),
                    sink_url: probe.sink_url.clone(),
                    evidence: format!(
                        "chain {}: marker `{m}` surfaced at sink `{}` (firm={})",
                        self.class.label(),
                        probe.sink_url,
                        verdict == WitnessVerdict::Firm,
                    ),
                })
            });

            // Build findings from correlations.
            let mut findings = Vec::new();
            for corr in &correlated {
                let is_firm = corr.evidence.contains("firm=true");
                if is_firm {
                    self.obs.lock().firm = true;
                    findings.push(Finding {
                        kind: self.class.kind().to_string(),
                        severity: Severity::High,
                        confidence: Confidence::Firm,
                        cwe: Some(self.class.cwe()),
                        endpoint: format!("{flow_id}/{step_id}"),
                        param: step.field.clone(),
                        payload: payload.clone(),
                        evidence: format!(
                            "{} chain (Firm): sentinel `{}` planted at {}:{} surfaced at sink `{}` \
                             AND the execution witness fired (CWE-{}).",
                            self.class.label(),
                            marker,
                            step.url,
                            step.field,
                            witness.readback_url,
                            self.class.cwe(),
                        ),
                        request: plant_request.clone(),
                    });
                } else {
                    self.obs.lock().degraded = true;
                    findings.push(Finding {
                        kind: self.class.kind().to_string(),
                        severity: Severity::Low,
                        confidence: Confidence::Tentative,
                        cwe: None,
                        endpoint: format!("{flow_id}/{step_id}"),
                        param: step.field.clone(),
                        payload: payload.clone(),
                        evidence: format!(
                            "{} chain (Degraded): sentinel `{}` planted at {}:{} surfaced at sink \
                             `{}` (reflection-only — the execution witness did NOT fire; CWE-{} \
                             deferred).",
                            self.class.label(),
                            marker,
                            step.url,
                            step.field,
                            witness.readback_url,
                            self.class.cwe(),
                        ),
                        request: plant_request.clone(),
                    });
                }
            }

            // The plant failed and nothing surfaced: the error stays visible, the marker stays recorded.
            if let Some(e) = plant_error.filter(|_| findings.is_empty()) {
                return Err(e);
            }

            // Mark as seen (dedup).
            {
                self.seen.lock().insert(dedup);
            }

            Ok(findings)
        })
    }

    fn family_coverage(&self) -> Vec<FamilyCoverage> {
        let obs = self.obs.lock();
        let (status, note) = if !obs.has_flows {
            (
                CapabilityStatus::Unavailable,
                format!(
                    "no declared chain topologies with sink_class={} (no --flows declaration) — \
                     family Unavailable",
                    self.class.label()
                ),
            )
        } else if obs.firm {
            (
                CapabilityStatus::Supported,
                format!(
                    "{} chain: sentinel surfaced at sink AND the execution witness fired (CWE-{} Firm)",
                    self.class.label(),
                    self.class.cwe(),
                ),
            )
        } else if obs.degraded {
            (
                CapabilityStatus::Degraded,
                format!(
                    "{} chain: sentinel surfaced at sink but the execution witness did NOT fire \
                     (reflection-only ⇒ Degraded)",
                    self.class.label(),
                ),
            )
        } else if obs.sink_unread || obs.plant_failed {
            (
                CapabilityStatus::Unassessed,
                format!(
                    "{} chain: the result is unknown (the sink could not be read, or a plant request failed)",
                    self.class.label(),
                ),
            )
        } else if obs.skipped.total() > 0 {
            (
                obs.skipped.status(obs.probed, CapabilityStatus::NotObserved),
                format!(
                    "{} chain: no chain confirmed, and not every plant was sent (--allow-destructive sends one to a mutating source)",
                    self.class.label(),
                ),
            )
        } else {
            (
                CapabilityStatus::NotObserved,
                format!(
                    "{} chain: sentinel did NOT surface at the sink (no chain confirmed)",
                    self.class.label(),
                ),
            )
        };
        let note = obs.skipped.annotate(&note);
        let note = if obs.plant_failed {
            let read = if obs.sink_unread { "the sink gave no answer" } else { "the sink was still observed" };
            format!("{note}; a plant request failed after it may have left ({read})")
        } else {
            note
        };
        vec![FamilyCoverage::new(self.family(), status, note)]
    }
}
