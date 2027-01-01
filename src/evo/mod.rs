//! Evolutionary Search Module (ESM) — the paper's genetic search over interaction sequences.
//!
//! This is the v3 stochastic core, built and proven **in isolation** against a stub executor
//! (Phase 14). It implements the NDSS 2025 EvoCrawl paper §III-B faithfully over the abstract
//! [`Executor`] contract:
//!
//! - **Crossover** (§III-B-1): concatenate the first half of the top parent A with the last
//!   half of the top parent B, then place submit genes last.
//! - **Mutation** (§III-B-2): dependency-ordered — insert each revealed element's gene
//!   immediately after the trigger that reveals it (via an injected [`RevealMap`]), plus a
//!   random point insertion for diversity.
//! - **Random combination** (§III design): fresh random sequences maintain diversity.
//! - **Selection**: fitness-ranked top-k (elitist), so high-fitness parents drive breeding.
//!
//! **Determinism (EVO-03).** All randomness flows from a single seeded
//! [`rand_chacha::ChaCha8Rng`] threaded through [`Engine`] — `ChaCha8Rng::seed_from_u64(seed)`,
//! NOT `StdRng` (documented non-portable). A **sorted-generation barrier**
//! ([`sort_population`]) imposes a deterministic total order on the population before every
//! RNG-driven step, so results never depend on evaluation/scheduling order. A fixed seed + the
//! stub executor therefore yields a byte-identical population/decision log across runs.
//!
//! Live runs are replayable-after-the-fact via the logged seed (best-effort), **not**
//! bit-reproducible — only seed + canned/stub responses are (RT:MAJOR-6).

pub mod default_executor;
pub mod deps;
pub mod execute;
pub mod fitness;
pub mod gene;
pub mod sidecar_executor;

// v13.0 Discovery substrate (DISCOVER-04/05/06; `discover` feature only). Declares the
// `OpRevealMap` trait + `dependency_ordered_op` + `realize_invoke` + the `Action::Invoke`
// realization path. Absent from the default build (byte-unchanged). See `discover.rs`.
#[cfg(feature = "discover")]
pub mod discover;

// What `crawl --evo` learns about an API (names and types only).
#[cfg(feature = "discover")]
pub mod api_model;

use rand::Rng;
use rand::SeedableRng;
use rand_chacha::ChaCha8Rng;
use serde::{Deserialize, Serialize};

pub use default_executor::{
    CapturedEndpoint, DefaultExecutor, EvoEgressConfig, RetainedResponse, ValueGen,
    log_run_ceilings,
};
pub use deps::{NoReveal, ObservedRevealMap, RevealMap, StaticRevealMap};
pub use execute::{EchoExecutor, Executor, SequenceOutcome, SubmitSignals};
#[cfg(feature = "discover")]
pub use discover::{
    CONFIRM_THRESHOLD, DiscoveryBudget, DiscoveryBudgetExhausted, FieldAcc, InferredParam,
    InferredSchema, InferredType, K_TRIALS, NoOpRevealMap, ObservedOpRevealMap, OpReveal,
    OpRevealMap, ProbeClass, SchemaAccumulator, StaticOpRevealMap, ReachabilityVerdict,
    classify_probe, correlate_observations, dependency_ordered_op, detect_type, discover_active,
    discovery_coverage_table,
    extract_fields, freeze_schema, merge_observation, mint_discriminator_token, parse_op_ref,
    parse_schema, placeholder_for, probe_with_token, producer_before_consumer_holds,
    reachability_verdict, realize_invoke, realize_invoke_metered, resolve_conflict,
    schema_derived_bindings, seed_op_genes, fold_ops_into_surface,
    // v19.0 UNDOC-01 (P107) undocumented-op gene-source + quarantine spine.
    DEFAULT_UNDOC_CANDIDATE_CAP, GUESSED_BINDING_KEY, GUESSED_EVIDENCE_TAG, gene_is_guessed,
    seed_undoc_op_genes, undoc_graphql_wordlist, undoc_rest_wordlist,
    // v19.0 UNDOC-03 (P108) REST calibrated-differential Confirmed-witness oracle.
    GUESSED_METHOD_KEY, MissProfile, ResponseFingerprint, UNDOC_CALIBRATION_K,
    method_widening_confirmed, miss_profile, op_differential_confirmed, param_reflection_confirmed,
    response_fingerprint, undoc_control_segment, undoc_oracle_confirm, undoc_reflection_token,
    // v19.0 UNDOC-04a/04b (P109) GraphQL field-existence oracle + argument binding.
    GRAPHQL_ARG_PREFIX, GUESSED_ENDPOINT_KEY, GraphQlFieldVerdict, field_not_found_error,
    graphql_field_verdict, undoc_graphql_oracle_confirm,
};
pub use fitness::{Fitness, WeightedFitness, Weights};
pub use gene::{Action, ElementRef, Gene, Population, Scored, Sequence};
pub use sidecar_executor::{ExecutionXss, ProtoPollutionFinding, SidecarExecutor, TaintFinding};

// ── Engine configuration ────────────────────────────────────────────────────────

/// Seeded, tunable configuration for one ESM run.
///
/// `seed` is the sole source of stochastic reproducibility (EVO-03). All other fields are
/// GA hyperparameters mirroring the paper's tunable-parameters stance (§VII).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct EngineConfig {
    /// RNG seed — a fixed seed + canned responses ⇒ a byte-identical run log.
    pub seed: u64,
    /// Target population size per generation.
    pub population_size: usize,
    /// Number of generations to evolve.
    pub generations: usize,
    /// Maximum genes in a randomly-combined sequence.
    pub max_sequence_len: usize,
    /// Top-k survivors kept by selection (also the breeding parent pool). Clamped `1..=pop`.
    pub top_k: usize,
    /// Probability a crossover child is further mutated.
    pub mutation_rate: f64,
    /// Probability an offspring slot is filled by random combination instead of crossover.
    pub random_combo_rate: f64,
    /// Fitness objective weights.
    pub weights: Weights,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            seed: 0,
            population_size: 12,
            generations: 5,
            max_sequence_len: 6,
            top_k: 4,
            mutation_rate: 0.5,
            random_combo_rate: 0.3,
            weights: Weights::default(),
        }
    }
}

// ── Run log (the deterministic decision/population record) ──────────────────────

/// One generation's decision + score record.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct GenerationLog {
    /// Zero-based generation index.
    pub index: usize,
    /// Sorted-barrier population fitness scores (descending) for this generation.
    pub scores: Vec<f64>,
    /// The RNG-driven offspring decisions made building the next generation, in order.
    pub decisions: Vec<String>,
}

/// The full, deterministic record of an ESM run — the artifact the determinism test compares.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RunLog {
    /// The seed the run used.
    pub seed: u64,
    /// Per-generation logs, in order.
    pub generations: Vec<GenerationLog>,
    /// The final scored population, after the sorted-generation barrier.
    pub final_population: Population,
}

// ── GA operators (standalone + unit-testable) ───────────────────────────────────

/// **Crossover** (paper §III-B-1): concatenate the first half of `a` with the last half of
/// `b`; [`Sequence::new`] then places submit genes last, guaranteeing a submit lands last when
/// either half carries one.
pub fn crossover(a: &Sequence, b: &Sequence) -> Sequence {
    let a_genes = a.genes();
    let b_genes = b.genes();
    let a_mid = a_genes.len() / 2;
    let b_mid = b_genes.len() / 2;

    let mut child = Vec::with_capacity(a_mid + (b_genes.len() - b_mid));
    child.extend_from_slice(&a_genes[..a_mid]);
    child.extend_from_slice(&b_genes[b_mid..]);
    Sequence::new(child)
}

/// **Dependency-ordered insertion** (paper §III-B-2): for each gene, insert a gene for every
/// element the [`RevealMap`] says it reveals immediately after it (unless that element already
/// appears in the sequence). Deterministic — the RNG-free half of mutation. Submit-last is
/// re-enforced by [`Sequence::new`].
pub fn dependency_ordered(seq: &Sequence, reveal: &dyn RevealMap) -> Sequence {
    let mut out: Vec<Gene> = Vec::with_capacity(seq.len());
    for gene in seq.genes() {
        out.push(gene.clone());
        for revealed in reveal.revealed_by(gene) {
            let already_present = seq.genes().iter().any(|g| g.element_ref == revealed)
                || out.iter().any(|g| g.element_ref == revealed);
            if !already_present {
                // A revealed element becomes a fillable gene, ordered right after its trigger.
                out.push(Gene::new(
                    revealed,
                    Action::TypeText,
                    Some("esm".to_string()),
                ));
            }
        }
    }
    Sequence::new(out)
}

/// **Mutation** (paper §III-B-2): dependency-ordered insertion (deterministic) followed by one
/// random point insertion drawn from `pool` for diversity. Submit-last re-enforced.
pub fn mutate(
    seq: &Sequence,
    pool: &[Gene],
    reveal: &dyn RevealMap,
    rng: &mut ChaCha8Rng,
) -> Sequence {
    let dep = dependency_ordered(seq, reveal);
    let mut genes = dep.into_genes();
    if !pool.is_empty() {
        let pick = pool[rng.random_range(0..pool.len())].clone();
        let at = rng.random_range(0..=genes.len());
        genes.insert(at, pick);
    }
    Sequence::new(genes)
}

/// **Random combination** (paper §III design): a fresh sequence of `1..=max_len` genes drawn
/// uniformly from `pool`, for population diversity. Submit-last enforced.
pub fn random_combination(pool: &[Gene], max_len: usize, rng: &mut ChaCha8Rng) -> Sequence {
    if pool.is_empty() || max_len == 0 {
        return Sequence::default();
    }
    let len = rng.random_range(1..=max_len);
    let genes = (0..len)
        .map(|_| pool[rng.random_range(0..pool.len())].clone())
        .collect();
    Sequence::new(genes)
}

/// A deterministic, total ordering key for a sequence (the sorted-barrier tiebreak).
fn canonical_key(seq: &Sequence) -> String {
    seq.genes()
        .iter()
        .map(|g| {
            format!(
                "{}\u{1f}{:?}\u{1f}{}",
                g.element_ref.as_str(),
                g.action,
                g.value.as_deref().unwrap_or("")
            )
        })
        .collect::<Vec<_>>()
        .join("\u{1e}")
}

/// **Sorted-generation barrier** (EVO-03): order a population by fitness descending, breaking
/// ties by a deterministic canonical key, so downstream RNG-driven ops never depend on the
/// (potentially non-deterministic) evaluation order.
pub fn sort_population(pop: &mut Population) {
    pop.sort_by(|x, y| {
        y.fitness
            .partial_cmp(&x.fitness)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| canonical_key(&x.item).cmp(&canonical_key(&y.item)))
    });
}

/// **Selection**: keep the top `k` sequences by fitness (elitist), after the sorted barrier.
pub fn select_top_k(pop: &Population, k: usize) -> Population {
    let mut sorted = pop.clone();
    sort_population(&mut sorted);
    sorted.truncate(k);
    sorted
}

// ── Gene elimination (paper §III-B-3) ─────────────────────────────────────────────

/// A per-gene navigation observation: did interacting via `gene` navigate away (a 3xx / new
/// document / URL change that resets page state), and what URL did it discover?
///
/// The caller distills this from an executor outcome, e.g. `navigated =
/// outcome.submit_signals.redirect_3xx || final_url != request_url`, `discovered_url =
/// Location/final URL`.
#[derive(Debug, Clone, PartialEq)]
pub struct NavObservation {
    /// The gene whose interaction was observed.
    pub gene: Gene,
    /// Whether it navigated (reset page state).
    pub navigated: bool,
    /// The URL discovered when it navigated (fed to the frontier; `None` when unknown).
    pub discovered_url: Option<String>,
}

/// The result of [`eliminate_navigating_genes`]: the pruned pool + surviving sequences + the URLs
/// discovered via navigating genes (the frontier-feed sink; live wiring is Phase 17).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct EliminationResult {
    /// The pool with every navigating gene removed (source order preserved — deterministic).
    pub pruned_pool: Vec<Gene>,
    /// Sequences that contained NO navigating gene (survivors; order preserved).
    pub pruned_sequences: Vec<Sequence>,
    /// URLs discovered via navigating genes, deduped in first-seen order (Phase-17 frontier feed).
    pub discovered_urls: Vec<String>,
}

/// **Gene elimination** (paper §III-B-3): a gene that navigates (yields a 3xx / new document / URL
/// change) resets page state, so it is removed from the current page's search space — both from the
/// `pool` and from every `sequences` entry that contains it — and its discovered URL is recorded to
/// the frontier-feed sink. Non-navigating genes are retained. Deterministic: source order is
/// preserved and discovered URLs are deduped in first-seen order.
pub fn eliminate_navigating_genes(
    pool: &[Gene],
    sequences: &[Sequence],
    observations: &[NavObservation],
) -> EliminationResult {
    // Element refs of navigating genes (the identity the pool/sequences are pruned by).
    let mut navigating: Vec<ElementRef> = Vec::new();
    let mut discovered_urls: Vec<String> = Vec::new();
    for obs in observations {
        if !obs.navigated {
            continue;
        }
        if !navigating.contains(&obs.gene.element_ref) {
            navigating.push(obs.gene.element_ref.clone());
        }
        if let Some(url) = &obs.discovered_url
            && !discovered_urls.contains(url)
        {
            discovered_urls.push(url.clone());
        }
    }

    let is_navigating = |g: &Gene| navigating.contains(&g.element_ref);
    let pruned_pool: Vec<Gene> = pool.iter().filter(|g| !is_navigating(g)).cloned().collect();
    let pruned_sequences: Vec<Sequence> = sequences
        .iter()
        .filter(|s| !s.genes().iter().any(is_navigating))
        .cloned()
        .collect();

    EliminationResult {
        pruned_pool,
        pruned_sequences,
        discovered_urls,
    }
}

// ── The engine ──────────────────────────────────────────────────────────────────

/// The evolutionary search engine: owns the single seeded RNG and runs the generation loop.
pub struct Engine {
    cfg: EngineConfig,
    rng: ChaCha8Rng,
}

impl Engine {
    /// Construct an engine, seeding the RNG from `cfg.seed` via the portable ChaCha stream.
    pub fn new(cfg: EngineConfig) -> Self {
        let rng = ChaCha8Rng::seed_from_u64(cfg.seed);
        Self { cfg, rng }
    }

    /// Evaluate every sequence and pair it with its fitness (no barrier applied yet).
    ///
    /// Awaits each `executor.evaluate(..)` **sequentially** (the `&mut` executor borrow forbids
    /// concurrency anyway) so evaluation order — and thus the run log — stays deterministic.
    async fn evaluate(
        &self,
        sequences: &[Sequence],
        executor: &mut dyn Executor,
        fitness: &dyn Fitness,
    ) -> Population {
        let mut pop = Population::with_capacity(sequences.len());
        for s in sequences {
            let outcome = executor.evaluate(s).await;
            pop.push(Scored::new(s.clone(), fitness.score(&outcome)));
        }
        pop
    }

    /// Run the generation loop over `pool` (the page's interactable genes), driving the given
    /// backend + fitness + reveal-map. Returns the deterministic [`RunLog`].
    ///
    /// **PM↔ESM loop (P17):** each generation prefers the executor's own accumulated reveal map
    /// ([`Executor::observed_reveal`], populated from real side-effects) over the `reveal` argument,
    /// so observations made in generation N drive dependency-ordered mutation in generation N+1.
    /// Backends that observe nothing (stub/echo) fall back to `reveal` — behavior unchanged.
    pub async fn run(
        &mut self,
        pool: &[Gene],
        executor: &mut dyn Executor,
        fitness: &dyn Fitness,
        reveal: &dyn RevealMap,
    ) -> RunLog {
        let mut log = RunLog {
            seed: self.cfg.seed,
            ..Default::default()
        };

        // Initial population: random combinations for diversity.
        let mut sequences: Vec<Sequence> = (0..self.cfg.population_size)
            .map(|_| random_combination(pool, self.cfg.max_sequence_len, &mut self.rng))
            .collect();

        for gen_idx in 0..self.cfg.generations {
            // Evaluate, then impose the sorted-generation barrier (determinism).
            let mut pop = self.evaluate(&sequences, executor, fitness).await;
            sort_population(&mut pop);

            // PM↔ESM loop: prefer the executor's accumulated observations (from THIS run so far)
            // over the passed-in reveal map for this generation's dependency-ordered mutation.
            // Read now — the executor holds no borrow between evaluate and the next generation.
            let observed = executor.observed_reveal();
            let gen_reveal: &dyn RevealMap = match &observed {
                Some(m) if !m.is_empty() => m,
                _ => reveal,
            };

            // v13.0 PM↔ESM op-level loop (RT-01, DISCOVER-05; `discover` feature only). The
            // executor's accumulated op-reveal map (built from observed `EffectLink`s) drives
            // op-level dependency-ordered mutation. ADDITIVE: under `default` this block
            // compiles to nothing — `Engine::run` is byte-identical to v3. Read now (same shape
            // as the v3 `observed_reveal` read above); the executor holds no borrow between
            // evaluate and breeding.
            #[cfg(feature = "discover")]
            let observed_op = executor.observed_op_reveal();
            #[cfg(feature = "discover")]
            let gen_op_reveal: Option<&crate::evo::discover::ObservedOpRevealMap> = match &observed_op {
                Some(m) if !m.is_empty() => Some(m),
                _ => None,
            };

            let mut glog = GenerationLog {
                index: gen_idx,
                scores: pop.iter().map(|s| s.fitness).collect(),
                decisions: Vec::new(),
            };

            // Selection: elitist top-k parents (clamped to a sane, non-empty range).
            let k = self.cfg.top_k.clamp(1, pop.len().max(1));
            let parents = select_top_k(&pop, k);

            // Build the next generation: carry survivors (elitism), then breed to fill.
            let mut next: Vec<Sequence> = parents.iter().map(|s| s.item.clone()).collect();
            while next.len() < self.cfg.population_size {
                let roll: f64 = self.rng.random();
                let child = if roll < self.cfg.random_combo_rate {
                    glog.decisions.push("random_combination".to_string());
                    random_combination(pool, self.cfg.max_sequence_len, &mut self.rng)
                } else {
                    let a = &parents[0].item;
                    let b = parents.get(1).map(|s| &s.item).unwrap_or(a);
                    let mut child = crossover(a, b);
                    let mut decision = String::from("crossover");
                    if self.rng.random_bool(self.cfg.mutation_rate) {
                        child = mutate(&child, pool, gen_reveal, &mut self.rng);
                        decision.push_str("+mutate");
                    }
                    // v13.0 op-level dependency-ordered insertion (RT-01, DISCOVER-05;
                    // `discover` only). PURE / RNG-free — does NOT advance the ChaCha stream
                    // ⇒ determinism preserved; mirrors the v3 `dependency_ordered` being in
                    // the crossover branch. Additive; absent under `default`.
                    #[cfg(feature = "discover")]
                    if let Some(op_map) = gen_op_reveal {
                        let before = child.len();
                        let dyn_map: &dyn crate::evo::discover::OpRevealMap = op_map;
                        child = dependency_ordered_op(&child, dyn_map);
                        if child.len() > before {
                            decision.push_str("+dep_op");
                        }
                    }
                    glog.decisions.push(decision);
                    child
                };
                next.push(child);
            }

            log.generations.push(glog);
            sequences = next;
        }

        // Final evaluation + barrier: the run's kept output population.
        let mut final_pop = self.evaluate(&sequences, executor, fitness).await;
        sort_population(&mut final_pop);
        log.final_population = final_pop;
        log
    }
}

/// Checkpoint/resume surface for the ESM engine (PERSIST-01/03). **Entirely `persist`-gated** so the
/// default single-static-musl build compiles NONE of it — [`Engine::run`] above stays byte-identical.
/// The segment API ([`seed_population`](Engine::seed_population) +
/// [`evolve_generations`](Engine::evolve_generations) + [`finalize`](Engine::finalize)) mirrors
/// `run`'s RNG-call order exactly; splitting a run at a generation boundary and resuming a fresh
/// engine whose ChaCha state is restored via `set_stream`/`set_word_pos` reproduces the
/// byte-identical decision stream (proven by the PERSIST-03 test).
#[cfg(feature = "persist")]
impl Engine {
    /// The engine's seed (checkpoint field).
    pub fn seed(&self) -> u64 {
        self.cfg.seed
    }

    /// The engine configuration (checkpoint field). `EngineConfig` is `Copy`.
    pub fn config(&self) -> EngineConfig {
        self.cfg
    }

    /// ChaCha stream number — persisted so a resumed run continues the identical decision stream.
    pub fn get_stream(&self) -> u64 {
        self.rng.get_stream()
    }

    /// Restore the ChaCha stream number captured by [`get_stream`](Self::get_stream).
    pub fn set_stream(&mut self, stream: u64) {
        self.rng.set_stream(stream);
    }

    /// ChaCha word position (offset from the stream start, in 32-bit words) — persisted so a resumed
    /// run continues the identical decision stream.
    pub fn get_word_pos(&self) -> u128 {
        self.rng.get_word_pos()
    }

    /// Restore the ChaCha word position captured by [`get_word_pos`](Self::get_word_pos). A fresh
    /// [`Engine::new`] with the same seed reconstitutes the key; `set_stream` + `set_word_pos` then
    /// reproduce the exact `(seed, stream, word_pos)` state.
    pub fn set_word_pos(&mut self, pos: u128) {
        self.rng.set_word_pos(pos);
    }

    /// Build the initial population (random combinations for diversity), consuming RNG exactly as
    /// [`run`](Self::run) does at its start.
    pub fn seed_population(&mut self, pool: &[Gene]) -> Vec<Sequence> {
        (0..self.cfg.population_size)
            .map(|_| random_combination(pool, self.cfg.max_sequence_len, &mut self.rng))
            .collect()
    }

    /// Evolve `sequences` across generations `[start_gen, start_gen + count)`, appending each
    /// generation's [`GenerationLog`] to `log`, and return the working sequences entering generation
    /// `start_gen + count`. Mirrors [`run`](Self::run)'s per-generation body verbatim so a
    /// checkpoint/resume split reproduces `run`'s decision stream (PERSIST-03).
    #[allow(clippy::too_many_arguments)]
    pub async fn evolve_generations(
        &mut self,
        pool: &[Gene],
        executor: &mut dyn Executor,
        fitness: &dyn Fitness,
        reveal: &dyn RevealMap,
        start_gen: usize,
        count: usize,
        mut sequences: Vec<Sequence>,
        log: &mut RunLog,
    ) -> Vec<Sequence> {
        for gen_idx in start_gen..(start_gen + count) {
            let mut pop = self.evaluate(&sequences, executor, fitness).await;
            sort_population(&mut pop);

            let observed = executor.observed_reveal();
            let gen_reveal: &dyn RevealMap = match &observed {
                Some(m) if !m.is_empty() => m,
                _ => reveal,
            };

            // v13.0 PM↔ESM op-level loop mirror (RT-01; `discover` only) — identical to the
            // block in `run`, so PERSIST-03 byte-identical resume holds under persist+discover.
            #[cfg(feature = "discover")]
            let observed_op = executor.observed_op_reveal();
            #[cfg(feature = "discover")]
            let gen_op_reveal: Option<&crate::evo::discover::ObservedOpRevealMap> = match &observed_op {
                Some(m) if !m.is_empty() => Some(m),
                _ => None,
            };

            let mut glog = GenerationLog {
                index: gen_idx,
                scores: pop.iter().map(|s| s.fitness).collect(),
                decisions: Vec::new(),
            };

            let k = self.cfg.top_k.clamp(1, pop.len().max(1));
            let parents = select_top_k(&pop, k);

            let mut next: Vec<Sequence> = parents.iter().map(|s| s.item.clone()).collect();
            while next.len() < self.cfg.population_size {
                let roll: f64 = self.rng.random();
                let child = if roll < self.cfg.random_combo_rate {
                    glog.decisions.push("random_combination".to_string());
                    random_combination(pool, self.cfg.max_sequence_len, &mut self.rng)
                } else {
                    let a = &parents[0].item;
                    let b = parents.get(1).map(|s| &s.item).unwrap_or(a);
                    let mut child = crossover(a, b);
                    let mut decision = String::from("crossover");
                    if self.rng.random_bool(self.cfg.mutation_rate) {
                        child = mutate(&child, pool, gen_reveal, &mut self.rng);
                        decision.push_str("+mutate");
                    }
                    // v13.0 op-level dependency-ordered insertion mirror (RT-01; `discover`
                    // only) — identical to `run`. PURE / RNG-free.
                    #[cfg(feature = "discover")]
                    if let Some(op_map) = gen_op_reveal {
                        let before = child.len();
                        let dyn_map: &dyn crate::evo::discover::OpRevealMap = op_map;
                        child = dependency_ordered_op(&child, dyn_map);
                        if child.len() > before {
                            decision.push_str("+dep_op");
                        }
                    }
                    glog.decisions.push(decision);
                    child
                };
                next.push(child);
            }

            log.generations.push(glog);
            sequences = next;
        }
        sequences
    }

    /// Final evaluation + sorted-generation barrier producing the run's kept output population
    /// (mirrors [`run`](Self::run)'s tail).
    pub async fn finalize(
        &self,
        sequences: &[Sequence],
        executor: &mut dyn Executor,
        fitness: &dyn Fitness,
    ) -> Population {
        let mut final_pop = self.evaluate(sequences, executor, fitness).await;
        sort_population(&mut final_pop);
        final_pop
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn el(name: &str) -> ElementRef {
        ElementRef::new(name)
    }

    fn typed(name: &str, v: &str) -> Gene {
        Gene::new(el(name), Action::TypeText, Some(v.to_string()))
    }

    fn submit(name: &str) -> Gene {
        Gene::new(el(name), Action::Submit, None)
    }

    fn sample_pool() -> Vec<Gene> {
        vec![
            typed("user", "esm0"),
            typed("email", "esm1"),
            Gene::new(el("opt"), Action::Select, Some("a".to_string())),
            submit("go"),
        ]
    }

    // ── Crossover shape (EVO-02) ────────────────────────────────────────────────
    #[test]
    fn crossover_concats_first_half_a_and_last_half_b() {
        let a = Sequence::new(vec![
            typed("a1", "1"),
            typed("a2", "2"),
            typed("a3", "3"),
            typed("a4", "4"),
        ]);
        let b = Sequence::new(vec![
            typed("b1", "1"),
            typed("b2", "2"),
            typed("b3", "3"),
            typed("b4", "4"),
        ]);
        // first half A = [a1,a2]; last half B = [b3,b4]
        let child = crossover(&a, &b);
        let names: Vec<&str> = child
            .genes()
            .iter()
            .map(|g| g.element_ref.as_str())
            .collect();
        assert_eq!(names, vec!["a1", "a2", "b3", "b4"]);
    }

    #[test]
    fn crossover_keeps_submit_last() {
        // B's last half carries a submit → crossover output must place it last.
        let a = Sequence::new(vec![typed("a1", "1"), typed("a2", "2")]);
        let b = Sequence::new(vec![
            typed("b1", "1"),
            typed("b2", "2"),
            submit("bs"),
            typed("b3", "3"),
        ]);
        let child = crossover(&a, &b);
        assert!(child.submit_last_holds());
        assert_eq!(child.genes().last().unwrap().action, Action::Submit);
    }

    // ── Mutation: dependency-ordered shape (EVO-02) ─────────────────────────────
    #[test]
    fn dependency_ordered_inserts_revealed_after_trigger() {
        let reveal = StaticRevealMap::new().reveal("trigger", &["revealed"]);
        let seq = Sequence::new(vec![
            Gene::new(el("trigger"), Action::Click, None),
            typed("other", "x"),
        ]);
        let out = dependency_ordered(&seq, &reveal);
        let names: Vec<&str> = out.genes().iter().map(|g| g.element_ref.as_str()).collect();
        // "revealed" is inserted immediately AFTER its trigger.
        assert_eq!(names, vec!["trigger", "revealed", "other"]);
        assert!(out.submit_last_holds());
    }

    #[test]
    fn dependency_ordered_skips_already_present_reveals() {
        let reveal = StaticRevealMap::new().reveal("trigger", &["other"]);
        let seq = Sequence::new(vec![
            Gene::new(el("trigger"), Action::Click, None),
            typed("other", "x"),
        ]);
        let out = dependency_ordered(&seq, &reveal);
        // "other" already exists → not duplicated.
        assert_eq!(out.len(), 2);
    }

    #[test]
    fn mutate_applies_dependencies_and_preserves_submit_last() {
        let reveal = StaticRevealMap::new().reveal("trigger", &["revealed"]);
        let pool = sample_pool();
        let mut rng = ChaCha8Rng::seed_from_u64(42);
        let seq = Sequence::new(vec![
            Gene::new(el("trigger"), Action::Click, None),
            submit("go"),
        ]);
        let out = mutate(&seq, &pool, &reveal, &mut rng);
        // Dependency insertion happened (revealed present) and submit is still last.
        assert!(
            out.genes()
                .iter()
                .any(|g| g.element_ref.as_str() == "revealed")
        );
        assert!(out.submit_last_holds());
        assert_eq!(out.genes().last().unwrap().action, Action::Submit);
    }

    // ── Random combination shape (EVO-02) ───────────────────────────────────────
    #[test]
    fn random_combination_within_bounds_and_from_pool() {
        let pool = sample_pool();
        let mut rng = ChaCha8Rng::seed_from_u64(7);
        for _ in 0..50 {
            let seq = random_combination(&pool, 6, &mut rng);
            assert!(!seq.is_empty() && seq.len() <= 6);
            for g in seq.genes() {
                assert!(pool.iter().any(|p| p.element_ref == g.element_ref));
            }
            assert!(seq.submit_last_holds());
        }
    }

    #[test]
    fn random_combination_empty_pool_is_empty() {
        let mut rng = ChaCha8Rng::seed_from_u64(1);
        assert!(random_combination(&[], 6, &mut rng).is_empty());
    }

    // ── Selection keeps top-k (EVO-02) ──────────────────────────────────────────
    #[test]
    fn select_top_k_keeps_highest_fitness_in_order() {
        let pop: Population = vec![
            Scored::new(Sequence::new(vec![typed("a", "1")]), 3.0),
            Scored::new(Sequence::new(vec![typed("b", "1")]), 9.0),
            Scored::new(Sequence::new(vec![typed("c", "1")]), 1.0),
            Scored::new(Sequence::new(vec![typed("d", "1")]), 7.0),
        ];
        let top = select_top_k(&pop, 2);
        assert_eq!(top.len(), 2);
        assert_eq!(top[0].fitness, 9.0);
        assert_eq!(top[1].fitness, 7.0);
    }

    #[test]
    fn sorted_barrier_is_order_independent() {
        let mk = |names_scores: &[(&str, f64)]| -> Population {
            names_scores
                .iter()
                .map(|(n, s)| Scored::new(Sequence::new(vec![typed(n, "1")]), *s))
                .collect()
        };
        let mut p1 = mk(&[("a", 5.0), ("b", 5.0), ("c", 1.0)]);
        let mut p2 = mk(&[("c", 1.0), ("b", 5.0), ("a", 5.0)]);
        sort_population(&mut p1);
        sort_population(&mut p2);
        // Same members regardless of input order → identical barrier output (tie broken by key).
        assert_eq!(p1, p2);
        assert_eq!(p1[0].item.genes()[0].element_ref.as_str(), "a"); // tie: "a" < "b"
    }

    // ── Determinism regression (EVO-03) ─────────────────────────────────────────
    async fn run_once(seed: u64) -> RunLog {
        let cfg = EngineConfig {
            seed,
            ..Default::default()
        };
        let mut engine = Engine::new(cfg);
        let pool = sample_pool();
        let mut executor = EchoExecutor::new();
        let fitness = WeightedFitness::default();
        let reveal = StaticRevealMap::new().reveal("user", &["user_extra"]);
        engine.run(&pool, &mut executor, &fitness, &reveal).await
    }

    #[tokio::test]
    async fn fixed_seed_yields_byte_identical_run_log() {
        let a = run_once(12345).await;
        let b = run_once(12345).await;
        // Structural equality...
        assert_eq!(a, b);
        // ...and byte-identical serialization (the EVO-03 "byte-identical decision log" bar).
        let ja = serde_json::to_string(&a).unwrap();
        let jb = serde_json::to_string(&b).unwrap();
        assert_eq!(ja, jb);
    }

    #[tokio::test]
    async fn different_seeds_diverge() {
        let a = serde_json::to_string(&run_once(1).await).unwrap();
        let b = serde_json::to_string(&run_once(2).await).unwrap();
        assert_ne!(a, b, "different seeds should produce different run logs");
    }

    #[tokio::test]
    async fn engine_produces_full_population_and_logs() {
        let log = run_once(99).await;
        assert_eq!(log.generations.len(), EngineConfig::default().generations);
        assert_eq!(
            log.final_population.len(),
            EngineConfig::default().population_size
        );
        // Final population is sorted descending by fitness (barrier held).
        for w in log.final_population.windows(2) {
            assert!(w[0].fitness >= w[1].fitness);
        }
    }

    // ── Gene elimination (EVO-06, paper §III-B-3) ───────────────────────────────
    #[test]
    fn eliminate_prunes_navigating_gene_records_url_and_drops_sequences() {
        let nav = Gene::new(el("goto"), Action::Click, None);
        let stay = typed("keep", "esm0");
        let pool = vec![nav.clone(), stay.clone(), submit("go")];
        let sequences = vec![
            Sequence::new(vec![nav.clone(), submit("go")]), // contains navigating gene → dropped
            Sequence::new(vec![stay.clone(), submit("go")]), // survives
        ];
        let obs = vec![
            NavObservation {
                gene: nav.clone(),
                navigated: true,
                discovered_url: Some("http://ex.com/next".to_string()),
            },
            NavObservation {
                gene: stay.clone(),
                navigated: false,
                discovered_url: None,
            },
        ];
        let res = eliminate_navigating_genes(&pool, &sequences, &obs);
        // Navigating gene pruned from the pool; non-navigating genes retained (order preserved).
        let pool_names: Vec<&str> = res
            .pruned_pool
            .iter()
            .map(|g| g.element_ref.as_str())
            .collect();
        assert_eq!(pool_names, vec!["keep", "go"]);
        // Its URL was recorded to the frontier-feed sink.
        assert_eq!(res.discovered_urls, vec!["http://ex.com/next".to_string()]);
        // Every sequence containing the navigating gene is dropped.
        assert_eq!(res.pruned_sequences.len(), 1);
        assert!(
            res.pruned_sequences[0]
                .genes()
                .iter()
                .all(|g| g.element_ref.as_str() != "goto")
        );
    }

    #[test]
    fn eliminate_is_noop_without_navigation() {
        let pool = sample_pool();
        let sequences = vec![Sequence::new(vec![typed("user", "esm0"), submit("go")])];
        let obs = vec![NavObservation {
            gene: typed("user", "esm0"),
            navigated: false,
            discovered_url: None,
        }];
        let res = eliminate_navigating_genes(&pool, &sequences, &obs);
        assert_eq!(res.pruned_pool, pool);
        assert_eq!(res.pruned_sequences, sequences);
        assert!(res.discovered_urls.is_empty());
    }

    #[test]
    fn eliminate_dedupes_discovered_urls_deterministically() {
        let nav = Gene::new(el("goto"), Action::Click, None);
        let obs = vec![
            NavObservation {
                gene: nav.clone(),
                navigated: true,
                discovered_url: Some("http://ex.com/a".to_string()),
            },
            NavObservation {
                gene: nav.clone(),
                navigated: true,
                discovered_url: Some("http://ex.com/a".to_string()), // duplicate
            },
        ];
        let res = eliminate_navigating_genes(&[nav], &[], &obs);
        assert_eq!(res.discovered_urls, vec!["http://ex.com/a".to_string()]);
    }
}
