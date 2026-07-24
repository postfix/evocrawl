# v19.0 Research — Pitfalls / Safety / Integration

**Dimension:** what will go wrong adding GA-driven **undocumented-op / param / field search** to the
shipped discovery loop, and how the LOCKED invariants prevent it.
**Scope:** OpenAPI/REST + GraphQL only (co-driver FORK 0). REUSE the shipped engine
(`src/evo/*` + v13/v15 loop) — new candidate/gene-source + fitness term + Confirmed-witness oracle.
**Grounding key:** HIGH = read against real code / authoritative external; MEDIUM = grep+inference;
LOW = guess. Internal cites are `file:line`.

---

## Executive frame — what makes v19 structurally different from v13/v15

v13/v15 discovery only ever *recovered* ops that were **already observable** — `OpenApiAdapter::discover`
is `recover_from_surface` over the crawled surface (`src/protocol/openapi.rs:663-672`), and the witness
oracle confirms reachability of a **known** op by echoing a run-scoped `_disc` token
(`src/evo/discover.rs:1012-1027`, `discover_active` at `:1103-1175`). **v19's new candidate-source MINTS
candidates that are deliberately NOT in the observed surface** (wordlist/mutation over REST paths+methods+params,
GraphQL fields+args). That single change is the root of almost every pitfall below: it turns a bounded,
evidence-anchored recovery into an **open-ended guessing search**, which (a) multiplies request volume,
(b) attacks the soft-404 / "existence ≠ reachability" honesty boundary head-on, (c) is where a mutation
operator can synthesise an off-origin URL, and (d) breaks the reused `_disc` echo oracle for GraphQL.

---

## AREA 1 — Request-volume / DoS

The shipped reserved-budget mechanism is **sound and directly reusable**; the risk is that v19's new
candidate-source multiplies the *number of candidates fed into it*, and that a single root/prefix can
monopolise the scan-scoped reserve.

**What exists (HIGH):**
- `DiscoveryBudget` wraps `EnumBudget { budget: Arc<AtomicUsize>, budget_max }`
  (`src/evo/discover.rs:904-949`, `src/detect/harness.rs:342-372`). `new(0)` ⇒ unlimited; `try_spend_one`
  is a single race-free `fetch_update` (`harness.rs:388-396`); `is_exhausted` is a non-consuming pre-check
  (`discover.rs:936-941`).
- **Every** metered send door spends this reserved partition at **gate 4**, never the shared detect budget:
  `replay_as_metered` (`harness.rs:1250-1279`), `inject_json_read_metered` (`:603-611`),
  `inject_proto_metered` (`:766-773`), `ws_send_metered` (`:841-855`). The detect budget path is a
  *different* branch (`harness.rs:493-496`, `913-916`). This is RT-13 / locked-constraint #7 as a
  **mechanism**, not a convention (`discover.rs:891-903`).
- The **scan-scoped shared** `DiscoveryBudget` is installed per-executor via `set_discovery_budget`
  (`default_executor.rs:459-464`); the executor default is `new(0)` = unlimited (`:442`). The v15 P85
  coordinator shares ONE budget across the concurrent ESM `JoinSet` (`crawl.rs:1063-1071` — ONE harness
  bounds TOTAL evo egress via `budget_max`, RT:MAJOR-12).
- Politeness is orthogonal and already applied: **gate 5** per-host GCRA keyed on authority
  (`ratelimit.rs`, rate `0` disables; `harness.rs:498`, `1281`), and the shared harness carries the
  crawl's rate limiter (`crawl.rs:1069-1071`).

| Pitfall | Why it bites | Prevention | Gate/test |
|---|---|---|---|
| **Candidate explosion** — wordlist × methods × params (× GraphQL fields) is combinatorial; a naive source enqueues 10⁴–10⁶ Invoke genes | Each realized Invoke = K=3 metered sends (`discover.rs:1139`), so volume is ~3× candidates. Even bounded per-send, a huge candidate set spends the whole reserve on one path prefix | v19 candidate-source MUST be capped **before** genes are minted: a `max_candidates` sub-ceiling AND per-generation cap, mirroring `EvoEgressConfig::max_requests → budget_max` (`default_executor.rs:52-84`). The GA population size already bounds genes/gen; keep the wordlist as a *seeded sample*, not an exhaustive cartesian product | HIGH. New: a `tests/` volume-bound test asserting realized sends ≤ configured reserve under a large candidate set (extend the `safety_throughput.rs` reserved-budget-under-load pattern) |
| **Per-root starvation** — one host/prefix consumes the entire scan-scoped reserve, starving other roots/families | The shared budget is a single atomic across the JoinSet (`crawl.rs:1069`); first-come drains it | Add a **per-root sub-reserve** partition (a `DiscoveryBudget::new(per_root_max)` minted per authority/prefix) drawn from — never *in addition to* — the global reserve. `DiscoveryBudget` is `Clone` and cheap (`discover.rs:904`), so per-root partitions compose. Keep global reserve as the hard ceiling | MEDIUM. New determinism+fairness test: N roots, assert each gets ≥ floor(reserve/N) or the global cap, never 0 |
| **Detect-budget bleed** — v19 accidentally spends `ScanConfig::budget` instead of the reserve | XSS/IDOR detection is starved by discovery probing | REUSE only the metered doors; NEVER add an unmetered send in the discovery path. The candidate-source is pure (mints genes); only the executor realizes via `realize_invoke_metered` (`discover.rs:474-516`) | HIGH. Existing `tests/discover_witness.rs` asserts detect budget untouched (`harness_for(base, detect_budget)` observable spend); extend for the new source |
| **Rate-limit bypass via new door** | A new send-class would skip gate 5 | v19 adds **NO new door** — reuse `replay_as_metered`/`inject_json_read_metered`. The candidate-source only changes *which op* is synthesized, not *how it is sent* | HIGH. `send-monopoly.yaml` + `evo_send_monopoly_no_direct_reqwest_in_evo` (fires under `test-bypass`, `discover.rs:24-26`) |

**Budget-accounting requirement for the new source (HIGH):** the candidate-source itself is pure/RNG-seeded
and issues **zero** sends; all spend happens inside the metered door (gate 4). So the accounting it needs is
purely a **candidate cap** (how many genes it may mint per generation/root), plus the existing reserve as the
send ceiling. It must NOT hold its own budget counter that could double-charge — the overdraw pre-check
(`is_exhausted`, `discover.rs:1140-1153`) and the door spend are the single source of truth.

---

## AREA 2 — Determinism

The stochastic search is **already** made deterministic by seeded ChaCha + pure PM-side helpers; v19 must
preserve both invariants through the new candidate-source and the new fitness term.

**What exists (HIGH):**
- `Engine` is seeded ChaCha (`src/evo/mod.rs`, per MAP.md:105). PM-side discovery helpers are **RNG-free
  and do NOT advance the ChaCha stream** — the op-reveal crossover branch is explicitly PURE
  (`gene.rs:422-424`: "PURE / RNG-free — does NOT advance the ChaCha stream ⇒ determinism preserved").
- The discriminator token is a **pure function of `(seed, op_index)`** via `TaintGen`
  (`discover.rs:1046-1056`) — byte-identical across runs at a fixed seed.
- The `w_discover` fitness term is **additive and reads only `calibrated_ops`** (`fitness.rs:107-114`);
  under `default` it compiles to a no-op binding (`let f = f; f`) ⇒ v3 score byte-identical.
- Net-free fixtures are the established pattern: `tests/discover_witness.rs` uses a loopback `FixtureServer`
  reflecting `_disc` (`:52-70`); ablation determinism is proven byte-identical at a fixed seed
  (`discover_fitness.rs:299-308`) and across an 8-seed panel (`:321-419`).

| Pitfall | Why it bites | Prevention | Gate/test |
|---|---|---|---|
| **Wordlist iteration order non-determinism** | If the candidate-source iterates a `HashMap`/`HashSet` or an unsorted corpus, gene order (and thus GA selection) varies run-to-run | Corpus MUST be a **fixed-order slice** (`&[&str]` from `include_str!` split deterministically, or a `BTreeSet`), and gene minting order MUST be source-order-preserving — mirror `seed_op_genes` dedup-by-`element_ref` **order-preserving** (`discover.rs:1201-1221`) and `fold_ops_into_surface` dedup-by-`(method,path)` (`:1222-1267`) | HIGH. New: a fixed-seed byte-identical-population test (clone of `ablation_determinism_fixed_seed_byte_identical`, `discover_fitness.rs:299-308`) |
| **GA path-mutation consumes RNG in a new order** | If the mutation operator that evolves paths/fields draws from ChaCha in a different call-order than the shipped operators, the whole stream shifts ⇒ every downstream decision changes; also breaks `persist` resume (RNG `word_pos` replay, MAP.md:206-209) | New mutation MUST reuse the shipped GA operator hooks (same `next_*` call sequence). If a new RNG draw is unavoidable, it MUST be appended in a fixed position and the `persist` snapshot API (`seed_population`/`evolve_generations`/`finalize`) must still mirror `run`'s RNG-call order | MEDIUM. Existing `persist` resume determinism test + a new "same seed ⇒ same candidate sequence" assertion |
| **New candidate-source seeded off wall-clock / entropy** | Any `rand::thread_rng`/time seed destroys reproducibility | Derive ALL candidate randomness from the engine seed via `TaintGen`/`splitmix64` (the shipped `mint_discriminator_token` pattern, `discover.rs:1046-1056`) — never `thread_rng` | HIGH. grep-gate: no `thread_rng`/`SystemTime` under `src/evo/` (a source-scan test like the send-monopoly one) |
| **Fitness delta not attributable (noise)** | The `w_discover` reward for undocumented reveals could be gamed by fixture noise, making the ablation moot (v13's original moot-fitness gap, `discover_witness.rs:16-19`) | Reward ONLY the **calibrated/Confirmed** subset (`calibrated_ops`), never raw `recovered_ops` (`fitness.rs:107-113`, `execute.rs:57-73`). Pre-register the ablation protocol BEFORE the run (RT-05, `discover_fitness.rs:157-174`) | HIGH. New pre-registered ablation: discovery-ON vs OFF delta == `calibrated_ops·w_discover`, single-reading + multi-seed panel |

**Determinism test the milestone needs (HIGH):** a fixed-seed, net-free "GA-discovers-undocumented-op"
witness (see Area 6) that asserts **byte-identical** discovered-op set + population across two runs at the
same seed, plus the pre-registered ablation delta — the exact `discover_witness.rs` + `discover_fitness.rs`
shape, extended to the new candidate-source.

---

## AREA 3 — Byte-unchanged default + zero-new-crate

**What exists (HIGH):**
- Default `-e no-dev` `cargo tree` sha256 == `a7753795…` (PROJECT.md:70; enforced by
  `scripts/banned-dep-gate.sh` + `tests/banned_dep_gate.rs`, MAP.md:241-250).
- The `nm` **cfg-coverage** symbol-diff gate (`tests/discover_cfg_coverage.rs`): the default rlib must
  contain **none** of the `DISCOVER_MARKERS` (`:17-53`); the negative control builds `--features discover`
  and asserts they ARE present (`:117-135`). This catches un-gated intra-crate codegen (`cargo tree` is
  blind to it — the "v6-B2 failure mode", `:5-9`).
- The `discover` feature composes only already-optional proto features and adds **ZERO new crate
  declaration** (`Cargo.toml:262-278`); the honest framing is "zero new crate DECLARATION + default binary
  byte-unchanged + extended-`discover`-graph banned-dep-class-clean", NOT "zero new crate in any graph"
  (`Cargo.toml:272-274`).
- **No `include_str!`/`include_bytes!` exists anywhere under `src/evo/` or in the discover feature today**
  (grep: 0 hits, HIGH) — v19 introduces the first embedded corpus.

| Pitfall | Why it bites | Prevention | Gate/test |
|---|---|---|---|
| **Un-gated v19 code in an always-compiled file** | A candidate-source hunk left outside `#[cfg(feature="discover")]` in `evo/mod.rs`/`gene.rs`/`fitness.rs` perturbs the default rlib ⇒ default binary no longer byte-unchanged (the exact v6-B2 trap) | Every v19 symbol lives under `#[cfg(feature="discover")]` (mirror the shipped `Invoke` arm `gene.rs:62-63`, the `w_discover` shadow `fitness.rs:112-113`). **Add every new v19 pub fn/impl-bearing type to `DISCOVER_MARKERS`** (`discover_cfg_coverage.rs:17-53`) so the gate actually checks them | HIGH. `tests/discover_cfg_coverage.rs` (default rlib has none; `--features discover` has all). MUST extend the marker list or the gate is silently vacuous for v19 symbols |
| **New default-graph crate** | A wordlist/regex/fuzzing crate (e.g. `fastrand`, `regex`, a fuzzer) would enter the default or discover graph | Hand-roll or reuse existing deps. Corpus is a static `&str`; mutation is hand-rolled over the engine's ChaCha (no new RNG crate — `rand_chacha` is already the evo RNG, `Cargo.toml:81`). Banned classes: any `*-sys`, protobuf (`prost` stays reflect-only, `Cargo.toml:206`), libxml/serde_yaml/aws-lc | HIGH. `banned-dep-gate.sh` (default sha == `a7753795…`) + its `--negative-control`; `cargo tree` before==after |
| **Corpus bloats / relocates the default binary** | A large `include_str!` corpus compiled into an always-on path would change default `.rodata` | Gate the corpus module under `#[cfg(feature="discover")]` so it's absent from default (proven by the marker gate). A **vendored, small, seeded corpus** (`include_str!` of a checked-in file) beats a **runtime file read**: the latter adds filesystem I/O, breaks net-free/hermetic determinism, and adds a CLI-path failure mode. Keep it modest (KBs, not MBs) | HIGH. cfg-coverage gate proves the corpus symbol is absent from default; a size assertion on the discover rlib is optional-but-cheap |
| **Runtime `--wordlist FILE` non-determinism** | An external file makes runs non-reproducible + non-hermetic (tests would need a fixture file) | If operator-supplied wordlists are wanted, treat them like `--invariants` (v11) / `--deployment-id` (v5): an explicit opt-in that is **hashed into the config/revision** so determinism is per-input-reproducible, and default to the **vendored** corpus. Do NOT read a file implicitly | MEDIUM. Determinism test seeds from the vendored corpus only; any file leg gets its own fixture |

**Corpus decision (recommendation, HIGH-confidence reasoning):** **vendor a small seeded corpus via
`include_str!` under `#[cfg(feature="discover")]`**, default binary untouched, determinism free, hermetic
tests. Optional operator `--discover-wordlist` file leg only if a requirement demands it, hashed into the
target revision for reproducibility.

---

## AREA 4 — Scope / SSRF safety

**What exists (HIGH):**
- `Scope::in_scope` enforces: scheme ∈ {http,https} → authority allowlist (host-only or exact `host:port`)
  → include-any → exclude-none (`scope.rs:79-105`). A same-host different-port listener is off-scope by
  design (`scope.rs:3-6`) — the cross-origin boundary SEC-01.
- **Two independent choke points already gate every discovered path:**
  1. **Send-time (gate 1):** every metered door parses the candidate URL and scope-checks before any send
     (`harness.rs:464-465`; gate order `scope → method → destructive → budget → rate`, MAP.md:52-56).
  2. **Frontier-time:** discovered-op endpoints are enqueued via `enqueue_candidate`, which calls
     `scope.in_scope` and drops off-scope URLs to `report.off_scope` (`crawl.rs:1489-1492`, called from the
     op-fold at `:803-819`). Redirects are scope-checked before following (`crawl.rs:1624`).
- `fold_ops_into_surface` only returns **reachable, non-mutating GET** endpoints with **no unfilled
  `{template}`** for frontier enqueue (`discover.rs:1222-1267`) — a guessed op that never Confirmed is never
  enqueued.

| Pitfall | Why it bites | Prevention | Gate/test |
|---|---|---|---|
| **Guessed absolute / off-origin URL** — the mutation operator synthesises `http://evil/…` or a `//attacker` path | Classic SSRF: a crawler following a mutation-minted off-origin URL | **Do nothing new** — both choke points already deny it: `synthesize` builds a candidate, `execute_for_discovery`→metered door gate 1 rejects off-scope before send (`harness.rs:464`, `scope.rs:79-105`); the frontier fold rejects it (`crawl.rs:1489`). v19 MUST route 100% of guessed candidates through these — never construct+send a URL outside the door | HIGH. New SSRF regression: an off-origin guessed candidate is denied at BOTH the door and the frontier (mirror the v6 `ws_send` scope-gate regression, PROJECT.md:139) |
| **Scheme smuggling** — `file://`, `gopher://`, `ftp://` minted paths | Non-HTTP SSRF vectors | `in_scope` rejects any non-http(s) scheme first (`scope.rs:80-82`). Candidate-source should only emit path fragments joined onto the in-scope base, never free-form URLs | HIGH. Covered by the SSRF regression above |
| **Include/exclude bypass** — a guessed path that dodges operator `--exclude` patterns | Operator explicitly carved out `/admin`; a guess re-reaches it | `in_scope` applies exclude-none on the full URL string for BOTH send and frontier (`scope.rs:97-103`) — guessed paths are subject to the same substring filters | HIGH. Add an exclude-pattern case to the scope regression |
| **In-scope-but-undocumented is DESIRED, not a leak** | The whole point is reaching same-authority paths not in the spec — do not "fix" this | Keep the boundary at **authority + include/exclude**, exactly as shipped. v19 expands *which in-scope paths* are tried, never *the scope boundary* | HIGH. The scope gate is unchanged; regression proves boundary intact |

**Net:** scope/SSRF safety needs **no new gate** — it needs a **regression test proving the new
candidate-source cannot bypass the two existing gates**, because the source is the new thing that could
mint a hostile URL.

---

## AREA 5 — Integration with the detect engine (double-count / pollution / honesty)

**What exists (HIGH):**
- Discovered ops fold into `report.rest_operations` **deduped by `(method,path)`** carrying `reachable` +
  `provenance` (`fold_ops_into_surface`, `discover.rs:1222-1267`; per-executor `recovered_ops_detail`
  deduped by `(adapter,id)`, `default_executor.rs:414-419`).
- The frontier feed is **content-deduped** via `idor::normalize` + the `evo_seen` set
  (`crawl.rs:737-741`), and only **reachable non-mutating GET** endpoints are enqueued (`:798-819`,
  `discover.rs:1226-1229`). Unconfirmed/ghost ops are **recorded in surface but NOT enqueued**.
- Two honesty axes are **separate closed enums** — SOURCING (`DiscoveryProvenance`) vs EVIDENCE-STATUS
  (`DiscoveryEvidence`); no `TraceInferred` variant (`discover_witness.rs:20-23`, `discover.rs:1030-1038`).
- **Discovered ops are SURFACE facts, never SARIF results** — rendered as run-level PropertyBags only when
  non-empty (`sarif.rs:248-272`: `evocrawl/discovered_operations`, `/discovery_links`, `/discovery_coverage`);
  SARIF byte-identical when discovery empty. JSON/NDJSON carry them additively (`report.rs:413-438`), default
  output byte-identical (proto-only stays empty, `report.rs:415-425`).

| Pitfall | Why it bites | Prevention | Gate/test |
|---|---|---|---|
| **Double-counting** — the same undocumented op surfaces both via the guess AND later via the crawl | Inflated op counts, duplicate frontier seeds, duplicate findings | Dedup is already layered: `(method,path)` in `fold_ops_into_surface` (`discover.rs:1225`), `(adapter,id)` in `recovered_ops_detail` (`default_executor.rs:416`), `idor::normalize`+`evo_seen` at the frontier (`crawl.rs:737-741`). v19 candidates MUST flow through these same folds, not a parallel path | HIGH. Extend `discover_output.rs` dedup assertions to the new source |
| **Unconfirmed ops polluting findings** — a guessed 200 becomes a "finding" | False positives; violates honest-coverage invariant | Discovered ops are **never findings** (`sarif.rs:251` "SURFACE facts, not findings"). Only **Confirmed/reachable** ops enter the frontier (`discover.rs:1226`, `1264`), where the *existing* detectors may then legitimately probe them. Unconfirmed stay `Unconfirmed` in surface, un-enqueued | HIGH. New: assert an Unconfirmed guessed op appears in `discovered_operations` but produces zero `Finding`s and no frontier seed |
| **Soft-404 false Confirmed** — undocumented-path search's #1 FP: a guessed path returns HTTP 200 (SPA/catch-all) and looks "reachable" | The reused reachability signal `res.status != 404` (`openapi.rs:347`) is TOO WEAK for guessed paths — a soft-404 app confirms everything | v19's oracle MUST be a **differential witness vs a benign random-path baseline**, not status alone: mint a *guaranteed-absent* control path, and only Confirm when the candidate's response **differs** (status/length/reflection delta) from the control. This is the "existence ≠ reachability, NotObserved ≠ NotPresent" invariant made operational. The `_disc` echo oracle (`discover.rs:1012-1027`) confirms *reflection* but NOT *op-existence* for a soft-404 target | HIGH — **this is the milestone's hardest honesty risk.** New oracle + a FIRING soft-404 negative control (a fixture that 200s every path ⇒ every candidate stays Unconfirmed) |
| **New surface confusing existing detectors** — folded ops carry fields detectors don't expect | Detector crashes / mislabels | The fold reuses the shipped `RestOperation` shape (`discover.rs:1231-1267`); detectors already consume `rest_operations` unchanged since v15. Per-candidate fault tolerance already isolates a bad candidate (`run_scan` logs+skips, MAP.md:21) | MEDIUM. Existing detect tests + a new mixed-surface smoke |
| **Output honesty drift** — the guessed-op provenance not distinguishable from a spec-recovered op | An operator can't tell "we guessed this" from "the spec declared it" | Add a distinct `DiscoveryProvenance` value (or evidence tag) for **guessed/GA-minted** ops so SOURCING renders the guess separately from `Observed`/`Probed` (the two-axis contract, `discover.rs:1030-1038`, rendered in `sarif.rs:248-270`). Keep `DiscoveryEvidence` = Confirmed-only-on-witness | HIGH. New: assert JSON/SARIF carry the guessed-provenance label; SARIF still emits it as a PropertyBag, never a result |

---

## AREA 6 — Test-fixture strategy (net-free E2E + firing negative control)

**The pattern already exists and is directly cloneable (HIGH):**
- **`tests/discover_witness.rs` (P86)** — production `OpenApiAdapter` over the **real gated door**
  (`replay_as_metered`) against a loopback `FixtureServer` reflecting `_disc`; a **paired non-reflecting
  endpoint stays `Unconfirmed`** (the firing negative control, `:223-258`). Net-free, deterministic
  (`:1-30`).
- **`tests/discover_fitness.rs` (P78/FIT-01)** — pre-registered ablation: N planted ops, blind control
  (`w_discover=0`), delta threshold, single-reading gate (`:157-297`) + multi-seed robustness panel
  (`:310-419`).

| Pitfall | Why it bites | Prevention | Gate/test |
|---|---|---|---|
| **"GA reveals what spec-only misses" is not actually proven** — the acceptance claim is the whole milestone | Without an ablation, you can't attribute the reveal to the GA vs the crawl | **Ablation fixture:** a loopback server hosting an **undocumented** op/field that is **absent from the imported spec/introspection** but reachable. discovery-ON (GA candidate-source registered) Confirms it; discovery-OFF (spec-only recovery) does NOT. Delta attributable to the GA (clone `fit02_..._attributable`, `discover_witness.rs:260-334`) | HIGH. New `tests/discover_undocumented.rs`: spec declares ops {A,B}; server also serves undocumented {C}; assert only discovery-ON reaches C `Confirmed` |
| **No firing negative control** — the oracle might be vacuous (confirms everything) | A soft-404 or over-eager oracle passes silently | **Two firing controls:** (1) a **soft-404 fixture** (200s every path) ⇒ every guessed candidate stays `Unconfirmed` (proves the differential oracle discriminates, Area 5); (2) a **paired absent op** with no reflection ⇒ `Unconfirmed` (the `discover_witness.rs:223-258` pattern). Both must FIRE (turn red) if the oracle regresses | HIGH. Both controls in `tests/discover_undocumented.rs` |
| **Fixture leaks the answer** — the candidate-source "discovers" C only because the fixture short-circuits | False green | Route through the **production adapter + real metered door**, not a stub (red-team m8, `discover_witness.rs:4-6`). The server must genuinely serve C and genuinely reflect the differential; the GA must genuinely mint the C candidate from the corpus | HIGH. Assert `calibrated_ops>0` via the real realize path (`discover_witness.rs:8-13`) |
| **GraphQL field-name binding breaks the reused oracle** | v15 dropped GraphQL to `Unconfirmed` precisely because `synthesize` embeds `_disc` as a selection-set **field name**, not a value, so a reflecting fixture can't echo the token (`discover_witness.rs:26-29`). A v19 undocumented-**field** search reusing that oracle CANNOT Confirm | v19's GraphQL leg needs a **different witness**: field-existence differential via the server's **error message** (`Cannot query field "X"` for absent vs a valid response for present), not token reflection. This is a NEW oracle, not the reused `_disc` echo — flag as a design fork | HIGH — **this is the second milestone-sinking risk.** New GraphQL field-existence oracle + its own firing control (a known-absent field stays `Unconfirmed`) |

**Net-free proof strategy (recommended, HIGH):** one `tests/discover_undocumented.rs` combining:
1. loopback `FixtureServer` (raw-tokio, `tests/common`) serving a spec {A,B} + an **undocumented** op C
   (REST) and an **undocumented** field on GraphQL;
2. production `OpenApiAdapter`/`GraphQlAdapter` over `replay_as_metered`/`inject_json_read_metered`;
3. **discovery-ON vs OFF ablation** (only ON reaches C `Confirmed`, delta attributable);
4. **two firing negative controls** — soft-404-everything ⇒ all `Unconfirmed`; known-absent field ⇒
   `Unconfirmed`;
5. **fixed-seed byte-identical** re-run (determinism) + the reserved-budget-untouched-detect assertion.

---

## Cross-cutting: invariants a v19 technique MUST NOT violate

- **ONE gated chokepoint** — no new send-class/door; reuse `*_metered` (`harness.rs:1250-1279`, `603-611`).
  `send-monopoly.yaml` + the fireable `evo_send_monopoly_*` scan enforce it (`discover.rs:20-26`).
- **Reserved `DiscoveryBudget` only** — never `ScanConfig::budget` (RT-13, `discover.rs:891-903`).
- **Confirmed only on executed differential witness** — never status-alone; soft-404 discipline (Area 5).
- **Two-axis closed-enum honesty** — SOURCING vs EVIDENCE; no `TraceInferred` (`discover.rs:1030-1038`).
- **Black-box / read-safe** — guessed **mutating** ops stay `PolicyBlocked` w/o `--allow-destructive`
  (`classify_probe`, `discover.rs:977-1000`; only GET/query are Idempotent-probeable).
- **Default byte-unchanged** — every v19 symbol `#[cfg(feature="discover")]` + added to
  `DISCOVER_MARKERS` (`discover_cfg_coverage.rs:17-53`); sha `a7753795…` held.

---

## Confidence ledger
- **HIGH** (read against real code): budget mechanism & metered doors (Areas 1,4), determinism helpers
  & fitness term (Area 2), cfg-coverage/banned-dep gates & no-existing-corpus (Area 3), scope gate & dual
  choke points (Area 4), fold/dedup/SARIF-surface-not-finding (Area 5), witness+ablation fixture pattern
  (Area 6), soft-404 & GraphQL-field-name as the two hardest risks.
- **MEDIUM** (inference from grep + shipped patterns): per-root sub-reserve design, path-mutation RNG-order
  risk, runtime-wordlist handling, mixed-surface detector confusion.
- **LOW:** none load-bearing.
- **Unknowns:** exact `w_discover` weight tuning for guessed-vs-recovered ops (a FIT-03-class ablation call);
  whether GraphQL error-message differential is stable across GraphQL server implementations (external —
  needs a `librarian`/research pass on graphql-js vs async-graphql error strings before locking the oracle).
