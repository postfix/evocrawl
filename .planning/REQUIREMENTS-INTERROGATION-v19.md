# v19.0 Requirements Interrogation — INDEPENDENT adversarial gate

**Interrogator:** V19ReqInterrogator (did NOT author the draft roster).
**Date:** 2026-07-24
**Input:** `local://v19-draft-requirements.md` (DRAFT) + `.planning/research/v19-*`.
**Method:** every load-bearing reuse/feasibility claim VERIFIED against real source with grep/read
(file:line checked), not trusted from prose. NO source or requirements edited.

---

## VERDICT: **RESHAPE-NEEDED**

BLOCKER 1 · MAJOR 6 · MINOR 4.

Not a rejection — the milestone is feasible and the reuse spine is real. But four requirements need
structural rework before planning: UNDOC-04 must SPLIT (it is two capabilities with two different
witnesses, and its "binding fix" is unbuilt machinery); UNDOC-03 leans on a witness mechanism that
does **not** exist in the runtime path it rides (misattributed as "existing"); UNDOC-01 mints a
candidate class (HTTP-method-widening) that **no** requirement gives a Confirmed witness and the
oracle research explicitly excludes; and there is **no** requirement for a runtime opt-in to enable
an aggressive guessing search that otherwise fires on every discover-build scan.

**The two findings that most change the roster:** **B1** (split UNDOC-04) and **M1** (UNDOC-03's
"≥2-of-3 reflection witness" is not in the runtime path — it is NEW code, not reuse).

---

## Load-bearing reuse-claim ledger (VERIFIED / REFUTED)

| Claim (draft/research) | Status | Evidence (file:line, read) |
|---|---|---|
| `parse_field_suggestions` ships | **VERIFIED** | `graphql.rs:290` — `pub fn parse_field_suggestions(body)->Vec<String>`, parses `Did you mean` clause via `SUGGEST_NAME_RE` (`graphql.rs:515`). Pure. |
| `graphql_synthesize` embeds discriminator as a selection-set FIELD NAME, not a value (H1 root cause) | **VERIFIED (and worse)** | `graphql.rs:744-771`. `selection = final_bindings.iter().map(\|(k,_)\| k.as_str())` (`:757`) — only KEYS become subfields; the binding VALUE (`v`) is **discarded entirely**. Builds `query { field { key… } }`. **There is NO argument-rendering machinery at all.** |
| `realize_invoke_metered` exists (metered runtime realize) | **VERIFIED** | `discover.rs:484` → `execute_for_discovery` → metered door; spends reserved `DiscoveryBudget`. |
| `execute_for_discovery` (OpenAPI) exists | **VERIFIED** | `openapi.rs:761`; routes `replay_as_metered`, threads `_disc` as query param. |
| reserved `DiscoveryBudget` (`Arc<AtomicUsize>`, scan-scoped, shared clone) | **VERIFIED** | `discover.rs:904` wraps `EnumBudget`; built once `crawl.rs:1123` `DiscoveryBudget::new(evo_cfg.egress.max_requests)`; cloned per-executor `crawl.rs:614`. **Single** scan-scoped counter. |
| `fold_ops_into_surface` exists, dedups by `(method,path)` | **VERIFIED** | `discover.rs:1231`; returns reachable non-mutating GET URLs; dedup `(method,path)`. |
| `seed_op_genes` exists, empty `{}` bindings, called in `run_esm` | **VERIFIED** | `discover.rs:1202`; empty-`{}` Invoke genes; called `crawl.rs:639` `pool.extend(seed_op_genes(&candidates))`. |
| fitness `let-f` rebind-at-END dead-code-under-default | **VERIFIED** | `fitness.rs:102-114`: `let f = expr; #[cfg(discover)] let f = f + calibrated_ops*w_discover; f`. `w_discover` field `#[cfg(discover)]` on `Weights` (`fitness.rs:39-40`). |
| "the existing **≥2-of-3** full-token reflection witness" reused in the runtime path | **REFUTED (misattributed)** | `reachability_verdict` (`discover.rs:1012`) and its only caller `discover_active` (`discover.rs:1103`) are **NOT wired into `Engine::run`** ("Does NOT touch `Engine::run`", `discover.rs:1102`; no caller in `crawl.rs`/`default_executor.rs`). The runtime GA path (`realize_invokes`, `default_executor.rs:619`) confirms via a **single** `canary_echo` → `calibrated_ops += 1` (`:664-669`). K=3 is a `discover_active`-only const (`K_TRIALS`, `discover.rs:885`). |
| `status!=404` (openapi.rs ~:347) is a discovery witness to gate | **PARTIALLY REFUTED** | `openapi.rs:347` `res.status != 404` lives in `confirm_reachable`, used by the **spec-op de-staling** path (`openapi.rs:379`), **not** the runtime discovery witness path. The runtime discovery witness today is single-shot `canary_echo` (reflection) — which is itself the soft-404-vulnerable op-existence signal. |
| `a7753795…` = "default musl **binary** byte-unchanged" | **REFUTED (nature)** | It is a **cargo-tree dependency-graph** sha of the DEFAULT `-e no-dev` graph — explicitly "hashes ONLY the DEFAULT `-e no-dev` graph" (`banned_dep_gate.rs:397`). There is **no** compiled-binary byte-diff gate; intra-crate neutrality is proven only by `nm` cfg-coverage on **named** symbols (`discover_cfg_coverage.rs:17`). |

---

## Findings

| id | sev | problem | evidence | fold |
|---|---|---|---|---|
| **B1** | **BLOCKER** | **UNDOC-04 is non-atomic AND conflates two different witnesses AND mis-scopes its "fix."** (a) "embed the discriminator as an argument VALUE" is not a one-line binding fix: `graphql_synthesize` has **no argument machinery** — it only turns binding KEYS into subfields and discards values; rendering `field(arg:"tok")` requires threading a field's string-typed args (from introspection / `GraphQlArg`) into synthesize, which for an *undocumented* field you do not yet know. (b) arg-VALUE reflection is a witness for *arg-existence + reachability* of a field the server already resolved; the type-error differential is a witness for *field existence*. These are **two claims, two witnesses, two firing controls** bundled as one requirement. | `graphql.rs:757` (keys-only, value discarded); `graphql.rs:744-771` (no arg render); reuse-map's own "no clean existing hook for GraphQL arg-value binding (HIGH)"; oracle §3 G1 vs G4 are distinct rows. | **SPLIT** into **UNDOC-04a — GraphQL field-existence oracle**: type-error differential (guessed field yields no `Cannot query field X` while a bogus control does), suggestion-independent, its own firing control; mechanism shippable now, string-set LOCKED only after the U1 source pass (graphql-js/Apollo/async-graphql/graphql-ruby). And **UNDOC-04b — GraphQL arg-value binding + reflection**: fix `graphql_synthesize` to render a string arg with the `_disc` value, *contingent on* arg discovery (introspected/observed args); its witness is arg-reflection (reachability), not field existence. Each ships a distinct firing negative control. |
| **M1** | **MAJOR** | **UNDOC-03 reuses a witness that does not exist in the runtime path.** It says "the existing ≥2-of-3 full-token reflection witness" and warns off "`status!=404` (openapi.rs ~:347)". But the path UNDOC-01 rides (`realize_invokes`) confirms with a **single** `canary_echo`; `reachability_verdict`/`discover_active` (the ≥2-of-3 / K=3 code) is a library function **not wired into `Engine::run`**; and `status!=404` is the spec-recovery path, not the discovery witness. So the calibrated-differential + K=3 stability UNDOC-03 demands is **NEW runtime code**, not a reuse — and single-shot reflection is exactly the soft-404-false-Confirmed hazard for op-existence. | `default_executor.rs:664-669` (single `canary_echo`→`calibrated_ops`); `discover.rs:1102` ("Does NOT touch Engine::run"); no `discover_active` caller in `crawl.rs`; `openapi.rs:347/379`; `K_TRIALS` `discover.rs:885`. | Reword UNDOC-03 to state it **builds** a runtime confirmation stage in the realize path: (1) a K≥3 calibration pre-flight over known-absent control paths, (2) a status/body-shape differential the candidate must exceed, (3) K=3 stability of that differential — none of which the runtime loop does today. Keep the param-reflection witness but note the *runtime* single-shot echo must be lifted to the paired-control + repeat discipline. State K=3 as an asserted constant (mirror `K_TRIALS`), not hand-waved. |
| **M2** | **MAJOR** | **Hidden UNDOC-02 → UNDOC-03 dependency + non-atomic fitness carrier.** UNDOC-02 adds two counters — `novel_undoc_ops` (novelty, needs no oracle) and `confirmed_undoc_ops` (needs the UNDOC-03 oracle to populate it). The roster states no ordering; a planner could build the fitness term before any oracle can set `confirmed_undoc_ops`, making the reward moot (the exact v13 moot-fitness gap). | `fitness.rs:113` term reads a single count; `SequenceOutcome` carriers are executor-populated (`default_executor.rs:664-669`). | State the dependency explicitly: UNDOC-03 (and UNDOC-04a) must land **before** the `confirmed_undoc_ops` reward is attributable. Separate the two counts' provenance in UNDOC-02: `novel_undoc_ops` from set-difference vs the pre-discovered set; `confirmed_undoc_ops` only from the oracle verdict. Pre-register the ablation (U2). |
| **M3** | **MAJOR** | **SEC-20's per-root sub-reserve is not a concrete bound.** `DiscoveryBudget` is one scan-scoped `Arc<AtomicUsize>`; its clones **share** that counter (that is the whole non-starving mechanism). A `DiscoveryBudget::new(per_root_max)` is a **separate** Arc → it does **not** draw from the global reserve; it is **additive**, which *widens* total egress — the opposite of a DoS bound. The "drawn from — never in addition to" coupling has no supporting machinery. | `discover.rs:904` (single Arc); `crawl.rs:1123` (one budget); pitfalls Area-1 proposes `new(per_root_max)` "drawn from" with no mechanism. | Keep the **concrete** parts (candidate-cap-before-gene-minting + per-generation cap + the shared global reserve as the send ceiling + a `--undoc-probe-budget` knob = another `budget_max`). Either DROP the per-root sub-reserve or specify it as a real **two-level spend** (spend must succeed against per-root AND global atomics) — not a second independent budget. State that widening the wordlist cannot raise total sends because the global reserve is the hard ceiling. |
| **M4** | **MAJOR** | **BUILD-35's byte-unchanged proof is non-vacuous for the first embedded corpus only by luck.** The `a7753795…` gate is a cargo-tree **graph** sha (blind to intra-crate `.rodata`); `nm` cfg-coverage keys on **named** symbols. A `const &[&str]` corpus is inlined into anonymous `.rodata` with **no named nm symbol** → a corpus that leaked into default via an un-gated reference would pass BOTH gates silently. There is no compiled-binary byte-diff gate. | `banned_dep_gate.rs:397` (graph-only sha); `discover_cfg_coverage.rs:17,107` (marker = named symbol; default rlib must contain none). First embedded corpus under `src/evo/` (grep: 0 `include_str!` today). | Require the corpus to be exposed as a **named** `static`/`pub fn` (not a bare inlined `const`) that is added to `DISCOVER_MARKERS`, so the cfg-coverage gate actually sees it. Add a discover-rlib symbol/size assertion for the corpus. Fix BUILD-35's wording: "default **dependency-graph** sha unchanged + `nm` cfg-coverage on the named corpus/fitness symbols," not "binary byte-unchanged." Confirm `w_novel_ops` is a `#[cfg(discover)]` field on `Weights` (byte-unchanged 5-field default holds — verified pattern). |
| **M5** | **MAJOR** | **No runtime opt-in to enable an aggressive guessing search.** UNDOC-01 adds `seed_undoc_op_genes()` beside `seed_op_genes()` (called unconditionally at `crawl.rs:639`); `realize_invokes` **always** realizes Invoke genes when the `discover` feature is built (the runtime path ignores `allow_active_probe`, which is only consumed by the un-wired `discover_active`). So undocumented path/param brute-forcing would fire on **every** discover-build scan — materially more aggressive than recovering observed ops — with no operator opt-in. | `crawl.rs:639` (unconditional seed); `default_executor.rs:619` (always realizes); `crawl.rs:1119` `allow_active_probe = submit_forms` feeds only `discover_active` (not wired). | Add an explicit **opt-in** requirement (CLI `--discover-undocumented` or reuse the `allow_active_probe` gate, wired into the runtime seed) so undocumented search is off unless the operator asks. Black-box/read-safe posture demands the guessing search be deliberate, not a compile-time default. |
| **M6** | **MAJOR** | **UNDOC-01 mints a candidate class with no oracle, that the oracle research excludes.** UNDOC-01 lists "HTTP-method-widening" as a candidate source, but UNDOC-03 defines witnesses only for undocumented *paths* (differential) and *params* (reflection) — **no verb-existence witness**. Oracle §6.3 explicitly places "undocumented-verb discovery … out of the OpenAPI/GraphQL scope the milestone locked; do not attempt a witness here." Result: minted method-widening candidates burn budget with no confirmable output, or produce a honesty gap. (Also: widening to POST/PUT/DELETE is `PolicyBlocked` by `classify_probe` anyway, so only HEAD/OPTIONS widening is even probeable.) | UNDOC-01 text ("HTTP-method-widening"); UNDOC-03 (no verb witness); oracle §6.3 (out of ceiling); `discover.rs:977` `classify_probe` (safe-method only). | Resolve the contradiction: EITHER drop method-widening from UNDOC-01, OR add a method-enumeration witness to UNDOC-03 (405-vs-handled + `Allow`-header differential — pure, no corpus, per technique §2.3) and lift it into the ceiling table. Do not leave a minted candidate class with no witness. |
| **m1** | MINOR | **UNDOC-04 changes the SHIPPED v15 discover-build path** (`graphql_synthesize` is `#[cfg(discover)]`, so DEFAULT binary is safe — verified — but v15 discover tests exercise it). Regression risk to existing `discover_witness`/`discover_fitness` GraphQL baselines. | `graphql.rs:744` (`#[cfg(discover)]`); send path unchanged (`inject_json_read_metered`). | Add an acceptance clause: v15 GraphQL discover regression tests stay green **or** are intentionally re-baselined; send-monopoly + byte-unchanged-default explicitly reasserted. |
| **m2** | MINOR | **Output distinguishability of guessed ops is under-specified.** No `Guessed`/`Candidate` `DiscoveryProvenance` variant exists (`mod.rs:160-174`: Declared/Spec/Observed/Inferred/Probed). UNDOC-05's "tagged distinctly" is ambiguous about whether the operator can tell "we guessed this" from "the spec declared it" in output. | `protocol/mod.rs:160-174`; pitfalls Area-5 (HIGH: add a guessed-provenance label). | Make UNDOC-05/OUT-21 explicit: GA-minted undocumented ops carry a distinct provenance in JSON/SARIF (a new `DiscoveryProvenance` value does NOT breach OUT-21's "zero new lattice variants" — that governs `CapabilityStatus`/`DiscoveryEvidence`). Reconcile with the `(method,path)` frontier dedup (`discover.rs:1231`) so provenance-distinction does not defeat seed dedup. |
| **m3** | MINOR | **OUT-21 renders the status set but omits an explicit per-family honest CEILING statement.** Oracle §6 has it (REST undoc op → Confirmed via calibrated differential; GraphQL field → Confirmed via type-error differential; suggestions-disabled → Degraded; mutating → PolicyBlocked). | draft OUT-21; oracle §6.1-6.3. | Add the per-family ceiling line to OUT-21 so the coverage table asserts the ceiling, not just the reachable statuses. |
| **m4** | MINOR | **`w_novel_ops` weight risks being a free parameter** (U2). | draft U2; `fitness.rs`. | UNDOC-02 must forbid a hand-set weight without a FIT-03-class ablation deriving it (discovery-ON vs OFF delta attributable). |

---

## Roster completeness

**Does the roster deliver "GA-driven undocumented-op/param/schema-field search over OpenAPI+GraphQL
at an honest ceiling"?** Structurally yes — gene-source (UNDOC-01), fitness (UNDOC-02), oracle
(UNDOC-03/04), feedback+output (UNDOC-05/OUT-21), safety (SEC-20), build/determinism
(BUILD-35/36). The reuse spine is real and file:line-grounded. But the roster is **not** complete
as written:

- **Missing — runtime opt-in enablement (M5).** No requirement makes the guessing search opt-in; as
  drafted it fires on every discover-build scan.
- **Missing — verb-widening witness or scope-out (M6).** UNDOC-01 mints method-widening candidates
  with no UNDOC-03 witness and against oracle §6.3.
- **Under-specified — output distinguishability (m2)** and **per-family ceiling statement (m3).**
- **Split needed — UNDOC-04 (B1)** is two capabilities; **UNDOC-03 (M1)** must own that it BUILDS a
  runtime confirmation stage rather than reusing one.

**Scope creep:** none material. Everything stays within OpenAPI/REST + GraphQL, read-safe, reuse-
not-rebuild. The only scope tension is method-widening (M6), which is a *witness gap*, not creep.

**Locked-invariant violations:** none found. UNDOC-04 is `#[cfg(discover)]`-confined (default binary
safe); all probes ride the existing metered doors on the reserved budget (one chokepoint held);
mutating discovered ops stay `PolicyBlocked` (`classify_probe`, `discover.rs:977`); no new
`CapabilityStatus`/`DiscoveryEvidence` variant demanded. The BUILD-35 *wording* ("binary
byte-unchanged") overstates the gate but does not violate the invariant — the graph sha + cfg
coverage hold; the fold (M4) tightens the proof so it stays non-vacuous for the first corpus.

---

## Open questions sharpened (from the draft's U1-U3)

- **U1 (GraphQL error-string stability):** confirmed real and load-bearing for **UNDOC-04a** only —
  the type-error differential's string set must be locked after the graphql-js/Apollo/async-graphql/
  graphql-ruby source pass. UNDOC-04b (arg reflection) does not depend on U1. This asymmetry is the
  concrete reason to split (B1).
- **U2 (`w_novel_ops` tuning):** → m4. Ablation-derived, not free.
- **U3 (wordlist size/source vs budget/bloat):** intersects M4 (corpus must be a named gated symbol)
  and M3 (candidate cap is the real DoS bound, not wordlist size).
