# Roadmap: EvoCrawl (Rust) — v19.0 evolutionary undocumented-operation discovery

## Overview

**Use the ALREADY-SHIPPED evolutionary GA engine to actively SEARCH for undocumented operations,
parameters, and schema-fields on the recovered OpenAPI/REST + GraphQL surface** — the evolutionary
search v6's deterministic evidence-fusion recovery structurally cannot do, and which v15's runtime
dispatch loop (over KNOWN spec/introspection ops) did not attempt. North-star §8 GA ↔ protocol-recovery
cooperative op-discovery. Co-driver scope LOCK (kickoff 2026-07-23, FORK 0): **"REUSE the existing
evolutionary engine, do not rebuild it"**; family scope **OpenAPI/REST + GraphQL only**.

Both independence gates ran and are folded: a 4-agent intake research pass (reuse-map / technique /
oracle / pitfalls, HIGH/source-verified — `.planning/research/v19-*.md`), an adversarial
**requirements-interrogation (RESHAPE-NEEDED; 1 BLOCKER + 6 MAJOR + 4 MINOR — ✎I)**, and a
**roadmap-red-team (RESHAPE-NEEDED; 1 BLOCKER + 3 MAJOR + 5 MINOR — ✎RT — `.planning/ROADMAP-REDTEAM-v19.md`)
whose 10/10 reuse anchors re-verified with zero drift.** All folded below.

**Verdict: FEASIBLE, reuse is clean, zero new crate, GraphQL ceiling lifts** — with the honesty
corrections both gates forced (all folded):

- **The GraphQL work is TWO capabilities, not one (✎I-B1, ✎RT-verified).** `graphql_synthesize`
  (`graphql.rs:757`) renders binding *keys* as selection-set subfields and *discards values* — **no
  argument machinery**. Field-existence (UNDOC-04a, a type-error differential, buildable now) is separate
  from argument binding+reflection (UNDOC-04b, new arg-rendering contingent on argument discovery).
- **The REST oracle is NEW runtime code, not reuse (✎I-M1, ✎RT-verified).** The runtime path
  (`realize_invokes`, `default_executor.rs:664`) confirms via single-shot `canary_echo`; the K=3
  `reachability_verdict` (`discover.rs:1102`) is unwired and `status!=404` is spec-recovery-only
  (`openapi.rs:347`). UNDOC-03's calibrated differential is new runtime code *plugged into* the loop.
- **"byte-unchanged BINARY" is imprecise (✎I-refuted).** `a7753795…` is the cargo-tree **dependency-graph
  sha** (`banned_dep_gate.rs:397`); no compiled-binary byte-diff gate exists. The invariant is
  *dep-graph-sha unchanged* **+** *nm cfg-coverage (zero discover-only symbols in the default rlib)*.
- **P107 is NOT automatically inert — guessed candidates must be QUARANTINED from the legacy confirm
  path (✎RT-B1, load-bearing).** Routing a guessed param candidate over the existing metered path fires
  the shipped `canary_echo`→`calibrated_ops`→`w_discover` chain (`default_executor.rs:664-669,949`;
  `fitness.rs:113`) — a false confirm + a steering reward on a soft-404/blanket-echo target, the exact
  hazard UNDOC-03 exists to kill. So P107 must isolate guessed candidates from `calibrated_ops` crediting
  + `recovered_ops_detail` promotion + the shipped `w_discover` reward, deferring ALL confirm-crediting to
  the P108/P109 calibrated oracles.

**Why this is tractable — the seams are shipped (HIGH, ✎RT re-verified 10/10, file:line).** The GA core,
the runtime discovery loop (`realize_invoke_metered`→`execute_for_discovery`→metered door,
`discover.rs:484`/`openapi.rs:787`/`graphql.rs:672`), the reserved scan-scoped `DiscoveryBudget`
(`discover.rs:904`, one Arc built at `crawl.rs:1123`), `fold_ops_into_surface` `(method,path)` dedup
(`discover.rs:1249`), `parse_field_suggestions` (`graphql.rs:290`), and the `let-f` rebind-at-END
dead-code-under-default fitness mechanism (`fitness.rs:102-114`) all exist and are reused. `discover ⊇
proto` (Cargo.toml:278) means `inject_json_read_metered` (`#[cfg(proto)]`) compiles under `discover` — no
new gated door. `DiscoveryProvenance` (`mod.rs:158-174`) is wholly `#[cfg(discover)]`-gated ⇒ a new
`Guessed` **value** is default-invisible. v19 adds only: a quarantined candidate/gene-source, a fitness
term, two oracles (REST calibrated differential + GraphQL field-existence), the missing GraphQL
arg-rendering, and the `Guessed` provenance tag.

**Locked invariants (full text in REQUIREMENTS.md):** reuse-not-rebuild the GA; DEFAULT dep-graph-sha
`a7753795…` unchanged + nm cfg-coverage; ZERO new `[dependencies]`; ONE gated send chokepoint on the
reserved `DiscoveryBudget` (spends the reserved `EnumBudget` partition, never the detect budget —
`harness.rs:490`, ✎RT-verified); black-box / read-safe (mutating discovered ops `PolicyBlocked`); honest
two-axis coverage (`Confirmed` only on an executed differential witness; `NotObserved`≠`NotPresent`; zero
new lattice variant); seeded net-free determinism; every family ships a real oracle + a FIRING negative
control. Undocumented guessing is **opt-in** (`--undoc-discovery`, OFF even within a `discover` build).

**Scope note on "schema search" (✎RT-m5):** the goal's "schema search" is satisfied by GraphQL
field/argument discovery (04a/04b) + REST parameter discovery. Undocumented REST *body-schema-field*
discovery overlaps the shipped `authvuln` mass-assignment family and is OUT of v19 scope (REST = op /
param / method).

**Sequencing (✎RT-confirmed correct in principle; edges fixed).** Foundation + honesty spine + quarantine
+ gates first (P107; gates fireable before capability code; U1 source-pass hoisted here — ✎RT-m3). The two
oracles (P108 REST, P109 GraphQL) precede the fitness term (P110) because `confirmed_undoc_ops` *depends
on* an oracle witness (✎I-M2). Each oracle phase carries an IN-PHASE paired positive fixture so its
negative control discriminates (✎RT-M1); P110 carries a minimal in-phase ablation fixture so its weight is
derived/verified in-phase, not on a backward P111 edge (✎RT-M2). Output honesty, determinism, the
comprehensive E2E ablation witness, release & close last (P111). All v19 code rides the existing `discover`
feature (no new feature; discover is off the default build) — the zero-new-default-crate invariant holds
by construction.

---

## Phase details

### Phase 107 — Foundation: opt-in gene-source, quarantine spine & gates

**Goal:** Land the opt-in undocumented-candidate gene-source with its guessed candidates QUARANTINED from
the legacy confirm/reward path, the provenance carrier, the named gated corpus, the extended gates, and
the U1 GraphQL error-string survey — BEFORE any oracle code. Guessed candidates mint but are
behaviourally inert: no `calibrated_ops` credit, no surface promotion, no `w_discover` reward, no findings.

**Requirements:** UNDOC-01, BUILD-35 (spine), SEC-20 (spine).

**Success criteria:**
1. Runtime opt-in `--undoc-discovery` (Scan subcommand, OFF by default even under a `discover` build);
   with it off, a `discover` scan is behaviourally byte-identical to v15/v18 (no undocumented probes).
2. `#[cfg(feature="discover")] seed_undoc_op_genes()` (`src/evo/discover.rs`, beside `seed_op_genes` in
   `crawl.rs::run_esm()`) mints **REST path-mutation / hidden-param + GraphQL query-field / argument**
   candidates as `Action::Invoke` genes. **Method-widening candidates are NOT minted here** — they land in
   P108 co-located with their 405/`Allow` witness (✎RT-m2).
3. **✎RT-B1 QUARANTINE (load-bearing):** guessed candidates are isolated from the shipped confirm/reward
   path — a guessed probe does NOT credit `calibrated_ops` (`default_executor.rs:664-669`), does NOT enter
   `recovered_ops_detail` as recovered surface, and is NOT rewarded by the shipped `w_discover`
   (`fitness.rs:113`). Concretely: guessed candidates carry non-canary bindings and a `Guessed` provenance
   so the legacy `canary_echo` single-shot path cannot false-confirm them; ALL confirm-crediting is
   deferred to the P108/P109 oracles. A test proves a guessed probe against a soft-404-everything fixture
   yields zero `calibrated_ops`/zero surface promotion in P107.
4. **Provenance carrier defined (✎RT-M3):** the `Guessed` tag rides the EXISTING free-form
   `RestOperation.provenance: Vec<String>` evidence bag (`discover.rs:1263`) as a reserved evidence-string
   — NOT a new typed always-compiled field (which would leak into the default rlib, invisible to both the
   graph-sha and nm gates). A `#[cfg(discover)] DiscoveryProvenance::Guessed` value is added for the
   discover-gated path (`mod.rs:158-174`, default-invisible). Output + dedup key on the evidence-string.
5. Corpus + gates: the wordlist ships as a **NAMED `#[cfg(feature="discover")]` static/fn** in
   `DISCOVER_MARKERS` (a bare `const &[&str]` is inlined/unsymbolized ⇒ invisible — `discover_cfg_coverage.rs:34`);
   `tests/discover_cfg_coverage.rs` proves every new v19 symbol absent from the default rlib. DEFAULT
   `cargo tree -e no-dev` sha256 == `a7753795…` + `Cargo.lock` diff EMPTY. `sec_regression` send-monopoly
   (recursive `src/evo/**` + `src/protocol/**`, fires under `test-bypass`) + banned-dep zero-delta
   re-asserted over the new files.
6. **U1 source pass hoisted here (✎RT-m3):** survey `Cannot query field`-class error strings across
   graphql-js / Apollo / async-graphql / graphql-ruby (pure research, recorded as a typed `decision`), so
   P109's 04a `Confirmed` ceiling is validated BEFORE the oracle is designed; an engine suppressing both
   suggestions and distinguishable errors is confirmed to stay honestly `Degraded`.
7. **Probe-volume bound stated concretely (✎RT-m1):** a default candidate-cap `C` per scan; worst-case
   `C × ~8` metered sends/candidate (≤3 calibration controls + candidate + ≤3 param-reflection + 1
   non-param control) ≤ the reserved `DiscoveryBudget` ceiling (= `evo_cfg.egress.max_requests`, the single
   shared Arc `crawl.rs:1123`); `--undoc-probe-budget` sizes `C`/the reserve. NOT a per-root sub-reserve
   (an additive Arc — ✎I-M3).

**Constraints:** dep-graph-sha unchanged; guessed candidates behaviourally inert (quarantined); every gate
fireable before its capability code; opt-in off by default.

### Phase 108 — REST Confirmed-witness oracle (calibrated differential)

**Goal:** Ship the NEW runtime oracle that lets an undocumented REST operation/parameter/method reach
`Confirmed` only on a false-positive-guarded differential witness, and lift the P107 quarantine for
REST — the load-bearing anti-ghost-op discipline.

**Requirements:** UNDOC-03.

**Success criteria:**
1. A NEW runtime calibrated status/body-shape differential (✎I-M1 — not the shipped single-shot
   `canary_echo`, not `status!=404`) wired into the discovery path: fingerprint K≥3 known-absent control
   paths first; an undocumented **operation** earns `Confirmed` only if it exceeds the miss-set variance,
   **stable across K=3**. On confirm, the REST quarantine (P107) lifts: the op credits `calibrated_ops` +
   folds as `Guessed`-tagged surface.
2. An undocumented **parameter** earns `Confirmed` only on a ≥2-of-3 full-token reflection witness PAIRED
   with a random-non-param-key negative control that must NOT reflect. **Method-widening** genes are minted
   HERE (✎RT-m2) and a method earns `Confirmed` only on a 405/`Allow`-header differential.
3. `status!=404` is never a discovery witness; the spec-recovery `confirm_reachable` (`openapi.rs:347`) is
   untouched for spec ops and explicitly NOT reused for discovery.
4. **Discriminating controls, IN-PHASE (✎RT-M1):** a PAIRED positive fixture (a real undocumented op +
   param the oracle DOES `Confirm`) AND the firing negatives (soft-404-everything, WAF/rate-limit-200,
   blanket-echo → all `Unconfirmed`) both land in P108, so the negative control provably discriminates (an
   always-`Unconfirmed` oracle fails the positive).

**Constraints:** read-safe (GET / read-classified); rides the reserved `DiscoveryBudget`; no new door;
deterministic (seeded); dep-graph-unchanged default.

### Phase 109 — GraphQL field-existence oracle (ceiling lift) + argument binding

**Goal:** Lift GraphQL query-field discovery from v15's `Unconfirmed` ceiling to `Confirmed` via a
type-error differential oracle (string-set already validated by P107's U1 pass), and build the missing
argument-rendering for the contingent argument-reflection witness.

**Requirements:** UNDOC-04a, UNDOC-04b.

**Success criteria:**
1. **UNDOC-04a:** a guessed query field is `Confirmed`-present iff it yields NO `Cannot query field X`-class
   error (using the P107-locked string set) while a bogus control field DOES (type-error differential,
   suggestion-INDEPENDENT); `parse_field_suggestions` (`graphql.rs:290`) is the Firm candidate-SOURCE
   (Tentative witness only). GraphQL query-field discovery reaches `Confirmed` for the first time; an engine
   suppressing both suggestions and distinguishable errors stays honestly `Degraded`.
2. **UNDOC-04b (contingent):** the missing argument-rendering is built in `graphql_synthesize` (✎I-B1 — it
   currently discards binding values / has no arg machinery, `graphql.rs:757`) to embed a discriminator as
   an argument VALUE, enabling arg-reflection `Confirmed`; contingent on argument discovery, lands
   `Degraded` if thin — never conflated with field-existence.
3. **Discriminating controls, IN-PHASE (✎RT-M1):** a PAIRED positive fixture (a real undocumented field the
   oracle DOES `Confirm`) AND the firing negatives (known-absent field → `Cannot query field` → `Unconfirmed`;
   suggestions-disabled fixture → 04a still fires → `Degraded`, NOT absent) both land in P109.
4. The shipped v15 GraphQL discover regression is re-asserted (✎I-m1: the `graphql_synthesize` change
   touches the shipped discover path); default build byte/dep-graph-neutral (change is `#[cfg(discover)]`).

**Constraints:** `#[cfg(feature="discover")]`; read-classified query POST via `inject_json_read_metered`
(compiles under `discover ⊇ proto`); mutation/subscription discovery `PolicyBlocked` by construction;
deterministic; dep-graph-unchanged default.

### Phase 110 — Novel-surface fitness + cooperative feedback + provenance output

**Goal:** Close the cooperative loop — reward novel-surface reveal in the GA fitness (so the search
*steers* toward undocumented surface, consuming the P108/P109 oracle witnesses) and fold confirmed
discoveries back into the frontier + detect surface, tagged distinctly.

**Requirements:** UNDOC-02, UNDOC-05.

**Success criteria:**
1. A `#[cfg(feature="discover")] w_novel_ops` dimension on `Weights` (+ `novel_undoc_ops` /
   `confirmed_undoc_ops` on `SequenceOutcome`, serde-default/skip-if-zero) appended at the END of
   `WeightedFitness::score()` via the `let-f` rebind chain (never `let mut f` — ✎I-M2/H2). `confirmed_undoc_ops`
   consumes the P108/P109 oracle witnesses (only confirmed discoveries are rewarded — the B1 quarantine
   ensures guessed-but-unconfirmed candidates never credit the reward).
2. **Ablation derived + verified IN-PHASE (✎RT-M2):** a MINIMAL in-phase ablation fixture (one confirmable
   undocumented op + one confirmable field, discovery ON vs OFF) shows an attributable `w_novel_ops`
   contribution (delta > 0), so the weight is derived and verified in P110 — NOT on a backward edge to
   P111's comprehensive E2E fixture.
3. **UNDOC-05:** Confirmed undocumented ops/params/fields fold back into the crawl frontier + the v2
   detect-engine surface (extending v15 dispatch), tagged with the `Guessed` evidence-string on
   `RestOperation.provenance` (the P107 carrier — ✎RT-M3); `fold_ops_into_surface` dedup keyed so a guessed
   op does not collide with a spec op `(method,path)`. Unconfirmed candidates NEVER enter the frontier as
   confirmed surface or become findings.
4. Seeded-ChaCha determinism preserved end-to-end (fixed seed → byte-identical run); the reserved
   `DiscoveryBudget` bounds total probe volume, detect budget untouched (asserted, `harness.rs:490`).

**Constraints:** shipped fitness contract stable (existing terms unchanged under default); dep-graph
-unchanged default; opt-in gated.

### Phase 111 — Honest output, determinism, comprehensive E2E witness, release & close

**Goal:** Render the honest two-axis coverage, prove the whole loop net-free end-to-end (comprehensive
ON/OFF ablation + firing controls), finalize the safety/build gates, and ship.

**Requirements:** OUT-21, SEC-20 (final), BUILD-35 (final), BUILD-36.

**Success criteria:**
1. **OUT-21:** discovered undocumented surface + its `Confirmed`/`Unconfirmed`(→`NotObserved`)/`Degraded`/
   `PolicyBlocked` status + `Guessed` provenance round-trip across JSON/NDJSON/SARIF 2.1.0 (discovered ops
   are surface facts, never SARIF results); an EXPLICIT per-family ceiling statement — REST op/param via
   calibration (**calibration-GUARDED, not immune to an adversarial selectively-reflecting WAF** — ✎RT-m4);
   GraphQL field via 04a; GraphQL arg via 04b (possibly `Degraded`); method via 405/`Allow`; GraphQL
   mutation/subscription `PolicyBlocked`. Zero new lattice variant.
2. **BUILD-36 comprehensive E2E witness:** `tests/discover_undocumented.rs` — a loopback fixture serving
   spec {A,B} + an undocumented op C + an undocumented GraphQL field, driven through the PRODUCTION adapters
   over the real `*_metered` doors; discovery-ON reaches C + the field `Confirmed`, discovery-OFF does not
   (ablation delta attributable). The full firing negative-control set (soft-404-everything, known-absent
   field, suggestions-disabled, blanket-echo → all `Unconfirmed`/`Degraded`) + a reserved-budget-untouched
   -detect assertion. Fixed-seed byte-identical re-run.
3. **SEC-20 final / BUILD-35 final:** send-monopoly + no-new-egress + scope/SSRF dual-check re-asserted and
   FIRING under `test-bypass`; DEFAULT `cargo tree -e no-dev` sha256 == `a7753795…` + nm cfg-coverage (zero
   discover-only symbols in the default rlib) + banned-dep gate PASS across default + `discover`.
4. musl static-PIE release (default + `discover`) ldd-clean (reproducible-hash leg CI-only, carried
   caveat); clippy 0 new; README + docs/ARCHITECTURE refreshed with undocumented-discovery + the opt-in +
   scope/consent/RoE; independent security review + MILESTONE-AUDIT.

**Constraints:** honest labels only (no `NotPresent` for a not-observed op); dep-graph-unchanged default;
every family ships a firing control; opt-in off by default.

---

*Roadmap v19.0 — 5 phases (107–111), 10 requirements, 100% mapped (traceability in REQUIREMENTS.md).
Intake research + requirements-interrogation (RESHAPE-NEEDED; ✎I) + roadmap-red-team (RESHAPE-NEEDED,
10/10 anchors verified; ✎RT) all folded — B1 quarantine, M1 in-phase positives, M2 in-phase ablation, M3
evidence-string carrier, m1-m5 tightening. Ready to lock.*
