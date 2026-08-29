---
author: architect
responsible: architect
phase: 109
status: ready_for_planning
parent_artifacts: [.planning/ROADMAP.md, .planning/REQUIREMENTS.md, .planning/STATE.md, .planning/phases/107/CONTEXT.md, .planning/phases/107/SUMMARY.md, .planning/phases/108/CONTEXT.md, .planning/phases/108/SUMMARY.md, .planning/research/v19-oracle.md, .planning/research/v19-technique.md, .planning/research/v19-pitfalls.md]
requirements: [UNDOC-04a, UNDOC-04b]
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
---

# Phase 109 — Context (GraphQL field-existence oracle (ceiling lift) + argument binding)

## Phase boundary

The GraphQL leg of the Confirmed-witness discipline. It ships TWO DISTINCT capabilities (✎I-B1 — never
conflated):

- **UNDOC-04a (field-existence, the real ceiling lift):** a guessed GraphQL query field reaches
  `Confirmed` for the FIRST time via a **type-error differential** — suggestion-INDEPENDENT, using the
  P107-locked D107-U1 error-string set. Lifts v15's `Unconfirmed` ceiling.
- **UNDOC-04b (argument binding + reflection, contingent):** build the MISSING argument-rendering in
  `graphql_synthesize` (which today renders binding KEYS as selection-set subfields and DISCARDS values —
  `graphql.rs:757`) to embed a discriminator as an argument VALUE, enabling arg-reflection `Confirmed`.
  CONTINGENT on argument discovery; lands `Degraded` if thin. NEVER conflated with 04a.

Builds ON the P107 spine (opt-in gene-source, `Guessed` provenance carrier, reserved `DiscoveryBudget`,
the `gene_is_guessed` quarantine guard) and MIRRORS the P108 oracle+control discipline (paired positive +
firing negatives IN-PHASE). For GraphQL the P107 quarantine is LIFTED on a Confirmed field — the exact
confirm-crediting P108 deferred for GraphQL (`undoc_oracle_confirm` returns `None` for graphql today).

**OUT of this phase (non-goals):** the `w_novel_ops` fitness term + cooperative feedback (P110 — a
Confirmed guessed field credits `calibrated_ops` + folds as `Guessed` surface, but is NOT rewarded via
fitness here); output honesty / comprehensive E2E / release (P111); the REST oracle (done P108). Mutation
/subscription discovery stays `PolicyBlocked` BY CONSTRUCTION (only `query` genes are minted; the oracle
returns `None` for any non-`query` op-id; the GraphQL adapter `mutate` capability is `PolicyBlocked`).

## The Hoare {P}{S}{Q} contract

- **{P} Precondition.** P107+P108 spine on disk: guessed genes carry `GUESSED_BINDING_KEY` + NON-canary
  bindings + `DiscoveryProvenance::Guessed`/`GUESSED_EVIDENCE_TAG`; the executor's `realize_invokes`
  routes a guessed gene to `undoc_oracle_confirm` (openapi) which returns `None` for `adapter_id ==
  "graphql"` (GraphQL genes STILL quarantined). `graphql_synthesize` (`graphql.rs:745`) renders
  `final_bindings` KEYS as selection subfields and DISCARDS values (`selection: map(|(k,_)| k)`, `:757`);
  no argument machinery. `parse_field_suggestions` (`graphql.rs:290`) parses `Did you mean` suggestions
  (a Firm candidate SOURCE). D107-U1 locks the suggestion-INDEPENDENT matcher `(?i)(cannot query field|
  unknown field|doesn'?t exist on type)`. `inject_json_read_metered` (`harness.rs:603`, `#[cfg(proto)]`,
  compiles under `discover ⊇ proto-graphql`) is the read-classified POST door the GraphQL adapter's
  `execute_for_discovery` (`graphql.rs:654`) rides on the reserved `DiscoveryBudget`. dep-graph sha
  `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34`; both builds + all P107/P108 gates
  GREEN.
- **{S} Statement (the change).** All `#[cfg(feature="discover")]`: (1) 04b arg-rendering in
  `graphql_synthesize` — a binding whose KEY carries the reserved `GRAPHQL_ARG_PREFIX` renders as a field
  ARGUMENT with its VALUE (`field(name: "value")`), non-prefixed bindings stay selection subfields (v15
  byte-identical); (2) the D107-U1 matcher `field_not_found_error()` (NAMED gated fn + LazyLock regex);
  (3) the pure 04a verdict `graphql_field_verdict(guessed, control) -> {Confirmed|Unconfirmed|Degraded}`
  (a LOCAL verdict enum — NOT a `CapabilityStatus`/`DiscoveryEvidence` lattice variant); (4) the async
  orchestrator `undoc_graphql_oracle_confirm(gene, adapter, harness, budget)` — sends a guessed-field
  query + a high-entropy bogus-control query through the GraphQL adapter's read-classified metered door,
  applies the 04a verdict, and on `Confirmed` runs the 04b arg-reflection enrichment (a discriminator
  token embedded as an arg VALUE via the new `graphql_synthesize` machinery, ≥2-of-3 full-token reflection
  via `reachability_verdict`); (5) `seed_undoc_op_genes` GraphQL leg minted per KNOWN graphql endpoint
  (carries the endpoint in a reserved stripped `GUESSED_ENDPOINT_KEY` binding + a guessed `GRAPHQL_ARG_
  PREFIX` arg binding for 04b); (6) route guessed `graphql` genes to the new oracle in `realize_invokes`;
  (7) register the new NAMED symbols in `DISCOVER_MARKERS`; (8) IN-PHASE controls (`tests/discover_undoc_
  graphql.rs`).
- **{Q} Postcondition.** A guessed query field reaches `Confirmed` IFF it yields NO field-not-found error
  while a bogus control field DOES (suggestion-INDEPENDENT differential); it lifts the P107 quarantine
  (credit `calibrated_ops` + fold a `Guessed`-tagged op). A known-absent field → field-not-found error →
  `Unconfirmed` → zero credit. An engine masking BOTH suggestions AND the distinguishable error (control
  yields no field-not-found error) → `Degraded`, NOT absent, NOT a false `Confirmed`. 04b: `graphql_
  synthesize` now RENDERS argument values; arg-reflection reaches `Confirmed` on a reflecting-arg fixture,
  else `Degraded` (thin) — never conflated with 04a. An always-`Unconfirmed` mutant FAILS the positive
  (discrimination proven). The shipped v15 GraphQL discover regression (`discover_witness`) is UNREGRESSED.
  dep-graph sha unchanged; `Cargo.lock` clean; every new symbol ABSENT from the default rlib; `sec_
  regression`/`banned_dep`/`quarantine`/`oracle`/clippy GREEN.

## Invariants this phase MUST preserve

1. **DEFAULT dep-graph sha `a7753795…` unchanged + nm cfg-coverage** — every new symbol
   `#[cfg(feature="discover")]`; new witnesses are NAMED fns/impl-bearing types registered in
   `DISCOVER_MARKERS`. ZERO new `[dependencies]`; NO new cargo feature (rides `discover`). The regex is
   `regex::Regex` (already in-graph); no `strsim`/levenshtein (D107-U1: we regex-EXTRACT, the server
   computes distance).
2. **ONE gated send chokepoint on the reserved `DiscoveryBudget`** — every GraphQL oracle probe rides the
   GraphQL adapter's `execute_for_discovery` → `inject_json_read_metered` (read-classified POST, gate 4 =
   reserved partition); the shared detect budget is UNTOUCHED (asserted). NO new door / NO new send-class.
   The oracle is homed in `src/evo/discover.rs` (which already carries `_discover_bypass_direct_send`) — no
   new source file ⇒ no new firing control required; the recursive `src/evo/**` + `src/protocol/**` send-
   monopoly scan stays fireable + GREEN.
3. **TWO capabilities, NEVER conflated (✎I-B1 — the load-bearing honesty split).** 04a (field-existence)
   is a type-error differential; 04b (arg-reflection) is a reflection witness contingent on argument
   discovery. The op's `Confirmed` status is 04a's; the 04b arg witness only ADDS an `undoc-graphql-arg`
   evidence tag when it fires. 04b Degraded when thin is the CORRECT honest outcome, never a gap.
4. **Suggestion-INDEPENDENT confirm ceiling (D107-U1).** `field_not_found_error` matches the error TEXT,
   never a `Did you mean` suggestion. `parse_field_suggestions` is a Firm candidate SOURCE (a Tentative
   witness) — NEVER the Confirmer. An engine masking BOTH suggestions AND the distinguishable error stays
   honestly `Degraded` (the present-vs-absent differential collapses).
5. **Read-safe / black-box.** Every GraphQL oracle probe is a read (`query` overloaded onto POST, gate 2
   read-classified); mutation/subscription discovery `PolicyBlocked` BY CONSTRUCTION (never minted, oracle
   returns `None` for non-`query`). Scope/SSRF dual-check unchanged.
6. **Quarantine EXTENDED for GraphQL, not deleted (P107/P108 override_signal).** The `gene_is_guessed`
   guard now routes a `graphql` guessed gene to `undoc_graphql_oracle_confirm`; `Confirmed` ⇒ credit; else
   ⇒ the exact P107 zero-credit `continue`. An UNCONFIRMED/DEGRADED guessed field contributes ZERO.
7. **Zero new honesty-lattice variant.** Confirm reuses `DiscoveryEvidence::Confirmed` +
   `DiscoveryProvenance::Guessed` (shipped P107). `GraphQlFieldVerdict` is a LOCAL verdict enum (like the
   shipped `ReachabilityVerdict`/`ProbeClass`), NOT a serialized lattice variant.
8. **v15 GraphQL discover UNREGRESSED (✎I-m1).** The `graphql_synthesize` change is ADDITIVE (arg-prefix
   opt-in): non-`arg:`-prefixed bindings render byte-identically to v15. `discover_witness` GREEN.

## Design fork check

**NO unresolved design fork.** FORK 0 (reuse-not-rebuild) is locked; ✎I-B1 (the 04a/04b split), D107-U1
(the locked error-string set + honesty ceiling), ✎RT-M1 (in-phase positives), ✎I-m1 (v15 regression) are
all resolved in the roadmap/requirements/P107. Three implementation notes resolved WITHOUT a fork below.

- **Note (resolved): the GraphQL endpoint is carried in a reserved stripped gene binding
  (`GUESSED_ENDPOINT_KEY`), sourced from a KNOWN graphql op.** The openapi guessed op-id embeds the full
  URL (`op:openapi:GET <url>`); the GraphQL op-id is only `query <field>` (no endpoint — `graphql_
  synthesize` reads `operation.endpoint`). To POST the oracle's queries the endpoint must be known, so
  `seed_undoc_op_genes` mints GraphQL candidates PER KNOWN graphql endpoint (like P108 minted
  method-widening per known openapi endpoint), carrying the endpoint in a `GUESSED_ENDPOINT_KEY` binding
  STRIPPED before any synthesize/send (mirrors `GUESSED_BINDING_KEY`/`GUESSED_METHOD_KEY`). No graphql
  surface ⇒ no graphql guessing (honest: you cannot guess fields on an endpoint you have not seen).
  Recorded as D109-ENDPOINT.
- **Note (resolved): the 04b arg-rendering is ADDITIVE via a reserved `GRAPHQL_ARG_PREFIX` binding-key
  convention.** `graphql_synthesize` splits `final_bindings` into arg-bindings (key = `arg:<name>` ⇒
  rendered `<name>: "<value>"`) and selection subfields (all other keys ⇒ v15 byte-identical). This makes
  the value NO LONGER discarded for arg-bindings while keeping the shipped schema-derived subfield path
  byte-for-byte (schema fields never carry the prefix). Recorded as D109-ARGRENDER.
- **Note (resolved): the oracle rides the GraphQL adapter's `execute_for_discovery` (read-classified
  metered door), NOT a raw harness call.** Unlike the REST oracle (self-constructed GET URLs via
  `replay_as_metered`), a GraphQL query is a POST body the adapter already knows how to send; reusing
  `execute_for_discovery` exercises the SAME sanctioned door + the new `graphql_synthesize` arg machinery
  for 04b. Reserved partition, read-classified, gates 1-5. No new door/send-class. Recorded as D109-DOOR.

## Records

~~~yaml
decision:
  record_author: architect
  accountable_owner: architect
  id: D109-04A
  subject_ref: UNDOC-04a (field-existence type-error differential; D107-U1)
  statement: >
    The GraphQL field-existence oracle Confirms a guessed query field IFF a differential fires:
    the guessed field's `query { <field> }` yields NO field-not-found error WHILE a high-entropy bogus
    control field's `query { <bogus> }` DOES. The matcher is the P107-locked D107-U1 suggestion-
    INDEPENDENT regex `(?i)(cannot query field|unknown field|doesn'?t exist on type)` applied to the raw
    response body / `errors[].message`. Pure verdict `graphql_field_verdict(guessed: Option<&str>,
    control: Option<&str>)`:
      - guessed send failed / no body            => Unconfirmed (no positive evidence).
      - guessed body matches the error           => Unconfirmed (the field is ABSENT).
      - else + control body matches the error     => Confirmed (differential fires: guessed present,
        bogus absent) — GraphQL query-field reaches Confirmed for the FIRST time.
      - else (control body does NOT match)        => Degraded (the engine masks BOTH suggestions AND the
        distinguishable error ⇒ the present-vs-absent differential collapses ⇒ honest Degraded, NOT
        absent, NOT a false Confirmed).
    On Confirmed the executor LIFTS the P107 quarantine for that candidate: credit `calibrated_ops` + push
    a RecoveredOperation{adapter:"graphql", id:"query <field>", method:"query", endpoint,
    provenance:Guessed, evidence:[GUESSED_EVIDENCE_TAG, "undoc-graphql-field", ..], evidence_status:
    Confirmed} into recovered_ops_detail. Unconfirmed/Degraded ⇒ the exact P107 zero-credit path.
    `parse_field_suggestions` is a Firm candidate SOURCE (a Tentative witness), NEVER the Confirmer.
  rationale: >
    The type-error differential is the Clairvoyance/InQL field-inference discipline mapped onto the
    shipped lattice (v19-oracle §3, v19-technique GraphQL). Suggestion-independence is load-bearing: every
    engine can disable `Did you mean`, but a validation ERROR still names the missing field across
    graphql-js / Apollo / async-graphql / graphql-ruby (D107-U1 source pass). The Degraded rung is the
    honest ceiling — an engine masking both is not confirmable, and must NOT be reported absent. All
    verdict logic is pure + net-free unit-testable; the orchestrator's only I/O is read-classified query
    POSTs on the reserved partition.
  author: architect
  status: accepted

decision:
  record_author: architect
  accountable_owner: architect
  id: D109-04B
  subject_ref: UNDOC-04b (argument binding + reflection; ✎I-B1 contingent)
  statement: >
    `graphql_synthesize` gains ADDITIVE argument-rendering (D109-ARGRENDER): a binding whose key carries
    the reserved `GRAPHQL_ARG_PREFIX` ("arg:") renders as a field argument with its VALUE
    (`field(name: "value")`, JSON-escaped literal), no longer discarded; non-prefixed bindings stay
    selection subfields (v15 byte-identical). The 04b arg-reflection witness, run ONLY after 04a
    Confirmed: embed a run-scoped high-entropy discriminator token as the arg VALUE via the new machinery,
    send K=3 times, and Confirm the ARG (add an `undoc-graphql-arg` evidence tag) iff `reachability_
    verdict(token, echoes) == Confirmed` (≥2-of-3 full-token reflection). Arg discovery is THIN (a guessed
    arg name), so 04b lands Degraded (no tag) on a non-reflecting engine — the CORRECT honest outcome,
    DISTINCT from and never conflated with 04a's field-existence Confirmed.
  rationale: >
    ✎I-B1: the binding fix is unbuilt, not a one-liner; embedding a discriminator as an argument value is
    new code contingent on argument discovery, a different capability + witness from field-existence.
    Reflection of a full high-entropy token is a positive existence+binding witness; its absence is
    honestly Degraded (thin), never a false negative on field-existence. The arg machinery is exercised
    through `graphql_synthesize` (the requirement), keeping a single synthesis seam.
  author: architect
  status: accepted

decision:
  record_author: architect
  accountable_owner: architect
  id: D109-ENDPOINT
  subject_ref: UNDOC-04a/04b (gene-source endpoint carrier)
  statement: >
    `seed_undoc_op_genes` mints GraphQL query-field candidates PER KNOWN graphql endpoint (iterating
    `known_ops` filtered to `adapter=="graphql"` with a non-empty endpoint), carrying the endpoint in a
    reserved `GUESSED_ENDPOINT_KEY` ("__esm_undoc_endpoint") binding STRIPPED before any synthesize/send
    (added to the `realize_invoke`/`realize_invoke_metered` strip filters alongside GUESSED_BINDING_KEY /
    GUESSED_METHOD_KEY) plus one guessed `GRAPHQL_ARG_PREFIX` arg binding for the 04b witness. No graphql
    surface ⇒ no graphql candidates (you cannot guess fields on an unseen endpoint). This REPLACES the
    P107 endpoint-less unconditional GraphQL leg (which was never sent — GraphQL genes were quarantined).
  rationale: >
    The GraphQL op-id (`query <field>`) has no URL, unlike the openapi op-id; the oracle needs the
    endpoint to POST. Mirrors P108's "method-widening minted per known openapi endpoint, co-located with
    its witness". Keeps the P107 quarantine test green (it passes only an openapi known op ⇒ zero graphql
    genes minted ⇒ all minted genes still guessed).
  author: architect
  status: accepted
~~~

## Canonical refs

- `.planning/ROADMAP.md` (Phase 109) — success criteria 1-4 + the ✎I-B1 two-capabilities split, ✎I-m1,
  ✎RT-M1 in Overview.
- `.planning/REQUIREMENTS.md` — UNDOC-04a (:79), UNDOC-04b (:88) + locked invariants + Out-of-Scope.
- `.planning/phases/107/{CONTEXT,SUMMARY}.md` — D107-U1 (the locked error-string set + honesty ceiling),
  the quarantine spine, the GraphQL candidate gene-source.
- `.planning/phases/108/{CONTEXT,SUMMARY}.md` — the oracle+control discipline to mirror (paired positive
  + firing negatives + discrimination IN-PHASE).
- `.planning/research/v19-oracle.md` §3 (GraphQL field-inference), `v19-technique.md` (Clairvoyance/InQL),
  `v19-pitfalls.md` (suggestion-masking / 200+null).

## Code context (real symbols, file:line confirmed)

- **04b synth seam:** `graphql_synthesize` (`src/protocol/graphql.rs:745`); the value-discarding line is
  `selection = final_bindings.iter().map(|(k,_)| k.as_str())` (:757). `execute_for_discovery`
  (`graphql.rs:654`) rides `inject_json_read_metered` (`harness.rs:603`).
- **Candidate SOURCE (not Confirmer):** `parse_field_suggestions` (`graphql.rs:290`).
- **Oracle seam:** new `undoc_graphql_oracle_confirm` beside `undoc_oracle_confirm` (`discover.rs:1600`);
  reuse `undoc_control_segment` (:1537, high-entropy field/token minter), `undoc_reflection_token` (:1549),
  `reachability_verdict`/`K_TRIALS`/`CONFIRM_THRESHOLD` (:1022/895/899).
- **Executor route:** `realize_invokes` (`default_executor.rs:619`); the guessed branch (:637-658) routes
  `graphql` to the new oracle. `undoc_confirmed_op` (:1683) pattern for the folded op.
- **Gene-source:** `seed_undoc_op_genes` GraphQL leg (`discover.rs:1370-1383`) — mint per known graphql
  endpoint. Strip filters `discover.rs:455/503`.
- **Lattice:** `DiscoveryEvidence::Confirmed`/`DiscoveryProvenance::Guessed` (`protocol/mod.rs:196/178`).
- **Gates:** `tests/discover_cfg_coverage.rs` (`DISCOVER_MARKERS`), `tests/sec_regression.rs`,
  `tests/banned_dep_gate.rs`, `tests/discover_witness.rs` (v15 no-regress), `tests/discover_undoc_
  quarantine.rs` + `tests/discover_undoc_oracle.rs` (P107/P108 green), `tests/common/mod.rs` (FixtureServer).

## Disciplines (lenses)

~~~yaml
disciplines:
  - section: "inline"
    name: "never-conflate-04a-04b"
    scope: ["src/evo/discover.rs::undoc_graphql_oracle_confirm", "src/protocol/graphql.rs::graphql_synthesize"]
    guidance: >
      Keep field-existence (04a, a type-error differential) and argument-reflection (04b, a reflection
      witness) as SEPARATE verdicts with SEPARATE evidence. The op's Confirmed status is 04a's; 04b only
      adds an `undoc-graphql-arg` tag when its reflection fires. 04b Degraded when arg discovery is thin is
      the honest outcome — never fold it into the field-existence claim, never report a masked engine as
      absent.
    rationale: >
      ✎I-B1: the interrogation BLOCKER — the GraphQL "binding fix" is two capabilities. Conflating them
      would overclaim (a thin arg guess masquerading as a field confirm) or underclaim (a masked engine
      reported absent). D107-U1 fixes the honest ceiling: suggestion-INDEPENDENT confirm; masked-both ⇒
      Degraded.
    override_signals:
      - "P110 rewards a CONFIRMED field via w_novel_ops; P111 renders the per-family ceiling (04a field / 04b arg possibly Degraded / mutation PolicyBlocked). This phase only CONFIRMS + folds, it does not reward or render."
  - section: "inline"
    name: "additive-arg-rendering"
    scope: ["src/protocol/graphql.rs::graphql_synthesize"]
    guidance: >
      Render arguments ONLY for bindings carrying the reserved GRAPHQL_ARG_PREFIX; leave every other
      binding as a selection subfield exactly as v15 did. Prove `discover_witness` unregressed.
    rationale: >
      ✎I-m1: the graphql_synthesize change touches the shipped discover path. An additive prefix keeps the
      schema-derived subfield path byte-identical while un-discarding values for the new arg path.
~~~
