# v19.0 Research — External Technique & Prior Art: Discovering UNDOCUMENTED API Operations, Parameters & Schema Fields

**Scope:** how black-box / evolutionary / fuzzing approaches DISCOVER undocumented REST endpoints/params and GraphQL fields — the *reveal* step, the *discovery signal* (fitness/reward) that marks "a new op/param/field was revealed", and how to steer a GA toward it under EvoCrawl's strict black-box + zero-new-crate + honest-coverage constraints.

**Confidence legend:** HIGH = source-verified against real tool code or authoritative docs (file:line / URL). MEDIUM = grep/abstract/inferred. LOW = guess.

**Bottom line up front (verdict):** The v15 GraphQL `Unconfirmed` ceiling is liftable. EvoCrawl *already ships* a one-shot `Did you mean` parser (`src/protocol/graphql.rs:208-320`) but records suggestions as `operation_reachable: false` → `Unconfirmed`. The lift is (1) **iterate** the suggestion loop as a GA population (Clairvoyance's core loop) and (2) attach an **executed differential-existence oracle** (`Cannot query field` present-vs-absent) so a discovered field earns `Confirmed`. Both are pure algorithm over existing deps — **zero new crates**.

---

## 1. Prior-Art Table

| Tool | Technique | Discovery signal (the "reveal") | Black-box? | Zero-crate-implementable? | Source |
|---|---|---|---|---|---|
| **Arjun** | Param-name brute-force in batched buckets + anomaly diff + confirm | 9-factor response differential vs. baseline: status code, body, plaintext(HTML-stripped), line count, differing lines, headers, redirect, param-name reflected in body, param-value reflected in body | YES | YES — pure diff logic + vendored name wordlist (`const &[&str]`/`include_str!`) | HIGH: deepwiki.com/s0md3v/Arjun/3-parameter-discovery-process; github.com/s0md3v/Arjun |
| **Param Miner** (PortSwigger) | Hidden/unlinked param guessing; "guess up to 65,536 names per request" via **binary search** to isolate which stuffed name changed the response | Backslash-Powered-Scanner diffing (subtle response deltas) → bisect batch on a positive delta; also reflection + cacheability | YES | YES — binary-search-over-batch + response diff are pure algorithm | HIGH: portswigger.net/bappstore/17d2949a985c4b7ca092728dba871943; github.com/PortSwigger/param-miner |
| **x8 / ffuf param mode** | Param/word fuzz with response-size/word/status filtering | size/word-count/status differential vs. baseline (auto-calibration) | YES | YES — same diff family | MEDIUM: payloadplayground.com/cheatsheets/parameter-discovery |
| **EvoMaster (black-box)** | GA over OpenAPI/GraphQL-schema-shaped requests; in black-box it degrades to **random search** (no coverage fitness) | Fault oracles that work black-box: **HTTP 500**, **response↔schema mismatch** (undeclared fields / type violations), **access-policy violation** | YES (black-box mode) | Partially — GA + these oracles are pure; branch-distance/coverage fitness is white-box-only (unavailable to us) | HIGH: github.com/WebFuzzing/EvoMaster README; Springer 10.1007/s10515-024-00478-1; RG 386251994 ("we use a random search to generate GraphQL data") |
| **RESTler** (Microsoft) | Stateful sequence fuzzing from a Swagger spec; **infers producer→consumer dependencies**; dynamic feedback prunes invalid requests | Response-code feedback (which sequences are valid/reachable); dependency graph over declared ops | YES (spec-driven, no source) | YES — dependency inference + feedback pruning are pure (but operates over KNOWN spec ops; not itself an *undocumented*-op finder) | HIGH: Atlidakis/Godefroid/Polishchuk, ICSE 2019, patricegodefroid.github.io/public_psfiles/icse2019.pdf |
| **Clairvoyance** | GraphQL schema reconstruction with introspection DISABLED; batched candidate fields in a `FUZZ` selection set; harvest `Did you mean` + confirm by absence-of-error; recurse into nested types; probe args via `field(guess:7)` | (a) candidate produces **no** `Cannot query field 'X'` ⇒ field exists; (b) server `Did you mean 'Y'?` ⇒ Y exists; (c) `must have a selection of subfields` ⇒ object type; `has no subfields` ⇒ scalar; `argument of type T is required` ⇒ arg + type | YES | YES — pure regex + set logic + vendored name wordlist; **directly reuses EvoCrawl's existing `regex`/`serde_json`** | HIGH: github.com/nikitastupin/clairvoyance oracle.py, graphql.py; OWASP WSTG-APIT-99 |
| **graphql-cop / graphw00f** | Audit whether field suggestions are enabled; fingerprint the GraphQL engine (Apollo/graphql-js/…) | presence of `Did you mean` in error body (cop); engine-specific error/behavior signatures (graphw00f) | YES | YES — string/behavior signatures, pure | MEDIUM: escape.tech/blog/pentest101; secra.es GraphQL pentesting; OWASP WSTG-APIT-99 |
| **Content/dir discovery** (feroxbuster/gobuster/ffuf) | Path/route brute-force beyond the spec | status/size differential (`404` baseline vs. `200`/`401`/`403`/`405`) with wildcard-calibration | YES | YES — but needs a path wordlist corpus | MEDIUM: standard OWASP methodology |
| **HTTP method enumeration** | Send `OPTIONS`/`PUT`/`DELETE`/`PATCH`/`HEAD` to a known path | differential: `405 Method Not Allowed` vs. a handled 2xx/4xx; `Allow` header | YES | YES — pure (fixed method set, no corpus) | MEDIUM: standard OWASP methodology |

---

## 2. REST Undocumented Endpoint / Param Discovery

### 2.1 Parameter mining — the core reusable pattern
All black-box param miners share one skeleton (HIGH — Arjun deepwiki + param-miner):
1. **Baseline / stability probe:** send the request 1–2× with no injected params, capture a response fingerprint. Arjun sends two identical requests and requires stable responses before testing (deepwiki §"Target Preparation and Stability Testing").
2. **Batch (bucket) candidates:** stuff many candidate param names (each with a random value) into ONE request. Arjun batches; Param Miner packs *up to 65,536* names per request.
3. **Anomaly diff vs. baseline:** if the batched response differs, at least one name is "live".
4. **Isolate:** narrow to the responsible name(s). Param Miner uses **binary search** (bisect the batch, re-send each half, recurse on the half that still shows the delta). Arjun uses a `narrower` that splits batches then confirms each candidate individually.
5. **Confirm individually:** re-send the single candidate to attribute the specific anomaly and kill batch-interaction false positives.

### 2.2 The discovery signal ("a new param was revealed") — Arjun's 9 factors (HIGH, `arjun/core/anomaly.py`)
A candidate param is "accepted"/revealed when the response deviates from baseline on ANY of:
`same_code` (status), `same_body`, `same_plaintext` (HTML-stripped), `lines_num`, `lines_diff`, `same_headers`, `same_redirect`, `param_missing` (the **param name reflected** in body), `value_missing` (the **param value reflected** in body).
The two reflection factors are the strongest positive witnesses: the app echoing the name/value proves it *consumed* the param. Status/length/line/redirect deltas are behavioral witnesses ("wrong param → different behavior").

### 2.3 Route / method enumeration
- **Path discovery** = wordlist brute vs. a calibrated `404`/wildcard baseline; a non-404 (esp. `200`/`401`/`403`) is the reveal. Needs a path corpus.
- **Method enumeration** = fixed method set on a KNOWN path; `405` vs. handled response + `Allow` header is the reveal. No corpus (fixed method list). This is the cheapest undocumented-op discovery and needs zero wordlist.

### 2.4 RESTler's contribution (HIGH, ICSE 2019)
RESTler is spec-*driven* (it fuzzes declared ops) so it is not itself an undocumented-op finder, but two ideas port:
- **Producer→consumer dependency inference:** a value returned by op A (e.g. an `id`) is fed as input to op B. EvoCrawl already has this as `OpReveal`/`ObservedOpRevealMap`/`correlate_observations` (`src/evo/discover.rs:46-244, 737`). Relevant because reaching a *newly discovered* op often requires a valid id produced by a known op.
- **Dynamic feedback pruning:** learn from response codes which requests are invalid and stop wasting budget on them — a fitness-shaping signal for the GA.

---

## 3. GraphQL Undocumented-Field Discovery — the field-suggestion attack (THE v15 CEILING LIFT)

### 3.1 The leakage (HIGH — OWASP WSTG-APIT-99; graphql-js/Apollo behavior)
Most GraphQL engines (graphql-js, Apollo Server) return **`Did you mean …?`** suggestions on an invalid field, **even when introspection is disabled**. This independently leaks schema names. OWASP's canonical example:
```
query { userss { id } }
→ {"errors":[{"message":"Cannot query field \"userss\" on type \"Query\". Did you mean \"users\"?"}]}
```
Suggestions are computed by the server via lexical distance to the (real) schema names, so a *near-miss* guess reveals the real name. OWASP: "Disabling introspection alone is not sufficient. Disable field suggestions in production as well."

### 3.2 Clairvoyance's algorithm — how a suggestion becomes a CONFIRMABLE witness (HIGH — oracle.py, graphql.py)
Clairvoyance is the canonical automation. Two orthogonal existence signals, both **executed differentials**:

**(A) Absence-of-error = field exists.** `probe_valid_fields` puts a *bucket* of candidate names into the `FUZZ` selection set (`document.replace("FUZZ", " ".join(bucket))`), sends ONE query, then:
- starts `valid_fields = set(bucket)` (assume all valid),
- for every `Cannot query field 'X'` error, **discards X** (that name is bogus),
- what survives is confirmed-present (the server accepted it — no "cannot query" error).
This is a true differential: a *known-bogus control* name always produces `Cannot query field`; a *real* name does not. (oracle.py `probe_valid_fields`, legacy `Cannot query field` discard.)

**(B) Suggestion harvesting = extra names for free.** Parse `Did you mean` for SINGLE / DOUBLE / MULTI suggestions and add them to the valid set — these are names you may not even have guessed (oracle.py `_FIELD_REGEXES`, `get_valid_fields`).

**Type & argument recovery (schema reconstruction, not just names):**
- `Field 'f' of type 'T' must have a selection of subfields` ⇒ `f` is valid AND `T` is an OBJECT type (recurse into it). (`VALID_FIELD` / `_TYPEREF_REGEXES['FIELD']`)
- `must not have a selection since type 'T' has no subfields` ⇒ `T` is a SCALAR/ENUM (leaf).
- `field(guess: 7)` → `Unknown argument 'guess'` (discard) or `Did you mean 'realArg'?` ⇒ arg discovery; `argument of type 'T' is required but not provided` ⇒ arg type. (`probe_valid_args`, `_ARG_REGEXES`)
- Nested traversal: Clairvoyance builds a query document down a `path_from_root` and re-fuzzes at each object type, so it reconstructs the WHOLE schema graph, not just root fields (graphql.py `get_path_from_root`, `convert_path_to_document`).

**Efficiency:** bucket size batches many candidates per request (like Arjun/Param-Miner). Wordlist = GraphQL-name regex `[_A-Za-z][_0-9A-Za-z]*` harvested from traffic / general English / Escape's graphql-wordlist (Clairvoyance README).

### 3.3 What v15 already has vs. what v19 must add (HIGH — `src/protocol/graphql.rs`)
EvoCrawl ALREADY ships a *minimal, one-shot* version of signal (B):
- `probe_fallback` (graphql.rs:217) sends `{ __typename }` then `{ __typename <wrong-field> }`, and
- `parse_field_suggestions` (graphql.rs:290) extracts `Did you mean "X"` via `SUGGEST_NAME_RE` (graphql.rs:515),
- but records each as `recovery:"validation-error"`, `schema_existence:true`, **`operation_reachable:false`** (graphql.rs:210-211, 406-408) — i.e. **`Unconfirmed`**. It explicitly "NEVER loops/retries/aliases/batches" (graphql.rs:214).

**That single design choice IS the v15 ceiling.** The lift, in exact terms:
1. **Iterate (the GA population):** turn the fixed one-shot probe set into an evolving candidate population — feed each discovered/suggested name back as a new gene next generation; recurse into object types (via the "must have a selection of subfields" typeref signal); harvest args. This is precisely Clairvoyance's loop expressed as GA generations, run on the reserved `DiscoveryBudget` (`src/evo/discover.rs:904-950`).
2. **Confirm (new oracle):** add signal (A) — a candidate is `Confirmed`-present iff a query including it produces **no** `Cannot query field 'X'` while an injected **bogus control field DOES** (executed same-response differential). This is a genuine executed witness (satisfies honest-coverage), and it is a NEW oracle distinct from the existing token-echo reachability oracle (`reachability_verdict`, `src/evo/discover.rs:1012`) — that oracle confirms *reachability of a known op* via ≥2-of-3 discriminator-token echoes; the field-existence oracle confirms *existence of an undocumented field* via error-set differential. Both can co-exist; a field can be `Confirmed`-exists yet still `Unconfirmed`-reachable.

**Verdict on the ceiling:** field-suggestion + absence-of-error give a Confirmable witness → v19 can promote discovered GraphQL fields from `Unconfirmed` to `Confirmed`. Caveat honesty: some engines disable suggestions (graphw00f fingerprints this) — when suggestions are off, signal (A) still works (absence-of-error is engine-independent), but if BOTH the `Cannot query field` error text and suggestions are suppressed/generic, the family must degrade to `Degraded`/`Unconfirmed` with a FIRING negative control (a bogus field that the oracle must reject). Existence ≠ reachability: a `Confirmed`-exists field is still `PolicyBlocked` for mutation and needs the token-echo probe for reachability.

---

## 4. Evolutionary Framing — mapping techniques onto genes + fitness

EvoCrawl reuses the shipped v3 GA (`src/evo/{gene,fitness,execute,discover,default_executor,deps}.rs`, seeded ChaCha). The mapping:

### 4.1 Genes (candidate = what to send)
- **REST:** a gene already encodes an op + param bindings (`seed_op_genes`, `parse_bindings`, `src/evo/discover.rs:263,1202`). v19 adds a **candidate-param gene**: (locus = query/body/header, param-name drawn from the vendored corpus, value = typed placeholder from `placeholder_for`, `discover.rs:697`). Mutation = swap/insert a name from the corpus or a name *mined from observed traffic*; crossover = mix name-sets between two request individuals.
- **GraphQL:** a gene encodes a *selection-set path* + a bucket of candidate field names at the fuzz frontier, plus optional `field(arg:val)` arg-guesses. Mutation = add/remove candidate names, descend into a newly-confirmed object type, or add an arg guess; crossover = merge two candidate buckets. This is Clairvoyance's state (discovered schema graph) expressed as an evolving genome; accumulate into the existing `SchemaAccumulator`/`InferredSchema` (`src/evo/discover.rs:566,581`).

### 4.2 Fitness — signals computable WITHOUT grey-box coverage (strictly black-box)
EvoMaster confirms coverage/branch-distance fitness is **white-box-only** (RG 386251994: black-box "we use a random search"). So the GA needs black-box-computable fitness. Reusable signals, all pure over the HTTP response:
1. **Novelty / new-name reveal (primary):** +reward when a generation reveals a param/field/op NOT previously in the accumulated set. This is the discovery objective made a fitness term; drives the search toward unseen surface (novelty search, not coverage).
2. **Response-differential magnitude (Arjun's 9 factors / Param-Miner diff):** distance between candidate response and baseline (status, length, line-diff, header, reflection). Larger, attributable delta = higher fitness. Reflection of the injected name/value = strongest.
3. **GraphQL existence oracle score:** +reward per name confirmed by absence-of-`Cannot query field`; +reward per `Did you mean` suggestion harvested; +reward per new object type opened (typeref signal). Negative control (bogus field) MUST score 0 — a firing guard against a broken oracle.
4. **Schema-mismatch (EvoMaster oracle, black-box):** response contains a field NOT in the declared/recovered schema ⇒ an undocumented field surfaced in output — a discovery reveal AND a fault signal.
5. **Fault signal:** HTTP 500 (EvoMaster's primary black-box oracle) — a distinct, and unexpected-error response is a reveal of hidden behavior.
6. **Dependency-unlock (RESTler/EvoCrawl `OpReveal`):** +reward when a producer op yields an id that makes a newly-discovered consumer op reachable — steers toward chains that unlock deeper surface.

Steering: seed the initial population from (a) the vendored name corpus, (b) names mined from already-observed traffic/bodies (highest-yield per Clairvoyance README + Arjun passive sources), (c) the recovered spec/introspection names as near-miss mutation anchors (a one-char mutation of a real name maximizes the chance of a `Did you mean` leak). Determinism: candidate order and mutation draws come from the seeded ChaCha stream (already the engine's contract) → NET-FREE deterministic tests.

### 4.3 What does NOT port (honesty)
- Branch-distance / testability transformations (EvoMaster white-box, ACM 10.1145/3652157) — require bytecode instrumentation. Out of scope; do not claim coverage fitness.
- Grey-box code coverage as a fitness term — unavailable black-box. The GA is a **novelty/differential** search, not a coverage search; frame it as such in capability text.

---

## 5. Zero-New-Crate Feasibility

**All primary techniques are pure algorithm over existing deps.** Confirmed available (Cargo.toml:85-117, HIGH): `reqwest 0.13`, `serde 1`, `serde_json 1`, `regex 1.11`, `rand 0.9`, `rand_chacha 0.9` — all DEFAULT-graph. No `strsim`/`levenshtein` in tree (grep: none) and **none needed** — the server computes the lexical distance for us (it emits `Did you mean`); we only regex-extract. graphql-js suggestion parsing = `regex` + `serde_json` (already how `parse_field_suggestions` works, graphql.rs:290-308).

| Technique | Pure-algorithm? | Corpus needed? | Banned-dep risk |
|---|---|---|---|
| REST param anomaly diff (9 factors) | YES (string/int compares) | param-name wordlist | none |
| Batch + binary-search isolate | YES | (uses same wordlist) | none |
| HTTP method enumeration | YES | none (fixed method set) | none |
| Path/route discovery | YES | path wordlist | none |
| GraphQL absence-of-error existence oracle | YES (regex + set ops) | GraphQL-name wordlist | none |
| GraphQL `Did you mean` harvest | YES (already shipped) | (harvested + wordlist) | none |
| GraphQL type/arg recovery | YES (regex on error text) | (arg-name wordlist) | none |
| Producer→consumer dep unlock | YES (already: `OpReveal`) | none | none |
| EvoMaster-style 500 / schema-mismatch oracle | YES | none | none |

**Corpus strategy (matches existing repo convention, HIGH):** EvoCrawl already vendors curated corpora as inline `const &[&str]` (e.g. `SQLI_SYNTAX_BREAKERS`, `src/detect/sqli.rs:107`) and static `regex` sets (`SQL_ERRORS`), noting "`regex`/`rand`/`rand_chacha` are non-optional DEFAULT-graph crates, so the ported logic adds ZERO crate" (`src/detect/grpcweb_mutate.rs:24`). A small, seeded param-name / GraphQL-field-name / path wordlist ships the same way — either inline `const &[&str]` or `include_str!` of a vendored `.txt` (std macro, zero crate, byte-stable). Keep it SMALL and seeded (like the v2 sqli/ssti corpora), feature-gated under/beside `discover` so the DEFAULT musl binary stays byte-identical (sha a7753795…). **No technique here needs protoc/tonic/prost/libxml/serde_yaml/aws-lc** — the GraphQL path is plain JSON over the existing `reqwest` client through the ONE gated send chokepoint (`Harness::inject_json_read_metered`).

**Constraint check (all PASS):** send only via `src/detect/harness.rs`; all probes on the reserved `DiscoveryBudget` (detect budget untouched, `discover.rs:904`); read-safe (GraphQL query = read overloaded on POST; mutations `PolicyBlocked`); honest status (`Confirmed` only on executed differential witness, else `Unconfirmed`/`Degraded`); every family ships a FIRING negative control (bogus param/field must be rejected by the oracle); deterministic seeded-ChaCha NET-FREE tests.

---

## 6. Highest-Value Techniques for the reuse-the-GA constraint (ranked)

1. **GraphQL absence-of-error existence oracle (Clairvoyance signal A)** — the single highest-value item: converts the shipped one-shot suggestion parse into a `Confirmed` witness and lifts the v15 ceiling, with zero new deps. Executed differential (bogus control errors, real field does not).
2. **Iterated field/arg/type recovery loop as GA generations (Clairvoyance loop)** — recurse into object types + harvest args, accumulating into the existing `SchemaAccumulator`; this is the GA actually *searching* the hidden GraphQL surface rather than one-shot peeking.
3. **REST param anomaly-diff + batch/binary-search isolate (Arjun + Param Miner)** — the canonical undocumented-param finder; the 9-factor diff and reflection witnesses are pure and map cleanly to a param-candidate gene + differential fitness.
4. **Novelty / response-diversity fitness (EvoMaster black-box lesson)** — because coverage fitness is unavailable black-box, reward "revealed a new name/field/op" + response-differential magnitude; this is what makes the GA out-perform random search on discovery.
5. **HTTP method enumeration + schema-mismatch/500 oracle** — cheapest wins: fixed method set (no corpus) reveals undocumented verbs on known paths; undeclared fields in responses / 500s are free discovery+fault signals.

## GraphQL field-suggestion verdict (explicit)
**Confirmable — the ceiling lifts.** The `Did you mean` leak (OWASP WSTG-APIT-99; graphql-js/Apollo default) plus Clairvoyance's absence-of-`Cannot query field` differential give an EXECUTED witness that a guessed field exists. EvoCrawl already parses suggestions (`parse_field_suggestions`, graphql.rs:290) but stops at `operation_reachable:false`/`Unconfirmed` because it never iterates and never runs the existence differential. v19 promotes such fields to `Confirmed` by (1) iterating the suggestion/recursion loop as a GA population on the reserved `DiscoveryBudget`, and (2) confirming each candidate via the bogus-control error-set differential — all in `regex`+`serde_json`+`reqwest`, zero new crates, one send chokepoint. Honesty guard: when the target's engine suppresses BOTH suggestions and distinguishable `Cannot query field` errors (fingerprint via graphw00f-style behavior), the family MUST degrade to `Degraded`/`Unconfirmed` with a firing negative control — never a false `Confirmed`.

---

### Sources (external, cited above)
- Arjun: https://github.com/s0md3v/Arjun ; https://deepwiki.com/s0md3v/Arjun/3-parameter-discovery-process (9 anomaly factors, batching/narrowing/confirm)
- Param Miner: https://portswigger.net/bappstore/17d2949a985c4b7ca092728dba871943 ; https://github.com/PortSwigger/param-miner (binary search, 65,536 names/request, Backslash-Powered diffing)
- Clairvoyance: https://github.com/nikitastupin/clairvoyance (oracle.py regexes, graphql.py path/document builder, README wordlists)
- OWASP WSTG GraphQL (field suggestion / schema leakage): https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/12-API_Testing/99-Testing_GraphQL
- EvoMaster: https://github.com/WebFuzzing/EvoMaster (README oracles: 500, schema mismatch, access-policy) ; Springer tool report 10.1007/s10515-024-00478-1 ; RG 386251994 (black-box GraphQL = random search) ; ACM 10.1145/3652157 (white-box heuristics — NOT portable)
- RESTler: Atlidakis, Godefroid, Polishchuk, "RESTler: Stateful REST API Fuzzing", ICSE 2019, https://patricegodefroid.github.io/public_psfiles/icse2019.pdf
- graphql-cop / graphw00f / suggestion-audit context: https://escape.tech/blog/pentest101/ ; https://secra.es/en/blog/graphql-pentesting-vulnerabilities-defense ; https://checkmarx.com/blog/move-over-verbose-error-messages-graphql-apis-are-here/

### Internal grounding (repo, for the reuse mapping — NOT edited)
- `src/protocol/graphql.rs:208-320` (`probe_fallback`, `parse_field_suggestions`, `SUGGEST_NAME_RE`) — the shipped one-shot suggestion parse recorded `operation_reachable:false` (the v15 ceiling).
- `src/evo/discover.rs:1005-1038` (`reachability_verdict` Confirmed/Probed/Unconfirmed via ≥2-of-3 token echo) ; `:566-692` (`InferredSchema`/`SchemaAccumulator`/`merge_observation`/`freeze_schema`) ; `:46-244,737` (`OpReveal`/`ObservedOpRevealMap`/`correlate_observations` — producer→consumer) ; `:904-950` (`DiscoveryBudget`) ; `:697` (`placeholder_for`).
- `Cargo.toml:85-117` — `reqwest`, `serde`, `serde_json`, `regex`, `rand`, `rand_chacha` all present, default-graph.
- `src/detect/sqli.rs:107` / `src/detect/grpcweb_mutate.rs:24` — vendored-corpus-as-`const &[&str]` convention adds zero crates.
