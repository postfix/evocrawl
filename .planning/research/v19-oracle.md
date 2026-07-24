# v19.0 Research — Oracle & Honest-Ceiling Design

**Dimension:** What constitutes a DEFENSIBLE `Confirmed` differential witness that a *discovered*
undocumented op/param/field is REAL — without false positives — and where the honest ceiling sits
per family.

**Scope note:** v19 reuses the shipped GA engine + `OpenApiAdapter`/`GraphQlAdapter` to *search*
for undocumented surface. This file designs the **oracle** (the Confirmed-witness definitions) and
the **honesty ceiling**, mapped onto the already-shipped `CapabilityStatus`/`DiscoveryEvidence`
lattice. NO source edits.

---

## 0. TL;DR (recommended per family + biggest FP risk)

- **REST op (undocumented path):** Confirmed ⟺ **baseline-calibrated status/shape differential**
  — the candidate path's response is materially distinct from an auto-calibrated "miss" fingerprint
  (random-nonexistent sibling paths), AND the distinction is stable across K=3 repeats. Firm.
- **REST param (undocumented query/body key):** Confirmed ⟺ the existing **≥2-of-3 full-token
  reflection** witness (`reachability_verdict`, `discover.rs:1012`) **AND** a baseline control where
  the *same token under a random non-parameter key* does NOT reflect (proves the key is a real
  binding, not blanket echo). Firm.
- **GraphQL field (undocumented):** Confirmed ⟺ **type-error differential** — a guessed field that
  produces NO `Cannot query field` error (or produces `must have a selection of subfields`) exists;
  a random-nonexistent control field DOES produce `Cannot query field`. Firm, and **independent of
  suggestions**. `Did you mean "X"` suggestion leakage is a Firm *candidate source* but only a
  Tentative *witness* on its own.
- **Single biggest FP risk:** **soft-404 / catch-all routes that return 200 (+ reflect input)** for
  every path — the ghost-op. **Guard:** ffuf/feroxbuster-style **auto-calibration** — fingerprint N
  known-absent control paths first, and require the candidate to *differ* from that miss-fingerprint
  before any reflection witness is trusted. Reflection alone NEVER confirms an op (only a param).

---

## 1. Baseline: the shipped v15 witness, and why undocumented discovery needs more

### 1.1 The one Confirmed witness shipped today (v15 P86)
The runtime discovery loop's *only* path to `Confirmed`/`reachable=true` is the **≥2-of-3
discriminator token-echo**:

- `reachability_verdict(token, echoes)` — `Confirmed` iff `hits >= CONFIRM_THRESHOLD (2)` where a
  hit = an echo `Some(non-empty)` containing the **exact** run-scoped token; `Probed` for 1 hit;
  `Unconfirmed` for 0. "A single observation NEVER confirms" (`src/evo/discover.rs:1005-1027`). **HIGH.**
- The token is a full high-entropy `TaintGen` marker; matched as a **full token, not substring**
  (`canary_echo`/`canary_tokens`, `src/evo/default_executor.rs:920-923,1131-1140`) — guards
  partial-echo FPs. **HIGH.**
- The probe rides the sanctioned door (`execute_for_discovery` → `Harness`), spending the **reserved
  `DiscoveryBudget`** partition only (`src/protocol/openapi.rs:757-759`; `discover.rs:896-900`). **HIGH.**
- The token is **transient** — minted, sent, checked, discarded; never stored on the op (SEC-15
  hygiene, `discover.rs:1098-1101`). **HIGH.**

### 1.2 Why this is necessary but NOT sufficient for *undocumented* discovery
The v15 witness confirms **reachability of a recovered op** (one already named by a spec /
introspection / observed body). For v19 the candidate is **synthesized by the GA, not recovered** —
so the oracle must additionally answer *"is this a real distinct op, or a catch-all echoing my
token?"* Two shipped mechanisms are individually insufficient here:

1. **Token-echo alone** (`reachability_verdict`): a **soft-404 / greedy catch-all** that 200s and
   reflects query params on *every* path passes the ≥2-of-3 echo → a **ghost-op FP**. The echo
   proves *reflection*, not *distinct existence*.
2. **The v6 spec-recovery `confirm_reachable`** (`src/protocol/openapi.rs:334-336`): returns `true`
   iff status **≠ 404**. This is *exactly* the soft-404-vulnerable heuristic (any 200/403/catch-all
   → "exists"). Acceptable for de-staling a *spec-declared* op (the name came from a spec); **NOT**
   acceptable as an undocumented-discovery witness (the name came from a guess). **HIGH** — this is
   the single most important distinction for v19.

**v19's oracle contribution = add a benign-baseline differential dimension in front of the existing
token-echo**, so a candidate must both (a) *differ from a calibrated miss* AND (b) satisfy the
reflection/type-error family witness. This is the ffuf/Arjun/Clairvoyance discipline, mapped onto
the shipped lattice.

---

## 2. Witness catalog — REST op / param

Legend: **Firm** = defensible `Confirmed` on its own (given its guard); **Tentative** = candidate
signal / `Probed` at most, must be paired with a Firm witness or a baseline differential.

| # | Witness (REST) | Firm/Tentative | The exact FP it MUST guard against |
|---|---|---|---|
| R1 | **Baseline-calibrated status differential** — candidate status ∉ the miss-fingerprint status set learned from K random-nonexistent control paths | **Firm** (for op-existence) | **soft-404/catch-all 200**, blanket-403 WAF, wildcard route. Without calibration a fixed `status≠404` heuristic fires on every catch-all. |
| R2 | **Response body-shape/length/word-count differential vs miss-fingerprint** (ffuf `-ac` size+words+lines; Arjun length+reflection-count) | **Firm** (for op-existence) when the delta exceeds the *observed variance* of the calibration set | **dynamic soft-404 bodies** that echo the requested path (length varies per-candidate) → must calibrate variance, not a single sample (ffuf issue #387: naive size filter hides valid results). |
| R3 | **Full-token parameter reflection ≥2-of-3** (`reachability_verdict`) | **Firm for PARAM existence; NOT for OP existence** | reflection isn't a real param — a page that echoes *all* input. Guard: negative control where the token under a **random non-parameter key** must NOT reflect (Arjun tracks reflections separately, §3). |
| R4 | **Error-message differential** — candidate elicits a *parameter-specific* error ("missing required field `X`", type-coercion error naming the key) absent from the baseline | **Firm** (param exists & is processed) | generic 400/500 that fires for any junk. Guard: the error must **name the candidate key/op**, and a random-key control must NOT produce the same named error. |
| R5 | **Content-type / response-class change** — candidate flips `application/json` vs `text/html`, or triggers a redirect/auth-challenge (401/403) absent on the miss baseline | **Tentative** (strong candidate; promote to Firm only combined with R1/R2) | CDN/error-page content-type flapping; a 403 WAF block masquerading as "route exists". Guard: 401/403 counts as *existence* only if the miss-baseline is 404-class (feroxbuster treats consistent 403 as calibration noise). |
| R6 | **Reflection-XOR-status combo** (R3 ∧ R1): distinct status AND token echo | **Firm** (highest confidence — op is real *and* processes the param) | the strongest single verdict; guards both ghost-op (R1) and blanket-echo (R3 control). Recommended default for a discovered op *with* a discovered param. |

**Firm rule for a discovered REST OP:** at least one of {R1, R2} (calibrated differential) — a
reflection (R3) or `status≠404` (R5) alone is **Tentative** and MUST NOT reach `Confirmed`.
**Firm rule for a discovered REST PARAM:** R3 (reflection) or R4 (named error) **with its paired
random-key negative control not firing**.

---

## 3. Witness catalog — GraphQL field

The GA discovers a candidate field/arg name; the oracle rides the shipped read door
(`inject_json_read_metered`) and reads the validation-error surface. Clairvoyance's insight
(`clairvoyance/oracle.py`): the *whole* GraphQL validation-error vocabulary — not only suggestions —
distinguishes valid from invalid fields.

| # | Witness (GraphQL) | Firm/Tentative | The exact FP it MUST guard against |
|---|---|---|---|
| G1 | **Type-error differential (field-existence oracle):** guessed field → **absence** of `Cannot query field "X" on type "Y"`, OR the distinct `Field "X" ... must have a selection of subfields` (Clairvoyance `VALID_FIELD`, `oracle.py:_FIELD_REGEXES`) | **Firm** (field exists on the type) — **works with suggestions DISABLED** | a server that 200s/500s uniformly for any field. Guard: a **random-nonexistent control field must** produce `Cannot query field` (the firing control, §6). |
| G2 | **Field-suggestion leakage** — `Did you mean "X"?` in the error (`parse_field_suggestions`, `src/protocol/graphql.rs:286-308`; Clairvoyance `SINGLE/DOUBLE/MULTI_SUGGESTION`) | **Tentative as a WITNESS; Firm as a CANDIDATE SOURCE** | (a) **suggestions disabled** (graphql-js `didYouMean` off / Apollo prod) → no leak, silent miss ≠ "field absent"; (b) a suggestion names a field the *server* thinks is close, not one you proved queryable. Guard: a leaked name is a *candidate*, then confirmed via G1. |
| G3 | **Argument-error differential** — `Unknown argument "a"` (absent) vs a coercion/required error naming the arg (Clairvoyance `_ARG_REGEXES`) | **Firm** (arg exists on the field) | a field-level error masking the arg error. Guard: control with a random arg name must produce `Unknown argument`. |
| G4 | **Successful data-shape return** — a query for the field returns a non-null `data.<field>` with a coherent shape and NO `errors` | **Firm** (field exists AND is reachable/authorized for the probe identity) | a `data:{field:null}` with `errors` = field exists but errored; null-with-no-error can be legitimate. Guard: pair with G1 (existence) — G4 upgrades existence→reachability, mirroring the two-axis model (§4). |

**Firm rule for a discovered GraphQL field:** **G1** (type-error differential with firing control) is
the load-bearing witness and is suggestion-independent. G2 accelerates *candidate generation* only.
G4 is what earns the reachability axis (analogous to REST R6).

---

## 4. False-positive source table — the central hazard, with prior-tool guards

The discipline across the field is identical: **establish a benign baseline (auto-calibrate) →
require the candidate to differ → repeat to kill flakiness.** EvoCrawl already has the *repetition*
(K=3) and *full-token* halves; v19 adds the *calibration/baseline-differential* half.

| FP source | How it fools a naive oracle | Prior-tool guard (cited) | v19 mapping |
|---|---|---|---|
| **Soft-404 / catch-all 200** | Every path → 200(+echo) ⇒ `status≠404` and token-echo both fire ⇒ ghost-op | **ffuf `-ac`**: sends a few requests to random nonexistent paths at startup, records size/words/lines/status as the "miss response," auto-filters matches (hackinglabo.com/en/article/ffuf; manpages.debian.org ffuf.1 "custom auto-calibration string"). **feroxbuster**: per-directory wildcard/auto-filter of pseudo-random-path responses. | New pre-flight: fingerprint K≥3 random-nonexistent sibling paths → miss-fingerprint (status set + length/word variance). Candidate must exceed variance (R1/R2). |
| **Wildcard / greedy path param** (`/{anything}` matches all) | Distinct-looking path resolves via a catch-all; body varies by reflected path | ffuf `-ac`/`-acc` (custom calibration per input class); Arjun's per-target baseline (wiki step #1) | Calibrate with paths of the *same structural shape* as the candidate; compare against that class, not a global miss. |
| **WAF / rate-limit 200s or blocks** | 429/403 for everything, or a WAF "allow" page 200s uniformly | Joseph Thacker's ffuf filters: "**429 is always a false positive**" (surface but don't confirm); feroxbuster consistent-403 calibration | R5: 401/403/429 count as existence **only** when miss-baseline is 404-class. 429 → `Unassessed`/rate-gate (never `Confirmed`). The door's rate gate already exists (chokepoint gate 5). |
| **Reflection that isn't a real param** | Page echoes ALL input ⇒ token echoes regardless of key ⇒ false param | **Arjun**: reflections tracked separately; a param is only auto-valid if *its* value reflects while others in the same batch don't (wiki "Note"); divide-and-conquer isolates the deviating key (wiki steps #2–#3) | Paired negative control: same token under a **random non-parameter key** must NOT reflect. If both reflect ⇒ blanket-echo ⇒ NOT a param (Tentative, not Confirmed). |
| **GraphQL suggestions disabled** | No `Did you mean` ⇒ suggestion-only recovery silently finds nothing ⇒ "no fields" reported as fact | **Clairvoyance**: relies on the full validation-error set (`Cannot query field`, `must have a selection of subfields`), not only suggestions (`oracle.py`); assetnote "Exploiting GraphQL" notes recovery even when introspection/suggestions constrained | G1 type-error differential is suggestion-independent; suggestions-disabled ⇒ candidate generation degrades but **existence oracle still fires**. Report `Degraded`, never `NotPresent`. |
| **Caching / CDN** | A cached 200 for a miss, or a cached candidate response masks the real backend | Differential repetition (K=3) + baseline recency; ffuf recommends re-running with tighter filters (dev.to fuzzing-help) | K=3 already required; add cache-buster nonce in the probe path/param (transient, like the token) so each of the 3 trials is uncacheable. |
| **Dynamic/per-request bodies** (timestamps, CSRF, nonces) | Length differs every request ⇒ naive size-diff always "differs" ⇒ everything looks real | ffuf issue #387 (naive size filter hides/creates FPs); ffuf `-acc` multi-value auto-calibration; use words/lines not raw bytes | Calibrate *variance* over the K miss-samples; require candidate delta to exceed the miss-set's own spread, and prefer structural (word/line/JSON-key-set) diffs over byte length. |

---

## 5. Mapping onto EvoCrawl's shipped honesty model

### 5.1 Two-axis coverage (already shipped — reuse verbatim)
- **Axis 1 — static capability / existence:** `schema_existence` (GraphQL, `graphql.rs:11-12`),
  op recovered in `rest_operations`, `DiscoveryProvenance` (`protocol/mod.rs:160`). "The op is
  known to exist."
- **Axis 2 — runtime reachability:** `operation_reachable` (GraphQL) / `reachable` (REST) — flipped
  true ONLY by a live witness (`graphql.rs:82`; `openapi.rs:17-19,828`). "The op was actually
  exercised."
- These are **kept DISTINCT and never collapsed** (`graphql.rs:11-15`). v19 discovery slots in
  cleanly: *existence* = the GA proposed + a differential says "distinct route/field"; *reachability*
  = the token-echo/data-shape witness (R6/G4) fired. **HIGH** — this is the exact structure the
  ceiling proposal below rides on.

### 5.2 The `CapabilityStatus` lattice (`src/capability.rs:28-45`) and `DiscoveryEvidence` (`protocol/mod.rs:187-205`)
The evidence lattice already encodes every verdict v19 needs — **no new variant required**:

| Verdict | `DiscoveryEvidence` | `CapabilityStatus` (family row) | v19 trigger |
|---|---|---|---|
| Real, exercised | `Confirmed` | `Supported` | ≥2-of-3 witness **AND** baseline differential (R6 / G1+G4) |
| Signal, not confirmation | `Probed` | `Degraded` | 1-of-3 echo, or differential without echo |
| Inferred from observation | `Inferred` | `Degraded`/`DiscoveryOnly` | GA candidate from normalize/correlate; suggestion-leaked GraphQL name pre-confirmation |
| Recovered, not probed | `Unconfirmed` | `NotObserved` | passive default (no `allow_active_probe`); ghost-op retained (`discover.rs:1098,1124`) |
| Would mutate | `PolicyBlocked` | `PolicyBlocked` | `classify_probe != Idempotent` (`discover.rs:977-999`) |
| No source | `Unavailable` | `Unavailable` | family not applicable / dep-gated off |

`honest_status(precondition_absent, destructive_gated_off, observational, fired_hit)`
(`capability.rs:169-186`) is the ONE shared decision — **reuse it**. v19's only new input is
whether the *baseline differential* passed; that folds into `fired_hit` (a witness only "fires" if
BOTH the differential and the echo/type-error hold). **HIGH.**

Hard invariants this must honor (`capability.rs:19-24,40-42`): **no `NotPresent`** —
absence = `NotObserved`; existence ≠ reachability; `NotObserved ≠ NotPresent`.

### 5.3 The v2/v15 "firing negative control" pattern (existing)
Two shipped shapes, both reused:
- **Send-monopoly controls** (`_bypass_direct_send`, `_discover_bypass_direct_send`): a `test-bypass`
  symbol that MUST be caught by the `sec_regression.rs` source scan (`graphql.rs:22-23`,
  `openapi.rs:13-15`, `discover.rs:24-26`). Not an oracle control — architectural. Leave as-is.
- **Oracle firing controls** (the pattern v19 must extend): a **paired non-reflecting / identical
  fixture that must NOT fire.** v15's canon: P86 openapi Confirmed **paired with a non-reflecting
  fixture → `Unconfirmed`** (MILESTONES.md v15 P86); P88 ws-publish **STRUCTURALLY never-Confirmed**
  (fire-and-forget, no echo — BLOCKER F2, the discriminating control, MILESTONES.md:645-646).

---

## 6. Per-family HONEST CEILING proposal + firing-negative-control design

### 6.1 OpenAPI / REST — ceiling: **`Confirmed` (Supported)** reachable
- **Earns Confirmed:** an undocumented GET op with a **baseline-calibrated differential (R1/R2)**;
  an undocumented param via **R3 reflection + random-key control not firing** (or R4 named error).
  Highest confidence = R6 (both).
- **Firing negative control (design):**
  1. **Ghost-op control:** a fixture serving a **soft-404 catch-all** (every path 200s + echoes) —
     the calibrated differential MUST classify the candidate as **NOT distinct** ⇒ `Unconfirmed`.
     If this control ever yields `Confirmed`, the oracle is unsound. (Extends v15 P86's
     non-reflecting→Unconfirmed control to the *catch-all* case, the R1 hazard.)
  2. **Blanket-echo control:** a fixture that reflects ALL query input — the random-key control
     reflects too ⇒ the candidate param stays **Tentative/`Probed`**, never `Confirmed`.
  3. **Positive control:** a real distinct route with a real reflecting param ⇒ `Confirmed`.
     (Both controls net-free, seeded ChaCha, deterministic.)
- **Stays `Degraded`/`PolicyBlocked` by construction:** mutating discovered ops (POST/PUT/PATCH/
  DELETE) → `classify_probe = Mutating` → `PolicyBlocked` without `--allow-destructive`
  (`discover.rs:977-999`, `openapi.rs:19-20`).

### 6.2 GraphQL — ceiling: **`Confirmed` for field EXISTENCE (G1) and reachability (G4); `Degraded` when suggestions disabled degrade CANDIDATE GENERATION only**
- **Earns Confirmed:** a discovered field via **G1 type-error differential + firing control**
  (suggestion-independent); reachability via **G4 data-shape return**. This is a *stronger*
  ceiling than v15 P86, which dropped the graphql leg on "field-name binding" (MILESTONES.md:638-639)
  — v19's contribution is precisely the field-name oracle that closes that gap. Flag as the v19
  ceiling *raise* for graphql (co-driver visibility).
- **Firing negative control (design):**
  1. **Existence control:** `IAmWrongField`-style random field (cf. Clairvoyance `WRONG_FIELD_EXAMPLE`)
     MUST produce `Cannot query field` ⇒ oracle correctly says "absent". A real field MUST NOT.
  2. **Suggestions-disabled control:** a fixture with `didYouMean` OFF — `parse_field_suggestions`
     returns empty, but **G1 still fires** on the type-error surface ⇒ family reports `Degraded`
     (candidate generation degraded), NOT `NotObserved`/absent. This is the discriminating control
     for the suggestion-dependency FP.
- **Stays `PolicyBlocked` by construction:** `mutation`/`subscription` → Mutating → PolicyBlocked
  (`discover.rs:972-974`; `graphql.rs:8-9`); introspection-disabled + suggestions-disabled + no
  observed bodies ⇒ candidate source empty ⇒ `Unavailable`/`Degraded`, never a false clean.

### 6.3 Explicitly out-of-ceiling (Degraded/PolicyBlocked by construction — do NOT claim Confirmed)
- **Discovered mutating REST/GraphQL ops:** `PolicyBlocked` (read-safe default).
- **WS / AsyncAPI ws-publish:** structurally never-Confirmed (no echo — v15 F2). Any GA-discovered
  ws op inherits this; keep `PolicyBlocked`/`Degraded`.
- **Undocumented op behind a 403/429 WAF:** `Unassessed` (reachability blocked), never `Confirmed`.
- **Header/undocumented-verb discovery:** out of the OpenAPI/GraphQL scope the milestone locked;
  do not attempt a witness here.

---

## 7. Read-safe boundary — confirmed expressible on the existing gated door

The one chokepoint `src/detect/harness.rs` orders **scope → method → destructive → budget → rate**
(memory + `discover.rs:896-900`). The read-safe boundary for discovered ops is **already
mechanically enforced** and needs only reuse:

- **Witness probes are read-only by construction:** REST witnesses use the GET discriminator door
  (`execute_for_discovery`, `openapi.rs:760`); GraphQL witnesses use `inject_json_read_metered`
  (`graphql.rs:231-233`) — a *read-classified* query POST. No mutating witness exists.
- **`classify_probe` (`discover.rs:977-999`) forbids the discriminator on any non-safe method**
  (RFC 7231 §4.2.2 safe set), and treats `Unknown` conservatively as `Mutating` — so a discovered
  op of ambiguous method is `PolicyBlocked`, never falsely `Confirmed`.
- **A discovered *mutating* op** → the destructive gate (gate 3) blocks the send without
  `--allow-destructive` → `PolicyBlocked` (`capability.rs:158-159,177-178`). With the flag, it
  becomes eligible but STILL rides all five gates. This is the AsyncAPI-http precedent
  (`discover.rs:993-997`) applied to discovered REST/GraphQL — **HIGH**, expressible with zero door
  changes (extend-never-bypass honored).
- All witness probes spend the **reserved `DiscoveryBudget`** (gate 4, reserved partition) — the
  detect budget is untouched (`discover.rs:896-900`, RT-13). **HIGH.**

**Conclusion:** the read-safe boundary is fully expressible on the shipped door; v19 adds no new
send-class and no gate. The only new logic is the **baseline-calibration pre-flight** (itself K
read-only GETs / read-classified queries on the reserved budget) and the **differential comparison**
(pure, net-free).

---

## 8. Constraint-compliance flags (per the locked invariants)

- **REUSE-NOT-REBUILD:** every witness reuses `reachability_verdict`/`classify_probe`/
  `canary_echo`/`parse_field_suggestions`/`honest_status` + the production adapters. The *only* new
  primitive is a pure **miss-fingerprint / differential** comparator (calibration) + K read-only
  calibration probes. No second engine, no new oracle framework. ✔
- **Byte-unchanged default binary / zero new default crate:** calibration is pure Rust (status set +
  word/line/JSON-key-set diff over `String`); `Did you mean` parse already ships
  (`parse_field_suggestions`). No protoc/tonic/libxml/serde_yaml/aws-lc. Everything under `discover`.
  ✔ (**MEDIUM** — needs the P-level nm/cargo-tree gate to confirm no default-graph leak, standard.)
- **ONE gated chokepoint:** calibration + witness probes all ride existing doors. ✔
- **Black-box / read-safe:** §7. ✔
- **Honest coverage:** §5–§6; `Confirmed` only on executed differential witness; firing negative
  control per family; `NotObserved ≠ NotPresent` preserved. ✔
- **Deterministic net-free tests:** all controls are seeded-ChaCha loopback fixtures (v15 P86
  precedent). ✔

---

## 9. Unknowns / to resolve in planning (stated explicitly)

1. **Calibration sample count K_cal and variance threshold** — ffuf uses "a few" random paths; the
   exact K and the "delta > miss-variance" threshold are a tuning decision (recommend K_cal=3,
   structural diff first, byte-length last). **LOW** confidence on exact numbers; the *discipline* is
   HIGH.
2. **Candidate GENERATION for undocumented names** — where the GA's field/path/param dictionary
   comes from (wordlist vs mutation of observed names) is the `V19Technique`/`V19ReuseMap` peers'
   lane; the oracle here is generation-agnostic. Coordinate so the candidate stream feeds the
   `Unconfirmed`-by-default op then the oracle promotes it.
3. **Structural body-diff representation** — JSON-key-set vs word/line counts vs a hash. Recommend a
   cheap `(status, content_type, sorted JSON top-level key set OR word/line counts)` fingerprint;
   confirm no serde_json::Value on the Eq-carrying surface structs (RT:B1, `capability.rs:82-92`).
   **MEDIUM.**
4. **429/rate-limit → which status** — proposed `Unassessed`; confirm the family row rendering
   treats it as non-clean. **MEDIUM.**

---

## 10. Source index

**Internal (file:line):**
- `src/capability.rs:19-24` (no-NotPresent honesty), `:28-45` (7-status lattice), `:47-75`
  (wire labels), `:82-92` (owned-String surface), `:158-163` (precedence), `:169-186` (`honest_status`).
- `src/protocol/mod.rs:160-186` (`DiscoveryProvenance`), `:187-205` (`DiscoveryEvidence`), `:213-218`
  (`RecoveredOperation`).
- `src/evo/discover.rs:870-900` (active-probe honesty spine + reserved budget), `:952-999`
  (`ProbeClass`/`classify_probe`), `:1005-1027` (`reachability_verdict`), `:1030-1038`
  (`ReachabilityVerdict`), `:1083-1127` (passive/PolicyBlocked/retain), `:1288-1331` (coverage caps),
  `:1457-1460` (negative control).
- `src/evo/default_executor.rs:663-684` (calibration tally / `calibrated_ops`), `:920-923`,
  `:1131-1140`,`:1207-1211` (`canary_echo` full-token, not substring).
- `src/protocol/openapi.rs:13-20` (send-monopoly control + H3 honesty), `:334-336` (`confirm_reachable`
  = status≠404, the soft-404-vulnerable spec-recovery heuristic — NOT an undocumented witness),
  `:371-385` (discriminator probe), `:651-652` (Supported cap), `:710-759` (`synthesize`/
  `execute_for_discovery`, reserved budget), `:827-830` (reachable=false default).
- `src/protocol/graphql.rs:5-23` (fallback ladder + send monopoly control), `:52-56`
  (`IntrospectionOutcome`), `:80-83` (schema_existence vs operation_reachable), `:205-247`
  (`probe_fallback` 2-probe set, validation-error suggestions), `:286-308` (`parse_field_suggestions`).
- `.planning/MILESTONES.md:635-639` (v15 P86: production adapter → Confirmed via ≥2-of-3, paired
  non-reflecting→Unconfirmed, graphql/ws dropped), `:644-647` (P88 ws-publish structurally
  never-Confirmed = F2 control), `:648-654` (P89 gRPC-Web observe-only Degraded).

**External (URL / tool):**
- ffuf auto-calibration `-ac`/`-acc`: hackinglabo.com/en/article/ffuf ("sends a few requests to
  random nonexistent paths … registers size/word/line/status as the miss response");
  manpages.debian.org ffuf.1 ("Custom auto-calibration string"); github.com/ffuf/ffuf/issues/387
  (naive size filter can hide valid results — variance hazard); josephthacker.com ffuf filters
  ("429 is always a false positive"); dev.to fuzzing-help (re-run with tighter filters).
- Arjun (s0md3v): github.com/s0md3v/Arjun/wiki/How-Arjun-works%3F (baseline of length/reflections/
  status; batch divide-and-conquer against the baseline; "Reflections are tracked separately …
  flags it as potentially valid right away").
- Clairvoyance (nikitastupin): github.com/nikitastupin/clairvoyance;
  clairvoyance/oracle.py `_FIELD_REGEXES`/`_ARG_REGEXES` (`Cannot query field`, `must have a
  selection of subfields`, SINGLE/DOUBLE/MULTI `Did you mean` suggestion parse, `IAmWrongField`
  wrong-field control) — the full validation-error surface, not suggestions alone;
  assetnote.io/resources/research/exploiting-graphql (recover schema when introspection disabled).
- RFC 7231 §4.2.2 (safe methods GET/HEAD/OPTIONS/TRACE) — the read-safe classification basis.
