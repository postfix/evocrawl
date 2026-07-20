# v11.0 PITFALLS — Typed-invariant business-logic detection

**Domain:** Black-box typed-invariant oracles (per-endpoint numeric bounds, non-negative money/quantity, enum/role-gated fields, cross-field consistency) via differential probes over a shipped Rust DAST crawler with ONE gated `Harness` send chokepoint
**Researched:** 2026-07-20
**Confidence:** HIGH on external claims (each cited to Daikon SCP-2007 / OWASP WSTG-BUSL / PortSwigger / Goldberg / RFC 8259 / RFC 9110 / Stripe docs / protobuf.dev / CWE); HIGH on internal claims (PROJECT.md v9 mass-assignment honesty contract, v10 PITFALLS gate-chain verification). Phase names are SUGGESTED pending ROADMAP.md.

_Author: ResearchPitfalls (verify-don't-recall). Internal context read 2026-07-20: `.planning/PROJECT.md` (v11.0 scope: typed invariants ONLY — workflow bypass / source-to-sink / race-TOCTOU are OUT), `.planning/research/v10/PITFALLS.md` (gate chain `scope→method→destructive→budget→rate`, `PolicyBlocked` precedent), memory summary (v9: 490/0 authvuln, userC-triad witness)._

> **Reading key.** v11.0's headline risk is NOT missing violations — it is **crying wolf**: a typed-invariant detector that reports "negative price accepted" when the server silently clamped to 0, or "enum bypassed" when the field was optional, burns the credibility v2–v10 spent ten milestones building (honest §9.3 coverage, `NotObserved`≠`NotPresent`, no High without a witness). Every pitfall below is prevention-first and tied to a LOCKED constraint: differential oracle (accepted-both / rejected-both / error-both ⇒ no finding), effect witness for Firm (reflection-only ships `Degraded`), one gated `Harness` (extend-never-bypass), read-safe per the per-family decision in CONTEXT, honest `Unavailable` when no spec/declaration exists.

---

## CRITICAL PITFALLS

### Pitfall 1 — Silent server-side coercion: clamped/defaulted values look "accepted" (the #1 FP factory)

**What goes wrong.** The oracle sends an out-of-bounds probe (`quantity=-1`, `price=-5.00`, `limit=99999999`). The target returns 200/201 — but the framework **silently coerced** the value: clamped to a bound (`max(limit,100)`), defaulted on parse failure (`strconv.Atoi` error ignored ⇒ 0), or truncated (`int16` wrap). The raw "accepted" signal fires and we report an invariant violation that does not exist in the stored state. This is the single largest FP class for numeric-bound probes: PortSwigger's business-logic guidance explicitly warns that real logic flaws require the *unconventional input to have an effect* on application behavior, not merely be accepted ([PortSwigger — business logic vulnerabilities](https://portswigger.net/web-security/logic-flaws)); OWASP WSTG-BUSL-01 frames the test as verifying the *system's* enforcement of data boundaries, which a clamp satisfies ([OWASP WSTG-BUSL-01](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/10-Business_Logic_Testing/01-Test_Business_Logic_Data_Validation)).

**Why it bites THIS project.** The v11 differential oracle's *acceptance* signal is an HTTP status + (maybe) an echo. Status-only acceptance cannot distinguish "stored -5.00" from "stored 0.00". Every modern stack has a silent-coercion path: Go handlers ignoring parse errors, PHP weak typing, Rails/strong-params type casts, JS `parseInt("10abc")=10`, proto3 integer fields defaulting to 0 (Pitfall 9).

**How to avoid.**
- **Acceptance ≠ effect.** A violation requires the breaching value to be *observable as itself*: echo in the response, or a read-back GET (the effect witness, Pitfall 5) returning the breaching value **byte- or decimal-equal** to what was sent. "200 + echoed value ≠ sent value" ⇒ **clamped, NOT a violation** (record as `Degraded: coerced` at most).
- **Boundary-symmetric probes.** Probe `min-1, min, max, max+1` (and `0, -1` for money/quantity). A clamp shows a characteristic plateau: both out-of-bounds sides echo the *bound*, not the sent value — detect the plateau and suppress.
- **Sentinel asymmetry.** Use two different breaching values per side (`max+1`, `max+1000`). If both echoes are identical, the server transformed the value — coercion, not acceptance.
- **Oracle rule:** `accepted-out-of-bounds AND (echo==sent OR readback==sent)` ⇒ candidate violation; everything else ⇒ no finding. This composes with the LOCKED differential guard (accepted-both/rejected-both/error-both ⇒ no finding).

**Warning signs.** Findings whose entire evidence is a 2xx status; violations reported on endpoints with numeric query params that clearly feed `LIMIT` clauses; two different breaching probes producing identical responses; an "accepted" rate near 100% across targets (real validation exists somewhere).

**Phase to address.** P-Oracle (differential oracle core + echo-diffing), witness hardened in P-Witness. Verify: fixture app with a clamping endpoint MUST produce zero findings and a `coerced` coverage note; fixture with true storage MUST fire.

---

### Pitfall 2 — Optional-vs-required and format confusion: probing the wrong "violation" axis

**What goes wrong.** Three sub-traps:
1. **Omission treated as violation.** The oracle omits a field the spec marks `required`, gets 200, and reports "required field not enforced" — but the endpoint applied a *documented default* (OpenAPI `default:`), or the field is required only on update (PUT) not create (POST), or only when a sibling field is present (`oneOf`/conditional required, `dependentRequired` in JSON Schema 2019-09+).
2. **Localized/alternative valid formats.** The oracle declares `date=20/07/2026` "invalid" and its acceptance a violation — but `DD/MM/YYYY` is a legitimate accepted format for that locale; or `phone=+36 20 555 1234` vs `+1 (202) 555-1234`; or money as string `"10.00"` where the schema says number. The "breaching" probe was actually valid input.
3. **Enum over-declaration.** An enum inferred (or spec'd) as `[draft, active]` rejects `archived` — but the endpoint legitimately accepts `archived` from a different state-machine entry point; the schema was stale, not the server wrong.

**Why it bites THIS project.** v11 sources invariants from recovered OpenAPI/SOAP schemas + user declarations. Recovered schemas are *observations of what the server accepted during recovery* — they under-approximate the valid input space by construction (the crawler only tried a handful of values). Treating an under-approximated "valid set" as the enforcement boundary inverts the FP direction: every legitimate value outside the observed set becomes a false "accepted invalid" or a false "rejected valid".

**How to avoid.**
- **Schema-required ≠ server-required unless witnessed.** Only claim a required-field violation when the omitted-field request produces an object *readable afterward* (witness) AND the same request with the field present behaves identically otherwise (symmetry). Default-bearing fields (schema `default:` present) are NEVER probed for requiredness.
- **Probe only spec-positive violations.** The strong direction is: spec says constraint X (min/max/enum/pattern), server accepts a value *the spec itself* declares invalid. Never declare a value invalid from inference alone. Enum probes use values syntactically valid per the field type but outside the declared enum — and ship `Degraded` when the enum came from recovery rather than a spec/declaration.
- **Format-canonicalize before judging.** Numeric comparisons canonicalize (Pitfall 4); date/phone/locale formats are OUT of v11 typed-invariant scope unless spec-pinned — do not invent format invariants the spec doesn't state (this is Daikon noise in disguise, Pitfall 6).
- **Stale-schema drift check.** If recovery re-observes the server accepting a value outside the declared enum during *baseline* traffic, mark the invariant `Degraded: schema-drift` instead of probing it.

**Warning signs.** Required-field findings on POST creates; enum findings where the "accepted invalid" value is a plausible business state (`cancelled`, `archived`); format findings with no spec citation in the evidence; findings that vanish when the baseline identity changes.

**Phase to address.** P-Sourcing (invariant provenance: spec-derived vs declared vs recovered — recovered-only ⇒ `Degraded` cap), P-Oracle (omission-with-witness rule). Verify: fixture with a defaulted optional field and a 3-state enum both produce zero false positives.

---

### Pitfall 3 — Role-dependent validation: the invariant holds for one identity, not another

**What goes wrong.** The same field is validated differently per caller: `price` is writable by `admin` but ignored (or rejected) for `user`; `discount_percent` maxes at 100 for customers but at 1000 for internal support tooling sharing the endpoint; a manager *legitimately* sets `approved=true`. The oracle probes as one identity, gets acceptance, and reports a violation that is actually correct per-role authorization — OR worse, probes as the privileged identity, sees rejection, and reports "enforced" while the unprivileged role sails through (false negative + false clean).

**Why it bites THIS project.** v5 shipped the relational identity model (userC-triad) and v9 reused it for mass-assignment; typed invariants interact with the same axis. A "role-gated field" is one of the four v11 invariant classes BY NAME — but the gating cut is subtle: the invariant is a triple `(endpoint, field, role-set)`, not a pair. An invariant recorded without its role context is under-specified and will FP or silently miss.

**How to avoid.**
- **Invariants are role-indexed.** Spec-derived/declared invariants carry the identity class they apply to; the oracle runs the SAME probe under at least two identities (reuse the v5 triad) and only reports when the *less-privileged* identity's breach is accepted while its own baseline behaves. Cross-role acceptance asymmetry on a role-gated field is the actual finding; single-role acceptance of an out-of-bounds value on a non-gated field is the numeric-bound finding. Never conflate the two.
- **Baseline per identity.** The differential control (in-bounds probe) MUST run under the same identity as the breach probe — acceptance differences between identities on the *baseline* invalidate the comparison entirely (the endpoint behaves differently per role for unrelated reasons; `Degraded: role-divergent-baseline`).
- **Honesty:** if only one identity is available (no userC configured), role-gated findings cap at `Degraded`, mirroring the v9 mass-assignment triad contract.

**Warning signs.** Findings reproducible only under the admin identity; baseline controls failing differently per identity; required/enum findings on fields like `role`, `is_admin`, `approved` (these are role-gated by nature — route them to the role-axis oracle, not the enum oracle).

**Phase to address.** P-Oracle (per-identity differential), P-Sourcing (role-set in the invariant record). Verify: fixture where admin-only field acceptance exists MUST fire only under the unprivileged identity and MUST cite the identity pair.

---

### Pitfall 4 — Float/decimal money comparison traps inside OUR OWN oracle

**What goes wrong.** The comparator that decides "echoed value == sent breaching value" is itself wrong:
1. **f64 equality.** We parse `-5.10` from the response and compare `== -5.10_f64`; IEEE-754 binary64 cannot represent most decimal fractions exactly — `0.1 + 0.2 != 0.3` is the canonical example ([Goldberg, *What Every Computer Scientist Should Know About Floating-Point Arithmetic*, ACM Computing Surveys 1991](https://dl.acm.org/doi/10.1145/103162.103163)). The witness check silently fails (missed violation) or a JSON round-trip makes `10.00` come back `10` and string-compare fails.
2. **JSON number precision limits.** RFC 8259 §6 explicitly notes implementations set limits on range/precision of accepted numbers and that a `1e400` or a 20-digit integer may degrade ([RFC 8259 §6](https://datatracker.ietf.org/doc/html/rfc8259#section-6)) — our boundary probes (`MAX_INT64+1`, `1e309`) can be mangled by *either* side's parser, and serde_json's default f64 path will lose precision on int64 boundaries.
3. **Currency-unit confusion.** Minor-vs-major units: is `price=1099` ten dollars or a thousand? Zero-decimal currencies (JPY, KRW) and three-decimal ones (KWD, BHD) break uniform scaling assumptions ([Stripe — zero-decimal currencies](https://docs.stripe.com/currencies#zero-decimal)). A "negative money" probe against a minor-unit integer field has different boundary arithmetic than a decimal-string field.
4. **Overflow in OUR parser.** Casting a probed `u64`/`i128` boundary value into `i64` in Rust without `checked_*` panics or wraps — v7 already shipped and fixed a hostile-input panic class (char-boundary panic, found at v7 close); a numeric-bound oracle that panics on the target's echoed `99999999999999999999999` is the same bug shape.

**Why it bites THIS project.** The effect witness (Pitfall 5) is a *comparison*: stored value vs sent value. If the comparator is f64-based, the witness — the thing that makes a finding Firm — is unsound exactly on money/quantity fields, the highest-value invariant class. And the zero-new-default-crates constraint means no `rust_decimal` in the default graph; the comparator must be hand-rolled and therefore must be simple enough to be obviously right.

**How to avoid.**
- **Compare decimals as canonical strings or integer minor units, never f64.** Parse both sent and echoed numerics into a (sign, digits, scale) triple — or normalize by stripping trailing zeros after the decimal point and compare digit-strings. `-5.10`, `-5.1`, `-5.1000` compare equal; `-5.10` vs `-5.11` differ. This is ~40 lines, no crate, and exact.
- **Boundary probes stay inside i64/u64 and string-form.** Send extreme values as JSON numbers *and* as quoted strings where the schema allows `type: [number, string]`; record which representation was echoed. Never compute `MAX+1` in our own int — construct it textually (`"9223372036854775808"`).
- **Checked parsing everywhere in the oracle.** All target-supplied numerics go through checked/option-returning parse; an unparseable echo is `Degraded: unparseable-echo`, never a panic and never silently equal/not-equal.
- **Unit honesty.** The oracle records the unit basis (minor-integer vs decimal-string) observed at baseline; money-bound findings state the basis in the evidence. Zero-decimal currency handling is the *target's* business rule — we probe the field's declared type, not the currency's exponent.

**Warning signs.** Witness checks doing `f64` arithmetic or `==` on floats; `as i64` casts on parsed input; probes computing overflow boundaries in integer math; money findings with no unit basis recorded; a test that round-trips `0.1` through the comparator (there must be one, and it must pass exactly).

**Phase to address.** P-Oracle (exact decimal comparator as a shared util, unit-tested to death), P-Witness (witness uses only the exact comparator). Verify: comparator unit tests cover `0.1+0.2` shapes, int64 boundary strings, exponent notation, and trailing-zero canonicalization; fuzz-ish table of hostile echoes never panics.

---

### Pitfall 5 — Honesty trap: claiming "invariant violated" without an acceptance/effect witness (the v9 mass-assignment lesson, again)

**What goes wrong.** The oracle sees the breaching probe *accepted* (2xx) and immediately files a Firm finding. But acceptance is not effect: the value may have been coerced (Pitfall 1), dropped silently (unknown-field stripping — the exact v9 mass-assignment trap, where the field was accepted by the parser but never *effective*), applied to a different object than intended, or rejected at commit time after a 200 at the API layer (async validation). v9's shipped honesty contract already resolved this shape: **no High without an effectiveness witness** — mass-assignment required the v5 userC-triad to prove the injected field actually persisted and took effect; reflection-only shipped `Degraded` (PROJECT.md, v9.0 MASSASGN-01).

**Why it bites THIS project.** Typed invariants FEEL more objective than mass-assignment ("-1 quantity is just wrong"), so the temptation to file on acceptance alone is stronger. But the FP data says otherwise: DAST false positives overwhelmingly come from inferring server behavior from superficial signals; the reason proof-based DAST products market "proof" as their differentiator is precisely that acceptance-without-effect is unreliable ([Invicti — proof-based scanning](https://www.invicti.com/blog/web-security/proof-based-scanning-technology/)). A v11 that files "negative price accepted" on a 200 alone is one noisy report away from users adding the family to their ignore-list — the credibility death v2–v10's honesty contract was built to avoid.

**How to avoid.**
- **Witness ladder, enforced in the finding type.** Firm requires: (1) differential guard passed (baseline behaves, breach diverges); (2) acceptance witness (2xx + semantic success, not an error page with a 200); (3) effect witness — the breaching value observed *as itself* (exact comparator, Pitfall 4) in an immediate echo or a subsequent read-back GET. Missing (3) ⇒ `Degraded: no-effect-witness`; missing (2)/(1) ⇒ no finding at all (accepted-both / rejected-both / error-both ⇒ silence, per the LOCKED oracle rule).
- **Read-back is read-safe.** The witness GET is a plain read through the harness — cheap, idempotent ([RFC 9110 §9.2.2 — GET is idempotent by definition](https://datatracker.ietf.org/doc/html/rfc9110#section-9.2.2)), and already the v2/v9 pattern. Design probes so the created/updated object is re-readable (own-created object, known ID from the create response).
- **CWE honesty in the binding.** Findings bind CWE-20 (Improper Input Validation) with the concrete child where it fits — CWE-1284 (Improper Validation of Specified Quantity in Input) for quantity/amount probes, CWE-681 (Incorrect Conversion between Numeric Types) when the evidence shows a conversion artifact ([CWE-20](https://cwe.mitre.org/data/definitions/20.html), [CWE-1284](https://cwe.mitre.org/data/definitions/1284.html), [CWE-681](https://cwe.mitre.org/data/definitions/681.html)). Never bind a child CWE the evidence doesn't support.
- **Firing negative control per invariant class** (numeric-bound, non-negative money, enum, role-gated, cross-field): a fixture endpoint that *enforces* the invariant MUST produce zero findings while the detector is provably live (the paired violating fixture fires). v7/v8/v9 all shipped this; v11 does not get an exemption.

**Warning signs.** A finding whose evidence section has status codes but no stored-value proof; `Firm` findings issued on single-request flows with no read-back; severity High on echo-only evidence; a negative-control fixture that "passes" because the detector never actually probed it (control must FAIL LOUD when the detector is silent — assert probe counts, not just absence of findings).

**Phase to address.** P-Witness (effect-witness machinery + severity ladder), P-Close (negative controls + coverage table). Verify: v9-style audit — grep every Firm finding constructor for a witness field; the no-witness path compiles to `Degraded` only.

---

### Pitfall 6 — Inferred-invariant overfitting: Daikon-style noise in a black-box setting

**What goes wrong.** Someone proposes "learning" invariants from observed traffic: field `age` always 18–99 in responses ⇒ infer bound; `status` only ever `active`/`pending` ⇒ infer enum; `total == sum(items)` in the last 50 orders ⇒ infer cross-field equality. This is dynamic invariant detection — Daikon, the field's reference system, reports only *likely* invariants: properties true **over the observed traces**, which may be coincidental, redundant, or artifacts of an unrepresentative test suite; the Daikon literature is explicit that reported invariants are "likely" precisely because trace-based inference cannot distinguish true specification from observed accident ([Ernst et al., *The Daikon system for dynamic detection of likely invariants*, Science of Computer Programming 68(1), 2007](https://dl.acm.org/doi/10.1016/j.scico.2007.01.015)). In a black-box crawler the traces are far sparser than Daikon's instrumented runs — crawl traffic is a tiny, adversarially-uncontrolled sample — so the overfitting is strictly worse: an inferred "enum" of size 2 from 3 observations will FP on the first legitimate third state.

**Why it bites THIS project.** v6/v10 already *recover* schemas from observed surface; the next instinctive step is recovering *constraints* the same way. But schema recovery answers "what shapes exist" (existential, safe to under-approximate) while invariant inference answers "what values are legal" (universal, dangerous to over-approximate from samples). Shipping trace-inferred invariants as probeable constraints would invert the FP-guard: the oracle would be testing the server against OUR sampling noise.

**How to avoid.**
- **v11 hard rule: invariants come from user declarations or spec/schema derivations ONLY** (OpenAPI `minimum`/`maximum`/`required`/`enum`, WSDL/XSD facets, user config). PROJECT.md already locks this: "honest `Unavailable` when neither a spec nor a declaration exists, never a false clean." Trace-inferred constraints do not become probe targets in v11.0 — if surfaced at all, they are informational `Degraded` notes labeled as observed-behavior, never violations.
- **If inference is ever prototyped (post-v11):** Daikon mitigations translate directly — require N independent observations (Daikon's confidence is a function of samples), suppress trivially-implied/redundant invariants (Daikon ships redundancy filters), and treat every inferred invariant as falsifiable-by-one-counterexample (one observed legitimate breach retires it permanently). But that is a research milestone, not this one.
- **Guardrail in review:** any PR adding an invariant whose provenance field is `Observed`/`Inferred` and whose probe path can emit a `Firm` finding is an automatic reject.

**Warning signs.** An `Inferred` provenance variant appearing in the invariant record type; enum constraints with no spec citation; "learned bounds" in the coverage table; findings that cite crawl traffic as their authority.

**Phase to address.** P-Sourcing (provenance enum: `Declared | SpecDerived` only; anything else can't construct a probe). Verify: type-level check — the probe constructor requires a spec/declaration citation; a unit test asserts no path from recovery output to a probeable invariant.

---

### Pitfall 7 — State pollution: invariant probes create junk in the target (read-safe posture at risk)

**What goes wrong.** Typed-invariant probes are *writes*: POST/PUT/PATCH bodies carrying breaching values. Even when the target correctly rejects the breach, the **baseline control succeeds** — every endpoint under test gets at least one legitimate object created (`order-EVO-a1b2`, `item quantity=1`). Multiply by endpoints × fields × boundary values × identities and a scan leaves dozens to hundreds of junk objects in the target: phantom orders, inventory adjustments, $0.00 invoices. Worse, some breaching probes that *should* be rejected succeed into half-applied state (object created with the valid fields, breaching field defaulted) — indistinguishable junk that looks legitimate to the target's users. OWASP's business-logic testing guidance assumes a test environment; real users run scanners against staging AND production ([OWASP WSTG — business logic testing](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/10-Business_Logic_Testing/README)).

**Why it bites THIS project.** "Black-box/read-safe" is a held invariant; v10 resolved protocol mutation as `PolicyBlocked` precisely because mutation campaigns are destructive. Typed invariants sit on the boundary: the *detection* requires a write, but the write is a valid, well-formed business operation. The per-family read-safe decision is explicitly deferred to phase-discuss (PROJECT.md: "probe-only vs opt-in destructive tier, recorded in CONTEXT") — which makes this the pitfall most likely to be decided badly under schedule pressure.

**How to avoid.**
- **Idempotent, self-identifying probes.** Every probe object carries a unique, greppable marker (run-scoped token, the v8 `MintedToken` pattern) in a free-text field the endpoint accepts — so target owners can find and purge probe artifacts, and OUR read-back witness can distinguish our object from a coincidental real one.
- **Minimize write count by construction.** One baseline create per endpoint per identity (reused as the witness anchor for all field probes on that endpoint — update-in-place on our own object rather than create-per-probe where the API supports it); boundary probes that get rejected leave no state by definition. The probe matrix (Pitfall 11) is capped by the existing harness budget; state-creation is an additional budget axis worth surfacing in coverage output (`objects_created: N`).
- **Prefer probe endpoints that are naturally reversible**, and order probes so the effect witness (GET) runs immediately after each accepted breach — a Firm finding should never depend on an object whose state we didn't re-read.
- **Cleanup tier is opt-in and honest.** If cleanup-on-completion ships, it goes through the same gated harness (DELETE is a `DESTRUCTIVE_METHOD`), is off by default, and its coverage table says `cleanup: PolicyBlocked` when disabled — never a silent background deletion pass. Cleanup that fails must not mask the finding.
- **The CONTEXT decision must name the tier.** Record at phase-discuss: default = probe-only writes to objects we create ourselves; anything beyond (probing pre-existing real objects, cancel/refund flows, inventory-decrementing endpoints) = opt-in destructive tier behind the existing destructive gate.

**Warning signs.** Probe paths issuing POST/PUT without a marker token; create-per-field-probe fan-out; findings on objects the scanner didn't create; a scan report with no created-object count; cleanup code issuing DELETE outside the harness.

**Phase to address.** P-Sourcing/P-Oracle boundary (marker-token probe envelope — likely its own early phase item since every probe depends on it), destructive-tier decision recorded in CONTEXT at phase-discuss. Verify: integration fixture counts target-side objects before/after a run; coverage output reports the count.

---

### Pitfall 8 — Destructive-gate interaction: which probe classes must STAY `PolicyBlocked`

**What goes wrong.** The pressure of "make the family fire" pushes probe classes through the destructive gate that should stay blocked: (1) probing **pre-existing real objects** (PUT/PATCH to IDs enumerated from list endpoints — mutating data the scanner doesn't own); (2) **money-moving endpoints** — checkout-commit, payment, transfer, refund, subscription-change — where even a *correctly rejected* negative-amount probe can have side effects (fraud-scoring, card pre-auth, rate-limit lockout, ledger entries on the success baseline); (3) **DELETE-adjacent invariants** (`quantity=0` ⇒ auto-delete semantics in some APIs); (4) **cross-field consistency probes on workflows with commit semantics** (e.g., `discount > total` on a live cart checkout — this edges toward the explicitly-scoped-OUT workflow-bypass family). v8 set the precedent: method-gated XXE shipped as honest `PolicyBlocked` rather than weakening the gate; v10 shipped `mutate=PolicyBlocked` for protocol mutation campaigns.

**Why it bites THIS project.** The v11 differential oracle NEEDS a successful baseline write per endpoint, so "everything is PolicyBlocked" kills the family and "nothing is" kills read-safety. The line must be drawn per probe class, mechanically, in the harness's existing `scope→method→destructive→budget→rate` chain — not as detector-side judgment calls that drift.

**How to avoid.**
- **Blocked-by-default classes (stay `PolicyBlocked` in v11):** probes against IDs not created by the current run; endpoints matching a declared money-movement list (config-denylist + conservative path heuristics: `/checkout`, `/payment`, `/transfer`, `/refund`, `/billing`) unless the user explicitly declares invariants for them (declaration = informed consent); any probe whose witness requires a second mutating step (commit/confirm); anything on `DESTRUCTIVE_METHODS` (the gate already handles this — don't add detector-side exceptions).
- **Permitted class:** create-with-baseline on collection endpoints + update-own-object probes, both marked, both through the full gate chain. The gate stays the ONLY enforcement point (extend-never-bypass); the detector expresses probe class in the request metadata and the harness maps class→allow/block.
- **Honest coverage rows.** Each blocked class appears in the per-family coverage table as `PolicyBlocked` with the gate named — same honesty shape as v8's method-gated XXE row. A user who needs payment-endpoint invariants opts in via declaration; the table then flips that row, audibly.
- **Never weaken the gate to fire a control.** If the negative-control fixture needs a blocked class, the fixture runs under the test-only bypass (the v6–v10 `test-bypass` discipline), never under a loosened production gate.

**Warning signs.** Detector code checking `cfg`/flags to decide whether to respect the destructive gate; probe paths that fabricate IDs from list responses; a coverage table with no `PolicyBlocked` rows (suspicious completeness); money-path regexes hardcoded in the detector instead of the gate config.

**Phase to address.** P-Foundation (probe-class taxonomy plumbed through the harness metadata), phase-discuss CONTEXT (money-movement denylist contents). Verify: send-monopoly scan extended to the new detector module with a per-family firing negative control under `test-bypass`; gate unit tests assert each blocked class.

---

## Technical Debt Patterns

| Shortcut | Immediate Benefit | Long-term Cost | When Acceptable |
|---|---|---|---|
| Treat HTTP 200 as "accepted" | Oracle ships a milestone early | Systematic FPs on every clamping/coercing endpoint (Pitfall 1); family ignored forever | never |
| f64 comparison for money/quantity | serde_json default, zero code | Witness unsound exactly on money fields (Pitfall 4); missed + phantom violations | never — the exact comparator is ~40 lines |
| Infer enums/bounds from crawl traffic | "Works with no spec" | Daikon noise at black-box sample sizes (Pitfall 6); violates the locked sourcing rule | only as non-probeable `Degraded` observation notes |
| One global invariant per field name (`price` everywhere) | No per-endpoint bookkeeping | Cross-endpoint FPs (same name, different semantics); role-gating invisible (Pitfall 3) | never — invariants are (endpoint, field, role-set) triples |
| Skip the baseline control when the endpoint "looks idempotent" | Halves request count | Differential guard collapses — accepted-both FPs return | never |
| Probe pre-existing objects instead of creating own | No state pollution from creates | Mutates user data; destructive-gate violation (Pitfalls 7–8) | never in v11; opt-in destructive tier later, if ever |

## Integration Gotchas

| Integration | Common Mistake | Correct Approach |
|---|---|---|
| OpenAPI schemas | Treating `type: number`/`integer` + `minimum` as complete; ignoring `exclusiveMinimum`, `nullable`, `oneOf`/`anyOf` branches, `default:` | Boundary probes honor exclusive bounds; `nullable` fields get an explicit null-probe class (null accepted ≠ violation if `nullable: true`); default-bearing fields never probed for requiredness |
| JSON numbers | Parsing echoes through f64 (serde default) | Exact decimal-string comparator (Pitfall 4); RFC 8259 §6 precision limits respected at int64 boundaries |
| gRPC-Web / proto3 | Treating an echoed `0`/absent scalar as "stored the breach" — proto3 implicit presence can't distinguish unset from zero ([protobuf.dev — field presence](https://protobuf.dev/programming-guides/field_presence/)) | Numeric-bound witnesses on proto3 non-optional fields are `Degraded` unless the field is `optional` (explicit presence) or the echo is a non-default breaching value |
| SOAP/XSD facets | Assuming XSD `minInclusive` is enforced because declared | Same differential rule — declaration is the invariant source, the probe still needs the witness; SOAP faults (500) count as rejection, not error-both, only when the fault is schema-typed |
| Role/identity config | Running invariant probes only as the primary identity | Role-gated classes require the v5 triad; single-identity runs cap those classes at `Degraded` |
| Target rate limits | Boundary matrix × read-back doubles request pressure silently | Probe matrix and witnesses count against the harness budget axis; coverage table reports throttled/deferred probes as `NotObserved`, never as enforced |

## Performance Traps

| Trap | Symptoms | Prevention | When It Breaks |
|---|---|---|---|
| Probe-matrix explosion (endpoints × fields × boundary-values × identities) | Scans balloon from minutes to hours; budget exhausts before coverage | Per-endpoint field cap (probe declared/spec'd constrained fields only — unconstrained fields have no invariant to breach, zero probes); reuse one baseline object per endpoint | Large recovered specs (500+ operations) with triad identities |
| Read-back witness doubling writes→reads | Rate gate saturates; witness GETs queue behind probes | Witness batching: probe phase then witness phase per endpoint; immediate GET only for Firm candidates | Rate-limited targets (the v8 SSRF/OAST budget lessons apply) |
| Enum cardinality × cross-field pairs | O(n²) cross-field consistency probes | Cross-field invariants only from explicit declaration/spec (`if/then` schema); never enumerate field pairs | Configs declaring consistency over 20+ field schemas |
| Comparator on huge numeric strings | Pathological echoes (1 MB of digits) stall the exact comparator | Cap compared digit length (already inside `MAX_INJECTION_BODY_BYTES`); over-cap ⇒ `Degraded: unparseable-echo` | Hostile/novel targets |

## Security Mistakes (scanner-side, domain-specific)

| Mistake | Risk | Prevention |
|---|---|---|
| Unchecked int parse/cast of target echoes (v7 char-boundary panic shape, numeric edition) | Scanner panic mid-run on hostile input | Checked parse everywhere in the oracle; fuzz-table unit test of hostile echoes |
| Probing money-moving endpoints with breaching amounts | Real financial side effects; fraud lockouts; legal exposure | `PolicyBlocked` class + denylist (Pitfall 8); declaration-gated opt-in only |
| Baseline creates without run-scoped markers | Probe artifacts indistinguishable from real data; target can't purge; witness can attach to a coincidental real object | v8 `MintedToken`-pattern marker in every created object |
| Detector-side gate bypass flags | Send-monopoly erosion; destructive probes outside `scope→method→destructive→budget→rate` | All probes through the harness; sec-regression scan extended to the new module with firing `test-bypass` control |
| Breaching values in URL query strings of shared/cached endpoints | Breaches logged/cached/cdn-poisoned at intermediaries | Body-bound probes preferred; query-param probes only on authenticated, no-cache-marked endpoints |

## UX Pitfalls

| Pitfall | User Impact | Better Approach |
|---|---|---|
| `Unavailable` rendered like "no findings" (false clean) | User believes invariants were checked | Coverage table row: `invariants: Unavailable — no spec/declaration` is visually distinct from `0 violations` (PROJECT.md locked: never a false clean) |
| `Degraded` vs `Firm` ladder unexplained | Users either over-trust Degraded or ignore it | Finding body names the missing witness (`no-effect-witness`, `role-triad-unavailable`, `coerced`) in one line |
| Coverage table hiding `PolicyBlocked` rows | Family looks fully capable | Blocked classes listed with the gate named (v8 method-gated XXE precedent) |
| CWE-20 on every finding | Triage tools can't route | Concrete child CWEs (1284/681) where evidence supports them (Pitfall 5) |
| Findings without probe provenance | User can't tell spec-derived from declared | Every finding cites its invariant's provenance + citation (spec path or config key) |

## "Looks Done But Isn't" Checklist

- [ ] **Differential oracle:** Often missing the accepted-both / rejected-both / error-both silence rule — verify a fixture where baseline ALSO fails produces zero findings.
- [ ] **Clamp detection:** Often missing the two-distinct-breach sentinel test — verify `max+1` and `max+1000` echoing identically suppresses the finding.
- [ ] **Effect witness:** Often "implemented" as echo-only — verify Firm requires stored-value read-back (or immediate exact echo) and echo-only paths emit `Degraded`.
- [ ] **Money comparator:** Often f64 under the hood — verify the `0.1+0.2` table test and an int64-boundary string test exist and pass.
- [ ] **Role-gated fields:** Often probed single-identity — verify the triad path and the single-identity `Degraded` cap both have tests.
- [ ] **Negative controls:** Often assert "no findings" only — verify controls ALSO assert probe counts (a silent detector must fail the control).
- [ ] **State accounting:** Often unmeasured — verify the run reports objects created and every created object carries the run marker.
- [ ] **PolicyBlocked rows:** Often omitted from coverage — verify blocked classes (pre-existing objects, money-moving endpoints, DESTRUCTIVE_METHODS) each appear with the gate named.
- [ ] **Unavailable honesty:** Often rendered as empty success — verify no-spec targets produce the `Unavailable` coverage row, not a clean report.
- [ ] **Send-monopoly scan:** Often not extended to the new detector dir — verify the recursive scan's required-file list includes the new module and its `test-bypass` control fires.

## Recovery Strategies

| Pitfall | Recovery Cost | Recovery Steps |
|---|---|---|
| Clamp-FP shipped to users (Pitfall 1) | HIGH | Re-classify findings via stored evidence; add sentinel-asymmetry rule; re-run controls; document the FP class in coverage notes |
| f64 witness unsound (Pitfall 4) | MEDIUM | Swap in exact comparator behind the same witness API; re-validate open money findings; add comparator table tests |
| Trace-inferred invariants probed (Pitfall 6) | MEDIUM | Restrict probe constructor to `Declared\|SpecDerived`; demote inferred items to observation notes; audit issued findings |
| State pollution discovered post-scan (Pitfall 7) | MEDIUM (target owner: HIGH) | Provide marker-token list to target owner for purge; add markers + create-count accounting before next run |
| Gate bypass in detector (Pitfall 8) | HIGH | Revert bypass; route through harness; extend sec-regression scan so the shape can't recur silently |
| Role-FP from single-identity probing (Pitfall 3) | LOW | Cap role-gated classes at `Degraded` without triad; re-run with triad configured |

## Pitfall-to-Phase Mapping

Suggested v11 phase names (final mapping follows ROADMAP.md): **P-Foundation** (probe envelope, harness metadata, gates), **P-Sourcing** (invariant provenance + spec derivation), **P-Oracle** (differential engine + comparator), **P-Witness** (effect witness + severity ladder), **P-Close** (coverage table, negative controls, sec-regression extension).

| Pitfall | Prevention Phase | Verification |
|---|---|---|
| 1 — Silent coercion/clamping | P-Oracle | Clamping fixture ⇒ zero findings + `coerced` note; sentinel-asymmetry test |
| 2 — Optional/required & format confusion | P-Sourcing, P-Oracle | Defaulted-field + 3-state-enum fixtures FP-free; provenance required to construct probes |
| 3 — Role-dependent validation | P-Oracle, P-Sourcing | Triad fixture fires only under unprivileged identity; single-identity ⇒ `Degraded` |
| 4 — Float/decimal money traps | P-Oracle (comparator), P-Witness | `0.1+0.2` + int64-boundary table tests; hostile-echo fuzz table never panics |
| 5 — No effect witness (v9 lesson) | P-Witness, P-Close | Every Firm constructor requires witness field; no-witness ⇒ `Degraded`; per-class firing controls |
| 6 — Daikon overfitting | P-Sourcing | Probe constructor rejects `Inferred` provenance (type-level); recovery-output→probe path absent |
| 7 — State pollution | P-Foundation (markers), phase-discuss CONTEXT | Before/after object count on fixture; all creates carry run marker; count in coverage output |
| 8 — Destructive-gate interaction | P-Foundation, P-Close | Blocked-class gate unit tests; sec-regression scan extended + `test-bypass` control fires |

## Sources

External (primary, verified 2026-07-20):
- [Ernst et al., *The Daikon system for dynamic detection of likely invariants*, Science of Computer Programming 68(1), 2007](https://dl.acm.org/doi/10.1016/j.scico.2007.01.015) — invariants are *likely*, trace-dependent; overfitting is intrinsic. (HIGH: peer-reviewed, field reference)
- [OWASP WSTG — Test Business Logic Data Validation (WSTG-BUSL-01)](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/10-Business_Logic_Testing/01-Test_Business_Logic_Data_Validation) + [Business Logic Testing overview](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/10-Business_Logic_Testing/README) — boundary/format/logic validation taxonomy. (HIGH: vendor-neutral standard)
- [PortSwigger Web Security Academy — Business logic vulnerabilities](https://portswigger.net/web-security/logic-flaws) — unconventional input must have *effect*; trust-in-client-controls flaw class. (HIGH: practitioner reference)
- [Goldberg, *What Every Computer Scientist Should Know About Floating-Point Arithmetic*, ACM Computing Surveys 23(1), 1991](https://dl.acm.org/doi/10.1145/103162.103163) — binary FP cannot represent most decimal fractions. (HIGH: canonical)
- [RFC 8259 §6 — JSON numbers](https://datatracker.ietf.org/doc/html/rfc8259#section-6) — implementation range/precision limits. (HIGH: standard)
- [RFC 9110 §9.2.2 — Idempotent methods](https://datatracker.ietf.org/doc/html/rfc9110#section-9.2.2) — GET idempotence (witness read-safety); POST not idempotent. (HIGH: standard)
- [Stripe API docs — zero-decimal currencies](https://docs.stripe.com/currencies#zero-decimal) — minor-unit/currency-exponent reality. (MEDIUM-HIGH: vendor doc, representative of payment-API conventions)
- [protobuf.dev — field presence](https://protobuf.dev/programming-guides/field_presence/) — proto3 implicit-presence zero-vs-unset ambiguity. (HIGH: official spec doc)
- [CWE-20](https://cwe.mitre.org/data/definitions/20.html), [CWE-1284](https://cwe.mitre.org/data/definitions/1284.html), [CWE-681](https://cwe.mitre.org/data/definitions/681.html) — finding bindings. (HIGH: MITRE)
- [Invicti — proof-based scanning](https://www.invicti.com/blog/web-security/proof-based-scanning-technology/) — industry acknowledgment that acceptance-without-proof drives DAST FPs. (MEDIUM: vendor marketing, used only for the FP-motivation claim)

Internal (repo, verified 2026-07-20):
- `.planning/PROJECT.md` — v11.0 scope (typed invariants only), v9 MASSASGN-01 honesty contract (no High without effectiveness witness), locked sourcing rule ("honest Unavailable … never a false clean").
- `.planning/research/v10/PITFALLS.md` — harness gate chain `scope→method→destructive→budget→rate`, `PolicyBlocked` precedent, send-monopoly scan discipline, `test-bypass` firing controls.

Unknowns stated honestly: (1) no primary-source measurement of clamp-vs-reject prevalence across real APIs was found — Pitfall 1's ranking as #1 is grounded in the effect-vs-acceptance principle, not survey data [INFERENCE]; (2) whether v11 probes SOAP/gRPC-Web recovered surface in-scope or HTTP-first is a roadmap call — pitfalls here are adapter-agnostic but proto3 presence (Pitfall: Integration Gotchas) only bites if gRPC-Web is in the probe matrix.

---
*Pitfalls research for: v11.0 typed-invariant business-logic detection*
*Researched: 2026-07-20*
