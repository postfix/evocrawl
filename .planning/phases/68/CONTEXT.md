+++
phase = 68
phase_type = "implementation"
hard_bar = true
security_relevant = true
design_fork = true
design_fork_id = "cross-field-solver"
requirements = ["BIZLOGIC-06", "BIZLOGIC-07"]
prev_summary = ".planning/phases/67/SUMMARY.md"
+++

# Phase 68 — CONTEXT (discuss)

**Goal:** Replace the last two reserved bizlogic family detectors (`enum-role` +
`cross-field`) with REAL oracles. Lands the v5 identity differential (role-gated)
and the cross-field family (the one genuine design fork).

**Requirements:** BIZLOGIC-06 (enum + role-gated), BIZLOGIC-07 (cross-field).

## What P67 left us (the reusable substrate — re-verified at HEAD)

- **`probe::differential_probe`** — the FP-guarded differential: two stability
  baselines (`inject/differential.rs::is_stable`) + two DISTINCT breach sentinels,
  classified by the **4-way acceptance matrix + sentinel-asymmetry**. Fire iff
  baseline accepted+stable ∧ breach-A accepted ∧ breach-B accepted ∧
  `normalized(breach_A) != normalized(breach_B)`. Both numeric oracles compose it.
- **`probe::ProbeSpec { field, locus_kind, base_body, in_bounds, breach_a, breach_b,
  boundary_desc }`** — the carried spec keyed by `(method, url, locus.key())` via a
  detector-side `Mutex<HashMap>` side-channel (the surface is NOT in `run()`).
- **`probe::build_candidate`** — materializes a `Candidate` with
  `Locus::QueryParam(name)` (query) or `Locus::JsonBody { base, path:[field] }` (body).
- **`dec::Dec`** — exact-decimal (sign/digits/scale); `parse`/`cmp_exact`/`add`/
  `is_negative`/`from_i64`/`to_canonical_string`. Integer boundary arithmetic is i128.
- **`FamilyBudgets`** — per-family reserved probe+witness `EnumBudget` partitions
  (4 families; `probe_budget(family)` / `witness_budget(family)`). The probe engine
  spends probes through a `spend_probe` closure; witnesses through `harness.observe`.
- **`honest_status(precondition_absent, policy_blocked, degraded, fired)`** — the ONE
  shared impl in `capability.rs`; precedence: Unavailable > PolicyBlocked > Degraded >
  Supported/NotObserved.
- **`harness.inject` / `inject_as` / `observe`** — the EXISTING doors. `inject` uses
  `self.identity` (owner); `inject_as(identity, …)` uses an explicit identity (the v5
  multi-identity replay door — IDOR uses it); `observe(url)` is GET-only readback.

## BIZLOGIC-06 — enum + role-gated (two subclasses, ONE detector)

The `EnumOrRole` kind carries a constraint that is EITHER `{"allowed":[…]}`
(enum-allowlist) OR `{"roles":[…]}` (role-gated). One `EnumRoleDetector` handles both,
discriminated by which key the constraint carries.

### (a) Enum oracle — standard value differential (NO identities needed)

The field has an `allowed` allowlist. The probe reuses `differential_probe` UNCHANGED:

- **Baseline:** an in-enum value (the first `allowed` member) — accepted.
- **Breach A/B:** two DISTINCT out-of-enum sentinels. Self-identifying, deterministic,
  SEC-13-hygienic (no captured secret/PII): `"zzz-evocrawl-enum-A-<n>"` +
  `"zzz-evocrawl-enum-B-<n>"` (prefix-tagged; the `<n>` is an `AtomicUsize` counter so
  two breaches are guaranteed DISTINCT even if the server normalizes). Both MUST be
  verified NOT in `allowed` (exact string compare).
- **Locus:** query param if a `RestParam` named `field` has `location=="query"`; else
  JSON-body if the op has a request body; else the candidate is dropped (no locus ⇒ no
  probe target ⇒ honest silence, not a false clean).
- **Violation ⇒ Tentative** (acceptance-only; Firm needs the destructive-gated readback,
  v11.x — [FLAG:read-only-firm-bar]). **CWE-20** (improper input validation).

This is a REAL oracle — the same 4-way matrix + sentinel-asymmetry guard that proved
the numeric engine. No new machinery.

### (b) Role-gated oracle — v5 identity differential

The field has a `roles` constraint (e.g. `["admin"]`): only an authorized role may set
it. The violation: an UNAUTHORIZED identity's field-setting request is ACCEPTED.

**[FLAG:role-degraded] — CONFIRMED.** The bizlogic `Detector::run(candidate, harness)`
contract gives the detector ONE candidate + the harness. The harness's `self.identity`
is the owner. The v5 identity differential needs a SECOND, lower-privilege identity —
exactly the `--idor-*` second identity `main.rs` builds (`idor_second`, line 515) and
passes to `IdorDetector::new(others, …)`. 

- **Single-identity baseline (the default — no `--idor-*` flags):** the detector has NO
  second identity ⇒ it CANNOT run the cross-role differential ⇒ **Degraded** (mirrors
  the v5 single-row honesty: "IDOR needs a second identity; without one, IDOR is a
  no-op" — `main.rs:699-704`). The role-gated candidates are RECORDED (`has_surface =
  true`) so the coverage row is NOT `Unavailable` (the invariant WAS sourced); it is
  `Degraded` ("role-gated differential needs a second identity (--idor-*); single-
  identity scan ⇒ Degraded"). This is honest — never a false clean, never a false fire.
- **Multi-identity (`--idor-*` ⇒ `idor_second` present):** the detector's constructor
  accepts the extra identities (`Vec<Arc<Identity>>`, Arc-cloned from `idor_second`
  before `main.rs:751` consumes it). The role differential:
  1. **Owner baseline:** `harness.inject(candidate, <a value in roles>)` → must be
     accepted (the owner IS authorized).
  2. **Breach (lower-priv identity):** `harness.inject_as(other, candidate, <same value
     in roles>)` → if ACCEPTED (2xx), the unauthorized identity can set the role-gated
     field = privilege escalation / role-gate bypass.
  3. **Sentinel-asymmetry:** if a SECOND extra identity is available, two distinct
     lower-priv identities both accepted with distinct responses ⇒ effective (not
     coerced). With only ONE extra identity, the breach is acceptance-only ⇒ **Degraded**
     (Tentative severity; the differential holds but sentinel-asymmetry needs two).
  
  This uses the EXISTING `inject_as` door — **no new send token**. The probes spend the
  `enum-role` probe partition (same `FamilyBudgets`).

**The `roles` constraint is the allowlist of authorized role-values for the field; the
differential asks "can a non-owner identity set it?".** This is the v5 BFLA shape
(read-only lower-privilege) translated to a field-value oracle through `inject_as`.

## BIZLOGIC-07 — cross-field (the design fork)

### [FORK:cross-field-solver] — RESOLVED IN-BAND (typed gate_result recorded)

**Decision: solver-free declaration-driven typed-AST eval — FULL oracle, NOT Degraded.**

RESTest uses Choco CSP (banned heavy crate). EvoCrawl resolves toward a solver-free
declaration-driven comparator. The FP risk analysis:

- The relation is **DECLARED** by the user (`--invariants`) — the user TOLD us the
  invariant exists. This is NOT inference (BIZLOGIC-08 anti-feature). Declaration =
  opt-in consent to probe.
- The violation is **EXACT** — integer/decimal arithmetic (the `dec` module + i128)
  VERIFIES the constructed breach values violate the relation before the probe fires.
  No f64, no guess.
- The **4-way acceptance matrix + sentinel-asymmetry guard** kills the classic FPs:
  coerced/clamped responses (both breaches echo identically ⇒ silence), rejected-both
  (server validates ⇒ silence), error-both (⇒ silence). Only baseline-accepted +
  both-breaches-accepted + sentinel-asymmetric ⇒ fire.
- The probe reuses `differential_probe` UNCHANGED (single-field value substitution into
  a body skeleton) — see the construction below.

**FP risk verdict: ACCEPTABLE** (LOW, not MEDIUM). The declaration + exact-eval +
sentinel-asymmetry stack makes a false fire require the server to (a) accept a
declared-relation violation, (b) accept TWO distinct violations, AND (c) respond
distinctly to both — while the baseline (valid relation) is also accepted. That
combination is a genuine server defect, not noise. **Ship the FULL oracle.** (If a
future campaign shows FP, the cross-field family can be demoted to Degraded in v11.x
by gating the `Violation` arm — but the code ships full now.)

### Cross-field probe construction (reuses differential_probe — single-field substitution)

The insight: a cross-field relation `quantity * unitPrice == totalPrice` names an
**output field** (totalPrice) determined by **input fields** (quantity, unitPrice). The
oracle fixes the inputs at valid values and varies ONLY the output field:

- **base body:** `{"quantity":2,"unitPrice":10,"totalPrice":20}` (valid: 2*10=20), built
  from `request_body_schema` (the P66 carrier — `RestOperation.request_body_schema`) or a
  minimal body with the relation's fields if the schema is absent.
- **path:** `["totalPrice"]` — the output field. `differential_probe` injects the payload
  string here, overwriting just totalPrice; quantity/unitPrice stay fixed.
- **baseline:** `"20"` (the exact-integer-evaluated valid output: `2*10`).
- **breach A:** `"999"` (violates: `2*10 ≠ 999` — i128-verified).
- **breach B:** `"888"` (DISTINCT violation: `2*10 ≠ 888` — i128-verified).

For an inequality `endDate >= startDate`: base = `{"startDate":"2024-01-01",
"endDate":"2024-12-31"}`; path=`["endDate"]`; baseline=`"2024-12-31"` (valid);
breach A/B = two DISTINCT dates BEFORE startDate (`"2023-01-01"`, `"2022-06-15"`). The
ordering violation is structural (obvious calendar ordering — no arithmetic needed).

### The typed-AST relation parser (solver-free; integer/decimal-exact)

Parse the declared `relation` string into a small enum. Supported shapes (the common
RESTest/EvoCrawl cases):

- **Equality:** `<expr> == <field>` | `<field> == <expr>` where `<expr>` is a product or
  sum of field refs and integer literals (`a * b`, `a + b`, `a * b + c`, `2 * a`).
  Operators: `*`, `+`, `-`. Evaluated with i128 (integer) or `dec::Dec` (decimal).
- **Inequality:** `<fieldA> <op> <fieldB>` where `<op>` ∈ `{>=, <=, >, <, ==, !=}`.
  Numeric (i128/dec) OR structural-date (ISO `YYYY-MM-DD` lexicographic — a valid
  ordering oracle for date fields, declaration-driven).

**Unparseable ⇒ family `Unavailable` (never a guess):** if the relation has an operator
the parser doesn't recognize (`/`, `%`, a function call, `&&`, regex), or references a
field not in the body schema, or the output field can't be identified, the oracle drops
that candidate and the family reports honestly (Unavailable if NO candidate parsed;
NotObserved/Degraded if some parsed and some didn't). This is the [FORK] safety valve.

**The eval is used ONLY to verify the constructed breach values** (a compile-time
sanity assertion that `2*10 ≠ 999`), never to evaluate server behavior — the server does
the enforcement; the oracle constructs the violation.

### Body skeleton from the P66 carrier

`RestOperation.request_body_schema: Option<BodyFieldSchema>` (threaded in P66 per
[RT:cross-field-body-shape]). The oracle:
1. Finds the REST op matching the invariant's `(method, path)`.
2. If `request_body_schema` is present + is an object, walks `properties` to find the
   relation's fields and their types (integer/number/string) — used to type the boundary
   corpus (integer vs decimal vs date).
3. If absent, builds a minimal body with the relation's fields at type-appropriate
   defaults (integer ⇒ 1/2, decimal ⇒ "1.00", date ⇒ "2024-01-01"). The differential
   handles acceptance honestly (if the minimal body is rejected, ⇒ silence).

**Body-absent (no `request_body_schema` AND no resolvable fields) ⇒ the candidate is
dropped; if NO cross-field candidate resolves ⇒ family `Unavailable`.** (BIZLOGIC-07 SC3.)

## Coverage rows (the honest-status decisions)

| family       | condition                                      | status        |
|--------------|------------------------------------------------|---------------|
| enum-role    | no EnumOrRole invariant sourced                | Unavailable   |
| enum-role    | enum candidates present, probed, no violation  | NotObserved   |
| enum-role    | enum violation fired                           | Supported     |
| enum-role    | role-gated candidates, single-identity         | Degraded      |
| enum-role    | role-gated candidates, multi-identity, fired   | Supported     |
| enum-role    | mutating-op gated off (PolicyBlocked)          | PolicyBlocked |
| cross-field  | no CrossField invariant sourced                | Unavailable   |
| cross-field  | relation unparseable (no candidate resolved)   | Unavailable   |
| cross-field  | body-absent (no schema + no fields)            | Unavailable   |
| cross-field  | probed, no violation                           | NotObserved   |
| cross-field  | violation fired                                | Supported     |

## Send-monopoly / byte-unchanged (the standing invariants — re-verified)

- **No new send token:** enum probes ride `harness.inject` (the probe engine);
  role-gated multi-identity probes ride `harness.inject_as` (the EXISTING v5 door);
  cross-field probes ride `harness.inject` via `Locus::JsonBody`. The
  `_bizlogic_bypass_direct_send` negative control (P65) already proves the recursive
  `review03` scan covers `bizlogic/**`. The new files add ZERO `reqwest`/`.send`/`.
  execute` tokens.
- **All P68 code is `#[cfg(feature="bizlogic")]`-gated** (the module is gated at
  `detect/mod.rs:84`; the new oracle files live inside it). Default rlib byte-unchanged.
- **`nm` cfg-coverage gate:** add `EnumRoleDetector` + `CrossFieldDetector` to
  `BIZLOGIC_MARKERS` (proves the new symbols are bizlogic-only).
- **No new crate, no new dep.** The parser is hand-rolled (no `nom`/`pest`); arithmetic
  reuses `dec` + i128.
- **`reserved.rs`:** drop `enum-role` + `cross-field` from `RESERVED_FAMILY_CWES` +
  `reserved_detectors()` (now empty — P68 lands the last two). `FAMILY_ENUM_ROLE` +
  `FAMILY_CROSS_FIELD` consts STAY (the real oracles reference them).

## Open questions resolved here (no escalation needed)

1. **[FORK:cross-field-solver]** — resolved: solver-free full oracle (above). FP risk
   LOW; if future evidence contradicts, demote in v11.x. **gate_result: SHIP-FULL.**
2. **[FLAG:role-degraded]** — confirmed: single-identity ⇒ Degraded; multi-identity (via
   `--idor-*` threaded into the constructor) ⇒ full differential. **gate_result:
   CONFIRMED.**
3. **Sentinel-asymmetry with one extra identity** — the role-gated breach with a single
   extra identity is acceptance-only (no second lower-priv identity for the asymmetry
   pair) ⇒ the role-gated finding caps at **Degraded** (Tentative severity). Two extra
   identities ⇒ sentinel-asymmetry possible ⇒ Supported. This mirrors the v5
   userC/trialLow honesty ladder (RT:BLOCKER-2) — no High/Firm without a control.

No `anvil-design-options` escalation needed — both forks resolved in-band.
