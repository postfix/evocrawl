# v12.0 Research — FEATURES dimension: workflow bypass + source-to-sink chain detection

**Project:** EvoCrawl (Rust black-box DAST security crawler/scanner)
**Milestone:** v12.0 — multi-step business-logic: workflow bypass + source-to-sink chains
**Dimension:** FEATURES — how DAST/API-testing tools *detect* these two families + what the
expected behavior is for a black-box single-static-musl Rust DAST
**Researched:** 2026-07-20
**Confidence:** HIGH for the CWE-mapping verdict, the OWASP/PortSwigger/nuclei/CWE primary
sources, and the EvoCrawl substrate dependencies (code-grounded this session). MEDIUM for the
academic-paper characterizations (cited from CWE-840's own reference list, not re-fetched).
LOW for the per-vendor stateful-scanner internals (AppSpider/Invicti) — those vendors publish
marketing, not mechanism; claims marked `[INFERENCE]`.

---

## Executive summary

The two families are the **least-automatable** business-logic subclass — PortSwigger's own
business-logic topic opens with "difficult to detect using automated vulnerability scanners"
\[PS:logic-flaws\]. The honest framing for a black-box single-binary DAST is therefore NOT
"find every workflow flaw" (that needs the business domain) but **"find the subclass whose
oracle shape is app-independent"** — exactly the v11 discipline that made typed invariants
shippable.

1. **Workflow bypass** — the app-independent oracle is *prerequisite-witness*: a privileged
   action that the business flow gates behind a prerequisite step was *accepted without the
   prerequisite*. Concretely, WSTG-BUSL-06 "Testing for the Circumvention of Work Flows"
   \[OWASP:BUSL-06\] enumerates exactly four probes — **step-skip** (jump to N+1), **step-reorder**
   (B before A), **step-replay** (re-submit A), and **step-state confusion** (mutate the
   `status`/`phase`/`step` client param to a future/unauthorized value). The firmness gate is a
   *non-destructive read-back witness*: after the skipped-prerequisite probe, fetch the object's
   state and confirm the privileged transition actually persisted (mirrors v9 mass-assignment
   honesty: no High without proof the field was effective \[PROJECT:v9\]).

2. **Source-to-sink chains** — the app-independent oracle is *deterministic-sentinel surfacing*:
   plant a unique marker at a source endpoint (profile-update / comment / form), then re-observe
   privileged sinks on a LATER request and grep for the marker. This is precisely OWASP WSTG-INPV-14
   "Testing for Incubated Vulnerability" \[OWASP:INPV-14\] — "the attack vector needs to be persisted
   in the first place… once the attack vector was 'recalled' the vector would need to be executed
   successfully". v2 already ships this for the XSS sink (structural DOM re-parse oracle on
   `<img data-evo=MARKER>` materialization \[code:xss\]). v12 generalizes to non-XSS sinks
   (SSRF/cmdi/authz/redirect), reusing the v8 `MintedToken` correlation discipline for the
   **blind-sink** case (sentinel planted at A becomes the URL the target fetches at B → OOB
   callback \[code:oast\]).

**The headline finding (CWE mapping):** PROJECT.md currently says *"CWE-840 business-logic for
workflow bypass is the ONE exception where black-box CAN map it — the violation IS the business
logic"*. **This is contradicted by MITRE's own published mapping rule.** Verified directly:
**CWE-840 is a CATEGORY with mapping status `PROHIBITED`** — *"this CWE ID must not be used to map
to real-world vulnerabilities"*; rationale *"This entry is a Category. Using categories for mapping
has been discouraged since 2019."* \[CWE:840\]. MITRE instead offers **CWE-841 (Improper Enforcement
of Behavioral Workflow)** — a CLASS weakness, mapping status **`ALLOWED`**, whose description is
*exactly* workflow bypass: *"The product supports a session in which more than one behavior must be
performed by an actor, but it does not properly ensure that the actor performs the behaviors in the
required sequence."* \[CWE:841\]. CWE-841 is a `HasMember` child of CWE-840. So the resolution is
**NOT to relax v11's anti-CWE-840 stance** — it is to apply v11's discipline *more strictly*:
workflow-bypass → **CWE-841** (sequence), step-replay → **CWE-837** (Improper Enforcement of a
Single, Unique Action — also an ALLOWED child of CWE-840). No exception needed; v11 was right that
CWE-840 is never mapped, and v12 just uses the right narrower CWE. (OWASP WSTG-BUSL-06 itself
references CWE-840 — but that is OWASP citing the *category* for taxonomy grouping, not a SARIF
mapping. The SARIF-binding discipline belongs to MITRE's rule, not OWASP's prose cross-link.)

Both families land on the v11 honesty spine: **Acceptance-only ⇒ Tentative/Degraded; a Firm finding
needs an effect/acceptance witness** (read-back state confirmation for workflow; marker-surfaced-at-
sink or OOB interaction for chains). Reflection-only ships `Degraded`, never High.

---

## Method

Detection claims cite shipped EvoCrawl code (`file:symbol`, verified this session) OR a primary
external source (URL + quality grade). Each capability row is tagged **black-box observable?**
(what a pure HTTP observer can see, no source, no DB, no broker), the **EvoCrawl substrate** it
lands on (which shipped door / type / detector it composes), and graded HIGH/MEDIUM/LOW.
Table-stakes = Must (the family is incomplete without it); differentiator = Should (real value,
lands if budget allows); honest-coverage / out-of-reach = Defer (an honest `Unavailable`/
`Degraded`/`PolicyBlocked` row, never a silent gap). Anti-features ( things the family deliberately
will NOT do) are called out separately.

Proposed feature composition mirrors shipped precedent: a new off-by-default `bizlogic` extension
(`bizlogic` already gates v11; v12 adds the two new families under the SAME feature OR a sibling
`bizlogic-flow` feature — decision deferred to STACK/ARCHITECTURE). Zero new default-graph crates;
single-static-musl default byte-unchanged (the v10/v11 `nm cfg-coverage` + `cargo-tree` gates).

---

## Family 1 — Workflow bypass (WSTG-BUSL-06)

**The oracle, in one sentence:** a state-dependent privileged action was accepted when its
prerequisite step was skipped / replayed / reordered / its state param was forged — *and* a
non-destructive read-back confirms the privileged transition persisted.

### Source-grounded test enumeration (WSTG-BUSL-06 "Testing Method 3")

OWASP enumerates these probes verbatim \[OWASP:BUSL-06\]:

| Probe | What it does | OWASP wording |
|---|---|---|
| **Step-skip** | Invoke later-stage functionality without completing the prerequisite | "Skipping required workflow steps by directly invoking later-stage functionality" |
| **Step-reorder** | Issue B before A | "Reordering requests to bypass enforced sequence controls" |
| **Step-replay** | Re-submit a completed step (often to double-apply a one-shot effect) | "Replaying or reusing state identifiers across workflow steps" |
| **Step-state confusion** | Mutate the client-carried `status`/`phase`/`step` param to an invalid/future/unauthorized value | "Manipulating status, phase, or step parameters supplied by the client" |

OWASP's canonical examples \[OWASP:BUSL-06\]: *"Triggering order shipment or fulfillment actions
without a confirmed payment step"*; *"Accessing restricted or premium features by directly invoking
activation or enablement endpoints."* PortSwigger's "Users won't always follow the intended sequence"
section \[PS:examples\] gives the operational test: *"use forced browsing to submit requests in an
unintended sequence. For example, you might skip certain steps, access a single step more than once,
return to earlier steps…"* — with the 2FA-bypass lab (login → skip verification page → dashboard)
as the archetype.

### Must-have (table stakes)

| Capability | Black-box observable? | EvoCrawl substrate | Conf | Notes |
|---|---|---|---|---|
| Declare a multi-step flow (ordered step list with per-step request templates + the privileged terminal step) | n/a (operator input) | NEW: a `--workflows <path>` JSON declaration parser, mirroring v11 `--invariants` (`bizlogic/invariants.rs:parse_declarations`) | HIGH | The "expected step order" must come from the operator (v11 sourcing honesty: Declared ONLY). Trace-inferred state machines are an explicit anti-feature (see below). |
| Recover a flow from an OpenAPI/REST spec when one is supplied (operation ordering hints, `step`/`phase` params) | n/a (spec parse) | v6 `OpenApiAdapter` recovered operations + v11 `SpecDerived` invariant source | MEDIUM | Spec-recovery is opportunistic; Declared is the reliable path. |
| Step-skip probe: fire the terminal privileged step on a fresh identity that has NOT run the prerequisite | Yes (one gated send) | one gated `Harness::inject_as` door (`harness.rs:352`); destructive-gated (gate 2, the privileged step is typically POST/PUT/PATCH) | HIGH | The terminal step is state-changing ⇒ `allow_destructive` required; ships `PolicyBlocked` without it (probe never silently skipped). |
| Read-back witness: re-observe the affected object's state to confirm the privileged transition persisted | Yes (one gated GET) | `Harness::observe` (`harness.rs:1013`, already used by v2 stored-XSS re-observation) — GET-only, read-default | HIGH | **The firmness gate.** Without this, acceptance (2xx) alone is a Tentative/Degraded signal (the v11 4-way-matrix FP guard \[code:probe\]: accepted-but-coerced/ignored is the classic business-logic FP). |
| Step-replay probe: re-submit a completed one-shot step | Yes | one gated `Harness::inject_as` | HIGH | Maps to CWE-837 (Single, Unique Action), NOT 841. |
| Step-reorder probe: issue B-then-A vs the declared A-then-B | Yes | two gated sends in declared order vs reversed order | MEDIUM | Differential: did the privileged action fire in the reversed run? |
| Step-state-param forge: mutate `status`/`phase`/`step`/`state` request params to future / unauthorized values | Yes | `Candidate` locus mutation (the v7 injection loci reuse) | MEDIUM | OWASP:BUSL-06 Test Step 5. |
| Honest §9.3 coverage + per-family firing negative control | n/a | v11 `coverage::honest_status` + `capability::CapabilityStatus` 7-status lattice (`capability.rs:28`) | HIGH | Non-negotiable; mirrors every shipped family since v7. |
| SARIF + JSON + NDJSON output with CWE-841 binding (NOT 840) | n/a | v11 `Finding` model (`findings.rs:120`); `cwe: Some(841)` | HIGH | **The CWE-841-not-840 finding.** See the CWE section below. |

### Should-have (differentiators)

| Capability | Black-box observable? | EvoCrawl substrate | Conf | Notes |
|---|---|---|---|---|
| Bounded login-replay door (deferred since v9) — a fresh isolated `Identity` per probe run, so a stale session never contaminates the skip test | n/a (plumbing) | NEW gated door on `Harness` (extend-never-bypass); composes `Identity` isolation (`harness.rs:30`) + the v9 auth-context reuse | HIGH | The prerequisite-skip test is meaningless if the scanner's own cookie jar already carries the prerequisite's session state. v9 deferred this door; v12 unblocks it. The single real plumbing item. Flag for ARCHITECTURE. |
| Compose the v5 `ControlState` / `ActorStateOverlay` model to record the *expected* step order + the *observed* step transitions | Derived | `state.rs:48` `ControlState` (workflow location) + `state.rs:113` `ActorStateOverlay` (per-actor `visible_actions`) | MEDIUM | v5 already models workflow location actor-independently; v12 reads it as the expected-state substrate. NO change to the equality-collapse rule (`state.rs:9`). |
| Step-replay → CWE-837 vs step-skip/reorder → CWE-841 split | Derived | the finding-kind discriminator | MEDIUM | Precise CWE per probe; both are `ALLOWED` children of CWE-840. |
| Multi-step parameter carry-over: a CSRF token / flow-id minted at step 1 and required at step N | Yes (parse from step-1 response) | NEW: a bounded cross-step value-extraction (mirror `WsAdapter` correlation-id extraction `ws.rs:207`) | MEDIUM | Real flows chain state via tokens; the skip probe must still work when the terminal step requires a token from a step it skipped — that itself is the witness (skip succeeded *despite* a missing prerequisite token). |

### Defer (honest coverage)

| Capability | Why deferred / honest status | Door |
|---|---|---|
| **Learned state-machine inference** (Daikon-style / model-learning from observed transitions) | Trace-inferred invariants are an explicit v11 anti-feature (`bizlogic/invariants.rs` type-level guard). Same discipline: the *expected* flow is operator-declared, NOT learned. Ships `Unavailable` honestly. | declaration parser only |
| **Race / TOCTOU** (concurrent-request double-spend, coupon reuse) | Explicitly OUT of v12.0 scope (PROJECT.md co-driver call). Deferred to a later milestone with bounded-concurrency + statistical discipline (mirrors v8 time-based blind). | n/a |
| **Payment / financial-amount integrity** (BUSL-10) | Domain-specific; needs business knowledge. Out of v12 family scope (the v11 typed-invariant families cover numeric bounds). | n/a |
| **Full grey-box state coverage** (DB-binlog back-corroboration of the read-back witness) | Black-box only (PROJECT.md invariant). | n/a |

### Honesty flags (workflow bypass)

- **The read-back witness is load-bearing.** OWASP's own examples (loyalty points, fulfillment
  without payment) only become a *finding* when the read-back confirms the state change. A 2xx on
  the skipped terminal step alone is `Degraded` (the server may have a deferred validator that
  rolls back; the v11 sentinel-asymmetry guard exists precisely for this FP class).
- **The destructive gate is mandatory.** Every privileged terminal step is POST/PUT/PATCH ⇒ gate-2
  denied without `allow_destructive`. The probe MUST report `PolicyBlocked` honestly, never silently
  skip. (Mirrors v10 SOAP/gRPC-Web mutate handling.)
- **CWE-841, never CWE-840, in SARIF.** MITRE prohibits 840 mapping. See the CWE section.

---

## Family 2 — Source-to-sink chains (WSTG-INPV-14 "Incubated Vulnerability")

**The oracle, in one sentence:** a deterministic sentinel planted at a source endpoint surfaces at
a privileged sink on a LATER request, with an oracle appropriate to the sink type.

### The standard model (PortSwigger + OWASP)

OWASP WSTG-INPV-14 "Testing for Incubated Vulnerability" \[OWASP:INPV-14\] defines the model
verbatim:

> "The attack vector needs to be persisted in the first place, it needs to be stored in the
> persistence layer… Secondly, once the attack vector was 'recalled' the vector would need to be
> executed successfully."

OWASP lists four chain archetypes \[OWASP:INPV-14\]: (a) file-upload → client-side exploit; (b) stored
XSS (the v2 special case); (c) SQL-injection-stored-then-rendered (the classic second-order SQLi);
(d) misconfigured-server planted content. PortSwigger's SQL-injection cheat-sheet \[PS:sqli-cheat\]
documents the canonical OAST sink-witness pattern: a SQLi payload that triggers a DNS lookup to a
Burp Collaborator subdomain — *exactly* the v8 OAST/interactsh `MintedToken` discipline \[code:oast\].

### The deterministic-marker plant→re-observe pattern (the v2 generalization)

v2 already ships the structural stored-XSS oracle: a unique `data-evo=<marker>` attribute on a
planted `<img>`, re-observed via `Harness::observe`, and verified by a `scraper::Html` re-parse that
the marker *materialized as a live DOM node* \[code:xss\]. v12 generalizes the **plant** half
unchanged and varies the **sink oracle** by sink type:

| Sink type | Marker plant locus | Sink observation | Oracle (what proves the chain) | CWE | EvoCrawl substrate |
|---|---|---|---|---|---|
| **Stored XSS** (already v2) | any input field | re-fetch the rendering page | structural DOM re-parse materializes `<img data-evo=M>` | CWE-79 | `XssDetector` \[code:xss\] |
| **Stored SQLi** | any input field that lands in a DB string column | re-fetch a page that renders that column | error-string match (DB driver error) OR boolean differential (v7 sqli error+boolean oracle) OR time-based (v8 blind) | CWE-89 | v7 `sqli.rs` + v8 `blind_time.rs` |
| **Stored cmdi** | any input field reaching a shell | OOB callback (the marker is a command) | OAST interaction (v8) OR time-based | CWE-78 | v7 `cmdi.rs` + v8 OAST |
| **Stored SSRF** | any input field used as a URL the server fetches | OOB callback at the marker-host | OAST HTTP/DNS interaction correlated by `MintedToken` (v8) | CWE-918 | v8 SSRF oracle (`blind_oob.rs`) + `MintedToken` \[code:oast\] |
| **Stored open-redirect** | any input field used in a `Location` header | re-fetch redirects from the rendering endpoint | `Location` header carries the marker (retained by default `retain_headers`, `harness.rs:1331`) | CWE-601 | v7 `open_redirect.rs` |
| **Stored authz decision** (role/tenant stored then consulted) | a role/tenant field planted as the marker | re-fetch the privileged object under another identity | differential access — the tainted value changes another actor's authz outcome | CWE-639 (IDOR) | v5 relational-authz matrix + v2 `IdorDetector` |
| **Stored log injection / header injection** | input rendered into a header or log line | re-fetch; inspect retained headers | marker surfaces in `retain_headers` output | CWE-93 / CWE-117 | v9 header-injection reuse |

### Must-have (table stakes)

| Capability | Black-box observable? | EvoCrawl substrate | Conf | Notes |
|---|---|---|---|---|
| Mint a deterministic, run-scoped, grep-unique sentinel per source | n/a (pure) | v8 `Collaborator::mint` → `MintedToken` (`oast/mod.rs:114`) for OOB sinks; v2 `PROBE_COUNTER` (`xss.rs:33`) for in-band | HIGH | Reuse, do NOT fork: the v8 token is already globally-unique + unguessable + run-scoped so a stale prior-run marker never correlates. |
| Plant the sentinel at a source endpoint (profile-update, comment, form, any state-changing input) | Yes (one gated send) | one gated `Harness::inject_as` / `inject_json` (destructive-gated) | HIGH | The plant is a state-changing POST ⇒ `allow_destructive` required; `PolicyBlocked` honest without it. |
| Re-observe privileged sinks on a LATER request and grep for the sentinel | Yes (gated GET) | `Harness::observe` (`harness.rs:1013`) — the v2 stored-XSS re-observation door | HIGH | The "LATER request" is the defining property of second-order (WSTG-INPV-14); it requires a sink-crawl phase after the plant phase. |
| Per-sink-type oracle table (above) — each sink type composes its shipped oracle | per oracle | v7 injection suite + v8 OAST + v9 header + v5 authz | HIGH | Reuse every shipped oracle; the chain layer is a *correlation* layer, not a new oracle. |
| Acceptance/effect witness: no High on plant-and-reflection alone | n/a | v9/v11 honesty contract (mass-assignment effectiveness witness) | HIGH | The marker must SURFACE at a privileged sink AND the sink's oracle must fire — plant-only = `Degraded`. |
| Honest §9.3 coverage + per-sink-type firing negative control | n/a | v11 `coverage::honest_status` | HIGH | Per-sink-type row in the coverage table (sink not exercised ⇒ `NotObserved`, never omitted). |
| SARIF + JSON + NDJSON output with the SINK's CWE binding (89/78/918/79/601/93/117) | n/a | `Finding.cwe` (`findings.rs:126`) | HIGH | The chain finding reuses the sink's CWE; there is no separate "chain" CWE. |

### Should-have (differentiators)

| Capability | Black-box observable? | EvoCrawl substrate | Conf | Notes |
|---|---|---|---|---|
| Blind-sink OOB correlation: sentinel planted at A becomes the URL the target fetches at B → OAST interaction | Yes (OOB) | v8 `Collaborator` + `PendingRegistry` + `MintedToken` exact-key correlation | HIGH | The single highest-value chain type: a stored SSRF that the target fetches on a later admin/cron request. v8 already built every piece. |
| Multi-sink fan-out: one planted marker observed across N candidate sink endpoints | Yes (N gated GETs) | bounded sink-crawl (mirror v4 BOLA sibling enumeration's reserved `EnumBudget` partition, `harness.rs:269`) | MEDIUM | A real comment field surfaces on a profile page, an admin dashboard, an RSS feed — fan-out needs its own budget partition so it can't starve XSS/IDOR. |
| Cross-actor chain: planted by userA, surfaced for userB (admin) | Yes | v5 multi-identity (`Identity` + `replay_as`) + v2 IDOR differential | MEDIUM | The scariest stored chain (unprivileged plant → privileged sink). Reuses the v5 relational matrix. |
| Sentinels that survive encoding (base64/hex/JSON-escaped) | Yes (synth) | v7 breakout-payload discipline (`xss.rs:breakout_for`) | MEDIUM | The sink may URL-encode the value before storing/rendering; the sentinel must be robust to round-trip encoding. |

### Defer (honest coverage)

| Capability | Why deferred / honest status | Door |
|---|---|---|
| **Static taint tracking** (source-code-level dataflow from input to sink) | Black-box DAST has no source. Static taint is a SAST capability (CWE-841 lists it as an automated-static-analysis detection method). Honest `Unavailable`. | n/a |
| **DB-binlog back-corroboration** | Grey-box; PROJECT.md black-box-only invariant. | n/a |
| **Cross-host chains** (planted on app A, surfaces on partner app B via shared DB) | Needs operator knowledge of the topology. `Degraded` when topology is declared; otherwise out of reach. | n/a |
| **Time-decay / TTL chains** (sentinel surfaces only after a batch job runs) | Indefinite re-observation windows are anti-patterns (resource amplification). Bounded window only; `Degraded` past it. | n/a |

### Honesty flags (source-to-sink)

- **Reflection-only is `Degraded`, never High.** The v11 sentinel-asymmetry discipline applies
  unchanged: marker-in-response alone proves storage, not sink-reach. A High needs the sink oracle
  to fire (DOM materialization for XSS; error/boolean for SQLi; OAST interaction for SSRF/cmdi;
  `Location`-header carry for redirect; authz differential for IDOR).
- **The "LATER request" property is defining.** If the marker surfaces on the *same* response, that
  is reflected XSS / reflected injection — already a v2/v7 family, NOT a chain. The chain layer
  fires only on a separate re-observation.
- **OAST is opt-in** (v8 discipline). Blind-chain detection needs `oast`/`oast-interactsh` built;
  without it the SSRF/cmdi chain rows are honest `Unavailable`, never a false capability.

---

## Cross-cutting: dependencies on existing EvoCrawl subsystems

```mermaid
flowchart LR
  decl[--workflows JSON / OpenAPI spec] --> wf[WorkflowBypassDetector]
  src[crawl surface\npages/forms/endpoints] --> sink[SourceToSinkDetector]
  wf -->|step-skip / replay / reorder\nvia inject_as| H[Harness one gated chokepoint]
  sink -->|plant sentinel\nvia inject_as| H
  H -->|gated send| tgt[target]
  wf -->|read-back witness\nvia observe| H
  sink -->|re-observe sink\nvia observe / replay_as| H
  H -->|OOB callback| OAST[v8 Collaborator\nMintedToken]
  sink --> OAST
  wf --> CS[v5 ControlState\nActorStateOverlay]
  wf --> PROBE[v11 probe 4-way matrix\nhonest_status]
  sink --> XSS[v2 XssDetector marker\ndata-evo=M]
  sink --> V7[v7 injection oracle\nsqli/cmdi/redirect]
  sink --> V5[v5 relational authz]
```

| Subsystem | Reuse from | New work for v12 |
|---|---|---|
| **One gated send chokepoint** | `Harness` (`harness.rs:324`) — `inject_as` (352), `observe` (1013), `replay_as` (881), `inject_json` (456) | **ONE new door**: bounded login-replay (the v9-deferred primitive) — extends, never bypasses. Flag for ARCHITECTURE. |
| **Identity isolation** | `Identity` (`harness.rs:30`) — per-identity client + cookie jar + auth context | None (compose). |
| **Workflow-state model** | `ControlState` + `ActorStateOverlay` (`state.rs:48,113`) | None (read expected-state); the equality-collapse rule stays untouched. |
| **Stored-marker taint** | `XssDetector` `PROBE_COUNTER` + `data-evo` marker (`xss.rs:33,425`) | None (generalize the plant half). |
| **OOB correlation** | `Collaborator` + `MintedToken` + `PendingRegistry` (`oast/mod.rs:108,61`) | None (compose). |
| **Honest coverage** | `CapabilityStatus` 7-status lattice + `honest_status` (`capability.rs:28,169`) | None (new family rows). |
| **Probe FP guard** | v11 `ProbeOutcome` 4-way matrix + sentinel-asymmetry (`bizlogic/probe.rs:88`) | None (reuse for the read-back witness classification). |
| **CWE binding** | `Finding.cwe: Option<u32>` (`findings.rs:126`) | New `cwe: Some(841)` / `Some(837)` / sink-typed. |
| **Feature gating** | `bizlogic` feature (v11); `inject`/`proto`/`oast` (v6/v7/v8) | Compose under existing feature(s); zero new default-graph crates. |

---

## The CWE-840-vs-841 question — resolved

The PROJECT.md framing ("CWE-840 for workflow bypass is the ONE exception where black-box CAN map
it — the violation IS the business logic") is **well-intentioned but contradicted by MITRE's own
mapping rule**. Verified directly this session:

| CWE | Abstraction | Mapping status | What it covers | v12 use |
|---|---|---|---|---|
| **CWE-840** Business Logic Errors | **Category** | **PROHIBITED** — *"must not be used to map to real-world vulnerabilities"* \[CWE:840\] | The umbrella *category* (HasMember of 283, 639, 640, 708, 770, 826, 837, 841) | **Never in SARIF.** v11's anti-840 stance was correct; v12 inherits it unchanged. |
| **CWE-841** Improper Enforcement of Behavioral Workflow | **Class** | **ALLOWED** \[CWE:841\] | "more than one behavior must be performed… does not properly ensure the actor performs the behaviors in the required sequence" — *exactly* step-skip / step-reorder / step-state-confusion | **Bind workflow-bypass findings here.** MITRE's own observed examples: CVE-2010-2620 (FTP LIST/RETR/STOR without login), CVE-2005-3296, CVE-2011-0348 (billing bypass), CVE-2007-3012 (restricted-page access by canceling a dialog). |
| **CWE-837** Improper Enforcement of a Single, Unique Action | Base | **ALLOWED** | A one-shot action accepted more than once | **Bind step-replay findings here** (distinct from 841's sequence concern). |
| CWE-89/78/79/918/601/93/117 | Base/Variant | ALLOWED | The sink's own CWE | **Bind source-to-sink chain findings to the SINK's CWE** (no separate "chain" CWE exists). |

**Therefore:** the v11 anti-CWE-840 discipline is NOT relaxed for v12 — it is *strengthened and
made precise*. Workflow bypass gets CWE-841 (sequence) or CWE-837 (replay); source-to-sink chains
get the sink's CWE. **CWE-840 remains never-bound**, exactly as in v11. The PROJECT.md sentence
should be amended at requirements time to reflect this (this research file is not the place to edit
PROJECT.md — flagged for the roadmap).

---

## Honesty summary — what MUST ship Degraded / Unavailable / PolicyBlocked

| Family | Capability | Honest status | Reason |
|---|---|---|---|
| Workflow | destructive terminal step without `--allow-destructive` | `PolicyBlocked` | gate-2 deny (the probe must report it, never silently skip) |
| Workflow | no read-back witness available (no observable state endpoint) | `Degraded` | acceptance-only ⇒ Tentative/Degraded (v11 contract) |
| Workflow | no operator-declared flow AND no spec | `Unavailable` | precondition absent (honest_status `precondition_absent`) |
| Workflow | learned/inferred state machine | `Unavailable` | explicit anti-feature (v11 type-level guard carries over) |
| Chains | plant-only, marker never surfaced at a sink | `Degraded` | reflection-only ⇒ never High |
| Chains | blind SSRF/cmdi sink without OAST built | `Unavailable` | oast feature off (v8 honesty) |
| Chains | cross-host chain (app A → partner app B) | `Unavailable`/`Degraded` | needs declared topology |
| Chains | static taint tracking | `Unavailable` | black-box DAST has no source |
| both | race / TOCTOU probes | OUT OF SCOPE | v12.0 co-driver call; later milestone |

---

## Confidence assessment

| Area | Confidence | Notes |
|---|---|---|
| CWE-840 (PROHIBITED) vs CWE-841 (ALLOWED) | **HIGH** | Verified directly from MITRE \[CWE:840, CWE:841\]. The decisive finding. |
| WSTG-BUSL-06 test enumeration (4 probes) | HIGH | OWASP page fetched verbatim \[OWASP:BUSL-06\], incl. "Testing Method 3: Multi-Step Workflow and State Transition Abuse". |
| WSTG-INPV-14 second-order model | HIGH | OWASP page fetched verbatim \[OWASP:INPV-14\]. |
| PortSwigger business-logic + examples (workflow sequence / 2FA) | HIGH | Both topic pages fetched \[PS:logic-flaws, PS:examples\]. |
| nuclei workflow-template model | HIGH | The `nuclei-templates/workflows/` directory exists with hundreds of `*-workflow.yaml` files \[nuclei:workflows\]; the conditional-chaining model is the documented nucleus of the engine. |
| Burp session-handling rules + macros | MEDIUM | The doc page exists and confirms the surface \[PS:burp-sessions\]; exact macro-replay semantics inferred from the documented rule-editor capability (not extracted from a live macro). |
| PortSwigger OAST-as-sink-witness pattern | HIGH | SQLi cheat-sheet fetched \[PS:sqli-cheat\]: explicit Burp Collaborator DNS-lookup pattern for blind SQLi — the v8 OAST model is the open-source equivalent. |
| EvoCrawl substrate dependencies | HIGH | All code references verified this session (harness doors, v5 state, v8 oast, v11 probe/coverage, v2 xss). |
| Academic stateful-testing literature (Felmetsger et al. USENIX'10; RESTler ATC'19) | MEDIUM | Felmetsger cited from CWE-840's own reference list \[CWE:840, REF-801\]; RESTler/SecondOrder cited from general knowledge, NOT re-fetched this session — `[INFERENCE]` if relied on for mechanism specifics. |
| Per-vendor stateful-scanner internals (AppSpider/Invicti/Acunetix) | LOW | Vendors publish marketing, not mechanism. Deliberately NOT cited; no claim depends on them. |

**Overall: HIGH** on the design-defining claims (CWE mapping, OWASP test shapes, EvoCrawl substrate
composition). The only LOW-confidence area (vendor internals) is deliberately out of scope.

---

## Gaps for the phase-plan / other research dimensions

- **Bounded login-replay door (ARCHITECTURE):** the single new Harness door workflow-bypass needs.
  Extends `Harness` (extend-never-bypass), composes `Identity` isolation + v9 auth-context reuse.
  The destructive-gate + scope + budget + rate chain applies unchanged.
- **Flow declaration schema (ARCHITECTURE + STACK):** the `--workflows <path>` JSON shape (ordered
  steps, per-step request template, the privileged terminal step, the read-back witness endpoint).
  Mirror v11 `--invariants` parser discipline (`bizlogic/invariants.rs`). Decision: extend the
  v11 `DeclaredInvariant` surface or add a sibling `DeclaredWorkflow` — flag for ARCHITECTURE.
- **Sink-crawl phase ordering (ARCHITECTURE):** chains need a plant-then-re-observe two-phase scan.
  The re-observation crawl already exists for v2 stored-XSS; generalize the schedule. Reserved
  `EnumBudget` partition (mirror v4 BOLA) so sink fan-out can't starve other detectors.
- **CWE amendment (ROADMAP):** PROJECT.md's "CWE-840 exception" sentence should be corrected to
  CWE-841 (sequence) / CWE-837 (replay) at requirements time. This research file is the authority;
  do not silently edit PROJECT.md from here.
- **Feature gating (STACK):** under `bizlogic` (v11) or a sibling `bizlogic-flow`? Decision
  deferred; either way zero new default-graph crates, single-static-musl byte-unchanged.

---

## Sources

### Primary (HIGH confidence, fetched this session)
- **OWASP WSTG-BUSL-06** "Testing for the Circumvention of Work Flows" —
  https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/10-Business_Logic_Testing/06-Testing_for_the_Circumvention_of_Work_Flows
  (enumerates step-skip/replay/reorder/state-confusion; references CWE-840 as a category link)
- **OWASP WSTG 4.10 Business Logic Testing** (category index, BUSL-01..10) —
  https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/10-Business_Logic_Testing/README
- **OWASP WSTG-INPV-14** "Testing for Incubated Vulnerability" (second-order/stored chains) —
  https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/14-Testing_for_Incubated_Vulnerability
- **CWE-840** "Business Logic Errors" (Category; Vulnerability Mapping: PROHIBITED) —
  https://cwe.mitre.org/data/definitions/840.html
- **CWE-841** "Improper Enforcement of Behavioral Workflow" (Class; Vulnerability Mapping: ALLOWED) —
  https://cwe.mitre.org/data/definitions/841.html
- **PortSwigger** "Business logic vulnerabilities" — https://portswigger.net/web-security/logic-flaws
  ("difficult to detect using automated vulnerability scanners")
- **PortSwigger** "Examples of business logic vulnerabilities" (Users won't always follow the
  intended sequence; 2FA-bypass pattern; forced browsing) —
  https://portswigger.net/web-security/logic-flaws/examples
- **PortSwigger** "SQL injection cheat sheet" (Burp Collaborator DNS-lookup OOB pattern — the
  OAST-as-sink-witness archetype) — https://portswigger.net/web-security/sql-injection/cheat-sheet
- **nuclei-templates/workflows/** (the conditional-chaining template directory, hundreds of
  `*-workflow.yaml`) — https://github.com/projectdiscovery/nuclei-templates/tree/main/workflows
- **PortSwigger** "Session handling rule editor" (Burp macros / session validity checks) —
  https://portswigger.net/burp/documentation/desktop/settings/sessions/session-handling-rules

### Code-grounded seams (verified this session)
- `src/detect/harness.rs:30-324` (`Identity`; `Harness` gate chain), `:338-535` (`inject`/`inject_as`/
  `inject_json`/`inject_json_read`), `:548-567` (`inject_proto`), `:881-1004` (`replay_as`/`replay_as_metered`),
  `:1013-1057` (`observe` — the v2 stored re-observation door), `:1331-1391` (`retain_headers` —
  `content-type`/`location` retained by default).
- `src/state.rs:48-158` (`ControlState` workflow-location + `ActorStateOverlay` per-actor
  `visible_actions`; equality-collapse rule at `:9`).
- `src/detect/xss.rs:33,425-437` (`PROBE_COUNTER`; `data-evo=<marker>` structural DOM re-parse
  oracle — the v2 stored-marker discipline v12 generalizes).
- `src/oast/mod.rs:53-135` (`MintedToken` run-scoped correlation; `Collaborator` trait; `Interaction`).
- `src/detect/bizlogic/probe.rs:88-104` (`ProbeOutcome` 4-way matrix: Violation/Silence/PolicyBlocked/
  BudgetExhausted/Error), `bizlogic/invariants.rs:50-82` (v11 `--invariants` declaration parser — the
  template for a `--workflows` parser), `bizlogic/mod.rs:21-37` (feature composition).
- `src/capability.rs:26-75` (7-status lattice), `:147-186` (`honest_status` decision).
- `src/detect/findings.rs:118-137` (`Finding` + `cwe: Option<u32>`).

### Secondary (MEDIUM confidence)
- Felmetsger et al., *"Toward Automated Detection of Logic Vulnerabilities in Web Applications"*,
  USENIX Security 2010 — cited from CWE-840's own REF-801 \[CWE:840\]; the canonical
  automated-logic-flaw-detection academic reference. Not re-fetched this session.
- WASC-40 "Insufficient Process Validation" — mapped to CWE-841 in MITRE's taxonomy table \[CWE:841\].

### Out-of-scope / LOW confidence (deliberately not depended on)
- AppSpider / Invicti / Acunetix "stateful scanning" marketing pages — vendors publish positioning,
  not mechanism. No design claim rests on these.

---
*Research completed: 2026-07-20 — FEATURES dimension for v12.0 (workflow bypass + source-to-sink chains).*
