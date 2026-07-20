# v12.0 Architecture — workflow bypass + source-to-sink chain detection

**Project:** EvoCrawl (Rust DAST crawler)
**Milestone:** v12.0 (multi-step business-logic: workflow bypass + source-to-sink chains)
**Researched:** 2026-07-20
**Confidence:** HIGH (every integration point verified against the working tree this session)

## Executive verdict

Both v12 families are **additive `Detector` impls over the shipped substrate**, mirroring the v9
`authvuln/` + v11 `bizlogic/` four-part shape (budget / coverage / reserved / oracles), behind ONE
new off-by-default feature (`multistep`). The architectural deltas are small and bound the right
seams:

- **ONE new Harness door** — a bounded **login-replay** door (`Harness::replay_flow`, destructive-
  gated, budget-metered) living IN `harness.rs` so workflow-bypass probes cross the same
  `scope → method → destructive → budget → rate` chain as every other send. This is the door v9
  explicitly deferred ([RT:sessfix] resolved v9 with a *non-replay* GET→POST diff in `login.rs`
  instead). v12 earns it.
- **ONE field promoted from `None`** — `ControlState::workflow_phase: Option<String>`
  (`state.rs:65`, hard-`None` since v5 / RT:MINOR-2, "ships when transition-inference lands")
  becomes the expected-step-order model workflow-bypass probes assert against.
- **ONE taint-correlation generalization** — the v2 stored-XSS plant→observe-later discipline
  (`xss.rs::stored_pass`) + the v8 `MintedToken`/`PendingRegistry` deferred-confirmation spine
  (`oast/`) compose into a sink-typed source-to-sink chain registry. No new collaborator; the
  "later request" is a synchronous `Harness::observe`, not an OOB poll.

Zero new crates in any graph (feature-composition only, the v9/v11 precedent); the single-static-
musl default stays byte-unchanged; send-monopoly holds by construction (every probe flows through
the one `Harness`).

---

## 1. The login-replay door — NEW `Harness` door, NOT a `session_fixation_probe` extension

### What ships today (verified)

`src/login.rs:260` defines `session_fixation_probe(login: &FormLogin) -> Result<SessionCookieDiff>`
(feature `authvuln`). It is the v9 SESSFIX-01 mechanism and the "login-replay door deferred since
v9" the PROJECT.md names. Critically, it is **auth infrastructure, NOT a Harness door**:

- It builds its **own** `reqwest::Client` (`login.rs:264`) with its own fresh `CookieStore`
  (`login.rs:263`).
- It performs the GET-login-page → POST flow with **no scope / method / destructive / budget / rate
  gates** (`login.rs:272-298`).
- The detector (`authvuln/session_fixation.rs:122`) *delegates* here and issues **zero** HTTP
  requests itself; the module docstring (`session_fixation.rs:3-5`) explicitly states this is
  "auth infrastructure, outside the detect send-monopoly scope."

This was the right call for SESSFIX-01 (one non-destructive login, snapshot the jar, diff cookies).
It is the **wrong** substrate for workflow-bypass, because workflow-bypass probes must:

1. Issue privileged actions (submit step N+1 having skipped step N) — these are **destructive**
   (POST/PUT/PATCH) and MUST cross gate-2 (`allow_destructive`) and gate-3 (destructive-URL
   blocklist), which `session_fixation_probe` cannot enforce.
2. Spend the shared detect budget (or a reserved partition), which `session_fixation_probe` cannot
   do (it owns its client).
3. Run under a configured scan `Identity` (so the auth context, cookie jar, and `AuthScope` match
   the rest of the scan), not an isolated one-off jar.

### The v12 decision — NEW door `Harness::replay_flow`

A new **destructive-gated, metered** door in `src/detect/harness.rs`, sibling to `inject_json` /
`inject_proto` / `ws_send`. Sketch (mirrors the `inject_json` doc shape at `harness.rs:446-475`):

```rust
/// Bounded login-replay + privileged-step probe door (v12 WORKFLOW-01, destructive-gated).
/// Reuses `login::parse_form` + `login::login_succeeded` (the shipped GET→POST flow) BUT routes
/// the privileged step through THIS harness's identity + gate chain — scope(1) → method(2) →
/// destructive(3, REQUIRES --allow-destructive; a privileged write is never read-safe) → budget(4,
/// metered against a reserved `EnumBudget`) → rate(5) → `identity.auth_ctx.send()`(7). One new
/// door; the gate chain + sole send are unchanged. No parallel client.
#[cfg(feature = "multistep")]
pub async fn replay_flow(
    &self,
    identity: &Identity,
    flow: &WorkflowFlow,        // declared/recovered step sequence (NEW type, §3)
    variant: &FlowVariant,      // Skip { after: StepId } | Replay { step: StepId } | Reorder { .. }
) -> Result<FlowProbeResult, HarnessError>;
```

Rationale per seam:

- **Reuses shipped login plumbing** — `login::parse_form` (`login.rs:278`), `login_succeeded`
  (`login.rs:212`), `FormLogin` (`login.rs:23`) are reused verbatim; the door wraps them so the
  privileged step (the probe target) crosses the gate chain. This is *additive reuse*, not a
  parallel client.
- **Send-monopoly preserved** — the door lives in `harness.rs`, the one file under `src/detect/`
  allowed to call `.send()`; the shipped recursive `review03` source-scan covers
  `src/detect/multistep/**` by construction (the v9/v11 grandchild-control precedent; a
  `_multistep_bypass_direct_send` test-bypass negative control proves it empirically — mirrors
  `bizlogic/mod.rs:50-55`).
- **Destructive-gated by construction** — the privileged step is a state-changing write; without
  `--allow-destructive` gate-2 returns `MethodDenied` neutrally (no request leaves, budget intact)
  and the family reports honest `PolicyBlocked`. This is the per-family read-safe decision the
  PROJECT.md defers to phase-discuss: **workflow-bypass is opt-in destructive** (the probe MUST
  attempt the privileged action to prove the bypass), recorded in CONTEXT.

### Why NOT extend `session_fixation_probe`

Three reasons it's the wrong shape:

1. **It's outside send-monopoly by design** (`session_fixation.rs:3-5`). Routing destructive
   privileged-step probes through it would either (a) bypass the gate chain (send-monopoly
   violation) or (b) require duplicating the gate chain into `login.rs` (a second chokepoint — the
   invariant the whole product is built on).
2. **It owns its client + jar** (`login.rs:263-269`). Workflow-bypass needs the *configured scan
   identity's* jar so the authenticated session matches the rest of the scan; a fresh jar per probe
   would re-authenticate and erase the step-state the probe is trying to confuse.
3. **It returns a `SessionCookieDiff`** (`login.rs:243-250`), a narrow pre/post-auth cookie
   snapshot. Workflow-bypass needs a `FlowProbeResult` (the privileged step's HTTP status + the
   effect-witness readback — did the privileged action *execute*?). Different return contract ⇒
   different function.

`session_fixation_probe` stays as-is for SESSFIX-01. v12 adds `replay_flow` alongside it.

---

## 2. How v5 `ControlState` models expected step order for workflow-bypass

### What ships today (verified)

`src/state.rs:50-69` defines `ControlState` with this field set:

| field | type | v5 status |
|---|---|---|
| `state_id` | `u64` | hash(revision, route_class, structure_signature, client_class) — the collapse key |
| `target_revision` | `String` | never spans revisions |
| `route_class` | `String` | `surface::canonical(url).0` |
| `structure_signature` | `String` | sorted/deduped/joined interaction keys — the COLLAPSE key |
| `client_class` | `u8` | SPA/manifest/data-endpoint bitset |
| **`workflow_phase`** | **`Option<String>`** | **`None` always (RT:MINOR-2): "no transition-inference mechanism ships until v10"** |
| `confidence` | `f64` | 0.5 → 1.0 gap-halving |

`src/state.rs:113` defines `ActorStateOverlay` — the per-actor layer over a *shared* `state_id`
(it cannot split the control state by construction; `state.rs:107-110`).

The `workflow_phase` field has been **`None` since v5** — RT:MINOR-2 named v10 as the ship date,
but v10 shipped protocol adapters and left it dormant. **v12 is the milestone that earns it.**

### The v12 model — declared/recovered `WorkflowFlow` + `workflow_phase` population

A `WorkflowFlow` is the expected step ordering (checkout → payment → confirm; login → 2FA →
dashboard), sourced the same way v11 invariants are — **Declared ONLY** (user `--workflows <path>`
JSON; trace-inferred ordering is the same anti-feature as Daikon-style inferred invariants, and for
the same reason: black-box FP). Optionally **SpecDerived** from an OpenAPI `x-workflow` extension
or an AsyncAPI channel dependency graph (the v10 AsyncAPI broker-binding surface already exposes
message ordering — a candidate spec source). The hard rule from v11 (BIZLOGIC-08 / `surface.rs:336-
341`: no `Trace` variant on `InvariantSource`) applies unchanged: a `WorkflowSource` enum with
exactly two variants, `Declared` | `SpecDerived`.

```rust
/// A declared/recovered multi-step flow (v12 WORKFLOW-01). Source = Declared | SpecDerived ONLY
/// (the v11 BIZLOGIC-08 anti-inference hard rule, lifted verbatim).
pub struct WorkflowFlow {
    pub id: String,                       // flow name for findings/coverage
    pub steps: Vec<WorkflowStep>,         // ordered
    pub source: WorkflowSource,           // Declared | SpecDerived — never Trace
    pub privileged_step: StepId,          // the step whose execution proves a bypass
}

pub struct WorkflowStep {
    pub id: StepId,
    pub rest: RestOperation,              // reuse v6 RestOperation (method + path template)
    pub locus: Locus,                     // the candidate this step materializes as
    pub preconditions: Vec<StepId>,       // the step-order DAG (Skip/Reorder mutate against this)
}

pub enum FlowVariant {
    Skip { after: StepId },               // jump to privileged_step having submitted only `after`
    Replay { step: StepId },              // re-submit `step` (idempotency / replay-window probe)
    Reorder { a: StepId, b: StepId },     // swap two steps' order
}
```

**`ControlState::workflow_phase` is populated** for each observed step by the workflow-bypass
detector: when a step's `Locus` fires (the candidate is exercised), the detector stamps the
matching `WorkflowStep::id` into a fresh `ControlState::workflow_phase` (or overlays it on the
shared `state_id` via `ActorStateOverlay::observe`, `state.rs:137`). The bypass oracle then
asserts: *a privileged step's `ControlState` was reached WITHOUT the precondition step's
`workflow_phase` appearing in the run's observation history ⇒ state-machine violation accepted.*
This is the **effect witness**: the privileged action actually executed (2xx + a privileged-effect
readback, mirroring mass-assignment's `mass_assignment.rs:8-15` contract).

`workflow_phase` stays `None` for every non-workflow observation, so v5/v6/v7/v8/v9/v10/v11
behavior is byte-identical — the field is additive data, never a collapse key (the
`state.rs:46-47` "no Eq/Hash derive" rule keeps it out of `state_id` by construction).

---

## 3. Source-to-sink chains — generalizing v2 stored-XSS taint + v8 `MintedToken` correlation

### The two shipped seams (verified)

**v2 stored-XSS plant→observe-later** (`src/detect/xss.rs:117-205`, `stored_pass`):

1. **Plant phase** (`xss.rs:132-160`): for each candidate, mint a unique marker
   `EVOSTORED{id:x}z` (`xss.rs:135`, `PROBE_COUNTER.fetch_add`), embed it in a breakout payload
   `<img src=x data-evo=MARKER>` (`xss.rs:136`), and inject via `harness.inject(&candidate,
   &payload)`.
2. **Observe-later phase** (`xss.rs:170-205`): re-fetch every page in `surface.pages` via
   `harness.observe(&page.url)` (`xss.rs:178`), then check whether the marker **materialized as a
   live DOM node** (`materialized_markers`, `xss.rs:414`) — the structural XSS oracle. Findings
   record BOTH the injection point and the observation point (`xss.rs:192-197`).

**v8 `MintedToken` / `PendingRegistry` deferred confirmation** (`src/oast/`):

- `MintedToken { token, host }` (`oast/mod.rs:61`) — run-scoped, unguessable, minted from a seeded
  RNG (`oast/mock.rs:65`, `oast/interactsh.rs:234`, `oast/listener.rs:223`).
- `PendingRegistry` (`oast/pending.rs:80`) — keyed by exact token; `record(PendingProbe { token,
  family, kind, … })` plants (`blind_oob.rs:274`), `take(token)` correlates + removes
  (dedup-on-correlate, `pending.rs:77-79`).
- `drain_and_correlate` (`oast/drain.rs:50`) runs **AFTER `run_scan`** (`main.rs:951-968`, the P38
  post-scan-attach precedent) — keeps `run_scan` byte-identical.

### The v12 generalization — `TaintChainRegistry` (sink-typed, synchronous)

Source-to-sink chains plant a sentinel at a **source** endpoint (profile-update, comment, form
submit) and trace its surfacing at a **privileged sink** on a LATER request. The two differences
from OOB correlation:

1. **The sink is a sink TYPE, not a callback host.** v8 asks "did the collaborator get pinged?" v12
   asks "did the planted sentinel reach an SSRF fetch / cmdi exec / authz decision / open-redirect /
   stored-XSS context on a later request?" The sentinel is **sink-typed** at plant time
   (`EVOCHAIN{id}z-SSRF`, `…-CMDI`, `…-AUTHZ`, `…-REDIR`, `…-XSS`) so the oracle knows which
   sink-class oracle to apply at observation.
2. **The "later request" is synchronous `Harness::observe`, not an OOB poll.** v12 needs no
   collaborator (the sink is the target itself, observed by re-reading privileged pages). A
   `TaintChainRegistry` (sibling to `PendingRegistry`, also a shared `Arc`, also cloned into each
   detector so no new state threads through `run_scan`) holds `(sentinel → plant_point,
   sink_class, sink_url)`; a post-`run_scan` `drain_and_correlate`-style pass re-observes the
   declared/recovered sink URLs and routes each surfacing sentinel to its sink-class oracle.

```rust
/// v12 CHAIN-01..05 — one planted source-to-sink sentinel (the v8 PendingProbe shape,
/// sink-typed). Keyed by exact sentinel (the v8 exact-key discipline, pending.rs:77-79).
pub struct ChainProbe {
    pub sentinel: String,          // EVOCHAIN{id:x}z-<sink-class>, minted from a seeded RNG
    pub sink_class: SinkClass,     // Ssrf | Cmdi | Authz | OpenRedirect | StoredXss
    pub plant: PlantPoint,         // source endpoint + Locus + reproducible request
    pub sink_url: String,          // the later-request URL to re-observe
}

pub enum SinkClass { Ssrf, Cmdi, Authz, OpenRedirect, StoredXss }
//                   CWE-918 CWE-78 CWE-863 CWE-601 CWE-79   (never CWE-840 for chains)
```

**Locus doors probes use** (verified `candidate.rs:16-80`):

- **Plant** at the source: any `Locus` the shipped extractor yields — `QueryParam`, `FormField`,
  `PathSegment`, `JsonBody` (proto), `Header` (inject). The sentinel rides the existing
  `Harness::inject` / `inject_as` door (no new send path).
- **Observe** at the sink: `Harness::observe` (`harness.rs:1013`, GET-only, gate-4 spends the
  shared budget OR a reserved `witnesses` partition — the [RT:observe-budget-free] option-2
  precedent from `bizlogic/budget.rs:10-16`). For non-GET sinks (e.g. an SSRF fetch triggered by a
  later POST), the drain issues the trigger via `Harness::inject_as` (destructive-gated).

**Why this composes cleanly:**

- The v2 stored-XSS discipline (`stored_pass`) IS the `StoredXss` sink-class oracle verbatim —
  v12 promotes it from a one-off XSS pass to one of five `SinkClass` oracles registered in the same
  `TaintChainRegistry`. `xss.rs` is **modified** only to register its existing
  plant→observe-later loop as the `StoredXss` sink handler (additive; default-build path
  unchanged).
- The v8 `MintedToken` shape (`{ token, host }`) becomes `{ sentinel, sink_class }` — same
  run-scoped unguessable minting, same exact-key correlation, same dedup-on-correlate. **No new
  collaborator, no new crypto, no new crate.**

---

## 4. Per-family `EnumBudget` + coverage table

### Budget (mirrors `bizlogic/budget.rs:60-112` verbatim)

A `multistep::budget::FamilyBudgets` struct (sibling to `bizlogic::budget::FamilyBudgets`,
`authvuln::budget::FamilyBudgets`, `inject::budget::FamilyBudgets`) — kept in a SEPARATE struct so
the v7/v8/v9/v11 partition lists stay byte-unchanged (the v11 BUILD-21 precedent).

| family | probes partition | witnesses partition | notes |
|---|---|---|---|
| `workflow-bypass` | `DEFAULT_PER_FAMILY_PROBES = 64` | `DEFAULT_PER_FAMILY_WITNESSES = 64` | Skip/Replay/Reorder variants × declared flows; destructive-gated |
| `chain-ssrf` | 64 | 64 | sentinel surfacing at an SSRF fetch context |
| `chain-cmdi` | 64 | 64 | sentinel surfacing at a command-exec context |
| `chain-authz` | 64 | 64 | sentinel influencing an authz decision |
| `chain-open-redirect` | 64 | 64 | sentinel reaching a redirect `Location` |
| `chain-stored-xss` | 64 | 64 | the promoted v2 `stored_pass` (one of five, not standalone) |

The `witnesses` partition rate-limits `Harness::observe` readbacks **at the call site before
calling the EXISTING `Harness::observe`** — no new Harness door (the v11
[RT:observe-budget-free] option-2 invariant, `bizlogic/budget.rs:10-16`).

### Coverage table (reuses `FamilyCoverage` from `inject::coverage`, `detect/mod.rs:220-222`)

Every family appears in `ScanReport::family_coverage` with its honest row (the v7 INJ-04 / [RT:m6]
shape). Because `multistep` PULLS `inject`, the `Detector::family_coverage()` trait method
(`detect/mod.rs:136`, inject-gated) is already active. The `honest_status` decision
(`capability.rs:169`, the ONE shared impl reused by authvuln AND bizlogic) maps each family's
gates to a status:

| family | precondition_absent ⇒ `Unavailable` | destructive_gated_off ⇒ `PolicyBlocked` | observational ⇒ `Degraded` | fired_hit ⇒ `Supported` |
|---|---|---|---|---|
| `workflow-bypass` | no declared/recovered `WorkflowFlow` | no `--allow-destructive` | reflection-only (privileged step echoed, no effect witness) | privileged step executed without precondition (effect-witnessed) |
| `chain-*` | no source endpoints (no mutating loci) | destructive sink-class probe blocked | sentinel echoed but not at the sink context | sentinel reached the sink on a later request |

CWE bindings (PROJECT.md locked): **CWE-840 for workflow bypass** (the ONE black-box-licit
CWE-840 mapping — the violation IS the business logic), **CWE-918/78/79/863/601 sink-typed for
chains** (never CWE-840 for chains).

---

## 5. Integration points — NEW vs MODIFIED

| component | NEW / MODIFIED | evidence / precedent |
|---|---|---|
| `src/detect/multistep/` (NEW module: `mod.rs`, `budget.rs`, `coverage.rs`, `reserved.rs`, `workflow.rs`, `chain.rs`, `taint.rs`, `flows.rs`) | **NEW** | mirrors `bizlogic/` four-part shape (`detect/bizlogic/`); `#[cfg(feature = "multistep")] pub mod multistep` in `detect/mod.rs:84`-adjacent |
| `src/detect/harness.rs` — `Harness::replay_flow` (destructive-gated, metered login-replay door) | **MODIFIED (additive)** | new door sibling to `inject_json:456` / `inject_proto:548` / `ws_send:588`; reuses `login::parse_form` + `login_succeeded` from `login.rs:278,212` |
| `src/state.rs` — `ControlState::workflow_phase` promoted from `None` to populated by workflow-bypass detector | **MODIFIED (additive data)** | field exists since v5 (`state.rs:65`), hard-`None` (RT:MINOR-2); stays `None` for every non-workflow obs ⇒ byte-identical default path |
| `src/detect/xss.rs` — `stored_pass` registered as the `StoredXss` `SinkClass` handler in `TaintChainRegistry` | **MODIFIED (additive registration)** | the v2 plant→observe loop (`xss.rs:117-205`) becomes one of five chain handlers; default-build path unchanged |
| `src/detect/multistep/taint.rs` — `TaintChainRegistry` + `ChainProbe` + `drain_and_correlate_chains` | **NEW** | sibling to `oast/pending.rs:80` (`PendingRegistry`) + `oast/drain.rs:50` (`drain_and_correlate`); same exact-key correlation, no collaborator |
| `src/detect/multistep/flows.rs` — `WorkflowFlow` / `WorkflowStep` / `FlowVariant` + `--workflows` JSON parser | **NEW** | mirrors `bizlogic/invariants.rs:82` (`parse_declarations`); `WorkflowSource = Declared \| SpecDerived` (the `surface.rs:341` `InvariantSource` anti-inference rule lifted verbatim) |
| `src/surface.rs` — additive `workflows: Vec<WorkflowFlow>` carrier on `AttackSurface` (proto-gated, skip-if-empty) | **MODIFIED (additive field)** | the v6/v10/v11 additive-`AttackSurface`-field precedent (`declared_invariants` at `surface.rs:372`); `#[serde(default, skip_serializing_if = "Vec::is_empty")]` keeps output byte-identical |
| `src/main.rs` — `--workflows <path>` flag + `multistep` detector registration + post-`run_scan` `drain_and_correlate_chains` | **MODIFIED (additive, gated)** | mirrors `authvuln` registration (`main.rs:874-912`) + the v8 drain attach (`main.rs:951-968`, P38 post-scan-attach); `run_scan` body stays byte-identical |
| `src/capability.rs::honest_status` | **UNCHANGED** (reused) | the ONE shared impl (`capability.rs:169`); multistep delegates, does NOT fork |
| `Cargo.toml` `[features]` — `multistep = ["bizlogic", "authvuln"]` (feature-composition only) | **MODIFIED (additive feature)** | mirrors `bizlogic = ["inject","proto","proto-openapi","proto-soap"]` at `Cargo.toml:213`; pulls existing features ⇒ zero new crates in any graph |

### What is NOT modified (the held invariants)

- **The gate chain** (`harness.rs:384-428`) — scope(1) → method(2) → destructive-URL(3) → budget(4)
  → rate(5) → build(6) → send(7). `replay_flow` is a new caller of this chain, not a change to it.
- **`session_fixation_probe`** (`login.rs:260`) — untouched; v9 SESSFIX-01 behavior preserved.
- **`oast/`** (`src/oast/**`) — untouched; v12 has no OOB component.
- **The default build** — `multistep` is OFF by default; `nm` cfg-coverage gate (v7/v9/v11
  precedent) proves the single-static-musl binary is byte-unchanged.

---

## 6. Dependency-ordered build sequence

The two families have **different** dependency roots; they can be parallelized after the shared
foundation, but each has an internal hard dependency.

```
Phase A (foundation) ──┬── Phase B (workflow-bypass) ──┐
                       │                               ├── Phase D (close)
                       └── Phase C (source-to-sink) ───┘
```

### Phase A — Foundation & honesty spine (REQUIRED FIRST; both families depend on it)

**Rationale:** the shared substrate before either oracle; mirrors v7-P40 / v9-P53 / v11-P65.
**Delivers:**
- `multistep` feature in `Cargo.toml` (composition only: `["bizlogic","authvuln"]`)
- `src/detect/multistep/` skeleton: `mod.rs` + `budget.rs` (FamilyBudgets / FamilyPartition
  mirroring `bizlogic/budget.rs:60`) + `coverage.rs` (re-export `FamilyCoverage` + delegate to
  `capability::honest_status`) + `reserved.rs` (the six reserved detectors)
- `_multistep_bypass_direct_send` test-bypass negative control (`bizlogic/mod.rs:50-55` precedent)
- `src/surface.rs` additive `workflows: Vec<WorkflowFlow>` carrier (empty by default)
- nm cfg-coverage gate extension + cargo-tree before==after (the v9/v11 BUILD gate)

**Avoids:** no probe logic, no `replay_flow` door yet (reserved detectors report `Unavailable`).

### Phase B — Workflow bypass (depends on A; internal hard dep: `replay_flow` before oracles)

**Rationale:** the login-replay door MUST land before any oracle can probe — without it, workflow-
bypass probes cannot cross the gate chain. The door is the risk-first increment.
**Delivers (B1 = door, B2 = flow model + oracles):**
- **B1:** `Harness::replay_flow` in `harness.rs` (destructive-gated, metered); `WorkflowFlow` /
  `WorkflowStep` / `FlowVariant` types in `multistep/flows.rs`; `--workflows <path>` JSON parser
  (mirrors `bizlogic/invariants.rs:82`); `ControlState::workflow_phase` population path
- **B2:** the three `FlowVariant` oracles (Skip / Replay / Reorder) over declared flows; effect-
  witness (privileged-step-execution readback); firing negative controls; CWE-840 binding; honest
  `PolicyBlocked` without `--allow-destructive`

**Hard dep:** B1 before B2 — every oracle sends through `replay_flow`.

### Phase C — Source-to-sink chains (depends on A; internal hard dep: registry before oracles)

**Rationale:** the `TaintChainRegistry` + drain pass MUST land before any sink-class oracle —
without them, planted sentinels have nowhere to correlate. The registry is the risk-first
increment. **Phase C is independent of Phase B** — chain detectors do not call `replay_flow`.
**Delivers (C1 = registry, C2 = sink-class oracles):**
- **C1:** `TaintChainRegistry` + `ChainProbe` + `drain_and_correlate_chains` in
  `multistep/taint.rs` (sibling to `oast/pending.rs:80` + `oast/drain.rs:50`); the post-`run_scan`
  drain attach in `main.rs` (P38 precedent); seeded-RNG sentinel minting (`oast/mock.rs:65`
  pattern, no collaborator)
- **C2:** the five `SinkClass` oracles (Ssrf / Cmdi / Authz / OpenRedirect / StoredXss); the v2
  `xss.rs::stored_pass` promoted to the `StoredXss` handler; firing negative controls; CWE
  bindings (918/78/863/601/79)

**Hard dep:** C1 before C2 — every oracle plants/observes through the registry.

**B and C can run in parallel after A** (different files, different harness doors, no shared
mutable state). The orchestrator MAY fan them out as sibling phases.

### Phase D — Honest output, safety, determinism & close

**Rationale:** the shipped close-phase shape (v7-P45 / v9-P59 / v10-P64 / v11-P69).
**Delivers:** finding kinds + CWE bindings across JSON/NDJSON/SARIF (SARIF needs ZERO changes —
generic from `Finding.kind+cwe`, the v11 observation); the six-row coverage table; SEC gate
(credential hygiene — never leak planted sentinels or workflow cookies into findings/logs, the
SEC-02 precedent; send-monopoly grandchild control `multistep/mod.rs`); BUILD gates (cfg-coverage,
cargo-tree, determinism); docs refresh; independent security review + MILESTONE-AUDIT.

---

## 7. Open design forks (resolve at phase-discuss, NOT here)

1. **`workflow_phase` collapse-key status** — should two observations differing only in
   `workflow_phase` collapse to one `ControlState` (current v5 invariant: `workflow_phase` is NOT
   in `state_id`, `state.rs:51-52`) or split? **Recommendation:** keep it OUT of `state_id`
   (collapse is structure-only; the bypass oracle reads `workflow_phase` from the observation
   history, not from collapse). Confirm at Phase B discuss.
2. **Source-to-sink destructive tier** — the source-end plant is sometimes a write (profile-update
   POST). Is the plant itself `PolicyBlocked` without `--allow-destructive` (consistent with
   mass-assignment, `mass_assignment.rs:17-19`), or is the plant read-safe (the sentinel is
   benign)? **Recommendation:** destructive-gated — a planted sentinel at a write endpoint is a
   state change; honest `PolicyBlocked` without the flag, mirroring mass-assignment. Confirm at
   Phase C discuss (this is the per-family read-safe decision PROJECT.md defers).
3. **Spec-derived workflow sourcing** — AsyncAPI channel dependencies (v10) and OpenAPI
   `x-workflow` are candidate `SpecDerived` sources. Both are low-confidence (rarely present);
   `Declared`-only at v12.0 is the safe default. Defer `SpecDerived` to v12.x unless a target
   demands it. Confirm at Phase B discuss.
4. **`StoredXss` handler dedup** — promoting `xss.rs::stored_pass` to one of five chain handlers
   risks double-reporting (the v2 XSS detector AND the chain detector both fire on the same
   sentinel). **Recommendation:** the chain `StoredXss` handler is feature-gated to `multistep`
   and the v2 `stored_pass` short-circuits when `multistep` is active (or vice-versa). Decide at
   Phase C2 discuss.

---

## Confidence assessment

| area | confidence | basis |
|---|---|---|
| login-replay door = NEW `Harness::replay_flow`, NOT a `session_fixation_probe` extension | HIGH | `login.rs:260-307` (own client, no gates, outside send-monopoly) vs `harness.rs:316-444` (the gate chain); destructive privileged-step probes cannot ride the login-infra path |
| `ControlState::workflow_phase` is the v5 seam for workflow-bypass | HIGH | `state.rs:65` field exists, hard-`None` since v5 with explicit "ships when transition-inference lands" note |
| source-to-sink = v2 `stored_pass` (plant→observe) + v8 `MintedToken`/`PendingRegistry` (correlation) generalization | HIGH | `xss.rs:117-205` + `oast/pending.rs:80` + `oast/drain.rs:50` all read this session; the composition is mechanical |
| Locus doors, budget partitions, coverage table | HIGH | `candidate.rs:16-80`, `bizlogic/budget.rs:60-112`, `capability.rs:169`, `detect/mod.rs:220` all verified |
| `multistep` feature composition = zero new crates | HIGH | `Cargo.toml:213` (`bizlogic` composition precedent); both deps (`bizlogic`, `authvuln`) already pull only existing crates |
| Build sequence (A→B∥C→D) | HIGH | hard deps identified (B1→B2 door-before-oracle; C1→C2 registry-before-oracle); B and C touch disjoint files |

### Gaps to address at phase-discuss

- **`replay_flow` return contract** — `FlowProbeResult` needs the privileged step's status + the
  effect-witness readback shape; finalize at B1 plan time (the mass-assignment `mass_assignment.rs`
  readback ladder is the closest precedent).
- **`workflow_phase` observation-history store** — where the run's prior `workflow_phase` values
  live (on the `Harness`? on the detector? a run-scoped side table?). MEDIUM confidence
  recommendation: a run-scoped `Arc<Mutex<HashMap<state_id, Vec<StepId>>>>` cloned into the
  detector (the `PendingRegistry` clone-into-detector pattern, `blind_oob.rs:53`), finalized at B2
  plan time.
- **Sink-class oracle FP discipline** — the SSRF/cmdi chain oracles risk the same FP profile as v8
  OOB (sentinel echoed verbatim ≠ reached the sink context). The sink-class oracle MUST distinguish
  "surfaced at the sink" from "echoed in a reflection context" — the v2 structural-materialization
  oracle (`xss.rs:414`) is the StoredXss precedent; the others need their own structural signal.
  Flag at C2 plan time.

---

## Sources (all in-tree, verified this session)

- `src/detect/harness.rs` — gate chain (315-444), `inject`/`inject_as` (338-360), `inject_json`
  (456), `inject_proto` (548), `ws_send` (588), `replay_as` (881), `replay_as_metered` (947),
  `observe` (1013); `Identity` (30); `EnumBudget` (272)
- `src/login.rs` — `FormLogin` (23), `session_fixation_probe` (260-307), `parse_form` (278),
  `login_succeeded` (212)
- `src/state.rs` — `ControlState` (50-69), `workflow_phase` (65, RT:MINOR-2), `ActorStateOverlay`
  (113-130), `observe` (137)
- `src/detect/xss.rs` — `stored_pass` (117-205), marker minting (135), `materialized_markers` (414)
- `src/oast/mod.rs` — `MintedToken` (61), `Collaborator::mint` (114)
- `src/oast/pending.rs` — `PendingRegistry` (80), exact-key correlation (77-79), `record`/`take`
- `src/oast/drain.rs` — `drain_and_correlate` (50)
- `src/detect/blind_oob.rs` — `PendingProbe` record (274), register-always (191)
- `src/detect/candidate.rs` — `Locus` enum (16-80)
- `src/detect/relation.rs` — `RelationAttrs` (46), `RelationClass` (61), `CoverageStatus` (121)
- `src/detect/authvuln/mass_assignment.rs` — effect-witness contract (8-19)
- `src/detect/authvuln/mod.rs` + `src/detect/bizlogic/mod.rs` — the four-part family-module shape
- `src/detect/bizlogic/budget.rs` — `FamilyBudgets` / `FamilyPartition` (60-112),
  [RT:observe-budget-free] option-2 (10-16)
- `src/detect/bizlogic/invariants.rs` — `parse_declarations` (82), the Declared-only sourcing spine
- `src/detect/bizlogic/probe.rs` — `LocusKind` (32), `differential_probe` (110)
- `src/capability.rs` — `CapabilityStatus` (45), `honest_status` (169, the ONE shared impl)
- `src/detect/mod.rs` — `Detector` trait (106), `DetectorRegistry` (145), `family_coverage` field
  (220), `run_scan` (324)
- `src/main.rs` — `authvuln` registration (874-912), `bizlogic` registration (919-936), OAST drain
  attach (951-968, P38 post-scan-attach)
- `src/surface.rs` — `DeclaredInvariant` (372), `InvariantSource` (341, no `Trace` variant),
  `InvariantKind` (353)
- `Cargo.toml` — `[features]` `bizlogic = […]` (213), `authvuln = […]` (198)
- `src/lib.rs` — feature-gated `pub mod` precedent (40-67)

---
*Research completed: 2026-07-20 — ready for the v12 requirements + roadmap.*
