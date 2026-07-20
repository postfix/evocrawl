# Roadmap Red-Team — v12.0 Multi-step business-logic (workflow bypass + source-to-sink)

**Pass:** 2026-07-20 (independent `anvil-roadmap-red-team` gate, OMP `task` agent standing in —
anvil-cc spawn non-functional in this env).
**Roadmap under review:** `.planning/ROADMAP.md` (v12.0, phases 70–73, 12 reqs).
**Verdict:** **SHIP-WITH-CHANGES**
**Coverage:** 12/12 mapped (PASS) — every v12.0 req maps to exactly one authoritative phase
(BUILD-23 → P70 + re-verify P73 is a single-owner split, matching the v11 BUILD-21 / v10 BUILD-19
precedent). Traceability table clean. MITRE CWE-840→841/837 correction verified MITRE-accurate.

**Findings:** 0 BLOCKER · 7 MAJOR · 5 MINOR — ALL folded into `.planning/ROADMAP.md` as
AUTHORITATIVE amendments (the "Red-team fold" section). No silent-false claim on the order of
v11's observe-budget-free BLOCKER — the load-bearing `replay_flow` door shape was honestly
flagged as `[FORK:replay-flow-door]`, not hidden.

## Findings

### [RT:replay-flow-door-shape] — MAJOR · P70

**The `replay_flow` door claim is structurally in tension: `inject_as` takes ONE `Candidate` + ONE
`payload`, but a login-replay is a GET→parse→POST *sequence*.**

- **Evidence (HEAD):** `harness.rs:352-360` `inject_as(&self, identity, candidate, payload)` takes
  ONE `&Candidate` + ONE `&str`. Every shipped `Locus` is single-step. `inject_as_gated`
  (`:372-444`) builds ONE request + issues ONE send. The shipped multi-step precedent
  `login::session_fixation_probe` (`login.rs:259-307`) does GET→parse→POST by going AROUND the
  harness with its own `reqwest::Client` + direct `.send().await`.
- **Fold (folded into ROADMAP):** `Harness::replay_flow` is a NEW orchestrator method that (1) GETs
  the login page via a read-locus candidate through `inject_as_gated`, (2) parses the form in-tree,
  (3) POSTs creds via `FormField`/`JsonBody` through `inject_as_gated` — gate chain inherited
  verbatim, NO new `Locus`, NO widening of `inject_json_read`. Reword "NEW send-class" → "new
  orchestrator method routing two existing-door calls".

### [RT:replay-flow-helper-visibility] — MAJOR · P70

**`login::parse_form`/`login_succeeded` are PRIVATE (`login.rs:102`/`:207`, no `pub`).**

- **Fold:** make both `pub(crate)` (un-gated visibility edit; no default codegen change; nm green).

### [RT:replay-flow-not-generalizable-to-privileged-steps] — MAJOR · P70↔P71

**`replay_flow` is auth-transition-only; `parse_form`/`login_succeeded` are login-form-specific.**

- **Fold:** `replay_flow` establishes pre-probe session state ONLY. P71 privileged-step probes use
  the EXISTING `inject_*` doors with the baseline-authenticated identity — NOT `replay_flow`.

### [RT:taintchainregistry-mintedtoken-mismatch] — MAJOR · P70/P72

**`MintedToken` carries a callback `host` (OOB-shaped); source-to-sink is SYNCHRONOUS observe.**

- **Evidence (HEAD):** `oast/mod.rs:60-67` `MintedToken { token, host }`; `drain_and_correlate`
  (`oast/drain.rs:48`) is async + polls a `Collaborator`. v2 stored-XSS uses neither — it plants
  `EVOSTORED{id}z` via `harness.inject`, observes via `harness.observe`, dedups via local
  `HashSet`.
- **Fold:** `TaintChainRegistry` is a sibling to `oast/pending.rs` reusing `DashMap`+`take`
  discipline, with `ChainToken { marker }` (NOT `MintedToken`). `drain_and_correlate_chains` is a
  NEW synchronous function. Correct "reuses MintedToken" wording.

### [RT:storedxss-double-report-real] — MAJOR · P72↔P73

**`chain-xss` is effectively dead code under the dedup resolution (always NotObserved/Unavailable).**

- **Evidence (HEAD):** v2 `xss.rs:117-215` already emits `Finding { kind: "xss", cwe: 79, Firm }`
  for plant→observe XSS.
- **Fold (chosen):** DROP `chain-xss` as a finding kind. OUT-15 = 3 workflow + 5 chain kinds
  (sqli/cmdi/ssrf/redirect/authz). MULTISTEP-06 drops stored-XSS from the chain handler list (v2
  owns it). 6 chain reserved detectors, not 7.

### [RT:sec-regression-tripwire-not-extended] — MAJOR · P70/P73

**`sec_regression.rs:298-307` required-files + `:319-333` per-module control are HARDCODED to
bizlogic.**

- **Fold:** P70 extend required-files to `multistep/{mod,budget,coverage,reserved}.rs`; P73 extend
  per-module control to `_multistep_bypass_direct_send`.

### [RT:banned-dep-gate-not-extended] — MAJOR · P73

**`banned-dep-gate.sh` doesn't check `--features multistep`.**

- **Evidence (HEAD):** `cargo tree -e no-dev --features bizlogic,authvuln` carries NO banned crate
  (rustls uses `ring` not `aws-lc`); but a future transitive change would slip through.
- **Fold:** P73 add a `--features multistep` banned-class + serde_yaml/serde_yml/libxml assertion
  mirroring the v10 block.

### [RT:summary-zero-new-crates-overclaim] — MINOR · docs

**SUMMARY.md "zero new crates in ANY graph" is false (multistep graph +27 vs default).**

- **Fold:** correct to "zero new dep declarations; default graph unchanged".

### [RT:workflow-phase-stale-v10-comment] — MINOR · P70

**`state.rs:63-64` doc says "until v10"; stale (v10/v11 shipped without promoting it).**

- **Fold:** update to "until v12" when promoting at P70.

### [RT:relogin-guard-precedent-overload] — MINOR · P70

**`ReloginGuard` (`session.rs:73-84`) is a crawl-lifetime coordinator, not a per-probe guard.**

- **Fold:** reword "bounded by the `ReloginGuard` precedent" → "AUTH-06 `ReloginGuard` DISCIPLINE
  (bounded attempts + backoff)".

### [RT:attacksurface-literal-construction-cost] — MINOR · P70

**Additive `declared_flows` field ≈40 literal-construction sites (no `#[derive(Default)]`).**

- **Fold:** allocate the literal-construction update as a named P70 sub-task (mirror v10/v11).

### [RT:p71-p72-not-fully-disjoint] — MINOR · P70↔P71↔P72

**P71+P72 both edit `multistep/mod.rs` + `FamilyBudgets` — NOT fully disjoint.**

- **Fold:** P70 pre-registers ALL 6 chain detectors + `workflow-bypass` + ALL `FamilyBudgets`
  partitions (honest Unavailable). P71/P72 then only fill in oracle impls. P72 does NOT need
  `replay_flow` (rides baseline-authenticated `Harness::observe`).

## Verified sound at HEAD (16 seam claims)

- **MITRE CWE correction ACCURATE:** CWE-840 = CATEGORY, mapping PROHIBITED; CWE-841 (Class,
  ALLOWED, MemberOf 840); CWE-837 (Base, ALLOWED, MemberOf 840). 841 fits step-skip/reorder;
  837 fits step-replay.
- **`ControlState::workflow_phase` promotion preserves equality-collapse:** `compute_state_id`
  (`state.rs:163-179`) takes only `(target_revision, route_class, structure_signature,
  client_class)` — `workflow_phase` is NOT a hash input. Blast radius tiny (state.rs + 2 test
  files).
- **`login.rs::session_fixation_probe` REALLY runs outside send-monopoly** (own client, no gates).
- **`inject_json_read` widening WOULD re-open the v6 [RT:door] anti-pattern** (`:487-507` is the
  ONLY caller skipping gate 2).
- **`Harness::observe` GET-only, witness_budget precedent shipped** (bizlogic/budget.rs:31-35).
- **CapabilityStatus 7-status lattice + honest_status covers every coverage-table status.**
- **v11 anti-inference type-level guard clean for v12's Declared-only default.**
- **`multistep = ["bizlogic","authvuln"]` composed graph carries NO banned crate** at HEAD.
- **`replay_as`/`replay_as_metered`/`observe` doors exist + run the full gate chain.**
- **`allow_destructive` + `is_destructive` + `DESTRUCTIVE_METHODS` gate every body-bearing send.**
- **`reserved_detectors()` plug-in generalizes** (v9 authvuln, v11 bizlogic).
- **SARIF derives generically from Finding.kind+cwe** — zero SARIF edits.
- **v2 stored-XSS `materialized_markers` dedup is a real `take`-on-correlate precedent.**
- **`honest_status` 4-boolean decision maps cleanly onto v12's effect-witness ladder.**
- **12/12 requirement→phase coverage PASS.**
- **`Harness::inject_json`/`inject_proto` route through `inject_as`** — the precedent `replay_flow`
  mirrors.

## Ordering risks

- **P70 → P71 AND P70 → P72** (explicit): both HARD-DEPEND on P70 substrate.
- **P70 → P71 ↔ P72 hidden coupling** (m12): both edit mod.rs + FamilyBudgets. Pre-register in P70.
- **P72 → replay_flow?** (m12): clarified — P72 rides baseline-authenticated observe, does NOT need
  replay_flow.
- **P70 → P73** (SEC-14): multistep tripwire + banned-dep extensions depend on P70 scaffolding.

---
*Red-team completed 2026-07-20. All 12 findings (0 BLOCKER · 7 MAJOR · 5 MINOR) folded into
`.planning/ROADMAP.md` as AUTHORITATIVE amendments before the autonomous phase loop started.*
