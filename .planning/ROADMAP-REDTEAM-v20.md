# Roadmap Red-Team — EvoCrawl v20.0 Deep DOM-XSS (DRAFT under test)

> **Independent roadmap pre-mortem — 2026-07-24.** Attacks `.planning/ROADMAP.md` (6 phases, 112–117)
> against `.planning/REQUIREMENTS.md` (LOCKED, 15 reqs), the folded interrogation
> (`.planning/REQUIREMENTS-INTERROGATION-v20.md`), and the pitfalls research (`v20-PITFALLS.md`).
> Every reuse claim in the roadmap Overview was re-verified against the REAL code at HEAD (file:line
> read, not trusted). The milestone SCOPE (4 axes, keep chromiumoxide — FORK-0) is NOT relitigated;
> its DECOMPOSITION is.

## HEADLINE VERDICT: **RESHAPE-NEEDED** — 1 BLOCKER · 5 MAJOR · 5 MINOR

The draft folded the interrogation faithfully and its reuse anchors are real — **8/8 re-verified, 0 wrong,
2 with a minor text drift** (none load-bearing). But it carries **one wiring hazard that routes the
milestone's headline FP risk through a mechanism I verified is coarse** (P115's `w_dom` gadget reward is
built on P112's per-run Firm-delta counter, and the shipped Firm tier is per-RUN, not per-flow — a benign
gadget chain co-occurring with any unrelated executing XSS is falsely rewarded), plus five reshape-grade
defects: a split requirement mapped to one phase, a capability-status wire channel built at the close but
first needed three phases earlier, an overloaded FP-headline phase, egress-denial tests deferred past the
phase that introduces the vector, and an nm-enrollment clause that is unsatisfiable as the source
extension is likely to be structured. A rubber-stamp would have shipped the coarse-tier gadget reward.

---

## Reuse-anchor re-verification (roadmap Overview claims vs REAL code)

| Anchor (roadmap claim) | file:line | Re-verified? | Drift |
|---|---|---|---|
| `let-f` rebind appended at END of chain | `src/evo/fitness.rs:126-133` | **YES** | none — two `#[cfg(feature="discover")] let f = f + …` rebinds at :126-127, :132-133; no `let mut`, no mid-expr insert. Appending a `dom-xss`-gated third link is byte-safe. |
| `Weights` cfg-gated fields | `fitness.rs:39-73` | **YES** | minor: the span conflates struct-field cfg (`w_discover`/`w_novel_ops` at :39-49) with the Default-impl cfg block (:67-73). Both real; default `Weights` = 5 fields (:57-62). Cosmetic. |
| CDP Fetch interceptor mirrors core Harness order | `main.rs:435-472` | **YES (text drift)** | `url_allowed` order is **`file:`-deny (:439) → scope (:443) → destructive-URL blocklist (:459) → destructive-method (:467)**. Roadmap P117 SC2 correctly states "scope → destructive-URL → method" (m7 folded) but OMITS the `file:` default-deny that is the true FIRST gate. |
| `new_page` opens fresh page in DEFAULT browser context | `main.rs:266-270` | **YES** | none — `self.browser.new_page("about:blank")`; no `create_browser_context`/incognito. This IS the ✎I-M5 gap the roadmap addresses in P115 (see MAJOR-3). |
| `absorb` per-run Firm tiering | `sidecar_executor.rs:279-298` | **YES** | none — `flow_confidence` computed ONCE from the global `resp.xss_execution` (:279-283) and applied to EVERY flow in the loop (:284-298). Per-RUN, not per-flow. Load-bearing for the BLOCKER. |
| `TAINT_SOURCES` const | `default_executor.rs:282-288` | **YES** | none — `pub const &[&str]`, 5 entries, **no `#[cfg]`**, on the always-compiled path; read by `mint_markers` (:338-344). This is the B1 source; see MAJOR-4 on the enrollment mechanism. |
| `usize_is_default` serde helper is `discover`-only | `execute.rs:91-95` | **YES** | none — `#[cfg(feature="discover")]`; P112 SC1's re-gate to `any(discover, dom-xss)` (✎I-m1) is required and correctly specified. |
| `WireTaintFlow` = `{source,sink}`; `xss_execution` separate global bool | `proto/src/lib.rs:108-116`, `:165` | **YES** | none — wire carries NO per-flow execution linkage; `TaintFinding` derives `Eq` INCLUDING `confidence` (`sidecar_executor.rs:54-64`). Load-bearing for the BLOCKER + MINOR-4. |

**8/8 anchors re-verified. 0 wrong. 2 minor text drifts** (interceptor `file:`-prelude; `Weights` span
conflation) — neither is a phase-breaking dependency on a mis-shaped seam.

---

## Per-phase verdict table

| Phase | Reqs | Independently demoable? | Riskiest-first? | Verdict |
|---|---|---|---|---|
| P112 — `w_dom` loop closure (byte-stable) | DOMFIT-01(base), DOMFIT-02 | YES — DEFAULT synthetic ablation is browser-free arithmetic; real-Chrome E2E `#[ignore]` | YES — byte-stable-default fitness is the top invariant risk, proven first; Firm flows exist from shipped v4 (no bootstrapping gap) | **SOUND** (MINOR-2) |
| P113 — SPA reach + event-driven settle | DOMSPA-01/02/03 | PARTLY — "renders NotObserved with a reason" needs the P117 wire channel | n/a | **RESHAPE** (MAJOR-2, MAJOR-5) |
| P114 — broadened sink/source + TT | DOMSINK-01/02 | YES | n/a | **RESHAPE** (MAJOR-4) |
| P115 — DOM-clobbering + PP + w_dom wiring + context isolation | DOMSINK-03/04 (+DOMFIT-01 completion, +SEC-21 M5) | NO — 4 workstreams, 2 most-FP-prone families | n/a | **BLOCKER** (B1) + **RESHAPE** (MAJOR-1, MAJOR-3, MAJOR-5) |
| P116 — char/substring provenance + sanitizer-bypass | DOMTAINT-01/02 | YES | n/a | **SOUND** (MINOR-4) |
| P117 — two-axis output + safety + close | OUT-22, SEC-21, BUILD-37/38 | YES | n/a | **SOUND** (MINOR-1, MINOR-3) |

---

## BLOCKER

### B1 — P115's `w_dom` gadget reward is wired through P112's Firm-delta counter, but the shipped Firm tier is PER-RUN (coarse) — a benign gadget chain co-occurring with any unrelated executing XSS is falsely rewarded (the exact Pitfall-1 over-claim the milestone pre-registered against)

**Evidence (source-verified).**
- P112 SC1 defines the `w_dom` counter `SequenceOutcome.taint_flow_count` as *"the per-eval delta of NEW
  `Firm`-tier flows — `absorb` snapshots `pre_len` filtered on `confidence == Firm` … and writes the
  delta."* That delta is computed over `self.taint_findings` in `absorb`.
- `absorb` sets `flow_confidence` **ONCE** from the GLOBAL `resp.xss_execution` bool
  (`sidecar_executor.rs:279-283`) and stamps it on **every** flow in the loop (`:284-298`). The wire
  carries no per-flow execution linkage (`WireTaintFlow` = `{source,sink}`, `proto/src/lib.rs:108-116`;
  `xss_execution` is a separate global bool `:165`). **So one executing XSS marks ALL co-occurring flows
  `Firm`** — re-verified, and documented by P112 SC5 itself as a "run-level attribution ceiling."
- P115 SC3 then says *"a confirmed gadget-family Firm flow now contributes to the `w_dom` delta."* If a
  gadget flow is recorded as a `TaintFinding` (or otherwise folded into `taint_flow_count`'s
  Firm-filtered delta), it INHERITS the coarse per-run `flow_confidence`.

**Why it blocks.** For ordinary marker taint, the per-run coarseness is a benign *steering* ceiling
(P112 SC5). For **gadget families it is the central FP hazard** (Pitfall 1, `v20-PITFALLS.md:29-45,178`):
a clobberable name / pollutable prop with **no consuming gadget** must stay `Tentative`/surface-fact and
must NEVER feed `w_dom` at `Firm` weight (`v20-PITFALLS.md:36`, `:41` warning sign "`w_dom` reward
correlating with the number of clobberable names rather than confirmed executions"). But if a benign
gadget-relevant flow is present on the same run as ANY unrelated executing XSS (common on
framework-heavy SPAs where `Object.prototype` is polluted by benign libs, `v20-PITFALLS.md:43`), the
coarse tier stamps it `Firm` and `w_dom` rewards it. The roadmap routes the milestone's headline risk
through a mechanism I verified cannot distinguish which chain executed.

**RESHAPE.** P115 MUST specify that gadget-family `Firm` is established by **per-candidate oracle
execution** — the oracle drives ONE candidate clobber/pollution state and observes whether `__xss` fires
for **that** probe (the DOM-Invader PoC model, `v20-PITFALLS.md:37`) — recorded on the new
`WireTaintFlow.gadget_chain` field (P115 SC4) with its **own** per-candidate confidence, **decoupled
from the global `xss_execution`**. The `w_dom` gadget contribution MUST count only these
per-candidate-confirmed gadget executions, via a path SEPARATE from the coarse `taint_flow_count` Firm
delta. If per-candidate attribution is infeasible without the per-flow execution wire linkage (currently
DEFERRED — `REQUIREMENTS.md:168`), that linkage becomes an **in-scope P115 prerequisite**, not an
optional future item. Either way, P115 SC3 as worded (gadget Firm "contributes to the w_dom delta" via
the P112 coarse counter) is unsafe and must be rewritten.

---

## MAJOR

### M1 — DOMFIT-01's acceptance is delivered across TWO phases (P112 base + P115 completion) but the coverage table maps it to P112 alone

**Evidence.** The coverage table (roadmap :257) lists `DOMFIT-01 | 112`. But P112 SC5 explicitly defers
part of DOMFIT-01: *"`w_dom` is NOT yet wired to any gadget family (deferred to P115…)"* and P115 SC3 is
titled *"`w_dom` gadget wiring (**DOMFIT-01 completion**)."* DOMFIT-01's own text
(`REQUIREMENTS.md:48-49`) makes the gadget wiring part of the requirement. So DOMFIT-01's acceptance
genuinely spans P112 **and** P115 — a success criterion in P115 completes a requirement the table says is
owned by P112.

**Why it matters.** The coverage table is the lock-time contract that "every req maps to exactly one
owning phase." DOMFIT-01 is the one requirement whose acceptance is split, and the table hides it — a
future verifier checking "DOMFIT-01 done?" at P112 close would wrongly pass it.

**RESHAPE.** Show `DOMFIT-01 | 112 (base term) + 115 (gadget-family wiring)` in the coverage table,
mirroring how SEC-21/BUILD-37/38 already show a primary phase + re-assertion spine. State in P112 that
DOMFIT-01 is **partially** delivered (base term over shipped v4 Firm flows) and completed in P115.

### M2 — The capability-status + reason wire channel (OUT-22 / ✎I-M4) is BUILT in P117 but first PRODUCED and CLAIMED-RENDERED in P113

**Evidence.** P117 SC1 builds the channel: *"A capability-status+reason wire channel (`SidecarResponse`
`Vec<{family,status,reason}>`, serde-default …) carries sidecar-only reasons
(closed-shadow-introspection / settle-timeout / un-traversed-framework) across the stdio boundary."* But
those reasons ORIGINATE earlier: P113 SC2 produces the closed-root introspection reason and *"renders
`NotObserved` with a reason"*; P113 SC3 produces settle-timeout; P114 SC3 produces the TT downgrade
reason. The channel to carry them across `stdio` does not exist until P117. Verified: today the wire has
no such field (`SidecarResponse`, `proto/src/lib.rs:124-181`).

**Why it matters.** P113 SC2 claims to *render* `NotObserved`-with-reason, but there is no cross-boundary
channel until P117 — so P113 as scoped can only OBSERVE the opacity sidecar-side; the "render" is
unbuildable in P113. This is a hidden dependency on later machinery. It also fragments OUT-22's evidence
across four phases with no owner for the intermediate storage.

**RESHAPE.** Pull the `SidecarResponse` capability-status+reason channel into **P113** (the first phase
that produces a reason), so P114/P115 populate it as they add families and P117 only *renders* it.
Alternatively, reword P113/P114/P115 to "records the reason sidecar-side (channel + rendering land in
P117)" and remove the word "renders" from P113 SC2. The former is cleaner and keeps each phase's honesty
output demoable end-to-end.

### M3 — P115 is too heavy to verify independently: two most-FP-prone families + `w_dom` wiring + fresh-context isolation in ONE phase; and the isolation (needed for delta correctness) lands too late

**Evidence.** P115 carries FOUR distinct workstreams: (SC1) DOM-clobbering oracle + firing control;
(SC2) prototype-pollution oracle across **two** distinct finding kinds + firing controls; (SC3) `w_dom`
gadget wiring + P112 ablation re-run; (SC4) fresh **browser context** per sequence (SEC-21/✎I-M5) +
`gadget_chain` wire field. DOM-clobbering and prototype-pollution are *the single most FP-prone class in
the DAST literature* (`v20-PITFALLS.md:17,29`), each demanding its own real oracle + FIRING negative
control. Bundling both, plus the flagship's gadget wiring, plus browser-context infrastructure, into one
phase makes independent verification of any one workstream impossible without the others.

Separately, fresh-context isolation is a SEC-21 primitive orthogonal to the gadget oracles: it affects
**every** multi-eval real-Chrome run and is a prerequisite for `w_dom` delta correctness across evals
(context-persisted `storage`/`cookie`/`windowName` markers game the delta — ✎I-M5, verified: `new_page`
is same-context, `main.rs:266-270`). Landing it only in P115 means the `w_dom` per-eval delta (live in
`dom-xss,sidecar` builds from P112) is corruptible for the P112→P115 window.

**RESHAPE.** (a) **Pull fresh-browser-context isolation into P113** — it belongs with the first
deepening of browser behavior (the settle-mechanism phase), makes `w_dom` delta correct from P113
onward, and shrinks P115. (b) **Split the gadget phase**: P115a = DOM-clobbering oracle + firing control
(DOMSINK-03); P115b = prototype-pollution two-kind oracle + firing controls (DOMSINK-04) + the
`w_dom` gadget wiring (DOMFIT-01 completion, now safely per-candidate per B1). Each half then ships one
family with its control and is independently demoable — matching the "every family ships its control
in-phase" invariant.

### M4 — P114's `.rodata`-guard fold pledges nm-enrollment of new `dom-xss` source symbols, but a `#[cfg]`-attributed literal inside the existing anonymous-`.rodata` const produces NO enrollable named symbol — the enrollment clause is unsatisfiable as likely structured

**Evidence.** `TAINT_SOURCES` is a `pub const &[&str]` (`default_executor.rs:282-288`, re-verified). P114
SC2 / BUILD-37 require *"the new symbols are enrolled in nm cfg-coverage."* The natural implementation —
cfg-attributing the three new string literals inside the existing const (`&["location", …, #[cfg(feature
="dom-xss")] "cookie", …]`) — keeps default byte-unchanged (good) but adds **no new named symbol**:
`TAINT_SOURCES` exists in both builds; the extra entries are anonymous `.rodata`. `nm` is symbol-blind to
them (exactly the v19 ✎I-M4 / B1 trap, `v20-PITFALLS.md:104,110-111`), so the pledged enrollment gate is
**vacuous** — the ONLY remaining protection is the graph-blind sha (passes trivially) plus a manual
rodata diff. The B1 remediation would silently regress at the mechanism level.

**Why it matters.** BUILD-37's whole point is that the sha is graph-blind and nm is symbol-blind, so a
gated content change needs a NAMED cfg-gated anchor for the nm gate to have teeth. Without it, P114
re-opens the exact blind spot the milestone pre-registered against.

**RESHAPE.** P114 MUST structure the source extension as a **separate, named, `#[cfg(feature="dom-xss")]`
item** (e.g. a `#[cfg(feature="dom-xss")] const DOM_XSS_TAINT_SOURCES: &[&str]` chained into
`mint_markers`, or a named accessor fn) — something that emits a symbol `nm` can see present under
`dom-xss` and **absent** under default — NOT cfg-attributed literals inside the anonymous-rodata
`TAINT_SOURCES`. State the enrollment acceptance as "the `dom-xss` source symbol appears in `nm` under
`--features dom-xss` and is absent from the default build."

### M5 — Egress-denial (`url_allowed`) tests for the web-component and clobbered-form vectors are deferred to P117, past the phase that introduces each vector — violating Pitfall-5 in-phase discipline

**Evidence.** P113 introduces web-component subtree traversal (DOMSPA-02) but its SC5 adds a `url_allowed`
denial case ONLY for the pushState-triggered off-scope `fetch` — no web-component-internal-request denial
case. P115 introduces the clobbered-form auto-submit vector (DOM clobbering, DOMSINK-03) but its SC5 only
runs the send-monopoly scan; the clobbered-form `url_allowed` denial case is deferred to P117 SC2. Pitfall
5 (`v20-PITFALLS.md:133,141,256`) is explicit: *"`url_allowed` unit tests add cases proving a
pushState-triggered off-scope `fetch`, a clobbered-form POST, and a web-component internal request are
all DENIED"* in the phase that owns the vector; the "looks done but isn't" checklist (`:230`) lists the
missing pushState/clobber/web-component denial cases as a per-vector gap.

**Why it matters.** A new egress vector exists and is exploitable from the phase that introduces it; if
its denial isn't asserted until the close, there is a multi-phase window where an interceptor-bypass
could pass every gate. The `url_allowed` fn is unit-testable without live CDP (`main.rs:435-472`,
verified) — there is no reason to defer.

**RESHAPE.** Move the **web-component-internal-request** `url_allowed` denial case into **P113 SC5**
(alongside pushState), and the **clobbered-form POST** denial case into **P115 SC** (with the clobbering
oracle). P117 SC2 keeps only the consolidated re-assertion of all three.

---

## MINOR

### m1 — Interceptor gate-order text omits the `file:` default-deny prelude
P117 SC2 (and the Overview) state the order "scope → destructive-URL → method." The real `url_allowed`
denies the `file:` scheme FIRST, before scope (`main.rs:439-441`, re-verified). Cosmetic, but the new
denial tests should assert against the true sequence (file:-deny → scope → destructive-URL → method) so a
`file:`-scheme vector is covered. **Clarify** the gate-order text.

### m2 — P112 SC4 real-Chrome E2E could report a non-zero Firm count from context contamination, not a genuine flow, if ever run multi-eval
P112 SC4 asserts "a non-zero Firm `taint_flow_count` on a known-injectable fixture (set-membership)."
Fresh-context isolation does not land until P115 (see M3). A single-fixture, single-eval E2E is safe (no
prior eval to inherit persisted markers), but the criterion should **state it runs a single isolated
eval** (or note that multi-eval delta correctness is only established once isolation lands). **Clarify.**

### m3 — P117 feature-gates the DOM §9.3 rows, diverging from the always-present detect-family convention — disclosed, but only in the roadmap
P117 SC1 correctly resolves the byte-identical tension (✎I-M4) by feature-gating DOM §9.3 rows. This
diverges from the shipped "every family always appears / absence-of-evidence is first-class"
convention (`src/detect/authvuln/reserved.rs:4-9`, `coverage.rs:5-6`). The divergence is honest (the
family isn't compiled under default) but should be **documented in the coverage module itself**, not just
the roadmap, so a future reader doesn't "fix" the missing DOM rows. **Clarify** the acceptance to include
an in-code comment recording the deliberate divergence.

### m4 — `WireTaintFlow` gains `Eq`-participating fields across P115 (`gadget_chain`) and P116 (`partial`, `sanitizer_bypassed`); flow-dedup identity may fracture
`WireTaintFlow` derives `PartialEq, Eq` (`proto/src/lib.rs:107`) and `TaintFinding` dedups via `contains`
including `confidence` (`sidecar_executor.rs:54-64,295`, verified). Adding fields that participate in `Eq`
means two otherwise-identical flows differing only in `partial`/`sanitizer_bypassed` become DISTINCT
findings — potentially inflating the `taint_flow_count` delta. **Clarify** that dedup identity stays
`(source, sink)` (or `(source, sink, kind)`), with the new provenance fields NOT part of the dedup key.

### m5 — `Weights` reuse-anchor span (`fitness.rs:39-73`) conflates struct-field cfg lines with the Default-impl cfg block
Cosmetic: the cfg-gated struct fields are :39-49 and the cfg-gated Default entries are :67-73; the single
"39-73" span reads as one block. Both are real and the byte-safety argument holds. **No action needed
beyond noting the precise lines** if the plan cites them.

---

## What is genuinely sound (verified, not assumed)

- **No bootstrapping gap for base `w_dom` (P112).** A Firm taint flow CAN come from the shipped v4 path
  before any Axis-3 oracle: `location.hash → innerHTML` with real execution sets `xss_execution=true`
  (`main.rs` taint machinery + `absorb:279-283`), stamping the flow `Firm`. P112's real-Chrome E2E is
  therefore non-vacuous, and P112's DEFAULT synthetic ablation (SC3) is pure arithmetic over
  `SequenceOutcome{taint_flow_count:k}` (browser-free), so it needs neither an oracle nor context
  isolation. P112's ablation is NOT vacuous. **Correct.**
- **P112 riskiest-first.** Byte-stable-default fitness is the top invariant hazard (Pitfall 3), and it is
  proven FIRST with the `let-f`/cfg discipline that re-verified against `fitness.rs:126-133,39-73`.
  **Correct.**
- **P115 gadget wiring correctly DEFERRED** relative to the family oracles (wired only after SC1/SC2 prove
  non-vacuous) — matches DOMFIT-01's "wire to a family only after its oracle is non-vacuous." The DEFER is
  right; only the *mechanism* it wires into is wrong (B1).
- **Firm-only delta filtering (P112 SC1)** is implementable: `TaintFinding` `Eq` includes `confidence`
  (:54-64), so a Firm-filtered `pre_len`/post count over `taint_findings` is well-defined. A
  Tentative→Firm promotion adds a distinct record and correctly counts as a newly-Firm flow.
- **DOMSPA-01 egress, DOMSPA-02 closed-shadow nuance (m4), DOMTAINT-01 anchor non-leak (M2),
  DOMTAINT-02 sanitizer-bypass control, DOMSINK-02 TT firing control (M3)** — all folded from the
  interrogation into the correct phases with the correct wording.

---

## Reshape summary (for the fold)

| ID | Grade | Phase | One-line reshape |
|---|---|---|---|
| B1 | **BLOCKER** | P115 | Gadget `Firm` MUST be per-candidate oracle execution (its own `gadget_chain` confidence, decoupled from global `xss_execution`); `w_dom` gadget reward counts only those, NOT the coarse `taint_flow_count` Firm delta. If infeasible w/o per-flow wire linkage, that linkage is an in-scope P115 prerequisite. |
| M1 | MAJOR | P112/P115 | Coverage table: `DOMFIT-01 → 112 (base) + 115 (gadget wiring)`; P112 marks DOMFIT-01 partial. |
| M2 | MAJOR | P113/P117 | Pull the capability-status+reason wire channel into P113 (or reword P113–116 to "records sidecar-side; rendered P117"); remove "renders" from P113 SC2. |
| M3 | MAJOR | P113/P115 | Pull fresh-browser-context isolation into P113; split P115 into P115a (clobbering) + P115b (prototype-pollution + w_dom wiring). |
| M4 | MAJOR | P114 | Extend sources via a NAMED `#[cfg(feature="dom-xss")]` item (nm-enrollable), never cfg-attributed literals in the anonymous-rodata `TAINT_SOURCES`. |
| M5 | MAJOR | P113/P115 | Web-component denial `url_allowed` case → P113; clobbered-form denial case → P115; P117 keeps the consolidated re-assert. |
| m1 | MINOR | P117 | Gate-order text: add `file:` default-deny as the true first gate. |
| m2 | MINOR | P112 | P112 SC4 E2E asserts a single isolated eval; note multi-eval delta correctness lands with P115 isolation. |
| m3 | MINOR | P117 | Document the DOM §9.3 feature-gating divergence in the coverage module, not just the roadmap. |
| m4 | MINOR | P115/P116 | Keep flow dedup identity `(source, sink[, kind])`; new provenance fields not in the `Eq` dedup key. |
| m5 | MINOR | — | `Weights` anchor precise lines are :39-49 (fields) + :67-73 (Default); cosmetic. |

*Red-team complete. Verdict: **RESHAPE-NEEDED** (1 BLOCKER · 5 MAJOR · 5 MINOR). Reuse anchors: **8/8
re-verified, 0 wrong, 2 minor text drifts.** Re-cut P115 (B1 + M3), fix the DOMFIT-01 mapping (M1), move
the capability channel (M2) and denial tests (M5) earlier, and pin the nm-enrollable source symbol (M4)
before co-driver LOCK. Re-run this red-team on the reshaped draft.*
