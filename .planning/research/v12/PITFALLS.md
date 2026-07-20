# v12.0 Pitfalls — FP & Footgun Catalog for Workflow-Bypass + Source-to-Sink Detection

> **Scope:** the two v12.0 business-logic families only (PROJECT.md §34–78): **workflow bypass**
> (step skip/replay/reorder, step-state confusion via a bounded login-replay door) and
> **source-to-sink chains** (stored input reaching non-XSS sinks on a LATER request). Race/TOCTOU
> is explicitly OUT.
>
> **Audience:** the v12.0 requirements + roadmap authors. Each pitfall is a detector-author
> mistake — not generic "validate your inputs" advice — and is grounded in the shipped EvoCrawl
> substrate (the one gated `Harness` 7-gate chain `src/detect/harness.rs`, the v5
> `ControlState`/`ActorStateOverlay` `src/state.rs`, the v8 `PendingRegistry` plant→drain→
> exact-token correlate `src/oast/pending.rs`, the v9 mass-assignment readback Firm witness
> `src/detect/authvuln/mass_assignment.rs`, the v9 CSRF `PolicyBlocked`-for-active-confirm
> `src/detect/authvuln/csrf.rs`, and the v11 sentinel-asymmetry 4-way matrix
> `src/detect/bizlogic/probe.rs`).
>
> **Companion docs:** STACK.md, FEATURES.md, ARCH.md (this doc cross-references phases by the
> family-level phase names below; v12.0 is not yet decomposed into P70+ in PROJECT.md, so names
> are used: **WP**=workflow-bypass probe phase, **SP**=source-to-sink taint-plant phase,
> **LR**=bounded login-replay door phase, **DR**=post-scan drain/correlate phase, **WP-DESIGN**
> / **SP-DESIGN**=family design/requirements phase).
>
> **Method:** external claims cite real sources; quality graded. `[INFERENCE]` flags claims not
> directly verified against a source.

## How to read

Each pitfall:
- **Warning sign** — what shows up in the data, code, or output when you're about to (or already
  have) walked into it.
- **Prevention** — a concrete mechanism, tied to a shipped primitive where possible.
- **Phase mapping** — where in the v12.0 roadmap it must land.
- **Sources** — citations, graded (A=spec/canonical, B=vendor doc, C=community/blog, [INFERENCE]=no source).

---

## (a) WORKFLOW-BYPASS False Positives

### WF-1 — Skipping a step that the server doesn't actually require (idempotent / concurrent-valid flows)

- **Warning sign.** The probe jumps step N→N+2 and step N+2 returns 200. You ship a Firm "workflow
  bypass." But the app is *idempotent at the business level* (e.g. a confirm step that's only
  enforced for the "review then commit" UX path) or *concurrent-valid* (a stateless REST design
  where each request re-validates independently — POST `/cart/checkout` carries the cart id and
  doesn't care whether `/cart/review` was hit). 2xx-on-skip ≠ "privileged action performed."
- **Prevention.** The finding's *acceptance criterion is a privileged-action effect witness*, not
  a step-N+2 200. Mirror the v9 mass-assignment discipline exactly (`mass_assignment.rs`: a
  field echoed but not persisted is `Degraded`; only a readback is `Firm`). For workflow bypass,
  the witness is a **downstream privileged effect** (a real order row, a password changed, a
  payment captured) — never the intermediate 2xx. v11's `non_negative.rs` GET-vs-POST distinction
  is the lighter precedent: a GET acceptance is Tentative, only a destructive readback is
  Degraded. Without an effect witness the finding ships `Degraded: skip-accepted-no-effect`,
  never Firm.
- **Phase.** WP-DESIGN + WP. The "privileged-action effect witness" must be in the family
  honesty contract BEFORE any probe code.
- **Sources.** OWASP WSTG v4.2 **WSTG-BUSL-06** "Testing for the Circumvention of Work Flows"
  (4.10.6) — explicitly notes the test must show the workflow's *intended function* was reached,
  not just that an intermediate request returned 200 (A). CWE-840 (business logic errors) is the
  PROJECT.md-sanctioned mapping only when the violation IS the business logic. [INFERENCE] the
  idempotent-flow FP is a detector-author failure mode absent from WSTG-BUSL-06 because WSTG is
  human-tester-oriented.

### WF-2 — Client-side-only state enforcement (true positive, but the effect is unprovable black-box)

- **Warning sign.** The app's state machine is enforced only in JS (e.g. a hidden `step=2` field
  the server echoes but never validates). The skip "succeeds" — but the server was never enforcing
  in the first place, so there is no *bypass* (you can't bypass a check that doesn't exist). This
  is the workflow analog of v11's "field echoed but not persisted" mass-assignment anti-pattern.
- **Prevention.** Two-tier honesty: report the **absence of server-side enforcement** as
  `Degraded` (observational — "no server-side state machine detected at this transition"), and
  reserve `Firm` for "server-side enforcement was probed and the privileged action executed
  anyway" (the privileged-action-effect witness from WF-1). Never conflate "the client didn't
  enforce" with "the server didn't enforce."
- **Phase.** WP-DESIGN (honesty tiers) + WP (probe).
- **Sources.** OWASP WSTG v4.2 **WSTG-BUSL-03** "Test Integrity Checks" (4.10.3) distinguishes
  client-side from server-side integrity controls (A). v9 `csrf.rs` already implements this exact
  shape: missing token + `SameSite`-defended cookie ⇒ `Degraded` (the browser-enforced defense
  makes it defense-in-depth only), not Firm — the precedent for "defense exists, just elsewhere."

### WF-3 — Session coupling (probe in session A pollutes session B)

- **Warning sign.** The probe replays a multi-step flow in identity A's `OriginScopedJar`
  (`harness.rs:30-41`) but the app cross-wires state by *user id*, not by session (e.g. cart or
  workflow-progress keyed on the authenticated principal). A's skip-test now leaves B's cart in a
  weird state, and a *later* B-replay false-positives as "bypass." Flaky across runs.
- **Prevention.** (1) The workflow-bypass probes MUST run under a **dedicated scan identity** with
  its own `Identity` (its own `OriginScopedJar` + `AuthContext`, never the crawl's primary
  identity) — the v2/v5 multi-identity isolation primitive (`Harness::inject_as`) already exists
  for exactly this. (2) The **one-baseline-account discipline** (see ST-1) keeps all mutation on
  one known account. (3) Tests that assert "B is unaffected by A's probe" must be in the firing
  negative-control set for WP.
- **Phase.** WP-DESIGN (identity selection) + WP (probe) + WP-VERIFY (negative control).
- **Sources.** OWASP WSTG v4.2 **WSTG-SESS-08** "Testing for Session Puzzling" (4.6.8) — the
  canonical session-state-cross-talk reference (A). Burp's "session-aware scanning" docs treat
  per-scan cookie jars as the antidote (B, PortSwigger doc). [INFERENCE] that an automated
  scanner specifically needs a per-detector identity is not in WSTG; it follows from the v5
  `ActorStateOverlay` invariant that actor-visible differences must not split the shared
  `ControlState` (`src/state.rs:5-22`).

### WF-4 — CSRF-token / state-token interplay masking the step skip

- **Warning sign.** The skip probe reuses a captured CSRF token (or OAuth `state`) and the server
  rejects with 403/419 — *not* because the workflow is enforced, but because the token is
  consumed/expired/single-use. The detector reads 403 as "step enforced" and ships a false clean.
  Conversely: a token-bound step that's actually missing enforcement gets a 2xx because the token
  itself is the only check, and you ship a bypass.
- **Prevention.** Decouple the two checks: (a) verify CSRF-token mechanics separately via the
  shipped v9 CSRF detector (`csrf.rs` — already produces `Firm`/`Degraded` per SameSite + token
  presence); (b) the workflow-bypass probe holds the token mechanics *constant* (same token,
  freshly minted per attempt via a per-probe form-GET, exactly as `session_fixation.rs` reuses the
  shipped form-login flow) and varies only the *step order*. A rejection in (b) means workflow
  enforcement; in (a) means CSRF. Never report a CSRF-token-failure as a workflow negative.
- **Phase.** WP-DESIGN (interaction with v9 CSRF detector) + WP (probe) — must be designed
  before the workflow engine is wired so the CSRF-vs-workflow attribution is unambiguous.
- **Sources.** OWASP WSTG v4.2 **WSTG-SESS-05** "Testing for Cross Site Request Forgery" (4.6.5)
  + **WSTG-BUSL-02** "Test Ability to Forge Requests" (4.10.2) (A). v9 `csrf.rs:14-19` already
  warns "Active confirmation is destructive ⇒ PolicyBlocked" — the workflow probe must not
  inherit that gate silently.

### WF-5 — Step-state confusion (replay/reorder) when the state machine is non-deterministic

- **Warning sign.** The probe replays step N, observes a 2xx, and reports "replay accepted."
  Reality: the app's state machine accepts step N *at multiple workflow locations* (e.g. the
  "shipping address" form is valid at both cart and checkout states), so replay is the *correct*
  behavior — not a bypass. Symmetric for reorder: many flows are partial-order, not total-order.
- **Prevention.** The v5 `ControlState` model is the right primitive but with a hard rule: a
  workflow violation is defined as a transition accepted that the v5-derived expected order says
  is invalid *for the privileged effect*. Reuse `ControlState`'s actor-independent `state_id`
  (`src/state.rs:42-70`) to key "expected next steps" so per-actor noise can't manufacture a
  violation. The effect-witness (WF-1) is the only Firm gate; replay/reorder-accepted alone ships
  `Tentative` (mirrors v11's acceptance-only ⇒ Tentative).
- **Phase.** WP-DESIGN (state-machine model, expected-order derivation) + WP.
- **Sources.** [INFERENCE] the partial-order-vs-total-order FP is a known testing-research result
  but not pinned to a single OWASP item; it falls under **WSTG-BUSL-06** (A). v5
  `ActorStateOverlay` over `ControlState` is the shipped soundness primitive.

### WF-6 — Multi-identity workflow confusion (using v5 `inject_as` cross-role for a workflow probe)

- **Warning sign.** The workflow probe borrows the v5 `inject_as(identity, …)` door to replay
  step N as userB (a lower-priv identity), step N+1 as owner, etc. A 2xx on the cross-role step
  gets reported as a workflow bypass — but it's actually a BOLA/IDOR finding v5/v9 already cover
  (`idor.rs`, `mass_assignment.rs`). Finding duplication + wrong CWE.
- **Prevention.** Workflow-bypass probes run **single-identity** by default (the dedicated scan
  identity from WF-3). Cross-role workflow bypass is a *distinct finding kind* (CWE-840 not
  CWE-639), reported only when the privileged effect fires *under a principal that should not be
  able to drive the workflow at all* — and the evidence must say so explicitly. Dedup against
  v5/v9 IDOR findings by `(endpoint, identity-pair, privileged-effect)` triple.
- **Phase.** WP-DESIGN (finding-kind + dedup contract).
- **Sources.** OWASP WSTG v4.2 **WSTG-ATHZ-02/03** (4.5.2/4.5.3) for the BOLA/priv-esc boundary
  (A). v9 `mass_assignment.rs` role-gated readback is the precedent.

---

## (b) SOURCE-TO-SINK False Positives

### SS-1 — Taint surfacing in a harmless context (logged but never executed)

- **Warning sign.** The sentinel `esmtaint-profile-X…` planted at `/profile` shows up at
  `/admin/audit-log` — Firm! Except the admin log is plain-text rendered (no script, no SQL, no
  shell, no fetch), so the marker reached a *log sink*, not an *execution sink*. The
  differentiated-Firm story from v8 SSRF (`ByProtocol`: HTTP ⇒ Firm, DNS ⇒ Tentative) is the
  template: not every surfacing is Firm-worthy.
- **Prevention.** Per-sink-class **execution witness**, mirroring v7's cmdi discipline
  (`cmdi.rs:9-15`): reflection of the marker is *not* execution. For each non-XSS sink:
  - SQLi sink ⇒ error-based or boolean-blind witness (v7 `sqli.rs`) OR OOB callback (v8).
  - cmdi sink ⇒ arithmetic-canary `m<r1>$((a*b))m<r2>` materialization (v7 `cmdi.rs`).
  - SSRF sink ⇒ collaborator HTTP callback Firm / DNS-only Tentative (v8 `blind_oob.rs`).
  - redirect sink ⇒ off-origin `Location` to a controlled canary host (v7 `open_redirect.rs`).
  - authz sink ⇒ the privileged action fires (cross-cut with WF-1).
  A marker appearing in a response body without the sink-class-specific execution witness ships
  `Degraded: marker-surfaced-no-execution-witness`, never Firm.
- **Phase.** SP-DESIGN (per-sink-class witness ladder) + SP + DR (correlate-time confidence).
- **Sources.** OWASP WSTG v4.2 **WSTG-INPV-14** "Testing for Incubated Vulnerability" (4.7.14)
  — the second-order/stored-then-fired family; explicitly requires a downstream execution
  witness, not just surfacing (A). v7 `cmdi.rs` + v8 `blind_oob.rs` are the shipped precedents
  for sink-class witnesses.

### SS-2 — Encoding / normalization breaking the marker

- **Warning sign.** Sentinel `esmtaint-profile-<32-hex>` is planted raw but the app URL-encodes,
  HTML-entity-encodes, lowercases, truncates, or splits-on-whitespace before storage. The drain
  looks for the exact marker and finds a transformed version ⇒ false negative. Or worse: it finds
  a *substring* and false-positives a partial collision.
- **Prevention.** (1) The marker must be **high-entropy + full-length matched**, never
  substring — the shipped `TaintGen::mint_markers` (`evo/default_executor.rs:300-334`) already
  enforces this (`RT:MINOR-4`, 32 hex chars, "a sink match against the FULL marker can never be a
  short/low-entropy substring collision"). REUSE this primitive verbatim, do not mint a new one.
  (2) The drain must try **normalized variants** (lowercased, URL-decoded, HTML-decoded,
  whitespace-collapsed) and report the *kind* of normalization in evidence (a degraded
  confidence if only a normalized form matched — the marker was transformed, so the sink's exact
  input shape is uncertain). (3) Ship a marker-resistance test: plant a sentinel that survives
  known transforms, fail `Degraded` if it doesn't survive.
- **Phase.** SP-DESIGN (marker discipline, normalization-aware correlation) + SP + DR.
- **Sources.** OWASP WSTG v4.2 Appendix D "Encoded Injection" lists the transforms the marker
  must survive (A). PortSwigger "DOM XSS via third-party script" / stored-XSS material documents
  the substring-collision anti-pattern (B). v4 `TaintFlowRecord` fidelity note
  (`report.rs:62-65`) already warns "marker/substring taint, NOT byte-precise engine taint — a
  flow that base64/hash/split-rejoin TRANSFORMS the marker is missed."

### SS-3 — Sink reached via a DIFFERENT user / role (authz boundary)

- **Warning sign.** Sentinel planted by userA surfaces at a sink reachable only by userB (admin
  page, internal operator view). If userA couldn't even see the sink, "userA's input reached
  userB's sink" is an authz-boundary violation — *not* a source-to-sink chain in the v12.0 sense.
  Reporting it as a chain conflates CWE-89/78/918 with CWE-639 (BOLA).
- **Prevention.** The drain must record the **identity of the request that surfaced the marker**
  (using v5 `ActorStateOverlay::principal`) and compare to the identity that planted it. Same
  principal ⇒ source-to-sink chain (sink-class CWE). Different principal ⇒ escalate as a separate
  finding kind `taint-crossed-authz-boundary` (CWE-639 + the sink-class CWE), *or* defer to v5/v9
  IDOR if no execution witness fired. Never silently bundle cross-identity flows into a same-user
  chain finding.
- **Phase.** SP-DESIGN (identity attribution at correlate time) + DR.
- **Sources.** OWASP WSTG v4.2 **WSTG-ATHZ-04** "Testing for Insecure Direct Object References"
  (4.5.4) for the authz-boundary concept (A). v5 `ActorStateOverlay::principal`
  (`src/state.rs:117`) is the shipped field for the attribution.

### SS-4 — Stale taint from prior runs (or prior candidates in the same run)

- **Warning sign.** Run N plants `esmtaint-profile-1`. Run N+1 (or a later candidate in run N)
  finds a marker — but it's *run N's* marker, still resident in the target's DB (stored XSS
  persists). You ship a finding on a run that never planted it. Symptom: findings appear on
  targets with no matching `PendingProbe` in the registry.
- **Prevention.** The v8 `PendingRegistry` already solves this: the token is **run-scoped and
  unguessable** (`pending.rs:78-79`, `[RT:H1]`: "a stale prior-run interaction carries a
  different (run-scoped, unguessable) token and so simply never matches"). The v12 source-to-sink
  chain MUST use the same `MintedToken` discipline — never a hardcoded marker, never a
  low-entropy counter. Correlation is **exact-key take** (`PendingRegistry::take` removes on
  correlate so a duplicate reports at most once). Intra-run staleness (candidate B finds
  candidate A's marker) is killed by per-candidate unique markers (the shipped `PROBE_COUNTER`
  monotonic canary, `bizlogic/numeric_bounds.rs:31`).
- **Phase.** SP-DESIGN (token minting) + DR.
- **Sources.** v8 `src/oast/pending.rs:75-90` is the shipped precedent (in-repo, A-grade).
  PortSwigger's collaborator doc treats nonce-scoped interactions as the antidote to stale-callback
  false positives (B).

### SS-5 — Marker planted but the sink is the *same* request (reflection, not chain)

- **Warning sign.** Sentinel planted at `POST /comment` immediately surfaces in the `POST /comment`
  200 response body. Detector calls it a chain — but it's reflected/stored XSS in the *same*
  request, which is the v2 XSS family's job (`xss.rs`), not v12.0's. Conflation ⇒ double-report
  + wrong CWE (79 instead of the sink-class CWE).
- **Prevention.** A v12.0 chain requires the surfacing to be on a **distinct, later request**
  (different endpoint OR different `ControlState` `state_id` from the plant). The drain correlates
  the marker against responses to requests issued *after* and *distinct from* the plant. Same-
  request surfacing is delegated to v2 (XSS) and v11 (`bizlogic`). This is the v12.0 scope's
  defining cut: PROJECT.md §41 says "stored input reaching … at a LATER request."
- **Phase.** SP-DESIGN (the "later + distinct request" defining cut).
- **Sources.** PROJECT.md §41 — the v12.0 scope definition itself (A, in-repo). v2 `xss.rs`
  reflected/stored oracle is the shipped boundary.

### SS-6 — Sink reached via a benign intermediate (transitive chain through a logged value)

- **Warning sign.** Sentinel planted at source S, drains at sink K — but only because S wrote to
  an audit log L, and K *reads* L as part of normal operation. The "chain" is S→L→K where L is a
  log sink (SS-1's problem) that happens to also be a source for K. Reporting "S reached K"
  attributes the reachability to the wrong link.
- **Prevention.** When the drain correlates a marker at sink K, it must record the *full hop
  chain* (which intermediate request surfaced it). The `PendingProbe` already carries
  `endpoint` + `request` (`pending.rs:64-70`) — extend with a hop list at correlate time. If the
  only intermediate is a log/echo sink with no execution witness, downgrade per SS-1.
- **Phase.** SP-DESIGN (hop attribution) + DR.
- **Sources.** [INFERENCE] this is a detector-attribution hazard not explicitly treated in WSTG;
  the v8 `PendingProbe` hop-data shape is the closest shipped precedent (A, in-repo).

---

## (c) STATE POLLUTION (target mutation by the scan itself)

### ST-1 — Workflow + stored-taint probes persistently mutate the target account

- **Warning sign.** After a v12.0 scan, the baseline account has junk orders, profile fields set
  to `esmtaint-…`, comments posted, etc. The "scan" produced real-world side effects on a
  customer's test/staging account. This is the central reputational + safety hazard for v12.0:
  workflow-bypass probes are *inherently* state-changing (they must perform the privileged action
  to get the effect witness) and source-to-sink plants are *inherently* persistent (the marker
  must be stored to reach a later sink).
- **Prevention.** Three tiers, mirroring the v9 mass-assignment readback design and the v11
  `[FLAG:money-blocked-by-default]` consent rule:
  1. **One-baseline-account discipline.** All mutations land on a single known scan account,
     never the operator's real account or any production identity. Document this in `--help` +
     require `--allow-destructive` (the existing `ScanConfig::allow_destructive`,
     `harness.rs:260`) for any workflow-bypass probe that performs a privileged action.
  2. **Idempotent-probe design.** Prefer probes whose effect is naturally idempotent:
     - update-profile (PUT) with a sentinel value the cleanup restores,
     - cart-add of a known-test SKU,
     - comment-post to a known-test thread.
     Avoid order-placement, payment-capture, password-change, email-send as *probe* primitives —
     these are witnesses, not probes (see ST-2).
  3. **Cleanup tier.** A documented, run-scoped cleanup pass (delete the sentinel comment,
     restore the profile field, abandon the cart) runs at scan end. Honest status if cleanup
     failed: a `cleanup-failed` flag on the report, never silent.
- **Phase.** WP-DESIGN + SP-DESIGN (the destructive-tier decision PROJECT.md §44 defers to
  phase-discuss — RECORD the per-family tier in CONTEXT) + WP/SP (idempotent primitives) +
  WP-VERIFY/SP-VERIFY (cleanup tier).
- **Sources.** OWASP WSTG v4.2 "Testing for the Circumvention of Work Flows" (WSTG-BUSL-06,
  4.10.6) explicitly notes the tester must "restore the original state" after a workflow test
  (A). v9 `mass_assignment.rs:17-18` is the shipped precedent: the write is intrinsically
  destructive ⇒ method-gated, `PolicyBlocked` without `--allow-destructive`. v11 `non_negative.rs`
  `[FLAG:money-blocked-by-default]` extends the same rule to money-moving endpoints.

### ST-2 — Confusing the *witness* with the *probe* (a probe that itself performs the privileged action)

- **Warning sign.** The detector's probe IS the privileged action (e.g. "submit-order with
  skipped payment step" is the probe AND the order capture). Now every workflow-bypass scan
  places real orders. There's no separation between "did we test for the bypass" and "did the
  bypass fire."
- **Prevention.** Separate the **probe** (a sentinel-bearing request that exercises the
  transition) from the **witness** (a separate readback that observes the privileged effect).
  Mirror v11 `non_negative.rs` exactly: the probe is the value-acceptance; the witness is the
  observe-readback (the `[FLAG:read-only-firm-bar]` Tentative/Degraded distinction). For workflow
  bypass: probe = the skip/replay/reorder request; witness = a separate GET (order-status,
  profile-readback) that confirms the privileged action executed. If the witness cannot be a
  readback (e.g. the only effect is "an email was sent"), the finding caps at `Degraded` (no
  black-box-confirmable effect witness) — the v9 `oauth.rs` pattern (config-observational ⇒
  Degraded, no grant completed).
- **Phase.** WP-DESIGN (probe vs. witness separation) + WP.
- **Sources.** v9 `mass_assignment.rs:11-18` (the readback = enforcement witness contract) +
  v11 `non_negative.rs:185-218` (acceptance-vs-effect ladder) — shipped precedents (A, in-repo).

### ST-3 — Stored-taint marker persists indefinitely on the target

- **Warning sign.** Sentinel comments / profile fields remain on the target after the scan,
  polluting subsequent scans (intra-run staleness, SS-4) and leaving a forensic trace. Also: the
  marker reaches an *admin-visible* surface and trips an admin's alerting (denial-of-service-
  ish, or just embarrassing).
- **Prevention.** (1) Cleanup tier from ST-1 must specifically delete planted markers (the
  `esmtaint-` prefix is self-identifying — search-and-delete by prefix is safe). (2) Markers
  must be self-identifying for exactly this reason: the v11 SEC-13 hygiene rule
  (`bizlogic/numeric_bounds.rs:29-31`, "self-identifying, no captured secret/PII leak") applies
  directly. (3) A scan-time budget on the number of markers planted (the v11 `FamilyBudgets`
  probe partition, `bizlogic/budget.rs`) caps the worst-case cleanup surface.
- **Phase.** SP-DESIGN (self-identifying marker + budget) + SP-VERIFY (cleanup).
- **Sources.** v11 SEC-13 hygiene + `FamilyBudgets` (`src/detect/bizlogic/budget.rs`) are shipped
  precedents (A, in-repo). OWASP WSTG v4.2 4.10.6 restore-state rule (A).

### ST-4 — Probe reorders/aliases a real workflow step the operator didn't intend to test

- **Warning sign.** The workflow engine auto-discovers steps from the crawl graph (v3 evo + v6
  recovered surface) and decides `/admin/promote-user` is "step N+1" of a flow starting at
  `/profile/edit`. The probe jumps to step N+1 with the operator's session — and promotes a user.
  The detector is *right* that it was accepted, but the operator never consented to testing
  admin endpoints.
- **Prevention.** Workflow-step *discovery* must be conservative: a step is in a flow only if
  (a) it's in-scope (`ScanConfig::scope`, gate 1), (b) it's not on the destructive-URL blocklist
  (`is_destructive`, gate 3, `harness.rs:401-404`), and (c) it's declared/sourced — NOT
  trace-inferred (the v11 anti-feature guard, PROJECT.md §194: "trace-inferred/Daikon-style
  invariants are an explicit anti-feature, type-level guard"). The same rule applies to flow
  discovery: an evo-trace-inferred multi-step flow is NOT a v12.0 probe target without explicit
  operator declaration (`--flows`) or spec-derivation (OpenAPI operation sequencing).
- **Phase.** WP-DESIGN (flow sourcing rule — Declared | SpecDerived ONLY) + WP.
- **Sources.** v11 sourcing rule (PROJECT.md §194) is the shipped precedent (A, in-repo).
  OWASP WSTG-BUSL-06 (4.10.6) implies the tester must know the workflow's intended order (A).

---

## (d) LOGIN-REPLAY Hazards (the bounded login-replay door, deferred since v9)

### LR-1 — Replaying a login is itself state-changing and destructive

- **Warning sign.** The bounded login-replay door (PROJECT.md §52, deferred since v9) calls the
  form-login endpoint to mint a fresh session for a workflow probe. But login is itself a
  state-changing request: it creates a server-side session record, bumps a "login count," may
  trigger 2FA-push notifications, may consume a one-time login link, may rate-limit / lock out
  the account. Treating login as a free read is the v12.0 analog of treating `POST` as a read —
  exactly the destructive-gate failure the harness exists to prevent.
- **Prevention.** (1) The login-replay door is a **seventh send-class**, with its own gate
  classification (extending the `Harness` 7-gate chain — extend, never bypass, per PROJECT.md
  §68). It is NOT routed through `inject` (which would method-gate it as a destructive POST and
  neutrally deny) NOR through `inject_json_read` (which would skip the method gate — wrong, login
  IS state-changing). It needs its own door with: `allow_destructive` required + a hard per-scan
  bound (the AUTH-06 `relogin_max_attempts` precedent, `config.rs:138`, default 3) + per-account
  lockout awareness.
- **Phase.** LR (this IS the LR phase's central design problem).
- **Sources.** OWASP WSTG v4.2 **WSTG-ATHN-07** "Testing Multi-Factor Authentication" (4.4.11) +
  **WSTG-ATHN-03** "Testing for Weak Lock Out Mechanism" (4.4.3) (A). v9 `session_fixation.rs:8-12`
  reuses the shipped form-login on a *fresh isolated jar* — the precedent for "login is a probe,
  not a free op." AUTH-06 `ReloginGuard` (`crawl.rs:368, 916-921`) is the shipped bounded-relogin
  primitive.

### LR-2 — Bounded re-login precedent overload (AUTH-06 ≠ v12.0 login-replay)

- **Warning sign.** Reusing AUTH-06's `ReloginGuard` (`crawl.rs`, default `relogin_max_attempts=3`)
  for v12.0 workflow probes. But AUTH-06 re-logs-in reactively *on auth loss during the crawl* —
  a recovery mechanism. v12.0 login-replay is a *proactive* probe mechanism (mint a fresh session
  to test the workflow against a clean state). Conflating them means the recovery bound caps the
  probe budget (or vice-versa), and the two have completely different blast radii.
- **Prevention.** Separate primitive: a `LoginReplayDoor` with its own budget partition (mirror
  the v6 `EnumBudget` reserved partition, `harness.rs:263-297` — "draws from its OWN counter, so
  its reads can never deduct from the shared detect budget"). AUTH-06 `ReloginGuard` stays the
  crawl-recovery path. The two budgets never interact.
- **Phase.** LR (budget partitioning) + WP (consumer).
- **Sources.** v6 `EnumBudget` (`src/detect/harness.rs:263-297`) + AUTH-06 `ReloginGuard`
  (`src/crawl.rs`) are shipped precedents (A, in-repo). [INFERENCE] the proactive-vs-reactive
  distinction is not in WSTG; it follows from the budget-isolation invariant.

### LR-3 — Login-replay pollutes the operator's session-history (audit / IP-reputation / 2FA fatigue)

- **Warning sign.** Each replayed login is a row in the target's audit log, possibly with the
  scanner's source IP. On a 2FA-protected account, each replay pushes a notification to the
  account holder (2FA fatigue / push-bombing vector — and an actual security issue if it
  conditions the user to ignore pushes). On a rate-limited account, replays trigger lockout.
- **Prevention.** (1) Hard per-scan bound (LR-1). (2) Refuse to login-replay against accounts
  whose auth flow includes a 2FA-push factor unless `--allow-2fa-replay` is explicitly set (a new
  consent flag, mirroring `--allow-destructive`). (3) Document the audit-log + IP-reputation
  impact in `--help`. (4) Default OFF: workflow-bypass detection WITHOUT login-replay ships first
  (probe-only over the existing primary identity); login-replay is an opt-in destructive tier.
- **Phase.** LR-DESIGN (consent flags + bound) + LR.
- **Sources.** OWASP WSTG v4.2 **WSTG-ATHN-07** (4.4.11) for MFA-testing caution (A). CSRF /
  session-fixation literature treats repeated login as a load + UX hazard. [INFERENCE] the 2FA-
  fatigue-specific opt-out is a v12.0-original consent rule, not in WSTG.

---

## (e) HONESTY Traps (the no-Firm-without-a-witness rule)

### HN-1 — Claiming a workflow was bypassed without the privileged-action-effect witness

- **Warning sign.** Output ships `severity: High, confidence: Firm, kind: workflow-bypass` on a
  finding whose evidence is "step N was accepted by the server after skipping step N−1." That's
  acceptance, not bypass (WF-1). The artifact of the bypass — the privileged action actually
  executing — is absent.
- **Prevention.** Hard honesty contract (mirror v9 mass-assignment + v11 `[FLAG:read-only-firm-bar]`):
  - Acceptance only (step-N+2 returned 2xx, no effect readback) ⇒ `Tentative`.
  - Effect readback fired (a downstream GET shows the privileged state changed) ⇒ `Degraded`.
  - Privileged action's *side effect independently confirmed* (e.g. an OOB collaborator hit, an
    order row visible at a distinct endpoint, a password-change email observed) ⇒ `Firm`.
  Never `Firm` on acceptance alone. The 4-way matrix + sentinel-asymmetry guard from v11
  (`bizlogic/probe.rs`) applies: TWO distinct skip-attempts must produce DISTINCT responses
  (sentinel-asymmetry) — a single 2xx is silence, not a violation.
- **Phase.** WP-DESIGN (honesty contract) + WP + WP-VERIFY (firing negative control: a flow that
  IS enforced must NOT fire).
- **Sources.** v9 `mass_assignment.rs:11-18` (readback = Firm) + v11 `non_negative.rs:185-218`
  (acceptance=Tentative, readback=Degraded) are the shipped contracts (A, in-repo). PROJECT.md
  §58-61 mandates "no High on reflection alone" for v12.0 (A, in-repo).

### HN-2 — Claiming a taint reached a sink without the sink-execution witness

- **Warning sign.** Output ships `severity: High, confidence: Firm, kind: taint-chain-cmdi` on a
  finding whose evidence is "the `esmtaint-` marker appeared in the response of `/admin/exec`."
  Surfacing ≠ execution (SS-1). The sink was reached textually; whether the tainted value was
  passed to the dangerous operation is unconfirmed.
- **Prevention.** The per-sink-class witness ladder (SS-1) governs Firm:
  - marker-surfaced (substring or even full-match in a body/header) ⇒ `Degraded`.
  - sink-class execution witness (cmdi arithmetic canary / SQLi error / SSRF HTTP callback / etc.)
    ⇒ `Firm` with the sink-class CWE.
  Never `Firm` on marker-surfacing alone. This is the v8 `ConfidenceRule::ByProtocol` pattern
  generalized (`pending.rs:23-42`): the marker is planted with `Fixed(Tentative)` and the
  drain UPGRADES to `Firm` only when the sink-class witness fires at correlate time.
- **Phase.** SP-DESIGN (confidence rule) + DR.
- **Sources.** v8 `ConfidenceRule::ByProtocol` (`src/oast/pending.rs`) is the shipped precedent
  (A, in-repo). v7 `cmdi.rs:9-15` (arithmetic canary = Firm, reflection = no finding) is the
  sink-class witness precedent (A, in-repo). PROJECT.md §58-61 (A, in-repo).

### HN-3 — CWE-840 misuse (mapping a reflection-only or non-business-logic finding to CWE-840)

- **Warning sign.** A source-to-sink finding or a typing/acceptance finding gets `cwe: 840`
  because "it's business logic." PROJECT.md §63-65 is precise: CWE-840 is the ONE exception where
  black-box CAN map it — and only because the *violation IS the business logic*. A reflected XSS
  via a stored comment is CWE-79, not 840; a numeric-bounds violation is CWE-1284 (v11); a
  workflow bypass with a privileged-effect witness is the only v12.0 candidate for 840.
- **Prevention.** Hard rule: CWE-840 is emitted ONLY by the workflow-bypass detector AND only
  when the privileged-action-effect witness (HN-1) fired. Source-to-sink chains emit the
  sink-class CWE (89/78/918/etc.). Anything acceptance-only or reflection-only emits its real
  CWE, never 840. The v11 anti-pattern guard (type-level guard against CWE-840 misuse) extends
  to v12.0 as a code-level check.
- **Phase.** WP-DESIGN + SP-DESIGN (CWE binding) + WP-VERIFY.
- **Sources.** PROJECT.md §63-65 (A, in-repo). v11 honesty-contract precedent (PROJECT.md §194,
  "never CWE-840") (A, in-repo). MITRE CWE-840 definition ("business logic errors") confirms the
  narrow applicability (A).

### HN-4 — Conflating `NotObserved` with "not present" (the false-clean trap)

- **Warning sign.** A workflow endpoint or a sink was not probed (out of budget, gate-blocked, no
  source/sink surface recovered) and the coverage row reports it as if the app is clean. This is
  the single most dangerous honesty failure: a clean bill of health on something never tested.
- **Prevention.** Reuse the v8/v11 honest-status lattice VERBATIM (`capability::honest_status`,
  `bizlogic/coverage.rs:14`): `Unavailable` (no surface/precondition) > `PolicyBlocked` (gate
  denied) > `Unassessed` (budget cap) > `Degraded` (observational) > `Supported` (Firm fired) >
  `NotObserved` (probed, no fire). `NotObserved` is NEVER `NotPresent` — the distinction is the
  shipped v6 §9.3 rule ("`NotObserved`≠`NotPresent`"). Every v12.0 family must render every status
  (PROJECT.md §67).
- **Phase.** WP-DESIGN + SP-DESIGN (coverage row) + WP-VERIFY + SP-VERIFY.
- **Sources.** v6 §9.3 capability registry + v11 `bizlogic/coverage.rs` (A, in-repo). PROJECT.md
  §67 mandates "every §9.3 status renders" (A, in-repo).

---

## (f) DESTRUCTIVE-GATE Interaction (which probe classes must stay PolicyBlocked)

### DG-1 — Privileged-action witnesses (workflow effect, privileged sink execution) stay destructive-gated

- **Warning sign.** A workflow-bypass probe performs the privileged action (places an order,
  changes a password) on the *primary* crawl identity, without `--allow-destructive`. Or a
  source-to-sink probe plants a marker via a POST that the destructive-method gate (gate 2,
  `harness.rs:391-399`) would normally deny — but the detector routes it through
  `inject_json_read` to "skip the gate." This is the canonical gate-bypass the harness exists to
  prevent.
- **Prevention.** Hard classification:
  - **Workflow privileged-action probes** (POST/PUT/PATCH that perform the privileged action) ⇒
    gate 2 applies ⇒ `PolicyBlocked` without `--allow-destructive` (mirror v9
    `mass_assignment.rs:17`).
  - **Source-to-sink plant via a mutating endpoint** ⇒ same, gate 2, `PolicyBlocked`.
  - **Source-to-sink plant via a GET** (rare — a GET that stores input, e.g. a `/set-lang?x=…`
    that persists) ⇒ read-safe, fires unconditionally (mirror v11 `non_negative.rs:15-16`: "GET
    query-param probes fire read-safely regardless of the money-moving path").
  - **Login-replay door** ⇒ its own gate classification (LR-1), NOT `inject_json_read`.
  `inject_json_read` is for caller-classified reads (GraphQL queries) ONLY — extending it for
  workflow/chain probes would re-open the gate-bypass anti-pattern the v6 review caught
  (`[RT:door]`). NEVER extend `inject_json_read` for v12.0 state-changing sends.
- **Phase.** WP-DESIGN + SP-DESIGN + LR-DESIGN (gate classification) — must land before any
  probe code; this is the destructive-tier decision PROJECT.md §44 defers to phase-discuss.
- **Sources.** v9 `csrf.rs:18-19` (active confirm = destructive ⇒ PolicyBlocked) +
  v9 `mass_assignment.rs:17` (write = method-gated) + v11 `non_negative.rs:12-16`
  (`[FLAG:money-blocked-by-default]`) are shipped precedents (A, in-repo). v6 `[RT:door]`
  (`harness.rs:1238-1254`, the proto-header allowlist) is the gate-bypass precedent (A, in-repo).

### DG-2 — Money-moving / payment / lifecycle endpoints stay PolicyBlocked by default

- **Warning sign.** A workflow-bypass probe targets `/checkout`, `/payment`, `/refund`,
  `/transfer`, `/promote`, `/delete-account` — the v11 `MONEY_MOVING_PATHS`
  (`non_negative.rs:44`) plus the lifecycle endpoints. These MUST NOT be probed without explicit
  consent, regardless of whether a declaration sourced the flow.
- **Prevention.** Reuse and extend `MONEY_MOVING_PATHS` to a v12.0 `PRIVILEGED_ACTION_PATHS`
  list: checkout/payment/refund/transfer (money) + delete/deactivate/promote/demote/password-
  reset/email-change (account lifecycle). A SpecDerived flow targeting one of these stays
  `PolicyBlocked`; a Declared flow (= opt-in consent) may probe, Tentative-only without an effect
  witness (the exact v11 `[FLAG:money-blocked-by-default]` rule extended).
- **Phase.** WP-DESIGN (path allow/deny list) + WP.
- **Sources.** v11 `MONEY_MOVING_PATHS` + `[FLAG:money-blocked-by-default]`
  (`src/detect/bizlogic/non_negative.rs:42-55`) (A, in-repo).

### DG-3 — Destructive-URL blocklist (gate 3) must NOT be bypassed for workflow probes

- **Warning sign.** A workflow endpoint matches the destructive-URL filter
  (`is_destructive`, gate 3, e.g. `/logout?action=delete` or a path containing `delete`/`admin`).
  The detector treats the 403-from-gate-3 as "endpoint not testable" and silently drops it — but
  the right behavior is `PolicyBlocked`, never a silent drop.
- **Prevention.** The shipped `ProbeOutcome::PolicyBlocked` (`bizlogic/probe.rs:96-98`,
  "method-gated off ⇒ the oracle records PolicyBlocked, never a false clean") must catch BOTH
  `HarnessError::MethodDenied` AND `HarnessError::DestructiveUrl` (the probe engine at
  `bizlogic/probe.rs:122-178` already maps both to `PolicyBlocked`). Verify the v12.0 detectors
  use the SAME probe engine — do not write a parallel send path that drops destructive-URL denials.
- **Phase.** WP-DESIGN + SP-DESIGN (reuse `differential_probe` / `ProbeOutcome`).
- **Sources.** v11 `bizlogic/probe.rs:96-98, 122-178` (A, in-repo). v6 `[RT:M5]` (policy-disabled
  probe ⇒ PolicyBlocked, distinct from "no injectable loci" ⇒ NotObserved) (A, in-repo).

---

## Cross-cutting phase summary

| Pitfall IDs | Must-land phase | Mechanism (shipped primitive) |
|---|---|---|
| WF-1, HN-1, ST-2 | WP-DESIGN | Privileged-action effect witness (v9 mass-asgn readback precedent) |
| WF-2 | WP-DESIGN | Two-tier honesty: client-side vs server-side enforcement (v9 CSRF precedent) |
| WF-3, ST-1 | WP-DESIGN + WP | Dedicated scan identity + one-baseline-account (`Harness::inject_as`) |
| WF-4 | WP-DESIGN | Decouple CSRF-token check (reuse v9 CSRF) from workflow check |
| WF-5 | WP-DESIGN | `ControlState`-keyed expected-order, partial-order aware (v5) |
| WF-6 | WP-DESIGN | Single-identity workflow probe; cross-role is a distinct finding kind |
| SS-1, HN-2 | SP-DESIGN + DR | Per-sink-class execution witness (v7 cmdi/sqli, v8 ByProtocol precedent) |
| SS-2 | SP-DESIGN + DR | Reuse `TaintGen::mint_markers` + normalization-aware correlate |
| SS-3 | SP-DESIGN + DR | Identity attribution at correlate (`ActorStateOverlay::principal`) |
| SS-4 | SP-DESIGN + DR | Run-scoped `MintedToken` + `PendingRegistry::take` (v8) |
| SS-5 | SP-DESIGN | "Later + distinct request" defining cut (PROJECT.md §41) |
| SS-6 | SP-DESIGN + DR | Hop attribution in `PendingProbe` |
| ST-3 | SP-DESIGN + SP-VERIFY | Self-identifying `esmtaint-` prefix + `FamilyBudgets` cap |
| ST-4 | WP-DESIGN | Declared \| SpecDerived flow sourcing ONLY (v11 anti-feature guard) |
| LR-1, LR-3 | LR | New 7th send-class door + consent flags + bound |
| LR-2 | LR | Separate `LoginReplayDoor` budget partition (`EnumBudget` precedent) |
| HN-3 | WP-DESIGN + SP-DESIGN | CWE-840 only for Firm workflow bypass; chains use sink-class CWE |
| HN-4 | WP-DESIGN + SP-DESIGN | Reuse `capability::honest_status` lattice verbatim |
| DG-1 | WP-DESIGN + SP-DESIGN + LR-DESIGN | Gate classification; NEVER extend `inject_json_read` |
| DG-2 | WP-DESIGN | Extend `MONEY_MOVING_PATHS` → `PRIVILEGED_ACTION_PATHS` |
| DG-3 | WP-DESIGN + SP-DESIGN | Reuse `differential_probe` / `ProbeOutcome::PolicyBlocked` |

## Source-quality summary

- **A-grade (canonical / spec / shipped in-repo):** OWASP WSTG v4.2 (BUSL-01/02/03/05/06, INPV-02/
  14, ATHN-03/07, ATHZ-02/03/04, SESS-05/08, Appendix D); MITRE CWE-840/89/78/79/918/639/1284/681/
  352/915/384; PROJECT.md (v12.0 scope + invariants); shipped substrate (`harness.rs`, `state.rs`,
  `oast/pending.rs`, `authvuln/*`, `bizlogic/*`, `evo/default_executor.rs`, `crawl.rs`,
  `report.rs`).
- **B-grade (vendor doc):** PortSwigger stored-XSS / second-order-injection / collaborator /
  session-aware-scanning material (referenced conceptually; specific URLs not fetched).
- **C-grade:** none used.
- **[INFERENCE]:** SS-6 (hop attribution), WF-5 (partial-vs-total order), LR-2 (proactive-vs-
  reactive distinction), LR-3 (2FA-fatigue opt-out) — detector-author failure modes not
  explicitly treated in WSTG; derived from shipped invariants. Flagged inline.

## Unknowns (honest)

- **Exact v12.0 phase numbering (P70+).** PROJECT.md §255 confirms v12.0 STARTED but the
  requirements/roadmap are "next" — phase numbers not yet assigned. Phase names (WP/SP/LR/DR/
  *-DESIGN/*-VERIFY) are placeholders; the ROADMAP author should map them to P70+ when decomposed.
- **Per-family destructive-tier decision.** PROJECT.md §44 explicitly defers "probe-only vs
  opt-in destructive tier, recorded in CONTEXT" to phase-discuss. The pitfalls above assume the
  conservative default (workflow privileged-action + login-replay + sink-execution witness =
  destructive-gated, opt-in) but the per-family cut is a phase-discuss output, not pre-decided
  here.
- **Cleanup-tier implementation.** ST-1/ST-3 assume a run-scoped cleanup pass exists; whether it
  ships in v12.0 or is deferred to v12.x (like the v11.x Firm-witness tier) is a scope call for
  the requirements author. The pitfalls doc takes no position — it only requires the cleanup
  *obligation* be visible (a `cleanup-failed` report flag if it's deferred).
