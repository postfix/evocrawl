# v8.0 Roadmap — Independent Adversarial Pre-Mortem (Red Team)

_Author: V8RoadmapRedTeam (independent; did NOT author the roadmap). Seams read at HEAD 2026-07-18
against `src/detect/mod.rs`, `src/main.rs`, `src/detect/harness.rs`, `src/auth.rs`,
`src/capability.rs`, `src/detect/findings.rs`, `src/detect/inject/budget.rs`,
`src/detect/candidate.rs`, `src/detect/sarif.rs`, `Cargo.toml`, `.smtc/analyzers/send-monopoly.yaml`.
Every load-bearing code claim below carries a line cite. Research grounding: `.planning/research/v8/{SUMMARY,STACK,FAMILIES,ARCHITECTURE,PITFALLS}.md`._

## VERDICT

**SHIP-WITH-CHANGES** — the architecture is sound and the milestone's load-bearing guardrail is
**genuinely achievable, not aspirational**: `run_scan` can stay byte-identical (the P38 post-scan-attach
precedent is real at `main.rs:711-716`; OOB detectors reach the `PendingRegistry` via their own struct
fields, not through `run_scan`'s signature — verified below). The two v7 blockers are already **folded**
(the local cfg-coverage byte-unchanged gate is a first-class standing invariant; the "never touch the
shared byte-frozen extractor" lesson is written into P51 SC4). Coverage is a strict **PASS**. But **1
BLOCKER** — the send-monopoly "carve-out" is not a gate at all, it is an *unmonitored blind spot*, and the
firing negative control as specified exercises the wrong surface, so SEC-09 (LOCKED) is unproven as written
— plus **7 MAJORs** must fold before the affected phases execute. The `rsa`/Marvin decision is defensible
and the crypto is correctly quarantined off the default graph.

## COVERAGE: **PASS**

All 16 requirements map to **exactly one** phase; every phase carries ≥1 requirement; the traceability
table (`REQUIREMENTS.md:240-247`) matches the phase table (`ROADMAP.md:106-112`) **and** every phase
body's `Requirements:` line. Verified 1:1:

| Phase | Requirements | Count |
|---|---|---|
| 46 | OAST-01, OAST-04, OAST-05, BUILD-15 | 4 |
| 47 | SQLI-02, CMDI-02 | 2 |
| 48 | OAST-02, OAST-03 | 2 |
| 49 | SQLI-03, CMDI-03 | 2 |
| 50 | SSRF-01 | 1 |
| 51 | XXE-01, RFI-01 | 2 |
| 52 | OUT-11, SEC-09, BUILD-16 | 3 |

Total 16 (OAST 5, SQLI 2, CMDI 2, SSRF 1, XXE 1, RFI 1, OUT 1, SEC 1, BUILD 2). No orphan requirement, no
double-map, no requirement invented in a phase body but absent from `REQUIREMENTS.md`. Every requirement
has ≥1 observable success criterion (OAST-01→P46 SC1/2/4; OAST-04→P46 SC3; OAST-05→P46 SC5; BUILD-15→P46
SC6; SQLI-02→P47 SC1; CMDI-02→P47 SC2; OAST-02→P48 SC1/2; OAST-03→P48 SC3; SQLI-03→P49 SC1; CMDI-03→P49
SC2; SSRF-01→P50 SC1; XXE-01→P51 SC1; RFI-01→P51 SC2; OUT-11→P52 SC1; SEC-09→P52 SC2; BUILD-16→P52 SC4).

**Caveats (not mapping failures):**
- P46 SC4 asserts the **injectable `Clock`/RTT seam**, which no P46 requirement backs — it is backed by
  SQLI-02/CMDI-02 (P47 reqs), built early as foundation. Acceptable (a foundation SC for a later phase's
  req), but note it so the P46 close isn't judged against a P46 requirement that doesn't exist.
- The honesty-status vocabulary the coverage SCs assert is applied **inconsistently** across P46/P52 — a
  content defect, not a mapping defect (see MAJOR-5).

## Spot-check results (load-bearing claims — verified at HEAD)

- ✅ **`run_scan` byte-identical is ACHIEVABLE — the guardrail is TRUE, not false.** `run_scan` takes
  `registry: DetectorRegistry` **by value** and returns `mut report` (`mod.rs:298-303`). The P38 precedent
  is real: `main.rs:711-716` attaches `adapter_capabilities` to `mut report` *after* `run_scan` returns,
  wholly `#[cfg(feature="proto")]`-gated. So `drain_and_correlate(&mut report, …)` can attach identically
  under `#[cfg(feature="oast")]`. And the recording path needs **no** `run_scan` change: detectors are
  constructed in `main.rs:665-702` **before** the registry is passed in, so an OOB detector can hold
  `Arc<PendingRegistry>` + `Arc<dyn Collaborator>` as **struct fields**; `main.rs` keeps a clone of the
  `Arc<PendingRegistry>` alive past `run_scan` (which drops only its copies), and the drain reads it. The
  `Detector::run` signature (`mod.rs:91-95`) is untouched. **The assignment's suspected failure mode
  (pending-probe recording forces a `run_scan` change) is NOT triggered.**
- ✅ **v7 BLOCKER-1 is folded.** The local cfg-coverage byte-unchanged gate (default rlib has no
  `oast`-only symbols) is a first-class standing invariant (`ROADMAP.md:69-78`) + P46 SC6 + P52 SC3, with
  binary-hash/`ldd`/reproducible explicitly re-labelled **CI-only** (carried caveat). This is exactly the
  fix the v7 red-team demanded.
- ✅ **v7 BLOCKER-2 lesson is absorbed.** P51 SC4 explicitly forbids touching the shared byte-frozen
  `CandidateExtractor` and gates any `Locus::XmlBody` `#[cfg(oast)]` — the exact discipline v7 learned the
  hard way. The `Locus` variant-gating precedent is real (`candidate.rs:31-39`: `#[cfg(proto)] JsonBody`,
  `#[cfg(inject)] Header`), so an `#[cfg(oast)] XmlBody` variant is default-neutral by construction.
- ✅ **Crypto is quarantined off the default graph.** `Cargo.toml:96,121,131,136` confirm the exact
  precedent the roadmap mirrors: `default=["jstier2"]`, `inject=[]`/`proto=[]` dep-free umbrellas,
  `persist=["dep:redb"]` leaf. The intended `oast=["inject"]` (dep-free) + `oast-interactsh=["oast",
  "dep:rsa","dep:aes",<stream>]` (crypto ONLY here) + `oast-listener=["oast"]` layout correctly keeps all
  crypto behind off-default `dep:` edges. `rsa`/`aes`/`ctr` confirmed absent from the lock (STACK.md §sources).
- ✅ **The honesty vocabulary exists and fits.** `CapabilityStatus` is the 7-status lattice with **no
  `NotPresent`** (`capability.rs:26-45`), gated `#[cfg(any(feature="proto",feature="inject"))]`
  (`capability.rs:5`) so it compiles under `oast`(⊇`inject`). `Confidence` is exactly `{Firm, Tentative}`
  (`findings.rs:18-21`), so SSRF-01's HTTP=Firm / DNS-only=Tentative maps cleanly (SARIF render confirmed
  `sarif.rs:37-38`). `PolicyBlocked` is defined as *"implementation exists but current policy disables it"*
  (`capability.rs:35-37`) — load-bearing for MAJOR-5.
- ✅ **OUT-11's "no `sarif.rs` change" is grounded.** `rule_for` (`sarif.rs:64-77`) derives `id`/`name`
  from `f.kind` and `helpUri` from `f.cwe`; new kinds ⇒ new rules for free. Confirmed this pass.
- ✅ **The `Detector::family_coverage()` hook is `inject`-gated and collected post-loop.**
  `mod.rs:110-113` (hook), `mod.rs:352-365` (collection inside `run_scan`). Reused verbatim under `oast`.
- ⚠️ **The send-monopoly analyzer does NOT scan `src/oast/`.** `.smtc/analyzers/send-monopoly.yaml:6-11`
  has `sources: [detect, evo]`, `sinks: [send, execute]`. `src/oast/` is neither → **entirely out of
  scope of the analyzer** (BLOCKER-1). Each `Identity` already owns a `reqwest::Client` with
  `redirect::Policy::none()` (`harness.rs:33-34,53-56`); the sole send door is `identity.auth_ctx.send()`
  (`auth.rs:285`, via the 5-gate chain `harness.rs:360-416`). The test-bypass control `_bypass_direct_send`
  (`harness.rs:1286-1289`, feature `test-bypass` `Cargo.toml:105-107`) proves the spec fires **for a
  `detect::` bypass** — not for anything in `src/oast/`.
- ⚠️ **v8 families have NO reserved budget partition.** `INJECT_FAMILIES` (`budget.rs:14-22`) is exactly
  the 7 v7 names; `FamilyBudgets::for_family` returns `None` for any other name (`budget.rs:54-60`). The
  `oast` families (`sqli-blind-time`, …) get no partition without extending that shared inject-gated const
  (MAJOR-2).

---

## FINDINGS

### `[RT:B1]` BLOCKER-1 — The send-monopoly "carve-out" is an unmonitored blind spot, not a gate; the firing negative control tests the wrong surface. (SEC-09; owned P46 define / P48 make-fireable / P52 assert)

The roadmap repeatedly calls the collaborator client's outbound a *"documented, fireable send-monopoly
allowlist carve-out … proven by a firing negative control"* (`ROADMAP.md:36-40,82-87`; P52 SC2). But the
send-monopoly analyzer's `sources` are `[detect, evo]` (`send-monopoly.yaml:6-8`), and the new client lives
in a **new top-level `src/oast/` module** — so it is **not in the analyzer's scope at all**. There is
nothing to "carve out": `src/oast/` is simply invisible to the spec. Worse, the firing negative control the
roadmap describes — *"a probe that bypasses the harness still fires; the scoped collaborator poll does not
false-flag"* (`ROADMAP.md:86-87`) — exercises the **existing** `detect::` bypass (already covered by
`_bypass_direct_send`, `harness.rs:1286`), **not** the new risk v8 introduces: a raw or non-origin-locked
`reqwest` added anywhere in `src/oast/` that reaches a **target** would pass every gate **undetected**. The
entire "scanner is never an SSRF/exfil vector + one audited chokepoint" guarantee (SEC-09, LOCKED;
`REQUIREMENTS.md:37-45,184-190`) therefore rests on a control that does not observe the surface it claims to
protect. ARCHITECTURE.md §4 (lines 328-329) actually sketches the correct mechanism — the roadmap just
didn't lift it into a success criterion.

**Fix:** Add a **dedicated `src/oast/` source-scan** (a new `.smtc` spec or a source-lint) that asserts:
(a) `src/detect/**` + `src/evo/**` remain `reqwest`-free (unchanged); (b) `src/oast/` contains **exactly
one** `reqwest` client, confined to `interactsh.rs`; (c) that client is built with
`redirect::Policy::none()` and is origin-locked to `--oast-server` (never a target-derived URL). Make it
**fireable** with a firing negative control that adds a `reqwest` call elsewhere in `src/oast/` (or a
redirect-following / non-origin-locked client) and **FAILS**. Fold into P46 (define the confinement +
lint), P48 (make it fireable when the real client lands), P52 (assert green). Until this exists, SEC-09
cannot be honestly closed.

### `[RT:M1]` MAJOR-1 — "No parallel HTTP client" (OAST-02) collides with "the client's own outbound in `src/oast/`"; three conflicting designs across the research. (Phase 48; feeds `[RT:B1]`)

OAST-02 / P48 SC1 say the collaborator HTTP goes *"through the existing reqwest 0.13 + rustls+ring stack
(**no parallel HTTP client**)"* (`REQUIREMENTS.md:93`, `ROADMAP.md:182-184`), yet the standing invariant
says the outbound *"lives in the NEW top-level `src/oast/` module"* (`ROADMAP.md:36-38`) and ARCHITECTURE
§1.3/§4 describes *"the ONE `oast` reqwest client … confined to `src/oast/interactsh.rs`"* — i.e. **a
distinct `Client` instance**. Meanwhile **STACK.md §6 proposes a *third* design**: route through a new
`Harness::collaborator_request` method that is *"exempt from the target scope/destructive gates."* Those
are materially different and one is dangerous:
- A gate-**exempt** method inside `harness.rs` (STACK) puts a scope-bypassing door **inside the chokepoint
  file** — the send-monopoly spec excepts `detect::harness`, so it would be silently trusted. Reject.
- A dedicated `Client` in `src/oast/` (ARCHITECTURE/ROADMAP) is a second `Client` *instance* — which reads
  as a "parallel client" under a literal reading of OAST-02, even though the repo already builds 4+
  `Client` instances (one per `Identity`, `harness.rs:53,79,108,142`).

An executor cannot tell which is intended, and the choice determines *where SEC-09's audited egress lives*.

**Fix:** Pin the design in P48/OAST-02: *"one HTTP **stack** (reqwest + rustls+ring, no second TLS
provider / no second `webpki-roots`); a **dedicated origin-locked `Client` instance** in
`src/oast/interactsh.rs` built with `redirect::Policy::none()`; **not** a gate-bypassing `Harness`
method."* Rewrite "no parallel HTTP client" → "no second HTTP library / TLS stack." This is the anchor
BLOCKER-1's lint enforces.

### `[RT:M2]` MAJOR-2 — The v8 families get no reserved budget partition; the shipped `FamilyBudgets` is keyed to exactly the 7 v7 names, and the extension mechanism (and its gating) is unspecified. (Phase 46, OAST-01)

OAST-01 claims *"a reserved per-family `EnumBudget` partition … bounds blind/OOB probing so it neither
starves nor is starved by the shipped XSS/IDOR + v7 in-band oracles"* (`REQUIREMENTS.md:85-87`), and P46
SC4 requires a net-free test proving *"no cross-family starvation (incl the shipped XSS/IDOR + v7
oracles)."* But `INJECT_FAMILIES` (`budget.rs:14-22`) is **exactly** the 7 v7 names and
`FamilyBudgets::for_family("sqli-blind-time")` returns `None` (`budget.rs:54-60`) — the v8 families draw
**no reserved partition** and fall back to the shared detect budget, i.e. the exact starvation the SC
forbids. Extending the shared const is not free: `budget.rs` is under the `inject`-gated
`src/detect/inject/` tree, so an un-gated addition of 7 names would silently change an **inject-only**
(no-`oast`) build — a v7-shipped configuration (BUILD-14 tested `--features inject`). The roadmap cites
`budget.rs`/`reserved.rs` but never states the extension shape or its gating.

**Fix:** P46 must specify an **`oast`-gated** partition set for the 7 v8 kinds — either a separate
`OAST_FAMILIES` list + `FamilyBudgets` variant, or `#[cfg(feature="oast")]` additions to `INJECT_FAMILIES`
— so (a) the v8 families actually get partitions (P46 SC4 can pass) and (b) an inject-only build is
unchanged. Add the v8 names to the no-starvation test's expected bounded count.

### `[RT:M3]` MAJOR-3 — P48 is overloaded: crypto client + hand-rolled DNS server + hand-rolled HTTP server + the DESIGN-FORK + the `rsa` decision + the banned-dep gate, all in one phase. (Phase 48)

P48 lands **two independent, high-risk network subsystems plus crypto**: the full interactsh client
(RSA-OAEP unwrap + AES-CTR decrypt + PKIX/PEM pubkey export + register/poll/deregister + origin-lock +
pinned-vector crypto test), **and** a hand-rolled authoritative DNS QNAME responder + minimal HTTP/1.1
capture listener, **and** the AES-mode DESIGN-FORK resolution, **and** applying the `rsa` RUSTSEC decision,
**and** extending the banned-dep gate to two new graphs. Each Collaborator impl is separately shippable
behind its own feature; bundling them makes the phase's blast radius and review size the milestone's
largest, right after the P46 foundation.

**Fix:** Split P48 into **P48a — external interactsh client** (`oast-interactsh`, crypto, DESIGN-FORK,
`rsa` decision) and **P48b — built-in listener** (`oast-listener`, DNS+HTTP capture). Both implement the
same `Collaborator` trait, so they are cleanly independent. If the phase count is fixed, move the listener
into the P46 foundation window (it needs no crypto) or defer it after the OOB families, shipping v8's OOB
path on the external client first. Re-number downstream if split.

### `[RT:M4]` MAJOR-4 — "Zero new crate" for the listener (OAST-03/P48 SC3) is an unvalidated hand-roll bet elevated into a success criterion; the dedicated STACK research recommended `hickory`. (Phase 48, OAST-03)

The roadmap hard-asserts the listener adds *"zero new crate"* via a *"~40-line hand-rolled DNS QNAME parser
+ tiny HTTP/1.1 parser"* (`ROADMAP.md:18,189-192`; SUMMARY §3). But **STACK.md — the dedicated stack lens —
recommended `hickory-server`/`hickory-proto` (`default-features=false`)** and marked the hand-roll only as
an untested *"Minimalism option [INFERENCE] … prototype with `hickory-proto`-only first"* (STACK §4b). The
hand-roll is under-scoped: an authoritative responder the *target's recursive resolver* will accept must
**emit a valid DNS response** (correct header flags, echoed question, an A-record answer pointing at the
listener) — not merely *parse* the QNAME — or the target never issues the follow-on HTTP callback, yielding
a **false `NotObserved`**. Crucially, the LOCKED constraint is only that the **default graph** is
byte-unchanged; `oast-listener` is off-default, so a crate there does **not** violate byte-unchanged. The
roadmap has over-tightened an elegance goal into a gate that can strand the phase.

**Fix:** Relax OAST-03/P48 SC3 to *"no new **default-graph** crate"* (guaranteed) and **ratify
`hickory-proto` (`default-features=false`, ring-only) as the sanctioned fallback** for the DNS side so the
phase cannot stall on the hand-roll. Keep zero-crate as a *goal*, not a pass/fail criterion. Add the
`cargo tree --features oast-listener | grep -E 'openssl|aws-lc|native-tls|dnssec-openssl'` empty check
(STACK §5) regardless of which path is taken (hickory's TLS/DNSSEC features can pull OpenSSL — the
banned-class landmine STACK §4b flags).

### `[RT:M5]` MAJOR-5 — Honesty-status mapping is imprecise and mis-applies `PolicyBlocked` — in the one milestone whose entire value prop is honest coverage. (Phases 46 & 52, OAST-05/OUT-11)

The status vocabulary drifts and misuses a defined variant:
- **`Unavailable` vs `PolicyBlocked` for the unconfigured case.** P46 SC5 + the standing invariant say *"no
  collaborator configured ⇒ `Unavailable`/`PolicyBlocked`"* (`ROADMAP.md:98,141`), but P52 SC1 says just
  *"`Unavailable`"* for the same no-collaborator plane (`ROADMAP.md:270-273`). ARCHITECTURE §7 splits them
  (feature-absent ⇒ `Unavailable`; compiled-but-no-`--oast-server` ⇒ `PolicyBlocked`). But `PolicyBlocked`
  is defined as *"implementation exists but current policy disables it"* (`capability.rs:35-37`) — a
  missing `--oast-server` is a **missing config**, not a policy disable; `Unavailable` (*"a required
  dependency/feature is missing"*) is the correct mapping. `PolicyBlocked` should be reserved for
  destructive families gated by absent `allow_destructive`.
- The `Unavailable`/`PolicyBlocked` slash-pairing leaves the executor free to pick — in a contract that
  must be exact.

**Fix:** Pin one canonical table in P46 and reference it from P52 + every family:
feature-absent **or** no-collaborator-configured ⇒ **`Unavailable`**; destructive-family-without-
`allow_destructive` ⇒ **`PolicyBlocked`**; unsupported engine/dialect (SQLite time-based; Postgres/SQLite
OOB) ⇒ **`Unavailable`**; probed, no callback in window ⇒ **`NotObserved`**; erratic/high-variance timing
⇒ **`Degraded`**; budget/reachability prevented assessment ⇒ **`Unassessed`**. Make the P46 SC5 +
P52 SC1 tests assert the exact wire label per plane.

### `[RT:M6]` MAJOR-6 — P47's time-based statistical contract — the milestone's #1 soundness risk — is left almost entirely to plan time. (Phase 47, SQLI-02/CMDI-02)

Time-based FP is the LOCKED top concern (PITFALLS C2; SUMMARY §4). P47 SC1 names the shape (*"baseline
jitter gate → monotonic dose-response across ≥2 delay values → true-delays/false-doesn't conditional pair;
median-of-k"*, `ROADMAP.md:159-165`) but pins **none** of the FP-defining parameters: `k`, the delay ladder
values, the baseline jitter-gate threshold, and the dose-response tolerance band (how close to "2× requested
⇒ ≈2× excess" must hold). For the oracle that decides real-vs-noise, leaving all of that to plan time means
the phase's soundness is unreviewable at roadmap approval. (The design itself is right — a reproducible,
dose-scaled conditional pair legitimately fires `Firm`, and a fixed-delay WAF is defeated by the
monotonicity requirement; so this is **not** a case for `Degraded`-only-by-default, which would under-sell a
genuinely confirmed finding.)

**Fix:** P47 SC1 must fix (or give a calibrated derivation for) `k`, the delay ladder (≥2 concrete values),
the jitter-gate threshold (delay ≫ observed baseline spread), and the monotonicity tolerance — mirroring
sqlmap's statistical discipline (PITFALLS C2). Add the explicit erratic/high-variance ⇒ `Degraded` rule and
a firing negative control on a fixed-latency-tarpit fixture (uniform delay MUST NOT fire). Keep timing math
out of decision-log bytes (record the verdict, not raw nanoseconds — PITFALLS LOW note) so logs stay
byte-stable under fixed seeds.

### `[RT:M7]` MAJOR-7 — The OOB-detector lifecycle + coverage-reconcile contract is only implied; getting it wrong silently violates OAST-05. (Phase 46, OAST-04/OAST-05)

For OAST-05 to hold, three mechanisms must be explicit and are not:
1. **Register-always.** OOB detectors must be registered under `#[cfg(feature="oast")]` **even when no
   collaborator is configured**, so their row renders `Unavailable` and is never *omitted*. If an executor
   registers them only when `--oast-server`/listener is present, the family is silently absent — a
   false-clean-by-omission, the exact honesty failure the constraint forbids (`REQUIREMENTS.md:112-116`).
2. **`run()` no-op when unconfigured.** With no collaborator, `run()` must mint/record nothing and the
   family must resolve to `Unavailable`.
3. **Provisional-then-reconcile.** `family_coverage()` is collected **inside** `run_scan`
   (`mod.rs:352-365`) *before* any callback correlates, so each OOB family emits a **provisional** row that
   the drain must **overwrite by family key** post-scan (fired ⇒ `Supported`; unfired ⇒ `NotObserved`;
   poll-failed ⇒ `Degraded`). This double source of truth (detector emits, drain rewrites) is a real
   contract the roadmap only gestures at ("reconcile `family_coverage`", `ROADMAP.md:33,140`).

**Fix:** P46 must specify (a) register-always + the collaborator as an `Option`, (b) the unconfigured
`run()` no-op, and (c) the drain's reconcile-by-family-key semantics + what the row shows if the drain does
not run. The P46 SC5 test should assert both the no-collaborator `Unavailable` row and a
scripted-hit `Supported` overwrite.

---

### `[RT:m1]` MINOR-1 — The AES-mode DESIGN-FORK is over-framed as unresolved; STACK read the source (CTR). (Phase 48)
STACK.md §2.1 read current interactsh `main` `decryptMessage` = **AES-256-CTR** (CFB is historical); the
`CTR-vs-CFB` framing (SUMMARY §open-items; `ROADMAP.md:58-62`) and ARCHITECTURE's `dep:cfb-mode` guess
(§5) contradict that source read. The real open question is **server-version robustness** (support both
`ctr` **and** `cfb-mode`?), not "which mode." **Fix:** correct the primary to `ctr` (source-verified);
reconcile the feature-layout examples (ROADMAP "stream-mode crate" / REQUIREMENTS `<stream-mode>` /
ARCHITECTURE `dep:cfb-mode` / STACK `dep:ctr`) to `ctr` as primary; make "detect+support both modes" the
phase-time decision. Does **not** block P48 planning (leaf crate, off-default, no shape change).

### `[RT:m2]` MINOR-2 — STACK.md is the outlier feature layout; tell executors to follow the ROADMAP, not STACK §5. (Phase 46; mirrors v7 MINOR-7)
STACK.md §5 puts crypto in the **`oast`** umbrella (`oast=["dep:rsa","dep:aes","dep:ctr"]`) and pulls
`hickory` for the listener — both **contradict** the ratified dep-free-`oast` + `oast-interactsh`-quarantine
+ zero-crate-listener design in ARCHITECTURE/SUMMARY/ROADMAP/REQUIREMENTS (the roadmap's layout is the
*better* one — a dep-free umbrella lets time-based + plumbing + tests compile crypto-free, matching the
`inject`/`proto` precedent `Cargo.toml:121,131`). **Fix:** a one-line note that executors follow the
ROADMAP/REQUIREMENTS feature graph, not STACK §5, so nobody wires crypto into the `oast` umbrella.

### `[RT:m3]` MINOR-3 — SSRF confidence must be set at CORRELATION time, not RECORD time; the ARCHITECTURE sketch hardcodes `Firm`. (Phase 50, SSRF-01)
SSRF-01 requires HTTP ⇒ `Firm`, DNS-only ⇒ `Tentative` (`REQUIREMENTS.md:146-152`) — a distinction only
known when the callback arrives. But the `PendingProbe` sketch records `confidence: Confidence::Firm` at
**probe time** (ARCHITECTURE §2.3, line 209). An executor following the sketch literally would emit `Firm`
for a DNS-only hit, contradicting SSRF-01. **Fix:** the **drain** must derive `Firm`(HTTP)/`Tentative`
(DNS-only) from `interaction.kind` at correlation, overriding any recorded default. State it in P50 SC1.

### `[RT:m4]` MINOR-4 — The drain window must be operator-configurable, or real late callbacks are structurally missed. (Phase 46/52)
Tests use `PollConfig{rounds:1, interval:0}` (net-free, deterministic — good). But real callbacks arrive
seconds-to-60s post-probe (interactsh ~5s, Burp ~60s; ARCHITECTURE §2.4). A single end-of-scan drain with a
short bounded window ⇒ a target that calls back after the window closes ⇒ **false `NotObserved`** (honestly
labelled, so within the honesty contract, but it under-reports real vulns). ARCHITECTURE §2.4 mentions
"rounds/interval tunable via CLI" but no SC requires it. **Fix:** P46/P52 require the drain window
(rounds/interval/deadline) to be operator-configurable, and BUILD-16's docs must state that a short window
⇒ `NotObserved`, never clean.

### `[RT:m5]` MINOR-5 — `--scan` registration of the 7 new detector names is unspecified. (Phase 46/47; mirrors v7 MINOR-3)
`--scan` filtering exists (`filter_by_names`, `main.rs:703-706`); the roadmap never states the 7 new names
register nor whether an `oast` build runs all 7 by default. **Fix:** register `sqli-blind-time`,
`cmdi-blind-time`, `sqli-blind-oob`, `cmdi-blind-oob`, `ssrf`, `xxe-oob`, `rfi` under
`#[cfg(feature="oast")]` alongside the v7 seven (`main.rs:683-702`); decide default-on-`oast` vs explicit
`--scan` opt-in (ties to MAJOR-2 budget).

### `[RT:m6]` MINOR-6 — P48's drain e2e (SC4) runs before any real OOB detector exists. (Phase 48/49)
The OOB detectors land in P49, so P48 SC4's *"end-to-end plant→harvest→correlate"* must drive the drain via
a **synthetic** `PendingProbe`, not a detector→registry→drain path — it validates plumbing, not integration.
**Fix:** ensure P49 includes the first **detector-driven** net-free e2e (Mock scripted hit + empty-inbox
negative), so the full path is proven once real families exist.

---

## What the roadmap gets RIGHT (so it isn't weakened by over-correction)

- **The core guardrail holds.** `run_scan` byte-identical is genuinely achievable — the P38 post-scan
  precedent is real (`main.rs:711-716`) and the `PendingRegistry` threads through detector struct fields,
  not the orchestrator signature (`mod.rs:298-303,91-95`). The architecture shift is sound.
- **Both v7 blockers are folded** — the local cfg-coverage byte-unchanged gate is first-class, and P51 SC4
  bakes in the "never touch the shared byte-frozen extractor" lesson.
- **Crypto quarantine is correct and improves on STACK** — dep-free `oast` umbrella + crypto isolated to
  `oast-interactsh` off-default (verified against `Cargo.toml` precedent). This is a *better* layout than
  the dedicated STACK research proposed.
- **The `rsa`/RUSTSEC-2023-0071 decision is defensible.** The threat model is real: we hold the private key
  and decrypt our *own trusted collaborator's* data over HTTPS — not an attacker-chosen-ciphertext timing
  oracle — so Marvin is LOW-risk here, and the crate is off the default graph. `ring` genuinely cannot
  substitute (exposes RSA sign/verify, not RSA-OAEP decrypt; STACK §8, ARCHITECTURE §9.1). Allowlist-with-
  written-rationale is the right call; make the `cargo-audit` allowlist entry an explicit P48/P52
  deliverable and prefer the listener/plaintext paths for the common case.
- **Output reuse is real** — `CapabilityStatus` (7-status, no `NotPresent`), `Confidence{Firm,Tentative}`,
  and `rule_for` auto-derivation (`sarif.rs:64-77`) are all present and correctly reused; OUT-11's "no
  `sarif.rs` change" is grounded.
- **Coverage is a strict PASS** and risk-first ordering (time-based, collaborator-free, first) is the right
  cut — it de-risks the oracle/FP/determinism contract before the crypto/listener risk, and OAST-04's drain
  is Mock-tested in P46 and (per MINOR-6, once tightened) e2e-tested by P48/P49, so it is not stranded.
