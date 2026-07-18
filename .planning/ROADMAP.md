# Roadmap: EvoCrawl (Rust) — v8.0 OAST & blind/out-of-band injection

## Overview

Add the **blind / out-of-band** injection variants v7 deferred BY NAME, behind a new **out-of-band
application security testing (OAST)** capability: **time-based blind SQLi + cmdi** (collaborator-independent)
and **OOB-callback** blind SQLi, blind cmdi, **SSRF**, **OOB XXE**, and **RFI** (confirmed via an
attacker-controlled collaborator the target reaches out to). Runs over the already-shipped attack surface
(HTTP params/forms + v6-recovered OpenAPI/REST + GraphQL + WS), reusing the shipped v2 **detect engine**, the
v7 `inject` oracle spine, and the one gated send **`Harness`**. First out-of-band capability in the product;
north-star §v8. Under the locked constraints (single-static-musl default byte-unchanged, one gated send
chokepoint extended-never-bypassed, black-box, read-safe, honest coverage) and the 8 adoption guardrails.

**Why this is tractable to build.** The default single-static-musl binary is **byte-unchanged by
construction**: `default = ["jstier2"]` is untouched and all v8 code sits behind new OFF-by-default features —
**`oast`** (a `dep:`-free umbrella `= ["inject"]`: the `Collaborator` trait + registry + pending/drain + all
family oracles + the in-memory test double), **`oast-interactsh`** (the ONLY place crypto crates enter —
`rsa`/`aes`/a stream-mode crate; off default), and **`oast-listener`** (a hand-rolled DNS/HTTP capture server
— **zero new crate**). The oracles reuse the shipped disciplines: **time-based families** are the time-axis
analogue of the v7 `inject::differential` three-way differential (baseline → dose-response → conditional
pair); **OOB families** reuse `inject::synth` candidate synthesis + every existing gated `Locus` and harness
door (`inject`/`inject_json[_read]`/`ws_send`). Output needs **no `sarif.rs` change** — `rule_for`
auto-derives SARIF rules from `kind`+`cwe` and `to_sarif` already renders `family_coverage`; coverage reuses
`FamilyCoverage` + `CapabilityStatus` verbatim.

**The one architectural shift (`[RT:arch]`, load-bearing).** v7 oracles confirm **synchronously** (send
probe, inspect response). Time-based families keep that shape. But **OOB families cannot** — the target
contacts the collaborator *later*, out of band. So v8 adds a **deferred plant→harvest→correlate** path: an
OOB `run()` mints a run-scoped token, sends the payload THROUGH the harness, records a `PendingProbe`
(`PendingRegistry`, a `DashMap` — already a dep), and returns `Ok(vec![])` (no synchronous finding); a NEW
`drain_and_correlate()` runs AFTER `run_scan` in `main.rs`'s Scan arm — **`run_scan` stays byte-identical**,
exactly the P38 precedent of attaching `adapter_capabilities` post-scan — polling (bounded), exact-key
correlating, appending `Finding`s, and reconciling `family_coverage`. Both paths coexist in the one detect
loop.

**The one deliberate monopoly extension (`[RT:sec]`).** All **probe-carrying** requests still funnel through
the harness gate chain unbypassed. The collaborator's OWN register/poll/deregister outbound lives in the NEW
top-level `src/oast/` module (not `detect::`/`evo::`), is **origin-locked to `--oast-server`** (redirects off,
never a target URL), and is covered by a **documented, fireable send-monopoly allowlist carve-out** — the one
audited extension to the monopoly's scope, proven by a firing negative control.

**Dependency-forced, risk-first ordering.** Phase 46 front-loads **all the shared risk**: the new `src/oast/`
module + object-safe `Collaborator` trait + `MockCollaborator` test double, the deferred-confirmation
infrastructure (`PendingRegistry` + `drain_and_correlate()` with `run_scan` byte-identical), the injectable
`Clock`/RTT seam (for time-based), the reserved per-family budget, the honest coverage hook, the feature graph,
and the local cfg-coverage + banned-dep byte-unchanged gates. Then **47 time-based blind** lands FIRST because
it needs **no collaborator** — it validates the oracle + FP + determinism contract on the collaborator-free
path before the crypto/listener risk. **48 collaborator clients** (external interactsh + opt-in listener)
lands the concrete `Collaborator` impls + the one genuine dependency decision (`rsa`/Marvin). Then the OOB
families are additive over that spine: **49 OOB blind SQLi/cmdi**, **50 SSRF**, **51 OOB XXE + RFI**. **52**
renders honest coverage across all formats, proves the guardrails at the locally-provable bar, runs the
net-free determinism suite + scope/consent docs, and closes (security review + audit).

> Grounded in `.planning/research/v8/SUMMARY.md` (+ STACK / FAMILIES / ARCHITECTURE / PITFALLS, all
> source-cited; the interactsh wire protocol verified against `projectdiscovery/interactsh` source; seams read
> at HEAD) and the north-star spec §v8.
>
> **DESIGN-FORK (phase 48):** the interactsh AES stream mode is **CTR** — STACK read `decryptMessage` in
> `projectdiscovery/interactsh` source (RSA-OAEP(SHA-256)-wrapped AES-256-CTR); the primary crate is `ctr`
> `[RT:m1]`. This is *confirmed at plan time* against a live/self-hosted server + a pinned ciphertext test
> vector before the crate is locked (guards the residual chance the source read is version-specific), NOT an
> open CTR-vs-CFB unknown. Plus the `rsa` RUSTSEC-2023-0071 (Marvin) acceptance decision (default:
> allowlist-with-rationale — crypto never in the default graph; the listener + plaintext-collaborator paths
> need no `rsa`; `ring` cannot substitute — no RSA-OAEP decrypt).
>
> **Executors follow THIS ROADMAP + SUMMARY + REQUIREMENTS, not the dimension files where they diverge
> `[RT:m2]`:** `research/v8/STACK.md` is the outlier feature layout (it sketches crypto in the `oast`
> umbrella + a `hickory` listener) — the authoritative layout is the one below (`oast` dep-free; crypto only
> under `oast-interactsh`; listener hand-rolled under `oast-listener` with a ratified `hickory-proto` fallback).
>
> **Red-team folds (`.planning/ROADMAP-REDTEAM-v8.md`, verdict SHIP-WITH-CHANGES, coverage PASS — 1 blocker /
> 7 majors / 6 minors, all folded below via `[RT:…]` tags).** Verified at HEAD: `run_scan`-byte-identical is
> ACHIEVABLE (P38 post-scan-attach real at `main.rs:711-716`; detectors already hold `Arc` fields; `run_scan`
> sig untouched); v7 BLOCKER-1/2 folds carried; crypto quarantined off the default graph. Key folds: **B1**
> the send-monopoly carve-out needs its OWN `src/oast/` source-scan gate (the shipped
> `send-monopoly.yaml sources=[detect,evo]` leaves `src/oast/` unmonitored — a real blind spot, not a gate);
> **M1** the collaborator outbound is a dedicated origin-locked `reqwest` client in `src/oast/` (NOT a
> gate-exempt harness method); **M2** the v7 budget partition (`INJECT_FAMILIES`) must be extended
> `oast`-gated; **M3** P48 is planned as two sub-plans (client / listener); **M4** the listener is "no new
> *default-graph* crate" with a ratified `hickory-proto` fallback (a DNS responder must EMIT valid answers,
> not just parse); **M5** no-collaborator ⇒ `Unavailable` (NOT `PolicyBlocked`); **M6** the time-based
> statistical contract is pinned (P47); **M7** the OOB-detector lifecycle is pinned (register-always /
> `run()`-noop-for-sync-finding / provisional-then-reconcile-by-key).

## Standing invariants (verified EVERY phase)

- **Single static binary, banned dependency CLASSES, byte-unchanged default — with a LOCAL gate
  `[RT:B1]`.** The default-feature `x86_64-unknown-linux-musl` build stays fully static; `oast` /
  `oast-interactsh` / `oast-listener` are OFF by default, so the default `cargo tree -e no-dev` graph is
  **unchanged and adds no crate**. No C / OpenSSL / native-tls / `aws-lc*` / `*-sys` in any graph; TLS stays
  rustls+ring. **Every v8 edit to an always-compiled file** (the `main.rs` Scan-arm drain call, any
  `ScanReport`/coverage field, `Locus` if extended) is wholly `#[cfg(feature="oast")]`-gated with **zero
  un-gated lines**. Because `cargo tree` catches only *crate* drift and the binary-hash/`ldd`/reproducible
  legs are **CI-only** (no local musl toolchain — carried v4/v6/v7 caveat), the **local, load-bearing** proof
  is a **cfg-coverage gate** (default rlib contains no `oast`-only symbols — `nm`/symbol diff) + an
  unchanged-default behavior test.
- **`run_scan` stays byte-identical `[RT:arch]`.** The deferred-confirmation drain is attached AFTER
  `run_scan` in `main.rs` (P38 post-scan-attach precedent), never woven into the synchronous scan pass; a test
  asserts `run_scan`'s signature/behavior is unchanged for the non-OOB path.
- **Send-monopoly holds — ONE probe chokepoint, ONE audited + GATED carve-out `[RT:sec][RT:B1]`.** Every
  **probe** funnels through `src/detect/harness.rs` and the `scope → method → destructive → budget → rate`
  gate chain; oracles reuse the existing send doors and introduce **zero** new `reqwest`/`.send(`/`.execute(`
  tokens in `src/detect/**` or `src/evo/**` (the shipped `review03`/`send-monopoly.yaml` source-scan, whose
  `sources=[detect,evo]`, holds unextended for probes). `[RT:B1]` **The collaborator's own outbound is NOT
  left unmonitored:** the shipped scan does not see `src/oast/`, so v8 adds a **dedicated `src/oast/`
  source-scan gate** asserting that module contains **exactly one** `reqwest`/HTTP-client construction,
  confined to `interactsh.rs`, origin-locked to `--oast-server` with `redirect::Policy::none()` — plus a
  **firing negative control** (a rogue `reqwest` in `src/oast/` reaching a *target* URL, or a second client
  instance, MUST fire). The listener never makes outbound requests. This is the audited carve-out proven by
  its own fireable gate — not an unscanned hole.
- **The scanner is never an SSRF/exfil vector.** Tokens are globally unique + unguessable + run-scoped; the
  client only ever talks to `--oast-server`; the built-in listener is **capture-only** (never
  fetches/forwards/proxies, records only minted tokens); the scanner never resolves a payload's collaborator
  domain itself (no self-confirmation).
- **Black-box only; read-safe; deterministic.** No target instrumentation. No destructive/mutating payloads
  (destructive OOB variants blocked by the method+destructive gate, deferred behind `allow_destructive`).
  Seeded `ChaCha` token minting + `AtomicUsize` counters; **net-free** tests via an injectable `Collaborator`
  (`MockCollaborator`) + an injectable `Clock`/RTT seam (synthetic timings, no real sleeps); the drain is
  **bounded** by an **operator-configurable** window `[RT:m4]` so a scan terminates when no callback arrives
  (too-short a window is a `Degraded`/`NotObserved` honesty concern, never a silent clean).
- **OOB-detector lifecycle is fixed `[RT:M7]`.** Every OOB family is **registered always** (so it appears in
  the coverage table regardless of collaborator availability); its `run()` plants the token, records a
  `PendingProbe`, and **returns `Ok(vec![])`** (no synchronous finding) with a **provisional** status;
  `drain_and_correlate()` then **reconciles by exact key** — a correlated hit ⇒ `Finding` + `Supported`, no
  hit ⇒ `NotObserved`, no collaborator ⇒ `Unavailable`. Mishandling any leg silently violates OAST-05, so it
  is test-enforced.
- **Honest coverage — one canonical status mapping `[RT:M5]`.** Every applicable family reports a
  `CapabilityStatus`; **`NotObserved` is never `NotPresent`**. The canonical mapping (test-enforced, identical
  across OAST-05 + OUT-11): **no collaborator configured / OAST feature absent / unsupported engine-dialect ⇒
  `Unavailable`** (NOT `PolicyBlocked` — `capability.rs` reserves `PolicyBlocked` for a *policy-disabled*
  probe, e.g. a destructive OOB variant blocked by the gate); **fired but no interaction ⇒ `NotObserved`**;
  **an erratic/slow target for a time-based oracle ⇒ `Degraded`**; **confirmed ⇒ `Supported`**. Each family
  ships a **firing negative control**.

## Phases

| # | Phase | Goal | Requirements | Success criteria |
|---|---|---|---|---|
| 46 | OAST foundation & deferred-confirmation spine | The `oast` dep-free umbrella: `src/oast/` + `Collaborator` trait + `MockCollaborator` + `PendingRegistry` + `drain_and_correlate()` (run_scan byte-identical) + `Clock` seam + `oast`-gated budget partition + lifecycle+coverage hook + `src/oast/` source-scan gate + local byte-unchanged gate — families 47–51 become additive | OAST-01, OAST-04, OAST-05, BUILD-15 | 8 |
| 47 | Time-based blind SQLi + cmdi | Two calibrated dose-response timing Detectors over the injectable `Clock` seam with a **pinned statistical contract**; **no collaborator** (risk-first); `Degraded` only when jitter blocks separation; per-family negative controls | SQLI-02, CMDI-02 | 6 |
| 48 | Collaborator clients: external interactsh + opt-in listener (**two sub-plans**) | 48-a the external interactsh client (crypto quarantined behind `oast-interactsh`; dedicated origin-locked `reqwest`; DESIGN-FORK confirmed) + 48-b the hand-rolled `oast-listener` (no new default-graph crate, `hickory-proto` fallback ratified, capture-only) + the `src/oast/` carve-out gate | OAST-02, OAST-03 | 7 |
| 49 | OOB blind SQLi + cmdi | The first collaborator-correlated OOB families over the P48 clients + P46 drain; read-safe primitives; destructive variants deferred | SQLI-03, CMDI-03 | 5 |
| 50 | SSRF | Canonical collaborator-callback SSRF over forgery-prone params; confidence set at correlation time (HTTP=Firm / DNS-only=Tentative); cloud-metadata/gopher/rebinding deferred | SSRF-01 | 5 |
| 51 | OOB XXE + RFI | External-entity XXE (`Locus::XmlBody` only if needed) + remote-include RFI (distinct from v7 LFI); file-exfil/webshell deferred | XXE-01, RFI-01 | 5 |
| 52 | Honest output, safety, determinism & close | Per-family coverage across JSON/NDJSON/SARIF (new kinds; canonical `Unavailable` mapping) + `src/oast/` carve-out gate proof + local byte-unchanged + banned-dep matrix + net-free determinism suite + scope/consent docs; security review + milestone audit | OUT-11, SEC-09, BUILD-16 | 6 |

### Phase 46 — OAST foundation & deferred-confirmation spine

**Goal:** Land all shared OAST substrate so families 47–51 are additive `Detector`/oracle impls and the
default binary is provably (locally) byte-unchanged. No family logic and **no crypto** yet (the
`MockCollaborator` test double carries every test).

**Requirements:** OAST-01, OAST-04, OAST-05, BUILD-15.

**Success criteria (observable):**
1. An OFF-by-default `oast = ["inject"]` dep-free umbrella feature exists; default `cargo build` compiles/links
   none of the OAST code; `cargo build --features oast` compiles; the default `cargo tree -e no-dev` graph is
   identical to v7 HEAD and adds no crate. The feature graph declares `oast-interactsh` + `oast-listener`
   (dep edges wired in P48) without touching the default. `[RT:m2]` The authoritative feature layout is this
   one (NOT `STACK.md` §5): `oast` dep-free, crypto only under `oast-interactsh`, listener under `oast-listener`.
2. `src/oast/` module (`#[cfg(feature="oast")]`) defines an object-safe `Collaborator` trait
   (register/mint/poll/deregister/status; `mint` sync + deterministic, no net); a `MockCollaborator`
   (in-memory scripted inbox, seeded-ChaCha mint) ships under `oast` for net-free tests.
3. `PendingRegistry` (`DashMap`) + `PendingProbe` keyed by a run-scoped token bound to (probe, locus, target);
   `drain_and_correlate()` (`src/oast/drain.rs`) is invoked AFTER `run_scan` in `main.rs`'s Scan arm and
   **`run_scan` is byte-identical** (post-scan-attach test, the P38 `adapter_capabilities` precedent — the
   detector holds an `Arc<PendingRegistry>` field, so no new state threads through `run_scan`); exact-key
   correlation; an **operator-configurable, bounded** poll window `[RT:m4]`; TTL/dedup so stale prior-run
   interactions never misattribute; a net-free deterministic drain test with `MockCollaborator`.
4. `[RT:M7]` The OOB-detector lifecycle is implemented + test-enforced: **register-always**, `run()` plants +
   records a `PendingProbe` + returns `Ok(vec![])` with a **provisional** status, `drain_and_correlate()`
   reconciles by exact key (hit ⇒ `Finding`+`Supported`; no hit ⇒ `NotObserved`; no collaborator ⇒ `Unavailable`).
5. `[RT:M2]` An injectable `Clock`/RTT seam exists (fixture-tested, ready for P47) and the v7 budget model is
   **extended `oast`-gated**: `INJECT_FAMILIES`/`for_family` (`inject/budget.rs`, keyed to exactly the 7 v7
   names) gains reserved per-family partitions for the v8 families **only under `oast`** (the `inject`-only
   build's `INJECT_FAMILIES` is byte-unchanged); a net-free test asserts a large surface yields deterministic,
   bounded probe counts with no cross-family starvation (incl. the shipped XSS/IDOR + v7 oracles).
6. `[RT:M5]` OAST-05: OOB families thread an honest per-family `CapabilityStatus` row onto `ScanReport` via the
   v7 `FamilyCoverage` hook (reused verbatim); the canonical mapping is enforced — **no collaborator ⇒
   `Unavailable`** (never `PolicyBlocked`, never omitted, never clean), `NotObserved` distinct from `NotPresent`.
7. `[RT:m5]` The v8 detector `name()`s are registered under `oast` (`sqli-blind-time`, `cmdi-blind-time`,
   `sqli-blind-oob`, `cmdi-blind-oob`, `ssrf`, `xxe-oob`, `rfi`) and are `--scan`-selectable; the
   default-on-`oast` vs explicit-opt-in policy is decided + documented (mirrors the v7 m3 fold).
8. BUILD-15: the local **cfg-coverage gate** passes (default rlib has no `oast`-only symbols; every
   always-compiled-file edit wholly `#[cfg]`-gated, zero un-gated lines) + an unchanged-default behavior test;
   the banned-dep-class gate + firing negative control are extended to assert `openssl`/`aws-lc*`/`native-tls`/
   `*-sys` absent in the `oast` graph and PASS. `[RT:B1]` The **dedicated `src/oast/` source-scan gate** is
   introduced here (asserting one origin-locked `reqwest` confined to `interactsh.rs`), with its firing
   negative control — even though `interactsh.rs` lands in P48, the gate + a stub/negative-control land with
   the module.

**Notes / risk:** high — the milestone's risk peak (all shared substrate + the deferred-confirmation
architecture shift + the `run_scan`-byte-identical constraint). Plan as **multiple sub-plans**.

### Phase 47 — Time-based blind SQLi + cmdi (collaborator-independent, risk-first)

**Goal:** Two calibrated timing-oracle `Detector`s over the P46 `Clock` seam, validating the dose-response FP +
determinism contract on the **collaborator-free** path before the crypto/listener risk lands.

**Requirements:** SQLI-02, CMDI-02.

**Success criteria (observable):**
1. A time-based SQLi `Detector`: baseline jitter gate → injected read-only delay `N ≫ jitter` via the per-DBMS
   primitive (`SLEEP()`/`pg_sleep`/`WAITFOR DELAY`; SQLite none ⇒ `Unavailable`) → **monotonic dose-response
   across ≥2 delay values** → true-delays/false-doesn't conditional pair; median-of-k over the injectable
   `Clock`. `kind:"sqli-blind-time"`, CWE-89.
2. A time-based cmdi `Detector`: the same oracle, injecting `sleep N`/`ping -c` via shell-metacharacter
   contexts. `kind:"cmdi-blind-time"`, CWE-78.
3. `[RT:M6]` The statistical contract is **pinned** (the milestone's #1 soundness risk, not left to plan
   discretion): a baseline of ≥5 samples establishes jitter `j` (a robust upper quantile, e.g. p95, of
   round-trip); the delay ladder is ≥2 doses `{N1, N2}` with `N1 ≥ max(2s, k·j)` and `N2 ≈ 2·N1`; a firing
   requires **median-of-k (k≥5)** elapsed to track the injected delay within tolerance AND a **monotonic
   dose-response** (N2 measurably slower than N1) AND the boolean-false/negative control staying at baseline.
   Exact constants are tunable at plan time but the contract SHAPE (baseline → jitter gate → ≥2-dose monotone
   → median-of-k → conditional pair) is fixed. The oracle is **Firm-capable** — `Degraded` only when jitter
   is too high to separate the doses, never `Degraded`-only-by-default.
4. Both ship an honest status (`Degraded` on an erratic/slow target where the dose ladder can't separate);
   firing negative control: a uniform-latency endpoint MUST NOT fire (deterministic synthetic timings via
   `Clock`, no real sleeps).
5. Both run over HTTP query/form loci and (via the `all(oast,proto)` path) the protocol surface when `proto` is
   on; every probe goes through the harness (send-monopoly source-scan green, no new tokens); the reserved
   budget is respected.
6. Default binary byte-unchanged (cfg-coverage gate green); `--features oast` builds; family tests net-free +
   deterministic.

### Phase 48 — Collaborator clients: external interactsh + opt-in listener

**Goal:** The two concrete `Collaborator` implementations — planned as **two sub-plans** `[RT:M3]` (P48 is
otherwise overloaded: crypto client + DNS server + HTTP server + the dependency decision): **48-a** the real
external interactsh client (crypto quarantined behind `oast-interactsh`) and **48-b** the hand-rolled
`oast-listener`. Plus the `src/oast/` send-monopoly carve-out gate `[RT:B1]`.

**Requirements:** OAST-02, OAST-03.

**Success criteria (observable):**
1. **(48-a)** `oast-interactsh` (`= ["oast", "dep:rsa", "dep:aes", "dep:ctr"]` `[RT:m1]`) implements
   `Collaborator` end to end (register/mint/poll/deregister), decrypting interaction records per the verified
   interactsh wire (RSA-OAEP(SHA-256)-wrapped **AES-256-CTR**). `[RT:M1]` The register/poll/deregister
   outbound uses a **dedicated, origin-locked `reqwest` client constructed in `src/oast/interactsh.rs`** (same
   rustls+ring stack, one TLS stack, `redirect::Policy::none()`, bound to `--oast-server`) — **NOT** a
   gate-exempt method added to `Harness` (STACK's dangerous suggestion is rejected) and **NOT** a second TLS
   stack. Crypto crates enter ONLY here (off the default graph).
2. **(48-a) DESIGN-FORK confirmed:** the AES stream mode is validated as **CTR** against a live/self-hosted
   interactsh server + a pinned ciphertext test vector (guards a version-specific source read); the crypto
   path is unit-tested against a pinned keypair + known-ciphertext vector. The `rsa`/RUSTSEC-2023-0071
   decision is applied per the ratified fork (default: `cargo-audit` allowlist + written rationale).
3. **(48-b)** `oast-listener` provides a `LocalCollaborator` (same trait) adding **no new default-graph crate**
   `[RT:M4]`: the default plan is a hand-rolled DNS **responder** (tokio UDP — it MUST parse the QNAME **and
   emit a valid DNS answer**, not just parse) + a minimal HTTP/1.1 capture (tokio TCP), modeled on the in-tree
   test fixture server. **Ratified fallback:** if a correct authoritative responder cannot be soundly
   hand-rolled in-phase, `hickory-proto` (and/or `hickory-server`) is pulled **under `oast-listener` only**
   (still off-default, still banned-class-clean) — a plan-time call, not a re-scope. Capture-only (never
   fetch/forward/proxy; records only minted tokens); bounded reads.
4. **(carve-out) `[RT:B1]`** The dedicated `src/oast/` source-scan gate (from P46) now covers the real
   `interactsh.rs` client: it asserts `src/oast/` contains **exactly one** HTTP-client construction, confined +
   origin-locked, and its firing negative control fires on a rogue/second `reqwest` or a target-URL client in
   `src/oast/`. The listener makes zero outbound requests.
5. An end-to-end net-free test uses the in-process `oast-listener` as the collaborator to exercise
   plant→harvest→correlate against a real-ish collaborator (not only the Mock). `[RT:m6]` Because no real OOB
   *detector* exists until P49, this P48 e2e drives the plant directly (a synthetic probe); the
   detector-driven e2e is a P49 criterion.
6. The banned-dep-class gate is extended to the `oast-interactsh` + `oast-listener` graphs (`openssl`/`aws-lc*`/
   `native-tls`/`*-sys` absent) with a firing negative control; both features OFF default ⇒ default binary
   byte-unchanged (cfg-coverage green).
7. `--features oast,oast-interactsh` and `--features oast,oast-listener` both build + test green.

**Notes / risk:** high — the crypto path + the DNS/HTTP servers + the one genuine dependency decision;
**planned as two sub-plans (48-a client, 48-b listener)** `[RT:M3]`. The send-monopoly `oast` carve-out gate
is finalized + asserted fireable here (re-asserted at close in P52).

### Phase 49 — OOB blind SQLi + cmdi

**Goal:** The first collaborator-correlated OOB families, additive over the P48 clients + P46 drain.

**Requirements:** SQLI-03, CMDI-03.

**Success criteria (observable):**
1. An OOB SQLi `Detector` injects a read-safe per-DBMS out-of-band interaction primitive carrying a minted
   token, plants via the harness, records a pending probe, and the drain correlates the collaborator hit;
   engines without a read-safe OOB primitive ⇒ `Unavailable`; destructive variants (`INTO OUTFILE`,
   `COPY PROGRAM`, `xp_cmdshell`) deferred behind `allow_destructive`. `kind:"sqli-blind-oob"`, CWE-89.
2. An OOB cmdi `Detector` injects a read-safe callback primitive (`nslookup`/`curl token.oast` via
   `$()`/backtick/`;`) and correlates the hit. `kind:"cmdi-blind-oob"`, CWE-78.
3. Firing negative controls: no interaction ⇒ no finding **and** honest `NotObserved` (never clean); the
   `MockCollaborator` scripted inbox drives both the positive (scripted hit) and negative (empty) cases
   deterministically.
4. Probes are read-safe and go through the harness (send-monopoly green); the reserved budget is respected; the
   scanner never resolves the payload domain itself.
5. Default binary byte-unchanged (cfg-coverage green); family tests net-free + deterministic (Mock).

### Phase 50 — SSRF

**Goal:** The canonical collaborator-callback SSRF family over request-forgery-prone parameters.

**Requirements:** SSRF-01.

**Success criteria (observable):**
1. An SSRF `Detector` injects a minted collaborator URL into forgery-prone parameters (url / dest / callback /
   webhook / image / xml-or-pdf-render inputs) across the shipped + v6 protocol loci and correlates the
   interaction. `kind:"ssrf"`, CWE-918.
2. `[RT:m3]` The finding **confidence is set at CORRELATION time in the drain, not at plant/record time**: an
   **HTTP** interaction ⇒ `Firm`; a **DNS-only** interaction ⇒ `Tentative` (honestly labelled, never upgraded)
   — the `PendingProbe` carries no hardcoded `Firm`.
3. Out-of-scope enforced: cloud-metadata (169.254.169.254) / gopher / DNS-rebinding are not attempted; the
   scanner never follows a server redirect into an internal range.
4. Firing negative control: a parameter that echoes the URL but never fetches it MUST NOT fire.
5. Read-safe + through the harness (send-monopoly green); default binary byte-unchanged (cfg-coverage green);
   net-free deterministic tests (Mock + fixture).

### Phase 51 — OOB XXE + RFI

**Goal:** The remaining two OOB families — external-entity XXE and remote-include RFI.

**Requirements:** XXE-01, RFI-01.

**Success criteria (observable):**
1. An XXE `Detector` injects a read-safe external/parameter-entity payload
   (`<!ENTITY x SYSTEM 'http://token.oast'>`) into XML-accepting loci (Content-Type xml / SOAP / SVG), reusing
   `inject::synth` candidates with a fallback `#[cfg(oast)] Locus::XmlBody` **only if** a `candidates()`
   widening cannot carry it, and correlates the hit. File-exfil / error-based deferred; in-band XXE explicitly
   not v8. `kind:"xxe-oob"`, CWE-611.
2. An RFI `Detector` injects a minted remote include (`http://token.oast/…`) into include/template/path
   parameters and correlates the collaborator fetch — distinct from v7 LFI (TRAV, in-band). Webshell/RCE
   escalation out of scope (read-safe include only). `kind:"rfi"`, CWE-98.
3. Firing negative controls: an XML endpoint that ignores DOCTYPE, and a parameter that reflects but never
   includes, MUST NOT fire.
4. If `Locus::XmlBody` is added it is `#[cfg(oast)]`-gated + default-neutral (cfg-coverage gate green) and the
   shared byte-frozen `CandidateExtractor` is untouched.
5. Read-safe + through the harness (send-monopoly green); default binary byte-unchanged; net-free deterministic.

### Phase 52 — Honest output, safety, determinism & close

**Goal:** Render the honest per-family coverage across all formats, prove the guardrails at the
locally-provable bar, run the determinism suite + scope/consent docs, and close.

**Requirements:** OUT-11, SEC-09, BUILD-16.

**Success criteria (observable):**
1. OUT-11: v8 findings + per-family coverage serialize across JSON / NDJSON / SARIF 2.1.0 — each family emits
   its `kind` + severity + CWE (`sarif.rs::rule_for` auto-derives the rule; new kinds `sqli-blind-time` (89),
   `cmdi-blind-time` (78), `sqli-blind-oob` (89), `cmdi-blind-oob` (78), `ssrf` (918), `xxe-oob` (611),
   `rfi` (98)); the per-family `CapabilityStatus` table renders in every format under the **one canonical
   mapping** `[RT:M5]` (no-collaborator / feature-absent / unsupported-engine ⇒ `Unavailable`; fired-no-hit ⇒
   `NotObserved`; both never silently omitted; `PolicyBlocked` only for a policy-disabled probe) —
   test-enforced string discipline.
2. SEC-09: oracle egress is read-safe (destructive OOB gated) + origin-scoped; the collaborator client is
   origin-locked and the listener capture-only (scanner is not an SSRF/exfil vector). `[RT:B1]` The
   **dedicated `src/oast/` source-scan gate** (one origin-locked `reqwest` in `interactsh.rs`) is re-asserted
   fireable, AND the shipped probe send-monopoly source-scan (`detect`/`evo`) stays green; a firing negative
   control fires on a destructive or direct-send oracle probe **and** on a rogue `src/oast/` target-URL client.
3. `[RT:B1]` **Local** byte-unchanged proof: default `cargo tree -e no-dev` graph unchanged + adds no crate +
   unchanged-default behavior test + the cfg-coverage gate green. **CI-only (carried caveat):** binary-hash /
   `ldd` / reproducible-release.
4. BUILD-16: the banned-dep matrix asserts the class absent in the `oast`, `oast-interactsh`, and
   `oast-listener` graphs; the net-free deterministic suite (seeded mint, `MockCollaborator`, injectable
   `Clock`, bounded drain, in-process fixtures, per-family firing negative control) is green; all three
   feature sets build + test green; the release (default binary + OAST artifacts) is reproducible (CI).
5. `[RT:docs]` Docs refreshed: the OAST features + `--oast-server`/token config, the new `--scan` family names,
   the new finding kinds/CWEs, and an explicit **scope / consent / RoE** note (OOB by definition makes the
   target contact an external host) — project docs-refresh discipline; archaeologist at close.
6. Independent **security review** (security-engineer) PASSES with no High/Critical (findings routed up), and
   the **MILESTONE-AUDIT** (architect, system re-read) = PASS: the built system matches the v8 intent (blind
   time-based + OOB families over an opt-in collaborator, byte-unchanged default, one gated chokepoint + one
   audited carve-out, no destructive payloads, honest coverage).

## Post-v7 trajectory toward the DAST platform (north-star)

Honestly-scoped sketch of how the shipped product grows into
`docs/ideal_modern_dast_architecture_unified_evolutionary_v3.md`, governed by the eight adoption guardrails.

| Milestone | Theme | Increment | Builds on | Opt-in / gated |
|---|---|---|---|---|
| **v6.0** (SHIPPED) | Protocol reconstruction | uniform `ProtocolAdapter` + OpenAPI/REST + GraphQL + WS + honest capability registry | v3 evo + v5 model | proto-* adapters (feature-gated) |
| **v7.0** (SHIPPED) | Injection oracle suite | 7 in-band black-box oracles (SSTI / cmdi-reflected / open-redirect / path-traversal / SQLi error+boolean / NoSQLi / header-host) over the v6 protocol surface; blind/OOB deferred | v2 detect engine + v6 protocol | `inject` feature (one, off-by-default) |
| **v8.0** (in flight) | Out-of-band + opt-in collaborator | time-based blind SQLi/cmdi + OOB blind SQLi/cmdi + SSRF + OOB XXE + RFI, via an OAST collaborator (external interactsh/Burp-compatible client + opt-in built-in listener) | v7 oracles + v6 protocol | `oast` / `oast-interactsh` / `oast-listener` (all off-by-default) |
| **v9.0** | Auth & session depth | JWT (alg/none) + OAuth-flow abuse, session fixation, CSRF, CORS, mass-assignment, secret-in-JS | v1 auth + v5 actors | — |
| **v10.0** | Business logic & workflow | Typed invariants + stateful scenarios, workflow/state-machine bypass, source-to-sink chains; races/smuggling explicit opt-in | v5 model + v6 protocol | dangerous families |
| **Planned** (evolutionary protocol reconstruction) | Evolutionary API/schema reconstruction | GA-driven discovery + mutation of candidate operations/fields + schema shapes, cooperatively with the evo state engine (north-star §8 loop), feeding ↔ protocol recovery — beyond v6's deterministic evidence-fusion | v3 evo engine + v6 protocol recovery | evo-protocol (feature-gated) |

_Deferred beyond v8's OOB scope (stated for honesty): mutating/destructive OOB (`INTO OUTFILE`, `xp_cmdshell`,
webshell RFI, XXE file-exfil) behind `allow_destructive` + cleanup; advanced SSRF (cloud-metadata, gopher,
DNS-rebinding, protocol-smuggling); in-band XXE (reflected `file://` via the TRAV signature oracle);
collaborator protocols beyond interactsh/Burp-style — each ships only when a target demands it._

## Records

```yaml
gate_result:
  gate: roadmap-red-team-v8
  evaluator: anvil-roadmap-red-team
  verdict: pass
  detail: "SHIP-WITH-CHANGES; coverage PASS (16/16 reqs mapped 1:1, no orphan/double-map); 1 blocker / 7 majors / 6 minors, all folded into ROADMAP.md + REQUIREMENTS.md via [RT:*] tags. Verified at HEAD: run_scan-byte-identical achievable (P38 precedent), crypto quarantined off default graph."
  artifact: .planning/ROADMAP-REDTEAM-v8.md
  phase: kickoff
  date: 2026-07-18
```

```yaml
decision:
  id: v8-scope
  owner: architect
  status: ratified
  ratified_by: co-driver
  date: 2026-07-18
  summary: "v8.0 = OAST & blind/out-of-band injection. Collaborator = external interactsh/Burp-compatible client (default, outbound-poll only) + an opt-in feature-gated built-in DNS/HTTP listener; both off the default binary. Families = time-based blind SQLi/cmdi + OOB blind SQLi/cmdi + SSRF + OOB XXE + RFI. Guardrails held: single-static-musl default byte-unchanged, one gated Harness chokepoint + one audited src/oast/ carve-out, black-box, read-safe, honest coverage."
```

```yaml
obligation:
  id: v8-design-fork-p48
  owner: architect
  status: open
  due: phase-48
  summary: "Confirm interactsh AES stream mode = CTR against a live/self-hosted server + a pinned ciphertext test vector before locking the crypto crate; apply the rsa/RUSTSEC-2023-0071 (Marvin) allowlist-with-rationale decision (crypto never enters the default graph; listener + plaintext-collaborator paths need no rsa)."
```
