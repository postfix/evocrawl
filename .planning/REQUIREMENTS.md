# Requirements: EvoCrawl (Rust) — v8.0 OAST & blind/out-of-band injection

Milestone type: **brownfield build** on the shipped v1.0–v7.0 foundation. Add the **blind / out-of-band**
injection variants v7 deferred BY NAME, behind a new **out-of-band application security testing (OAST)**
capability: **time-based blind SQLi + cmdi** (collaborator-independent), and **OOB-callback** blind SQLi,
blind cmdi, **SSRF**, **OOB XXE**, and **RFI** (confirmed via an attacker-controlled collaborator the target
reaches out to). Runs over the already-shipped attack surface (HTTP params/forms + v6-recovered
OpenAPI/REST + GraphQL + WebSocket operations), reusing the shipped v2 pluggable **detect engine**, the v7
`inject` oracle spine, and the one gated send **`Harness`**. First out-of-band capability in the product.
North-star §v8; governed by the **8 adoption guardrails** (`docs/ideal_modern_dast_architecture_REVIEW.md`).

Grounded in `.planning/research/v8/` (SUMMARY + STACK + FAMILIES + ARCHITECTURE + PITFALLS, all
source-cited, code-verified, seams read at HEAD).

## Collaborator model (co-driver, LOCKED at kickoff)

- **Default — external-compatible client:** outbound polling against an interactsh-compatible /
  Burp-Collaborator-style collaborator; the static binary needs only a URL + token, **no inbound server**.
- **Opt-in built-in listener (feature-gated):** self-hosted DNS/HTTP callback capture for self-contained OOB,
  **off the default binary**.
- **Full family scope:** time-based blind SQLi/cmdi, OOB blind SQLi/cmdi, SSRF, OOB XXE, RFI.

## Locked constraints (verified EVERY phase)

1. **Single-static-musl default holds — byte-unchanged default binary.** All v8 code sits behind new
   OFF-by-default cargo features: **`oast`** (a `dep:`-free umbrella = `["inject"]`: the `Collaborator`
   trait + registry + pending/drain + all family oracles + the in-memory test double), **`oast-interactsh`**
   (the ONLY place crypto crates enter — `rsa`, `aes`, + a stream-mode crate; OFF by default), and
   **`oast-listener`** (the hand-rolled DNS/HTTP capture server — **zero new crate**). `default = ["jstier2"]`
   is untouched; the default `x86_64-unknown-linux-musl` graph gains **no crate, no C/OpenSSL/native-tls/
   `aws-lc`/`*-sys`**. `cargo tree -e no-dev` default graph byte-unchanged. The banned-dep-class gate + firing
   negative control stay green and are **extended** to assert the class detector against the `oast`,
   `oast-interactsh`, and `oast-listener` graphs. `[RT:B1]` The **local** load-bearing byte-unchanged proof
   is the cfg-coverage gate (default rlib contains no `oast`-only symbols) + an unchanged-default behavior
   test; binary-hash/`ldd`/reproducible legs are **CI-only** (carried v4/v6/v7 caveat). Every v8 edit to an
   always-compiled file is wholly `#[cfg]`-gated with zero un-gated lines.
2. **Send-monopoly: ONE gated chokepoint — extended, never bypassed.** Every **probe-carrying** request funnels
   through the harness `scope → method → destructive → budget → rate` gate chain in `src/detect/harness.rs`.
   Oracles reuse the existing send doors (`inject` / `inject_json[_read]` / `ws_send`) and introduce **zero**
   new `reqwest`/`.send(`/`.execute(` tokens in `src/detect/**` or `src/evo/**`. The collaborator's OWN
   register/poll/deregister outbound lives in the NEW top-level `src/oast/` module (not `detect::`/`evo::`),
   is **origin-locked to the configured `--oast-server`** (redirects off, never a target URL), and is covered
   by a **documented, fireable send-monopoly allowlist carve-out** — the one deliberate, audited extension to
   the monopoly's scope, proven by a firing negative control (a probe send that bypasses the harness still
   fires; an out-of-scope collaborator poll does not false-flag).
3. **Black-box only.** No target instrumentation. Every oracle uses only externally observable signals: for
   time-based, a calibrated **response-time dose-response differential**; for OOB, an **exact-key-correlated
   collaborator interaction** attributed to the target, never the scanner.
4. **One increment; honesty first.** No probe is destructive — synthesis stays read-safe (GET/idempotent /
   non-mutating OOB primitives). Destructive OOB variants (`INTO OUTFILE`, `COPY … PROGRAM`, `xp_cmdshell`,
   webshell RFI, XXE file-exfil/error-based, cloud-metadata/gopher/DNS-rebinding SSRF) stay blocked by the
   method+destructive gate / out of scope, deferred behind `allow_destructive` + cleanup. Every applicable
   family reports an honest **`CapabilityStatus`** (`src/capability.rs`); **`NotObserved` is never
   `NotPresent`**; when no collaborator is configured, OOB families report `Unavailable` / `PolicyBlocked`,
   **never a false-clean**; a time-based oracle on an erratic/slow target reports `Degraded`. Each family
   ships a **firing negative control** (a known-safe target where the oracle MUST NOT fire).
5. **Determinism.** Seeded `ChaCha` token minting + `AtomicUsize` counters; **net-free** tests via an
   injectable `Collaborator` (in-memory `MockCollaborator` scripted inbox) and an injectable `Clock`/RTT seam
   (synthetic timings, no real sleeps); the drain/poll phase is **bounded** (timeout) so a scan terminates
   when no callback ever arrives.
6. **The scanner is never an SSRF/exfil vector.** Tokens are globally unique + unguessable; the client only
   ever talks to `--oast-server`; the built-in listener is **capture-only** (never fetches/forwards/proxies,
   records only tokens we minted); the scanner never resolves a payload's collaborator domain itself
   (no self-confirmation).

Every requirement is **testable** and behavior-centric.

REQ-ID format: `CATEGORY-NN`. **New** categories: OAST (collaborator foundation), SSRF, XXE, RFI.
**Extended** family categories: SQLI, CMDI (blind arms). **Extended** from v1–v7: OUT, SEC, BUILD (numbering
continues).

> **v1.0 (27) + v2.0 (23) + v3.0 (16) + v4.0 (22) + v5.0 (19) + v6.0 (20) + v7.0 (17) reqs — all VALIDATED
> and SHIPPED.** See `.planning/MILESTONES.md` / `MILESTONE-AUDIT.md`. Not re-listed here.

## v8.0 Requirements

### OAST — collaborator foundation + deferred-confirmation spine

- [ ] **OAST-01**: A new top-level `src/oast/` module (gated `#[cfg(feature="oast")]`, precedent `src/persist.rs`
  / `src/protocol/**`) defines an object-safe `Collaborator` trait (mirroring the `Detector` convention):
  `register` / `mint` (SYNC + deterministic, no network) / `poll` / `deregister` / `status`. The feature graph
  is `oast = ["inject"]` (dep-free umbrella), `oast-interactsh = ["oast", "dep:rsa", "dep:aes", <stream-mode>]`,
  `oast-listener = ["oast"]`; `default = ["jstier2"]` unchanged so the default musl binary is **byte-unchanged**
  (BUILD-15 proves it locally). An in-memory `MockCollaborator` test double (seeded-ChaCha mint, scripted
  inbox) ships under `oast` for net-free tests. `[RT:M2]` The v7 budget model is **extended `oast`-gated**:
  `INJECT_FAMILIES`/`for_family` (`src/detect/inject/budget.rs`) is keyed to exactly the 7 v7 family names, so
  the v8 families' reserved per-family `EnumBudget` partitions are added **only under `oast`** (the
  `inject`-only build's `INJECT_FAMILIES` stays byte-unchanged); a net-free test asserts deterministic, bounded
  probe counts with no cross-family starvation (incl. the shipped XSS/IDOR + v7 oracles). `[RT:m5]` The v8
  detector `name()`s (`sqli-blind-time`/`cmdi-blind-time`/`sqli-blind-oob`/`cmdi-blind-oob`/`ssrf`/`xxe-oob`/
  `rfi`) register under `oast` and are `--scan`-selectable.
- [ ] **OAST-02**: An external interactsh-compatible client (`src/oast/interactsh.rs`, gated `oast-interactsh`)
  implements `Collaborator` end to end: self-registration (`POST /register`), correlation-id / per-probe
  subdomain minting (preamble + seeded-ChaCha nonce), polling (`GET /poll`), and deregistration, decrypting
  interaction records per the **verified** interactsh wire protocol: RSA-OAEP(SHA-256)-wrapped **AES-256-CTR**
  (`[RT:m1]` STACK read `decryptMessage` in source ⇒ primary crate `ctr`; DESIGN-FORK = *confirm* CTR at plan
  time against a live server + a pinned ciphertext vector, not an open CTR-vs-CFB unknown). `[RT:M1]` The
  register/poll/deregister outbound uses a **dedicated, origin-locked `reqwest` client constructed in
  `src/oast/interactsh.rs`** (the same rustls+ring stack — one TLS stack, no second provider —
  `redirect::Policy::none()`, bound to `--oast-server`); it is **NOT** a gate-exempt method added to `Harness`
  and **NOT** a parallel TLS stack. Crypto crates enter ONLY here, off the default graph. The crypto path is
  unit-tested against a pinned keypair + known-ciphertext vector.
- [ ] **OAST-03**: An opt-in built-in listener (`oast-listener`) provides a self-hosted `LocalCollaborator`
  (same trait) capturing OOB callbacks with **no new default-graph crate** `[RT:M4]`: the default plan is a
  hand-rolled DNS **responder** (tokio UDP — it MUST parse the QNAME **and emit a valid DNS answer**, not just
  parse) + a minimal HTTP/1.1 capture (tokio TCP), modeled on the existing in-tree test fixture server.
  **Ratified fallback:** if a correct authoritative responder cannot be soundly hand-rolled in-phase,
  `hickory-proto` (and/or `hickory-server`) is pulled **under `oast-listener` only** (still off-default, still
  banned-class-clean) — a plan-time call, not a re-scope. **Capture-only** — never fetches/forwards/proxies,
  records only tokens the scanner minted — so it cannot be an open resolver/relay; reads are bounded. Off the
  default binary; privileged-port binding is documented as the operator's responsibility.
- [ ] **OAST-04**: Deferred (plant→harvest→correlate) confirmation infrastructure: a `PendingRegistry`
  (`DashMap`, already a dep) of `PendingProbe`s keyed by a token bound to `(probe, locus, target, run)`. An
  OOB `run()` mints a token, sends the payload THROUGH the harness, records a pending probe, and returns
  `Ok(vec![])` (no synchronous finding). A NEW `drain_and_correlate()` (`src/oast/drain.rs`) runs AFTER
  `run_scan` in `main.rs`'s Scan arm — **`run_scan` stays byte-identical** (P38 post-scan-attach precedent):
  bounded poll → **exact-key** correlate → append `Finding`s → reconcile `family_coverage`. `[RT:M7]` The
  OOB-detector lifecycle is fixed: **register-always** (family always in the coverage table), `run()` plants +
  records + returns `Ok(vec![])` with a **provisional** status, `drain_and_correlate()` reconciles by exact
  key (hit ⇒ `Finding`+`Supported`; no hit ⇒ `NotObserved`; no collaborator ⇒ `Unavailable`). `[RT:H1]` Stale
  interactions from prior runs never misattribute (run-scoped token + TTL/dedup). The drain is deterministic
  and net-free under test via `MockCollaborator` + `PollConfig{rounds, interval}`; its poll window is
  **operator-configurable** `[RT:m4]` and bounded so a scan terminates when no callback arrives.
- [ ] **OAST-05**: OOB/blind families thread their honest per-family `CapabilityStatus` onto the `ScanReport`
  via the v7 `FamilyCoverage` hook (reused verbatim, no new enum) under **one canonical mapping** `[RT:M5]`:
  **no collaborator configured / OAST feature absent ⇒ `Unavailable`** for every OOB family (NOT
  `PolicyBlocked` — `capability.rs` reserves that for a *policy-disabled* probe; never `NotObserved`, never
  omitted, never clean);
  an unsupported engine/dialect (e.g. SQLite time-based; Postgres/SQLite OOB) ⇒ `Unavailable`; a fired-but-
  no-hit OOB family ⇒ `NotObserved` (≠ `NotPresent`). Test-enforced string discipline.

### SQLI — time-based + OOB blind arms (extends v7 SQLI)

- [ ] **SQLI-02**: A `Detector` confirms **time-based blind SQLi** by a calibrated response-time dose-response
  differential (no collaborator): a baseline jitter gate, an injected read-only delay `N ≫ jitter` via the
  per-DBMS primitive (`SLEEP()` / `pg_sleep` / `WAITFOR DELAY`; SQLite has none ⇒ `Unavailable`), a
  **monotonic dose-response across ≥2 delay values** (the FP-killer), and a true-delays / false-doesn't
  conditional pair, all over an injectable `Clock`/RTT seam. `[RT:M6]` The statistical contract is **pinned**
  (not left to plan discretion): baseline ≥5 samples ⇒ jitter `j` (robust upper quantile, e.g. p95); a ≥2-dose
  ladder `{N1 ≥ max(2s, k·j), N2 ≈ 2·N1}`; firing requires **median-of-k (k≥5)** tracking the delay within
  tolerance AND monotonic dose-response AND the boolean-false/negative control at baseline. **Firm-capable** —
  `Degraded` only when jitter blocks dose separation, never `Degraded`-only-by-default. Firing negative
  control: a uniform-latency endpoint MUST NOT fire. Emits `kind:"sqli-blind-time"` (CWE-89).
- [ ] **SQLI-03**: A `Detector` confirms **OOB blind SQLi** by injecting a read-safe per-DBMS out-of-band
  interaction primitive carrying a minted token and correlating the resulting collaborator hit (OAST-04).
  Read-safe subset only (destructive `INTO OUTFILE` / `COPY PROGRAM` deferred behind `allow_destructive`);
  engines without a read-safe OOB primitive ⇒ `Unavailable`. Firing negative control: no interaction ⇒ no
  finding (and honest `NotObserved`, never clean). Emits `kind:"sqli-blind-oob"` (CWE-89).

### CMDI — time-based + OOB blind arms (extends v7 CMDI)

- [ ] **CMDI-02**: A `Detector` confirms **time-based blind command injection** by the same calibrated
  dose-response timing oracle as SQLI-02, injecting a read-only delay primitive (`sleep N` / `ping -c`) via
  shell-metacharacter contexts; `Degraded` honesty; firing negative control (uniform latency MUST NOT fire).
  Emits `kind:"cmdi-blind-time"` (CWE-78).
- [ ] **CMDI-03**: A `Detector` confirms **OOB blind command injection** by injecting a read-safe callback
  primitive (`nslookup token.oast` / `curl token.oast` via `$()`/backtick/`;`) and correlating the
  collaborator hit (OAST-04). Data-exfil substitution variants deferred. Firing negative control: no
  interaction ⇒ no finding. Emits `kind:"cmdi-blind-oob"` (CWE-78).

### SSRF — server-side request forgery (OOB)

- [ ] **SSRF-01**: A `Detector` confirms SSRF by injecting a minted collaborator URL into
  request-forgery-prone parameters (url / dest / callback / webhook / image / xml-or-pdf-render inputs across
  the shipped + v6 protocol loci) and correlating the collaborator interaction (OAST-04). `[RT:m3]` The
  **confidence is set at CORRELATION time in the drain, not at plant/record time**: an **HTTP** interaction ⇒
  `Firm`; a **DNS-only** interaction ⇒ `Tentative` (honestly labelled, not upgraded; the `PendingProbe`
  carries no hardcoded `Firm`). Cloud-
  metadata (169.254.169.254) / gopher / DNS-rebinding are **out of scope** (deferred). The scanner never
  follows a server redirect into an internal range and never resolves the payload domain itself. Firing
  negative control: a param that echoes but never fetches MUST NOT fire. Emits `kind:"ssrf"` (CWE-918).

### XXE — out-of-band XML external entity

- [ ] **XXE-01**: A `Detector` confirms OOB XXE by injecting a read-safe external-entity / parameter-entity
  payload (`<!ENTITY x SYSTEM 'http://token.oast'>`) into XML-accepting loci (Content-Type xml / SOAP / SVG),
  reusing `inject::synth` candidates with a fallback `#[cfg(oast)] Locus::XmlBody` **only if** a `candidates()`
  widening cannot carry the payload, and correlating the collaborator hit (OAST-04). File-exfil / error-based
  OOB variants deferred. In-band XXE (reflected `file://` via the v7 TRAV signature oracle) is explicitly a
  later-milestone candidate, not v8. Firing negative control: an XML endpoint that ignores DOCTYPE MUST NOT
  fire. Emits `kind:"xxe-oob"` (CWE-611).

### RFI — remote file inclusion (OOB)

- [ ] **RFI-01**: A `Detector` confirms remote file inclusion by injecting a minted remote include
  (`http://token.oast/…`) into include/template/path parameters and correlating the collaborator fetch
  (OAST-04) — distinct from v7 LFI (TRAV, in-band signature). Webshell/RCE-escalation payloads are out of
  scope (read-safe include only). Firing negative control: a param that reflects but never includes MUST NOT
  fire. Emits `kind:"rfi"` (CWE-98).

### OUT — Honest v8 output (extends v1–v7 OUT)

- [ ] **OUT-11**: v8 findings + per-family honest coverage serialize across JSON / NDJSON / SARIF 2.1.0 with
  **no `sarif.rs` change relied on beyond the shipped auto-derivation**: each family emits its `kind` +
  severity + CWE and `sarif.rs::rule_for` auto-derives the rule; the new kinds are `sqli-blind-time` (89),
  `cmdi-blind-time` (78), `sqli-blind-oob` (89), `cmdi-blind-oob` (78), `ssrf` (918), `xxe-oob` (611),
  `rfi` (98). The per-family `CapabilityStatus` table renders in every format — a never-fired-but-applicable
  family present with its honest status; `Unavailable` (no collaborator / feature absent / unsupported
  engine) and `NotObserved` rows never silently omitted (test-enforced).

### SEC — OOB egress stays safe & scoped (extends v1–v7 SEC)

- [ ] **SEC-09**: All v8 egress obeys the shipped safety + scoping model AND the new OOB safety contract:
  probes are read-safe (destructive OOB blocked by the method+destructive gate, deferred behind
  `allow_destructive`); the collaborator client is origin-locked to `--oast-server` (redirects off) and the
  built-in listener is capture-only, so the scanner cannot become an SSRF/exfil vector; the send-monopoly
  chain is unbypassed for probe sends. `[RT:B1]` Because the shipped `send-monopoly.yaml`/`review03`
  source-scan has `sources=[detect,evo]` and does NOT see `src/oast/`, the carve-out is a **dedicated
  `src/oast/` source-scan gate** asserting that module holds **exactly one** origin-locked HTTP-client
  construction (confined to `interactsh.rs`, `redirect::none()`, bound to `--oast-server`); the listener makes
  zero outbound. Verified by (a) the shipped probe source-scan (`detect`/`evo`) staying green, (b) the new
  `src/oast/` gate + its firing negative control (a rogue/second `reqwest` or a target-URL client in
  `src/oast/` MUST fire), and (c) a firing negative control that fires on a destructive or direct-send oracle
  probe.

### BUILD — Packaging, determinism & release (extends v1–v7 BUILD)

- [ ] **BUILD-15**: The default musl static binary is **byte-unchanged** by v8 — `oast` / `oast-interactsh` /
  `oast-listener` are OFF by default; `cargo tree -e no-dev` default graph unchanged and adds **no crate**;
  the banned-dep-class gate + firing negative control stay green **and** are extended to assert
  `openssl` / `aws-lc*` / `native-tls` / `*-sys` absent in the `oast`, `oast-interactsh`, and `oast-listener`
  graphs. `[RT:B1]` The **local** byte-unchanged proof is the cfg-coverage gate (default rlib has no
  `oast`-only symbols) + an unchanged-default behavior test; binary-hash / `ldd` / reproducible-release are
  CI-only (carried caveat). The `rsa` crate's RUSTSEC-2023-0071 (Marvin) advisory is handled per the
  ratified DESIGN-FORK decision (default: `cargo-audit` allowlist with written rationale — crypto never in the
  default graph; the `oast-listener` + plaintext-collaborator paths need no `rsa`).
- [ ] **BUILD-16**: A deterministic, network-free test suite covers every oracle path (seeded `rand_chacha`
  token mint, `MockCollaborator` scripted inbox, injectable `Clock`/RTT, bounded drain) against in-process
  fixture servers, with a **firing negative control per family**; the `oast`, `oast-interactsh`, and
  `oast-listener` feature sets build + test green (feature unification differs); the release (default binary +
  the OAST artifacts) is reproducible (CI). Docs are refreshed for the OAST features + `--oast-server`/token
  config, the new `--scan` family names, the new finding kinds/CWEs, and an explicit **scope / consent / RoE**
  note (OOB by definition makes the target contact an external host).

## Future Requirements (deferred to later milestones)

- **Auth / session vuln families** (JWT alg/none + OAuth-flow abuse, session fixation, CSRF, CORS,
  mass-assignment) — v9.0.
- **Business-logic / workflow families** (typed invariants, workflow bypass, source-to-sink chains) — v10.0.
- **Mutating / destructive OOB injection** (`INTO OUTFILE`, `COPY … PROGRAM`, `xp_cmdshell`, webshell RFI,
  XXE file-exfil) — needs `allow_destructive` + a §7 capsule with cleanup obligations.
- **Advanced SSRF** (cloud-metadata, gopher, DNS-rebinding, protocol-smuggling) — deferred; v8 ships the
  canonical collaborator-callback SSRF only.
- **Evolutionary API/schema operation discovery** (GA ↔ protocol-recovery cooperative loop) — the co-driver
  audit finding; still a planned future milestone.
- **In-band XXE** (reflected `file://` via the TRAV signature oracle) — cheap later candidate, not v8.

## Out of Scope (v8.0, with reasoning)

- **Mutating/destructive payloads** — blocked by the send-monopoly method/destructive gate; read-safe only.
- **Cloud-metadata / gopher / DNS-rebinding SSRF** — each needs its own nuance + higher blast radius; v8 ships
  the canonical collaborator-callback SSRF to keep the FP + safety contract honest.
- **Collaborator protocols beyond interactsh / Burp-Collaborator-style** — one integration point covers
  self-hosted + hosted; others ship only when a target demands it.
- **Second TLS stack / OpenSSL / aws-lc / `*-sys` crypto** — the OAST crypto is RustCrypto pure-Rust; TLS
  stays rustls+ring (banned-dep-class invariant).
- **New protocol families** (gRPC/AsyncAPI/WSDL) — v8 reuses the v6 protocol surface.
- **Grey-box target instrumentation** (DB-binlog / coverage fitness) — still black-box only.
- **Windows/macOS / non-Linux release engineering** — Linux musl static default remains the target.

## Traceability

| REQ-ID | Phase |
|---|---|
| OAST-01, OAST-04, OAST-05, BUILD-15 | 46 |
| SQLI-02, CMDI-02 | 47 |
| OAST-02, OAST-03 | 48 |
| SQLI-03, CMDI-03 | 49 |
| SSRF-01 | 50 |
| XXE-01, RFI-01 | 51 |
| OUT-11, SEC-09, BUILD-16 | 52 |

_v8.0 requirement count: 16 (OAST 5, SQLI 2, CMDI 2, SSRF 1, XXE 1, RFI 1, OUT 1, SEC 1, BUILD 2)._
