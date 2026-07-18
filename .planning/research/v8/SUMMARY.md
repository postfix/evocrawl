# v8.0 Research SUMMARY — OAST & blind/out-of-band injection

Synthesized in-band (architect) from `STACK.md`, `FAMILIES.md`, `ARCHITECTURE.md`, `PITFALLS.md`
(all source-cited, code-verified at HEAD, external claims URL-cited). Grounds `REQUIREMENTS.md` +
`ROADMAP.md`.

## Headline verdict

v8.0 is **feasible under every locked guardrail**, with **one genuine red-team dependency decision**
(the `rsa` crate's Marvin advisory). The design is a clean extension of the v7 `inject` spine:

- **Default single-static-musl binary stays BYTE-UNCHANGED.** All v8 code lands under new OFF-by-default
  features. `default = ["jstier2"]` is untouched.
- **New crates are UNAVOIDABLE only on the real interactsh-client path** (`rsa`, `aes`, + a stream-mode
  crate), and they are **quarantined behind `oast-interactsh` (off by default)**. The dep-free `oast`
  umbrella (trait + registry + drain + families + test double) and the `oast-listener` (hand-rolled
  DNS/HTTP, **zero new crate**) add nothing to the default graph.
- **Banned dependency class stays clean:** the crypto is RustCrypto pure-Rust (no OpenSSL/aws-lc/native-tls/
  `*-sys`); TLS stays rustls+ring. Verified absent in the lock today.
- **One gated send chokepoint holds:** all probe-carrying requests still go through `harness.rs`; the
  collaborator register/poll is the client's OWN origin-locked outbound (a new top-level module, not
  `detect::`), so it needs a **documented, fireable send-monopoly allowlist carve-out** — the one deliberate
  extension to the monopoly's scope.
- **Black-box + read-safe + honest-coverage + firing-negative-control** contracts all carry over verbatim.

## 1. Stack (from STACK.md — verified against interactsh source, not blogs)

**interactsh client protocol** (verified against `projectdiscovery/interactsh` `pkg/client/client.go`):
- Endpoints: `POST /register {public-key, secret-key, correlation-id}`, `GET /poll?id=&secret=`,
  `POST /deregister`; optional `Authorization` token header.
- Crypto: **RSA-2048 + RSA-OAEP(SHA-256)** for the AES key, **AES-256-CTR** for the message body
  (STACK read `decryptMessage` — corrects the common blog claim of 4096/GCM/CFB). **⚠ Open item:** the
  ARCHITECTURE worker independently guessed `cfb-mode`; **resolve the exact stream mode at phase time against
  a live/self-hosted server + a pinned ciphertext test vector** before locking the crate.
- Correlation id = 20-char xid-style prefix + 13-char zbase32 nonce (33-char subdomain), **derivable from
  the seeded ChaCha RNG** ⇒ NO `xid`/`uuid`/`zbase32` crates needed.

**New crates (all OFF-by-default):**
| Path | Crates | Notes |
|---|---|---|
| `oast` (umbrella) | none | dep-free: trait+registry+drain+families+test-double |
| `oast-interactsh` | `rsa` (feat `pem`), `aes`, stream-mode (`ctr` **or** `cfb-mode` — resolve) | `sha2`/`base64`/`rand`/`zeroize`/`subtle`/`const-oid` ALREADY in lock |
| `oast-listener` | none (hand-rolled DNS QNAME + tiny HTTP/1.1 parser, like the test fixture server) | hickory-server/proto were an option but the hand-roll avoids ALL new crates |

**Reqwest reuse:** register/poll/deregister go through the existing reqwest 0.13 + rustls+ring stack — no
parallel HTTP client (v6 §9.2 discipline).

**Verify gates:** `cargo tree -e no-dev` (default) byte-identical before/after; `cargo tree --features
oast-interactsh|oast-listener | grep -E 'openssl|aws-lc|native-tls'` empty.

## 2. Families (from FAMILIES.md) — two confirmation models

**Two oracle shapes, both coexisting in the one detect loop:**
- **Synchronous timing oracle** (NO collaborator): time-based blind SQLi + cmdi. Decided in `run()` like the
  v7 sqli oracle. Time-axis analogue of `differential::three_way_differential`: baseline jitter gate → inject
  delay N ≫ jitter → **monotonic dose-response across ≥2 N values** (the FP-killer, mirrors SSTI arithmetic
  materialization) → true-delays / false-doesn't conditional pair; **median-of-k**.
- **Deferred plant→harvest→correlate oracle** (needs collaborator): OOB SQLi, OOB cmdi, SSRF, OOB XXE, RFI.
  Mint a unique token, embed it in a read-safe payload sent THROUGH the harness, record a pending probe,
  then poll+correlate AFTER the scan pass.

| Family | Model | Read-safe payload | Confirmation | New finding kind (CWE) |
|---|---|---|---|---|
| Time-based SQLi | sync | `SLEEP()`/`pg_sleep`/`WAITFOR DELAY` (SQLite: none ⇒ `Unavailable`) | dose-response timing differential | `sqli-blind-time` (89) |
| Time-based cmdi | sync | `sleep N`/`ping -c` | dose-response timing differential | `cmdi-blind-time` (78) |
| OOB SQLi | async | per-DBMS OOB interaction (read-safe subset; MSSQL/Oracle strongest) | collaborator hit correlated by token | `sqli-blind-oob` (89) |
| OOB cmdi | async | `nslookup`/`curl token.oast` + `$()`/backtick | collaborator hit | `cmdi-blind-oob` (78) |
| SSRF | async | collaborator URL in url/dest/webhook/xml params | collaborator hit (HTTP=Firm, DNS-only=Tentative) | `ssrf` (918) |
| OOB XXE | async | external general/parameter-entity `SYSTEM 'http://token.oast'` | collaborator hit | `xxe-oob` (611) |
| RFI | async | remote include `http://token.oast/…` | collaborator fetch | `rfi` (98) |

**Destructive/out-of-scope deferrals (behind `allow_destructive` or later milestones):** MySQL `INTO
OUTFILE`/`LOAD_FILE`, Postgres `COPY … PROGRAM`, MSSQL `xp_cmdshell`, webshell RFI, XXE file-exfil/
error-based, cmdi data-exfil substitution, cloud-metadata (169.254.169.254) / gopher / DNS-rebinding SSRF.

**Honest coverage mapping:** no collaborator configured ⇒ OOB families `Unavailable`/`PolicyBlocked`
(NEVER a false-clean); SQLite time-based, Postgres/SQLite OOB ⇒ `Unavailable`; `NotObserved` ≠ `NotPresent`.

## 3. Architecture (from ARCHITECTURE.md — grounded in the real code)

- **Collaborator seam:** new top-level `src/oast/` module (`#[cfg(feature="oast")]`, precedent `src/persist.rs`
  / `src/protocol/**`). Object-safe `Collaborator` trait (boxed-future, mirrors the `Detector` convention):
  `register` / `mint` (SYNC + deterministic, no net) / `poll` / `deregister` / `status`. Two impls:
  `interactsh.rs` (real, gated `oast-interactsh`, crypto quarantined) + `test_double.rs` `MockCollaborator`
  (in-memory scripted inbox, seeded-ChaCha mint) handed to detectors + drain as `Arc<dyn Collaborator>`.
- **Deferred confirmation (the core shift):** v7 `run_scan` is a synchronous single pass (`detect/mod.rs`)
  with no drain. Add a `PendingRegistry` (a `DashMap` — `dashmap` already a dep) + `PendingProbe`. An OOB
  `run()` mints a token, sends through the harness, records a pending probe, returns `Ok(vec![])` (no sync
  finding). A NEW `drain_and_correlate()` (`src/oast/drain.rs`) runs AFTER `run_scan` in `main.rs`'s Scan arm
  — **`run_scan` stays byte-identical**, exactly like P38 attaching `adapter_capabilities` post-scan: poll →
  exact-key correlate → append `Finding`s → reconcile `family_coverage`. Time-based stays synchronous in
  `run()`. Both paths coexist.
- **Token → payload → locus:** the token is just payload bytes; `build_request` already substitutes at every
  `Locus` (Query/Path/Form/`#[cfg(proto)]JsonBody`/`#[cfg(inject)]Header`). Reuses `inject::synth`. XXE/RFI
  may need additive `candidates()` widenings (path-traversal precedent), with a fallback `#[cfg(oast)]
  Locus::XmlBody` for XXE **only if needed**. No new send method.
- **Harness boundary (the one deliberate monopoly extension):** probe requests go exclusively through the
  5-gate chokepoint (no new egress). The collaborator register/poll is the client's own outbound in
  `src/oast/interactsh.rs`, targeting the out-of-scope collaborator server — deliberately NOT through the
  harness scope gate (its whole job is to talk off-scope). Because it lives in a NEW top-level module (not
  `detect::`/`evo::`), the send-monopoly source-scan + `.smtc` spec (`sources=[detect,evo]`) don't
  false-flag it — but **v8 MUST add a documented, fireable `oast` allowlist carve-out** so the extension is
  explicit and audited, not silent. Origin-locked (only ever the configured `--oast-server`, redirects off,
  never a target URL) ⇒ cannot become an SSRF/exfil vector.
- **Feature graph:** `oast = ["inject"]` (dep-free umbrella); `oast-interactsh = ["oast", "dep:rsa",
  "dep:aes", "dep:ctr"|"dep:cfb-mode"]` (ONLY place crypto enters, off default); `oast-listener = ["oast"]`
  (hand-rolled ⇒ no new crate). `default = ["jstier2"]` unchanged ⇒ default binary byte-identical;
  banned-dep-class gate extends with an `oast` negative control.
- **Built-in listener:** `oast-listener`, opt-in, in-process tokio UDP:53 + TCP:80/443 feeding a
  `LocalCollaborator` (same trait). ~40-line hand-rolled DNS QNAME parser + tiny HTTP/1.1 line parser (like
  the existing test fixture server) ⇒ zero new crate. **Capture-only** — never fetches/forwards/proxies,
  records only tokens we minted ⇒ not an open relay. Bounded reads. (Privileged-port binding is the
  operator's responsibility — document it.)
- **Output/coverage:** **ZERO `sarif.rs` change** — `rule_for` auto-derives SARIF rules from `finding.kind`
  + `cwe`, and `to_sarif` already renders `family_coverage`. New detector names register `#[cfg(oast)]`
  alongside the v7 seven. Coverage reuses `FamilyCoverage` + `CapabilityStatus` verbatim.
- **Determinism:** seeded `ChaCha8Rng` mint + `AtomicUsize` counter (sqli.rs pattern); net-free tests via
  `MockCollaborator` scripted inbox + `drain` `PollConfig{rounds:1, interval:0}`; an **injectable Clock/RTT
  trait** makes the time-based oracle deterministic (synthetic timings, no real sleeps); per-family FIRING
  negative control (empty inbox / uniform timings ⇒ must not fire); interactsh crypto unit-tested against a
  pinned keypair + known ciphertext vector.

## 4. Top pitfalls / risks (from PITFALLS.md)

| # | Risk | Prevention | Owner phase |
|---|---|---|---|
| C1 | **Scanner becomes SSRF/exfil vector** (client/listener as open relay) | origin-lock client to `--oast-server`; unguessable tokens; listener capture-only; poll-secret auth | Collaborator phase |
| C2 | **Time-based FP** (jitter/load/WAF/CDN) | baseline calibration; median-of-k; **monotonic dose-response ≥2 delays**; `Degraded` honesty; firing negative control | Timing phase |
| C3 | **musl + banned-dep-class** silently broken by a crypto/DNS dep pulling OpenSSL/*-sys | RustCrypto pure-Rust only; hand-rolled listener; `cargo tree` grep gate on `oast*` graphs | Collaborator phase + BUILD |
| C4 | **Destructive OOB smuggled past the gate** (`INTO OUTFILE`, `xp_cmdshell`, webshell) | read-safe corpus only; destructive variants behind `allow_destructive` + method/destructive gate | each family phase |
| H1 | **Correlation collisions / cross-run bleed** | globally-unique tokens bound to (probe, locus, target, run); TTL/dedup; exact-key correlate | Collaborator phase |
| H2 | **Async-callback nondeterminism in tests** | injectable `Collaborator` + `Clock`; net-free `MockCollaborator`; **bounded drain timeout** so a scan terminates when no callback ever arrives | Collaborator + each family |
| H3 | **Honesty: "no hit" ≠ "not vulnerable"** (target may block egress) | `NotObserved`/`Degraded`/`Unavailable`, never clean; time-based on erratic target ⇒ `Degraded` | Honesty phase |
| M1 | **Rate/budget** (OOB probes + polling add load/time) | reserved per-family `EnumBudget` partition; respect existing rate/budget gates; bounded poll | Foundation + each family |
| M2 | **Legal/safety** (OOB by definition makes the target contact an external host) | document scope/consent/RoE (OWASP WSTG, CFAA) in the honesty/docs phase | Honesty/docs phase |

## 5. THE red-team dependency decision (surface to the roadmap red-team)

The `rsa` crate carries **RUSTSEC-2023-0071** (Marvin timing attack on RSA private-key decrypt), currently
unfixed. Here the risk is **LOW** (the decryptor is a trusted per-run keypair talking to the collaborator we
control; not an attacker-chosen-ciphertext oracle), and `ring` **cannot** substitute (no RSA-OAEP decrypt).
Mitigations / alternatives, in order of the escalation they imply:
1. Accept `rsa` behind `oast-interactsh` (off default) + a `cargo-audit` allowlist entry with written
   rationale. Default binary + all shipped users are unaffected (crypto never in the default graph).
2. Prefer the **crypto-free paths** for the common case: the `oast-listener` (self-hosted, no encryption) and
   a non-encrypting self-hosted interactsh-server mode need **no** `rsa` at all.
3. Defer `oast-interactsh` (the encrypted hosted-collaborator client) if the red-team rejects `rsa`, shipping
   v8 on the listener + external-plaintext-collaborator paths first.

This is the biggest genuine fork for the roadmap red-team; everything else is mechanical extension.

## 6. Open items to resolve at phase-discuss/plan time (NOT milestone blockers)

- **interactsh AES stream mode: CTR (source-read) vs CFB (guessed).** Resolve against a live/self-hosted
  server + a pinned ciphertext test vector before locking the crate. (Pick #1 in the design-fork list.)
- **`Locus::XmlBody`** for XXE — add only if `candidates()` widening can't carry the XML payload.
- **`rsa` acceptance** — the §5 decision; red-team owns it.
- **HarnessResult timing field** — keep time in-oracle (default struct byte-stable) vs a gated
  `elapsed: Duration`; lean in-oracle.

## 7. Phase-shaping implication (feeds ROADMAP)

Risk-first ordering, ~7 phases from **46**: (1) OAST collaborator foundation (trait + external client + opt-in
listener + PendingRegistry + drain seam + send-monopoly carve-out + feature graph + banned-dep gate) → (2)
time-based blind SQLi/cmdi (collaborator-independent, lands first) → (3) OOB blind SQLi/cmdi → (4) SSRF → (5)
OOB XXE + RFI → (6) honest output, coverage, determinism suite, scope/consent docs → (7) release, byte-unchanged
proof, security review + audit at close. (Exact cut + merges decided in the roadmap; red-team gates it.)
