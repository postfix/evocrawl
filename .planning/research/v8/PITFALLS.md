# v8.0 PITFALLS — OAST & blind / out-of-band injection

_Author: V8ResearchPitfalls (verify-don't-recall per `skill://anvil-research`). Every external claim is cited to a URL. Integration/seam claims are VERIFIED against shipped code, read 2026-07-18: `src/detect/harness.rs` (gate chain, `EnumBudget`, `DESTRUCTIVE_METHODS`, `is_destructive`, `redirect::Policy::none`, `MAX_INJECTION_BODY_BYTES`), `src/capability.rs` (`CapabilityStatus` 7-status lattice), `src/detect/inject/{budget,reserved,differential}.rs`, `Cargo.toml` (feature + banned-dep policy). Owner-phase names are PROPOSED v8 vocabulary — reconcile with the ROADMAP when it is cut. Proposed phase tokens used below: **P-Collab** (collaborator-client trait + external interactsh-compatible client + opt-in built-in listener), **P-Timing** (time-based blind engine), **P-OOBCallback** (OOB-callback blind SQLi + cmdi), **P-SSRF**, **P-XXE**, **P-RFI**, **P-Honesty** (shared coverage/honesty threading)._

> **Reading key.** Every pitfall is prevention-first and tied to a LOCKED v8 constraint (single-static-musl DEFAULT byte-unchanged, banned-dep-class, ONE gated send chokepoint `scope→method→destructive→budget→rate`, black-box + read-safe, deterministic net-free tests, §9.3 honesty via `CapabilityStatus`, *scanner-must-not-become-a-vector*). Two disciplines dominate v8 and recur below: (a) an OOB "no hit" is **evidence of nothing**, never "clean" — it must map to an honest `CapabilityStatus`, and (b) the collaborator + listener are new *network surfaces the scanner itself owns* and must be origin/scope-disciplined so the tool cannot be turned into an SSRF/exfil relay.

---

## CRITICAL

### C1 — The scanner becomes an SSRF / exfil vector or an open relay (LOCKED constraint: "must NOT become a vector itself")

**Symptom.** The opt-in built-in DNS/HTTP listener answers queries for any name (open resolver) or relays/echoes arbitrary payloads; the outbound collaborator poller follows attacker-influenced redirects or resolves internal names; a guessable token domain lets a third party read another scan's interactions; unauthenticated polling lets anyone drain the interaction log.

**Why it bites.** OOB detection works by *coercing the target to contact an external host you control* ([PortSwigger, OAST/Collaborator](https://portswigger.net/burp/documentation/collaborator); [PortSwigger blind SSRF](https://portswigger.net/web-security/ssrf/blind)). That host is now part of the attack surface. SSRF's whole danger is that a server can be steered to internal-only services, cloud metadata (`169.254.169.254`), and to bypass perimeter controls via the trust relationship — and **DNS rebinding** (short-TTL A record flips public→private between check and use, a TOCTOU) defeats naive URL/IP allowlists ([PortSwigger SSRF](https://portswigger.net/web-security/ssrf); [OWASP SSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html)). A DNS/HTTP listener that answers indiscriminately is itself an open resolver/relay — infrastructure abuse independent of any target. interactsh deliberately binds interactions to an **unguessable correlation subdomain** and gates retrieval behind a **secret key + optional `-auth` token**, precisely so interactions can't be read or spoofed by outsiders ([interactsh README/design](https://github.com/projectdiscovery/interactsh); [ProjectDiscovery interactsh](https://projectdiscovery.io/blog/interactsh-integration)).

**Prevention.**
- **Collaborator address is DATA the target reflects, never a URL the scanner fetches.** The scanner only *emits* the token URL into a probe and later *polls its own collaborator*. It MUST NOT dereference target-supplied callback URLs, and the poller URL is operator-configured, fixed, never derived from target output. This keeps the new egress off the probe path entirely — probes still ride the ONE chokepoint (`harness.rs` `inject_as_gated`), and polling is a separate, non-target, operator-pinned endpoint.
- **Token domain unguessable + bound.** Use a high-entropy correlation id (interactsh uses a 33-char id: a per-session preamble + a per-request nonce with microsecond+random components) so interactions cannot be predicted or cross-read, and so parallel probes never collide ([interactsh design](https://github.com/projectdiscovery/interactsh)). Generate the entropy from the seeded `rand_chacha` stream already in the default graph (`Cargo.toml` pins `rand`/`rand_chacha`) so tests stay reproducible but production ids stay unguessable (seed from OS entropy in production, fixed seed in tests).
- **Poll auth is mandatory for a shared collaborator.** Carry the interactsh secret/`-auth` token; never poll an unauthenticated shared server whose log any client could read.
- **The built-in listener is hard-scoped and least-privilege.** It is OFF the default binary (feature-gated, see C3), binds only to answer *its own* registered token names, is authoritative-only (NOT a recursive/open resolver), logs-and-drops everything else, and never relays request bodies onward. Document that operating it exposes inbound ports (interactsh needs UDP/53, TCP/80/443, etc. — [self-host requirements](https://github.com/projectdiscovery/interactsh)); default deployment is the *external* client (outbound poll only, zero inbound), exactly the co-driver's default.
- **Poller egress is allowlisted to the collaborator origin.** rustls+ring client, `redirect::Policy::none()` (already the harness default, VERIFIED `harness.rs`), no following of Location; resolve+pin the collaborator host, and never let the poller reach RFC-1918 / link-local / metadata ranges (mirrors OWASP SSRF-prevention: validate the *final resolved IP*).

**Owner: P-Collab** (client trait, external client, listener, token generation, poll auth, egress allowlist). _(Confidence: HIGH.)_

---

### C2 — Time-based false positives: jitter / load / WAF-tarpit / CDN masquerade as (or mask) the timing signal

**Symptom.** A single slow response (network latency spike, a GC pause, a busy DB, a WAF that deliberately tarpits suspicious input, or a cold cache) is scored as a `SLEEP(n)` hit; or a genuinely vulnerable but heavily-loaded/erratic target's real delay is drowned in variance and missed.

**Why it bites.** Time-based blind is the FP-prone technique *by construction*: response time varies with network latency, server load, and WAFs, so a naive "was it slow?" check is unreliable ([PortSwigger blind SQLi](https://portswigger.net/web-security/sql-injection/blind); Reddit/practitioner consensus surfaced in [sqlmap discussion]). sqlmap treats this as a statistics problem, not a threshold problem: it issues **dummy/baseline requests to build a statistical model of normal latency**, uses **adaptive delays** (default `--time-sec 5`, auto-tuned down toward 1–2s against fast servers), warns when a **larger statistical model** is needed, and flags "false positive or unexploitable injection point" when confirmation is inconsistent ([sqlmap Techniques wiki](https://github.com/sqlmapproject/sqlmap/wiki/Techniques); [sqlmap.org](https://sqlmap.org/)). It explicitly warns not to stress bandwidth during timing runs because that worsens jitter.

**Prevention (mirror sqlmap's statistical discipline, deterministically):**
- **Baseline calibration first.** Before any timed probe, measure the endpoint's normal latency over several benign requests (through the harness) and derive a distribution (median + a spread statistic), exactly as sqlmap's dummy-request model does.
- **Delay ≫ variance + repeated trials.** Choose an injected delay comfortably larger than the observed baseline spread; require the delay to reproduce across *multiple* trials and scale monotonically with the requested sleep (e.g. a 2× requested delay must produce ≈2× excess) — a one-shot slow response is never a finding. Compare on a robust statistic (median / high percentile), not a single mean.
- **Firing negative control (LOCKED test requirement).** A paired probe requesting *zero / near-zero* delay against the same locus MUST NOT fire; a genuine hit is the *difference* between the sleeping and non-sleeping arm, not an absolute duration.
- **WAF-tarpit / erratic target → honest downgrade, not a guess.** If the baseline is high-variance, or a WAF-shaped denial is seen, the family reports `Degraded` (see H3), never `Supported`-with-finding and never a false "clean". Time-based on a slow/erratic target is the canonical `Degraded` case.
- **Determinism + budget.** Delay values come from a fixed, seeded schedule; the whole timed pass is bounded by the family `EnumBudget` partition (see M1) so a tarpitting target can't stall the scan indefinitely. Keep concurrency low during timing runs (sqlmap's own bandwidth warning).

**Owner: P-Timing** (baseline+statistical engine shared by time-based SQLi and time-based cmdi). _(Confidence: HIGH — pattern is sqlmap-proven; the negative-control + `Degraded` seams already exist in-tree.)_

---

### C3 — musl static-link break / banned-dep-class leak from the collaborator crypto or listener stack

**Symptom.** The interactsh-compatible client needs RSA + AES to decrypt polled interactions; a DNS/HTTP listener or an async DNS crate silently pulls OpenSSL, `aws-lc`/`aws-lc-rs`, a second TLS stack, or a `*-sys` C-linking transitive dep — byte-changing the DEFAULT binary and/or tripping the banned-dep-class gate, breaking the single-static-musl invariant.

**Why it bites.** interactsh's wire model is **RSA-encrypted keys + AES-encrypted interactions, decrypted client-side** ([interactsh design](https://github.com/projectdiscovery/interactsh)), so a compatible client *must* do RSA/AES. The lazy path (a crate wrapping OpenSSL, or `ring`-beyond-what-rustls-uses, or an async-DNS lib pulling `*-sys`) is exactly the banned class the v6 C1 trap and the LOCKED constraint forbid: TLS is rustls+ring ONLY, no OpenSSL, no aws-lc/aws-lc-rs, no second TLS stack, no native `*-sys`.

**Prevention.**
- **Pure-Rust crypto from RustCrypto.** `aes-gcm` is a pure-Rust AEAD with a portable software backend (no C dependency; NCC-audited, constant-time), and `rsa` is a pure-Rust portable RSA — both explicitly no-OpenSSL, musl-static-clean ([RustCrypto AEADs](https://github.com/RustCrypto/AEADs); [RustCrypto RSA](https://github.com/RustCrypto/RSA)). **Caveat to log in STACK/REQUIREMENTS:** the `rsa` crate is subject to the Marvin timing side-channel [RUSTSEC-2023-0071](https://rustsec.org/advisories/RUSTSEC-2023-0071.html) — acceptable here (we hold the *private* key and decrypt our *own* collaborator's data; there is no adversary timing our RSA op), but it MUST be an acknowledged, documented risk-acceptance, not a silent import. Also note `rsa` MSRV 1.85 and slow debug-mode keygen (release mode fine) — both within the pinned toolchain.
- **Everything OFF the default graph, feature-gated.** All v8 crypto + collaborator + listener deps land behind a `dep:`-optional, off-by-default feature (the shipped `inject`/`proto`/`persist`/`sidecar` precedent, VERIFIED `Cargo.toml:93-136`). The DEFAULT feature set (`["jstier2"]`) gains ZERO new crates. **Strongly prefer zero new crates in the default graph, period.**
- **Assert byte-unchanged + no banned class.** The CI discipline the repo already runs: `cargo tree -e no-dev` for the DEFAULT graph must be unchanged (sha256 == baseline); grep the resolved graph for `openssl*`, `aws-lc*`, `*-sys` (except the allowlisted musl-clean C via `cc` already accepted, e.g. tree-sitter/mimalloc which are themselves feature-gated). No second `webpki-roots`/TLS provider.
- **DNS listener without a C resolver.** If the built-in listener parses DNS, use a pure-Rust DNS message crate (or hand-roll the tiny query-parse needed for token extraction) — never a `*-sys` resolver. It is authoritative-token-only, so it needs *parse+answer*, not a full recursive resolver.

**Owner: P-Collab** (dep selection + feature gating), with the byte-unchanged/banned-class assertion owned by whichever phase touches `Cargo.toml`. _(Confidence: HIGH — RustCrypto pure-Rust status confirmed; gating precedent shipped.)_

---

### C4 — A destructive OOB primitive smuggled past the method+destructive gate

**Symptom.** An OOB-callback SQLi payload uses `SELECT … INTO OUTFILE` (writes a file), `xp_cmdshell` (runs an OS command), or a stacked mutating statement to *trigger* the callback; because the callback proof is the goal, the destructive side effect rides along and the method/destructive gate is bypassed or the payload is classified "read".

**Why it bites.** Several canonical OOB SQLi primitives are inherently destructive/stateful/privileged: MySQL `INTO OUTFILE` writes attacker content to the server FS (needs `FILE` priv, can drop a webshell → RCE); MSSQL `xp_cmdshell` executes OS commands (needs `sysadmin`); Windows `LOAD_FILE('\\\\host\\share')` / UNC coerces an SMB+DNS callback; `EXEC xp_cmdshell 'nslookup …'` is the textbook OOB exfil ([external OOB-SQLi techniques survey, this turn's search summary]; MySQL [`secure_file_priv`](https://dev.mysql.com/doc/refman/8.0/en/server-system-variables.html#sysvar_secure_file_priv); MSSQL [`xp_cmdshell`](https://learn.microsoft.com/en-us/sql/relational-databases/system-stored-procedures/xp-cmdshell-transact-sql)). These violate the LOCKED read-safe/non-destructive constraint even when their *purpose* is only to fire a benign DNS callback.

**Prevention.**
- **Read-safe OOB primitives ONLY in v8 scope.** Prefer callback primitives with no write/exec/state side effect: DNS resolution via `LOAD_FILE`/UNC path *read* forms are still FS-touching and privileged — treat the whole `INTO OUTFILE`/`xp_cmdshell`/stacked-mutation family as **DEFERRED / out of v8 scope**, not merely gated. v8 fires OOB SQLi/cmdi only via non-mutating callback shapes (e.g. a subquery that concatenates into a resolvable hostname without writing/executing), matching the read-safe corpus discipline v7 used for in-band.
- **The gate is the backstop, not the license.** Every OOB probe still rides `harness.rs::inject_as_gated`: gate 2 denies POST/PUT/PATCH/DELETE without `allow_destructive`, and gate 3 `is_destructive(url, blocklist)` blocks even GETs like `?action=delete` (VERIFIED `harness.rs:377-392`, `DESTRUCTIVE_METHODS`). **Do NOT add a "read-classified" bypass for OOB the way `inject_json_read` skips gate 2 for GraphQL queries** — an OOB payload is not a proven read. If a destructive primitive is ever supported, it lives behind `allow_destructive` AND reports `PolicyBlocked` by default (the `CapabilityStatus::PolicyBlocked` variant exists exactly for "implementation exists but policy disables it", VERIFIED `capability.rs:35-37`).
- **No parallel client.** The temptation to send an OOB probe "just to trigger a DNS hit" outside the harness is the send-monopoly violation the SMTC spec + `test-bypass` negative control guard against. All probe egress = the one chokepoint.

**Owner: P-OOBCallback** (payload corpus = read-safe only; destructive family explicitly deferred). _(Confidence: HIGH.)_

---

## HIGH

### H1 — Correlation collisions & cross-run bleed (stale interactions misattributed)

**Symptom.** Two probes (or two scan runs, or two loci in one run) share a token, so an interaction is attributed to the wrong (probe, locus, target); a DNS/HTTP hit from a *prior* run — or from an unrelated scanner sharing a public collaborator — lands during this run's poll window and manufactures a false finding on a non-vulnerable locus.

**Why it bites.** OOB confirmation is *only* as trustworthy as the token→probe binding. interactsh solves this with a globally-unique correlation id per generated URL (session preamble + per-request nonce, "practically eliminating collision chances") from which the server extracts the id out of the incoming subdomain ([interactsh design](https://github.com/projectdiscovery/interactsh)). Without that binding, a delayed resolver, a cached DNS lookup, or a scanner-shared public server produces interactions that correlate to nothing you sent this run.

**Prevention.**
- **One token per (probe, locus, target, run).** Mint a fresh high-entropy id for every injected probe and keep an in-memory map `token → {probe, locus, target, run_id, minted_at}`. Attribution requires an exact token match; a hit whose token isn't in this run's map is dropped (it belongs to another run/scanner).
- **Run-scoped nonce + TTL/dedup.** Embed a per-run salt so tokens from run N can never match run N+1's map even on a reused collaborator; expire tokens after the bounded drain window (H2) and dedup repeated interactions for the same token (a resolver may retry). Stale-token interactions are discarded, never upgraded to a finding.
- **Prefer a fresh/self-hosted collaborator.** A dedicated (self-hosted or per-run) collaborator eliminates cross-tenant bleed entirely; document that a *shared public* collaborator carries residual bleed risk mitigated only by token uniqueness + run salt.

**Owner: P-Collab** (token mint/bind/expire) + each family that injects (passes its `{probe,locus}` at mint time). _(Confidence: HIGH.)_

### H2 — Async-callback non-determinism: real collaborators are networked + async, tests must not be

**Symptom.** A test depends on a real DNS/HTTP callback arriving over the network → flaky, non-reproducible, and forbidden by the net-free test rule; or the scan never terminates because it waits forever for a callback that (for a non-vulnerable target) will never come.

**Why it bites.** OOB is asynchronous and out-of-process by definition — the interaction arrives (or doesn't) sometime after the probe, over the network, retrieved by polling ([PortSwigger Collaborator](https://portswigger.net/burp/documentation/collaborator)). That is structurally incompatible with the LOCKED "deterministic, net-free, seeded" test contract, and a blind wait-for-callback has no natural termination for the common no-vuln case.

**Prevention.**
- **Injectable collaborator-client trait (LOCKED requirement).** Define a `CollaboratorClient` trait (register token, poll interactions) with two impls: the real external/interactsh client, and a **deterministic test double** that returns scripted interactions (or none) with no sockets. `cargo test` uses only the double — same seam the repo uses for isolation (mirrors the `Detector`/`Harness` injection points; net-free fixture-server discipline from v6/v7 tests).
- **Bounded, timeout-driven drain phase.** Polling has a hard, configurable deadline and a max-poll count; when the deadline elapses with no matching interaction, the scan *terminates* and the family reports `NotObserved`/`Degraded` (H3) — never an infinite wait. This makes "no callback ever arrives" a first-class, bounded outcome. The double lets tests exercise both the hit-before-deadline and deadline-with-no-hit paths deterministically.
- **Unavailable when unconfigured.** If no collaborator is configured, OOB families do not run and report `Unavailable`/`PolicyBlocked` (see H3) — not a silent skip and not a false "clean".

**Owner: P-Collab** (trait + double + bounded drain) consumed by every OOB family. _(Confidence: HIGH.)_

### H3 — Honesty contract: OOB "no hit" is NOT "not vulnerable"

**Symptom.** An OOB family that polled and saw nothing reports the locus as clean/no-finding — an unfounded negative. The target may simply block egress (DNS/HTTP filtered at the network edge), so a real blind SSRF/SQLi produces no callback yet is fully vulnerable.

**Why it bites.** PortSwigger explicitly notes that with blind OOB you sometimes see *only a DNS lookup and no HTTP request*, indicating network-level filtering is blocking the callback — absence of an interaction is not absence of the vulnerability ([PortSwigger blind SSRF](https://portswigger.net/web-security/ssrf/blind)). The §9.3 lattice was built for exactly this: it has **no `NotPresent` variant** by design; absence-of-evidence is `NotObserved`, a first-class status that appears in the table, never a silent omission or a "clean" claim (VERIFIED `capability.rs:19-24,40-42`).

**Prevention.**
- **Map every OOB outcome onto `CapabilityStatus` (LOCKED §9.3).** Reuse the shipped 7-status lattice (VERIFIED `capability.rs:28-45`), no new enum:
  - probe sent, collaborator configured, callback received → `Supported` (finding).
  - probe sent, no callback within the bounded window → `NotObserved` (**never** clean/`NotPresent`).
  - collaborator not configured / feature off → `Unavailable`.
  - destructive-family disabled by policy → `PolicyBlocked`.
  - target erratic / WAF-shaped denial / high-variance timing (C2) → `Degraded`.
  - budget exhausted / locus unreachable → `Unassessed`.
- **Time-based Degraded rule.** A slow/erratic target where the statistical model is untrustworthy is `Degraded`, not a finding and not `NotObserved`-clean.
- **Render it.** These statuses flow through the existing capability-table output (JSON/NDJSON/SARIF), the same path v6/v7 use, so "we couldn't confirm" is visible, not absent.

**Owner: P-Honesty** (status mapping + rendering) with each family emitting its own status. _(Confidence: HIGH — lattice + rendering shipped.)_

---

## MEDIUM

### M1 — Rate / budget: OOB probes + polling add load and unbounded time

**Symptom.** OOB families multiply the probe count (many loci × payload shapes), and the poll loop adds its own request stream + wall-clock time; unbudgeted, they starve the shipped detectors, hammer the target, or run unbounded against a tarpit.

**Why it bites.** Time-based probes deliberately spend seconds each (C2), and polling is repeated network I/O; both compound the existing per-family probe surface. The repo already solved family starvation with **reserved `EnumBudget` partitions**: each family draws from its own atomic so exhausting one can't decrement another or the shared detect budget (VERIFIED `budget.rs:1-8,30-60`, `harness.rs` `EnumBudget`/`try_spend`, gate 4).

**Prevention.**
- **Every OOB probe rides gates 4+5.** Probe egress goes through `inject_as_gated` → gate 4 budget decrement + gate 5 per-host GCRA rate limit (VERIFIED `harness.rs:394-405`); no probe bypasses them.
- **Add each v8 family to the reserved-partition model.** Extend `INJECT_FAMILIES` / `FamilyBudgets` (VERIFIED `budget.rs:14-52`) with a bounded per-family cap (`DEFAULT_PER_FAMILY_PROBES` = 64 precedent) so a v8 family can neither starve XSS/IDOR/BOLA nor the v7 in-band families. Budget-exhausted = `Unassessed` (H3), neutral, no send (matches `BudgetExhausted` neutral-deny).
- **Poll loop is separately bounded.** Max-poll-count + deadline (H2); polling is off the target's rate limiter (it hits the collaborator, not the target) but still capped so it can't spin forever.

**Owner: P-Timing / P-OOBCallback / P-SSRF / P-XXE / P-RFI** each register a partition; shared budget wiring in whichever phase extends `budget.rs`. _(Confidence: HIGH — mechanism shipped.)_

### M2 — Legal / safety: OOB *by definition* makes the target contact an external host

**Symptom.** An OOB scan causes the in-scope target to emit DNS/HTTP to an out-of-scope external collaborator host (and, with the built-in listener, the scanner accepts inbound from arbitrary networks). If the collaborator or the inbound exposure is outside the engagement's authorization, this can exceed scope even though the *target* was in scope.

**Why it bites.** OOB testing is *defined* by injecting a payload that makes a vulnerable app interact with a tester-controlled external server ([PortSwigger OAST](https://portswigger.net/burp/documentation/collaborator); OOB-testing definition, this turn's RoE search summary). Pen-test legality is determined by authorization, not intent: exceeding the authorized scope — even by pivoting traffic to unauthorized/third-party systems — can violate the CFAA (18 U.S.C. §1030), and third-party/hosted infrastructure often needs its *own* consent ([DOJ CFAA charging policy, 2022](https://www.justice.gov/opa/pr/department-justice-announces-new-policy-charging-cases-under-computer-fraud-and-abuse-act); [OWASP WSTG / engagement scoping](https://owasp.org/www-project-web-security-testing-guide/)). Rules of Engagement explicitly cover permitted techniques, blackout/DoS bans, and third-party consent.

**Prevention (docs + defaults, not code-blockable, so call it out loudly).**
- **Default posture = external outbound-only client, OFF by default.** The whole v8 subsystem is feature-gated off the default binary (C3); OOB is opt-in and the operator must supply a collaborator URL + token. The built-in inbound listener is a *further* opt-in.
- **Document the scope/consent implication in REQUIREMENTS + user docs.** State plainly: enabling OOB causes in-scope targets to contact your external collaborator; ensure the collaborator host, the egress, and (if used) the inbound listener are covered by the engagement's written authorization/RoE, and that time-based/DoS-adjacent probes respect any blackout constraints. Read-safe/non-destructive default (C4) + low concurrency (C2) keep it within the "no disruptive techniques" RoE norm.
- **No exfil-amplification.** Payloads carry only a correlation token, never scraped target data, so a callback proves reachability without exfiltrating real secrets to the collaborator (keeps data-handling clean per RoE).

**Owner: P-Honesty / docs phase** (REQUIREMENTS note + user-doc warning); default-off enforced by P-Collab. _(Confidence: HIGH.)_

---

## LOW / track, don't block

- **`MAX_INJECTION_BODY_BYTES` (10 MiB) interaction.** OOB findings depend on the *callback*, not the response body, so the body cap (VERIFIED `harness.rs:~1257`) barely matters — but SSRF/XXE that *also* reflect content in-band should honor the cap and report `Degraded` if a signature is truncated, never clean.
- **DNS-only vs full-HTTP callback nuance.** A DNS hit with no follow-on HTTP is still a positive (egress reached the resolver) but a *weaker* one than a full HTTP callback; record the interaction protocol in the finding evidence so a DNS-only hit is honestly distinguished ([PortSwigger blind SSRF](https://portswigger.net/web-security/ssrf/blind)).
- **RFI callback subtlety.** RFI proof is the target *fetching* the collaborator URL (HTTP callback); ensure the injected include URL is read-safe (points at benign content) and that a mere reflected include string is not scored — require the actual callback (mirrors v7's reflection-not-evaluation discipline).
- **Clock source for timing must be monotonic.** Time-based measurement uses `std::time::Instant` (monotonic), never wall-clock, so NTP steps can't corrupt a delay measurement; keep timing math out of decision-log bytes so logs stay byte-identical under fixed seeds (record the *verdict*, not the raw nanoseconds).
- **XXE parser choice.** OOB XXE requires the *target's* XML parser to resolve an external entity to the collaborator — the scanner only crafts the entity; do not add an XML parser to the default graph for this (payload synthesis is string templating, C3).

---

### Sources
- sqlmap time-based statistical model / adaptive delay / FP handling: [sqlmap Techniques wiki](https://github.com/sqlmapproject/sqlmap/wiki/Techniques), [sqlmap.org](https://sqlmap.org/)
- Blind / time-based / OOB SQLi + SSRF FP nature: [PortSwigger blind SQLi](https://portswigger.net/web-security/sql-injection/blind), [PortSwigger SSRF](https://portswigger.net/web-security/ssrf), [PortSwigger blind SSRF](https://portswigger.net/web-security/ssrf/blind)
- OAST / Collaborator model, correlation id, RSA+AES wire, secret-key poll, self-host, DNS-only observation: [Burp Collaborator](https://portswigger.net/burp/documentation/collaborator), [interactsh](https://github.com/projectdiscovery/interactsh), [ProjectDiscovery interactsh](https://projectdiscovery.io/blog/interactsh-integration)
- Pure-Rust crypto (no OpenSSL/C, musl-clean) + advisory: [RustCrypto AEADs (aes-gcm)](https://github.com/RustCrypto/AEADs), [RustCrypto RSA](https://github.com/RustCrypto/RSA), [RUSTSEC-2023-0071 (Marvin)](https://rustsec.org/advisories/RUSTSEC-2023-0071.html)
- Destructive/privileged OOB SQLi primitives: MySQL [`secure_file_priv`/`INTO OUTFILE`/`LOAD_FILE`](https://dev.mysql.com/doc/refman/8.0/en/server-system-variables.html#sysvar_secure_file_priv), MSSQL [`xp_cmdshell`](https://learn.microsoft.com/en-us/sql/relational-databases/system-stored-procedures/xp-cmdshell-transact-sql)
- SSRF prevention / DNS rebinding / open resolver: [OWASP SSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html), [PortSwigger SSRF](https://portswigger.net/web-security/ssrf)
- Legal / RoE / scope / CFAA: [DOJ CFAA good-faith-research policy (2022)](https://www.justice.gov/opa/pr/department-justice-announces-new-policy-charging-cases-under-computer-fraud-and-abuse-act), [OWASP WSTG](https://owasp.org/www-project-web-security-testing-guide/)
- Shipped code (read 2026-07-18): `src/detect/harness.rs`, `src/capability.rs`, `src/detect/inject/{budget,reserved,differential}.rs`, `Cargo.toml`.
