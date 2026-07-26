# Pitfalls Research

**Domain:** Passive black-box secret / credential-exposure detection in a DAST crawler (EvoCrawl v21.0)
**Researched:** 2026-07-26
**Confidence:** HIGH (tool-behavior claims cited to primary sources; reuse claims verified against shipped `src/`)

> Scope note: v21.0 adds a **passive** family that scans **already-fetched** served response bodies
> (JS bundles via the shipped Tier-2 oxc ladder, inline `<script>`, JSON/config) for exposed secrets.
> No new egress; the one gated `src/detect/harness.rs` is untouched. Phases number from **119** (roadmap
> not yet cut — phase ownership below is expressed by role and finalized at roadmap time). Every pitfall
> here is specific to *passive secret scanning*; generic web-security and shipped-EvoCrawl concerns are
> out of frame.

## Critical Pitfalls

### Pitfall 1: False-positive explosion (entropy fires on everything)

**What goes wrong:**
An entropy/charset heuristic run over real served assets floods findings with non-secrets: minified JS
identifiers and mangled variable names, SRI/content hashes, UUIDs, git SHAs, base64-encoded images and
`data:` URIs, inline CSS, source-map `mappings`, webpack chunk IDs, content-hashed bundle filenames
(`app.4f3c9a1b.js`), and Google-Analytics / Sentry / GTM measurement IDs. Compounding it: **documented
placeholder keys** the target legitimately serves in vendor docs, examples, and demos —
`AKIAIOSFODNN7EXAMPLE` / `wJalrXUtnFEMI...EXAMPLEKEY` are AWS's own documented placeholders [S1], plus
`EXAMPLE`, `xxxx`, `your-api-key-here`, `<token>` — and third-party SDK test fixtures shipped in the
bundle. The result is a report a security engineer stops reading.

**Why it happens:**
Entropy alone cannot distinguish "random-looking secret" from "random-looking hash/minified-name/base64
blob." Minified JS is *adversarially* high-entropy by construction. Gitleaks's own tracker documents its
generic entropy rule matching "all sorts of plaintext variable names and placeholders" [S2]. detect-secrets
ships **separate** Base64 vs Hex entropy plugins precisely because one entropy floor across all charsets is
wrong (default base64 limit 4.5, a distinct `--hex-limit`) [S3].

**How to avoid:**
Adopt the mature-tool FP-reduction stack, keeping only the parts a *passive black-box* scanner can honor:
- **Firm/Tentative split (load-bearing).** *Firm* = a known provider format whose structural validator
  passes — prefix + length + charset + **checksum where the format defines one**. GitHub tokens
  (`ghp_`/`gho_`/`ghs_`/…) carry a CRC32 checksum base62-encoded in the last 6 chars, verifiable
  **offline** — GitHub built it to "virtually eliminate false positives for secret scanning offline …
  without having to hit our database" [S4]. That is the exact Firm mechanism, and it needs zero egress.
  *Tentative/Degraded* = entropy heuristic with no validator.
- **Per-charset entropy floors + minimum length** (mirror detect-secrets base64 vs hex plugins [S3]); do
  not run one global entropy threshold.
- **A known-example / allowlist corpus** shipped with the family: AWS's documented example keys [S1], the
  common placeholder tokens (`EXAMPLE`, `xxxx…`, `your_*_here`, `<...>`, `changeme`, `dummy`, `test`),
  and a stopword list (gitleaks allowlists match commits/paths/**stopwords**/regexes and ignore on any
  match; stopwords target the extracted secret, not the whole line [S5]). A match against the corpus is
  suppressed, never emitted.
- **Context/charset gating** for provider signatures: require the provider keyword or prefix in the
  surrounding assignment (gitleaks pairs its generic rule with `keywords = [key,api,token,secret,…]`
  and a per-rule `entropy` floor [S2][S5]) rather than a bare high-entropy string.
- **Adapt, drop what black-box can't do:** TruffleHog's headline FP-killer is **live verification** —
  it POSTs the candidate to the provider and treats a `200 OK` as verified [S6][S7]. That is a **new
  egress** and an explicit v21 anti-feature. We therefore **cannot** reach TruffleHog's "only true
  positives" ceiling; our ceiling is structural (see Pitfall 3). Also drop git-history path filters
  (not our surface). What ports cleanly: allowlists, per-charset entropy floors, checksum validators,
  keyword/context gating.

**Warning signs:**
Firm:Tentative finding ratio inverts (mostly Tentative); the same asset yields dozens of hits; findings on
`*.min.js` bundle-hash strings, `data:` URIs, `sourceMappingURL`, or `sha384-…` SRI attributes; a corpus
of vendor-doc example pages produces "secrets."

**Phase to address:**
Provider-signature phase owns the Firm validators + checksum gates + provider allowlist corpus. The
entropy-heuristic phase owns per-charset floors, length/charset gating, and the placeholder/stopword
allowlist. Acceptance: a curated FP fixture set (minified bundle, base64 image, UUIDs, git SHA, AWS
example key, a docs snippet) produces **zero** findings.

---

### Pitfall 2: SEC-02 self-leak (the scanner echoes the secret it found)

**What goes wrong:**
The detector, by design, holds the raw secret string in memory to validate/fingerprint it — then leaks it
by putting it (or a recoverable prefix of it) into the finding `evidence`, the fingerprint, a log line, or
the SARIF `snippet`. A secret scanner that publishes the secret in its report is a credential-disclosure
vulnerability *in our own tool*, worse than the one it reports. SEC-02 is a HARD invariant: a captured
secret VALUE must NEVER reach a finding, log, or output.

**Why it happens:**
Convenience — the raw string is right there and makes evidence "readable." The existing
`ReproducibleRequest` scrubs only REQUEST headers, not response bodies, and the entropy path handles novel
strings the redactor's keyword list was never written for. A too-short truncation (`secret[..8]`) still
leaks enough to be dangerous.

**How to avoid:**
- **Never carry the value.** Evidence cites only *our-side facts*: provider class, location
  (external-bundle / inline-script / API-response + URL), match offset, and a **redacted fingerprint**.
  Follow detect-secrets, which stores a `hashed_secret` (SHA1 of the value) and **never** the plaintext in
  its baseline [S8] — a salted/truncated hash is a recognizer, not a discloser.
- **Reuse + extend `src/detect/race/redact.rs`.** It already redacts session/token/csrf/auth/password/
  secret/api-key/cookie + `Bearer` + email families, bounded to `EVIDENCE_MAX = 200`, and exposes the
  `REDACTED` placeholder [verified: redact.rs:16,19,52]. Extend it (or a sibling in the secret module)
  with the provider prefixes so any accidental echo is scrubbed at the output boundary. Route **every**
  evidence/log string through it — no bypass path.
- **Fingerprint = one-way + redacted.** Store e.g. `provider:sha256(value)[..N]` or
  `ghp_…REDACTED…<crc-ok>` so two findings for the same key correlate without the value being present.
  The `Secret` redacted-`Debug` type must be reused so even `{:?}`/`log::debug!` on the struct cannot
  spill it.
- **Mandatory firing negative control.** Mirror v17's
  `sec02_injection_finding_never_carries_decoded_response_value` [verified: grpcweb_mutate.rs:1195]: a
  response containing a REAL-shaped secret sentinel that *fires a Firm finding*, then assert the finding's
  `evidence`/`fingerprint`/`payload`/every serialized field provably **excludes** the sentinel. It must be
  a *firing* control (the finding is emitted) so it proves the redaction on the live path, not a
  no-detection tautology. Add a per-provider-class variant.

**Warning signs:**
Any `format!`/`push_str` that takes the candidate value on an evidence/log path; a fingerprint that is a
prefix/suffix of the value rather than a hash; the SEC-02 control asserting "no finding" instead of
"finding fired AND value absent"; `EVIDENCE_MAX` not applied to the new snippets.

**Phase to address:**
The redaction/fingerprint phase owns `redact.rs` extension + the `Secret` type + the firing SEC-02 control;
it MUST land with the **first** phase that emits any secret finding (do not defer, per the v14 MA-5
precedent where redaction shipped with the first emitting oracle, not the last).

---

### Pitfall 3: Honesty overclaim ("matched a prefix" ≠ "live secret exposed")

**What goes wrong:**
The report says "secret exposed / valid credential leaked" when all that happened is a high-entropy string
matched a provider prefix, or an entropy floor was crossed. Without provider verification — which is an
anti-feature (new egress) — the tool cannot know the key is live, current, or even real. Overclaiming
destroys trust and, in a security product, is itself a defect.

**Why it happens:**
The industry framing ("TruffleHog returns only true positives" [S7]) is achieved by **live verification**;
teams copy the *language* without the *mechanism*. A passing structural validator feels like proof, but a
`ghp_` string with a valid CRC32 checksum is a well-formed token, not necessarily an *active* one.

**How to avoid:**
- **Cap the vocabulary at structural.** *Firm* = "matches a known provider format AND its offline
  validator/checksum passes" — a structural claim, never "live." *Tentative/Degraded* = "high-entropy /
  charset heuristic, no validator." Say exactly that in the finding and the §9.3 row.
- **`NotObserved` ≠ `NotPresent`.** Use `src/capability.rs` `CapabilityStatus` (the §9.3 lattice has no
  `NotPresent` by construction [verified: capability.rs referenced in reuse surface]). "We did not observe
  a secret in the fetched bodies" is the honest ceiling; absence is never asserted.
- **Name the anti-feature honestly.** The "is this key live?" capability is `NotObserved` (would require
  active provider-API validation = new egress), rendered in the coverage table, never silently implied by
  a "verified" label. This mirrors every prior EvoCrawl family's honest-ceiling discipline.
- **CWE framing stays structural:** CWE-798 (hardcoded creds) / CWE-312 (cleartext storage) / CWE-200
  (exposure) describe *exposure to the crawler*, not *validity* — correct and non-overclaiming.

**Warning signs:**
Finding text with "valid," "live," "active," or "working" credential; a Firm claim on a format with no
checksum where only prefix+length matched (that is structurally weaker — flag it as Firm-by-prefix vs
Firm-by-checksum, or hold at Tentative); a coverage table with no `NotObserved` row for validity.

**Phase to address:**
The output/coverage phase owns the §9.3 table, the finding vocabulary, and the `NotObserved` validity row;
each detector phase owns tagging its own findings Firm/Tentative correctly. Acceptance: every §9.3 status
renders; a validity-`NotObserved` row is present; no finding string claims liveness.

---

### Pitfall 4: Performance — large signature corpus × large JS bundles

**What goes wrong:**
Running dozens/hundreds of provider regexes individually, or an unbounded entropy scan, across multi-MB
minified bundles (and every inline script and JSON body) turns a passive scan into an O(patterns × bytes)
stall. Naive per-regex iteration or backtracking-prone patterns can blow up on hostile/degenerate input.

**Why it happens:**
Provider corpora grow to hundreds of signatures; bundles are large; the scan runs on every fetched body.
Applying each regex separately is quadratic in patterns.

**How to avoid:**
- **Use `regex::RegexSet`.** `regex` is ALREADY a non-optional DEFAULT dependency (`regex = "1.11"`,
  Cargo.toml:96 [verified]) — zero graph cost. `RegexSet` matches many patterns in a **single pass** and
  reports which matched, then confirm only the hit subset with the individual regex. The `regex` crate is
  linear-time (no catastrophic backtracking by design) [S9], eliminating ReDoS on hostile bodies.
- **Bound the scan.** Cap per-body bytes scanned (reuse the `EVIDENCE_MAX`-style bounding discipline;
  choose a larger scan cap than the 200-char *evidence* cap but a hard cap nonetheless) and cap
  candidate-string length for the entropy path. The existing char-boundary-safe bounding (redact.rs:51)
  is the pattern to follow — v7's char-boundary panic on hostile bodies is the cautionary precedent.
- **Feed from what's already parsed.** Prefer Tier-2 oxc string-literal/assignment extraction over raw
  full-text regex where possible — fewer, higher-signal candidates than scanning raw minified text.
- **Entropy is cheap and hand-rolled** (see Pitfall 5) — a single pass over a bounded candidate, no crate.

**Warning signs:**
Scan wall-time scales with corpus size; per-regex loop over the body; no per-body byte cap; profiling shows
regex dominating; a fuzz/degenerate-input body slows the scan.

**Phase to address:**
The provider-signature phase owns `RegexSet` construction + the byte cap; the entropy phase owns bounded
candidate scanning. Acceptance: a synthetic multi-MB bundle scans within a bounded time budget; a fuzz
body does not panic or stall.

---

### Pitfall 5: Dep-graph drift (a new default-graph or C/*-sys crate sneaks in)

**What goes wrong:**
Reaching for a convenience crate — a secret-pattern crate, a base64/entropy helper, a hashing crate, a
crypto lib for checksums — and accidentally adding it to the **default** graph, or adding a crate with a
C/`*-sys`/OpenSSL dependency that breaks the musl-static invariant. Either one changes the default
`cargo tree -e no-dev` sha away from `a7753795…` and fails the byte-unchanged gate.

**Why it happens:**
"There's a crate for that" reflex; a new dep declared without `optional = true` + `dep:` gating; a
transitively-C crate (aws-lc, openssl-sys) pulled by a crypto helper.

**How to avoid:**
- **Prefer already-default building blocks.** `regex` (default [Cargo.toml:96]) covers provider signatures
  and `RegexSet`. Shannon entropy is a ~15-line hand-rolled pass over byte/char frequencies — **no crate**.
  CRC32 for the GitHub checksum is a tiny hand-rolled table/loop or a pure-Rust already-vetted primitive —
  do not pull a crypto lib for it. Base64 decode, if needed, reuses the already-vetted `base64` (present
  under gated features per v15) — gated, not defaulted.
- **Gate everything behind `secretscan`.** Any NEW crate MUST be `optional = true`, pulled only via
  `dep:` under the `secretscan` feature, pure-Rust, musl-clean (no C / `*-sys` / OpenSSL), and OFF the
  default graph — matching the v10 quick-xml/serde_norway and v8 crypto precedent.
- **Verify with the existing gates.** The `nm` cfg-coverage gate proves the gated symbols are absent from
  the default binary; `scripts/banned-dep-gate.sh` catches the banned C/crypto class; `cargo tree -e
  no-dev` before==after proves the default sha `a7753795…` is byte-unchanged. Run all three before
  claiming green (the memory note: "P62 gate results NOT captured — rerun before claiming green").

**Warning signs:**
`Cargo.lock` diff shows a new crate on a default build; `cargo tree -e no-dev` sha changes; a new dep line
without `optional = true`; banned-dep gate flags a `*-sys`/openssl/aws-lc transitive; nm cfg-coverage count
drops.

**Phase to address:**
Every phase that adds code owns "no default-graph drift"; the family-scaffold phase owns the `secretscan`
feature wiring + the three gates as CI checks. Acceptance: default sha == `a7753795…`, banned-dep gate
N/N, nm cfg-coverage full, `--features secretscan` builds musl-static clean.

---

### Pitfall 6: Scope creep into anti-features (active validation / git scanning / rotation)

**What goes wrong:**
The family drifts into: (a) **active validation** — calling the provider API to confirm the key is live
(TruffleHog's core mechanism [S6][S7]); (b) **git-history / source-repo scanning** (gitleaks' domain
[S5]); (c) **secret rotation / remediation**. Each breaks a locked v21 invariant or is explicitly OUT.

**Why it happens:**
These are exactly what the famous tools do, so "parity" pressure pulls toward them. Active validation is
especially seductive because it is the single biggest FP reducer — and the single biggest invariant
violation here.

**How to avoid:**
- **Active validation is a new egress + third-party contact** → violates passive/read-only and the
  untouched-`Harness` invariant. It stays OUT; the "is-it-live" capability is honestly `NotObserved`
  (Pitfall 3). No code path may construct a request to a provider domain.
- **Git-history scanning** requires a repo/filesystem the black-box crawler does not have; it is gitleaks'
  lane, not a DAST crawler's. OUT. We scan **served response bodies only**.
- **Rotation/remediation** is a customer workflow, not detection. OUT.
- **Guardrail:** the send-monopoly analyzer (`.smtc/analyzers/send-monopoly.yaml`) + the untouched
  `harness.rs` structurally prevent (a): the passive family has no send path, so any egress attempt would
  have to route through the gated Harness and would trip send-monopoly under `test-bypass`. Keep the
  family send-less by construction.

**Warning signs:**
Any HTTP client/request constructed inside `src/detect/secret*/`; a `--verify`/`--validate` flag proposal;
reading files outside fetched-response bodies; a "remediate"/"rotate" verb in the API; send-monopoly gate
newly implicated by the family.

**Phase to address:**
The scope is fixed at kickoff (FORK 0); each phase's acceptance re-asserts "no new egress, response-bodies
only." The security-review/close phase verifies the family constructs no send path and touches no repo/FS.

---

## Technical Debt Patterns

| Shortcut | Immediate Benefit | Long-term Cost | When Acceptable |
| --- | --- | --- | --- |
| Ship entropy-only, defer provider validators | Fast to code | FP flood, no Firm findings, honesty ceiling collapses to Tentative | Never — Firm validators are the value; ship ≥1 checksum-validated provider (GitHub) from phase 1 |
| Regex each provider separately (no `RegexSet`) | Simpler to write | O(patterns×bytes) stall on real bundles | Only for a tiny (<5) corpus prototype; must migrate to `RegexSet` before corpus grows |
| Truncate value for fingerprint (`v[..8]`) instead of hashing | Trivial | SEC-02 leak — partial secret still disclosed | Never — use a one-way hash |
| Hand-wave the allowlist ("filter later") | Ship sooner | AWS example keys / docs snippets / fixtures ride into findings; user trust lost | Never — the placeholder/stopword corpus ships with the entropy path |
| Pull a "secret-patterns" or crypto helper crate | Instant corpus/checksum | Default-graph drift, musl/C risk, sha changes | Only if `optional`+`dep:`-gated, pure-Rust, musl-clean, OFF default graph, and it beats hand-rolling |
| SEC-02 control that asserts "no finding" | Easy green | Tautology — proves nothing about redaction on the live path | Never — the control must FIRE a finding then assert value absent |

## Integration Gotchas

Passive scanning of *served* provider artifacts — mistakes specific to each provider format.

| Provider format | Common Mistake | Correct Approach |
| --- | --- | --- |
| GitHub `ghp_`/`gho_`/`ghs_`/`ghu_`/`ghr_` | Prefix+length only → FP on any `ghp_`-shaped string | Verify the CRC32-base62 checksum in the last 6 chars offline [S4] ⇒ Firm, no egress |
| AWS `AKIA`/`ASIA…` | Emitting `AKIAIOSFODNN7EXAMPLE` | Allowlist AWS's documented example keys [S1]; AKIA is base32 — validate charset/length + pair with a nearby secret-key candidate |
| Stripe `sk_live_`, Slack `xox[baprs]-`, Google `AIza…` | Claiming Firm-by-checksum when the format has NO self-checksum | Firm-by-prefix+length+charset is weaker than Firm-by-checksum — say so, or hold Tentative; never label "live" |
| PEM `-----BEGIN … PRIVATE KEY-----` | Matching the header only; emitting the key body into evidence | Match the block boundary; evidence = "PEM private key block present," value fully redacted (SEC-02) |
| JWT `eyJ…` (3 dot-separated base64url) | Treating any JWT as a secret; decoding+echoing claims | JWTs are often non-secret (public ID tokens); classify header `alg`/`typ` structurally, redact the signature, do not echo payload claims |
| Hardcoded internal endpoints | Entropy misses them; over-reporting every URL | Signature-match private/RFC1918/`.internal`/`localhost` hosts in JS config; low-severity structural finding, not a "secret" |

## Performance Traps

| Trap | Symptoms | Prevention | When It Breaks |
| --- | --- | --- | --- |
| Per-regex scan of each body | Scan time ∝ corpus size | Single-pass `RegexSet`, confirm hit subset only | Corpus > ~20 patterns on multi-MB bundles |
| Unbounded entropy scan | CPU spikes on large/minified assets | Bounded candidate length + per-body byte cap | Bundles > ~1 MB or many candidates |
| Full-text regex over raw minified JS | Slow + FP-heavy | Prefer Tier-2 oxc literal/assignment candidates | Any large minified bundle |
| Re-scanning identical assets | Redundant work on shared vendor chunks | Dedup by content hash before scanning | Sites reusing one vendor bundle across many pages |
| Char-unsafe truncation | Panic on multibyte hostile body | `chars().take(cap)` (redact.rs:51 pattern) | Any non-ASCII/hostile body (v7 precedent) |

## Security Mistakes

Domain-specific security issues for a tool that *handles other people's secrets*.

| Mistake | Risk | Prevention |
| --- | --- | --- |
| Secret value in `evidence`/`snippet`/`payload` | Tool report becomes a credential-disclosure vuln | Redacted fingerprint only; route all output through extended `redact.rs`; firing SEC-02 control |
| Secret value in logs / `Debug` | Leak via debug/verbose logging | Reuse `Secret` redacted-`Debug` type; no `{}`/`{:?}` of raw value anywhere |
| Fingerprint recoverable to value | Prefix/short-hash lets value be brute-forced | One-way hash (SHA-256), provider-class prefixed, truncated but non-invertible |
| Active "verification" call | New egress to attacker-observable provider; leaks that *we* found the key | Prohibited (anti-feature); validity = `NotObserved` |
| Persisting candidates to disk/cache | Secrets at rest in scan artifacts | Never persist raw candidates; redact before any serialization/checkpoint |

## UX Pitfalls

| Pitfall | User Impact | Better Approach |
| --- | --- | --- |
| "Valid credential exposed" on a checksum-only match | User burns time on a dead/example key; distrusts tool | Firm = structural; separate finding for validity = `NotObserved` |
| Flat wall of Tentative entropy hits | User can't triage; ignores the family | Sort/tag by Firm-first; suppress allowlisted placeholders silently |
| No location context | User can't find/fix the leak | Evidence cites external-bundle vs inline vs API-response + URL + offset (our-side facts, not the value) |
| Duplicate findings for one key across pages | Report noise | Correlate by redacted fingerprint; dedup |

## "Looks Done But Isn't" Checklist

- [ ] **Provider detectors:** often missing the **checksum** step — verify GitHub CRC32 [S4] actually
      runs and gates Firm, not just prefix match.
- [ ] **Entropy path:** often missing per-charset floors + the placeholder/stopword allowlist — verify
      AWS example key [S1] and a docs snippet produce **zero** findings.
- [ ] **SEC-02:** often the control asserts "no finding" — verify it FIRES a Firm finding **and** asserts
      the value is absent from every serialized field (mirror `sec02_injection_finding_never_carries_...` ).
- [ ] **Fingerprint:** often a truncated value — verify it is a one-way hash, not a prefix/suffix.
- [ ] **Coverage table:** often missing the validity-`NotObserved` row — verify every §9.3 status renders
      and no finding claims "live."
- [ ] **Dep graph:** often a new default crate slipped in — verify `cargo tree -e no-dev` sha ==
      `a7753795…`, banned-dep gate N/N, nm cfg-coverage full (rerun; don't trust prior capture).
- [ ] **Egress:** often an accidental client construction — verify the family builds no request path and
      send-monopoly is not newly implicated under `test-bypass`.
- [ ] **Performance:** often unbounded — verify `RegexSet` single-pass + per-body byte cap on a
      synthetic multi-MB bundle; verify a hostile multibyte body does not panic.

## Recovery Strategies

| Pitfall | Recovery Cost | Recovery Steps |
| --- | --- | --- |
| FP explosion shipped | MEDIUM | Add allowlist corpus + per-charset floors + checksum-gating; re-run FP fixture set to zero; demote un-validated matches to Tentative |
| SEC-02 leak shipped | HIGH | Treat as security incident; extend `redact.rs`; add firing control; audit all serialized fields + logs; re-review every emitted field |
| Honesty overclaim shipped | LOW | Rewrite finding vocabulary + §9.3 row; add validity-`NotObserved`; no code path change needed |
| Perf stall | LOW | Swap per-regex loop for `RegexSet`; add byte cap |
| Dep-graph drift | MEDIUM | Re-gate the crate `optional`+`dep:` under `secretscan` or hand-roll; restore default sha; rerun 3 gates |
| Scope creep into anti-feature | LOW (if caught pre-merge) | Delete the egress/FS path; assert send-less by construction; capability → `NotObserved`/`Unavailable` |

## Pitfall-to-Phase Mapping

Phases number from 119 (roles below; roadmap finalizes exact numbers).

| Pitfall | Prevention Phase (role) | Verification |
| --- | --- | --- |
| 1 FP explosion | Provider-signature phase (Firm validators + allowlist) + entropy phase (charset floors) | FP fixture set → 0 findings; Firm:Tentative ratio healthy |
| 2 SEC-02 self-leak | First finding-emitting phase (redaction/fingerprint lands WITH it) | Firing SEC-02 control passes: finding fires, value absent from all fields |
| 3 Honesty overclaim | Output/coverage phase (§9.3 + vocabulary) + per-detector tagging | Every §9.3 status renders; validity-`NotObserved` row present; no "live" claims |
| 4 Performance | Provider-signature (`RegexSet`+cap) + entropy (bounded scan) | Multi-MB bundle within time budget; fuzz body no panic |
| 5 Dep-graph drift | Family-scaffold phase (`secretscan` wiring + 3 gates) + all code phases | sha == `a7753795…`; banned-dep N/N; nm cfg-coverage full; musl-static clean |
| 6 Scope creep | Kickoff FORK-0 lock + every phase acceptance + close security review | No send path constructed; send-monopoly not newly implicated; response-bodies-only |

## Sources

- [S1] AWS documentation example credentials `AKIAIOSFODNN7EXAMPLE` / `wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY` — AWS docs (canonical documented placeholders that a scanner MUST allowlist).
- [S2] gitleaks issue #1830 — "Entropy detection is including all sorts of plaintext variable names and placeholders"; shows the generic rule with `entropy = 3.5`, `keywords=[…]`, and per-rule allowlist regexes. https://github.com/gitleaks/gitleaks/issues/1830
- [S3] Yelp/detect-secrets — separate `Base64HighEntropyString` / `HexHighEntropyString` plugins with per-charset limits (`--base64-limit` default 4.5, `--hex-limit`). https://github.com/Yelp/detect-secrets ; plugins/high_entropy_strings.py
- [S4] "Behind GitHub's new authentication token formats" (GitHub Blog) — CRC32 checksum base62-encoded in the last 6 token chars; "virtually eliminates false positives for secret scanning offline … without having to hit our database." https://github.blog/engineering/platform-security/behind-githubs-new-authentication-token-formats/ (corroborated: InfoQ 2021; base62-token.js reference impl)
- [S5] gitleaks README — allowlists (commits/paths/**stopwords**/regexes, OR-condition, ignore on any match; stopwords target the extracted secret). https://github.com/gitleaks/gitleaks
- [S6] TruffleHog README — custom detectors POST regex matches to a webhook; "If the endpoint responds with a 200 OK … the secret is considered verified"; failed verification ⇒ unknown. https://github.com/trufflesecurity/trufflehog
- [S7] "How TruffleHog Verifies Secrets" (Truffle Security) — verification ⇒ "only returns true positives"; `--results=verified` surfaces confirmed live leaks. https://trufflesecurity.com/blog/how-trufflehog-verifies-secrets (this mechanism = active egress = v21 anti-feature)
- [S8] detect-secrets design docs / baseline — stores `hashed_secret` (SHA1), never the plaintext. https://github.com/Yelp/detect-secrets/blob/master/docs/design.md
- [S9] rust `regex` crate — linear-time matching, no catastrophic backtracking by design (ReDoS-safe); `RegexSet` matches many patterns in one pass. docs.rs/regex 1.11
- Repo-verified reuse surface: `src/detect/race/redact.rs` (`REDACTED`, `EVIDENCE_MAX=200`, char-safe bounding, key/Bearer/email scrub); `src/detect/grpcweb_mutate.rs:1195` (`sec02_injection_finding_never_carries_decoded_response_value` firing control); `Cargo.toml:96` (`regex = "1.11"`, default); `.planning/STATE.md` risk register; `.planning/PROJECT.md` v21 scope lock.

---
*Pitfalls research for: passive black-box secret/credential-exposure detection (EvoCrawl v21.0)*
*Researched: 2026-07-26*
