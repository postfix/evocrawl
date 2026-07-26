# Feature Research — v21.0 Secret / credential exposure detection

**Domain:** Black-box, **passive** secret / credential exposure detection over already-fetched served content (JS bundles, inline `<script>`, JSON/config bodies, HTML) for a DAST crawler (EvoCrawl `secretscan` family)
**Researched:** 2026-07-26
**Confidence:** HIGH (provider formats grounded in gitleaks' auto-generated `config/gitleaks.toml` @ master + primary vendor/spec sources: GitHub token-format blog, AWS IAM docs, GCP IAM docs, GitLab routable-token spec; grounded against shipped `src/detect/mod.rs` Detector trait, `src/detect/race/redact.rs`, `src/detect/candidate.rs::Locus`, and the `jstier2` oxc feature in `Cargo.toml`)

This is the FEATURES dimension: **how passive secret-exposure detection over SERVED content actually works, and what the credible feature set is** — the provider-signature corpus (exact formats + checksum-capability), the entropy heuristic, source-context classification, and the table-stakes / differentiator / anti-feature split with per-feature complexity + EvoCrawl-subsystem dependency. It feeds v21 REQUIREMENTS and ROADMAP. It does **not** re-research shipped EvoCrawl capability (the v2 Detector engine, the gated Harness, the §9.3 capability lattice, Tier-2 oxc JS parsing) — those are the reuse substrate.

## What "passive secret scan over served content" actually is

The crawler already fetches, per target: HTML documents, referenced external JS bundles (Tier-2 oxc parses them today for URL/endpoint recovery), inline `<script>` bodies, and JSON/config API responses. A **secret scanner over served content** is a *read-only text/AST pass* over those **already-in-hand** response bodies that (1) matches known-provider signatures, (2) flags high-entropy assignment values that look like custom secrets, (3) classifies WHERE the hit sits (external bundle vs inline vs API JSON vs HTML attr/comment), and (4) emits a finding that carries **only** a provider-class label + location + a redacted fingerprint — never the secret value. It is exactly the class of scanner gitleaks / TruffleHog / detect-secrets run over source trees, **re-pointed at HTTP response bodies instead of a git working tree** — which is what makes it a legitimate black-box DAST capability and keeps git-history scanning explicitly out of scope.

The whole pass is a function of bytes the crawler already holds ⇒ **zero new egress** (the one gated `src/detect/harness.rs` chokepoint is never touched — a secret detector has no `inject` step, it only reads the frozen surface). This is the cleanest invariant fit the milestone has seen.

### Shipped baseline (the substrate — do NOT re-scope)

- **Plug point:** `src/detect/mod.rs` v2 `Detector` trait + toggleable registry. A secret detector is a *surface-reading* Detector (extracts candidates from response bodies, runs no inject), so it does not use the `Candidate`/`Locus` injection-input model at all — it needs a **new body-location model** (see Axis 3).
- **Redaction primitive:** `src/detect/race/redact.rs::redact_evidence` — bounded (`EVIDENCE_MAX = 200`), case-insensitive scrub of `Set-Cookie` / sensitive `key=value` / `Bearer <token>` / email families, `REDACTED` placeholder. Reuse + extend for SEC-02 (see Axis 4).
- **Body parsing:** `jstier2` (DEFAULT feature, oxc 0.140, pure-Rust/musl-clean) parses served JS to an AST; string literals + assignment RHS are directly extractable candidate strings. `jstier2_ts` (off-default) adds tree-sitter CST recovery for broken/minified bundles.
- **Matcher engine at zero graph cost:** `regex = "1.11"` is ALREADY a non-optional DEFAULT dependency (Cargo.toml:96) → provider signatures cost **zero** new default-graph crates. `regex` has no catastrophic backtracking (linear-time NFA), so a large signature set is safe.
- **Honesty:** `src/capability.rs` §9.3 lattice (`CapabilityStatus`, no `NotPresent`); Firm/Tentative/Degraded vocabulary carried from prior milestones.

---

## AXIS 1 — Provider-signature corpus (the core oracle)

A provider signature is a `(prefix, length, charset, [self-check])` tuple. The **self-check** column is what separates a **Firm-capable** detector (a validator that structurally confirms the string is a real token of that provider, near-zero FP) from a **Tentative** one (distinctive prefix but no way to prove the string isn't a look-alike). Three self-check tiers:

- **CRC** — a real cryptographic/CRC checksum embedded in the token (recompute → compare). ⇒ **Firm-capable**, ~0 FP.
- **STRUCT** — a fixed internal invariant or parseable inner structure (a fixed infix marker at a known offset, or a body that must decode as valid base64→JSON / base64→ASN.1). Random strings won't satisfy it. ⇒ **Firm-capable**.
- **PREFIX** — distinctive prefix + fixed length + charset only, no self-verifiable check. Low-ish FP because the prefix is rare, but **cannot be proven** ⇒ honest ceiling is **Tentative** (upgradeable only via proximity/context corroboration; see note).

### Provider corpus (concrete formats)

| Provider / secret | Exact detectable format | Self-check | Ceiling | Source |
| --- | --- | --- | --- | --- |
| **GitHub** PAT / OAuth / app / refresh | `ghp_`/`gho_`/`ghu_`/`ghs_`/`ghr_` + 36 base62 (40 total: 4 prefix + 30 entropy + **6-char base62 CRC32**); fine-grained `github_pat_` + 82 chars | **CRC** (last 6 = CRC32 over the entropy) | **Firm** | GitHub blog "Behind GitHub's new authentication token formats"; gitleaks `github-pat`/`github-oauth`/`github-app-token`/`github-fine-grained-pat` |
| **AWS access key ID** | `(A3T[A-Z0-9]\|AKIA\|ASIA\|ABIA\|ACCA)` + 16 `[A-Z2-7]` (base32, 20 total) | **CRC/STRUCT** — base32 body decodes to an embedded AWS account ID + checksum bits (awsteele.com) | **Firm** (prefix alone is already ~0 FP; `AKIA`=long-term, `ASIA`=STS temp) | AWS IAM "programmatic access" docs; awsteele.com key-format analysis; gitleaks `aws-access-token` |
| **AWS secret access key** | 40-char `[A-Za-z0-9/+]` (base64) — **no** prefix, **no** checksum | **none** (entropy only) | **Tentative** — indistinguishable from any base64 blob; realistic ONLY in **proximity** to an `AKIA…` ID or `aws`-keyworded assignment | AWS IAM docs; gitleaks (contextual, keyword-gated) |
| **GCP service-account key** | JSON object with `"type":"service_account"` + `"private_key_id"` + `"private_key":"-----BEGIN PRIVATE KEY-----…"` + `"client_email"` | **STRUCT** — composite JSON shape + embedded PEM must parse | **Firm** | GCP IAM SA-key best-practices; Precogs/Red Canary field-pattern detection |
| **GCP / Google API key** | `AIza` + 35 `[A-Za-z0-9_-]` (39 total) | **none** (prefix only) | **Tentative** (very distinctive prefix ⇒ low FP but unverifiable) | gitleaks `gcp-api-key` |
| **Azure AD client secret** | 3 chars + `\d` + `Q~` infix + 31–34 `[A-Za-z0-9_~.-]` | **STRUCT-lite** (`Q~` infix marker) | **Tentative** (infix helps, no checksum) | gitleaks `azure-ad-client-secret` |
| **GitHub-hosted / GitLab PAT (classic)** | `glpat-` + 20 `[\w-]` | **none** (prefix only) | **Tentative** | gitleaks `gitlab-pat` |
| **GitLab routable token (new)** | `glpat-` + 27–300 base64 + `.` + 2-char length + **crc32** | **CRC** | **Firm** | GitLab routable-token spec (handbook); gitleaks PR #1656 |
| **Slack bot token** | `xoxb-` + digits-digits + `[a-zA-Z0-9-]*` | **none** (prefix + segmented) | **Tentative** | gitleaks `slack-bot-token` |
| **Slack user/app/refresh** | `xox[pear]-` + 3×numeric segments + 28–34 alnum | **none** | **Tentative** | gitleaks `slack-user-token` |
| **Stripe** secret/restricted/publishable | `(sk\|rk\|pk)_(test\|live\|prod)_` + 10–99 `[A-Za-z0-9]` | **none** (prefix only) | **Tentative** (prefix distinguishes live vs test — severity signal) | gitleaks `stripe-access-token` |
| **Twilio API key** | `SK` + 32 hex | **none** | **Tentative** | gitleaks `twilio-api-key` |
| **SendGrid** | `SG.` + 66 `[a-z0-9=_\-\.]` (two dotted segments) | **none** (segmented) | **Tentative** | gitleaks `sendgrid-api-token` |
| **npm access token** | `npm_` + 36 base62 | **none** | **Tentative** | gitleaks `npm-access-token` |
| **OpenAI** | `sk-(proj\|svcacct\|admin)-…T3BlbkFJ…` (fixed `T3BlbkFJ` = base64 "OpenAI" infix) or legacy `sk-`+20+`T3BlbkFJ`+20 | **STRUCT** (fixed `T3BlbkFJ` infix at known offset) | **Firm** | gitleaks `openai-api-key` |
| **Anthropic** | `sk-ant-api03-` / `sk-ant-admin01-` + 93 `[A-Za-z0-9_-]` + fixed `AA` suffix | **STRUCT-lite** (fixed length + `AA` suffix) | **Firm-borderline** (treat Tentative unless suffix+length enforced) | gitleaks `anthropic-api-key` |
| **Private key (PEM block)** | `-----BEGIN[ A-Z0-9_-]{0,100}PRIVATE KEY( BLOCK)?-----` … `KEY( BLOCK)?-----` (RSA / EC / OPENSSH / PGP / generic) | **STRUCT** — inner base64 must decode; optional ASN.1/OpenSSH structural parse (pure-Rust, no crypto crate) | **Firm** (a well-formed PEM private-key block is unambiguous) | gitleaks `private-key`; OpenSSH/PKCS#8 formats |
| **JWT** | `ey[a-zA-Z0-9]{17,}\.ey…\.[…]` (3 base64url segments; header decodes to JSON with `alg`/`typ`) | **STRUCT** — decode segment 1 → valid JSON header | **Firm on structure** (but see anti-feature: a JWT ≠ always a secret) | gitleaks `jwt` / `jwt-base64` |
| **1Password** secret key / SA token | `A3-` segmented / `ops_eyJ…` (base64 JSON) | **STRUCT** (segmented / base64-JSON) | **Firm** | gitleaks `1password-*` |

**Corpus sizing:** gitleaks ships ~150 rules; TruffleHog ~800 detectors (many with a live-verify step we forbid); secrets-patterns-db ~1600 regexes. For a black-box crawler the **high-value ~20–30** above (cloud roots, source-forge PATs, payment, comms, AI, private keys, JWT) cover the vast majority of real-world served-content leaks. Start with the CRC/STRUCT (Firm-capable) set + the highest-value PREFIX set; the long tail is a differentiator, not table stakes.

**Firm/Tentative reconciliation (plan decision to lock):** PROJECT.md line 51 phrases Firm as "prefix + length + checksum *where the format defines one*"; the LOCKED constraint says Firm = "a validator that passes." The honest reconciliation, and the recommendation here: **Firm is reserved for CRC + STRUCT providers** (a real self-check passes); **PREFIX-only providers ceiling at Tentative**, upgradeable to Firm ONLY with corroboration (e.g. an AWS secret-key blob *adjacent to* an `AKIA…` id, or a value under an `apiKey`/`stripe`-named assignment). Overclaiming Firm on a bare prefix match is the family's central FP/honesty hazard.

### Table stakes (a credible secret scanner MUST have these)

| Feature | Why expected | Complexity | EvoCrawl dependency |
| --- | --- | --- | --- |
| CRC-checksum provider detectors (GitHub, GitLab-routable) with verify | Every serious scanner (gitleaks, GH secret-scanning) validates the CRC → Firm, ~0 FP | LOW-MED | `regex` (default) for match; a pure-Rust CRC32 recompute (hand-rolled ~15 LOC, or already-vendored) — **no new crate** |
| Cloud-root detectors (AWS AKIA/ASIA + GCP SA-JSON + Azure) | Cloud creds are the highest-severity leak; expected first-class | MED | `regex` + `serde_json` (already default) for GCP SA JSON structural parse |
| Source-forge PATs (GitHub, GitLab), payment (Stripe), comms (Slack/Twilio/SendGrid), AI (OpenAI/Anthropic), npm | The canonical "usual suspects" list — absence reads as incomplete | LOW | `regex` only (default) |
| PEM private-key block detector + structural decode | On every scanner's list; unambiguous once base64 decodes | MED | `regex` for the block; base64 decode via hand-rolled pure-Rust decode or `dep:base64` **under `secretscan` only** (`base64` is OPTIONAL today, Cargo.toml:140 — NOT default; already-vetted musl-clean); **no crypto crate on default graph** |
| JWT structural detector (decode header → JSON) | Ubiquitous; structurally self-describing | LOW-MED | `regex` + `serde_json` (default) |
| Redacted fingerprint in evidence (SEC-02) | Non-negotiable — see Axis 4 | MED | `src/detect/race/redact.rs` (reuse/extend) |
| Honest per-provider status (`NotObserved` ≠ `NotPresent`) + §9.3 coverage row | The project's honesty contract | LOW | `src/capability.rs` |

### Differentiators (set EvoCrawl apart)

| Feature | Value proposition | Complexity | EvoCrawl dependency |
| --- | --- | --- | --- |
| **AST-aware candidate extraction** (oxc string-literal + assignment RHS, not just raw regex over bytes) | Regex-over-bytes floods on minified junk; extracting *string literals* and *`ident = "…"` RHS* from the parsed AST massively cuts FP and yields the assignment-context signal for entropy scoring. gitleaks/TruffleHog are line-regex tools — AST context is a genuine edge | MED-HIGH | `jstier2` oxc AST (DEFAULT feature) — the flagship reuse; `jstier2_ts` CST fallback for broken bundles |
| **Proximity corroboration** (AWS secret-key blob upgraded when adjacent to an `AKIA…` id / `aws`-named key) | Turns an un-provable base64 blob into a Firm cloud-cred pair — the honest way to catch secret-access-keys | MED | AST assignment neighborhood + Axis-1 ID detectors |
| **Location classification as a confidence signal** (Axis 3) | "AIza key in an external vendor bundle" vs "in your own inline `<script>`" vs "in an API JSON body" carries very different severity/actionability | MED | AttackSurface page/body model + `jstier2` |
| **Hardcoded internal-endpoint detection** (private IPs, `*.internal`, `localhost:port`, staging hostnames in served JS) | Config leakage the corpus scanners ignore; black-box-honest and high-value for recon | MED | `jstier2` string literals + a small host/URL classifier |
| **Sourcemap awareness** (`//# sourceMappingURL=…`) | A served `.map` re-exposes original (un-minified) source incl. inline secrets & comments; flag its presence as a discovery/exposure signal | LOW-MED | HTML/JS body scan; **no new fetch** — only flag the reference passively (fetching the .map would be new egress ⇒ out of scope) |
| **Custom provider signatures** (`--secret-patterns` user file) | Lets operators add company-internal token shapes without a rebuild | LOW | `regex` (default) + a config loader |

### Anti-features (look good, but a black-box passive scanner cannot honestly ship them)

| Feature | Why requested | Why problematic | Alternative |
| --- | --- | --- | --- |
| **Active provider-API validation** (call AWS STS / GitHub API to confirm a key is live) | "Confirmed valid = zero FP" — TruffleHog's headline verify feature | Every validation call is a **new egress + third-party contact** from the target's leaked secret — violates passive/read-only + zero-new-egress LOCK, and is arguably credential *use*. Structurally forbidden | Report validity as honest **`NotObserved`** — never called; rely on CRC/STRUCT self-check for Firm |
| **Git-history / repo scanning** | "Find the secret even after it's deleted" | That is gitleaks/TruffleHog-on-a-clone's domain; a black-box crawler has no repo, only served bytes. Out of the crawler's world | Scan served content only; `NotObserved` for anything off-surface |
| **Secret rotation / remediation / auto-revoke** | "Fix it, don't just find it" | Requires provider credentials + write actions; wildly out of a detector's lane; dangerous | Report + CWE guidance only |
| **Emitting the raw secret in evidence for "actionability"** | "Operators want to see the key" | Direct SEC-02 violation — the finding/log/output becomes a secret-exfil vector | Redacted fingerprint (prefix + length + provider-class + hash-of-value); Axis 4 |
| **Fetching referenced sourcemaps / lazy chunks to scan them** | "Scan everything the app references" | Any un-fetched URL is **new egress** — breaks the passive LOCK | Scan only already-fetched bodies; flag the *reference* to an unfetched `.map`/chunk as `NotObserved`-with-pointer |
| **Reporting Firm on a bare distinctive prefix** (AIza, Stripe, Slack) | "The prefix is basically unique" | No self-check ⇒ a crafted look-alike or a documentation placeholder mis-fires as Firm; erodes the honesty contract | Tentative ceiling for PREFIX-only; Firm only via CRC/STRUCT or proximity corroboration |
| **Whole-provider corpus (1600 secrets-patterns-db regexes) day one** | "Cover everything" | Long-tail regexes are FP-prone, unmaintained, and many overlap; ROI collapses past the top ~30 | High-value curated set + user-extensible custom patterns |

---

## AXIS 2 — Entropy-based generic detection (unknown/custom secrets)

Known-provider signatures miss home-grown / rebranded secrets (`X_INTERNAL_API_TOKEN = "9f8c…"`). The generic catch is **Shannon-entropy + charset + length gating on candidate strings**, ideally **anchored to an assignment context** (`apiKey`/`token`/`secret`/`password`/`key`-named identifier `=` a high-entropy literal). gitleaks pairs many rules with an `entropy` floor (e.g. `3.5`–`4.5`); detect-secrets ships dedicated Base64/Hex high-entropy plugins; the canonical thresholds are ~4.5 bits/char for base64 and ~3.0 for hex over a ≥20-char string.

**Why this is inherently Tentative/Degraded:** entropy proves *randomness*, not *secrecy*. A UUID, a CSS hash, a content-hash asset name, a minified variable, a git SHA, or a cache-buster all clear an entropy floor. There is **no self-check** — by construction it cannot reach Firm. This is the family's honest ceiling and its central FP hazard.

**How to keep it honest and low-FP:**
- **Assignment-context gate (the key AST signal):** only score literals that are the RHS of a sensitively-named identifier/JSON key (`(?i)(api[_-]?key|secret|token|passwd|password|auth|credential)`), extracted via `jstier2`. This is *far* stronger than raw byte-scanning.
- **Charset + length + entropy triple gate** (base64 ≥ ~4.5, hex ≥ ~3.0, min length ~20) tuned to suppress UUID/SHA/asset-hash shapes.
- **Allowlist known-benign shapes** (UUID v4, git SHA-1/256, common CDN asset-hash patterns) — mirrors gitleaks' global allowlist/stopwords.
- **`secretscan` output labels entropy hits `Tentative`/`Degraded` distinctly** from provider `Firm` — never conflated.

| Feature | Category | Complexity | EvoCrawl dependency |
| --- | --- | --- | --- |
| Assignment-context-gated entropy scan (Tentative) | **Table stakes** (a scanner without generic catch feels blind) | MED | `jstier2` AST assignment extraction + a pure-Rust Shannon-entropy fn (~10 LOC, no crate) |
| Charset/length triple-gate + benign-shape allowlist | **Table stakes** (the FP control that makes entropy usable) | MED | `regex` (default) |
| Tunable thresholds (`--secret-entropy-min`, `--secret-min-len`) | **Differentiator** | LOW | CLI/config |
| Firm-from-entropy-alone | **Anti-feature** (structurally impossible; entropy ≠ secrecy) | — | — (honesty violation) |

---

## AXIS 3 — Source contexts & location classification

Where a hit sits is a first-class signal for both **confidence** and **severity**. The crawler already holds each of these; the family must model a **body-location taxonomy** (a NEW location concept, distinct from the injection-input `Locus` in `candidate.rs`):

| Source context | How reached (already fetched) | Signal it adds | Complexity |
| --- | --- | --- | --- |
| **External JS bundle** (`<script src=…>` fetched) | Tier-2 oxc already parses these | Most common real leak site; a secret in a *third-party* vendor bundle vs a *first-party* app bundle changes actionability | LOW (reuse `jstier2`) |
| **Inline `<script>`** (in the HTML doc) | HTML already fetched | Very high-signal — a secret the app author hardcoded into the page | LOW-MED (HTML script-block extraction → oxc) |
| **JSON / config API response** | Response body already fetched | Config/`.env`-style leakage; `serde_json` walk of keys→string values, assignment context is the JSON key itself | MED (`serde_json`, default) |
| **HTML attributes / comments** | HTML already fetched | `data-*` attrs, `<!-- … -->` dev comments frequently carry tokens & internal URLs | MED (HTML attr/comment scan) |
| **Sourcemap reference** (`//# sourceMappingURL=`) | The *reference* is in already-fetched JS | A served `.map` re-exposes original source + comments; flag the reference (fetching it = new egress ⇒ forbidden) | LOW |

**Location classification adds signal three ways:**
1. **Confidence** — a provider match inside a *parsed string literal* (AST) beats one in a minified byte run; an entropy hit under a named JSON key beats a floating blob.
2. **Severity** — first-party inline `<script>` secret > first-party bundle > third-party vendor bundle (may be the vendor's problem) > look-alike in a comment.
3. **Dedup** — the same secret echoed across a bundle + its sourcemap + an API body is ONE finding with multiple locations, not three.

| Feature | Category | Complexity | EvoCrawl dependency |
| --- | --- | --- | --- |
| External-bundle + inline-`<script>` scan via oxc | **Table stakes** | LOW-MED | `jstier2` |
| JSON/config-body key→value scan | **Table stakes** | MED | `serde_json` (default) |
| Location taxonomy in the finding (bundle/inline/api/attr/comment) | **Table stakes** (honest evidence needs *where*) | MED | new body-location model + `report.rs`/`sarif.rs` |
| HTML attribute/comment scan | **Differentiator** | MED | HTML parser (already in crawl) |
| Sourcemap-reference flag (no fetch) | **Differentiator** | LOW | JS/HTML body scan |
| Severity weighting by first-party vs third-party origin | **Differentiator** | MED | crawl-scope host model |
| Fetching the referenced `.map`/lazy chunk to scan it | **Anti-feature** (new egress) | — | — |

---

## AXIS 4 — Redaction & honesty (SEC-02, the hard gate)

SEC-02: a captured secret VALUE must NEVER reach a finding, log, or output. The finding cites **our-side facts only** — provider class, location, matched-format metadata (prefix, length), and a **redacted fingerprint** (e.g. `ghp_****…****` showing prefix + masked middle + a short salted/truncated hash of the value for cross-location dedup, never the value or a reversible slice).

| Feature | Why | Complexity | EvoCrawl dependency |
| --- | --- | --- | --- |
| `Secret` redacted-`Debug` newtype (value never `Display`/`Debug`-printed) | Prevents accidental log/panic leakage at the type level | LOW-MED | extend/mirror the existing redacted-Debug pattern noted in constraints |
| Extend `redact_evidence` for provider-token families (the current key-family scrub predates providers) | Reuse the shipped, tested scrubber; add provider prefixes/JWT/PEM to its family set | MED | `src/detect/race/redact.rs` |
| Redacted fingerprint = prefix + length + provider-class + truncated hash (dedup key, non-reversible) | Actionable evidence without the secret | MED | new fingerprint fn |
| **Firing redaction negative control** (a test that would leak the value if redaction regressed, asserting it does NOT) | Mandatory per LOCK; mirrors prior-milestone firing controls | MED | test harness |
| §9.3 coverage row per provider-class (Firm/Tentative/Degraded/NotObserved) | Honest capability reporting | LOW | `src/capability.rs` |
| New `secret: exposed` finding kind (CWE-798 / CWE-312 / CWE-200) across JSON/NDJSON/SARIF | Output contract | MED | `report.rs` / `crawl.rs` / `sarif.rs` |

All of Axis 4 is **table stakes** — the family cannot ship without it, and SEC-02 is a hard gate.

---

## Feature Dependencies

```
secret: exposed finding (CWE-798/312/200 across JSON/NDJSON/SARIF)
    └──requires──> SEC-02 redaction + redacted fingerprint (race/redact.rs extended)
                       └──requires──> Secret redacted-Debug newtype
    └──requires──> §9.3 per-provider coverage (capability.rs)

Provider-signature oracle (Axis 1)
    └──requires──> regex (DEFAULT — zero graph cost)
    └──enhanced-by──> CRC32 verify (Firm) / STRUCT decode (serde_json, base64)
    └──enhanced-by──> AST candidate extraction (jstier2 oxc)

Entropy heuristic (Axis 2)
    └──requires──> assignment-context extraction (jstier2 oxc)  ← the FP control
    └──requires──> benign-shape allowlist (UUID/SHA/asset-hash)

Location classification (Axis 3)
    └──requires──> AttackSurface body model + jstier2
    └──enhances──> confidence + severity of both Axis 1 & Axis 2 hits

AWS secret-access-key detection ──requires──> Axis-1 AKIA id + proximity corroboration (else FP flood)
Active validation ──conflicts──> passive/zero-egress LOCK (anti-feature)
Sourcemap FETCH ──conflicts──> passive/zero-egress LOCK (fetch is new egress) — only the REFERENCE may be flagged
Firm-from-prefix-only ──conflicts──> honesty contract (Tentative ceiling)
```

### Dependency notes
- **Everything routes through the redaction + fingerprint spine first:** no detector may emit before SEC-02 redaction exists (build it in the substrate phase, like prior families reserved their honesty spine first).
- **The entropy heuristic depends on AST assignment context to be usable:** without the `apiKey = "…"` gate it is an FP factory; `jstier2` is the enabling reuse.
- **AWS secret-key requires proximity to an AKIA id:** a bare 40-char base64 is un-provable; corroboration is the FP boundary.
- **`regex` at zero graph cost is the whole reason this fits the byte-unchanged LOCK:** provider signatures need no new default-graph crate; CRC32/entropy/fingerprint are hand-rolled pure-Rust. Any long-tail need (e.g. a faster multi-pattern matcher) must stay OFF the default graph or be rejected.

## MVP Definition

### Launch with (v21.0 core)
- [ ] **SEC-02 redaction spine** — `Secret` newtype + extended `redact_evidence` + redacted fingerprint + firing negative control. *Essential: hard gate, everything depends on it.*
- [ ] **CRC/STRUCT Firm-capable providers** — GitHub (CRC32 verify), GitLab-routable (CRC32), AWS AKIA/ASIA (+GCP SA-JSON, OpenAI infix, PEM private key, JWT). *Essential: the credible Firm core.*
- [ ] **High-value PREFIX providers (Tentative)** — Google AIza, Stripe, Slack, Twilio, SendGrid, npm, Azure, Anthropic. *Essential: the "usual suspects" completeness bar.*
- [ ] **AST candidate extraction over served JS** (external bundle + inline `<script>`) via `jstier2`. *Essential: the FP-control + differentiator.*
- [ ] **JSON/config-body scan** (`serde_json` key→value). *Essential: config leakage is a top source.*
- [ ] **Assignment-context-gated entropy heuristic (Tentative)** + benign-shape allowlist. *Essential: generic catch, honestly capped.*
- [ ] **`secret: exposed` finding** across JSON/NDJSON/SARIF + §9.3 coverage table. *Essential: output contract.*

### Add after validation (v21.x)
- [ ] **AWS secret-access-key via proximity corroboration** — trigger once AKIA-id detection + AST neighborhood are stable.
- [ ] **Hardcoded internal-endpoint detection** (private IPs / `*.internal` / staging hosts).
- [ ] **HTML attribute/comment scan** + **sourcemap-reference flag**.
- [ ] **First-party vs third-party severity weighting**.
- [ ] **Custom provider signatures** (`--secret-patterns`).

### Future consideration (v22+)
- [ ] **Long-tail provider corpus** (toward secrets-patterns-db breadth) — defer until the curated set proves its FP profile.
- [ ] **Cross-body dedup graph** (same secret across bundle+map+api as one finding, N locations).

## Feature Prioritization Matrix

| Feature | User Value | Implementation Cost | Priority |
| --- | --- | --- | --- |
| SEC-02 redaction spine + fingerprint + firing control | HIGH | MEDIUM | P1 |
| CRC/STRUCT Firm providers (GitHub/GitLab/AWS-id/GCP/OpenAI/PEM/JWT) | HIGH | MEDIUM | P1 |
| High-value PREFIX providers (Tentative) | HIGH | LOW | P1 |
| AST candidate extraction (jstier2 external+inline JS) | HIGH | MED-HIGH | P1 |
| JSON/config-body scan | HIGH | MEDIUM | P1 |
| Assignment-context entropy heuristic (Tentative) | MEDIUM | MEDIUM | P1 |
| `secret: exposed` output (JSON/NDJSON/SARIF) + §9.3 | HIGH | MEDIUM | P1 |
| AWS secret-key proximity corroboration | HIGH | MEDIUM | P2 |
| Hardcoded internal-endpoint detection | MEDIUM | MEDIUM | P2 |
| HTML attr/comment scan + sourcemap-reference flag | MEDIUM | MED | P2 |
| First-party vs third-party severity weighting | MEDIUM | MEDIUM | P2 |
| Custom provider signatures (`--secret-patterns`) | MEDIUM | LOW | P2 |
| Long-tail corpus / cross-body dedup graph | LOW-MED | HIGH | P3 |

**Priority key:** P1 = must have for v21 launch · P2 = should have · P3 = future.

## Competitor Feature Analysis

| Feature | gitleaks | TruffleHog | detect-secrets | EvoCrawl v21 approach |
| --- | --- | --- | --- | --- |
| Scan target | git tree / files | git / files / S3 / etc. | files (pre-commit) | **served HTTP response bodies** (black-box, no repo) |
| Provider corpus | ~150 regex rules | ~800 detectors | ~20 plugins | curated high-value ~20–30, CRC/STRUCT-first, user-extensible |
| Checksum/structural verify | some (regex `entropy` floors) | live-API **verify** | entropy plugins | CRC32/STRUCT self-check ⇒ Firm; **no live verify** (passive LOCK) |
| Active validation | no | **yes (headline)** | no | **anti-feature** — honest `NotObserved`, zero egress |
| Entropy generic catch | yes (per-rule floor) | yes | yes (base64/hex plugins) | assignment-context-gated, Tentative-capped |
| AST-aware extraction | no (line regex) | no | no | **oxc AST string/assignment extraction** (edge) |
| Location/context signal | file+line | file+line | file+line | bundle/inline/api/attr/comment taxonomy + 1st/3rd-party severity |
| Secret in output | redacted/partial | shows verified | hashed baseline | SEC-02 redacted fingerprint (value NEVER emitted), firing control |
| Honesty vocabulary | binary hit | verified/unverified | binary | Firm / Tentative / Degraded / `NotObserved`≠`NotPresent` |

## Honesty-ceiling flags (where Firm/Tentative/Degraded/NotObserved apply)
- **Firm** requires a **self-check that passes**: CRC32 (GitHub, GitLab-routable), embedded-checksum/base32 decode (AWS access-key ID), or STRUCT decode (GCP SA-JSON, OpenAI `T3BlbkFJ` infix, PEM parse, JWT header→JSON). Everything else caps at **Tentative**.
- **PREFIX-only** providers (AIza, Stripe, Slack, Twilio, SendGrid, npm, Azure) ⇒ **Tentative** — distinctive but unverifiable; Firm only via proximity corroboration.
- **Entropy heuristic** ⇒ **Tentative/Degraded** by construction — entropy proves randomness, not secrecy; **never Firm**.
- **AWS secret-access-key** alone ⇒ **Degraded/NotObserved** (indistinguishable base64); **Tentative→Firm** only when paired with an adjacent `AKIA…` id.
- **Active validity** (is the key live?) ⇒ always **`NotObserved`** — never called (passive LOCK); absence of a validity check is never "the key is dead."
- **`NotObserved` ≠ `NotPresent`** everywhere: not finding a provider's secret is not proof the app has none.
- **Anti-features** (active validation, git-history scanning, rotation, raw-secret evidence, sourcemap/chunk fetch) are structurally out of scope — each breaks a LOCKed invariant.

## Sources
- gitleaks default config (auto-generated, exact provider regexes + entropy floors): https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml — rules cited: `aws-access-token`, `gcp-api-key`, `github-pat`/`github-oauth`/`github-app-token`/`github-fine-grained-pat`, `gitlab-pat`, `slack-bot-token`/`slack-user-token`, `stripe-access-token`, `twilio-api-key`, `sendgrid-api-token`, `npm-access-token`, `openai-api-key`, `anthropic-api-key`, `azure-ad-client-secret`, `private-key`, `jwt`/`jwt-base64`, `1password-*`.
- GitHub Engineering — "Behind GitHub's new authentication token formats" (prefix + 30-char entropy + 6-char base62 **CRC32** checksum): https://github.blog/engineering/platform-security/behind-githubs-new-authentication-token-formats/ ; format-update changelog (`ghp_`/`gho_`/`ghu_`/`ghs_`/`ghr_`, charset `[A-Za-z0-9_]`): https://github.blog/changelog/2021-03-04-authentication-token-format-updates/
- AWS IAM — programmatic access / key ID prefixes (`AKIA`=long-term, `ASIA`=STS temp, 20-char ID, 40-char secret): https://docs.aws.amazon.com/IAM/latest/UserGuide/security-creds-programmatic-access.html ; STS `GetAccessKeyInfo`: https://docs.aws.amazon.com/STS/latest/APIReference/API_GetAccessKeyInfo.html ; AWS access-key-ID format (embedded account id + checksum): https://awsteele.com/blog/2020/09/26/aws-access-key-format.html
- GCP IAM — service-account key JSON (`type`/`project_id`/`private_key_id`/`private_key`/`client_email`) + key-detection best practices: https://docs.cloud.google.com/iam/docs/best-practices-for-managing-service-account-keys ; field-pattern detection: https://www.precogs.ai/security/gcp-service-account-detection ; Red Canary GCP SA analysis: https://redcanary.com/blog/threat-detection/gcp-service-accounts/
- GitLab routable-token spec (`<prefix><base64>.<len><crc32>`): gitleaks issue #1655 / PR #1656 (https://github.com/gitleaks/gitleaks/issues/1655) ; GitLab token-info API (prefix `glpat`): https://docs.gitlab.com/api/admin/token/
- TruffleHog detectors (breadth + the live-verify model we forbid): https://github.com/trufflesecurity/trufflehog ; secrets-patterns-db (~1600 regexes, long-tail sizing): https://github.com/mazen160/secrets-patterns-db ; Yelp detect-secrets (entropy Base64/Hex plugins, thresholds): https://github.com/Yelp/detect-secrets
- Grounding (shipped code): `src/detect/mod.rs` (v2 Detector trait + registry), `src/detect/race/redact.rs` (`redact_evidence`, `REDACTED`, `EVIDENCE_MAX=200`, `SENSITIVE_KEYS`), `src/detect/candidate.rs` (`Locus` — injection model, NOT reused for body locations), `src/capability.rs` (§9.3 lattice), `Cargo.toml` (`regex="1.11"` default line 96; `jstier2` DEFAULT feature lines 61-66/159-162; `serde_json`/`base64` availability), `.planning/PROJECT.md` v21 kickoff scope LOCK.

---
*Feature research for: EvoCrawl v21.0 passive secret / credential exposure detection over served content*
*Researched: 2026-07-26*
