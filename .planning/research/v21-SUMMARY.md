# Research Summary — v21.0 Secret / credential exposure detection

**Milestone:** v21.0 — a black-box, **passive** secret-exposure detection family over already-fetched served content.
**Synthesized:** 2026-07-26 (architect, in-band, from `v21-{STACK,FEATURES,ARCHITECTURE,PITFALLS}.md`).
**Overall confidence:** HIGH — every dimension source-cited + grounded against shipped `src/` at HEAD; the two load-bearing facts (zero-new-crate, no-body-retention) independently re-verified by the architect (`cargo tree -e no-dev` sha `a7753795b130`; `report::PageEntry` = url/status/auth_state only).

---

## Headline verdict

A passive secret scanner is the **cleanest invariant fit the project has seen**: it reads bytes the crawler already holds ⇒ **zero new egress** (the one gated `src/detect/harness.rs` is never touched), and it needs **zero new crates** — `regex` (default, Cargo.toml:96), `base64` (default transitively via reqwest/oauth2 — usable via `dep:base64` under the feature at zero graph cost), `serde_json` (default), and the `jstier2` oxc ladder (default) cover everything; entropy + CRC32 + base32/base62 are ~15–40 lines of hand-rolled pure-Rust each. The DEFAULT dep-graph sha `a7753795…` stays byte-unchanged **by construction**.

**BUT** there is exactly **one genuinely-new capability** the prior families never needed, and it is load-bearing:

> ### The pivot: feature-gated in-memory content retention
> The frozen `AttackSurface` handed to the scan **retains no response bodies** (`report::PageEntry` = `{url, status, auth_state}`; `ResponseCtx.body` is dropped after `ladder.run` at `crawl.rs:1760-1785`; inline scripts on `Discovered.scripts` are transient scratch, never serialized). Prior detect families re-fetched through the harness to get content — v21 **cannot** (no egress). So v21 MUST add `#[cfg(feature="secretscan")] AttackSurface.retained_content`, populated in the crawl worker while the body is live, and marked **`#[serde(skip)]`** (NOT `skip_serializing_if`) so a secret-bearing body is **never written to the output file** — SEC-02. Everything else reuses shipped machinery.

---

## Stack additions (zero new crates — verified)

| Need | Tool | Status | Cost |
|---|---|---|---|
| Provider-signature matching | `regex::bytes::RegexSet` (single-pass, linear-time, no ReDoS) | `regex 1.13` ALREADY default (Cargo.toml:96) | zero graph cost |
| JWT/PEM/base32/base62 decode | `base64` (`STANDARD` + `URL_SAFE_NO_PAD`) | `base64 0.22.1` ALREADY in default `-e no-dev` graph (transitive); name via `dep:base64` under `secretscan` like authvuln | zero new crate |
| GCP SA-JSON / JWT-header structural parse | `serde_json` | default | zero |
| JS string-literal + assignment-RHS extraction | `jstier2` oxc AST (extend `jsanalyze.rs::UrlVisitor` walk) | default feature | zero |
| Shannon entropy | hand-rolled `-Σ p·log2 p` (std) | — | zero, no crate |
| CRC32 (GitHub/GitLab-routable/npm), AWS base32 decode, base62 decode | hand-rolled pure-Rust arithmetic (~15–40 LOC each) | — | zero, no crate |

**Explicitly rejected (would add a crate for ~30 lines or break musl):** `crc32fast`, `data-encoding`/`base32`, `pem`, `jsonwebtoken`/`jwt` (pulls crypto for *verification* we must not do), entropy crates, anything `*-sys`/OpenSSL/`aws-lc`/`git2`. `secretscan = []` is a **dep-free umbrella** feature.

---

## Feature set (the credible scanner)

**Firm capability hinges on a self-check** — this is the central honesty decision to LOCK:

- **Firm** = a known provider format whose **structural validator passes**: CRC32 (GitHub `ghp_/gho_/…`, GitLab-routable, npm), embedded-checksum/base32 decode (AWS `AKIA/ASIA` access-key-ID), or STRUCT decode (GCP SA-JSON, OpenAI `T3BlbkFJ` infix, PEM header+base64-body, JWT header→JSON). ~0 FP, offline, zero egress.
- **Tentative** = distinctive **PREFIX-only** providers with no self-check (Google `AIza`, Stripe `sk_live`, Slack `xox*`, Twilio, SendGrid, npm-classic, Azure `Q~` infix, Anthropic). Distinctive but unprovable ⇒ ceiling at Tentative (upgradeable only by **proximity corroboration**, e.g. an AWS 40-char secret-key blob adjacent to an `AKIA…` id).
- **Tentative/Degraded, never Firm** = the **entropy heuristic** for unknown/custom secrets — entropy proves *randomness*, not *secrecy*, by construction.
- **`NotObserved`** (never `NotPresent`) = validity ("is this key live?") — would require active provider-API validation, a LOCKED anti-feature.

> **Honesty reconciliation (LOCK this):** PROJECT.md phrases Firm as "prefix + length + checksum *where defined*"; the honest reconciliation is **Firm ⟺ a self-check passes** (CRC/STRUCT). A bare distinctive prefix is **Tentative**, not Firm. Overclaiming Firm on a prefix-only match is the family's central FP/honesty hazard.

**Table stakes:** SEC-02 redaction spine + redacted fingerprint + firing control; the CRC/STRUCT Firm-capable providers (GitHub/GitLab-routable/AWS-id/GCP-SA/OpenAI/PEM/JWT); the high-value PREFIX providers (Tentative); AST candidate extraction over served JS (external bundle + inline `<script>`); JSON/config-body scan; assignment-context-gated entropy (Tentative) + benign-shape allowlist; `secret: exposed` finding (CWE-798/312/200) across JSON/NDJSON/SARIF + §9.3 coverage.

**Differentiators (some P2/v21.x):** AST-aware extraction (the real edge over line-regex tools); AWS secret-key proximity corroboration; hardcoded internal-endpoint detection (RFC1918/`.internal`/`localhost`/staging); source-context classification (bundle/inline/api/attr/comment) as confidence+severity+dedup signal; sourcemap-*reference* flag (no fetch); first-party vs third-party severity; custom `--secret-patterns`.

**Curated corpus:** high-value ~20–30 providers (CRC/STRUCT-first), user-extensible — NOT the ~1600-entry secrets-patterns-db day one (FP-prone long tail, ROI collapses past ~30).

---

## Architecture integration (all grounded in real code)

- **Plug point (reused verbatim):** the v2 `Detector` trait (`detect/mod.rs:142-176`) + `DetectorRegistry`. `SecretScanDetector::run(candidate, _harness)` is a **legal, strictly-weaker** detector — it ignores the harness and does pure CPU analysis, so the send-monopoly holds *by construction* (`src/detect/secretscan/**` has zero egress tokens; `sec_regression` review03 scan passes; a `_secretscan_bypass_direct_send` firing control ships under `test-bypass` for non-vacuity).
- **Content to `run()`:** add `#[cfg(feature="secretscan")] Locus::RetainedBody { content, content_type, source_kind, origin }` + its `Locus::key()` arm (the established per-family gated-variant idiom — `Locus::JsonBody`/`Header`/`XmlBody`/`ProtoBody`).
- **Content sources:** external JS bundles + inline `<script>` via the Tier-2 oxc walk (extend `jsanalyze.rs::UrlVisitor` `:124-232` to harvest all string literals + assignment RHS); JSON/config bodies scanned as retained raw strings (no AST). `source_kind ∈ {ExternalBundle, InlineScript, ApiJson, ConfigBody}`.
- **Evidence/honesty:** reuse+extend `race/redact.rs::redact_evidence` (`EVIDENCE_MAX=200`, `REDACTED`) with a `redact_secret(matched) -> fingerprint` (provider-class + length + masked ends + a **one-way FNV/SHA digest** — reuse the FNV-1a in `sarif.rs:47-56`; mirrors the v20 `WireTaintMarker.anchor` design: digest never the bytes). `Finding{kind:"secret: exposed", cwe:Some(798|312|200)}` renders **data-driven with zero SARIF code change** (`sarif.rs` dedups rules by `kind`, `cwe_help_uri`/`confidence_str` already handle it). §9.3 via a dedicated `#[cfg(secretscan)] secret_coverage()` hook + `ScanReport.secret_coverage` field (keeps secretscan independent of the `inject`-gated `family_coverage`); widen `capability.rs` module gate to `any(proto, inject, secretscan)`.
- **Feature gating:** `secretscan = []` off-by-default; `default=["jstier2"]` unchanged; new `secretscan` clauses in `banned-dep-gate.sh` (empty graph-delta assertion) + a new `tests/secretscan_cfg_coverage.rs`.

---

## Watch Out For (the load-bearing pitfalls → phase acceptance)

1. **FP explosion** — entropy floods on minified JS/UUID/SHA/base64-images/SRI/chunk-hashes + **documented placeholders** (`AKIAIOSFODNN7EXAMPLE`, `EXAMPLE`, `your-api-key-here`). Defense: Firm(self-check)/Tentative(entropy) split; per-charset entropy floors (base64 ≥4.5, hex ≥3.0) + min-length; a shipped placeholder/stopword/known-example allowlist; assignment-context gating. **Acceptance: a curated FP fixture set (minified bundle, base64 image, UUID, git SHA, AWS example key, docs snippet) yields ZERO findings.**
2. **SEC-02 self-leak** — the scanner holds raw secret material; must never echo it (evidence/fingerprint/log/SARIF snippet; a `secret[..8]` truncation still leaks). Defense: value never carried; one-way hashed fingerprint; `Finding.payload=""`, `request.body=None`; **mandatory FIRING negative control per class** (finding fires AND value provably absent — never a "no finding" tautology). Must land with the **first** emitting phase (v14 MA-5 precedent).
3. **Honesty overclaim** — "matched a prefix" ≠ "live secret." Cap vocabulary at structural (Firm=self-check, never "live/valid/active"); validity row is `NotObserved`; `NotObserved` ≠ `NotPresent`; CWE framing is *exposure*, not *validity*.
4. **`.rodata` cfg-coverage TRAP** — a `const SIGS: &[&str]` corpus inlines into anonymous `.rodata` with no nm symbol ⇒ slips past BOTH the sha gate (graph-blind to intra-crate code) and nm cfg-coverage while changing the default binary. **Rule: the provider corpus + entropy tables MUST be `#[cfg(feature="secretscan")] static` (never a default-path `const`), nm-enrolled in `tests/secretscan_cfg_coverage.rs`, source-diff guarded** (v20 DOMSINK-01↔BUILD-37 resolution).
5. **Performance** — O(patterns×bytes) on multi-MB bundles. Defense: `RegexSet` single pass + confirm-hit-subset; per-body byte cap; char-boundary-safe bounding (`chars().take(cap)`, redact.rs:51 — the v7 multibyte-panic precedent); content-hash dedup of shared vendor bundles; prefer oxc literals over raw full-text.
6. **Dep-graph drift** — a convenience crate sneaks onto the default graph or pulls C/`*-sys`. Defense: prefer already-default building blocks + hand-rolled; gate any new crate `optional`+`dep:` OFF default; verify sha==`a7753795…` + banned-dep N/N + nm cfg-coverage full **before claiming green** (memory: "P62 gates not captured — rerun").
7. **Scope creep into anti-features** — active validation (new egress), git scanning (no repo), rotation. Structurally OUT; send-monopoly + untouched harness prevent (a) by construction.

---

## Design forks to resolve at plan time (surfaced by research)

1. **Content retention shape:** retain full raw body vs oxc-extracted literals only (memory + SEC-02-on-disk tradeoff). *(Recommend: extracted-literals for JS + bounded raw for JSON/config; never the whole body serialized.)*
2. **`Locus::RetainedBody` shared-enum variant vs secretscan-internal candidate carrier.** *(Recommend: shared gated variant — matches the per-family idiom.)*
3. **Firm-from-prefix reconciliation** (already recommended above: Firm ⟺ self-check; PREFIX-only = Tentative) — LOCK in requirements.
4. **Dedicated `secret_coverage()` hook vs widening `inject`-gated `family_coverage()`.** *(Recommend: dedicated hook — keeps secretscan off `inject`.)*
5. **regex vs hand-rolled matchers** — regex is zero-cost default + the codebase idiom; hand-roll only the structural validators. *(Recommend: `regex::bytes::RegexSet`.)*

---

## Suggested build order (mirrors v7/v9/v11/v14/v20 shape — foundation + honesty spine first)

1. **Foundation + honesty spine + gates** — `secretscan` feature, module tree, `Locus::RetainedBody`, content-retention capability, SEC-02 redaction/fingerprint spine + firing control, `secret_coverage` hook, cfg-coverage + banned-dep + send-monopoly clauses. Prove default byte-unchanged BEFORE any oracle.
2. **Provider-signature oracle (Firm)** — `RegexSet` corpus (as `static`) + CRC/STRUCT structural validators + provider/example allowlist.
3. **Entropy heuristic (Tentative)** — assignment-context-gated, per-charset floors, benign-shape allowlist.
4. **Source-context classification + AST extraction** — external bundle / inline / JSON-config / (attr-comment differentiator); location as confidence/severity/dedup.
5. **Honest output + SEC-02 proof + close** — `secret: exposed` across JSON/NDJSON/SARIF + §9.3 coverage (validity `NotObserved` row), FP fixture acceptance, determinism, musl release, docs.

*(Exact phase count/split is the roadmap's call; entropy could fold with the oracle, source-classification with output — the roadmap red-team will pressure-test.)*

## Sources
Consolidated from `v21-STACK.md`, `v21-FEATURES.md`, `v21-ARCHITECTURE.md`, `v21-PITFALLS.md` (each fully cited): gitleaks `config/gitleaks.toml` @ master; GitHub/npm token-format blogs (CRC32-base62); AWS IAM docs + awsteele.com (base32/account-id, no CRC); GCP IAM SA-key docs; GitLab routable-token spec; RFC 7519 (JWT) / RFC 7468 (PEM); Yelp/detect-secrets (entropy 4.5/3.0, hashed_secret); trufflesecurity/trufflehog + gitleaks (the live-verify + git-scan anti-features); docs.rs/regex (`RegexSet`, linear-time, `bytes`); shipped `src/detect/{mod,race/redact,candidate,findings,sarif}.rs`, `src/{capability,jsanalyze,ladder,crawl,report}.rs`, `Cargo.toml`; architect `cargo tree`/`PageEntry` verification.

---
*Research summary for v21.0 passive secret / credential exposure detection.*
