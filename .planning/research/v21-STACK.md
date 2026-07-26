# Stack Research

**Domain:** Passive secret / credential exposure detection (black-box DAST, Rust, single-static-musl)
**Researched:** 2026-07-26
**Confidence:** HIGH

> **Bottom line up front.** The v21 `secretscan` family needs **ZERO new default-graph crates and ZERO new crates at all.** Both tools required — `regex` (provider-signature matching) and `base64` (JWT/PEM/checksum decode) — are **already in the DEFAULT dependency graph** (verified below), so using them costs nothing against the `a7753795…` sha or the `nm` cfg-coverage gate. Entropy is pure `std` arithmetic. Every structural validator (AWS base32 decode, GitHub/npm CRC32, base62, JWT/PEM structure) is either free-with-`base64` or trivially hand-rolled — no `crc32fast`, no `data-encoding`, no `*-sys`.

---

## Verified dependency-graph facts (the load-bearing constraint check)

| Fact | Command / source | Result |
| ---- | ---------------- | ------ |
| Default graph sha prefix (must stay byte-unchanged) | `cargo tree -e no-dev \| sha256sum` | `a7753795b130…` ✓ (matches PROJECT lock) |
| `regex` is in the DEFAULT graph | `cargo tree -e no-dev -i regex` | `regex v1.13.0` ← `evocrawl` (direct) **and** `texting_robots v0.2.2` |
| `base64` is in the DEFAULT graph | `cargo tree -e no-dev -i base64` | `base64 v0.22.1` ← `hyper-util` / `reqwest` / `oauth2` (all default) |
| Cargo.toml pin | `Cargo.toml:96` | `regex = "1.11"` (resolves to 1.13.0 in Cargo.lock:2464) |
| `base64` pin | `Cargo.lock:145-149` | `base64 v0.22.1` (transitive; no direct declaration needed) |

**Consequence:** the recommended path adds **no dependency declaration** to `Cargo.toml` and **no crate** to `Cargo.lock`. The default graph, the `a7753795…` sha, and the byte-unchanged binary invariant are all preserved *by construction* — the family only adds `#[cfg(feature="secretscan")]` Rust code that references crates the default binary already links.

---

## Recommended Stack

### Core Technologies

| Technology | Version | Purpose | Why Recommended |
| ---------- | ------- | ------- | --------------- |
| `regex` | 1.13.0 (already default; pinned `"1.11"` at Cargo.toml:96) | Provider-signature corpus matching (prefix/charset/length shapes) | Already linked → zero graph cost. Finite-automata engine, **guaranteed linear-time `O(m·n)`**, NO catastrophic backtracking on hostile bodies (a real DAST concern — we scan attacker-influenced JS). `RegexSet` matches the whole corpus in **one pass** and reports *which* patterns hit. Matches the established EvoCrawl convention (`LazyLock<Regex>` static patterns are used ~12× across `src/detect/**`). |
| `std` (Shannon entropy) | — | Entropy heuristic for unknown/custom secrets ⇒ Tentative/Degraded ceiling | Trivial pure-Rust arithmetic (`- Σ p·log2(p)` over a byte/char histogram). **No crate needed** — confirmed below. |
| `base64` | 0.22.1 (already default, transitive) | JWT segment decode, PEM body decode, GitHub/npm base62-checksum + AWS base32 helpers (or decode-to-verify) | Already linked → zero graph cost. `base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD}` covers JWT (base64url, no pad) and PEM (standard). Pure-Rust, musl-clean. |
| Hand-rolled validators | — (v21 code) | CRC32 (GitHub/npm), base62 decode, AWS base32 account-ID decode | ~40 lines of pure arithmetic each; keeps the "structural self-check WITHOUT calling the provider" logic auditable and in-tree. No `crc32fast`/`data-encoding` dependency. |

### Supporting Libraries

| Library | Version | Purpose | When to Use |
| ------- | ------- | ------- | ----------- |
| `oxc` (`jstier2`, DEFAULT feature) | shipped | Parse served JS bundles → string literals + assignment RHS as candidate sources | Already the Tier-2 ladder. Reuse its AST string extraction as the primary candidate feed (external bundle locus). Do **not** re-parse. |
| `serde_json` | 1.0 (default) | Decode JWT header segment to validate `{"alg":…,"typ":…}`; walk JSON/config response bodies for string candidates | Already default. JWT header-JSON validity is part of the structural Firm check. |
| `scraper` / existing HTML extraction | 0.27 (default) | Locate inline `<script>` / JSON blobs in HTML responses | Already default; reuse for the inline-script locus. |

### Development Tools (gates the family must pass — all already exist)

| Tool | Purpose | Notes |
| ---- | ------- | ----- |
| `cargo tree -e no-dev \| sha256sum` | Prove default graph byte-unchanged | Must still print `a7753795…`. Trivially satisfied — zero new crates. |
| `nm` cfg-coverage gate | Prove `secretscan` symbols absent from the default binary | All new code under `#[cfg(feature="secretscan")]`; expect coverage N/N. |
| `scripts/banned-dep-gate.sh` | Prove no C/`*-sys`/OpenSSL crept in | No new crate ⇒ passes unchanged. |
| `.smtc/analyzers/send-monopoly.yaml` | Prove no new egress | Passive family reads already-fetched bodies; touches **no** `Harness` send path — send-monopoly stays green by construction. |

## Installation

```bash
# No dependency changes. The family is pure code behind an off-by-default feature.
# Cargo.toml [features] gains:  secretscan = []
# (references only regex + base64 + std, all already in the default graph)
#
# Verify the invariant after implementation:
cargo tree -e no-dev | sha256sum   # MUST still start a7753795…
cargo build                        # default binary byte-unchanged
cargo build --features secretscan  # family compiled in
```

---

## Q1 — Provider-signature matching: `regex` vs hand-rolled

**Is the already-default `regex = "1.11"` sufficient for the provider-signature corpus? YES.** Verified against docs.rs/regex 1.13.1.

- **Anchoring:** patterns are unanchored by default; use `^`/`\A`/`$`/`\z` or `\b` word boundaries per-pattern (exactly how the gitleaks corpus is written — e.g. AWS `\b(...)\b`). `is_match_at` respects `\A` only at `start==0`. (docs.rs `RegexSet::is_match` / `is_match_at`.)
- **Byte vs unicode:** `regex::bytes::{Regex, RegexSet}` operate on `&[u8]` with no UTF-8 requirement — **recommended for response bodies**, since minified JS bundles and binary-ish config blobs are not guaranteed valid UTF-8. Unicode classes still available; ASCII-only classes (`[A-Za-z0-9]`) keep the automata small. (docs.rs `regex::bytes` module.)
- **`RegexSet` for scanning many patterns at once:** "A regex set will report the matching regexes using a *single pass through the haystack*. If one has hundreds or thousands of regexes to match repeatedly … a regex set *can* realize huge performance gains." Search is `O(m·n)` (m ∝ set size, n ∝ haystack). **Limitation:** `RegexSet` answers only *does any / which* match — it can **not** extract `Match`/`Captures`. The documented pattern (and our recommendation): `RegexSet::matches()` to learn which provider signatures fired in one pass, then run the individual `Regex` for that provider to extract the candidate span for the structural validator. (docs.rs `RegexSet` §Limitations.)
- **Binary-size / compile implications:** the regex engine + its unicode tables are **already compiled into the default binary** (regex is a default dep). Adding provider patterns is adding *data*, not code — negligible incremental size. Patterns compile at runtime; build one `LazyLock<RegexSet>` (+ a `Vec<Regex>` for extraction) once per process, mirroring the shipped `static … LazyLock::new(|| Regex::new(...))` idiom. No new compile-time cost class.

**Could patterns be hand-rolled (prefix + length + charset) to avoid regex?** Yes — many provider formats are literally `prefix + fixed-length charset run` (AWS `AKIA`+16×`[A-Z2-7]`, Google `AIza`+35×`[\w-]`, GitHub `ghp_`+36×base62, Stripe `sk_live_`+`[A-Za-z0-9]{10,99}`), which a byte scanner can match with a prefix check + a charset/length loop — and that matches EvoCrawl's historical hand-rolled-matcher taste (e.g. the gRPC-Web bounds-checked framing, v10).

**RECOMMENDATION — use `regex` (specifically `regex::bytes::RegexSet`), not hand-rolled matchers.** Rationale:
1. **Zero marginal cost.** regex is already in the default graph and already the codebase convention; hand-rolling saves *nothing* on the dependency/binary invariant (the whole point of hand-rolling would be to avoid a dep — there is no dep to avoid).
2. **Single-pass corpus scan.** `RegexSet` scans ~50-150 provider signatures against each body in one linear pass; a hand-rolled loop would re-implement multi-pattern Aho-Corasick-style prefix dispatch (regex already pulls `aho-corasick`/`memchr` as its literal-prefix accelerators — for free).
3. **Safety.** Linear-time guarantee protects against adversarial response bodies; a naive hand-rolled backtracker would not.
4. **Auditability.** A declarative `(id, prefix-keyword, regex, entropy-floor)` corpus table is far easier to review and extend than bespoke per-provider matcher functions.

Keep hand-rolling **only** for the *structural validators* (Q3), which are arithmetic, not pattern-matching.

---

## Q2 — Entropy: no crate needed

**Confirmed: Shannon entropy + charset/length gating is trivial pure-`std` arithmetic — NO crate.** Compute `H = -Σ (count_i/N)·log2(count_i/N)` over the symbol histogram (`f64::log2` from `std`), gate on min length + charset class. This is the whole implementation; `detect-secrets` and `gitleaks` both do exactly this in-house.

**Standard thresholds used in practice (cite for the honesty ceiling):**

| Charset | Max possible entropy | Common detection floor | Source |
| ------- | -------------------- | ---------------------- | ------ |
| Base64 (64 symbols) | `log2(64) = 6.0` bits/char | **4.5** bits/char | `detect-secrets` `--base64-limit` default 4.5 (PyPI / Yelp/detect-secrets README, range 0.0–8.0) |
| Hex (16 symbols) | `log2(16) = 4.0` bits/char | **3.0** bits/char | `detect-secrets` `--hex-limit` default 3.0 (same source) |
| Per-rule tuned floors | — | 2.0 – 4.0 | gitleaks per-rule `entropy = …` (e.g. GCP `AIza` 4.0, AWS 3.0, Stripe 2.0) — `config/gitleaks.toml` |

**Honesty binding (SEC-02 / capability lattice):** an entropy-only hit has **no validator** → it can never exceed **Tentative/Degraded**. Entropy answers "this string is random enough to *look* like a secret", never "this string *is* a live secret". Reserve **Firm** for signature + passing structural validator (Q3).

---

## Q3 — Structural validators (self-checkable ⇒ Firm, WITHOUT calling the provider)

The Firm/Tentative split hinges on whether a format carries a *self-contained* check. Matrix below; `base64` (already default) or ~40 lines of pure arithmetic covers every "needs decode" case — **no new crate**.

| Provider | Signature (gitleaks canonical) | Self-check available? | Verdict ceiling | Decode/crate need |
| -------- | ------------------------------ | --------------------- | --------------- | ----------------- |
| **GitHub** `ghp_/gho_/ghu_/ghs_/ghr_` + `github_pat_` / **npm** `npm_` | `ghp_[0-9a-zA-Z]{36}`, `github_pat_\w{82}`, `npm_[a-z0-9]{36}` | **YES — CRC32 checksum.** Token = `prefix + entropy + last-6`; last 6 chars are the CRC32 of the entropy portion, **Base62-encoded (zero-padded)**. Verify: `crc32(entropy) == base62_decode(last6)`. | **Firm** (strongest — a real cryptographic self-check) | Hand-roll CRC32 (IEEE poly `0xEDB88320`, 256-entry table or bit-twiddle) + base62 decode over dict `0-9A-Za-z`. **No crate** (`crc32fast` unnecessary). |
| **AWS** `AKIA/ASIA/ABIA/ACCA/A3T…` | `\b((?:A3T[A-Z0-9]\|AKIA\|ASIA\|ABIA\|ACCA)[A-Z2-7]{16})\b` | **PARTIAL — no CRC, but structural decodability.** Body is AWS-flavour base32 alphabet `ABCDEFGHIJKLMNOPQRSTUVWXYZ234567` (5 bits/char), 20 chars total. Keys minted after ~Mar-2019 (`keyid[4] >= 'Q'`) embed a recoverable 12-digit **account ID** via base32-decode + bit-shift (TruffleHog ships this). Self-check = valid prefix + valid base32 alphabet + length 20 + account-ID decodes in-range. | **Firm** (format is unambiguous; account-ID decodability is a strong structural corroborant) — call it Firm-structural, NOT "verified" (we never call STS). | Hand-roll base32 decode (custom alphabet) — ~20 lines. **No crate.** |
| **PEM private key** | `-----BEGIN[ A-Z0-9_-]{0,100}PRIVATE KEY(?: BLOCK)?-----[\s\S]{64,}?KEY-----` | **YES — header/footer match + base64 body decodes.** A `-----BEGIN … PRIVATE KEY-----` block is unambiguous; validate the base64 body decodes cleanly (bounded length). | **Firm** (a private-key block is not a false positive) | `base64::STANDARD.decode` (already default). Optionally hand-roll a length/charset sanity check to stay decode-free. |
| **JWT** | `ey[a-zA-Z0-9]{17,}\.ey[…]\.[…]` | **YES — 3 base64url segments; header decodes to JSON.** Split on `.`, base64url-decode segment[0], parse as JSON, require `alg` (+ typically `typ`). | **Firm-structural** BUT nuance: a JWT is a *token container*, not inherently a secret (it may be a public/expired token). Treat as Firm-format / classify sensitivity by `alg` + location; never overclaim "live credential". | `base64::URL_SAFE_NO_PAD.decode` + `serde_json` (both default). |
| **Google API key** `AIza…` | `\b(AIza[\w-]{35})` (39 total, entropy≥4) | **NO checksum.** Self-check limited to prefix + length 39 + charset `[A-Za-z0-9_-]`. | **Tentative→Firm-format** (prefix `AIza` is highly specific; length+charset exact) — honest label: format-matched, not checksum-validated. Pair with entropy floor 4.0 to cut FPs. | None. |
| **Stripe** `sk_live_/rk_live_/…` | `(?:sk\|rk)_(?:test\|live\|prod)_[A-Za-z0-9]{10,99}` | **NO public checksum.** Self-check = very specific prefix + charset + length. | **Firm-format** for `_live_`/`_prod_` (prefix is unambiguous and non-accidental); `_test_` → downgrade (non-sensitive by design). | None. |
| **Slack** `xoxb-/xoxp-/xapp-/xoxe…` | `xoxb-[0-9]{10,13}-[0-9]{10,13}[A-Za-z0-9-]*`, `xapp-\d-[A-Z0-9]+-\d+-[a-z0-9]+` | **NO public checksum**; multi-segment numeric+alnum structure. | **Firm-format** (prefix + segment structure is specific). | None. |

**Checksum algorithm citations:**
- **GitHub/npm CRC32-in-Base62:** GitHub Blog "Behind GitHub's new authentication token formats" — *"A 32-bit checksum in the last 6 digits of each token… We start the implementation with a CRC32 algorithm, a standard checksum algorithm… then encode the result with a Base62 implementation, using leading zeros for padding."* npm Blog "Announcing npm's new access token format" confirms the identical last-6 CRC32/Base62 scheme. Reference verifier (crc32 over entropy == base62-decode(last6)): `therootcompany/base62-token.js`.
- **AWS base32 / account-ID decode (no CRC):** Aidan Steele, "AWS Access Key ID formats" (awsteele.com, 2020, updated 2024) — alphabet `ABCDEFGHIJKLMNOPQRSTUVWXYZ234567`, 5 bits/char, `keyid[4:12]` encodes the account ID (offset from `QAAAAAAA`), `keyid[13:20]` random; **"there isn't some kind of checksum."** Tal Be'ery's bit-shift decode is what TruffleHog now ships (linked from that post).
- **JWT structure:** RFC 7519 (three base64url parts; header/payload are JSON) — the header-JSON parse is the self-check.
- **PEM:** RFC 7468 (textual encodings; `-----BEGIN … PRIVATE KEY-----` … base64 … `-----END … PRIVATE KEY-----`).

**Base64/PEM decode dependency status — RESOLVED:** `base64 v0.22.1` is **already in the default `cargo tree -e no-dev` graph** (via `hyper-util`/`reqwest`/`oauth2`; Cargo.lock:145). Using it for JWT/PEM decode and (optionally) base32/base62 helpers costs **zero** new default-graph crates. No `data-encoding`, no `pem`, no `crc32fast` required.

---

## Q4 — What NOT to add

| Avoid | Why | Use instead |
| ----- | --- | ----------- |
| `crc32fast` | Would add a crate to satisfy GitHub/npm CRC32 — unnecessary; CRC32 is a 256-entry table or bit-twiddle in ~30 lines. Marginal SIMD speedup is irrelevant at our body sizes. | Hand-rolled `crc32` (IEEE `0xEDB88320`). |
| `data-encoding` / `base32` crate | New crate for AWS base32 (custom alphabet) — hand-roll it (~20 lines); `base64` already covers base64/base64url. | Hand-rolled base32 decode + already-default `base64`. |
| `pem` / `pem-rfc7468` | New crate to parse PEM — we only need header/footer match + base64-body sanity, not full ASN.1. | Regex signature + already-default `base64`. |
| `jsonwebtoken` / `jwt` | Pulls crypto (ring/hmac) for *verification* — verification = signature-checking a token we shouldn't be trusting, and grows the graph. We only need *structural* decode. | Split-on-`.` + already-default `base64` + `serde_json`. |
| `entropy` / `shannon` crates | Entropy is one `for`-loop over a histogram. | `std` arithmetic. |
| Anything `*-sys` / C-linked / OpenSSL (e.g. `openssl`, `libgit2`, `git2`) | Breaks musl-static + banned-dep-gate; git bindings are also an anti-feature (Q5). | Nothing — passive body scan needs none. |
| `reqwest`-based "verify the key" calls / TruffleHog-style live validation | **New egress → violates the passive/read-only FORK-0 lock and send-monopoly.** | Structural validators only (Q3); unverified-by-provider is honestly `NotObserved`, never surfaced as a validation attempt. |

**Confirmed: the recommended path adds ZERO default-graph crates and ZERO crates total.** `regex` + `base64` are already default; everything else is `std` + in-tree arithmetic gated behind `secretscan`.

---

## Q5 — What gitleaks / TruffleHog / detect-secrets use (and what's applicable)

| Tool | Matching model | Verification model | Applicable to our passive black-box scanner? |
| ---- | -------------- | ------------------ | -------------------------------------------- |
| **gitleaks** | Regex corpus + **keyword** pre-filter + optional **Shannon entropy** floor per rule (`config/gitleaks.toml`; blog: *"Regex is almost all you need"*). Detection-only ("a string *looks* like a secret"). | None (no network). | **Directly applicable** — this is essentially our model: `(keyword-prefix, regex, entropy-floor)` corpus over already-fetched bodies. **BUT** gitleaks scans **git history / repo files** — that surface (git-history scanning) is an explicit v21 **anti-feature**; we scan served *response bodies* only. Borrow the corpus + entropy model, not the git-walking. |
| **TruffleHog** | Regex/keyword detectors, **+ AWS-style structural decode** (account-ID from access key). | **Verification-first** — calls the provider API; 200 OK ⇒ "verified", else "unknown" (`trufflesecurity/trufflehog` README). | **Split.** The *structural* knowledge (AWS account decode, checksum awareness) is applicable and feeds our **Firm** verdict. The *live-API verification* is a **new egress + third-party contact = anti-feature** (violates FORK-0 passive lock). We stop at structural self-check; provider-liveness is honestly `NotObserved`. |
| **detect-secrets** (Yelp) | Plugin-based: regex detectors + **Base64HighEntropyString (limit 4.5)** / **HexHighEntropyString (limit 3.0)** + keyword heuristics. | None by default (has optional post-hoc filters). | **Directly applicable** — its entropy defaults (4.5 base64 / 3.0 hex) are our cited thresholds; its no-network stance matches ours. |

**Synthesis for v21:** adopt the **gitleaks/detect-secrets model** — regex corpus + keyword pre-filter + entropy floor — running over already-fetched served bodies, **plus** TruffleHog's *structural* validator knowledge (checksum/format self-checks) to earn **Firm**. **Reject** both of TruffleHog's/gitleaks' headline extras: live-API validation (new egress) and git-history/source-repo scanning — both are LOCKED anti-features. Honest coverage vocabulary: signature + passing structural validator = **Firm**; entropy-only or checksum-less format = **Tentative/Degraded**; provider-liveness never attempted = `NotObserved` (≠ `NotPresent`).

---

## Alternatives Considered

| Recommended | Alternative | When to use alternative |
| ----------- | ----------- | ----------------------- |
| `regex::bytes::RegexSet` corpus | Hand-rolled prefix+charset+length matchers | Only if regex were *not* already default (it is) — hand-rolling would then avoid a dep. Here it avoids nothing and loses single-pass + linear-time safety. Not recommended. |
| `base64` (already default) for decode | Hand-rolled base64/base64url decode | If we wanted to prove *zero* reliance on transitive-only crates. Unnecessary — base64 is a stable default-graph crate; hand-rolling base64 is more error-prone than the arithmetic base32/base62 helpers. |
| Hand-rolled CRC32 | `crc32fast` | Never (adds a crate for 30 lines). |
| Structural self-check ⇒ Firm | Live provider-API verification ⇒ "verified" | **Never** in v21 — it's a locked anti-feature (new egress). A future, explicitly-scoped, opt-in "active validation" milestone only. |

## What NOT to Use

*(see Q4 table — `crc32fast`, `data-encoding`/`base32`, `pem`, `jsonwebtoken`, entropy crates, any `*-sys`/OpenSSL/git bindings, and any verification-by-egress path.)*

## Stack Patterns by Variant

**If the candidate came from a JS bundle (Tier-2 oxc string/assignment):**
- Feed oxc-extracted string literals + assignment RHS into the `RegexSet` corpus; classify locus = external-bundle vs inline `<script>`.
- Because it's the highest-signal source (secrets hardcoded in shipped JS is the canonical exposure).

**If the candidate came from a JSON/config response body:**
- Walk `serde_json::Value` strings (+ raw-body `RegexSet` fallback for non-JSON); classify locus = API-response.
- Because config/`.env`-style JSON is the second canonical exposure and needs structural (not AST) extraction.

**If a signature matches AND a structural validator passes:** emit **Firm** (`secret: exposed`, CWE-798/312/200) with **redacted fingerprint only** (reuse/extend `src/detect/race/redact.rs`; never the raw value — SEC-02 hard gate + firing negative control).

**If only entropy fires (no signature/validator):** emit **Tentative/Degraded** at most; unknown-provider bucket.

## Version Compatibility

| Package | Compatible with | Notes |
| ------- | --------------- | ----- |
| `regex 1.13.0` | already resolved; pin `"1.11"` (Cargo.toml:96) | Pulls `aho-corasick 1.1.4`, `memchr`, `regex-automata 0.4.15`, `regex-syntax 0.8.11` — **all already in the default graph**. `regex::bytes` needs no extra feature. |
| `base64 0.22.1` | transitive via `reqwest`/`hyper-util`/`oauth2` | `general_purpose::{STANDARD, URL_SAFE_NO_PAD}` engines present in 0.22. Do **not** declare it directly (unnecessary; keeps Cargo.toml free of a new line — the graph already carries it). |
| `serde_json 1.0`, `scraper 0.27`, `oxc` (`jstier2`) | all default | Reused as-is for candidate sourcing. |

## Sources

- `cargo tree -e no-dev` (this repo, 2026-07-26) — default graph sha `a7753795b130…`; `regex v1.13.0` and `base64 v0.22.1` both present in the default graph. **HIGH** (direct measurement).
- `Cargo.toml:96` (`regex = "1.11"`), `Cargo.lock:145-149` (`base64 v0.22.1`), `Cargo.lock:2464` (`regex v1.13.0`) — pin/resolution facts. **HIGH**.
- `src/detect/race/redact.rs`, `src/config.rs:19-25` (`Secret` redacted-Debug) — reuse surface confirmed present. **HIGH**.
- docs.rs/regex 1.13.1 — `RegexSet` (single-pass multi-pattern, §Limitations no Captures), `is_match`/`is_match_at` anchoring, `O(m·n)` linear-time, `regex::bytes`. **HIGH**.
- github.blog "Behind GitHub's new authentication token formats" (2021) + InfoQ coverage — CRC32 checksum in last 6 chars, Base62-encoded. **HIGH**.
- github.blog "Announcing npm's new access token format" (2021) — npm identical last-6 CRC32/Base62. **HIGH**.
- `therootcompany/base62-token.js` (GitHub) — reference `crc32(entropy)==base62_decode(last6)` verifier + Base62 dict `0-9A-Za-z`. **HIGH**.
- awsteele.com "AWS Access Key ID formats" (2020, upd. 2024) — base32 alphabet `A-Z2-7`, account-ID embedding, **no CRC checksum**, TruffleHog ships Tal Be'ery's bit-shift decode. **HIGH**.
- `config/gitleaks.toml` (gitleaks master, fetched 2026-07-26) — canonical provider regexes + per-rule `entropy` floors + keyword model: AWS `\b((?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16})\b` (e3), GCP `\b(AIza[\w-]{35})` (e4), GitHub `ghp_[0-9a-zA-Z]{36}` (e3) / `github_pat_\w{82}`, npm `npm_[a-z0-9]{36}`, Stripe `(?:sk|rk)_(?:test|live|prod)_[a-zA-Z0-9]{10,99}` (e2), JWT `ey…\.ey…\.…` (e3), PEM `-----BEGIN…PRIVATE KEY…-----`, Slack `xoxb-…`/`xapp-…`. **HIGH**.
- Yelp/detect-secrets README + PyPI — `--base64-limit` default **4.5**, `--hex-limit` default **3.0** (range 0.0–8.0, Shannon). **HIGH**.
- trufflesecurity/trufflehog README + comparison writeups (rafter.so, jit.io, secrails.com) — verification-first (200 OK ⇒ verified) vs gitleaks detection-only (regex+keyword+optional entropy). **HIGH** (multi-source corroborated).
- RFC 7519 (JWT structure), RFC 7468 (PEM textual encoding) — structural self-check basis. **HIGH**.

---
*Stack research for: passive secret/credential exposure detection (v21.0, EvoCrawl)*
*Researched: 2026-07-26*
