# v16.0 Research — FEATURES: HTTP/2 desync taxonomy, black-box detectability, and safety

**Dimension owner:** R_Features
**Scope:** For each h2-desync technique in the milestone scope, document (1) the frame/header manipulation it requires and whether it needs *malformed* framing, (2) the black-box **detection** (not exploitation) signal, (3) how to detect it **safely** (no victim poisoning / no DoS), and (4) a per-technique verdict on whether a **safe black-box oracle through EvoCrawl's one gated `reqwest` client is plausible**.
**Cross-refs:** STACK.md (R_Stack) owns the exact `h2`/`reqwest` API surface; this file cites R_Stack's source-verified findings inline. ARCH.md owns the `Harness`/`Locus` wiring. PITFALLS.md owns operational traps.

---

## 0. TL;DR verdict table

| Technique | Needs malformed framing? | Reachable via reqwest `http2`? | Safe black-box DETECTION oracle plausible? | Recommended §9.3 status |
|---|---|---|---|---|
| **h2.CL** (Content-Length ≠ DATA length) | YES | **NO** — reqwest derives CL from body; can't emit contradiction | No (needs raw codec to emit the contradiction) | **Unavailable** (h2-desync via CL) |
| **h2.TE** (smuggle `transfer-encoding`) | YES | **NO** — `h2` HARD-REJECTS connection-specific headers | No (client refuses to send TE) | **Unavailable** |
| **h2 header-name / value CRLF injection** | YES | **NO** — `http` crate rejects CR/LF/colon before `h2` | No | **Unavailable** |
| **Pseudo-header / request-line injection** (`:path`×2, junk `:method`, `:scheme` abuse) | YES | **NO** — pseudo-headers derived from `Request`, not settable | No | **Unavailable** (with one narrow exception, see §5) |
| **h2→h1 downgrade *observation*** (differential, not smuggling) | NO | **YES** — well-formed h2 vs h1 requests | **Partial** — detects downgrade + divergence, NOT a confirmed vuln | **DiscoveryOnly / Degraded** |
| **Hidden-h2 / ALPN-mismatch discovery** | NO | **YES** — `http2_prior_knowledge()` | **YES** — well-formed probe | **Supported (DiscoveryOnly)** |
| **CONTINUATION-flood** (CVE-2024-27316 class) | YES (frames w/o END_HEADERS) | **NO** — `h2` always sets END_HEADERS; can't stream raw CONTINUATION | No — *and* actively probing = a DoS | **Unavailable** (observe-only) |
| **Rapid-reset** (CVE-2023-44487) | NO (spec-compliant frames) but requires a **flood** | Partially (drops → RST_STREAM) but **not at attack rate / not safely** | No — the only positive signal *is* the flood | **Unavailable** (observe-only) |

**Headline finding (HIGH):** Of the six named desync techniques, **five require capabilities the single gated `reqwest`→`hyper`→`h2` client structurally cannot or must-not produce**. Only *well-formed differential probing* (hidden-h2 discovery + h2-vs-h1 comparison) survives the one-client invariant, and that yields **discovery/behavioral signal, not a confirmed smuggling verdict**. The milestone as scoped ("black-box h2 request-smuggling/desync DETECTION oracle suite") must reshape toward honest `DiscoveryOnly`/`Degraded`/`Unavailable` statuses for the smuggling families — see §7.

---

## 1. The feasibility wall — why a well-behaved h2 client cannot smuggle

James Kettle states the wall directly in the foundational paper. Building the 2021 attacks required a **from-scratch HTTP/2 stack**, because:

> "Existing libraries don't give users the essential ability to send malformed requests. This rules out curl, too." … "HTTP/2's binary format means you can't use classic general-purpose tools like netcat and openssl."
> — *HTTP/2: The Sequel is Always Worse*, PortSwigger Research, 2021 (https://portswigger.net/research/http2) — **HIGH**

His Turbo Intruder h2 engine performs deliberate character remapping (`^→\r`, `~→\n`, `` ` ``→`:`) specifically to bypass the client-side validation that normal libraries enforce — i.e. the whole point of the tooling is to *emit forbidden bytes* a compliant stack won't. `reqwest`/`hyper`/`h2` is a compliant stack.

### 1.1 What the RFC makes "malformed" (client MUST NOT generate)

RFC 9113 (HTTP/2, June 2022, https://www.rfc-editor.org/rfc/rfc9113.html) — **HIGH**:

- **§8.1.1 (Malformed Messages), lines ~2476–2479:** "A request or response is also malformed if the value of a content-length header field does **not equal the sum of the DATA frame payload lengths** that form the content." → the h2.CL contradiction is *malformed by definition*.
- **§8.2.2 (Connection-Specific Header Fields), lines ~2576–2581:** "An endpoint **MUST NOT generate** an HTTP/2 message containing connection-specific header fields. This includes … **Transfer-Encoding** … Any message containing connection-specific header fields **MUST be treated as malformed**." The sole exception: `TE`, which "MUST NOT contain any value other than `trailers`." → h2.TE is *malformed by definition*.
- **§8.2.1 (Field Validity), lines ~2514, 2522–2524:** field names "MUST be converted to lowercase"; messages "that contain prohibited characters" (CR, LF, NUL, etc.) are malformed. → CRLF / colon / uppercase header-name injection is *malformed by definition*.
- **§8.3 (Pseudo-Headers), lines ~2636–2651:** "undefined or invalid pseudo-header fields" → malformed; "The same pseudo-header field name MUST NOT appear more than once … MUST be treated as malformed." → `:path`×2 and bogus pseudo-headers are *malformed by definition*.

### 1.2 What the `h2`/`http`/`reqwest` stack enforces (source-verified by R_Stack, h2 v0.4.14)

- **(a) Connection-specific headers — HARD REJECT.** `h2` `src/proto/streams/send.rs:81–97` `check_headers` returns `UserError::MalformedHeaders` if the `HeaderMap` contains `connection` / `transfer-encoding` / `upgrade` / `keep-alive` / `proxy-connection`, or a `te` header ≠ `"trailers"`. Runs on **every** `send_headers`. → **h2.TE is walled at the client.** — **HIGH**
- **(b) CRLF / control chars / colons in names or values — rejected UPSTREAM by the `http` crate**, before bytes ever reach `h2`. I independently confirmed `http::HeaderValue` (`hyperium/http`, `src/header/value.rs`): `from_str` permits only visible ASCII 32–127; `from_bytes` permits 32–255 **excluding 127**, so **CR (0x0D), LF (0x0A), NUL are rejected**; `HeaderName` rejects `:` and non-token chars. `reqwest`/`hyper` never hand raw bytes to `h2`. → **CRLF/header-name injection is walled upstream.** — **HIGH**
- **(c) Pseudo-headers are DERIVED, not settable.** `h2` client builds `:method`/`:path`/`:scheme`/`:authority` from the `http::Request` method+URI (`Pseudo::request`, `convert_send_message`); you cannot insert a `:`-prefixed `HeaderName` (the `http` crate rejects the name). → **no duplicate/injected pseudo-headers.** — **HIGH**
- **(d) Content-Length vs DATA — codec permits, public API does not.** `h2` does **not** validate CL-vs-DATA on the *send* path (content-length tracking is receive-only: `src/proto/streams/recv.rs`, `dec_content_length`). **However**, `reqwest`/`hyper` derive `content-length` from the body you hand them and stream exactly those bytes; the `reqwest` public API gives no way to set a CL header that disagrees with a fixed body. → **h2.CL is NOT reachable through the reqwest surface** even though the raw codec wouldn't stop it; it needs a raw `h2`/codec egress. — **MEDIUM-HIGH** (nuance: a future raw-`h2` chokepoint *could* do it; the plain client cannot.)

**Consequence:** every technique whose detection signal depends on the target actually *desynchronising on a malformed downgrade* is unreachable through the one gated client. This is not a tuning gap — it is enforced at three independent layers (`http` type constructors, `h2::check_headers`, and `hyper`'s body→CL derivation), each of which EvoCrawl's invariants forbid us from forking around.

---

## 2. h2.CL — Content-Length contradicting the DATA-frame length

**1. What it is / framing.** Front-end speaks h2, downgrades to h1 for the back-end. Attacker sends an h2 request carrying `content-length: 4` but a DATA payload far longer (e.g. `abcdGET /n HTTP/1.1\r\nHost: evil…`). The compliant front-end derives length from the h2 DATA frame and forwards everything; a back-end that trusts the (wrong) CL stops early, treating the remainder as a **new** pipelined request — an arbitrary prefix on the next connection user's request. Kettle's Netflix case study (CVE-2021-21295, Netty/Zuul, $20k). **Requires malformed framing** (CL ≠ DATA length, RFC 9113 §8.1.1). — **HIGH**

**2. Black-box detection signal.** PortSwigger's scanner uses the **timeout-differential** technique adapted from H1 desync (https://portswigger.net/research/http-desync-attacks-request-smuggling-reborn#detect): send a request whose *claimed* body length exceeds what is delivered so the back-end blocks waiting for the "rest" of the body → your own request hangs to a timeout, while a control request returns promptly. The differential (probe times out, control does not) indicates a length disagreement. The safe **confirmation** signal Kettle gives for the downgrade family: *"If you see HTTP/1 headers in an HTTP/2 response body, you've just found yourself a desync"* — a self-observed reflection, no third party involved. — **HIGH**

**3. Safety.** Active smuggling probing is **dangerous**: a real smuggle prefix on a shared front-end→back-end connection poisons the *next* victim's request (cross-user redirect/credential theft, or cache poisoning that persists). Safe-by-construction detection must (i) use the **timeout technique** (a length *disagreement* hangs *your own* connection — no prefix is delivered to anyone), or (ii) the **self-referential tunnelling confirmation** (smuggle a request to *yourself* on a non-reused/one-to-one connection and look for h1 headers in *your* h2 response body), never a live redirect/`Set-Cookie` prefix; and must be **bounded** (small fixed probe count) and **destructive-gated** (`--allow-destructive`). Even the safe timeout probe can briefly hold a back-end socket, so it belongs behind the gate. — **HIGH**

**4. Verdict.** A *safe* oracle design exists in principle (timeout-differential, single-connection, no live prefix), **but it cannot be built on the one gated client** because emitting a CL that contradicts the DATA length needs raw codec control that `reqwest` structurally denies (§1.2d). → **Unavailable** through the one client; would need a second/raw egress stack that the EvoCrawl invariant forbids. **Confidence: HIGH** that it's malformed-framing-bound; **MEDIUM-HIGH** on the exact reqwest-can't-emit-CL nuance (deferred to STACK.md).

---

## 3. h2.TE — smuggling `transfer-encoding` across the downgrade

**1. What it is / framing.** Front-end accepts `transfer-encoding: chunked` in an h2 request (violating RFC 9113 §8.2.2), downgrades it to h1, and the back-end honours TE over the front-end-inserted CL → CL.TE-style desync. Kettle's AWS ALB / Verizon `id.b2b.oath.com` ($7k), AOL/Athena ($10k), Imperva Cloud WAF case studies. Variants: **request-header-injection** (`\r\n` inside a header value to inject `Transfer-Encoding`, Netlify/`start.mozilla.org`), **header-name injection** (colon in name), **request-line injection** (space in `:method`). **All require malformed framing** — either a forbidden connection-specific header, or forbidden CR/LF/colon/space bytes. — **HIGH**

**2. Black-box detection signal.** Same timeout-differential and "h1-headers-in-h2-body" confirmation as §2; the distinguishing probe is that the desync is driven by a `transfer-encoding`/`\r\n`-injected header rather than a short CL. — **HIGH**

**3. Safety.** Identical hazard profile to h2.CL (cross-user prefix poisoning). Same safe-by-construction requirements: timeout / self-referential only, bounded, destructive-gated. — **HIGH**

**4. Verdict.** **Unavailable** through the one client. `h2::check_headers` (send.rs:81–97) hard-rejects `transfer-encoding` and any connection-specific header on every send, and the `http` crate rejects the `\r\n`/colon/space needed by the injection variants (§1.2a/b). There is *no* well-formed request that expresses h2.TE. **Confidence: HIGH.**

---

## 4. h2→h1 downgrade — *observation* (the one that survives, weakly)

**1. What it is / framing.** "Downgrading" itself is not an attack — it is the front-end behavior (terminate h2, re-emit h1 to back-end) that *enables* h2.CL/h2.TE. Whether a target downgrades is observable with **entirely well-formed** requests: send the same logical request over h2 and over h1 and compare. No malformed framing needed. — **HIGH**

**2. Black-box detection signal.** (a) **Protocol-support divergence:** does the origin answer h2 at all (ALPN / prior-knowledge)? (b) **Response divergence:** h2 and h1 for the same path returning materially different status/headers/timing can hint at distinct front-end paths or a downgrading intermediary. (c) Reflected artifacts of downgrading (e.g. a `via`/`x-forwarded`/server-banner delta). These are **fingerprints of a downgrading topology**, i.e. *attack-surface presence*, **not** proof of a smuggling parser discrepancy. — **HIGH** that it is observable; **HIGH** that it does **not** confirm a vuln.

**3. Safety.** Fully safe: well-formed requests, read-only, no smuggling, no victim interaction. No destructive gate required for the pure-differential probe. — **HIGH**

**4. Verdict.** **DiscoveryOnly / Degraded** — plausible and safe on the one client, but honest scope is "this origin speaks h2 and appears to downgrade / diverges h2-vs-h1," never "this origin is smuggleable." Confirming the actual desync needs §2/§3 malformed framing, which is walled. **Confidence: HIGH.**

---

## 5. Header-name / pseudo-header / request-line injection & `:scheme` abuse

**1. What it is / framing.** HTTP/2's binary HPACK framing lets a raw client place bytes HTTP/1 forbids: colons in header names (`foo: bar\r\ntransfer-encoding`→name-split), newlines in values, spaces in `:method` (Apache `mod_proxy` request-line injection, CVE-2021-33193), multiple `:path`, and **`:scheme` prefix injection / SSRF** (Netlify `start.mozilla.org` — `:scheme: http://…?` to override the constructed URL). **All require malformed/forbidden framing.** — **HIGH**

**2. Black-box detection signal.** Reflected-injection or path/host divergence (e.g. an injected `:scheme` showing up unencoded in a `Location` header). — **HIGH**

**3. Safety.** Mixed: `:scheme`-based SSRF/prefix-injection can reach internal targets (dangerous); reflected-header probes are milder but still smuggling-adjacent. Would require destructive gate. — **MEDIUM**

**4. Verdict.** **Unavailable** through the one client. Header-name/value byte injection is walled by the `http` crate (§1.2b); duplicate/bogus pseudo-headers are walled because pseudo-headers are derived, not settable (§1.2c). **Narrow exception worth flagging to ARCH:** the *value* of a legitimate pseudo-header is partly attacker-controlled through the URI — `reqwest` builds `:path`/`:authority` from the request URL, so **unusual-but-valid** `:path`/`:authority` values (e.g. weird but `http`-crate-accepted path bytes) are emittable. This is *not* pseudo-header **injection** (no second `:path`, no `:scheme` override, no forbidden bytes) — it is at most a low-value "does the origin mishandle an odd valid path/authority" discovery probe, `DiscoveryOnly` at best. The `:scheme://` SSRF trick specifically is **not** reachable (`:scheme` is derived from the URL scheme, not free-form). **Confidence: HIGH** on the wall; **MEDIUM** on the exact reach of URI-derived path/authority oddities (defer to STACK.md).

---

## 6. CONTINUATION-flood (CVE-2024-27316 class) and Rapid-Reset (CVE-2023-44487)

These two are **DoS**, not smuggling, and are doubly out of reach: infeasible to *emit* through the client **and** unsafe to *actively probe* black-box.

### 6.1 CONTINUATION-flood

**1. What it is / framing.** CERT/CC **VU#421644** (2024-04-03, reporter **Bartek Nowotarski**, https://kb.cert.org/vuls/id/421644): many h2 stacks don't bound the number of `CONTINUATION` frames in a single stream. An attacker opens a HEADERS frame **without the END_HEADERS flag** and streams `CONTINUATION` frames endlessly; the server keeps decoding/HPACK-Huffman-processing them (RFC 9113 §4.3 requires receivers to decompress even discarded field blocks — lines ~613–616), causing OOM or CPU exhaustion. Umbrella of CVE-2024-27316 (Apache httpd/nghttp2, "endless continuation frames," CVSS 7.5, https://nvd.nist.gov/vuln/detail/CVE-2024-27316), CVE-2023-45288 (Go `net/http`, CPU), CVE-2024-27983 (Node.js), CVE-2024-27919/CVE-2024-30255 (Envoy), CVE-2024-28182 (nghttp2), CVE-2024-2653 (amphp), CVE-2024-31309 (ATS), CVE-2024-2758 (Tempesta). **Requires raw framing:** a HEADERS field block that never sets END_HEADERS plus a controlled stream of CONTINUATION frames. — **HIGH**

**2. Detection signal.** CERT explicitly warns detection is hard because "the HTTP request is not properly completed … Analysis of raw HTTP traffic may be necessary." A black-box positive signal would be *server memory/CPU degradation or connection death under an incomplete-header flood* — i.e. you only learn it's vulnerable by (nearly) DoSing it. — **HIGH**

**3. Safety.** Inherently unsafe to actively probe: the "probe" *is* the DoS. There is no bounded, non-abusive variant that yields a positive signal (a few CONTINUATION frames prove nothing; the vuln manifests only at flood scale). — **HIGH**

**4. Verdict.** **Unavailable / observe-only.** `h2` always terminates a field block with END_HEADERS and does not expose raw CONTINUATION emission, so the client can't even form the probe (§1.2c framing is codec-owned); and even with a raw stack, safe-by-construction is impossible. Best EvoCrawl can honestly do is **passive fingerprinting** (server/version banners known-vulnerable) → `NotObserved`/`DiscoveryOnly` at most. **Confidence: HIGH.**

### 6.2 Rapid-Reset

**1. What it is / framing.** CVE-2023-44487 (CVSS 7.5, `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H`, https://nvd.nist.gov/vuln/detail/cve-2023-44487). Client opens a stream (HEADERS), sends the request, then immediately `RST_STREAM` — the stream leaves the concurrency count the instant the reset is sent (RFC 9113 §5.1.2: only `open`/`half-closed` streams count; §6.4 `RST_STREAM` → `closed` immediately, no round trip), so the client churns unbounded requests while never exceeding `SETTINGS_MAX_CONCURRENT_STREAMS`. Server does full per-request work (alloc, HPACK decode, route, dispatch to backend) that the reset doesn't refund → 398M rps at Google with a 20k-node botnet (Google Cloud / Cloudflare 2023 writeups). **Every frame is spec-compliant** — the abuse is the *rate/pattern*, not malformation. Variants: batched cancellation; and the non-cancelling excess-stream variant. Follow-on **MadeYouReset** (CVE-2025-8671, Aug 2025) provokes *server*-sent resets. — **HIGH**

**2. Detection signal.** The only positive signal is behavioral under load: does the server tear the connection (`GOAWAY` + TCP close) after an abusive reset pattern, or does it keep accepting churn? Confirming "vulnerable" means demonstrating the unbounded-work asymmetry — i.e. running the attack. A low-rate "send N resets, watch for GOAWAY" is a **weak, ambiguous fingerprint** (absence of GOAWAY at low volume ≠ vulnerable; presence of GOAWAY = *patched*), not a vuln oracle. — **HIGH**

**3. Safety.** Actively probing at any signal-bearing rate **is** the DoS. Even a modest reset burst on a shared/production origin is abusive and violates EvoCrawl's read-safe default. Rapid-reset detection **must not flood**, and without flooding there is no confirmatory signal. — **HIGH**

**4. Verdict.** **Unavailable / observe-only.** Through `reqwest`, dropping a request future *may* cause `h2` to emit a `RST_STREAM`, but there is no supported way to drive it at attack rate on the one gated client, and doing so would breach the safety invariant regardless. Honest capability: passive version fingerprinting only → `NotObserved`. **Confidence: HIGH.**

---

## 7. What IS feasible and safe through the one gated client

Only two capabilities survive both the framing wall and the safety invariant, both **well-formed and read-safe**:

1. **Hidden-h2 / ALPN-mismatch discovery** — send an h2 **prior-knowledge** request regardless of ALPN advertisement (Kettle: *"simply ignore the ALPN and try to send an HTTP/2 request regardless … `curl --http2 --http2-prior-knowledge`"*). `reqwest` exposes `ClientBuilder::http2_prior_knowledge()` for exactly this. A single well-formed probe reveals servers that speak h2 without advertising it — real, previously-hidden attack surface. → **Supported (DiscoveryOnly)**, no destructive gate. — **HIGH** (reqwest API is well-documented; defer exact call to STACK.md).

2. **h2-vs-h1 differential** (§4) — compare the same well-formed request over h2 and h1 to fingerprint a downgrading topology and surface behavioral divergence. → **DiscoveryOnly / Degraded**, no destructive gate. — **HIGH**

Both are genuinely useful DAST outputs ("this origin exposes an undocumented h2 endpoint" / "this origin downgrades h2→h1 and diverges, so it *may* carry h2.CL/h2.TE — manual raw-framing follow-up warranted"), but neither is a **confirmed smuggling** finding. Each must still ship with a **firing negative control** (per the §9.3 invariant): a target known *not* to speak h2 / *not* to downgrade must produce the negative verdict.

---

## 8. Safety doctrine synthesis (applies if a raw-framing egress is ever added)

If the project ever revisits a raw `h2` codec (explicitly against the current single-chokepoint invariant — flagged here, not recommended), the smuggling oracles MUST be **safe-by-construction**:

- **Timeout-differential, not prefix-delivery.** Detect a length/parser disagreement by making *your own* connection hang, never by delivering a live prefix to a shared connection. (Kettle's adapted H1 timeout technique.)
- **Self-referential confirmation.** Confirm via "HTTP/1 headers appearing inside *my* HTTP/2 response body" (Kettle tunnelling confirmation) or a **canary** smuggled to yourself — never a redirect/`Set-Cookie`/cache-poisoning prefix aimed at third parties.
- **Single-connection / non-reused scope.** Prefer targets/probes where the front-end does not reuse the back-end connection across users, eliminating cross-user blast radius. Smuggle an **invalid** trailing request so the back-end closes the connection, avoiding accidental response-queue poisoning (Kettle: *"Smuggling an invalid request also makes the back-end close the connection, avoiding … accidental response queue poisoning"*).
- **Bounded probe counts + destructive gate.** All smuggling/desync probes are DANGEROUS → behind `--allow-destructive`, with a hard cap on probe count and rate.
- **DoS families are never actively probed.** CONTINUATION-flood and rapid-reset are observe-only regardless of egress capability; passive version fingerprinting is the ceiling.

---

## 9. Recommended §9.3 capability-lattice mapping for v16

| Family | Status | Rationale (one line) |
|---|---|---|
| Hidden-h2 / ALPN-mismatch | **Supported** (DiscoveryOnly) | Well-formed prior-knowledge probe; safe; real surface. |
| h2→h1 downgrade fingerprint | **DiscoveryOnly** / **Degraded** | Well-formed differential; flags topology, not a confirmed vuln. |
| h2.CL desync | **Unavailable** | Needs CL≠DATA malformation; reqwest can't emit. |
| h2.TE desync | **Unavailable** | `h2::check_headers` hard-rejects connection-specific headers. |
| Header/pseudo/request-line injection | **Unavailable** | `http` crate + derived pseudo-headers wall all forbidden bytes. |
| CONTINUATION-flood | **Unavailable** (passive-only → NotObserved) | Needs raw CONTINUATION w/o END_HEADERS; probing = DoS. |
| Rapid-reset / MadeYouReset | **Unavailable** (passive-only → NotObserved) | Spec-compliant but signal requires a flood; unsafe. |

**Milestone-reshape recommendation (HIGH confidence):** The scoped "black-box h2 request-smuggling/desync DETECTION oracle suite" cannot be delivered as *confirmed-vuln oracles* under the one-gated-client + read-safe invariants. Deliver instead: (1) a real, tested **hidden-h2 discovery** capability (`Supported`); (2) an **h2-vs-h1 downgrade-divergence** discovery capability (`DiscoveryOnly`/`Degraded`); (3) **honest `Unavailable`** statuses for h2.CL, h2.TE, header/pseudo injection, CONTINUATION-flood, and rapid-reset, each with a one-line "requires raw h2 framing / would breach read-safe invariant" justification and (where applicable) passive version-fingerprint `NotObserved` notes. This mirrors the v14 precedent (HTTP/2 last-byte-sync races REJECTED to preserve the single chokepoint) and the v10 `import=Degraded / mutate=PolicyBlocked` honesty pattern.

---

## 10. Sources

- James Kettle, *HTTP/2: The Sequel is Always Worse*, PortSwigger Research, Aug 2021 — https://portswigger.net/research/http2 (case studies, tooling wall, downgrade/tunnelling detection). **HIGH**
- James Kettle, *HTTP Desync Attacks: Request Smuggling Reborn* — https://portswigger.net/research/http-desync-attacks-request-smuggling-reborn#detect (timeout-based detection technique). **HIGH**
- RFC 9113 *HTTP/2* (Jun 2022) — https://www.rfc-editor.org/rfc/rfc9113.html — §8.1.1 malformed/CL≠DATA, §8.2.1 field validity, §8.2.2 connection-specific headers, §8.3 pseudo-headers, §5.1.2 stream concurrency, §6.4 RST_STREAM, §6.10 + §4.3 CONTINUATION/decompression. **HIGH**
- CVE-2023-44487 (Rapid Reset) — https://nvd.nist.gov/vuln/detail/cve-2023-44487; Google Cloud & Cloudflare 2023 technical breakdowns (via https://blog.crawlex.net/blog/http2-rapid-reset-attack/, sources section). **HIGH**
- CERT/CC VU#421644 *HTTP/2 CONTINUATION frames … DoS* (Nowotarski, 2024-04-03) — https://kb.cert.org/vuls/id/421644; CVE-2024-27316 — https://nvd.nist.gov/vuln/detail/CVE-2024-27316. **HIGH**
- MadeYouReset (CVE-2025-8671, Aug 2025) — Cloudflare writeup (via crawlex sources). **MEDIUM** (secondary source).
- `hyperium/http` `src/header/value.rs` — HeaderValue byte validation (self-verified). **HIGH**
- `h2` v0.4.14 `src/proto/streams/send.rs:81–97` `check_headers`, `src/proto/streams/recv.rs` content-length, `Pseudo::request` / `convert_send_message` — connection-header reject, recv-only CL tracking, derived pseudo-headers (source-verified by R_Stack; see STACK.md). **HIGH**
- EvoCrawl invariants: `memory://root/memory_summary.md`; v14 h2-race rejection precedent (per milestone context). **HIGH**
