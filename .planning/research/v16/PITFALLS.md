# v16.0 PITFALLS — HTTP/2 enablement + h2-desync detection oracle suite

> **Dimension:** safety + invariant traps, prevention-first. Every pitfall is tied to a LOCKED
> EvoCrawl invariant and graded HIGH (source/RFC/docs-verified) or MEDIUM (inferred). The
> load-bearing question — *can the ONE gated reqwest client emit the malformed/ambiguous frames
> h2-desync needs, or does that require a raw h2 codec = a banned SECOND egress stack?* — is
> answered per-pitfall and summarized in **§0 Verdict** + **§6 Reshape flags**.
>
> **Sources verified this pass:** reqwest 0.13.4 `RequestBuilder`/`ClientBuilder` rustdoc
> (docs.rs), reqwest master `Cargo.toml` feature table (github.com/seanmonstar/reqwest),
> lib.rs/docs.rs reqwest feature graph, h2 0.4.15 `client::SendRequest` rustdoc, PortSwigger
> *HTTP/2: The Sequel is Always Worse* (Kettle 2021, updated 2025-09-03), CVE-2023-44487
> (Rapid Reset — CISA/Cloudflare), CONTINUATION Flood / CVE-2024-27316 (Nowotarski/openwall),
> repo `Cargo.toml`, `scripts/banned-dep-gate.sh`, `src/detect/harness.rs`, and the v14
> last-byte-sync rejection precedent (`.planning/research/v14/`).

---

## §0 Verdict (the load-bearing answer, up front)

**reqwest 0.13's `http2` feature is a well-behaved `hyper`→`h2` client. It can SELECT the protocol
and tune SETTINGS, but it CANNOT emit deliberately malformed/ambiguous frames.** The ONLY
"ambiguity" reachable through the gated client is at the **header-value** layer (a `content-length`
or `transfer-encoding` header whose value contradicts the h2 DATA-frame length), and even that is
gated by `http::HeaderValue`/`h2` validation. Everything requiring raw framing — `\r\n`/control-char
header **injection**, pseudo-header / request-line injection, duplicate `:path`, CONTINUATION
floods, RST_STREAM rapid-reset floods, HPACK abuse — is **UNREACHABLE** through the one door and
would require a raw `h2`/`TcpStream` codec = a **second egress stack**, which the one-chokepoint
invariant forbids (the v14 last-byte-sync rejection precedent, verbatim reasoning).

**Concrete feasibility split through the gated `Harness` client:**

| Technique | Reachable via gated reqwest? | Status to ship |
|---|---|---|
| **h2→h1 downgrade differential** (does target speak h2? does an h2 request round-trip differently than h1?) | **YES** — `.version(HTTP_2)` + response inspection | **Supported** (differential oracle) |
| **Tunnelling / desync oracle** (Kettle: *"if you see HTTP/1 headers in an HTTP/2 response body, you've found a desync"*) | **YES** — pure response-body inspection, self-contained, SAFE | **Supported** (the headline safe oracle) |
| **H2.CL** (Content-Length header contradicting DATA length) | **MEDIUM / uncertain** — needs hyper/h2 to transmit a caller-set `content-length` unchanged; likely recomputed/rejected | **Degraded until empirically confirmed** |
| **H2.TE** (Transfer-Encoding header over h2) | **MEDIUM→NO** — `transfer-encoding` is a connection-specific header h2 SHOULD reject/strip (RFC 9113 §8.2.2) | **Degraded/Unavailable** |
| **H2.TE/H2.X via `\r\n` or `\n` header-VALUE injection** | **NO** — `http::HeaderValue` rejects CR/LF/NUL | **Unavailable** (needs raw codec) |
| **Header-NAME / pseudo-header / request-line injection, duplicate `:path`** | **NO** — `http::HeaderName`/h2 validate & de-dup | **Unavailable** (needs raw codec) |
| **CONTINUATION flood** (endless CONTINUATION w/o END_HEADERS) | **NO** — h2 auto-frames HEADERS+CONTINUATION with correct END_HEADERS; also a real DoS | **Unavailable** (needs raw codec) |
| **Rapid-reset flood** (HEADERS+END_STREAM then instant RST_STREAM ×N) | **NO** — no RST timing/flood control; also a real DoS | **Unavailable** (needs raw codec) |

**Bottom line for the roadmap:** the milestone's safe, feasible core is the **h2/h1 differential +
tunnelling/desync detection oracle** (self-referential, response-body-only). The four "frame-flood"
families named in the kickoff (**h2.CL, h2.TE, CONTINUATION-flood, rapid-reset**) are **mostly NOT
reachable** through the one gated client as *active* oracles. See **§6** — this is a v13/v14-class
reshape signal that must reach the co-driver **before** ROADMAP.

---

## Pitfall 1 — The single-chokepoint wall (h2-desync wants raw frames; a raw codec = a banned 2nd egress)

**Invariant:** *ONE gated `Harness` send door* — chain scope→method→destructive→budget→rate→`send()`
at `src/detect/harness.rs:429-471` (gate 7 = `identity.auth_ctx.send(rb, &injected_url)`, `rb` a
`reqwest::RequestBuilder`). Extend it, NEVER fork a second egress client. This is the exact rule
that made v14 **REJECT** last-byte-sync ("reqwest exposes no byte-level socket control, so
byte-withholding would require a raw `TcpStream` egress that bypasses gate 7… breaking the
send-monopoly invariant" — `.planning/research/v14/REQ-INTERROGATION.md:12`,
`SUMMARY.md:15-19`).

**The trap.** Most published h2-desync/smuggling PoCs are written against Burp / a from-scratch h2
client / `h2` server+client used raw — they hand-craft frames. A naïve reading of the kickoff
("enable http2, ship h2.CL/h2.TE/CONTINUATION/rapid-reset oracles") invites someone to reach for
the `h2` crate's low-level `client::SendRequest`/`SendStream` API (or a raw `TcpStream`) to emit
the malformed frames — which is a **second egress stack** that skips all seven gates. **This is the
v14 mistake in a new costume.**

**What the gated client actually exposes (source-verified, HIGH):**
- `RequestBuilder`: `header`, `headers`, `body`, `version(Version::HTTP_2)`, `send` — and *nothing*
  frame-level (docs.rs reqwest 0.13.4 `RequestBuilder`).
- `ClientBuilder`: `http2_prior_knowledge()` (h2c/"only HTTP/2"), plus SETTINGS-level knobs
  `http2_max_frame_size`, `http2_max_header_list_size`, `http2_initial_stream_window_size`,
  `http2_initial_connection_window_size`, `http2_adaptive_window`, keep-alive — flow-control /
  limits only, **no malformed-frame emission, no CONTINUATION control, no RST scheduling**
  (docs.rs reqwest 0.13.4 `ClientBuilder`).
- `h2::client::SendRequest::send_request(request, end_of_stream)` DOES expose stream-level control
  (and `SendStream`/`reset`) — but reqwest does **not** surface it, and using `h2` directly *is*
  the forbidden second stack (docs.rs h2 0.4.15).

**Kettle's own escape hatch (HIGH, and it works in EvoCrawl's favor):** *"I started this research
by coding an HTTP/2 client from scratch, but I've concluded that for the attacks described in this
paper, we can safely ignore the details of many lower-level features like frames and streams."*
(portswigger.net/research/http2). The **downgrade** desyncs (H2.CL/H2.TE) are conceptually
header-level, and the **detection oracle** is pure response inspection — so the *observable* signal
does not require raw frames. The malformed-frame requirement returns only for the **injection**
variants (`\r\n`, request-line, header-name) and the **flood** families — precisely the ones §0
marks Unavailable.

**Prevention (design-in):**
1. **Extend gate 7 in place, never around it.** v16 adds *at most* an h2 opt-in on the SAME
   `reqwest::Client::builder()` sites (`harness.rs:53/79/108/142`) and a per-request
   `.version(Version::HTTP_2)`. No new `send()`, no `h2::client` import in `detect::`, no
   `TcpStream`. Precedent: v6 `reqwest-websocket` upgraded the existing client via
   `RequestBuilder::upgrade()` (Cargo.toml:60-64) — do the h2 equivalent.
2. **Ship a firing send-monopoly control for h2.** Mirror `_bypass_direct_send` /
   `_race_bypass_direct_send`: add `_h2_bypass_direct_send` under `test-bypass` that makes a raw
   `h2`/`hyper` call inside `detect::` and PROVE the SMTC send-monopoly spec flags it. If a family
   *cannot* be built without that bypass, it is **Unavailable by construction** — say so, do not
   smuggle a second client past the gate.
3. **Frame the feasible set to the reachable oracle** (§0 table): downgrade differential +
   tunnelling/desync response-body oracle = Supported; frame-flood families = Degraded/Unavailable.

**Confidence:** HIGH (API surface, harness code, and v14 precedent all source/code-verified).

---

## Pitfall 2 — Smuggling SAFETY / RoE: active desync can poison a shared cache or a real user's request; floods are real DoS

**Invariant:** black-box, **read-safe by default**; DANGEROUS mutations behind `--allow-destructive`
⇒ `PolicyBlocked` otherwise; detection must be **safe-by-construction** (self-referential / canary /
timing / differential — never actually poison a third party). Request smuggling is the single most
dangerous family EvoCrawl has considered: a *successful* smuggle **poisons a shared front-end→back-end
connection and hijacks the NEXT real victim's request/response** (Kettle: Atlassian "served each
user the response to the previous user's request, indefinitely"; Netlify cache-poisoned "every page
on every site on the CDN"). This is real-world harm to third parties, not a lab artifact.

**The traps, tied to the invariant:**
- **Poisoning the shared socket is the *exploit*, not the *test*.** The moment you smuggle a
  *complete* second request that the back-end queues, you may corrupt an innocent user's response
  (response-queue poisoning) or persist a poisoned cache entry. **Detection must stop at the
  *ambiguity* signal, never land a queued prefix.**
- **CONTINUATION-flood / rapid-reset "detection" IS the DoS.** There is no passive probe: the only
  way to confirm a server is vulnerable is to *perform* the memory-exhaustion / stream-churn flood
  (CVE-2024-27316: "if a client does not stop sending headers, this leads to memory exhaustion";
  CVE-2023-44487: HEADERS+END_STREAM then instant RST_STREAM at volume → server load). Running it
  against a live target is an availability attack. **These are not shippable as active oracles.**

**Prevention (design-in):**
1. **Use Kettle's SAFE oracles only — self-contained, no third-party landing:**
   - **Timeout/timing differential** (the adapted H1-desync timeout technique Kettle reused for h2):
     send a request whose ambiguity would make the back-end *wait* for bytes that never come; a
     timeout delta vs. a clean control implies a length disagreement. No prefix is ever executed by
     another user's connection.
   - **"H1-headers-inside-an-h2-response-body" oracle** (Kettle, HIGH): over h2 the client frames
     responses cleanly, so raw `HTTP/1.1 …\r\n` text appearing *inside* the h2 DATA body is a
     definitive desync/tunnelling tell — **observed only in the scanner's OWN response**, harming
     nobody. This is the headline safe primitive; make it the core of the suite.
   - **Smuggle an INVALID request, not a complete one** (Kettle, HIGH): "Smuggling an invalid
     request also makes the back-end close the connection, avoiding the possibility of accidental
     response queue poisoning." Bake this into any confirmation step — never smuggle a valid,
     queueable second request.
2. **Canary/self-referential scoping only.** Any prefix must target a scanner-owned canary path/host
   and be bounded so it cannot become a servable, cacheable, cross-user response. Never emit a
   prefix that redirects/poisons a real third-party origin.
3. **Destructive-gate the whole family.** Even the *safe* desync probes mutate connection state on a
   shared proxy; classify the suite destructive ⇒ **`PolicyBlocked` without `--allow-destructive`**
   (project pattern; gate 2/3 at `harness.rs:434-449`). Document residue/RoE (may perturb a shared
   cache/proxy connection) exactly as v14 did for race residue.
4. **Never ship the floods as active oracles.** CONTINUATION-flood and rapid-reset are
   **DiscoveryOnly/Unavailable**: report *"target negotiated h2; vulnerability to
   CONTINUATION/rapid-reset is NOT actively tested (would DoS)"*. If any signal is wanted, cap it at
   an observation of advertised SETTINGS (e.g. `SETTINGS_MAX_CONCURRENT_STREAMS`, header-list
   limits) — never a flood. This mirrors v14's honest "we don't DoS" stance.

**Confidence:** HIGH (impact + safe-oracle designs are Kettle-source-verified; CVE DoS nature is
CISA/openwall-verified).

---

## Pitfall 3 — Banned-dep / static-musl: does `http2` stay pure-Rust rustls+ring, and does it touch the default binary?

**Invariant:** single **static-musl** DEFAULT binary **byte-unchanged**; feature-gate everything;
**ZERO** new default-graph crate; banned-dep CLASS = C / `*-sys` / OpenSSL / native-tls /
`aws-lc*` / protobuf-class.

**Findings (source-verified):**
- **`http2` is pure-Rust and does NOT pull aws-lc (HIGH).** reqwest master `Cargo.toml`:
  `http2 = ["dep:h2", "hyper/http2", "hyper-util/http2", "hyper-rustls?/http2"]`. The TLS provider
  is a *separate* axis: `rustls = ["__rustls-aws-lc-rs", …]` pulls aws-lc, but the repo uses
  `rustls-no-provider = ["dep:rustls-platform-verifier", "__rustls"]` (no provider) + an explicit
  `rustls` dep with `features=["ring"]` (Cargo.toml:58,66). Enabling `http2` adds `h2` + hyper's
  http2 code and leaves the provider axis untouched ⇒ **aws-lc stays absent** (github reqwest
  Cargo.toml; lib.rs/docs.rs feature table; reqwest release notes "rustls provider defaults to
  aws-lc … rustls-no-provider exists if you want a different one").
- **`h2` is NOT currently in `Cargo.lock` (HIGH).** `grep -n 'name = "h2"' Cargo.lock` → **zero
  hits**. So `http2` introduces `h2` (0.4.x, pure-Rust; deps: bytes/http/tokio/tokio-util/fnv/
  slab/indexmap/tracing/atomic-waker — all pure-Rust, already-present or trivial) as a **NEW crate
  in the h2-feature graph**. `hyper` 1.10.1 and `http` 1 are already in the lock (Cargo.lock:1169).
- **`h2` is pure-Rust, no `*-sys` (HIGH).** It contains no C/FFI; the `[a-z0-9_]+-sys` catch-all and
  the aws-lc/native-tls/OpenSSL bans in `banned-dep-gate.sh:26` are all satisfied by the h2 graph.

**The trap — the gate currently *bans* `h2` in some graphs (HIGH):**
- The DEFAULT-graph `BANNED` regex (gate line 26) does **not** list `h2` (h2 is pure-Rust), so the
  default gate would not fire on h2 — **but** the default binary must stay byte-unchanged, so
  `http2` MUST be **off by default** (a new off-by-default feature, e.g. `h2smuggle`/`desync`).
  Never add `http2` to reqwest's default features or to the `evocrawl` `default` feature.
- The v14 **`RACE_EXTRA_BANNED`** regex explicitly bans `h2` and asserts a firing synthetic control
  for it (`banned-dep-gate.sh:247,271,278`) — scoped to the `race`/`race,proto` graphs
  ("the HTTP/2 single-packet attack is off the table by construction", line 244). v16 does **not**
  remove that; v16 adds its OWN feature graph in which `h2` is *deliberately allowed* while aws-lc /
  `*-sys` / tonic / prost stay banned. **Do not globally whitelist h2 and do not touch the race
  ban** — extend the gate with a new per-feature clause.

**Prevention (design-in):**
1. **New off-by-default umbrella feature** gates `reqwest/http2` via passthrough
   (`h2smuggle = ["reqwest/http2", …]`) + all detector code `#[cfg(feature = "h2smuggle")]`.
   Default `evocrawl` graph gains **zero** crates; `nm` cfg-coverage gate + no-always-compiled-diff
   guard prove the default binary is byte-unchanged (the v10–v14 pattern).
2. **Extend `banned-dep-gate.sh` for the new feature graph:** assert `--features h2smuggle -e
   no-dev` carries NO `aws-lc*`/`native-tls`/`*-sys`/`tonic`/`prost`/`protoc` — but PERMITS `h2`
   (add an allowlist clause; do NOT reuse `RACE_EXTRA_BANNED`, which forbids h2). Ship a firing
   synthetic control that PASSES on an h2-present-but-aws-lc-absent graph and FAILS if `aws-lc-sys`
   appears — the exact inverse of the race control.
3. **Pin `cargo tree` sha for the default (`no-dev`) graph == v15 HEAD** to prove byte-unchanged.
4. **Empirically re-confirm on the real lock** (`cargo tree --features h2smuggle -e no-dev | grep
   -E 'aws-lc|-sys|h2'`): expect a single `h2` line, zero aws-lc/`-sys`. Do this in the substrate
   phase — the reqwest feature graph can shift between minor versions.

**Confidence:** HIGH for the feature-composition and aws-lc-absence (feature table + lock verified);
MEDIUM only on the exact transitive h2 sub-deps until `cargo tree` is run against the pinned lock.

---

## Pitfall 4 — False-positive discipline: h2-vs-h1 differentials are noisy; verdicts must be earned

**Invariant:** honest §9.3 capability lattice; per-family **firing negative control**; Firm only on
reproduced evidence.

**The trap.** An h2/h1 differential ("h2 request behaved differently than the h1 request") is a
weak, noisy signal. Legitimate infrastructure produces the *same* divergence with no vulnerability:
- **CDN/LB protocol normalization.** Front-ends routinely rewrite, reorder, or strip headers during
  h2→h1 downgrade *correctly*; a benign difference is the norm, not a smell.
- **h2 coalescing / connection reuse** (multiple authorities on one h2 conn) changes routing vs. h1's
  one-conn-per-host — a difference with no security meaning.
- **Load-balancer fan-out** to distinct back-ends yields divergent responses per request
  (same FP class v14 flagged for race: "treat cross-backend divergence as inconclusive").
- **Timeout-oracle jitter.** The timeout technique (Pitfall 2) is statistical; network jitter and
  server GC can fake a "back-end waited for missing bytes" delta.

**Prevention (design-in):**
1. **Discriminating firing negative control per family** (invariant-mandated):
   - For the **tunnelling/desync body oracle**: the control is a *well-formed* h2 request to the
     same endpoint that must produce a clean h2 response with **no** embedded `HTTP/1.1` text. If
     the control ALSO shows H1 text, it's a benign echo/reflection, not a desync.
   - For the **timeout differential**: the control is the same ambiguity sent to an endpoint known
     to length-normalize (or the identical request with a *consistent* length); a real desync shows
     the delta only on the ambiguous variant.
   - For the **h2/h1 differential**: baseline the *benign* h2→h1 normalization first (send a plain
     request both ways); only a delta *beyond* that baseline counts.
2. **Firm only on a reproduced canary.** The one Firm verdict is Kettle's definitive tell: raw
   `HTTP/1.1 …\r\n` headers inside the scanner's OWN h2 response body, **reproduced across ≥N
   rounds** (jitter does not reproduce; a real desync does — the v14 multi-round rule). Everything
   else → **Tentative/Degraded**; no signal → **NotObserved (≠ clean)**.
3. **Cross-backend / normalization divergence → inconclusive, never positive** (v14 rule, reused).
4. **Report the protocol context** in the finding (h2 negotiated via ALPN vs. h2c prior-knowledge;
   downgrade observed y/n) so an analyst can distinguish a real desync from benign normalization.

**Confidence:** HIGH (FP modes and the definitive-tell oracle are Kettle-source-verified; control
design mirrors the shipped v14 discipline).

---

## Pitfall 5 — Determinism / net-free testing under the framing constraints

**Invariant:** deterministic, net-free seeded tests; every family ships a real oracle + a firing
negative control; existing tests stand up in-process loopback fixtures (dev-deps only, never in the
release binary).

**The trap.** Desync is fundamentally a *two-server* (front-end/back-end disagreement) phenomenon,
and h2 in the wild rides TLS (ALPN `h2`). A test author might think they need (a) real TLS, and
(b) two real servers to reproduce a desync — both would make the test non-deterministic, slow, or
net-dependent, and (a) risks dragging a TLS/aws-lc dev-dep into the graph.

**Prevention (design-in) — all HIGH unless noted:**
1. **h2c prior-knowledge over plain loopback TCP; NO TLS.** reqwest exposes
   `ClientBuilder::http2_prior_knowledge()` ("Only use HTTP/2", h2c cleartext). Point the gated
   client at a `127.0.0.1` fixture over plain TCP ⇒ **no rustls/aws-lc in the DEV graph** — exactly
   the precedent set for proto-ws ("Plain `ws://` on localhost (no TLS ⇒ no rustls/aws-lc in the DEV
   graph)", Cargo.toml:269-273). The h2 test client uses the same `http2` code path as production;
   only the transport is cleartext.
2. **The fixture EMITS the observable signal; it does not need to *be* two servers.** The desync
   oracle keys on a response *shape*, so a single deterministic h2 fixture can synthesize it:
   - **Desync/tunnelling oracle:** fixture returns an h2 response whose DATA frame body literally
     contains `HTTP/1.1 200 OK\r\n…` (simulating the downgraded back-end's raw bytes leaking
     through). Detector must fire; a sibling fixture returning a clean body is the negative control.
   - **Timeout oracle:** fixture *delays* (or half-closes) on the ambiguous variant and responds
     promptly on the consistent one; assert the timing delta deterministically with a fixed clock
     seam (v8 `Clock` seam precedent) — do NOT assert wall-clock magnitudes.
   - **h2/h1 differential:** run the fixture in both `http1`-only and `http2`(prior-knowledge)
     modes and assert the differential logic on the two captured responses.
3. **Dev-dependency for the h2 fixture server.** The dev `tokio` already has `net`/`io-util`
   (Cargo.toml:264). If a server-side h2 codec is needed, add `h2` (or `hyper` w/ `http2`) as a
   **dev-dependency** — never links into the release binary nor the `-e no-dev` graph, so
   byte-unchanged + banned-dep invariants are untouched (same reasoning as `tokio-tungstenite` at
   Cargo.toml:269-273). MEDIUM: confirm the chosen fixture crate is pure-Rust (h2 is).
4. **CONTINUATION-flood / rapid-reset "tests" are capability/negative assertions, not live floods.**
   Since these are Unavailable (Pitfalls 1–2), their "test" asserts the family reports
   `Unavailable`/`DiscoveryOnly` honestly and that no flood is ever emitted — a text/behavior
   assertion, not a network test.

**Confidence:** HIGH for the h2c-loopback + fixture-emits-signal approach (API + proto-ws precedent
verified); MEDIUM on the exact server-side fixture crate choice (settle in substrate phase).

---

## §6 Reshape flags (route to the co-driver BEFORE ROADMAP — v13/v14-class findings)

1. **[RESHAPE — the milestone's named frame-flood families are mostly Unavailable through the one
   door] (HIGH).** h2.CL is *uncertain* (needs empirical proof hyper/h2 transmits a caller-set
   contradictory `content-length`), h2.TE is *likely rejected* by h2's connection-specific-header
   handling, and CONTINUATION-flood + rapid-reset are **both** unreachable (need raw frames) **and**
   real DoS (never safe to run live). The **feasible, safe core** is the **h2→h1 downgrade
   differential + tunnelling/desync response-body oracle** (self-referential, SAFE, Firm-capable).
   Recommend the milestone reshape to: **ship the differential+tunnelling oracle as Supported;
   declare h2.CL Degraded-pending-probe; declare h2.TE / CONTINUATION-flood / rapid-reset
   Degraded/Unavailable with honest §9.3 statuses.** This is the direct analogue of v14 rejecting
   last-byte-sync and v13's dormant-loop honesty — same invariant (one door), same fix (ship only
   what the door can do, label the rest honestly).

2. **[EMPIRICAL P0 — before any h2.CL/h2.TE work] (HIGH-priority MEDIUM-confidence question).** Run
   a spike: does `reqwest .version(HTTP_2)` + `.header("content-length","4").body("<longer>")`
   actually put a *contradictory* `content-length` on the wire, or does hyper/h2 recompute/reject
   it? Same for `transfer-encoding: chunked`. The answer decides whether h2.CL/h2.TE are
   Degraded-with-a-real-oracle or Unavailable. Owner: R_Features/substrate phase. Do NOT roadmap
   these families as Supported until this returns green.

3. **[GATE AMENDMENT REQUIRED] (HIGH).** `banned-dep-gate.sh` currently *bans* `h2` in the
   `race`/`race,proto` graphs (`RACE_EXTRA_BANNED`, line 247) with a firing control. v16 needs a
   NEW per-feature clause that PERMITS `h2` in the `h2smuggle` graph while still banning
   `aws-lc*`/`*-sys`/`tonic`/`prost`/`protoc`/native-tls — with its own inverse firing control. Do
   **not** globally whitelist h2 and do **not** weaken the race ban. This is a substrate-phase
   deliverable, not an afterthought.

4. **[DESTRUCTIVE-CLASS DECISION] (HIGH).** Even the *safe* desync probes perturb a shared
   front-end↔back-end connection/cache. Recommend classifying the entire suite destructive ⇒
   `PolicyBlocked` without `--allow-destructive`, with documented RoE/residue (mirrors v14 race).
   Confirm with co-driver whether the read-only differential ("does the target speak h2?") is
   split out as a non-destructive DiscoveryOnly probe.

---

## §7 One-line summary per invariant

- **One door:** frame-level h2 attacks need a raw codec = 2nd egress = FORBIDDEN (v14 precedent);
  ship only response-inspection oracles through gate 7. (HIGH)
- **Safe-by-construction:** use timeout + "H1-headers-in-h2-body" self-referential oracles, smuggle
  INVALID (never queueable) requests, never run floods live. Destructive-gated. (HIGH)
- **Static-musl / banned-dep:** `http2` = pure-Rust `h2` + hyper, NO aws-lc under
  `rustls-no-provider`; `h2` NOT yet in lock; off-by-default feature ⇒ default binary
  byte-unchanged; gate must be amended to permit h2 in the new graph only. (HIGH)
- **False-positive discipline:** h2/h1 differential is noisy (CDN normalization/LB fan-out); Firm
  only on a reproduced `HTTP/1.1`-in-h2-body canary; discriminating negative control per family. (HIGH)
- **Determinism/net-free:** h2c prior-knowledge over plain loopback (no TLS ⇒ no aws-lc in dev
  graph, proto-ws precedent); fixture EMITS the signal; floods are capability-assertion tests, not
  live. (HIGH)
