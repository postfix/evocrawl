# Requirements: EvoCrawl (Rust) — v16.0 Honest HTTP/2 transport + safe h2 detection

> **STATUS: DRAFT — kickoff 2026-07-21.** Requirements for the v16.0 milestone. The milestone was
> RESHAPED at intake by 4-dimension domain research (STACK/FEATURES/ARCHITECTURE/PITFALLS, HIGH
> grounding, source-verified against reqwest 0.13.4 + h2 0.4.14 + RFC 9113 + PortSwigger/Kettle) — see
> "Reshape". Scope LOCKED by the co-driver. Roadmap-red-team runs after the roadmap is drafted; findings
> folded before lock.

Milestone type: **brownfield build** on the shipped v1.0–v15.0 foundation.

## Reshape (4-dim research finding — HIGH, source-verified, co-driver-ratified)

The kickoff premise was a **"black-box h2 request-smuggling/desync DETECTION oracle suite — h2.CL, h2.TE,
CONTINUATION-flood, rapid-reset."** All four research dimensions converged **independently** on a
milestone-reshaping wall (a v13/v14-class finding): **that suite is largely INFEASIBLE through EvoCrawl's
ONE gated `reqwest → hyper → h2` client, which is spec-compliant by construction.**

- **h2.TE (and any connection-specific header) — HARD-REJECTED.** `h2 0.4.14`
  `src/proto/streams/send.rs:81-97 check_headers` returns `UserError::MalformedHeaders` for
  `transfer-encoding`/`connection`/`upgrade`/`keep-alive`/`proxy-connection` and any `TE != trailers`, on
  **every** send (RFC 9113 §8.2.2: "MUST NOT generate … MUST be treated as malformed").
- **CRLF / control-char / colon header injection — REJECTED UPSTREAM** by the `http` crate
  (`HeaderName`/`HeaderValue` constructors) before `h2` sees bytes.
- **Pseudo-headers (`:path`×2, junk `:method`, `:scheme` override) — DERIVED, not settable.** `h2`
  `client.rs:1604-1660 convert_send_message` builds them from the `http::Request` method+URI; a
  `:`-prefixed `HeaderName` is unconstructable.
- **h2.CL (Content-Length ≠ DATA length) — NOT reachable through the reqwest surface.** The codec permits
  it on send (CL tracking is receive-only, `recv.rs:175-198`), but reqwest/hyper derive CL from the body
  and stream exactly those bytes; no `RequestBuilder` API sets a CL contradicting a fixed body.
- **CONTINUATION-flood + rapid-reset are DoS by nature** — the probe *is* the attack; unsafe to actively
  run against a live target; and `h2` always sets `END_HEADERS` / exposes no RST scheduling.
- The only raw-framing path (`h2`'s low-level `SendStream`) **is itself a second egress client = a hard
  violation of the single-gated-`Harness`-chokepoint invariant** — the exact wall v14 hit rejecting HTTP/2
  last-byte-sync races — and it *still* runs `check_headers`. **There is no in-invariant, pure-Rust way to
  emit malformed h2 frames through the one gated client.**

**Co-driver ruling (kickoff, 2026-07-21): "Honest HTTP/2 milestone."** v16 delivers what one well-behaved
client can honestly do — **(1) HTTP/2 transport enablement** (feature-gated, byte-unchanged default);
**(2) hidden-h2 / ALPN-only surface discovery** (`DiscoveryOnly`); **(3) h2→h1 downgrade
divergence fingerprint** (`DiscoveryOnly`/`Degraded`); **(4) a P0-gated self-referential h2→h1 tunnelling
oracle** (`Firm`-if-reproduced-canary, else honestly `Degraded`/`Unavailable`); and **(5) explicit,
precisely-justified `Unavailable`** for h2.CL / h2.TE / header+pseudo injection / CONTINUATION-flood /
rapid-reset-vuln-confirm, with passive version-fingerprint `NotObserved` where applicable. This mirrors the
v10 `Degraded`/`PolicyBlocked` honesty and the v14 h2-race rejection precedents exactly.

## Scope ceilings (research-locked — the milestone's defining honesty constraints)

- **The malformed-frame smuggling oracles are `Unavailable` by construction, not by omission.** h2.CL,
  h2.TE, header-name/value CRLF injection, pseudo-header/request-line injection, and CONTINUATION-flood are
  **architecturally unexercisable** through the one well-behaved client (the raw codec that would emit them
  is a banned second egress). They render `Unavailable` (`capability.rs:38-39` — "required capability
  missing", here **raw h2 frame control**) with a one-line source-cited note. **A fake `Supported` on a
  critical-severity smuggling class is a false-clean — explicitly prohibited.** The empirical wall proof
  (the client rejects/overrides a contradictory CL and a `transfer-encoding` header) ships as a permanent
  net-free test and is the negative control for these statuses.
- **The h2→h1 tunnelling oracle is P0-gated (resolved empirically in Phase 91, NOT assumed).** Research
  splits: STACK/FEATURES/ARCHITECTURE hold that the *planting vector* (the caller-influenced ambiguity a
  downgrading back-end would tunnel) is walled through the well-behaved client ⇒ the oracle is
  `Unavailable`; PITFALLS/SUMMARY hold that a **self-referential canary** (Kettle's "HTTP/1.1 headers
  appearing inside *your own* h2 response body") may survive as the one genuine, safe smuggling signal ⇒
  `Firm`-if-reproduced. **A net-free feasibility spike in Phase 91 resolves `Supported`-vs-`Unavailable`
  definitively BEFORE the oracle is committed** — does the gated client transmit ANY caller-influenced
  ambiguity a downgrading back-end could tunnel, and can a self-canary be planted + observed in our OWN
  response? If it fails, the tunnelling family ships honestly `Degraded`/`Unavailable`, and the milestone's
  confirmed core is transport + hidden-h2 discovery + downgrade fingerprint.
- **Rapid-reset: vuln-confirm `Unavailable`, bounded resilience-observation `Degraded`.** CVE-2023-44487
  manifests ONLY at sustained flood scale (thousands of streams/s), which breaches read-safe ⇒ there is NO
  Firm-positive to report (`Unavailable`). A **bounded** open+immediate-cancel burst (future-drop ⇒
  `RST_STREAM`, no raw codec) can only *observe* connection-level reaction (GOAWAY/teardown/latency vs an
  identical burst of *completed* requests — the discriminating negative control) ⇒ `Degraded`
  (observational), hard-capped (~5–10 concurrent, single connection), and **destructive-gated**
  (`PolicyBlocked` without `--allow-destructive`).
- **DANGEROUS-family safety is by-construction, not merely gated.** Request smuggling can poison a shared
  cache / a real victim's request. Every v16 oracle is **self-referential / observational** and NEVER
  injects a prefix into another party's stream: downgrade discovery inspects its OWN negotiated protocol;
  the tunnelling canary observes its OWN response body and smuggles an **invalid** (non-queueable) request
  so the back-end closes the connection (Kettle); the rapid-reset probe resets its OWN streams. The
  malformed smuggling oracles are **not implemented at all** — no code path can emit a smuggling prefix.
- **Single-static-musl default byte-unchanged; ZERO new default-graph crate.** All v16 code sits behind a
  new OFF-by-default umbrella feature `h2probe` (turns on reqwest's pure-Rust `http2` ⇒ adds only `h2 0.4`,
  which is NOT in `Cargo.lock` today). `default = ["jstier2"]` compiles NONE of it; the default
  `cargo tree -e no-dev` sha256 stays `a7753795…`. **Honesty distinction (stated, not hidden):** unlike
  v13, v16 DOES add a new crate (`h2`) — but ONLY in the `h2probe` feature graph; the default binary is
  byte-unchanged. `aws-lc` stays absent (it enters only via reqwest's `rustls` feature, which the repo
  avoids via `rustls-no-provider` + ring).

**Explicitly OUT of v16.0 (co-driver, LOCKED at kickoff):**
- A raw h2 codec / hand-rolled framing / any second egress stack (breaks the one-chokepoint invariant — v14
  wall). Malformed-frame smuggling oracles (h2.CL/h2.TE/header+pseudo injection/CONTINUATION-flood) are
  `Unavailable` by construction, never built.
- Active CONTINUATION-flood or rapid-reset *vuln confirmation* (the probe is the DoS — read-unsafe).
- `http2_prior_knowledge()` as the DEFAULT transport (would force h2 and break the h1-only crawl path);
  prior-knowledge is used ONLY for the net-free h2c loopback test fixture.
- Native gRPC / `tonic` / `prost` / `protoc` / `prost-reflect` (banned-class unchanged); the gRPC-Web
  `Degraded` ceiling revisit stays deferred (post-v16 backlog).
- HTTP/2 connection-multiplexing crawl-perf tuning (a separate, non-detection concern) and non-Linux
  release engineering.

## Resolved design forks (recorded — not deferred)

```yaml
# FORK 0 — milestone shape, reshaped by 4-dim research (co-driver kickoff ruling)
decision:
  id: FORK:milestone-shape
  resolved_to: honest-http2-transport-plus-safe-h2-detection
  evaluator: co-driver (on 4-dim research, HIGH source-verified)
  basis: |
    reqwest -> hyper -> h2 is spec-compliant by construction: h2 check_headers hard-rejects
    transfer-encoding/connection-specific headers on every send (send.rs:81-97); the http crate rejects
    CRLF/colon/control chars upstream; pseudo-headers are derived from the Request, not settable; reqwest
    derives content-length from the body (no CL-vs-DATA contradiction). The only raw-framing path is h2's
    low-level SendStream = a second egress stack = a hard single-chokepoint violation (the v14 wall). So
    the named malformed-frame suite (h2.CL/h2.TE/CONTINUATION/rapid-reset) is infeasible or unsafe as
    confirmed-vuln oracles. Ship what one well-behaved client honestly can: transport + hidden-h2
    discovery + downgrade fingerprint + a P0-gated tunnelling oracle + honest Unavailable for the rest.
  rejected:
    - raw-h2-codec-second-egress: emits malformed frames but breaks the ONE gated Harness chokepoint
      (the exact reason v14 rejected last-byte-sync races) => a whole different milestone with its own
      invariant renegotiation; not this one.
    - ship-fake-Supported-oracles: asserting h2.CL/h2.TE detection the client cannot perform is a
      false-clean on a critical class => explicitly prohibited by the coverage-honesty invariant.

# FORK 1 — h2->h1 tunnelling oracle, P0-gated (co-driver kickoff; research-split resolved empirically)
decision:
  id: FORK:tunnelling-oracle-ceiling
  resolved_to: p0-gated-firm-if-reproduced-canary-else-degraded-or-unavailable
  evaluator: co-driver (Phase 91 feasibility spike is the decider)
  basis: |
    Research splits: STACK/FEATURES/ARCH judge the planting vector walled (=> Unavailable);
    PITFALLS/SUMMARY judge a self-referential canary (HTTP/1.1 headers in our OWN h2 response body,
    Kettle) potentially Firm + safe. Rather than guess, Phase 91 runs a net-free feasibility spike that
    resolves Supported-vs-Unavailable definitively before any oracle is committed. The status the milestone
    ships is whatever the spike proves - honest either way.
  rejected:
    - commit-Supported-upfront: three of four research dims say the planting vector is walled; committing
      a Supported oracle we cannot fire would be a false-clean.
    - drop-tunnelling-entirely: PITFALLS/SUMMARY give a plausible safe self-canary path; refusing to test
      it would under-deliver. Resolve empirically, then ship the true ceiling.

# FORK 2 — transport negotiation approach (architect; ARCH sec.1.2)
decision:
  id: FORK:h2-negotiation
  resolved_to: alpn-advertise-both-h2-and-http11-cfg-gated-in-rustls_config
  evaluator: architect
  basis: |
    rustls_config() (fetch.rs:15) sets no ALPN today; reqwest does NOT rewrite ALPN on a
    use_preconfigured_tls config, so h2 never negotiates unless we set alpn_protocols=[h2,http/1.1]
    ourselves. That mutation MUST be #[cfg(feature="h2probe")]-gated so the DEFAULT ClientHello is
    byte-identical (nm cfg-coverage gate proves it). ALPN advertises BOTH and lets the server choose, so
    the scanner still talks h1 to h1-only origins.
  rejected:
    - http2_prior_knowledge()-as-default: forces h2 => breaks the h1-only crawl path; used ONLY for the
      net-free h2c loopback test fixture.
    - unconditional-ALPN: adds an ALPN extension to the DEFAULT ClientHello => violates byte-unchanged.

# FORK 3 — feature token + banned-dep gate (architect; STACK sec.2 / PITFALLS sec.3)
decision:
  id: FORK:feature-and-banned-gate
  resolved_to: single-umbrella-h2probe-pulls-inject-off-by-default-with-per-feature-banned-clause
  evaluator: architect
  basis: |
    One OFF-by-default umbrella `h2probe = ["inject", "reqwest/http2"]` (reqwest-feature passthrough, the
    proto-ws / oast-interactsh precedent). It ALSO pulls `inject` (`inject = []`, ZERO crates) because the
    §9.3 honesty machinery it advertises is `inject`-gated (red-team BLOCKER-1): `CapabilityStatus` /
    `honest_status()` (`capability.rs`, `#[cfg(any(proto,inject))]`) + `Detector::family_coverage` /
    `ScanReport.family_coverage` (`detect/mod.rs`, `#[cfg(inject)]`) — the exact `race = ["inject"]`
    precedent, byte-unchanged-safe (`inject=[]` is off-by-default + crate-free). Side effect (consistent
    with race): `--features h2probe` also registers the 7 inject families; `--scan` narrows. Named `h2probe`
    (not `h2`) to avoid a feature-vs-crate name collision in
    the banned-dep-gate regexes, which is load-bearing: the v14 RACE_EXTRA_BANNED clause BANS the `h2`
    crate in the race graph and v15 BUILD-29 lists `h2` in the discover-graph banned class. v16 adds its
    OWN gate clause permitting the `h2` CRATE only in the h2probe graph while still banning
    aws-lc*/*-sys/native-tls/OpenSSL/tonic/prost/protobuf-class; a firing control PASSES on an
    h2-present-but-aws-lc-absent graph and FAILS if aws-lc-sys appears (the inverse of the race control).
  rejected:
    - reuse-RACE_EXTRA_BANNED: it forbids h2 => cannot host the h2probe graph.
    - global-h2-whitelist: would weaken the race-graph guard (which correctly bans h2 there).
```

## Locked constraints (verified EVERY phase)

1. **Single-static-musl default holds — byte-unchanged default binary; ZERO new DEFAULT-graph crate.** All
   v16 code sits behind the OFF-by-default `h2probe = ["inject", "reqwest/http2"]` feature (the `inject`
   umbrella is `inject = []` — ZERO crates — but hosts the `inject`-gated §9.3 machinery, red-team BLOCKER-1).
   `default = ["jstier2"]` compiles none of it;
   the byte-unchanged gate runs the EXACT `cargo tree -e no-dev` (no features) and asserts the FULL sha256
   `== a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34` (mismatch = HARD fail). **Honesty
   distinction (stated, not hidden):** v16 DOES add a new crate — `h2 0.4` (+ its pure-Rust deps) — but
   ONLY in the `h2probe` feature graph. "Zero new crate in ANY graph" (v13) NO LONGER holds; "zero new
   DEFAULT-graph crate + default binary byte-unchanged + h2probe graph banned-dep-class-clean (permits h2,
   bans aws-lc*/*-sys/native-tls/OpenSSL/tonic/prost)" DOES.
2. **Send-monopoly: extend the ONE gated chokepoint, never fork an UNGATED egress.** The invariant is
   no-new-ungated-egress (NO raw `send()`, NO `h2::client`/`TcpStream` in `detect::`), NOT
   exactly-one-`Client`-object — the harness already builds several gated clients (red-team MAJOR-3). v16
   adds: (a) the `#[cfg(feature="h2probe")]` ALPN mutation in the SHARED `rustls_config()` (`fetch.rs:15-28`),
   which every rustls_config client calls (`harness.rs:53/79/108/142`; `fetch.rs:40/62/86` build_client /
   build_crawl_client / build_login_client; `login.rs:267`; `oauth.rs:107`) — acceptable because ALPN
   advertises BOTH h2 + http/1.1 (server-choice) and `h2probe` is off by default; note `oast/interactsh.rs:127`
   uses reqwest-default TLS (not rustls_config) so it is a separate carve-out, unaffected; (b) a
   **version-pinned client PAIR** for the h2-vs-h1 differential — one `http1_only`/ALPN=[http/1.1] client +
   one h2 client, BOTH built on the same `rustls_config` and routed through the SAME gated door
   (`inject_as_gated`); this is an EXTENSION, not a 2nd egress — a per-request `.version()` ALONE does NOT
   downgrade a pooled h2 connection (the pool carries a request over the connection's negotiated protocol —
   red-team MAJOR-2); (c) the rapid-reset in-harness bounded burst primitive (the `race_burst` twin,
   `harness.rs:1334-1397`). The recursive `tests/sec_regression.rs` scan covers `src/detect/h2desync/**` +
   the burst/version primitives + the shared `fetch.rs` ALPN edit path-aware and FIRES under `test-bypass`
   (`_h2_bypass_direct_send` / `_h2desync_bypass_direct_send` controls). A family that CANNOT be built
   without an ungated bypass is `Unavailable` by construction — never smuggled past the gate.
3. **Black-box only; read-safe default; destructive is opt-in.** No target instrumentation. Downgrade /
   hidden-h2 discovery is a benign GET (read-classified, no flag). The tunnelling oracle and the rapid-reset
   resilience probe are DANGEROUS ⇒ hard `--allow-destructive` (gate 2) ⇒ `PolicyBlocked` without it, never
   a false clean. A reserved `EnumBudget`/`DiscoveryBudget` partition bounds burst volume (non-starvation:
   the h2 family NEVER decrements the shared detect budget); retries disabled on the probe path.
4. **Detection honesty — safe-by-construction; Firm only on reproduced evidence.** The one Firm verdict (if
   the P91 spike unlocks it) is Kettle's definitive tell: raw `HTTP/1.1 …\r\n` headers inside the scanner's
   OWN h2 response body, **reproduced across ≥N rounds** (jitter does not reproduce; a real desync does —
   the v14 multi-round rule). h2-vs-h1 differentials are noisy (CDN/LB normalization, h2 coalescing,
   LB fan-out, timeout jitter) ⇒ baseline the benign h2→h1 normalization first; cross-backend / normalization
   divergence is inconclusive, never positive; everything short of a reproduced canary → `Tentative`/`Degraded`;
   no signal → `NotObserved` (≠ clean).
5. **Coverage lattice reuse — no new status.** The §9.3 7-status `CapabilityStatus` (`capability.rs:26-45`)
   + the ONE `honest_status()` decision cover every v16 case: hidden-h2 discovery ⇒ `DiscoveryOnly`
   (identified, not execute/mutate-exercised — red-team MINOR-3); downgrade fingerprint ⇒ `DiscoveryOnly`/`Degraded`; tunnelling ⇒ `Supported`(Firm) OR
   `Degraded`/`Unavailable` per the P91 verdict; rapid-reset resilience ⇒ `Degraded` (observational),
   `PolicyBlocked` without the flag; h2.CL/h2.TE/injection/CONTINUATION + rapid-reset-vuln-confirm ⇒
   `Unavailable` (raw-frame control missing). A reserved-name detector reports each family from the FIRST
   file so every name is `--scan`-selectable and renders in §9.3 from day one — never a silent clean.
6. **Determinism — pure/logical; wall-clock never asserted; net-free.** Tests run against a `127.0.0.1` h2c
   (prior-knowledge, cleartext ⇒ no rustls/aws-lc in the DEV graph — the proto-ws precedent) loopback
   fixture that EMITS the observable signal (a DATA body literally containing `HTTP/1.1 200 OK\r\n…` for the
   tunnelling oracle; a delay/half-close for the timeout variant asserted via a fixed `Clock` seam, never
   wall-clock magnitudes). The server-side h2 codec, if needed, is a `dev-dependency` only (never links into
   the release binary nor the `-e no-dev` graph). Every family ships a real oracle + a firing negative
   control. CONTINUATION-flood / rapid-reset-vuln "tests" are capability/behaviour assertions (the family
   reports `Unavailable`; no flood is ever emitted), not live floods.
7. **CWE discipline.** Request-smuggling class = **CWE-444**; resource-exhaustion DoS = **CWE-400** — NEVER
   CWE-840 (MITRE mapping-prohibited category, per the race `reserved.rs:25` discipline).

Every requirement is **testable** and behavior-centric.

REQ-ID format: `CATEGORY-NN`. **New** categories: H2, H2DESYNC. **Extended** categories (continue prior
numbering): OUT (from OUT-18, v15), SEC (from SEC-17, v15), BUILD (from BUILD-30, v15).

> **v1.0–v15.0 (241 reqs) — all VALIDATED and SHIPPED.** See `.planning/MILESTONES.md`. Not re-listed here.

---

## Milestone v16.0 Requirements

### H2 — HTTP/2 transport enablement (new category) (3)

- [ ] **H2-01** (transport enablement, byte-unchanged default): a new OFF-by-default umbrella feature
  `h2probe = ["inject", "reqwest/http2"]` turns on reqwest's pure-Rust `http2` (adds `h2 0.4`, keeps the
  ring provider, NO `aws-lc`) + pulls the crate-free `inject` umbrella that hosts the §9.3 machinery
  (BLOCKER-1). `rustls_config()` (`fetch.rs:15-28`) sets `alpn_protocols = [b"h2", b"http/1.1"]`
  **`#[cfg(feature="h2probe")]`-gated** so the DEFAULT ClientHello is byte-identical (FORK 2 — premise
  source-confirmed: reqwest's `use_preconfigured_tls`/`BuiltRustls` passes the config through untouched, so
  h2 negotiates over TLS ONLY if we set ALPN ourselves). No new UNGATED client. Tests: (a) net-free h2c
  loopback (prior-knowledge cleartext) validates the `http2` CODEC + `Response::version()==HTTP_2` readback;
  (b) the **ALPN-over-TLS negotiation** (which the h2c cleartext test structurally CANNOT exercise —
  red-team MAJOR-1) is validated by a dev-dep rustls+ring self-signed TLS loopback fixture (still NO aws-lc,
  `-e no-dev`-invisible) OR marked a CI/manual live check (carried caveat, like the musl-hash leg). Default
  binary byte-unchanged (`cargo tree -e no-dev` sha `a7753795…`; `nm` cfg-coverage: default rlib has no
  h2probe-only symbols).
- [ ] **H2-02** (version-pinned client pair + negotiated-version readback): the h2-vs-h1 differential is
  obtained from a **version-pinned client PAIR** (red-team MAJOR-2 — a per-request `RequestBuilder::version()`
  does NOT downgrade a pooled h2 connection: the hyper-util pool carries a request over the connection's
  ALPN-negotiated protocol): one `http1_only`/ALPN=[http/1.1] client + one h2 client, BOTH built on the same
  `rustls_config` and routed through the SAME gated door (`inject_as_gated`) — an extension, not a 2nd
  egress. `HarnessResult` (`:216-229`) gains a `#[cfg]`-gated negotiated-version field (owned `String` for
  wire-stability) populated from `response.version()` beside the existing `status`/`headers`/`final_url`
  reads (`:475-478`) — the ground-truth readback the oracles key on (never trusts the *requested* version).
  Honest fallback: if the intended version did not negotiate, the field records what actually did (a
  differential oracle then records `NotObserved`/`Degraded`, never a false result). The P91 feasibility spike
  MUST verify + record HOW both protocol legs are obtained (the client-pair mechanism). Tests: the readback
  reflects the negotiated protocol on the loopback fixture; the h1-pinned client reads back `HTTP/1.1`.
- [ ] **H2-03** (hidden-h2 / ALPN-only surface discovery — `DiscoveryOnly`): a benign h2 prior-knowledge
  probe surfaces origins that speak h2 without advertising it (real, previously-hidden attack surface).
  Read-classified GET through the ONE gated door (passes gate 2 without `--allow-destructive`). Renders
  `DiscoveryOnly` (identified, not execute/mutate-exercised — red-team MINOR-3 pins the single status).
  Firing negative control: an h1-only fixture yields NO hidden-h2 finding (proves it discriminates). Net-free.

### H2DESYNC — safe h2 detection family (new category) (4)

- [ ] **H2DESYNC-01** (h2→h1 downgrade / h2-vs-h1 differential fingerprint — `DiscoveryOnly`/`Degraded`):
  compare the SAME well-formed request over h2 and h1 (via the H2-02 **version-pinned client pair**, NOT a
  per-request `.version()` on one pooled client — red-team MAJOR-2) and fingerprint a downgrading topology +
  behavioral divergence, keyed on `HarnessResult.version` + status/header/timing deltas. Honest scope: "this
  origin speaks h2 and appears to downgrade / diverges h2-vs-h1", NEVER "this origin is smuggleable". FP
  discipline (constraint 4): baseline benign h2→h1 normalization first; cross-backend / normalization
  divergence → inconclusive; renders `DiscoveryOnly`/`Degraded`. If both legs cannot be obtained (the pair
  mechanism fails on a target), the family records `NotObserved`/`Degraded` honestly, never a false clean.
  Firing negative control: an h1-only (or non-downgrading) fixture does NOT emit a downgrade-surface finding.
  Net-free; no destructive gate (pure well-formed differential).
- [ ] **H2DESYNC-02** (P0-gated self-referential h2→h1 tunnelling oracle — FORK 1): **Phase 91 first runs a
  net-free feasibility spike** — does the gated client transmit ANY caller-influenced ambiguity a
  downgrading back-end could tunnel, and can a self-canary (`HTTP/1.1 …\r\n` in our OWN h2 response body,
  Kettle) be planted + observed? The recorded verdict determines the shipped ceiling:
  **(a) if feasible** → a self-referential canary oracle: safe-by-construction (observes only the scanner's
  OWN response body; smuggles an INVALID non-queueable request so the back-end closes the connection;
  bounded probe count; canary-scoped — NEVER a live redirect/`Set-Cookie`/cache-poison prefix to a third
  party), destructive-gated (`--allow-destructive`, else `PolicyBlocked`), `Firm` ONLY on a canary
  reproduced across ≥N rounds (else `Tentative`/`Degraded`), with a discriminating firing negative control
  (a clean h2 fixture shows no embedded H1 text). **(b) if infeasible** → the family renders `Unavailable`
  with the precise empirical note (the walled planting vector), no oracle code path built. Either branch is
  net-free, testable, and honest. The P91 feasibility verdict is recorded as a typed `gate_result`.
- [ ] **H2DESYNC-03** (rapid-reset bounded resilience observation — `Degraded`, destructive-gated): a
  bounded open+immediate-cancel burst (future-drop ⇒ `RST_STREAM`, no raw codec) via an in-harness burst
  primitive (the `race_burst` twin, `harness.rs:1334-1397`), metered against a reserved `EnumBudget`
  partition (non-starvation), hard-capped (`knobs.rs`, ~5–10 concurrent, single connection). Keys ONLY on
  observable proxies reqwest actually surfaces — connection **error-rate / latency-climb on a follow-up
  burst** vs an identical burst of *completed* requests (the discriminating negative control; GOAWAY is NOT
  a directly-readable signal through reqwest — red-team MINOR-2 — it manifests only as follow-up
  errors/latency). Renders `Degraded` (observational); `PolicyBlocked` without `--allow-destructive`.
  **Vuln confirmation is NOT attempted** (`Unavailable`, see H2DESYNC-04) — a bounded probe cannot
  distinguish "vulnerable" from "healthy, under-pushed"; no flood is ever emitted. Tests: pure `contract.rs`
  verdict fn flips `Degraded`↔`NotObserved` on synthetic outcome vectors; `PolicyBlocked` without the flag;
  burst-body no-new-egress assertion; real-path non-starvation.
- [ ] **H2DESYNC-04** (honest `Unavailable` + empirical wall proof + passive fingerprint): h2.CL, h2.TE,
  header-name/value CRLF injection, pseudo-header/request-line injection, CONTINUATION-flood, and
  rapid-reset *vuln-confirm* render `Unavailable` with a precise, source-cited one-line note (raw h2 frame
  control required; the one gated well-behaved client cannot emit it; a raw codec = a banned second egress).
  The **empirical wall proof** ships as a permanent net-free test: through the gated client, a contradictory
  `content-length` and a `transfer-encoding` header are rejected/overridden by `http`/`h2`/`hyper` (the
  negative control for these statuses). Passive version-fingerprint (`NotObserved`) is the ceiling for
  CONTINUATION-flood / rapid-reset — never an active flood. Tests: each family name is `--scan`-selectable
  (reserved-name detector) and renders `Unavailable` from day one; the wall-proof test fires.

### OUT — honest h2 detection output & coverage (1)

- [ ] **OUT-19**: cross-format serialization + honest §9.3 rendering of the v16 h2 findings (hidden-h2
  surface, downgrade fingerprint, tunnelling verdict, rapid-reset resilience) + the per-family
  `h2desync` coverage table (each row's status per constraint 5) across **JSON / NDJSON / SARIF 2.1.0**
  (round-trip). Run-level results are populated ONLY by an actually-executed probe (else `NotObserved` /
  `Unconfirmed`), kept SEPARATE from the static build-capability table. Documented notes: the malformed
  smuggling families `Unavailable` (with the raw-frame-control reason); rapid-reset resilience `Degraded` /
  vuln-confirm `Unavailable`; tunnelling per the P91 verdict; CWE-444 (smuggling) / CWE-400 (DoS). Family
  rows render `Unavailable` when `h2probe` is not compiled. Net-free round-trip test; default output
  byte-identical (`#[cfg]` + `skip_serializing_if`).
- [ ] Note: the per-family `h2desync` coverage-table ROW for each oracle lands in that oracle's OWN phase
  (92/93/94); OUT-19 owns the cross-format serialization + round-trip over the now-complete table.

### SEC — send-monopoly, DANGEROUS-family safety & hygiene (1)

- [ ] **SEC-18**: (a) the recursive `tests/sec_regression.rs` scan covers `src/detect/h2desync/**` + the
  in-harness version-seam + burst primitive path-aware and FIRES under `test-bypass`
  (`_h2_bypass_direct_send` + `_h2desync_bypass_direct_send` controls make a raw `h2`/`hyper`/`TcpStream`
  call inside `detect::` and PROVE the send-monopoly scan flags it); (b) burst-body + version-seam
  no-new-egress assertions (no `reqwest`/`.send(`/`.execute(`/`TcpStream`/`.connect(`/`h2::client` token
  beyond the delegated gated chain); (c) **DANGEROUS-family safe-by-construction review** — no code path
  emits a smuggling prefix to a third party; the tunnelling oracle (if built) is self-referential /
  invalid-request / canary-scoped / bounded; the malformed oracles are architecturally absent; (d)
  destructive gating: tunnelling + rapid-reset are hard `--allow-destructive` ⇒ `PolicyBlocked` otherwise;
  (e) credential/PII hygiene — no captured secret/cookie/token reaches any h2 finding output; (f) every
  probe passes the per-request gate — an out-of-scope / destructive-blocklisted URL is fully denied;
  origin-scoped.

### BUILD — feature gating, byte-unchanged default, banned-dep & release (2)

- [ ] **BUILD-31** (feature gating + byte-unchanged default + banned-dep gate + graph membership): `h2probe`
  is OFF by default; the always-compiled files it touches (`fetch.rs` ALPN, `harness.rs` version seam +
  `HarnessResult` field + burst primitive, `candidate.rs` version hint) carry ZERO un-gated lines (`nm`
  cfg-coverage gate 2/2 + no-always-compiled-source-diff guard). The byte-unchanged gate runs
  `cargo tree -e no-dev` (no features) and asserts the FULL sha256
  `== a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34` (mismatch = HARD fail).
  `scripts/banned-dep-gate.sh` gains a NEW per-feature clause: `cargo tree --features h2probe -e no-dev`
  PERMITS the `h2` crate but carries NO `aws-lc*`/`native-tls`/OpenSSL/`*-sys`/`tonic`/`prost`/`protoc`
  (do NOT reuse `RACE_EXTRA_BANNED`, which forbids h2; do NOT touch the race ban) + a **firing control**
  that PASSES on an h2-present-but-aws-lc-absent graph and FAILS if `aws-lc-sys` appears (the inverse of
  the race control). **Positive h2probe-graph membership assertion:** the graph adds EXACTLY the expected
  crates (`h2` + its pure-Rust deps `fnv`/`slab`/`indexmap`/`atomic-waker`/`tokio-util` where not already
  present) — a silent extra crate fails the gate. `cargo tree --features h2probe -e no-dev | grep -E
  'aws-lc|-sys'` == empty. Clippy == HEAD baseline (0 new).
- [ ] **BUILD-32** (determinism, per-family controls, release & close): net-free deterministic suite over
  every new path (pure verdict/contract fns byte-identical under fixed vectors; the tunnelling oracle
  deterministic on the h2c loopback fixture; timing asserted via a fixed `Clock` seam, never wall-clock;
  seeded `ChaCha` for probe labels; the server-side h2 fixture codec a `dev-dependency` only). Per-family
  firing negative controls (each ships in its own phase — positive fires on a discoverable fixture,
  negative does not); BUILD-32 owns the aggregate re-run + composition gate. Release verification —
  `cargo build --release --target x86_64-unknown-linux-musl` (default AND `--features h2probe`) ldd-clean
  static-PIE (musl reproducible-hash leg CI-only if toolchain absent locally — carried v4–v15 caveat).
  Docs (README + ARCHITECTURE) refreshed with HTTP/2 transport enablement, the honest h2 detection
  ceilings (hidden-h2 `DiscoveryOnly`, downgrade `DiscoveryOnly`/`Degraded`, tunnelling per the P91 verdict,
  rapid-reset `Degraded`/vuln-confirm `Unavailable`, malformed suite `Unavailable`), and the h2probe-graph
  dep note (h2 added ONLY in that graph; default byte-unchanged; aws-lc absent).

---

## Traceability

| REQ-ID | Phase | Success criterion |
|---|---|---|
| See `.planning/ROADMAP.md` traceability — phases 91–95 (roadmap-red-team folded before lock). | | |

**Requirement count: 11** (H2 ×3, H2DESYNC ×4, OUT ×1, SEC ×1, BUILD ×2).

---
*v16.0 Honest HTTP/2 transport + safe h2 detection — REQUIREMENTS (DRAFT). Reshaped at intake by 4-dim
domain research (STACK/FEATURES/ARCHITECTURE/PITFALLS, HIGH, source-verified against reqwest 0.13.4 +
h2 0.4.14 + RFC 9113 + PortSwigger/Kettle "HTTP/2: The Sequel is Always Worse" + CVE-2023-44487 /
CVE-2024-27316): the named malformed-frame desync suite is infeasible/unsafe through the ONE gated
well-behaved reqwest client (the exact single-chokepoint wall v14 hit rejecting h2 last-byte-sync) ⇒
co-driver reshaped to an honest HTTP/2 milestone [FORK 0]. The h2→h1 tunnelling oracle is P0-gated —
resolved empirically in Phase 91 before commit [FORK 1]. Grounded in-band against `src/detect/harness.rs`
(client sites + gate chain + build_request + race_burst), `src/fetch.rs` (rustls_config), `src/capability.rs`
(§9.3 lattice), and the v14 `race` family precedent. Phases 91–95 (5). **Roadmap-red-team ran (code-verified against HEAD 944406d) + folded before lock:** BLOCKER-1 (`h2probe` must pull `inject` — the §9.3 machinery is `inject`-gated) → feature token `["inject","reqwest/http2"]` (FORK 3 / H2-01 / constraints 1-2); MAJOR-1 (ALPN-over-TLS not testable from an h2c cleartext fixture) → H2-01 split net-free codec/readback vs a TLS-fixture/CI ALPN check; MAJOR-2 (a per-request `.version()` does not downgrade a pooled h2 connection) → version-pinned client PAIR (H2-02 / H2DESYNC-01 / constraint 2); MAJOR-3 (builder-site inventory + shared `rustls_config` ALPN) → constraint 2 corrected; MINOR-1 (P93 Branch-B expected) + MINOR-2 (rapid-reset proxy = error-rate/latency, not GOAWAY) + MINOR-3 (hidden-h2 = `DiscoveryOnly`) folded. The core honesty thesis + every stack/dep claim were independently source-confirmed.*
