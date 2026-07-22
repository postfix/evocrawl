# Roadmap: EvoCrawl (Rust) — v16.0 Honest HTTP/2 transport + safe h2 detection

## Overview

**Enable HTTP/2 on the ONE gated client and ship the h2 detection capabilities a well-behaved client can
honestly deliver — nothing it cannot.** Four-dimension domain research (STACK/FEATURES/ARCHITECTURE/PITFALLS,
HIGH, source-verified) converged on a milestone-reshaping wall: reqwest 0.13's `http2` feature is a
spec-compliant `hyper → h2` client that **cannot emit the malformed/ambiguous frames every classic h2-desync
*smuggling* technique requires** (`h2 check_headers` hard-rejects `transfer-encoding`/connection-specific
headers on every send; the `http` crate rejects CRLF/colon upstream; pseudo-headers are derived from the
`Request`; reqwest derives content-length from the body). The only raw-framing path is `h2`'s low-level
`SendStream` = a **second egress stack = a hard single-chokepoint violation** (the exact wall v14 hit
rejecting HTTP/2 last-byte-sync races). So the named suite (h2.CL / h2.TE / CONTINUATION-flood / rapid-reset)
is infeasible or unsafe as confirmed-vuln oracles.

**Co-driver scope LOCK (kickoff, FORK 0):** ship an **honest HTTP/2 milestone** — (1) HTTP/2 transport
enablement (feature-gated `h2probe`, byte-unchanged default, h2-only-in-graph banned-dep clause); (2)
hidden-h2 / ALPN-only surface discovery = `DiscoveryOnly`; (3) h2→h1 downgrade-divergence fingerprint =
`DiscoveryOnly`/`Degraded`; (4) a **P0-gated** self-referential h2→h1 tunnelling oracle (`Firm`-if-reproduced,
else honestly `Degraded`/`Unavailable`); (5) explicit `Unavailable` for h2.CL / h2.TE / header+pseudo
injection / CONTINUATION-flood / rapid-reset-vuln-confirm, each with a precise justification + the empirical
wall proof, and passive version-fingerprint `NotObserved` where applicable. Mirrors v10's
`Degraded`/`PolicyBlocked` honesty and v14's h2-race rejection exactly.

**Per-family ceilings (research-locked; in REQUIREMENTS.md):** the malformed smuggling oracles are
`Unavailable` **by construction** (raw frame control = a banned second egress) — not built, never a fake
`Supported`; the tunnelling oracle's status is resolved by a **Phase 91 net-free feasibility spike** (recorded
`gate_result`) BEFORE any oracle is committed; rapid-reset is vuln-confirm `Unavailable` + bounded
resilience-observation `Degraded` (destructive-gated); every DANGEROUS oracle is self-referential /
observational (never poisons a third party) — safe-by-construction, not merely gated.

**Off-by-default `h2probe` extends the ONE client** (reqwest `http2` passthrough ⇒ adds only pure-Rust
`h2 0.4`; NO `aws-lc` — that enters only via reqwest's `rustls` feature, avoided via `rustls-no-provider` +
ring). Default `cargo tree -e no-dev` sha `a7753795…` stays unchanged (h2 enters ONLY the `h2probe` graph).
**Honesty distinction from v13 (stated, not hidden):** v16 DOES add a new crate (`h2`), but ONLY in the
`h2probe` graph; the default binary is byte-unchanged.

**Why this is tractable — the seams are shipped; the wall is understood.**
- **The client is extended, never forked into an UNGATED egress** (red-team MAJOR-2/3). The ALPN mutation
  lands in the SHARED `rustls_config()` (`fetch.rs:15`), which every rustls_config client calls
  (`harness.rs:53/79/108/142`; `fetch.rs:40/62/86`; `login.rs:267`; `oauth.rs:107`; `oast/interactsh.rs:127`
  uses reqwest-default TLS — a separate carve-out) — acceptable because ALPN advertises both + `h2probe` is
  off by default. The h2-vs-h1 differential uses a version-pinned client PAIR (h1-pinned + h2) on the same
  `rustls_config` + the same gated door — an extension, not a 2nd egress; a per-request `.version()` alone
  does NOT downgrade a pooled h2 connection. The invariant is no-new-UNGATED-egress, not one-Client-object.
- **The Detector + oracle + firing-control pattern is proven.** The v14 `race` family (bounded concurrent
  burst, observable-proxy `Degraded`, destructive-gated, in-harness `race_burst` primitive,
  `_race_bypass_direct_send` control) is the exact precedent; v16's `h2desync/**` mirrors it.
- **The §9.3 honesty machinery is shipped.** The 7-status `CapabilityStatus` + `honest_status()`
  (`capability.rs`) + `Detector::family_coverage()` threading render `Unavailable`/`DiscoveryOnly`/`Degraded`
  verbatim — no new status (v11/v14 both reused it).
- **The net-free test substrate exists.** h2c prior-knowledge over plain loopback TCP (no TLS ⇒ no
  rustls/aws-lc in the DEV graph — the proto-ws precedent); a fixture EMITS the observable signal (a DATA
  body containing `HTTP/1.1 …\r\n` for the tunnelling oracle); a fixed `Clock` seam for timing.

**Independence gates:** research reshaped the milestone at intake (FORK 0, co-driver-ratified). The
**roadmap-red-team runs on this drafted roadmap** and its findings are folded before lock (see footer).

---

## Phase details

### Phase 91 — HTTP/2 transport enablement + feasibility resolution (substrate; gates the milestone)
**Goal:** enable HTTP/2 on the one gated client, prove the default binary is byte-unchanged, AND resolve the
two load-bearing empirical unknowns that gate the rest of the milestone — (a) does h2 negotiate under the
preconfigured-TLS ALPN cfg-gate, and (b) is the h2→h1 tunnelling oracle feasible or `Unavailable`. This is
the single highest-risk phase; it is done inline before P92/P93/P94 fan out. **(FORK 1/FORK 2 decider.)**
**Requirements:** H2-01, H2-02, BUILD-31 (byte-unchanged + banned-dep leg), H2DESYNC-02 (feasibility verdict).
**Success criteria:**
1. `h2probe = ["inject", "reqwest/http2"]` OFF by default (pulls the crate-free `inject` umbrella that hosts
   the `inject`-gated §9.3 machinery — red-team BLOCKER-1); `rustls_config()` (`fetch.rs:15-28`) sets
   `alpn_protocols=[b"h2",b"http/1.1"]` `#[cfg(feature="h2probe")]`-gated; the version-pinned client PAIR
   (h1-pinned + h2) built on the same config + routed through `inject_as_gated`; a `#[cfg]`-gated
   negotiated-version field on `HarnessResult` (`:216-229`) from `response.version()` (`:475-478`). **Net-free
   h2c loopback** validates the `http2` CODEC + `Response::version()` readback (h2 leg reads `HTTP/2`,
   h1-pinned leg reads `HTTP/1.1`). **ALPN-over-TLS negotiation** (which the h2c cleartext test structurally
   cannot exercise — red-team MAJOR-1) is validated by a dev-dep rustls+ring self-signed TLS loopback fixture
   (no aws-lc, `-e no-dev`-invisible) OR a CI/manual live check. FORK-2's premise is source-confirmed
   (reqwest's `BuiltRustls` passes the config untouched ⇒ ALPN must be set by us) — the "reshape if ALPN
   fails" branch is about the TLS-fixture result, not the h2c test. **These transport SCs land regardless of
   the SC3 feasibility verdict** (decoupled — red-team MINOR-1).
2. Byte-unchanged default: `cargo tree -e no-dev` FULL sha256 `== a7753795…` (hard fail on mismatch); `nm`
   cfg-coverage 2/2 (default rlib has no h2probe-only symbols); `banned-dep-gate.sh` gains the h2probe
   per-feature clause (permits `h2`, bans `aws-lc*`/`*-sys`/`native-tls`/OpenSSL/`tonic`/`prost`) + the
   inverse firing control (passes h2-present/aws-lc-absent, fails if `aws-lc-sys` appears); `cargo tree
   --features h2probe -e no-dev | grep -E 'aws-lc|-sys'` empty. Race ban untouched.
3. **Tunnelling feasibility spike (FORK 1 decider), net-free, recorded as a typed `gate_result`:** through
   the gated client, empirically confirm (i) a contradictory `content-length` and a `transfer-encoding`
   header are rejected/overridden by `http`/`h2`/`hyper` (the wall proof — becomes the permanent H2DESYNC-04
   negative control), and (ii) whether the client can transmit ANY caller-influenced ambiguity a downgrading
   back-end could tunnel + whether a self-canary (`HTTP/1.1 …\r\n` in our OWN h2 response body) can be
   planted + observed on the loopback fixture. The verdict (`feasible` ⇒ P93 builds the oracle; `infeasible`
   ⇒ P93 renders `Unavailable`) is recorded before P93 starts.

### Phase 92 — Hidden-h2 discovery + h2→h1 downgrade fingerprint (`DiscoveryOnly`)
**Goal:** ship the two well-formed, read-safe discovery capabilities that survive the wall — hidden-h2/ALPN
surface discovery and the h2-vs-h1 downgrade-divergence fingerprint — with the `h2desync` module skeleton,
reserved-name detector, §9.3 rows, and firing controls.
**Requirements:** H2-03, H2DESYNC-01, OUT-19 (per-family rows), SEC-18 (discovery-path scan).
**Success criteria:**
1. `src/detect/h2desync/**` created gated `#[cfg(feature="h2probe")]` (parent mod in `detect/mod.rs`,
   mirroring `race`), with `mod.rs` (+ `_h2desync_bypass_direct_send` control), `reserved.rs`
   (honest-`Unavailable` reserved-name detector so every family name is `--scan`-selectable + renders in
   §9.3 from the first file), `coverage.rs`, and `downgrade.rs`. Registered in `main.rs` beside the race
   registrations.
2. H2-03 hidden-h2 discovery: a benign h2 prior-knowledge GET through the ONE gated door (read-classified,
   no `--allow-destructive`) surfaces an h2-only origin ⇒ `DiscoveryOnly` (identified, not
   execute/mutate-exercised — red-team MINOR-3); firing control: an h1-only fixture yields NO hidden-h2
   finding. H2DESYNC-01 downgrade fingerprint: a well-formed h2-vs-h1 differential (via the H2-02
   version-pinned client PAIR, not a per-request `.version()` on one pooled client — red-team MAJOR-2) keyed
   on `HarnessResult.version` + status/header/timing deltas,
   with benign-normalization baselining (constraint 4) ⇒ `DiscoveryOnly`/`Degraded`; firing control: a
   non-downgrading fixture does not emit a finding. Net-free.
3. The `h2desync` coverage rows for hidden-h2 + downgrade render their honest status; byte-unchanged default
   held; SEC-18 recursive scan covers the new discovery paths and FIRES under `h2probe,test-bypass`.

### Phase 93 — h2→h1 tunnelling oracle (P0-gated: `Firm`-if-reproduced, else honest `Unavailable`)
**Goal:** ship the tunnelling capability at the true ceiling the P91 feasibility verdict established —
either a safe self-referential canary oracle or (the EXPECTED outcome given the P91 wall proof — red-team
MINOR-1) an honest `Unavailable` with the empirical wall proof; right-sized accordingly.
**Requirements:** H2DESYNC-02 (build/close per verdict), OUT-19 (row), SEC-18 (safe-by-construction review).
**Success criteria:**
1. **Branch A — P91 verdict `feasible`:** `h2desync/tunnelling.rs` implements a self-referential canary
   oracle — observes ONLY the scanner's OWN h2 response body for embedded `HTTP/1.1 …\r\n` (Kettle's
   definitive tell); smuggles an INVALID non-queueable request so the back-end closes the connection
   (never a valid queueable prefix); canary-scoped (never a live redirect/`Set-Cookie`/cache-poison to a
   third party); bounded probe count; `--allow-destructive` gated (`PolicyBlocked` without it). `Firm` ONLY
   on a canary reproduced across ≥N rounds (else `Tentative`/`Degraded`). Net-free: a fixture whose DATA
   body contains `HTTP/1.1 200 OK\r\n…` fires; a clean-body sibling (the discriminating negative control)
   does not.
   **Branch B — P91 verdict `infeasible`:** no oracle code path is built; the tunnelling row renders
   `Unavailable` with the precise, source-cited note (the walled planting vector) + the H2DESYNC-04 wall
   proof as its evidence. A source-scoped assertion confirms no code constructs a smuggling prefix.
2. The `h2desync` tunnelling coverage row renders the shipped status (Branch A: `Supported`(Firm)/`Degraded`;
   Branch B: `Unavailable`); the recorded P91 `gate_result` is cited as the basis.
3. SEC-18 DANGEROUS-family safe-by-construction review for this oracle: self-referential / invalid-request /
   canary-scoped / bounded (Branch A) or architecturally absent (Branch B); no third-party-poisoning path;
   burst/door no-new-egress assertion; byte-unchanged default held.

### Phase 94 — Rapid-reset resilience probe (`Degraded`) + malformed-suite honest `Unavailable`
**Goal:** ship the bounded rapid-reset resilience observation (destructive-gated `Degraded`) and lock the
honest `Unavailable` statuses (+ empirical wall proof + passive fingerprint) for the malformed smuggling
families, completing the family's §9.3 rows.
**Requirements:** H2DESYNC-03, H2DESYNC-04, OUT-19 (per-family rows), SEC-18 (burst door-body), BUILD-32 (controls).
**Success criteria:**
1. `h2desync/rapid_reset.rs` + `knobs.rs` bounded caps: a bounded open+immediate-cancel burst (future-drop
   ⇒ `RST_STREAM`) via an in-harness burst primitive (the `race_burst` twin, `harness.rs:1334-1397`),
   metered against a reserved `EnumBudget` partition (real-path non-starvation test), hard-capped
   (~5–10 concurrent, single connection). Keys ONLY on observable proxies reqwest actually surfaces —
   connection error-rate / latency-climb on a follow-up burst vs an identical burst of completed requests
   (the discriminating negative control; GOAWAY is NOT a directly-readable signal through reqwest — red-team
   MINOR-2); renders `Degraded`
   (observational); `PolicyBlocked` without `--allow-destructive`; burst-body no-new-egress assertion.
2. H2DESYNC-04: h2.CL / h2.TE / header-name+value injection / pseudo-header injection / CONTINUATION-flood /
   rapid-reset-vuln-confirm render `Unavailable` with precise source-cited notes; the empirical **wall
   proof** test (contradictory CL + `transfer-encoding` rejected/overridden through the gated client) fires
   as the negative control; passive version-fingerprint `NotObserved` for the DoS families (no active flood
   ever emitted — a behaviour assertion, not a network test). CWE-444 (smuggling) / CWE-400 (DoS), never
   CWE-840.
3. The `h2desync` rows for rapid-reset (Degraded) + the malformed suite (Unavailable) render; per-family
   firing negative controls (pure `contract.rs` verdict fns flip on synthetic vectors); byte-unchanged
   default held.

### Phase 95 — Honest output, safety, determinism, release & close
**Goal:** serialize the now-complete `h2desync` coverage table + findings honestly, re-assert the
safety/determinism/byte-unchanged gates over the full composition, refresh docs, run the independent security
review + MILESTONE-AUDIT.
**Requirements:** OUT-19 (serialization), SEC-18 (final), BUILD-31 (final), BUILD-32 (aggregate + release).
**Success criteria:**
1. OUT-19: the v16 h2 findings (hidden-h2 surface, downgrade fingerprint, tunnelling verdict, rapid-reset
   resilience) + the per-family `h2desync` two-axis coverage table (rows landed in 92–94) serialize across
   JSON / NDJSON / SARIF 2.1.0 (round-trip); run-level results populated ONLY by an executed probe (else
   `NotObserved`/`Unconfirmed`), kept separate from the static build-capability table; `Unavailable` when
   `h2probe` is off; default output byte-identical.
2. SEC-18 final: recursive send-monopoly scan + `_h2_bypass_direct_send` / `_h2desync_bypass_direct_send`
   controls fire under `h2probe,test-bypass`; burst + version-seam no-new-egress; DANGEROUS-family
   safe-by-construction sign-off; destructive gating (tunnelling + rapid-reset `PolicyBlocked` without the
   flag); credential/PII hygiene (no secret in any h2 finding); per-request gate denial (out-of-scope /
   blocklisted). BUILD-31 final: `cargo tree -e no-dev` default sha256 `== a7753795…` (hard fail on
   mismatch); positive h2probe-graph membership (exactly the expected crates — no silent extra); extended
   graph banned-dep-class-clean + firing control; `nm` cfg-coverage 2/2; clippy 0 new.
3. BUILD-32: net-free deterministic suite green (pure verdict/contract fns byte-identical; tunnelling
   deterministic on the loopback fixture; timing via a fixed `Clock` seam, never wall-clock; server-side
   h2 fixture codec a dev-dependency only); aggregate re-run of the per-family firing controls;
   `--release --target x86_64-unknown-linux-musl` (default + `--features h2probe`) ldd-clean static-PIE
   (musl reproducible-hash leg CI-only if toolchain absent); README + ARCHITECTURE refreshed (HTTP/2
   transport, honest h2 detection ceilings, h2probe-graph dep note); independent security review +
   MILESTONE-AUDIT = PASS.

---

## Traceability

| REQ-ID | Phase | Success criterion |
|---|---|---|
| H2-01 | 91 | SC1 (h2probe feature + cfg-gated ALPN + transport; byte-unchanged) |
| H2-02 | 91 | SC1 (per-request version seam + HarnessResult negotiated-version readback) |
| H2-03 | 92 | SC2 (hidden-h2 prior-knowledge discovery, DiscoveryOnly + control) |
| H2DESYNC-01 | 92 | SC2 (h2-vs-h1 downgrade fingerprint, DiscoveryOnly/Degraded + control) |
| H2DESYNC-02 | 91 (feasibility verdict) + 93 (build/close per verdict) | 91-SC3 + 93-SC1/2/3 |
| H2DESYNC-03 | 94 | SC1 (rapid-reset bounded resilience, Degraded, destructive-gated, non-starvation) |
| H2DESYNC-04 | 94 | SC2 (malformed suite Unavailable + empirical wall proof + passive fingerprint) |
| OUT-19 | 92/93/94 (per-family rows) + 95 (serialization) | 92-SC3 + 93-SC2 + 94-SC3 + 95-SC1 |
| SEC-18 | 92 (discovery scan) + 93 (safe-by-construction) + 94 (burst door-body) + 95 (final) | 92-SC3 + 93-SC3 + 94-SC1 + 95-SC2 |
| BUILD-31 | 91 (byte-unchanged + banned-dep) + 95 (final + graph membership) | 91-SC2 + 95-SC2 |
| BUILD-32 | 94 (per-family controls) + 95 (aggregate + determinism + release) | 94-SC3 + 95-SC3 |

**Coverage: 11/11 requirements mapped across 5 phases (91–95). 100%.**

---
*v16.0 Honest HTTP/2 transport + safe h2 detection roadmap. Phases continue from v15's 90. The milestone was
reshaped at intake by 4-dim domain research (HIGH, source-verified): the named malformed-frame desync suite
is infeasible/unsafe through the ONE gated well-behaved reqwest client (the exact single-chokepoint wall v14
hit) ⇒ co-driver-locked to an honest HTTP/2 milestone [FORK 0]. Risk-first: P91 is the substrate + the FORK 1
tunnelling-feasibility decider + the FORK 2 ALPN decider, done inline before P92/P93/P94 fan out. The
tunnelling oracle's shipped status is resolved empirically in P91, not assumed. **Roadmap-red-team ran
(code-verified against HEAD 944406d) + folded before lock:** BLOCKER-1 (`h2probe` must pull `inject` — the
§9.3 machinery is `inject`-gated) → feature token `["inject","reqwest/http2"]`; MAJOR-1 (ALPN-over-TLS not
testable from an h2c cleartext fixture) → P91-SC1 split (net-free codec/readback vs a TLS-fixture/CI ALPN
check); MAJOR-2 (a per-request `.version()` does not downgrade a pooled h2 connection) → version-pinned
client PAIR; MAJOR-3 (builder-site inventory + shared `rustls_config` ALPN) → Overview corrected; MINOR-1
(P93 Branch-B expected) + MINOR-2 (rapid-reset proxy = error-rate/latency, not GOAWAY) + MINOR-3 (hidden-h2
= `DiscoveryOnly`) folded. Core honesty thesis + every stack/dep claim independently source-confirmed.
Phases 91–95 (5). Co-driver-approved pending.*
