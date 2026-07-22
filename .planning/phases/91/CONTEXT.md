---
phase: 91
title: HTTP/2 transport enablement + feasibility resolution
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
requirements: [H2-01, H2-02, BUILD-31, H2DESYNC-02]
milestone: v16.0
---

# Phase 91 — HTTP/2 transport enablement + feasibility resolution

## Why this phase exists
The single highest-risk phase of v16.0. It runs INLINE before P92/P93/P94 fan out because it
resolves the two load-bearing empirical unknowns that gate the rest of the milestone:
1. Does HTTP/2 negotiate through the ONE gated client once we advertise ALPN, WITHOUT changing the
   byte-identical default binary? (transport enablement — FORK 2)
2. Is the h2→h1 tunnelling oracle feasible, or must P93 render `Unavailable`? (feasibility VERDICT
   only — no oracle is built here — FORK 1)

## Scope (what P91 owns)
- **H2-01** transport enablement: off-by-default `h2probe = ["inject", "reqwest/http2"]`; ALPN set
  in the shared `rustls_config()` gated `#[cfg(feature="h2probe")]`; byte-unchanged default.
- **H2-02** version-pinned client PAIR (h1-pinned + h2) on the same `rustls_config`, routed through
  the SAME gated door `inject_as_gated`; a `#[cfg]`-gated negotiated-version field on `HarnessResult`
  populated from `response.version()`.
- **BUILD-31** byte-unchanged default (dep-sha + nm cfg-coverage 2/2 + no-source-diff guard) +
  banned-dep h2probe clause (permits `h2`, bans `aws-lc*`/`*-sys`/… ) + firing control + positive
  membership.
- **H2DESYNC-02** feasibility spike: a net-free `gate_result` verdict (`feasible`/`infeasible`) with
  precise rationale. **NO oracle code is built in P91.**

## Non-goals (explicitly deferred)
- The `src/detect/h2desync/**` module, family detectors, reserved-name detectors, §9.3 rows,
  cross-format serialization — all P92/P93/P94/OUT-19.
- `candidate.rs` version-hint — belongs to the oracle phase that consumes it, not P91.
- Any live-network probe. Everything is net-free (loopback fixtures).

## Verifiable bar (success criteria — the hard gate)
**SC1 (H2-01 + H2-02 transport):**
- Cargo.toml gains `h2probe = ["inject", "reqwest/http2"]` OFF by default (MUST pull `inject`;
  BLOCKER-1).
- `rustls_config()` sets `alpn_protocols=[b"h2",b"http/1.1"]` gated `#[cfg(feature="h2probe")]`;
  DEFAULT ClientHello byte-identical.
- version-pinned client PAIR built on the same `rustls_config`, routed through `inject_as_gated`.
- `HarnessResult` gains a `#[cfg(feature="h2probe")]`-gated owned-`String` negotiated-version field
  from `response.version()`; honest — records what actually negotiated.
- Net-free h2c loopback validates the `http2` CODEC + `Response::version()==HTTP_2` readback; the
  h1-pinned leg reads `HTTP/1.1`.
- ALPN-over-TLS negotiation validated by a dev-dep rustls+ring self-signed TLS loopback fixture
  (NO aws-lc, `-e no-dev`-invisible) OR a carried CI/manual caveat.

**SC2 (BUILD-31 byte-unchanged + banned-dep):**
- `cargo tree -e no-dev` (no features) FULL sha256 `== a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34` (HARD fail on mismatch).
- `nm` cfg-coverage 2/2 (default rlib has no h2probe-only symbols; `--features h2probe` has all).
- `scripts/banned-dep-gate.sh` gains a NEW h2probe clause (permits `h2`, bans
  `aws-lc*`/`native-tls`/OpenSSL/`*-sys`/`tonic`/`prost`/`protoc`) + inverse firing control; does NOT
  reuse `RACE_EXTRA_BANNED`; does NOT touch the race ban.
- Positive h2probe-graph membership: the graph adds EXACTLY the expected crates; a silent extra
  crate fails. `cargo tree --features h2probe -e no-dev | grep -E 'aws-lc|-sys'` == empty.
- Clippy == HEAD baseline (0 new warnings).

**SC3 (H2DESYNC-02 feasibility spike — FORK 1 decider):**
- Through the gated client, empirically confirm (i) a contradictory `content-length` +
  `transfer-encoding` header pair is rejected/overridden by `http`/`h2`/`hyper` (the WALL PROOF —
  becomes the permanent H2DESYNC-04 negative control), AND (ii) whether the client can transmit ANY
  caller-influenced request-framing ambiguity a downgrading back-end could tunnel + whether a
  self-canary (`HTTP/1.1 …\r\n` in a body) can be planted + observed on the loopback fixture.
- Record the verdict as a typed `gate_result` block in SUMMARY.md (` ```yaml ` fence, `evaluator:`
  set). `feasible` ⇒ P93 builds the oracle; `infeasible` ⇒ P93 renders `Unavailable`.

## Acceptance
- 4 planning artifacts on disk under `.planning/phases/91/`.
- `cargo build` (default) green; `cargo build --features h2probe` green;
  `cargo test --features h2probe` green (X passed / 0 failed).
- Default dep sha UNCHANGED. Banned-dep gate + firing control pass. nm cfg-coverage 2/2.
- Feasibility `gate_result` recorded in SUMMARY.md with rationale.
- Committed: `feat(h2probe): phase 91 — HTTP/2 transport enablement + feasibility verdict`.
