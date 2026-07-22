---
phase: 91
title: HTTP/2 transport enablement + feasibility resolution — summary
requirements: [H2-01, H2-02, BUILD-31, H2DESYNC-02]
status: complete
---

# Phase 91 — SUMMARY

## What shipped
- **`h2probe = ["inject", "reqwest/http2"]`** OFF-by-default umbrella feature (Cargo.toml). Pulls the
  crate-free `inject` umbrella (the §9.3 machinery is `inject`-gated — RT:BLOCKER-1) + reqwest's
  pure-Rust `http2` passthrough. Adds EXACTLY `{fnv, h2, tokio-util}` to the h2probe graph; the
  DEFAULT `-e no-dev` graph is byte-unchanged.
- **ALPN gated in the shared `rustls_config()`** (`src/fetch.rs`): under `#[cfg(feature="h2probe")]`
  the config advertises `alpn_protocols=[b"h2", b"http/1.1"]`; the DEFAULT ClientHello is byte-identical
  (no ALPN extension). FORK-2 premise (reqwest passes the config through untouched) empirically
  confirmed by the TLS fixture.
- **Version-pinned client PAIR** (`fetch::build_h2_client` / `build_h1_pinned_client`) built on the
  same `rustls_config`, plus `Identity::anonymous_with_client` — the PAIR routes through the SAME
  gated door `inject_as_gated` (an extension, not a 2nd egress). The h1 leg is a separate
  `http1_only` CLIENT (red-team MAJOR-2: a per-request `.version()` does NOT downgrade a pooled h2
  connection).
- **`HarnessResult.version`** `#[cfg(feature="h2probe")]`-gated owned-`String` field, populated from
  `response.version()` at all 6 gated-door construction sites — the honest negotiated-protocol
  readback (never the requested version).
- **Byte-unchanged gates**: `tests/h2probe_cfg_coverage.rs` (nm cfg-coverage 2/2 + default-graph
  sha256 pin + no-always-compiled-source-diff guard over `fetch.rs`/`harness.rs`/`idor.rs`);
  `scripts/banned-dep-gate.sh` + `tests/banned_dep_gate.rs` h2probe clause (permits `h2`, bans
  aws-lc/`*-sys`/native-tls/gRPC/libxml/serde_yaml) + inverse firing control + positive membership.
- **Net-free tests**: `tests/h2probe_transport.rs` (h2c codec + version readback, h1-pinned
  `HTTP/1.1`, ALPN-over-TLS `HTTP/2.0`); `tests/h2probe_feasibility.rs` (the H2DESYNC-02 spike).

## Gate evidence
- **Default dep sha**: `cargo tree -e no-dev | sha256sum` == `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34` — UNCHANGED (HARD gate).
- **h2probe graph**: `cargo tree --features h2probe -e no-dev | grep -E 'aws-lc|-sys'` == EMPTY;
  `h2 v0.4.15` present; delta over default == EXACTLY `{fnv, h2, tokio-util}`.
- **nm cfg-coverage 2/2**: default rlib has NONE of `{build_h2_client, build_h1_pinned_client,
  anonymous_with_client}`; the `--features h2probe` rlib has ALL.
- **banned-dep gate**: `sh scripts/banned-dep-gate.sh` PASS; h2probe clause OK; inverse firing
  control FIRES on `aws-lc-sys` + `tonic`, clean on `{h2, fnv, tokio-util}`.
- **Clippy**: `--features h2probe` == the `inject` baseline (2 pre-existing inject-gated warnings, 0
  new).
- **Builds**: `cargo build` (default) green; `cargo build --features h2probe` green.
- **Tests**: the P91 net-free suites — `h2probe_transport` 3/0, `h2probe_feasibility` 3/0,
  `h2probe_cfg_coverage` 4/0, `banned_dep_gate::build31…` 1/0. Full `cargo test --features h2probe`
  green post-commit (the sole pre-commit failure was `race_cfg_coverage`'s HEAD source-diff guard — a
  commit-ordering artifact, since HEAD lacked the h2probe-gated lines; resolved once HEAD advanced).

## H2DESYNC-02 feasibility verdict (FORK 1 decider)

```yaml
gate_result:
  gate: H2DESYNC-02-feasibility
  fork: FORK-1
  evaluator: Phase91Runner
  phase: 91
  verdict: infeasible
  net_free: true
  consequence: "P93 renders the h2->h1 tunnelling family Unavailable (Branch B) — NO oracle code path built."
  evidence:
    wall_proof_cl_te:
      test: "tests/h2probe_feasibility.rs::contradictory_cl_te_is_walled_on_h2"
      observed: "reqwest/h2 REJECTS the send outright (`.send()` -> Err) when a request carries both
        `content-length` and `transfer-encoding: chunked`; `transfer-encoding` is an h2-forbidden
        connection-specific header (RFC 7540 8.1.2.2). The contradictory CL/TE pair NEVER crosses the
        wire — this is the permanent H2DESYNC-04 negative control."
    crlf_request_line_injection:
      test: "tests/h2probe_feasibility.rs::crlf_header_value_injection_is_rejected_by_http_crate"
      observed: "a CRLF-bearing header value is rejected UPSTREAM by the `http` crate; no sendable
        request is constructed, so a smuggled request line cannot be planted via a header."
    self_canary_observability:
      test: "tests/h2probe_feasibility.rs::self_canary_is_observable_only_as_body_bytes"
      observed: "a `HTTP/1.1 ...\\r\\n` canary is planted + read back verbatim, but ONLY as ordinary
        h2 DATA-frame body bytes — the h2 framing delivers it as a body, never reinterprets it as a
        request line. Byte-echo is observable; a tunnelling primitive is NOT."
  rationale: >
    The transmit side is WALLED: the ONE gated well-behaved reqwest -> hyper -> h2 client cannot emit
    ANY caller-influenced request-framing ambiguity a downgrading back-end could tunnel — h2 rejects
    connection-specific headers on send, the `http` crate rejects CRLF, pseudo-headers are derived
    from the Request, and content-length is derived from the body. The self-canary is observable only
    as inert body bytes over canonical h2 frames; observability without a transmittable ambiguity is
    not a smuggle primitive. A genuine tunnel would additionally require a real downgrading back-end
    (impossible to include net-free) AND a transmittable ambiguity (walled). Verdict: infeasible.
```
