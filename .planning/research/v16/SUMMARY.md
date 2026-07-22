# v16.0 Research Summary — HTTP/2 transport + h2-desync detection

**Synthesized by:** architect (in-band, from 4 parallel researchers: STACK/librarian, FEATURES, ARCHITECTURE, PITFALLS).
**Date:** 2026-07-21. **Grounding:** HIGH — source-verified against reqwest 0.13.4 + h2 0.4.14 crate source, RFC 9113, PortSwigger/Kettle "HTTP/2: The Sequel is Always Worse", CVE-2023-44487 (rapid reset), CVE-2024-27316 (CONTINUATION flood).

## Headline (a milestone-reshaping finding — v13/v14 class)

**The co-driver-locked scope — "h2-desync/smuggling oracle suite (h2.CL, h2.TE, CONTINUATION-flood, rapid-reset)" — is largely INFEASIBLE through EvoCrawl's ONE gated `reqwest → hyper → h2` client.** All four dimensions converged independently: the client is **spec-compliant by construction**, walling off malformed-frame desync at three layers:
1. the `http` crate rejects CR/LF/NUL/colon/space in header names/values before `h2` sees bytes;
2. `h2 0.4.14` `send.rs:81-97 check_headers` HARD-REJECTs connection-specific headers (`transfer-encoding`, `connection`, `TE != trailers`, …) on **every** send → **h2.TE impossible**;
3. pseudo-headers + content-length are **derived** from the `Request` (client.rs:1604-1660), not settable → no `:path` duplication, no CL-contradicting-DATA (**h2.CL not reachable via the public API**).

The only raw-framing path (`h2`'s low-level `SendStream`) **is itself a second egress client = a hard violation of the single-gated-`Harness`-chokepoint invariant** (the exact wall v14 hit rejecting HTTP/2 last-byte-sync races) — and it still runs `check_headers`. **CONTINUATION-flood and rapid-reset are DoS by nature** (the probe *is* the attack) → never safe to actively run against a live target.

## What IS feasible, safe, and honest (the reshaped capability set)

| Capability | §9.3 status | Why |
|---|---|---|
| **HTTP/2 transport enablement** (reqwest `http2`, ALPN `[h2,http/1.1]`, per-request version, `Response::version()` readback) | Supported | Clean; adds only pure-Rust `h2 0.4`; stays rustls+ring (NO aws-lc — that's only reqwest's `rustls` feature, avoided via `rustls-no-provider`); static-musl-safe |
| **Hidden-h2 / ALPN-only surface discovery** (services reachable only over h2) | Supported / DiscoveryOnly | Well-formed prior-knowledge probe; safe; real reach surface |
| **h2→h1 downgrade divergence fingerprint** (compare h2 vs h1 response behavior) | DiscoveryOnly / Degraded | Well-formed differential; flags a downgrade topology, NOT a confirmed vuln (LB/CDN normalization ⇒ FP-prone; needs a discriminating control) |
| **h2→h1 tunnelling via a SELF-REFERENTIAL canary** (Kettle: injected h1 headers reflected into **your own** h2 response body) | Firm-if-reproduced / else Degraded | The one genuine "smuggling" signal that survives: you split **your own** connection and observe **your own** response — **no victim poisoning**. Destructive-gated + bounded. (Feasibility of the injection vector through the well-formed client is the P0 spike below.) |
| h2.CL / h2.TE / header-&-pseudo-header injection | **Unavailable** | Require malformed framing the one client cannot emit (raw codec = banned 2nd egress) |
| CONTINUATION-flood / rapid-reset **active** oracle | **Unavailable** (passive version-fingerprint = NotObserved) | The active probe IS a DoS; unsafe by construction; raw frames needed |

## Open feasibility nuance → a P0 spike in phase 1

R_Stack/R_Features conclude the public reqwest/h2 API cannot emit a contradictory Content-Length or the tunnelling vector (walled). R_Pitfalls flags h2.CL as "Degraded-pending-empirical-probe" and the self-referential tunnelling canary as the one potentially-Firm safe oracle. **A P0 net-free feasibility spike (does the gated client transmit ANY caller-influenced ambiguity a downgrading backend could tunnel? can the self-canary be planted + observed in our own response?) resolves Supported-vs-Unavailable for the tunnelling oracle definitively** — before any oracle is committed. If it fails, the milestone is honestly "transport + hidden-h2 discovery + downgrade fingerprint" with the rest Unavailable.

## Stack / dependency (BUILD)

- `reqwest http2 = ["dep:h2","hyper/http2","hyper-util/http2","hyper-rustls?/http2"]` → adds **only** pure-Rust `h2 0.4` (a NEW crate — `h2` is NOT in Cargo.lock today, `grep -c '"h2"' Cargo.lock = 0`). No `aws-lc` (grep 0). Banned-class-clean.
- **Byte-unchanged default MUST be preserved by feature-gating:** the new HTTP/2 capability + `h2` live behind an off-by-default feature (e.g. `h2probe`); the default `cargo tree -e no-dev` sha `a7753795…` stays unchanged (h2 only enters the feature graph). **`scripts/banned-dep-gate.sh` currently BANS `h2`** (it's in the banned regex for the race graph) → needs a per-feature clause permitting `h2` **only** in the new feature graph while still banning `aws-lc*`/`*-sys`/`tonic`/`prost`/protobuf-class.
- **Critical integration subtlety (ARCH):** `rustls_config()` (`fetch.rs:15`) sets no ALPN today; enabling h2 via a preconfigured TLS config MUST set `alpn_protocols=[h2,http/1.1]` **cfg-gated**, so the DEFAULT ClientHello (and thus default network behavior) is byte-identical.

## Architecture / integration

- Per-request HTTP-version selection threads through the **EXISTING** gated `Harness` door (extend, never fork a 2nd client); a Detector requests h2 vs h1; negotiated version surfaced via `Response::version()`.
- The h2 detection family mirrors the v7 (injection) / v14 (race) Detector + oracle + firing-control pattern; reuses the one door + budget + destructive gate.
- Honest §9.3: infeasible-through-one-client techniques render **Unavailable** with a one-line justification; downgrade = DiscoveryOnly/Degraded; hidden-h2 = Supported.

## Safety (PITFALLS — load-bearing)

- Smuggling detection is **safe-by-construction only**: timeout-differential on **your own** hung connection, or a **self-referential canary** confirmed in **your own** response — single/non-reused connection, bounded counts, `--allow-destructive` gated, `PolicyBlocked` otherwise. **NEVER** emit a live redirect / `Set-Cookie` / cache-poison prefix that could reach a third party.
- CONTINUATION-flood + rapid-reset are the DoS itself → **passive version fingerprint only**, never an active probe.
- FP discipline: h2-vs-h1 divergence is noisy (LB/CDN) → discriminating firing negative control; Firm only with a reproduced self-canary, else Degraded/Tentative.
- Determinism / net-free: a loopback fixture emitting the downgrade/tunnelling behavior; the P0 spike is net-free.

## Recommended reshape (for co-driver decision)

Ship an **honest HTTP/2 milestone**: (1) HTTP/2 transport enablement (feature-gated, byte-unchanged default, h2-only-in-graph banned-dep clause); (2) hidden-h2/ALPN discovery = Supported; (3) h2→h1 downgrade fingerprint = DiscoveryOnly/Degraded + firing control; (4) a P0-gated self-referential h2→h1 tunnelling oracle (Firm-if-reproduced, else the milestone drops it to Degraded honestly); (5) explicit Unavailable/observe-only for h2.CL/h2.TE/injection/CONTINUATION/rapid-reset with justifications. This mirrors v10's Degraded/PolicyBlocked honesty and v14's h2-race rejection. `tonic` stays banned; gRPC-Web revisit deferred (unchanged).
