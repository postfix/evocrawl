# v14.0 Research Summary — Race / TOCTOU business-logic detection

Synthesized in-band by the architect from `PRIOR-ART.md` (external, source-cited) +
`SUBSTRATE.md` (HEAD-grounded seam map). Decision-useful digest for REQUIREMENTS + ROADMAP.

## The load-bearing constraint chain

1. **Modern SOTA is off the table by construction.** The HTTP/2 **single-packet attack**
   (PortSwigger/Kettle 2023) is the only technique that lands 20–30 requests within ~1 ms.
   EvoCrawl's `reqwest` is compiled **without HTTP/2** and the banned-dep class forbids `h2`.
   So v14 is an **HTTP/1.1-only** race detector — structurally capped.
2. **HTTP/1.1 primitive = last-byte synchronization**, ~**4 ms median spread (σ≈3 ms)** — 4–10×
   worse than single-packet; sub-ms windows are effectively **undetectable**. That ~4 ms floor
   **cannot be engineered away** over HTTP/1.1 (no request multiplexing).
3. **…but even last-byte-sync is not reachable through our chokepoint.** Last-byte-sync requires
   holding back the final request byte and releasing it on N connections — low-level socket
   control `reqwest` does NOT expose. Doing it would need a **new raw-socket egress path**
   (raw `TcpStream`+rustls / hyper low-level), which **breaks the one-gated-chokepoint invariant**
   (all egress through `Harness`→`reqwest`). **REJECTED.**
4. **What IS reachable through the chokepoint: naive concurrent burst.** `Harness::race_burst`
   drives K borrows of `&self` via `futures::future::join_all`, each routing through the EXISTING
   `inject_as_gated` gate chain — no new egress door, no new send-class (precedent: v12
   `replay_flow`). This is *naive dispatch*: its timing window is **wider than** last-byte-sync's
   ~4 ms (connection-setup + dispatch skew), so it detects only **coarse (multi-ms) races**.
5. **The honest reliable target is single-endpoint limit-overrun / coarse TOCTOU** — coupon/voucher
   reuse, double-spend, gift-card reuse, balance/stock TOCTOU, rate-limit bypass (DB check→update
   gaps of several ms). This is exactly what prior art says HTTP/1.1 reliably catches.

## The oracle (black-box, no instrumentation)

**Statistical differential**, mirroring v8 time-based blind SQLi's contract:
- **Baseline first**: send K identical state-changing requests **sequentially**; record outcome
  distribution (normal = exactly 1 success for a single-use action, or R for an R-limited one).
- **Burst**: fire the same K concurrently via `race_burst`.
- **Decision rule that kills FPs** (all four required):
  1. **Threshold, not any-deviation** — require `success_count ≥ limit + margin` (≥2 where 1
     expected) / duplicate resource IDs / balance inconsistent with accepted count.
  2. **Repeat trials** — a real race reproduces across rounds; jitter does not. Report only if the
     anomaly recurs above a confidence floor.
  3. **Firing negative control** — the same K **spaced out** MUST produce the baseline; if the
     control also shows the anomaly it's a broken limit (different bug) or non-determinism, not a race.
  4. **Positive self-test** — the detector fires on a known-vulnerable fixture.
- Confidence: **Firm** only on a reproducible over-limit/uniqueness violation; else Tentative;
  no-signal = **NotObserved (≠ clean)**.

## FP modes → prevention (must be designed in)

| FP mode | Prevention |
|---|---|
| Idempotent / read-only endpoints (no state to race) | **Predict collisions first** — exclude read-only / append-only / keyed-on-distinct-record candidates up front |
| Session locking (PHP one-req-per-session serializes the batch → false negative) | **Distinct session token per request** in the batch |
| Network jitter / arrival skew | Multi-round repeat; only recurring anomalies count |
| Server non-determinism (GC/CPU) | Baseline + threshold + multi-round confidence |
| Client/proxy retries (1 action sent twice) | Disable client retries; count distinct intended sends; confirm via control |
| Load-balancer fan-out to distinct backends | Treat cross-backend divergence as **inconclusive**, not positive |

## Destructiveness & safety

Race testing is **inherently destructive** — the mutation IS the experiment (concurrent
state-changing sends really redeem/double-spend/mutate). Gate behind **`--allow-destructive`** ⇒
`PolicyBlocked` otherwise (project pattern). K **bounded** (Kettle: 20–30 is the sweet spot; 2 often
suffices), rate-limited through the chokepoint. Operators must expect **residue** (double-redeemed
coupons, spent balance) — document in RoE.

## CWE mapping (never CWE-840 — PROHIBITED category)

- **CWE-362** (parent) — concurrent-execution race condition; duplicate-resource / balance-quantity.
- **CWE-367** (TOCTOU) — limit-overrun: coupon reuse, double-spend, gift-card, rate-limit bypass.
- **CWE-841** — sub-state/workflow race → **NOT a shipped Firm family** (multi-endpoint over HTTP/1.1
  is unreliable); reported as **Degraded/Unavailable** coverage, honestly.

## Substrate (HEAD-grounded, cert tier = Structural; cargo authoritative)

- **Chokepoint** `src/detect/harness.rs`: `Harness{Arc<ScanConfig>,Arc<Identity>}` is implicitly
  `Send+Sync`; `inject_as_gated` (`:402`) is the 7-gate chain; budget is `Arc<AtomicUsize>`
  (AcqRel, race-safe); `HostRateLimiter` (governor GCRA) + `reqwest::Client` are concurrency-safe.
  `replay_flow` (`:1112`, `#[cfg(multistep)]`) is the multi-request-orchestration precedent.
- **New primitive**: `Harness::race_burst` (`#[cfg(feature="race")]`) — `join_all` over borrowed
  `inject_as_gated`, reserved `RaceBudget` partition, returns per-response `Instant`.
  **Rate-limiter caveat**: GCRA spaces K sends → with a non-trivial `--rate-limit` the burst window
  widens past usefulness → coverage **Degraded**; race scanning wants `--rate-limit 0` / high.
- **Engine** `src/detect/mod.rs`: `Detector` trait (`:116`, `run<'a>` async), `DetectorRegistry`
  (`:155`), `run_scan` (`:388`, sequential outer loop — race concurrency lives INSIDE the
  detector's `run`). `Finding` (`findings.rs:120`): kind/severity/confidence/cwe/evidence.
- **Family template** = `src/detect/multistep/**` (`#[cfg(feature="multistep")]`): mod/budget/
  coverage/reserved + oracle files. v14 mirrors: `src/detect/race/{mod,budget,coverage,reserved,
  oracle,limit_overrun,duplicate_resource}.rs`.
- **Feature**: `race = ["inject"]` (composition-only). **Open dep question** flagged to planning:
  `join_all` is in `futures` — confirm `futures` is a **direct** dep (not just transitive) at plan
  time; if not, use `tokio` primitives already in the graph (no new crate under `race`).
- **Coverage** `src/capability.rs:28`: 7-status lattice (Supported/DiscoveryOnly/Degraded/
  PolicyBlocked/Unavailable/NotObserved/Unassessed) — `honest_status` (`:169`).
- **Gates**: `nm` cfg-coverage (`tests/race_cfg_coverage.rs`, 2/2) + `scripts/banned-dep-gate.sh`
  (+`race` entry) + send-monopoly `tests/sec_regression.rs` path-aware scan over `src/detect/race/**`.

## Honest limits (→ Degraded / Unavailable, stated up front)

Sub-ms windows; multi-endpoint races with divergent processing times; deferred/background-thread
races (no synchronous HTTP signal); partial-construction races; proving atomicity/safety; locked/
serialized backends (inconclusive ≠ clean). None reliably reachable black-box over HTTP/1.1.

## Sources
PortSwigger *Race conditions* Academy; Kettle *Smashing the state machine* (2023) benchmark table;
Turbo Intruder gate model; race-the-web (statistical oracle); RacePWN; Franjković 2016; van Goethem
*Timeless Timing Attacks* USENIX'20; CWE-362/367/841/840 (MITRE, 840 = PROHIBITED category).
