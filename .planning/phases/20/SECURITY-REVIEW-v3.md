---
author: architect
responsible: architect
kind: security-review
milestone: v3.0 — Evolutionary Crawl
verdict: PASS — no High/Critical; 1 Info observation (documented, accepted)
date: 2026-07-15
grounding: MEDIUM-HIGH — architect re-read the v3 evo/sidecar attack surface from HEAD + re-ran the enforcement tests (send-monopoly source-scan + bypass, high-throughput gate, isolation gate + negative control). SMTC LSP down this session → SMTC-taint claims capped at Structural; cargo tests are the load-bearing enforcement.
---

# Security Review — EvoCrawl v3.0 "Evolutionary Crawl" (SEC-05)

Scope: the NEW v3 attack surface — the evolutionary egress path (default `DefaultExecutor` + the
opt-in Tier-5 `SidecarExecutor`), the black-box fitness oracle, and the isolation boundary. The v1
auth/SSRF/QuickJS surface and the v2 detector/harness surface were reviewed at their milestones
(MILESTONE-AUDIT.md); this review covers what v3 added.

## Trust boundaries reviewed
1. **Evo egress → target** (send monopoly). Every evo request MUST flow through the shared
   `detect::harness` gate chain (`scope → method → destructive → budget → rate`).
2. **Core ⇄ sidecar** (JSON-over-stdio IPC). Both ends are ours; the sidecar is spawned by the core.
3. **Sidecar (browser) → target** (client-side CDP egress). The browser makes its own requests; our
   CDP Fetch interception is the gate.
4. **Isolation** — the default static binary MUST NOT gain a browser/OpenSSL/`*-sys` dependency.

## Findings

| ID | Sev | Property | Result |
|----|-----|----------|--------|
| S1 | — | **Send monopoly (evo)** | ENFORCED. Source-scan (`evo_send_monopoly_no_direct_reqwest_in_evo`) covers ALL `src/evo/**` incl. `sidecar_executor.rs`; no `reqwest`/`.send(`/`.execute(` outside the shared gate module. `SidecarExecutor` uses `tokio::process` IPC only (no HTTP client). **Negative control FIRES** under `--features test-bypass`. |
| S2 | — | **Gates hold under load** | ENFORCED. High-throughput gate test drives concurrent/high-volume evo egress: budget capped exactly (sent == budget, overflow denied), scope/method/destructive denials sent 0, per-host rate respected. |
| S3 | — | **Gate-denied = NEUTRAL** | ENFORCED. Any gate `Err` ⇒ `SequenceOutcome::default()` (no reward/penalty), denial occurs before the budget decrement (no request sent, budget untouched), never enters the reveal map (RT:BLOCKER-3). Tested. |
| S4 | — | **Black-box only** | ENFORCED. The fitness oracle reads ONLY response status/headers/final-URL/body (canary-echo, redirect, novelty via `idor::normalize`). No target DB/binlog/coverage/instrumentation read anywhere. All submission signals labelled `inferred`. |
| S5 | — | **Sidecar egress policy** | ENFORCED. `request_allowed` (CDP Fetch interception) mirrors the core gate order (scope host allowlist → destructive-URL blocklist → POST/PUT/DELETE/PATCH default-deny) on EVERY intercepted request; discovered URLs scope-filtered (`filter_scope`); per-host navigation rate limit. Policy crosses the wire via `WirePolicy` built from the crawl scope/blocklist/rate. |
| S6 | — | **Isolation invariant** | ENFORCED. `cargo tree -p evocrawl --target musl` browser/OpenSSL/`*-sys`-free (only pure-Rust `openssl-probe`); `ldd` "not a dynamic executable"; `scripts/isolation-gate.sh` PASS; **negative control FIRES** (grafted chromiumoxide → gate exit 1). |
| S7 | Info | **Non-http(s) schemes bypass the sidecar host allowlist** | ACCEPTED. `request_allowed` lets `data:`/`about:`/`file:` sub-requests through the host allowlist (`None => {}`). Low risk: the top navigation is core-scoped (only `req.url`, which the crawl scoped), and browsers block `file:`/`data:` cross-origin sub-requests from an `http(s)` origin (same-origin/CSP). The execution-XSS fixture uses `file://` intentionally in the out-of-band test only. Documented; no production exposure. |

## IPC boundary (S/N)
The core↔sidecar channel is line-delimited JSON over the child's stdio; both ends are ours and the
sidecar is a child the core spawns (no network listener, no port, no TLS, no untrusted input into the
protocol). A malformed/oversized response degrades to a neutral outcome + `failed()` (no panic). No
injection surface.

## Grade & verdict
**Grade: MEDIUM-HIGH.** Rests on a first-hand re-read of the evo/sidecar egress + a re-run of the
enforcement tests (send-monopoly source-scan + firing bypass, high-throughput gate, isolation gate +
firing negative control) from HEAD — not summaries. The one honest cap: SMTC's semantic (LSP) layer
was down all milestone, so the send-monopoly `.smtc` spec runs structurally (0 findings, but
`find_sinks matched=0`); the **fireable cargo source-scan tests are the load-bearing enforcement**,
and they both pass and fire on a bypass. No formal taint proof — enforcement is empirical + fireable.

**Verdict: PASS.** No High/Critical. One Info observation (S7) documented + accepted. The v3
evolutionary egress and the opt-in sidecar preserve every v1/v2 safety invariant (send monopoly,
scope/credential/destructive/budget/rate gates, black-box-only) and add none that regress them.
