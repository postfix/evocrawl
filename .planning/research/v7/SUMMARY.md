# v7.0 Injection Oracle Suite — Research SUMMARY

_Synthesized by architect (author of record) from 4 parallel researchers (OracleDesign, StackResearch, ArchIntegration, PitfallsResearch), 2026-07-17. Full dimension files alongside: `ORACLES.md` / `STACK.md` / `ARCHITECTURE.md` / `PITFALLS.md`. Live transcripts at `history://{OracleDesign,StackResearch-2,ArchIntegration-2,PitfallsResearch-2}` (this session). Code claims cross-checked at HEAD by the architect (Detector trait `detect/mod.rs:44-68`, `Locus` `candidate.rs:14-46`, `CapabilityStatus` `protocol/capability.rs:17-36`)._

## Verdict in one line

v7 is **feasible with HIGH confidence** as a feature-gated increment that leaves the default single-static-musl binary **byte-unchanged and adds ZERO new crates**. After **one pivotal foundation phase**, all seven family oracles are **pure additive `Detector` impls** that reuse the shipped XSS canary discipline (reflection families) or the IDOR normalize/similarity discipline (differential families), each riding an **existing** gated harness door. The single genuinely new send-plane touch is a `Locus::Header{name}` arm for the (honestly **DEGRADED**) header/host family.

## Dependency verdict (grounded in the repo's `Cargo.toml`/`Cargo.lock`, 2026-07-17)

**Zero new crates.** All seven in-band oracles ship on crates already in the tree and default-enabled:

| Need | Reused crate (in tree) |
|---|---|
| DBMS/NoSQL error fingerprints | `regex 1.13` (author-controlled fixed patterns → no ReDoS surface) |
| JSON-body probes (GraphQL/REST) | `serde_json 1.0` via `Harness::inject_json` |
| off-origin redirect compare, payload encoding | `url 2.5` + `url::form_urlencoded` |
| `Location`/meta-refresh/body signature scan | `scraper 0.27` |
| every send | `reqwest 0.13` **only via the shipped `Harness`** |

Mirrors the v6 GraphQL adapter (added no crate). Corpora embed as compiled-in `const NAME: &[&str]` / `&[(&str,&str)]` tables inline per oracle module (shipped pattern: `idor.rs::ACCESS_DENIED_KEYWORDS`, `harness.rs::DESTRUCTIVE_METHODS`) — no `include_str!`, no `build.rs`, no asset files (in-band sets are tiny).

## Feature-gating (default binary byte-unchanged)

**One off-by-default umbrella feature `inject = []`** gates all seven oracle modules + their `Detector` registration (mirrors the v6 `proto` discipline). No sub-flags (corpora are < a few KB). Verification the architect MUST run at close: banned-dep-class gate (trivially green), `cargo tree -e no-dev` default graph identical before/after, `--features inject` adds no crate, byte-identical default release binary, send-monopoly source-scan/SMTC spec over the new `src/detect/**` files.

## The structural facts that shape the roadmap (grounded at HEAD)

1. **Pivotal foundation is one phase.** It must land, together and byte-neutral to default: (a) the `inject` feature gate; (b) **exactly one** new `Locus::Header{name}` variant + a `build_request` header arm (`harness.rs:1006-1094` has no request-header arm; `CandidateExtractor` emits no header points); (c) the **honesty-enum decouple** (see below); (d) a proto-gated GraphQL/WS candidate-synthesis helper; (e) a net-free fixture scaffold + shared canary/differential test harness + banned-dep-matrix extension. After P-A, families B–H are independent, parallelizable, additive `Detector` impls.
2. **Exactly one new `Locus` — `Locus::Header{name}`.** The other six families reuse existing loci: **path-traversal** reuses the `PathSegment` arm (`harness.rs:1044`) — the detector's `candidates()` just widens past `is_id_like`; SSTI/cmdi/open-redirect/SQLi/NoSQLi reuse `QueryParam`/`PathSegment`/`FormField`. Back-compat safe (`Candidate`/`Locus` are **not** serialized into `AttackSurface` JSON — same rationale as `JsonBody`).
3. **Honesty enum = `protocol/capability.rs::CapabilityStatus`, not `relation.rs::CoverageStatus`.** `CapabilityStatus` (`capability.rs:17-36`) is the 7-status lattice that encodes "NotObserved is never NotPresent" verbatim, with clean snake_case wire labels. It is the correct v7 vocabulary — **reuse it verbatim** (no new enum, no invented label). The only work is **decoupling it out from under the `proto` feature gate** so oracle families compile in a no-proto build (relocate to a shared, non-proto module; re-export from `protocol`). This is the **top integration risk** — it is a move/decouple, not a redesign; resolve it in P-A without touching the default binary.
4. **`Detector` trait is `name`/`candidates`/`run`/`coverage()` only** (`mod.rs:44-68`) — it did **not** gain `adapter_capabilities()` (the v6 SUMMARY anticipated it; it shipped standalone as `protocol::adapter_capability_table()` at `main.rs:690`). Per-family v7 coverage threads through a new **default-empty `Detector` hook** + `flat_map` onto `ScanReport` + a `kind:"family_coverage"` NDJSON record (mirrors the shipped `ScanReport.coverage` threading).
5. **Protocol surface reuse is nearly free.** OpenAPI recovered GETs already fold into `surface.pages` (`openapi.rs:351`) → oracles exercise REST for **free**. GraphQL (`graphql_operations`) and WS (`ws_endpoints`) are separate lists `CandidateExtractor` does not read → a **proto-gated** JsonBody/WS synthesis helper (via `inject_json`/`ws_send`) is the one real reuse seam to build; WS oracle exercise is **PolicyBlocked** by default (needs `allow_destructive`).
6. **Send-monopoly: compliant by construction, NO scan-list extension needed.** `review03_send_monopoly` recursively walks all `src/detect/**.rs` and `.smtc/analyzers/send-monopoly.yaml` uses `sources:[detect]`; oracles reuse existing harness doors and introduce **zero** new `reqwest`/`.send(`/`.execute(` tokens outside `harness.rs`.
7. **Output plumbing is near-zero.** `Finding.kind: String` + `sarif.rs::rule_for` (`sarif.rs:66,89`) auto-derive a SARIF rule per kind → each family just emits a new `kind` + CWE.

## Per-family oracle design (from ORACLES.md — all soundly in-band)

Strength ranking (strongest → weakest in-band): **path-traversal > SSTI > reflected-cmdi > SQLi > open-redirect > NoSQLi > header/host.**

- **Reflection/materialization families** (reuse `xss.rs` `PROBE_COUNTER` canary + materialization; a substring match is *never* a finding):
  - **SSTI** — random-arithmetic canary (`{{a*b}}`→product, per-engine polyglots Jinja2/Twig/Freemarker/Velocity/ERB/Handlebars/Thymeleaf/Mako) + engine fingerprint; logicless engines → `Unavailable`. **Supported.**
  - **Reflected cmdi** — structured id/arithmetic canary confirming command *output* shape (`uid=…`), not the echoed payload; **FIRM but narrow**; blind cmdi → v8 (`Unassessed`/deferred). **Supported.**
  - **Open redirect** — `Location`/meta-refresh off-origin target (`url` compare; `redirect(none())` exposes raw 3xx `Location` for free) = **FIRM**; JS-nav confirmation needs the opt-in Tier-5 browser → **DiscoveryOnly**. **Supported (server-side).**
- **Signature + differential:**
  - **Path traversal / LFI** — line-anchored known-file signatures (`^root:.*:0:0:` for `/etc/passwd`, `[fonts]/[extensions]` for `win.ini`, `/proc/self/environ`) + depth ladder + encoded variants, plus benign-baseline differential. **Strongest; Supported.**
- **Differential families** (reuse `idor.rs` `normalize`+`similarity`, confidence-capped; stability baseline first):
  - **SQLi** — DBMS error-fingerprint (regex corpus, pin from sqlmap `errors.xml` at impl) **>** boolean differential (baseline vs `AND 1=1`/`AND 1=2`, three-way test with a stability baseline). Time-based **correctly excluded** (→ v8). **Supported.**
  - **NoSQLi** — operator-injection differential (`{"$ne":null}`, `[$gt]=`); few error fingerprints so differential-heavy; capped to `Unavailable` without nested-param parsing or the JSON door. **Supported/Degraded.**
- **Header / Host injection — ships `Degraded` (honest):** consumes the new `Locus::Header`; host-header reflection in absolute links is confirmable, but **CRLF split is blinded** by `retain_headers` (`harness.rs:1216`) keeping only `location|set-cookie|content-type|content-length` → confirmable only via `Set-Cookie`/body-split; reset-poisoning + cache-poisoning are OOB → v8. **Open phase-level decision:** whether to widen `retain_headers` (strengthens CRLF) — resolve at the header/host phase (`anvil-design-options` if genuinely forked), not a milestone-level fork.

## SARIF rule identity (ruleId == `finding.kind`, `sarif.rs:66,89`)

`ssti`/CWE-1336, `open-redirect`/601, `path-traversal`/22, `sqli`/89, `nosqli`/943, `host-injection`/644 + `header-injection`/113, `cmdi`/78. Each family emits its `kind` + severity + CWE; the rule auto-derives.

## Watch out for (top pitfalls — see PITFALLS.md; 3 Critical / 4 High / 5 Medium)

- **C1 Reflection-not-evaluation FP** (SSTI/cmdi/traversal/header): app echoes the literal payload; naive `body.contains()` scores a hit. **Prevention:** evaluated-marker + paired negative control per family (mirror `xss.rs` — a substring is never a finding): SSTI asserts the computed product from seeded operands, not the literal source; cmdi fires only on `uid=` output shape; traversal on line-anchored signature absent from a benign baseline.
- **C2 Non-deterministic-baseline FP** (SQLi-boolean/NoSQLi): CSRF/nonce/timestamp/A-B noise fakes a differential. **Prevention:** reuse `idor::{normalize,similarity}` (strips UUID/epoch/csrf|nonce|token, Jaccard); require a stability baseline (same request twice ≥ threshold) then the three-way test `sim(TRUE,FALSE)<θ AND sim(TRUE,baseline)≥θ`; unstable endpoint → no finding.
- **C3 Default-binary drift / banned-dep leak:** a corpus or crate lands in the default graph. **Prevention:** feature-gate every corpus + module OFF by default; assert default `cargo tree` unchanged; extend the banned-dep negative-control matrix to run the `*-sys` detector against `--features inject`; prefer zero new crates (achieved).
- **Determinism (H):** fixed probe sets, seeded canaries from the existing `rand_chacha` RNG, bounded windows, in-process net-free fixtures (BUILD discipline).
- **Safety (H):** read-safe synthesis only — no stacked/mutating payloads; send-monopoly method/destructive/rate/budget gates hold; WS oracle exercise `PolicyBlocked` (needs `allow_destructive`).
- **Honesty (H):** every applicable family reports a `CapabilityStatus`; a family never exercised is `NotObserved`, never "clean"/omitted.

## Proposed phase vocabulary (roadmap input; architect finalizes)

Researchers proposed a 9-phase single-family cut (max parallelism). Architect's finalized cut **clusters by shared oracle machinery** for coherent per-phase verification (6 phases): `P40 foundation+honesty spine` → `P41 reflection oracles (SSTI + reflected-cmdi)` → `P42 open-redirect + path-traversal` → `P43 differential oracles (SQLi + NoSQLi)` → `P44 header/host (DEGRADED, consumes new Locus)` → `P45 honest output + determinism + close`. B–H remain independent post-P40.

## Confidence

**HIGH** — dependency verdict + byte-unchanged mechanics grounded in the repo's `Cargo.toml`/`Cargo.lock` + shipped const-table/gating patterns; integration seams read at HEAD with line cites (Detector trait, `Locus`, `build_request`, `CapabilityStatus`, `sarif.rs::rule_for`, `openapi.rs:351`, `main.rs:690`); oracle methods grounded in tplmap/sqlmap/OWASP-WSTG/PortSwigger/MITRE-CWE. **MEDIUM** on: the honesty-enum relocation path (a decouple, resolve in P-A), exact DBMS/NoSQL error-string sets (pin from sqlmap `errors.xml` at impl), the Jinja2-vs-Twig `{{7*'7'}}` fingerprint (validate against fixtures), and hyper's handling of an injected `Host`/CRLF `HeaderValue` (probe empirically at the header/host phase). Residual verification the architect runs at close: `cargo tree -e no-dev --features inject` (feature unification) + byte-identical default binary.
