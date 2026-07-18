---
author: Phase44Runner
responsible: Phase44Runner
phase: 44
milestone: v7.0
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
status: complete
verdict: passed
parent_artifacts:
  - .planning/phases/44/CONTEXT.md
  - .planning/phases/44/PLAN.md
---

# Phase 44 — SUMMARY (Header / host injection — honestly DEGRADED)

## What shipped

The SEVENTH and final v7.0 family oracle — the weakest in-band family — shipping honestly
`CapabilityStatus::Degraded`. Wholly `#[cfg(feature="inject")]`-gated; the default single-static-musl
binary is provably (locally) byte-unchanged. Consumes the `Locus::Header` variant + `build_request`
header arm P40 built. All seven `INJECT_FAMILIES` now register a real oracle.

### New inject-gated module
- `src/detect/header_injection.rs` — `HeaderInjectionDetector` (`name()` = `"host-injection"`, HDR-01).
  Two Firm sub-oracles in one detector, dispatched by `candidate.locus`:
  - **Host-header reflection** (`kind:"host-injection"`, CWE-644, `Severity::Medium`): a unique
    off-origin canary host `evohost<id>.invalid` (RFC 6761 reserved TLD ⇒ off-origin) injected as the
    `Host` / `X-Forwarded-Host` value via a detector-local `Locus::Header` candidate. **Firm** only when
    the canary is the **host of an absolute URL** in the response (`absolute_url_hosts` body scan +
    retained `location` header), never inert body text — mirrors open_redirect's host-parse discipline.
  - **CRLF response splitting** (`kind:"header-injection"`, CWE-113, `Severity::High`): RAW-`\r\n`
    payloads through `QueryParam`/`FormField` (NOT `Locus::Header` — reqwest rejects a CRLF request-header
    value at build time). **Firm** iff a distinct retained `set-cookie` carries the canary cookie
    `evocrlf<id>`, OR the body starts with the forced-split marker `EVOCRLFBODY<id>`. Generic novel-header
    split stays invisible (bounded by `retain_headers`) — the family's DEGRADED dimension.
  - **`family_coverage()`**: top-line `Degraded` whenever probed (note names the confirmable subset,
    the `retain_headers`-bounded generic split, and reset/cache poisoning `Unassessed → v8`); `NotObserved`
    only when no candidate probed. Never bare `Supported`.

### Detector-local candidate widening ([RT:B2] / D42-1 pattern)
`HeaderInjectionDetector::candidates` reuses `CandidateExtractor::extract` (the CRLF loci — query/form/
`proto` JSON) then WIDENS by synthesizing a `Locus::Header{Host}` + `{X-Forwarded-Host}` candidate per
`surface.pages[].url` (dedup by `METHOD:url:locus.key()`). `CandidateExtractor::{extract,is_id_like}` and
all of `candidate.rs` stay byte-frozen.

### Edits to existing files (all inject-gated, zero un-gated lines)
- `src/detect/mod.rs` — `#[cfg(feature="inject")] pub mod header_injection;` (+ doc line).
- `src/main.rs` — inside the existing `#[cfg(feature="inject")]` block, REPLACED the reserved
  `host-injection` slot (register `HeaderInjectionDetector::new()`). All seven families now register real
  oracles, so the reserved-remainder loop is gone (nothing left to fill). Order stays
  `budget::INJECT_FAMILIES`. `reserved.rs` untouched.

### Tests
- `tests/inject_header_host.rs` (inject, net-free) — 7 integration tests over `common::FixtureServer` +
  `register_raw`: host-reflection fire (X-Forwarded-Host → absolute `<a href>`, CWE-644) /
  benign-body-text no-fire / CRLF Set-Cookie split fire (CWE-113) / CRLF body-split fire /
  non-decoding-server no-split / candidate-synthesis widening / fresh-detector `NotObserved`.
- 3 in-module unit tests: `absolute_url_hosts` link-position parsing + bare-hostname-in-prose rejection;
  fresh-detector `NotObserved`.

## Records

- `decision{D44-1}`: **KEEP `retain_headers` bounded; ship Degraded.** `retain_headers` is an
  always-compiled shared function feeding every shipped detector's response view; widening it (even
  `inject`-gated) is a shared response-capture change requiring proof of default-neutrality AND
  behavior-neutrality across all six shipped detectors, to strengthen a v8-deferred dimension. The
  confirmable subset (retained Set-Cookie + body-split) needs zero harness change and is sound. The
  roadmap-committed path — **NOT a design fork**. (CONTEXT D44-0, PLAN D44-1.)
- `decision{D44-2}`: **CRLF driven through `QueryParam`/`FormField`, not `Locus::Header`** — reqwest
  rejects a CRLF-bearing request-header value (`harness.rs:1108-1109`), so CRLF-into-a-request-header is
  a non-signal; the real CRLF surface is a param value reflected into a response header.
- `decision{D44-3}`: **top-line `Degraded` whenever probed, never bare `Supported`** — host-reflection +
  Set-Cookie/body-split fire Firm, but generic novel-header split is `retain_headers`-bounded and
  reset/cache poisoning are OOB → v8 (mirrors cmdi D41-2).

```yaml
decision:
  record_author: engineer
  accountable_owner: engineer
  id: D44-1
  subject_ref: src/detect/harness.rs::retain_headers
  statement: keep retain_headers bounded; ship the header/host family Degraded
  author: engineer
  chosen: no harness change; Set-Cookie (retained) + body-split confirm CRLF Firm; host reflection via absolute-URL host-parse; generic novel-header split + reset/cache poisoning reported Degraded/Unassessed -> v8
  why: retain_headers is always-compiled and feeds every shipped detector's response view; widening it (even inject-gated) is a shared change needing default- AND behavior-neutrality proof across six detectors, to strengthen a v8-deferred dimension — the confirmable subset needs zero harness change
  status: locked
  dependency_scope: local_only
  rejected_alternatives:
    - alternative: widen retain_headers (inject-gated) to confirm a novel injected header
      reason: disproportionate risk to the byte-unchanged invariant + shipped-detector behavior for a v8-deferred dimension; not a compelling-enough fork
```

```yaml
decision:
  record_author: engineer
  accountable_owner: engineer
  id: D44-2
  subject_ref: src/detect/header_injection.rs
  statement: CRLF is driven through QueryParam/FormField, not Locus::Header
  author: engineer
  chosen: host-reflection uses Locus::Header{Host,X-Forwarded-Host}; CRLF uses QueryParam/FormField with RAW crlf payloads
  why: reqwest rejects a CRLF-bearing request-header value at build time (harness.rs:1108-1109), so CRLF-into-a-request-header is a non-signal
  status: locked
  dependency_scope: local_only
```

```yaml
decision:
  record_author: engineer
  accountable_owner: engineer
  id: D44-3
  subject_ref: src/detect/header_injection.rs
  statement: the family ships top-line CapabilityStatus::Degraded whenever probed, never bare Supported
  author: engineer
  chosen: Degraded whenever probed (note names confirmable subset + Unassessed OOB dimensions); NotObserved only when no candidate probed
  why: host-reflection + Set-Cookie/body-split fire Firm, but generic novel-header split is retain_headers-bounded and reset/cache poisoning are OOB -> v8; a Supported top-line would over-claim (mirrors cmdi D41-2)
  status: locked
  dependency_scope: local_only
```

## Test results
- default: **346 passed / 0 failed** (unchanged from HEAD `964d51e`).
- `--features inject`: **419 passed / 0 failed** (+13: 7 integration + 4 in-module unit + candidate
  synthesis + fresh-detector).
- send-monopoly `review03` green (default + inject); cfg-coverage gate green (2/2); clippy clean on new
  code (only the pre-existing `sarif.rs:171` warning remains).

## Byte-unchanged-default proof (local)
- In-env default `cargo tree -e no-dev` md5 `b10746852d4a4d78f6d0b3c129c0757c` (692 lines) — identical
  before/after. The load-bearing invariant is **in-env before == in-env after** + the cfg-coverage gate
  (absolute hash is toolchain-dependent).
- `--features inject` adds ZERO crates (269 == 269 unique).
- cfg-coverage gate green: default rlib has no inject-only symbols; negative control fires.
- `git diff --stat src/detect/candidate.rs` empty (extractor byte-frozen); `reserved.rs` untouched.
- CI-only (carried caveat): musl binary-hash / `ldd` / reproducible-release.

## Handoff to 45 (final: output, determinism & close)
- The `host-injection` `FamilyCoverage` row (`Degraded` / `NotObserved`) already flows through
  `run_scan → family_coverage`; P45 renders it across JSON/NDJSON/SARIF (OUT-10). `sarif.rs::rule_for`
  auto-derives BOTH new rules (`host-injection` / CWE-644, `header-injection` / CWE-113) from `kind`+`cwe`
  — no sarif edit was needed here; P45's format tests should assert both rules render.
- ALL SEVEN v7 families now register real oracles (`ssti`/`cmdi`/`open-redirect`/`path-traversal`/`sqli`/
  `nosqli`/`host-injection`); the reserved-remainder loop is retired. `reserved.rs` + its order test remain
  intact (still `pub`, exercised by its own tests).
- Honest coverage lattice used across v7: `ssti` Supported/Unavailable/NotObserved; `cmdi` Degraded;
  `open-redirect` Supported/DiscoveryOnly/NotObserved; `path-traversal` Supported/NotObserved; `sqli`/
  `nosqli` per P43; **`host-injection` Degraded/NotObserved**. P45 must render every applicable family +
  the feature-absent protocol planes (`Unavailable`) — none silently omitted.
- Risk note for 45: the `retain_headers`-bounded CRLF ceiling is intentional and honest (Degraded). If v8
  adds an OAST collaborator, reset/cache poisoning move from `Unassessed` to assessable; a future milestone
  MAY revisit the `retain_headers` widen decision then (D44-1 is `local_only`, not a permanent bar).
