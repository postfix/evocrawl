---
author: Phase44Runner
responsible: Phase44Runner
phase: 44
milestone: v7.0
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
parent_artifacts:
  - .planning/phases/44/CONTEXT.md
---

# Phase 44 — PLAN (Header / host injection — honestly DEGRADED)

## Centerpiece symbols (grounded on disk at HEAD `964d51e`)

- `Locus::Header { name }` — `src/detect/candidate.rs:38-39`; `key()` → `h:{name}` (`candidate.rs:51-52`).
- `Harness::build_request` `Locus::Header` arm — `src/detect/harness.rs:1103-1113`: `GET url.header(name,
  payload)` via the existing `send()` door; CRLF-in-value → neutral build error (`harness.rs:1108-1109`).
- `retain_headers` — `src/detect/harness.rs:1237-1251`: keeps `location|set-cookie|content-type|
  content-length` (lowercased); always-compiled; `set-cookie` repeats retained in order.
- `HarnessResult` — `harness.rs:202-217`: `{ status, body, request, headers, final_url }`.
- `CapabilityStatus::Degraded` — `src/capability.rs:34`, `.as_str()` → `"degraded"` (`capability.rs:54`).
- `FamilyBudgets::{with_defaults, for_family}` — `src/detect/inject/budget.rs`; family name `"host-injection"`
  (last of `INJECT_FAMILIES`, `budget.rs:14-22`).
- `FamilyCoverage::new` — `src/detect/inject/coverage.rs:30-42`.
- `inject::param_name` — `src/detect/inject/mod.rs:28-38` (already maps `Locus::Header` → `header:{name}`).
- `Detector` trait — `src/detect/mod.rs:73-107` (`name`/`candidates`/`run`/`family_coverage`).
- `main.rs` reserved-slot registration — `src/main.rs:683-705` (six replaced; `host-injection` reserved).
- `sarif.rs::rule_for` — auto-derives a rule per `kind`+CWE (`sarif.rs:64-107`) — two kinds, two rules,
  no sarif edit.
- Mirror structure: `src/detect/open_redirect.rs` (host-parse oracle + Obs + `family_coverage`) and
  `src/detect/path_traversal.rs` (detector-local `candidates()` widening, D42-1).

## The `retain_headers`-widening decision — MADE (evidence-backed)

**KEEP `retain_headers` bounded; ship the family `Degraded`.** (Default resolution — NOT a design fork.)

Evidence: `retain_headers` (`harness.rs:1237`) is NOT `cfg`-gated → it is in the default binary and feeds
EVERY shipped detector's `HarnessResult.headers` (open_redirect reads `location`, XSS/IDOR read headers).
Widening it — even behind `#[cfg(feature="inject")]` — is a shared response-capture change that would have to
be proven (a) default-neutral (cfg-coverage) AND (b) behavior-neutral for all six shipped detectors under
`inject`, to strengthen ONE degraded dimension (novel-header CRLF split) the ROADMAP already defers to v8.
The confirmable subset — Set-Cookie (already retained) + body-split (body captured whole) — needs ZERO harness
change and is a sound Firm oracle. So the cost/benefit is decisively against widening. See `decision D44-1`.

## Detector design (`src/detect/header_injection.rs`, `name()` = `"host-injection"`)

Two sub-oracles in one `Detector`, dispatched by `candidate.locus`:

### Sub-oracle A — Host-header reflection (CWE-644, `kind:"host-injection"`, Medium, Firm)
- **Candidates:** detector-local widening (D42-1 pattern, in THIS detector's `candidates()` only): for every
  `surface.pages[].url`, synthesize `Locus::Header{name:"Host"}` and `Locus::Header{name:"X-Forwarded-Host"}`
  candidates (dedup by `METHOD:url:locus.key()`). `CandidateExtractor::{extract,is_id_like}` untouched.
- **Probe:** unique off-origin canary host `evohost{id:x}.invalid` (RFC 6761 reserved TLD ⇒ off-origin by
  construction, unregistrable, string-matchable), injected as the header value via `Harness::inject`.
- **Confirm (Firm):** parse ALL absolute-URL hosts in the response (body `href`/`src`/`action`/`base
  href`/`link`/`content` targets via a scheme-or-`//` URL scan; + `location` header). Fire iff any parsed
  URL **host** equals the canary AND ≠ request host. Canary as inert body text (bare hostname, no scheme/
  `//`) is NOT a URL host ⇒ no finding (this is the benign-reflection negative control). Mirrors
  open_redirect's host-parse discipline (never a body substring).

### Sub-oracle B — CRLF response splitting (CWE-113, `kind:"header-injection"`, High, Firm)
- **Candidates:** reuse `CandidateExtractor::extract` (`QueryParam`/`FormField`; + `proto` synth JSON). CRLF is
  driven through value-into-response-header loci — NOT `Locus::Header` (reqwest rejects CRLF in a request-
  header value; `harness.rs:1108-1109`).
- **Probe:** two RAW-`\r\n` payloads (the harness percent-encodes query values, so a vulnerable server that
  decodes once and reflects unsanitized splits; a double-encoded `%250d%250a` is the negative control):
  - Set-Cookie split: `x\r\nSet-Cookie: evocrlf{id:x}=1` (unique canary cookie).
  - Body split: `x\r\n\r\nEVOCRLFBODY{id:x}` (forced full split; marker at body start).
- **Confirm (Firm):** a distinct retained `set-cookie` header carrying `evocrlf{id}` (bounded by
  `retain_headers` — Set-Cookie IS retained), OR the body starts with the `EVOCRLFBODY{id}` marker (leading-
  trim tolerant). Generic novel-header split is invisible (retain_headers) ⇒ the family's DEGRADED dimension.

### Honest coverage — `family_coverage()`
- **`Degraded` whenever probed** (mirror cmdi D41-2): note = "host-header reflection into absolute links +
  CRLF via Set-Cookie/body-split confirmable (Firm); generic novel-header CRLF split bounded by
  retain_headers allow-list; reset-poisoning + cache-poisoning Unassessed → v8 (OOB)". `NotObserved` only
  when no candidate probed. NEVER bare `Supported` (over-claims the OOB dimensions).

### Budget / dedup / send monopoly
- Reserved partition `"host-injection"` via `FamilyBudgets::with_defaults()`; `spend()` per probe.
- Dedup reported findings by `endpoint_template|param` (Mutex<HashSet>), like open_redirect.
- Every probe via `harness.inject`; NO reqwest/send token in the module; handle `HarnessError` arms exactly
  like open_redirect (scope/method/destructive/budget → `Ok(vec![])`; `Request(e)` → `Err(e)`).

## Edits (all `inject`-gated, zero un-gated lines)
1. `src/detect/header_injection.rs` — NEW module (the detector above).
2. `src/detect/mod.rs` — `#[cfg(feature="inject")] pub mod header_injection;` (with a doc line).
3. `src/main.rs` — REPLACE the reserved `host-injection` slot: register
   `HeaderInjectionDetector::new()`; widen the `reserved_detectors()` filter to also exclude
   `"host-injection"` (now all seven names excluded → the `for det in reserved_detectors()` loop registers
   nothing). Order stays `budget::INJECT_FAMILIES`. `reserved.rs` untouched.
4. `tests/inject_header_host.rs` — NEW `#![cfg(feature="inject")]` net-free integration suite (fixture
   server via `register_raw`): host-reflection fire (X-Forwarded-Host → absolute `<a href>`), Set-Cookie
   split fire, body-split fire, benign-body-text no-fire, double-encoded-CRLF no-fire, Degraded coverage.
   Plus in-module unit tests (fresh detector `NotObserved`; absolute-URL-host parser precision;
   canary-only-as-body-text rejection; deterministic bounded probe set).

## Verification plan (→ VERIFICATION.md)
- `cargo build` (default) + `cargo build --features inject` green.
- `cargo test` (default) + `cargo test --features inject` green (record N / M).
- `cargo clippy` on changed code clean (only the pre-existing `sarif.rs:171` warning tolerated).
- Send-monopoly `review03` source-scan green (default + inject).
- Byte-unchanged: in-env `cargo tree -e no-dev` md5 before==after; `--features inject` adds 0 crates;
  cfg-coverage gate green.
- `git diff --stat src/detect/candidate.rs` empty (extractor byte-frozen); `reserved.rs` untouched.

## Records

```yaml
decision:
  record_author: engineer
  accountable_owner: engineer
  id: D44-1
  subject_ref: src/detect/harness.rs::retain_headers
  statement: keep retain_headers bounded; ship the header/host family Degraded (CRLF confirmable only via retained Set-Cookie / body-split)
  author: engineer
  chosen: no harness change; Set-Cookie (already retained) + body-split confirm CRLF Firm; host-header reflection confirmed by absolute-URL host-parse; generic novel-header split + reset/cache poisoning reported Degraded/Unassessed -> v8
  why: retain_headers is an always-compiled shared function feeding every shipped detector's response view; widening it (even inject-gated) is a shared response-capture change that must be proven default-neutral AND behavior-neutral for all six shipped detectors, to strengthen one dimension the roadmap already defers — the confirmable subset needs zero harness change and is a sound Firm oracle
  status: locked
  dependency_scope: local_only
  rejected_alternatives:
    - alternative: widen retain_headers (inject-gated branch retaining a canary-shaped header)
      reason: mutates shared response capture; disproportionate risk to the byte-unchanged invariant + shipped-detector behavior for a v8-deferred dimension; not a compelling-enough fork to override the roadmap default
```

```yaml
decision:
  record_author: engineer
  accountable_owner: engineer
  id: D44-2
  subject_ref: src/detect/header_injection.rs
  statement: CRLF is driven through QueryParam/FormField (value-into-response-header), NOT Locus::Header
  author: engineer
  chosen: host-reflection uses Locus::Header{Host,X-Forwarded-Host}; CRLF uses QueryParam/FormField with RAW \r\n payloads (harness percent-encodes; a vuln server that decodes once + reflects unsanitized splits)
  why: reqwest rejects a CRLF-bearing request-header value (harness.rs:1108-1109 — neutral build error, no bytes leave), so CRLF-into-a-request-header is a non-signal; the real CRLF surface is a param value reflected into a response header
  status: locked
  dependency_scope: local_only
  rejected_alternatives:
    - alternative: inject raw \r\n into a request header via Locus::Header
      reason: reqwest HeaderValue rejects CRLF -> build error at send, never reaches the server; would silently probe nothing
```

```yaml
decision:
  record_author: engineer
  accountable_owner: engineer
  id: D44-3
  subject_ref: src/detect/header_injection.rs
  statement: the family ships top-line CapabilityStatus::Degraded whenever probed, never bare Supported
  author: engineer
  chosen: Degraded whenever probed (note names the confirmable subset + the Unassessed OOB dimensions); NotObserved only when no candidate probed
  why: host-reflection + Set-Cookie/body-split fire Firm, but generic novel-header split is bounded by retain_headers and reset/cache poisoning are OOB -> v8; a Supported top-line would over-claim the family (mirrors cmdi D41-2)
  status: locked
  dependency_scope: local_only
  rejected_alternatives:
    - alternative: Supported on a host-reflection fire
      reason: over-claims — the family's CRLF-novel-header + poisoning dimensions are not covered in-band
```
