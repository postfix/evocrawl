# Security Review — v7.0 Injection oracle suite (independent)

**VERDICT: passed** — the milestone SEC close gate (no High/Critical) is satisfied.
**High/Critical present? NO** (0 High, 0 Critical).

Reviewer: SecurityReviewV7 (independent adversarial pass; did not build the milestone).
Scope: the 7 in-band injection oracles (`ssti`, `cmdi`, `open-redirect`, `path-traversal`, `sqli`,
`nosqli`, `host-injection`), the `Locus::Header` send-plane addition, the `CapabilityStatus`
relocation, and their egress/output wiring at HEAD. Read-only; no code edited.

Method: read ROADMAP/REQUIREMENTS/phase-40..45 SUMMARY; audited actual code at HEAD; grepped egress
tokens across `src/detect/**`; empirically ran the load-bearing gates; confirmed 3 panic sites with a
byte-boundary emulation. `cargo` authoritative.

One **Medium** and one **Info** finding are routed UP (below). Neither is High/Critical, so the close
gate holds — but the Medium is a genuine reachable robustness defect and is the top item to route.

---

## Empirical gate results (authoritative)

| Gate | Command | Result |
|---|---|---|
| Send-monopoly (review03, recursive `src/detect/**`) | `cargo test --features inject --test sec_regression review03_send_monopoly` | **PASS** (1/1) |
| Send-monopoly fireability | `cargo test --features inject,test-bypass …` | **FIRES / FAILS** (control caught — genuinely fireable) |
| cfg-coverage gate (default rlib has no inject-only symbols) | `cargo test --test inject_cfg_coverage` | **PASS** (2/2, incl. negative control) |

---

## Per-area findings

### (a) Send-monopoly integrity — PASS ✅

Checked: every `reqwest` / `.send(` / `.execute(` / socket / WS token across `src/detect/**`; the
`Locus::Header` arm; all 7 oracle run bodies.

- The ONLY real egress tokens live in `src/detect/harness.rs` (client build `harness.rs:53-147`, the
  sole `identity.auth_ctx.send()` at `harness.rs:414`, WS `ws_send` upgrade `harness.rs:589-593`). All
  7 oracle modules contain the token ONLY in doc-comment prose (each file's lines 3-4); `idor.rs:1460`
  is `caps.get(1)`, a regex capture, not egress.
- `Locus::Header{name}` (`candidate.rs:38-39`) reuses the existing door verbatim:
  `build_request` returns `identity.client.get(url).header(name, payload)` (`harness.rs:1103-1113`) →
  flows through the SAME gate chain (scope→method→destructive→budget→rate) and the SAME `send()` at
  gate 7. No new harness method, no new token.
- NoSQLi/GraphQL JSON planes ride `inject_json`/`inject_json_read` (`harness.rs:444/475`), WS rides
  `ws_send` — all pre-existing gated doors.
- **Evidence:** `review03_send_monopoly_no_direct_reqwest_in_detect` PASS under `--features inject`,
  FIRES under `--features inject,test-bypass`. v7 claim of zero new egress paths **confirmed**.

### (b) Read-safe / non-destructive payloads — PASS ✅

Checked: every payload corpus + the method/destructive gating of the write-ish doors.

- ssti: arithmetic template polyglots only (`ssti.rs:59-66`) — no side effects.
- cmdi: separators prepend `echo`/`id` only (`cmdi.rs:55,159,182`) — read-only shell commands, no
  `rm`/redirect/write.
- open-redirect: off-origin canary hosts (`evoredir*.invalid`, RFC 6761) on GET.
- path-traversal: `../` ladder + absolute path on GET (`path_traversal.rs:50,127-137`) — LFI read only.
- sqli: syntax-breakers `["'","\"",")","` `","\\"]` + boolean `AND r=r`/`AND r=r+1` (`sqli.rs:51,300-311`)
  — **no stacked queries, no mutation**; time-based explicitly excluded.
- nosqli: `$eq` filter operator only (`nosqli.rs:303,377`) — a read filter, never `$where`/update.
- host/header: Host/X-Forwarded-Host reflection + CRLF via query/form (percent-encoded on wire) —
  read-safe (`header_injection.rs:273,310`).
- Write-bearing planes stay destructive/method-gated: `inject_json` enforces gate 2
  (`harness.rs:380-387`); `ws_send` requires `allow_destructive` (`harness.rs:571-575`); GraphQL
  synth routes **only** `op_type==query` via the read-classified door (`synth.rs:74-79`,
  `harness.rs:465-495`). By default NoSQLi's JSON plane is honestly `Degraded`/`Unavailable`.
- Verdict: all probes idempotent/read-only by default; SEC-08 read-safe claim **confirmed**.

### (c) Self-inflicted risk (ReDoS / panic / OOM on attacker-controlled responses) — 1 MEDIUM, 1 INFO

- **ReDoS — NONE.** All corpora use the Rust `regex` crate (`sqli.rs:56-81`, `cmdi.rs:50`,
  `path_traversal.rs:68-86`), which is linear-time by construction (finite automata, no backtracking).
  No `fancy_regex`/hand-rolled backtracker. Patterns are literals or bounded (`ORA-\d{5}`,
  `uid=\d+\([^)]*\)`, `(?m)^root:.*:0:0:`). Attacker-controlled body length cannot induce
  super-linear match time. **No ReDoS surface.**

- **[MEDIUM] Panic on non-char-boundary byte slicing of an attacker-controlled response body →
  scan-fatal.** The hand-rolled body parsers in two new oracles byte-index the (UTF-8) response body
  without char-boundary checks. A hostile in-scope target returning a crafted body panics the parser;
  because `run_scan` catches only `Err`, **not** unwinding panics (`mod.rs:317-327` — the
  per-candidate fault-tolerance is `match … Err(e) => warn` only), the panic unwinds through
  `run_scan` and **aborts the entire scan, dropping all partial findings** (self-inflicted DoS
  triggerable by the target). Three reachable sites, one root cause:
  1. `open_redirect.rs:123-124` — `meta_refresh_host`: `content[1..]` where `content`'s first char may
     be multibyte (an unquoted `content=<multibyte>` after `http-equiv="refresh"`). Confirmed:
     `content=ä…` → `content[1..]` slices inside `ä` → panic.
  2. `open_redirect.rs:140-141` — `js_navigates_to`: `end = (idx+marker.len()+200).min(len)` then
     `lower[idx..end]`; the 200-byte window can land mid-multibyte-char → panic.
  3. `header_injection.rs:153-157` — `absolute_url_hosts`: `word_start = rfind(non-scheme-char)+1`; the
     matched char may be multibyte, so `p+1` is mid-char and `&prefix[word_start..colon]` panics.
     Confirmed: body `é://host` → `prefix[1..2]` slices inside `é` → panic.
  All three run on `&result.body` (raw, attacker-controlled). Not gate-blocking (Medium: availability/
  robustness, no target compromise, no credential leak, no send-monopoly breach), but a real defect.
  **Recommendation:** replace raw byte indexing with char-boundary-safe ops (`char_indices`,
  `str::get(..)`, `floor_char_boundary`, or match on `&str`/`chars()` windows); and/or wrap each
  detector's `run` in `run_scan` with `catch_unwind` (or `tokio::spawn` + `JoinError`) so a single
  detector panic degrades one candidate, not the whole scan (defense-in-depth for the whole engine).

- **[INFO] Response-body cap is Content-Length-declared only (inherited, not v7-new).**
  `read_capped_body` (`harness.rs:1265-1276`) rejects a body whose *declared* `Content-Length`
  exceeds 10 MiB, but a chunked / no-Content-Length hostile response passes the precheck and
  `response.bytes().await` buffers the full body into memory before the post-read `b.len()` check —
  bounded only by the 30 s request timeout, not by size. This is the shipped F13-01 behavior shared by
  ALL detectors; v7 adds no new read path and inherits it unchanged. Route as inherited hardening, not
  a v7 regression.

### (d) Credential / origin scoping (Locus::Header + oracles) — PASS ✅

Checked: does header/host injection or any oracle send credentials cross-origin or to the wrong host?

- `Locus::Header` injects only the *header value* on a GET to the **in-scope candidate URL**
  (`harness.rs:1110-1111`). reqwest still connects to the URL's real (in-scope) host; the injected
  `Host: evohost*.invalid` changes only the sent header, never the TCP destination. Cookies ride the
  origin-scoped jar (`harness.rs:52,78,107,142`) keyed to the real host, and auth is applied by
  `auth_ctx.send()` scoped to the real origin. The canary is a fake header *value*, not a connection
  target — **no cross-origin credential leak, no wrong-Host send**.
- WS path re-decorates scoped auth via `decorate_for_upgrade` and scope-maps ws→http
  (`harness.rs:556-590`) — cross-origin WS carries no seed creds (pre-existing v6 model, unchanged).
- The v5/v6 origin-scoped credential model holds under v7.

### (e) Honesty / overclaim — PASS ✅

Checked: Supported-vs-Degraded correctness; reflection-not-evaluation FPs; NotObserved≠NotPresent.

- **No bare-Supported over-claim:** cmdi ships `Degraded` whenever probed (`cmdi.rs:213-217`);
  host/header ships `Degraded` whenever probed (`header_injection.rs:411-415`). Both name the blind/OOB
  Unassessed→v8 slice in the note. Matches CMDI-01/HDR-01/[RT:m1].
- **No reflection-not-evaluation FP:** every reflection family fires only on *evaluation/materialization
  between unique per-probe markers*, never a bare substring — ssti requires `prefix{product}suffix`
  and explicitly `continue`s on echoed literal (`ssti.rs:213-247`); cmdi requires `m1{product}m2` /
  `uid=…` with a `!payload.contains("uid=")` execution guard (`cmdi.rs:172,194`); open-redirect parses
  the redirect-target *host*, not body text, and demotes JS-nav to `DiscoveryOnly` (no finding,
  `open_redirect.rs:284-293`); traversal requires a line-anchored signature **absent from a benign
  baseline** (`path_traversal.rs:68-86`; differential in run); sqli error arm requires differential +
  `!payload.contains(m)` (`sqli.rs:271`); nosqli/sqli-boolean require the C2-safe three-way
  differential (`differential.rs:27-50`).
- **NotObserved is never NotPresent:** `CapabilityStatus` has no `NotPresent` variant by design
  (`capability.rs:21-24`); `not_observed_renders_distinctly_from_not_present` test-enforces the wire
  distinction (`coverage.rs:85-92`). NoSQLi honestly caps to `Degraded` without `proto`
  (`nosqli.rs:241-248`); protocol planes render `Unavailable` (feature absent) not NotObserved
  (`synth.rs:25-29`). SARIF renders the table inject-gated + skip-if-empty (`sarif.rs:217-223`).
- Honesty contract holds.

### (f) Determinism / bounded probing (no DoS-on-target) — PASS ✅

- Per-family reserved budget: each detector owns a separate `EnumBudget` atomic partition
  (`budget.rs:30-52`, `DEFAULT_PER_FAMILY_PROBES = 64`); spends are isolated by construction
  (`for_family(..).try_spend_one()` guards every probe — e.g. `sqli.rs:126-131`, `ssti.rs:114-118`).
  A family exhausting its partition cannot decrement another family or the shared XSS/IDOR detect
  budget → no cross-family starvation (INJ-01/[RT:M1] mechanism, not naming).
- Deterministic: seeded `ChaCha8Rng` operands (`ssti.rs:101`, `cmdi.rs:86`, `sqli.rs:114`,
  `nosqli`), fixed payload tables, bounded depth ladder (`MAX_DEPTH=8`), WS bounded read window
  (`MAX_WS_MESSAGES=8`, `WS_READ_WINDOW=500ms`, `harness.rs:529-532,608-618`).
- No retry/amplify loops; `absolute_url_hosts` advances ≥2 bytes/iter (no infinite loop). No family
  can flood a target.

### (g) Byte-unchanged default / feature isolation — PASS ✅

- Every v7 edit to an always-compiled file is `#[cfg]`-gated: `Locus::Header` + `key()` arm
  (`candidate.rs:38-39,51-52`), `build_request` header arm (`harness.rs:1103`), the 7 modules +
  `family_coverage` field (`mod.rs:30-59`), SARIF bag (`sarif.rs:217`), the `capability` relocate
  (`lib.rs` `cfg(any(proto,inject))`, re-exported from `protocol`).
- `CapabilityStatus`/`AdapterCapability` relocated to `src/capability.rs` under `any(proto,inject)`
  with manual snake_case serde preserved (`capability.rs:1-24,111-145`); golden wire-label test
  (P40) guards no drift.
- **Evidence:** cfg-coverage gate PASS — default rlib has NO inject-only symbols + non-vacuous
  negative control fires (`inject_cfg_coverage` 2/2). Enabling `inject` (or the relocation) introduces
  nothing security-relevant into the default build and changes no shipped detector's behavior.
  (Binary-hash/`ldd`/reproducible-release remain CI-only — carried v4/v6 caveat, not locally provable.)

---

## Summary

Six of seven audit areas PASS cleanly and are empirically grounded. The send-monopoly, read-safety,
credential-scoping, honesty, determinism, and default-isolation claims of v7 are **confirmed against
the code at HEAD**. The single reachable defect is a Medium-severity panic-on-hostile-response class
(three sites, one root cause) that can abort a scan but breaches nothing — **no High/Critical exists,
so the milestone SEC close gate is satisfied**. Route the Medium (and the Info OOM note) UP for a
fast-follow hardening; do not block the close on them.
