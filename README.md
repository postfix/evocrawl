# EvoCrawl

A fast, self-contained **security-testing web crawler** in Rust. EvoCrawl authenticates against a
target, walks it within scope under a bounded async worker pool, and emits a structured
**attack-surface inventory** — discovered URLs, forms + inputs, and a normalized
parameter/endpoint map — as JSON plus a human summary.

It ships as a **single statically-linked `x86_64-unknown-linux-musl` binary** (rustls, no OpenSSL, no
runtime `.so`), so you can drop it onto a box and run it with zero dependencies. Instead of bundling a
headless browser, EvoCrawl uses a **cost-graduated analysis ladder** (Tiers 1–4) that escalates from
cheap HTML parsing up to a bounded QuickJS logic engine only when a page justifies it.

> **v5.0 — state-aware relational authorization.** On the v4 durability + deep-detection base, v5
> makes authorization **relation-aware**: identities carry `--role`/`--tenant`/`--lifecycle`
> attributes, the target is pinned to a `TargetRevision` (`--deployment-id`, drift-aware on
> `--resume`), control state is separated from per-actor overlays, and the IDOR/BOLA matrix widens to
> **cross-tenant isolation**, **read-only lower-privilege BFLA**, and **operator-gated lifecycle**
> checks — under a generalized **honesty contract** (no High/Firm finding without a matched control +
> enforcement witness) with an honest **8-row coverage table** in every output format. It adds **no
> new crate** and stays a single static musl binary. See [Scanning](#scanning).
>
> **v4.0 — deeper findings, honest labels, resumable runs.** On the v2 active-detection + v3
> evolutionary foundation, v4 adds **cross-object IDOR/BOLA** enumeration (a second/third identity
> reads another owner's private objects), **multipart file-upload** attack genes (behind
> `--evo-submit-forms`), an opt-in **resumable frontier** (`--persist`/`--resume`, redb), and a
> distinct **`xss: taint`** DOM-taint tier from the Tier-5 sidecar. All new findings export as JSON,
> NDJSON, or **SARIF 2.1.0** with **honest fidelity labels** (see [Honest fidelity](#honest-fidelity-self-labelled)).
> See `.planning/REQUIREMENTS.md`.
>
> The JavaScript/Python files at the repository root are a **research POC (reference only)** — not the
> product, not built by Cargo. Its analysis lives under `.planning/reference/evocrawl-poc/`.

## What it does

- **Concurrent crawl engine** — bounded tokio worker pool, normalized-dedup URL frontier, scope
  enforcement (host + include/exclude patterns), depth/page/time limits, per-host rate limiting +
  robots.txt, and **default-deny of destructive actions** (won't follow logout/delete links).
- **Target-safety** — off-scope/cross-origin redirects are recorded, not followed (SSRF-safe), and
  credentials (`Authorization`, cookies, tokens) are **never** sent across a redirect to an
  off-scope host.
- **Full authentication subsystem** over one shared rustls client:
  - HTTP **Basic** & **Digest**
  - **Bearer** token / **API-key** header injection
  - **Session import** — Netscape `cookies.txt`, JSON cookie export, or a headers file
  - **Form login** — captures hidden CSRF fields, POSTs credentials, reuses session cookies. The user
    name and password go only to the origin of `--form-login-url` (an http login may move to https on
    the same host, on port 443 or its own port) and to `--scope-host` hosts; any other address is
    refused with a warning and the login fails
  - **OAuth2** — authorization-code + PKCE, and client-credentials
  - **Auth-aware re-login** — detects auth loss and re-authenticates with **bounded** retries + backoff
- **Attack-surface extraction** — every form (method/action/typed inputs; a method other than GET, POST
  or dialog is recorded as GET, as a browser submits it) and a normalized
  parameter/endpoint inventory that collapses dynamic-value duplicates (`?id=1` / `?id=2`).
- **Active detection (v2)** — pluggable detectors run against the *frozen* surface behind a safety
  harness (scope → method → destructive → budget → rate gates): reflected/stored **XSS** (CWE-79)
  and cross-identity **IDOR/BOLA** (CWE-639). See [Scanning](#scanning).
- **Injection oracle suite (v7, opt-in `inject` feature)** — seven in-band, black-box injection
  detectors run over the frozen surface behind the same safety harness: **SSTI** (CWE-1336),
  reflected **command injection** (CWE-78), **open redirect** (CWE-601), **path traversal/LFI**
  (CWE-22), **SQLi** (error + boolean-differential, CWE-89), **NoSQLi** (CWE-943), and **header/host
  injection** (CWE-644/113). OFF by default (the default musl binary is byte-unchanged); no blind /
  out-of-band variants (→ v8). See [Injection oracles](#injection-oracles-v7-inject).
- **Auth & session-integrity families (v9, opt-in `authvuln` feature)** — six in-band, black-box
  detectors over the frozen surface behind the same one gated send harness: **CORS** misconfiguration
  (CWE-942), **CSRF** (CWE-352), **session fixation** (CWE-384), **OAuth2-flow abuse** (redirect_uri
  CWE-601 / flow-integrity CWE-1275), **JWT abuse** (CWE-347), and **mass-assignment** (CWE-915). OFF by
  default (the default musl binary is byte-unchanged; zero new crate in any graph); read-safe +
  credential-clean (SEC-02). See [Auth & session-integrity families](#auth--session-integrity-families-v9-authvuln).
- **Typed-invariant business-logic families (v11, opt-in `bizlogic` feature)** — four black-box
  typed-invariant oracles over the shipped + recovered protocol surface: **numeric-bounds**
  (CWE-1284), **non-negative money/quantity** (CWE-681), **enum/role-gated** (CWE-20), and
  **cross-field consistency** (CWE-20). Invariants sourced from user declarations (`--invariants`)
  or spec-derived (OpenAPI/SOAP facets) — trace-inferred constraints are an explicit anti-feature.
  Acceptance-only ⇒ Tentative/Degraded (Firm deferred); read-safe; OFF by default (byte-unchanged;
  feature-composition only, zero new crate). See
  [Typed-invariant business-logic families](#typed-invariant-business-logic-families-v11-bizlogic).
- **API learning (opt-in `discover` feature)** — `crawl --evo` records the API operations that scripts,
  forms and JSON answers name: method, path, and the names and types of their fields, never their
  values. `scan` reads them. See [What `crawl --evo` learns about an API](#what-crawl---evo-learns-about-an-api).
- **Exposed credential scan (v21, opt-in `secretscan` feature)** — looks for exposed credentials in the
  response bodies that the crawl reads. It is passive (it sends no requests) and OFF by default. The
  report holds the credential values, so treat it as sensitive. See
  [Exposed credential scan](#exposed-credential-scan-v21-secretscan).
- **Analysis ladder (Tiers 1–4)** — see [The analysis ladder](#the-analysis-ladder).
- **Structured output** — a machine-readable JSON (or NDJSON) surface report plus a terminal
  summary; scan findings additionally export as **SARIF 2.1.0** for code-scanning tools.

## Install / build

EvoCrawl targets a **static musl** binary. The host used here has no `musl-gcc`, so the reproducible
build uses [`cargo-zigbuild`](https://github.com/rust-cross/cargo-zigbuild) (zig supplies the C
cross-toolchain for the statically-linked C deps — ring's crypto, and optionally QuickJS/mimalloc).

```sh
# one-time toolchain setup (pinned by rust-toolchain.toml → 1.96.0)
rustup target add x86_64-unknown-linux-musl
cargo install --locked cargo-zigbuild   # requires `zig` on PATH

# reproducible, size-optimized, stripped static release binary
cargo zigbuild --release --target x86_64-unknown-linux-musl

# → target/x86_64-unknown-linux-musl/release/evocrawl  (fully static, stripped)
file  target/x86_64-unknown-linux-musl/release/evocrawl   # → statically linked, stripped
ldd   target/x86_64-unknown-linux-musl/release/evocrawl   # → not a dynamic executable
```

The default binary is ~5.5 MB. `Cargo.lock` and `rust-toolchain.toml` are committed, so the build is
reproducible. See [`docs/BUILD.md`](docs/BUILD.md) for the full toolchain, feature matrix, and
reproducibility notes.

## Quickstart — an authenticated crawl

Point EvoCrawl at a target, give it credentials, and collect the attack surface. Secrets are read
from environment variables so they never land in your shell history or the process table:

```sh
EVOCRAWL=target/x86_64-unknown-linux-musl/release/evocrawl

# HTTP Basic auth (user:pass via env), crawl up to 50 pages, write the JSON report
EVOCRAWL_AUTH_BASIC="admin:s3cret" \
  "$EVOCRAWL" crawl https://app.example.com/ \
    --max-pages 50 --concurrency 8 \
    --output surface.json --format json
```

The terminal prints a summary; `surface.json` holds the full inventory:

```json
{
  "seed": "https://app.example.com/",
  "stopped_reason": "completed",
  "pages":   [ { "url": "https://app.example.com/dashboard", "status": 200, "auth_state": "basic" } ],
  "forms":   [ { "url": "…", "method": "POST", "action": "…/api/update",
                 "inputs": [ { "name": "id", "type": "hidden" }, { "name": "val", "type": "text" } ] } ],
  "endpoints": [ { "template": "…/api/update", "params": [] } ],
  "discovered_endpoints": [ { "url": "…", "method": "POST", "source": "jstier2:fetch" } ]
}
```

An authenticated crawl reaches pages an anonymous crawl cannot — the surface delta is the point.
Swap the mechanism for any other auth style:

```sh
# Bearer token
EVOCRAWL_AUTH_BEARER="eyJ..."   "$EVOCRAWL" crawl https://app.example.com/ -o surface.json

# API key header
"$EVOCRAWL" crawl https://api.example.com/ --api-key "X-API-Key: $KEY" -o surface.json

# Imported session (Netscape cookies.txt)
"$EVOCRAWL" crawl https://app.example.com/ --cookies ./cookies.txt -o surface.json

# Form login (captures hidden CSRF fields automatically)
EVOCRAWL_FORM_USERNAME=admin EVOCRAWL_FORM_PASSWORD=s3cret \
  "$EVOCRAWL" crawl https://app.example.com/ \
    --form-login-url https://app.example.com/login -o surface.json
```

## CLI overview

```
evocrawl [--config <file>] [--log-level <lvl>] <COMMAND>

  fetch <URL>            One rustls HTTPS GET; prints status + final URL (connectivity smoke test).
  crawl <URL> [OPTIONS]  Crawl within scope and emit the attack-surface report.
  scan <surface.json>    Run active detection over a surface report; emit findings (json|ndjson|sarif).
```

Selected `crawl` options (run `evocrawl crawl --help` for the full list):

| Area | Flags |
|---|---|
| Scale/limits | `--concurrency`, `--max-depth`, `--max-pages`, `--crawl-timeout` |
| Scope | `--scope-host`, `--include`, `--exclude` |
| Politeness | `--rate`, `--no-rate-limit`, `--no-robots` |
| Safety | `--no-destructive-filter`, `--destructive <token>` |
| Output | `-o/--output`, `--format json|ndjson` |
| Ladder | `--no-tier1|2|3|4`, `--escalate-min-script-bytes` |
| Auth | `--auth-basic`, `--auth-digest`, `--auth-bearer`, `--api-key`, `--cookies`, `--cookies-json`, `--headers-file` |
| Form login | `--form-login-url`, `--form-user-field`, `--form-pass-field`, `--form-username`, `--form-password` |
| OAuth2 | `--oauth-flow`, `--oauth-client-id`, `--oauth-client-secret`, `--oauth-token-url`, `--oauth-auth-url`, `--oauth-redirect-url`, `--oauth-scope`, `--oauth-code`, `--oauth-pkce-verifier` |
| Re-login | `--relogin-max-attempts`, `--relogin-backoff-ms`, `--relogin-marker` |
| Evolutionary (ESM) | `--evo`, `--evo-seed`, `--evo-generations`, `--evo-seq-len`, `--evo-submit-forms`, `--evo-max-requests` — see [Evolutionary crawling](#evolutionary-crawling---evo) |
| Tier-5 sidecar | `--sidecar`, `--sidecar-bin` (opt-in real-Chrome browser worker; requires `--evo`) — see [Tier-5 browser sidecar](#tier-5-browser-sidecar---sidecar) |
| Resumable frontier | `--persist <file>`, `--resume <file>` (redb checkpoint/resume; requires the `persist` build) — see [Resumable crawls](#resumable-crawls---persist----resume) |
| Target revision (v5) | `--deployment-id <id>` (pin the target `TargetRevision`; also `EVOCRAWL_DEPLOYMENT_ID`; drift-aware on `--resume`) — see [State-aware authorization](#state-aware-relational-authorization-v5) |
| Undocumented discovery (v19) | `--undoc-discovery`, `--undoc-probe-budget <C>` (GA-driven undocumented-op guessing during the evolutionary pass; requires `--evo` + the `discover` build; OFF by default) — see [GA-driven undocumented-operation discovery](#ga-driven-undocumented-operation-discovery-v19-discover----undoc-discovery) |

Config is layered **defaults → TOML (`--config`) → `EVOCRAWL_*` env → CLI flags** (later wins).
Secrets should be supplied via env (`EVOCRAWL_AUTH_BASIC`, `EVOCRAWL_AUTH_BEARER`,
`EVOCRAWL_OAUTH_CLIENT_SECRET`, `EVOCRAWL_FORM_PASSWORD`, …); the `Secret` type redacts on debug.

## Scanning

Detection is a **separate pass over a frozen surface**: `crawl` first (no re-crawl happens during a
scan), then `scan` the resulting report. Every injection flows through the safety harness — scope →
method → destructive → budget → rate — so a scan never escapes the seed origin or fires destructive
requests unless you explicitly allow them.

```sh
# 1. crawl → attack surface
"$EVOCRAWL" crawl https://app.example.com/ -o surface.json

# 2. scan the surface → SARIF findings for code scanning
"$EVOCRAWL" scan surface.json --scan xss,idor --format sarif -o findings.sarif
```

The scan writes a `ScanReport` (the original surface + a `findings[]` array). Each finding carries a
`kind` (`xss`/`idor`), `severity`, `confidence`, an optional `cwe`, the injectable `endpoint`/`param`,
the triggering `payload`, an `evidence` snippet, and a fully **credential-redacted** reproducible
request (method, URL, headers, `curl`, and the `body` as sent: values of form fields are shown). When a
detector could not test something, the report lists it under `notes` (NDJSON `kind:"note"`, SARIF
`invocations[].toolExecutionNotifications`). Diagnostics go to **stderr**, so machine output on stdout
stays clean for `| jq`.

### Stored XSS

After the detectors have tried their fields, the `xss` detector runs a second pass for values that the
website keeps and shows later. It writes a marker element (`<img src=x data-evo=…>`) into every field,
then reads each page of the surface once and reports a marker that is a live element there. A form with
two or more text fields, or with one text field after which another field of the same address is written
(a named submit button is enough), also gets one write that carries a separate marker in every text field at once, for
a form that keeps one record. The finding is of kind `xss`, and its evidence starts with `stored xss` and
names the address written and the page read. It is Firm only when the answer is one that a browser
shows as markup (HTML, XML or no content type, and not a redirect), for reflected XSS too; a marker in a
JSON, text or 3xx answer is Tentative.

- **It plants markup on the scanned website, and does not remove it.** GET fields are planted in every
  scan that runs `xss`; fields sent by POST, PUT, PATCH or DELETE only with `--allow-destructive`. The
  marker carries the scan's marker prefix (`evo` plus 4 characters). Scan only a website whose content
  you may change. A scan that runs `xss` or another detector that marks what it writes names the 4 characters
  on stderr at the start.
- Every page of the surface is read. A page address whose own query or path value was planted is read
  last, because reading it sends the recorded value again, which can overwrite the marker.
- A surface with no page address gets no plant, and `notes` says how many fields were not tested.
- Its requests (writes and page reads) count against `--injection-budget`. It runs after the other
  detectors, except `mass-assignment` and `enum-role`: these can change the scan's own account, so the
  pass runs before them and leaves them half of what remains. With a limit, half of its share (rounded
  up), at most the number of pages, is kept for reading; with fewer than 2 requests it sends nothing.
  `notes` says how many fields were not planted, how many forms were not planted as a whole and how
  many pages were not read. A page that answers 3xx, 401, 403, 429 or 5xx is searched but counts as not
  read.
- **Known limits.** Forms with the same address and field names are planted as a whole once, with the
  hidden values of the first one. A value shown inside an attribute, a script string, `<textarea>` or `<title>` is not
  proven by this payload. A page that exists only after the write is not known. A form that rejects the
  write (a required field that the crawl recorded empty, an expired token) is not planted. A value that a
  JSON body, or one of several query fields of one record, keeps can be overwritten by a later plant; so
  can an e-mail, URL, telephone or password field of a one-record form, which the write of all fields
  leaves at its recorded value. When several forms write one record, a later write can replace the marker of
  an earlier one.

### `scan` options

| Area | Flags |
|---|---|
| Detectors | `--scan <csv>` — which detectors to run (e.g. `xss,idor`); default: all registered. An unknown name is reported on stderr; a list with no known name is an error |
| Safety | `--allow-destructive` (permit POST/PUT/PATCH/DELETE injection), `--injection-budget <n>` (max injection requests, `0` = unlimited; default `500`; the page reads of the [stored-XSS pass](#stored-xss) count too). The IDOR object-access test, each race family and the two gRPC-Web tests count up to the limit on their own, so the total can be higher; the gRPC-Web tests stop at 128, also with `0`. With `--allow-destructive`, or with a detector that marks what it writes (`xss` among them), the scan names on stderr the 4 characters that its markers carry (usually as `evo` plus these 4). With a surface from `crawl --evo` of a `discover` build, `--allow-destructive` also writes to [addresses that only the website's scripts name](#what-scan-does-with-it) |
| Politeness / scope | `--rate <n>`, `--no-rate-limit`, `--include <pattern>`, `--exclude <pattern>`, `--destructive <token>`. The values of the crawl are not taken over: without these flags `scan` has no rate limit, no patterns and the default blocked words |
| Race (v14, `race`) | `--race-k <n>` (concurrent burst width, hard cap 30; default 8), `--race-rounds <n>` (floor 2; default 3), `--race-margin <n>` (over-limit margin; default 1); the burst is inherently destructive ⇒ requires `--allow-destructive` |
| Output | `--format json\|ndjson\|sarif`, `-o/--output <file>` (stdout if omitted) |
| Owner identity | `--auth-basic`, `--auth-digest`, `--auth-bearer`, `--api-key`, `--cookies`, `--cookies-json`, `--headers-file` |
| IDOR 2nd identity | `--idor-auth-bearer`, `--idor-auth-basic`, `--idor-api-key`, `--idor-cookies`, `--idor-cookies-json`, `--idor-headers-file` |
| IDOR 3rd identity (`userC`) | `--idor-userc-auth-bearer`, `--idor-userc-auth-basic`, `--idor-userc-api-key`, `--idor-userc-cookies`, `--idor-userc-cookies-json`, `--idor-userc-headers-file` — the triad noise-subtraction control |
| Cross-object BOLA | `--idor-enum-window <k>` (delta-window half-width `W(base)=base±k ∪ {1,2}`; default `5`), `--idor-enum-max <n>` (per-locus sibling-read cap; default `10`) |
| Relation attrs (v5) | owner `--role`/`--tenant`/`--lifecycle`; `--idor-role/-tenant/-lifecycle`; `--idor-userc-role/-tenant/-lifecycle` |
| Cross-tenant (v5, AUTHZ-01) | `--idor-trialb-*` (tenant-B trial), `--idor-ctrlb2-*` (tenant-noise control) |
| Read-only BFLA (v5, AUTHZ-02) | `--idor-triallow-*` (lower-role trial), `--idor-ctrllow2-*` (role-general control) |
| Lifecycle/revoked (v5, AUTHZ-03) | `--revoked-*` (lifecycle forced `Revoked`; operator-gated, off by default) |

**Identities & IDOR.** The owner-identity flags authenticate the primary scan (SEC-02: credentials
are scoped to the seed origin only). **IDOR/BOLA needs a second identity** — supply at least one
`--idor-*` flag; the detector then replays each id-bearing request as owner / other / anonymous and
reports only when a *different* authenticated identity retrieves the owner's non-public object. With
no `--idor-*` flag, IDOR is a documented no-op (a warning is logged). Form-login / OAuth2 sessions
drive an identity via their **exported cookies** (`--cookies` / `--idor-cookies`).

**Cross-object BOLA (v4).** Beyond the same-object same-id replay above, the detector **enumerates a
bounded, deterministic sibling window** around each observed id (`--idor-enum-window`/`--idor-enum-max`)
and reports when the reader reads *another* owner's **different private** object. Every such finding is
an **IDOR finding (`kind: "idor"`, CWE-639)** whose `evidence` names the **reader / owner-evidence /
leaked-id triple** (which identity read whose object, and which sibling ids leaked). A **third
identity `userC`** (`--idor-userc-*`) is the noise-subtraction control that unlocks **High/Firm**
cross-object findings; without it, cross-object caps at **Medium/Tentative** (documented honesty
contract — a shared/personalized page is not reported as a leak). All reads are **GET-only** and go
through the harness's reserved budget partition.

**SARIF.** `--format sarif` emits a SARIF 2.1.0 log: one `run` whose `tool.driver.rules` are deduped
by finding kind, one `result` per finding with `ruleId`, a `level` (`error`/`warning`/`note` from
severity), a `security-severity` string, `cwe`, `confidence`, and a stable `partialFingerprints`
hash (`kind|method|endpoint|param`; an IDOR finding whose checks could not all be made and a stored-XSS
finding each have their own hash) so CI de-dupes across re-runs. Cross-object BOLA rides the **`idor`**
rule (CWE-639) with the reader/owner-evidence/leaked-id triple in the result message. DOM-taint flows
surface as a **distinct `xss: taint` rule** (CWE-79, `warning`, `fidelity: dom-taint-marker`) — one
result per source→sink flow, tiered Firm/Tentative, and explicitly labelled *black-box
marker/substring, NOT server-truth execution*. It ingests directly into GitHub code scanning and
other SARIF consumers.

### State-aware relational authorization (v5)

v5 makes authorization **relation-aware**. Identities carry optional relation attributes (owner
`--role`/`--tenant`/`--lifecycle` as the tenant reference frame, plus the `--idor-*`/`--idor-userc-*`
variants), and the IDOR/BOLA detector widens beyond same-object / cross-object to three §13.3
relation rows, reusing the v4 differential machinery (same guards, same reserved GET-only budget
partition, no new send path):

- **Cross-tenant isolation** (`--idor-trialb-*` + the `--idor-ctrlb2-*` tenant-noise control,
  AUTHZ-01, CWE-639). A `SECURITY_BOUNDARY_VIOLATION_VALIDATED` requires the full conjunction (control
  + enforcement witness + ≥2 tenant namespaces + trialB-sees/ctrlB2-doesn't); otherwise it caps to a
  `SUSPICIOUS_ACCESS_DIFFERENTIAL`, and a globally-shared object is suppressed.
- **Read-only lower-privilege BFLA** (`--idor-triallow-*` + `--idor-ctrllow2-*`, AUTHZ-02, CWE-285).
  The role-restriction witness fires **only** on trialLow's OWN enforcement denials — never
  admin-always / same-role-denied (the dominant false positive); no witness ⇒ suppressed.
- **Lifecycle / revoked** (`--revoked-*`, AUTHZ-03, CWE-613) — **operator-gated, off by default**
  (coverage reports `not-assessed`, never "clean"). Needs a revoked identity + a revocation-took-effect
  control, else `INCONCLUSIVE`.

**Honesty contract (hard).** No `High/Firm` relation finding is emitted without its matched control
**and** an enforcement witness; absent a satisfied generic boundary or a declared operator policy the
sound verdict is `suspicious_access_differential` (a legitimate class), **never** a fabricated policy
violation. Findings carry `kind: "security_boundary_violation_validated"` |
`"suspicious_access_differential"` with the relation axis, CWE, tenant-namespace count, and witness
state in `evidence`.

**8-row coverage table (OUT-08).** Every scan that runs the IDOR detector emits the complete §13.3
**8-row coverage table** — in JSON (`coverage` array), NDJSON (`kind:"coverage"` per row), and SARIF
(`runs[0].properties["evocrawl/coverage"]`). `Privileged`+`Delegated` = `v5_not_assessed`; a
non-exercised **applicable** relation = `capability_unavailable` (reported, never silently omitted).
The other statuses are `assessed`, `assessed_control_absent`, `assessed_in_part` and `not_assessed`.
Coverage is left out when it is empty (for example with `--scan xss`).

**Target-revision pinning.** `crawl --deployment-id <id>` (or `EVOCRAWL_DEPLOYMENT_ID`) pins the
target to a `TargetRevision` stamped on the surface; on `--resume` a drifted revision re-investigates
from the seed via the shipped fail-open path (persist `SCHEMA_VERSION` is 3; a checkpoint of another
version is not resumed). All signals are
**black-box** — operator-supplied credentials + `--deployment-id` are configuration, never target
instrumentation.

## Injection oracles (v7, `inject`)

The **v7 injection oracle suite** adds seven in-band, **black-box** injection detectors behind ONE
off-by-default cargo feature, `inject`. They run over the same frozen surface through the same safety
harness (scope → method → destructive → budget → rate) as XSS/IDOR, reusing the existing send doors —
no new egress path, no new crates, and the default musl binary stays byte-unchanged (build with
`--features inject`, plus `,proto` to also reach the v6-recovered JSON-body/REST/GraphQL/WS planes).

Each oracle registers a `--scan`-selectable detector `name()` and emits a finding `kind` + CWE:

| `--scan` name | Finding `kind` | CWE | Oracle (what confirms it) |
|---|---|---|---|
| `ssti` | `ssti` | CWE-1336 | arithmetic materialization (seeded `{{a*b}}` renders to the product, never the literal); logicless engine → `unavailable` |
| `cmdi` | `cmdi` | CWE-78 | reflected command **output** shape (the result of seeded shell arithmetic, or the `uid=… gid=…` output of `id`), never the echoed payload; ships **`degraded`** (blind → v8) |
| `open-redirect` | `open-redirect` | CWE-601 | off-origin `Location`/meta-refresh target (server-side); JS-nav → `discovery_only`; same-origin never fires |
| `path-traversal` | `path-traversal` | CWE-22 | line-anchored known-file signature (`^root:.*:0:0:`, `win.ini`, `/proc/self/environ`) absent from baseline |
| `sqli` | `sqli` | CWE-89 | differential DBMS error-fingerprint (not a payload substring) **or** boolean differential; time-based → v8 |
| `nosqli` | `nosqli` | CWE-943 | operator-injection differential (JSON body under `proto`; query-string via a synthesized bracketed key) |
| `host-injection` | `host-injection` / `header-injection` | CWE-644 / CWE-113 | host-header reflection in an absolute link, or a `Set-Cookie`/body CRLF split; ships **`degraded`** |

`--scan` narrows the set (e.g. `--scan ssti,sqli`); with no `--scan`, compiling `inject` runs all
seven alongside XSS/IDOR. Every finding rides the same JSON/NDJSON/SARIF output as XSS/IDOR — the
SARIF rule is auto-derived from `kind` + CWE (`helpUri` → the CWE definition).

**Honest per-family coverage (OUT-10).** Every applicable family reports a §9.3 `CapabilityStatus`
row in a per-family coverage table rendered in **every** format (JSON `family_coverage`, NDJSON
`kind:"family_coverage"`, SARIF `runs[0].properties["evocrawl/family_coverage"]`). A never-fired-but-
applicable family is present as `not_observed` (never silently omitted, never "clean"), or as
`degraded`, `policy_blocked` or `unassessed` when requests were refused, cut or failed; the note gives
the count and the reasons. An off-by-degradation family reports `degraded`. Without `proto`, the JSON-body/REST/GraphQL/WS injection
planes render `unavailable` (feature absent) — present in the table, never `not_observed`, never
dropped. **Read-safe & in-band only:** no destructive/mutating payloads (writes stay
destructive-gated), no blind/out-of-band variants in-band — SSRF, OOB XXE, RFI, and time-based
inference ship in v8's opt-in OAST collaborator (see below).

## OAST & blind/out-of-band injection (v8, `oast`)

The **v8 OAST suite** adds the blind and out-of-band injection families the v7 in-band oracles
deferred, behind OFF-by-default cargo features. They reuse the same frozen surface, the same one
gated send `Harness` (scope → method → destructive → budget → rate), and the same `--scan`/coverage
plumbing — the default single-static-musl binary stays byte-unchanged (`Cargo.lock` unchanged; the
crypto crates enter ONLY under `oast-interactsh`).

Two confirmation shapes: **time-based** (in-loop wall-clock differential, no collaborator, no crypto)
and **out-of-band callback** (deferred confirmation — the crawler plants a token-carrying probe
through the harness, then an attacker-controlled *collaborator* the target contacts out-of-band is
polled after the scan and correlated by exact token).

| `--scan` name | Finding `kind` | CWE | Confirmation | Collaborator |
|---|---|---|---|---|
| `sqli-blind-time` | `sqli-blind-time` | CWE-89 | per-DBMS `SLEEP`/`pg_sleep`/`WAITFOR` dose-response differential | no |
| `cmdi-blind-time` | `cmdi-blind-time` | CWE-78 | `sleep`/`ping -c` timing differential via shell metacharacters | no |
| `sqli-blind-oob` | `sqli-blind-oob` | CWE-89 | read-safe OOB primitive (Oracle `UTL_HTTP`/UNC etc.) → callback | yes |
| `cmdi-blind-oob` | `cmdi-blind-oob` | CWE-78 | read-safe `nslookup`/`curl <token>` callback via shell metacharacters | yes |
| `ssrf` | `ssrf` | CWE-918 | minted collaborator URL in a forgery-prone param → target fetch | yes |
| `xxe-oob` | `xxe-oob` | CWE-611 | read-safe external/parameter-entity XML body → target fetch | yes |
| `rfi` | `rfi` | CWE-98 | minted remote include in an include/template param → target fetch | yes |

OOB confidence is set **at correlation time**: a full HTTP callback ⇒ `Firm`, a DNS-only lookup ⇒
`Tentative` for `ssrf`, `xxe-oob` and `rfi`, and `Firm` for `sqli-blind-oob` and `cmdi-blind-oob`; a DNS lookup followed by the HTTP request for the same token is raised to `Firm`. The
self-hosted listener needs a public address to get HTTP callbacks from planted addresses,
see below. All probes are **read-safe** — destructive OOB (`INTO OUTFILE`,
`xp_cmdshell`, webshell RFI, XXE file-exfil) and advanced SSRF (cloud-metadata / gopher / rebinding)
are out of scope. `xxe-oob` is an XML **POST**, so it is method-gated: it fires only under
`--allow-destructive` (no read-classified bypass — the one chokepoint is extended, never bypassed),
and without it the family reports the honest `policy_blocked`, never a misleading clean/`not_observed`.

```sh
# External interactsh/Burp-compatible collaborator (outbound polling only — no inbound listener):
cargo build -p evocrawl --release --features oast-interactsh
"$EVOCRAWL" scan surface.json --format sarif \
    --oast-server https://oast.example.net --oast-token "$OAST_TOKEN" \
    --oast-poll-rounds 5 --oast-poll-interval-ms 3000 -o findings.sarif

# Self-hosted capture-only DNS/HTTP listener (operator controls a delegated zone):
cargo build -p evocrawl --release --features oast-listener
"$EVOCRAWL" scan surface.json --oast-listen oast.mydomain.tld=203.0.113.10 -o findings.json

# Time-based families need no collaborator (plain `oast` build):
cargo build -p evocrawl --release --features oast
"$EVOCRAWL" scan surface.json --scan sqli-blind-time,cmdi-blind-time -o findings.json
```

**Self-hosted listener (`--oast-listen`).** The value is `<zone>=<public IPv4>` or just `<zone>`.
An invalid value (an address that is not IPv4, an empty or malformed zone) ends the scan with an error
before the first test request. When the listener cannot start for another reason, a warning is logged
and the OOB families report `unavailable`.

- **With the address** (`oast.mydomain.tld=203.0.113.10`) the listener answers every `A` query inside
  the zone with that address, so a target that resolves a planted `http://<token>.oast.mydomain.tld/`
  connects to the listener. It binds **UDP 53** (DNS) and **TCP 80** (HTTP) on all interfaces. Both
  ports need privilege (root, or `CAP_NET_BIND_SERVICE`, or a forward to the listener's ports); when
  a port cannot be bound the listener takes a random port and logs a warning that names the port to
  forward. The address must be the one the target reaches: this host's public address, or the
  address a forward points to.
- **Delegation.** The parent zone needs two records: `oast.mydomain.tld. NS ns1.oast.mydomain.tld.`
  and `ns1.oast.mydomain.tld. A 203.0.113.10`. The second is the glue record the first needs, because
  the name server lies inside the delegated zone. Nothing else is served: AAAA and other types
  inside the zone get an empty answer, a name outside the zone, a query with other than one question,
  a malformed packet and a response get **no reply at all** (so two responders cannot answer each
  other, and the port cannot reflect traffic to a forged address). The reply is built from the header
  and the question only (authoritative, no recursion offered, no EDNS record).
- **Dropped connections.** The HTTP port has an accept queue of 4096 (the kernel caps it at
  `net.core.somaxconn`), so a burst waits there. All connections of one burst share a single wait of
  2 s for a free slot; the rest of the burst is turned away at once and counted as possibly missed.
  When the queue still overflows, the kernel drops the surplus without the listener seeing it. The rise of the host's
  `ListenOverflows` counter (`/proc/net/netstat`, Linux) since the start is added to the count of
  possibly missed callbacks, so the result is `unavailable` rather than `not_observed`; the counter is
  host wide, so another program's overflows make the result more cautious, never less.
- **Without the address** (`oast.mydomain.tld`) no `A` record is returned, so a target never connects
  and **only DNS callbacks are possible**: a hit of `ssrf`, `xxe-oob` or `rfi` is at most `Tentative`, and an HTTP-only callback
  (a target that fetches an address it resolves elsewhere) is not seen. The coverage note of each
  OOB family says so and names the form with the address. The ports are 53 and 80 as with the address, so a delegated zone given without it still receives its DNS queries.
- The listener is capture-only: it never fetches, forwards or proxies, makes no outbound request, and
  records only the tokens this run minted. Its connection and packet limits are named in the coverage
  note when a callback may have been missed.

**Honest coverage.** Every OOB family always appears in the per-family `family_coverage` table (all
three formats). With no reachable collaborator ⇒ `unavailable`; probes planted but no callback in the
poll window ⇒ `not_observed` (`unavailable` when no poll worked or callbacks may have been missed,
`degraded` when some inputs were not probed or no callback may be able to arrive, `unassessed` when nothing
was sent because of a budget or a failed request); a correlated hit ⇒ `supported`; a policy-disabled probe (e.g. `xxe-oob`
without `--allow-destructive`) ⇒ `policy_blocked` — never a silent omission, never a false clean.

> **Scope / consent / Rules of Engagement.** An out-of-band probe *by definition* makes the target
> contact an external host (your collaborator). Only scan systems you are explicitly authorized to
> test, and only point `--oast-server`/`--oast-listen` at infrastructure you control. The collaborator
> client is origin-locked (redirects off; register/poll go ONLY to the configured server) and the
> built-in listener is capture-only, so the scanner never becomes an SSRF/exfil relay — but the
> callbacks it induces still leave the target, so authorization and a defined RoE are mandatory.

## Auth & session-integrity families (v9, `authvuln`)

The **v9 auth/session suite** adds six in-band, **black-box** detectors for the authentication /
session-integrity families v8 deferred — behind ONE off-by-default cargo feature, `authvuln`. They run
over the same frozen surface through the same one gated send `Harness` (scope → method → destructive →
budget → rate), reuse the v2 detect engine, the shipped form-login flow, and the v5 relational
identities, and add **zero new crates in any graph** (the optional crates they use — base64 / cookie /
sha2 / ring — are already resolved via the shipped deps), so the default single-static-musl binary stays
byte-unchanged. Build with `--features authvuln`.

| `--scan` name | Finding `kind` | CWE | Oracle (what confirms it) |
|---|---|---|---|
| `cors` | `cors` | CWE-942 | reflected `Origin` (random / `null` / trusted-variant) **and** `ACAC:true` ⇒ Firm; reflected-without-creds / wildcard+creds ⇒ report-only Low. FP guard: a random unguessable Origin (a static header can't match) |
| `csrf` | `csrf` | CWE-352 | a state-changing form lacking an anti-CSRF token **and** a non-SameSite session cookie ⇒ Firm; SameSite(Lax/Strict)-defended ⇒ Degraded; active replay is destructive ⇒ PolicyBlocked |
| `session-fixation` | `session-fixation` | CWE-384 | the session id is NOT rotated across login (pre/post-auth cookie diff, reusing the shipped form login); no auth flow ⇒ Unavailable |
| `oauth` | `oauth-redirect` / `oauth-flow` | CWE-601 / CWE-1275 | an off-origin `redirect_uri` is honored (redirects off, grant never completed) ⇒ Firm; implicit-flow / missing-`state` / absent-PKCE ⇒ Degraded (observational) |
| `jwt` | `jwt` / `jwt-alg-confusion` | CWE-347 | an `alg:none` token or a token with a corrupted signature is accepted, while a request without a token is rejected and the real token is accepted ⇒ Firm; a weak HMAC secret (offline dictionary via `ring::hmac`) ⇒ Firm; an RS→HS confusion surface (RS baseline + reachable JWKS) ⇒ Degraded |
| `mass-assignment` | `mass-assignment` | CWE-915 | an extra protected field (role / isAdmin / owner_id / …) that PERSISTS across a readback ⇒ Firm (**effective**, not merely accepted), or Tentative when the API description lists the field as writable or the website's scripts send it themselves; an answer that only repeats the request is no finding (Degraded); the write is destructive-gated (PolicyBlocked without `--allow-destructive`), and DELETE is never sent |

`--scan` narrows the set (e.g. `--scan cors,csrf`); with no `--scan`, compiling `authvuln` runs all six
alongside XSS/IDOR (and any inject/oast families built in). Every finding rides the same JSON/NDJSON/SARIF
output — the SARIF rule is auto-derived from `kind` + CWE. Each family always appears in the per-family
`family_coverage` table with an honest status (`unavailable` / `degraded` / `policy_blocked` /
`not_observed` / `supported`), never omitted, never "clean".

**Session-fixation** needs a configured form login — the same `--form-login-url` / `--form-user-field` /
`--form-pass-field` / `--form-username` / `--form-password` flags, now honored by `scan` under
`authvuln`; without one the family reports `unavailable`. **JWT** forges from the identity's captured
baseline bearer token (`--auth-bearer`) replayed via an **auth-suppressed** identity so exactly one
`Authorization` header leaves.

**Read-safe & credential-clean.** No probe completes a state change (CSRF / session-fixation / OAuth
never execute the mutation or complete a grant; mass-assignment writes are destructive-gated); and **no
baseline token, forged token, session cookie, or cracked secret ever appears in a finding, NDJSON,
SARIF, or log** (SEC-02) — a finding cites the *behavior*, never the secret.

> **Scope / consent / Rules of Engagement.** The auth/session probes replay forged tokens, extra body
> fields, and a login flow against the target. Only scan systems you are explicitly authorized to test.
> Probes are read-safe and stay within the seed origin (the one gated send chokepoint is extended, never
> bypassed), but they still exercise authentication and state-adjacent surfaces, so authorization and a
> defined RoE are mandatory.

## New protocol families (v10, `proto-soap` / `proto-grpcweb` / `proto-asyncapi`)

The **v10 protocol families** add three adapters over the v6 §9.2 `ProtocolAdapter` contract —
**SOAP/WSDL**, **gRPC-Web**, and **AsyncAPI** — each behind its own off-by-default cargo feature, each
reaching the network ONLY through the same one gated send `Harness` (scope → method → destructive →
budget → rate). The milestone adds exactly **two new crates** to the whole workspace (`quick-xml` for
XXE-safe WSDL parsing under `proto-soap`; `serde_norway` for AsyncAPI YAML under `proto-asyncapi` —
never `serde_yaml`/`serde_yml`); `proto-grpcweb` adds none (the frame codec is hand-rolled, `base64`
already resolved). The default single-static-musl binary stays byte-unchanged (nm cfg-coverage gate).

- **SOAP/WSDL (`proto-soap`)** — recovers operations from a WSDL 1.1/2.0 document (`--soap-wsdl <url>`,
  fetched read-only through the harness) and from observed `?wsdl`/`.asmx`/`.svc` surface signals.
  The XML parse is **XXE-safe by construction** (entities/DTDs never resolved; CWE-611/776). Recovered
  endpoints fold into the surface for visibility; envelope execution is **destructive-gated** (POST),
  never auto-fired.
- **gRPC-Web (`proto-grpcweb`)** — schema-free discovery of `/pkg.Service/Method` endpoints + a
  hand-rolled, bounds-checked, panic-free 5-byte frame codec (`application/grpc-web-text`). No
  protobuf crate: message fields are NEVER decoded (a guessed field is an FP factory), so descriptor
  `import`/reflection reports honest **`degraded`**; discovery and gated `execute` are `supported`.
- **AsyncAPI (`proto-asyncapi`)** — imports 2.6 (`publish`/`subscribe`) and 3.0 (`operations`)
  documents, JSON or YAML (`--asyncapi-doc <url>`, fetched read-only through the harness). `ws`/`wss`
  channels exercise through the reused WS door; **Kafka/MQTT/AMQP/NATS bindings are first-class
  `unavailable`** (no broker transport in a black-box HTTP/WS crawler — never a faked reach);
  HTTP-streaming/SSE is `degraded`. A channel exercised in both directions correlates to a
  producer→consumer edge.

**Honest output ([FLAG:findings]).** The six-family adapter-capability table (deterministic order:
openapi → graphql → websocket → soap → grpcweb → asyncapi) renders in JSON, NDJSON
(`kind:"adapter_capability"`), and SARIF (`runs[0].properties["evocrawl/adapter_capabilities"]`),
every §9.3 status (`supported` / `discovery_only` / `degraded` / `policy_blocked` / `unavailable` /
`not_observed` / `unassessed`) present, never silently omitted. The adapters emit **no findings** —
recovery is never itself an authz finding (an exposed WSDL, a reachable gRPC-Web method, or a
discovered broker channel is *surface*, not a vulnerability), so **no new finding kinds/CWEs** ride
the SARIF `rule_for` auto-derivation; authorization verdicts stay with the shipped detectors.
Mutation/message-fuzzing stays `policy_blocked` in every adapter.

> **Scope / consent / Rules of Engagement.** Protocol recovery fetches operator-supplied or observed
> documents (`--soap-wsdl`, `--asyncapi-doc`) and exercises read-safe endpoints within the seed origin
> only — every byte leaves through the one gated send chokepoint (extended, never bypassed), and SOAP
> POST / WS sends are destructive-gated. Only scan systems you are explicitly authorized to test, and
> only point the document flags at services within that authorization; a defined RoE is mandatory.

### gRPC-Web schema recovery (v17, `proto-grpcweb-reflect`)

The **v17 reflection feature** extends the v10 gRPC-Web adapter with **read-safe server-reflection
schema recovery** for **grpc-go-class** targets, behind the off-by-default `proto-grpcweb-reflect`
cargo feature. It adds new crates — the pure-Rust `prost` / `prost-reflect`
family (`prost`/`prost-reflect`/`prost-types`/`prost-derive`/`itertools`/`either`) — and they enter
**only that graph**: never the default graph, never `proto-grpcweb`, never `discover` (a dedicated
reflect banned-dep clause permits bare `prost` while still banning `prost-build`/`protoc`/`tonic`; the
`PROTOBUF_BANNED` clause keeps `prost` out of the plain `discover` graph). The default
single-static-musl binary stays **byte-unchanged** (nm cfg-coverage gate + the pinned hash of the
default package set).

- **Recovery, read-safe.** When a discovered `/pkg.Service/Method` endpoint is fronted by a
  permissively-reflecting grpc-go-class server, EvoCrawl drives server reflection through the **one
  gated read door** (`Harness::inject_proto_read` — read-safe recon, gate 2 skipped, **no destructive
  send**), builds a `DescriptorPool` with **no codegen**, and enriches the recovered op's
  `inferred_schema` with the method I/O field **NAMES + protobuf TYPE labels only**. Decoded message
  **VALUES are never serialized** (SEC-02) — a `message`/`enum` field is labelled by its type name,
  never its content.
- **Two honesty axes, never conflated.** Recovery lifts the **RUNTIME per-endpoint**
  `schema_coverage` from `degraded` → `supported` for a descriptor-covered service
  (`runs[0].properties["evocrawl/grpcweb_runtime_status"]`). The **STATIC** capability ceiling
  (`evocrawl/adapter_capabilities`) — including the gRPC-Web `import` row — **stays `Degraded`**; the
  static and runtime axes render as distinct SARIF property bags.
- **Honest degradation by construction (FORK 1 = Option A).** Reflection-off, non-grpc-go, and
  Envoy/grpcwebproxy/traefik-fronted (spec-compliant grpc-web) endpoints **stay `Degraded`** — there
  is no native-HTTP/2 client, so a target that does not permissively reflect over grpc-web-text is a
  known ceiling, not a gap.
- **Schema-aware oracle, destructive-gated.** A descriptor-covered service unlocks the schema-aware
  **BOLA/IDOR** cross-identity probe (built + sent only through the gated send harness); it is
  **`PolicyBlocked` without `--allow-destructive`**, and the recovered schema is never itself a
  finding (surface, not a vulnerability).

### gRPC completion — import, mutation & native-h2 reflection (v18, `proto-grpcweb-import` / `proto-grpcweb-mutate` / `proto-h2-reflect`)

The **v18 milestone finishes the gRPC story** with three legs on top of v17 reflection, each behind
its own off-by-default cargo feature and each earning ONLY what its code proves. The default
single-static-musl binary stays **byte-unchanged** (the default package set is pinned by hash in `tests/*_cfg_coverage.rs`) — everything new is gated OFF, **zero new crate in the DEFAULT
graph** (nm cfg-coverage gate + per-graph banned-dep membership pins).

- **Leg 2 — descriptor import (`proto-grpcweb-import`).** `--grpc-descriptor <PATH.pb>` (repeatable)
  reads local `FileDescriptorSet`/`.pb` file(s) — **local file read only, no egress, zero codegen** —
  into a cached `DescriptorPool` (reusing the shipped `DescriptorPool::decode` chokepoint), so
  **reflection-OFF** gRPC-Web services are schema-decoded. Descriptor-covered services lift the
  per-endpoint runtime `schema_coverage` `degraded`→`supported` (the v17 GRPCWEB-12 runtime axis);
  uncovered / no-descriptor services stay `Degraded`. Adds **zero crate** over the
  `proto-grpcweb-reflect + discover` baseline. (`.proto` source-text import is a documented deferral —
  a clean pure-Rust parser exists (`protox`, +4 crates); FDS import satisfies the floor.)
- **Leg 3 — protobuf-body mutation family (`proto-grpcweb-mutate`).** Turns the honest
  `mutate = PolicyBlocked` §9.3 row into a REAL **destructive-gated** detection family. A
  ChaCha-seeded, bounded strategy engine (each scan has its own random marker) realizes mutations by TWO paths — TYPED
  (`DynamicMessage` → `try_set_field` → `encode_to_vec`, `SetFieldError` handled, never `.unwrap`) and
  RAW-WIRE (type-confusion / truncation) — and every send rides the **existing** reserved-budget
  destructive door `Harness::inject_proto_metered` (same `Locus::ProtoBody`, same 5-gate chain with
  the destructive gate ENFORCED). Four oracles with firing negative controls: **SQLi** (CWE-89) +
  **SSTI** (CWE-1336) via a product/differential + reflection-exclusion + a benign control ⇒ **Firm** (SQLi is Tentative when the baseline request was not answered OK);
  **mass-assignment** (CWE-915) via a decoded typed witness vs a without-field control ⇒ Firm |
  Tentative; **robustness** (CWE-20) via a boundary/enum/omission/oversized differential ⇒ **Tentative
  ceiling** (a status code is a symptom, never Firm). Adds **zero crate** over the reflect+discover
  baseline. **CWE mapping never emits CWE-840.**
- **Leg 1 — native-HTTP/2 server-reflection (`proto-h2-reflect`).** Reaches spec-compliant grpc-web
  (Envoy `grpc_web` filter / traefik pass-through / directly-exposed native `application/grpc`) that
  the v17 grpc-web-text path structurally could NOT: a tonic-free `h2 0.4` + rustls(ring) ALPN-`h2`
  client performs a single-request-then-half-close `ServerReflectionInfo` round-trip (v1→v1alpha
  fallback), reusing the v17 reflection codec byte-for-byte. When an origin answers native
  `application/grpc` AND reflects, it lifts the per-endpoint `schema_coverage` `degraded`→`supported`
  and records `reflect_transport = "native-h2"` — OR-merged with the grpc-web-text lift, recording
  WHICH transport won. grpc-web-only-proxy / reflection-off / reflection-behind-auth / unreachable
  stay `Degraded` **by construction** (never faked; real-origin reachability is a runtime per-target
  observation, never asserted from a fixture). The `proto-h2-reflect` graph adds a **disclosed** exact
  9-crate delta `{either, fnv, h2, itertools, prost, prost-derive, prost-reflect, prost-types,
  tokio-util}` — never the default graph.

> **The native-h2 SECOND physical egress socket (disclosed, not hidden).** Leg 1 is the ONE place
> EvoCrawl opens a second physical egress beyond the shared `reqwest` client: a raw `h2` socket for
> reflection recon. It is a **locked-constraint honesty disclosure**, and it is **machine-enforced**,
> not a code-review promise. The raw client lives OUTSIDE `src/detect/**` in `src/transport/h2grpc.rs`
> (the `no_smuggle` companion clause bans `h2::client`/`SendStream` across `src/detect/**`), is reached
> ONLY through the gated read door **`Harness::inject_h2_reflect`** (the `inject_proto_read` gate chain:
> scope → skip-method → destructive-URL → budget → rate), which returns a **NON-transport type** (a
> decoded `ServerReflectionResponse`). Three machine gates enforce this: the `sec_regression`
> send-monopoly coverage set is EXTENDED to `src/transport/**`; a **caller-scope scan** bans the bare
> identifier `h2grpc` across `src/**` except {`harness.rs`, `src/transport/**`}; and the `no_smuggle`
> companion bans the abuse primitives (arbitrary path / request body / second RPC / client trailers).
> Each ships a `#[cfg(test-bypass)]` firing negative control that FIRES. The recon is anonymous
> read-only, connects ONLY to the gate-approved authority (no redirect/alt-svc), and every lift records
> its achieving transport (`reflect_transport`) so the second-egress delta is auditable.

**Honest output (OUT-20).** The four gRPC-Web §9.3 rows (discover / import / execute / mutate) render
in JSON, NDJSON (`kind:"adapter_capability"`), and SARIF 2.1.0
(`runs[0].properties["evocrawl/adapter_capabilities"]`), every status present. These STATIC rows stay
their honest ceilings (`import = Degraded`, `mutate = PolicyBlocked`); the LIFTS ride distinct RUNTIME
axes — per-endpoint `schema_coverage` + `reflect_transport`
(`evocrawl/grpcweb_runtime_status`) and the per-endpoint mutation verdict
(`evocrawl/grpcweb_mutate_status`: `supported` / `not_observed` / `degraded` / `policy_blocked` / `unassessed`; a `note` says what was not
tested, and rows of the BOLA/IDOR test carry `check: "grpcweb-bola"`). The
v18 mutation finding classes + CWEs (`grpcweb-mutate-sqli` 89, `-ssti` 1336, `-mass-assignment` 915,
`-robustness` 20) round-trip in all three formats; never a false clean, never a silent omission.

> **Scope / consent / Rules of Engagement (mutation family).** The v18 protobuf-body mutation family
> SENDS mutated messages to the target — it is destructive. **Without `--allow-destructive` NO mutated
> byte leaves and every endpoint reports `policy_blocked`** (the gate-2 denial is enforced pre-send).
> Enable it only against systems you are explicitly authorized to test, and define a rollback / cleanup
> plan first — the tool does not reverse state a firing mutation leaves behind. Findings carry only
> engine-side facts: the field NAME, `grpc-status`, the boolean verdict, and OUR authored payload /
> computed product — **never a decoded response VALUE** (SEC-02; decoded values are read transiently
> for the match and dropped). A defined RoE is mandatory.

## Typed-invariant business-logic families (v11, `bizlogic`)

The **v11 typed-invariant suite** adds four **black-box** oracles for the business-logic
class — per-endpoint **typed invariants** (a value the API's own contract forbids was accepted) —
behind ONE off-by-default cargo feature, `bizlogic = ["inject","proto","proto-openapi","proto-soap"]`
(feature-composition only, **zero new crates** — oas3/quick-xml already optional). They run over the
same frozen surface through the same one gated send `Harness` (scope → method → destructive → budget →
rate), reuse the v2 detect engine + the v5 relational identities, and add **no new crate, no new
`Locus`, no new Harness door** — probes are value substitutions through the existing
`inject`/`inject_json`/`inject_proto` doors. The default single-static-musl binary stays
byte-unchanged (nm cfg-coverage gate). Build with `--features bizlogic`.

| `--scan` name | Finding `kind` | CWE | Oracle (what confirms it) |
|---|---|---|---|
| `numeric-bounds` | `numeric-bounds-violation` | CWE-1284 | an out-of-bounds value (`> max` / `< min`) is ACCEPTED (2xx) while the in-bounds baseline behaves — a DISTINCT second breach also accepted + produces a DISTINCT response (sentinel-asymmetry ⇒ the field is effective, not coerced/clamped). Acceptance-only ⇒ Tentative |
| `non-negative` | `non-negative-violation` | CWE-681 | a NEGATIVE value (`-1` and a second negative value chosen per scan, such as `-47.13`, exact-decimal via the hand-rolled `dec` module — never f64) is ACCEPTED on a declared/spec-derived non-negative field while the `0` baseline behaves. GET ⇒ Tentative; POST + observe-readback persistence ⇒ Degraded |
| `enum-role` | `enum-or-role-violation` | CWE-20 | (enum) an out-of-enum value ACCEPTED while the in-enum baseline behaves; (role-gated) a field gated to roles accepted when set by an UNAUTHORIZED identity (the v5 identity differential — single-identity ⇒ Degraded). Tentative |
| `cross-field` | `cross-field-violation` | CWE-20 | a declared inter-field relation (`quantity * unitPrice == totalPrice`, `endDate >= startDate`) VIOLATED — a request body with the output field set to an invalid value ACCEPTED while the valid baseline behaves (solver-free declaration-driven typed-AST eval, i128-exact). Tentative |

`--scan` narrows the set (e.g. `--scan numeric-bounds,non-negative`); with no `--scan`, compiling
`bizlogic` runs all four alongside XSS/IDOR (and any inject/oast/authvuln families built in). Every
finding rides the same JSON/NDJSON/SARIF output — the SARIF rule is auto-derived from `kind` + CWE
(CWE-20/1284/681 — **never CWE-840**, which is mapping-prohibited for black-box). Each family always
appears in the per-family `family_coverage` table with an honest status (`unavailable` /
`degraded` / `policy_blocked` / `not_observed` / `supported` / `unassessed` / `discovery_only`),
never omitted, never "clean".

**Sourcing honesty (Declared | SpecDerived ONLY).** Probe targets come exclusively from
user-declared invariants (`--invariants <path>`, a JSON file keyed by endpoint) or spec-derived
constraints (OpenAPI `minimum`/`maximum`/`exclusiveMinimum`/`exclusiveMaximum`/`enum`, with `multipleOf` used
together with a bound; SOAP/WSDL XSD `xs:restriction` facets via the XXE-safe `quick-xml` reader).
**Trace-inferred / Daikon-style invariants are an explicit anti-feature** — a type-level guard makes
them non-constructible as probe targets (a black-box crawler cannot gather normal-behavior traces
without an unacceptably large FP rate). When neither a declaration nor a recoverable spec exists, the
family reports honest `unavailable`, never a false clean.

**Acceptance-only witness ladder.** No Firm finding without a witness: the sentinel-asymmetry guard
(two distinct breach values echoing identically ⇒ coerced, suppress) + the 4-way acceptance matrix
(accepted-both/rejected-both/error-both ⇒ silence) kill the classic business-logic FPs. The v11
default ships **acceptance-only** (Tentative / Degraded); Firm findings need the destructive-gated
persistence readback (`--allow-destructive`), deferred to v11.x.

**Money-moving endpoints stay `policy_blocked`.** A POST/PUT/PATCH to
`/checkout`/`/payment`/`/transfer`/`/refund` is not probed for a `SpecDerived` invariant unless the user
**declares** the invariant (declaration = opt-in consent). `mass-assignment` follows the same rule.
No detector of this kind sends DELETE; a rule on a DELETE operation is skipped and named.
Blocked classes appear in the coverage rows (never silently omitted).

**Determinism + value hygiene.** Numeric-bounds and cross-field probes use fixed values.
Non-negative and enum/role probes also use a random value chosen once per scan, so data that an earlier
scan stored is not taken for this one. Probe values are never captured secrets/PII.
No captured token/secret/PII value leaks into findings/logs (SEC-02). The per-family budget lives in
a separate `bizlogic::FamilyBudgets` (the v7/v9 budget lists are untouched); witness readbacks are
rate-limited through a reserved per-family partition.

> **Scope / consent / Rules of Engagement.** The typed-invariant probes send boundary values
> (out-of-bounds integers, negative money, out-of-enum strings, relation-violating bodies) against
> the target through the one gated send chokepoint (extended, never bypassed). GET query-param probes
> are read-safe; POST/PUT body probes are destructive-gated (`policy_blocked` without
> `--allow-destructive`). Money-moving endpoints are blocked unless you declare the invariant
> (declaration-as-consent). Only scan systems you are explicitly authorized to test; a defined RoE
> is mandatory.

## Multi-step business-logic families (v12, `multistep`)

The **v12 multi-step suite** adds two **state-aware** business-logic families behind ONE
off-by-default cargo feature, `multistep = ["bizlogic","authvuln"]` (feature-composition only,
**zero new dep declarations** — the resolved graph is the union of the already-shipped `bizlogic` +
`authvuln` graphs; the default single-static-musl binary stays byte-unchanged). They run over the
same frozen HTTP + v6/v10/v11 protocol surface through the same one gated `Harness` (scope → method →
destructive → budget → rate), reuse the v2 detect engine + the v5 `ControlState` model + the v8
`MintedToken`/`PendingRegistry` correlation discipline, and add **no new crate, no new `Locus`, no
new send-class door** — probes are value substitutions through the existing `inject`/`inject_json`/
`inject_proto` doors, and witness readbacks ride the existing `Harness::observe`. `Harness::replay_flow`
is a NEW ORCHESTRATOR METHOD (auth-transition-only) that routes two existing-door calls through the
inherited gate chain; it is NOT a widening of `inject_json_read`. Build with `--features multistep`.

| `--scan` name | Finding `kind` | CWE | Oracle (what confirms it) |
|---|---|---|---|
| `workflow-bypass` | `workflow-step-skip` | CWE-841 | A privileged step is accepted WITHOUT its declared prerequisite being completed, AND the effect witness readback confirms the side-effect (e.g., marker surfaces in `/orders`). Firm on effect; Tentative/Degraded on acceptance-only. |
| `workflow-bypass` | `workflow-step-replay` | CWE-837 | A completed step is re-submitted and accepted AGAIN (Single Unique Action violated). Firm on effect witness; Tentative/Degraded otherwise. |
| `workflow-bypass` | `workflow-step-reorder` | CWE-841 | Steps are accepted out-of-declared-order. Firm on effect witness; Tentative/Degraded otherwise. |
| `chain-sqli` | `chain-sqli` | CWE-89 | A stored input from a source endpoint reaches a SQL sink and elicits a DBMS error. Reflection-only ⇒ Degraded. |
| `chain-cmdi` | `chain-cmdi` | CWE-78 | A stored input reaches a command-execution sink and a seeded arithmetic canary executes. Reflection-only ⇒ Degraded. |
| `chain-ssrf` | `chain-ssrf` | CWE-918 | A stored input reaches an SSRF sink and an HTTP callback records the marker. Reflection-only ⇒ Degraded. |
| `chain-redirect` | `chain-redirect` | CWE-601 | A stored input reaches an open-redirect sink and an off-origin `Location` header surfaces. Reflection-only ⇒ Degraded. |
| `chain-authz` | `chain-authz` | CWE-639 | A stored input crosses a privilege boundary (IDOR) and surfaces in a privileged context. Reflection-only ⇒ Degraded. |

`--scan` narrows the set (e.g. `--scan workflow-bypass,chain-sqli`); with no `--scan`, compiling
`multistep` runs all six families alongside the `bizlogic`/`authvuln`/XSS/IDOR/inject/oast families
built in. Every finding rides the same JSON/NDJSON/SARIF output — the SARIF rule is auto-derived from
`kind` + CWE (CWE-841/837/89/78/918/601/639 — **never CWE-840**, which is MITRE-mapping-prohibited for
black-box). `chain-xss` is **not** a finding kind — the v2 stored-XSS detector already owns
plant→observe XSS (CWE-79); the chain registry's XSS-class correlation is an internal delegation.

Workflows are declared with `--flows <path>` (a JSON file of ordered steps with `prerequisites`,
`privileged`, and `witness` fields). Chain topologies are declared the same way, with
`witness.sinkClass` set to one of `sqli`/`cmdi`/`ssrf`/`redirect`/`authz`.

**Sourcing honesty (Declared | SpecDerived ONLY).** Flows and chain topologies come exclusively from
user declarations (`--flows`) or spec-derived structure (deferred to v12.x). **Trace-inferred /
Daikon-style state machines are an explicit anti-feature** — a type-level guard makes them
non-constructible as probe targets (a black-box crawler cannot gather normal-behavior traces without
an unacceptably large FP rate). When neither a declaration nor a recoverable spec exists, the family
reports honest `unavailable`, never a false clean.

**Effect-witness / sink-execution witness ladder.** No Firm workflow finding without a confirmed side-
effect readback; no Firm chain finding without a per-sink-class execution witness. The default v12
posture ships **acceptance-only / reflection-only** findings as Tentative/Degraded; Firm findings need
a destructive-gated witness (`--allow-destructive` for mutating sources), honestly deferred when not
available.

**State-changing / mutating-source probes stay `policy_blocked`.** Login-replay, privileged-step
confirmation, and chain plant at a mutating source (POST/PUT/PATCH/DELETE) are method-gated and stay
`policy_blocked` without `--allow-destructive` (blocked classes appear in the coverage rows, never
silently omitted). GET/read-only chain sources fire regardless. When only some steps were refused, the
family is `degraded` and the note counts what was not tested; a chain whose sink could not be read or
whose plant request failed is `unassessed`.

**State-pollution + credential hygiene.** Chain sentinels and workflow probe markers carry a
random value chosen once per scan plus a counter. Chain sentinels come from
`TaintGen::next_marker(family)`; workflow markers start with `evo`. The `TaintChainRegistry` records a pending probe and
`take()`s it on correlation, so a stale prior-run marker never matches and no marker is double-counted.
One-baseline-account discipline; idempotent self-identifying probes. No captured token/secret/PII value
leaks into findings/logs (SEC-02). The per-family budget lives in a separate `multistep::FamilyBudgets`
(the v7/v9/v11 budget lists are untouched); witness readbacks are rate-limited through a reserved
per-family `witness_budget` partition.

> **Scope / consent / Rules of Engagement.** The multi-step probes deliberately plant state-bearing
> values into the target (workflow markers, chain sentinels) and observe them later. Mutating probes
> are destructive-gated (`policy_blocked` without `--allow-destructive`). Only scan systems you are
> explicitly authorized to test; declare flows only for workflows you have consent to disrupt; and
> define a clear rollback / cleanup plan if you enable `--allow-destructive`. A defined RoE is
> mandatory.

## Evolutionary API/schema operation discovery (v13, `discover`)

The **v13 discovery loop** closes the feedback loop between the evolutionary search module (the v3
GA) and the v6 protocol-recovery adapters (OpenAPI/REST, GraphQL, WebSocket): the crawler
**discovers new operations and their parameter schemas by evolving against the recovered protocol
surface, and feeds those discoveries back into the frontier** — a GA ↔ recovery loop (for what a crawl
runs today, see [the discovery loop](#the-discovery-loop)). It ships
behind ONE off-by-default cargo feature. In v13 `discover = ["proto-openapi","proto-graphql","proto-ws"]`
was composition-only (zero new crate in ANY graph); **v15 extends it to all six families** (see the v15
section below) — it activates already-shipped `proto-*` features +
the evo graph). The whole discovery surface — the `Action::Invoke` submit-class gene, the
`SequenceOutcome` discovery fields, the op-level reveal machinery, the adapter
`normalize`/`correlate`/`discover` implementations, and the `w_discover` fitness dimension — is
`#[cfg(feature="discover")]`-gated, so the default single-static-musl binary stays byte-unchanged
(nm cfg-coverage gate + `cargo tree` before==after). Build with `--features discover`.

### What `crawl --evo` learns about an API

In a `discover` build, `crawl --evo` records the API operations that the website's own pages name. It
sends no extra request for this, and it does not need `--evo-submit-forms`.

| Source | What is recorded |
|---|---|
| Scripts | method, path, query names, and the names and types of the request body |
| HTML forms (GET and POST) | the action, and the names of the controls with a type taken from the control kind |
| JSON answers to the crawl's own reads | the names and types of the answer's fields, from 2xx answers of at most 1 MiB with a JSON content type (`application/json` or `application/*+json`) |

Only operations inside the crawl's scope are kept.

**Which script shapes are read:**

- `fetch(address, {method, body})`.
- `x.get`, `x.post`, `x.put`, `x.patch`, `x.delete` and `x.head` on any object, when the first argument
  is an address (axios and its instances, Angular's `HttpClient`, jQuery).
- A request object: `axios({…})`, `x.request({…})`, `$.ajax({…})`, or any function that is given an
  object with `url` and `method`, `type` or `data`.
- `XMLHttpRequest`: `open` and `send` on the same variable in the same function.
- Addresses built from literals, templates, `+` and `concat`, from names, class fields and constant
  object members that get one value, and from `x.create({baseURL})` or `axios.defaults.baseURL`. An
  unknown part right after a `/` becomes `{id}`. An unknown host before a path is taken as the page's own
  origin when the script shows no text for it: a member of a name from another file or bundled module
  (`env.apiUrl`, `import.meta.env.X`), a function parameter, or a field that nothing or only an injection
  (`inject(Config)`) fills. Such an operation is marked `host_assumed`. The result of any other call is not
  accepted as a host.
- Bodies written as object literals, also inside `JSON.stringify` or `new URLSearchParams`. When a
  method sends its parameter, the object literals that callers in the same script pass to it name the
  fields. `FormData` gives the encoding and no names.

A call is left out when its host is only partly known, when the script chooses between hosts
(`prod ? "https://a…" : "https://b…"`), or when nothing but unknown parts, ids and words such
as `api`, `rest` or `v1` is left of its path (`/api/7`). An unknown part directly after a path
is dropped when its name says that it is a query (`'/orders' + query`) and no written `?` follows; any
other (`'/orders' + t`) leaves the call out. Values that come through other functions are not followed.
A name that gets a value twice is not resolved. A script that does not parse gives no operations.
`body_unread` marks a body of which some part could not be read. `host_assumed` marks an operation whose
host no script names and that no form or answer showed; in `rest_operations` it is the tag `host-assumed`,
and a `mass-assignment` finding says so. Bundled applications often read their host from another file, so
this mark is common. It changes no request.

An address that only writing calls use is not read as a page, unless EvoCrawl cannot rule out that the
script also reads it. An address that the script also reads, or
that other code of the same script can read, stays in the crawl queue.

**Where it is saved:**

- `evo.api` in the surface report: every learned operation. An NDJSON report holds one
  `kind:"api_operation"` record for each.
- `rest_operations`: the operations that a script names or a JSON answer showed, where the detectors
  read them. Only a JSON body of a POST, PUT or PATCH is listed here; form bodies stay in `evo.api`, and
  an operation that only a form names is not listed (its form is tested as a form). No field is marked
  required. `reachable` is true when a GET of that operation gave a JSON answer that was learned.

Example of one record (names invented):

```json
{"kind":"api_operation","origin":"https://app.example.com","path":"/api/projects/{id}","method":"PATCH",
 "sources":["js-callsite"],"calls":1,"answers":0,"status":"Unconfirmed",
 "body":{"media":"json","shape":{"types":["object"],"seen":1,"fields":{
   "title":{"types":["unknown"],"seen":1},"archived":{"types":["boolean"],"seen":1}}}}}
```

`status` is `Inferred` for an operation with a learned answer and `Unconfirmed` for one without.

#### What `scan` does with it

`scan` reads `rest_operations` with the detectors that the build has:

- **`mass-assignment`** (build with `discover,authvuln`; needs `--allow-destructive`): each learned JSON
  write (POST, PUT, PATCH) whose path has no `{id}` first gets one baseline write with a complete body
  of EvoCrawl's own values, then one write for each of 8 protected field names with that body plus the
  field, and a readback where an address is known. A baseline that the server refuses means the
  operation is reported as not tested, and no field is sent. A finding needs the readback to show the
  sent value where the baseline did not. Money-moving addresses and blocked words are refused as for
  any other operation, and DELETE is never sent.
- **A server-validated privileged field, under `--allow-destructive`.** When the probe of a
  privileged field (`role`, `isAdmin`, …) is refused with a value-validation error (the server
  allows only a fixed set), the safe marker cannot witness the flaw. Only under `--allow-destructive`,
  EvoCrawl then tries one real allowed value (the schema's `enum` if it has one, else a short
  built-in list such as `role` → `admin`). If the read-back shows that value where the baseline did
  not, it reports a Firm finding and names the exact value and resource it set (e.g. `role=admin` on
  `…/api/Users/55`), because setting it is a real change the operator must revert. Without
  `--allow-destructive` no real value is ever sent, and the field is reported unconfirmed.
- **`--invariants`** rules send the same kind of complete body, with the rule's own field set.
- **What the complete body leaves out.** It is built from the learned or described fields, with text
  values unique to each write and email addresses on `evo.invalid`, a domain that cannot receive mail.
  So that a test cannot take over or break the scan's own account or reach another user's data, it
  leaves out every field that the schema does not require and whose name points to a password, key,
  token, email, login, second factor, account state (`active`, `verified`, `status`, …), role or
  permission, or a reference to another record (`userId`, `owner`, `createdBy`, …), and it never
  guesses an id. A PUT or PATCH that requires a credential or email field, and any write to an address
  about passwords, resets or second factors, gets only the probed field. On a call that *creates* a
  new resource (a POST that is not an account or password address), EvoCrawl instead fills credential
  and email fields with its own throwaway values (a unique `evo.invalid` email and a generated
  password) so the create succeeds and fields such as `role` can be probed; this never uses or
  changes the scan's own account. An operation that requires a
  role number or a reference without a described value is skipped. The coverage notes name what was
  left out or skipped. A server that needs a left-out field refuses the baseline, and the operation is
  reported as not tested.
- **`--invariants`** (build with `discover,bizlogic`): a rule matches a learned operation by its method
  and exact path, so no OpenAPI file is needed. A path with `{id}` is reported as not sent.
- **`--openapi-spec`**: learned GETs that answered are also tested as pages. A described body wins over
  a learned one, and fields that only the scripts show are added to it.

**`--allow-destructive` writes to addresses that only the website's scripts name.** No page or form has
to show them, and no request was sent to them before. Check `evo.api` in the surface report before you
allow it.

The other detectors (`xss`, `idor` and the injection oracles) do not use the learned body fields yet;
this is planned.

#### Limits of the learned model

- **Names and types only, never values.** Numeric, UUID, long token-like and unfilled path segments are
  stored as `{id}`. A shorter id made of letters can stay in a path as it is.
- **A key that looks like a name is kept even if it is data.** In `{"alice": 1}`, `alice` is recorded as a
  field. An object is treated as data, and gives no names, when one of its keys is not a usable name,
  when its members are all objects with the same keys, or when a key looks generated. A name is at most
  64 characters.
- **Counts instead of "required".** `seen` says in how many observations a field was present, to compare
  with `calls` for a body and `answers` for an answer. EvoCrawl cannot know that a field is required, or
  every value that it takes. `types` lists every type that was seen.
- At most 1,000 operations that read and 1,000 that write are kept; scripts, pages and forms have limits
  of the same kind. When something was left out, the crawl warns, the NDJSON `meta` record holds
  `api_truncated` and `scan` adds a note.
- An answer is read to 4 levels and the first 20 elements of an array, and one with more than 128 names is
  not learned; answers that together have more keep only 128 names, without their nested fields. The work
  to resolve the calls of one script is bounded too.
- A host that reaches a call in a way that EvoCrawl does not follow, for example as a function parameter
  set in another script, is not seen. The call is then recorded for the scanned website although it goes
  elsewhere. Requests for it stay inside the scope; the other host gets none.
- A resumed crawl (`--resume`) lists only what its own run learned.

### The discovery loop

The loop runs entirely through the shipped seams — no new send-class, no new Harness door.

**What runs today.** A crawl registers the OpenAPI/REST and GraphQL adapters, and it gives the search
operation genes only for guesses, with [`--undoc-discovery`](#ga-driven-undocumented-operation-discovery-v19-discover----undoc-discovery).
Without that flag the search does not evolve against learned operations. The schema inference, links and
confirmation below exist in the library and its tests, but `crawl` and `scan` do not apply them to
ordinary REST APIs: `discovered_operations` stays empty, and only gRPC-Web services with server reflection
(feature `proto-grpcweb-reflect`) fill `discovery_links` in a scan. Applying them to the
learned operations (confirmation by comparison with addresses that do not exist, links between calls such
as `POST /users` → `GET /users/{id}`, a search that steers on these results, and use in more detectors)
is planned.

- **`normalize` (DISCOVER-01)** — infers `RecoveredOperation`s + parameter schemas from observed
  responses via diff/merge (common keys = required; rare = optional, RETAINED not dropped) and
  hand-rolled type detection (uuid/email/ipv4/int/string — **no grammar crate**). On a per-field
  type conflict the STRICTER inference wins (uuid > email > ipv4 > int > string) and the field is
  marked `conflicted: true`.
- **`correlate` (DISCOVER-02)** — infers producer-consumer `EffectLink`s (`POST /users` → `GET
  /users/{id}`) from a batch of observations, RESTler-style, using **run-scoped unguessable
  sentinels** so a stale marker cannot manufacture a false edge.
- **`discover` active-probe (DISCOVER-03)** — confirms reachability with **K=3** controlled
  discriminator probes and a **≥2-of-3 identical unguessable-token echo** decision rule (ghost-op
  prevention). A single observation NEVER confirms; the reserved discovery `enum_budget` never
  draws from the shared detect budget.
- **op-level loop closure (DISCOVER-05)** — a confirmed `EffectLink` becomes an identifier-scoped
  reveal edge, and the dependency-ordered pass emits consumer `Invoke` genes whose bindings flow
  from the producer's response; the discovery-aware `w_discover` fitness (FIT-01) rewards
  sequences that surface new operations.

**Two honesty axes, rendered separately (OUT-16).** Every discovered operation carries SOURCING
(`Declared`/`SpecDerived`/`Observed`/`Inferred`/`Probed`) AND EVIDENCE-STATUS
(`Confirmed`/`Probed`/`Inferred`/`Unconfirmed`/`PolicyBlocked`/`Unavailable`) as **orthogonal**
fields — never conflated. Discovered operations, inferred schemas, and correlated `EffectLink`s
render in the attack-surface inventory across JSON, NDJSON (`kind:"discovered_operation"` /
`"discovery_link"` / `"discovery_coverage"`), and SARIF
(`runs[0].properties["evocrawl/discovered_operations"]` etc.). A per-family discovery-coverage
table renders every §9.3 status. Discovery recovers *surface*, not vulnerabilities — it emits **no
finding kinds/CWEs**. The operations that `crawl --evo` learns are saved in `evo.api` and
`rest_operations` instead (see [above](#what-crawl---evo-learns-about-an-api)).

> **Scope / consent / Rules of Engagement.** Discovery is **black-box + read-safe by default**.
> - **Ghost-op prevention:** the discovery loop confirms an operation only after the ≥2-of-3
>   discriminator-probe witness (in `rest_operations` of a learned operation, `reachable` means only that
>   a GET gave a JSON answer); unconfirmed/ghost ops are **retained as `Unconfirmed`**, never a
>   false `Confirmed` and never silently dropped (§9.3 absence-is-a-status).
> - **Destructive-gate + idempotency-FP (DISCOVER-07):** confirmation probes against non-idempotent
>   ops (POST/PUT/PATCH/DELETE, mutations, WS sends) are `PolicyBlocked` unless
>   `crawl --evo-submit-forms`; only read-only idempotent ops (GET/HEAD/OPTIONS) use the K=3
>   discriminator safely — so repeated trials never manufacture a false `Confirmed`/`EffectLink`.
> - **Session:** discovery requests share the crawl's session and cookie jar, so one sequence can affect
>   the next; schema-diff sentinels are run-scoped unguessable tokens.
> - **Anti-inference (hard rule):** operation/schema/dependency inference is allowed (it is the
>   point); learning a state machine and probing it is NOT — a closed `DiscoveryProvenance` type
>   with no `TraceInferred` variant makes a trace-inferred probe target non-constructible.
> - No captured token/secret/PII value reaches findings/logs (the discriminator token is transient
>   — minted, sent, checked, discarded). Only scan systems you are explicitly authorized to test; a
>   defined RoE is mandatory before enabling `--evo-submit-forms`.

## Race / TOCTOU business-logic detection (v14, `race`)

The **v14 race suite** adds the last-remaining business-logic oracle — concurrent-request
**race / TOCTOU** detection — behind ONE off-by-default cargo feature, `race = ["inject"]`
(feature-composition only, **zero new crates** — `futures::future::join_all` for the concurrent
burst is already a direct+default dep). It runs over the same frozen HTTP + v6/v10 protocol surface
through the same one gated `Harness` (scope → method → destructive → budget → rate):
`Harness::race_burst` drives **K concurrent** borrows of `&self` through the EXISTING private
`inject_as_gated` 7-gate chain via `join_all` — **no new egress door, no new send-class** (the
concurrent sibling of v12's `replay_flow`) — metered by a **reserved `RaceBudgets`** partition that
never draws from the shared detect budget. Each family may send 256 requests, or more when there are
more addresses, but never more than `--injection-budget` (`0` = no limit); an address whose requests no
longer fit is not started. The default single-static-musl binary stays byte-unchanged
(nm cfg-coverage gate; the default package set is pinned by hash in `tests/*_cfg_coverage.rs`). Build with `--features race`.

| `--scan` name | Finding `kind` | CWE | Oracle (what confirms it) |
|---|---|---|---|
| `race-limit-overrun` | `race-limit-overrun` | CWE-367 | coupon/voucher/gift-card **reuse**, redeem-once-twice, double-spend, rate-limit bypass: a spaced baseline establishes the enforced limit; a concurrent burst that reproducibly over-redeems past it (≥2-of-N rounds) ⇒ Firm |
| `race-duplicate-resource` | `race-duplicate-resource` | CWE-362 | a "create-unique" endpoint where a concurrent burst yields **duplicate resource ids** reproducibly (uniqueness violation, directly observable) ⇒ Firm; a Declared balance over-draw ⇒ Tentative (below) |

`--scan` narrows the set; with no `--scan`, compiling `race` runs both families alongside the
families built in. Every finding rides the same JSON/NDJSON/SARIF output — the SARIF rule is
auto-derived from `kind` + CWE (**CWE-362/367 only — never CWE-840**, mapping-prohibited for
black-box; and never CWE-841, since multi-endpoint/sub-state races are OUT). Each family always
appears in the per-family `family_coverage` table with an honest status (`supported` / `degraded` /
`policy_blocked` / `unavailable` / `not_observed` / `unassessed`; `discovery_only` is N/A for race),
never omitted, never "clean".

**Structural scope ceiling (HTTP/1.1-only).** For the **race family** the HTTP/2 single-packet
attack remains **off the table by construction**: the `race` feature graph **bans `h2`** (the
race-ceiling banned-dep gate), and even last-byte synchronization is rejected (it would need a
raw-socket second egress bypassing the one gated chokepoint). *(v16's opt-in `h2probe` adds HTTP/2
transport + a distinct, **safe h2 detection** family — never a race single-packet primitive; see
below.)* v14 ships a
**naive concurrent burst** over HTTP/1.1 — reqwest opens K distinct HTTP/1.1 connections natively —
reliable only for **coarse (multi-ms) single-endpoint** limit-overrun / TOCTOU races. Tight/sub-ms,
multi-endpoint (CWE-841), and deferred/background races are **honestly Degraded/Unavailable**, never
a false clean. The actual distinct-connection count is **non-observable** (reqwest exposes no
connection-reuse introspection), so `degraded` is reported for what can be observed — `< K`
supplied identities (a shared-identity burst risks a per-session-serialization false-negative) and/or
a `--rate` limit spacing the burst, or only part of the addresses could be tested. A failed send or a
408, 429 or 5xx answer counts as no answer, not as a rejection.

**Operator knobs (RACE-06).** `--race-k <n>` (burst width; default 8, hard cap 30), `--race-rounds
<n>` (default 3, floor 2 — a single anomalous batch is never Firm), `--race-margin <n>` (over-limit
margin; default 1). The burst distributes round-robin over the v5 relational identities you supply
(`--idor-*` / `--idor-userc-*`) so each concurrent branch can carry a distinct session; fewer than K
identities ⇒ a shared-identity burst ⇒ `degraded`.

**Balance-TOCTOU is Declared-only (never inferred).** A concurrent over-draw past an expected balance
ceiling emits a **Tentative** `race-duplicate-resource` finding ONLY when you declare the balance
semantics via `--invariants` (reusing the v11 carrier — start value + per-op delta). Without a
Declared source the balance leg is **not emitted** (an expected balance is not black-box observable;
inferring it would brush the v11/v12 anti-inference guard). This leg is `proto`-gated (the
`--invariants` carrier is), so its full behavior runs under `--features race,proto`; under bare
`race` it is dormant and the anti-inference guarantee holds trivially.

> **Scope / consent / Rules of Engagement.** Race probing is **inherently destructive** — the
> concurrent state-changing send IS the experiment. The burst is method-gated: **without
> `--allow-destructive` NO burst leaves and the family reports `policy_blocked`** (never a false
> clean). K is bounded (`--race-k` cap 30) and rate-limited through the one gated chokepoint
> (extended, never bypassed). **Operators own destructive residue** — v14 does NOT clean up or
> reverse the state a firing race leaves behind (duplicate resources, over-redeemed coupons); define
> a clear rollback / cleanup plan before enabling `--allow-destructive`. No captured token/secret/PII
> value reaches findings/logs (before/after evidence diffs are redacted). Only scan systems you are
> explicitly authorized to test; a defined RoE is mandatory.

## Discovery-loop closure & new-protocol-family parity (v15, `discover` extended)

v13 *shipped* the discovery loop (above) but its production realize path was **dormant** —
`calibrated_ops` was structurally 0 for the production adapters. **v15 makes the realize path work** and
brings the three v10 protocol families (SOAP / gRPC-Web / AsyncAPI) to their honest discovery
ceilings on it, then re-asserts every safety/determinism/byte-unchanged gate over the full
composition.

- **Runtime loop closure.** The production `DefaultExecutor` now realizes an `Action::Invoke` gene
  through the **real gated door** (`replay_as_metered` / the two new metered doors below) →
  `adapter.synthesize` → `execute_for_discovery`, and an end-to-end **trio witness** (net-free,
  loopback fixture) shows the production `OpenApiAdapter` reaching `Confirmed` reachability via an
  actually-executed ≥2-of-3 discriminator probe with `calibrated_ops > 0`; a paired non-reflecting
  endpoint stays `Unconfirmed`. In the discovery loop, reachability is populated **only** by an executed
  probe — never surface-inferred. A crawl today makes no such gene without `--undoc-discovery` (see
  [the discovery loop](#the-discovery-loop)).
- **Family parity + honest ceilings.** `discover` now composes all six families
  (`discover = ["proto-openapi","proto-graphql","proto-ws","proto-soap","proto-asyncapi","proto-grpcweb"]`):
  - **SOAP** — TRAIT `normalize`/`correlate` from observed envelopes; the active leg is a
    destructive POST ⇒ `policy_blocked` without `--allow-destructive`.
  - **AsyncAPI** — parity **split by leg**: the http/https channel leg is echo-observable but
    destructive-gated (`policy_blocked`); the **ws:// publish leg is fire-and-forget with no
    same-socket echo ⇒ ≥2-of-3 reachability is structurally unconfirmable ⇒ NEVER
    `Confirmed`/`Supported`**; broker channels (kafka/mqtt/amqp/nats) have no transport in a
    black-box HTTP/WS crawler ⇒ first-class `unavailable` (present, never omitted).
  - **gRPC-Web** — **observe-only `degraded`**: no message descriptor + the protobuf crate class is
    banned ⇒ no valid body is synthesizable ⇒ NO `synthesize` override ⇒ the op-loop builds/sends
    nothing; `normalize` folds an incidentally-observed `grpc-status:0` frame into an `Observed` op,
    `correlate` is honestly empty (opaque bodies).
- **Honest serialization (OUT-18).** The full six-family two-axis coverage table + the discovered-op
  surface (`RecoveredOperation` + `EffectLink`, both honesty axes rendered separately) **round-trip**
  across JSON / NDJSON / SARIF 2.1.0. Run-level reachability (per-op) is kept **separate** from the
  static build-capability table; a probe-free op stays `Unconfirmed`; the surface is absent
  (`Unavailable`) when `discover` is not compiled.
- **Send-monopoly + hygiene (SEC-17).** Both new metered doors — `Harness::inject_proto_metered`
  (SOAP) and `Harness::ws_send_metered` (AsyncAPI ws-publish) — route the reserved
  `DiscoveryBudget` partition through the SAME gated chain / SAME client as every other send: **no
  new egress, no new send-class, no new door** (body-scoped no-new-egress assertions guard each). No
  captured secret/cookie/token reaches any discovered-op output or `EffectLink`; every discovery
  probe passes the per-request gate (an out-of-scope / destructive-blocklisted URL is fully denied,
  origin-scoped).
- **Discover-graph dep note (BUILD-29 — the honest distinction).** Extending `discover` to the v10
  families means its resolved feature graph now pulls **`quick-xml`** (SOAP), **`serde_norway`**
  (AsyncAPI YAML — never `serde_yaml`/`serde_yml`), and **`base64`** (gRPC-Web frames; already in the
  default graph) — all three already shipped + banned-dep-class-clean + musl-clean since v10. So
  v13's "zero new crate in **any** graph" no longer holds; what DOES hold is **zero new crate
  DECLARATION**, a **byte-unchanged default binary** (the default package set is pinned by hash in `tests/*_cfg_coverage.rs`), an
  extended-`discover`-graph that is banned-dep-class-clean (incl. NO protobuf class), and a
  **positive discover-graph membership gate** pinning the extension to exactly those vetted crates
  (a silent 4th crate fails the gate).

## GA-driven undocumented-operation discovery (v19, `discover` + `--undoc-discovery`)

v13/v15 evolve the GA against the **recovered** (spec/introspection) surface. **v19 makes the shipped
GA actively SEARCH for surface that is NOT in the spec** — undocumented REST operations, hidden
parameters, widened HTTP methods, and undocumented GraphQL query fields/arguments — on the recovered
**OpenAPI/REST + GraphQL** planes. It REUSES the shipped evolutionary engine (a new
quarantined candidate/gene-source + a `w_novel_ops` fitness dimension + a false-positive-guarded
oracle steering the EXISTING populations); it is **not** a second search engine. Everything is
`#[cfg(feature="discover")]`-gated and adds **zero new `[dependencies]`** (the default package set is pinned by hash in `tests/*_cfg_coverage.rs`; nm cfg-coverage proves no discover-only symbol leaks into the
default rlib).

**Opt-in, off by default (consent / rules-of-engagement).** Undocumented guessing is aggressive by
nature, so it never fires implicitly: it activates ONLY behind the runtime flag **`--undoc-discovery`**
(OFF even within a `discover` build — a `discover` crawl without the flag guesses nothing). **`--undoc-probe-budget`** sets the candidate cap `C` for each page with a form (default 64);
GraphQL field candidates have the same cap on their own. The reserved discovery budget
(`--evo-max-requests`), shared by all pages, bounds the total; with the default `0` there is no limit. All
probing is **black-box &
read-safe** (GET / read-classified GraphQL query POST only); a discovered **mutating** op stays
`PolicyBlocked` without `crawl --evo-submit-forms`, and GraphQL **mutation/subscription** discovery is
`PolicyBlocked` **by construction**. Every probe rides the **reserved scan-scoped `DiscoveryBudget`**
through the ONE existing gated send chokepoint (scope→method→destructive→budget→rate; scope/SSRF
dual-checked at the door and the frontier) — no new egress, no new send-class, no new door — so the
shared detect budget is never touched. Use only against targets you are authorized to test.

**What `crawl` sends for GraphQL.** The candidate addresses of a page with a form are the page itself and
the addresses its scripts name that are inside the scope, hold no blocked word, and were not seen only with
`PUT`, `PATCH` or `DELETE`. Without `--evo-submit-forms` the path must contain `graphql`; with it, `/query`
is enough. Up to 3 of them are asked `query { __typename }` in order, and fields are guessed at the first
that answers as GraphQL. These `POST` requests are sent without `--evo-submit-forms`: each holds a query and
no mutation. An answer counts only when it is a JSON object with `data` or a non-empty `errors` list and its
status is not 401, 403, 408, 429 or 5xx. A field is confirmed when 2 of at most 3 guesses are accepted while
an unknown control field is refused; `operation_reachable` is true only when such a guess ran without an
error. The argument `filter` is confirmed in the same way: 2 guesses return its value inside `data` while the
same value under an unknown argument name is refused as unknown. An argument that only an error text shows is
not listed. Each address and field is probed once per crawl, for at most 1,000 addresses. A name check that
gets no answer, 408, 429 or 5xx decides nothing and another page may repeat it, 3 times in all. A confirmed
field is listed by name under `graphql_operations`.

**Honest-only labels — a discovered op is a GUESS until a differential witness confirms it.** A guessed
candidate is minted **quarantined**: it earns zero reward, credits no coverage, and never becomes
surface or a finding until a calibrated oracle confirms it. A confirmed op folds back tagged
`DiscoveryProvenance::Guessed` (a provenance VALUE — **zero new lattice variant**) + the reserved
`guessed` evidence-string, deduped so a guessed op never collides with a spec op under the
dedup by method and full address. An unconfirmed candidate is retained honestly `Unconfirmed` → `NotObserved`
(**never** `NotPresent`, never a false clean).

**Explicit per-family ceiling (OUT-21) — rendered in `evocrawl/discovery_coverage` across JSON /
NDJSON / SARIF 2.1.0:**

| Family | Ceiling | Witness / honest caveat |
|---|---|---|
| REST operation | `Confirmed` | NEW runtime **calibrated status/body-shape differential** (fingerprint K≥3 known-absent controls; candidate must exceed the miss-set variance, stable across K=3). `status!=404` alone is NEVER a witness. **Calibration-GUARDED, NOT FP-immune:** an adversarial *selectively-reflecting WAF* can force a low-probability false `Confirmed` — inherent to any black-box oracle. |
| REST parameter | `Confirmed` | ≥2-of-3 full-token reflection PAIRED with a non-param control that must NOT reflect (a blanket-echo target ⇒ both reflect ⇒ not a param). Calibration-guarded, not FP-immune. |
| REST method-widening | `Confirmed` | a **405-vs-404 STATUS differential** (the path exists but rejects GET ⇒ an undocumented non-GET method). This is the **STATUS-differential ceiling, NOT an `Allow`-header enumeration** — the shipped observation retains no headers (`retain_headers` excludes `Allow`), so the Allow-header alternative is honestly deferred. |
| GraphQL query field | `Confirmed` | the **04a suggestion-INDEPENDENT type-error differential** (guessed field yields NO `Cannot query field`-class error while a bogus control field DOES); `parse_field_suggestions` is a candidate-SOURCE only, never the confirmer. An engine masking BOTH suggestions AND the error stays honestly `Degraded`. |
| GraphQL argument | `Confirmed` / `Degraded` | the **04b arg-reflection** witness (a discriminator embedded as an argument VALUE) — Confirmed on ≥2-of-3 reflection, honestly `Degraded` when argument discovery is thin. A DISTINCT capability from field-existence, never conflated. |
| GraphQL mutation / subscription | `PolicyBlocked` | mutating ⇒ blocked by construction (the oracle declines any non-query op-id). |

**Cooperative steering (UNDOC-02/05).** A `#[cfg(discover)] w_novel_ops` fitness dimension rewards the
FP-guarded confirmed-undocumented subset (only confirmed discoveries steer; a guessed-but-unconfirmed
probe earns zero reward), and confirmed undocumented ops/fields fold back into the crawl frontier + the
v2 detect-engine surface — so the shipped XSS/IDOR/authz detectors then exercise surface no spec/crawl
reached. Discovered undocumented surface is **SURFACE fact, never a SARIF result**. Build with
`--features discover`, then run `crawl --evo --undoc-discovery` — the GA-driven guessing runs during the
crawl's evolutionary pass (**not** the static-surface `scan`); the confirmed surface + the
`evocrawl/discovery_coverage` table then flow through a subsequent `scan`.

## HTTP/2 transport enablement & honest h2 detection (v16, `h2probe`)

The **v16 h2 suite** adds real HTTP/2 transport and a **safe, read-only h2 detection family**
(`h2desync`) behind ONE off-by-default cargo feature, `h2probe = ["inject","reqwest/http2"]`. It is
the first milestone to add a new crate — **`h2`** — but ONLY in the `h2probe` graph; the default
dependency package set is unchanged (pinned by hash in `tests/*_cfg_coverage.rs`), proven by the `nm`
cfg-coverage gate (2/2) + the no-always-compiled-source-diff guard. `h2` enters via reqwest's
pure-Rust `http2` passthrough; the ring TLS provider is kept and **no `aws-lc`** is pulled (a
dedicated h2probe banned-dep clause permits `h2` but bans `aws-lc*`/`native-tls`/OpenSSL/`*-sys`/
gRPC(tonic/prost/protoc)/libxml/serde_yaml, with a firing control + a positive membership gate
pinning the graph delta to exactly `{fnv, h2, tokio-util}`).

- **Transport (H2-01/H2-02).** ALPN is advertised (`h2`, `http/1.1`) only under `h2probe` in the
  shared `rustls_config()`; the DEFAULT ClientHello is byte-identical (no ALPN extension). A
  version-pinned client PAIR (h2 prior-knowledge + a separate `http1_only` client) routes through
  the SAME one gated door — an extension, never a second egress — and `HarnessResult.version` reads
  back the **honestly-negotiated** protocol, never the requested one.
- **Honest h2 detection ceilings (`h2desync`, safe by construction).** Every family is
  `--scan`-selectable and renders in the §9.3 coverage table from day one:
  - **hidden-h2** (H2-03) — a benign prior-knowledge h2 GET surfaces an origin speaking h2 without
    advertising it ⇒ `discovery_only` (identified, not exercised).
  - **downgrade** (H2DESYNC-01, CWE-444) — a well-formed h2-vs-h1 differential fingerprint ⇒
    `discovery_only` (clean divergence) / `degraded` (inconclusive or a leg unobtained); **never**
    "smuggleable".
  - **tunnelling** (H2DESYNC-02, CWE-444) — honest **`unavailable`** (Branch B): the P91 feasibility
    spike proved the transmit side is **walled** (h2 rejects the connection-specific
    `transfer-encoding` header on send, the `http` crate rejects CRLF, pseudo-headers/content-length
    are derived from the Request, and a self-canary is observable only as inert h2 DATA-frame body
    bytes) — so **no oracle code path is built** and no smuggling prefix can reach a third party.
  - **rapid-reset** (H2DESYNC-03, CWE-400) — a bounded, destructive-gated resilience OBSERVATION
    (open+immediate-cancel storm via future-drop `RST_STREAM`, single connection, hard cap k≤10; no
    raw codec, no flood) ⇒ `degraded` (the ceiling — never a vuln confirmation) / `policy_blocked`
    without `--allow-destructive` / `not_observed`. Keyed only on observable proxies (connection
    error-rate / latency climb vs an identical completed-burst control) — never on GOAWAY.
  - **malformed suite** (H2DESYNC-04: h2.CL / h2.TE / header- & pseudo-injection / CONTINUATION-flood
    / rapid-reset-vuln-confirm) — honest **`unavailable`** with source-cited raw-frame-control notes:
    emitting them would require a raw `h2` codec (a banned second egress). The passive
    version-fingerprint ceiling for the DoS families is `not_observed` — **never an active flood**.
    CWE-444 (smuggling) / CWE-400 (DoS) / CWE-113 (CRLF), **never CWE-840**.
- **Honest serialization (OUT-19).** The four h2 finding classes + the now-complete per-family
  `h2desync` coverage table **round-trip** across JSON / NDJSON / SARIF 2.1.0. Run-level findings
  (populated ONLY by an executed probe) are kept **separate** from the static build-capability table;
  `Supported` is unreachable (the h2 ceiling tops out at `discovery_only`/`degraded`), and the whole
  surface is absent when `h2probe` is not compiled (default output byte-identical).
- **Safety (SEC-18).** The whole `src/detect/h2desync/**` tree lives inside the `detect::`
  send-monopoly scope: the recursive `sec_regression.rs` scan covers it path-aware, and the
  `_h2desync_bypass_direct_send` / burst-body controls FIRE under
  `--features h2probe,test-bypass`. Rapid-reset is hard `--allow-destructive` gated
  (`policy_blocked` otherwise), and with `--rate` set it sends nothing and is `unassessed`; tunnelling is
  never sent (`unavailable`); no captured secret/cookie/token reaches any h2 finding; every probe
  passes the per-request gate (an out-of-scope / blocklisted URL is fully denied, origin-scoped).

## Exposed credential scan (v21, `secretscan`)

The opt-in `secretscan` feature looks for exposed credentials in the response bodies that the crawl reads.
It is not in the default build, adds no crate and sends no requests of its own. Build with
`--features secretscan`; there is no extra flag.

- **What is read.** HTML, JavaScript, JSON and config text, and every final answer that is not 2xx, up to
  10 MiB each. A body is scanned during the crawl and then dropped; it is not stored.
- **What is reported.** 15 provider classes, credentials in script string literals, and an entropy rule for
  values assigned to a credential-like name. A provider finding is Firm only when the provider's own format
  check passes. An entropy finding is always Tentative, never Firm. Whether a credential still works is never tested.
- **Output.** The surface report carries `secret_findings` (NDJSON `kind:"secret_finding"`), one record per
  credential with every place that served it. `scan` turns them into `secret: exposed` findings (CWE-798)
  in all three formats and adds an 18-row coverage table (JSON `secret_coverage_table`, NDJSON
  `kind:"secret_coverage"`, SARIF `runs[0].properties["evocrawl/secret_coverage_table"]`).

> **The reports hold the credential values in full**, so that you can revoke them. Store and share the
> surface report and the scan report as sensitive files. The values are not written to the log. A
> `--persist` checkpoint can hold a credential that is part of a page address; treat it the same way.

See [`src/secretscan/README.md`](src/secretscan/README.md) for the exact rules and limits.

## The analysis ladder


Every fetched response flows through an ordered set of analysis **tiers**, cheapest first. A higher
tier runs **only when the accumulated signals justify it** (scripts present, SPA markers, unresolved
client routes) — a plain HTML page never pays for JS parsing. Each tier is individually toggleable.

| Tier | What it does | Cost gate | Build |
|---|---|---|---|
| **1 — HTML** | Native link + form extraction; harvests inline `<script>` + `<script src>` | always | always |
| **2 — Static JS** | Parses inline + bundled JS **without executing** (oxc), extracts `fetch`/XHR/axios URLs, route tables, request templates; with `--evo` in a `discover` build also [methods and body field names and types](#what-crawl---evo-learns-about-an-api) | scripts / SPA markers / unresolved routes | `jstier2` (default) |
| **3 — Handlers** | Deterministic recognizers for known client-side patterns (JSON route manifests, `data-endpoint` attrs) synthesize endpoints | route manifest / data-attrs | always |
| **4 — Bounded QuickJS** | Instrumented JS **logic** engine (not a browser): runs request-construction / routing / handlers under **enforced memory + stack + wall-clock limits**, capturing the requests the logic would make | executable JS present | `jstier4_qjs` (opt-in) |

Tier 4 is a *logic sandbox*, not a renderer: network/navigation calls are instrumented to **record**
(not perform) requests, which then flow through the crawler's normal scope/robots/rate/dedup path.

The analysis of a page is bounded. Tier 2 parses a script above 4,000 tokens in a child process of the
same binary (at most 4 at once, 30 s and 1 GiB each); when that fails, a regex sweep reads the script.
The HTML parses of one page share 30 s of CPU time, and one page may add at most 128 MiB of addresses;
a warning gives the number of entries left out.

Tier 5 (full render + taint) is intentionally deferred to v2 — it would break the single-binary build.

## Evolutionary crawling (`--evo`)

`crawl --evo` turns on the **evolutionary search module (ESM)**: a seeded genetic search over
`fill → submit → reveal` interaction sequences that reaches server-side state a breadth-first crawl
never does (a form whose deep links appear only after it is filled and submitted). ESM-discovered
URLs feed back into the same frontier, so the frozen attack surface `crawl` emits (and `scan`
consumes unchanged) carries that deeper surface — the shipped XSS/IDOR detectors then find bugs on
form/endpoint surface only reachable via an evolved sequence, with **no detector changes**. A `discover`
build also [learns API operations](#what-crawl---evo-learns-about-an-api), which some detectors read.

```sh
# Evolve fill→submit→reveal (form submission is default-deny — opt in explicitly), then scan.
"$EVOCRAWL" crawl https://app.example.com/ --evo --evo-submit-forms --evo-seed 42 -o surface.json
"$EVOCRAWL" scan surface.json --scan xss,idor --idor-auth-bearer "$OTHER_TOKEN"
```

| Flag | Meaning |
|---|---|
| `--evo` | Enable the ESM during the crawl (off ⇒ byte-identical to a plain crawl). In a `discover` build it also [learns API operations](#what-crawl---evo-learns-about-an-api), and does not read an address that only writing calls use. |
| `--evo-seed <n>` | RNG seed — the sole source of stochastic reproducibility (a fixed seed + fixed target ⇒ a replayable decision log; live runs are replayable-via-seed, not bit-reproducible). |
| `--evo-generations <n>` | Generations to evolve per page. |
| `--evo-seq-len <n>` | Maximum interaction-sequence length. |
| `--evo-submit-forms` | Permit evo form submission (POST/form-fill). **Default-deny.** |
| `--evo-max-requests <n>` | Evo egress sub-ceiling, distinct from the crawl page budget so evo cannot starve the crawl/scan (0 = unlimited). |

Evo egress inherits the crawl's authenticated session (its cookie jar + `Auth` + headers, all
origin-scoped), so it submits forms **behind a login**; every evo request still flows through the
same `scope → method → destructive → budget → rate` gate chain as the rest of the tool (a
gate-denied submit is neutral — never sent, never rewarded).

**Multipart file uploads (v4).** When a discovered form carries a file input (`enctype:
multipart/form-data`), the ESM's `fill → submit` genes synthesize **pure-Rust multipart uploads** —
small, benign generated file parts with filename-derived MIME types — as a distinct attack action.
Uploads are part of form submission, so they fire **only behind `--evo-submit-forms`** (default-deny),
count as a client-side action through the same gate chain, and add **no** browser or C dependency
(reqwest's `multipart` feature pulls only the allowlisted pure-Rust `mime`/`mime_guess`/`base64`).

### Honest fidelity (self-labelled)

EvoCrawl is a **black-box** scanner: it never reads the target's database or code coverage. So every
evo run and evo-derived finding **self-labels its fidelity** in both the JSON report and the human
summary, and the labels never overstate what was proven:

- **`submission: inferred`** — the form-submission signal is a black-box proxy (status / redirect /
  canary-echo), never a DB-confirmed write.
- **`state: observed`, `surface: observed`** — reached state and discovered surface are directly
  observed in the HTTP exchange.
- **`xss: structural`** — on the **default** no-browser path, reflected XSS is confirmed by
  structural re-parse (the injected element materializes as a live DOM node) — injectability,
  **not** execution. When you run the opt-in Tier-5 sidecar (below) and a real Chrome actually
  executes the payload, the run + finding are promoted to **`xss: execution`** (the report layer
  surfaces the sidecar's execution confirmation; the detectors are untouched).
- **`xss: taint`** — a **distinct** tier from `xss: structural`/`xss: execution`: the Tier-5 sidecar
  observed a core-minted marker flow from a client-side **source** (`location`/`referrer`/…) to a
  hooked **sink** (`innerHTML`/`eval`/…) *inside our own browser* (never the target's). It is
  **Firm** only when real JS execution was ALSO confirmed on the same run (flow+execution);
  a flow alone is **Tentative**. **Fidelity ceiling (documented):** this is **marker/substring**
  taint, **not** byte-precise engine taint — a flow that base64/hash/split-rejoins the marker is
  missed. It surfaces in JSON/NDJSON (`kind: "xss: taint"`) and SARIF (the `xss: taint` rule, CWE-79)
  as a black-box signal, **never** presented as server-truth execution.

This is deliberate: the EvoCrawl paper's headline coverage / form-submission figures were measured
**grey-box** (server-side coverage instrumentation + a DB binlog on instrumented targets). v3 does
not have those signals and does **not** restate those figures as its own — a docs guard test keeps
this prose honest.

## Tier-5 browser sidecar (`--sidecar`)

`crawl --evo --sidecar` drives the evolved genes through an **opt-in, out-of-process** browser
worker (`evocrawl-sidecar`) that runs a **real Chrome** over CDP. It adds three things the default
no-browser path cannot reach: faithful DOM-interaction genes, real `MutationObserver` dependency
tracking, and **execution-confirmed XSS** (`xss: execution`, above). The sidecar is a **separate
binary** — the default `evocrawl` musl binary never links a browser; it only spawns the sidecar and
exchanges JSON over its stdio, so every egress request still crosses the sidecar's own
scope/rate/destructive policy (mirrored over the wire from the crawl scope). Client-side
instrumentation is ours; the target is never instrumented (still black-box).

```sh
cargo build -p evocrawl-sidecar --release      # build the separate browser artifact (gnu)
"$EVOCRAWL" crawl https://app.example.com/ --evo --evo-submit-forms --sidecar \
    --sidecar-bin target/release/evocrawl-sidecar -o surface.json
```

| Flag | Effect |
|---|---|
| `--sidecar` | Route evo genes through the Tier-5 browser sidecar (requires `--evo`). Falls back to the default no-browser executor if the sidecar cannot be spawned. |
| `--sidecar-bin <path>` | Path to the `evocrawl-sidecar` binary (else `EVOCRAWL_SIDECAR_BIN`, else `evocrawl-sidecar` on `PATH`). |

**Isolation invariant (banned dependency CLASSES).** The two binaries are a physically-disjoint
dependency graph. The default `evocrawl` graph (`cargo tree -p evocrawl -e no-dev`) carries **no
banned dependency class** — **redb**, browser engines/drivers, OpenSSL/native-tls, or any `*-sys`
C-FFI crate — and `ldd`-checks as `not a dynamic executable`; the browser lives only in
`evocrawl-sidecar` and redb only behind the off-by-default `persist` feature. The only pure-Rust
default additions v4 permits are the reqwest-multipart crates `mime`/`mime_guess`/`base64` (an
explicit allowlist, never a raw crate-count diff). Two CI gates enforce this and are each proven
fireable by a negative control: `scripts/isolation-gate.sh` (browser) and
`scripts/banned-dep-gate.sh` (the banned-dep-**class** gate — its `--negative-control` proves the
gate FIRES when redb is grafted onto the default graph via `--features persist`). The
**musl static-link + `ldd`** leg runs in **CI** (where the x86_64-linux-musl
toolchain is present); `cargo test` exercises the class gate + its negative control on any host.

### Deep DOM-XSS (v20, `--features dom-xss` / `--sidecar`)

v20 deepens the Tier-5 sidecar into a first-class **deep client-side DOM-XSS** capability across four
axes (no engine swap — still chromiumoxide, still black-box, still one gated egress). All client-side
depth is **opt-in** behind the off-by-default `dom-xss` (core carriers) + `sidecar` (real-Chrome
worker) features; the default single-static-musl binary + its dependency graph are **byte-unchanged**
(dep-graph sha unchanged, `nm` cfg-coverage, zero new crate — the same gates the sidecar has always
carried). The `w_dom` real-Chrome demo needs `--features dom-xss,sidecar`.

- **Fitness loop (`w_dom`).** A `dom-xss`-gated GA fitness term rewards evolved sequences that reveal
  DOM-XSS taint, closing the detection↔fitness loop. It counts only **Firm** signals: a per-run
  marker-flow delta PLUS a **per-candidate** gadget-execution delta (a gadget's `Firm` is established
  by its OWN oracle probe, never the coarse per-run stamp).
- **SPA / shadow reach.** Client routing (hash/history/pushState) surfaces new frontier URLs
  (in-page navigation, never a guessed `page.goto`); **open** shadow-DOM / web-component subtrees are
  hooked; **closed** roots are honestly `NotObserved` (never tree-walked). Event-driven bounded
  settle replaces fixed sleeps; each sequence runs in a **fresh incognito browser context**.
- **Gadget families (real oracle + firing negative control each).** Trusted-Types-aware honest
  downgrade, **DOM clobbering**, and **prototype pollution** (a distinct
  `dom: prototype-pollution-source` finding kind + a gadget-chain kind). Reachability ≠
  exploitability: a clobberable name / pollutable prop is a surface fact (`NotObserved`), never a
  `Firm` finding without a per-candidate executing oracle.
- **Higher-fidelity taint.** Char/substring (partial) provenance ⇒ `WireTaintFlow.partial`
  (always **Tentative**, below-threshold ⇒ `NotObserved`); sanitizer-bypass witnesses reach **Firm**
  ONLY when the bypass payload actually executes (a correct HTML-encode stays Tentative). Evidence
  carries a **non-leaking anchor** (matched-span offset+length + a one-way digest token — **never**
  the high-entropy marker bytes; a redaction test proves it).
- **Two-axis §9.3 output (OUT-22).** JSON / NDJSON / SARIF 2.1.0 render two honest axes: the
  **capability** axis (per-family status + reason, from the sidecar capability channel — e.g.
  `shadow-dom: NotObserved`, `settle: Degraded`, `trusted-types: NotObserved`) and the **fidelity**
  axis (per-observation `xss: taint` Firm/Tentative). These DOM `§9.3` rows are **feature-gated
  skip-if-empty carriers** — present only when the sidecar observed them, so **default output stays
  byte-identical** (a documented divergence from the always-present detect-family coverage roster).
  `NotObserved` is a first-class status **rendered with a reason**, never conflated with a (nonexistent)
  `NotPresent`.

## Feature flags

```
default      = ["jstier2"]   # Tier-1 HTML + Tier-2 static JS (oxc) — pure-Rust static binary
jstier2      = …             # Tier-2 static JS analysis (oxc; pure Rust)
jstier2_ts   = …             # + error-tolerant tree-sitter CST fallback for broken/minified bundles
jstier4_qjs  = …             # Tier-4 bounded QuickJS (rquickjs; static C via cc — still one binary)
perf-alloc   = …             # mimalloc throughput allocator (static C via cc)
persist      = ["dep:redb"]  # v4 resumable frontier (redb) — OFF by default; pulls ONLY redb
inject       = []            # v7 injection oracle suite (7 in-band oracles) — OFF by default; ZERO new crates
oast         = ["inject"]    # v8 OAST suite (blind time + OOB SQLi/cmdi/SSRF/XXE/RFI) — OFF; dep-free umbrella
oast-interactsh = […]        # + external interactsh/Burp collaborator client (rsa/aes/ctr — gated OFF the default graph)
oast-listener   = []         # + self-hosted capture-only DNS/HTTP listener — OFF; ZERO new default-graph crate
authvuln     = ["inject","proto","dep:base64","dep:cookie","dep:sha2","dep:ring"]  # v9 auth/session families — OFF; ZERO new crate in any graph
proto-graphql  = ["proto"]                       # v6 GraphQL adapter — OFF; ZERO new crate
proto-openapi  = ["proto","dep:oas3","dep:yaml_serde"]  # v6 OpenAPI adapter — OFF; adds oas3 (yaml_serde is already in its graph)
proto-ws       = ["proto","dep:reqwest-websocket"]  # v6 WebSocket adapter — OFF; adds reqwest-websocket
proto-soap     = ["proto","dep:quick-xml"]       # v10 SOAP/WSDL adapter — OFF; adds quick-xml (pure Rust, XXE-safe)
proto-grpcweb  = ["proto","dep:base64"]          # v10 gRPC-Web adapter — OFF; ZERO new crate (hand-rolled codec)
proto-asyncapi = ["proto","proto-ws","dep:serde_norway"]  # v10 AsyncAPI adapter — OFF; adds serde_norway (never serde_yaml)
bizlogic     = ["inject","proto","proto-openapi","proto-soap"]  # v11 typed-invariant bizlogic families — OFF; feature-composition only, ZERO new crate
multistep    = ["bizlogic","authvuln"]  # v12 multi-step business-logic families — OFF; feature-composition only, ZERO new dep
discover     = ["proto-openapi","proto-graphql","proto-ws","proto-soap","proto-asyncapi","proto-grpcweb"]  # v13/v15 evolutionary API/schema operation discovery — OFF; feature-composition only, no new crate declaration
race         = ["inject"]  # v14 race / TOCTOU business-logic detection — OFF; feature-composition only, ZERO new crate
h2probe      = ["inject","reqwest/http2"]  # v16 HTTP/2 transport + safe h2 detection (h2desync) — OFF; adds `h2` in the h2probe graph ONLY, default byte-unchanged
proto-grpcweb-reflect = ["proto-grpcweb","dep:prost","dep:prost-reflect"]  # v17 read-safe gRPC-Web server-reflection schema recovery — OFF; prost/prost-reflect enter ONLY this graph
proto-grpcweb-import  = ["proto-grpcweb-reflect","discover"]  # v18 Leg 2 local FDS/.pb descriptor import (--grpc-descriptor) — OFF; ZERO new crate over reflect+discover
proto-grpcweb-mutate  = ["proto-grpcweb-reflect","discover"]  # v18 Leg 3 destructive-gated protobuf-body mutation family — OFF; ZERO new crate over reflect+discover
proto-h2-reflect      = ["proto-grpcweb-reflect","dep:h2","dep:bytes","dep:tokio-rustls"]  # v18 Leg 1 native-HTTP/2 reflection (second physical egress, gated door) — OFF; bytes/tokio-rustls already resolve in the default graph, so the disclosed delta is 9 crates {either,fnv,h2,itertools,prost,prost-derive,prost-reflect,prost-types,tokio-util}, default byte-unchanged
dom-xss      = []  # v20 deep client-side DOM-XSS carriers (w_dom fitness, broadened sinks/sources, gadget families, higher-fidelity taint, two-axis §9.3) — OFF; dep-free, ZERO new crate, default byte-unchanged
secretscan   = []  # v21 passive exposed credential scan of crawled bodies — OFF; ZERO new crate; the report holds the credential values
sidecar      = []  # opt-in real-Chrome test partition (real-Chrome E2Es are #[cfg(feature="sidecar")]+#[ignore]) — OFF; adds NO dependency (the SidecarExecutor always compiles)
```

`jstier4_qjs` and `perf-alloc` and `jstier2_ts` all keep the binary fully static (their C deps link
statically via cc; no runtime `.so`). `persist` (on-disk resumable frontier / redb) is **off by
default** so the shipped static-musl graph gains **no** new dependency class; build it explicitly with
`--features persist` when you need `--persist`/`--resume`. Full-render Tier 5 lives in the separate
`evocrawl-sidecar` artifact, never as a core feature flag.

`inject` (the v7 injection oracle suite) is likewise **off by default** and **dep-free** — it reuses
the in-tree `regex`/`serde_json`/`url`/`scraper`/`reqwest`-via-`Harness` stack, so `--features inject`
adds **zero crates** and the default musl binary stays byte-unchanged. Build it explicitly with
`--features inject` (optionally `--features inject,proto` to also reach the v6-recovered
JSON-body/REST/GraphQL/WS planes) to run the seven injection oracles. See
[Injection oracles](#injection-oracles-v7-inject).

`oast` (the v8 OAST & blind/out-of-band suite) is also **off by default** and a **dep-free** umbrella
(= `inject`): `--features oast` runs the two collaborator-free time-based families and adds **zero
crates**, so the default musl binary stays byte-unchanged. The interactsh collaborator's crypto
(`rsa`/`aes`/`ctr`) enters ONLY under `--features oast-interactsh` and never touches the default
dependency graph; `oast-listener` adds no new crate. See
[OAST & blind/out-of-band injection](#oast--blindout-of-band-injection-v8-oast).

`authvuln` (the v9 auth/session families) is also **off by default** and adds **zero new crate in any
graph** — it activates already-resolved optional crates (`base64`/`cookie`/`sha2`/`ring`, all pulled by
the shipped deps) plus the `inject`+`proto` substrate, so `--features authvuln` leaves the default musl
binary byte-unchanged. It hosts the six auth/session oracles under `src/detect/authvuln/`, inside the
existing `detect::` send-monopoly scope. The JWT weak-secret / alg-confusion path uses `ring::hmac` (the
resolved design-fork default — `ring` is already in the graph via rustls, so no RustCrypto crate is
added). See [Auth & session-integrity families](#auth--session-integrity-families-v9-authvuln).

The **v10 protocol families** (`proto-soap` / `proto-grpcweb` / `proto-asyncapi`) are likewise **off by
default** over the internal `proto` umbrella: `proto-soap` adds `quick-xml` (pure Rust, XXE-safe),
`proto-grpcweb` adds **zero** crates (hand-rolled frame codec; `base64` already resolved), and
`proto-asyncapi` adds `serde_norway` (YAML — never `serde_yaml`/`serde_yml`) and reuses the shipped WS
door (`proto-ws`). The whole milestone adds exactly two crates to the workspace; the default musl binary
stays byte-unchanged (nm cfg-coverage gate). See
[New protocol families](#new-protocol-families-v10-proto-soap--proto-grpcweb--proto-asyncapi).

`bizlogic` (the v11 typed-invariant business-logic families) is also **off by default** and is
**feature-composition only** — `bizlogic = ["inject","proto","proto-openapi","proto-soap"]` pulls
already-optional crates (`oas3`/`quick-xml` via proto-openapi/proto-soap) plus the `inject`+`proto`
substrate, so `--features bizlogic` adds **zero new crates** and the default musl binary stays
byte-unchanged (nm cfg-coverage gate). It hosts the four typed-invariant oracles under
`src/detect/bizlogic/`, inside the existing `detect::` send-monopoly scope. See
[Typed-invariant business-logic families](#typed-invariant-business-logic-families-v11-bizlogic).

`h2probe` (the v16 HTTP/2 transport + safe h2-detection suite) is also **off by default**. Unlike the
composition-only features above it DOES add a crate — **`h2`** (via reqwest's pure-Rust `http2`
passthrough) — but ONLY in the `h2probe` graph; the default musl binary and its `-e no-dev` graph are
**byte-unchanged** (the default package set is pinned by hash in `tests/*_cfg_coverage.rs`, nm cfg-coverage 2/2), and **no `aws-lc`** is ever pulled. It
hosts the `h2desync` family under `src/detect/h2desync/`, inside the existing `detect::` send-monopoly
scope, with honest detection ceilings (hidden-h2 `discovery_only`, downgrade `discovery_only`/`degraded`,
tunnelling `unavailable`, rapid-reset `degraded`, malformed suite `unavailable`). See
[HTTP/2 transport enablement & honest h2 detection](#http2-transport-enablement--honest-h2-detection-v16-h2probe).

## Resumable crawls (`--persist` / `--resume`)

Long crawls can checkpoint their state — the frontier, the dedup sets, and the evo engine snapshot
(config / generation / population / ChaCha position) — to an on-disk **redb** file, so an
interrupted run resumes without re-fetching already-crawled surface (pages that were in flight when the
run stopped are requested again, at most twice). This is an **opt-in `persist`
build** (redb is off by default; the default binary neither links redb nor compiles the module):

```sh
cargo build -p evocrawl --release --features persist    # build with the redb frontier store

# Checkpoint as we go (fresh crawl, writing state to run.redb):
"$EVOCRAWL" crawl https://app.example.com/ --persist run.redb -o surface.json

# Resume from the last checkpoint (already-crawled surface is not re-fetched). Write to another file:
# the second report holds only the pages of the second run.
"$EVOCRAWL" crawl https://app.example.com/ --resume run.redb -o surface-2.json
```

| Flag | Meaning |
|---|---|
| `--persist <file>` | Checkpoint frontier + dedup + evo state to this redb file as the crawl proceeds. Starts a new checkpoint: an earlier one in the file is replaced, never resumed. |
| `--resume <file>` | Resume from the last checkpoint at this redb file. **Fails open** — a checkpoint that is damaged, in an old format or of another crawl (other seed, options or target revision) is not resumed: the crawl warns, starts fresh and replaces it. When the start page cannot be read, a checkpoint of the same crawl is resumed; one of another crawl is kept, and the crawl runs without storing. |

With both flags, a file that another run holds, that is not a redb database or that cannot be opened for
another reason is left as it is; the crawl warns and runs without storing.

**With `secretscan`:** credentials that an earlier run found are only in the report of that run. The
checkpoint stores no found credential, only that something was found. When an earlier run found a
credential, or its secret scan was partial or is not recorded, the resumed crawl warns, reports partial
secret coverage and withholds its page addresses and seed; a later `scan` of that report sends no request.
A page address can itself hold a credential, and the checkpoint stores addresses as they are, so store the
checkpoint file as a sensitive file too.

## Testing

The test suite is fully **deterministic and network-free** — integration tests stand up an
in-process HTTP fixture server (with XSS/IDOR vuln endpoints for the detectors); there are no
external calls. XSS/IDOR detection, the CLI identity wiring, and SARIF export are covered end to end.

```sh
cargo test                          # default feature set
cargo test --features jstier4_qjs   # + Tier-4 QuickJS bound tests
cargo test --features jstier2_ts    # + tree-sitter CST fallback test
cargo test --features secretscan    # + exposed credential scan tests
```

## Documentation

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — module map, the ladder & tiers, the auth
  subsystem, data flow, feature flags.
- [`docs/BUILD.md`](docs/BUILD.md) — toolchain, the reproducible static-musl build, the feature
  matrix, and how to run the tests.

## License

See repository metadata.
