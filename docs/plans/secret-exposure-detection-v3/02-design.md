# Secret exposure detection design

The approved crawl architecture and selected surface-local finding type are in [architecture](evidence/02-architecture.md) and [program design](evidence/03-program-design.md). Slice 1 was delivered in the predecessor. Its recorded tests are historical evidence. Current completion requires the corrected tracer and an independent security review. The [approved slice plan](evidence/04-slices.md) supplies legacy outcomes and review triggers.

## Feature contract

Only already-fetched content enters the feature-gated crawl worker. Release each body and parser state at worker return. Findings cross the surface boundary and a standalone scan renders retained findings without scanning the reloaded surface. A missing live-source precondition is Unavailable. If capture or report budgets prevent full examination, make that limitation explicit in coverage and preserve confirmed findings. Confidence reflects structural evidence. Shape-only matches, including the tracer, are Tentative. Provider structural validation may raise confidence to Firm. Prefix-only providers and entropy never reach Firm. The feature sends no requests.

### Report and redaction boundaries

The surface-local record owns the credential value, provider and typed locations. Crawl-surface JSON carries the value in `secret_findings[].value`, and surface NDJSON uses a `kind: "secret_finding"` record with `value`. Scan JSON carries `kind: "secret: exposed"` and the full credential in `evidence`. Scan NDJSON preserves `kind: "finding"` as its record discriminator and carries `finding_kind: "secret: exposed"` and the same evidence, only for secret rows. SARIF uses the same semantic label for `ruleId` and renders the credential in the matching result's `message.text` via the existing renderer. Retain read compatibility for existing surface JSON and the record discriminator for NDJSON consumers. Keep the feature-off source and serialized output invariant, with one amendment for form records (user decision 2026-12-22, finding code-review-c6-3): surface JSON and NDJSON write a page's address once per run of that page's forms. A form omits `url` when the previous form has the same page, and omits `action` when its action is its page address. A reader takes a missing `url` from the previous form (a first form without `url` is an error) and a missing `action` from the form's page; reports with `url` and `action` on every form still read.

Treat the discovered value and credential-bearing location metadata as sensitive. The report path alone can use exact locations. For an ordinary safe serving URL, retain it as the location; if URL metadata contains the discovered credential, expose the exact location only in the authorized finding record or evidence text. The scan request URL, command rendering, endpoint template, payload label, diagnostics, panic context and nested Debug must use a safe projection independent of that exact URL. For snapshots and diagnostic locators omit userinfo, path, query and fragment and use a parsed origin only if it excludes the discovered value. Fail closed to a fixed placeholder when the origin overlaps, parsing fails, or an encoding of the discovered value cannot be safely distinguished. Project outward metadata for the whole feature-enabled report, including ordinary fetched-page, form, inventory, seed and redirect URLs and their derived strings in crawl-surface JSON/NDJSON, the flattened scan surface, scan findings and SARIF locations. Apply the projection after collection when the report-wide matched values are known, before ordinary outward serialization. Use raw locations internally for fetch, redirect resolution, scope checks and identity; preserve safe outward locations and substitute a parseable redacted locator for unsafe ones without using it as an internal key or fetch target. Cover the outward copies produced from independently supplied seeds and redirect destinations as well as URLs taken from secret records. Logs and enclosing Debug can run before matching, so omit raw URLs, request strings and body/error details there on the feature-enabled path, including seed and redirect handling. Use a fixed diagnostic marker instead of relying on the URL being safe before a match exists. With the feature on, write log lines of EvoCrawl's own crates only, because a dependency can log target text. Debug protection applies to both the delivered legacy label and the final label during the transition; the surface record, shared finding, request and enclosing reports all observe the boundary. Never put raw values into logs, diagnostics or anything written out. In-memory duplicate lookups inside one body scan, one literal merge or one redaction pass may use the credential text as a key; the merge across URLs uses a keyed fingerprint. Serialize untrusted strings using ordinary encoders; do not interpolate them as shell fragments. Persist no response bodies. Keep credential-bearing outputs in operator-selected report destinations and treat them as sensitive artifacts. Fixtures and review evidence use synthetic values only. Exception: a `--persist` checkpoint stores queued addresses as they are, because a resume needs them, so it can hold a credential that is part of an address; its own secret state holds flags and authorities only. A resumed crawl whose earlier runs found a credential, were partial or recorded no state is partial, which withholds its addresses.

Carry one monotonic, feature-gated completeness flag from the worker to the final report. Set it if body, parser, candidate or finding limits prevent discovery or comparison in eligible content, or if worker/aggregate admission drops any match identity. Location or output limits also set it if they lose comparison evidence. When the flag is set, use fixed redaction for all ordinary location fields and their derived strings, including host/origin, request URL, command rendering, diagnostics and SARIF physical URI. A partial report cannot prove a substring or origin is safe. The projection needs no dropped values, secondary hash store or per-drop allocations. Keep full admitted values and admitted locations in their authorized finding fields, and carry an explicit partial-coverage marker.

Keep existing report envelopes and formats. Persist a feature-gated redaction marker with rendered metadata. Whenever the outward operational seed is withheld, store the exact non-URL string `[withheld]` in the surface seed field in every surface encoding and flattened scan copy. This rule covers both incomplete match identity and a complete match set with a known overlap in the seed. It takes precedence over the display-locator substitution rule for ordinary metadata. Never serialize a parseable placeholder or a shortened substitute as an operational seed. A marker-unaware reader reaches its existing `Url::parse` check, fails on the sentinel before scope or request setup, and requires no feature-off changes. A feature-aware reader branches on the sentinel before scope or request setup, uses the existing passive finding conversion and report writers, and reports live-body scanning Unavailable. It never uses a display-only locator or finding evidence to construct a request target. With a genuine valid seed, preserve the normal load path and retain destination-dependent work only for genuine operational inputs. Keep original seed and redirect identities available for navigation in the live crawl.

### Capture, location and retention bounds

Use the existing 10 MiB body ceiling. Treat advertised length as an early rejection hint. Enforce the same maximum on actual decoded bytes before appending each chunk to an owned body buffer, stop at overflow, discard the partial body and record incomplete source coverage. No overflow allocation proportional to the full response, including unknown-length responses. Use byte accounting for bytes retained or scanned and UTF-8 boundaries wherever converting a bounded range to text. Capture, decode and parse only inside the existing bounded worker path. Do not parse a partial document or infer support from a rejected body.

Merge findings at the surface/report collection boundary after workers return. Key them with a one-way credential fingerprint and verify equality on computed-key collisions. The surface-local record owns the sorted, unique typed serving locations and deterministic primary location. Decode legacy single-location records as one-element collections. Scan JSON/NDJSON provide the complete location set in evidence alongside the credential. SARIF retains the origin of the primary location in the existing physical location and includes the complete typed set in the same result's evidence-derived message. Encode each secondary location unambiguously with ordinary JSON string escaping. Reuse bounded parser/candidate results by content hash only within the crawl. Bind cached offsets and source context to each serving URL, preserve normal source ranking and merge locations even when content is reused. Never cache raw bodies or use a content hit to omit a distinct serving location.

Set limits using the existing crawl memory and concurrency limits. Bound tracer worker results and aggregate finding/report state in the tracer. Before widening, validate decoded-body and parser bounds and the finding/report budgets against the widened capture mix. When location merge introduces location, dedup and reuse state, bound and witness those collections in that phase. Each phase charges the full byte costs of its own retained values, locators, keys and collection overhead before retention and reserves output headroom. Enforce deterministic admission independent of completion timing and evict disposable reuse entries first if they share the finding budget (`ReuseCache` has its own cap, so it evicts nothing). When a finding or location cannot fit, preserve admitted full values and complete admitted records, signal partial coverage explicitly and never claim exhaustive examination. No future phase can silently weaken the approved full-value or location guarantees.

## Phase tracer: Tracer evidence reconciliation

Commitments: SECRET-01 SECRET-02 SECRET-03 OUT-23 SEC-22 BUILD-39
Dependencies: none

Legacy slice 1. Reconcile the delivered slice with credential confinement, Tentative confidence, the approved report label and the Security S2 gate.

## Phase providers: Provider classification

Commitments: SECRET-02 SECRET-03 SECRET-04 SEC-22
Dependencies: tracer

Legacy slice 2. Propagate validated confidence and severity through `src/detect/mod.rs::secret_finding_to_finding`; include that file in phase ownership alongside the provider, scanner and provider-test files. Exercise positive and negative structural validation, prefix-only Tentative behavior and lower severity for documented test/publishable cases in emitted reports.

## Phase body-coverage: Body capture and coverage

Commitments: SECRET-01 SECRET-07 OUT-23 SEC-22 BUILD-40
Dependencies: tracer

Legacy slices 3 and 4. Widen eligible content only behind the feature and use the bounded capture and retention contract; establish both unknown-length overflow and absence of false clean results on body-less surfaces.

## Phase location-entropy: Location, deduplication, entropy and release

Commitments: SECRET-05 SECRET-06 SECRET-08 OUT-23 SEC-22 BUILD-39 BUILD-40
Dependencies: providers body-coverage

Legacy slices 5, 6 and 7, merged into one phase by the user's fast-mode decision (2026-12-24, `_work/decisions.md`).
- Preserve source ranking and the complete location set across capture sources and equal-content URLs, while retaining one report finding per credential.
- Check tentative entropy findings, curated false positives, coverage honesty, feature isolation, deterministic output and release bounds.

## Detailed Implementation Plan

### Execution tracer

Reconcile the already delivered tracer in one writer task. Assign `src/main.rs` for the feature-gated startup diagnostic and redacted-report load boundary, `src/secretscan/mod.rs` for the safe surface record and shape-only result, `src/crawl.rs` for guarded capture/request diagnostics and enclosing crawl Debug, `src/report.rs` for the feature-gated outward surface projection and enclosing surface Debug, `src/detect/mod.rs` for the shared passive finding conversion, flattened metadata and NDJSON framing, `src/detect/findings.rs` for Debug confinement, and `tests/secretscan_tracer.rs` for firing controls. Read `Cargo.toml`, `src/lib.rs`, `src/detect/sarif.rs` and `tests/v18_cfg_coverage.rs` as integration anchors. Retain the existing feature flag, surface serde and SARIF rendering. Update feature opt-out recognition in `tests/v18_cfg_coverage.rs` only if the checked-in guard does not already recognize the actual gating used; include it in the same assigned task if needed. Scope local-only fixture servers to one writer/worktree with isolated output and no publication.

Change the converter and redaction together: the tracer shape match has Tentative confidence, scan JSON and SARIF use `secret: exposed`, and scan NDJSON adds the finding-kind field while retaining the finding envelope. Update old-label assertions and Debug guards with that change. Keep the fixture's synthetic match in the body. Exercise URL overlap through both a separately supplied seed and a redirect destination, with a safe URL control. Parse each complete output, identify the allowed fields on the matching record, and assert the value is absent everywhere else, including ordinary page, form, inventory and flattened scan metadata and SARIF locations. Assert exclusion from each serialized request field, nested and enclosing Debug, and captured logs for the same cases. Check that the seed and redirect still resolve internally and unaffected ordinary outward URLs keep their usable values. Exercise an unmatched fixture as a negative control and report failures without dumping credential-bearing output.

Run the feature-enabled CLI fixture through the seed path as well as the library fixture. The startup diagnostic must omit the supplied seed before crawl, and redirect diagnostics and returned errors must omit raw URLs and request strings in either entry path. Reuse the guard at the CLI log boundary; preserve default diagnostics.

Add a bounded-admission overlap case using a synthetic credential admitted before the cap and a distinct synthetic match whose identity is rejected, with the rejected value also present in ordinary location metadata. Force worker and aggregate rejection separately using small test limits on the existing admission paths. Verify partial coverage, fixed ordinary metadata, full admitted evidence and absence of the rejected value from the entire rendered output, Debug, snapshots and logs. Reload the partial report and verify that the output remains renderable, marks unavailable live scanning, and neither the withheld seed nor placeholders cause request activity. Assert fixture request counts and successful seed/redirect navigation in the original crawl. Check the serialized seed is exactly `[withheld]` in both the bounded-rejection fixture and the complete-match seed-overlap fixture. For both surfaces, run the feature-enabled CLI reload to verify admitted report rendering and Unavailable coverage, then run the existing feature-off CLI scan and verify nonzero exit at URL parsing before scope or request setup. In both reloads assert zero requests at the fixture listener after resetting its counter. Run the existing valid-seed path as a control.

Acceptance checks:
- SLICE-1: `cargo test -p evocrawl --features secretscan --test secretscan_tracer` exits zero. Same-record assertions cover surface JSON and NDJSON value, scan JSON and NDJSON evidence, and SARIF ruleId/message.text. Scan JSON and SARIF confidence show Tentative. Only the authorized fields carry the synthetic value, including seed and redirect overlap. Ordinary metadata, request snapshots, Debug and logs exclude it in both library and CLI paths. Bounded rejection checks partial coverage, full admitted records, absence of the dropped value and passive rendering after reload. The NDJSON envelope and semantic finding label both remain available.
- DEFAULT-ISOLATION: `cargo test -p evocrawl --test v18_cfg_coverage` exits zero. The frozen-source guard accepts only feature-inert changes.
- FEATURE-LINT: `cargo clippy --all-targets --features secretscan -- -D warnings -A clippy::manual_contains` exits zero with the approved slice lint exception.
- DEFAULT-SUITE: `cargo test -p evocrawl --no-fail-fast` exits zero without enabling secretscan.
- SECURITY-S2: Obtain an independent current-revision security review receipt for the capture-to-report boundary. Review the named safe projections, URL overlap, nested Debug, snapshots and logs/panics, feature-off behavior, no new egress, and synthetic output field witnesses before phase completion.

### Execution providers

Replace the single tracer pattern with a provider corpus in one writer task. Assign `src/secretscan/providers.rs` (new) for signatures and validators, `src/secretscan/mod.rs` for the finding fields, the scan entry points and partial-location markers, `src/detect/mod.rs` for `secret_finding_to_finding` and the order of converted findings, `src/report.rs` for `redact_secret_locations` only, `src/crawl.rs` only for the redaction calls in `Serialize for CrawlReport` and `summary`, and `tests/secretscan_providers.rs` and `tests/secretscan_header_memory.rs` (both new). Read the `scan_body_bounded` call in `src/crawl.rs`, `src/detect/findings.rs`, `src/detect/sarif.rs` and `tests/secretscan_tracer.rs` as integration anchors and leave them unchanged. Body eligibility, source kinds, the syntax walk, deduplication across bodies, the coverage table and entropy belong to later phases.

Shared contract. `SecretFinding` gains `confidence: Confidence` and `severity: Severity` from `src/detect/findings.rs`, both serialized. A surface saved by the tracer lacks them and must still load, as Tentative and High. `secret_finding_to_finding` copies both fields instead of using constants and keeps CWE-798. `scan_body` and `scan_body_bounded` keep their signatures, and the byte budget and partial flag keep their meaning: an admitted value is never shortened, and a match rejected by the budget sets the flag while the scan continues with the next candidate. Secret findings are converted in severity order, highest first, so the shared SARIF rule carries the highest severity.

One `regex::bytes::RegexSet` pass selects the candidate classes, held in a `static` inside the feature-gated module. Use only `regex`, `serde_json` and the standard library; `secretscan = []` keeps naming no dependency. CRC32, base62, base36, base32 and base64 decoding are hand-written.

| Provider label | Candidate | Firm only when | Severity |
|---|---|---|---|
| `github` | `ghp_`, `gho_`, `ghu_`, `ghs_` or `ghr_` + 36 base62 | the last 6 characters equal CRC32 (IEEE) of the 30 before them, without the prefix, in base62 `0-9A-Za-z`, zero-padded | High |
| `npm` | `npm_` + 36 base62 | the same rule as `github` | High |
| `gitlab` | `glpat-` + 20 or more of `[A-Za-z0-9_-]`, with an optional routable suffix | the token is `glpat-<payload>.<version>.<length><crc>` or the older `glpat-<payload>.<length><crc>`; `<payload>` is 27 to 300 characters, `<version>` is 2 base36 characters, `<length>` is the payload size in 2 base36 characters, and `<crc>` is CRC32 of everything before it, prefix included, in 7 base36 characters, lowercase and zero-padded | High |
| `aws` | `AKIA` or `ASIA` + 16 of `[A-Z2-7]` | the base32 body has its top bit set and the embedded account ID, `(first 48 bits & 0x7fffffffff80) >> 7`, is at most 999999999999 | High |
| `gcp` | a JSON object with `"type": "service_account"` and a non-empty `private_key` string | the object parses, `client_email` and `private_key_id` are non-empty strings, and the decoded `private_key` passes the `private-key` rule | High |
| `openai` | `sk-` token containing `T3BlbkFJ` | it is `sk-` + 20 alphanumerics + infix + 20 alphanumerics, or `sk-proj-`, `sk-svcacct-` or `sk-admin-` with 58 or 74 of `[A-Za-z0-9_-]` on each side of the infix | High |
| `private-key` | `-----BEGIN <label>PRIVATE KEY-----` to an `END` line, also when its line breaks are the escapes `\n` or `\r\n` inside a string literal, when the text between the lines is base64 or a 40-character base64 run starts within 256 bytes of the `BEGIN` line | both labels match and the body is base64 with exact padding that decodes to either one DER SEQUENCE that starts with an INTEGER or a SEQUENCE and whose length covers the decoded bytes exactly, or data starting with `openssh-key-v1\0` under the `OPENSSH` label | High |
| `jwt` | three base64url segments whose first begins `eyJ` | the first segment decodes to a JSON object with a non-empty string `alg` | Medium |
| `google` | `AIza` + 35 of `[A-Za-z0-9_-]` | never | High |
| `stripe` | `sk_`, `rk_` or `pk_` + `live_`, `test_` or `prod_` + 10 to 99 alphanumerics | never | Low for `_test_` or `pk_`, otherwise High |
| `slack` | `xoxa-`, `xoxb-`, `xoxp-`, `xoxr-` or `xoxs-` with at least two further hyphenated segments, or `xapp-<digit>-` with its three further segments | never | High |
| `twilio` | `SK` + 32 hexadecimal digits | never | High |
| `sendgrid` | `SG.` + two dot-separated segments, 66 characters in total after `SG.` | never | High |
| `azure` | 3 of `[A-Za-z0-9_~.]` + digit + `Q~` + 31 to 34 of `[A-Za-z0-9_~.-]` | never | High |
| `anthropic` | `sk-ant-` + `api` or `admin` + 2 digits + `-` + 80 or more of `[A-Za-z0-9_-]` | never | High |

A candidate that fails its Firm condition stays in the report as Tentative with the same severity. Three candidates are dropped: an AWS ID ending in `EXAMPLE`, the documented placeholder form; an AWS ID whose 16-character body is one repeated character; and a service-account object without a `private_key`. A service-account object that does not parse, or that encloses another, is Tentative. JWT is Medium because many served tokens are not secret; this and the AWS rules are autonomous choices within SECRET-03 and SEC-22. `npm` covers the npm-classic case in SECRET-04: a token without a valid checksum is Tentative.

Matching rules. A fixed-length candidate is rejected when another character of its own alphabet follows it. `AKIA`, `ASIA`, `SK`, `eyJ` and the Azure form also need a non-alphanumeric byte, the start of the body, or an escape such as `\n`, `\u0022`, `\x22` or `%22` that does not encode a letter or digit before them. Continue after a rejected candidate from just past its prefix so a later overlapping token is still found. Keep every Firm candidate, except the private key of a Firm service-account object. Drop a Tentative candidate that lies fully inside another token. A service-account object hides only its own private key, that is, the text of its `private_key` string up to and including the first `END` line, and a Tentative object does not hide a Firm key. An object is Firm only when its raw `private_key` string decodes to the key that the parser returns. Partly overlapping tokens are both reported. Report findings in body order. Bodies are hostile: total work stays proportional to body size, with no repeated rescan of one window for each candidate, no recursion controlled by the input beyond the parser limit in `serde_json`, and no panic on multibyte or truncated input. If a size or count cap stops a search, set the partial flag. This includes every object dropped at the nesting cap, and every PEM block over the size cap that would otherwise be reported.

Redaction carries over. The tracer's `finding_location_is_sensitive` (since replaced by `Secrets::location`) uses the tracer prefix to recognize a possible dropped match when the surface is partial; replace it with the literal markers of every class, including `T3BlbkFJ` and `Q~`. Over-redacting in that state is acceptable and missing a class is not. Build one matcher per redaction pass. Compare every location, raw and decoded, with every value, ignoring ASCII case. Keys change form inside URLs and attributes, so compare key text (a `private-key` value, or the `private_key` strings of a `gcp` value) without whitespace, `+`, backslashes and line-break escapes. When findings exist, withhold an ordinary location that contains `PRIVATE KEY` in that form, or 16 consecutive characters of a reported key. When coverage is partial, withhold every ordinary location. Shorter pieces, and reversed or re-encoded key text, are not recognized; this limit is stated at delivery. For a finding's own location, first remove its own key text, then apply the same rule to the rest, ignoring pieces that its own key also contains. A key that is also reported in another form does not withhold that location. On a partial surface, an upper-case class marker also counts in a host name without regard to case, when a host label has the full shape of the class. In input names, values and placeholders, and in the strings and names of recovered schemas and constraints, a malformed `%` is an ordinary character. Property names that are withheld stay distinct entries. Text fields of other detectors' findings, except `evidence`, follow their own rule, because injection payloads hold control characters and nested escapes: compare the raw text and up to four percent-decoding layers, each also without control characters, and withhold the field on a match or when escapes remain after the last layer. Redaction visits every string field that page or server content can fill. The time of one pass is proportional to the size of the locations plus the size of the retained values, not to their product. Checking the findings' own locations against each other is the exception, and the retention limit bounds it. Finding text states a structural result only and never says that a credential is valid, live or active.

Test rules. Build every token at run time from parts, so that no complete provider token is stored in the repository or trips push protection. Keep expected checksums independent of the implementation: use published vectors or constants computed outside Rust and recorded with their command. The GitHub blog example body `zQWBuTSOoRi4A9spHcVY5ncnsDkxkJ` has checksum `0mLq17`, and `ASIAQNZGKIQY56JQ7WML` embeds account 029608264753. Generate private-key fixtures as synthetic DER bytes, never a usable key.

Acceptance checks:
- SLICE-2: `cargo test -p evocrawl --features secretscan --test secretscan_providers --test secretscan_header_memory` exits zero. Each closing test in `_work/reviews/providers-phase/triage-1.md` to `triage-5.md` is present. Absence assertions also compare the JSON-escaped and Debug-escaped value. A table covers every label. Each row crawls a fixture and checks the value, confidence and severity in surface JSON and NDJSON, scan JSON and NDJSON, and SARIF, and the absence of the value from the request snapshot and Debug. Each Firm class has a one-character corruption that is reported Tentative, and no prefix-only class is ever Firm. Both GitLab suffix forms, lower severity for Stripe test and publishable keys, the dropped AWS placeholder, the escaped private key, overlap selection, a tracer-era surface without the new fields, partial redaction of a dropped match from a class other than `github`, and hostile input (many unterminated `BEGIN` lines, many `service_account` markers, multibyte boundaries) are covered.
- SLICE-1: the tracer command above still exits zero with `tests/secretscan_tracer.rs` unchanged.
- DEFAULT-ISOLATION: `cargo test -p evocrawl --test v18_cfg_coverage` exits zero, and `cargo tree -e no-dev` is identical with and without `--features secretscan`.
- FEATURE-LINT: `cargo clippy --all-targets --features secretscan -- -D warnings -A clippy::manual_contains` exits zero.
- DEFAULT-SUITE: `cargo test -p evocrawl --no-fail-fast` exits zero without enabling secretscan.

The phase review attacks the Firm claim: any input that reaches Firm without its own validator passing is a blocking defect.

### Execution body-coverage

Widen capture and add the coverage table in one writer task. The task owns these files:

- `src/crawl.rs`: the new capture branch in `fetch_one`, the per-body result in `WorkerOutput::Fetched`, the count in `absorb`, and the new `CrawlReport` field in `new` and `clone_for_surface`. It also owns the source kind of the existing HTML/JS scan call and the unit-test literals of `WorkerOutput`.
- `src/secretscan/mod.rs`: `BodyScan`, `body_kind`, `scan_bytes_bounded`, `scan_captured`, `scan_json_body`, the shared cost function, `is_zero`, the `secret_coverage()` hook and the module doc.
- `src/secretscan/json.rs` (new): the JSON string walk and its unit tests.
- `src/secretscan/providers.rs`: `PROVIDER_LABELS` and its unit test, and the per-provider candidate cap `MAX_CANDIDATES_PER_PROVIDER` in `scan` with its partial signal and unit test.
- `src/report.rs`: the `AttackSurface` field, its binding in `redact_secret_locations`, its copy in `from_report`, the NDJSON `meta` key and the test literal.
- `src/detect/mod.rs`: the `ScanReport` field, filling it in `run_scan` and `render_passive_surface`, the NDJSON rows, and the binding in `ScanReport::redact_secret_locations`.
- `src/detect/sarif.rs`: one run property.
- `src/lib.rs`: the `capability` module gate and its doc comment.
- `src/capability.rs`: doc comments only.
- `tests/v18_cfg_coverage.rs`: two `NON_DEFAULT_CFGS` entries.
- `tests/common/mod.rs`: `blank_surface` and `blank_report`.
- The struct literals listed under "Feature isolation".
- `src/secretscan/README.md` and `src/detect/README.md`.
- New tests: `tests/secretscan_capture.rs`, `tests/secretscan_json_memory.rs`, `tests/secretscan_crawl_memory.rs` and `tests/secretscan_unavailable.rs`.

Read these as integration anchors and leave them unchanged: `src/main.rs` (the `Command::Scan` reload at lines 449–472 already calls `render_passive_surface` for a withheld seed and sets `secret_coverage` to `unavailable()` otherwise), `src/detect/findings.rs`, `Cargo.toml`, `tests/secretscan_tracer.rs`, `tests/secretscan_providers.rs`, `tests/secretscan_header_memory.rs` and `tests/secretscan_scan_operations.rs`.

The plan documents cite stale line numbers. The capture gate is now `src/crawl.rs:2311` (not 1707), the blocking ladder calls are at 2395 and 2407 (not 1769/1781), and the reload is at `src/main.rs:449-472` (not 372–374). The capability module is `src/capability.rs`, gated at `src/lib.rs:55`; there is no `src/detect/capability.rs`.

Later phases own the following. The location phase owns the syntax/AST literal walk, source ranking and deduplication across bodies and URLs. The entropy-release phase owns entropy, the JSON-key assignment context it uses, and `tests/secretscan_cfg_coverage.rs`.

**Shared contract.** All items below are new and compiled only under `#[cfg(feature = "secretscan")]`.

- `secretscan::BodyScan { findings: Vec<SecretFinding>, partial: bool, scanned: bool }`.
  - It derives `Default`: no findings, not partial, not scanned.
  - `BodyScan::rejected()` has `partial: true` and `scanned: false`.
  - It replaces the `(Vec<SecretFinding>, bool)` tuple of `WorkerOutput::Fetched::secret_findings` (crawl.rs:566). `scanned` is true only when the provider pass ran over a complete captured body.
- `CrawlReport.secret_scanned_bodies: u64` and `AttackSurface.secret_scanned_bodies: u64`.
  - They follow `secret_coverage` in both structs, with `#[serde(default, skip_serializing_if = "crate::secretscan::is_zero")]`.
  - `absorb` adds 1 per `scanned` result, saturating. `from_report` and `clone_for_surface` copy the field. `redact_secret_locations` binds it as `secret_scanned_bodies: _` (a count).
  - Surface NDJSON `meta` carries the key when it is non-zero, in the existing block at report.rs:892-899.
  - A surface saved without the key loads with 0. The feature-off reader ignores the key, because `AttackSurface` has no `deny_unknown_fields` (report.rs:310-312).
- `ScanReport.secret_coverage: Vec<crate::capability::AdapterCapability>`, serialized as `#[serde(rename = "secret_coverage_table", default, skip_serializing_if = "Vec::is_empty")]`.
  - OUT-23 names the Rust field. The JSON key cannot be `secret_coverage` because `ScanReport` flattens the surface (detect/mod.rs:244), which already emits the scalar `secret_coverage`. `tests/secretscan_tracer.rs:394,428,457` asserts that scalar key and must stay unchanged.
  - NDJSON writes one record per row with `kind: "secret_coverage"`, after the `note` records and before the `proto` records.
  - SARIF adds `runs[0].properties["evocrawl/secret_coverage_table"]` next to the existing `evocrawl/secret_coverage` property (sarif.rs:250-256).
  - `ScanReport::redact_secret_locations` binds it as `secret_coverage: _` (fixed labels and constant notes).
- `pub(crate) fn secret_coverage(scanned_bodies: u64, partial: bool) -> Vec<AdapterCapability>` is the OUT-23 hook (location-entropy extends its arguments). `run_scan` fills the field from `surface.secret_scanned_bodies` and `surface.secret_coverage.is_partial()`. It computes the table in a cfg-gated `let` before the `ScanReport` literal, because the literal moves `surface`. `render_passive_surface` fills it the same way, after `unavailable()`.
- Gate `src/lib.rs:55` becomes `#[cfg(any(feature = "proto", feature = "inject", feature = "secretscan"))]`.
- `scan_body` and `scan_body_bounded` keep their signatures and meaning. `scan_body_bounded` delegates to `scan_bytes_bounded(body: &[u8], url, kind, limit)`:
  - It takes each value with `std::str::from_utf8(&body[start..end])`.
  - A span that does not decode sets the partial flag and the scan continues. For `&str` input this cannot happen, because every candidate span begins and ends on ASCII bytes.
  - The cost formula at mod.rs:568 and mod.rs:596-599 becomes one private `cost(&SecretFinding)`, used by both and by the walk.
- `pub fn scan_json_body(body: &[u8], url: &str) -> Vec<SecretFinding>` is `scan_captured(body, url, ApiJson)` under `WORKER_BUDGET`. It exists for the memory witness.

**Eligible bodies.** `body_kind(is_html, is_js, content_type, path) -> Option<SourceKind>` uses the existing `is_html`/`is_js` values (crawl.rs:2299-2307) and the lower-cased content type. It is checked in the order of this table and the first match wins. JSON precedes JavaScript because the crawler's `is_js` test (`content_type.contains("application/js")`) is also true for `application/json`; `is_js` itself is unchanged, so a 2xx JSON response still takes the HTML/JS ladder path with kind `ApiJson`. "Last segment" is the last path segment, ASCII-lower-cased.

| Class | Condition | `SourceKind` | Passes |
|---|---|---|---|
| HTML | `is_html` | `InlineScript` | raw |
| JSON | content type contains `json`, or the last segment ends with `.json` | `ApiJson` | raw, then walk |
| JavaScript | `is_js` | `ExternalBundle` | raw |
| Config | content type contains `yaml`, `toml`, `xml`, `text/plain`, `x-sh` or `properties`; or the last segment ends with `.env`, `.yml`, `.yaml`, `.toml`, `.ini`, `.cfg`, `.conf`, `.config`, `.properties`, `.xml` or `.txt`, or starts with `.env` | `ConfigBody` | raw |

How each status is handled:

- **2xx HTML/JS:** stays on the existing path (crawl.rs:2311-2431). Its scan call takes its kind from `body_kind`: `ApiJson` for a 2xx JSON response (which reaches this path because `is_js` matches `application/json`) and for a `.json` path served as JavaScript, `ExternalBundle` for other JavaScript; the tracer passed `InlineScript` for both. The scan runs in `tokio::task::spawn_blocking`, not on the async worker: a gated `let (bytes, secret_findings) = …` statement moves the body buffer into the blocking task and back, so no ungated line changes and the text copy is still made after the scan. It returns `BodyScan { scanned: true, .. }`.
- **2xx JSON/config:** becomes eligible. At 2xx, a body of no class in the table (images, fonts, binaries) is not read.
- **Non-success bodies (SECRET-01, the approved call stack in `evidence/03-program-design.md`):** every terminal response outside 2xx that reaches the terminal branch is eligible, whatever its content type. Its kind comes from the table; a body that matches no class is scanned as `ConfigBody` with the raw pass. Redirects that the crawler follows are unchanged and read no body.
- An eligible body outside the success HTML/JS path is scan-only: no ladder, no login-marker check, no links. It is returned as `Fetched` with `received: 0` and empty discoveries. Navigation, the frontier and `fetched` stay as without the feature. Such an HTML body with a script element that has content, or a JavaScript body, sets `literal_incomplete`.

**Capture.** The new branch sits before the final `return` of the terminal branch (crawl.rs:2433).

- It uses the existing `MAX_BODY_BYTES` (10 MiB, crawl.rs:57) and `read_body_capped` (crawl.rs:1256-1276) unchanged:
  - a `Content-Length` above the limit is refused before any byte is read;
  - each chunk is checked against the remaining room before it is appended;
  - the first chunk past the limit ends the read, and the partial buffer is dropped;
  - the starting capacity is at most 64 KiB, and `Vec` growth keeps capacity below twice `MAX_BODY_BYTES` (20 MiB) whatever the response length or chunk sizes.
- Chunk bytes are body bytes, because reqwest is built without decompression (`Cargo.toml:87`). A body with a compression `Content-Encoding`, or in UTF-16 or UTF-32 with a zero byte, keeps its findings, is partial and does not count as scanned.
- An advertised overflow, an actual overflow (known or unknown length) or a broken transfer returns `BodyScan::rejected()`. No scan is run on a rejected body, so it never counts as scanned.
- A captured body moves into `tokio::task::spawn_blocking`, together with an owned copy of the URL and the kind. The closure runs `scan_captured` and the body is dropped when the closure returns. A `JoinError` yields `BodyScan::rejected()`.
- The scan works on bytes: no lossy conversion copy, no text conversion except at UTF-8-checked span bounds. Malformed UTF-8 never panics.
- Nothing from the body, the URL or the parser error reaches a log line, an error string or `Debug`.
- The partial flag of every result flows into the existing monotonic `secret_coverage` through `absorb` (crawl.rs:1991-2000), unchanged.

**JSON walk (SECRET-07).** For `ApiJson`, `scan_captured` works in this order:

1. It runs the raw pass `scan_bytes_bounded` with `WORKER_BUDGET`. The raw pass keeps the provider-phase object and escape handling (service-account objects, escaped PEM blocks) that a walk over strings alone cannot see, so SECRET-03 is not weakened.
2. It walks the body with `serde_json::Deserializer::from_slice` and a recursive `DeserializeSeed` visitor, without building a value tree. The walk visits exactly the string values a `serde_json::Value` would hold, in document order.
   - A `Value` tree of a hostile 10 MiB body needs hundreds of MiB (`tests/secretscan_header_memory.rs:29`). That contradicts BUILD-40 and the capture bounds, so the tree form named in SECRET-07 is replaced by this equivalent walk.
   - Object keys are skipped with `IgnoredAny`.
   - A string delivered through `visit_borrowed_str` is identical to its raw bytes and was already covered by the raw pass, so it is skipped. A string delivered through `visit_str`/`visit_string` (it had an escape) is scanned with `scan_bytes_bounded` against the budget the raw pass left. A unit test pins this delivery behaviour of `serde_json`.
   - The walk holds one decoded string at a time, in `serde_json`'s scratch buffer. That one allocation is reused for every escaped key and value of the body; it holds a string no longer than the body, and its capacity stays below twice `MAX_BODY_BYTES` (20 MiB).
3. Nesting deeper than 64 (`MAX_JSON_DEPTH`, below `serde_json`'s limit of 128) is skipped with `IgnoredAny` and sets the partial flag.
4. The walk visits successive top-level values (NDJSON, concatenated JSON) until the end of input. A parse error ends the walk. Findings already admitted stay, and the partial flag is not set: the raw pass is the specified fallback for a body that is not JSON. It sets `literal_incomplete`, because the raw pass has no entropy rule. A leading UTF-8 byte-order mark is skipped.
5. A walk finding is dropped in two cases:
   - the raw pass of the same body reported the same provider with an equal `key_form` of the value (mod.rs:132);
   - its `key_form` equals a key text (`own_forms`) of a raw `gcp` finding, unless the walk finding is Firm and that `gcp` finding is Tentative (the provider rule "a Tentative object does not hide a Firm key").
   A dropped finding costs no budget. Walk findings are not compared with each other. Repeated occurrences stay separate, as in the raw pass, until the location phase merges them.
6. Config bodies get the raw pass only. Work stays linear in the body: each byte is scanned by the raw pass and at most once more as decoded string text. There is no recursion beyond 64 levels.
7. Candidate admission (raw pass and walk alike) first computes the cost from the span length (`size_of::<SecretFinding>()` + provider + URL + span bytes) and tests it against the remaining budget. A candidate that does not fit sets the partial flag and is skipped without UTF-8 validation, key form or dedup lookups. So per-candidate work before the budget test is constant, and the decode, key-form and dedup work of all candidates together is at most `WORKER_BUDGET` per admitted finding plus the span of each dropped duplicate, which fits the budget. A dropped duplicate still costs no budget. Consequence: a walk duplicate of a raw finding that arrives once the budget is spent sets the partial flag (fail-closed).
8. Each provider's scanner contributes at most `MAX_CANDIDATES_PER_PROVIDER` (4096) candidates per `providers::scan` call. A scanner that reaches the cap stops collecting for that call and the partial flag is set. The candidate vector of one call therefore stays below 15 × 4096 candidates, about 2.4 MiB with its sort buffer, whatever the body holds.

**Coverage table (OUT-23).** `secret_coverage()` returns 18 rows in this fixed order. Every row has `adapter: "secretscan"`, `capability: <class>`, the status, and the exact note below.

- **15 provider rows**, in the order of the provider table: `github`, `npm`, `gitlab`, `aws`, `gcp`, `openai`, `private-key`, `jwt`, `google`, `stripe`, `slack`, `twilio`, `sendgrid`, `azure`, `anthropic`. They come from `providers::PROVIDER_LABELS`, whose unit test asserts it holds every `SPECS` label plus `gcp` and `private-key` exactly once.
  - With `scanned_bodies > 0` the status is `supported`. The note is `signature and structural validator ran over the bodies captured during the crawl`. For the prefix-only classes `google`, `stripe`, `slack`, `twilio`, `sendgrid`, `azure` and `anthropic` it is `prefix signature ran over the bodies captured during the crawl; no structural validator, never Firm`.
  - With `scanned_bodies == 0` the status is `unavailable` and the note is `no captured body: this surface records no in-crawl body scan`.
  - When `partial` is true, each provider note gets the suffix `; partial: a capture, size or finding limit stopped part of the examination`.
- **`script-literals`:** `unavailable`, note `syntax extraction of script string literals is not in this build`. The location phase sets this row.
- **`entropy`:** `unavailable`, note `entropy heuristic is not in this build`. The entropy-release phase changes it to `degraded`.
- **`validity`:** always `not_observed`, note `credential validity is never tested: the scan sends no request`.

Status rules:

- Capability, not hit count, decides a status: a crawl that scanned bodies and found nothing reports its provider rows `supported` with zero secret findings. That is the completed scan with no findings.
- A reloaded surface without a recorded body scan reports every provider row `unavailable`. This covers a feature-off crawl, a surface from before this phase, a hand-built surface, or a crawl whose only eligible bodies were all rejected. Such a surface never reports `supported` or `not_observed`. The rule applies even when it carries findings from an earlier build.
- The scalar `secret_coverage` keeps its delivered meaning: a `scan` always reports `unavailable` or `partial_unavailable` for live-body scanning (main.rs:471, detect/mod.rs:694).
- `NotObserved` never stands for "absent". `Degraded` first appears with the entropy phase.

**Budgets, re-validated for the widened mix.** The limits stay as they are:

- body capture: 10 MiB per body;
- findings: `WORKER_BUDGET` 32 KiB per body (mod.rs:615), shared by the raw pass and the walk;
- aggregate: 512 KiB per crawl (crawl.rs:1995).

They still hold for the widened mix because each newly eligible body is one more admission under the same per-body budget, and the crawl-wide budget does not depend on how many bodies there are. Admission stays deterministic (mod.rs:590-613), and the matcher limit of 8 MiB (mod.rs:291) is above the aggregate, so redaction always builds its matcher. While the feature's scan runs, on the capture branch and on the HTML/JS ladder path alike, a worker holds at most:

- one body buffer with capacity below twice `MAX_BODY_BYTES` (20 MiB);
- the walk's one scratch allocation, capacity below twice `MAX_BODY_BYTES` (20 MiB), holding one decoded string no longer than the body;
- the provider scan state: one call's candidate vector, capped by `MAX_CANDIDATES_PER_PROVIDER` (about 2.4 MiB);
- the scan's admitted findings and their dedup keys (`raw`, `hidden_by`), each bounded by `WORKER_BUDGET` measured by `cost()`, plus collection spare capacity.

While the capture read grows the body buffer, a reallocation may briefly hold the previous allocation (capacity below `MAX_BODY_BYTES`) as well.

On the ladder path the scan ends before the ladder's text copy is made. That copy (up to 3 bytes per invalid input byte) and the ladder's own parse state exist without the feature and are unchanged; the feature adds only its admitted findings, at most `WORKER_BUDGET` measured by `cost()`, while they live. Exception: a JSON data script of a page is walked inside the ladder, while the body, its text copy and the tree are alive. It adds a copy of the script text and the walk's scratch buffer, estimated for one worker and one 10 MiB page that is a single escaped string at about 30 MiB for valid text, and up to about 90 MiB when invalid bytes expand to three bytes each (not measured).

The number of workers stays `CrawlOptions.concurrency`. Rendering clones only admitted findings, so output size depends on the 512 KiB budget, not on input size. The stress witness below checks these numbers.

**Feature isolation.** Every new item, field, branch and statement in `src/crawl.rs`, `src/report.rs`, `src/detect/mod.rs`, `src/detect/sarif.rs` and `tests/common/mod.rs` is inside `#[cfg(feature = "secretscan")]`. One reviewed exception: the ungated test-support function `init_tracing` in `tests/common/mod.rs` and its callers in default-build tests, which install a global discarding subscriber so log-capture tests are deterministic (task `test-log-capture`); it has no effect on the product. `Cargo.toml` is unchanged (`secretscan = []`, line 194).

`tests/v18_cfg_coverage.rs` `NON_DEFAULT_CFGS` (lines 396–416) gains two entries: `"#[cfg(any(feature=\"proto\",feature=\"inject\"))]"` and `"#[cfg(any(feature=\"proto\",feature=\"inject\",feature=\"secretscan\"))]"`. With them, the changed `src/lib.rs` gate and the baseline gate strip identically. Both regions are off by default (`Cargo.toml:168`), so the guard stays sound.

Mechanical literal updates:

- **`AttackSurface`/`CrawlReport` literals.** After every line `secret_coverage: Default::default(),` in `src` and `tests`, insert `secret_scanned_bodies: 0,` under the same attribute. There are 78 such lines in 67 files before the change. The check is: `git grep -c 'secret_scanned_bodies: 0,' -- src tests | awk -F: '{s+=$2} END {print s}'` prints 0 before and 78 after, and the same count of `secret_coverage: Default::default(),` stays 78.
- **`ScanReport` literals.** The 7 literals that name `grpcweb_mutate_status:` gain `secret_coverage`:
  - `src/detect/mod.rs` `render_passive_surface` and `run_scan` get the computed table;
  - `tests/common/mod.rs` `blank_report`, `tests/dom_xss_two_axis_output.rs:70`, `tests/protocol_output.rs:75`, `tests/sarif_export.rs:71` and `tests/sarif_export.rs:298` get `#[cfg(feature = "secretscan")] secret_coverage: Vec::new(),`.
  - Before the change, `git grep -n -E 'grpcweb_mutate_status: (Vec::new\(\)|vec!\[\]),' -- src tests` lists these 7 sites.
  - The other `ScanReport` literals in `tests/` (for example `tests/authvuln_output.rs:112-117`) end with `..crate::common::blank_report(..)` and need no edit.
- **`WorkerOutput::Fetched` literals** in `src/crawl.rs` use `Default::default()` or `BodyScan::rejected()` in place of `(Vec::new(), false)` and `(Vec::new(), true)`.

**Documentation.**

- `src/secretscan/README.md`: describe the eligible classes, the capture and walk bounds, `scan_json_body` and the coverage hook. Replace the stale `[mod.rs:find_github_pats]` citation on line 13, which names no symbol in the file.
- `src/detect/README.md`: describe `secret_coverage_table` in JSON, NDJSON and SARIF, and the `unavailable` rule.
- Update the comments at `src/secretscan/mod.rs:15-16` and `src/crawl.rs:2364-2366`, which still say JSON/config capture is a later slice.

**Test rules.** These carry over:

- Build every token at run time from parts, so no complete provider token is stored in the repository.
- Use only in-process loopback fixtures and no network. A response without `Content-Length`, a response that sends headers and then holds the connection, or a non-UTF-8 body comes from a minimal `tokio::net::TcpListener` inside the test file, because `FixtureServer` always writes `Content-Length` (`tests/common/mod.rs:159-167`).
- Write scratch files under `<repo>/.scratch/test-tmp/` and remove them in the test.
- Check outputs that contain credentials with `assert!` and fixed messages, so a failure never prints a value.
- Keep the JSON memory witness alone in its own file, so no other test shares its process (the precedent of `tests/secretscan_header_memory.rs:1-3`).

Acceptance checks:
- SLICE-3: `cargo test -p evocrawl --features secretscan --test secretscan_capture --test secretscan_json_memory --test secretscan_crawl_memory` exits zero.
  1. **JSON body:** a JSON body is reported with `source_kind: "api_json"`, its URL, and payload `github credential in API JSON body` in scan JSON. A token written with a `\u00XX` escape is reported once with its decoded value. The same token also present unescaped in an escaped string is not reported twice. An escaped PEM key inside a service-account object adds no second `private-key` finding.
  2. **Config and error bodies:** a `.yml` body, a `.env` body served as `application/octet-stream`, a 500 JSON body and a 404 HTML body are each reported with their kind. A token in a 404 `image/png` body is reported as `config_body`; the same token in a 200 `image/png` body is not reported. A link that appears only on the 404 page is not fetched. A `.js` bundle is reported as `external_bundle`.
  3. **Nesting cap:** an escaped token nested 100 levels deep is not reported and sets `secret_coverage: "partial"`, while an escaped token at depth 2 in the same body is reported.
  4. **Oversized bodies:**
     - A JSON response that advertises `MAX_BODY_BYTES + 1` and sends no body bytes is refused before reading: the crawl returns within 20 s while `request_timeout` is 120 s. Coverage is partial, there is no finding from it, and a second ordinary JSON page in the same crawl is still reported.
     - A chunked (unknown-length) body of `MAX_BODY_BYTES + 1` bytes with a token in its first chunk yields no finding and partial coverage.
     - A chunked body of exactly `MAX_BODY_BYTES` bytes with a token at its end is reported, coverage stays complete and `secret_scanned_bodies` is non-zero.
  5. **Multibyte limits:**
     - A known-length body of exactly `MAX_BODY_BYTES` bytes padded with 2-byte characters is scanned.
     - A body of `MAX_BODY_BYTES + 1` bytes but fewer than `MAX_BODY_BYTES / 2` characters is rejected.
     - A config body ending inside a multibyte sequence, with a token before it, is reported without a panic.
     - A token directly beside multibyte characters keeps its exact value.
  6. **Stress witness:**
     - **Setup:** 24 JSON pages, each serving 400 distinct 40-character `ghp_`-shaped tokens. One of these pages has every token escaped, so the walk shares the per-body budget.
     - **Expected:** coverage is partial, and each page's admitted cost is at most 32 KiB by `cost()`. The total retained cost is at most 512 KiB and the retained count is below the sum the workers admitted. Every retained value is a complete planted token.
     - **Outputs:** surface JSON, surface NDJSON, scan JSON, scan NDJSON and SARIF each render, each is at most 4 MiB, and each holds every retained value. The unbounded input would render about 8 MB.
  7. **JSON memory witness:** in `tests/secretscan_json_memory.rs`, `scan_json_body` over a 10 MiB JSON array of small objects, each with an escaped string, raises peak RSS (`VmHWM`) by less than 64 MiB after a warm-up call.
     In `tests/secretscan_crawl_memory.rs`, a feature-enabled crawl of one 2xx `application/json` body of about 10 MiB, full of escaped strings, raises `VmHWM` by less than about one body plus one decoded string above a warm-up baseline, still reports `api_json`, and the ladder still extracts a link from the same response. A second case crawls one 10 MiB `text/plain` 404 body of repeated minimal JWT shapes (one candidate every 8 bytes): `VmHWM` stays under the same limit and coverage is partial.
  9. **Admission and walk unit tests** in `src/secretscan/mod.rs` and `src/secretscan/json.rs`, each failing when its guard is removed:
     - raw and escaped tokens in one `ApiJson` body: the admitted `cost()` total is at most `WORKER_BUDGET`, partial is set, and an escaped copy of an admitted raw token is dropped without reducing the escaped tokens admitted after it;
     - a Tentative `gcp` object with a Firm escaped key: the key is still reported;
     - nested service-account objects filling one body: a candidate that does not fit the remaining budget is skipped without decoding (pinned deterministically, not by wall time), and partial is set;
     - an NDJSON body whose second line holds an escaped token: the token is reported once;
     - the completed-crawl test asserts surface NDJSON `meta` `secret_scanned_bodies` > 0, and the key is absent for the rejected-only crawl.
  8. **Unit tests:** the unit tests in `src/secretscan/json.rs` and `providers::PROVIDER_LABELS` pass under `cargo test -p evocrawl --features secretscan --lib`.
- SLICE-4: `cargo test -p evocrawl --features secretscan --test secretscan_unavailable` exits zero.
  1. **Body-less reload:**
     - **Setup:** surface JSON with a valid fixture seed and no secret fields, saved to scratch.
     - **Action:** `evocrawl scan` in JSON, NDJSON and SARIF.
     - **Expected:** 18 rows; every provider row, `script-literals` and `entropy` are `unavailable`; `validity` is `not_observed`; no provider row is `supported` or `not_observed`. The scalar `secret_coverage` is `unavailable`, there is no `secret: exposed` finding, and the fixture listener counts zero requests.
  2. **Completed crawl without findings:**
     - **Setup:** a feature-enabled crawl of HTML, JSON and a 404 page that hold no credential.
     - **Expected:** the surface has `secret_scanned_bodies >= 3` and no `secret_findings`. Its `scan` reports all 15 provider rows `supported` with zero secret findings, while the scalar is still `unavailable`.
     - The test asserts that the provider statuses of check 1 and check 2 differ.
  3. **Rejected-only crawl:** a crawl whose only eligible body is oversized records `secret_scanned_bodies` absent. Its provider rows are `unavailable` with the partial suffix, and the scalar is `partial_unavailable`.
  4. **Withheld seed:** `render_passive_surface` on a withheld-seed surface with `secret_scanned_bodies: 3` renders the table with `supported` provider rows in all three formats.
  5. **Older surface:** a surface that has findings but no count (an earlier build) keeps its findings and reports its provider rows `unavailable`.
  6. **Feature-off reader:** when `EVOCRAWL_DEFAULT_TEST_BIN` is set, the default binary's `scan` of the check-2 surface succeeds, as in `tests/secretscan_tracer.rs:380-386`, and its output has no `secret_coverage_table`.
- SLICE-1: `cargo test -p evocrawl --features secretscan --test secretscan_tracer` exits zero with `tests/secretscan_tracer.rs` unchanged.
- SLICE-2: `cargo test -p evocrawl --features secretscan --test secretscan_providers --test secretscan_header_memory` exits zero with both files unchanged.
- PRIOR-SECRET: `cargo test -p evocrawl --features secretscan,discover --test secretscan_scan_operations` exits zero with the file unchanged.
- LIB-UNIT: `cargo test -p evocrawl --features secretscan --lib` exits zero.
- DEFAULT-ISOLATION: `cargo test -p evocrawl --test v18_cfg_coverage` exits zero; `diff <(cargo tree -p evocrawl -e no-dev) <(cargo tree -p evocrawl -e no-dev --features secretscan)` exits zero; and in `git diff <phase base> -- src/crawl.rs src/report.rs src/detect/mod.rs src/detect/sarif.rs src/lib.rs tests/common/mod.rs`, every added or changed line lies in a `#[cfg(feature = "secretscan")]` region, in the `src/lib.rs` gate line, in a doc or `//` comment, or in a test module, or is an ungated statement moved past a gated block so that the feature-off statement order is unchanged (the `let body` text copy in `fetch_one`), or is the reviewed `init_tracing` exception under Feature isolation. The phase review checks the last condition.
- FEATURE-LINT: `cargo clippy --all-targets --features secretscan -- -D warnings -A clippy::manual_contains` exits zero.
- DEFAULT-SUITE: `cargo test -p evocrawl --no-fail-fast` exits zero without enabling secretscan.
- SECURITY-S3-S4: both triggers of the legacy slices apply. Obtain an independent security review receipt for the current revision before phase completion. It covers S3, the capture boundary: advertised and actual overflow, unknown length, the chunk check before append, discard of the partial body, no parse of a partial or rejected body, the walk's depth and size bounds, `spawn_blocking` discard, no body retained, no new request or egress, and no new log line, error or `Debug` text that carries a URL or body. It also covers S4, the honesty rule: the `unavailable` rule, and that no body-less surface renders `supported` or `not_observed` provider rows in any format.

The phase review treats two things as blocking defects: any response that makes a worker hold more than the stated per-body bytes, parse a partial body or report a finding from a rejected body; and any surface without a recorded body scan that renders a provider row other than `unavailable`.

### Execution location-entropy

One writer task delivers legacy slices 5, 6 and 7. Fast mode applies (`_work/decisions.md`, both 2026-12-24 entries). Run every cargo command with `CARGO_TARGET_DIR=/home/john/go/src/github.com/postfix/.evocrawl-scratch/location-entropy-target` (at most 20 GB), inside `systemd-run --user --scope -q -p TasksMax=512 -p MemoryMax=16G -- timeout 900`. Write nothing under `/tmp`. Run DEFAULT-SUITE once, last.

Owned files:
- `src/secretscan/mod.rs`: the new types and fields below, `cost`, `admit_findings`, `merge_literals`, `scan_literal`, `ReuseCache`, `secret_coverage`, the partial entropy-run rule in `Secrets::location`, the module doc and unit tests.
- `src/secretscan/entropy.rs` (new): the name gate, `verdict`, `shannon` and their unit tests.
- `src/secretscan/json.rs`: key classification, member and offset delivery to the callback, unit tests.
- `src/jsanalyze.rs`: the gated `Parsed.secret` field, the sibling literal visitor in `parse_script`, the push in `analyze_source`, the `treesitter_fallback` mirror under `jstier2_ts`, unit tests.
- `src/ladder.rs`: the gated `Discovered.secret_literals` field.
- `src/crawl.rs`: `CrawlReport.secret_literal_scripts` (in `new` and `clone_for_surface`); the gated `WorkerCtx.secret_reuse` field and its constructor; reuse and literal merge on the ladder path; the `absorb` call to `admit_findings`.
- `src/report.rs`: `AttackSurface.secret_literal_scripts` (in `from_report`, NDJSON `meta` and the test literal), and per-location redaction in `redact_secret_locations`.
- `src/detect/mod.rs`: `secret_finding_to_finding` (payload, evidence, severity), the sort in `secret_findings_by_severity`, and both `secret_coverage(..)` calls.
- `scripts/banned-dep-gate.sh`: a `secretscan` clause.
- The mechanical literals listed under "Feature isolation".
- Documentation: `src/secretscan/README.md` and `src/detect/README.md`.
- New tests: `tests/secretscan_ast.rs`, `tests/secretscan_sourcekind.rs`, `tests/secretscan_entropy.rs`, `tests/secretscan_cfg_coverage.rs`.
- `tests/secretscan_unavailable.rs`: `assert_table` takes the expected `script-literals` and `entropy` statuses.

Read these as integration anchors and leave them unchanged: `src/detect/sarif.rs`, `src/detect/findings.rs`, `src/secretscan/providers.rs`, `src/scope.rs` (`authority`), `src/main.rs`, `Cargo.toml`, `tests/v18_cfg_coverage.rs`, and the other `tests/secretscan_*.rs` files. Drift: body-coverage names `cost(&SecretFinding)`, but the code has `cost(provider, url, value)` and `cost_of` (mod.rs:602-609). This phase introduces `cost(&SecretFinding)`.

**Shared contract.** Everything below is new and compiled only under `#[cfg(feature = "secretscan")]`.

- `SourceContext`: `enum { NamedValue, Literal, ByteRun }`.
  - Serialized in snake_case. `Default` is `ByteRun`. Rank order is `NamedValue` > `Literal` > `ByteRun`.
  - `named_value`: an object-member value in JSON, or a script literal that is the right-hand side of a named variable declarator, assignment or object property.
  - `literal`: any other string inside JSON or the script syntax tree.
  - `byte_run`: found by the raw pass only.
- `SecretLocation { url: String, source_kind: SourceKind, context: SourceContext, third_party: bool }`.
  - `context` uses `#[serde(default, skip_serializing_if = <is ByteRun>)]`; `third_party` uses `#[serde(default, skip_serializing_if = "std::ops::Not::not")]`.
  - `third_party` is true when `scope::authority(url)` differs from the authority of the crawl seed. An authority that the seed's own in-scope redirect chain reaches (a redirect at depth 0) is first party too; a checkpoint carries the list.
- `SecretFinding` gains `context: SourceContext`, `third_party: bool` (same attributes as above) and `locations: Vec<SecretLocation>` (`#[serde(default, skip_serializing_if = "Vec::is_empty")]`).
  - The existing `url`, `source_kind` and the new `context`/`third_party` fields form the primary location. `locations` holds only the secondary locations, sorted and unique by `(url, source_kind)`. The complete set is the primary plus `locations`.
  - A legacy record (no new keys) decodes as a one-element set. A single-location record serializes byte-identically to the providers/body-coverage shape, apart from the new keys that appear only when they are not at their default.
  - Location order is: `third_party` false first; then kind `InlineScript`, `ExternalBundle`, `ApiJson`, `ConfigBody`; then context rank; then `url` bytes. The first location is the primary.
- Surface NDJSON `kind: "secret_finding"` records carry the same serialized record.
- `BodyScan` gains `literal_scripts: u64` and `literal_incomplete: bool`.
- `LiteralScan { hits: Vec<LiteralHit>, scripts: u64, partial: bool, incomplete: bool }` and `LiteralHit { provider: String, value: SecretValue, confidence, severity, context }`.
  - Both derive `Debug`, `Serialize` and `Deserialize`; `LiteralScan` also derives `Default`. Serde carries them in a child-process answer; `Debug` stays redacted through `SecretValue`.
  - `Parsed.secret` and `Discovered.secret_literals` both have this type.
- `CrawlReport.secret_literal_scripts: u64` and `AttackSurface.secret_literal_scripts: u64`.
  - They follow `secret_scanned_bodies`, with the same attributes, copies, `meta` rule and redaction binding (`_`, a count).
- `pub(crate) fn cost(f: &SecretFinding) -> usize`: `size_of::<SecretFinding>() + provider + value + url + Σ(size_of::<SecretLocation>() + location url)`, in bytes.
  - `cost_of` (one location, before decoding) keeps its meaning.
- `pub(crate) fn admit_findings(retained, incoming, budget, first_party: Option<&[String]>, cut: &mut AdmissionCut) -> bool` returns partial. `AdmissionCut` is per-crawl state, held in the gated, `#[serde(skip)]` field `CrawlReport.secret_admission`. It records the key of the first group that did not fit. It holds a location address and costs, never a credential value, and it is never serialized or printed.
- `pub(crate) fn merge_literals(scan: BodyScan, literals: Option<LiteralScan>, url: &str, kind: SourceKind) -> BodyScan`.
- `pub(crate) fn secret_coverage(scanned_bodies: u64, literal_scripts: u64, literal_incomplete: bool, partial: bool)`.
- `entropy::name_class(&str) -> NameClass { Named, Excluded, Other }` and `entropy::verdict(NameClass, &str) -> Verdict { Candidate, Excluded(Reason) }`.
  - `Reason` is `NotNamed | ExcludedName | Length | Placeholder | Shape(Shape) | Charset | Floor`.
  - `Shape` is `Uuid | ObjectId | Ulid | Hex32or40 | GitSha256 | Sri | AssetHash`.
- Scan finding format:
  - With one location: `evidence` is the value exactly and `payload` is unchanged.
  - With N ≥ 2 locations: `payload` is `<provider> credential in <primary source> and <N-1> more location(s)` ("location" when N-1 is 1). `evidence` is `<value>` + `\n` + `also served at: ` + `serde_json::to_string(&locations)`. The `payload` count tells a reader that the last line is the array; compact JSON contains no raw newline.
  - Scan NDJSON carries the same evidence. SARIF writes only the origin (scheme, host and port) of the primary location as its physical location, because it uses the redacted request URL; `message.text` gets the line through the existing renderer (no `sarif.rs` change).

Implementation steps:

1. **Script literal harvest (SECRET-06).**
   - A gated sibling visitor runs over the same `ret.program` in `parse_script`; there is no second parse.
   - For each `StringLiteral` value and each cooked template quasi of at least 16 bytes, it calls `scan_literal(text, name_class, budget, &mut Parsed.secret)`. `name_class` is set only when the literal is the direct right-hand side of a `VariableDeclarator`, an `AssignmentExpression` (identifier, static member property, bracket key that is a constant string, or private member), an `ObjectProperty` with a static key, or a class field (public, static or private) with a static key. A variable bracket key gives no name.
   - `scan_literal` runs `providers::scan` and, for a named literal, `entropy::verdict`. Hits are admitted under one `WORKER_BUDGET` per document, using `cost_of` with the base URL; an overflow sets `partial`.
   - `analyze_source` adds the hits to `acc.secret_literals` and adds 1 to `scripts` for each script that it parsed or that a `jstier2_ts` CST walk harvested, once when both read it.
   - `LiteralScan.partial` is set when the admitted literal hits overflow the budget. A separate `LiteralScan.incomplete` is set when a script gets no full-script harvest: it was skipped, it was `regex_only`, its parse panicked without `jstier2_ts`, or the parse had diagnostics and no CST walk ran. `incomplete` does not touch the provider rows, because the raw pass read every byte. It is carried as `BodyScan.literal_incomplete`, `CrawlReport`/`AttackSurface.secret_literal_incomplete: bool` (`#[serde(default, skip_serializing_if = "std::ops::Not::not")]`, copied like `secret_literal_scripts`). It gives the `script-literals` and `entropy` rows the partial suffix only. JSON data scripts of a page are read by the JSON walk under the document budget; `text/template` scripts, a cut HTML parse and a page dropped by a re-login set `incomplete`.
   - The `treesitter_fallback` mirror applies the same rule to CST string and template nodes, after it decodes their escapes.
2. **Per-body merge and ranking (SECRET-06/08).**
   - In `fetch_one`, a gated `std::sync::mpsc` sender moves into each ladder closure. One gated line there sends `out.discovered.secret_literals`, so no ungated line changes.
   - After the ladder runs, a gated shadowing `let` calls `merge_literals`.
   - A hit with the same provider and an equal `key_form` as a raw finding raises that finding's `context` and costs nothing. Any other hit is admitted under the remaining `WORKER_BUDGET`; if it does not fit, `partial` is set.
   - An entropy hit whose value contains, or lies inside, a provider finding's value in the same body is dropped.
   - For `ApiJson` and `ConfigBody` bodies, literal results are discarded; the JSON walk owns JSON.
   - A missing message for an `InlineScript` or `ExternalBundle` body (the ladder panicked or was cancelled) sets `partial`.
3. **JSON context and keys.**
   - The walk classifies each object key when it visits it, using `entropy::name_class`; it keeps no key text. It hands each member or element string to the callback with that class and, for a borrowed string, its byte range in the body.
   - A raw finding whose span lies inside such a range takes `named_value` for a member and `literal` otherwise. Spans are body-local and dropped at return.
   - Entropy runs over member values whose class is `Named`.
   - Config bodies get no entropy pass (SECRET-05 names identifiers and JSON keys).
4. **Entropy (SECRET-05; user decision 2026-12-24).** `verdict` returns the first reason that applies, in this order:
   1. `NotNamed`: the name does not match `(?i)(api[_-]?key|secret|token|passwd|password|auth|credential)`.
   2. `ExcludedName`: the name matches `(?i)(csrf|xsrf|nonce|integrity|hash|etag|uuid|request)` or ends in `id` (ASCII case-insensitive).
   3. `Length`: the value is outside 16..=256 bytes.
   4. `Placeholder`: the lower-cased value contains `example`, `changeme`, `dummy` or `your-api-key-here`, or the value is `<…>`.
   5. `Shape`: any of these benign shapes:
      - a UUID of any version (8-4-4-4-12 hex, either case);
      - a 24-hex ObjectId;
      - a ULID (26 Crockford base32 characters, first character `0`-`7`);
      - single-case hex of exactly 32 or 40 characters;
      - lowercase hex of 64 characters (`GitSha256`);
      - an SRI value (`sha256-`, `sha384-` or `sha512-` + base64);
      - lowercase hex of 16 to 20 characters (`AssetHash`).
   6. `Charset`: the value is neither hex nor `[A-Za-z0-9+/_=-]`.
   7. `Floor`: Shannon entropy in bits per byte, hand-rolled, is below 3.0 for hex or below 4.5 for base64.

   A `Candidate` becomes provider `entropy`, Tentative, severity Medium, context `named_value`. It is never Firm.
5. **Location classification (SECRET-08).** Every finding carries its kind, URL, context and `third_party` on each location. Two further rules:
   - Scan findings sort stably by severity, then by the context rank of the primary location.
   - Scan severity is one step lower (Critical→High, High→Medium, Medium→Low) when every location is a `third_party` `ExternalBundle`. Surface `severity` stays the provider severity.
6. **Merge across URLs (feature contract "Merge findings ...").** `absorb` passes the first-party list (`None` when it is empty). `admit_findings` works as follows:
   - It splits retained records and incoming findings into occurrences, one per location.
   - It groups occurrences by a fingerprint: `RandomState::hash_one((provider, value))`, with a key made for each call, kept in memory only. Exact equality of provider and value is checked within each group. This merge never uses values as map keys, and never writes them to logs or diagnostics.
   - It sorts occurrences by `(record cost, location order)`. Occurrences with an equal key form a group, which is admitted whole or not at all; provider and value only order members within a group. It admits groups in order while they fit `budget` and sort before `cut`. The first group that does not fit sets `cut` (it only ever moves earlier), and every later call rejects any occurrence at or after it. This keeps the retained set the same in any completion order (security finding sec-1: a per-call longest prefix was order-dependent, because a repeat location is charged less than its sort key). The first occurrence of an identity is charged the record cost; each further one is charged `size_of::<SecretLocation>() + url`.
   - Equal `(url, source_kind)` locations collapse and keep the best context.
   - Anything dropped sets partial. Admission is the same in any worker order.
7. **Content-hash reuse (BUILD-40).**
   - Scope: only `ExternalBundle` bodies. `ReuseCache` lives behind `Arc<Mutex<_>>` in `WorkerCtx`.
   - Key: body length plus two `hash_one` values from two per-crawl `RandomState`s.
   - What is stored: complete scans only (`scanned && !partial`). An entry holds the hits without URLs: provider, value, confidence, severity and context.
   - Lookup: a hit rebinds each finding to the new URL and is used only if the rebound `cost` total fits `WORKER_BUDGET`; otherwise the body is scanned again.
   - The ladder and the literal merge still run for every URL, so every distinct serving location is merged. Raw bodies are never cached.
8. **Redaction.**
   - `redact_secret_locations` applies `Secrets::location` to the primary location and to each secondary one; a location that is withheld becomes `REDACTED_LOCATION`. Evidence is built from the redacted locations.
   - On a partial surface, a location that holds a run of 16 or more base64/hex characters is also withheld when the run, or a part of 16 to 256 characters bounded by `-`, `_`, `=`, `/` or the run's ends, passes its charset floor. This stands in for a marker, since entropy has none.
9. **Coverage table (OUT-23).** Same 18 rows and order as before.
   - `script-literals`: `supported` when `literal_scripts > 0`, with note `syntax extraction of script string literals ran over the scripts parsed during the crawl`; otherwise `unavailable`, with note `no script literal extraction is recorded for this surface`.
   - `entropy`: `degraded` when `scanned_bodies > 0`, with note `entropy heuristic ran over named script and JSON values; Tentative only, never Firm`; otherwise `unavailable` with the existing no-body note.
   - When partial, or when `secret_literal_incomplete` is set, both rows get the partial suffix.
10. **Release.**
    - `tests/secretscan_cfg_coverage.rs` builds the lib rlib as `tests/oast_cfg_coverage.rs` does and runs `nm` and a byte search. The default rlib must contain none of `secretscan`, `merge_literals`, `admit_findings`, `T3BlbkFJ` or `prefix signature ran over the bodies`. With `--features secretscan`, all of them must be present.
    - `banned-dep-gate.sh` asserts no banned class under `--features secretscan` and an empty graph delta against the default graph.
    - Both READMEs describe the location set, the evidence line, context, reuse and entropy.

**Budgets.** No limits change:
- per-body findings: 32 KiB, shared by the raw pass, the walk and literal hits;
- per-document literal hits: 32 KiB;
- aggregate: 512 KiB, now including locations;
- `ReuseCache`: its own cap `REUSE_BUDGET` = 256 KiB. An entry costs `size_of` of the entry plus 16 key bytes plus the record cost of each hit. The key is really 24 bytes and table overhead is not charged, so real memory is above the charge. When the cache is full, nothing is inserted and nothing is evicted. The cache never takes from the finding budget, so no finding is ever refused while reuse state exists.

Fingerprint groups exist only during an `admit_findings` call and are bounded by the retained plus incoming count. Every overflow sets the monotonic partial flag; admitted values and records stay complete.

**Feature isolation.** Every new item, field, branch and statement in `src/crawl.rs`, `src/report.rs`, `src/detect/mod.rs`, `src/ladder.rs`, `src/jsanalyze.rs` and `tests/common/mod.rs` is inside `#[cfg(feature = "secretscan")]` (in `jsanalyze.rs` also `all(feature = "secretscan", feature = "jstier2_ts")`). One reviewed exception: the ungated `init_tracing` in `tests/common/mod.rs` and its callers. `Cargo.toml` is unchanged. No new cfg form is added to a file on the v18 frozen list; if one is needed, add its `NON_DEFAULT_CFGS` entry in the same task. Mechanical literals: after every `secret_scanned_bodies: 0,` in `src` and `tests`, insert `secret_literal_scripts: 0,` under the same attribute. The check is `git grep -c 'secret_literal_scripts: 0,' -- src tests | awk -F: '{s+=$2} END {print s}'`: 0 before, and after it equals the before-count of `secret_scanned_bodies: 0,` (78 at the body-coverage delivery; record both).

Acceptance checks:
- SLICE-5: `cargo test -p evocrawl --features secretscan --test secretscan_ast` exits zero, and `cargo test -p evocrawl --features secretscan,jstier2_ts --test secretscan_ast` exits zero.
  - **Setup:** `/app.js` holds token A in a string literal, token B in a regex literal, token C written only with `\u` escapes, and `const apiKey = "<D>"`. The HTML page `/` has inline-script token E. All tokens are built at run time.
  - **Expected:** A is `literal`, B is `byte_run`, C is reported with its decoded value, D is `named_value`, and E is `inline_script` `literal`. In scan JSON, A comes before B. `script-literals` is `supported`.
  - **Expected:** with Tier 2 off, C is absent, A is `byte_run` and the row is `unavailable`. A bundle with a syntax error, or a script above `MAX_TOKENS` in a library crawl, gives the `script-literals` and `entropy` rows the partial suffix. Provider rows and the overall `secret_coverage` stay as the raw pass and budgets set them, so the existing provider tests that expect `Complete` hold unchanged. Under `jstier2_ts`, a bundle whose oxc parse panics still gives A `literal`.
- SLICE-6: `cargo test -p evocrawl --features secretscan --test secretscan_sourcekind` exits zero.
  - **Setup:** token T is served at `/` inline, `/app.js`, `/api/config` (JSON), and in identical-content bundles `/a/vendor.js` and `/b/vendor.js`. Token T′ differs from T by one character, at `/other.js`. Token U is served only by a bundle on a second fixture server added as a scope host.
  - **Expected:** one T finding whose primary is `/` inline, with 4 typed secondary locations, in surface JSON and NDJSON. Scan JSON and NDJSON have the `and 4 more locations` payload and an evidence line that parses to the 4 locations. The SARIF physical location is the origin of the primary location and `message.text` carries the full set. T′ stays separate. U is `third_party` with surface severity High and scan severity Medium.
  - **Expected:** a legacy surface without the new keys loads, renders one location, and has `evidence` equal to the value.
  - **Stress witness:** 300 bundle URLs each serve the same 8 tokens and 2 unique ones. **Expected:** partial; retained cost by `cost()` ≤ 512 KiB; every retained value and location is real and complete; identities are unique; the retained set is identical at concurrency 1 and 8; all five outputs are ≤ 4 MiB. A unit test holds `ReuseCache` at ≤ `REUSE_BUDGET`, checks that a hit equals a fresh scan, that a partial scan is not cached, and that an over-budget rebind scans again.
- SLICE-7: `cargo test -p evocrawl --features secretscan --test secretscan_entropy` exits zero.
  - **Expected:** a named high-entropy custom value in JS and in JSON is reported as `entropy`, Tentative, Medium, `named_value` in all five formats. The same value unnamed gives no finding. No entropy finding is ever Firm.
  - **Expected:** the curated FP fixture gives ZERO findings of any provider. It holds a minified bundle, a base64 image data URI, a UUID, a git SHA, the AWS example key, a docs snippet, an ObjectId, a ULID, a CSRF token and an `integrity` attribute.
  - **Expected:** no secret payload or message contains `valid`, `live` or `active`, with value fields excluded. The partial entropy-run redaction is covered.
  - **Unit tests in `entropy.rs`** assert the exact `Reason`, so each fails if its rule is removed:
    - one per exclude term (`csrfToken`, `xsrf_token`, `nonceSecret`, `integrityToken`, `hashSecret`, `etagToken`, `uuidToken`, `requestToken`, and `tokenId` for the `id` suffix), each against a positive control `apiToken` with the same value giving `Candidate`;
    - one per shape;
    - one per placeholder term;
    - a `shannon` vector checked by hand.
- ENTROPY-FP: manual, outside the cargo gate, per CLAUDE.md. Judged on the crawl surface, which holds the findings the scan renders (coordinator decision: no `secrets` scan name is added to the frozen CLI files). With `T=<target dir>` and `O=/home/john/.local/state/claude-tmp/evocrawl/entropy-fp` (`mkdir -p $O`):
  - `cargo build -p evocrawl --release --features secretscan`
  - For each `<URL>,<name>` in `<JUICE_SHOP_URL>,juice-shop` and `<CRAWL_MAZE_URL>,maze`: `systemd-run --user --scope -q -p TasksMax=512 -p MemoryMax=16G -- timeout 900 sh -c 'ulimit -f 2097152; exec "$0" crawl "$1" --max-pages 2000 --crawl-timeout 600 -o "$2"' $T/release/evocrawl <URL> $O/<name>.surface.json`
  - Then: `jq -r '.secret_findings[]? | select(.provider=="entropy") | [.url, .source_kind, (.locations|length), (.value|length)] | @tsv' $O/<name>.surface.json`. This prints no values.
  - **Expected:** zero entropy hits on known-benign values. Each hit is listed in `docs/plans/secret-exposure-detection-v3/_work/evidence/entropy-fp.md` with its URL, kind, value length, and either the planted secret's name or "defect". The file never holds a value. Surfaces stay under `$O` and are deleted at task end.
- SLICE-4: `cargo test -p evocrawl --features secretscan --test secretscan_unavailable` exits zero. The body-less reload keeps `script-literals` and `entropy` `unavailable`; check 2 expects `entropy` `degraded` and `script-literals` `unavailable` (its fixture has no script).
- PRIOR-SECRET: each command exits zero with its files unchanged:
  - `cargo test -p evocrawl --features secretscan --test secretscan_tracer`
  - `cargo test -p evocrawl --features secretscan --test secretscan_providers --test secretscan_header_memory`
  - `cargo test -p evocrawl --features secretscan --test secretscan_capture --test secretscan_json_memory --test secretscan_crawl_memory`
  - `cargo test -p evocrawl --features secretscan,discover --test secretscan_scan_operations`
- LIB-UNIT: `cargo test -p evocrawl --features secretscan --lib` exits zero, and `cargo test -p evocrawl --features secretscan,jstier2_ts --lib` exits zero.
- DEFAULT-ISOLATION:
  - `cargo test -p evocrawl --test v18_cfg_coverage` exits zero.
  - `cargo test -p evocrawl --test secretscan_cfg_coverage` exits zero.
  - `diff <(cargo tree -p evocrawl -e no-dev) <(cargo tree -p evocrawl -e no-dev --features secretscan)` exits zero.
  - `cargo tree -p evocrawl -e no-dev | sed 's# (/[^)]*)##' | sha256sum` (checkout path stripped from the root line, so the value does not depend on where it is measured) equals `82e7627ba8da4d006a669683e78e4fc1689696fbc8d64580c281bd25bf573570`, its value at the phase base.
  - `scripts/banned-dep-gate.sh` exits zero.
  - The `git diff <phase base>` rule of body-coverage holds for `src/crawl.rs src/report.rs src/detect/mod.rs src/detect/sarif.rs src/lib.rs src/ladder.rs src/jsanalyze.rs tests/common/mod.rs`.
- RELEASE-BUILD: each exits zero:
  - `cargo build -p evocrawl --release`
  - `cargo build -p evocrawl --release --features secretscan`
  - `cargo build -p evocrawl --release --target x86_64-unknown-linux-musl`, then the same with `--features secretscan`.
  - After each musl build, `ldd $T/x86_64-unknown-linux-musl/release/evocrawl` prints `statically linked` and `file` reports `static-pie linked`.
- FEATURE-LINT: `cargo clippy --all-targets --features secretscan -- -D warnings -A clippy::manual_contains` exits zero.
- DEFAULT-SUITE: `cargo test -p evocrawl --no-fail-fast` exits zero without enabling secretscan.
- SECURITY-LE: an independent static security review receipt for the current revision, before phase completion. It covers:
  - the literal visitor and child-process `Parsed.secret` transport (hostile nesting, caps, no value in a log, error or `Debug`);
  - the JSON key classification and offset handling;
  - fingerprint merge (no distinct credentials collapse, order-independent admission, no raw value used as a key);
  - reuse (no body retained, the collision argument, a hit never omits a location);
  - per-location redaction and the evidence-line encoding;
  - entropy gating against benign shapes and excluded names;
  - Tentative only for entropy;
  - no new egress or liveness wording.

Body-coverage Nits from `triage-2.md` are fixed only where this phase touches the same code; the rest are listed at delivery. The phase review treats these as blocking defects:
- two credentials that differ in provider or value merged into one finding;
- a served location dropped without the partial flag, or omitted because of a content hit;
- an entropy finding that is Firm, or that is reported for an excluded name, a benign shape or a placeholder;
- any `script-literals` or `entropy` row other than `unavailable` on a surface without a recorded scan;
- any change to default-build output.
