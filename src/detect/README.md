# Detector contracts

## Overview

The detector layer defines the assessment interface and the report formats that carry findings and coverage.

## Interface

- `Detector` takes a frozen surface for candidate extraction and returns findings through its asynchronous assessment interface. Its `after_candidates` method runs one pass over the whole surface, with at most the given number of requests; the default does nothing, and `XssDetector` runs its stored pass there. Its `may_change_account` method (default false, true for `MassAssignmentDetector` and `EnumRoleDetector`) says that its work can change the scan's own account. Its `untested` method returns one line with the count and reasons of the fields it could not test (and of what that pass left out), or `None`. `DetectorRegistry` holds named detector instances, and `names` lists them in registration order. [mod.rs:Detector] [mod.rs:DetectorRegistry]
- `Finding` carries classification, severity, confidence and evidence. `ScanReport` carries the surface, findings, coverage and `notes` (the `untested` lines). `to_sarif` converts a report into a SARIF value. [findings.rs:Finding] [mod.rs:ScanReport] [sarif.rs:to_sarif]
- `HarnessResult` holds the answer to one request. `end` says how the body ended (`Complete`, `TooLarge`, `Broken` or `TimedOut`). `Skipped` judges one send result and counts what was not tested, by reason. [harness.rs:HarnessResult] [harness.rs:BodyEnd] [findings.rs:Skipped]
- `render_passive_surface` builds a report from the surface alone, with no request. The scan command uses it when the seed address of the surface was withheld. [mod.rs:render_passive_surface] [main.rs:main]
- With `secretscan`, `ScanReport::redact_secret_locations` withholds each string that holds a reported credential or key text: in the report's surface, discovered operations, discovery links, gRPC-Web mutation rows, notes, coverage notes and fidelity endpoints, and in the fields of other detectors' findings except `evidence`. On a partial surface it withholds these strings whether or not they hold one. The scan command calls it once, after the detectors, the out-of-band drain and the post-scan attachments, and before any output format is written. [mod.rs:redact_secret_locations] [main.rs:main]
- `body_skeleton` builds a JSON request body from a learned or described schema, with EvoCrawl's own values (unique to a write when asked), bounded in size, and without the fields that could change the scan's own account, grant rights or name another record unless the schema requires them. `mass-assignment` and the bizlogic families use it. [skeleton.rs:body_skeleton]
- [Authentication-related detectors](./authvuln/README.md)
- [Business invariants](./bizlogic/README.md)
- [HTTP/2 observations](./h2desync/README.md)
- [Injection assessment support](./inject/README.md)
- [Workflow declarations and evidence](./multistep/README.md)
- [Concurrency assessment evidence](./race/README.md)

## Invariants

- Registry insertion preserves registration order. [mod.rs:register]
- The detector interface requires network effects to pass through the shared harness, which owns scope, budget and rate checks. [mod.rs:Detector]
- A gate refusal (scope, method, destructive URL or budget) means that no request left. A body that did not end `Complete` is empty and must not be read as an answer without the text looked for. [harness.rs:HarnessError] [harness.rs:HarnessResult]
- A failed request or a detector error for one candidate is logged and the scan continues. [mod.rs:run_scan]
- A marker in a redirect, or in an answer whose content type a browser does not render as markup, is at most Tentative, in the reflected and the stored pass. [xss.rs:rendered]
- `MARKING_DETECTORS` names the detectors whose writes carry the characters of the scan; `scan` prints them when one is selected. [findings.rs:MARKING_DETECTORS] [main.rs:main]
- `run_scan` calls `after_candidates` of each detector, in registration order, when all candidates of all detectors are done, or before the first detector whose `may_change_account` is true; then each pass may spend half of the remaining budget, rounded down. It reads `untested` when a detector has done both parts, in registration order. [mod.rs:run_scan] [mod.rs:after_candidates_passes]
- The SARIF fingerprint of a finding is made from its kind, method, endpoint and parameter. An `idor` finding whose check was not made or gave no usable answer gets its own fingerprint, and so does a stored-XSS finding (kind `xss`, evidence starting with `stored xss`). [sarif.rs:fingerprint]
- Empty notes, relation coverage and feature-enabled family coverage are omitted from the serialized report. [mod.rs:ScanReport]
- With `secretscan` enabled, exposed-credential scan findings keep the value in serialized evidence and redact it in `Debug` output. A credential with secondary locations has `payload` `<provider> credential in <primary source> and N more location(s)` and `evidence` `<value>`, a newline and `also served at: ` followed by the compact JSON array of the secondary locations (url, source kind, and context or third-party flag when set); the same text is the evidence of the NDJSON record and of the SARIF message, whose physical location stays the safe primary one. A single location keeps the value as the whole evidence. Findings sort by severity, then by the context rank of the primary location. A credential served only by third-party bundles is one severity step lower in the scan (Critical, High, Medium to High, Medium, Low); the surface keeps the provider severity. [mod.rs:secret_finding_to_finding] [mod.rs:secret_findings_by_severity] [findings.rs:Finding]
- With `secretscan` enabled, `ScanReport.secret_coverage` is the 18-row coverage table of the passive secret scan. It is written as `secret_coverage_table` in JSON (the scalar `secret_coverage` of the flattened surface keeps its own key), as one `kind: "secret_coverage"` record per row in NDJSON after the `note` records, and as the run property `evocrawl/secret_coverage_table` in SARIF. A surface that records no scanned body (`secret_scanned_bodies` is 0 or absent: a feature-off crawl, an older surface, a hand-built one, or a crawl whose only eligible bodies were rejected) reports every provider row and `entropy` `unavailable` in every format, never `supported`, `degraded` or `not_observed`. The `script-literals` row does not depend on the scanned bodies: it is `supported` when the surface records a read script (`secret_literal_scripts` above 0) and `unavailable` otherwise. `entropy` is `degraded` once a body scan is recorded. `secret_literal_incomplete` gives the `script-literals` and `entropy` rows the partial note without touching the provider rows. [mod.rs:run_scan] [mod.rs:render_passive_surface] [secretscan/mod.rs:secret_coverage]
- `redact_secret_locations` runs after the detectors, so detectors still send to the real operation URLs. A second call leaves an already redacted report unchanged, and secret findings keep their reported value. The `evidence` of other detectors, fidelity labels, statuses and family names are not rewritten; a coverage note that holds a credential is replaced whole. When the method, address, headers or body of a finding's request changed, its `curl` line is replaced whole. Text fields (discovery evidence and identifiers) use the page-text rule for `%`; locations use the location rule; fields of findings and notes are compared in every percent-decoded form. [mod.rs:redact_secret_locations] [secretscan/mod.rs:redact_text] [secretscan/mod.rs:redact_field]
- With `secretscan` enabled, `run_scan` skips a candidate whose address was withheld, and its warning about a failed candidate names neither the address nor the error text. [mod.rs:run_scan]

## Side Effects

- The stored pass of `XssDetector` leaves marker elements on the target: in GET fields, and in write fields with `allow_destructive`. [xss.rs:stored_pass]
- Registry registration appends an entry in memory. The NDJSON writer emits the surface, findings, notes and coverage to the supplied writer; a secret finding also has `finding_kind`. SARIF carries the notes as tool execution notifications, and a scalar secret coverage other than `complete` as the run property `evocrawl/secret_coverage`. Optional records include adapter capabilities with `proto`, family coverage with `inject`, discovered operations, links, and discovery coverage with `discover`, and per-endpoint gRPC-Web mutation status with `proto-grpcweb-mutate`. [mod.rs:register] [mod.rs:write_ndjson] [sarif.rs:to_sarif]
- `redact_secret_locations` rewrites the report in memory: it replaces a sensitive string with `https://redacted.invalid/`, and sets a discovered operation's `inferred_schema` to `None` when it holds a credential. [mod.rs:redact_secret_locations]

## Verification

- Run `cargo test` from the repository root.
- Run `cargo test --features secretscan,discover --test secretscan_scan_operations`; it checks that operations added during a scan carry no reported credential in JSON, NDJSON or SARIF, that the real operation URLs were still requested, and that a second redaction changes nothing.
