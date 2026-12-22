# Detector contracts

## Overview

The detector layer defines the assessment interface and the report formats that carry findings and coverage.

## Interface

- `Detector` takes a frozen surface for candidate extraction and returns findings through its asynchronous assessment interface. `DetectorRegistry` holds named detector instances. [mod.rs:Detector] [mod.rs:DetectorRegistry]
- `Finding` carries classification, severity, confidence and evidence. `ScanReport` carries the surface, findings and coverage. `to_sarif` converts a report into a SARIF value. [findings.rs:Finding] [mod.rs:ScanReport] [sarif.rs:to_sarif]
- With `secretscan`, `ScanReport::redact_secret_locations` withholds every location, label and text in the report's surface and in its discovered operations, discovery links and gRPC-Web mutation endpoints that holds a reported credential or key text. The scan command calls it once, after the detectors, the out-of-band drain and the post-scan attachments, and before any output format is written. [mod.rs:redact_secret_locations] [main.rs:scan]
- [Authentication-related detectors](./authvuln/README.md)
- [Business invariants](./bizlogic/README.md)
- [HTTP/2 observations](./h2desync/README.md)
- [Injection assessment support](./inject/README.md)
- [Workflow declarations and evidence](./multistep/README.md)
- [Concurrency assessment evidence](./race/README.md)

## Invariants

- Registry insertion preserves registration order. [mod.rs:register]
- The detector interface requires network effects to pass through the shared harness, which owns scope, budget and rate checks. [mod.rs:Detector]
- Empty relation coverage and feature-enabled family coverage are omitted from the serialized report. [mod.rs:ScanReport]
- With `secretscan` enabled, exposed-credential scan findings keep the value in serialized evidence and redact it in `Debug` output. [mod.rs:secret_finding_to_finding] [findings.rs:Finding]
- `redact_secret_locations` runs after the detectors, so detectors still send to the real operation URLs. A second call leaves an already redacted report unchanged, and secret findings keep their reported value. Detector evidence in `findings`, fidelity labels and coverage notes is not rewritten. Text fields (discovery evidence and identifiers) use the page-text rule for `%`; locations use the location rule. [mod.rs:redact_secret_locations] [secretscan/mod.rs:redact_text]

## Side Effects

- Registry registration appends an entry in memory. The NDJSON writer emits the surface, findings, and coverage to the supplied writer. Optional records include adapter capabilities with `proto`, family coverage with `inject`, discovered operations, links, and discovery coverage with `discover`, and per-endpoint gRPC-Web mutation status with `proto-grpcweb-mutate`. [mod.rs:register] [mod.rs:write_ndjson]
- `redact_secret_locations` rewrites the report in memory: it replaces a sensitive string with `https://redacted.invalid/`, and sets a discovered operation's `inferred_schema` to `None` when it holds a credential. [mod.rs:redact_secret_locations]

## Verification

- Run `cargo test` from the repository root.
- Run `cargo test --features secretscan,discover --test secretscan_scan_operations`; it checks that operations added during a scan carry no reported credential in JSON, NDJSON or SARIF, that the real operation URLs were still requested, and that a second redaction changes nothing.
