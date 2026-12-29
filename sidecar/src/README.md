# Browser worker process

## Overview

The optional browser worker owns its browser process and exchanges results with the core over standard I/O. [main.rs:main] [main.rs:Driver]

## Interface

- The binary reads newline-delimited `SidecarRequest` JSON and emits newline-delimited `SidecarResponse` JSON. [main.rs:main] [main.rs:write_line]

## Invariants

- Blank input lines are ignored. Malformed JSON produces an error response and the input loop continues. [main.rs:main] [main.rs:err_resp]
- The request policy rejects local-file access and enforces the configured host and destructive-request restrictions. [main.rs:url_allowed]

## Side Effects

- The worker launches the browser lazily, reuses it across requests, and closes it at input EOF. [main.rs:main] [main.rs:Driver::launch]
- The response writer appends a newline and flushes each response. [main.rs:write_line]

## Verification

- Run `cargo test -p evocrawl-sidecar` from the workspace root.
