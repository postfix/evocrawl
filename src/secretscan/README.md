# Exposed credential scanning

## Overview

Analyzes supplied text for potential exposed credentials under the optional `secretscan` feature.

## Interface

- `scan_body` accepts text, its source URL, and a `SourceKind`. It returns `SecretFinding` records with source metadata and a `SecretValue`. [mod.rs:scan_body] [mod.rs:SecretFinding]

## Invariants

- Findings are based on pattern matches. `SecretValue` redacts its contents in debug output and serializes the underlying value verbatim. [mod.rs:find_github_pats] [mod.rs:SecretValue]

## Side Effects

- None. `scan_body` processes the supplied text in memory. [mod.rs:scan_body]

## Verification

Run `cargo test --lib --features secretscan secretscan::` from the repository root.
