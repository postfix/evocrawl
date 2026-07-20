# Security Review — v10.0 (New protocol families: SOAP/WSDL + gRPC-Web + AsyncAPI)

**Reviewer role:** security-engineer (independent pass — fresh reviewer subagent, not the build context).
**Date:** 2026-07-20. **Scope:** the three new adapters (`src/protocol/{soap,grpcweb,asyncapi}.rs`), the
new Harness doors (`ws_send` reuse, `inject_proto`/`inject_json`, `observe`), the v10 send-monopoly scan
extension, the capability-table serialization, the Cargo feature graph, and `tests/v10_parse_safety.rs`.
**Verdict: PASS** — no Critical/High/Medium. 2 Info (both **fixed at close**, `cc19e1e`).

## Method
Source re-read of the three adapters' parse + egress paths end-to-end; the milestone diff by commit
(`c8225c3`, `a8954a8`, `db7f77b`, `fac926a`, `d0baeb4`); grep-level taint over `src/protocol/**`;
targeted runs (`v10_parse_safety` 3/3, `soap_integration` 8/8, `protocol_output` 6/6, banned-dep tree
scan over the trio features); an empirical YAML-bomb proof against serde_norway 0.9.42 in a scratch
crate (outside the repo).

## Explicit answers (the five review targets)

1. **Send-monopoly bypass — NONE real.** reqwest/WS/hyper/TcpStream tokens in `src/protocol/**` exist
   only inside the six `cfg(test-bypass)` `_bypass_direct_send` controls; the scan passes by default and
   FIRES under `test-bypass`. Residual evasion class (a brand-new pure-Rust client crate) is compensated
   by the banned-dep, nm cfg-coverage, and byte-unchanged-default gates.
2. **XXE / framing / YAML — nothing reachable from target bytes.** soap.rs parses via quick-xml events
   only (DocType/GeneralRef inert; attr `normalized_value` resolves only the 5 predefined entities,
   depth=1, non-recursive; `MAX_WSDL_ELEMENTS`=100k + 10MiB body cap; SEC-11 negative control 8/8).
   grpcweb.rs `parse_frames` is bounds-checked (`checked_add`, bail-on-overrun). asyncapi.rs YAML bombs
   bounded — serde_norway caps alias jumps at events×100 + recursion depth 128 (empirically: fanout-3
   bombs error "repetition limit exceeded" from 8 levels); no external `$ref` is ever fetched
   (`ref_leaf` is local-only).
3. **Out-of-scope fetch — NONE.** Every egress (`observe`/`ws_send`/`inject_json`/`inject_proto`)
   applies gate-1 scope against `ScanConfig.scope` (the target scope, not derived) before any send;
   WSDL `soap:address`, AsyncAPI channel addresses, and operator URLs that are off-scope are neutrally
   denied. No WSDL `import`/`schemaLocation` or AsyncAPI `$ref` chasing exists.
4. **Honesty — claims match code.** grpcweb import=Degraded (no field decode anywhere), broker bindings
   per-channel Unavailable with `exercise` returning empty (never sent), mutate=PolicyBlocked,
   feature-off adapters report Unavailable rows, all-rows-render test passes (`protocol_output` 6/6).
5. **Credential/data hygiene — clean.** New surface types carry doc metadata only;
   `ProtocolObservation` bodies never reach reports; adapters emit no findings; `build_repr_request`
   redacts auth; v10's retained headers (`grpc-status`/`grpc-message`) are target-controlled
   non-credentials.

## Findings (2 Info — both fixed at close)

- **Info-1 (fixed `cc19e1e`):** relative AsyncAPI channel addresses (e.g. `user/signedup`) were folded
  into `ws_endpoints` as non-URL rows (surface pollution; security-neutral — `ws_send` `Url::parse`
  fails → neutral empty; full ws:// URLs are scope-gated). Fix: absolute-URL-only fold
  (`is_absolute_url` guard); relative channels stay honest on `asyncapi_channels`. Behavior test:
  `relative_channel_address_not_folded_as_url`.
- **Info-2 (fixed `cc19e1e`):** explicit `--soap-wsdl`/`--asyncapi-doc` fetch/parse failures were
  silently swallowed (indistinguishable from "doc had no ops"). Fix: `tracing::warn!` on the explicit
  operator URL failing (matches the OAST-init warn convention; neutral-egress semantics unchanged).

## Notes carried (accepted, not findings)

- The send-monopoly scan is a heuristic token-based source-scan; the nm cfg-coverage + banned-dep +
  byte-unchanged gates are the compensating controls for a sufficiently obfuscated direct client.
- The accepted v10 scope boundary (mutate=PolicyBlocked — no SOAP-envelope/protobuf-field injection,
  [RT:detect-fold]) is coherent: `Locus::ProtoBody` is handled explicitly in every detect-family match
  arm (param name only), not a hidden gap.
