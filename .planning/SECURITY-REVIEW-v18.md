---
author: security-engineer
responsible: security-engineer
milestone: v18.0
phase: v18.0-close
status: complete
parent_artifacts:
  - .planning/REQUIREMENTS.md
  - .planning/ROADMAP.md
  - .planning/phases/101..106/SUMMARY.md
  - .planning/SECURITY-REVIEW-v17.md
---

# Security Review: EvoCrawl v18.0 — gRPC completion (native-h2 reflection, FDS import, protobuf mutation)

**Verdict: GAPS_FOUND** — the milestone's load-bearing safety spine holds (one gated send authority,
gate-chain-before-connect, SEC-02 value redaction, byte-unchanged default, panic-free untrusted-input
parsing), but the NEW native-h2 second egress socket ships **one Medium** availability gap (unbounded
response accumulation + no timeout on attacker-controlled reflection responses — a regression from the
codebase's own `MAX_INJECTION_BODY_BYTES` cap) and **one Low** defense-in-depth gap (the caller-scope
`h2grpc` token-ban is evadable via an alias/re-export through an exempt file). Neither compromises
confidentiality/integrity, neither is a live bypass, and both are confined to the OFF-by-default
`proto-h2-reflect` graph. Reviewed at HEAD `194f277`.

> **Provenance note.** Performed by an **independent security-engineer subagent (`SecReviewV18`)** that
> did NOT build v18.0, reading the real code at HEAD `194f277` (not the phase SUMMARYs). Grounding tier:
> **HIGH (source-verified)** — every load-bearing claim rests on source I read inline; the DoS finding is
> traced from the transport drain loop to the codebase's existing anti-exhaustion invariant it diverges
> from.

## Scope

v18.0 (phases 101–106) completes the gRPC story with three OFF-by-default legs. Reviewed surface:

- **Leg 1 — native-h2 gRPC server-reflection transport** (`src/transport/h2grpc.rs`, `proto-h2-reflect`):
  the tonic-free raw `h2 0.4` client — a SECOND physical egress socket living OUTSIDE `src/detect/**`,
  reached ONLY through the gated read door `Harness::inject_h2_reflect` (`src/detect/harness.rs`).
  `reflect` / `reflect_with_config` / `reflect_once` (single-request-then-half-close
  `ServerReflectionInfo` over `application/grpc`, v1→v1alpha fallback); `grpc_frame` / `grpc_unframe` /
  `grpc_status_of`.
- **Leg 2 — local FileDescriptorSet import** (`src/protocol/grpcweb_import.rs`, `--grpc-descriptor`,
  `proto-grpcweb-import`): `descriptor_pool_from_bytes` / `extract_file_descriptor_protos` over the v17
  bounds-checked wire readers + `DescriptorPool::decode`; the `main.rs` file-read + `with_reflect_pools`
  carrier fold (`src/protocol/grpcweb.rs`).
- **Leg 3 — protobuf-body mutation/fuzzing family** (`src/detect/grpcweb_mutate.rs`,
  `proto-grpcweb-mutate`): the ChaCha-seeded strategy engine (`plan_mutations`, typed `try_set_field` +
  raw-wire), the three oracles (injection / mass-assignment / robustness), the transient response reader
  (`response_search_text` / `witness_privileged`), the `send`/`scan_endpoint`/`run` orchestration through
  `Harness::inject_proto_metered`, and the SEC-02 finding builders.
- **The gated door + gate chain** (`src/detect/harness.rs`): `inject_h2_reflect`, the shared
  `inject_as_gated` chain, `inject_proto_metered`.
- **Machine-enforcement** (`tests/sec_regression.rs`, `tests/h2desync_no_smuggle.rs`): the
  `src/transport/**` send-monopoly coverage extension, the bare-`h2grpc` caller-scope ban, the
  `no_smuggle` negative companion clause, each with its `test-bypass` firing control.
- **Default-graph integrity** (`Cargo.toml`, `src/lib.rs`): the `proto-h2-reflect` optional-`h2` delta.

## Methodology & grounding tier

Read the discipline (`skill://anvil-security-review`, the noninterference/taint lens), the v17 baseline,
and the whole v18 surface at HEAD. Enumerated v18's NEW trust boundaries — a SECOND physical egress
socket fed attacker-controlled reflection-response bytes; a new anonymous gated read door; a destructive
mutation family sending operator-authored payloads; an operator-supplied descriptor file — and traced
each source→sink for a missing gate, an ungated egress, a value leak, an unbounded allocation, or a
panic on hostile input. **Grounding tier: HIGH (source-verified)** — the gate chain, the transport drain
loop, the `read_capped_body`/`MAX_INJECTION_BODY_BYTES` contrast, the SEC-02 finding builders, the seed
determinism, and the enforcement scans were read directly at HEAD `194f277`.

## Findings

Two findings (1 Medium, 1 Low). The safety invariants below all hold.

### MED-01 — Unbounded native-h2 reflection response buffer + no timeout (DoS on hostile target)

**Severity: Medium** (availability; attacker-controlled network input; regression from an explicit
codebase invariant). **Evidence:** `src/transport/h2grpc.rs:177-182`.

```rust
let mut buf = Vec::new();
while let Some(chunk) = recv.data().await {
    let chunk = chunk?;
    let _ = recv.flow_control().release_capacity(chunk.len()); // replenishes the h2 window
    buf.extend_from_slice(&chunk);                              // no cap
}
```

`reflect_once` drains the response DATA into `buf` with **no size cap**, and actively calls
`release_capacity(chunk.len())` on every chunk — which replenishes the h2 stream flow-control window, so
the peer is never back-pressured into stalling. A hostile or compromised gRPC reflection endpoint (the
untrusted party a DAST tool is pointed at by design) can therefore stream unbounded DATA frames and force
unbounded heap allocation, OOM-crashing the scan. There is additionally **no `tokio::time::timeout`**
anywhere in the transport — `TcpStream::connect`, the TLS `connect`, `h2::client::handshake`, the
`send_request`, the drain loop, and `recv.trailers().await` are all bare `.await?` — so a slow-loris
trickle hangs the scan indefinitely (the reqwest clients all set `.timeout(30s)`; the walled socket
inherits none of it).

This is a **patch-introduced regression from the codebase's own anti-exhaustion invariant**: every
reqwest-based door routes its response through `read_capped_body`, bounded by
`MAX_INJECTION_BODY_BYTES = 10 MiB` and documented (`src/detect/harness.rs:1963-1966`) as *"a hostile
in-scope target cannot force unbounded allocation via an oversized … response."* The v17 grpc-web-text
reflection path used exactly that capped door; the v18 native-h2 path bypasses it.

**Recommendation:** cap `buf` (mirror `MAX_INJECTION_BODY_BYTES`), breaking/erroring to an honest
`Degraded` when the cap is exceeded, and wrap the whole `reflect`/`reflect_once` round-trip in a
`tokio::time::timeout` sourced from the harness config `timeout_secs`. Add a net-free loopback fixture
whose fake server streams past the cap and assert the scan returns `Degraded` (not OOM/hang).

### LOW-01 — Caller-scope `h2grpc` ban evadable via alias/re-export through an exempt file

**Severity: Low** (defense-in-depth gap in a load-bearing static guard; no live bypass). **Evidence:**
`tests/sec_regression.rs:1562-1593` (`h2grpc_caller_scope_no_bare_identifier_outside_door_and_transport`,
`v18_scan_tokens(p, &["h2grpc"])`).

The control that keeps the second egress socket reachable ONLY through the gated `inject_h2_reflect` door
is a **literal-substring scan for the bare identifier `h2grpc`**, exempting the files
{`src/detect/harness.rs`, `src/transport/**`}. Because the exemption is file-scoped and the match is on
the token text, a re-export placed in an exempt file evades it: e.g.
`pub use h2grpc::reflect as recon;` in `src/transport/mod.rs` (exempt) lets any non-exempt file call
`crate::transport::recon(..)` and reach the raw h2 socket — **bypassing the harness door and its entire
gate chain (scope→destructive-URL→budget→rate)** — without ever writing the token `h2grpc`. The
transport's `reflect`/`reflect_with_config` fns are `pub` and crate-reachable under the feature, so the
token ban is the sole thing preventing a direct, ungated call. No such alias exists at HEAD (the door is
the only caller and returns a NON-transport `ServerReflectionResponse`), so this is a robustness gap in
the guard, not a shipped vulnerability.

**Recommendation:** additionally ban `pub use` / `as` re-exports of the transport's public reflect
entrypoints within the exempt files, OR replace the token ban with a positive assertion that the
transport's `reflect*` symbols are referenced only from `inject_h2_reflect` (an nm/callgraph check). Same
class as the accepted v17 Info-01 harness scan-parity gap.

### Security invariants — all upheld (evidence at HEAD 194f277)

1. **The second egress is reachable ONLY through the gated door; the door runs the FULL chain BEFORE any
   socket connect — UPHELD.** `inject_h2_reflect` (`harness.rs:719-750`) runs gate 1 scope
   (`in_scope(&base_url)`), gate 2 SKIPPED (reflection is a read, mirroring `inject_proto_read`), gate 3
   destructive-URL (`is_destructive`), gate 4 budget (`try_spend`), gate 5 rate (`rate_limiter.wait`) —
   and ONLY THEN calls `crate::transport::h2grpc::reflect(&base_url, service)`. A gate denial returns
   `Err(HarnessError)` with **no socket opened**. The transport is `pub mod transport` gated
   `#[cfg(feature="proto-h2-reflect")]` (`lib.rs:76-77`) and lives outside `src/detect/**`; the door
   returns a decoded `ServerReflectionResponse` (owned bytes / names), **never an `h2` `SendStream` /
   `Connection` handle** — so no transport handle leaks to a caller. The `src/transport/**`
   send-monopoly coverage (`sec_regression.rs:1506-1552`) + the caller-scope ban
   (`:1562-1593`, but see LOW-01) + the `no_smuggle` negative companion
   (`h2desync_no_smuggle.rs:185-195`, banning `arbitrary_path`/`request_body(`/`second_rpc`/
   `send_trailers(`) machine-enforce the wall, each with a `test-bypass` firing control.

2. **The transport connects ONLY to the gate-approved authority; no redirect/alt-svc/host-header
   following — UPHELD.** `reflect_once` (`h2grpc.rs`) derives host/port from the SAME `base_url` the door
   scope-checked (`authority.host_str()` / `port_or_known_default().unwrap_or(443)`), forces `https`
   scheme via `tokio_rustls::TlsConnector`, sets the rustls `ServerName` to that same host, and builds
   the `:path` from a FIXED reflection template (`/grpc.reflection.{v1|v1alpha}.ServerReflection/…`) —
   **never an operator-chosen path**. It issues exactly ONE `send_request` + ONE `send_data(.., end=true)`
   half-close, spawns the connection driver, and issues **no second RPC**; the `h2` client performs no
   HTTP redirect following. Production TLS is built from `fetch::rustls_config()` (webpki roots, cert
   verification on); ALPN is pinned to `h2` only.

3. **Recon is anonymous, read-only — UPHELD.** `inject_h2_reflect` takes **no `Identity`** — the raw h2
   socket carries no seed credentials (harness.rs:714-723 doc + signature). The request is a pure
   `ServerReflectionRequest` (`FileContainingSymbol`), a read the protocol overloads onto a stream; no
   state-changing semantics are exercised, and gate 2 skip is confined to this read (the destructive
   mutation family uses the SEPARATE gate-2-enforced `inject_proto_metered`).

4. **Mutation family — every send rides the destructive-gated door; `PolicyBlocked` without
   `--allow-destructive` — UPHELD.** The ONLY egress in `grpcweb_mutate.rs` is `send`
   (`:717-734`) → `harness.inject_proto_metered(harness.owner(), …)`, which calls
   `inject_as_gated(.., enforce_method_gate=true, Some(enum_budget))` (`harness.rs:792`) — a POST, so
   gate 2 denies without `--allow-destructive` (`MethodDenied` ⇒ `Sent::GateDenied` ⇒ endpoint
   `PolicyBlocked`, **no byte leaves**). No `reqwest`/`TcpStream`/raw-h2 token anywhere in the module
   (`no_smuggle` untouched). Payloads are bounded: `OVERSIZED_CAP = 4096` (`:103,351`), a reserved
   `MUTATE_BUDGET = 128` `EnumBudget` partition (`:99,753`) that never starves the shared detect budget,
   and one-shot per strategy.

5. **SEC-02 decoded-VALUE redaction — UPHELD.** Decoded response field VALUES are read TRANSIENTLY only:
   `response_search_text`/`append_string_values`/`witness_privileged` build a local search string / a
   boolean and are DROPPED by the caller — they never reach a `Finding`. Every `classify_*` builder
   (`:908-1060`) populates `evidence`/`payload`/`param` from schema NAMES (`service`/`method`/`m.field`),
   the ENGINE LABEL or OUR computed product marker (`m.payload`), the `grpc-status` code, and a boolean
   verdict; `request` is `res.request` (our own injected representation) — **no decoded value path
   reaches evidence/payload/params**. Evidence strings are additionally `.take(240)`-capped.

6. **Seeded determinism — UPHELD.** `plan_mutations` uses `ChaCha8Rng::seed_from_u64(seed)`
   (`:303`) — no `OsRng`/`thread_rng`/entropy leak; the SSTI operands/markers and all frames are a pure
   function of the seed (`DEFAULT_SEED = 0x4D555433`). `rand`/`rand_chacha` are default-graph crates, so
   zero crate is added to the mutate graph.

7. **Untrusted-input parsing panic-free / bounds-checked / fail-safe — UPHELD.** `grpc_unframe`
   (`h2grpc.rs`) guards `buf.len() < 5` then reads via `buf.get(5..5usize.checked_add(len)?)` — no
   index-panic, no over-read; the decode is `grpc_unframe(&buf).and_then(decode_server_reflection_response)
   .unwrap_or_default()` (fail-safe empty ⇒ honest `Degraded`, never a fabricated schema).
   `grpc_status_of` is `.parse::<i64>().ok()`. The FDS import (`grpcweb_import.rs`) walks field 1 via the
   v17 bounds-checked `read_tag`/`read_len_payload`/`skip_field` primitives, stopping on any malformed
   field and feeding whatever was extracted to the single `DescriptorPool::decode` chokepoint (which
   rejects an unresolvable set). The mutation typed path uses `try_set_field` and handles `SetFieldError`
   — **never `.unwrap`**. (Caveat: the MED-01 unbounded `buf` growth precedes this fail-safe decode, so
   the parser's safety does not bound total memory — see MED-01.)

8. **Descriptor import is local-file read only; no egress/traversal boundary crossed — UPHELD.**
   `--grpc-descriptor` paths are read with `std::fs::read(path)` in `main.rs:544-551` (local, no network);
   `descriptor_pool_from_bytes` is pure. The path is OPERATOR-supplied on their own host — no privilege
   boundary is crossed (the operator running the CLI is the trusted party), so path/symlink "traversal"
   is not a threat here (the operator can already read their own files). The one honest caveat: an
   operator pointing `--grpc-descriptor` at a huge/deeply-nested `.pb` self-inflicts an unbounded
   `std::fs::read` + `DescriptorPool::decode` cost — accepted as operator-controlled, not attacker-driven.

9. **Byte-unchanged default / no default-graph leakage — UPHELD.** `pub mod transport` is
   `#[cfg(feature="proto-h2-reflect")]` (`lib.rs:76`); `h2` is `optional`, pulled ONLY by
   `proto-h2-reflect = ["proto-grpcweb-reflect","dep:h2","dep:bytes","dep:tokio-rustls"]`
   (`Cargo.toml:44,313`); `bytes`/`tokio-rustls` are already in the default `-e no-dev` graph so they add
   zero there; `proto-grpcweb-import`/`proto-grpcweb-mutate` compose `reflect + discover` with zero new
   crate. The disclosed honesty delta (h2 is a NEWLY-compiled crate, but ONLY in the `proto-h2-reflect`
   graph) is stated in `Cargo.toml:304-306`. The keystone `a7753795…` sha + nm cfg-coverage gates
   (per the phase records) enforce it.

10. **Honesty — no capability claimed beyond code — UPHELD.** The native-h2 lift returns `None` unless
    `resp.file_descriptor_protos` is non-empty (`grpcweb.rs:521-524`); both-UNIMPLEMENTED ⇒ empty ⇒
    `Degraded`; the STATIC `import`/`mutate` §9.3 rows keep their honest `Degraded`/`PolicyBlocked`
    ceilings while the RUNTIME per-endpoint/per-family axes carry the lifts. No fabricated `viable`.

## Per-invariant confirmation table

| Invariant | Status | Primary evidence (HEAD 194f277) |
|---|---|---|
| **Second socket gated-door-only; full chain before connect; no handle leak** | UPHELD | `inject_h2_reflect` scope→skip-method→destructive→budget→rate then `reflect` (`harness.rs:719-750`); returns `ServerReflectionResponse`; `transport/**` monopoly + caller-scope + `no_smuggle` scans |
| **Connect only gate-approved authority; no redirect/alt-svc/host-header** | UPHELD | `reflect_once` derives host/port from scope-checked `base_url`, fixed `:path`, one RPC, no redirect (`h2grpc.rs`) |
| **Recon anonymous read-only** | UPHELD | door takes no `Identity`; pure `ServerReflectionRequest` |
| **Mutation all sends destructive-gated; PolicyBlocked w/o flag; bounded** | UPHELD | sole egress `inject_proto_metered` (gate-2 enforced) (`grpcweb_mutate.rs:717-734`); `OVERSIZED_CAP`/`MUTATE_BUDGET` |
| **SEC-02 decoded VALUES never leave** | UPHELD | transient readers dropped; `classify_*` = names+label+status+own-payload only (`:908-1060`) |
| **Seeded determinism (no entropy leak)** | UPHELD | `ChaCha8Rng::seed_from_u64(seed)` (`:303`); no OsRng |
| **Untrusted-parse panic-free/bounded/fail-safe** | UPHELD (see MED-01 for memory bound) | `grpc_unframe` `.get()?`+`checked_add`; `.unwrap_or_default()`; import v17 primitives |
| **Import local-read-only; no egress/traversal boundary** | UPHELD | `std::fs::read` (`main.rs:544-551`); pure shim |
| **Byte-unchanged default / no default-graph leak** | UPHELD | `#[cfg(proto-h2-reflect)] pub mod transport`; `h2` optional (`Cargo.toml:44,313`) |
| **Response allocation bounded on hostile target** | **GAP (MED-01)** | `h2grpc.rs:177-182` uncapped `buf` + `release_capacity`; no timeout; vs `MAX_INJECTION_BODY_BYTES` (`harness.rs:1963-1966`) |
| **Second-socket wall machine-enforced (not evadable)** | **GAP (LOW-01)** | bare-token `h2grpc` ban evadable via alias in exempt file (`sec_regression.rs:1562-1593`) |

## Verdict

**GAPS_FOUND.** v18.0 completes the gRPC story without breaking the safety spine: the native-h2 second
egress socket is reachable ONLY through the gated `inject_h2_reflect` read door, which runs the full
scope→(skip-method)→destructive-URL→budget→rate chain BEFORE any connect, connects ONLY to the
scope-approved authority over a fixed reflection path with one request-then-half-close (no redirect, no
second RPC, no operator-chosen path), stays anonymous/read-only, and returns a NON-transport type so no
`SendStream`/`Connection` handle leaks. The mutation family routes every send through the existing
destructive-gated `inject_proto_metered` door (`PolicyBlocked` without `--allow-destructive`, bounded and
ChaCha-seeded-deterministic), and SEC-02 keeps decoded response VALUES out of every finding/evidence/param.
Descriptor import is a pure local-file read with no egress. The default binary is byte-unchanged and no
v18 code leaks into the default graph.

Two gaps keep this from a clean pass. **MED-01** is the material one: the walled native-h2 transport
drains the reflection response into an **uncapped buffer while actively replenishing the h2 flow-control
window, with no timeout** — a patch-introduced regression from the codebase's own
`MAX_INJECTION_BODY_BYTES` anti-exhaustion invariant, letting a hostile/compromised reflection endpoint
OOM or hang the scan (availability only; no confidentiality/integrity impact; confined to the
off-by-default `proto-h2-reflect` graph). **LOW-01** is a defense-in-depth gap: the load-bearing
caller-scope `h2grpc` token-ban can be evaded by an alias/re-export through an exempt file, though no such
alias exists today. Both are non-shipping-blocking for a security tool whose operator opts into the
feature and points it at targets it already treats as hostile, but MED-01 should be fixed before the
feature is relied on against untrusted origins. Recommend: bound + timeout the h2 drain (MED-01) and
tighten the caller-scope guard against re-exports (LOW-01).

## Records

```yaml
gate_result:
  record_author: security-engineer
  accountable_owner: security-engineer
  id: G-SEC-v18
  kind: security_review
  gates_subject: milestone-v18.0
  evaluator: security-engineer
  verdict: gaps_found
  status: recorded
  method:
    - independent security-engineer subagent review at HEAD 194f277 (did not build the milestone)
    - direct source read of src/transport/h2grpc.rs, src/detect/harness.rs (gate chain + doors),
      src/detect/grpcweb_mutate.rs, src/protocol/grpcweb_import.rs, main.rs, tests/sec_regression.rs,
      tests/h2desync_no_smuggle.rs, Cargo.toml, src/lib.rs
  findings:
    - id: MED-01
      severity: medium
      class: resource-exhaustion / availability
      site: src/transport/h2grpc.rs:177-182
      note: uncapped h2 reflection response buffer + no timeout; regresses MAX_INJECTION_BODY_BYTES
    - id: LOW-01
      severity: low
      class: defense-in-depth / static-guard-evasion
      site: tests/sec_regression.rs:1562-1593
      note: bare-token h2grpc caller-scope ban evadable via alias/re-export through an exempt file
```

---

## Resolution (architect, 2026-07-23) — both findings CLOSED

Gap-closure pass (`.planning/phases/105/GAP-CLOSURE.md`) resolved both findings before milestone close:

- **MED-01 RESOLVED** — `src/transport/h2grpc.rs`: native-h2 reflection drain now capped at
  `MAX_REFLECT_RESPONSE_BYTES = 10 MiB` (mirrors `harness.rs::MAX_INJECTION_BODY_BYTES`; only
  `release_capacity()` up to the remaining cap, back-pressures the peer, returns a bounded
  non-panic error past the cap) and the whole round-trip is wrapped in a 30s
  `tokio::time::timeout`. Proven by two net-free loopback firing tests
  (`oversized_response_aborts_with_bounded_error_not_oom`, `slow_loris_response_times_out_instead_of_hanging`).
- **LOW-01 RESOLVED** — `tests/sec_regression.rs`: added `h2grpc_caller_scope_no_reexport_or_alias_from_exempt_files`
  banning `pub use`/`as` re-exports of the transport reflect entrypoints from exempt files
  {harness.rs, transport/**}, with a `#[cfg(test-bypass)]` planted-alias control that FIRES.

Residual (accepted, documented): the 30s timeout is a fixed constant (no ScanConfig timeout is
threaded to this door — same as the reqwest doors); the LOW-01 scan is static-substring (same tier
as the accepted v17 Info-01). **Post-resolution posture: no open findings ≥ medium.**
