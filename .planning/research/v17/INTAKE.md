---
author: architect
responsible: architect
milestone: v17.0
phase: kickoff
status: complete
parent_artifacts: [.planning/PROJECT.md, .planning/REQUIREMENTS.md, .planning/ROADMAP.md]
---

# v17.0 gRPC-Web descriptor lift — intake + red-team record

Durable record of the kickoff independence gates. Full agent transcripts were session-scoped
(`agent://ProstReflectFeasibility|GrpcReflectionProtocol|InternalTransportMap|RequirementsInterrogator|RoadmapRedTeam`);
their load-bearing verdicts are captured here + folded into REQUIREMENTS.md / ROADMAP.md.

## Intake (4 agents, HIGH-grounded, source-verified)

### 1. prost-reflect feasibility — FEASIBLE (HIGH)
`prost-reflect 0.16.5` + `prost 0.14.4`: pure-Rust, NO `build.rs`/protoc, zero banned-class hits.
Runtime `DescriptorPool::decode(fds_bytes)` → `DynamicMessage` reads fields with NO codegen. Adds
{prost-reflect, prost, prost-types, prost-derive, itertools}. `prost-build` is a dev-dep of prost-reflect
only; `bytes`/`proc-macro2`/`quote`/`syn`/`anyhow` already in the tree.

### 2. gRPC reflection protocol — CHARACTERIZED (HIGH)
`ServerReflection.ServerReflectionInfo` (v1 → fall back v1alpha on UNIMPLEMENTED; shapes byte-identical).
Request: `list_services`"*" (tag 0x3A) + `file_containing_symbol` (tag 0x22). Response oneof: f4
`file_descriptor_response` (repeated `FileDescriptorProto` bytes, tag 0x0A), f6 `list_services_response`,
f7 `error_response`. 5-byte gRPC length prefix. **Read-safe** (list/describe recon). Recommended
bootstrap: **hand-rolled ~50–100-line wire decoder** (fail-safe; extracted bytes ARE FileDescriptorProtos
prost-reflect ingests). Transport recommendation: **native_h2** (reflection is bidi-streaming; grpc-web
can't carry it reliably).

### 3. Internal transport/gate map — (HIGH)
Native-h2 raw client is BLOCKED: `tests/h2desync_no_smuggle.rs` bans `SendStream`/`send_data`/
`send_trailers`/`h2::client`/`h2::server` from `src/detect/**`; v16 h2 is reqwest-mediated. grpc-web-text
through the existing `inject_proto` needs NO door extension (content-type passes through, `x-grpc-web`
allowlisted, `grpc-status`/`grpc-message` retained). Feature wiring: `proto-grpcweb-reflect =
["proto-grpcweb","dep:prost","dep:prost-reflect"]`, kept OUT of `discover`/`proto-grpcweb` (the
`PROTOBUF_BANNED` gate runs on those). Five grpcweb.rs slot-in points identified (reflect_service,
report_capability, discover_from_surface, normalize, correlate).

### 4. Requirements interrogation — F1 BLOCKER (HIGH)
gRPC-Web is DELIBERATELY observe-only: `tests/discover_grpcweb.rs` (GRPCWEB-04) text-asserts no adapter
`synthesize`/`execute`/`.inject_proto(`/`.exercise(`/`encode_text_frame(`; no `synthesize` ⇒ op-loop
short-circuits (`evo/discover.rs:468`); grpc-web POST destructive-gated. **A descriptor decode changes
NOTHING observable by default.** §9.3 `Supported` = a fired oracle, not passive parsing. Recommended a
feasibility spike FIRST (three unproven legs). Co-driver ruling: **"Push for detection/Supported"** [FORK 0].

## Roadmap red-team — GO-WITH-FOLDS (code-verified at HEAD e26779e)

Verified: `inject_json_read` exists (read-classified precedent); GRPCWEB-04 carve-out mechanically
feasible (but is a REWRITE); phase DAG sound. 7 MAJOR + 5 MINOR folded:

- **MAJOR (transport):** grpc-web CANNOT do bidi-streaming; `ServerReflectionInfo` has no unary variant ⇒
  spec-illegal against compliant grpc-web, works ONLY against grpc-go's permissive wrapper. **FORK 1
  probable.** → P96 broadened to ≥3 server surfaces + FORK-1 at P96-close.
- **MAJOR (dep graph):** banned-class-clean ≠ graph-neutral; prost may bump a shared transitive crate →
  break sha. → default `Cargo.lock`-diff-empty explicit P96 gate + `--precise` pin.
- **MAJOR (DAG):** P97 assumes transport works → FORK-1 enforcement moved to P96-close (before P97).
- **MAJOR (oracle):** v2 IDOR is GET-URL-only (`ProtoBody => None`) → GRPCWEB-10 reframed as a NEW
  synthesize-driven oracle reusing only v5 identity fixtures.
- **MAJOR (SEC-02):** decoded field values bypass the v14 snippet-scrubber + a BOLA witness IS peer PII →
  evidence cites field NAMES/types/grpc-status/boolean only; firing PII control.
- **MAJOR (discover combo):** lift fires only under `discover,proto-grpcweb-reflect` → named + gated.
- **MAJOR (GRPCWEB-04):** it is a REWRITE (text-scan bans `fn synthesize`) delegating direct-client
  prohibition to the `sec_regression.rs` send-monopoly scan, not a carve-out.
- **MINOR:** static-vs-runtime status axis; MSRV check vs rust-version 1.90; recon firing control;
  determinism leg; P96-codec-as-seed.

## Records

```yaml
decision:
  id: v17-fork-0-milestone-shape
  what: "v17.0 shape = 'Push for detection/Supported' (full reflection → decode → schema-aware oracle → honest Supported), over recon-only / import-only / defer."
  by: co-driver
  date: 2026-07-23
  basis: "interrogator F1 (BLOCKER) — gRPC-Web is deliberately observe-only, so decode alone changes nothing; a real Supported needs a destructive-gated exercise path + oracle + GRPCWEB-04 rewrite."
  evaluator: anvil-requirements-interrogator
```

```yaml
decision:
  id: v17-fork-transport
  what: "Reflection transport = grpc-web-text through a new read-classified gated door (inject_proto_read); NO native-h2 raw client (no_smuggle invariant preserved)."
  by: architect
  date: 2026-07-23
  basis: "native-h2 raw client banned in src/detect/** (no_smuggle scan); conservative choice preserves the security invariant. Red-team: likely infeasible (bidi-streaming) ⇒ FORK 1 (native-h2 revision) forced at P96-close if the transport leg fails ≥3 server surfaces."
  evaluator: anvil-roadmap-red-team
```

```yaml
gate_result:
  id: v17-roadmap-red-team
  gate: roadmap-red-team
  verdict: pass
  detail: "GO-WITH-FOLDS; 7 MAJOR + 5 MINOR folded into REQUIREMENTS.md/ROADMAP.md; code-verified at HEAD e26779e."
  evaluator: anvil-roadmap-red-team
  date: 2026-07-23
```

```yaml
obligation:
  id: v17-p96-transport-verdict
  what: "P96 must record a per-server-type transport gate_result matrix (≥3 surfaces) and route the FORK-1 native-h2 ruling to the co-driver at P96-close if grpc-web-text reflection is not viable for ≥1 real server class."
  owner: architect
  status: open
  due: phase-96-close
```
