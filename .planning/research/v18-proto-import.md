# v18.0 Leg 2 — Pure-Rust, protoc-free `.proto` / FileDescriptorSet import

**Goal:** lift the STATIC gRPC-Web `import` capability row from `Degraded` → `Supported` for
reflection-off targets, by importing protobuf descriptors from LOCAL files — no `protoc`, no
codegen, no C, single-static-musl DEFAULT byte-unchanged.

**Scope decision (headline, decisive):**
- **FDS/`.pb` import: SHIP `Supported`.** `prost-reflect 0.16.5` (already vendored, already proven
  in v17 for reflection bytes) decodes a `protoc --descriptor_set_out` / `buf build -o`
  FileDescriptorSet directly via `DescriptorPool::decode`. Zero new crates, zero codegen.
- **Raw `.proto` SOURCE-TEXT import: a clean pure-Rust runtime parser DOES exist** — `protox 0.9.1`
  (same author as prost-reflect, version-aligned with the vendored prost 0.14 / prost-reflect 0.16).
  It is banned-class-clean (no protoc, no C, `prost-build` is DEV-only). It is a **legitimate
  option** but it **adds new crates** (`protox`, `protox-parse`, `miette`, `logos`) to a new
  `proto-*` feature graph. Recommendation below: **make FDS-import the default lift; put `.proto`-text
  parsing behind a *separate* opt-in sub-feature** so the honest floor never depends on the heavier
  parser, and the "no clean text parser" fallback is not needed (it exists — but is bigger).

---

## 1. FileDescriptorSet (.pb/.fds) import — CONFIRMED, the easy path

`prost-reflect::DescriptorPool` is *documented* as "wraps a `FileDescriptorSet` output by the
protobuf compiler." A serialized `FileDescriptorSet` is exactly what `protoc --descriptor_set_out`
and `buf build -o` emit (both write the `google.protobuf.FileDescriptorSet` wire message). Decoding
it is a single call, **no codegen, no build.rs, no protoc, no prost-build in the graph**.

Confirmed API surface (docs.rs prost-reflect 0.16.5, `struct.DescriptorPool.html`):

- `DescriptorPool::decode<B: Buf>(bytes: B) -> Result<Self, DescriptorError>`
  — "Decodes and adds a set of file descriptors to the pool." Takes the **serialized
  FileDescriptorSet bytes** (`&[u8]` implements `Buf`). This is the recommended one-shot path for a
  `.pb`/`.fds` file: `std::fs::read(path)` → `DescriptorPool::decode(&bytes)`.
- `DescriptorPool::from_file_descriptor_set(fds: FileDescriptorSet) -> Result<Self, DescriptorError>`
  — same, but from an already-decoded `prost_types::FileDescriptorSet`.
- `DescriptorPool::decode_file_descriptor_set<B>(&mut self, bytes: B)` / `add_file_descriptor_set` —
  incremental variants for merging multiple sets.
- Resolution (already used in-repo): `get_service_by_name`, `get_message_by_name`,
  `services()`, `get_message_by_name` → `MessageDescriptor`; `DynamicMessage::decode(desc, body)`.

**In-repo proof this path already works with NO codegen:** `src/protocol/grpcweb_reflect.rs`
`descriptor_pool_from_files()` re-frames reflection-recovered `FileDescriptorProto` bytes into a
`FileDescriptorSet` wire and calls `DescriptorPool::decode(set.as_slice()).ok()`. A `.pb` file is
literally the same wire format handed to the same call — the FDS-import path is a **read-from-disk
shim over an already-proven decode.** (CONFIDENCE: HIGH / source-verified — docs.rs + repo code.)

No new crate, no MSRV change, no banned-class risk: FDS-import rides the EXISTING
`proto-grpcweb-reflect` graph (prost + prost-reflect already there).

---

## 2. Raw `.proto` source-text parsing WITHOUT protoc — crate-by-crate verdict

Question: is there a pure-Rust, banned-class-clean crate that parses `.proto` TEXT into a
FileDescriptorSet/DescriptorPool at RUNTIME (no build.rs, no protoc binary, no C)?

### `prost-reflect` — NO (confirmed)
`prost-reflect` decodes *compiled* descriptors only. Its entire API operates on
`FileDescriptorSet`/`FileDescriptorProto` bytes; there is **no `.proto` text parser** anywhere in its
surface (see the full `DescriptorPool` method list — all `decode_*`/`add_file_descriptor_*` take
compiled protobuf, never source text). VERDICT: does not parse `.proto`. (HIGH.)

### `protox 0.9.1` + `protox-parse 0.9.0` — YES, clean pure-Rust runtime parser
Same author (andrewhickman) as prost-reflect; explicitly "a pure-rust protobuf compiler … to avoid
needing to build `protoc`."

- **Pure-Rust / no protoc / no C:** YES. It IS the pure-Rust replacement for protoc. Normal deps
  (docs.rs `crate/protox/0.9.1`): `bytes`, `miette 7`, `prost 0.14`, `prost-reflect 0.16`,
  `prost-types 0.14`, `protox-parse 0.9`, `thiserror 2`, `clap` (optional, CLI-only). `protox-parse`
  deps: `logos 0.15`, `miette 7`, `prost-types 0.14`, `thiserror 2`. **None are `*-sys`/C-linked.**
- **`prost-build`/`protoc` in the compiled graph?** NO. `prost-build` appears **only as a DEV
  dependency** of both `protox` and `protox-parse` (docs.rs dependency list marks it `*dev*`) — it
  never enters the compiled/runtime graph. This mirrors the vendored precedent exactly
  (`prost-reflect` also carries `prost-build` DEV-only; `Cargo.toml:56-57` already relies on this).
  `protoc` binary is never invoked. (HIGH — docs.rs metadata.)
- **Runtime, not build-time:** YES. `protox::compile(files, includes) -> Result<FileDescriptorSet>`
  is an ordinary library call you can run at runtime (build-script usage is just one example). It
  reads `.proto` files from the include paths and returns a `prost_types::FileDescriptorSet` — which
  feeds straight into `DescriptorPool::from_file_descriptor_set` / re-encode → `decode`.
  `protox_parse::parse(name, source_text) -> FileDescriptorProto` parses a SINGLE file's text with no
  import resolution (lighter, but unresolved imports/well-known types stay unresolved).
- **Well-known types bundled:** protox resolves `import "google/protobuf/*.proto"` internally, so a
  descriptor referencing `Timestamp`/`Any` compiles without the user shipping those `.proto`s.
- **MSRV:** **1.74** (both protox and protox-parse) — well below the repo's 1.90 floor, so it does
  NOT raise MSRV (same clean story as the reflect feature's effective 1.85). (HIGH — docs.rs badge.)
- **static-musl-safe:** YES — all-Rust, no `*-sys`, no C toolchain. `logos` (lexer) and `miette`
  (error reporting, DEFAULT/non-`fancy` features = pure Rust: only `thiserror` + `unicode-width`) are
  both musl-clean. (HIGH for logos; HIGH for miette default — the C-ish bits, `backtrace`/
  `supports-color`/`terminal_size`, are ALL under the optional `fancy` feature, which protox does not
  enable.)
- **Banned-class check:** `tonic` NO · `prost-build` DEV-ONLY (not compiled) · `protoc` NO ·
  `libxml` NO · `serde_yaml`/`serde_yml` NO (serde_yaml is a DEV-dep of protox only) · `aws-lc` NO ·
  any `*-sys` NO. **CLEAN.** New crates it WOULD add to a `proto-*` graph: `protox`, `protox-parse`,
  `miette`, `logos` (+ miette's `unicode-width`). `prost`/`prost-reflect`/`prost-types` are already
  vendored & version-aligned (0.14/0.16). (HIGH.)

### `protobuf-parse` (rust-protobuf) — pure-parse possible, but a POOR FIT (do not use)
- Pure-Rust `.proto` parser exists (`protobuf_parse::Parser::new().pure()`), and `protoc` is only
  needed for its *other*, non-default `.protoc()` backend — so it CAN parse text without protoc.
- BUT it is built on the **`protobuf` crate** (rust-protobuf's own runtime), a SEPARATE protobuf
  stack from prost/prost-reflect. It produces `protobuf`'s `FileDescriptorSet` type, NOT
  `prost_types::FileDescriptorSet` — a type mismatch that would need a manual re-encode/convert to
  feed `prost-reflect`. It also historically pulls `which` (to locate protoc for the other backend).
- VERDICT: works, but drags in a whole parallel protobuf runtime + a type-conversion seam for zero
  benefit over protox (which is already prost/prost-reflect-native and version-aligned). **Reject in
  favor of protox.** (MEDIUM — pure-backend claim is documented; exact current dep list not
  re-verified line-by-line because it is dominated on fit grounds.)

**Decisive answer to Q2/Q3:** a clean pure-Rust runtime `.proto`-text parser **DOES exist**
(`protox`). So the honest scope is NOT forced down to FDS-only. However — because protox adds 4 new
crates to a gated graph while FDS-import adds ZERO — the *recommended* shipping shape keeps the two on
separate feature switches (below), so the guaranteed lift never depends on the heavier parser.

---

## 3. Honest import scope

- **FDS/`.pb` import ⇒ `import = Supported`** (for services the descriptor covers): zero-new-crate,
  already-proven decode. This is the row-lift the milestone targets. Ship it.
- **`.proto` source-text import:** a clean pure-Rust parser (protox) EXISTS, so text-import is
  *feasible* and can also reach `Supported`. It is NOT blocked by a banned-class wall. The only cost
  is +4 pure-Rust crates in a gated graph. Recommendation: gate text-parsing behind an OPTIONAL
  sub-feature (`proto-grpcweb-import-text`) so:
  - a user who supplies a compiled `.pb`/`.fds` needs no extra crates (default lift), and
  - a user who supplies raw `.proto` opts into the protox parser explicitly.
  If the roadmap decides the +4-crate cost is not worth it, the honest fallback is: text-import
  documented as "compile it yourself with `protoc`/`buf` first" and its row stays `Degraded` — but
  state this as a *cost choice*, NOT as "no clean parser exists" (one does).

---

## 4. CLI / UX + capability-lift shape

**CLI (clap-derive, matching `src/cli.rs` conventions — `#[arg(long = "…")]`, `Option<PathBuf>`):**
add to the `Scan` subcommand (where the reflect pools + `inject_proto` door already coexist):

```rust
/// Import a compiled protobuf FileDescriptorSet (protoc --descriptor_set_out / buf build -o)
/// so reflection-off gRPC-Web services can be schema-decoded. Repeatable.
#[arg(long = "grpc-descriptor", value_name = "PATH.pb")]
grpc_descriptor: Vec<PathBuf>,
```

- **Repeatable `Vec<PathBuf>`** so multiple descriptor sets merge (`add_file_descriptor_set` on one
  pool). Accepts `.pb`/`.fds`/`.bin` FileDescriptorSet files.
- **Optional** raw-text sibling behind the sub-feature (only compiled when `proto-grpcweb-import-text`
  is on): `--grpc-proto <PATH.proto>` (+ optional `--grpc-proto-include <DIR>` for import roots),
  routed through `protox::compile` → `FileDescriptorSet` → same pool. Same value type, same lift.
- **No service-name flag needed:** service/method identities come FROM the descriptor
  (`pool.services()` / `get_service_by_name`), so mapping is by fully-qualified name discovered in
  the imported set — the operator supplies only the file(s).

**How the import honestly lifts the row — mirror the existing reflection lift, don't fake it:**
- Build a `DescriptorPool` from the imported file(s) at Scan startup, cache on the adapter exactly
  like `enrich_surface_reflect` caches reflection pools (`GrpcWebAdapter::with_reflect_pools`).
- For each discovered `/pkg.Service/Method` endpoint **covered by the imported pool**
  (`get_service_by_name(service).is_some()`), lift its per-endpoint runtime `schema_coverage`
  `degraded → supported` — the SAME per-endpoint axis reflection already lifts
  (`grpcweb.rs:399-408`). Endpoints NOT covered by any imported descriptor stay `degraded` (honest,
  by construction — never a blanket claim).
- **STATIC `import` row:** today hard-coded `Degraded` (`grpcweb.rs:588-590`). Lift it to `Supported`
  **only when a descriptor source is present AND at least one discovered service is covered** — i.e.
  make the row status a function of "did we import a usable descriptor that covers ≥1 discovered
  service." With no `--grpc-descriptor`/`--grpc-proto` supplied, or an imported set covering zero
  discovered services, the row honestly STAYS `Degraded`. Note text: e.g. `"local
  FileDescriptorSet imported (prost-reflect, no codegen); N/M discovered services covered"`.
- This is the identical honesty discipline as the reflection lift (Supported only for
  descriptor-covered services; fail-safe `Degraded` otherwise), so it composes with, and does not
  contradict, the v17 runtime lift. Reflection-off targets — the whole point — are now reachable
  because the descriptor comes from the operator's file instead of a server that won't reflect.

**Constraint compliance:** the import path performs NO network egress of its own (it reads local
files and builds a pool); all subsequent decode/exercise still rides the ONE gated
`Harness::inject_proto*` chokepoint. Default binary byte-unchanged (everything gated). FDS-import adds
zero crates; text-import adds only pure-Rust musl-clean crates behind an off-by-default sub-feature.
