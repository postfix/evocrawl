//! Reserved local descriptor-import shim (proto-grpcweb-import, P102).
//!
//! **RESERVED STUB — no behavior yet.** P102 (Leg 2) ships `--grpc-descriptor <PATH.pb>`: a
//! read-from-disk shim over the already-proven `grpcweb_reflect::descriptor_pool_from_files`
//! (`DescriptorPool::decode` / `add_file_descriptor_set`) that populates the adapter's reflect-pool
//! carrier so reflection-OFF gRPC-Web services are schema-decoded and lift `degraded`→`supported` on
//! the RUNTIME per-endpoint axis (for descriptor-covered services only). No network egress, zero new
//! crate, zero codegen. `proto-grpcweb-import` composes `proto-grpcweb-reflect + discover`
//! (✎RT-MAJOR-C). The `.proto`-text sub-feature (`proto-grpcweb-import-text`) is a reserved stub
//! resolved in P102 (IMPORT-04 fork).
//!
//! **Send-monopoly.** This module lives under `src/protocol/**`, covered by the
//! `tests/sec_regression.rs` protocol send-monopoly scan: it is pure (local file read only), no
//! `reqwest`. Gated `proto-grpcweb-import` (OFF by default) ⇒ absent from the default binary (nm
//! cfg-coverage gate proves it).

/// Reserved nm marker for the `proto-grpcweb-import` cfg-coverage gate — a `pub`, non-generic,
/// reachable symbol present in the `--features proto-grpcweb-import` rlib and ABSENT from default.
/// P102 replaces the reserved body with the real FDS-file import shim.
#[inline(never)]
pub fn grpcweb_import_reserved() -> &'static str {
    "reserved:grpcweb-descriptor-import-shim"
}
