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

use prost_reflect::DescriptorPool;

use super::grpcweb_reflect;

/// Build a cached [`DescriptorPool`] from raw local `FileDescriptorSet` file bytes (IMPORT-01) — the
/// read-from-disk shim over the already-proven reflect decode path. Each `files` element is the
/// verbatim wire content of one `protoc --descriptor_set_out` / `buf build -o` FDS file
/// (`message FileDescriptorSet { repeated FileDescriptorProto file = 1; }`). Its constituent
/// `FileDescriptorProto` entries are extracted (bounds-checked, panic-free, via the shipped
/// `grpcweb_reflect` wire readers) and handed to [`grpcweb_reflect::descriptor_pool_from_files`] —
/// the SINGLE `DescriptorPool::decode` chokepoint, NEVER duplicated here. Multiple FDS files merge
/// into one pool. Zero codegen, zero network egress (the file read happens upstream in `main`). A
/// malformed / empty / unresolvable input ⇒ `None` (honest fail-safe — never a fabricated schema).
///
/// `#[inline(never)]` + `pub` ⇒ the nm marker for the `proto-grpcweb-import` cfg-coverage gate
/// (present in the `--features proto-grpcweb-import` rlib, ABSENT from default).
#[inline(never)]
pub fn descriptor_pool_from_bytes(files: &[Vec<u8>]) -> Option<DescriptorPool> {
    let mut fdps: Vec<Vec<u8>> = Vec::new();
    for fds in files {
        extract_file_descriptor_protos(fds, &mut fdps);
    }
    grpcweb_reflect::descriptor_pool_from_files(&fdps)
}

/// Extract each `FileDescriptorProto` (field 1, wire-type 2 LEN) from one `FileDescriptorSet` wire
/// buffer, appending its raw bytes to `out`. Bounds-checked + panic-free (reuses the shipped
/// `grpcweb_reflect` skip-unknown wire walk); a malformed field stops the walk (whatever was
/// extracted is still fed to the decode chokepoint, which rejects an unresolvable set). NEVER panics.
fn extract_file_descriptor_protos(fds: &[u8], out: &mut Vec<Vec<u8>>) {
    let mut pos = 0usize;
    while pos < fds.len() {
        let Some((field, wire)) = grpcweb_reflect::read_tag(fds, &mut pos) else {
            return;
        };
        if field == 1 && wire == 2 {
            match grpcweb_reflect::read_len_payload(fds, &mut pos) {
                Some(payload) => out.push(payload.to_vec()),
                None => return,
            }
        } else if grpcweb_reflect::skip_field(fds, &mut pos, wire).is_none() {
            return;
        }
    }
}
