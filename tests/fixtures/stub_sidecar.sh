#!/bin/sh
# Deterministic STUB sidecar for the IPC client test (tests/sidecar_ipc.rs) — NOT Chrome.
# Reads one JSON request line per iteration and replies with a single canned response line, so the
# core `SidecarExecutor` can be proven to speak the protocol + map outcomes with ZERO browser and
# ZERO nondeterminism (this runs in the default `cargo test` gate).
resp=$(cat "$(dirname "$0")/stub_response.json")
while IFS= read -r _line; do
  printf '%s\n' "$resp"
done
