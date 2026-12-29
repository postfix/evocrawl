# Protocol transport

## Overview

Contains the optional native HTTP/2 transport for reading gRPC reflection metadata.

## Interface

- `h2grpc` exposes reflection reads. The normal entry point builds a TLS configuration, and a separate entry point accepts a TLS configuration for controlled testing. [mod.rs:h2grpc] [h2grpc.rs:reflect] [h2grpc.rs:reflect_with_config]
- Both entry points take the scan's rate limiter. `reflection_paths` lists the request paths in the order they are tried, so the caller can check them first. [h2grpc.rs:reflect] [h2grpc.rs:reflect_with_config] [h2grpc.rs:reflection_paths]

## Invariants

- The normal entry point uses the shared rustls trust configuration. Each transport round trip is bounded by a timeout. [h2grpc.rs:reflect] [h2grpc.rs:reflect_once]
- The caller waits for the rate limiter before the first connection. The transport waits for it before the `v1alpha` fallback. [h2grpc.rs:reflect_with_config]

## Side Effects

- A reflection read opens a network connection to the supplied origin, and a second one when the server does not implement `v1`. [h2grpc.rs:reflect_with_config] [h2grpc.rs:reflect_once_inner]

## Verification

Run `cargo test --no-default-features --features proto-h2-reflect --test h2grpc_transport` from the repository root.
