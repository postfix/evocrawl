# Protocol transport

## Overview

Contains the optional native HTTP/2 transport for reading gRPC reflection metadata.

## Interface

- `h2grpc` exposes reflection reads. The normal entry point builds a TLS configuration, and a separate entry point accepts a TLS configuration for controlled testing. [mod.rs:h2grpc] [h2grpc.rs:reflect] [h2grpc.rs:reflect_with_config]

## Invariants

- The normal entry point uses the shared rustls trust configuration. Each transport round trip is bounded by a timeout. [h2grpc.rs:reflect] [h2grpc.rs:reflect_once]

## Side Effects

- A reflection read opens a network connection to the supplied origin. [h2grpc.rs:reflect_once_inner]

## Verification

Run `cargo test --lib --features proto-h2-reflect transport::` from the repository root.
