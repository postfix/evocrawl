# Optional browser worker crate

## Overview

This workspace package owns the browser dependency and shares a wire-model dependency with the core. [Cargo.toml:dependencies]

## Subdirectories & Boundaries

- [Worker process](./src/README.md) owns the browser lifecycle and the stdio boundary. [src/main.rs:main] [src/main.rs:Driver]
