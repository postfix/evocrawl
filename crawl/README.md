# Legacy crawler support

## Overview

This directory contains the legacy JavaScript crawler code and its browser helpers. The shared queue stores records in memory. [pqueue.js:PriorityQueue]

## Interface

- `PriorityQueue` provides `peek`, `push`, `pop`, `shift`, and `sort` over queue records. [pqueue.js:PriorityQueue]
- [Browser helpers](./js/README.md) contains DOM inspection and browser instrumentation helpers.
- [Event records](./attack-js/README.md) describes the recorder's in-memory event array.

## Invariants

- `push` appends records in insertion order and returns the new size. Call `sort` after appending before relying on `peek` or the first `pop` to return the highest-priority record. `sort` orders records by numeric `val`, highest first. [pqueue.js:push] [pqueue.js:sort] [pqueue.js:peek] [pqueue.js:pop]

## Side Effects

- Queue mutation methods update the backing array. `setheap` uses the caller's array directly. [pqueue.js:push] [pqueue.js:pop] [pqueue.js:setheap]

## Verification

- This directory has no package test manifest.
