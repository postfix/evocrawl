# Legacy event records

## Overview

The event script holds page event records in memory. [event.js:events]

## Interface

- `events` holds records received by the `rrwebRecord` callback. [event.js:events] [event.js:emit]

## Invariants

- The callback appends each event it receives. [event.js:emit]

## Side Effects

- Loading the script registers an event recorder and received events mutate the array. [event.js:stopfn] [event.js:emit]

## Verification

- This directory has no package test manifest.
