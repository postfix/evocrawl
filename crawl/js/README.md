# Legacy browser helpers

## Overview

The browser scripts contain DOM inspection helpers and page instrumentation. [lib.js:getXPath] [lib.js:callInterceptionWrapper]

## Interface

- `getXPath(element)` returns a path string for a DOM element. `MD5(s)` returns a hexadecimal digest string. [lib.js:getXPath] [md5.js:MD5]

## Invariants

- `getXPath` prefers an ID-based expression when the element has an ID. Its fallback walks element ancestors and indexes same-tag siblings. [lib.js:getXPath]

## Side Effects

- `getXPath` logs caught errors and returns an empty string on that error path. [lib.js:getXPath]

## Verification

- This directory has no package test manifest.
