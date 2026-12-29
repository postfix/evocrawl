# Legacy input records

## Overview

The offline parser matches stored form text to stored annotations and collects the URLs with matches. [parse.py:parse_texts]

## Interface

- `parse_texts(form_texts, mode="sim", insertions=[], appname="")` accepts URL-keyed form text and an annotation list (`insertions`). It returns a set of matching URLs. [parse.py:parse_texts]

## Invariants

- The parser skips text and annotations shorter than six characters. URL matches are deduplicated by the set. [parse.py:parse_texts]

## Side Effects

- Each call to `parse_texts` writes the matches to `data/<appname>/<mode>_<appname>.json` relative to the working directory. The script loads the stored inputs and writes the combined matches to `data/<appname>/all_<appname>.json`. [parse.py:parse_texts] [parse.py:load_file] [parse.py:write_file]

## Verification

- This directory has no package test manifest.
