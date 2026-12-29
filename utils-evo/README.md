# Legacy record utilities

## Overview

The form merge utility combines JSON records of previously observed forms. [form_merge.py:__main__]

## Interface

- `merge_list` merges one list into another. The script reads form records with `html` and `url` lists. [form_merge.py:merge_list] [form_merge.py:__main__]

## Invariants

- Each source item is appended only when an equal item is absent from the destination list. Existing destination order is preserved. [form_merge.py:merge_list]

## Side Effects

- `merge_list` mutates its destination list. The script reads and writes JSON files in the application data directory. [form_merge.py:merge_list] [form_merge.py:load_file] [form_merge.py:write_file] [form_merge.py:DATA_FOLDER]

## Verification

- This directory has no package test manifest.
