# Legacy replay records

## Overview

The plotting helper visualizes similarity ratios from saved JSON records. [graph-drawer.py:private_pages] [graph-drawer.py:public_pages]

## Interface

- `graph-drawer.py` selects the data folder by `APPNAME` and displays similarity-ratio histograms. [graph-drawer.py:APPNAME] [graph-drawer.py:plt.hist]

## Invariants

- The plotting code expects URL-keyed ratio data. It omits entries with the sentinel values 0 in the private series and 1 in the public series. [graph-drawer.py:private_pages] [graph-drawer.py:public_pages]

## Side Effects

- The helper reads two JSON files and opens a Matplotlib display. [graph-drawer.py:DATA_FOLDER] [graph-drawer.py:plt.show]

## Verification

- This directory has no package test manifest.
