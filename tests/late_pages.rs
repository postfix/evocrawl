//! Pages that answer after the crawl deadline keep the full analysis of their ordinary scripts.
//!
//! The shared grace time after the deadline is spent by the child processes of every page together
//! (a child costs tens of milliseconds to start and run). It must cover the pages that the crawl
//! can have in flight at the deadline, each using its own whole share. The time itself depends on
//! the machine and is not tested here: the measured run is in the task's `terminal.md`.

#![cfg(feature = "jstier2")]

use std::time::Duration;

use evocrawl::jsanalyze::{grace_document, grace_total};

/// Pages in flight at the deadline in a crawl with twice the default `--concurrency` (8).
const DEFAULT_CONCURRENCY: u32 = 16;

#[test]
fn the_shared_grace_covers_the_pages_that_can_be_in_flight_at_the_deadline() {
    assert!(
        grace_total() >= grace_document() * DEFAULT_CONCURRENCY,
        "{:?} in all for {DEFAULT_CONCURRENCY} pages of {:?}",
        grace_total(),
        grace_document()
    );
}

#[test]
fn the_shared_grace_is_eight_seconds() {
    // The overrun that a crawl may have after its deadline is one running parse per worker plus
    // this: stated in the crawl's documentation.
    assert_eq!(grace_total(), Duration::from_secs(8));
}