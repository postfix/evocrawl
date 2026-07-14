//! Crawl frontier + visited-set (CRAWL-02).
//!
//! The frontier is a FIFO queue of URLs still to fetch; the visited-set is a concurrent
//! [`DashSet`] of normalized dedup keys. A key is inserted the moment a URL is *accepted* into the
//! frontier, so the same canonical URL is enqueued — and therefore fetched — at most once per run.
//! The frontier queue itself is owned by the single coordinator task, so it needs no lock; the
//! visited-set is a `DashSet` (per STACK) so future concurrent producers stay correct.

use std::collections::VecDeque;

use dashmap::DashSet;
use url::Url;

use crate::normalize::Normalized;

/// A unit of work: a URL to fetch at a given crawl depth (seed = depth 0).
#[derive(Debug, Clone)]
pub struct QueueItem {
    /// The URL to fetch (original resolved form).
    pub url: Url,
    /// Depth from the seed.
    pub depth: usize,
    /// Number of redirect hops taken to reach this item (0 for links; incremented per 3xx follow).
    pub redirect_hops: usize,
}

/// FIFO frontier plus a dedup visited-set keyed on the normalized URL.
#[derive(Debug, Default)]
pub struct Frontier {
    queue: VecDeque<QueueItem>,
    visited: DashSet<String>,
}

impl Frontier {
    /// Create an empty frontier.
    pub fn new() -> Self {
        Self::default()
    }

    /// Try to enqueue `n` at `depth` as a freshly discovered link (redirect_hops = 0). Returns
    /// `true` if newly accepted, `false` if its canonical key was already visited (deduped).
    pub fn enqueue(&mut self, n: Normalized, depth: usize) -> bool {
        self.enqueue_redirect(n, depth, 0)
    }

    /// Enqueue an item carrying a redirect-hop count (for in-scope redirect targets). Deduped like
    /// [`enqueue`](Self::enqueue).
    pub fn enqueue_redirect(&mut self, n: Normalized, depth: usize, redirect_hops: usize) -> bool {
        if !self.visited.insert(n.key) {
            return false; // already seen
        }
        self.queue.push_back(QueueItem {
            url: n.fetch_url,
            depth,
            redirect_hops,
        });
        true
    }
    /// Pop the next item to fetch, if any.
    pub fn pop(&mut self) -> Option<QueueItem> {
        self.queue.pop_front()
    }

    /// Is the frontier queue empty?
    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    /// Number of distinct canonical URLs accepted so far (frontier + already-fetched).
    pub fn visited_count(&self) -> usize {
        self.visited.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::normalize::normalize;

    fn norm(base: &Url, raw: &str) -> Normalized {
        normalize(base, raw).unwrap()
    }

    #[test]
    fn dedupes_canonical_keys() {
        let base = Url::parse("http://ex.com/").unwrap();
        let mut f = Frontier::new();
        assert!(f.enqueue(norm(&base, "/a"), 0));
        // three forms that canonicalize to /a — all deduped.
        assert!(!f.enqueue(norm(&base, "/a#frag"), 1));
        assert!(!f.enqueue(norm(&base, "/a?utm_source=x"), 1));
        assert!(!f.enqueue(norm(&base, "/a"), 1));
        // a genuinely different URL is accepted.
        assert!(f.enqueue(norm(&base, "/b"), 1));

        assert_eq!(f.visited_count(), 2);
        assert_eq!(f.pop().unwrap().url.as_str(), "http://ex.com/a");
        assert_eq!(f.pop().unwrap().url.as_str(), "http://ex.com/b");
        assert!(f.pop().is_none());
        assert!(f.is_empty());
    }
}
