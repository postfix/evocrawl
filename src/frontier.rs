//! Crawl frontier + visited-set (CRAWL-02).
//!
//! The frontier is a FIFO queue of URLs still to fetch; the visited-set is a concurrent
//! [`DashSet`] of normalized dedup keys. A key is inserted the moment a URL is *accepted* into the
//! frontier, so the same canonical URL is enqueued — and therefore fetched — at most once per run.
//! The frontier queue itself is owned by the single coordinator task, so it needs no lock; the
//! visited-set is a `DashSet` (per STACK) so future concurrent producers stay correct.

use std::cmp::Ordering;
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
    /// Priority score for scored-ordering mode (higher = popped first). Ignored under FIFO mode,
    /// where every item carries the default `0.0` and pop stays insertion-ordered (evo-off).
    pub score: f64,
    /// Monotonic insertion index — the deterministic tie-break in scored mode (lowest first).
    pub seq: u64,
}

/// FIFO frontier plus a dedup visited-set keyed on the normalized URL.
///
/// The queue is FIFO by default (insertion order); an OPTIONAL scored-ordering mode (engaged only
/// under `--evo` via [`Frontier::enable_scored`]) makes [`pop`](Self::pop) return the highest-score
/// item, breaking ties by insertion order. With scored mode off, behavior is byte-identical to the
/// pre-P17 FIFO frontier (v1/v2 regression).
#[derive(Debug, Default)]
pub struct Frontier {
    queue: VecDeque<QueueItem>,
    visited: DashSet<String>,
    /// Whether scored-priority pop is engaged (evo only). Default `false` = insertion-order FIFO.
    scored: bool,
    /// Monotonic insertion counter feeding each item's `seq` (deterministic tie-break).
    next_seq: u64,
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
    /// [`enqueue`](Self::enqueue). Assigned the default `0.0` score (FIFO under default mode).
    pub fn enqueue_redirect(&mut self, n: Normalized, depth: usize, redirect_hops: usize) -> bool {
        self.push_inner(n, depth, redirect_hops, 0.0)
    }

    /// Engage scored-priority pop (evo only). Idempotent; irreversible for the run. When on,
    /// [`pop`](Self::pop) returns the highest-`score` item, breaking ties by insertion order.
    pub fn enable_scored(&mut self) {
        self.scored = true;
    }

    /// Enqueue a scored seed (the ESM feed). Deduped like [`enqueue`](Self::enqueue); the `score`
    /// biases pop under scored mode so evo-discovered deep-state seeds are explored ahead of the
    /// breadth-first backlog. A no-op on the ordering when scored mode is off.
    pub fn push_scored(&mut self, n: Normalized, depth: usize, score: f64) -> bool {
        self.push_inner(n, depth, 0, score)
    }

    /// Shared enqueue: dedup on the canonical key, then push a stamped [`QueueItem`].
    fn push_inner(
        &mut self,
        n: Normalized,
        depth: usize,
        redirect_hops: usize,
        score: f64,
    ) -> bool {
        if !self.visited.insert(n.key) {
            return false; // already seen
        }
        let seq = self.next_seq;
        self.next_seq += 1;
        self.queue.push_back(QueueItem {
            url: n.fetch_url,
            depth,
            redirect_hops,
            score,
            seq,
        });
        true
    }

    /// Pop the next item to fetch, if any. FIFO (insertion order) under default mode; under scored
    /// mode the highest-`score` item, breaking ties by lowest `seq` (insertion order) — a total,
    /// deterministic order independent of enqueue timing.
    pub fn pop(&mut self) -> Option<QueueItem> {
        if !self.scored {
            return self.queue.pop_front();
        }
        let idx = self
            .queue
            .iter()
            .enumerate()
            .max_by(|(_, a), (_, b)| {
                // Higher score wins; on a score tie the LOWER seq wins (insertion order), so the
                // seq comparison is reversed (b vs a) to make the smaller seq the "greater" item.
                a.score
                    .partial_cmp(&b.score)
                    .unwrap_or(Ordering::Equal)
                    .then_with(|| b.seq.cmp(&a.seq))
            })
            .map(|(i, _)| i)?;
        self.queue.remove(idx)
    }

    /// Has this canonical key been accepted already (so a push of it would be a repeat)?
    pub fn has_key(&self, key: &str) -> bool {
        self.visited.contains(key)
    }

    /// Is the frontier queue empty?
    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    /// Number of distinct canonical URLs accepted so far (frontier + already-fetched).
    pub fn visited_count(&self) -> usize {
        self.visited.len()
    }

    /// Number of items still queued to fetch (persist checkpoint logging).
    #[cfg(feature = "persist")]
    pub fn pending_len(&self) -> usize {
        self.queue.len()
    }

    /// Snapshot the frontier for a checkpoint (PERSIST-01): the ordered queue (`QueueItem`s), the
    /// `next_seq` counter, the `scored` flag, and the visited dedup keys. Order of `queue` is
    /// preserved (it IS the remaining ordered work); the visited keys are sorted for a deterministic
    /// checkpoint (set semantics — order is irrelevant on restore).
    #[cfg(feature = "persist")]
    pub fn snapshot(&self) -> (Vec<QueueItem>, u64, bool, Vec<String>) {
        let queue: Vec<QueueItem> = self.queue.iter().cloned().collect();
        let mut visited: Vec<String> = self.visited.iter().map(|e| e.key().clone()).collect();
        visited.sort_unstable();
        (queue, self.next_seq, self.scored, visited)
    }

    /// Rebuild a frontier from a checkpoint snapshot (PERSIST-02). The visited set is repopulated so
    /// already-crawled URLs are NOT re-enqueued, and the queue + `next_seq` + `scored` resume the
    /// remaining ordered work exactly.
    #[cfg(feature = "persist")]
    pub fn restore(
        queue: Vec<QueueItem>,
        next_seq: u64,
        scored: bool,
        visited: Vec<String>,
    ) -> Self {
        let v = DashSet::new();
        for k in visited {
            v.insert(k);
        }
        Self {
            queue: queue.into_iter().collect(),
            visited: v,
            scored,
            next_seq,
        }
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

    #[test]
    fn default_mode_is_insertion_order_fifo() {
        // Scored mode OFF (default): pop follows insertion order regardless of any score set.
        let base = Url::parse("http://ex.com/").unwrap();
        let mut f = Frontier::new();
        assert!(f.enqueue(norm(&base, "/a"), 0));
        assert!(f.push_scored(norm(&base, "/b"), 1, 99.0)); // high score ignored in FIFO mode
        assert!(f.enqueue(norm(&base, "/c"), 1));
        assert_eq!(f.pop().unwrap().url.as_str(), "http://ex.com/a");
        assert_eq!(f.pop().unwrap().url.as_str(), "http://ex.com/b");
        assert_eq!(f.pop().unwrap().url.as_str(), "http://ex.com/c");
        assert!(f.pop().is_none());
    }

    #[test]
    fn scored_mode_pops_by_score_then_insertion_tiebreak() {
        let base = Url::parse("http://ex.com/").unwrap();
        let mut f = Frontier::new();
        f.enable_scored();
        // Insert in an order that differs from both score and insertion order.
        assert!(f.enqueue(norm(&base, "/lo1"), 0)); // score 0.0, seq 0
        assert!(f.push_scored(norm(&base, "/hi"), 0, 5.0)); // score 5.0, seq 1
        assert!(f.enqueue(norm(&base, "/lo2"), 0)); // score 0.0, seq 2
        assert!(f.push_scored(norm(&base, "/mid"), 0, 1.0)); // score 1.0, seq 3
        // Highest score first, then the score-0 pair in insertion order (seq tie-break).
        assert_eq!(f.pop().unwrap().url.as_str(), "http://ex.com/hi");
        assert_eq!(f.pop().unwrap().url.as_str(), "http://ex.com/mid");
        assert_eq!(f.pop().unwrap().url.as_str(), "http://ex.com/lo1");
        assert_eq!(f.pop().unwrap().url.as_str(), "http://ex.com/lo2");
        assert!(f.pop().is_none());
    }
}
