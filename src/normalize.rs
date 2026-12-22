//! URL normalization → a stable dedup key.
//!
//! The crawler dedupes on a *normalized* key but fetches the *original* resolved URL (servers can
//! be sensitive to query order / tracking params). [`normalize`] returns both.
//!
//! Normalization steps (per `.planning/research/STACK-core.md` §4):
//! 1. resolve the raw href against the page base (`Url::join`),
//! 2. keep only `http`/`https`,
//! 3. drop the fragment (never sent to the server) and the default port (the `url` crate already
//!    drops `:80`/`:443` for known schemes on parse),
//! 4. for the *key*: sort query pairs and strip known tracking params so `?b=2&a=1` and
//!    `?a=1&b=2&utm_source=x` collapse to one key.

use url::Url;

/// The most bytes of addresses that one page may add, over all its sources (links, forms, the
/// addresses in its scripts, WebSocket addresses), counted as the page stores them: a link twice
/// (the address to fetch and its key), a script address once (and once more as a link). A short
/// reference on a page with a long address is stored in full, so a page multiplies its own size by
/// the length of its own address (up to about 65,000 bytes, which the server chooses by a
/// redirect). Measured: a script of 10.5 MB with 1,053,876 different addresses on a host of 21
/// characters needs 95 MB and loses none. The same page on a host of 40 characters would need
/// about 190 MB; 256 MiB was measured and refused, because with it the crawl of the hostile page
/// of 15,000 links used 1.0 to 1.2 GB at the default depth (0.6 to 0.8 GB with this value).
pub const MAX_ADDRESS_BYTES: usize = 128 * 1024 * 1024;

/// The bytes that every page may store without a permit, at any time, so that a page of ordinary
/// size never waits and is never refused because of other pages: 4 MiB is some 40,000 ordinary
/// addresses (a link counts twice).
pub const ADDRESS_BYTES_GUARANTEED: usize = 4 * 1024 * 1024;

/// The bytes beyond [`ADDRESS_BYTES_GUARANTEED`] that all pages being analysed may hold together:
/// one page at the limit of [`MAX_ADDRESS_BYTES`] still fits, and so do many pages that need a
/// little more than their guaranteed share (the pages of an ordinary large site). The addresses of
/// the pages being analysed together are therefore at most `workers * 4 MiB + ADDRESS_POOL_BYTES`,
/// however hostile the pages are.
///
/// A page takes its excess from the pool as it needs it and gives it all back when its analysis
/// ends. A page that holds nothing from the pool waits for the bytes it needs (until the crawl
/// deadline); a page that already holds some never waits and is refused at the step that does not
/// fit, so no two pages wait for each other (see [`PageScope`]). The pool replaces one permit for
/// the whole crawl, which held hostile pages' 30 s of script analysis against every other page
/// that needed more than 4 MiB (robustness7-4).
pub const ADDRESS_POOL_BYTES: usize = MAX_ADDRESS_BYTES - ADDRESS_BYTES_GUARANTEED;

/// A page asks the pool for whole multiples of this, so a page that grows entry by entry does not
/// take the lock for each one.
const POOL_CHUNK: usize = 1024 * 1024;

/// The pool bytes that are taken, and the wake-up of a page that waits for some.
struct Gate {
    taken: std::sync::Mutex<usize>,
    freed: std::sync::Condvar,
}

static POOL: Gate = Gate {
    taken: std::sync::Mutex::new(0),
    freed: std::sync::Condvar::new(),
};

/// When the crawl ends: a page that still waits for pool bytes then stops waiting and keeps its
/// guaranteed share (one value for the process, as the deadline for script analysis).
static POOL_DEADLINE: std::sync::Mutex<Option<std::time::Instant>> = std::sync::Mutex::new(None);

/// Tell the pages that wait for pool bytes when the crawl ends. The deadline is cleared when the
/// returned guard is dropped.
#[doc(hidden)]
#[must_use]
pub fn set_permit_deadline(deadline: Option<std::time::Instant>) -> PermitDeadlineGuard {
    *POOL_DEADLINE.lock().unwrap_or_else(|e| e.into_inner()) = deadline;
    POOL.freed.notify_all();
    PermitDeadlineGuard
}

/// When the crawl ends, if one is running with a time limit.
#[doc(hidden)]
pub fn permit_deadline() -> Option<std::time::Instant> {
    *POOL_DEADLINE.lock().unwrap_or_else(|e| e.into_inner())
}

/// Clears the deadline for the pool on drop.
#[doc(hidden)]
pub struct PermitDeadlineGuard;

impl Drop for PermitDeadlineGuard {
    fn drop(&mut self) {
        *POOL_DEADLINE.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

/// Bytes of the pool, taken by a page; given back when dropped.
#[derive(Debug)]
pub struct PoolBytes(usize);

impl Drop for PoolBytes {
    fn drop(&mut self) {
        *POOL.taken.lock().unwrap_or_else(|e| e.into_inner()) -= self.0;
        POOL.freed.notify_all();
    }
}

impl PoolBytes {
    /// `bytes` of the pool if they are free now.
    pub fn try_take(bytes: usize) -> Option<Self> {
        let mut taken = POOL.taken.lock().unwrap_or_else(|e| e.into_inner());
        (bytes <= ADDRESS_POOL_BYTES - *taken).then(|| {
            *taken += bytes;
            Self(bytes)
        })
    }

    /// `bytes` of the pool, waiting for them to be given back. `None` when the crawl deadline (see
    /// [`set_permit_deadline`]) has passed or passes while waiting, or when `bytes` is more than
    /// the whole pool.
    pub fn take_waiting(bytes: usize) -> Option<Self> {
        if bytes > ADDRESS_POOL_BYTES {
            return None;
        }
        let mut taken = POOL.taken.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if bytes <= ADDRESS_POOL_BYTES - *taken {
                *taken += bytes;
                return Some(Self(bytes));
            }
            let end = *POOL_DEADLINE.lock().unwrap_or_else(|e| e.into_inner());
            taken = match end {
                None => POOL.freed.wait(taken).unwrap_or_else(|e| e.into_inner()),
                Some(end) => {
                    let left = end.checked_duration_since(std::time::Instant::now())?;
                    if left.is_zero() {
                        return None;
                    }
                    POOL.freed
                        .wait_timeout(taken, left)
                        .unwrap_or_else(|e| e.into_inner())
                        .0
                }
            };
        }
    }
}

/// The pool bytes that are taken now.
#[doc(hidden)]
pub fn pool_bytes_in_use() -> usize {
    *POOL.taken.lock().unwrap_or_else(|e| e.into_inner())
}

/// What the analysis of one page on this thread holds. The extraction of a page (`extract_page`)
/// and the ladder keep separate budgets for the same page; both run on the thread of the analysis,
/// so what is stored here is shared by them: `held` is the pool bytes of all the budgets of the
/// page, and decides whether the page may wait (only with nothing held).
#[derive(Default)]
struct PageState {
    depth: usize,
    held: usize,
    taken: Vec<PoolBytes>,
}

thread_local! {
    static PAGE: std::cell::RefCell<PageState> = std::cell::RefCell::new(PageState::default());
}

/// Marks the analysis of one page on this thread. A budget that needs pool bytes inside the scope
/// takes them through the scope (waiting for them if the page holds none yet); the scope gives them
/// back when it ends, which is when the analysis of the page ends. Outside any scope (the
/// extraction of links by a caller of the library, on a thread that may be an async worker) a
/// budget never waits: it takes free bytes or keeps its guaranteed share.
#[must_use]
pub struct PageScope(());

impl PageScope {
    /// Begin the analysis of a page on this thread.
    pub fn enter() -> Self {
        PAGE.with(|p| p.borrow_mut().depth += 1);
        Self(())
    }
}

impl Drop for PageScope {
    fn drop(&mut self) {
        // Taken out first and dropped after the borrow ends: giving back bytes wakes others.
        let taken = PAGE.with(|p| {
            let mut p = p.borrow_mut();
            p.depth -= 1;
            if p.depth == 0 {
                p.held = 0;
                std::mem::take(&mut p.taken)
            } else {
                Vec::new()
            }
        });
        drop(taken);
    }
}

/// What one page may still add, in bytes of address, and how many entries were left out. Every
/// source of addresses of a page asks it ([`AddressBudget::admit`]) before it keeps an entry. A
/// budget made by `default()` keeps [`ADDRESS_BYTES_GUARANTEED`] at any time and needs a
/// pool bytes ([`PoolBytes`]) for more; one made by [`AddressBudget::with_limit`] stands alone.
#[derive(Debug)]
pub struct AddressBudget {
    limit: usize,
    used: usize,
    left_out: usize,
    shared: bool,
    /// The permit of a budget that is not inside a [`PageScope`].
    reserved: usize,
    /// The pool bytes of a budget that is not inside a [`PageScope`].
    own: Vec<PoolBytes>,
    /// Set at the first refusal: the rest of the page is refused too. Every page of one target
    /// that is cut then keeps a prefix of the same list, so the pages together keep as many
    /// addresses as the longest prefix and not the union of cuts made at different moments.
    full: bool,
}

impl Default for AddressBudget {
    fn default() -> Self {
        Self {
            shared: true,
            ..Self::with_limit(MAX_ADDRESS_BYTES)
        }
    }
}

impl AddressBudget {
    /// A budget of `limit` bytes that stands alone.
    pub fn with_limit(limit: usize) -> Self {
        Self {
            limit,
            used: 0,
            left_out: 0,
            shared: false,
            reserved: 0,
            own: Vec::new(),
            full: false,
        }
    }

    /// Is the pool excess `excess` (the bytes beyond the guaranteed share that this budget would
    /// hold) reserved, reserving more if it can? Inside a scope the budgets of the page share one
    /// reservation, the largest excess of any of them (the extraction's entries move into the
    /// ladder's budget, so the page holds them about once); the page waits only while it holds
    /// nothing from the pool.
    fn reserve(&mut self, excess: usize) -> bool {
        let in_scope = PAGE.with(|p| p.borrow().depth > 0);
        let held = if in_scope {
            PAGE.with(|p| p.borrow().held)
        } else {
            self.reserved
        };
        if excess <= held {
            return true;
        }
        let need = excess - held;
        // whole chunks while they fit; the exact need if the chunk does not
        let chunk = need.next_multiple_of(POOL_CHUNK).min(ADDRESS_POOL_BYTES);
        let try_both = || PoolBytes::try_take(chunk).or_else(|| PoolBytes::try_take(need));
        if in_scope {
            PAGE.with(|p| {
                let mut p = p.borrow_mut();
                let got = try_both().or_else(|| {
                    if p.held == 0 {
                        PoolBytes::take_waiting(need)
                    } else {
                        None
                    }
                });
                got.map(|got| {
                    p.held += got.0;
                    p.taken.push(got);
                })
            })
            .is_some()
        } else {
            try_both()
                .map(|got| {
                    self.reserved += got.0;
                    self.own.push(got);
                })
                .is_some()
        }
    }

    /// Keep an entry of `bytes`? `false` counts it as left out.
    pub fn admit(&mut self, bytes: usize) -> bool {
        if self.full || bytes > self.limit - self.used {
            self.full = true;
            self.left_out += 1;
            return false;
        }
        // Only what is beyond the guaranteed share needs a permit.
        if self.shared
            && self.used + bytes > ADDRESS_BYTES_GUARANTEED
            && !self.reserve(self.used + bytes - ADDRESS_BYTES_GUARANTEED)
        {
            self.full = true;
            self.left_out += 1;
            return false;
        }
        self.used += bytes;
        true
    }

    /// Entries refused so far.
    pub fn left_out(&self) -> usize {
        self.left_out
    }

    /// Count entries that another stage of the same page left out.
    pub fn add_left_out(&mut self, n: usize) {
        self.left_out += n;
    }
}

/// An exact set of the keys of a list, without a copy of any key: a key is found by its hash and
/// then compared with the entry of the list itself. (A set of copies doubles the memory of a page
/// whose addresses are long.)
#[derive(Debug, Default)]
pub struct KeyIndex(std::collections::HashMap<u64, Vec<usize>>);

impl KeyIndex {
    fn hash(key: impl std::hash::Hash) -> u64 {
        use std::hash::Hasher;
        let mut h = std::collections::hash_map::DefaultHasher::new();
        key.hash(&mut h);
        h.finish()
    }

    /// Is the key already in the list? `same(i)` tells whether entry `i` of the list has it.
    pub fn contains(&self, key: impl std::hash::Hash, same: impl Fn(usize) -> bool) -> bool {
        self.0
            .get(&Self::hash(key))
            .is_some_and(|at| at.iter().any(|&i| same(i)))
    }

    /// The key of the entry that is now at position `pos` of the list.
    pub fn add(&mut self, key: impl std::hash::Hash, pos: usize) {
        self.0.entry(Self::hash(key)).or_default().push(pos);
    }
}

/// Query parameters that never change the server's response — stripped from the dedup key.
const TRACKING_PARAMS: &[&str] = &[
    "utm_source",
    "utm_medium",
    "utm_campaign",
    "utm_term",
    "utm_content",
    "utm_id",
    "utm_reader",
    "fbclid",
    "gclid",
    "gclsrc",
    "dclid",
    "msclkid",
    "mc_eid",
    "mc_cid",
    "igshid",
    "yclid",
    "_ga",
];

/// A resolved URL alongside its canonical dedup key.
#[derive(Debug, Clone)]
pub struct Normalized {
    /// The URL to actually fetch (resolved + fragment removed; original query order preserved).
    pub fetch_url: Url,
    /// The stable canonical key used for dedup (sorted query, tracking params stripped).
    pub key: String,
}

/// Resolve `raw` against `base` and produce a `(fetch_url, key)` pair, or `None` if the link is
/// unparseable or not an `http`/`https` URL (mailto:, javascript:, tel:, data:, fragments-only, …).
pub fn normalize(base: &Url, raw: &str) -> Option<Normalized> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }

    let mut resolved = base.join(raw).ok()?;

    if !matches!(resolved.scheme(), "http" | "https") {
        return None;
    }

    // Fragments never reach the server.
    resolved.set_fragment(None);

    // The URL to fetch keeps the original query order.
    let fetch_url = resolved.clone();

    // Build the canonical key: sort query pairs, drop tracking params.
    let mut key_url = resolved;
    canonicalize_query(&mut key_url);

    Some(Normalized {
        fetch_url,
        key: key_url.into(),
    })
}

/// Sort the query pairs and drop tracking params in place (for the dedup key only).
fn canonicalize_query(url: &mut Url) {
    let Some(query) = url.query() else {
        return;
    };
    if query.is_empty() {
        url.set_query(None);
        return;
    }

    let mut pairs: Vec<(String, String)> = url::form_urlencoded::parse(query.as_bytes())
        .filter(|(k, _)| !TRACKING_PARAMS.contains(&k.as_ref()))
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();

    if pairs.is_empty() {
        url.set_query(None);
        return;
    }

    pairs.sort();
    let encoded: String = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs.iter().map(|(k, v)| (k.as_str(), v.as_str())))
        .finish();
    url.set_query(Some(&encoded));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> Url {
        Url::parse("http://ex.com/dir/page").unwrap()
    }

    #[test]
    fn resolves_relative_against_base() {
        let n = normalize(&base(), "../other?x=1").unwrap();
        assert_eq!(n.fetch_url.as_str(), "http://ex.com/other?x=1");
    }

    #[test]
    fn strips_fragment() {
        let n = normalize(&base(), "/a#section").unwrap();
        assert_eq!(n.fetch_url.as_str(), "http://ex.com/a");
        assert_eq!(n.key, "http://ex.com/a");
    }

    #[test]
    fn query_order_and_tracking_collapse_in_key() {
        let a = normalize(&base(), "/a?b=2&a=1").unwrap();
        let b = normalize(&base(), "/a?a=1&b=2&utm_source=news").unwrap();
        let c = normalize(&base(), "/a#frag").unwrap();
        // Different key for /a?a=1&b=2 vs /a (query present), but the two query variants match.
        assert_eq!(a.key, b.key, "sorted + tracking-stripped keys must match");
        assert_eq!(a.key, "http://ex.com/a?a=1&b=2");
        // But the fetch URLs keep original order.
        assert_eq!(
            b.fetch_url.as_str(),
            "http://ex.com/a?a=1&b=2&utm_source=news"
        );
        // /a with only-tracking or fragment collapses to bare /a.
        assert_eq!(c.key, "http://ex.com/a");
        let only_tracking = normalize(&base(), "/a?utm_source=x").unwrap();
        assert_eq!(only_tracking.key, "http://ex.com/a");
    }

    #[test]
    fn rejects_non_http_schemes() {
        assert!(normalize(&base(), "mailto:x@y.com").is_none());
        assert!(normalize(&base(), "javascript:void(0)").is_none());
        assert!(normalize(&base(), "tel:+123").is_none());
        assert!(normalize(&base(), "").is_none());
    }

    #[test]
    fn drops_default_port() {
        let n = normalize(&Url::parse("http://ex.com:80/").unwrap(), "/a").unwrap();
        assert_eq!(n.fetch_url.as_str(), "http://ex.com/a");
    }
}
