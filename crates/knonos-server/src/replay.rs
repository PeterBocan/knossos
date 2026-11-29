//! Replay protection: each `(key_id, nonce)` pair is accepted once.

use std::{
    cmp::Reverse,
    collections::{BinaryHeap, HashMap},
    future::Future,
    sync::{Mutex, PoisonError},
};

/// The cache could not answer. Callers must reject the proof: accepting it
/// would allow replays while the backend is down.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheUnavailable;

/// Storage for replay keys. Implementations must make
/// [`ReplayCache::insert_if_absent`] atomic: two concurrent inserts of the
/// same key must not both succeed.
pub trait ReplayCache: Send + Sync {
    /// Inserts `key` and keeps it until `expires_at_ms`. Resolves to `true`
    /// if the key was new, `false` if it was already present.
    fn insert_if_absent(
        &self,
        key: [u8; 32],
        expires_at_ms: u64,
        now_ms: u64,
    ) -> impl Future<Output = Result<bool, CacheUnavailable>> + Send;
}

/// An in-process cache for a single server.
///
/// Memory grows with the login rate, not with the number of users: an entry
/// lives only until its proof would fail the freshness check anyway. When
/// `max_entries` live entries exist the cache refuses new ones, so proofs
/// are rejected rather than memory exhausted.
#[derive(Debug)]
pub struct MemoryReplayCache {
    inner: Mutex<Inner>,
    max_entries: usize,
}

#[derive(Debug, Default)]
struct Inner {
    live: HashMap<[u8; 32], u64>,
    by_expiry: BinaryHeap<Reverse<(u64, [u8; 32])>>,
}

impl Default for MemoryReplayCache {
    /// Room for one million live entries, about 100 MB at most.
    fn default() -> Self {
        Self::with_capacity(1_000_000)
    }
}

impl MemoryReplayCache {
    /// A cache holding at most `max_entries` live entries.
    #[must_use]
    pub fn with_capacity(max_entries: usize) -> Self {
        Self {
            inner: Mutex::new(Inner::default()),
            max_entries,
        }
    }

    /// Number of entries not yet swept.
    #[must_use]
    pub fn len(&self) -> usize {
        self.lock().live.len()
    }

    /// Whether the cache holds no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        // The map stays consistent even if a holder panicked.
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn insert_now(
        &self,
        key: [u8; 32],
        expires_at_ms: u64,
        now_ms: u64,
    ) -> Result<bool, CacheUnavailable> {
        let mut inner = self.lock();
        while let Some(Reverse((expiry, k))) = inner.by_expiry.peek().copied() {
            if expiry > now_ms {
                break;
            }
            inner.by_expiry.pop();
            if inner.live.get(&k) == Some(&expiry) {
                inner.live.remove(&k);
            }
        }
        if inner.live.contains_key(&key) {
            return Ok(false);
        }
        if inner.live.len() >= self.max_entries {
            return Err(CacheUnavailable);
        }
        inner.live.insert(key, expires_at_ms);
        inner.by_expiry.push(Reverse((expires_at_ms, key)));
        Ok(true)
    }
}

impl ReplayCache for MemoryReplayCache {
    fn insert_if_absent(
        &self,
        key: [u8; 32],
        expires_at_ms: u64,
        now_ms: u64,
    ) -> impl Future<Output = Result<bool, CacheUnavailable>> + Send {
        std::future::ready(self.insert_now(key, expires_at_ms, now_ms))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_once_until_expiry() {
        let c = MemoryReplayCache::default();
        let k = [7; 32];
        assert_eq!(c.insert_now(k, 100, 0), Ok(true));
        assert_eq!(c.insert_now(k, 100, 50), Ok(false));
        assert_eq!(c.insert_now(k, 200, 99), Ok(false));
        // Swept once expired; by then the proof fails the freshness check.
        assert_eq!(c.insert_now(k, 200, 100), Ok(true));
        assert_eq!(c.len(), 1);
    }

    #[test]
    fn sweeps_expired_entries() {
        let c = MemoryReplayCache::default();
        for i in 0..100u8 {
            assert_eq!(c.insert_now([i; 32], u64::from(i), 0), Ok(true));
        }
        assert_eq!(c.insert_now([200; 32], 1_000, 50), Ok(true));
        assert_eq!(c.len(), 50);
    }

    #[test]
    fn full_cache_fails_closed() {
        let c = MemoryReplayCache::with_capacity(2);
        assert_eq!(c.insert_now([1; 32], 10, 0), Ok(true));
        assert_eq!(c.insert_now([2; 32], 10, 0), Ok(true));
        assert_eq!(c.insert_now([3; 32], 10, 0), Err(CacheUnavailable));
        assert_eq!(c.insert_now([1; 32], 10, 0), Ok(false));
        assert_eq!(c.insert_now([3; 32], 20, 10), Ok(true));
    }
}
