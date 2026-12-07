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

/// Outcome of [`ReplayCache::insert_if_absent`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Insert {
    /// The pair was new and is now recorded: accept the proof.
    New,
    /// The pair was already present: the proof is a replay.
    Seen,
    /// The key already has its quota of live entries: reject the proof.
    /// This stops one key, or a few, from filling a shared cache and
    /// locking everyone else out.
    OverQuota,
}

/// Default number of live entries one key may hold. An entry lives for
/// about the freshness window (30 s), so this allows a sustained rate of
/// roughly 30 proofs per second per key.
pub const DEFAULT_PER_KEY_LIMIT: u32 = 1024;

/// Storage for replay keys (`key_id || nonce`). Implementations must make
/// [`ReplayCache::insert_if_absent`] atomic: two concurrent inserts of the
/// same pair must not both return [`Insert::New`].
pub trait ReplayCache: Send + Sync {
    /// Inserts `key` and keeps it until `expires_at_ms`, unless it is
    /// already present or its `key_id` (the first 16 bytes) is over quota.
    fn insert_if_absent(
        &self,
        key: [u8; 32],
        expires_at_ms: u64,
        now_ms: u64,
    ) -> impl Future<Output = Result<Insert, CacheUnavailable>> + Send;
}

fn key_id_of(key: &[u8; 32]) -> [u8; 16] {
    let mut id = [0u8; 16];
    id.copy_from_slice(&key[..16]);
    id
}

/// An in-process cache for a single server.
///
/// Memory grows with the proof rate, not with the number of users: an entry
/// lives only until its proof would fail the freshness check anyway. Each
/// key may hold at most `per_key_limit` live entries. When `max_entries`
/// live entries exist in total the cache refuses new ones, so proofs are
/// rejected rather than memory exhausted; reaching that needs
/// `max_entries / per_key_limit` registered keys, so sites must also limit
/// the rate of registrations.
#[derive(Debug)]
pub struct MemoryReplayCache {
    inner: Mutex<Inner>,
    max_entries: usize,
    per_key_limit: u32,
}

#[derive(Debug, Default)]
struct Inner {
    /// The latest `now_ms` seen. Entries are swept against it, so a server
    /// clock that steps backwards cannot sweep an entry early and accept
    /// its proof again.
    high_water_ms: u64,
    live: HashMap<[u8; 32], u64>,
    per_key: HashMap<[u8; 16], u32>,
    by_expiry: BinaryHeap<Reverse<(u64, [u8; 32])>>,
}

impl Default for MemoryReplayCache {
    /// Room for one million live entries (at most about 150 MB), and
    /// [`DEFAULT_PER_KEY_LIMIT`] per key.
    fn default() -> Self {
        Self::with_limits(1_000_000, DEFAULT_PER_KEY_LIMIT)
    }
}

impl MemoryReplayCache {
    /// A cache holding at most `max_entries` live entries in total and
    /// `per_key_limit` per key.
    #[must_use]
    pub fn with_limits(max_entries: usize, per_key_limit: u32) -> Self {
        Self {
            inner: Mutex::new(Inner::default()),
            max_entries,
            per_key_limit,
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
        // The maps stay consistent even if a holder panicked: every update
        // below completes before anything that can panic.
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn insert_now(
        &self,
        key: [u8; 32],
        expires_at_ms: u64,
        now_ms: u64,
    ) -> Result<Insert, CacheUnavailable> {
        let mut guard = self.lock();
        let inner = &mut *guard;
        inner.high_water_ms = inner.high_water_ms.max(now_ms);
        let sweep_before = inner.high_water_ms;
        while let Some(Reverse((expiry, k))) = inner.by_expiry.peek().copied() {
            if expiry > sweep_before {
                break;
            }
            inner.by_expiry.pop();
            if inner.live.get(&k) == Some(&expiry) {
                inner.live.remove(&k);
                let id = key_id_of(&k);
                if let Some(n) = inner.per_key.get_mut(&id) {
                    *n -= 1;
                    if *n == 0 {
                        inner.per_key.remove(&id);
                    }
                }
            }
        }
        // An entry that would already have expired at the latest time seen
        // may have been swept, so it can no longer be shown to be new.
        if inner.live.contains_key(&key) || expires_at_ms <= sweep_before {
            return Ok(Insert::Seen);
        }
        let id = key_id_of(&key);
        let count = inner.per_key.get(&id).copied().unwrap_or(0);
        if count >= self.per_key_limit {
            return Ok(Insert::OverQuota);
        }
        if inner.live.len() >= self.max_entries {
            return Err(CacheUnavailable);
        }
        inner.live.insert(key, expires_at_ms);
        inner.per_key.insert(id, count + 1);
        inner.by_expiry.push(Reverse((expires_at_ms, key)));
        Ok(Insert::New)
    }
}

impl ReplayCache for MemoryReplayCache {
    fn insert_if_absent(
        &self,
        key: [u8; 32],
        expires_at_ms: u64,
        now_ms: u64,
    ) -> impl Future<Output = Result<Insert, CacheUnavailable>> + Send {
        std::future::ready(self.insert_now(key, expires_at_ms, now_ms))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn k(id: u8, nonce: u8) -> [u8; 32] {
        let mut k = [nonce; 32];
        k[..16].fill(id);
        k
    }

    #[test]
    fn accepts_once_until_expiry() {
        let c = MemoryReplayCache::default();
        let key = k(1, 7);
        assert_eq!(c.insert_now(key, 100, 0), Ok(Insert::New));
        assert_eq!(c.insert_now(key, 100, 50), Ok(Insert::Seen));
        assert_eq!(c.insert_now(key, 200, 99), Ok(Insert::Seen));
        // Swept once expired; by then the proof fails the freshness check.
        assert_eq!(c.insert_now(key, 200, 100), Ok(Insert::New));
        assert_eq!(c.len(), 1);
    }

    #[test]
    fn sweeps_expired_entries() {
        let c = MemoryReplayCache::default();
        for i in 0..100u8 {
            assert_eq!(c.insert_now(k(i, i), u64::from(i) + 1, 0), Ok(Insert::New));
        }
        // Expiries 1..=100; those at or before 50 go, 50 remain, plus one.
        assert_eq!(c.insert_now(k(200, 0), 1_000, 50), Ok(Insert::New));
        assert_eq!(c.len(), 51);
        assert_eq!(c.lock().per_key.len(), 51);
    }

    #[test]
    fn full_cache_fails_closed() {
        let c = MemoryReplayCache::with_limits(2, 10);
        assert_eq!(c.insert_now(k(1, 1), 10, 0), Ok(Insert::New));
        assert_eq!(c.insert_now(k(2, 1), 10, 0), Ok(Insert::New));
        assert_eq!(c.insert_now(k(3, 1), 10, 0), Err(CacheUnavailable));
        assert_eq!(c.insert_now(k(1, 1), 10, 0), Ok(Insert::Seen));
        assert_eq!(c.insert_now(k(3, 1), 20, 10), Ok(Insert::New));
    }

    #[test]
    fn one_key_cannot_fill_the_cache() {
        let c = MemoryReplayCache::with_limits(100, 3);
        for n in 0..3 {
            assert_eq!(c.insert_now(k(1, n), 10, 0), Ok(Insert::New));
        }
        assert_eq!(c.insert_now(k(1, 9), 10, 0), Ok(Insert::OverQuota));
        // A replay is still reported as such, and other keys are unaffected.
        assert_eq!(c.insert_now(k(1, 0), 10, 0), Ok(Insert::Seen));
        assert_eq!(c.insert_now(k(2, 9), 10, 0), Ok(Insert::New));
        // The quota frees up as entries expire.
        assert_eq!(c.insert_now(k(1, 9), 20, 10), Ok(Insert::New));
    }

    /// A clock that steps backwards after an entry was swept must not let
    /// its proof through again.
    #[test]
    fn backward_clock_step_does_not_reopen_a_proof() {
        let c = MemoryReplayCache::default();
        let key = k(1, 7);
        assert_eq!(c.insert_now(key, 1_000, 0), Ok(Insert::New));
        // The entry is swept once the clock passes 1_000 ...
        assert_eq!(c.insert_now(k(2, 1), 5_000, 1_001), Ok(Insert::New));
        // ... and a clock stepped back to 1 must still refuse the proof.
        assert_eq!(c.insert_now(key, 1_000, 1), Ok(Insert::Seen));
        // Fresh proofs are unaffected.
        assert_eq!(c.insert_now(k(3, 1), 31_000, 1), Ok(Insert::New));
    }
}
