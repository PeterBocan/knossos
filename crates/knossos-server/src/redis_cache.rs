//! A replay cache in Redis (or Valkey), shared by every server of a
//! relying party. Enabled by the `redis` feature.
//!
//! Each proof becomes a key `<prefix>{<key_id>}:n:<nonce>` that expires with
//! the proof, and each `key_id` has a sorted set `<prefix>{<key_id>}:q` of
//! its live nonces, scored by expiry, for the quota. One Lua script updates
//! both atomically. The hash tag keeps them in one slot, ready for Redis
//! Cluster, but this type speaks to a single node (or a proxy) only.
//!
//! Deployment requirements:
//!
//! - `maxmemory-policy noeviction`. An evicting policy silently drops
//!   entries and so allows replays; with `noeviction` a full Redis makes
//!   inserts fail, and proofs are rejected.
//! - App servers' clocks agree to within the clock margin (default 5 s).
//! - With asynchronous replication a failover can lose entries written in
//!   the last moments, reopening replay of those proofs until they expire.
//!   Use `WAIT`-backed or synchronous setups where that matters.

use std::fmt::Write as _;

use redis::{Script, aio::ConnectionManager};

use crate::replay::{CacheUnavailable, DEFAULT_PER_KEY_LIMIT, Insert, ReplayCache};

// KEYS: nonce key, quota set. ARGV: nonce TTL (ms), prune bound (ms),
// expiry (ms), per-key limit, member. Returns 0 new, 1 seen, 2 over quota.
// A proof counts as seen while either its key or its member survives, so a
// server whose clock lags the inserting server's still finds it.
const INSERT_SCRIPT: &str = r"
if redis.call('EXISTS', KEYS[1]) == 1 then return 1 end
redis.call('ZREMRANGEBYSCORE', KEYS[2], '-inf', ARGV[2])
if redis.call('ZSCORE', KEYS[2], ARGV[5]) then return 1 end
if redis.call('ZCARD', KEYS[2]) >= tonumber(ARGV[4]) then return 2 end
redis.call('SET', KEYS[1], '1', 'PX', ARGV[1])
redis.call('ZADD', KEYS[2], ARGV[3], ARGV[5])
local last = redis.call('ZRANGE', KEYS[2], -1, -1, 'WITHSCORES')
local ttl = tonumber(last[2]) - tonumber(ARGV[2])
if ttl < 1 then ttl = 1 end
redis.call('PEXPIRE', KEYS[2], ttl)
return 0
";

/// A [`ReplayCache`] backed by Redis.
///
/// Entry lifetimes are sent as relative TTLs, so Redis's own clock does not
/// matter, but app servers must agree with each other to within the clock
/// margin: every entry is kept that much longer than the inserting server
/// thinks necessary. Any Redis error rejects the proof.
#[derive(Clone)]
pub struct RedisReplayCache {
    conn: ConnectionManager,
    script: Script,
    prefix: String,
    per_key_limit: u32,
    clock_margin_ms: u64,
}

/// Default allowance for clock differences between app servers.
pub const DEFAULT_CLOCK_MARGIN_MS: u64 = 5_000;

impl core::fmt::Debug for RedisReplayCache {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RedisReplayCache")
            .field("prefix", &self.prefix)
            .field("per_key_limit", &self.per_key_limit)
            .field("clock_margin_ms", &self.clock_margin_ms)
            .finish_non_exhaustive()
    }
}

fn hex(out: &mut String, bytes: &[u8]) {
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
}

impl RedisReplayCache {
    /// Uses an existing connection manager, with the key prefix `knossos:`
    /// and [`DEFAULT_PER_KEY_LIMIT`].
    #[must_use]
    pub fn new(conn: ConnectionManager) -> Self {
        Self {
            conn,
            script: Script::new(INSERT_SCRIPT),
            prefix: "knossos:".into(),
            per_key_limit: DEFAULT_PER_KEY_LIMIT,
            clock_margin_ms: DEFAULT_CLOCK_MARGIN_MS,
        }
    }

    /// Connects to `url`, e.g. `redis://127.0.0.1:6379/`.
    ///
    /// # Errors
    ///
    /// If the URL is invalid or the server cannot be reached.
    pub async fn connect(url: &str) -> redis::RedisResult<Self> {
        let client = redis::Client::open(url)?;
        Ok(Self::new(client.get_connection_manager().await?))
    }

    /// Sets the prefix for every key this cache writes.
    #[must_use]
    pub fn with_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.prefix = prefix.into();
        self
    }

    /// Sets the allowance for clock differences between app servers.
    #[must_use]
    pub fn with_clock_margin_ms(mut self, margin_ms: u64) -> Self {
        self.clock_margin_ms = margin_ms;
        self
    }

    /// Sets how many live entries one key may hold.
    #[must_use]
    pub fn with_per_key_limit(mut self, limit: u32) -> Self {
        self.per_key_limit = limit;
        self
    }

    fn keys(&self, key: &[u8; 32]) -> (String, String, String) {
        let mut tag = String::with_capacity(self.prefix.len() + 36);
        tag.push_str(&self.prefix);
        tag.push('{');
        hex(&mut tag, &key[..16]);
        tag.push('}');
        let mut nonce = String::with_capacity(32);
        hex(&mut nonce, &key[16..]);
        (format!("{tag}:n:{nonce}"), format!("{tag}:q"), nonce)
    }
}

impl ReplayCache for RedisReplayCache {
    async fn insert_if_absent(
        &self,
        key: [u8; 32],
        expires_at_ms: u64,
        now_ms: u64,
    ) -> Result<Insert, CacheUnavailable> {
        let (nonce_key, quota_key, member) = self.keys(&key);
        let ttl = expires_at_ms
            .saturating_sub(now_ms)
            .saturating_add(self.clock_margin_ms)
            .max(1);
        let prune_before = now_ms.saturating_sub(self.clock_margin_ms);
        let mut conn = self.conn.clone();
        let outcome: i64 = self
            .script
            .key(nonce_key)
            .key(quota_key)
            .arg(ttl)
            .arg(prune_before)
            .arg(expires_at_ms)
            .arg(self.per_key_limit)
            .arg(member)
            .invoke_async(&mut conn)
            .await
            .map_err(|_| CacheUnavailable)?;
        match outcome {
            0 => Ok(Insert::New),
            1 => Ok(Insert::Seen),
            2 => Ok(Insert::OverQuota),
            _ => Err(CacheUnavailable),
        }
    }
}
