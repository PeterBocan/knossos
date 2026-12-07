// Package redisreplay is a server.ReplayCache backed by Redis, for several
// app servers sharing one replay cache.
//
// It uses the same Lua script and key layout as the Rust crate's
// RedisReplayCache, so Rust and Go servers can share a Redis:
//
//	<prefix>{<hex key_id>}:n:<hex nonce>   one string per live proof
//	<prefix>{<hex key_id>}:q               a sorted set of live nonces by expiry
//
// The hash tag keeps a key's entries in one slot. Requirements: a single
// Redis node or a proxy that keeps a script's keys together (not Redis
// Cluster); maxmemory-policy noeviction, since an evicted entry is a replay
// window; and app-server clocks within the clock margin of each other.
package redisreplay

import (
	"context"
	"encoding/hex"

	"github.com/redis/go-redis/v9"

	"example.com/knonos/server"
)

// InsertScript is identical to the Rust crate's. KEYS: nonce key, quota
// set. ARGV: nonce TTL (ms), prune bound (ms), expiry (ms), per-key limit,
// member. Returns 0 new, 1 seen, 2 over quota.
const InsertScript = `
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
`

// DefaultClockMargin is the default allowance, in milliseconds, for clock
// differences between app servers.
const DefaultClockMargin = uint64(5_000)

// Cache is a Redis-backed server.ReplayCache.
type Cache struct {
	client        redis.Scripter
	script        *redis.Script
	Prefix        string // default "knonos:"
	PerKeyLimit   uint32 // default server.DefaultPerKeyLimit
	ClockMarginMs uint64 // default DefaultClockMargin
}

// New wraps a go-redis client (*redis.Client or any redis.Scripter).
func New(client redis.Scripter) *Cache {
	return &Cache{
		client: client, script: redis.NewScript(InsertScript),
		Prefix: "knonos:", PerKeyLimit: server.DefaultPerKeyLimit, ClockMarginMs: DefaultClockMargin,
	}
}

// Keys returns the nonce key, the quota set and the member for a replay
// key, as the Rust crate names them.
func (c *Cache) Keys(key [32]byte) (nonceKey, quotaKey, member string) {
	tag := c.Prefix + "{" + hex.EncodeToString(key[:16]) + "}"
	member = hex.EncodeToString(key[16:])
	return tag + ":n:" + member, tag + ":q", member
}

// InsertIfAbsent implements server.ReplayCache.
func (c *Cache) InsertIfAbsent(ctx context.Context, key [32]byte, expiresAtMs, nowMs uint64) (server.Insert, error) {
	nonceKey, quotaKey, member := c.Keys(key)
	ttl := uint64(1)
	if expiresAtMs > nowMs {
		ttl = expiresAtMs - nowMs
	}
	ttl += c.ClockMarginMs
	prune := uint64(0)
	if nowMs > c.ClockMarginMs {
		prune = nowMs - c.ClockMarginMs
	}
	out, err := c.script.Run(ctx, c.client, []string{nonceKey, quotaKey},
		ttl, prune, expiresAtMs, c.PerKeyLimit, member).Int64()
	if err != nil {
		return 0, server.ErrCacheUnavailable
	}
	switch out {
	case 0:
		return server.New, nil
	case 1:
		return server.Seen, nil
	case 2:
		return server.OverQuota, nil
	}
	return 0, server.ErrCacheUnavailable
}
