package server

import (
	"container/heap"
	"context"
	"errors"
	"sync"
)

// Insert is the outcome of a replay-cache insertion.
type Insert int

// The outcomes.
const (
	New       Insert = iota // first time: accept the proof
	Seen                    // a replay: reject
	OverQuota               // the key has too many live entries: reject
)

// ErrCacheUnavailable means the cache could not answer. Fail closed.
var ErrCacheUnavailable = errors.New("knonos: replay cache unavailable")

// DefaultPerKeyLimit is the default number of live entries one key may hold.
const DefaultPerKeyLimit = 1024

// ReplayCache accepts each (key_id, nonce) once. Key is key_id || nonce.
// An entry must live until expiresAtMs; implementations may forget it
// after that. The check and the insert must be one atomic step.
type ReplayCache interface {
	InsertIfAbsent(ctx context.Context, key [32]byte, expiresAtMs, nowMs uint64) (Insert, error)
}

// MemoryReplayCache is an in-process cache for a single server. Each key
// may hold at most perKeyLimit live entries; past maxEntries in total it
// refuses new entries (ErrCacheUnavailable) rather than grow without bound.
// Sites must also rate-limit registration and rotation, which bring new
// key ids.
type MemoryReplayCache struct {
	mu          sync.Mutex
	live        map[[32]byte]uint64
	perKey      map[[16]byte]uint32
	byExpiry    expiryHeap
	maxEntries  int
	perKeyLimit uint32
}

// NewMemoryReplayCache holds at most maxEntries entries, and perKeyLimit
// per key. NewMemoryReplayCache(1_000_000, DefaultPerKeyLimit) matches the
// Rust default.
func NewMemoryReplayCache(maxEntries int, perKeyLimit uint32) *MemoryReplayCache {
	return &MemoryReplayCache{
		live: map[[32]byte]uint64{}, perKey: map[[16]byte]uint32{},
		maxEntries: maxEntries, perKeyLimit: perKeyLimit,
	}
}

// Len is the number of entries not yet swept.
func (c *MemoryReplayCache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.live)
}

// InsertIfAbsent implements ReplayCache.
func (c *MemoryReplayCache) InsertIfAbsent(_ context.Context, key [32]byte, expiresAtMs, nowMs uint64) (Insert, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for len(c.byExpiry) > 0 && c.byExpiry[0].expiry <= nowMs {
		e := heap.Pop(&c.byExpiry).(entry)
		if c.live[e.key] == e.expiry {
			delete(c.live, e.key)
			id := [16]byte(e.key[:16])
			if c.perKey[id]--; c.perKey[id] == 0 {
				delete(c.perKey, id)
			}
		}
	}
	if _, ok := c.live[key]; ok {
		return Seen, nil
	}
	id := [16]byte(key[:16])
	if c.perKey[id] >= c.perKeyLimit {
		return OverQuota, nil
	}
	if len(c.live) >= c.maxEntries {
		return 0, ErrCacheUnavailable
	}
	c.live[key] = expiresAtMs
	c.perKey[id]++
	heap.Push(&c.byExpiry, entry{expiresAtMs, key})
	return New, nil
}

type entry struct {
	expiry uint64
	key    [32]byte
}

type expiryHeap []entry

func (h expiryHeap) Len() int           { return len(h) }
func (h expiryHeap) Less(i, j int) bool { return h[i].expiry < h[j].expiry }
func (h expiryHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *expiryHeap) Push(x any)        { *h = append(*h, x.(entry)) }
func (h *expiryHeap) Pop() any {
	old := *h
	e := old[len(old)-1]
	*h = old[:len(old)-1]
	return e
}
