package redisreplay

import (
	"context"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"

	"example.com/knonos/server"
)

// The script must stay identical to the Rust crate's, or mixed fleets
// would disagree about what was seen.
func TestScriptMatchesRust(t *testing.T) {
	src, err := os.ReadFile("../../crates/knonos-server/src/redis_cache.rs")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)const INSERT_SCRIPT: &str = r"(.*?)";`).FindSubmatch(src)
	if m == nil {
		t.Fatal("script not found in the Rust source")
	}
	if strings.TrimSpace(string(m[1])) != strings.TrimSpace(InsertScript) {
		t.Fatal("the Go and Rust scripts differ")
	}
}

func client(t *testing.T) *redis.Client {
	url := os.Getenv("KNONOS_REDIS_URL")
	if url == "" {
		t.Skip("set KNONOS_REDIS_URL to a disposable Redis to run")
	}
	opt, err := redis.ParseURL(url)
	if err != nil {
		t.Fatal(err)
	}
	return redis.NewClient(opt)
}

func replayKey(id, nonce byte) [32]byte {
	var k [32]byte
	for i := 0; i < 16; i++ {
		k[i], k[16+i] = id, nonce
	}
	return k
}

func TestInsertOnceQuotaAndLayout(t *testing.T) {
	rdb := client(t)
	ctx := context.Background()
	c := New(rdb)
	c.Prefix = "knonos-go-test:" + time.Now().Format("150405.000000") + ":"
	c.PerKeyLimit = 2
	now := uint64(time.Now().UnixMilli())
	k := replayKey(1, 7)
	for i, want := range []server.Insert{server.New, server.Seen} {
		got, err := c.InsertIfAbsent(ctx, k, now+30_000, now)
		if err != nil || got != want {
			t.Fatalf("%d: %v %v", i, got, err)
		}
	}
	nonceKey, quotaKey, _ := c.Keys(k)
	if n, _ := rdb.Exists(ctx, nonceKey, quotaKey).Result(); n != 2 {
		t.Fatalf("expected the Rust key layout, %d of 2 keys exist", n)
	}
	if !strings.HasPrefix(nonceKey, c.Prefix+"{01010101010101010101010101010101}:n:") {
		t.Fatal(nonceKey)
	}
	_, _ = c.InsertIfAbsent(ctx, replayKey(1, 8), now+30_000, now)
	if got, _ := c.InsertIfAbsent(ctx, replayKey(1, 9), now+30_000, now); got != server.OverQuota {
		t.Fatal(got)
	}
	// A server whose clock lags still finds the entry.
	if got, _ := c.InsertIfAbsent(ctx, k, now+30_000, now-2_000); got != server.Seen {
		t.Fatal("lagging server missed the entry", got)
	}
}
