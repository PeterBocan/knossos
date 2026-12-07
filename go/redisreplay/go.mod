// Redis replay cache for example.com/knonos/server. A separate module so
// the core module has no third-party dependencies beyond edwards25519.
module example.com/knonos/redisreplay

go 1.27

replace example.com/knonos => ../

require (
	example.com/knonos v0.0.0-00010101000000-000000000000
	github.com/redis/go-redis/v9 v9.24.1
)

require (
	filippo.io/edwards25519 v1.2.0 // indirect
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	go.uber.org/atomic v1.12.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
)
