# Knonos for Go

Go server library for the Knonos protocol. It is the counterpart of the
Rust crates `knonos-core` and `knonos-server`, and interoperates with them:
it passes the same test vectors (`spec/vectors/v1.json`), accepts proofs
from the browser SDK, issues challenges in the same format, and shares the
Redis replay-cache layout.

Nothing here is audited; do not use it to protect real accounts yet.

| Package | Contents |
| --- | --- |
| `example.com/knonos` | Envelope, metadata, transcript, key derivation, proving and strict verification for all three suites |
| `example.com/knonos/server` | Verifier pipeline, in-memory replay cache, stateless challenges, rotation, `net/http` helpers and middleware |
| `example.com/knonos/redisreplay` | Redis replay cache (separate module; depends on `go-redis`) |
| `cmd/knonos-demo` | The demo site's server in Go; the browser tests run against it |

The module path `example.com/knonos` is a placeholder until the repository
is published.

Requires Go 1.27 (for `crypto/mldsa`). Cryptography is the standard
library's, plus `filippo.io/edwards25519` for the Ed25519 point checks the
standard library does not expose.

## Use

```go
cache := server.NewMemoryReplayCache(1_000_000, server.DefaultPerKeyLimit)
v := server.NewVerifier(knonos.MustRPID("example.com"), cache, server.NewChallengeKey(secret))
// Optionally refuse suites, e.g. require post-quantum proofs:
// v.WithSuites(knonos.SuiteP384MLDSA44)

// Login form: the proof is in the knonos field or the Authorization header.
http.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
    acc, err := v.AuthenticateHTTP(r, server.Timestamp, lookup)
    if err != nil {
        server.WriteRejection(w, err) // 401 invalid_proof, or clock_skew
        return
    }
    // Check site policy (acc.Envelope.Metadata.Origin, the Origin header),
    // then start a session for acc.Verified.KeyID.
})

// An API call authorised by a request proof alone.
http.Handle("POST /pay", v.RequireRequestProof(server.Timestamp, lookup, payHandler))
```

`lookup` returns the stored, already parsed `*knonos.PublicKey` for a key id
(or nil): parsing a hybrid key per request costs tens of microseconds, which
a lookup miss does not, so timing would reveal which keys exist.

Also provided: `RegisterHTTP`, `RotateHTTP` (answer with
`Knonos-Key-Id: rot.KeyIDHeader()`), `IssueChallenge`, and
`knonos.Prove`/`ProveRotation` with `SiteKey` for Go clients and services.
Rate-limit registration and rotation: each brings a fresh key id, which
per-key replay quotas do not bound.

## Test

```sh
go test ./...                       # vectors, strictness, pipeline, HTTP
(cd redisreplay && KNONOS_REDIS_URL=redis://127.0.0.1:6379/ go test ./...)
go test -run XXX -bench . .         # verify and prove timings
```

The browser tests against the Go demo server:

```sh
scripts/build-web.sh                            # from the repository root
(cd go && go run ./cmd/knonos-demo -addr 127.0.0.1:8081)
cd examples/demo/e2e && BASE=http://localhost:8081 node e2e.mjs
```

## Measured

One core of an Apple Silicon laptop, Go 1.27.4, envelope with typical
metadata, key already parsed:

| | Ed25519 | ECDSA P-384 | P-384 + ML-DSA-44 |
| --- | --- | --- | --- |
| Verify | 48 µs | 486 µs | 563 µs |
| Verifications per second | about 21,000 | about 2,000 | about 1,800 |
| Prove | 20 µs | 168 µs | 438 µs |
| Parse key | 7 µs | 32 µs | 34 µs |

Go's P-384 has no assembly on arm64, so it is slower than the Rust server
with AWS-LC (166 µs) and faster than pure-Rust P-384 (678 µs).
