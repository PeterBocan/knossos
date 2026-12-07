# Knonos

Passwordless authentication by non-interactive proof of key possession. A user
holds one 32-byte secret that never leaves their device; each site stores a
public key and checks a proof sent in one request.

Three proof suites are available. New keys default to the post-quantum
hybrid; see [DESIGN.md section 4.1](DESIGN.md) for why.

| Suite | Proof | Public key | Notes |
| --- | --- | --- | --- |
| `ed25519` (`0x01`) | 108 B | 32 B | Schnorr proof, Ed25519 encoding |
| `p384` (`0x02`) | 140 B | 49 B | ECDSA P-384 |
| `p384-mldsa44` (`0x03`, default) | 2560 B | 1361 B | ECDSA P-384 and ML-DSA-44; both must verify |

- [DESIGN.md](DESIGN.md): design and rationale
- [spec/knonos-v1.md](spec/knonos-v1.md): wire specification (draft)
- [spec/vectors/v1.json](spec/vectors/v1.json): test vectors
- [PLAN.md](PLAN.md) and [TODO.md](TODO.md): plan of execution

## Status

Phases 1 and 2 are in progress. Nothing here is audited; do not use it to
protect real accounts.

| Component | State |
| --- | --- |
| `crates/knonos-core` | Three suites; key derivation, metadata codec, envelope, transcript, prove (including a two-step API for external signers), strict verify. Optional `aws-lc` feature for fast P-384 verification |
| `crates/knonos-server` | Verifier pipeline with a per-site list of accepted suites, key rotation (including to another suite), replay cache with per-key quotas (in memory, or Redis with the `redis` feature), stateless challenges, axum extractors |
| `crates/knonos-wasm` | wasm-bindgen bindings for the browser |
| `packages/client` | TypeScript SDK: non-extractable WebCrypto keys per algorithm, WebAssembly fallback signer in a worker for algorithms WebCrypto lacks, request proofs, bounded clock-skew retry |
| `examples/demo` | Demo site: registration, login, challenge mode, signed requests, replay and tamper attempts |
| `go/` | Go server library: all three suites, verifier pipeline, rotation, `net/http` helpers, Redis replay cache, and a Go port of the demo server. Passes the shared vectors and the browser tests. See [go/README.md](go/README.md) |
| `knonos-ffi`, `knonos-agent` | Not started |

## Demo

```sh
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version 0.2.130 --locked --root target/tools
scripts/build-web.sh
cargo run --release -p knonos-demo
```

Open <http://localhost:8080> (use `localhost`, not `127.0.0.1`: the proof is
bound to the host name). Create an identity, register, sign out and in, try
challenge mode, then send a signed transfer and try replaying or tampering
with it. The server log on the page shows why each rejected request failed.
Pick the suite before creating the identity (or add `?suite=p384` or
`?suite=ed25519` to the URL). Add `?signer=wasm` to use the WebAssembly signer
instead of WebCrypto. Start the server with `--suites p384-mldsa44` to see a
site refuse the other suites. Once signed in, "Rotate key" moves the account
to a new key, for example from Ed25519 to the hybrid suite.

Browser tests, with the demo running:

```sh
cd examples/demo/e2e && npm install
node e2e.mjs                                    # installed Chrome
npx playwright-core install firefox webkit
BROWSER=firefox node e2e.mjs
BROWSER=webkit node e2e.mjs
```

Redis replay-cache tests need a disposable Redis:

```sh
KNONOS_REDIS_URL=redis://127.0.0.1:6379/ cargo test -p knonos-server --features redis
```

## Build and test

Requires Rust 1.87 or later, and Node for the SDK.

```sh
cargo test --workspace                       # unit, protocol, vector and pipeline tests
cargo run --release -p knonos-core --features aws-lc --example bench
scripts/build-web.sh                         # WebAssembly module and TypeScript SDK
```

The server crate's default `aws-lc` feature needs a C compiler; build with
`--no-default-features --features axum` to use pure-Rust P-384 instead.

If your default toolchain lacks the `wasm32-unknown-unknown` target, point
`CARGO` and `RUSTC` at one that has it when running `scripts/build-web.sh`.

Regenerate the test vectors after an intentional change to the encoding:

```sh
KNONOS_UPDATE_VECTORS=1 cargo test -p knonos-core --test vectors
```

## Measured performance

Apple Silicon laptop, release builds, AWS-LC for P-384 verification. Browser
figures are median / p99 over 300 proofs, including the SDK's check of each
signature.

| Operation | `ed25519` | `p384` | `p384-mldsa44` | Threshold |
| --- | --- | --- | --- | --- |
| Prove, native | 14 µs | 0.16 ms | 0.50 ms | |
| Verify, native (envelope parse + verify) | 35 µs | 0.17 ms | 0.22 ms | p99 under 1 ms |
| Verifications per second per core | 28,000 | 5,800 | 4,400 | at least 10,000 (missed by P-384; see DESIGN.md section 9) |
| Prove, Chrome 158 (WebCrypto) | 0.1 / 0.4 ms | 2.9 / 3.4 ms | 3.6 / 4.4 ms | p99 under 5 ms on a phone |
| Prove, Firefox 159 and WebKit 27.2 | 0 / 1 ms | 3 / 5 ms | 4 / 10 ms (ML-DSA in the worker) | |
| Login request with SDK metadata | 173 B | 205 B | 2625 B | |
| Registration request with SDK metadata | 216 B | 265 B | 3997 B | |
| WASM module, gzip, all suites | 135 kB | | | under 150 kB |

Browser timers resolve to 0.1 ms (Chrome) or 1 ms (Firefox, WebKit). With
the WebAssembly signer, a proof started from a click can wait one frame
(about 16 ms in Chrome) for the worker's reply. Phone measurements and Safari
itself are still to do (P2-10).
