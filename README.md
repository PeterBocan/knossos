# Knonos

Passwordless authentication by non-interactive zero-knowledge proof. A user
holds one 32-byte secret that never leaves their device; each site stores a
32-byte public key and checks a 108-byte proof sent in one request.

- [DESIGN.md](DESIGN.md): design and rationale
- [spec/knonos-v1.md](spec/knonos-v1.md): wire specification (draft)
- [spec/vectors/v1.json](spec/vectors/v1.json): test vectors
- [PLAN.md](PLAN.md) and [TODO.md](TODO.md): plan of execution

## Status

Phases 1 and 2 are in progress. Nothing here is audited; do not use it to
protect real accounts.

| Component | State |
| --- | --- |
| `crates/knonos-core` | Key derivation, metadata codec, envelope, transcript, prove (including a two-step API for external signers), strict verify |
| `crates/knonos-server` | Verifier pipeline, replay cache with per-key quotas (in memory, or Redis with the `redis` feature), stateless challenges, axum extractors |
| `crates/knonos-wasm` | wasm-bindgen bindings for the browser |
| `packages/client` | TypeScript SDK: WebCrypto non-extractable key, WebAssembly fallback signer in a worker, request proofs, bounded clock-skew retry |
| `examples/demo` | Demo site: registration, login, challenge mode, signed requests, replay and tamper attempts |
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
Add `?signer=wasm` to the URL to use the WebAssembly signer instead of
WebCrypto.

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

Requires Rust 1.85 or later, and Node for the SDK.

```sh
cargo test --workspace                       # unit, protocol, vector and pipeline tests
cargo run --release -p knonos-core --example bench
scripts/build-web.sh                         # WebAssembly module and TypeScript SDK
```

If your default toolchain lacks the `wasm32-unknown-unknown` target, point
`CARGO` and `RUSTC` at one that has it when running `scripts/build-web.sh`.

Regenerate the test vectors after an intentional change to the encoding:

```sh
KNONOS_UPDATE_VECTORS=1 cargo test -p knonos-core --test vectors
```

## Measured performance

Apple Silicon laptop, release builds.

| Operation | Native | Browser (Chrome 158) | Threshold |
| --- | --- | --- | --- |
| Prove | 14 µs | under 1 ms median in Chrome 158, Firefox 159 and WebKit 27.2; p99 0.3 ms (Chrome) to 2 ms | p99 under 5 ms on a phone |
| Parse key and envelope, verify | 43 µs (p99 51 µs) | | p99 under 1 ms |
| Server pipeline per request: parse, lookup, verify, replay cache | 55 to 125 µs | | |
| Verifications per second per core | about 23,400 | | at least 10,000 |
| Login request: envelope with SDK metadata | 173 bytes | | |
| Registration request | 216 bytes | | |
| WASM module, gzip | | 88 kB | under 150 kB |

Browser timers resolve to 0.1 ms (Chrome) or 1 ms (Firefox, WebKit). With
the WebAssembly signer, a proof started from a click can wait one frame
(about 16 ms in Chrome) for the worker's reply; signing itself takes 0.2 ms.
Phone measurements and Safari itself are still to do (P2-10).
