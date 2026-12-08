# Knossos

A proof of concept for passwordless authentication by non-interactive proof
of key possession. Each site stores only a public key and checks a proof sent
in one request, so a leaked database holds nothing to crack and no third party
takes part in a login. The prototype's browser client keeps one
non-extractable key per site; the full design (see the paper) derives every
site key from one root secret held by a trusted client.
Proofs can be post-quantum: the default suite pairs ECDSA P-384 with
ML-DSA-44 and needs both to verify. An account can enrol a recovery key held
offline behind a rescue code, which can take the account back from whoever
holds its key; the idea is SQRL's identity lock, which Knossos builds on.

**Not audited. Do not use it to protect real accounts.**

- [paper/knossos.pdf](paper/knossos.pdf): the whitepaper (source
  [paper/knossos.tex](paper/knossos.tex); rebuild with `make -C paper`)
- [spec/knossos-v1.md](spec/knossos-v1.md): wire specification
- [spec/vectors/v1.json](spec/vectors/v1.json): test vectors

| Suite | Envelope, no metadata | Signature | Public key | Notes |
| --- | --- | --- | --- | --- |
| `ed25519` (`0x01`) | 108 B | 64 B | 32 B | Schnorr signature, Ed25519 encoding |
| `p384` (`0x02`) | 140 B | 96 B | 49 B | ECDSA P-384 |
| `p384-mldsa44` (`0x03`, default) | 2560 B | 2516 B | 1361 B | ECDSA P-384 and ML-DSA-44; both must verify |
| `rsa2048` (`0x04`, experimental, off by default) | 300 B | 256 B | 256 B | RSA-PSS, SHA-256 |
| `rsa3072` (`0x05`, experimental, off by default) | 428 B | 384 B | 384 B | RSA-PSS, SHA-384 |
| `rsa3072-mldsa44` (`0x06`, experimental, off by default) | 2848 B | 2804 B | 1696 B | RSA-3072 and ML-DSA-44, no elliptic curve; both must verify |

## What is here

| Path | Contents |
| --- | --- |
| `crates/knossos-core` | Key derivation, metadata, envelope, transcript, proving and strict verification for all suites; key rotation; recovery keys, rescue codes and the identity lock (P-384 + ML-KEM-768) |
| `crates/knossos-server` | Verifier pipeline with a per-site suite policy, replay cache (in memory, or Redis with the `redis` feature), stateless challenges, rotation, recovery, axum extractors |
| `crates/knossos-wasm` | WebAssembly bindings for the browser |
| `packages/client` | TypeScript SDK: non-extractable WebCrypto keys, a WebAssembly signer in a worker for algorithms WebCrypto lacks, request proofs, rotation, recovery with a rescue code |
| `examples/demo` | Demo site and its browser tests |
| `paper/` | Whitepaper |
| `spec/` | Wire specification and test vectors |

## Run the demo

Requires Rust 1.87 or later and Node.

```sh
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version 0.2.130 --locked --root target/tools
scripts/build-web.sh
cargo run --release -p knossos-demo
```

Open <http://localhost:8080> (`localhost`, not `127.0.0.1`: proofs are bound
to the host name). Then:

1. Pick a suite and create an identity. The page shows where each part of
   the key is held.
2. Register, sign out and in, and try challenge mode.
3. Send a signed transfer, then replay it or tamper with it. The server log
   on the page shows why each rejected request failed.
4. "Rotate key" moves the account to a new key, for example from Ed25519 to
   the post-quantum hybrid. The rotation takes effect after a cooling-off
   period (`--rotation-delay-secs`, default 10), during which the current key
   keeps working and can cancel it.
5. Registration shows a rescue code once. In another browser, or after
   forgetting the identity, "Recover an account with its rescue code" moves
   the account to a new key at once, whatever the old key did, and issues a
   new code.

`?signer=wasm` in the URL uses the WebAssembly signer instead of WebCrypto.
Starting the server with `--suites p384-mldsa44` makes the site refuse the
other suites.

## Test

```sh
cargo test --workspace                       # protocol, vectors, pipeline
cargo run --release -p knossos-core --features aws-lc --example bench

cd examples/demo/e2e && npm install          # with the demo running
node e2e.mjs                                 # installed Chrome
BROWSER=moz-firefox node e2e.mjs             # installed Firefox, over WebDriver BiDi
npx playwright-core install firefox webkit
BROWSER=firefox node e2e.mjs                 # Playwright's Firefox build
BROWSER=webkit node e2e.mjs
```

The Redis replay cache has its own tests against a disposable Redis:
`KNOSSOS_REDIS_URL=redis://127.0.0.1:6379/ cargo test -p knossos-server --features redis`.

If your default toolchain lacks the `wasm32-unknown-unknown` target, point
`CARGO` and `RUSTC` at one that has it when running `scripts/build-web.sh`.
The server's default `aws-lc` feature needs a C compiler; build with
`--no-default-features --features axum` for pure-Rust P-384.

## Measured

Apple M1 Pro laptop, one core; browser figures are median / p99 of 300
proofs, each including the SDK's own check of the signature. More in the
whitepaper.

| | `ed25519` | `p384` | `p384-mldsa44` |
| --- | --- | --- | --- |
| Login request with SDK metadata | 174 B | 206 B | 2626 B |
| Verify on the server (AWS-LC for P-384) | 0.035 ms | 0.16 ms | 0.23 ms |
| Sign in Chrome 158 | 0.2 / 0.4 ms | 2.8 / 3.2 ms | 3.5 / 4.4 ms |
| Sign in Firefox 162 | under 1 / 1 ms | 3 / 4 ms | 4 / 9 ms |
| Sign in WebKit 27.2 | under 1 / 1 ms | 3 / 4 ms | 4 / 8 ms |

Enrolling a hybrid recovery key adds 1380 B to a registration; a recovery
request moving an account to the hybrid suite is about 8 kB. The WebAssembly
module is 144 kB compressed, or 169 kB on this branch with RSA
verification.

The experimental RSA-PSS suites (accepted only with `Verifier::with_suites`;
start the demo with `--experimental-suites` to try them):

| | `rsa2048` | `rsa3072` | `rsa3072-mldsa44` |
| --- | --- | --- | --- |
| Login request with SDK metadata | 366 B | 494 B | 2914 B |
| Verify on the server (pure Rust) | 0.047 ms | 0.10 ms | 0.16 ms |
| Sign in Chrome 158 | 0.8 / 1.1 ms | 2.3 / 2.6 ms | 3.1 / 3.5 ms |
| Sign in Firefox 162 | 3 / 5 ms | 10 / 13 ms | 11 / 14 ms |
| Sign in WebKit 27.2 | 2 / 4 ms | 4 / 6 ms | 5 / 9 ms |
| Create the key in a browser, median of 31 | 58–101 ms | 232–405 ms | as `rsa3072` |

## Licence

The code is licensed under either of [Apache License 2.0](LICENSE-APACHE) or
[MIT](LICENSE-MIT), at your option. The whitepaper (`paper/`) and the
specification and test vectors (`spec/`) are licensed under
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).

Unless you state otherwise, any contribution you intentionally submit for
inclusion in this work, as defined in the Apache-2.0 licence, is dual
licensed as above, without any additional terms or conditions.
