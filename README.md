# Knonos

Passwordless authentication by non-interactive zero-knowledge proof. A user
holds one 32-byte secret that never leaves their device; each site stores a
32-byte public key and checks a 108-byte proof sent in one request.

- [DESIGN.md](DESIGN.md): design and rationale
- [spec/knonos-v1.md](spec/knonos-v1.md): wire specification (draft)
- [spec/vectors/v1.json](spec/vectors/v1.json): test vectors
- [PLAN.md](PLAN.md) and [TODO.md](TODO.md): plan of execution

## Status

Phase 1 (core library) is in progress. Nothing here is audited; do not use it
to protect real accounts.

| Crate | State |
| --- | --- |
| `knonos-core` | Key derivation, metadata codec, envelope, transcript, prove, strict verify |
| `knonos-wasm`, `knonos-server`, `knonos-ffi`, `knonos-agent` | Not started |

## Build and test

Requires Rust 1.85 or later.

```sh
cargo test                                   # unit, protocol and vector tests
cargo run --release -p knonos-core --example bench
cargo build -p knonos-core --target wasm32-unknown-unknown --no-default-features
```

Regenerate the test vectors after an intentional change to the encoding:

```sh
KNONOS_UPDATE_VECTORS=1 cargo test -p knonos-core --test vectors
```

## Measured performance

Apple Silicon laptop, release build, one core. The WASM figures come from a
throwaway harness in Node 24, not the future SDK.

| Operation | Native | WASM | Threshold |
| --- | --- | --- | --- |
| Prove (hedged native, deterministic WASM) | 14 µs | 32 µs | p99 under 5 ms on a phone |
| Parse key and envelope, verify | 43 µs (p99 51 µs) | 91 µs | p99 under 1 ms |
| Verifications per second per core | about 23,400 | | at least 10,000 |
| Envelope with typical metadata | 189 bytes | | |
| WASM module, gzip | | 94 kB | under 150 kB |

Phone measurements are still to do (P2-10).
