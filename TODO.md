# Knonos TODO

Checklist for version 1.0. Details for each item are in [PLAN.md](PLAN.md)
under the same ID; the design is in [DESIGN.md](DESIGN.md).

## Decisions needed first

These block the specification freeze.

- [ ] D-1 Is knowledge-of-key enough, or are anonymous or attribute proofs needed in version 1?
- [ ] D-2 Must sites be unable to link a persona across each other (per-site keys)?
- [ ] D-3 Are site-scoped keys acceptable for browsers with no agent installed?
- [ ] D-4 Is `rp_id` the registrable domain or the full origin?
- [ ] D-5 Is losing a persona with no backup acceptable, or must sites offer a fallback?
- [ ] D-6 Confirm defaults: 30-second freshness window, 1 kB metadata cap
- [x] D-7 Does a hybrid post-quantum suite ship with 1.0 or after? Decided 2026-12-07 after the NSA advisory: with 1.0, as suite `0x03` (ECDSA P-384 + ML-DSA-44), default for new keys; Ed25519 (`0x01`) kept, ECDSA P-384 (`0x02`) added. DESIGN.md section 4.1
- [ ] D-8 Open source or not, and which licence?

## Phase 0: Specification

- [ ] P0-1 Record decisions D-1 to D-3 in the spec
- [ ] P0-2 Record decisions D-4 to D-8 in the spec
- [ ] P0-3 Write `spec/knonos-v1.md`: envelope, transcript, derivation, metadata keys, errors, strict verification
    - [x] Draft covering derivation, metadata, envelope, transcript, request and rotate contexts, hedging, verification order
    - [ ] Review and freeze after D-1 to D-4
- [x] P0-4 Specify the request digest (`context`) and the form-field and header carriers
- [x] P0-5 Specify challenge mode (spec section 6.4)
- [ ] P0-6 Confirm the proof-system comparison figures against primary sources
- [ ] P0-7 Build the keystore support matrix for Ed25519, P-384 and ML-DSA-44 (WebCrypto, Keychain/Secure Enclave, Android Keystore)
    - [x] Desktop WebCrypto, 2026-12-07: Ed25519 and P-384 in Chrome 158, Firefox 159, WebKit 27.2; ML-DSA-44 in Chrome only; Ed448 in none
- [ ] P0-8 Set up the Rust workspace, continuous integration and licence
    - [x] Workspace and GitHub Actions workflow (test on 3 OSes, fmt, clippy, MSRV 1.87, wasm32 build); not yet run on GitHub
    - [ ] Licence, after D-8
- [ ] P0-9 Book an audit window
- [ ] Gate: spec and threat model frozen

## Phase 1: Core library

Core functions done in `crates/knonos-core`.

- [x] P1-1 Envelope codec
- [x] P1-2 Deterministic CBOR metadata codec
- [x] P1-3 Key derivation and `key_id`
- [x] P1-4 Transcript builder
- [x] P1-5 `Signer` trait and software signer (hedged nonces, zeroisation)
- [x] P1-6 Prove for all envelope types
- [x] P1-7 Strict verify
- [x] P1-8 JSON test vectors, positive and negative (cross-checked against an independent Python implementation)
- [ ] P1-9 Property tests and fuzz targets
    - [x] Bit-flip, round-trip and randomised no-panic tests
    - [ ] `cargo fuzz` targets for `Envelope::decode`, `Registration::decode`, `Metadata::decode` (cargo-fuzz not installed yet)
- [ ] P1-10 Native and WASM benchmarks in continuous integration
    - [x] Native benchmark example; smoke run in CI
    - [x] One-off WASM measurement in Node (32 µs prove, 91 µs verify, 94 kB gzip)
    - [ ] Fail CI when a threshold is exceeded; keep a WASM benchmark in the repo
- [x] Rotation request wire layout and the new key's own proof of possession (spec section 6.5): core `rotate`/`verify_rotation`, vectors, `Verifier::rotate` and the `Rotation` extractor (challenge mode by default), SDK `rotateKey` with a pending key, demo and three-browser test (2026-12-07)
    - [x] Review fixes: rotate proofs refused by `Verifier::verify`; servers confirm with `Knonos-Key-Id`; SDK adopts only on confirmation, discards only on 401/409, serialises key changes across tabs, and lets the page resolve an interrupted rotation; demo rate-limits rotation
    - [ ] Per-account rotation limits in `knonos-server` (the demo limits globally)
    - [ ] Additional-device flows (rest of P3-8)
- [x] Suites `0x02` ECDSA P-384 and `0x03` P-384 + ML-DSA-44: core, vectors, server suite policy, WASM, SDK, demo, three-browser tests (2026-12-07)
    - [ ] Review the `ml-dsa` crate (0.1.x, unaudited) or switch to an audited implementation when one exists for Rust
    - [ ] P-384 verification throughput: about 5,800 per second per core with AWS-LC, below the 10,000 threshold; decide whether to accept or change the threshold for P-384 suites
    - [ ] CI: `aws-lc` needs a C compiler, and on Windows possibly NASM; confirm the test matrix builds
    - [x] MSRV raised to 1.87 by `ml-dsa` and `crypto-bigint`; core, server and demo build and test under 1.87.0 locally
    - [x] Rotation applies the verifier's suite policy to the next key
    - [x] Seeds and entropy passed to the WASM signer are erased in WebAssembly memory (owned `Vec` arguments, zeroed on drop)
- [x] Address the first security review: own `s < l` check, context checked per proof type, `#[must_use]` verify result with replay key, HKDF intermediates erased, unambiguous request digest, redacted metadata `Debug`
- [ ] Gate: vectors pass, performance thresholds met

## Phase 2: Web and server

- [x] P2-1 `knonos-wasm` build under 150 kB compressed (88 kB)
- [ ] P2-2 TypeScript SDK: `register()`, `authenticate()`, `signRequest()`
  - [x] `KnonosClient` with `submit()`, `fetch()`, `requestHeader()`, clock-skew retry
  - [ ] npm packaging and published type declarations
  - [ ] Unit tests outside the browser
- [x] P2-3 WebCrypto signer with non-extractable key in IndexedDB
- [x] P2-4 Worker-held WASM fallback signer. The seed is sealed under a non-extractable AES-GCM key and unsealed only in the worker, which keeps it out of the page heap and out of plain-text storage; injected script can still unseal and steal it
- [x] P2-5 `knonos-server` verifier pipeline
- [x] P2-6 Replay cache: in-memory and Redis backends, with per-key quotas (default 1024 live entries per key)
  - [ ] Registration floods: each registration brings a new `key_id`, so quotas do not bound it. Sites must rate-limit registration (the demo does, before verifying); consider a separate registration cache in `knonos-server`
  - [ ] Redis Cluster support (`cluster-async`); today single node or proxy only
- [x] P2-7 HTTP integration: axum extractors `Registered`, `Authenticated`, `SignedRequest` over a `ProofVerifier` state trait
- [x] P2-8 Challenge mode and request proofs end to end
- [x] P2-9 Demo site (`examples/demo`)
- [ ] Demo hardening: bounded account and session stores, rate limits, `Secure` cookies off localhost, private event log
- [ ] SDK: bound clock correction policy agreed (currently 10 minutes, kept only after a successful retry)
- [ ] P2-10 Browser tests in Chrome, Firefox, Safari; phone timing measurement
  - [x] Playwright flow in Chrome 158, Firefox 159 and WebKit 27.2 (`examples/demo/e2e`); wired into CI but not yet run there
  - [ ] Safari itself (WebKit is a proxy), and phones
- [x] Gate: one-round-trip login in three browsers (Chrome, Firefox, WebKit; local)

## Phase 3: Native and agent

- [ ] P3-1 `knonos-ffi` with Swift, Kotlin and Python bindings
- [ ] P3-2 Keychain and Android Keystore signers
- [ ] P3-3 Windows and Linux keystore signers
- [ ] P3-4 Service mode key loading
- [ ] P3-5 Agent CLI
- [ ] P3-6 Agent browser extension
- [ ] P3-7 Recovery phrase and encrypted backup
- [ ] P3-8 Key rotation and additional-device flows
- [ ] P3-9 Vectors run through every binding in continuous integration
- [ ] Gate: same vectors pass on every platform

## Phase 4: Hardening

- [ ] P4-1 Tamarin or ProVerif model
- [ ] P4-2 Continuous fuzzing
- [ ] P4-3 Timing side-channel review
- [ ] P4-4 Supply-chain controls and reproducible WASM build
- [ ] P4-5 External audit
- [ ] P4-6 Fix audit findings
- [ ] P4-7 Integrator documentation
- [ ] P4-8 Publish spec, vectors and 1.0 packages
- [ ] Gate: audit closed, version 1.0 released

## After 1.0

- [x] A-1 Hybrid suite: shipped before 1.0 as `0x03` (P-384 plus ML-DSA-44, not Ed25519, after the December 2026 advisory)
- [ ] A-2 SNARK suite, only if anonymous or attribute proofs are required
- [ ] A-3 Server libraries for more languages
    - [x] Go (`go/`, 2026-12-07): core, server, Redis cache, demo port; shared vectors and three-browser tests pass; CI job
    - [ ] Node native, Python
