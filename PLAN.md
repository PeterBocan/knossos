# Knonos: plan of execution

Work breakdown for version 1.0 of the protocol described in
[DESIGN.md](DESIGN.md). The task checklist is in [TODO.md](TODO.md); task IDs
match.

Version 1.0 takes an estimated 17 weeks in five phases, each closed by a gate.
The estimate assumes two engineers and is not yet validated against a team.

```mermaid
flowchart LR
    P0["Phase 0 · 2 weeks<br/>Specification"] -->|Spec and threat model frozen| P1
    P1["Phase 1 · 3 weeks<br/>Core library"] -->|Vectors pass, thresholds met| P2
    P2["Phase 2 · 3 weeks<br/>Web and server"] -->|One-round-trip login, 3 browsers| P3
    P3["Phase 3 · 4 weeks<br/>Native, agent"] -->|Same vectors on every platform| P4
    P4["Phase 4 · 5 weeks<br/>Hardening"] -->|Audit closed| V1(["Version 1.0"])
```

| Phase | Weeks | Cumulative | Depends on | Gate |
| --- | --- | --- | --- | --- |
| 0 Specification | 2 | 2 | none | Spec and threat model frozen |
| 1 Core library | 3 | 5 | Phase 0 | Test vectors pass; performance thresholds met |
| 2 Web and server | 3 | 8 | Phase 1 | One-round-trip login works in Chrome, Firefox, Safari |
| 3 Native and agent | 4 | 12 | Phase 1; flows from Phase 2 | Same vectors pass on every platform |
| 4 Hardening | 5 | 17 | Phases 2 and 3 | Audit findings closed; 1.0 published |

Phases 2 and 3 both build on the core and can overlap if two people are
available. The audit in Phase 4 is the only item that depends on an outside
party, so book it during Phase 1.

## Phase 0: Specification (2 weeks)

Goal: a frozen wire format, so later phases do not rework encodings.

| ID | Work item | Output |
| --- | --- | --- |
| P0-1 | Decide open questions 1 to 3 from DESIGN.md section 12 (proof scope, linkability, custody mode) | Decisions recorded in the spec |
| P0-2 | Decide the remaining open questions (`rp_id` scope, recovery policy, defaults, suite 2 timing, licence) | Decisions recorded in the spec |
| P0-3 | Write the normative specification: envelope, transcript, derivation, metadata keys, error codes, strict verification rules | `spec/knonos-v1.md` |
| P0-4 | Specify the canonical request digest for request proofs (`context`) and the two HTTP carriers (form field, header) | Section in the spec |
| P0-5 | Specify challenge mode: challenge format, HMAC construction, expiry | Section in the spec |
| P0-6 | Confirm the proof-system comparison figures against primary sources | Updated DESIGN.md section 4 |
| P0-7 | Confirm Ed25519 support for non-extractable keys: WebCrypto per browser and version, Android Keystore per API level | Support matrix in the spec |
| P0-8 | Set up the repository: Rust workspace skeleton, continuous integration, lint, licence file | Building empty workspace |
| P0-9 | Request quotes and a slot from audit firms | Booked audit window |

Exit criteria: spec reviewed and tagged `v1-draft-frozen`; no open question
left that changes the wire format.

## Phase 1: Core library (3 weeks)

Goal: `knonos-core` proves and verifies, with vectors other implementations can
test against.

| ID | Work item | Output |
| --- | --- | --- |
| P1-1 | Envelope codec: parse and serialise with all length and range checks | `knonos-core::envelope` |
| P1-2 | Deterministic CBOR metadata encoder and decoder; reject non-canonical input | `knonos-core::metadata` |
| P1-3 | Key derivation: HKDF site seed, Ed25519 key pair, `key_id` | `knonos-core::identity` |
| P1-4 | Transcript builder with domain tags | `knonos-core::transcript` |
| P1-5 | `Signer` trait and built-in software signer with hedged nonces and zeroisation | `knonos-core::signer` |
| P1-6 | Prove for all four envelope types | `knonos-core::prove` |
| P1-7 | Strict verify: canonical `s`, canonical points, small-order rejection | `knonos-core::verify` |
| P1-8 | JSON test vectors, positive and negative (non-canonical `s`, small-order points, wrong `rp_id`, altered metadata, truncated envelope) | `spec/vectors/*.json` |
| P1-9 | Property tests (round trip, any bit flip fails) and parser fuzz targets | `cargo test`, `cargo fuzz` targets |
| P1-10 | Benchmarks for native and `wasm32`, run in continuous integration with thresholds | Benchmark report |

Exit criteria: all vectors pass; native verify p99 under 1 ms and at least
10,000 verifications per second per core; WASM prove within budget on desktop.

## Phase 2: Web and server (3 weeks)

Goal: a browser logs in to a reference server in one round trip.

| ID | Work item | Output |
| --- | --- | --- |
| P2-1 | `knonos-wasm`: wasm-bindgen build of the core, size-optimised | npm package, under 150 kB compressed |
| P2-2 | TypeScript SDK: `register()`, `authenticate()`, `signRequest()`; `rp_id` taken from the page origin | `@knonos/client` |
| P2-3 | WebCrypto signer with a non-extractable key stored in IndexedDB | SDK key store |
| P2-4 | Fallback signer: key held by WASM in a dedicated worker | SDK fallback path |
| P2-5 | `knonos-server`: verifier pipeline in the order of DESIGN.md section 6 | Rust crate |
| P2-6 | Replay cache trait with in-memory and Redis backends (atomic insert-if-absent with TTL) | Two backends |
| P2-7 | HTTP middleware: form field and `Authorization` header carriers, uniform errors, `clock_skew` reply | axum middleware |
| P2-8 | Challenge mode and request proofs end to end | Endpoints and SDK calls |
| P2-9 | Demo site: registration, login, request proofs, challenge mode | `examples/demo` |
| P2-10 | Automated browser tests in Chrome, Firefox and Safari; phone measurement of proving time | CI job and report |

Exit criteria: demo login in three browsers; proving p99 under 5 ms on a
mid-range phone; end-to-end login under 10 ms excluding network.

## Phase 3: Native and agent (4 weeks)

Goal: the same identity works outside the browser, and one root serves many
sites.

| ID | Work item | Output |
| --- | --- | --- |
| P3-1 | `knonos-ffi`: C interface plus Swift, Kotlin and Python bindings | Packages per language |
| P3-2 | Keystore signers: macOS and iOS Keychain, Android Keystore | Platform signers |
| P3-3 | Keystore signers: Windows DPAPI, Linux Secret Service or TPM-sealed file | Platform signers |
| P3-4 | Service mode: root or site seed from a secret manager or file | Config loader and docs |
| P3-5 | `knonos-agent` CLI: create root, derive, prove, export a site key | CLI binary |
| P3-6 | `knonos-agent` browser extension: holds the root, answers page requests by message passing, shows the origin to the user | Extension for Chrome and Firefox |
| P3-7 | Backup and recovery: 24-word phrase, encrypted export file | Agent commands |
| P3-8 | Key rotation (`type = 0x04`) and additional-device registration, client and server | Flows and tests |
| P3-9 | Run the Phase 1 vectors through every binding in continuous integration | CI matrix |

Exit criteria: identical vector results on all platforms; a persona restored
from its recovery phrase logs in to the demo site with no server change.

## Phase 4: Hardening (5 weeks)

Goal: independent evidence that the protocol and code are sound.

| ID | Work item | Output |
| --- | --- | --- |
| P4-1 | Symbolic model in Tamarin or ProVerif: authentication, replay, phishing, rotation | Model and proof results in `spec/model` |
| P4-2 | Continuous fuzzing of parser and verifier | Fuzz job and corpus |
| P4-3 | Timing side-channel review of prove and derive (statistical test, native and WASM) | Report |
| P4-4 | Supply-chain controls: pinned dependencies, `cargo audit`, reproducible WASM build, Subresource Integrity hashes | CI checks and release procedure |
| P4-5 | External cryptographic and code audit | Audit report |
| P4-6 | Fix audit findings; re-test | Closed findings list |
| P4-7 | Integrator documentation: server guide, SDK guide, security considerations | `docs/` |
| P4-8 | Publish the specification, vectors and 1.0 packages | Release 1.0 |

Exit criteria: no open high or medium audit findings; model checks pass; 1.0
tagged.

## After 1.0

| ID | Work item | Trigger |
| --- | --- | --- |
| A-1 | Hybrid suite 2: Ed25519 plus ML-DSA-44, both must verify; migration by rotation | Default next step |
| A-2 | SNARK-based suite for anonymous membership or attribute proofs | Only if it becomes a requirement |
| A-3 | Server libraries for more languages (Go done before 1.0; Node native, Python) | Integrator demand |
