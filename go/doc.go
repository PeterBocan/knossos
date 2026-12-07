// Package knonos implements the Knonos protocol in Go: envelope, metadata,
// transcript, key derivation, proving and strict verification for every
// suite (spec/knonos-v1.md at the repository root).
//
// It is the Go counterpart of the Rust crate knonos-core, and passes the
// same test vectors (spec/vectors/v1.json). The verifier pipeline, replay
// cache, challenges and HTTP integration are in the server package.
//
// Suites:
//
//   - [SuiteEd25519] (0x01): Ed25519, 32-byte keys, 64-byte proofs.
//   - [SuiteP384] (0x02): ECDSA P-384 with SHA-384, low s only, 49-byte
//     compressed keys, 96-byte proofs.
//   - [SuiteP384MLDSA44] (0x03): ECDSA P-384 and ML-DSA-44 over the same
//     transcript; both must verify. 1361-byte keys, 2516-byte proofs.
//
// Only the standard library is used for cryptography, plus
// filippo.io/edwards25519 for the Ed25519 point checks the standard
// library does not expose (small order, prime-order subgroup).
package knonos

// ProtocolTag prefixes every domain-separation string.
const ProtocolTag = "knonos/v1"

// DefaultMaxSkewMs is the default freshness window: a proof's timestamp
// may differ from the verifier's clock by at most this many milliseconds.
const DefaultMaxSkewMs uint64 = 30_000
