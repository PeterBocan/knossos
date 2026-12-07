# Knonos: Zero-Knowledge Non-Interactive Authentication Protocol

Design document. As of 2026-11-29; proof suites revised 2026-12-07 (section 4.1). Living copy with drawings and comments:
https://claude.ai/artifact/QZTFiVF7voKaPDXxDxu72p

Related files: [PLAN.md](PLAN.md) (work breakdown), [TODO.md](TODO.md) (task checklist).

## 1. Summary

Knonos replaces passwords with a non-interactive proof that the client knows a
secret key, sent in one round trip.

The proof system is chosen per key by a suite byte. Suite `0x01` is a Schnorr
proof of knowledge of a discrete logarithm, made non-interactive with the
Fiat-Shamir transform and byte-compatible with Ed25519 (108 bytes). Suite
`0x02` is ECDSA over P-384 (140 bytes). Suite `0x03`, the default for new keys,
pairs ECDSA P-384 with the post-quantum ML-DSA-44 over the same transcript and
needs both to verify (about 2.6 kB). Each is built from standard algorithms
that audited libraries and platform keystores can produce and verify. Section
4.1 explains why there are three.

Each user holds one 32-byte root secret that never leaves their environment. A
separate key is derived from it for every website, so sites cannot link a user
across each other. The website stores about 80 bytes per user: a public key and
bookkeeping, nothing secret.

| Property | Target | Design |
| --- | --- | --- |
| Round trips to authenticate | 1 (2 at most) | 1 by default; 2 in optional challenge mode |
| Proof size | units of kilobytes | 108 B (Ed25519), 140 B (P-384) or 2.6 kB (hybrid), plus metadata capped at 1 kB |
| Verifier storage per user | units of kilobytes | about 80 bytes, or about 1.4 kB for the hybrid |
| Client proving time | under 100 ms | measured 0.1 to 4 ms median in desktop browsers |
| Server verification time | under 100 ms | measured 0.04 to 0.23 ms native |
| Server-side secrets | none | none; a database leak yields public keys only |

Timing and size figures for other proof systems in this document are estimates
from memory of published benchmarks. Phase 0 confirms them and Phase 1 replaces
the timing figures with measurements.

## 2. Requirements

Every stated requirement is met by the baseline design; the only trade-off is
that strict one-round-trip replay protection needs a small server-side nonce
cache.

| Requirement | How the design meets it |
| --- | --- |
| No passwords; identity generated locally | A 32-byte root secret is generated once from the platform CSPRNG and never transmitted |
| Very secure | About 128-bit security under the discrete-log assumption on Curve25519; no shared secrets; per-site keys; domain-separated transcripts |
| At most 100 ms, 1 round trip | One request carries the proof; compute cost is under 1 ms per side, so latency is the network |
| Small proof, small verifier state | 108-byte proof; about 80 bytes stored per user |
| WASM in browsers, native elsewhere | One Rust core compiled to `wasm32` and to native targets with C, Swift, Kotlin and Node bindings |
| Identity is generated once and does not change | The root secret is permanent; site keys are derived deterministically from it |
| Proof carries request metadata | A metadata field is hashed into the Fiat-Shamir challenge, so it cannot be altered or stripped |

### Non-goals for version 1

- Anonymous or group authentication, where the site learns only that the user
  is some member of a set.
- Proving attributes such as age or membership. Both need a general-purpose
  proof system; see section 4.
- Hardware attestation of the device.
- Protecting an identity on a device that is fully compromised by malware.

## 3. Threat model

The protocol assumes TLS for confidentiality and defends authentication itself
against network, server-side and phishing adversaries.

| Adversary | Capability | Outcome under this design |
| --- | --- | --- |
| Database thief | Reads every verifier record | Gets public keys only; nothing to crack offline, nothing reusable on other sites |
| Passive network observer | Records proofs, for example at a TLS-terminating proxy | Cannot derive the key; cannot replay outside the freshness window or after first use |
| Active replayer | Resends a captured proof | Rejected by the timestamp window and the nonce cache |
| Phishing site | Tricks the user into authenticating to a look-alike origin | Receives a proof bound to its own origin and a different derived key; useless at the real site |
| Malicious or colluding sites | Compare stored records to track a user | Per-site keys are unlinkable without the root secret |
| Script injected into the page (XSS) | Runs code in the site's origin | Can request proofs while it runs; cannot export a non-extractable key. See section 8 |
| Quantum adversary | Solves discrete logarithms | Breaks suites `0x01` and `0x02`; suite `0x03` also needs ML-DSA-44 broken. Recorded proofs have no later value, but a stored public key lets a future attacker forge proofs, so keys must move before then |
| Classical advance against elliptic curves | Solves discrete logarithms on some curves faster than believed | See section 4.1. Suite `0x03` survives a break of P-384 alone |

### Trust assumptions

- The client platform's random number generator is sound.
- The client code is authentic. In a browser this means the site, or an
  extension, delivers the right WASM module.
- Client and server clocks agree to within the freshness window, 30 seconds by
  default.
- SHA-512 behaves as a random oracle, the standard assumption for Fiat-Shamir
  proofs.

## 4. Choice of proof system

The recommendation is a Schnorr proof over Curve25519, because the statement to
prove is only "I know the secret key behind this public key" and Schnorr proves
exactly that in 64 bytes.

General-purpose systems (SNARKs, STARKs) prove arbitrary programs. That power
costs proving time, proof size, setup ceremonies or code complexity, and none of
it is needed for the stated requirements.

| System | Proof size | Client proving (WASM) | Verifier state | Setup | Verdict |
| --- | --- | --- | --- | --- | --- |
| Schnorr NIZK (Ed25519-compatible) | 64 B | 0.1 ms | 32 B key | none | Suite `0x01` |
| ECDSA P-384 | 96 B | 2.6 ms (0.4 ms of it signing) | 49 B key | none | Suite `0x02`, and half of `0x03` |
| Groth16 SNARK | 128 to 192 B | 100s of ms to seconds | key of about 1 kB, shared | trusted, per circuit | Only if richer statements are needed |
| PLONK-family SNARK | 0.4 to 1 kB | seconds | key of about 1 kB, shared | universal | Same, with easier setup |
| Bulletproofs | 0.7 to 1.5 kB | 10s to 100s of ms | none | none | Slow verification; no benefit here |
| STARK | 40 to 200 kB | seconds | none | none | Exceeds the size budget |
| ML-DSA-44 (post-quantum signature) | 2.4 kB | 0.1 ms in WebCrypto, about 3 ms in WASM | 1.3 kB key | none | With ECDSA P-384, suite `0x03` |

Proving times for the three suites were measured in Chrome 158 (section 9);
the others are approximate.

### 4.1 Three suites, and the December 2026 advisory

On 1 December 2026 the NSA advised an immediate move to post-quantum
cryptography and asked operators to inventory elliptic curves other than
P-384 and P-521, and EdDSA. The government and the AI companies whose
findings prompted it said the weaknesses are in the underlying mathematics,
do not affect NIST's post-quantum standards, and are not an immediate threat.
No algorithm or attack has been published. Some cryptographers read the
advisory as a sign that 256-bit curves, Ed25519 among them, are weaker than
believed; others call that speculation. Hash functions, HMAC and HKDF are not
implicated by anyone.

Knonos therefore offers three suites rather than one:

- **`0x01` Ed25519** stays for compatibility and for sites that accept the
  risk. Nothing about it changed.
- **`0x02` ECDSA P-384** is the advisory's interim choice and the larger
  curve cryptographers suggested. Every major browser can hold it as a
  non-extractable WebCrypto key. It does not resist a quantum computer.
- **`0x03` ECDSA P-384 + ML-DSA-44**, the default for new keys, needs both
  signatures. It stays secure if either algorithm falls: P-384 to a classical
  or quantum attack, or ML-DSA, which is young and whose implementations are
  new. ML-DSA-44 is itself a Fiat-Shamir proof of knowledge (lattice-based,
  "with aborts"), so the protocol's design carries over.

Choices not taken: P-521 is two to three times slower than P-384 and adds
little; Ed448 is in no browser's WebCrypto; ML-DSA-65 raises the security level but adds about 900 bytes to each proof and 640 to each key;
pure ML-DSA loses the protection against an ML-DSA flaw; SLH-DSA signatures
are 8 to 17 kB and slow to produce.

ECDSA is a signature, not a Schnorr proof. That does not weaken
authentication, which rests on unforgeability, but the zero-knowledge argument
of section 8 is specific to suite `0x01`. ECDSA signatures are malleable
(`s` and `n - s` both verify), so Knonos accepts only the low `s`; replay
protection does not depend on this, since the replay key is
`(key_id, nonce)`.

### Why Ed25519 encoding rather than a custom Schnorr variant

An Ed25519 signature is a Fiat-Shamir Schnorr proof, with the signed message
bound into the challenge. Using its exact encoding buys three things:

- Audited implementations exist in every language, so the security-critical
  arithmetic is not new code.
- Browsers and operating systems can hold the key as non-extractable and
  produce the proof without exposing it.
- Published test vectors and verification rules already exist.

The protocol's own contribution is everything around the proof: key derivation,
the transcript, metadata binding, replay protection and lifecycle.

### How this differs from passkeys (WebAuthn)

Passkeys solve a similar problem with hardware authenticators and a mandatory
server challenge. Knonos differs in four ways: one round trip, a single portable
root identity, identical behaviour for browsers, APIs and services, and signed
request metadata. If hardware-bound keys with attestation are the priority,
WebAuthn remains the better fit.

### When to move to a SNARK

Adopt a second suite built on a SNARK if the product later needs anonymous
membership proofs or attribute predicates. The envelope's suite byte allows this
without changing the rest of the protocol.

## 5. Identity model

A persona is one 32-byte root secret; every website sees a different key derived
from it, and stores only that key's public half.

### Derivation

```
root        = 32 bytes from the platform CSPRNG, generated once
rp_id       = the site's identifier, e.g. "example.com" (lowercase, punycode)
site_seed   = HKDF-SHA-512(ikm = root,
                           salt = "knonos/v1/site-seed",
                           info = u16(len(rp_id)) || rp_id || u32(epoch),
                           length = 32)
(x, X)      = the suite's key pair from site_seed  // see spec section 3
key_id      = SHA-256("knonos/v1/key-id" || X)[0..16]
```

For suites other than `0x01` the suite byte is appended to `info`, so each
suite gets an independent key from the same root.

The client computes `rp_id` from the origin it is actually talking to, never
from a value the server supplies. This is what makes proofs useless to a
phishing site.

`epoch` starts at 0 and increases only when a site key is rotated after
suspected compromise. The root, and so the persona, stays the same.

### What the verifier stores per user

| Field | Bytes | Purpose |
| --- | --- | --- |
| `user_id` | 16 | The site's own account identifier |
| `key_id` | 16 | Lookup index; lets the client authenticate without a username |
| `public_key` X | 32, 49 or 1361 | Verifies proofs; size by suite |
| `suite` | 1 | Proof system in use |
| `epoch` | 4 | Current key generation |
| `created_at` | 8 | Audit |

The total is 77 bytes for Ed25519, 94 for P-384 and 1406 for the hybrid
suite, almost all of it the ML-DSA-44 public key.

### Where the root lives

| Mode | Holder of the root | Holder of the site key | Use |
| --- | --- | --- | --- |
| Agent | Browser extension, OS agent or CLI | The agent; pages never see any key | Recommended for people |
| Site-scoped | Not present in the page | The site's SDK, as a non-extractable browser key | Browsers with no agent installed |
| Service | Secret manager or keystore file | The service process | API clients and servers |

A web page must never hold the root, because the page's code comes from the site
and one malicious site could then impersonate the user everywhere. In
site-scoped mode the SDK holds one site key only: generated locally, or exported
for that site by the user's agent on another device.

## 6. Protocol specification

Registration and authentication each take one request and one response; both
send the same fixed-layout envelope.

```mermaid
sequenceDiagram
    participant C as Client (SDK or agent)
    participant S as Server (verifier)
    participant D as Records, replay cache
    C->>C: 1. Derive site key, prove
    C->>S: 2. Envelope: 108 B + metadata
    S->>S: 3. Check timestamp window
    S->>D: 4. Look up key_id
    S->>S: 5. Verify proof strictly
    S->>D: 6. Insert nonce, once
    S->>C: 7. Session token, or 401
```

The client proves locally and sends one envelope; the server answers after two
store operations. Registration has the same shape, with the public key attached
and a record written instead of read.

### Envelope

| Field | Bytes | Content |
| --- | --- | --- |
| `suite` | 1 | `0x01` Ed25519, `0x02` ECDSA P-384, `0x03` P-384 + ML-DSA-44 |
| `type` | 1 | `0x01` register, `0x02` authenticate, `0x03` request proof, `0x04` rotate |
| `key_id` | 16 | Identifies the verifier record |
| `timestamp` | 8 | Milliseconds since the Unix epoch, big-endian |
| `nonce` | 16 | Fresh random bytes per proof |
| `metadata_len` | 2 | 0 to 1024 |
| `metadata` | variable | Deterministic CBOR map; see section 7 |
| `proof` | 64, 96 or 2516 | Ed25519 `R || s`; ECDSA `r || s`; ECDSA then ML-DSA-44 signature |

The fixed part is 108, 140 or 2560 bytes. A registration is the envelope
followed by the public key. Over HTTP it travels as base64url (about 144
characters plus metadata for Ed25519, about 3.5 kB for the hybrid) in one of
two places. Login and registration forms
send it in the form data as a `knonos=<base64url(envelope)>` field. Any request
can instead send it as `Authorization: Knonos <base64url(envelope)>`. Request
proofs (`type = 0x03`) must use the header, because the body digest is part of
their transcript. The server accepts either and rejects a request that carries
both.

### Transcript

The prover and verifier each build the same byte string and the proof is
computed over it:

```
M = "knonos/v1/proof" || 0x00
    || suite || type
    || u16(len(rp_id)) || rp_id
    || X
    || timestamp || nonce
    || u16(metadata_len) || metadata
    || u16(len(context)) || context

proof  = the suite's signature(s) of M    // Ed25519: c = SHA-512(R || X || M)
```

`context` is empty for register and authenticate. For a request proof it is the
SHA-256 of the HTTP method, path, query and body digest. It is not sent, because
the server recomputes it from the request.

Every field is length-prefixed or fixed-width, so no two different inputs
produce the same transcript. The server always inserts its own `rp_id`.

### Registration

1. The client derives the site key and builds an envelope with `type = 0x01`.
2. It sends the envelope together with the 32-byte public key `X`.
3. The server checks that `key_id` matches `X`, verifies the proof, and stores
   the record.

The proof shows the registrant really holds the key. A site that ties accounts
to an invitation or email puts its own token in the metadata.

### Authentication: verifier steps, in order

1. Parse the envelope. Reject unknown suites and types, and metadata over 1024
   bytes.
2. Reject if the timestamp differs from server time by more than the window, 30
   seconds by default.
3. Look up the record by `key_id`.
4. Rebuild `M` and verify the proof with strict rules: canonical `s`, canonical
   point encodings, no small-order `X` or `R`.
5. Atomically insert `(key_id, nonce)` into the replay cache; reject if it was
   already there.
6. Apply metadata policy and issue a session.

The signature is checked before the cache insert, so an attacker cannot fill the
cache with forged entries.

All failures return the same `401 invalid_proof`, so responses do not reveal
which keys are registered. The one exception is `401 clock_skew`, which carries
the server time; the client retries once with a corrected offset.

### After authentication

The server issues its usual session token. API clients, and sites that want
resistance to stolen session tokens, instead attach a request proof
(`type = 0x03`) to each sensitive call at a cost of 108 bytes and well under
1 ms.

## 7. Request metadata and replay protection

Metadata is hashed into the proof's challenge, so it cannot be changed, removed
or moved to another proof without invalidating it.

Metadata is what the client asserts about itself. The proof guarantees that the
key holder said it, not that it is true. The server should compare it with what
it observes directly, such as the source IP address and the `Origin` header, and
treat a mismatch as a risk signal.

| Key | Field | Content |
| --- | --- | --- |
| 1 | `origin` | Full origin as the client sees it, e.g. `https://app.example.com` |
| 2 | `platform` | `web`, `native` or `service` |
| 3 | `device_id` | 16 random bytes created per installation; not a hardware identifier |
| 4 | `client_version` | SDK name and version |
| 5 | `challenge` | Server challenge, in challenge mode only |
| 6 | `channel_binding` | TLS exporter value; native clients only, browsers cannot read it |
| 7 | `site_token` | Opaque token issued by the site, e.g. an invitation |
| 8 | `ext` | Application-defined map, e.g. a coarse location or tenant |

The encoding is a CBOR map with integer keys in deterministic order. The
verifier does not need to store metadata; logging it for audit is a site
decision.

### Replay protection modes

| Mode | Round trips | Server state | Guarantee | Use |
| --- | --- | --- | --- | --- |
| Timestamp and nonce cache | 1 | `(key_id, nonce)` kept for 60 s; about 32 bytes per recent login | Each proof is accepted once, within the window | Default |
| Server challenge | 2 | None for issuing: the challenge is an HMAC over its expiry time | Proof is fresh by construction | High-value actions; clients without a reliable clock |
| Request proof | 0 extra | Same nonce cache | Each call is bound to its method, path and body | APIs |

The nonce cache scales with login rate, not with the number of users. One
million logins per minute needs roughly 32 MB.

The default mode has one known weakness. Someone with brief use of the key can
compute proofs for future timestamps and use them later. Challenge mode closes
this, and is recommended for actions such as payments or key rotation.

## 8. Security analysis

The proof inherits the well-studied security of Schnorr and Ed25519, ECDSA,
and ML-DSA; the residual risks sit in key custody on the client and in the
open questions about elliptic curves (section 4.1).

### Properties

- **Zero knowledge.** For suite `0x01`, a proof can be simulated without the
  secret in the random-oracle model, so transcripts reveal nothing about `x`
  beyond the public key. ECDSA has no such proof, though no attack learns the
  key from honest signatures.
- **Soundness.** Producing a valid proof without the key requires forging the
  suite's signature: a discrete logarithm on Curve25519 (`0x01`) or P-384
  (`0x02`), or both a P-384 forgery and an ML-DSA-44 forgery (`0x03`).
- **Non-malleability.** Strict verification makes each proof unique to its
  transcript: canonical encodings, low-`s` ECDSA, and ML-DSA's own encoding
  checks.
- **Phishing resistance.** The key and the transcript both depend on the origin
  the client actually reached.
- **Unlinkability.** Site keys are outputs of HKDF under the root and are
  independent to anyone without it.
- **No server secrets.** Verifier records are public data.

### Risks and mitigations

| Risk | Mitigation | Residual |
| --- | --- | --- |
| Repeated or biased proof nonce `r` reveals the key | Nonce derived deterministically as in Ed25519 and mixed with fresh randomness; never supplied by the caller | Low |
| Script injection in site-scoped mode | Non-extractable browser key, strict Content Security Policy, short proof lifetime | Script can obtain proofs while it runs |
| Tampered WASM module | Subresource Integrity, reproducible builds, agent mode | A malicious site controls its own page |
| Timing side channels | Constant-time arithmetic library; keystore-held keys where available | WASM engines do not guarantee constant time |
| Malformed keys and proofs | Strict verification; small-order keys rejected at registration | Low |
| Cross-protocol reuse of a key | Domain-separation tags; site keys are used for Knonos transcripts only | Low |
| Pre-computed future proofs | Challenge mode for sensitive actions | Present in default mode |
| Account enumeration and flooding | Uniform errors; rate limits per address and per `key_id`; verification costs microseconds | Low |
| Root secret stolen | OS keystore, biometric gate, encrypted backups | Affects every site until each key is rotated |
| Quantum attack on discrete logarithms | Hybrid suite `0x03`; verifiers can refuse the other suites | Records on suites `0x01` and `0x02` must rotate to `0x03` while their keys are still trusted |
| Undisclosed weakness in 256-bit curves (December 2026 advisory) | Suites `0x02` and `0x03` avoid 256-bit curves | Ed25519 records remain exposed until rotated |
| Flaw in ML-DSA or its young implementations | Suite `0x03` also requires ECDSA P-384 | Low |

### Assurance work

The plan includes a symbolic model of the protocol in Tamarin or ProVerif,
fuzzing of the envelope parser, cross-implementation test vectors, and an
external cryptographic review before version 1.0.

## 9. Performance and size budget

Cryptographic work is expected to total under 2 ms across both sides, so the
100 ms target is spent almost entirely on the network round trip.

| Step | Native (approx.) | WASM in a browser (approx.) |
| --- | --- | --- |
| Derive site key; cached per session | 0.05 ms | 0.3 ms |
| Build transcript and prove | 0.03 ms | 0.2 ms |
| Verify on the server | 0.06 ms | 0.4 ms on an edge runtime |
| Replay cache insert | 0.2 to 1 ms | same |
| Load the WASM module, once per page | not applicable | 5 to 20 ms |

These were estimates for Ed25519; measured figures for all three suites follow.
The acceptance thresholds below are what Phase 1 and Phase 2 must demonstrate.

### Measured, 2026-12-07

Native figures are one core of an Apple Silicon laptop, release build, with
AWS-LC verifying P-384 (the `aws-lc` feature, on by default in
`knonos-server`; pure Rust is about four times slower). Browser figures are
the median and 99th percentile of 300 proofs, including the SDK's own check of
each signature.

| | Ed25519 | ECDSA P-384 | P-384 + ML-DSA-44 |
| --- | --- | --- | --- |
| Envelope with typical metadata | 189 B | 221 B | 2641 B |
| Prove, native | 0.014 ms | 0.16 ms | 0.50 ms |
| Verify, native (key parsed) | 0.035 ms | 0.17 ms | 0.22 ms |
| Verifications per second per core | 28,000 | 5,800 | 4,400 |
| Prove in Chrome 158, WebCrypto keys | 0.1 / 0.4 ms | 2.9 / 3.4 ms | 3.6 / 4.4 ms |
| Prove in Firefox 159 and WebKit 27.2 (ML-DSA in the worker) | 0 / 1 ms | 3 / 5 ms | 4 / 10 ms |

P-384 and the hybrid meet every threshold except verification throughput:
no library measured reaches 10,000 P-384 verifications per second per core
(AWS-LC about 5,800, pure Rust about 1,400, ring about 1,600). Servers that
need more throughput per core should budget more cores, or accept Ed25519
with its risk.

### Acceptance thresholds

- Proving: 99th percentile under 5 ms in WASM on a mid-range phone.
- Verification: 99th percentile under 1 ms; at least 10,000 verifications per
  second per core.
- WASM module: under 150 kB compressed.
- End-to-end login excluding network: under 10 ms.

### Sizes on the wire and at rest

| Item | `0x01` Ed25519 | `0x02` P-384 | `0x03` P-384 + ML-DSA-44 |
| --- | --- | --- | --- |
| Proof envelope, no metadata | 108 B | 140 B | 2560 B |
| Typical metadata | about 80 B | about 80 B | about 80 B |
| Registration request, no metadata | 140 B | 189 B | 3921 B |
| Verifier record | 77 B | 94 B | 1406 B |
| WASM module, all suites | 135 kB compressed | | |

## 10. Implementation architecture

One Rust core holds all protocol logic and is compiled to WASM for browsers and
to native code everywhere else, so every platform runs the same implementation.

| Component | Role | Targets |
| --- | --- | --- |
| `knonos-core` | Envelope codec, transcript, key derivation, prove, verify. `no_std`, no I/O | All |
| `knonos-wasm` | WASM build plus TypeScript SDK; browser key storage | Browsers, Node, edge runtimes |
| `knonos-ffi` | C interface and generated Swift, Kotlin and Python bindings | iOS, Android, desktop, services |
| `knonos-server` | Verifier, replay-cache interface with in-memory and Redis backends, HTTP middleware | Rust servers; Node through WASM |
| `go/` | The same verifier pipeline in Go, on the standard library's Ed25519, ECDSA and ML-DSA; shares vectors, challenge format and Redis layout with `knonos-server` | Go servers |
| `knonos-agent` | Root custody as a browser extension and a CLI | Desktop browsers, terminals |
| `spec/` | Normative specification and JSON test vectors every implementation must pass | Documentation |

The core separates building the transcript from signing it. Signing goes through
a small `Signer` interface with two implementations: the built-in one, and one
that delegates to a platform keystore so the key never enters application
memory.

Dependencies are `curve25519-dalek` and `ed25519-dalek`, `p384` and `ecdsa`,
`ml-dsa` (all RustCrypto, pure Rust), optionally `aws-lc-rs` for faster P-384
verification on servers, plus `sha2`, `hmac`, `zeroize`, `getrandom` and a
small CBOR codec. No new elliptic-curve or lattice arithmetic is written. The
`ml-dsa` crate is at version 0.1 and unaudited; the hybrid suite exists partly
so that a flaw in it is not enough to forge a proof.

### Key storage by platform

| Platform | Storage | Note |
| --- | --- | --- |
| Browser page | Non-extractable WebCrypto keys in IndexedDB, one per algorithm of the suite | Fallback per algorithm: key held by WASM in a dedicated worker. As of December 2026 every desktop browser tested has P-384 and Ed25519 in WebCrypto; only Chromium has ML-DSA-44, so Firefox and Safari hold the hybrid's ML-DSA half in the worker |
| Browser extension | Extension storage, root wrapped by a passphrase-derived key | Pages talk to it by message passing |
| macOS and iOS | Keychain item gated by biometrics | The Secure Enclave has no Curve25519 signing, so the key is Keychain-protected, not enclave-bound |
| Android | Android Keystore | Ed25519 support depends on API level; to be confirmed |
| Windows and Linux | DPAPI; Secret Service or a TPM-sealed file | |
| Services | Secret manager, or a file with owner-only permissions | |

## 11. Lifecycle

The root never changes; everything that must change over time (devices,
compromised keys, algorithms) is handled at the site-key level.

- **Backup.** The root is shown once as a 24-word recovery phrase, or exported
  as a file encrypted with Argon2id and XChaCha20-Poly1305.
- **Recovery.** Restoring the root on a new device reproduces every site key
  with no server involvement. With no backup the persona is lost; a site may
  offer its own fallback, such as email, which is then as strong as that
  channel.
- **Several devices.** Devices sharing the root produce the same site key and
  are told apart by `device_id`. In site-scoped mode an authenticated session
  can register an additional key; each costs one more 77-byte record.
- **Key rotation.** One request, in challenge mode, carries two `type = 0x04`
  proofs and the next public key: the current key authorises the next key,
  suite and `epoch + 1`, and the next key proves possession, bound to the
  current key's identifier and nonce so it cannot be attached to another
  record's rotation. The server applies its suite policy to both keys, then
  replaces the record (spec section 6.5). A rotation from Ed25519 to the
  hybrid suite is about 4.2 kB. The browser SDK keeps the next key as pending
  until the server answers.
- **Revocation.** The site deletes the record. The user can do this from any
  authenticated session.
- **Algorithm agility.** The suite byte selects the proof system, and the
  verifier is configured with the suites it accepts. Moving a record to
  another suite is a rotation in which the old key authorises the new one; the
  rotate context names the next key's suite. This must happen while the old
  suite is still trusted.
- **Versioning.** Every hash input starts with a `knonos/v1` tag, so a future
  version cannot be confused with this one.

## 12. Open questions and risks

The first three questions change the design and should be settled before the
specification is frozen in Phase 0. They are tracked in [TODO.md](TODO.md).

1. Is proving knowledge of a key enough, or must version 1 support anonymous
   membership or attribute proofs? The second needs a SNARK suite and a longer
   plan.
2. Should sites be unable to link a persona across each other? The design
   assumes yes, through per-site keys. A single global public key is simpler but
   trackable.
3. Are site-scoped keys acceptable for browser users with no extension
   installed, or is the agent required?
4. Is `rp_id` the registrable domain, so subdomains share an identity, or the
   full origin?
5. Is losing a persona when no backup exists acceptable, or must sites provide a
   fallback?
6. Are the defaults right: a 30-second freshness window and a 1 kB metadata cap?
7. ~~Should hybrid post-quantum suite 2 ship with version 1.0 or after it?~~
   Decided 2026-12-07: it ships as suite `0x03` and is the default (section 4.1).
8. Will the specification and code be open source, and under which licence?

### Main risks to the plan

- Browser support for non-extractable ML-DSA keys is limited to Chromium;
  elsewhere the WASM-held fallback is weaker against script injection, though
  the hybrid's P-384 half stays non-extractable.
- The elliptic-curve news of December 2026 is unexplained. If it turns out to
  affect P-384 as well, suite `0x03` still holds, but suites `0x01` and `0x02`
  would have to be refused.
- An external audit can surface changes late. Freezing the wire format in
  Phase 0 and modelling it early reduces this.
- The performance figures here are unmeasured. They have a margin of roughly 50
  times against the 100 ms target, so the risk is low.
