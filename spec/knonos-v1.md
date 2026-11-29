# Knonos protocol, version 1: wire specification

Status: draft, not frozen. Open decisions D-1 to D-8 in [TODO.md](../TODO.md)
may change it. Rationale is in [DESIGN.md](../DESIGN.md); this document says
only what an implementation must do.

The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.
The reference implementation is `crates/knonos-core`, and every
implementation MUST pass [`vectors/v1.json`](vectors/v1.json).

## 1. Notation

- `||` is byte concatenation.
- `u16(n)`, `u32(n)`, `u64(n)` are big-endian unsigned integers.
- `SHA-256`, `SHA-512` and `HKDF-SHA-512` are as in FIPS 180-4 and RFC 5869.
- Ed25519 is as in RFC 8032, with the verification rules of section 6.3.
- String constants are ASCII with no terminator.

## 2. Relying-party identifier

`rp_id` is the host name of the origin the client is connected to.

1. It MUST be 1 to 253 bytes of dot-separated labels.
2. Each label MUST be 1 to 63 bytes from `a-z`, `0-9` and `-`, and MUST NOT
   start or end with `-`.
3. Internationalised names MUST be in punycode (`xn--`). Upper case, ports,
   schemes and a trailing dot MUST be rejected, not normalised.
4. A client MUST compute `rp_id` from the connection's origin and MUST NOT
   accept it from the server.

Open: D-4 decides whether this is the full host or the registrable domain.

## 3. Key derivation

```
root      = 32 bytes from a CSPRNG, generated once
site_seed = HKDF-SHA-512(salt = "knonos/v1/site-seed",
                         ikm  = root,
                         info = u16(len(rp_id)) || rp_id || u32(epoch),
                         L    = 32)
(x, X)    = Ed25519 key pair with secret key site_seed   (RFC 8032 5.1.5)
key_id    = SHA-256("knonos/v1/key-id" || X)[0..16]
```

`epoch` starts at 0 and increments by one on each rotation.

## 4. Metadata

Metadata is a CBOR map (RFC 8949) restricted as follows. A decoder MUST reject
any input that breaks a rule, so that each metadata value has exactly one
encoding.

1. No metadata is encoded as zero bytes. An empty map (`0xa0`) MUST be
   rejected.
2. Encoded metadata MUST NOT exceed 1024 bytes.
3. Only major types 0 (unsigned integer), 2 (byte string), 3 (text string)
   and 5 (map) appear. Every length and integer MUST use the shortest head
   encoding. Indefinite lengths MUST be rejected.
4. Top-level keys are unsigned integers from the table below, in strictly
   ascending order. Unknown keys MUST be rejected.
5. Key 8 (`ext`) is a non-empty map of text keys to text values. Its keys MUST
   be in strictly ascending order of their encoded bytes (RFC 8949 section
   4.2.1), which places shorter keys first.
6. Text MUST be valid UTF-8.

| Key | Name | Type | Constraint |
| --- | --- | --- | --- |
| 1 | `origin` | text | |
| 2 | `platform` | text | `web`, `native` or `service` |
| 3 | `device_id` | bytes | exactly 16 bytes |
| 4 | `client_version` | text | |
| 5 | `challenge` | bytes | |
| 6 | `channel_binding` | bytes | |
| 7 | `site_token` | bytes | |
| 8 | `ext` | map | text to text, non-empty |

## 5. Envelope

| Offset | Size | Field | Value |
| --- | --- | --- | --- |
| 0 | 1 | `suite` | `0x01` |
| 1 | 1 | `type` | `0x01` register, `0x02` authenticate, `0x03` request, `0x04` rotate |
| 2 | 16 | `key_id` | section 3 |
| 18 | 8 | `timestamp` | `u64`, milliseconds since the Unix epoch |
| 26 | 16 | `nonce` | fresh random bytes |
| 42 | 2 | `metadata_len` | `u16`, at most 1024 |
| 44 | n | `metadata` | section 4 |
| 44 + n | 64 | `proof` | Ed25519 signature `R || s` |

An envelope MUST be exactly `108 + metadata_len` bytes. Unknown `suite` or
`type` values MUST be rejected.

A **registration request** is `X || envelope`, where the envelope has type
register.

### 5.1 HTTP carriage

The envelope (or registration request) is base64url-encoded without padding,
and carried either as the form field `knonos=<value>` or the header
`Authorization: Knonos <value>` (scheme name case-insensitive). Request
proofs MUST use the header. A request carrying both, more than one `knonos`
field, or more than one `Authorization` header MUST be rejected. Decoders
MUST reject padding and non-zero trailing bits.

For a request proof the verifier computes `method` and `target` from the
request line: the method exactly as received (clients SHOULD send it in upper
case; browsers normalise only the common methods), and the path and query
exactly as received, including a bare `?`, excluding any fragment. Behind a
proxy or router that rewrites the path, the verifier MUST use the path the
client sent.

## 6. Proofs

### 6.1 Transcript

```
M = "knonos/v1/proof" || 0x00
    || suite || type
    || u16(len(rp_id)) || rp_id
    || X
    || u64(timestamp) || nonce
    || u16(len(metadata)) || metadata
    || u16(len(context)) || context
```

`context` is never transmitted; the verifier computes it.

| Type | `context` |
| --- | --- |
| register, authenticate | empty |
| request | `request_context` below |
| rotate | `"knonos/v1/rotate" || 0x00 || X_next || u32(epoch_next)` |

```
request_context = SHA-256("knonos/v1/request" || 0x00
                          || u32(len(method)) || method
                          || u32(len(target)) || target
                          || SHA-256(body))
```

`method` is the upper-case method. `target` is the request target exactly as
sent on the request line, path and query together, so `/a`, `/a?` and `/a?b`
differ. `body` is the body as sent, or zero bytes. Inputs longer than
2^32 - 1 bytes MUST be rejected.

Both prover and verifier MUST reject a `context` that does not have the form
its type requires: empty, 32 bytes, or 53 bytes starting with
`"knonos/v1/rotate" || 0x00`. In particular a request proof over an empty
context MUST NOT be produced or accepted.

### 6.2 Signing

`proof = Ed25519.Sign(x, M)`. Signers SHOULD hedge the nonce. In the
reference implementation the RFC 8032 nonce prefix is replaced by
`SHA-512("knonos/v1/hedge" || 0x00 || prefix || entropy)[0..32]` with 32 fresh
random bytes of `entropy`. The result is an ordinary Ed25519 signature, so
verifiers cannot tell hedged and deterministic signatures apart.

A signer MUST NOT reuse a `nonce` (the envelope field) with the same key.

### 6.3 Verification

A verifier MUST perform these steps, in this order, and accept only if all
pass:

1. Decode the envelope (section 5), including metadata (section 4).
2. Check `type` is the type the endpoint expects, and that the verifier's
   own `context` has the form that type requires (section 6.1).
3. Check `|timestamp - now| <= max_skew`. The default `max_skew` is 30 000 ms.
4. Look up the record by `key_id`, and check
   `key_id = SHA-256("knonos/v1/key-id" || X)[0..16]`.
5. Rebuild `M` with the verifier's own `rp_id` and `context`.
6. Verify `proof` over `M` under `X`, rejecting if:
   - `s` is not canonical (`s >= l`). Implementations SHOULD perform this
     check themselves rather than rely on a library default that a build
     option can disable;
   - `R` does not decode, or is of small order;
   - `X` is not a canonical encoding, or is of small order;
   - the encoding of `[s]B - [k]X` differs from the bytes of `R`, where
     `k = SHA-512(R || X || M) mod l` (cofactorless equation).
7. Atomically insert `(key_id, nonce)` into a replay cache, and reject if the
   pair is already present. An entry MUST be kept until the proof can no
   longer be accepted by any endpoint sharing the cache: until the
   challenge's expiry if the proof carries a challenge (every endpoint
   rejects it once the challenge expires), otherwise until
   `timestamp + max_skew`. An entry MUST NOT outlive these bounds because of
   a client-chosen timestamp. A verifier SHOULD limit live entries per
   `key_id`, and MUST rate-limit registration separately, since each
   registration brings a new `key_id`. If the cache cannot answer, reject.

On a lookup miss at step 4 a verifier SHOULD still perform step 6 against a
fixed dummy key, so that response time does not reveal which keys are
registered.

For a registration request a verifier MUST use `X` from the request in place
of step 4's lookup, and after steps 1 to 6 MUST also reject an `X` that is not
in the prime-order subgroup. Keys that reach the verifier by any other route
(an import, a migration) MUST pass the same check before they are stored, since
verification of stored keys checks only for small order.

Responses MUST NOT reveal which step failed, except that a step 3 failure MAY
return `clock_skew` with the server's time. Step 3 precedes the lookup so that
this reply says nothing about which keys are registered.

### 6.4 Challenge mode

A verifier MAY issue challenges for clients without a reliable clock and for
high-value actions. A challenge is 24 bytes:

```
challenge = u64(expiry_ms) || HMAC-SHA-256(K, "knonos/v1/challenge" || 0x00
                                           || u16(len(rp_id)) || rp_id
                                           || u64(expiry_ms))[0..16]
```

`K` is a 32-byte server secret shared by all servers of the relying party.
Issuing stores nothing. The client places the challenge in metadata key 5,
which the transcript covers.

When a proof carries a challenge the verifier MUST check the tag in constant
time, and MUST reject it if `expiry_ms <= now` or `expiry_ms - now` exceeds
the verifier's challenge lifetime (default 60 000 ms). An endpoint that
requires challenge mode replaces step 3 with this check. Which mode an
endpoint uses is server policy; a client MUST NOT be able to select it, or a
challenge-mode endpoint could be downgraded. An endpoint in timestamp mode still performs step 3,
and still rejects a proof carrying an invalid challenge.

## 7. Domain-separation tags

| Tag | Use |
| --- | --- |
| `knonos/v1/site-seed` | HKDF salt, section 3 |
| `knonos/v1/key-id` | key identifier, section 3 |
| `knonos/v1/proof` | transcript, section 6.1 |
| `knonos/v1/request` | request context, section 6.1 |
| `knonos/v1/rotate` | rotate context, section 6.1 |
| `knonos/v1/hedge` | nonce hedging, section 6.2 |
| `knonos/v1/challenge` | challenge MAC, section 6.4 |

## 8. Not yet specified

- Rotation request layout on the wire, and the new key's own proof of
  possession (P3-8).
- Recovery phrase and backup file formats (P3-7).
