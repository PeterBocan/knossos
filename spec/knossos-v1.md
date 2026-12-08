# Knossos protocol, version 1: wire specification

Status: proof-of-concept draft, not frozen. The rationale is in the
whitepaper ([`paper/knossos.tex`](../paper/knossos.tex)); this document says
only what an implementation must do. This specification and its test
vectors are licensed under CC BY 4.0.

The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.
The reference implementation is `crates/knossos-core`, and every
implementation MUST pass [`vectors/v1.json`](vectors/v1.json), except that
the derived keys of the experimental suites `0x04` to `0x06` depend on the
reference implementation's prime search (section 3): for those, an
implementation need only verify the proofs.

## 1. Notation

- `||` is byte concatenation.
- `u16(n)`, `u32(n)`, `u64(n)` are big-endian unsigned integers.
- `SHA-256`, `SHA-384`, `SHA-512`, `HMAC-SHA-512` and `HKDF-SHA-512` are as
  in FIPS 180-4, RFC 2104 and RFC 5869.
- Ed25519 is as in RFC 8032, ECDSA and P-384 as in FIPS 186-5 and SEC 1,
  ML-DSA-44 as in FIPS 204; each with the verification rules of section 6.3.
- String constants are ASCII with no terminator.

## 1.1 Suites

The `suite` byte names the proof system. It is part of the transcript, so a
proof is valid only under the suite it was made for.

| Suite | Name | Public key `X` | Proof |
| --- | --- | --- | --- |
| `0x01` | `ed25519` | Ed25519 point, 32 bytes | Ed25519 signature `R || s`, 64 bytes |
| `0x02` | `p384` | compressed SEC 1 P-384 point, 49 bytes | ECDSA P-384 / SHA-384 `r || s`, 96 bytes |
| `0x03` | `p384-mldsa44` | P-384 key `||` ML-DSA-44 key, 49 + 1312 = 1361 bytes | ECDSA signature `||` ML-DSA-44 signature, 96 + 2420 = 2516 bytes |
| `0x04` | `rsa2048` (experimental) | RSA modulus, 256 bytes | RSA-PSS, SHA-256, 256 bytes |
| `0x05` | `rsa3072` (experimental) | RSA modulus, 384 bytes | RSA-PSS, SHA-384, 384 bytes |
| `0x06` | `rsa3072-mldsa44` (experimental) | RSA-3072 modulus `||` ML-DSA-44 key, 384 + 1312 = 1696 bytes | RSA-PSS signature `||` ML-DSA-44 signature, 384 + 2420 = 2804 bytes |

Suite `0x03` is a hybrid: both signatures are over the same transcript and
both MUST verify. It stays secure if either P-384 or ML-DSA-44 is broken,
and, with the experimental `0x06`, the only suite expected to resist a
quantum computer. Suites `0x01` and `0x02` rest on elliptic curves alone.

Suites `0x04` to `0x06` are an experiment. They use RSA-PSS (RFC 8017,
section 8.1) with `e = 65537`, MGF1 over the suite's hash and a salt as long
as the hash (32 bytes with SHA-256 for RSA-2048, 48 bytes with SHA-384 for
RSA-3072). They rest on factoring rather than on elliptic curves, so suite
`0x06` is a hybrid with no curve at all, which stays secure if either
factoring or ML-DSA-44 holds. A quantum computer breaks RSA as it breaks
the curves. RSA-2048 gives about 112 bits of classical security and
RSA-3072 about 128 (NIST SP 800-57). A verifier SHOULD NOT accept these
suites unless configured to, and the reference verifier does not.

A verifier MUST be configurable with the set of suites it accepts, and MUST
reject any proof or registration of another suite (section 6.3, step 2).
Dropping a suite also stops its records from authenticating or authorising
their own rotation, so a relying party SHOULD move records to a kept suite
(section 6.1, rotate) before it drops one.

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
info      = u16(len(rp_id)) || rp_id || u32(epoch)             (suite 0x01)
          = u16(len(rp_id)) || rp_id || u32(epoch) || suite    (other suites)
          = u16(len(rp_id)) || rp_id || u32(epoch) || suite
            || u8(len(account)) || account                     (labelled account)
site_seed = HKDF-SHA-512(salt = "knossos/v1/site-seed", ikm = root, info, L = 32)
key_id    = SHA-256("knossos/v1/key-id" || X)[0..16]
```

The key pair `(x, X)` comes from `site_seed` as follows.

- Suite `0x01`: the Ed25519 key pair with secret key `site_seed`
  (RFC 8032 section 5.1.5).
- P-384 (suites `0x02` and `0x03`): the secret scalar `d` is the first
  `c_i = HMAC-SHA-512(site_seed, "knossos/v1/p384-key" || 0x00 || u8(i))[0..48]`,
  for `i = 0, 1, ...`, that read as a big-endian integer satisfies
  `1 <= c_i < n`. `X` is `[d]G` in compressed SEC 1 form (`0x02` or `0x03`
  followed by `x`).
- ML-DSA-44 (suite `0x03`): `ML-DSA.KeyGen_internal(ξ)` (FIPS 204,
  algorithm 6) with
  `ξ = HMAC-SHA-512(site_seed, "knossos/v1/ml-dsa-44-key" || 0x00)[0..32]`.

`epoch` starts at 0 and increments by one on each rotation. The suite byte in
`info` gives each suite an independent key from the same root; suite `0x01`
omits it for compatibility with keys derived before suites existed.

For suites `0x04` to `0x06` a key is not a simple function of the seed: the
reference implementation runs the `rsa` crate's prime search (two primes,
`e = 65537`) on a random stream of `HMAC-SHA-512(K, u64(i))` blocks, `i = 0,
1, ...`, where `K = HMAC-SHA-512(site_seed, "knossos/v1/rsa-key" || 0x00 ||
s)` and `s` is `0x04` for a 2048-bit modulus and `0x05` for a 3072-bit one
(so suite `0x06` uses `0x05`). The search is that of the `rsa` crate 0.10.0
with `crypto-primes` 0.7.2 and `crypto-bigint` 0.7.12, and another version
or implementation would have to reproduce it exactly to derive the same key,
so derived RSA keys are portable only within one implementation. The ML-DSA-44 half of suite `0x06` is derived as for suite
`0x03`. Browser clients generate RSA keys with WebCrypto instead.

### 3.1 Accounts

A persona may hold several accounts at one site. Each is selected by an
`account` label of 1 to 64 bytes of UTF-8, which stays on the client. A
labelled account's `info` always carries the suite byte, then the label's
length and the label; the default account has no label and its `info` is
unchanged. The three forms differ in length after the fixed `rp_id` and
`epoch` fields (0, 1, or at least 3 bytes), so they never collide. Keys of
different labels are independent, so the site cannot tell that two accounts
belong to one persona.

### 3.2 Site persona tag

```
persona = HKDF-SHA-512(salt = "knossos/v1/site-persona", ikm = root,
                       info = u16(len(rp_id)) || rp_id, L = 16)
```

The tag is the same for every account, suite and epoch of a persona at one
site, and unrelated between sites. A site that allows one account per
person asks for it at registration; the client then sends it in metadata
key 9, and the site refuses a registration whose tag an existing account
already has. A client MUST NOT send the tag unless the site asks, since it
links the persona's accounts at that site. The tag binds honest clients
only: anyone can create a second root, so it is a policy aid, not a
guarantee of one account per person. Clients whose keys are not derived from
a root use a random tag kept per site.

Keys created directly on a device, such as non-extractable WebCrypto keys,
are not derived from a root and need not follow this section; only `X` is
ever transmitted.

### 3.3 Recovery keys

An account MAY enrol a **recovery key** `R` at registration (section 5). It
is held offline, behind a code the user writes down, and can replace the account's key at
any time (section 6.6); the account's own key can never change or remove
it. This is SQRL's identity lock, generalised to a post-quantum KEM. `R`
SHOULD be of suite `0x03`, since it must still be trustworthy after the
elliptic-curve suites fall.

A code `u` is written in Crockford base32
(`0123456789ABCDEFGHJKMNPQRSTVWXYZ`) as blocks of 28 characters, in groups
of four joined by `-`. Each block holds 16 bytes of `u`: 26 data symbols,
the bytes most significant bit first with two zero bits after the last,
then two check symbols `c1 c2`, the remainder of `data(x) * x^2` divided by
`(x - 2)(x - 4)` over GF(32) with the primitive polynomial `x^5 + x^2 + 1`
(symbols as coefficients, highest degree first). This is a Reed-Solomon
code of distance 3, so any one or two wrong symbols in a block, including a
swapped pair, are detected. There are two kinds:

- a **rescue code**, for one account: `u` is 16 bytes from a CSPRNG, one
  block, 28 characters;
- an **identity code**, for a person's root-secret client: `u` is 32 bytes
  from a CSPRNG, two blocks, 56 characters, as long as the 32-byte root it
  derives.

A parser MUST ignore case, `-` and white space, MUST read `O` as `0` and
`I` and `L` as `1`, and MUST reject any other character, a wrong length,
non-zero padding bits or a wrong check.

A code is a bearer secret, bound to no origin: whoever learns it can recover
the account, at once. A client MUST take a code only in its own interface,
never from a page or a site, and SHOULD warn the user never to type it into
a web page.

From input keying material `ikm`, the recovery key and its handle are

```
seed_R = HKDF-SHA-512(salt = "knossos/v1/recovery-key", ikm,
                      info = u16(len(rp_id)) || rp_id || suite_R
                             [|| u8(len(account)) || account], L = 32)
(r, R) = the suite_R key pair from seed_R, as in section 3
handle = HKDF-SHA-512(salt = "knossos/v1/recovery-handle", ikm_h,
                      info = u16(len(rp_id)) || rp_id
                             [|| u8(len(account)) || account], L = 16)
```

The handle lets a client find its account's recovery data and epoch at the
site without its key.

**One code per account.** `ikm = ikm_h = u`, a rescue code, and the account
part is absent: the code already belongs to one account, and a client
recovering on a new device need not know the account's label. The client
generates a code at registration, enrols `R`, shows the code and forgets it.
The recovery data is empty. The browser prototype works this way.

**One code per person (identity lock).** `u` is an identity code, and the
account part is present for a labelled account (section 3.1). For a
root-secret client:

```
root       = HKDF-SHA-512(salt = "knossos/v1/root", ikm = u, info = "", L = 32)
lock_seed  = HKDF-SHA-512(salt = "knossos/v1/identity-lock", ikm = u, info = "", L = 32)
handle_key = HKDF-SHA-512(salt = "knossos/v1/recovery-handle-key", ikm = u, info = "", L = 32)
d          = P-384 scalar from lock_seed as in section 3, with tag
             "knossos/v1/identity-lock-p384"; D = [d]G
(dk, ek)   = ML-KEM-768.KeyGen_internal(d' || z), where d' || z =
             HMAC-SHA-512(lock_seed, "knossos/v1/identity-lock-ml-kem-768" || 0x00)
lock       = D (compressed, 49 bytes) || ek (1184 bytes) || handle_key
```

The code therefore restores the root on a new device. The everyday client
keeps `root` and `lock` but not `u`, which it handles only at set-up, restore
and recovery. `handle_key` is confidential: whoever holds it can compute the
person's recovery handle at any site and so find and link their accounts. To
enrol at a site it draws 32 fresh bytes `e_r` and computes

```
e        = P-384 scalar from e_r, tag "knossos/v1/identity-lock-p384"; E = [e]G
m        = HMAC-SHA-512(e_r, "knossos/v1/identity-lock-ml-kem-768" || 0x01)[0..32]
(c, k)   = ML-KEM-768.Encaps_internal(ek, m)         (FIPS 203, algorithm 17)
z        = x-coordinate of [e]D, 48 bytes
shared   = SHA-512("knossos/v1/identity-lock" || 0x00 || k || z
                   || E || D || c || ek)[0..32]
data     = E (compressed) || c                         (1137 bytes)
```

with `ikm = shared` and `ikm_h = handle_key`, then erases `e`, `m`, `k`,
`shared` and `r`. Only the code can compute `shared` again, from `data`:
`z = x([d]E)` and `k = ML-KEM-768.Decaps(dk, c)`. The combiner hashes both
shared secrets with both ciphertexts and both public keys, so `R` stays
secret if either P-384 ECDH or ML-KEM-768 does, without relying on
properties particular to either.

A client MUST make the new code available to the user before it sends the
registration or recovery request that enrols it, and MUST keep it available
until the site confirms (`Knossos-Key-Id` for recovery) or definitively
refuses (`401` or `409`) the request: if the answer is lost, the site may
have enrolled it, and then only that code can recover the account.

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
| 1 | `origin` | text | the client's origin (scheme, host, port); required by verifiers, section 6.3 |
| 2 | `platform` | text | `web`, `native` or `service` |
| 3 | `device_id` | bytes | exactly 16 bytes |
| 4 | `client_version` | text | |
| 5 | `challenge` | bytes | |
| 6 | `channel_binding` | bytes | |
| 7 | `site_token` | bytes | |
| 8 | `ext` | map | text to text, non-empty |
| 9 | `persona` | bytes | exactly 16 bytes; section 3.2 |

## 5. Envelope

| Offset | Size | Field | Value |
| --- | --- | --- | --- |
| 0 | 1 | `suite` | section 1.1 |
| 1 | 1 | `type` | `0x01` register, `0x02` authenticate, `0x03` request, `0x04` rotate, `0x05` recover |
| 2 | 16 | `key_id` | section 3 |
| 18 | 8 | `timestamp` | `u64`, milliseconds since the Unix epoch |
| 26 | 16 | `nonce` | fresh random bytes |
| 42 | 2 | `metadata_len` | `u16`, at most 1024 |
| 44 | n | `metadata` | section 4 |
| 44 + n | p | `proof` | section 1.1; `p` is fixed by `suite` |

An envelope MUST be exactly `44 + metadata_len + p` bytes. Unknown `suite`
or `type` values MUST be rejected.

A **registration request** is `envelope || X [|| recovery block]`, where
the envelope has type register and `X` is exactly the public-key length its
suite fixes. Any bytes after `X` MUST be exactly one recovery block.

A **recovery block** is

```
suite_R || R || handle (16 bytes) || u16(len(data)) || data
```

where `R` is exactly the public-key length `suite_R` fixes and `data`, the
recovery data the site stores and returns (section 3.3), is at most 2048
bytes.

A **rotation request** is `current || next || X_next`: two envelopes of type
rotate, then the next public key, exactly the length the `next` envelope's
suite fixes. `next.key_id` MUST equal the key identifier of `X_next`
(section 6.5).

A **recovery request** is `recovery || next || X_next || recovery block`:
two envelopes of type recover, the next public key (the length the `next`
envelope's suite fixes), then the recovery block that replaces the one
being used. `recovery.key_id` is the key identifier of the stored `R`, and
`next.key_id` MUST equal the key identifier of `X_next` (section 6.6).

### 5.1 HTTP carriage

The envelope (or registration request) is base64url-encoded without padding,
and carried either as the form field `knossos=<value>` or the header
`Authorization: Knossos <value>` (scheme name case-insensitive). Request
proofs MUST use the header. A request carrying both, more than one `knossos`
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
M = "knossos/v1/proof" || 0x00
    || suite || type
    || u16(len(rp_id)) || rp_id
    || X
    || u64(timestamp) || nonce
    || u16(len(metadata)) || metadata
    || u16(len(context)) || context
```

`context` is never transmitted; the verifier computes it. `X` has the
length its suite fixes, so no length prefix is needed.

| Type | `context` |
| --- | --- |
| authenticate | empty |
| register | empty; or, enrolling a recovery key, `"knossos/v1/recovery" || 0x00 || recovery block` |
| request | `request_context` below |
| rotate, current key | `"knossos/v1/rotate" || 0x00 || suite_next || X_next || u32(epoch_next)` |
| rotate, next key | `"knossos/v1/rotate" || 0x01 || key_id_current || nonce_current` |
| recover, recovery key | `"knossos/v1/recovery" || 0x01 || suite_next || X_next || u32(epoch_next) || recovery block_next` |
| recover, next key | `"knossos/v1/recovery" || 0x02 || key_id_R || nonce_R` |

```
request_context = SHA-256("knossos/v1/request" || 0x00
                          || u32(len(method)) || method
                          || u32(len(target)) || target
                          || SHA-256(body))
```

`method` is the method exactly as on the request line (clients SHOULD send
it in upper case). `target` is the request target exactly as
sent on the request line, path and query together, so `/a`, `/a?` and `/a?b`
differ. `body` is the body as sent, or zero bytes. Inputs longer than
2^32 - 1 bytes MUST be rejected.

Both prover and verifier MUST reject a `context` that does not have the form
its type requires: empty, 32 bytes, or for rotate either
`"knossos/v1/rotate" || 0x00` followed by a known `suite_next`, a key of that
suite's length and four bytes, or `"knossos/v1/rotate" || 0x01` followed by 32
bytes; for register, empty or `"knossos/v1/recovery" || 0x00` followed by a
valid recovery block; for recover, `"knossos/v1/recovery" || 0x01` followed
by a known suite, a key of its length, four bytes and a valid recovery block,
or `"knossos/v1/recovery" || 0x02` followed by 32 bytes. In
particular a request proof over an empty context MUST NOT be produced or
accepted. The next key may be of a different suite than the current one;
that is how a record moves to a stronger suite. A verifier MUST reject a
rotation whose `suite_next` it does not accept.

### 6.2 Signing

- Suite `0x01`: `proof = Ed25519.Sign(x, M)`.
- Suite `0x02`: `proof = r || s`, an ECDSA P-384 signature of `M` with
  SHA-384, each value 48 bytes big-endian. If `s > n/2` the signer MUST
  replace it with `n - s` (an equally valid signature) before sending.
- Suite `0x03`: `proof = ecdsa || mldsa`, where `ecdsa` is as for suite
  `0x02` and `mldsa = ML-DSA.Sign(sk, M, ctx = "")` (FIPS 204, algorithm 2,
  pure mode, empty context string), both over the same `M`.
- Suites `0x04` and `0x05`: `proof = RSASSA-PSS-SIGN(M)` with the suite's
  hash and salt length, exactly the modulus length.
- Suite `0x06`: `proof = rsa || mldsa`, the suite `0x05` signature then the
  ML-DSA-44 signature, both over the same `M`.

Signers SHOULD hedge. In the reference implementation: for Ed25519 the
RFC 8032 nonce prefix is replaced by
`SHA-512("knossos/v1/hedge" || 0x00 || prefix || entropy)[0..32]`; for ECDSA
`entropy` is the additional input of RFC 6979 section 3.6; for ML-DSA it is
`rnd`; for RSA-PSS the salt and the blinding come from the stream of
section 3 keyed by `HMAC-SHA-512(key seed, "knossos/v1/rsa-pss" || 0x00 ||
f || entropy || M)`, where `f` is `0x01` when hedging and `0x00`, with no
`entropy`, when signing deterministically. `entropy` is 32 fresh random
bytes. The results are ordinary
signatures, so verifiers cannot tell hedged and deterministic signatures
apart.

A signer MUST NOT reuse a `nonce` (the envelope field) with the same key.

### 6.3 Verification

A verifier MUST perform these steps, in this order, and accept only if all
pass:

1. Decode the envelope (section 5), including metadata (section 4).
2. Check `type` is the type the endpoint expects, that `suite` is one the
   verifier accepts (section 1.1), that the verifier's own `context` has
   the form that type requires (section 6.1), and that metadata `origin` is
   present and equal to one of the origins the verifier serves, serialised
   as a browser serialises an origin (`https://example.com`,
   `http://localhost:8080`). `rp_id` binds only the host; this check binds
   scheme and port, so a proof made for `http://` or for another port of
   the same host is refused.
3. Check `|timestamp - now| <= max_skew`. The default `max_skew` is 30 000 ms.
4. Look up the record by `key_id`. Check that the record's suite is the
   envelope's `suite`, and that
   `key_id = SHA-256("knossos/v1/key-id" || X)[0..16]`.
5. Rebuild `M` with the verifier's own `rp_id` and `context`.
6. Verify `proof` over `M` under `X` with the suite's rules, rejecting if
   any fails.

   Suite `0x01`, Ed25519:
   - `s` is not canonical (`s >= l`). Implementations SHOULD perform this
     check themselves rather than rely on a library default that a build
     option can disable;
   - `R` does not decode, or is of small order;
   - `X` is not a canonical encoding, or is of small order;
   - the encoding of `[s]B - [k]X` differs from the bytes of `R`, where
     `k = SHA-512(R || X || M) mod l` (cofactorless equation).

   Suite `0x02`, ECDSA P-384:
   - `X` is not 49 bytes starting `0x02` or `0x03`, its `x` is not below the
     field modulus, or it is not on the curve;
   - `r` or `s` is not in `[1, n - 1]`, or `s > n/2`;
   - the ECDSA verification of `M` with SHA-384 fails.

   Suite `0x03`, hybrid: the P-384 half of `X` and `ecdsa` fail the suite
   `0x02` rules, or `ML-DSA.Verify(pk, M, mldsa, ctx = "")` (FIPS 204,
   algorithm 3) fails, including on a malformed signature encoding. Both
   halves MUST be checked; neither may be skipped when the other passes.

   Suites `0x04` and `0x05`, RSA-PSS:
   - `X` is not exactly the modulus length (256 or 384 bytes) with its top
     bit set, or `n` is even;
   - the signature is not exactly the modulus length, or read as a
     big-endian integer is not below `n`;
   - RSASSA-PSS-VERIFY (RFC 8017, section 8.1.2) of `M` fails with the
     suite's hash, MGF1 and salt length.

   Suite `0x06`, hybrid: the RSA-3072 half of `X` and the RSA signature
   fail the suite `0x05` rules, or the ML-DSA-44 half fails as for suite
   `0x03`. Both halves MUST be checked.
7. Atomically insert `(key_id, nonce)` into a replay cache, and reject if the
   pair is already present. An entry MUST be kept until the proof can no
   longer be accepted by any endpoint sharing the cache: until the
   challenge's expiry if the proof carries a challenge (every endpoint
   rejects it once the challenge expires), otherwise until
   `timestamp + max_skew`. An entry MUST NOT outlive these bounds because of
   a client-chosen timestamp. A verifier SHOULD limit live entries per
   `key_id`, and MUST rate-limit registration separately, since each
   registration brings a new `key_id`. If the cache cannot answer, reject.
   A cache MUST treat an entry whose expiry is not after the latest time it
   has seen as already present, so that a server clock stepping backwards
   cannot reopen a proof whose entry was already removed.

On a lookup miss at step 4 a verifier SHOULD still perform step 6 against a
fixed dummy key, so that response time does not reveal which keys are
registered.

For a registration request a verifier MUST use `X` from the request in place
of step 4's lookup, MUST compute `context` from the recovery block if there
is one, and after steps 1 to 6 MUST also reject an Ed25519 `X` that is not in
the prime-order subgroup (P-384 has prime order). With a recovery block it
MUST also apply its suite policy to `suite_R`, reject `R = X` and an Ed25519
`R` outside the prime-order subgroup, and refuse an `R` or handle that
another account already has. Enrolment proves possession of `X` only, not of
`R`, so this uniqueness check is what stops one account from claiming
another's recovery key. Key identifiers and recovery-key identifiers share
one space: a verifier MUST refuse to register, or rotate or recover to, a
key that any record holds or awaits as its key, a pending rotation's next
key, or its recovery key. Keys that reach the verifier by any other route
(an import, a migration) MUST pass the same check before they are stored, since
verification of stored keys checks only for small order.

Responses MUST NOT reveal which step failed, except that a step 3 failure MAY
return `clock_skew` with the server's time. Step 3 precedes the lookup so that
this reply says nothing about which keys are registered.

### 6.4 Challenge mode

A verifier MAY issue challenges for clients without a reliable clock and for
high-value actions. A challenge is 24 bytes:

```
challenge = u64(expiry_ms) || HMAC-SHA-256(K, "knossos/v1/challenge" || 0x00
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

### 6.5 Rotation

A rotation moves a record to a new key, possibly of another suite. The
current key authorises the next key, and the next key proves possession of
itself, bound to that authorisation:

1. The current key signs an envelope of type rotate over the context
   `"knossos/v1/rotate" || 0x00 || suite_next || X_next || u32(epoch_next)`.
2. The next key signs an envelope of type rotate over the context
   `"knossos/v1/rotate" || 0x01 || key_id_current || nonce_current`, where
   `nonce_current` is the first envelope's nonce. This stops anyone from
   attaching a captured next-key proof to a rotation of a different record.

A verifier MUST:

1. Decode the request (section 5) and check both suites against its policy
   (section 1.1), including the next key's.
2. Apply the freshness checks (section 6.3 step 3, or section 6.4) to both
   envelopes. Rotation MUST use challenge mode (see below).
3. Look up the record by `current.key_id`; on a miss, proceed as for
   section 6.3. `epoch_next` is the record's stored epoch plus one, computed
   by the verifier, never taken from the client.
4. Verify `current` under the stored key with the first context, and `next`
   under `X_next` with the second (section 6.3 steps 4 to 6 for each).
5. Reject if `X_next` equals the stored key or the record's recovery key
   `R`, and reject an Ed25519 `X_next`
   outside the prime-order subgroup.
6. Insert both `(key_id, nonce)` pairs into the replay cache (section 6.3
   step 7).
7. Replace the record's key, suite and epoch atomically, rejecting the
   rotation if another record already has `key_id_next`, or if the record
   changed since step 3.

A verifier MUST NOT accept a rotate proof through the ordinary
authentication path (section 6.3): that would skip the next key's proof of
possession. Each rotation brings a fresh `key_id_next`, so per-key replay
limits do not bound it; a verifier MUST rate-limit rotation, as registration.

Rotation needs only the signing capability of the current key, not the
user's presence: script injected into the site can request one, to a key it
holds, and so take the account over permanently. A verifier SHOULD
therefore apply a rotation only after a cooling-off period, during which:

- the current key keeps working and the next key does not;
- the site shows the pending rotation to the user (and SHOULD notify them
  out of band where it can);
- the current key can cancel the rotation with a request proof (type
  request) bound to the site's cancellation endpoint, which MUST be in
  challenge mode; and
- no further rotation of the record is accepted.

Timestamp mode gives no recentness against someone who once had the use of a
key without holding it, such as injected script using a non-extractable key:
the client chooses the timestamp, so that party can sign proofs for any
future time and use them later. Rotation and cancellation therefore MUST
require a challenge. Otherwise pre-signed cancellations would let that party
block every rotation the owner starts, and pre-signed rotations would let it
take the account later. Pre-signed login proofs (and request proofs of
timestamp-mode endpoints) remain usable until the record's key changes, by
rotation or recovery; a site that needs recentness for logins MUST use
challenge mode for them too. Rotation does not evict a party that holds the
current key itself, which can cancel as well as the owner can: only recovery
(section 6.6) does. Recovery may stay in timestamp mode, since the recovery
key is offline and nobody can have signed with it ahead of time.

A client SHOULD keep the next key until it learns the outcome: if the
response is lost, only the server knows which key the record now has. Over
HTTP a server SHOULD confirm a successful rotation with the response header
`Knossos-Key-Id: <lowercase hex of key_id_next>`, plus, when a cooling-off
period applies, `Knossos-Rotation-Delay-Ms: <milliseconds>`. A client SHOULD
switch to the next key only on that confirmation, once the period has
passed, and discard it only on a definitive rejection (`401` or `409`).

### 6.6 Recovery

A recovery moves an account to a new key with the account's recovery key
`R` (section 3.3), and replaces `R`:

1. `R` signs an envelope of type recover over the context
   `"knossos/v1/recovery" || 0x01 || suite_next || X_next || u32(epoch_next)
   || recovery block_next`.
2. The next key signs an envelope of type recover over the context
   `"knossos/v1/recovery" || 0x02 || key_id_R || nonce_R`.

To learn `epoch_next` and, for an identity lock, the recovery data, a client
first asks the site for the record by its recovery handle. A site MAY answer
that lookup, SHOULD rate-limit it, since it is unauthenticated, and SHOULD
take the handle in a request body rather than a URL, which ends up in logs; the
handle is unguessable without the code or, for an identity lock, the lock.
If the record's epoch changes between the lookup and the request, for
example because a pending rotation takes effect, the request fails; a client
SHOULD read the epoch again and retry once.

A verifier MUST:

1. Decode the request (section 5) and apply its suite policy to the
   recovery key, the next key and the next recovery key.
2. Apply the freshness checks (section 6.3 step 3, or section 6.4) to both
   envelopes.
3. Look up the record by `recovery.key_id` among stored recovery keys; on a
   miss, proceed as for section 6.3. `epoch_next` is the record's epoch plus
   one, computed by the verifier.
4. Verify `recovery` under the stored `R` with the first context, and `next`
   under `X_next` with the second (section 6.3 steps 4 to 6 for each).
5. Reject if `X_next` or `R_next` equals `R`, if `R_next` equals `X_next`,
   and an Ed25519 `X_next` or `R_next` outside the prime-order subgroup.
6. Insert both `(key_id, nonce)` pairs into the replay cache.
7. Atomically, and at once: replace the record's key, suite, epoch and
   recovery block; cancel any pending rotation; and end the sessions of the
   old key. Reject if another record already has `X_next`, `R_next` or the
   new handle, or if the record changed since step 3.

There is no cooling-off period: `R` is held offline, and the account's own
key may be the one that was stolen. A rotation (section 6.5) MUST leave the
recovery block unchanged, and nothing but a recovery may change it. A
verifier MUST NOT accept a recover proof through any other path, and MUST
rate-limit recovery as it does rotation. A client MUST keep the new code
available as section 3.3 requires.

## 7. Domain-separation tags

| Tag | Use |
| --- | --- |
| `knossos/v1/site-seed` | HKDF salt, section 3 |
| `knossos/v1/p384-key` | P-384 scalar from a site seed, section 3 |
| `knossos/v1/ml-dsa-44-key` | ML-DSA-44 seed from a site seed, section 3 |
| `knossos/v1/key-id` | key identifier, section 3 |
| `knossos/v1/site-persona` | HKDF salt for the persona tag, section 3.2 |
| `knossos/v1/proof` | transcript, section 6.1 |
| `knossos/v1/request` | request context, section 6.1 |
| `knossos/v1/rotate` | rotate contexts, sections 6.1 and 6.5 (`0x00` current key, `0x01` next key) |
| `knossos/v1/hedge` | Ed25519 nonce hedging, section 6.2 |
| `knossos/v1/rsa-key` | RSA prime-search stream from a site seed, section 3 (experimental) |
| `knossos/v1/rsa-pss` | RSA-PSS salt and blinding stream in the reference signer (experimental) |
| `knossos/v1/challenge` | challenge MAC, section 6.4 |
| `knossos/v1/recovery-key` | HKDF salt for a recovery key, section 3.3 |
| `knossos/v1/recovery-handle` | HKDF salt for a recovery handle, section 3.3 |
| `knossos/v1/root` | HKDF salt for a root from an identity code, section 3.3 |
| `knossos/v1/identity-lock` | HKDF salt for the identity lock, and its KEM combiner, section 3.3 |
| `knossos/v1/identity-lock-p384` | P-384 scalars of the identity lock, section 3.3 |
| `knossos/v1/identity-lock-ml-kem-768` | ML-KEM-768 seed (`0x00`) and encapsulation randomness (`0x01`), section 3.3 |
| `knossos/v1/recovery-handle-key` | HKDF salt for the identity lock's handle key, section 3.3 |
| `knossos/v1/recovery` | enrolment and recovery contexts, sections 6.1 and 6.6 (`0x00` enrol, `0x01` recovery key, `0x02` next key) |

## 8. Not yet specified

- A backup file format for the identity lock (the identity code is the
  recovery phrase; section 3.3).
