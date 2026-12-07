package knonos

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"math/big"

	"filippo.io/edwards25519"
)

// KeyIDTag is hashed before the public key to form a KeyID.
const KeyIDTag = "knonos/v1/key-id"

// PublicKey is a validated site public key X. Each suite has one
// canonical encoding per key; Bytes returns it.
type PublicKey struct {
	suite Suite
	raw   []byte
	ed    ed25519.PublicKey
	ec    *ecdsa.PublicKey
	pq    *mldsa.PublicKey
}

var (
	p384      = elliptic.P384()
	p384N     = p384.Params().N
	p384HalfN = new(big.Int).Rsh(p384N, 1)
)

// ParsePublicKey parses a stored or received public key of suite s.
//
//   - Ed25519: a canonical encoding of a point not of small order. Call
//     CheckPrimeOrder too when accepting a new key at registration.
//   - P-384: a compressed SEC 1 point on the curve with x below the field
//     modulus.
//   - P-384 + ML-DSA-44: the P-384 key as above, then a 1312-byte
//     ML-DSA-44 key.
func ParsePublicKey(s Suite, b []byte) (*PublicKey, error) {
	if s.PublicKeyLen() == 0 || len(b) != s.PublicKeyLen() {
		return nil, ErrInvalidPublicKey
	}
	pk := &PublicKey{suite: s, raw: bytes.Clone(b)}
	switch s {
	case SuiteEd25519:
		p, err := new(edwards25519.Point).SetBytes(b)
		if err != nil || !bytes.Equal(p.Bytes(), b) {
			// SetBytes accepts non-canonical y; Knonos does not.
			return nil, ErrInvalidPublicKey
		}
		if isSmallOrder(p) {
			return nil, ErrWeakPublicKey
		}
		pk.ed = ed25519.PublicKey(pk.raw)
	case SuiteP384:
		ec, err := parseP384(b)
		if err != nil {
			return nil, err
		}
		pk.ec = ec
	case SuiteP384MLDSA44:
		ec, err := parseP384(b[:P384PublicKeyLen])
		if err != nil {
			return nil, err
		}
		pq, err := mldsa.NewPublicKey(mldsa.MLDSA44(), b[P384PublicKeyLen:])
		if err != nil {
			return nil, ErrInvalidPublicKey
		}
		pk.ec, pk.pq = ec, pq
	}
	return pk, nil
}

// ParsePublicKeyRecord parses the self-describing form of Record.
func ParsePublicKeyRecord(rec []byte) (*PublicKey, error) {
	if len(rec) == 0 {
		return nil, ErrTruncated
	}
	s, err := ParseSuite(rec[0])
	if err != nil {
		return nil, err
	}
	return ParsePublicKey(s, rec[1:])
}

// Record is suite || X, a self-describing form for storing the key.
func (pk *PublicKey) Record() []byte { return append([]byte{byte(pk.suite)}, pk.raw...) }

// Suite is the key's suite.
func (pk *PublicKey) Suite() Suite { return pk.suite }

// Bytes is the canonical encoding, Suite().PublicKeyLen() bytes.
func (pk *PublicKey) Bytes() []byte { return bytes.Clone(pk.raw) }

// Equal reports whether two keys are the same key of the same suite.
func (pk *PublicKey) Equal(other *PublicKey) bool {
	return other != nil && pk.suite == other.suite && bytes.Equal(pk.raw, other.raw)
}

// KeyID is the identifier the site indexes the record by.
func (pk *PublicKey) KeyID() KeyID {
	h := sha256.New()
	h.Write([]byte(KeyIDTag))
	h.Write(pk.raw)
	var id KeyID
	copy(id[:], h.Sum(nil))
	return id
}

func (pk *PublicKey) String() string {
	if len(pk.raw) <= 64 {
		return fmt.Sprintf("PublicKey(%s, %x)", pk.suite, pk.raw)
	}
	return fmt.Sprintf("PublicKey(%s, %x... %d bytes)", pk.suite, pk.raw[:32], len(pk.raw))
}

// CheckPrimeOrder checks that an Ed25519 key lies in the prime-order
// subgroup. Honestly generated keys always do; it costs a scalar
// multiplication, so it runs once at registration. P-384 has prime order
// and ML-DSA has no such check, so it always succeeds for those suites.
func (pk *PublicKey) CheckPrimeOrder() error {
	if pk.suite != SuiteEd25519 {
		return nil
	}
	p, err := new(edwards25519.Point).SetBytes(pk.raw)
	if err != nil {
		return ErrInvalidPublicKey
	}
	// [l]P = [l-1]P + P is the identity exactly when P has no torsion part.
	lp := new(edwards25519.Point).ScalarMult(lMinusOne, p)
	lp.Add(lp, p)
	if lp.Equal(edwards25519.NewIdentityPoint()) != 1 {
		return ErrWeakPublicKey
	}
	return nil
}

var lMinusOne = func() *edwards25519.Scalar {
	b, _ := hex.DecodeString("ecd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")
	s, err := new(edwards25519.Scalar).SetCanonicalBytes(b)
	if err != nil {
		panic(err)
	}
	return s
}()

func isSmallOrder(p *edwards25519.Point) bool {
	return new(edwards25519.Point).MultByCofactor(p).Equal(edwards25519.NewIdentityPoint()) == 1
}

// compressP384 is the 49-byte SEC 1 compressed form.
func compressP384(x, y *big.Int) []byte { return elliptic.MarshalCompressed(p384, x, y) }

func parseP384(b []byte) (*ecdsa.PublicKey, error) {
	if len(b) != P384PublicKeyLen || (b[0] != 0x02 && b[0] != 0x03) {
		return nil, ErrInvalidPublicKey
	}
	x, y := elliptic.UnmarshalCompressed(p384, b)
	if x == nil || !bytes.Equal(compressP384(x, y), b) {
		return nil, ErrInvalidPublicKey
	}
	uncompressed := make([]byte, 97)
	uncompressed[0] = 0x04
	x.FillBytes(uncompressed[1:49])
	y.FillBytes(uncompressed[49:])
	ec, err := ecdsa.ParseUncompressedPublicKey(p384, uncompressed)
	if err != nil {
		return nil, ErrInvalidPublicKey
	}
	return ec, nil
}

// checkSignature verifies proof over message strictly, under the key's
// suite. For the hybrid suite both halves are always checked.
func (pk *PublicKey) checkSignature(message, proof []byte) error {
	if len(proof) != pk.suite.ProofLen() {
		return ErrInvalidProof
	}
	switch pk.suite {
	case SuiteEd25519:
		return checkEd25519(pk.ed, message, proof)
	case SuiteP384:
		return checkP384(pk.ec, message, proof)
	case SuiteP384MLDSA44:
		ecErr := checkP384(pk.ec, message, proof[:P384SignatureLen])
		pqErr := checkMLDSA44(pk.pq, message, proof[P384SignatureLen:])
		if ecErr != nil {
			return ecErr
		}
		return pqErr
	}
	return ErrInvalidProof
}

// checkEd25519 is strict Ed25519: canonical s (s < l), R decodes and is
// not of small order, and the cofactorless equation, which also rejects a
// non-canonical R. The key was checked when parsed.
func checkEd25519(key ed25519.PublicKey, message, sig []byte) error {
	if _, err := new(edwards25519.Scalar).SetCanonicalBytes(sig[32:]); err != nil {
		return ErrInvalidProof
	}
	r, err := new(edwards25519.Point).SetBytes(sig[:32])
	if err != nil || isSmallOrder(r) {
		return ErrInvalidProof
	}
	if !ed25519.Verify(key, message, sig) {
		return ErrInvalidProof
	}
	return nil
}

// checkP384 is ECDSA P-384 over SHA-384 with r and s in [1, n) and
// s <= n/2.
func checkP384(key *ecdsa.PublicKey, message, sig []byte) error {
	r := new(big.Int).SetBytes(sig[:48])
	s := new(big.Int).SetBytes(sig[48:])
	if r.Sign() == 0 || s.Sign() == 0 || r.Cmp(p384N) >= 0 || s.Cmp(p384HalfN) > 0 {
		return ErrInvalidProof
	}
	digest := sha512.Sum384(message)
	if !ecdsa.Verify(key, digest[:], r, s) {
		return ErrInvalidProof
	}
	return nil
}

// checkMLDSA44 is ML-DSA-44 (FIPS 204, algorithm 3) with an empty context.
func checkMLDSA44(key *mldsa.PublicKey, message, sig []byte) error {
	if mldsa.Verify(key, message, sig, &mldsa.Options{}) != nil {
		return ErrInvalidProof
	}
	return nil
}

// normalizeP384S replaces a high s in the leading P-384 signature of proof
// with n - s. Both verify; only the low one is accepted.
func normalizeP384S(proof []byte) {
	s := new(big.Int).SetBytes(proof[48:96])
	if s.Cmp(p384HalfN) > 0 {
		s.Sub(p384N, s).FillBytes(proof[48:96])
	}
}
