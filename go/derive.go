package knonos

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"fmt"
)

// Key-derivation labels (spec section 3).
const (
	SiteSeedSalt  = "knonos/v1/site-seed"
	P384KeyTag    = "knonos/v1/p384-key"
	MLDSA44KeyTag = "knonos/v1/ml-dsa-44-key"
)

// DeriveSiteSeed derives the 32-byte site seed for suite, rp and epoch from
// a 32-byte root secret: HKDF-SHA-512 with salt "knonos/v1/site-seed" and
// info u16(len(rp_id)) || rp_id || u32(epoch), followed by the suite byte
// for every suite except Ed25519.
func DeriveSiteSeed(root [32]byte, s Suite, rp RPID, epoch uint32) [32]byte {
	info := binary.BigEndian.AppendUint16(nil, uint16(len(rp.s)))
	info = append(info, rp.s...)
	info = binary.BigEndian.AppendUint32(info, epoch)
	if s != SuiteEd25519 {
		info = append(info, byte(s))
	}
	okm, err := hkdf.Key(sha512.New, root[:], []byte(SiteSeedSalt), string(info), 32)
	if err != nil {
		panic(err) // only for lengths HKDF cannot produce
	}
	var seed [32]byte
	copy(seed[:], okm)
	clear(okm)
	return seed
}

// SiteKey is the signing key for one site.
type SiteKey struct {
	public *PublicKey
	ed     ed25519.PrivateKey
	ec     *ecdsa.PrivateKey
	pq     *mldsa.PrivateKey
}

// DeriveSiteKey derives the suite's key for rp at epoch from a root secret.
func DeriveSiteKey(root [32]byte, s Suite, rp RPID, epoch uint32) (*SiteKey, error) {
	seed := DeriveSiteSeed(root, s, rp, epoch)
	defer clear(seed[:])
	return NewSiteKey(s, seed)
}

// GenerateSiteKey makes a key from fresh randomness, for keys that are not
// derived from a root, such as a service's key.
func GenerateSiteKey(s Suite) (*SiteKey, error) {
	var seed [32]byte
	rand.Read(seed[:])
	defer clear(seed[:])
	return NewSiteKey(s, seed)
}

// NewSiteKey builds the suite's key pair from a 32-byte site seed:
//
//   - Ed25519: the seed is the RFC 8032 secret key.
//   - P-384: the first candidate HMAC-SHA-512(seed, "knonos/v1/p384-key"
//     || 0x00 || u8(i))[0:48] that lies in [1, n).
//   - P-384 + ML-DSA-44: the P-384 key as above, and ML-DSA-44 KeyGen from
//     ξ = HMAC-SHA-512(seed, "knonos/v1/ml-dsa-44-key" || 0x00)[0:32].
func NewSiteKey(s Suite, seed [32]byte) (*SiteKey, error) {
	k := &SiteKey{}
	var raw []byte
	switch s {
	case SuiteEd25519:
		k.ed = ed25519.NewKeyFromSeed(seed[:])
		raw = k.ed.Public().(ed25519.PublicKey)
	case SuiteP384, SuiteP384MLDSA44:
		ec, err := p384FromSeed(seed)
		if err != nil {
			return nil, err
		}
		k.ec = ec
		raw = compressP384(ec.X, ec.Y) //nolint:staticcheck // X and Y are the documented way to read a point
		if s == SuiteP384MLDSA44 {
			mac := hmac.New(sha512.New, seed[:])
			mac.Write([]byte(MLDSA44KeyTag))
			mac.Write([]byte{0})
			xi := mac.Sum(nil)
			pq, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), xi[:32])
			clear(xi)
			if err != nil {
				return nil, err
			}
			k.pq = pq
			raw = append(raw, pq.PublicKey().Bytes()...)
		}
	default:
		return nil, fmt.Errorf("%w %d", ErrUnsupportedSuite, s)
	}
	pk, err := ParsePublicKey(s, raw)
	if err != nil {
		return nil, err
	}
	k.public = pk
	return k, nil
}

func p384FromSeed(seed [32]byte) (*ecdsa.PrivateKey, error) {
	for i := 0; i < 256; i++ {
		mac := hmac.New(sha512.New, seed[:])
		mac.Write([]byte(P384KeyTag))
		mac.Write([]byte{0, byte(i)})
		candidate := mac.Sum(nil)[:48]
		key, err := ecdsa.ParseRawPrivateKey(p384, candidate)
		clear(candidate)
		if err == nil {
			return key, nil
		}
	}
	return nil, ErrSigner
}

// PublicKey is the public half, which the site stores.
func (k *SiteKey) PublicKey() *PublicKey { return k.public }

// Suite is the key's suite.
func (k *SiteKey) Suite() Suite { return k.public.suite }

// Sign signs a transcript as Signer requires. ECDSA and ML-DSA signatures
// are randomised (hedged) by the standard library; Ed25519 is
// deterministic, as RFC 8032 specifies.
func (k *SiteKey) Sign(message []byte) ([]byte, error) {
	switch k.public.suite {
	case SuiteEd25519:
		return ed25519.Sign(k.ed, message), nil
	case SuiteP384:
		return k.signP384(message)
	case SuiteP384MLDSA44:
		ec, err := k.signP384(message)
		if err != nil {
			return nil, err
		}
		pq, err := k.pq.Sign(rand.Reader, message, &mldsa.Options{})
		if err != nil {
			return nil, ErrSigner
		}
		return append(ec, pq...), nil
	}
	return nil, ErrSigner
}

func (k *SiteKey) signP384(message []byte) ([]byte, error) {
	digest := sha512.Sum384(message)
	r, s, err := ecdsa.Sign(rand.Reader, k.ec, digest[:])
	if err != nil {
		return nil, ErrSigner
	}
	out := make([]byte, P384SignatureLen)
	r.FillBytes(out[:48])
	s.FillBytes(out[48:])
	normalizeP384S(out)
	return out, nil
}
