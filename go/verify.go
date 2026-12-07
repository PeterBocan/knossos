package knonos

import (
	"crypto/elliptic"
	"crypto/mldsa"
	"encoding/hex"
	"sync"
)

// VerifyInput is the verifier's side of a transcript and its policy.
type VerifyInput struct {
	RPID      RPID      // the verifier's own relying-party identifier
	Kind      ProofType // the proof type this endpoint accepts
	NowMs     uint64    // the verifier's clock, ms since the Unix epoch
	MaxSkewMs uint64    // largest accepted |timestamp - now|
	Context   []byte    // computed by the verifier; empty for register and authenticate
}

// NewVerifyInput has the default freshness window and an empty context.
func NewVerifyInput(rp RPID, kind ProofType, nowMs uint64) VerifyInput {
	return VerifyInput{RPID: rp, Kind: kind, NowMs: nowMs, MaxSkewMs: DefaultMaxSkewMs}
}

// Verified is a proof that passed Verify. The caller must still insert
// ReplayKey into its replay cache, atomically, and reject the request if
// the key was already present.
type Verified struct {
	KeyID       KeyID
	Nonce       [16]byte
	TimestampMs uint64
	Kind        ProofType
}

// ReplayKey is key_id || nonce, the replay-cache key.
func (v Verified) ReplayKey() [32]byte {
	var k [32]byte
	copy(k[:16], v.KeyID[:])
	copy(k[16:], v.Nonce[:])
	return k
}

// Verify checks env against the stored public key: the proof type, the
// context's form, the freshness window, that the envelope's suite is the
// key's, that the key identifier belongs to the key, and the proof under
// the suite's strict rules. Report only ErrClockSkew to the client.
func Verify(env *Envelope, pk *PublicKey, in VerifyInput) (Verified, error) {
	if env.Kind != in.Kind {
		return Verified{}, ErrUnexpectedType
	}
	if err := CheckContext(in.Kind, in.Context); err != nil {
		return Verified{}, err
	}
	if absDiff(env.TimestampMs, in.NowMs) > in.MaxSkewMs {
		return Verified{}, ErrClockSkew
	}
	if env.Suite != pk.suite {
		// Cost as much as an unknown key, or timing reveals the key exists.
		_ = VerifyUnknownKey(env, in)
		return Verified{}, ErrSuiteMismatch
	}
	if env.KeyID != pk.KeyID() {
		return Verified{}, ErrKeyIDMismatch
	}
	m, err := BuildTranscript(&TranscriptFields{
		Suite: env.Suite, Kind: env.Kind, RPID: in.RPID, PublicKey: pk,
		TimestampMs: env.TimestampMs, Nonce: env.Nonce, Metadata: env.MetadataBytes, Context: in.Context,
	})
	if err != nil {
		return Verified{}, err
	}
	if err := pk.checkSignature(m, env.Proof); err != nil {
		return Verified{}, err
	}
	return Verified{KeyID: env.KeyID, Nonce: env.Nonce, TimestampMs: env.TimestampMs, Kind: env.Kind}, nil
}

func absDiff(a, b uint64) uint64 {
	if a > b {
		return a - b
	}
	return b - a
}

// VerifyRegistration verifies a registration request, then checks that an
// Ed25519 key has prime order. in.Kind must be Register.
func VerifyRegistration(r *Registration, in VerifyInput) (Verified, error) {
	v, err := Verify(r.Envelope, r.PublicKey, in)
	if err != nil {
		return Verified{}, err
	}
	if err := r.PublicKey.CheckPrimeOrder(); err != nil {
		return Verified{}, err
	}
	return v, nil
}

// VerifiedRotation holds both halves of a verified rotation. Insert both
// replay keys before replacing the record.
type VerifiedRotation struct {
	Current Verified
	Next    Verified
}

// VerifyRotation verifies a rotation request against the stored current
// key, for the record's next generation (the stored epoch plus one). It
// checks the current key's proof over RotateContext, the next key's proof
// over RotateAcceptContext, that the next key differs from the current
// one, and that an Ed25519 next key has prime order. in.Kind must be
// Rotate; in.Context is ignored. The caller must also apply its suite
// policy to the next key.
func VerifyRotation(r *RotationRequest, current *PublicKey, nextEpoch uint32, in VerifyInput) (VerifiedRotation, error) {
	if in.Kind != Rotate {
		return VerifiedRotation{}, ErrUnexpectedType
	}
	in.Context = RotateContext(r.NextPublicKey, nextEpoch)
	cur, err := Verify(r.Current, current, in)
	if err != nil {
		return VerifiedRotation{}, err
	}
	if r.NextPublicKey.Equal(current) {
		return VerifiedRotation{}, ErrInvalidContext
	}
	in.Context = RotateAcceptContext(r.Current.KeyID, r.Current.Nonce)
	next, err := Verify(r.Next, r.NextPublicKey, in)
	if err != nil {
		return VerifiedRotation{}, err
	}
	if err := r.NextPublicKey.CheckPrimeOrder(); err != nil {
		return VerifiedRotation{}, err
	}
	return VerifiedRotation{Current: cur, Next: next}, nil
}

// VerifyUnknownKey does the work of Verify for an envelope whose key_id has
// no record, then fails, so response time does not reveal whether a key is
// registered. The work matches a Verify against an already parsed key.
// It always returns ErrInvalidProof.
func VerifyUnknownKey(env *Envelope, in VerifyInput) error {
	dummy := dummyKey(env.Suite)
	if dummy == nil {
		return ErrInvalidProof
	}
	if m, err := BuildTranscript(&TranscriptFields{
		Suite: env.Suite, Kind: env.Kind, RPID: in.RPID, PublicKey: dummy,
		TimestampMs: env.TimestampMs, Nonce: env.Nonce, Metadata: env.MetadataBytes, Context: in.Context,
	}); err == nil {
		_ = dummy.checkSignature(m, env.Proof)
	}
	return ErrInvalidProof
}

var dummyKeys = sync.OnceValue(func() map[Suite]*PublicKey {
	// Valid keys nobody signs with: the base points, and for ML-DSA-44 the
	// key from the all-zero seed.
	base, _ := hex.DecodeString("5866666666666666666666666666666666666666666666666666666666666666")
	params := elliptic.P384().Params()
	g := compressP384(params.Gx, params.Gy)
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), make([]byte, 32))
	if err != nil {
		panic(err)
	}
	out := map[Suite]*PublicKey{}
	for s, raw := range map[Suite][]byte{
		SuiteEd25519:     base,
		SuiteP384:        g,
		SuiteP384MLDSA44: append(g, sk.PublicKey().Bytes()...),
	} {
		pk, err := ParsePublicKey(s, raw)
		if err != nil {
			panic(err)
		}
		out[s] = pk
	}
	return out
})

func dummyKey(s Suite) *PublicKey { return dummyKeys()[s] }
