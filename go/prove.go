package knonos

import (
	"crypto/rand"
	"time"
)

// Signer produces proofs for one public key; the key's suite decides the
// algorithm. Sign returns, for the transcript message:
//
//   - Ed25519: R || s (RFC 8032).
//   - P-384: r || s, 48 bytes each, ECDSA over SHA-384, s <= n/2 (Prove
//     normalises a high s).
//   - P-384 + ML-DSA-44: the P-384 signature, then the ML-DSA-44 signature
//     with an empty context.
//
// Implement it to keep a key in a keystore or HSM.
type Signer interface {
	PublicKey() *PublicKey
	Sign(message []byte) ([]byte, error)
}

// ProofInput is everything a proof commits to besides the key.
type ProofInput struct {
	RPID        RPID
	Kind        ProofType
	TimestampMs uint64
	Nonce       [16]byte // fresh random bytes; never reuse one with the same key
	Metadata    *Metadata
	Context     []byte // empty, RequestContext, RotateContext or RotateAcceptContext
}

// NewProofInput stamps the input with the system clock and a fresh nonce.
func NewProofInput(rp RPID, kind ProofType, md *Metadata, context []byte) ProofInput {
	in := ProofInput{RPID: rp, Kind: kind, TimestampMs: uint64(time.Now().UnixMilli()), Metadata: md, Context: context}
	rand.Read(in.Nonce[:])
	return in
}

// Prove produces an envelope proving knowledge of signer's key.
func Prove(signer Signer, in ProofInput) (*Envelope, error) {
	if err := CheckContext(in.Kind, in.Context); err != nil {
		return nil, err
	}
	md, err := in.Metadata.Encode()
	if err != nil {
		return nil, err
	}
	pk := signer.PublicKey()
	m, err := BuildTranscript(&TranscriptFields{
		Suite: pk.suite, Kind: in.Kind, RPID: in.RPID, PublicKey: pk,
		TimestampMs: in.TimestampMs, Nonce: in.Nonce, Metadata: md, Context: in.Context,
	})
	if err != nil {
		return nil, err
	}
	proof, err := signer.Sign(m)
	if err != nil {
		return nil, err
	}
	if len(proof) != pk.suite.ProofLen() {
		return nil, ErrSigner
	}
	if pk.suite != SuiteEd25519 {
		normalizeP384S(proof)
	}
	decoded, err := DecodeMetadata(md)
	if err != nil {
		return nil, err
	}
	return &Envelope{
		Suite: pk.suite, Kind: in.Kind, KeyID: pk.KeyID(), TimestampMs: in.TimestampMs,
		Nonce: in.Nonce, MetadataBytes: md, Metadata: decoded, Proof: proof,
	}, nil
}

// ProveRegistration produces a registration request; in.Kind is set to
// Register.
func ProveRegistration(signer Signer, in ProofInput) (*Registration, error) {
	in.Kind = Register
	env, err := Prove(signer, in)
	if err != nil {
		return nil, err
	}
	return &Registration{Envelope: env, PublicKey: signer.PublicKey()}, nil
}

// ProveRotation produces a rotation request moving current's record to
// next's key at nextEpoch. in.Kind and in.Context are ignored; both proofs
// use in's timestamp, nonce and metadata.
func ProveRotation(current, next Signer, nextEpoch uint32, in ProofInput) (*RotationRequest, error) {
	in.Kind = Rotate
	in.Context = RotateContext(next.PublicKey(), nextEpoch)
	cur, err := Prove(current, in)
	if err != nil {
		return nil, err
	}
	in.Context = RotateAcceptContext(cur.KeyID, cur.Nonce)
	nxt, err := Prove(next, in)
	if err != nil {
		return nil, err
	}
	return &RotationRequest{Current: cur, Next: nxt, NextPublicKey: next.PublicKey()}, nil
}
