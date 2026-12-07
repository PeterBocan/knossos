package knonos

import (
	"encoding/binary"
	"slices"
)

// Envelope is a parsed proof envelope:
//
//	suite (1) || type (1) || key_id (16) || timestamp (8, big-endian ms)
//	|| nonce (16) || metadata_len (2) || metadata || proof
//
// Parsing checks structure and metadata canonicity only; Verify checks
// the proof.
type Envelope struct {
	Suite         Suite
	Kind          ProofType
	KeyID         KeyID
	TimestampMs   uint64
	Nonce         [16]byte
	MetadataBytes []byte // exactly as transmitted
	Metadata      Metadata
	Proof         []byte // Suite.ProofLen() bytes
}

// EncodedLen is the encoded length in bytes.
func (e *Envelope) EncodedLen() int { return HeaderLen + len(e.MetadataBytes) + len(e.Proof) }

// Encode serialises the envelope.
func (e *Envelope) Encode() []byte { return e.appendTo(make([]byte, 0, e.EncodedLen())) }

func (e *Envelope) appendTo(out []byte) []byte {
	out = append(out, byte(e.Suite), byte(e.Kind))
	out = append(out, e.KeyID[:]...)
	out = binary.BigEndian.AppendUint64(out, e.TimestampMs)
	out = append(out, e.Nonce[:]...)
	out = binary.BigEndian.AppendUint16(out, uint16(len(e.MetadataBytes)))
	out = append(out, e.MetadataBytes...)
	return append(out, e.Proof...)
}

// DecodeEnvelope parses exactly one envelope.
func DecodeEnvelope(b []byte) (*Envelope, error) {
	e, n, err := decodePrefix(b)
	if err != nil {
		return nil, err
	}
	if n != len(b) {
		return nil, ErrTrailingBytes
	}
	return e, nil
}

// decodePrefix parses the envelope at the start of b and returns its length.
func decodePrefix(b []byte) (*Envelope, int, error) {
	if len(b) < HeaderLen {
		return nil, 0, ErrTruncated
	}
	suite, err := ParseSuite(b[0])
	if err != nil {
		return nil, 0, err
	}
	kind, err := ParseProofType(b[1])
	if err != nil {
		return nil, 0, err
	}
	e := &Envelope{Suite: suite, Kind: kind, TimestampMs: binary.BigEndian.Uint64(b[18:26])}
	copy(e.KeyID[:], b[2:18])
	copy(e.Nonce[:], b[26:42])
	mlen := int(binary.BigEndian.Uint16(b[42:44]))
	if mlen > MaxMetadataLen {
		return nil, 0, ErrMetadataTooLong
	}
	proofAt := HeaderLen + mlen
	total := proofAt + suite.ProofLen()
	if len(b) < total {
		return nil, 0, ErrTruncated
	}
	e.MetadataBytes = slices.Clone(b[HeaderLen:proofAt])
	if e.Metadata, err = DecodeMetadata(e.MetadataBytes); err != nil {
		return nil, 0, err
	}
	e.Proof = slices.Clone(b[proofAt:total])
	return e, total, nil
}

// Registration is a registration request: envelope || X, the envelope of
// type register and X exactly its suite's key length.
type Registration struct {
	Envelope  *Envelope
	PublicKey *PublicKey
}

// Encode serialises as envelope || X.
func (r *Registration) Encode() []byte {
	return append(r.Envelope.appendTo(nil), r.PublicKey.raw...)
}

func exactKey(rest []byte, s Suite) error {
	switch want := s.PublicKeyLen(); {
	case len(rest) < want:
		return ErrTruncated
	case len(rest) > want:
		return ErrTrailingBytes
	}
	return nil
}

// DecodeRegistration parses a registration request.
func DecodeRegistration(b []byte) (*Registration, error) {
	e, n, err := decodePrefix(b)
	if err != nil {
		return nil, err
	}
	if e.Kind != Register {
		return nil, ErrUnexpectedType
	}
	if err := exactKey(b[n:], e.Suite); err != nil {
		return nil, err
	}
	pk, err := ParsePublicKey(e.Suite, b[n:])
	if err != nil {
		return nil, err
	}
	return &Registration{Envelope: e, PublicKey: pk}, nil
}

// RotationRequest moves a record to a new key: current || next || X_next.
// The current key's envelope authorises the next key; the next key's
// envelope proves possession, bound to the current key's proof (spec
// section 6.5).
type RotationRequest struct {
	Current       *Envelope
	Next          *Envelope
	NextPublicKey *PublicKey
}

// Encode serialises as current || next || X_next.
func (r *RotationRequest) Encode() []byte {
	out := r.Current.appendTo(nil)
	out = r.Next.appendTo(out)
	return append(out, r.NextPublicKey.raw...)
}

// DecodeRotationRequest parses a rotation request. The next envelope's
// key identifier must be the next key's.
func DecodeRotationRequest(b []byte) (*RotationRequest, error) {
	cur, a, err := decodePrefix(b)
	if err != nil {
		return nil, err
	}
	next, n, err := decodePrefix(b[a:])
	if err != nil {
		return nil, err
	}
	if cur.Kind != Rotate || next.Kind != Rotate {
		return nil, ErrUnexpectedType
	}
	rest := b[a+n:]
	if err := exactKey(rest, next.Suite); err != nil {
		return nil, err
	}
	pk, err := ParsePublicKey(next.Suite, rest)
	if err != nil {
		return nil, err
	}
	if next.KeyID != pk.KeyID() {
		return nil, ErrKeyIDMismatch
	}
	return &RotationRequest{Current: cur, Next: next, NextPublicKey: pk}, nil
}
