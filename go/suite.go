package knonos

import (
	"encoding/hex"
	"fmt"
)

// Suite names the proof system an envelope uses. It is part of the
// transcript, so a proof made under one suite cannot pass as another.
type Suite uint8

// The suites. See the package documentation.
const (
	SuiteEd25519     Suite = 0x01
	SuiteP384        Suite = 0x02
	SuiteP384MLDSA44 Suite = 0x03
)

// AllSuites lists every suite this package knows, oldest first.
var AllSuites = []Suite{SuiteEd25519, SuiteP384, SuiteP384MLDSA44}

// Component sizes, in bytes.
const (
	Ed25519PublicKeyLen = 32
	Ed25519SignatureLen = 64
	P384PublicKeyLen    = 49
	P384SignatureLen    = 96
	MLDSA44PublicKeyLen = 1312
	MLDSA44SignatureLen = 2420
)

// Envelope and request sizes, in bytes.
const (
	HeaderLen          = 44
	MaxMetadataLen     = 1024
	MaxProofLen        = P384SignatureLen + MLDSA44SignatureLen
	MaxPublicKeyLen    = P384PublicKeyLen + MLDSA44PublicKeyLen
	MinEnvelopeLen     = HeaderLen + Ed25519SignatureLen
	MaxEnvelopeLen     = HeaderLen + MaxMetadataLen + MaxProofLen
	MaxRegistrationLen = MaxEnvelopeLen + MaxPublicKeyLen
	MaxRotationLen     = 2*MaxEnvelopeLen + MaxPublicKeyLen
)

// ParseSuite parses a suite byte.
func ParseSuite(b byte) (Suite, error) {
	switch s := Suite(b); s {
	case SuiteEd25519, SuiteP384, SuiteP384MLDSA44:
		return s, nil
	}
	return 0, fmt.Errorf("%w 0x%02x", ErrUnsupportedSuite, b)
}

// SuiteByName parses a suite name: ed25519, p384 or p384-mldsa44.
func SuiteByName(name string) (Suite, error) {
	for _, s := range AllSuites {
		if s.Name() == name {
			return s, nil
		}
	}
	return 0, fmt.Errorf("%w %q", ErrUnsupportedSuite, name)
}

// Name is the suite's short lowercase name.
func (s Suite) Name() string {
	switch s {
	case SuiteEd25519:
		return "ed25519"
	case SuiteP384:
		return "p384"
	case SuiteP384MLDSA44:
		return "p384-mldsa44"
	}
	return fmt.Sprintf("suite-0x%02x", uint8(s))
}

func (s Suite) String() string { return s.Name() }

// PublicKeyLen is the length of the suite's public-key encoding.
func (s Suite) PublicKeyLen() int {
	switch s {
	case SuiteEd25519:
		return Ed25519PublicKeyLen
	case SuiteP384:
		return P384PublicKeyLen
	case SuiteP384MLDSA44:
		return P384PublicKeyLen + MLDSA44PublicKeyLen
	}
	return 0
}

// ProofLen is the length of the suite's proof.
func (s Suite) ProofLen() int {
	switch s {
	case SuiteEd25519:
		return Ed25519SignatureLen
	case SuiteP384:
		return P384SignatureLen
	case SuiteP384MLDSA44:
		return P384SignatureLen + MLDSA44SignatureLen
	}
	return 0
}

// ProofType says what a proof is for. It is part of the transcript.
type ProofType uint8

// The proof types.
const (
	Register     ProofType = 0x01
	Authenticate ProofType = 0x02
	Request      ProofType = 0x03
	Rotate       ProofType = 0x04
)

// ParseProofType parses a type byte.
func ParseProofType(b byte) (ProofType, error) {
	switch t := ProofType(b); t {
	case Register, Authenticate, Request, Rotate:
		return t, nil
	}
	return 0, fmt.Errorf("%w 0x%02x", ErrUnsupportedType, b)
}

func (t ProofType) String() string {
	switch t {
	case Register:
		return "register"
	case Authenticate:
		return "authenticate"
	case Request:
		return "request"
	case Rotate:
		return "rotate"
	}
	return fmt.Sprintf("type-0x%02x", uint8(t))
}

// KeyID is the 16-byte key identifier, the lookup index for a record:
// SHA-256("knonos/v1/key-id" || X)[0:16].
type KeyID [16]byte

func (k KeyID) String() string { return hex.EncodeToString(k[:]) }
