package knonos

import (
	"errors"
	"fmt"
)

// Errors returned by this package. Verifiers must not reveal which one
// occurred to the client: report every error except ErrClockSkew as one
// uniform "invalid_proof". Test with errors.Is.
var (
	ErrTruncated        = errors.New("knonos: input is truncated")
	ErrTrailingBytes    = errors.New("knonos: unexpected trailing bytes")
	ErrUnsupportedSuite = errors.New("knonos: unsupported suite")
	ErrUnsupportedType  = errors.New("knonos: unsupported proof type")
	ErrUnexpectedType   = errors.New("knonos: unexpected proof type")
	ErrMetadataTooLong  = errors.New("knonos: metadata too long")
	ErrInvalidMetadata  = errors.New("knonos: invalid metadata")
	ErrContextTooLong   = errors.New("knonos: context too long")
	ErrInvalidContext   = errors.New("knonos: context does not match proof type")
	ErrInvalidRPID      = errors.New("knonos: invalid relying-party identifier")
	ErrInvalidPublicKey = errors.New("knonos: invalid public key encoding")
	ErrWeakPublicKey    = errors.New("knonos: weak public key")
	ErrKeyIDMismatch    = errors.New("knonos: key identifier does not match public key")
	ErrSuiteMismatch    = errors.New("knonos: suite does not match public key")
	ErrClockSkew        = errors.New("knonos: timestamp outside freshness window")
	ErrInvalidProof     = errors.New("knonos: invalid proof")
	ErrSigner           = errors.New("knonos: signer failed")
)

func metadataError(reason string) error {
	return fmt.Errorf("%w: %s", ErrInvalidMetadata, reason)
}
