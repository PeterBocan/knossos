package knonos

import (
	"crypto/sha256"
	"encoding/binary"
	"math"
)

// Domain-separation tags.
const (
	ProofTag   = "knonos/v1/proof"
	RequestTag = "knonos/v1/request"
	RotateTag  = "knonos/v1/rotate"
)

// RequestContextLen is the length of a request-proof context.
const RequestContextLen = 32

// RotateAcceptContextLen is the length of the context the next key signs
// in a rotation request.
const RotateAcceptContextLen = len(RotateTag) + 1 + 16 + 16

// TranscriptFields are the inputs of a transcript.
type TranscriptFields struct {
	Suite       Suite
	Kind        ProofType
	RPID        RPID
	PublicKey   *PublicKey
	TimestampMs uint64
	Nonce       [16]byte
	Metadata    []byte
	Context     []byte
}

// BuildTranscript returns the bytes a proof is computed over:
//
//	"knonos/v1/proof" || 0x00 || suite || type || u16(len(rp_id)) || rp_id
//	|| X || u64(timestamp) || nonce || u16(len(metadata)) || metadata
//	|| u16(len(context)) || context
func BuildTranscript(f *TranscriptFields) ([]byte, error) {
	if len(f.Metadata) > math.MaxUint16 {
		return nil, ErrMetadataTooLong
	}
	if len(f.Context) > math.MaxUint16 {
		return nil, ErrContextTooLong
	}
	rp := f.RPID.s
	m := make([]byte, 0, len(ProofTag)+5+len(rp)+len(f.PublicKey.raw)+26+len(f.Metadata)+2+len(f.Context))
	m = append(m, ProofTag...)
	m = append(m, 0, byte(f.Suite), byte(f.Kind))
	m = binary.BigEndian.AppendUint16(m, uint16(len(rp)))
	m = append(m, rp...)
	m = append(m, f.PublicKey.raw...)
	m = binary.BigEndian.AppendUint64(m, f.TimestampMs)
	m = append(m, f.Nonce[:]...)
	m = binary.BigEndian.AppendUint16(m, uint16(len(f.Metadata)))
	m = append(m, f.Metadata...)
	m = binary.BigEndian.AppendUint16(m, uint16(len(f.Context)))
	return append(m, f.Context...), nil
}

// RequestContext is the context of a request proof:
//
//	SHA-256("knonos/v1/request" || 0x00 || u32(len(method)) || method
//	        || u32(len(target)) || target || SHA-256(body))
//
// method is exactly as on the request line; target is the path and query
// exactly as sent (/a, /a? and /a?b all differ).
func RequestContext(method string, target []byte, bodySHA256 [32]byte) ([32]byte, error) {
	if uint64(len(method)) > math.MaxUint32 || uint64(len(target)) > math.MaxUint32 {
		return [32]byte{}, ErrContextTooLong
	}
	h := sha256.New()
	h.Write([]byte(RequestTag))
	h.Write([]byte{0})
	h.Write(binary.BigEndian.AppendUint32(nil, uint32(len(method))))
	h.Write([]byte(method))
	h.Write(binary.BigEndian.AppendUint32(nil, uint32(len(target))))
	h.Write(target)
	h.Write(bodySHA256[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}

// BodyDigest is SHA-256 of a request body, for RequestContext.
func BodyDigest(body []byte) [32]byte { return sha256.Sum256(body) }

// RotateContextLen is the length of a rotate context whose next key is of
// suite s.
func RotateContextLen(s Suite) int { return len(RotateTag) + 2 + s.PublicKeyLen() + 4 }

// RotateContext is the context the current key signs in a rotation: it
// binds the next key, its suite and epoch.
//
//	"knonos/v1/rotate" || 0x00 || next_suite || X_next || u32(next_epoch)
func RotateContext(next *PublicKey, nextEpoch uint32) []byte {
	c := make([]byte, 0, RotateContextLen(next.suite))
	c = append(c, RotateTag...)
	c = append(c, 0, byte(next.suite))
	c = append(c, next.raw...)
	return binary.BigEndian.AppendUint32(c, nextEpoch)
}

// RotateAcceptContext is the context the next key signs in a rotation: it
// binds the current key's identifier and the nonce of its rotate proof.
//
//	"knonos/v1/rotate" || 0x01 || current_key_id || current_nonce
func RotateAcceptContext(current KeyID, currentNonce [16]byte) []byte {
	c := make([]byte, 0, RotateAcceptContextLen)
	c = append(c, RotateTag...)
	c = append(c, 1)
	c = append(c, current[:]...)
	return append(c, currentNonce[:]...)
}

// CheckContext checks that context has the form kind requires: empty for
// register and authenticate, 32 bytes for request, and for rotate a rotate
// or rotate-accept context.
func CheckContext(kind ProofType, context []byte) error {
	ok := false
	switch kind {
	case Register, Authenticate:
		ok = len(context) == 0
	case Request:
		ok = len(context) == RequestContextLen
	case Rotate:
		at := len(RotateTag)
		if len(context) > at+1 && string(context[:at]) == RotateTag {
			switch context[at] {
			case 0:
				if s, err := ParseSuite(context[at+1]); err == nil {
					ok = len(context) == RotateContextLen(s)
				}
			case 1:
				ok = len(context) == RotateAcceptContextLen
			}
		}
	}
	if !ok {
		return ErrInvalidContext
	}
	return nil
}
