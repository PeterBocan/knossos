package server

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"

	"example.com/knonos"
)

// Challenge sizes and defaults (spec section 6.4).
const (
	ChallengeLen          = 24
	ChallengeTag          = "knonos/v1/challenge"
	DefaultChallengeTTLMs = uint64(60_000)
)

// ChallengeKey issues and checks stateless challenges:
//
//	u64(expiry_ms) || HMAC-SHA-256(K, "knonos/v1/challenge" || 0x00
//	                 || u16(len(rp_id)) || rp_id || u64(expiry_ms))[0:16]
//
// Every server of a relying party must share the same key.
type ChallengeKey struct{ k [32]byte }

// NewChallengeKey wraps a 32-byte shared secret.
func NewChallengeKey(secret [32]byte) *ChallengeKey { return &ChallengeKey{secret} }

// GenerateChallengeKey makes a random key, for a single server.
func GenerateChallengeKey() *ChallengeKey {
	var k ChallengeKey
	rand.Read(k.k[:])
	return &k
}

func (c *ChallengeKey) tag(rp knonos.RPID, expiry uint64) []byte {
	m := hmac.New(sha256.New, c.k[:])
	m.Write([]byte(ChallengeTag))
	m.Write([]byte{0})
	id := rp.String()
	m.Write(binary.BigEndian.AppendUint16(nil, uint16(len(id))))
	m.Write([]byte(id))
	m.Write(binary.BigEndian.AppendUint64(nil, expiry))
	return m.Sum(nil)[:16]
}

// Issue returns a challenge valid until nowMs + ttlMs.
func (c *ChallengeKey) Issue(rp knonos.RPID, nowMs, ttlMs uint64) [ChallengeLen]byte {
	expiry := nowMs + ttlMs
	if expiry < nowMs {
		expiry = ^uint64(0)
	}
	var out [ChallengeLen]byte
	binary.BigEndian.PutUint64(out[:8], expiry)
	copy(out[8:], c.tag(rp, expiry))
	return out
}

// Check returns the challenge's expiry if its tag is valid (compared in
// constant time), it has not expired, and it expires no later than
// maxTTLMs from now.
func (c *ChallengeKey) Check(rp knonos.RPID, challenge []byte, nowMs, maxTTLMs uint64) (uint64, bool) {
	if len(challenge) != ChallengeLen {
		return 0, false
	}
	expiry := binary.BigEndian.Uint64(challenge[:8])
	if expiry <= nowMs || expiry-nowMs > maxTTLMs {
		return 0, false
	}
	if !hmac.Equal(c.tag(rp, expiry), challenge[8:]) {
		return 0, false
	}
	return expiry, true
}
