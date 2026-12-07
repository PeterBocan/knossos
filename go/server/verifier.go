// Package server is the server side of Knonos in Go: the verifier pipeline
// (spec section 6.3), replay caches, stateless challenges, rotation, and
// net/http integration. It is the counterpart of the Rust crate
// knonos-server and interoperates with it: same challenges, same Redis
// replay-cache layout (see the redisreplay module), same HTTP carriers.
package server

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"slices"

	"example.com/knonos"
)

// Freshness is how a proof shows it is fresh. It is server policy, fixed
// per endpoint: never let the client choose it, or a challenge-mode
// endpoint can be downgraded.
type Freshness int

const (
	// Timestamp: the timestamp must be within the window; a challenge, if
	// present, must also be valid. One round trip.
	Timestamp Freshness = iota
	// Challenge: the proof must carry a valid, unexpired challenge; the
	// timestamp is not checked. Two round trips.
	Challenge
)

// Reason is why a proof was rejected, for logs only.
type Reason int

// The reasons.
const (
	ReasonCarrier          Reason = iota // no envelope, or more than one
	ReasonMalformed                      // the envelope did not parse
	ReasonWrongType                      // not the type this endpoint accepts
	ReasonSuite                          // a suite this verifier refuses
	ReasonUnknownKey                     // no record for the key id
	ReasonProof                          // the proof did not verify
	ReasonChallenge                      // challenge missing, forged or expired
	ReasonReplay                         // seen before
	ReasonOverQuota                      // the key has too many live cache entries
	ReasonCacheUnavailable               // the replay cache could not answer
	ReasonStore                          // the record lookup failed
	ReasonClockSkew                      // the timestamp is outside the window
)

var reasonNames = [...]string{
	"carrier", "malformed", "wrong_type", "suite", "unknown_key", "proof",
	"challenge", "replay", "over_quota", "cache_unavailable", "store", "clock_skew",
}

func (r Reason) String() string {
	if int(r) < len(reasonNames) {
		return reasonNames[r]
	}
	return fmt.Sprintf("reason-%d", int(r))
}

// Rejection is the error every check returns. Only a clock-skew rejection
// may be shown to the client as such; WriteRejection sends every other one
// as the same 401 invalid_proof.
type Rejection struct {
	Reason       Reason
	Err          error  // the underlying error, if any
	Detail       string // for logs
	ServerTimeMs uint64 // set for ReasonClockSkew
}

func (r *Rejection) Error() string {
	msg := "knonos: rejected: " + r.Reason.String()
	if r.Detail != "" {
		msg += ": " + r.Detail
	}
	if r.Err != nil {
		msg += ": " + r.Err.Error()
	}
	return msg
}

func (r *Rejection) Unwrap() error { return r.Err }

func reject(reason Reason, err error) error { return &Rejection{Reason: reason, Err: err} }

// AsRejection returns err as a *Rejection, if it is one.
func AsRejection(err error) (*Rejection, bool) {
	var r *Rejection
	ok := errors.As(err, &r)
	return r, ok
}

// Accepted is a proof that passed every check, including the replay cache.
type Accepted struct {
	Envelope   *knonos.Envelope
	PublicKey  *knonos.PublicKey
	Verified   knonos.Verified
	Challenged bool // freshness came from a server challenge
}

// Rotated is a rotation that passed every check. Replace the record of
// Current.PublicKey with Next.PublicKey at NextEpoch, after checking that no
// other record has the next key and that the record did not change.
type Rotated struct {
	Current   Accepted
	Next      Accepted
	NextEpoch uint32
}

// KeyIDHeader is the value for the Knonos-Key-Id response header that
// confirms the rotation to the browser SDK.
func (r *Rotated) KeyIDHeader() string { return hex.EncodeToString(r.Next.Verified.KeyID[:]) }

// Lookup returns the stored public key for a key id, or nil if there is
// none. Return an already parsed key, for example from a cache: parsing a
// hybrid key costs tens of microseconds, and a miss parses nothing, so
// parsing here lets timing reveal which keys are registered.
type Lookup func(ctx context.Context, id knonos.KeyID) (*knonos.PublicKey, error)

// RecordLookup returns the stored public key and epoch for a key id, or a
// nil key if there is none.
type RecordLookup func(ctx context.Context, id knonos.KeyID) (*knonos.PublicKey, uint32, error)

// Verifier checks proofs for one relying party. It is safe for concurrent
// use once configured.
type Verifier struct {
	rp             knonos.RPID
	cache          ReplayCache
	challengeKey   *ChallengeKey
	MaxSkewMs      uint64 // largest accepted clock difference
	ChallengeTTLMs uint64 // lifetime of issued challenges
	suites         []knonos.Suite
}

// NewVerifier has a 30-second window and 60-second challenges, and
// accepts every suite.
func NewVerifier(rp knonos.RPID, cache ReplayCache, key *ChallengeKey) *Verifier {
	return &Verifier{
		rp: rp, cache: cache, challengeKey: key,
		MaxSkewMs: knonos.DefaultMaxSkewMs, ChallengeTTLMs: DefaultChallengeTTLMs,
		suites: slices.Clone(knonos.AllSuites),
	}
}

// WithSuites accepts only the given suites, for registration, every proof,
// and the next key of a rotation. Records of a dropped suite can no longer
// authenticate or rotate, so move them to a kept suite first.
func (v *Verifier) WithSuites(suites ...knonos.Suite) *Verifier {
	v.suites = slices.Clone(suites)
	return v
}

// Suites are the accepted suites.
func (v *Verifier) Suites() []knonos.Suite { return slices.Clone(v.suites) }

// RPID is the relying party this verifier serves.
func (v *Verifier) RPID() knonos.RPID { return v.rp }

// Cache is the replay cache.
func (v *Verifier) Cache() ReplayCache { return v.cache }

// IssueChallenge returns a challenge for challenge mode.
func (v *Verifier) IssueChallenge(nowMs uint64) [ChallengeLen]byte {
	return v.challengeKey.Issue(v.rp, nowMs, v.ChallengeTTLMs)
}

func (v *Verifier) checkSuite(s knonos.Suite) error {
	if slices.Contains(v.suites, s) {
		return nil
	}
	return &Rejection{Reason: ReasonSuite, Detail: s.Name()}
}

type fresh struct {
	maxSkewMs  uint64
	challenged bool
	expiry     uint64
}

// freshness checks the challenge or timestamp and returns the skew to
// allow and how long the replay entry must live: the challenge's expiry if
// there is one, else timestamp + skew, never extended by the client.
func (v *Verifier) freshness(env *knonos.Envelope, nowMs uint64, f Freshness) (fresh, error) {
	var challengeExpiry uint64
	hasChallenge := env.Metadata.Challenge != nil
	if hasChallenge {
		exp, ok := v.challengeKey.Check(v.rp, env.Metadata.Challenge, nowMs, v.ChallengeTTLMs)
		if !ok {
			return fresh{}, reject(ReasonChallenge, nil)
		}
		challengeExpiry = exp
	}
	if f == Challenge {
		if !hasChallenge {
			return fresh{}, reject(ReasonChallenge, nil)
		}
		return fresh{math.MaxUint64, true, challengeExpiry}, nil
	}
	diff := env.TimestampMs - nowMs
	if nowMs > env.TimestampMs {
		diff = nowMs - env.TimestampMs
	}
	if diff > v.MaxSkewMs {
		return fresh{}, &Rejection{Reason: ReasonClockSkew, Err: knonos.ErrClockSkew, ServerTimeMs: nowMs}
	}
	expiry := satAdd(satAdd(env.TimestampMs, v.MaxSkewMs), 1)
	if hasChallenge {
		expiry = challengeExpiry
	}
	return fresh{v.MaxSkewMs, hasChallenge, expiry}, nil
}

func satAdd(a, b uint64) uint64 {
	if a+b < a {
		return math.MaxUint64
	}
	return a + b
}

func (v *Verifier) remember(ctx context.Context, verified knonos.Verified, expiry, nowMs uint64) error {
	outcome, err := v.cache.InsertIfAbsent(ctx, verified.ReplayKey(), expiry, nowMs)
	switch {
	case err != nil:
		return reject(ReasonCacheUnavailable, err)
	case outcome == Seen:
		return reject(ReasonReplay, nil)
	case outcome == OverQuota:
		return reject(ReasonOverQuota, nil)
	}
	return nil
}

// Register checks a registration request (envelope || X). The caller
// stores the account. Every registration brings a fresh key id, so per-key
// replay quotas do not bound it: rate-limit registration.
func (v *Verifier) Register(ctx context.Context, wire []byte, nowMs uint64, f Freshness) (*Accepted, error) {
	reg, err := knonos.DecodeRegistration(wire)
	if err != nil {
		return nil, reject(ReasonMalformed, err)
	}
	if err := v.checkSuite(reg.Envelope.Suite); err != nil {
		return nil, err
	}
	fr, err := v.freshness(reg.Envelope, nowMs, f)
	if err != nil {
		return nil, err
	}
	in := knonos.NewVerifyInput(v.rp, knonos.Register, nowMs)
	in.MaxSkewMs = fr.maxSkewMs
	verified, err := knonos.VerifyRegistration(reg, in)
	if err != nil {
		return nil, reject(ReasonProof, err)
	}
	if err := v.remember(ctx, verified, fr.expiry, nowMs); err != nil {
		return nil, err
	}
	return &Accepted{Envelope: reg.Envelope, PublicKey: reg.PublicKey, Verified: verified, Challenged: fr.challenged}, nil
}

// Verify checks an authentication or request proof. reqContext is what the
// server computed itself: nil for authentication, the request context for
// request proofs. Rotate proofs are refused; use Rotate.
func (v *Verifier) Verify(ctx context.Context, wire []byte, kind knonos.ProofType, reqContext []byte,
	nowMs uint64, f Freshness, lookup Lookup) (*Accepted, error) {
	env, err := knonos.DecodeEnvelope(wire)
	if err != nil {
		return nil, reject(ReasonMalformed, err)
	}
	if env.Kind != kind || kind == knonos.Rotate {
		return nil, reject(ReasonWrongType, nil)
	}
	if err := v.checkSuite(env.Suite); err != nil {
		return nil, err
	}
	// Freshness before the lookup, so clock-skew replies reveal nothing
	// about which keys exist.
	fr, err := v.freshness(env, nowMs, f)
	if err != nil {
		return nil, err
	}
	in := knonos.NewVerifyInput(v.rp, kind, nowMs)
	in.MaxSkewMs = fr.maxSkewMs
	in.Context = reqContext
	pk, err := lookup(ctx, env.KeyID)
	if err != nil {
		return nil, reject(ReasonStore, err)
	}
	if pk == nil {
		_ = knonos.VerifyUnknownKey(env, in)
		return nil, reject(ReasonUnknownKey, nil)
	}
	verified, err := knonos.Verify(env, pk, in)
	if err != nil {
		return nil, reject(ReasonProof, err)
	}
	if err := v.remember(ctx, verified, fr.expiry, nowMs); err != nil {
		return nil, err
	}
	return &Accepted{Envelope: env, PublicKey: pk, Verified: verified, Challenged: fr.challenged}, nil
}

// Rotate checks a rotation request (current || next || X_next). The suite
// policy applies to both keys, and the next epoch is the stored epoch plus
// one. Rotation hands the account to a new key: prefer Challenge mode, and
// rate-limit it per account, since each rotation brings a fresh key id.
func (v *Verifier) Rotate(ctx context.Context, wire []byte, nowMs uint64, f Freshness, lookup RecordLookup) (*Rotated, error) {
	req, err := knonos.DecodeRotationRequest(wire)
	if err != nil {
		return nil, reject(ReasonMalformed, err)
	}
	if err := v.checkSuite(req.Current.Suite); err != nil {
		return nil, err
	}
	if err := v.checkSuite(req.Next.Suite); err != nil {
		return nil, err
	}
	curFresh, err := v.freshness(req.Current, nowMs, f)
	if err != nil {
		return nil, err
	}
	nextFresh, err := v.freshness(req.Next, nowMs, f)
	if err != nil {
		return nil, err
	}
	in := knonos.NewVerifyInput(v.rp, knonos.Rotate, nowMs)
	in.MaxSkewMs = curFresh.maxSkewMs
	pk, epoch, err := lookup(ctx, req.Current.KeyID)
	if err != nil {
		return nil, reject(ReasonStore, err)
	}
	if pk == nil {
		// Hash a context of the same size as a hit would.
		in.Context = knonos.RotateContext(req.NextPublicKey, 1)
		_ = knonos.VerifyUnknownKey(req.Current, in)
		return nil, reject(ReasonUnknownKey, nil)
	}
	if epoch == math.MaxUint32 {
		return nil, reject(ReasonProof, knonos.ErrInvalidContext)
	}
	verified, err := knonos.VerifyRotation(req, pk, epoch+1, in)
	if err != nil {
		return nil, reject(ReasonProof, err)
	}
	if err := v.remember(ctx, verified.Current, curFresh.expiry, nowMs); err != nil {
		return nil, err
	}
	if err := v.remember(ctx, verified.Next, nextFresh.expiry, nowMs); err != nil {
		return nil, err
	}
	return &Rotated{
		Current:   Accepted{Envelope: req.Current, PublicKey: pk, Verified: verified.Current, Challenged: curFresh.challenged},
		Next:      Accepted{Envelope: req.Next, PublicKey: req.NextPublicKey, Verified: verified.Next, Challenged: nextFresh.challenged},
		NextEpoch: epoch + 1,
	}, nil
}
