package knonos

import (
	"bytes"
	"encoding/hex"
	"errors"
	"math/big"
	"testing"

	"filippo.io/edwards25519"
)

var rp = MustRPID("example.com")

const now = 1_764_400_000_000

func site(t *testing.T, s Suite, b byte) *SiteKey {
	t.Helper()
	var root [32]byte
	for i := range root {
		root[i] = b
	}
	k, err := DeriveSiteKey(root, s, rp, 0)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func input(kind ProofType, ctx []byte) ProofInput {
	return ProofInput{RPID: rp, Kind: kind, TimestampMs: now, Nonce: [16]byte{1}, Metadata: &Metadata{}, Context: ctx}
}

func TestEverySuiteRoundTrips(t *testing.T) {
	for _, s := range AllSuites {
		k := site(t, s, 0x42)
		reg, err := ProveRegistration(k, input(Register, nil))
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := DecodeRegistration(reg.Encode())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyRegistration(parsed, NewVerifyInput(rp, Register, now)); err != nil {
			t.Errorf("%s: registration: %v", s, err)
		}
		env, err := Prove(k, input(Authenticate, nil))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Verify(env, k.PublicKey(), NewVerifyInput(rp, Authenticate, now)); err != nil {
			t.Errorf("%s: %v", s, err)
		}
		rec, err := ParsePublicKeyRecord(k.PublicKey().Record())
		if err != nil || !rec.Equal(k.PublicKey()) {
			t.Errorf("%s: record round trip: %v", s, err)
		}
	}
}

func TestRFC8032Test1(t *testing.T) {
	seed, _ := hex.DecodeString("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
	k, err := NewSiteKey(SuiteEd25519, [32]byte(seed))
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(k.PublicKey().Bytes()); got != "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a" {
		t.Fatal(got)
	}
}

func TestNonCanonicalSIsRejected(t *testing.T) {
	k := site(t, SuiteEd25519, 0x42)
	env, _ := Prove(k, input(Authenticate, nil))
	// s + l is the same scalar, non-canonically encoded.
	l, _ := hex.DecodeString("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")
	s := env.Proof[32:]
	var carry uint16
	for i := 0; i < 32; i++ {
		v := uint16(s[i]) + uint16(l[i]) + carry
		s[i] = byte(v)
		carry = v >> 8
	}
	if _, err := Verify(env, k.PublicKey(), NewVerifyInput(rp, Authenticate, now)); !errors.Is(err, ErrInvalidProof) {
		t.Fatal(err)
	}
}

func TestSmallOrderAndNonCanonicalKeys(t *testing.T) {
	identity := make([]byte, 32)
	identity[0] = 1
	order8, _ := hex.DecodeString("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a")
	for _, k := range [][]byte{identity, order8} {
		if _, err := ParsePublicKey(SuiteEd25519, k); !errors.Is(err, ErrWeakPublicKey) {
			t.Errorf("%x: %v", k, err)
		}
	}
	// y0 + p encodes the same y as y0, non-canonically.
	tested := 0
	for y0 := byte(0); y0 < 19; y0++ {
		canonical := make([]byte, 32)
		canonical[0] = y0
		if _, err := ParsePublicKey(SuiteEd25519, canonical); err != nil {
			continue
		}
		nc := bytes.Repeat([]byte{0xff}, 32)
		nc[0] = 0xed + y0
		nc[31] = 0x7f
		if _, err := ParsePublicKey(SuiteEd25519, nc); !errors.Is(err, ErrInvalidPublicKey) {
			t.Errorf("y0 = %d: %v", y0, err)
		}
		tested++
	}
	if tested == 0 {
		t.Fatal("no small y tested")
	}
}

func TestMixedOrderKeyFailsPrimeOrderCheck(t *testing.T) {
	k := site(t, SuiteEd25519, 0x42)
	a, _ := new(edwards25519.Point).SetBytes(k.PublicKey().Bytes())
	order8, _ := hex.DecodeString("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a")
	tp, _ := new(edwards25519.Point).SetBytes(order8)
	mixed, err := ParsePublicKey(SuiteEd25519, new(edwards25519.Point).Add(a, tp).Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if !errors.Is(mixed.CheckPrimeOrder(), ErrWeakPublicKey) {
		t.Fatal("mixed-order key passed")
	}
	if k.PublicKey().CheckPrimeOrder() != nil {
		t.Fatal("honest key failed")
	}
}

func TestSmallOrderRIsRejected(t *testing.T) {
	k := site(t, SuiteEd25519, 0x42)
	env, _ := Prove(k, input(Authenticate, nil))
	identity := make([]byte, 32)
	identity[0] = 1
	copy(env.Proof[:32], identity)
	if _, err := Verify(env, k.PublicKey(), NewVerifyInput(rp, Authenticate, now)); !errors.Is(err, ErrInvalidProof) {
		t.Fatal(err)
	}
}

func flipS(proof []byte) []byte {
	out := bytes.Clone(proof)
	s := new(big.Int).SetBytes(out[48:96])
	s.Sub(p384N, s).FillBytes(out[48:96])
	return out
}

func TestHighSIsRejectedAndNormalised(t *testing.T) {
	for _, s := range []Suite{SuiteP384, SuiteP384MLDSA44} {
		k := site(t, s, 0x42)
		env, _ := Prove(k, input(Authenticate, nil))
		in := NewVerifyInput(rp, Authenticate, now)
		high := *env
		high.Proof = flipS(env.Proof)
		if _, err := Verify(&high, k.PublicKey(), in); !errors.Is(err, ErrInvalidProof) {
			t.Errorf("%s: high s accepted: %v", s, err)
		}
		// An external signer returning high s is normalised by Prove.
		env2, err := Prove(highSigner{k}, input(Authenticate, nil))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Verify(env2, k.PublicKey(), in); err != nil {
			t.Errorf("%s: normalised proof: %v", s, err)
		}
	}
}

type highSigner struct{ *SiteKey }

func (h highSigner) Sign(m []byte) ([]byte, error) {
	sig, err := h.SiteKey.Sign(m)
	if err != nil {
		return nil, err
	}
	return flipS(sig), nil
}

func TestHybridNeedsBothHalves(t *testing.T) {
	k := site(t, SuiteP384MLDSA44, 0x42)
	other := site(t, SuiteP384MLDSA44, 0x43)
	env, _ := Prove(k, input(Authenticate, nil))
	in := NewVerifyInput(rp, Authenticate, now)
	m, _ := BuildTranscript(&TranscriptFields{Suite: env.Suite, Kind: env.Kind, RPID: rp, PublicKey: k.PublicKey(),
		TimestampMs: env.TimestampMs, Nonce: env.Nonce, Metadata: env.MetadataBytes})
	theirs, _ := other.Sign(m)
	for name, proof := range map[string][]byte{
		"ECDSA only":  append(bytes.Clone(env.Proof[:96]), theirs[96:]...),
		"ML-DSA only": append(bytes.Clone(theirs[:96]), env.Proof[96:]...),
	} {
		e := *env
		e.Proof = proof
		if _, err := Verify(&e, k.PublicKey(), in); !errors.Is(err, ErrInvalidProof) {
			t.Errorf("%s accepted: %v", name, err)
		}
	}
}

func TestSuiteMismatch(t *testing.T) {
	ed := site(t, SuiteEd25519, 0x42)
	p := site(t, SuiteP384, 0x42)
	env, _ := Prove(ed, input(Authenticate, nil))
	if _, err := Verify(env, p.PublicKey(), NewVerifyInput(rp, Authenticate, now)); !errors.Is(err, ErrSuiteMismatch) {
		t.Fatal(err)
	}
}

func TestP384KeysAreValidated(t *testing.T) {
	xIsP, _ := hex.DecodeString("02fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff")
	xIs1 := make([]byte, 49)
	xIs1[0], xIs1[48] = 2, 1
	for name, b := range map[string][]byte{"x = p": xIsP, "x = 1": xIs1} {
		if _, err := ParsePublicKey(SuiteP384, b); !errors.Is(err, ErrInvalidPublicKey) {
			t.Errorf("%s: %v", name, err)
		}
	}
	xIs0 := make([]byte, 49)
	xIs0[0] = 2
	if _, err := ParsePublicKey(SuiteP384, xIs0); err != nil {
		t.Errorf("x = 0 is on the curve: %v", err)
	}
}

func TestRotationEverySuitePair(t *testing.T) {
	for _, from := range AllSuites {
		for _, to := range AllSuites {
			cur := site(t, from, 0x42)
			var root [32]byte
			next, _ := DeriveSiteKey(root, to, rp, 1)
			req, err := ProveRotation(cur, next, 1, input(Rotate, nil))
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := DecodeRotationRequest(req.Encode())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := VerifyRotation(parsed, cur.PublicKey(), 1, NewVerifyInput(rp, Rotate, now)); err != nil {
				t.Errorf("%s -> %s: %v", from, to, err)
			}
		}
	}
}

func TestRotationNextProofIsBound(t *testing.T) {
	victim := site(t, SuiteEd25519, 0x42)
	attacker := site(t, SuiteEd25519, 0x99)
	next := site(t, SuiteP384MLDSA44, 0x43)
	victims, _ := ProveRotation(victim, next, 1, input(Rotate, nil))
	attackers, _ := ProveRotation(attacker, next, 1, input(Rotate, nil))
	forged := &RotationRequest{Current: attackers.Current, Next: victims.Next, NextPublicKey: next.PublicKey()}
	parsed, err := DecodeRotationRequest(forged.Encode())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyRotation(parsed, attacker.PublicKey(), 1, NewVerifyInput(rp, Rotate, now)); !errors.Is(err, ErrInvalidProof) {
		t.Fatal(err)
	}
}

func TestMetadataRoundTrip(t *testing.T) {
	origin, ver := "https://app.example.com", "knonos-go/0.1.0"
	plat := PlatformService
	md := Metadata{Origin: &origin, Platform: &plat, ClientVersion: &ver, Challenge: []byte{},
		Ext: map[string]string{"tenant": "acme", "b": "1", "aa": "2"}}
	enc, err := md.Encode()
	if err != nil {
		t.Fatal(err)
	}
	back, err := DecodeMetadata(enc)
	if err != nil {
		t.Fatal(err)
	}
	again, _ := back.Encode()
	if !bytes.Equal(enc, again) || back.Challenge == nil || len(back.Ext) != 3 {
		t.Fatalf("round trip: %x vs %x", enc, again)
	}
}
