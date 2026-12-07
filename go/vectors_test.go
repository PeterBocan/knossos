package knonos

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"
)

type vectors struct {
	Derivation []struct {
		Suite     string `json:"suite"`
		RPID      string `json:"rp_id"`
		Root      string `json:"root"`
		SiteSeed  string `json:"site_seed"`
		PublicKey string `json:"public_key"`
		KeyID     string `json:"key_id"`
		Epoch     uint32 `json:"epoch"`
	} `json:"derivation"`
	RequestContexts []struct {
		Method  string `json:"method"`
		Target  string `json:"target"`
		BodyHex string `json:"body_hex"`
		Context string `json:"context"`
	} `json:"request_contexts"`
	Proofs []struct {
		Suite           string `json:"suite"`
		Description     string `json:"description"`
		RPID            string `json:"rp_id"`
		Root            string `json:"root"`
		PublicKey       string `json:"public_key"`
		Kind            string `json:"kind"`
		MetadataHex     string `json:"metadata_hex"`
		ContextHex      string `json:"context_hex"`
		TranscriptHex   string `json:"transcript_hex"`
		EnvelopeHex     string `json:"envelope_hex"`
		RegistrationHex string `json:"registration_hex"`
		Epoch           uint32 `json:"epoch"`
		TimestampMs     uint64 `json:"timestamp_ms"`
	} `json:"proofs"`
	InvalidProofs []struct {
		Description    string `json:"description"`
		RPID           string `json:"rp_id"`
		Kind           string `json:"kind"`
		PublicKeySuite string `json:"public_key_suite"`
		PublicKey      string `json:"public_key"`
		EnvelopeHex    string `json:"envelope_hex"`
		ContextHex     string `json:"context_hex"`
		Expect         string `json:"expect"`
		NowMs          uint64 `json:"now_ms"`
		MaxSkewMs      uint64 `json:"max_skew_ms"`
	} `json:"invalid_proofs"`
	InvalidMetadata []struct {
		Description string `json:"description"`
		MetadataHex string `json:"metadata_hex"`
	} `json:"invalid_metadata"`
	Rotations []struct {
		Description       string `json:"description"`
		RPID              string `json:"rp_id"`
		CurrentSuite      string `json:"current_suite"`
		CurrentPublicKey  string `json:"current_public_key"`
		NextSuite         string `json:"next_suite"`
		NextPublicKey     string `json:"next_public_key"`
		MetadataHex       string `json:"metadata_hex"`
		CurrentContextHex string `json:"current_context_hex"`
		NextContextHex    string `json:"next_context_hex"`
		RotationHex       string `json:"rotation_hex"`
		NextEpoch         uint32 `json:"next_epoch"`
		TimestampMs       uint64 `json:"timestamp_ms"`
	} `json:"rotations"`
}

func loadVectors(t *testing.T) *vectors {
	t.Helper()
	raw, err := os.ReadFile("../spec/vectors/v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Proofs) == 0 || len(v.InvalidProofs) == 0 || len(v.Rotations) == 0 {
		t.Fatal("vectors did not load")
	}
	return &v
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func kindByName(t *testing.T, s string) ProofType {
	for _, k := range []ProofType{Register, Authenticate, Request, Rotate} {
		if k.String() == s {
			return k
		}
	}
	t.Fatalf("unknown kind %q", s)
	return 0
}

func code(err error) string {
	for _, c := range []struct {
		err  error
		name string
	}{
		{ErrTruncated, "truncated"}, {ErrTrailingBytes, "trailing_bytes"},
		{ErrUnsupportedSuite, "unsupported_suite"}, {ErrUnsupportedType, "unsupported_type"},
		{ErrUnexpectedType, "unexpected_type"}, {ErrMetadataTooLong, "metadata_too_long"},
		{ErrInvalidMetadata, "invalid_metadata"}, {ErrContextTooLong, "context_too_long"},
		{ErrInvalidRPID, "invalid_rp_id"}, {ErrInvalidPublicKey, "invalid_public_key"},
		{ErrWeakPublicKey, "weak_public_key"}, {ErrKeyIDMismatch, "key_id_mismatch"},
		{ErrSuiteMismatch, "suite_mismatch"}, {ErrClockSkew, "clock_skew"},
		{ErrInvalidProof, "invalid_proof"}, {ErrInvalidContext, "invalid_context"},
	} {
		if errors.Is(err, c.err) {
			return c.name
		}
	}
	if err == nil {
		return "ok"
	}
	return "other: " + err.Error()
}

func TestVectorsDerivation(t *testing.T) {
	for _, d := range loadVectors(t).Derivation {
		s, err := SuiteByName(d.Suite)
		if err != nil {
			t.Fatal(err)
		}
		root := [32]byte(unhex(t, d.Root))
		rp := MustRPID(d.RPID)
		seed := DeriveSiteSeed(root, s, rp, d.Epoch)
		if hex.EncodeToString(seed[:]) != d.SiteSeed {
			t.Errorf("%s %s %d: site seed", d.Suite, d.RPID, d.Epoch)
		}
		key, err := DeriveSiteKey(root, s, rp, d.Epoch)
		if err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(key.PublicKey().Bytes()) != d.PublicKey {
			t.Errorf("%s %s %d: public key", d.Suite, d.RPID, d.Epoch)
		}
		if key.PublicKey().KeyID().String() != d.KeyID {
			t.Errorf("%s %s %d: key id", d.Suite, d.RPID, d.Epoch)
		}
	}
}

func TestVectorsRequestContexts(t *testing.T) {
	for _, c := range loadVectors(t).RequestContexts {
		got, err := RequestContext(c.Method, []byte(c.Target), BodyDigest(unhex(t, c.BodyHex)))
		if err != nil || hex.EncodeToString(got[:]) != c.Context {
			t.Errorf("%s %s: got %x, %v", c.Method, c.Target, got, err)
		}
	}
}

func TestVectorsProofs(t *testing.T) {
	for _, p := range loadVectors(t).Proofs {
		name := p.Suite + ": " + p.Description
		s, _ := SuiteByName(p.Suite)
		pk, err := ParsePublicKey(s, unhex(t, p.PublicKey))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		kind := kindByName(t, p.Kind)
		env, err := DecodeEnvelope(unhex(t, p.EnvelopeHex))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !bytes.Equal(env.Encode(), unhex(t, p.EnvelopeHex)) {
			t.Errorf("%s: re-encoding differs", name)
		}
		md, err := env.Metadata.Encode()
		if err != nil || hex.EncodeToString(md) != p.MetadataHex {
			t.Errorf("%s: metadata re-encoding %x, %v", name, md, err)
		}
		in := NewVerifyInput(MustRPID(p.RPID), kind, p.TimestampMs)
		in.Context = unhex(t, p.ContextHex)
		m, _ := BuildTranscript(&TranscriptFields{
			Suite: s, Kind: kind, RPID: in.RPID, PublicKey: pk, TimestampMs: env.TimestampMs,
			Nonce: env.Nonce, Metadata: env.MetadataBytes, Context: in.Context,
		})
		if hex.EncodeToString(m) != p.TranscriptHex {
			t.Errorf("%s: transcript differs", name)
		}
		if _, err := Verify(env, pk, in); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if p.RegistrationHex != "" {
			reg, err := DecodeRegistration(unhex(t, p.RegistrationHex))
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if _, err := VerifyRegistration(reg, in); err != nil {
				t.Errorf("%s: registration: %v", name, err)
			}
			if !bytes.Equal(reg.Encode(), unhex(t, p.RegistrationHex)) {
				t.Errorf("%s: registration re-encoding differs", name)
			}
		}
		// Ed25519 signing is deterministic, so Go reproduces the envelope.
		if s == SuiteEd25519 {
			key, _ := DeriveSiteKey([32]byte(unhex(t, p.Root)), s, in.RPID, p.Epoch)
			again, err := Prove(key, ProofInput{
				RPID: in.RPID, Kind: kind, TimestampMs: p.TimestampMs, Nonce: env.Nonce,
				Metadata: &env.Metadata, Context: in.Context,
			})
			if err != nil || !bytes.Equal(again.Encode(), env.Encode()) {
				t.Errorf("%s: Go's proof differs from the vector (%v)", name, err)
			}
		}
	}
}

func TestVectorsInvalidProofs(t *testing.T) {
	for _, c := range loadVectors(t).InvalidProofs {
		s, err := SuiteByName(c.PublicKeySuite)
		if err != nil {
			t.Fatal(err)
		}
		in := NewVectorInput(c.RPID, kindByName(t, c.Kind), c.NowMs, c.MaxSkewMs, unhex(t, c.ContextHex))
		var got error
		pk, err := ParsePublicKey(s, unhex(t, c.PublicKey))
		if err != nil {
			got = err
		} else if env, err := DecodeEnvelope(unhex(t, c.EnvelopeHex)); err != nil {
			got = err
		} else {
			_, got = Verify(env, pk, in)
		}
		if code(got) != c.Expect {
			t.Errorf("%s: got %s (%v), want %s", c.Description, code(got), got, c.Expect)
		}
	}
}

func NewVectorInput(rp string, kind ProofType, now, skew uint64, ctx []byte) VerifyInput {
	in := NewVerifyInput(MustRPID(rp), kind, now)
	in.MaxSkewMs = skew
	in.Context = ctx
	return in
}

func TestVectorsInvalidMetadata(t *testing.T) {
	for _, c := range loadVectors(t).InvalidMetadata {
		if _, err := DecodeMetadata(unhex(t, c.MetadataHex)); err == nil {
			t.Errorf("%s: accepted", c.Description)
		}
	}
}

func TestVectorsRotations(t *testing.T) {
	for _, r := range loadVectors(t).Rotations {
		cs, _ := SuiteByName(r.CurrentSuite)
		current, err := ParsePublicKey(cs, unhex(t, r.CurrentPublicKey))
		if err != nil {
			t.Fatal(err)
		}
		req, err := DecodeRotationRequest(unhex(t, r.RotationHex))
		if err != nil {
			t.Fatalf("%s: %v", r.Description, err)
		}
		if hex.EncodeToString(req.NextPublicKey.Bytes()) != r.NextPublicKey {
			t.Errorf("%s: next key", r.Description)
		}
		if hex.EncodeToString(RotateContext(req.NextPublicKey, r.NextEpoch)) != r.CurrentContextHex {
			t.Errorf("%s: current context", r.Description)
		}
		if hex.EncodeToString(RotateAcceptContext(req.Current.KeyID, req.Current.Nonce)) != r.NextContextHex {
			t.Errorf("%s: next context", r.Description)
		}
		in := NewVerifyInput(MustRPID(r.RPID), Rotate, r.TimestampMs)
		if _, err := VerifyRotation(req, current, r.NextEpoch, in); err != nil {
			t.Errorf("%s: %v", r.Description, err)
		}
		if _, err := VerifyRotation(req, current, r.NextEpoch+1, in); !errors.Is(err, ErrInvalidProof) {
			t.Errorf("%s: wrong epoch accepted: %v", r.Description, err)
		}
		if !bytes.Equal(req.Encode(), unhex(t, r.RotationHex)) {
			t.Errorf("%s: re-encoding differs", r.Description)
		}
	}
}
