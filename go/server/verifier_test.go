package server

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"example.com/knonos"
)

var rp = knonos.MustRPID("example.com")

const now = 1_764_400_000_000

func newVerifier() *Verifier {
	return NewVerifier(rp, NewMemoryReplayCache(1_000_000, DefaultPerKeyLimit), NewChallengeKey([32]byte{9}))
}

func key(t *testing.T, s knonos.Suite) *knonos.SiteKey {
	t.Helper()
	k, err := knonos.DeriveSiteKey([32]byte{0x42}, s, rp, 0)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func proof(t *testing.T, k *knonos.SiteKey, kind knonos.ProofType, ts uint64, nonce byte, md *knonos.Metadata, ctx []byte) []byte {
	t.Helper()
	in := knonos.ProofInput{RPID: rp, Kind: kind, TimestampMs: ts, Nonce: [16]byte{nonce}, Metadata: md, Context: ctx}
	if kind == knonos.Register {
		reg, err := knonos.ProveRegistration(k, in)
		if err != nil {
			t.Fatal(err)
		}
		return reg.Encode()
	}
	env, err := knonos.Prove(k, in)
	if err != nil {
		t.Fatal(err)
	}
	return env.Encode()
}

func found(pk *knonos.PublicKey) Lookup {
	return func(context.Context, knonos.KeyID) (*knonos.PublicKey, error) { return pk, nil }
}

func reason(t *testing.T, err error) Reason {
	t.Helper()
	r, ok := AsRejection(err)
	if !ok {
		t.Fatalf("not a rejection: %v", err)
	}
	return r.Reason
}

var ctx = context.Background()

func TestRegisterThenAuthenticateOnce(t *testing.T) {
	for _, s := range knonos.AllSuites {
		v := newVerifier()
		k := key(t, s)
		reg := proof(t, k, knonos.Register, now, 1, &knonos.Metadata{}, nil)
		acc, err := v.Register(ctx, reg, now, Timestamp)
		if err != nil {
			t.Fatalf("%s: %v", s, err)
		}
		if !acc.PublicKey.Equal(k.PublicKey()) {
			t.Fatal("wrong key")
		}
		if _, err := v.Register(ctx, reg, now, Timestamp); reason(t, err) != ReasonReplay {
			t.Fatalf("%s: replayed registration: %v", s, err)
		}
		stored := acc.PublicKey.Record()
		lookup := func(_ context.Context, id knonos.KeyID) (*knonos.PublicKey, error) {
			return knonos.ParsePublicKeyRecord(stored)
		}
		auth := proof(t, k, knonos.Authenticate, now, 2, &knonos.Metadata{}, nil)
		if _, err := v.Verify(ctx, auth, knonos.Authenticate, nil, now+5, Timestamp, lookup); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
		if _, err := v.Verify(ctx, auth, knonos.Authenticate, nil, now+6, Timestamp, lookup); reason(t, err) != ReasonReplay {
			t.Fatalf("%s: replay: %v", s, err)
		}
	}
}

func TestClockSkewBeforeLookup(t *testing.T) {
	v := newVerifier()
	k := key(t, knonos.SuiteEd25519)
	auth := proof(t, k, knonos.Authenticate, now-60_000, 1, &knonos.Metadata{}, nil)
	called := false
	_, err := v.Verify(ctx, auth, knonos.Authenticate, nil, now, Timestamp,
		func(context.Context, knonos.KeyID) (*knonos.PublicKey, error) { called = true; return nil, nil })
	r, _ := AsRejection(err)
	if r.Reason != ReasonClockSkew || r.ServerTimeMs != now || called {
		t.Fatalf("%v, lookup called: %v", err, called)
	}
	rec := httptest.NewRecorder()
	WriteRejection(rec, err)
	if rec.Code != 401 || !strings.Contains(rec.Body.String(), `"server_time_ms":1764400000000`) {
		t.Fatal(rec.Body.String())
	}
}

func TestUnknownKeyAndWrongType(t *testing.T) {
	v := newVerifier()
	k := key(t, knonos.SuiteP384MLDSA44)
	auth := proof(t, k, knonos.Authenticate, now, 1, &knonos.Metadata{}, nil)
	_, err := v.Verify(ctx, auth, knonos.Authenticate, nil, now, Timestamp, found(nil))
	if reason(t, err) != ReasonUnknownKey {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	WriteRejection(rec, err)
	if strings.TrimSpace(rec.Body.String()) != `{"error":"invalid_proof"}` || rec.Header().Get("WWW-Authenticate") != "Knonos" {
		t.Fatal(rec.Body.String())
	}
	if _, err := v.Verify(ctx, auth, knonos.Request, make([]byte, 32), now, Timestamp, found(k.PublicKey())); reason(t, err) != ReasonWrongType {
		t.Fatal(err)
	}
}

func TestChallengeMode(t *testing.T) {
	v := newVerifier()
	k := key(t, knonos.SuiteP384)
	ch := v.IssueChallenge(now)
	md := &knonos.Metadata{Challenge: ch[:]}
	// A day-old timestamp is fine in challenge mode.
	auth := proof(t, k, knonos.Authenticate, now-86_400_000, 1, md, nil)
	acc, err := v.Verify(ctx, auth, knonos.Authenticate, nil, now+1000, Challenge, found(k.PublicKey()))
	if err != nil || !acc.Challenged {
		t.Fatal(err)
	}
	noChallenge := proof(t, k, knonos.Authenticate, now, 2, &knonos.Metadata{}, nil)
	if _, err := v.Verify(ctx, noChallenge, knonos.Authenticate, nil, now, Challenge, found(k.PublicKey())); reason(t, err) != ReasonChallenge {
		t.Fatal(err)
	}
	expired := proof(t, k, knonos.Authenticate, now, 3, md, nil)
	if _, err := v.Verify(ctx, expired, knonos.Authenticate, nil, now+60_000, Challenge, found(k.PublicKey())); reason(t, err) != ReasonChallenge {
		t.Fatal(err)
	}
	// Timestamp mode still rejects an invalid challenge.
	forged := ch
	forged[23] ^= 1
	bad := proof(t, k, knonos.Authenticate, now, 4, &knonos.Metadata{Challenge: forged[:]}, nil)
	if _, err := v.Verify(ctx, bad, knonos.Authenticate, nil, now, Timestamp, found(k.PublicKey())); reason(t, err) != ReasonChallenge {
		t.Fatal(err)
	}
}

// A challenge from the Rust implementation's key and layout checks here:
// same HMAC input, so mixed Rust and Go fleets can share challenges.
func TestChallengeLayout(t *testing.T) {
	c := NewChallengeKey([32]byte{1})
	ch := c.Issue(rp, 1_000, 60_000)
	if exp, ok := c.Check(rp, ch[:], 60_999, 60_000); !ok || exp != 61_000 {
		t.Fatal(exp, ok)
	}
	if _, ok := c.Check(rp, ch[:], 61_000, 60_000); ok {
		t.Fatal("expired accepted")
	}
	if _, ok := c.Check(knonos.MustRPID("other.com"), ch[:], 1_000, 60_000); ok {
		t.Fatal("other rp accepted")
	}
	long := c.Issue(rp, 1_000, 120_000)
	if _, ok := c.Check(rp, long[:], 1_000, 60_000); ok {
		t.Fatal("ttl too long accepted")
	}
}

func TestNoReplayAcrossFreshnessModes(t *testing.T) {
	v := newVerifier()
	k := key(t, knonos.SuiteEd25519)
	ch := v.IssueChallenge(now)
	auth := proof(t, k, knonos.Authenticate, now, 1, &knonos.Metadata{Challenge: ch[:]}, nil)
	if _, err := v.Verify(ctx, auth, knonos.Authenticate, nil, now, Challenge, found(k.PublicKey())); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(ctx, auth, knonos.Authenticate, nil, now, Timestamp, found(k.PublicKey())); reason(t, err) != ReasonReplay {
		t.Fatal(err)
	}
}

func TestFarFutureTimestampsDoNotPinEntries(t *testing.T) {
	cache := NewMemoryReplayCache(1_000_000, DefaultPerKeyLimit)
	v := NewVerifier(rp, cache, NewChallengeKey([32]byte{9}))
	k := key(t, knonos.SuiteEd25519)
	ch := v.IssueChallenge(now)
	far := proof(t, k, knonos.Authenticate, ^uint64(0)-5, 1, &knonos.Metadata{Challenge: ch[:]}, nil)
	if _, err := v.Verify(ctx, far, knonos.Authenticate, nil, now, Challenge, found(k.PublicKey())); err != nil {
		t.Fatal(err)
	}
	// After the challenge expires the entry is swept.
	_, _ = cache.InsertIfAbsent(ctx, [32]byte{1}, now+DefaultChallengeTTLMs+10, now+DefaultChallengeTTLMs+1)
	if cache.Len() != 1 {
		t.Fatalf("entry pinned: %d live", cache.Len())
	}
}

func TestSuitePolicy(t *testing.T) {
	v := newVerifier().WithSuites(knonos.SuiteP384MLDSA44)
	for _, s := range []knonos.Suite{knonos.SuiteEd25519, knonos.SuiteP384} {
		k := key(t, s)
		reg := proof(t, k, knonos.Register, now, 1, &knonos.Metadata{}, nil)
		if _, err := v.Register(ctx, reg, now, Timestamp); reason(t, err) != ReasonSuite {
			t.Fatalf("%s: %v", s, err)
		}
	}
	if _, err := v.Register(ctx, proof(t, key(t, knonos.SuiteP384MLDSA44), knonos.Register, now, 1, &knonos.Metadata{}, nil), now, Timestamp); err != nil {
		t.Fatal(err)
	}
}

func TestRotation(t *testing.T) {
	v := newVerifier()
	cur := key(t, knonos.SuiteEd25519)
	next, _ := knonos.DeriveSiteKey([32]byte{0x42}, knonos.SuiteP384MLDSA44, rp, 1)
	ch := v.IssueChallenge(now)
	in := knonos.ProofInput{RPID: rp, TimestampMs: now, Nonce: [16]byte{5}, Metadata: &knonos.Metadata{Challenge: ch[:]}}
	req, err := knonos.ProveRotation(cur, next, 1, in)
	if err != nil {
		t.Fatal(err)
	}
	record := func(_ context.Context, id knonos.KeyID) (*knonos.PublicKey, uint32, error) {
		if id == cur.PublicKey().KeyID() {
			return cur.PublicKey(), 0, nil
		}
		return nil, 0, nil
	}
	rot, err := v.Rotate(ctx, req.Encode(), now, Challenge, record)
	if err != nil {
		t.Fatal(err)
	}
	if !rot.Next.PublicKey.Equal(next.PublicKey()) || rot.NextEpoch != 1 || rot.KeyIDHeader() != next.PublicKey().KeyID().String() {
		t.Fatal("wrong rotation result")
	}
	if _, err := v.Rotate(ctx, req.Encode(), now, Challenge, record); reason(t, err) != ReasonReplay {
		t.Fatal(err)
	}
	// Stored epoch 3: the client signed epoch 1, so the proof fails.
	req2, _ := knonos.ProveRotation(cur, next, 1, knonos.ProofInput{RPID: rp, TimestampMs: now, Nonce: [16]byte{6}, Metadata: &knonos.Metadata{}})
	stale := func(context.Context, knonos.KeyID) (*knonos.PublicKey, uint32, error) { return cur.PublicKey(), 3, nil }
	if _, err := newVerifier().Rotate(ctx, req2.Encode(), now, Timestamp, stale); reason(t, err) != ReasonProof {
		t.Fatal(err)
	}
	// The suite policy applies to the next key.
	strict := newVerifier().WithSuites(knonos.SuiteEd25519)
	if _, err := strict.Rotate(ctx, req2.Encode(), now, Timestamp, record); reason(t, err) != ReasonSuite {
		t.Fatal(err)
	}
	// Rotate proofs never pass through Verify.
	if _, err := v.Verify(ctx, req2.Current.Encode(), knonos.Rotate, knonos.RotateContext(next.PublicKey(), 1), now, Timestamp, found(cur.PublicKey())); reason(t, err) != ReasonWrongType {
		t.Fatal(err)
	}
}

func TestMemoryCacheQuota(t *testing.T) {
	c := NewMemoryReplayCache(10, 2)
	k := func(id, nonce byte) [32]byte {
		var b [32]byte
		b[0], b[16] = id, nonce
		return b
	}
	for i, want := range []Insert{New, New, OverQuota} {
		if got, _ := c.InsertIfAbsent(ctx, k(1, byte(i)), 100, 0); got != want {
			t.Fatalf("%d: %v", i, got)
		}
	}
	if got, _ := c.InsertIfAbsent(ctx, k(1, 0), 100, 50); got != Seen {
		t.Fatal(got)
	}
	if got, _ := c.InsertIfAbsent(ctx, k(1, 9), 300, 100); got != New {
		t.Fatal("expired entries must free the quota", got)
	}
	for i := byte(0); i < 9; i++ {
		_, _ = c.InsertIfAbsent(ctx, k(2+i, 0), 1000, 100)
	}
	if _, err := c.InsertIfAbsent(ctx, k(99, 0), 1000, 100); !errors.Is(err, ErrCacheUnavailable) {
		t.Fatal(err)
	}
}

// HTTP: carriers, the request target and the middleware.

func TestCarriers(t *testing.T) {
	h := http.Header{}
	h.Set("Authorization", "knonos AQID")
	if b, err := FromHeader(h); err != nil || string(b) != "\x01\x02\x03" {
		t.Fatal(b, err)
	}
	h.Add("Authorization", "Knonos AQID")
	if _, err := FromHeader(h); err == nil {
		t.Fatal("two headers accepted")
	}
	form := http.Header{"Content-Type": {"application/x-www-form-urlencoded; charset=utf-8"}}
	if b, err := FromForm(form, []byte("a=b&knonos=AQID&c")); err != nil || len(b) != 3 {
		t.Fatal(b, err)
	}
	if _, err := FromForm(form, []byte("knonos=AQID&knonos=AQID")); err == nil {
		t.Fatal("two fields accepted")
	}
	if _, err := FromForm(form, []byte("knonos=AQI=")); err == nil {
		t.Fatal("padding accepted")
	}
	both := form.Clone()
	both.Set("Authorization", "Knonos AQID")
	if _, err := EnvelopeFrom(both, []byte("knonos=AQID")); err == nil {
		t.Fatal("both carriers accepted")
	}
}

func TestRequestTarget(t *testing.T) {
	for raw, want := range map[string]string{
		"/a":                    "/a",
		"/a?":                   "/a?",
		"/a?b=1":                "/a?b=1",
		"http://h.example/x?y":  "/x?y",
		"http://h.example?y":    "/?y",
		"https://h.example":     "/",
		"/%7Euser/a%20b?q=%20x": "/%7Euser/a%20b?q=%20x",
	} {
		if got := RequestTarget(&http.Request{RequestURI: raw}); got != want {
			t.Errorf("%s: got %s, want %s", raw, got, want)
		}
	}
}

func TestRequireRequestProof(t *testing.T) {
	v := newVerifier()
	k := key(t, knonos.SuiteP384MLDSA44)
	var gotBody string
	h := v.RequireRequestProof(Timestamp, found(k.PublicKey()), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		acc, ok := AcceptedFrom(r.Context())
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		if !ok || acc.Verified.Kind != knonos.Request {
			t.Error("no proof in context")
		}
		w.WriteHeader(204)
	}))
	srv := httptest.NewServer(h)
	defer srv.Close()

	send := func(method, target, body string, proofTarget string) int {
		ctxBytes, _ := knonos.RequestContext(method, []byte(proofTarget), knonos.BodyDigest([]byte(body)))
		env, err := knonos.Prove(k, knonos.NewProofInput(rp, knonos.Request, &knonos.Metadata{}, ctxBytes[:]))
		if err != nil {
			t.Fatal(err)
		}
		req, _ := http.NewRequest(method, srv.URL+target, strings.NewReader(body))
		req.Header.Set("Authorization", "Knonos "+base64.RawURLEncoding.EncodeToString(env.Encode()))
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	if code := send("POST", "/pay?dry=1", `{"amount":10}`, "/pay?dry=1"); code != 204 || gotBody != `{"amount":10}` {
		t.Fatal(code, gotBody)
	}
	if code := send("POST", "/pay?dry=1", `{"amount":10}`, "/pay?dry=0"); code != 401 {
		t.Fatal("other target accepted", code)
	}
	if code := send("POST", "/pay", `{"amount":99}`, "/pay"); code != 204 {
		t.Fatal(code)
	}
}
