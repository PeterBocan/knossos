// Command knonos-demo is the Go port of the Rust demo server
// (examples/demo): the same API, JSON and static site, verified with the
// Go packages. The browser tests in examples/demo/e2e run against either.
//
//	scripts/build-web.sh
//	go run ./cmd/knonos-demo -addr 127.0.0.1:8081 -static ../examples/demo/static
//
// Then open http://localhost:8081. Everything is held in memory. Unlike a
// real deployment, the event log shows the server's internal rejection
// reasons; clients still receive only invalid_proof or clock_skew.
package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"example.com/knonos"
	"example.com/knonos/server"
)

const (
	sessionCookie          = "knonos_session"
	maxName                = 40
	logLen                 = 60
	sessionTTLMs           = 12 * 60 * 60 * 1000
	maxAccounts            = 10_000
	registrationsPerSecond = 20
	rotationsPerSecond     = 20
)

type account struct {
	UserID      [16]byte
	KeyID       knonos.KeyID
	PublicKey   *knonos.PublicKey
	Epoch       uint32
	CreatedAtMs uint64
	Name        string
	Balance     int64
}

func (a *account) json() map[string]any {
	pk := a.PublicKey.Bytes()
	return map[string]any{
		"user_id":       hex.EncodeToString(a.UserID[:]),
		"key_id":        a.KeyID.String(),
		"public_key":    hex.EncodeToString(pk),
		"suite":         a.PublicKey.Suite().Name(),
		"epoch":         a.Epoch,
		"created_at_ms": a.CreatedAtMs,
		"stored_bytes":  16 + 16 + 1 + len(pk) + 4 + 8,
		"name":          a.Name,
		"balance":       a.Balance,
	}
}

type event struct {
	AtMs    uint64 `json:"at_ms"`
	Action  string `json:"action"`
	Outcome string `json:"outcome"`
	Detail  string `json:"detail"`
}

type session struct {
	key    knonos.KeyID
	expiry uint64
}

type window struct {
	second uint64
	count  int
}

type app struct {
	verifier *server.Verifier
	cache    *server.MemoryReplayCache
	origin   string

	mu       sync.Mutex
	accounts map[knonos.KeyID]*account
	sessions map[string]session
	events   []event
	created  uint64
	regs     window
	rots     window
}

func (a *app) log(action, outcome, detail string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events = append([]event{{server.NowMs(), action, outcome, detail}}, a.events...)
	if len(a.events) > logLen {
		a.events = a.events[:logLen]
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func describe(err error) string {
	r, ok := server.AsRejection(err)
	if !ok {
		return err.Error()
	}
	switch r.Reason {
	case server.ReasonCarrier:
		return "carrier: " + r.Detail
	case server.ReasonMalformed:
		return fmt.Sprintf("malformed envelope: %v", r.Err)
	case server.ReasonWrongType:
		return "wrong proof type for this endpoint"
	case server.ReasonSuite:
		return fmt.Sprintf("suite %s is not accepted here", r.Detail)
	case server.ReasonUnknownKey:
		return "no account for this key_id"
	case server.ReasonProof:
		return fmt.Sprintf("proof check failed: %v", r.Err)
	case server.ReasonChallenge:
		return "challenge missing, forged or expired"
	case server.ReasonReplay:
		return "replay: this (key_id, nonce) was already accepted"
	case server.ReasonOverQuota:
		return "this key has too many live proofs; over its quota"
	case server.ReasonCacheUnavailable:
		return "replay cache unavailable; failing closed"
	case server.ReasonClockSkew:
		return fmt.Sprintf("timestamp outside the window; told client server time %d", r.ServerTimeMs)
	}
	return r.Error()
}

func (a *app) reject(w http.ResponseWriter, action string, err error) {
	outcome := "401 invalid_proof"
	if r, ok := server.AsRejection(err); ok && r.Reason == server.ReasonClockSkew {
		outcome = "401 clock_skew"
	}
	a.log(action, outcome, describe(err))
	server.WriteRejection(w, err)
}

// badClaimedOrigin is site policy on top of the proof: the origin the
// client signed must be this site's.
func (a *app) badClaimedOrigin(w http.ResponseWriter, action string, acc *server.Accepted) bool {
	claimed := acc.Envelope.Metadata.Origin
	if claimed != nil && *claimed == a.origin {
		return false
	}
	var shown any
	if claimed != nil {
		shown = *claimed
	}
	a.log(action, "401 invalid_proof", fmt.Sprintf("proof valid, but it claims origin %v", shown))
	server.WriteRejection(w, &server.Rejection{Reason: server.ReasonCarrier, Detail: "origin policy"})
	return true
}

func allow(w *window, limit int) bool {
	s := server.NowMs() / 1000
	if w.second != s {
		*w = window{second: s}
	}
	w.count++
	return w.count <= limit
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

func (a *app) startSession(w http.ResponseWriter, key knonos.KeyID) {
	token := base64.RawURLEncoding.EncodeToString(randomBytes(32))
	now := server.NowMs()
	a.mu.Lock()
	for t, s := range a.sessions {
		if s.expiry <= now {
			delete(a.sessions, t)
		}
	}
	a.sessions[token] = session{key, now + sessionTTLMs}
	a.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: token, Path: "/", HttpOnly: true,
		SameSite: http.SameSiteStrictMode, MaxAge: sessionTTLMs / 1000})
}

func (a *app) session(r *http.Request) *account {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	s, ok := a.sessions[c.Value]
	if !ok {
		return nil
	}
	if s.expiry <= server.NowMs() {
		delete(a.sessions, c.Value)
		return nil
	}
	if acct := a.accounts[s.key]; acct != nil {
		copy := *acct
		return &copy
	}
	return nil
}

func (a *app) lookup(_ context.Context, id knonos.KeyID) (*knonos.PublicKey, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if acct := a.accounts[id]; acct != nil {
		return acct.PublicKey, nil
	}
	return nil, nil
}

func hexOrNil(b []byte) any {
	if b == nil {
		return nil
	}
	return hex.EncodeToString(b)
}

// inspect is the envelope as the server parsed it, for the demo's inspector.
func inspect(acc *server.Accepted, r *http.Request, started time.Time) map[string]any {
	env, md := acc.Envelope, acc.Envelope.Metadata
	observed := r.Header.Get("Origin")
	var observedJSON, matches any
	if observed != "" {
		observedJSON = observed
		if md.Origin != nil {
			matches = *md.Origin == observed
		}
	}
	var deviceID any
	if md.DeviceID != nil {
		deviceID = hex.EncodeToString(md.DeviceID[:])
	}
	ext := md.Ext
	if ext == nil {
		ext = map[string]string{}
	}
	return map[string]any{
		"type":           env.Kind.String(),
		"suite":          env.Suite.Name(),
		"proof_len":      len(env.Proof),
		"key_id":         env.KeyID.String(),
		"timestamp_ms":   env.TimestampMs,
		"server_time_ms": server.NowMs(),
		"nonce":          hex.EncodeToString(env.Nonce[:]),
		"metadata_len":   len(env.MetadataBytes),
		"envelope_len":   env.EncodedLen(),
		"proof":          hex.EncodeToString(env.Proof),
		"challenged":     acc.Challenged,
		"verify_us":      time.Since(started).Microseconds(),
		"metadata": map[string]any{
			"origin": md.Origin, "platform": md.Platform, "device_id": deviceID,
			"client_version": md.ClientVersion, "challenge": hexOrNil(md.Challenge),
			"site_token": hexOrNil(md.SiteToken), "ext": ext,
		},
		"observed_origin": observedJSON,
		"origin_matches":  matches,
	}
}

func mode(f server.Freshness) string {
	if f == server.Challenge {
		return "challenge"
	}
	return "timestamp"
}

func (a *app) config(w http.ResponseWriter, _ *http.Request) {
	names := []string{}
	for _, s := range a.verifier.Suites() {
		names = append(names, s.Name())
	}
	writeJSON(w, 200, map[string]any{
		"rp_id": a.verifier.RPID().String(), "max_skew_ms": a.verifier.MaxSkewMs,
		"challenge_ttl_ms": a.verifier.ChallengeTTLMs, "server_time_ms": server.NowMs(), "suites": names,
	})
}

func (a *app) challenge(w http.ResponseWriter, _ *http.Request) {
	now := server.NowMs()
	c := a.verifier.IssueChallenge(now)
	a.log("challenge", "200", "issued a stateless challenge (nothing stored)")
	writeJSON(w, 200, map[string]any{
		"challenge": base64.RawURLEncoding.EncodeToString(c[:]), "expires_at_ms": now + a.verifier.ChallengeTTLMs,
	})
}

func (a *app) register(f server.Freshness) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		acc, err := a.verifier.RegisterHTTP(r, f)
		if err != nil {
			a.reject(w, "register", err)
			return
		}
		if a.badClaimedOrigin(w, "register", acc) {
			return
		}
		us := time.Since(started).Microseconds()
		name := strings.TrimSpace(acc.Envelope.Metadata.Ext["name"])
		if utf8.RuneCountInString(name) > maxName {
			name = string([]rune(name)[:maxName])
		}
		a.mu.Lock()
		key := acc.Verified.KeyID
		if a.accounts[key] != nil {
			a.mu.Unlock()
			a.log("register", "409", "proof valid, but this key already has an account")
			writeJSON(w, 409, map[string]string{"error": "already_registered"})
			return
		}
		if len(a.accounts) >= maxAccounts {
			a.mu.Unlock()
			a.log("register", "503", "demo account limit reached")
			writeJSON(w, 503, map[string]string{"error": "full"})
			return
		}
		a.created++
		if name == "" {
			name = fmt.Sprintf("Persona %d", a.created)
		}
		acct := &account{UserID: [16]byte(randomBytes(16)), KeyID: key, PublicKey: acc.PublicKey,
			CreatedAtMs: server.NowMs(), Name: name, Balance: 1_000}
		a.accounts[key] = acct
		out := acct.json()
		a.mu.Unlock()
		a.log("register", "200", fmt.Sprintf("new account %s for key %x (%s mode, %d us on the server)",
			name, key[:4], mode(f), us))
		a.startSession(w, key)
		writeJSON(w, 200, map[string]any{"account": out, "proof": inspect(acc, r, started)})
	}
}

func (a *app) login(f server.Freshness) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		acc, err := a.verifier.AuthenticateHTTP(r, f, a.lookup)
		if err != nil {
			a.reject(w, "login", err)
			return
		}
		if a.badClaimedOrigin(w, "login", acc) {
			return
		}
		us := time.Since(started).Microseconds()
		a.mu.Lock()
		acct := a.accounts[acc.Verified.KeyID]
		var out map[string]any
		if acct != nil {
			out = acct.json()
		}
		a.mu.Unlock()
		if acct == nil {
			a.reject(w, "login", &server.Rejection{Reason: server.ReasonUnknownKey})
			return
		}
		a.log("login", "200", fmt.Sprintf("%s signed in (%s mode, %d us on the server)", acct.Name, mode(f), us))
		a.startSession(w, acc.Verified.KeyID)
		writeJSON(w, 200, map[string]any{"account": out, "proof": inspect(acc, r, started)})
	}
}

func (a *app) rotate(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	rot, err := a.verifier.RotateHTTP(r, server.Challenge, func(_ context.Context, id knonos.KeyID) (*knonos.PublicKey, uint32, error) {
		a.mu.Lock()
		defer a.mu.Unlock()
		if acct := a.accounts[id]; acct != nil {
			return acct.PublicKey, acct.Epoch, nil
		}
		return nil, 0, nil
	})
	if err != nil {
		a.reject(w, "rotate", err)
		return
	}
	for _, half := range []*server.Accepted{&rot.Current, &rot.Next} {
		if a.badClaimedOrigin(w, "rotate", half) {
			return
		}
	}
	us := time.Since(started).Microseconds()
	oldID, newID := rot.Current.Verified.KeyID, rot.Next.Verified.KeyID
	conflict := func(detail string) {
		a.log("rotate", "409", "proof valid, but "+detail)
		writeJSON(w, 409, map[string]string{"error": "conflict"})
	}
	a.mu.Lock()
	if a.accounts[newID] != nil {
		a.mu.Unlock()
		conflict("the new key already has an account")
		return
	}
	acct := a.accounts[oldID]
	// The record must still be the one the proof was checked against.
	if acct == nil || !acct.PublicKey.Equal(rot.Current.PublicKey) || acct.Epoch+1 != rot.NextEpoch {
		a.mu.Unlock()
		conflict("the account changed while the rotation was checked")
		return
	}
	delete(a.accounts, oldID)
	acct.KeyID, acct.PublicKey, acct.Epoch = newID, rot.Next.PublicKey, rot.NextEpoch
	a.accounts[newID] = acct
	for t, s := range a.sessions {
		if s.key == oldID {
			delete(a.sessions, t)
		}
	}
	out, name, epoch := acct.json(), acct.Name, acct.Epoch
	a.mu.Unlock()
	a.log("rotate", "200", fmt.Sprintf("%s moved from %s key %x to %s key %x at epoch %d (%d us on the server)",
		name, rot.Current.PublicKey.Suite().Name(), oldID[:4], rot.Next.PublicKey.Suite().Name(), newID[:4], epoch, us))
	a.startSession(w, newID)
	w.Header().Set(server.KeyIDHeader, rot.KeyIDHeader())
	writeJSON(w, 200, map[string]any{"account": out, "proof": inspect(&rot.Next, r, started)})
}

func (a *app) me(w http.ResponseWriter, r *http.Request) {
	if acct := a.session(r); acct != nil {
		writeJSON(w, 200, map[string]any{"account": acct.json()})
		return
	}
	writeJSON(w, 401, map[string]string{"error": "no_session"})
}

func (a *app) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		a.mu.Lock()
		delete(a.sessions, c.Value)
		a.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", HttpOnly: true,
		SameSite: http.SameSiteStrictMode, MaxAge: -1})
	w.WriteHeader(204)
}

// transfer is a sensitive call authorised by a request proof alone.
func (a *app) transfer(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	acc, body, err := a.verifier.SignedRequestHTTP(r, server.Timestamp, a.lookup)
	if err != nil {
		a.reject(w, "transfer", err)
		return
	}
	if a.badClaimedOrigin(w, "transfer", acc) {
		return
	}
	us := time.Since(started).Microseconds()
	// Only now, with the body proven to be what the key holder signed, is it
	// worth parsing.
	var t struct {
		To     string `json:"to"`
		Amount int64  `json:"amount"`
	}
	if json.Unmarshal(body, &t) != nil {
		a.log("transfer", "400", "proof valid, body is not a transfer")
		writeJSON(w, 400, map[string]string{"error": "bad_request"})
		return
	}
	to := strings.TrimSpace(t.To)
	if utf8.RuneCountInString(to) > maxName {
		to = string([]rune(to)[:maxName])
	}
	a.mu.Lock()
	acct := a.accounts[acc.Verified.KeyID]
	if acct == nil {
		a.mu.Unlock()
		a.reject(w, "transfer", &server.Rejection{Reason: server.ReasonUnknownKey})
		return
	}
	if t.Amount <= 0 || t.Amount > acct.Balance || to == "" {
		name := acct.Name
		a.mu.Unlock()
		a.log("transfer", "422", fmt.Sprintf("proof valid, but %s cannot send %d", name, t.Amount))
		writeJSON(w, 422, map[string]string{"error": "rejected_by_policy"})
		return
	}
	acct.Balance -= t.Amount
	name, balance := acct.Name, acct.Balance
	a.mu.Unlock()
	a.log("transfer", "200", fmt.Sprintf("%s sent %d to %s; request bound to %s %s and body (%d us on the server)",
		name, t.Amount, to, r.Method, server.RequestTarget(r), us))
	writeJSON(w, 200, map[string]any{
		"receipt": map[string]any{"to": to, "amount": t.Amount, "balance": balance},
		"proof":   inspect(acc, r, started),
	})
}

func (a *app) eventsHandler(w http.ResponseWriter, _ *http.Request) {
	a.mu.Lock()
	events := append([]event{}, a.events...)
	n := len(a.accounts)
	a.mu.Unlock()
	writeJSON(w, 200, map[string]any{"events": events, "accounts": n, "replay_cache_entries": a.cache.Len()})
}

// guard refuses API posts from other origins (login CSRF) and applies the
// registration and rotation rate limits before any proof is verified.
func (a *app) guard(action string, limit int, win func() *window, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			if seen := r.Header.Get("Origin"); seen != a.origin {
				a.log(action, "403", fmt.Sprintf("Origin header %q is not %s", seen, a.origin))
				writeJSON(w, 403, map[string]string{"error": "bad_origin"})
				return
			}
			if win != nil {
				a.mu.Lock()
				ok := allow(win(), limit) && (action != "register" || len(a.accounts) < maxAccounts)
				a.mu.Unlock()
				if !ok {
					a.log(action, "429", action+" rate limit reached")
					writeJSON(w, 429, map[string]string{"error": "slow_down"})
					return
				}
			}
		}
		next(w, r)
	}
}

func main() {
	addr := flag.String("addr", "127.0.0.1:8081", "listen address")
	rpFlag := flag.String("rp-id", "localhost", "relying-party identifier")
	origin := flag.String("origin", "", "allowed origin (default http://<rp-id>:<port>)")
	static := flag.String("static", "", "the demo's static directory (default ../examples/demo/static)")
	suitesFlag := flag.String("suites", "ed25519,p384,p384-mldsa44", "accepted suites")
	flag.Parse()

	rp, err := knonos.NewRPID(*rpFlag)
	if err != nil {
		log.Fatalf("-rp-id %s: %v", *rpFlag, err)
	}
	var suites []knonos.Suite
	for _, n := range strings.Split(*suitesFlag, ",") {
		s, err := knonos.SuiteByName(strings.TrimSpace(n))
		if err != nil {
			log.Fatalf("-suites: %v", err)
		}
		suites = append(suites, s)
	}
	dir := *static
	if dir == "" {
		dir = filepath.Join("..", "examples", "demo", "static")
	}
	if _, err := os.Stat(filepath.Join(dir, "vendor", "index.js")); err != nil {
		log.Fatalf("the browser SDK is not built in %s; run scripts/build-web.sh first", dir)
	}
	if *origin == "" {
		_, port, err := net.SplitHostPort(*addr)
		if err != nil {
			log.Fatal(err)
		}
		*origin = fmt.Sprintf("http://%s:%s", rp, port)
	}
	cache := server.NewMemoryReplayCache(1_000_000, server.DefaultPerKeyLimit)
	a := &app{
		verifier: server.NewVerifier(rp, cache, server.GenerateChallengeKey()).WithSuites(suites...),
		cache:    cache, origin: *origin,
		accounts: map[knonos.KeyID]*account{}, sessions: map[string]session{},
	}
	regs := func() *window { return &a.regs }
	rots := func() *window { return &a.rots }
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/config", a.config)
	mux.HandleFunc("POST /api/challenge", a.guard("challenge", 0, nil, a.challenge))
	mux.HandleFunc("POST /api/register", a.guard("register", registrationsPerSecond, regs, a.register(server.Timestamp)))
	mux.HandleFunc("POST /api/register/challenge", a.guard("register", registrationsPerSecond, regs, a.register(server.Challenge)))
	mux.HandleFunc("POST /api/login", a.guard("login", 0, nil, a.login(server.Timestamp)))
	mux.HandleFunc("POST /api/login/challenge", a.guard("login", 0, nil, a.login(server.Challenge)))
	mux.HandleFunc("GET /api/me", a.me)
	mux.HandleFunc("POST /api/logout", a.guard("logout", 0, nil, a.logout))
	mux.HandleFunc("POST /api/rotate", a.guard("rotate", rotationsPerSecond, rots, a.rotate))
	mux.HandleFunc("POST /api/transfer", a.guard("transfer", 0, nil, a.transfer))
	mux.HandleFunc("GET /api/events", a.eventsHandler)
	mux.Handle("/", http.FileServer(http.Dir(dir)))
	fmt.Printf("knonos demo (Go) on %s (rp_id %s)\n", *origin, rp)
	srv := &http.Server{Addr: *addr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}
