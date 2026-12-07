package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

	"example.com/knonos"
)

// HTTP names (spec section 5.1, and 6.5 for the rotation header).
const (
	FormField   = "knonos"
	AuthScheme  = "Knonos"
	KeyIDHeader = "Knonos-Key-Id"
)

// maxEncoded bounds an encoded envelope, registration or rotation: the
// largest rotation of any suites in base64url.
const maxEncoded = (knonos.MaxRotationLen*4 + 2) / 3

// DefaultMaxFormBytes bounds the body of a login, registration or rotation
// form.
const DefaultMaxFormBytes = 64 << 10

// DefaultMaxRequestBodyBytes bounds the body of a request covered by a
// request proof.
const DefaultMaxRequestBodyBytes = 1 << 20

func carrier(detail string) error { return &Rejection{Reason: ReasonCarrier, Detail: detail} }

func decode(text string) ([]byte, error) {
	if len(text) > maxEncoded {
		return nil, carrier("envelope too long")
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(text)
	if err != nil {
		return nil, carrier("bad base64url")
	}
	return b, nil
}

// FromHeader returns the envelope in "Authorization: Knonos <...>", or
// nil if there is none. The scheme is case-insensitive; more than one
// Authorization header is rejected.
func FromHeader(h http.Header) ([]byte, error) {
	values := h.Values("Authorization")
	if len(values) == 0 {
		return nil, nil
	}
	if len(values) > 1 {
		return nil, carrier("several Authorization headers")
	}
	scheme, rest, ok := strings.Cut(values[0], " ")
	if !ok || !strings.EqualFold(scheme, AuthScheme) {
		return nil, nil
	}
	return decode(strings.TrimSpace(rest))
}

// FromForm returns the envelope in the knonos field of a URL-encoded form
// body, or nil if the body is not such a form or has no such field. More
// than one knonos field is rejected.
func FromForm(h http.Header, body []byte) ([]byte, error) {
	mt, _, err := mime.ParseMediaType(h.Get("Content-Type"))
	if err != nil || mt != "application/x-www-form-urlencoded" {
		return nil, nil
	}
	var found []byte
	for _, pair := range bytes.Split(body, []byte("&")) {
		name, value, _ := bytes.Cut(pair, []byte("="))
		if string(name) != FormField {
			continue
		}
		if found != nil {
			return nil, carrier("several knonos fields")
		}
		// base64url never needs percent-encoding, so take it as is.
		if found, err = decode(string(value)); err != nil {
			return nil, err
		}
	}
	return found, nil
}

// EnvelopeFrom returns the envelope of a login, registration or rotation
// request: from the form field or the header, not both.
func EnvelopeFrom(h http.Header, body []byte) ([]byte, error) {
	fromHeader, err := FromHeader(h)
	if err != nil {
		return nil, err
	}
	fromForm, err := FromForm(h, body)
	if err != nil {
		return nil, err
	}
	switch {
	case fromHeader != nil && fromForm != nil:
		return nil, carrier("both carriers present")
	case fromHeader != nil:
		return fromHeader, nil
	case fromForm != nil:
		return fromForm, nil
	}
	return nil, carrier("no envelope")
}

// RequestTarget is the path and query exactly as the client sent them on
// the request line, including a bare "?". For an absolute-form target
// (sent to a proxy) it is the part after the authority.
func RequestTarget(r *http.Request) string {
	t := r.RequestURI
	if t == "" || t[0] == '/' || t == "*" {
		return t
	}
	if i := strings.Index(t, "://"); i >= 0 {
		rest := t[i+3:]
		if j := strings.IndexAny(rest, "/?"); j >= 0 {
			if rest[j] == '?' {
				return "/" + rest[j:]
			}
			return rest[j:]
		}
		return "/"
	}
	return t
}

// RequestProof returns the envelope and the server-computed context of a
// request proof. The envelope must be in the header, and body is the
// request's payload. Behind a proxy that rewrites the path, rebuild the
// request line the client sent before calling this.
func RequestProof(r *http.Request, body []byte) ([]byte, [32]byte, error) {
	wire, err := FromHeader(r.Header)
	if err != nil {
		return nil, [32]byte{}, err
	}
	if wire == nil {
		return nil, [32]byte{}, carrier("request proofs use the header")
	}
	if form, err := FromForm(r.Header, body); err != nil || form != nil {
		return nil, [32]byte{}, carrier("both carriers present")
	}
	ctx, err := knonos.RequestContext(r.Method, []byte(RequestTarget(r)), knonos.BodyDigest(body))
	if err != nil {
		return nil, [32]byte{}, carrier("request target too long")
	}
	return wire, ctx, nil
}

// WriteRejection answers 401 with WWW-Authenticate: Knonos and the JSON
// body {"error":"invalid_proof"}, or for clock skew
// {"error":"clock_skew","server_time_ms":...}. It never reveals any other
// reason.
func WriteRejection(w http.ResponseWriter, err error) {
	body := map[string]any{"error": "invalid_proof"}
	if r, ok := AsRejection(err); ok && r.Reason == ReasonClockSkew {
		body = map[string]any{"error": "clock_skew", "server_time_ms": r.ServerTimeMs}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("WWW-Authenticate", AuthScheme)
	w.WriteHeader(http.StatusUnauthorized)
	_ = json.NewEncoder(w).Encode(body)
}

func readBody(r *http.Request, limit int64) ([]byte, error) {
	if r.Body == nil {
		return nil, nil
	}
	body, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, limit))
	if err != nil {
		return nil, carrier("unreadable or oversized body")
	}
	return body, nil
}

// NowMs is the system clock in milliseconds since the Unix epoch.
func NowMs() uint64 { return uint64(time.Now().UnixMilli()) }

// RegisterHTTP checks the registration request carried by r.
func (v *Verifier) RegisterHTTP(r *http.Request, f Freshness) (*Accepted, error) {
	body, err := readBody(r, DefaultMaxFormBytes)
	if err != nil {
		return nil, err
	}
	wire, err := EnvelopeFrom(r.Header, body)
	if err != nil {
		return nil, err
	}
	return v.Register(r.Context(), wire, NowMs(), f)
}

// AuthenticateHTTP checks the login proof carried by r.
func (v *Verifier) AuthenticateHTTP(r *http.Request, f Freshness, lookup Lookup) (*Accepted, error) {
	body, err := readBody(r, DefaultMaxFormBytes)
	if err != nil {
		return nil, err
	}
	wire, err := EnvelopeFrom(r.Header, body)
	if err != nil {
		return nil, err
	}
	return v.Verify(r.Context(), wire, knonos.Authenticate, nil, NowMs(), f, lookup)
}

// RotateHTTP checks the rotation request carried by r. On success answer
// with the Knonos-Key-Id header set to Rotated.KeyIDHeader().
func (v *Verifier) RotateHTTP(r *http.Request, f Freshness, lookup RecordLookup) (*Rotated, error) {
	body, err := readBody(r, DefaultMaxFormBytes)
	if err != nil {
		return nil, err
	}
	wire, err := EnvelopeFrom(r.Header, body)
	if err != nil {
		return nil, err
	}
	return v.Rotate(r.Context(), wire, NowMs(), f, lookup)
}

// SignedRequestHTTP checks the request proof of r and returns the body it
// covers. r.Body is replaced so handlers can read it again.
func (v *Verifier) SignedRequestHTTP(r *http.Request, f Freshness, lookup Lookup) (*Accepted, []byte, error) {
	body, err := readBody(r, DefaultMaxRequestBodyBytes)
	if err != nil {
		return nil, nil, err
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	wire, reqCtx, err := RequestProof(r, body)
	if err != nil {
		return nil, nil, err
	}
	acc, err := v.Verify(r.Context(), wire, knonos.Request, reqCtx[:], NowMs(), f, lookup)
	if err != nil {
		return nil, nil, err
	}
	return acc, body, nil
}

type acceptedKey struct{}

// RequireRequestProof wraps next so it runs only for requests with a valid
// request proof; others get WriteRejection. The handler finds the proof with
// AcceptedFrom and can read the body again.
func (v *Verifier) RequireRequestProof(f Freshness, lookup Lookup, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		acc, _, err := v.SignedRequestHTTP(r, f, lookup)
		if err != nil {
			WriteRejection(w, err)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), acceptedKey{}, acc)))
	})
}

// AcceptedFrom returns the proof RequireRequestProof verified.
func AcceptedFrom(ctx context.Context) (*Accepted, bool) {
	a, ok := ctx.Value(acceptedKey{}).(*Accepted)
	return a, ok
}
