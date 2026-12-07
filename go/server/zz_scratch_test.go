package server

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"

	"example.com/knonos"
)

func TestScratchBase64Newline(t *testing.T) {
	h := http.Header{}
	h.Set("Content-Type", "application/x-www-form-urlencoded")
	b, err := FromForm(h, []byte("knonos=AQ\nID"))
	fmt.Println("newline form:", b, err)
	b, err = FromForm(h, []byte("knonos=AQ\r\nID\r\n"))
	fmt.Println("crlf form:", b, err)
}

func TestScratchEmptyField(t *testing.T) {
	h := http.Header{}
	h.Set("Content-Type", "application/x-www-form-urlencoded")
	b, err := FromForm(h, []byte("knonos=&knonos=AQID"))
	fmt.Println("dup with empty:", b, err)
}

func TestScratchContentType(t *testing.T) {
	h := http.Header{}
	h.Set("Content-Type", "application/x-www-form-urlencoded; charset")
	h.Set("Authorization", "Knonos AQID")
	b, err := EnvelopeFrom(h, []byte("knonos=BAUG"))
	fmt.Println("malformed ct both carriers:", b, err)
	h.Set("Content-Type", "application/x-www-form-urlencoded; a=1; a=2")
	b, err = EnvelopeFrom(h, []byte("knonos=BAUG"))
	fmt.Println("dup param both carriers:", b, err)
	h2 := http.Header{}
	h2.Set("Authorization", "Basic \xff\xfe")
	h2.Set("Content-Type", "application/x-www-form-urlencoded")
	b, err = EnvelopeFrom(h2, []byte("knonos=BAUG"))
	fmt.Println("non-ascii other auth + form:", b, err)
}

func TestScratchNilChallengeKey(t *testing.T) {
	defer func() { fmt.Println("recovered:", recover()) }()
	v := NewVerifier(knonos.MustRPID("example.com"), NewMemoryReplayCache(10, 10), nil)
	ch := make([]byte, 24); now := NowMs(); for i := 0; i < 8; i++ { ch[i] = byte((now + 1000) >> (56 - 8*i)) }; md := &knonos.Metadata{Challenge: ch}
	sk, _ := knonos.GenerateSiteKey(knonos.SuiteEd25519)
	in := knonos.NewProofInput(knonos.MustRPID("example.com"), knonos.Authenticate, md, nil)
	env, err := knonos.Prove(sk, in)
	if err != nil {
		t.Fatal(err)
	}
	_, err = v.Verify(context.Background(), env.Encode(), knonos.Authenticate, nil, in.TimestampMs, Timestamp,
		func(context.Context, knonos.KeyID) (*knonos.PublicKey, error) { return nil, nil })
	fmt.Println("err:", err)
}

func TestScratchFragment(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	got := make(chan string, 4)
	go http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- RequestTarget(r) + " | path=" + r.URL.Path + " | method=" + r.Method
	}))
	for _, line := range []string{"GET /a#frag HTTP/1.1", "GET /a?b#c HTTP/1.1", "get /a HTTP/1.1", "GET http://h?x HTTP/1.1"} {
		c, _ := net.Dial("tcp", ln.Addr().String())
		fmt.Fprintf(c, "%s\r\nHost: h\r\n\r\n", line)
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err == nil {
			io.Copy(io.Discard, resp.Body)
			fmt.Println(line, "->", resp.StatusCode)
		} else {
			fmt.Println(line, "-> err", err)
		}
		c.Close()
		select {
		case s := <-got:
			fmt.Println("   target:", s)
		default:
		}
	}
	_ = strings.TrimSpace
}
