package knonos

import (
	"testing"
)

func benchSuite(b *testing.B, s Suite) (*SiteKey, *Envelope, VerifyInput) {
	b.Helper()
	k, err := DeriveSiteKey([32]byte{0x42}, s, MustRPID("example.com"), 0)
	if err != nil {
		b.Fatal(err)
	}
	origin, ver := "https://app.example.com", "knonos-web/0.2.0"
	plat := PlatformWeb
	md := &Metadata{Origin: &origin, Platform: &plat, DeviceID: &[16]byte{7}, ClientVersion: &ver,
		Ext: map[string]string{"tenant": "acme"}}
	env, err := Prove(k, ProofInput{RPID: MustRPID("example.com"), Kind: Authenticate, TimestampMs: now, Metadata: md})
	if err != nil {
		b.Fatal(err)
	}
	return k, env, NewVerifyInput(MustRPID("example.com"), Authenticate, now)
}

func BenchmarkVerify(b *testing.B) {
	for _, s := range AllSuites {
		b.Run(s.Name(), func(b *testing.B) {
			k, env, in := benchSuite(b, s)
			wire := env.Encode()
			pk := k.PublicKey()
			b.ResetTimer()
			for b.Loop() {
				e, err := DecodeEnvelope(wire)
				if err != nil {
					b.Fatal(err)
				}
				if _, err := Verify(e, pk, in); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkProve(b *testing.B) {
	for _, s := range AllSuites {
		b.Run(s.Name(), func(b *testing.B) {
			k, env, _ := benchSuite(b, s)
			in := ProofInput{RPID: MustRPID("example.com"), Kind: Authenticate, TimestampMs: now, Metadata: &env.Metadata}
			for b.Loop() {
				if _, err := Prove(k, in); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkParseKey(b *testing.B) {
	for _, s := range AllSuites {
		b.Run(s.Name(), func(b *testing.B) {
			k, _, _ := benchSuite(b, s)
			raw := k.PublicKey().Bytes()
			for b.Loop() {
				if _, err := ParsePublicKey(s, raw); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
