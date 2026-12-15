package main

import (
	"testing"

	"github.com/google/go-cmp/cmp"
	ztls "github.com/zmap/zcrypto/tls"
)

// A signalling value (GREASE, the renegotiation value) between a 3DES suite
// and a real suite after it neither counts as the real suite nor ends the
// run: the 3DES suite still has a real suite after it, so it is still
// flagged for Sweet32. TestSweet32 only puts signalling values after the
// last real suite, where they can't tell "skip" from "end the run".
//
// The client negotiates TLS 1.3 and lists a post-quantum group, so that the
// flagged suite alone makes it Bad. It lists the TLS 1.3 suites itself, after
// the four the test is about: with ForceSuites, a zcrypto/tls that sends
// CipherSuites as they are adds none, and the server refuses a TLS 1.3
// handshake that lists none. A zcrypto/tls that adds its own sends them
// twice, which changes nothing here.
func TestSweet32SignalValueMidList(t *testing.T) {
	for _, tc := range []struct {
		name   string
		signal uint16
	}{
		{"GREASE", 0x0A0A},
		{"Renegotiation", 0x00FF},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := connectZtls(t, &ztls.Config{
				CipherSuites: []uint16{
					ztls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
					ztls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,
					tc.signal,
					ztls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
					ztls.TLS_AES_128_GCM_SHA256,
					ztls.TLS_AES_256_GCM_SHA384,
					ztls.TLS_CHACHA20_POLY1305_SHA256,
				},
				ForceSuites:      true,
				CurvePreferences: postQuantumTestGroups(),
			})
			ci := pullClientInfo(c)
			wantTLS13WithPostQuantum(t, ci)
			if given := withoutTLS13Suites(ci.GivenCipherSuites); len(given) != 4 {
				t.Fatalf("cipher suites given before the TLS 1.3 ones: want 4, got %v", ci.GivenCipherSuites)
			}
			want := map[string][]string{"TLS_RSA_WITH_3DES_EDE_CBC_SHA": {sweet32Reason}}
			if !cmp.Equal(want, ci.InsecureCipherSuites) {
				t.Errorf("InsecureCipherSuites: want %v, got %v", want, ci.InsecureCipherSuites)
			}
			if ci.Rating != bad {
				t.Errorf("Rating: want %s, got %s", bad, ci.Rating)
			}
		})
	}
}
