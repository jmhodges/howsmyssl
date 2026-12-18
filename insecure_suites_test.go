package main

import (
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	ztls "github.com/zmap/zcrypto/tls"
)

// IDEA and the export-grade RC2 suites count against a client wherever they
// are in its list. Here each one is offered last but for the TLS 1.3 suites,
// where a 3DES suite would be let off as a last resort.
//
// The client lists the TLS 1.3 suites itself, after the two the test is
// about: with ForceSuites, a zcrypto/tls that sends CipherSuites as they are
// adds none, and the server refuses a TLS 1.3 handshake that lists none. A
// zcrypto/tls that adds its own sends them twice, which changes nothing here.
func TestIDEAAndExportRC2Suites(t *testing.T) {
	const strong = "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"
	tests := []struct {
		suite  uint16
		name   string
		reason string
	}{
		{0x0007, "TLS_RSA_WITH_IDEA_CBC_SHA", ideaReason},
		{0x0021, "TLS_KRB5_WITH_IDEA_CBC_SHA", ideaReason},
		{0x0025, "TLS_KRB5_WITH_IDEA_CBC_MD5", ideaReason},
		{0x0027, "TLS_KRB5_EXPORT_WITH_RC2_CBC_40_SHA", fewBitReason},
		{0x002A, "TLS_KRB5_EXPORT_WITH_RC2_CBC_40_MD5", fewBitReason},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// TLS 1.3 and the post-quantum group leave the rating to
			// the suite.
			clientConf := &ztls.Config{
				CipherSuites: []uint16{
					ztls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
					tc.suite,
					ztls.TLS_AES_128_GCM_SHA256,
					ztls.TLS_AES_256_GCM_SHA384,
					ztls.TLS_CHACHA20_POLY1305_SHA256,
				},
				ForceSuites:      true,
				CurvePreferences: postQuantumTestGroups(),
			}
			c := connectZtls(t, clientConf)

			check := func(t *testing.T, ci *clientInfo, wantGiven []string) {
				t.Helper()
				wantTLS13WithPostQuantum(t, ci)
				if got := withoutTLS13Suites(ci.GivenCipherSuites); !cmp.Equal(wantGiven, got) {
					t.Errorf("given cipher suites, the TLS 1.3 ones left out: want %v, got %v", wantGiven, got)
				}
				want := map[string][]string{tc.name: {tc.reason}}
				if !cmp.Equal(want, ci.InsecureCipherSuites) {
					t.Errorf("insecure cipher suites: want %v, got %v", want, ci.InsecureCipherSuites)
				}
				if ci.Rating != bad {
					t.Errorf("rating: want %s, got %s", bad, ci.Rating)
				}
			}

			// As the client sent it: the suite under test is the last
			// one before the TLS 1.3 suites, and the only one flagged.
			check(t, pullClientInfo(c), []string{strong, tc.name})

			// The same handshake with the suite as the very last entry
			// of the list, and as the very first. Whether a forced list
			// can end in the suite depends on the zcrypto/tls in use, so
			// these two go by the handshake's state with its list put in
			// another order.
			st := c.ConnectionState()
			t.Run("LastOfAll", func(t *testing.T) {
				st.ClientCipherSuites = []uint16{
					ztls.TLS_AES_128_GCM_SHA256,
					ztls.TLS_AES_256_GCM_SHA384,
					ztls.TLS_CHACHA20_POLY1305_SHA256,
					ztls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
					tc.suite,
				}
				check(t, clientInfoFromState(st), []string{strong, tc.name})
			})
			t.Run("First", func(t *testing.T) {
				st.ClientCipherSuites = []uint16{
					tc.suite,
					ztls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
					ztls.TLS_AES_128_GCM_SHA256,
					ztls.TLS_AES_256_GCM_SHA384,
					ztls.TLS_CHACHA20_POLY1305_SHA256,
				}
				check(t, clientInfoFromState(st), []string{tc.name, strong})
			})
		})
	}
}

// The insecure lists are keyed by name and filled in by hand, so a suite that
// allCipherSuites gains can be left out of them without anything failing. This
// catches the ones whose name alone says which list they belong in.
func TestInsecureListsHaveEverySuiteNamedForThem(t *testing.T) {
	for id, name := range allCipherSuites {
		if strings.Contains(name, "_IDEA_") && !ideaCipherSuites[name] {
			t.Errorf("%#04x %s: uses IDEA, but is not in ideaCipherSuites", id, name)
		}
		if strings.Contains(name, "_EXPORT") && !fewBitCipherSuites[name] {
			t.Errorf("%#04x %s: export grade, but is not in fewBitCipherSuites", id, name)
		}
	}
}

// OpenSSL's legacy GOST cipher suites live at code points that IANA's registry
// lists as unassigned, so allCipherSuites names them by hand. Two of the three added for
// #417 have no encryption, and so have to be in nullCipherSuites as well:
// with only the name, a client offering one would stop being told about it.
func TestOpenSSLGOSTSuites(t *testing.T) {
	tests := []struct {
		suite    uint16
		name     string
		rating   rating
		insecure map[string][]string
	}{
		{0x0080, "TLS_GOST94-GOST89-GOST89", okay, map[string][]string{}},
		{0x0081, "TLS_GOST2001-GOST89-GOST89", okay, map[string][]string{}},
		{0x0082, "TLS_GOST94-NULL-GOST94", bad, map[string][]string{
			"TLS_GOST94-NULL-GOST94": {nullReason},
		}},
		{0x0083, "TLS_GOST2001-NULL-GOST94", bad, map[string][]string{
			"TLS_GOST2001-NULL-GOST94": {nullReason},
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// ForceSuites makes the zcrypto/tls client offer a suite it
			// doesn't implement. TLS 1.3 and the post-quantum group leave
			// the rating to the suite.
			clientConf := &ztls.Config{
				CipherSuites:     forcedSuitesAtTLS13(ztls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305, tc.suite),
				ForceSuites:      true,
				CurvePreferences: postQuantumTestGroups(),
			}
			c := connectZtls(t, clientConf)
			ci := pullClientInfo(c)
			wantTLS13WithPostQuantum(t, ci)

			if !slices.Contains(ci.GivenCipherSuites, tc.name) {
				t.Errorf("given cipher suites: want %s among them, got %v", tc.name, ci.GivenCipherSuites)
			}
			if ci.UnknownCipherSuiteSupported {
				t.Errorf("unknown cipher suite supported: want false, got true (%v)", ci.GivenCipherSuites)
			}
			if !cmp.Equal(tc.insecure, ci.InsecureCipherSuites) {
				t.Errorf("insecure cipher suites: want %v, got %v", tc.insecure, ci.InsecureCipherSuites)
			}
			if ci.Rating != tc.rating {
				t.Errorf("rating: want %s, got %s", tc.rating, ci.Rating)
			}
		})
	}
}
