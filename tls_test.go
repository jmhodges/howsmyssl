package main

import (
	"bytes"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"expvar"
	"io"
	"log"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/jmhodges/howsmyssl/howhttp"
	tls "github.com/jmhodges/howsmyssl/tls1274"
	ztls "github.com/zmap/zcrypto/tls"
	zx509 "github.com/zmap/zcrypto/x509"
)

// postQuantumTestGroups is the supported_groups list of a zcrypto/tls test
// client whose test is not about post-quantum key agreement. A client with no
// post-quantum group is Bad for that alone, which would hide the rule the
// test is about. X25519MLKEM768 is 0x11ec.
func postQuantumTestGroups() []ztls.CurveID {
	return []ztls.CurveID{0x11ec, ztls.X25519}
}

// forcedSuitesAtTLS13 returns the cipher suites of a zcrypto/tls test client
// that sets ForceSuites and negotiates TLS 1.3: the suites the test asks for,
// then the three TLS 1.3 suites zcrypto/tls implements. With ForceSuites,
// zcrypto/tls sends its CipherSuites as they are and adds no TLS 1.3 suite of
// its own, and the server refuses a TLS 1.3 handshake that lists none.
func forcedSuitesAtTLS13(suites ...uint16) []uint16 {
	return append(slices.Clone(suites),
		ztls.TLS_AES_128_GCM_SHA256,
		ztls.TLS_AES_256_GCM_SHA384,
		ztls.TLS_CHACHA20_POLY1305_SHA256,
	)
}

// withoutTLS13Suites returns the cipher suite names of a report without the
// three TLS 1.3 ones that forcedSuitesAtTLS13 adds, wherever they stand. A
// zcrypto/tls test client that negotiates TLS 1.3 lists those three after the
// suites its test is about. Any other TLS 1.3 suite stays in: a test that
// lists one asked for it.
func withoutTLS13Suites(names []string) []string {
	forced := make(map[string]bool)
	for _, id := range forcedSuitesAtTLS13() {
		forced[allCipherSuites[id]] = true
	}
	out := []string{}
	for _, name := range names {
		if !forced[name] {
			out = append(out, name)
		}
	}
	return out
}

// wantPostQuantum stops a test whose client was meant to list a post-quantum
// group and didn't: its rating would no longer show the rule it is about.
func wantPostQuantum(t *testing.T, ci *clientInfo) {
	t.Helper()
	if !ci.PostQuantumKeyAgreement {
		t.Fatalf("PostQuantumKeyAgreement: want true, so that the rule under test alone decides the rating, got false (groups %v)", ci.GivenNamedGroups)
	}
}

// wantTLS13WithPostQuantum stops a test whose client was meant to be
// reported as TLS 1.3 with a post-quantum group, and so Bad for neither its
// version nor its key agreement, and wasn't.
func wantTLS13WithPostQuantum(t *testing.T, ci *clientInfo) {
	t.Helper()
	wantPostQuantum(t, ci)
	if ci.TLSVersion != "TLS 1.3" {
		t.Fatalf("TLSVersion: want TLS 1.3, so that the rule under test alone decides the rating, got %s", ci.TLSVersion)
	}
}

func TestBEASTVuln(t *testing.T) {
	t.Run("TLS10OnlyCBC", func(t *testing.T) {
		clientConf := &tls.Config{
			MinVersion:   tls.VersionTLS10,
			MaxVersion:   tls.VersionTLS10,
			CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_CBC_SHA},
		}

		c := connect(t, clientConf)
		ci := pullClientInfo(c)
		if ci.BEASTVuln {
			t.Errorf("TLS 1.0, CBC suite, ClientInfo: BEASTVuln should be false because Go mitigates the BEAST attack even on TLS 1.0")
		}
		if !ci.AbleToDetectNMinusOneSplitting {
			t.Errorf("TLS 1.0, CBC suite, ClientInfo: AbleToDetectNMinusOneSplitting was false")
		}
	})

	// AbleToDetectNMinusOneSplitting shouldn't be set unless there are BEAST vuln cipher suites included
	// and we're talking over TLS 1.0.
	t.Run("TLS10NoCBC", func(t *testing.T) {
		clientConf := &tls.Config{
			MinVersion:   tls.VersionTLS10,
			MaxVersion:   tls.VersionTLS10,
			CipherSuites: []uint16{tls.TLS_RSA_WITH_RC4_128_SHA},
		}
		c := connect(t, clientConf)
		ci := pullClientInfo(c)
		if ci.BEASTVuln {
			t.Errorf("TLS 1.0, no CBC suites, ClientInfo: BEASTVuln should be false because Go mitigates the BEAST attack even on TLS 1.0")
		}
		if ci.AbleToDetectNMinusOneSplitting {
			t.Errorf("TLS 1.0, no CBC suites, ClientInfo: AbleToDetectNMinusOneSplitting was true but should be false because no CBC suites were included even though we used TLS 1.0")
		}
	})

	t.Run("TLS12NoCBC", func(t *testing.T) {
		clientConf := &tls.Config{
			CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305},
		}

		c := connect(t, clientConf)
		ci := pullClientInfo(c)
		if ci.BEASTVuln {
			t.Errorf("TLS 1.2+, no CBC suites, ClientInfo: BEASTVuln should be false because Go mitigates the BEAST attack even on TLS 1.0")
		}
		if ci.AbleToDetectNMinusOneSplitting {
			t.Errorf("TLS 1.2+, no CBC suites, ClientInfo: AbleToDetectNMinusOneSplitting was true but shouldn't be set since we're not on TLS 1.0 or older")
		}
	})
}

// This is not to make sure that howsmyssl thinks the Go tls library is good,
// but, instead, we assume the client is "Probably Okay" and look to see that we
// can handle that golden path.
func TestGoDefaultIsOkay(t *testing.T) {
	clientConf := &tls.Config{}
	c := connect(t, clientConf)
	ci := pullClientInfo(c)
	t.Logf("%#v", ci)

	if ci.Rating != okay {
		t.Errorf("Go client rating: want %s, got %s", okay, ci.Rating)
	}
	if len(ci.GivenCipherSuites) == 0 {
		t.Errorf("no cipher suites given")
	}
	if ci.TLSCompressionSupported {
		t.Errorf("TLSCompressionSupported was somehow true even though Go's TLS client doesn't support it")
	}
	if !ci.SessionTicketsSupported {
		t.Errorf("SessionTicketsSupported was false but we set that in connect explicitly")
	}
}

// A client that only offers TLS 1.3 has no (EC)DHE_ cipher suite names to
// find, but every handshake it can complete uses an ephemeral key exchange.
func TestTLS13OnlyIsEphemeral(t *testing.T) {
	clientConf := &tls.Config{MinVersion: tls.VersionTLS13}
	c := connect(t, clientConf)
	ci := pullClientInfo(c)
	t.Logf("%#v", ci)

	for _, s := range ci.GivenCipherSuites {
		if strings.Contains(s, "DHE_") {
			t.Fatalf("test client offered %s, so it isn't exercising the TLS 1.3-only path", s)
		}
	}
	if ci.TLSVersion != "TLS 1.3" {
		t.Errorf("TLSVersion: want TLS 1.3, got %s", ci.TLSVersion)
	}
	if !ci.PostQuantumKeyAgreement {
		t.Errorf("PostQuantumKeyAgreement: want true, got false")
	}
	if !ci.EphemeralKeysSupported {
		t.Errorf("EphemeralKeysSupported: want true, got false")
	}
	if ci.Rating != okay {
		t.Errorf("Rating: want %s, got %s", okay, ci.Rating)
	}
}

func TestOffersTLS13Handshake(t *testing.T) {
	const (
		aes128GCM       = 0x1301 // TLS_AES_128_GCM_SHA256
		rsaAES128GCM    = 0x009C // TLS_RSA_WITH_AES_128_GCM_SHA256
		greaseSuite     = 0x0A0A
		greaseVersion   = 0x1A1A
		emptyRenegoSCSV = 0x00FF
	)
	tests := []struct {
		name     string
		suites   []uint16
		versions []uint16
		want     bool
	}{
		{"TLS13SuiteAndVersion", []uint16{aes128GCM}, []uint16{tls.VersionTLS13}, true},
		{"TLS13AmongOthers", []uint16{greaseSuite, rsaAES128GCM, aes128GCM}, []uint16{greaseVersion, tls.VersionTLS13, tls.VersionTLS12}, true},
		// A TLS 1.3 suite in the list means nothing if the client won't
		// negotiate TLS 1.3: it would get a static RSA handshake here.
		{"TLS13SuiteNoSupportedVersions", []uint16{aes128GCM, rsaAES128GCM}, nil, false},
		{"TLS13SuiteOnlyTLS12Version", []uint16{aes128GCM, rsaAES128GCM}, []uint16{tls.VersionTLS12}, false},
		// Nor does a draft version: no server finishes a draft handshake
		// any more.
		{"TLS13SuiteOnlyDraftVersion", []uint16{aes128GCM, rsaAES128GCM}, []uint16{versionTLS13Draft28, tls.VersionTLS12}, false},
		// And TLS 1.3 can't be negotiated without a TLS 1.3 suite.
		{"TLS13VersionNoSuite", []uint16{rsaAES128GCM, emptyRenegoSCSV}, []uint16{tls.VersionTLS13, tls.VersionTLS12}, false},
		{"Nothing", nil, nil, false},
		// The TLS 1.3 suites registered after RFC 8446's five count too.
		{"SM4SuiteAndVersion", []uint16{0x00C6}, []uint16{tls.VersionTLS13}, true},
		{"AEGISSuiteAndVersion", []uint16{0x1307}, []uint16{tls.VersionTLS13}, true},
		{"GOSTMGMSuiteAndVersion", []uint16{0xC103}, []uint16{tls.VersionTLS13}, true},
		// The GOST suites of RFC 9189 are TLS 1.2 suites.
		{"GOSTTLS12SuiteAndVersion", []uint16{0xC100}, []uint16{tls.VersionTLS13}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := offersTLS13Handshake(tc.suites, tc.versions); got != tc.want {
				t.Errorf("offersTLS13Handshake(%#04x, %#04x): want %t, got %t", tc.suites, tc.versions, tc.want, got)
			}
		})
	}
}

func TestSweet32(t *testing.T) {
	type sweetTest struct {
		rating   rating
		suites   []uint16
		expected map[string][]string
	}

	// Since the Sweet32 vulnerable ciphersuites are still used by many servers,
	// Sweet32 mitigation involves moving those ciphersuites to the end of the
	// ciphersuite list the client announces it can support. However, meta
	// ciphersuites like the GREASE or renegotiation ciphersuites and the TLS
	// 1.3 ciphersuites are also attached to the end. So, howsmyssl says a
	// client is vulnerable to Sweet32 if the Sweet32 vulnerable ciphersuites
	// are last or would be last except for some known meta ciphersuites like
	// GREASE, etc. In order to support testing this behavior, we use the
	// zcrypto/tls client with ForceSuites: true so that the client sends the
	// meta ciphersuites we ask for without dropping them like the client
	// usually would. It negotiates TLS 1.3, with the TLS 1.3 ciphersuites
	// after the ones we ask for (see forcedSuitesAtTLS13), and lists a
	// post-quantum group, so that the ciphersuites alone decide each rating.
	greaseCS := uint16(0x0A0A)
	renegCS := uint16(0x00FF)
	tests := []sweetTest{
		{
			bad,
			[]uint16{ztls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305, ztls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA, ztls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256, ztls.TLS_RSA_WITH_3DES_EDE_CBC_SHA, ztls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA},
			map[string][]string{
				"TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA": {sweet32Reason},
				"TLS_RSA_WITH_3DES_EDE_CBC_SHA":       {sweet32Reason},
			},
		},
		{
			bad,
			[]uint16{ztls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305, ztls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA, ztls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256, ztls.TLS_RSA_WITH_3DES_EDE_CBC_SHA},
			map[string][]string{
				"TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA": {sweet32Reason},
			},
		},
		{
			okay,
			[]uint16{ztls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305, ztls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, ztls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256, ztls.TLS_RSA_WITH_3DES_EDE_CBC_SHA, ztls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA},
			map[string][]string{},
		},
		{
			okay,
			[]uint16{ztls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305, ztls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, ztls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256, ztls.TLS_RSA_WITH_3DES_EDE_CBC_SHA, ztls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA, greaseCS},
			map[string][]string{},
		},
		{
			okay,
			[]uint16{ztls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305, ztls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, ztls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256, ztls.TLS_RSA_WITH_3DES_EDE_CBC_SHA, ztls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA, greaseCS, renegCS},
			map[string][]string{},
		},
	}
	// A TLS 1.3 suite after 3DES doesn't make 3DES any less of a fallback,
	// whichever TLS 1.3 suite it is: one for each document that registered
	// some.
	for _, tls13CS := range []uint16{
		0x1304, // TLS_AES_128_CCM_SHA256
		0x006E, // TLS_ASCONAEAD128_ASCONHASH256
		0x00C6, // TLS_SM4_GCM_SM3
		0x1306, // TLS_AEGIS_256_SHA512
		0xC0B4, // TLS_SHA256_SHA256
		0xC103, // TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_L
	} {
		st := sweetTest{
			okay,
			[]uint16{ztls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305, ztls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, ztls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA, tls13CS, greaseCS},
			map[string][]string{},
		}
		// An integrity-only suite has no encryption, which rates Bad on its
		// own, but 3DES is still not flagged for Sweet32.
		if tls13CS == 0xC0B4 {
			st.rating = bad
			st.expected = map[string][]string{"TLS_SHA256_SHA256": {nullReason}}
		}
		tests = append(tests, st)
	}
	// The GOST suites of RFC 9189 are TLS 1.2 suites, so 3DES before one of
	// them is not last.
	tests = append(tests, sweetTest{
		bad,
		[]uint16{ztls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305, ztls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA, 0xC100},
		map[string][]string{
			"TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA": {sweet32Reason},
		},
	})
	for i, st := range tests {
		t.Run(strconv.Itoa(i),
			func(t *testing.T) {
				clientConf := &ztls.Config{
					CipherSuites:     forcedSuitesAtTLS13(st.suites...),
					ForceSuites:      true,
					CurvePreferences: postQuantumTestGroups(),
				}
				c := connectZtls(t, clientConf)
				ci := pullClientInfo(c)
				t.Logf("#%d, %#v", i, ci)
				wantTLS13WithPostQuantum(t, ci)

				if ci.Rating != st.rating {
					t.Errorf("#%d, Go client rating: want %s, got %s", i, st.rating, ci.Rating)
				}
				if given := withoutTLS13Suites(ci.GivenCipherSuites); len(given) != len(st.suites) {
					suites := []string{}
					for _, cs := range st.suites {
						suites = append(suites, allCipherSuites[cs])
					}
					t.Errorf("#%d, num cipher suites given before the TLS 1.3 ones: want %d, got %d (%v, %v)", i, len(st.suites), len(given), suites, ci.GivenCipherSuites)
				}
				if len(ci.GivenCipherSuites) == len(st.suites) {
					t.Errorf("#%d, want the client's TLS 1.3 cipher suites after the %d asked for, got %v", i, len(st.suites), ci.GivenCipherSuites)
				}
				if !cmp.Equal(st.expected, ci.InsecureCipherSuites) {
					t.Errorf("#%d, insecure cipher suites found: want %s, got %s", i, st.expected, ci.InsecureCipherSuites)
				}
			},
		)
	}
}

// TestSweet32FallbackSCSV checks that TLS_FALLBACK_SCSV (RFC 7507) is treated
// like the other signalling values in the Sweet32 check: it is not a cipher
// suite, so 3DES suites followed only by it are still last in the client's
// preference order.
func TestSweet32FallbackSCSV(t *testing.T) {
	const (
		greaseCS   = 0x0A0A
		renegCS    = 0x00FF
		fallbackCS = 0x5600
	)
	// The client negotiates TLS 1.3, as the real clients that send
	// TLS_FALLBACK_SCSV to this server do, and lists a post-quantum group, so
	// that the ciphersuites alone decide each rating. The TLS 1.3 ciphersuites
	// come after the ones we ask for (see forcedSuitesAtTLS13).
	tests := []struct {
		name     string
		rating   rating
		suites   []uint16
		expected map[string][]string
	}{
		{
			"3DESThenFallback",
			okay,
			[]uint16{ztls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305, ztls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, ztls.TLS_RSA_WITH_3DES_EDE_CBC_SHA, ztls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA, fallbackCS},
			map[string][]string{},
		},
		{
			"3DESThenOtherSignalsAndFallback",
			okay,
			[]uint16{ztls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305, ztls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, ztls.TLS_RSA_WITH_3DES_EDE_CBC_SHA, ztls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA, greaseCS, renegCS, fallbackCS},
			map[string][]string{},
		},
		{
			"3DESThenRealSuiteThenFallback",
			bad,
			[]uint16{ztls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305, ztls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA, ztls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, fallbackCS},
			map[string][]string{
				"TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA": {sweet32Reason},
			},
		},
		{
			"3DESThenFallbackThenRealSuite",
			bad,
			[]uint16{ztls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305, ztls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA, fallbackCS, ztls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA},
			map[string][]string{
				"TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA": {sweet32Reason},
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			clientConf := &ztls.Config{
				CipherSuites:     forcedSuitesAtTLS13(tc.suites...),
				ForceSuites:      true,
				CurvePreferences: postQuantumTestGroups(),
			}
			c := connectZtls(t, clientConf)
			if got := c.ConnectionState().Version; got != tls.VersionTLS13 {
				t.Fatalf("negotiated version: want %#04x, got %#04x", tls.VersionTLS13, got)
			}
			ci := pullClientInfo(c)
			t.Logf("%#v", ci)
			wantTLS13WithPostQuantum(t, ci)

			if ci.Rating != tc.rating {
				t.Errorf("rating: want %s, got %s", tc.rating, ci.Rating)
			}
			if given := withoutTLS13Suites(ci.GivenCipherSuites); len(given) != len(tc.suites) {
				t.Errorf("num cipher suites given before the TLS 1.3 ones: want %d, got %d (%v)", len(tc.suites), len(given), ci.GivenCipherSuites)
			}
			if !cmp.Equal(tc.expected, ci.InsecureCipherSuites) {
				t.Errorf("insecure cipher suites found: want %s, got %s", tc.expected, ci.InsecureCipherSuites)
			}
		})
	}
}

// TestSweet32FallbackSCSVSavedRetries rates ClientHellos that real iOS
// clients sent when they retried a failed first connection: each lists its
// 3DES suites last, then TLS_FALLBACK_SCSV. The hellos were captured on
// GitHub's macOS runners against this server, byte for byte, and are parsed
// here with the server's own parser:
//
//   - testdata/hellos/ios17.5-safari-fallback-retry.hex: Safari on an iOS
//     17.5 simulator, after its first connection stalled. It offers no
//     post-quantum group, and rates Bad for that alone.
//   - testdata/hellos/ios26.5-urlsession-fallback-retry.hex: URLSession on
//     an iOS 26.5 simulator, after its first connection was closed.
//
// Both negotiated TLS 1.3. Neither hello should be flagged for 3DES.
func TestSweet32FallbackSCSVSavedRetries(t *testing.T) {
	tests := []struct {
		file        string
		postQuantum bool
		rating      rating
	}{
		{"ios17.5-safari-fallback-retry.hex", false, bad},
		{"ios26.5-urlsession-fallback-retry.hex", true, okay},
	}
	for _, tc := range tests {
		t.Run(tc.file, func(t *testing.T) {
			b, err := os.ReadFile("testdata/hellos/" + tc.file)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := hex.DecodeString(strings.TrimSpace(string(b)))
			if err != nil {
				t.Fatal(err)
			}
			c, err := tls.ConnFromClientHelloForTesting(raw, tls.VersionTLS13)
			if err != nil {
				t.Fatal(err)
			}
			suites := c.ConnectionState().ClientCipherSuites
			if len(suites) < 2 || suites[len(suites)-1] != 0x5600 || suites[len(suites)-2] != 0x000A {
				t.Fatalf("saved hello doesn't end its suites with TLS_RSA_WITH_3DES_EDE_CBC_SHA then TLS_FALLBACK_SCSV: %#04x", suites)
			}
			ci := pullClientInfo(c)
			if len(ci.InsecureCipherSuites) != 0 {
				t.Errorf("insecure cipher suites: want none, got %v", ci.InsecureCipherSuites)
			}
			if ci.PostQuantumKeyAgreement != tc.postQuantum {
				t.Errorf("PostQuantumKeyAgreement: want %t, got %t", tc.postQuantum, ci.PostQuantumKeyAgreement)
			}
			// Nothing but the key agreement may rate either hello below
			// okay, so the rating says what the suites did to it.
			if ci.TLSVersion != "TLS 1.3" || !ci.EphemeralKeysSupported || ci.TLSCompressionSupported || ci.UnknownCipherSuiteSupported || ci.BEASTVuln {
				t.Errorf("want nothing but the key agreement that could rate below okay, got %#v", ci)
			}
			if ci.Rating != tc.rating {
				t.Errorf("rating: want %s, got %s", tc.rating, ci.Rating)
			}
		})
	}
}

// TestRegisteredSuitesAreKnown checks that cipher suites IANA has registered
// are named by allCipherSuites. A registered suite missing from that table is
// reported as "Some unknown cipher suite", which alone rates the client Bad.
func TestRegisteredSuitesAreKnown(t *testing.T) {
	tests := []struct {
		suite uint16
		name  string
	}{
		{0x0072, "TLS_BELT_CHE256_BELT_HASH"},
		{0x0073, "TLS_BASH_PRG_AE2561_BASH256"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// ForceSuites makes the zcrypto client send the suite even
			// though it can't negotiate it. The client is at TLS 1.3 with
			// a post-quantum group, so that nothing else rates it.
			clientConf := &ztls.Config{
				CipherSuites:     forcedSuitesAtTLS13(ztls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305, tc.suite),
				ForceSuites:      true,
				CurvePreferences: postQuantumTestGroups(),
			}
			c := connectZtls(t, clientConf)
			ci := pullClientInfo(c)
			t.Logf("%#v", ci)
			wantTLS13WithPostQuantum(t, ci)

			if ci.UnknownCipherSuiteSupported {
				t.Errorf("UnknownCipherSuiteSupported: want false, got true")
			}
			want := []string{"TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", tc.name}
			if got := withoutTLS13Suites(ci.GivenCipherSuites); !cmp.Equal(want, got) {
				t.Errorf("GivenCipherSuites before the TLS 1.3 ones: want %v, got %v", want, got)
			}
			if len(ci.InsecureCipherSuites) != 0 {
				t.Errorf("InsecureCipherSuites: want none, got %v", ci.InsecureCipherSuites)
			}
			if ci.Rating != okay {
				t.Errorf("Rating: want %s, got %s", okay, ci.Rating)
			}
		})
	}
}

// newerMLKEMHybrids are the ML-KEM hybrid groups registered from individual
// drafts, after the three of RFC 10024.
var newerMLKEMHybrids = []struct {
	name string
	id   ztls.CurveID
}{
	{"SecP256r1MLKEM512", 0x11e9},
	{"MLKEM512X25519", 0x11ea},
	{"curveSM2MLKEM768", 0x11ee},
	{"MLKEM1024X448", 0x11ef},
}

// TLS 1.3 cipher suite names are an AEAD and a hash, with no "_WITH_", so a
// name of that shape that tls13Suites lacks is most likely a TLS 1.3 suite
// that a refresh of allCipherSuites brought in. This fails until someone
// decides where it belongs.
func TestTLS13SuitesHasEveryTLS13ShapedName(t *testing.T) {
	// Names with no "_WITH_" that are not TLS 1.3 suites.
	notTLS13 := map[uint16]bool{
		0x0080: true, // TLS_GOST94-GOST89-GOST89
		0x0081: true, // TLS_GOST2001-GOST89-GOST89
		0x0082: true, // TLS_GOST94-NULL-GOST94
		0x0083: true, // TLS_GOST2001-NULL-GOST94
		0xFF85: true, // TLS_GOST2012256-GOST89-GOST89
		// A signal, not a suite. The server refuses a ClientHello that
		// carries it below TLS 1.3, so it never reaches the Sweet32 check
		// behind a 3DES suite that matters.
		0x5600: true, // TLS_FALLBACK_SCSV
	}
	for ci, name := range allCipherSuites {
		if strings.Contains(name, "_WITH_") || metaCipherSuites[ci] || notTLS13[ci] {
			continue
		}
		if !tls13Suites[ci] {
			t.Errorf("%#04x %s: named like a TLS 1.3 cipher suite, but not in tls13Suites", ci, name)
		}
	}
	for ci := range tls13Suites {
		if metaCipherSuites[ci] {
			t.Errorf("%#04x: in both tls13Suites and metaCipherSuites", ci)
		}
	}
}

func TestPostQuantumDetection(t *testing.T) {
	t.Run("WithMLKEM", func(t *testing.T) {
		// We've had to reorder the CurvePreferences because crypto/tls (which
		// our tls library is a fork of) reorders them or drops them if it
		// doesn't recognize them.
		clientConf := &ztls.Config{
			// X25519MLKEM768 is 0x11ec, and not in the stdlib, yet.
			CurvePreferences: []ztls.CurveID{0x11ec, ztls.X25519},
		}
		c := connectZtls(t, clientConf)
		ci := pullClientInfo(c)
		t.Logf("%#v", ci)

		if !ci.PostQuantumKeyAgreement {
			t.Errorf("PostQuantumKeyAgreement: want true, got false")
		}
		if len(ci.GivenNamedGroups) != 2 {
			t.Errorf("GivenNamedGroups length: want 2, got %d (%v)", len(ci.GivenNamedGroups), ci.GivenNamedGroups)
		}
		if ci.GivenNamedGroups[0] != "X25519MLKEM768" {
			t.Errorf("GivenNamedGroups[0]: want X25519MLKEM768, got %s", ci.GivenNamedGroups[0])
		}
		if ci.GivenNamedGroups[1] != "x25519" {
			t.Errorf("GivenNamedGroups[1]: want x25519, got %s", ci.GivenNamedGroups[1])
		}
	})

	// The ML-KEM hybrids registered from individual drafts each count as
	// post-quantum key agreement on their own.
	for _, tc := range newerMLKEMHybrids {
		t.Run("With"+tc.name, func(t *testing.T) {
			// The zcrypto client can't make a TLS 1.3 key share for groups
			// it doesn't implement, so x25519 goes first to be the key
			// share, and the hybrid is only listed.
			clientConf := &ztls.Config{
				CurvePreferences: []ztls.CurveID{ztls.X25519, tc.id},
			}
			c := connectZtls(t, clientConf)
			ci := pullClientInfo(c)
			t.Logf("%#v", ci)

			if !ci.PostQuantumKeyAgreement {
				t.Errorf("PostQuantumKeyAgreement: want true, got false")
			}
			want := []string{"x25519", tc.name}
			if !cmp.Equal(want, ci.GivenNamedGroups) {
				t.Errorf("GivenNamedGroups: want %v, got %v", want, ci.GivenNamedGroups)
			}
		})
	}

	// The obsolete, pre-standard Kyber draft groups are named, but do not
	// count as post-quantum key agreement, alone or together.
	for _, tc := range []struct {
		name   string
		groups []ztls.CurveID
		want   []string
	}{
		{"X25519Kyber768Draft00", []ztls.CurveID{ztls.X25519, 0x6399}, []string{"x25519", "X25519Kyber768Draft00"}},
		{"SecP256r1Kyber768Draft00", []ztls.CurveID{ztls.X25519, 0x639a}, []string{"x25519", "SecP256r1Kyber768Draft00"}},
		{"BothKyberDrafts", []ztls.CurveID{ztls.X25519, 0x6399, 0x639a}, []string{"x25519", "X25519Kyber768Draft00", "SecP256r1Kyber768Draft00"}},
	} {
		t.Run("NotCounted"+tc.name, func(t *testing.T) {
			clientConf := &ztls.Config{
				CurvePreferences: tc.groups,
			}
			c := connectZtls(t, clientConf)
			ci := pullClientInfo(c)
			t.Logf("%#v", ci)

			if ci.PostQuantumKeyAgreement {
				t.Errorf("PostQuantumKeyAgreement: want false, got true")
			}
			if !cmp.Equal(tc.want, ci.GivenNamedGroups) {
				t.Errorf("GivenNamedGroups: want %v, got %v", tc.want, ci.GivenNamedGroups)
			}
		})
	}

	t.Run("WithoutMLKEM", func(t *testing.T) {
		clientConf := &tls.Config{
			CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
		}
		c := connect(t, clientConf)
		ci := pullClientInfo(c)
		t.Logf("%#v", ci)

		if ci.PostQuantumKeyAgreement {
			t.Errorf("PostQuantumKeyAgreement: want false, got true")
		}
		if len(ci.GivenNamedGroups) != 2 {
			t.Errorf("GivenNamedGroups length: want 2, got %d (%v)", len(ci.GivenNamedGroups), ci.GivenNamedGroups)
		}
		if ci.GivenNamedGroups[0] != "x25519" {
			t.Errorf("GivenNamedGroups[0]: want x25519, got %s", ci.GivenNamedGroups[0])
		}
		if ci.GivenNamedGroups[1] != "secp256r1" {
			t.Errorf("GivenNamedGroups[1]: want secp256r1, got %s", ci.GivenNamedGroups[1])
		}
	})
}

func TestGivenSignatureAlgorithms(t *testing.T) {
	t.Run("TLS13Default", func(t *testing.T) {
		clientConf := &tls.Config{
			MinVersion: tls.VersionTLS12,
			MaxVersion: tls.VersionTLS13,
		}
		c := connect(t, clientConf)
		ci := pullClientInfo(c)
		t.Logf("%#v", ci)

		if len(ci.GivenSignatureAlgorithms) == 0 {
			t.Fatalf("GivenSignatureAlgorithms: want non-empty, got empty")
		}
		// Go's default TLS 1.2+ ClientHello includes these.
		wantAny := map[string]bool{
			"ecdsa_secp256r1_sha256": true,
			"rsa_pss_rsae_sha256":    true,
			"rsa_pkcs1_sha256":       true,
		}
		seen := false
		for _, name := range ci.GivenSignatureAlgorithms {
			if wantAny[name] {
				seen = true
				break
			}
		}
		if !seen {
			t.Errorf("GivenSignatureAlgorithms: none of %v present, got %v", wantAny, ci.GivenSignatureAlgorithms)
		}
		for _, name := range ci.GivenSignatureAlgorithms {
			if name == "" {
				t.Errorf("GivenSignatureAlgorithms contains empty name: %v", ci.GivenSignatureAlgorithms)
			}
		}
	})

	t.Run("TLS10EmptyButNonNil", func(t *testing.T) {
		// signature_algorithms was added in TLS 1.2, so a TLS 1.0-only client
		// doesn't send the extension. The slice must still be non-nil so the
		// JSON renders [] rather than null.
		clientConf := &tls.Config{
			MinVersion:   tls.VersionTLS10,
			MaxVersion:   tls.VersionTLS10,
			CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_CBC_SHA},
		}
		c := connect(t, clientConf)
		ci := pullClientInfo(c)
		if ci.GivenSignatureAlgorithms == nil {
			t.Errorf("GivenSignatureAlgorithms: want non-nil slice, got nil")
		}
		if len(ci.GivenSignatureAlgorithms) != 0 {
			t.Errorf("GivenSignatureAlgorithms: want empty, got %v", ci.GivenSignatureAlgorithms)
		}
	})

	// The development cert is RSA-2048 with a SHA-256 issuer signature. Each
	// override below pins a TLS version explicitly so the cipher suite path is
	// predictable, and includes at least one signature scheme the dev cert can
	// be signed under so the handshake completes.
	t.Run("CustomListEchoed", func(t *testing.T) {
		clientConf := &tls.Config{
			MinVersion: tls.VersionTLS12,
			MaxVersion: tls.VersionTLS12,
			SignatureAlgorithms: []tls.SignatureScheme{
				tls.PKCS1WithSHA256,
				tls.PSSWithSHA384,
			},
		}
		c := connect(t, clientConf)
		ci := pullClientInfo(c)
		t.Logf("%#v", ci)

		want := []string{"rsa_pkcs1_sha256", "rsa_pss_rsae_sha384"}
		if !cmp.Equal(want, ci.GivenSignatureAlgorithms) {
			t.Errorf("GivenSignatureAlgorithms: want %v, got %v", want, ci.GivenSignatureAlgorithms)
		}
	})

	t.Run("GREASERenders", func(t *testing.T) {
		clientConf := &tls.Config{
			MinVersion: tls.VersionTLS12,
			MaxVersion: tls.VersionTLS12,
			SignatureAlgorithms: []tls.SignatureScheme{
				tls.SignatureScheme(0x0a0a),
				tls.PKCS1WithSHA256,
				tls.SignatureScheme(0x1a1a),
			},
		}
		c := connect(t, clientConf)
		ci := pullClientInfo(c)
		t.Logf("%#v", ci)

		want := []string{"GREASE_0A", "rsa_pkcs1_sha256", "GREASE_1A"}
		if !cmp.Equal(want, ci.GivenSignatureAlgorithms) {
			t.Errorf("GivenSignatureAlgorithms: want %v, got %v", want, ci.GivenSignatureAlgorithms)
		}
	})

	t.Run("MLDSARenders", func(t *testing.T) {
		clientConf := &tls.Config{
			MinVersion: tls.VersionTLS12,
			MaxVersion: tls.VersionTLS12,
			SignatureAlgorithms: []tls.SignatureScheme{
				tls.SignatureScheme(0x0904),
				tls.SignatureScheme(0x0905),
				tls.SignatureScheme(0x0906),
				tls.PKCS1WithSHA256,
			},
		}
		c := connect(t, clientConf)
		ci := pullClientInfo(c)
		t.Logf("%#v", ci)

		want := []string{"mldsa44", "mldsa65", "mldsa87", "rsa_pkcs1_sha256"}
		if !cmp.Equal(want, ci.GivenSignatureAlgorithms) {
			t.Errorf("GivenSignatureAlgorithms: want %v, got %v", want, ci.GivenSignatureAlgorithms)
		}
	})

	t.Run("NewlyRegisteredRender", func(t *testing.T) {
		clientConf := &tls.Config{
			MinVersion: tls.VersionTLS12,
			MaxVersion: tls.VersionTLS12,
			SignatureAlgorithms: []tls.SignatureScheme{
				tls.SignatureScheme(0x0420),
				tls.SignatureScheme(0x0710),
				tls.SignatureScheme(0x0911),
				tls.SignatureScheme(0x091c),
				tls.PKCS1WithSHA256,
			},
		}
		c := connect(t, clientConf)
		ci := pullClientInfo(c)
		t.Logf("%#v", ci)

		want := []string{"rsa_pkcs1_sha256_legacy", "bign-with-hbelt", "slhdsa_sha2_128s", "slhdsa_shake_256f", "rsa_pkcs1_sha256"}
		if !cmp.Equal(want, ci.GivenSignatureAlgorithms) {
			t.Errorf("GivenSignatureAlgorithms: want %v, got %v", want, ci.GivenSignatureAlgorithms)
		}
	})

	t.Run("UnknownFallback", func(t *testing.T) {
		clientConf := &tls.Config{
			MinVersion: tls.VersionTLS12,
			MaxVersion: tls.VersionTLS12,
			SignatureAlgorithms: []tls.SignatureScheme{
				// 0x07ff is in a range the registry has not assigned.
				tls.SignatureScheme(0x07ff),
				tls.PKCS1WithSHA256,
			},
		}
		c := connect(t, clientConf)
		ci := pullClientInfo(c)
		t.Logf("%#v", ci)

		want := []string{"Unknown signature scheme: 0x07ff", "rsa_pkcs1_sha256"}
		if !cmp.Equal(want, ci.GivenSignatureAlgorithms) {
			t.Errorf("GivenSignatureAlgorithms: want %v, got %v", want, ci.GivenSignatureAlgorithms)
		}
	})
}

// RFC 9150's TLS 1.3 suites authenticate records but don't encrypt them, and
// their names carry no "NULL", so the grep that made nullCipherSuites missed
// them.
func TestIntegrityOnlyTLS13Suites(t *testing.T) {
	tests := []struct {
		suite uint16
		name  string
	}{
		{0xC0B4, "TLS_SHA256_SHA256"},
		{0xC0B5, "TLS_SHA384_SHA384"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// ForceSuites makes the zcrypto/tls client offer a suite it
			// doesn't implement. At TLS 1.3 and with a post-quantum group
			// listed, the suite alone makes the client Bad.
			clientConf := &ztls.Config{
				CipherSuites:     forcedSuitesAtTLS13(ztls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305, tc.suite),
				ForceSuites:      true,
				CurvePreferences: postQuantumTestGroups(),
			}
			c := connectZtls(t, clientConf)
			ci := pullClientInfo(c)
			wantTLS13WithPostQuantum(t, ci)

			want := map[string][]string{tc.name: {nullReason}}
			if !cmp.Equal(want, ci.InsecureCipherSuites) {
				t.Errorf("insecure cipher suites: want %v, got %v", want, ci.InsecureCipherSuites)
			}
			if ci.Rating != bad {
				t.Errorf("rating: want %s, got %s", bad, ci.Rating)
			}
		})
	}
}

// Every suite named with NULL in allCipherSuites has no encryption, and every
// name in nullCipherSuites has to match one in allCipherSuites, or it's never
// looked up.
func TestNullCipherSuitesMatchesAllCipherSuites(t *testing.T) {
	names := make(map[string]bool)
	for ci, name := range allCipherSuites {
		names[name] = true
		if strings.Contains(name, "NULL") && !nullCipherSuites[name] {
			t.Errorf("%#04x %s: named NULL, but not in nullCipherSuites", ci, name)
		}
	}
	for name := range nullCipherSuites {
		if !names[name] {
			t.Errorf("%s: in nullCipherSuites, but not in allCipherSuites", name)
		}
	}
}

// TLS 1.2 and older are Bad for the version alone, and a client that lists
// no post-quantum group is Bad for that alone. Neither depends on the date:
// both rules had dated cutovers in 2026, and both dates have passed.
func TestRatingVersionAndPostQuantum(t *testing.T) {
	t.Run("TLS12MaxNonPQ", func(t *testing.T) {
		// TLS 1.2 max, no post-quantum named group.
		clientConf := &tls.Config{
			MaxVersion:       tls.VersionTLS12,
			CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
		}
		c := connect(t, clientConf)

		ci := pullClientInfo(c)
		if ci.PostQuantumKeyAgreement {
			t.Fatalf("PostQuantumKeyAgreement: want false, got true")
		}
		if ci.Rating != bad {
			t.Errorf("Rating: want %s, got %s", bad, ci.Rating)
		}
	})

	// The clients below that list an ML-KEM group have nothing else wrong
	// with them but their version, so it is the version that makes them Bad.
	for _, tc := range []struct {
		name        string
		conf        *ztls.Config
		wantVersion string
	}{
		{
			// The suites are the ones zcrypto/tls offers by default up
			// to TLS 1.2, in the order it sends them.
			name: "TLS12MaxWithPQ",
			conf: fxOldTLSPQConfig(
				[]uint16{ztls.VersionTLS12, ztls.VersionTLS11, ztls.VersionTLS10},
				ztls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
				ztls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
				ztls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
				ztls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
				ztls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
				ztls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
				ztls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
				ztls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
				ztls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
				ztls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
				ztls.TLS_RSA_WITH_AES_128_GCM_SHA256,
				ztls.TLS_RSA_WITH_AES_256_GCM_SHA384,
				ztls.TLS_RSA_WITH_AES_128_CBC_SHA,
				ztls.TLS_RSA_WITH_AES_256_CBC_SHA,
				ztls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA,
				ztls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,
			),
			wantVersion: "TLS 1.2",
		},
		{
			name:        "TLS11MaxWithPQ",
			conf:        fxOldTLSPQConfig([]uint16{ztls.VersionTLS11}, ztls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA),
			wantVersion: "TLS 1.1",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := connectZtls(t, tc.conf)

			ci := pullClientInfo(c)
			t.Logf("%#v", ci)
			if !ci.PostQuantumKeyAgreement {
				t.Fatalf("PostQuantumKeyAgreement: want true, got false")
			}
			if ci.TLSVersion != tc.wantVersion {
				t.Fatalf("TLSVersion: want %s, got %s", tc.wantVersion, ci.TLSVersion)
			}
			if !ci.EphemeralKeysSupported || ci.TLSCompressionSupported || ci.UnknownCipherSuiteSupported || ci.BEASTVuln || len(ci.InsecureCipherSuites) != 0 {
				t.Fatalf("want nothing but the version that rates below okay, got %#v", ci)
			}
			if ci.Rating != bad {
				t.Errorf("Rating: want %s, got %s", bad, ci.Rating)
			}
		})
	}

	t.Run("TLS11MaxNonPQ", func(t *testing.T) {
		// TLS 1.1 max client from Go, which lists no post-quantum group
		// below TLS 1.3.
		clientConf := &tls.Config{
			MinVersion:   tls.VersionTLS11,
			MaxVersion:   tls.VersionTLS11,
			CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA},
		}
		c := connect(t, clientConf)

		ci := pullClientInfo(c)
		if ci.Rating != bad {
			t.Errorf("Rating: want %s, got %s", bad, ci.Rating)
		}
	})

	t.Run("TLS13NonPQ", func(t *testing.T) {
		// TLS 1.3 client without ML-KEM. The version is fine, and nothing
		// else is wrong with it: the missing post-quantum group alone
		// makes it Bad.
		clientConf := &tls.Config{
			CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
		}
		c := connect(t, clientConf)

		ci := pullClientInfo(c)
		t.Logf("%#v", ci)
		if ci.PostQuantumKeyAgreement {
			t.Fatalf("PostQuantumKeyAgreement: want false, got true")
		}
		if ci.TLSVersion != "TLS 1.3" {
			t.Fatalf("TLSVersion: want TLS 1.3, got %s", ci.TLSVersion)
		}
		if !ci.EphemeralKeysSupported || ci.TLSCompressionSupported || ci.UnknownCipherSuiteSupported || ci.BEASTVuln || len(ci.InsecureCipherSuites) != 0 {
			t.Fatalf("want nothing but the key agreement that rates below okay, got %#v", ci)
		}
		if ci.Rating != bad {
			t.Errorf("Rating: want %s, got %s", bad, ci.Rating)
		}
	})

	t.Run("TLS13WithPQ", func(t *testing.T) {
		// Modern client: TLS 1.3 and ML-KEM.
		clientConf := &ztls.Config{
			CurvePreferences: []ztls.CurveID{0x11ec, ztls.X25519},
		}
		c := connectZtls(t, clientConf)

		ci := pullClientInfo(c)
		if !ci.PostQuantumKeyAgreement {
			t.Fatalf("PostQuantumKeyAgreement: want true, got false")
		}
		if ci.Rating != okay {
			t.Errorf("Rating: want %s, got %s", okay, ci.Rating)
		}
	})

	// A TLS 1.3 client whose only post-quantum group is one of the newer
	// ML-KEM hybrids is rated exactly as one with the standard
	// X25519MLKEM768 is.
	standardHybrid := connectZtls(t, &ztls.Config{
		CurvePreferences: []ztls.CurveID{ztls.X25519, 0x11ec},
	})
	for _, h := range newerMLKEMHybrids {
		t.Run("TLS13With"+h.name, func(t *testing.T) {
			c := connectZtls(t, &ztls.Config{
				CurvePreferences: []ztls.CurveID{ztls.X25519, h.id},
			})
			ci := pullClientInfo(c)
			if !ci.PostQuantumKeyAgreement {
				t.Errorf("PostQuantumKeyAgreement: want true, got false")
			}
			if ci.Rating != okay {
				t.Errorf("Rating: want %s, got %s", okay, ci.Rating)
			}
			std := pullClientInfo(standardHybrid)
			if ci.Rating != std.Rating {
				t.Errorf("Rating: want the standard hybrid's %s, got %s", std.Rating, ci.Rating)
			}
		})
	}

	t.Run("TLS13OnlyKyberDrafts", func(t *testing.T) {
		// TLS 1.3 client whose only would-be post-quantum groups are the
		// obsolete Kyber drafts. It is rated as a client with none.
		c := connectZtls(t, &ztls.Config{
			CurvePreferences: []ztls.CurveID{ztls.X25519, 0x6399, 0x639a},
		})

		ci := pullClientInfo(c)
		if ci.PostQuantumKeyAgreement {
			t.Errorf("PostQuantumKeyAgreement: want false, got true")
		}
		if ci.TLSVersion != "TLS 1.3" {
			t.Fatalf("TLSVersion: want TLS 1.3, got %s", ci.TLSVersion)
		}
		if ci.Rating != bad {
			t.Errorf("Rating: want %s, got %s", bad, ci.Rating)
		}
	})
}

var serverConf *tls.Config
var rootCA *x509.Certificate
var rootCAZtls *zx509.Certificate

func init() {
	serverConf = makeTLSConfig("./config/development_cert.pem", "./config/development_key.pem")
	certBytes, err := os.ReadFile("./config/development_ca_cert.pem")
	if err != nil {
		log.Fatal(err)
	}
	cblock, _ := pem.Decode(certBytes)

	certs, err := x509.ParseCertificates(cblock.Bytes)
	if err != nil {
		log.Fatalf("x509.ParseCertificates: %s", err)
	}
	rootCA = certs[0]

	zcerts, err := zx509.ParseCertificates(cblock.Bytes)
	if err != nil {
		log.Fatalf("zx509.ParseCertificates: %s", err)
	}
	rootCAZtls = zcerts[0]
}

// tlsTestHandshakeTimeout bounds the dial plus TLS handshake in connect and
// connectZtls, and their wait for the server side's answer. It's generous
// because a loaded or shared CI machine can stall a handshake for far longer
// than the few milliseconds it usually takes, and a slow handshake isn't a
// fault in howsmyssl. A broken one still fails within this bound.
const tlsTestHandshakeTimeout = 5 * time.Second

func connect(t *testing.T, clientConf *tls.Config) *tls.Conn {
	clientConf.ServerName = "localhost"

	// Required to flip on session ticket keys
	clientConf.ClientSessionCache = tls.NewLRUClientSessionCache(-1)

	// Required to avoid InsecureSkipVerify (which is probably unnecessary, but
	// nice to be Good™.)
	clientConf.RootCAs = x509.NewCertPool()
	clientConf.RootCAs.AddCert(rootCA)

	tl, err := tls.Listen("tcp", "localhost:0", serverConf)
	if err != nil {
		t.Fatalf("NewListener: %s", err)
	}
	li := howhttp.NewListener(tl, new(expvar.Map).Init())
	// bytesLen is picked to be large enough to trigger the BEAST vuln detection
	// if the client is vulnerable but small enough to not cause too much time
	// spent in the tests.
	bytesLen := 256
	type connRes struct {
		recv []byte
		conn *howhttp.Conn
	}
	// Buffered so the server goroutine can always finish, even after the
	// client side has already failed the test.
	ch := make(chan connRes, 1)
	errCh := make(chan error, 1)
	go func() {
		c, err := li.Accept()
		if err != nil {
			errCh <- err
			return
		}
		b := make([]byte, bytesLen)
		io.ReadFull(c, b)
		c.Close()
		li.Close()
		tc := c.(*howhttp.Conn)
		ch <- connRes{recv: b, conn: tc}
	}()
	// One dial, no retries: the server side accepts only once, so a retry
	// after a slow handshake could only ever see a closed listener.
	d := &net.Dialer{
		Timeout: tlsTestHandshakeTimeout,
	}
	c, err := tls.DialWithDialer(d, "tcp", li.Addr().String(), clientConf)
	if err != nil {
		logErrFromServer(t, errCh)
		li.Close()
		t.Fatalf("Dial: %s", err)
	}
	defer c.Close()
	sent := bytes.Repeat([]byte("a"), bytesLen)
	_, err = c.Write(sent)
	if err != nil {
		logErrFromServer(t, errCh)
		t.Fatalf("unable to send data to the conn: %s", err)
	}
	var cr connRes
	select {
	case err := <-errCh:
		t.Fatalf("Accept: %s", err)
	case cr = <-ch:
		if !bytes.Equal(cr.recv, sent) {
			t.Fatalf("expected bytes %#v, got %#v", string(sent), string(cr.recv))
		}
	case <-time.After(tlsTestHandshakeTimeout):
		t.Fatalf("timed out")
	}
	return cr.conn.Conn
}

func connectZtls(t *testing.T, clientConf *ztls.Config) *tls.Conn {
	clientConf.ServerName = "localhost"

	// Required to flip on session ticket keys
	clientConf.ClientSessionCache = ztls.NewLRUClientSessionCache(-1)

	// Required to avoid InsecureSkipVerify (which is probably unnecessary, but
	// nice to be Good™.)
	clientConf.RootCAs = zx509.NewCertPool()
	clientConf.RootCAs.AddCert(rootCAZtls)

	tl, err := tls.Listen("tcp", "localhost:0", serverConf)
	if err != nil {
		t.Fatalf("NewListener: %s", err)
	}
	li := howhttp.NewListener(tl, new(expvar.Map).Init())
	bytesLen := 256
	type connRes struct {
		recv []byte
		conn *howhttp.Conn
	}
	// Buffered so the server goroutine can always finish, even after the
	// client side has already failed the test.
	ch := make(chan connRes, 1)
	errCh := make(chan error, 1)
	go func() {
		c, err := li.Accept()
		if err != nil {
			errCh <- err
			return
		}
		b := make([]byte, bytesLen)
		io.ReadFull(c, b)
		c.Close()
		li.Close()
		tc := c.(*howhttp.Conn)
		ch <- connRes{recv: b, conn: tc}
	}()
	// One dial, no retries: the server side accepts only once, so a retry
	// after a slow handshake could only ever see a closed listener.
	d := &net.Dialer{
		Timeout: tlsTestHandshakeTimeout,
	}
	c, err := ztls.DialWithDialer(d, "tcp", li.Addr().String(), clientConf)
	if err != nil {
		logErrFromServer(t, errCh)
		li.Close()
		t.Fatalf("Dial: %s", err)
	}
	defer c.Close()
	sent := bytes.Repeat([]byte("a"), bytesLen)
	_, err = c.Write(sent)
	if err != nil {
		logErrFromServer(t, errCh)
		t.Fatalf("unable to send data to the conn: %s", err)
	}
	var cr connRes
	select {
	case err := <-errCh:
		t.Fatalf("Accept: %s", err)
	case cr = <-ch:
		if !bytes.Equal(cr.recv, sent) {
			t.Fatalf("expected bytes %#v, got %#v", string(sent), string(cr.recv))
		}
	case <-time.After(tlsTestHandshakeTimeout):
		t.Fatalf("timed out")
	}
	return cr.conn.Conn
}

func logErrFromServer(t *testing.T, errCh chan error) {
	defer func() {
		select {
		case err := <-errCh:
			if err != nil {
				t.Logf("error from server side: %s", err)
			}
		case <-time.After(100 * time.Millisecond):
			// do nothing
		}
	}()
}
