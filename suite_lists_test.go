package main

import (
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	ztls "github.com/zmap/zcrypto/tls"
)

// The RC4 list is keyed by name and the CBC list by code point, and both are
// kept by hand. Every suite that allCipherSuites names as RC4 or CBC has to be
// on its list: one that is missing is reported without that reason, or is
// never looked at by the BEAST check.
func TestRC4AndCBCListsHaveEverySuiteNamedForThem(t *testing.T) {
	for id, name := range allCipherSuites {
		if strings.Contains(name, "_RC4_") && !rc4CipherSuites[name] {
			t.Errorf("%#04x %s: uses RC4, but is not in rc4CipherSuites", id, name)
		}
		if strings.Contains(name, "_CBC_") && !cbcSuites[id] {
			t.Errorf("%#04x %s: uses CBC, but is not in cbcSuites", id, name)
		}
	}
	for name := range rc4CipherSuites {
		if !strings.Contains(name, "_RC4_") {
			t.Errorf("rc4CipherSuites has %s, which names no RC4", name)
		}
	}
	for id := range cbcSuites {
		if name, ok := allCipherSuites[id]; !ok || !strings.Contains(name, "_CBC_") {
			t.Errorf("cbcSuites has %#04x (%q), which allCipherSuites does not name as a CBC suite", id, name)
		}
	}
}

// A TLS 1.0 client that offers the 1024-bit export suites of
// draft-ietf-tls-56-bit-ciphersuites is told that the RC4 one uses RC4 as well
// as short keys, like the other export RC4 suites, and the three CBC ones count
// toward the BEAST check. The server picks the plain RC4 suite, so no CBC suite
// is negotiated and the client's record splitting can't be seen.
func TestExport1024SuitesReport(t *testing.T) {
	clientConf := &ztls.Config{
		MinVersion: ztls.VersionTLS10,
		MaxVersion: ztls.VersionTLS10,
		CipherSuites: []uint16{
			ztls.TLS_RSA_WITH_RC4_128_SHA,
			0x0060, // TLS_RSA_EXPORT1024_WITH_RC4_56_MD5
			0x0061, // TLS_RSA_EXPORT1024_WITH_RC2_CBC_56_MD5
			0x0062, // TLS_RSA_EXPORT1024_WITH_DES_CBC_SHA
			0x0063, // TLS_DHE_DSS_EXPORT1024_WITH_DES_CBC_SHA
		},
		ForceSuites: true,
	}
	c := connectZtls(t, clientConf)
	ci := pullClientInfo(c, preCutover)

	want := map[string][]string{
		"TLS_RSA_WITH_RC4_128_SHA":                {rc4Reason},
		"TLS_RSA_EXPORT1024_WITH_RC4_56_MD5":      {fewBitReason, rc4Reason},
		"TLS_RSA_EXPORT1024_WITH_RC2_CBC_56_MD5":  {fewBitReason},
		"TLS_RSA_EXPORT1024_WITH_DES_CBC_SHA":     {fewBitReason},
		"TLS_DHE_DSS_EXPORT1024_WITH_DES_CBC_SHA": {fewBitReason},
	}
	if !cmp.Equal(want, ci.InsecureCipherSuites) {
		t.Errorf("insecure cipher suites: want %v, got %v", want, ci.InsecureCipherSuites)
	}
	if !ci.BEASTVuln {
		t.Errorf("BEASTVuln: want true for a TLS 1.0 client offering CBC suites with no splitting seen, got false")
	}
	if ci.AbleToDetectNMinusOneSplitting {
		t.Errorf("AbleToDetectNMinusOneSplitting: want false, since no CBC suite was negotiated, got true")
	}
	if ci.Rating != bad {
		t.Errorf("rating: want %s, got %s", bad, ci.Rating)
	}
}
