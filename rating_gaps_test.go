package main

import (
	"strings"
	"testing"

	tls "github.com/jmhodges/howsmyssl/tls1274"
	ztls "github.com/zmap/zcrypto/tls"
)

// A TLS 1.0 connection is rated Bad for its version, but the version the
// rating goes by is raised by a higher one in supported_versions, TLS 1.3
// drafts included. For a client that lists a draft and gets TLS 1.0 anyway,
// only the BEAST finding makes it Bad, so that term of the Bad rule decides
// a rating. This holds whether the drafts raise the version or not.
func TestRatingBranchBEASTDecidesWithDraftListed(t *testing.T) {
	h := branchHello{
		suites:            []uint16{ztls.TLS_RSA_WITH_AES_128_CBC_SHA, ztls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA},
		compression:       []uint8{0},
		supportedVersions: []uint16{versionTLS13Draft23, tls.VersionTLS10},
		groups:            []uint16{0x11ec, uint16(ztls.X25519), uint16(ztls.CurveP256)}, // X25519MLKEM768 first
	}
	hello := h.marshal(t)
	// marshal writes legacy_version TLS 1.2, and zcrypto/tls takes that as
	// its highest version, so it would refuse the server's TLS 1.0 as a
	// downgrade. A TLS 1.0 client says TLS 1.0 there.
	hello[4], hello[5] = 0x03, 0x01
	c := connectZtls(t, &ztls.Config{
		ExternalClientHello:         hello,
		SessionTicketsDisabled:      true,
		DisableTLS10BEASTMitigation: true,
	})
	if v := c.ConnectionState().Version; v != tls.VersionTLS10 {
		t.Fatalf("negotiated version: want %#04x, got %#04x", tls.VersionTLS10, v)
	}
	for name, ci := range map[string]*clientInfo{
		"before the cutovers":     pullClientInfo(c, preCutover),
		"at the December cutover": pullClientInfo(c, atDecemberCutover),
	} {
		if !ci.BEASTVuln {
			t.Errorf("%s, BEASTVuln: want true, got false", name)
		}
		if ci.Rating != bad {
			t.Errorf("%s, Rating: want %s, got %s", name, bad, ci.Rating)
		}
	}
}

// The ephemeral keys finding reads "DHE_" in the names of allCipherSuites,
// so a name that drops or gains it changes the rating of a client that
// offers only that suite. zcrypto/tls names suites on its own, and wherever
// it names one, the two names agree on "DHE_".
func TestSuiteNamesAgreeOnEphemeralKeys(t *testing.T) {
	for ci, ours := range allCipherSuites {
		z := ztls.CipherSuiteID(ci).String()
		if z == "unknown" {
			continue
		}
		if strings.Contains(ours, "DHE_") != strings.Contains(z, "DHE_") {
			t.Errorf("%#04x: allCipherSuites names it %s, zcrypto/tls names it %s, and only one says DHE_", ci, ours, z)
		}
	}
}
