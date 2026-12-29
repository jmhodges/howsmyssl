package main

import (
	"fmt"
	"strings"
	"testing"

	ztls "github.com/zmap/zcrypto/tls"
)

// The tables in insecure_suites.go, cbc_suites.go and all_suites.go decide a
// rating, a reason or a flag of the report one suite at a time, and an entry
// dropped from any of them changes the report only for clients that offer
// that suite. These tests hold each entry to a rule that doesn't come from
// the table itself: the suite's registered name, or a second table.

// Each insecure suite table has every suite whose name says it belongs there,
// and nothing else.
func TestInsecureSuiteTablesFollowSuiteNames(t *testing.T) {
	tests := []struct {
		name    string
		table   map[string]bool
		belongs func(suite string) bool
		// notListed are suites the name rule takes in that the table
		// doesn't have today. Each is a known gap, not a choice.
		notListed map[string]bool
	}{
		{
			name:  "fewBitCipherSuites",
			table: fewBitCipherSuites,
			belongs: func(s string) bool {
				return strings.Contains(s, "EXPORT") || strings.Contains(s, "_DES_CBC_") || strings.Contains(s, "DES40")
			},
			// 40-bit export suites that no table lists, so a client
			// offering one beside a strong suite isn't told. Pull
			// request 1218 proposes to list them.
			notListed: map[string]bool{
				"TLS_KRB5_EXPORT_WITH_RC2_CBC_40_MD5": true,
				"TLS_KRB5_EXPORT_WITH_RC2_CBC_40_SHA": true,
			},
		},
		{
			name:    "nullAuthCipherSuites",
			table:   nullAuthCipherSuites,
			belongs: func(s string) bool { return strings.Contains(s, "_anon_") },
		},
		{
			name:    "rc4CipherSuites",
			table:   rc4CipherSuites,
			belongs: func(s string) bool { return strings.Contains(s, "RC4") },
			// Bad already for its 56-bit key, but its report leaves
			// out the RC4 reason the other export RC4 suites get.
			notListed: map[string]bool{
				"TLS_RSA_EXPORT1024_WITH_RC4_56_MD5": true,
			},
		},
		{
			name:    "sweet32CipherSuites",
			table:   sweet32CipherSuites,
			belongs: func(s string) bool { return strings.Contains(s, "3DES_EDE") },
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			names := make(map[string]bool)
			for ci, name := range allCipherSuites {
				names[name] = true
				if tc.belongs(name) && !tc.table[name] && !tc.notListed[name] {
					t.Errorf("%#04x %s: its name says it belongs in %s, and it isn't there", ci, name, tc.name)
				}
			}
			for name := range tc.table {
				if !names[name] {
					t.Errorf("%s: in %s, but not in allCipherSuites, so it's never looked up", name, tc.name)
				}
				if !tc.belongs(name) {
					t.Errorf("%s: in %s, but its name doesn't say why", name, tc.name)
				}
			}
			for name := range tc.notListed {
				if !names[name] {
					t.Errorf("%s: listed as a known gap of %s, but not in allCipherSuites", name, tc.name)
				}
			}
		})
	}
}

// cbcSuites, which the BEAST check reads, has every CBC suite that
// allCipherSuites names, and nothing else.
func TestCBCSuitesFollowSuiteNames(t *testing.T) {
	for ci, name := range allCipherSuites {
		// The three 56-bit EXPORT1024 CBC suites come from a draft
		// that was never registered, and cbcSuites was made from the
		// registry. They're Bad for their key size whatever BEAST
		// says.
		if strings.Contains(name, "CBC") && !strings.Contains(name, "EXPORT1024") && !cbcSuites[ci] {
			t.Errorf("%#04x %s: a CBC suite, and not in cbcSuites", ci, name)
		}
	}
	for ci := range cbcSuites {
		name, ok := allCipherSuites[ci]
		if !ok {
			t.Errorf("%#04x: in cbcSuites, but not in allCipherSuites", ci)
			continue
		}
		if !strings.Contains(name, "CBC") {
			t.Errorf("%#04x %s: in cbcSuites, but not a CBC suite", ci, name)
		}
	}
}

// A suite missing from allCipherSuites is reported as "Some unknown cipher
// suite", and that alone rates the client Bad. zcrypto/tls keeps its own
// table of suite names, so every suite it names has to be one we know too.
// The suites the registry got after zcrypto's table was written are listed
// by hand below.
func TestSuitesOtherTablesNameAreKnown(t *testing.T) {
	// zcrypto names these, and the registry doesn't: SSL 3.0's FORTEZZA
	// suites, the numbers an early ECC draft used before RFC 4492, and
	// vendors' SSL 2.0 and FIPS numbers. Clients offering them are as
	// unknown to us as they are to the registry.
	notRegistered := map[uint16]bool{
		0x001C: true, 0x001D: true,
		0x0047: true, 0x0048: true, 0x0049: true, 0x004A: true, 0x004B: true, 0x004C: true,
		0xFF03: true, 0xFF80: true, 0xFF81: true, 0xFF82: true, 0xFF83: true, 0xFFE0: true, 0xFFE1: true,
	}
	for id := 0; id <= 0xFFFF; id++ {
		ci := uint16(id)
		zname := ztls.CipherSuiteID(ci).String()
		if zname == "unknown" || notRegistered[ci] {
			continue
		}
		_, known := allCipherSuites[ci]
		_, nss := weirdNSSSuites[ci]
		if !known && !nss {
			t.Errorf("%#04x: zcrypto/tls names it %s, and allCipherSuites doesn't have it", ci, zname)
		}
	}

	// In the IANA registry as read on 2026-12-09, or used by Chrome's
	// CECPQ1 experiment, and not in zcrypto's table.
	notInZcrypto := map[uint16]string{
		0x006E: "TLS_ASCONAEAD128_ASCONHASH256",
		0x006F: "TLS_ASCONAEAD128_SHA256",
		0x0070: "TLS_AES_128_GCM_ASCONHASH256",
		0x0071: "TLS_AES_128_CCM_ASCONHASH256",
		0x0072: "TLS_BELT_CHE256_BELT_HASH",
		0x0073: "TLS_BASH_PRG_AE2561_BASH256",
		0x00C6: "TLS_SM4_GCM_SM3",
		0x00C7: "TLS_SM4_CCM_SM3",
		0x1304: "TLS_AES_128_CCM_SHA256",
		0x1305: "TLS_AES_128_CCM_8_SHA256",
		0x1306: "TLS_AEGIS_256_SHA512",
		0x1307: "TLS_AEGIS_128L_SHA256",
		0x16B7: "TLS_CECPQ1_RSA_WITH_CHACHA20_POLY1305_SHA256",
		0x16B8: "TLS_CECPQ1_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
		0x16B9: "TLS_CECPQ1_RSA_WITH_AES_256_GCM_SHA384",
		0x16BA: "TLS_CECPQ1_ECDSA_WITH_AES_256_GCM_SHA384",
		0xC0B0: "TLS_ECCPWD_WITH_AES_128_GCM_SHA256",
		0xC0B1: "TLS_ECCPWD_WITH_AES_256_GCM_SHA384",
		0xC0B2: "TLS_ECCPWD_WITH_AES_128_CCM_SHA256",
		0xC0B3: "TLS_ECCPWD_WITH_AES_256_CCM_SHA384",
		0xC0B4: "TLS_SHA256_SHA256",
		0xC0B5: "TLS_SHA384_SHA384",
		0xC100: "TLS_GOSTR341112_256_WITH_KUZNYECHIK_CTR_OMAC",
		0xC101: "TLS_GOSTR341112_256_WITH_MAGMA_CTR_OMAC",
		0xC102: "TLS_GOSTR341112_256_WITH_28147_CNT_IMIT",
		0xC103: "TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_L",
		0xC104: "TLS_GOSTR341112_256_WITH_MAGMA_MGM_L",
		0xC105: "TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_S",
		0xC106: "TLS_GOSTR341112_256_WITH_MAGMA_MGM_S",
		0xCCAB: "TLS_PSK_WITH_CHACHA20_POLY1305_SHA256",
		0xCCAC: "TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256",
		0xCCAD: "TLS_DHE_PSK_WITH_CHACHA20_POLY1305_SHA256",
		0xCCAE: "TLS_RSA_PSK_WITH_CHACHA20_POLY1305_SHA256",
		0xD002: "TLS_ECDHE_PSK_WITH_AES_256_GCM_SHA384",
		0xD003: "TLS_ECDHE_PSK_WITH_AES_128_CCM_8_SHA256",
		0xD005: "TLS_ECDHE_PSK_WITH_AES_128_CCM_SHA256",
	}
	for ci, want := range notInZcrypto {
		if got, ok := allCipherSuites[ci]; got != want {
			t.Errorf("allCipherSuites[%#04x]: want %s, got %q (present: %t)", ci, want, got, ok)
		}
	}
}

// Every GREASE value of RFC 8701 is a known suite, and a meta suite, so that
// it neither rates a client Bad as unknown nor ends the run of 3DES suites
// that the Sweet32 check looks for at the end of the list. Chrome picks one
// of the sixteen at random for each connection.
func TestGREASESuites(t *testing.T) {
	for i := range 16 {
		ci := uint16(i<<12 | 0x0A00 | i<<4 | 0x0A)
		want := fmt.Sprintf("TLS_GREASE_IS_THE_WORD_%02X", i<<4|0x0A)
		if got := allCipherSuites[ci]; got != want {
			t.Errorf("allCipherSuites[%#04x]: want %s, got %q", ci, want, got)
		}
		if !metaCipherSuites[ci] {
			t.Errorf("%#04x: a GREASE value, and not in metaCipherSuites", ci)
		}
	}
}

// tls13Suites, which decides whether a client can get a TLS 1.3 handshake
// and which suites the Sweet32 check looks past after 3DES, has every TLS 1.3
// suite of IANA's registry: the five of RFC 8446 and the sixteen registered
// since. The TLS 1.2 GOST suites of RFC 9189, 0xC100 to 0xC102, are not in it.
func TestTLS13Suites(t *testing.T) {
	want := map[uint16]string{
		0x1301: "TLS_AES_128_GCM_SHA256",
		0x1302: "TLS_AES_256_GCM_SHA384",
		0x1303: "TLS_CHACHA20_POLY1305_SHA256",
		0x1304: "TLS_AES_128_CCM_SHA256",
		0x1305: "TLS_AES_128_CCM_8_SHA256",
		0x1306: "TLS_AEGIS_256_SHA512",
		0x1307: "TLS_AEGIS_128L_SHA256",
		0x006E: "TLS_ASCONAEAD128_ASCONHASH256",
		0x006F: "TLS_ASCONAEAD128_SHA256",
		0x0070: "TLS_AES_128_GCM_ASCONHASH256",
		0x0071: "TLS_AES_128_CCM_ASCONHASH256",
		0x0072: "TLS_BELT_CHE256_BELT_HASH",
		0x0073: "TLS_BASH_PRG_AE2561_BASH256",
		0x00C6: "TLS_SM4_GCM_SM3",
		0x00C7: "TLS_SM4_CCM_SM3",
		0xC0B4: "TLS_SHA256_SHA256",
		0xC0B5: "TLS_SHA384_SHA384",
		0xC103: "TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_L",
		0xC104: "TLS_GOSTR341112_256_WITH_MAGMA_MGM_L",
		0xC105: "TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_S",
		0xC106: "TLS_GOSTR341112_256_WITH_MAGMA_MGM_S",
	}
	for ci, name := range want {
		if !tls13Suites[ci] {
			t.Errorf("%#04x %s: not in tls13Suites", ci, name)
		}
		if got := allCipherSuites[ci]; got != name {
			t.Errorf("allCipherSuites[%#04x]: want %s, got %q", ci, name, got)
		}
	}
	for ci := range tls13Suites {
		if _, ok := want[ci]; !ok {
			t.Errorf("%#04x %s: in tls13Suites, and not one of the %d TLS 1.3 suites this test knows", ci, allCipherSuites[ci], len(want))
		}
	}
	for _, ci := range []uint16{0xC100, 0xC101, 0xC102} {
		if tls13Suites[ci] {
			t.Errorf("%#04x %s: a TLS 1.2 suite, and in tls13Suites", ci, allCipherSuites[ci])
		}
	}
}

// The server watches for record splitting on the TLS 1.0 suites it picks for
// that, and AES-256 is one of them: a client that splits its records and only
// offers that CBC suite isn't BEAST-vulnerable.
func TestBEASTWatchedSuites(t *testing.T) {
	for _, suite := range []uint16{ztls.TLS_RSA_WITH_AES_128_CBC_SHA, ztls.TLS_RSA_WITH_AES_256_CBC_SHA} {
		t.Run(allCipherSuites[suite], func(t *testing.T) {
			c := connectZtls(t, &ztls.Config{
				MinVersion:   ztls.VersionTLS10,
				MaxVersion:   ztls.VersionTLS10,
				CipherSuites: []uint16{suite},
			})
			ci := pullClientInfo(c)
			if !ci.AbleToDetectNMinusOneSplitting {
				t.Errorf("AbleToDetectNMinusOneSplitting: want true, got false")
			}
			if ci.BEASTVuln {
				t.Errorf("BEASTVuln: want false, got true")
			}
		})
	}
}
