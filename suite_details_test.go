package main

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	tls "github.com/jmhodges/howsmyssl/tls1274"
	ztls "github.com/zmap/zcrypto/tls"
)

// checkSuiteDetailsAgree fails the test if the per-suite marks say anything
// the fields the rating is made from don't.
func checkSuiteDetailsAgree(t *testing.T, ci *clientInfo) {
	t.Helper()
	names := []string{}
	anyForwardSecret := false
	for _, d := range ci.GivenCipherSuiteDetails {
		names = append(names, d.Name)
		anyForwardSecret = anyForwardSecret || d.ForwardSecret
		reasons, insecure := ci.InsecureCipherSuites[d.Name]
		if d.Weak != insecure {
			t.Errorf("%s: weak is %t, but in InsecureCipherSuites is %t", d.Name, d.Weak, insecure)
		}
		if d.WeakReasons == nil {
			t.Errorf("%s: weak reasons are nil, and would be null in the JSON", d.Name)
		}
		if want := eachOnce(reasons); !cmp.Equal(want, d.WeakReasons) {
			t.Errorf("%s: weak reasons: want %v, got %v", d.Name, want, d.WeakReasons)
		}
	}
	withDetails := ci.GivenCipherSuites[:min(len(ci.GivenCipherSuites), maxGivenCipherSuiteDetails)]
	if !cmp.Equal(append([]string{}, withDetails...), names) {
		t.Errorf("detail names: want %v, got %v", withDetails, names)
	}
	if len(ci.GivenCipherSuites) > maxGivenCipherSuiteDetails {
		// The suite that makes EphemeralKeysSupported true may be one of
		// those past the last entry.
		if anyForwardSecret && !ci.EphemeralKeysSupported {
			t.Errorf("a suite is marked forward secret, but EphemeralKeysSupported is false")
		}
	} else if anyForwardSecret != ci.EphemeralKeysSupported {
		t.Errorf("a suite is marked forward secret: %t, but EphemeralKeysSupported is %t", anyForwardSecret, ci.EphemeralKeysSupported)
	}
}

func TestCipherSuiteDetails(t *testing.T) {
	const (
		greaseCS  = uint16(0x0A0A)
		unknownCS = uint16(0xBEEF)
		nssCS     = uint16(0xFEFF)
		tls13CS   = uint16(0x1301)
	)
	fs := func(name string) cipherSuiteDetail {
		return cipherSuiteDetail{Name: name, ForwardSecret: true, WeakReasons: []string{}}
	}
	plain := func(name string) cipherSuiteDetail {
		return cipherSuiteDetail{Name: name, WeakReasons: []string{}}
	}
	weak := func(name string, forwardSecret bool, reasons ...string) cipherSuiteDetail {
		return cipherSuiteDetail{Name: name, ForwardSecret: forwardSecret, Weak: true, WeakReasons: reasons}
	}
	tests := []struct {
		name   string
		suites []uint16
		want   []cipherSuiteDetail
		rating rating
	}{
		{
			name: "ForwardSecretAndNot",
			suites: []uint16{
				ztls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
				ztls.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256,
				ztls.TLS_RSA_WITH_AES_128_GCM_SHA256,
				ztls.TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256,
				greaseCS,
			},
			want: []cipherSuiteDetail{
				fs("TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"),
				fs("TLS_DHE_RSA_WITH_AES_128_GCM_SHA256"),
				plain("TLS_RSA_WITH_AES_128_GCM_SHA256"),
				plain("TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256"),
				plain("TLS_GREASE_IS_THE_WORD_0A"),
			},
			rating: okay,
		},
		{
			name: "Weak",
			suites: []uint16{
				ztls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
				ztls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA,
				ztls.TLS_ECDHE_RSA_WITH_RC4_128_SHA,
				ztls.TLS_RSA_WITH_RC4_128_SHA,
				0x0017, // TLS_DH_anon_EXPORT_WITH_RC4_40_MD5
				0x002D, // TLS_DHE_PSK_WITH_NULL_SHA
				nssCS,
				unknownCS,
			},
			want: []cipherSuiteDetail{
				fs("TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"),
				weak("TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA", true, sweet32Reason),
				weak("TLS_ECDHE_RSA_WITH_RC4_128_SHA", true, rc4Reason),
				weak("TLS_RSA_WITH_RC4_128_SHA", false, rc4Reason),
				weak("TLS_DH_anon_EXPORT_WITH_RC4_40_MD5", false, fewBitReason, nullAuthReason, rc4Reason),
				weak("TLS_DHE_PSK_WITH_NULL_SHA", true, nullReason),
				weak("SSL_RSA_FIPS_WITH_3DES_EDE_CBC_SHA", false, weirdNSSReason),
				plain("Some unknown cipher suite: 0xbeef"),
			},
			rating: bad,
		},
		{
			// 3DES in the fallback position isn't weak, so it has no mark.
			name: "Sweet32AsFallback",
			suites: []uint16{
				ztls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
				ztls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,
				greaseCS,
			},
			want: []cipherSuiteDetail{
				fs("TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"),
				plain("TLS_RSA_WITH_3DES_EDE_CBC_SHA"),
				plain("TLS_GREASE_IS_THE_WORD_0A"),
			},
			rating: okay,
		},
		{
			// A TLS 1.3 suite from a client that won't negotiate TLS 1.3 is
			// never used, so it doesn't count for EphemeralKeysSupported and
			// gets no mark either.
			name: "TLS13SuiteWithoutTLS13",
			suites: []uint16{
				ztls.TLS_RSA_WITH_AES_128_GCM_SHA256,
				tls13CS,
			},
			want: []cipherSuiteDetail{
				plain("TLS_RSA_WITH_AES_128_GCM_SHA256"),
				plain("TLS_AES_128_GCM_SHA256"),
			},
			rating: improvable,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			clientConf := &ztls.Config{
				MaxVersion:   ztls.VersionTLS12,
				CipherSuites: tc.suites,
				ForceSuites:  true,
			}
			c := connectZtls(t, clientConf)
			ci := pullClientInfo(c, preCutover)
			if diff := cmp.Diff(tc.want, ci.GivenCipherSuiteDetails); diff != "" {
				t.Errorf("GivenCipherSuiteDetails (-want +got):\n%s", diff)
			}
			if ci.Rating != tc.rating {
				t.Errorf("rating: want %s, got %s", tc.rating, ci.Rating)
			}
			checkSuiteDetailsAgree(t, ci)
		})
	}
}

// A suite the client lists many times gets one entry for each time, all the
// same, and each entry lists each of the suite's reasons once.
func TestCipherSuiteDetailsOfRepeatedSuite(t *testing.T) {
	const (
		repeats = 100
		nssCS   = uint16(0xFEFF)
	)
	strong := cipherSuiteDetail{Name: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", ForwardSecret: true, WeakReasons: []string{}}
	tests := []struct {
		name  string
		suite uint16
		want  cipherSuiteDetail
	}{
		{
			name:  "RC4",
			suite: ztls.TLS_RSA_WITH_RC4_128_SHA,
			want:  cipherSuiteDetail{Name: "TLS_RSA_WITH_RC4_128_SHA", Weak: true, WeakReasons: []string{rc4Reason}},
		},
		{
			name:  "ThreeReasons",
			suite: 0x0017,
			want:  cipherSuiteDetail{Name: "TLS_DH_anon_EXPORT_WITH_RC4_40_MD5", Weak: true, WeakReasons: []string{fewBitReason, nullAuthReason, rc4Reason}},
		},
		{
			name:  "3DESBeforeAStrongerSuite",
			suite: ztls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,
			want:  cipherSuiteDetail{Name: "TLS_RSA_WITH_3DES_EDE_CBC_SHA", Weak: true, WeakReasons: []string{sweet32Reason}},
		},
		{
			name:  "NSS",
			suite: nssCS,
			want:  cipherSuiteDetail{Name: "SSL_RSA_FIPS_WITH_3DES_EDE_CBC_SHA", Weak: true, WeakReasons: []string{weirdNSSReason}},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			suites := []uint16{}
			want := []cipherSuiteDetail{}
			for range repeats {
				suites = append(suites, tc.suite)
				want = append(want, tc.want)
			}
			suites = append(suites, ztls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305)
			want = append(want, strong)
			c := connectZtls(t, &ztls.Config{
				MaxVersion:   ztls.VersionTLS12,
				CipherSuites: suites,
				ForceSuites:  true,
			})
			ci := pullClientInfo(c, preCutover)
			if diff := cmp.Diff(want, ci.GivenCipherSuiteDetails); diff != "" {
				t.Errorf("GivenCipherSuiteDetails (-want +got):\n%s", diff)
			}
			reasons := 0
			for _, d := range ci.GivenCipherSuiteDetails {
				reasons += len(d.WeakReasons)
			}
			if wantReasons := repeats * len(tc.want.WeakReasons); reasons != wantReasons {
				t.Errorf("weak reasons in all details: want %d, got %d", wantReasons, reasons)
			}
			checkSuiteDetailsAgree(t, ci)
		})
	}
}

// The TLS 1.3 suites have no key exchange in their names, but are forward
// secret when the client can finish a TLS 1.3 handshake.
func TestCipherSuiteDetailsTLS13(t *testing.T) {
	tests := []struct {
		name string
		conf *tls.Config
	}{
		{"GoDefault", &tls.Config{}},
		{"TLS13Only", &tls.Config{MinVersion: tls.VersionTLS13}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := connect(t, tc.conf)
			ci := pullClientInfo(c, preCutover)
			if len(ci.GivenCipherSuiteDetails) == 0 {
				t.Fatalf("no cipher suite details given")
			}
			for _, d := range ci.GivenCipherSuiteDetails {
				if !d.ForwardSecret || d.Weak {
					t.Errorf("%s: want forward secret and not weak, got %+v", d.Name, d)
				}
			}
			checkSuiteDetailsAgree(t, ci)
		})
	}
}

// The field names are the API: a suite with no weak reasons gets [], not null.
func TestCipherSuiteDetailsJSONShape(t *testing.T) {
	c := connectZtls(t, &ztls.Config{
		MaxVersion:   ztls.VersionTLS12,
		CipherSuites: []uint16{ztls.TLS_RSA_WITH_RC4_128_SHA, ztls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305},
		ForceSuites:  true,
	})
	b, err := json.Marshal(pullClientInfo(c, preCutover))
	if err != nil {
		t.Fatalf("Marshal: %s", err)
	}
	want := `"given_cipher_suite_details":[` +
		`{"name":"TLS_RSA_WITH_RC4_128_SHA","forward_secret":false,"weak":true,"weak_reasons":["` + rc4Reason + `"]},` +
		`{"name":"TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256","forward_secret":true,"weak":false,"weak_reasons":[]}]`
	if !strings.Contains(string(b), want) {
		t.Errorf("JSON: want it to contain %s, got %s", want, b)
	}
}

// A client can list over 32,000 cipher suites. It gets details for the first
// maxGivenCipherSuiteDetails of them, exactly the entries it would get if the
// list ended there, and every suite is still named in GivenCipherSuites and
// on the page.
func TestCipherSuiteDetailsStopAtMax(t *testing.T) {
	// RC4 (weak), a forward secret suite, a TLS 1.3 suite, plain RSA, and an
	// unknown suite, over and over, so that every kind of entry is on both
	// sides of the last one.
	kinds := []uint16{
		ztls.TLS_RSA_WITH_RC4_128_SHA,
		ztls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		0x1301,
		0x009c,
		0xbeef,
	}
	report := func(n int) *clientInfo {
		suites := []uint16{}
		for i := range n {
			suites = append(suites, kinds[i%len(kinds)])
		}
		c := connectZtls(t, &ztls.Config{
			MaxVersion:   ztls.VersionTLS12,
			CipherSuites: suites,
			ForceSuites:  true,
		})
		return pullClientInfo(c, preCutover)
	}
	const max = maxGivenCipherSuiteDetails
	atMax := report(max)
	if len(atMax.GivenCipherSuiteDetails) != max {
		t.Fatalf("details for %d suites: want %d, got %d", max, max, len(atMax.GivenCipherSuiteDetails))
	}
	// 32,000 suites is about as many as fit in one ClientHello.
	for _, n := range []int{2, max - 1, max, max + 1, 2 * max, 32000} {
		ci := report(n)
		if len(ci.GivenCipherSuites) != n {
			t.Errorf("%d suites: GivenCipherSuites has %d", n, len(ci.GivenCipherSuites))
		}
		want := atMax.GivenCipherSuiteDetails[:min(n, max)]
		if diff := cmp.Diff(want, ci.GivenCipherSuiteDetails); diff != "" {
			t.Errorf("%d suites: GivenCipherSuiteDetails (-want +got):\n%s", n, diff)
		}
		if got, want := len(ci.GivenCipherSuitesWithoutDetails()), max0(n-max); got != want {
			t.Errorf("%d suites: suites without details: want %d, got %d", n, want, got)
		}
		checkSuiteDetailsAgree(t, ci)

		b := new(bytes.Buffer)
		if err := loadIndex().Execute(b, ci); err != nil {
			t.Fatalf("%d suites: Execute: %s", n, err)
		}
		page := b.String()
		// Every suite is listed once in the section, marked or not.
		_, section, _ := strings.Cut(page, "<h2>Given Cipher Suites</h2>")
		section, _, _ = strings.Cut(section, "</ul>")
		if got := strings.Count(section, "<li>"); got != n {
			t.Errorf("%d suites: the page lists %d", n, got)
		}
		if got := strings.Count(section, `class="suite-mark bad"`); got != (min(n, max)+4)/5 {
			t.Errorf("%d suites: the page marks %d suites Weak, want %d", n, got, (min(n, max)+4)/5)
		}
		note := "Only the first " + strconv.Itoa(max) + " can have\n                marks. The other " + strconv.Itoa(n-max) + " are listed without them"
		if got := strings.Contains(page, note); got != (n > max) {
			t.Errorf("%d suites: the page says some suites have no marks: %t, want %t", n, got, n > max)
		}
	}
}

func max0(n int) int { return max(n, 0) }

func TestIndexShowsCipherSuiteMarks(t *testing.T) {
	ci := &clientInfo{
		GivenCipherSuiteDetails: []cipherSuiteDetail{
			{Name: "TLS_ECDHE_RSA_WITH_RC4_128_SHA", ForwardSecret: true, Weak: true, WeakReasons: []string{rc4Reason}},
			{Name: "TLS_RSA_WITH_AES_128_GCM_SHA256", WeakReasons: []string{}},
		},
		InsecureCipherSuites: map[string][]string{"TLS_ECDHE_RSA_WITH_RC4_128_SHA": {rc4Reason}},
		Rating:               bad,
	}
	b := new(bytes.Buffer)
	if err := loadIndex().Execute(b, ci); err != nil {
		t.Fatalf("Execute: %s", err)
	}
	for _, want := range []string{
		`<li>TLS_ECDHE_RSA_WITH_RC4_128_SHA <span class="suite-mark okay">Forward Secrecy</span> <span class="suite-mark bad" title="This cipher suite ` + rc4Reason + `.">Weak</span></li>`,
		`<li>TLS_RSA_WITH_AES_128_GCM_SHA256</li>`,
	} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("index page: want it to contain %s", want)
		}
	}
}
