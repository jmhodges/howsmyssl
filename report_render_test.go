package main

import (
	"context"
	origtls "crypto/tls"
	"encoding/json"
	"expvar"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	howhttptest "github.com/jmhodges/howsmyssl/howhttp/httptest"
)

// These tests cover how a report that is not all good is written out as
// HTML, JSON and JSONP. The other tests of the handlers only render the
// report of Go's own client, where every finding is good. None of these
// compares a whole page or a whole JSON body.

func TestReportSentence(t *testing.T) {
	tests := []struct {
		name  string
		parts []string
		want  string
	}{
		{"One", []string{"is old"}, "is old."},
		{"Two", []string{"is old", "is slow"}, "is old, and is slow."},
		{"Three", []string{"is old", "is slow", "is weak"}, "is old, is slow, and is weak."},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := sentence(tc.parts); got != tc.want {
				t.Errorf("sentence(%q): want %q, got %q", tc.parts, tc.want, got)
			}
		})
	}
}

func TestReportRatingSpan(t *testing.T) {
	tests := []struct {
		rating rating
		want   string
	}{
		{okay, "okay"},
		{improvable, "improvable"},
		{bad, "bad"},
		// A rating the page has no colour for gets no class, not another
		// rating's.
		{rating("Something New"), ""},
	}
	for _, tc := range tests {
		t.Run(string(tc.rating), func(t *testing.T) {
			if got := string(ratingSpan(tc.rating)); got != tc.want {
				t.Errorf("ratingSpan(%q): want %q, got %q", tc.rating, tc.want, got)
			}
		})
	}
}

// The page has a branch for every finding. A template only fails when a
// branch runs, so a mistake in one that Go's own client never takes would be
// a 500 for just the clients that most need the page.
func TestReportHTMLForFlaggedClients(t *testing.T) {
	index = loadIndex()

	const (
		unknownHeading = "Unknown Cipher Suites Supported"
		insecureItem   = ": This cipher suite "
	)
	tests := []struct {
		name        string
		ci          *clientInfo
		wantHero    string
		wantUnknown bool
		wantItems   []string
	}{
		{
			name: "Okay",
			ci: &clientInfo{
				GivenCipherSuites:       []string{"TLS_AES_128_GCM_SHA256"},
				GivenNamedGroups:        []string{"X25519MLKEM768"},
				PostQuantumKeyAgreement: true,
				EphemeralKeysSupported:  true,
				SessionTicketsSupported: true,
				InsecureCipherSuites:    map[string][]string{},
				TLSVersion:              "TLS 1.3",
				Rating:                  okay,
			},
			wantHero: `<span class="hero-unit-okay">Probably Okay</span>`,
		},
		{
			name: "Improvable",
			ci: &clientInfo{
				GivenCipherSuites:       []string{"TLS_RSA_WITH_AES_128_GCM_SHA256"},
				GivenNamedGroups:        []string{"X25519MLKEM768"},
				PostQuantumKeyAgreement: true,
				InsecureCipherSuites:    map[string][]string{},
				TLSVersion:              "TLS 1.3",
				Rating:                  improvable,
			},
			wantHero: `<span class="hero-unit-improvable">Improvable</span>`,
		},
		{
			// The Version section has a branch for each of TLS 1.2 and
			// TLS 1.1.
			name: "TLS12",
			ci: &clientInfo{
				InsecureCipherSuites: map[string][]string{},
				TLSVersion:           "TLS 1.2",
				Rating:               bad,
			},
			wantHero: `<span class="hero-unit-bad">Bad</span>`,
		},
		{
			name: "TLS11",
			ci: &clientInfo{
				InsecureCipherSuites: map[string][]string{},
				TLSVersion:           "TLS 1.1",
				Rating:               bad,
			},
			wantHero: `<span class="hero-unit-bad">Bad</span>`,
		},
		{
			name: "InsecureSuites",
			ci: &clientInfo{
				GivenCipherSuites: []string{"TLS_RSA_WITH_RC4_128_SHA", "TLS_DH_anon_EXPORT_WITH_RC4_40_MD5"},
				InsecureCipherSuites: map[string][]string{
					"TLS_RSA_WITH_RC4_128_SHA":           {rc4Reason},
					"TLS_DH_anon_EXPORT_WITH_RC4_40_MD5": {fewBitReason, nullAuthReason, rc4Reason},
				},
				TLSVersion: "TLS 1.2",
				Rating:     bad,
			},
			wantHero: `<span class="hero-unit-bad">Bad</span>`,
			wantItems: []string{
				"<li>TLS_RSA_WITH_RC4_128_SHA: This cipher suite " + rc4Reason + ".</li>",
				"<li>TLS_DH_anon_EXPORT_WITH_RC4_40_MD5: This cipher suite " + fewBitReason + ", " + nullAuthReason + ", and " + rc4Reason + ".</li>",
			},
		},
		{
			name: "UnknownSuite",
			ci: &clientInfo{
				GivenCipherSuites:           []string{"Some unknown cipher suite: 0xfffd"},
				UnknownCipherSuiteSupported: true,
				InsecureCipherSuites:        map[string][]string{},
				TLSVersion:                  "TLS 1.2",
				Rating:                      bad,
			},
			wantHero:    `<span class="hero-unit-bad">Bad</span>`,
			wantUnknown: true,
		},
		{
			// Every finding at its worst, so that each bad branch of the
			// page runs once.
			name: "EverythingBad",
			ci: &clientInfo{
				GivenCipherSuites:              []string{"TLS_RSA_WITH_AES_128_CBC_SHA", "SSL_RSA_FIPS_WITH_3DES_EDE_CBC_SHA", "Some unknown cipher suite: 0xfffd"},
				GivenNamedGroups:               []string{"Unknown named group: 0xfe42"},
				GivenSignatureAlgorithms:       []string{"Unknown signature scheme: 0xfe42"},
				TLSCompressionSupported:        true,
				UnknownCipherSuiteSupported:    true,
				BEASTVuln:                      true,
				AbleToDetectNMinusOneSplitting: true,
				InsecureCipherSuites: map[string][]string{
					"SSL_RSA_FIPS_WITH_3DES_EDE_CBC_SHA": {weirdNSSReason},
				},
				TLSVersion: "TLS 1.0",
				Rating:     bad,
			},
			wantHero:    `<span class="hero-unit-bad">Bad</span>`,
			wantUnknown: true,
			wantItems: []string{
				"<li>SSL_RSA_FIPS_WITH_3DES_EDE_CBC_SHA: This cipher suite " + weirdNSSReason + ".</li>",
			},
		},
		{
			// BEAST assumed, because the server couldn't watch for the
			// mitigation: the other bad branch of that section.
			name: "BEASTUndetectable",
			ci: &clientInfo{
				GivenCipherSuites:    []string{"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"},
				BEASTVuln:            true,
				InsecureCipherSuites: map[string][]string{},
				TLSVersion:           "an unknown version of SSL/TLS",
				Rating:               bad,
			},
			wantHero: `<span class="hero-unit-bad">Bad</span>`,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/", nil)
			b, status, contentType, err := renderHTML(r, newConnReport(tc.ci))
			if err != nil {
				t.Fatalf("renderHTML: %s", err)
			}
			if status != http.StatusOK {
				t.Errorf("status: want %d, got %d", http.StatusOK, status)
			}
			if contentType != htmlContentType {
				t.Errorf("content type: want %s, got %s", htmlContentType, contentType)
			}
			page := string(b)
			if !strings.Contains(page, tc.wantHero) {
				t.Errorf("page: want %s in it, and it is not", tc.wantHero)
			}
			if got := strings.Contains(page, unknownHeading); got != tc.wantUnknown {
				t.Errorf("page has %q: want %t, got %t", unknownHeading, tc.wantUnknown, got)
			}
			for _, item := range tc.wantItems {
				if !strings.Contains(page, item) {
					t.Errorf("page: want %s in it, and it is not", item)
				}
			}
			if got := strings.Count(page, insecureItem); got != len(tc.wantItems) {
				t.Errorf("insecure cipher suites listed on the page: want %d, got %d", len(tc.wantItems), got)
			}
			if !strings.HasSuffix(strings.TrimSpace(page), "</html>") {
				t.Errorf("page: want it to end with </html>, got ...%q", page[max(0, len(page)-40):])
			}
		})
	}
}

// Each finding of the report has its own key in the JSON. This sets them one
// at a time, so a key that got another finding's value, or lost its own,
// shows.
func TestReportJSONFlags(t *testing.T) {
	boolKeys := []string{
		"post_quantum_key_agreement",
		"ephemeral_keys_supported",
		"session_ticket_supported",
		"tls_compression_supported",
		"unknown_cipher_suite_supported",
		"beast_vuln",
		"able_to_detect_n_minus_one_splitting",
	}
	tests := []struct {
		key string
		set func(*clientInfo)
	}{
		{"post_quantum_key_agreement", func(ci *clientInfo) { ci.PostQuantumKeyAgreement = true }},
		{"ephemeral_keys_supported", func(ci *clientInfo) { ci.EphemeralKeysSupported = true }},
		{"session_ticket_supported", func(ci *clientInfo) { ci.SessionTicketsSupported = true }},
		{"tls_compression_supported", func(ci *clientInfo) { ci.TLSCompressionSupported = true }},
		{"unknown_cipher_suite_supported", func(ci *clientInfo) { ci.UnknownCipherSuiteSupported = true }},
		{"beast_vuln", func(ci *clientInfo) { ci.BEASTVuln = true }},
		{"able_to_detect_n_minus_one_splitting", func(ci *clientInfo) { ci.AbleToDetectNMinusOneSplitting = true }},
	}
	r := httptest.NewRequest("GET", "/a/check", nil)
	for _, tc := range tests {
		t.Run(tc.key, func(t *testing.T) {
			ci := &clientInfo{InsecureCipherSuites: map[string][]string{}}
			tc.set(ci)
			b, status, contentType, err := allowedRenderJSON(r, newConnReport(ci))
			if err != nil {
				t.Fatalf("allowedRenderJSON: %s", err)
			}
			if status != http.StatusOK || contentType != "application/json" {
				t.Errorf("status and content type: want %d and application/json, got %d and %s", http.StatusOK, status, contentType)
			}
			got := make(map[string]any)
			if err := json.Unmarshal(b, &got); err != nil {
				t.Fatalf("json.Unmarshal: %s (%s)", err, b)
			}
			for _, k := range boolKeys {
				v, ok := got[k].(bool)
				if !ok {
					t.Errorf("%s: want a boolean, got %#v", k, got[k])
					continue
				}
				if want := k == tc.key; v != want {
					t.Errorf("%s: want %t, got %t", k, want, v)
				}
			}
		})
	}

	t.Run("RatingReasonsAndVersion", func(t *testing.T) {
		ci := &clientInfo{
			GivenCipherSuites: []string{"TLS_DH_anon_EXPORT_WITH_RC4_40_MD5", "Some unknown cipher suite: 0xfffd"},
			InsecureCipherSuites: map[string][]string{
				"TLS_DH_anon_EXPORT_WITH_RC4_40_MD5": {fewBitReason, nullAuthReason, rc4Reason},
			},
			TLSVersion: "TLS 1.0",
			Rating:     bad,
		}
		b, _, _, err := allowedRenderJSON(r, newConnReport(ci))
		if err != nil {
			t.Fatalf("allowedRenderJSON: %s", err)
		}
		got := make(map[string]json.RawMessage)
		if err := json.Unmarshal(b, &got); err != nil {
			t.Fatalf("json.Unmarshal: %s (%s)", err, b)
		}
		want := map[string]string{
			"rating":                 `"Bad"`,
			"tls_version":            `"TLS 1.0"`,
			"given_cipher_suites":    `["TLS_DH_anon_EXPORT_WITH_RC4_40_MD5","Some unknown cipher suite: 0xfffd"]`,
			"insecure_cipher_suites": `{"TLS_DH_anon_EXPORT_WITH_RC4_40_MD5":["` + fewBitReason + `","` + nullAuthReason + `","` + rc4Reason + `"]}`,
		}
		for k, w := range want {
			if string(got[k]) != w {
				t.Errorf("%s: want %s, got %s", k, w, got[k])
			}
		}
	})
}

// The callback of a JSONP request is the caller's text, written into a
// script. Only its ASCII letters and digits may get there.
func TestReportJSONPCallback(t *testing.T) {
	ci := &clientInfo{
		GivenCipherSuites:    []string{"TLS_AES_128_GCM_SHA256"},
		InsecureCipherSuites: map[string][]string{},
		TLSVersion:           "TLS 1.3",
		Rating:               okay,
	}
	report, err := json.Marshal(ci)
	if err != nil {
		t.Fatalf("json.Marshal: %s", err)
	}
	renderers := []struct {
		name        string
		render      func(*http.Request, *connReport) ([]byte, int, string, error)
		body        string
		plainStatus int
	}{
		{"Allowed", allowedRenderJSON, string(report), http.StatusOK},
		{"Disallowed", disallowedRenderJSON, string(disallowedOriginBody), http.StatusBadRequest},
	}
	tests := []struct {
		name     string
		callback string
		// The function name written out, or "" for plain JSON.
		wantCallback string
	}{
		{"None", "", ""},
		{"Plain", "parseTLS", "parseTLS"},
		{"Digits", "cb2", "cb2"},
		{"Call", "alert(1);//", "alert1"},
		{"Tag", "</script><script>alert(1)", "scriptscriptalert1"},
		{"DotsAndBrackets", "window.cb[0]", "windowcb0"},
		{"Underscore", "my_cb", "mycb"},
		{"Spaces", " c b\n", "cb"},
		{"Quotes", `"cb"+'x'`, "cbx"},
		// Letters, but not ASCII ones.
		{"NonASCIILetters", "cébｃ", "cb"},
		{"OnlyPunctuation", "();", ""},
		{"OnlyNonASCII", "éｃ", ""},
	}
	for _, rd := range renderers {
		for _, tc := range tests {
			t.Run(rd.name+"/"+tc.name, func(t *testing.T) {
				r := httptest.NewRequest("GET", "/a/check?"+url.Values{"callback": {tc.callback}}.Encode(), nil)
				b, status, contentType, err := rd.render(r, newConnReport(ci))
				if err != nil {
					t.Fatalf("render: %s", err)
				}
				wantBody, wantStatus, wantContentType := rd.body, rd.plainStatus, "application/json"
				if tc.wantCallback != "" {
					// Browsers won't run a script unless the status is OK.
					wantBody, wantStatus, wantContentType = tc.wantCallback+"("+rd.body+");", http.StatusOK, "application/javascript"
				}
				if string(b) != wantBody {
					t.Errorf("body: want %s, got %s", wantBody, b)
				}
				if status != wantStatus {
					t.Errorf("status: want %d, got %d", wantStatus, status)
				}
				if contentType != wantContentType {
					t.Errorf("content type: want %s, got %s", wantContentType, contentType)
				}
			})
		}
	}
}

// TestReportHandlersForRatedClients drives the web page, the JSON API and
// JSONP through the same mux and handlers production uses, for a client of
// each rating that Go's own TLS client can be set up as. The page gives no
// dates: the rules that once had them hold whenever the page is asked for.
// The test server takes nothing older than TLS 1.2.
func TestReportHandlersForRatedClients(t *testing.T) {
	index = loadIndex()

	stats := newStatusStats(new(expvar.Map).Init())
	am := &allowMaps{
		AllowTheseDomains: make(map[string]bool),
		AllowSubdomainsOn: make(map[string]bool),
		BlockedDomains:    make(map[string]bool),
	}
	ama := &atomic.Pointer[allowMaps]{}
	ama.Store(am)
	oa := newOriginAllower(ama, "testhostname", nullLogClient{}, new(expvar.Map).Init(), newTestLogger(t))
	tm := tlsMux("", "www.howsmyssl.com", "www.howsmyssl.com", makeStaticHandler(stats), handleWeb, oa, newTestLogger(t), newTestLogger(t))
	srv := howhttptest.NewServer(tm)
	defer srv.Close()

	// Text and labels from when the rules for TLS 1.2 and for post-quantum
	// key agreement had dates still to come, or just passed.
	dated := []string{
		`will be marked as`, `As of `, `14th, 2026`,
		`Improvable</span> Your client is using`,
		`Improvable</span> Your client does not support post-quantum`,
		`Good</span> Your client is using TLS 1.2`,
		`Good</span> Your client does not support post-quantum`,
	}
	clients := []struct {
		name   string
		conf   func(*origtls.Config)
		rating rating
		// Collapsed-whitespace snippets the web page must and must not hold.
		want, notWant []string
	}{
		{
			name:   "Modern",
			conf:   func(*origtls.Config) {},
			rating: okay,
			want: []string{
				`<span class="label okay">Good</span> Your client is using TLS 1.3,`,
				`<span class="label okay">Good</span> Your client supports post-quantum key agreement.`,
			},
			notWant: append([]string{`label bad`}, dated...),
		},
		{
			name:   "TLS13NoPQ",
			conf:   func(c *origtls.Config) { c.CurvePreferences = []origtls.CurveID{origtls.X25519} },
			rating: bad,
			want: []string{
				`<span class="label okay">Good</span> Your client is using TLS 1.3,`,
				`<span class="label bad">Bad</span> Your client does not support post-quantum key agreement.`,
				`attacks. Clients without post-quantum key agreement are marked as Bad. </p>`,
			},
			notWant: dated,
		},
		{
			name:   "TLS12",
			conf:   func(c *origtls.Config) { c.MaxVersion = origtls.VersionTLS12 },
			rating: bad,
			want: []string{
				`<span class="label bad">Bad</span> Your client is using TLS 1.2.`,
				`is the only version that supports modern post-quantum algorithms. </p>`,
				`<span class="label bad">Bad</span> Your client does not support post-quantum key agreement.`,
				`attacks. Clients without post-quantum key agreement are marked as Bad. </p>`,
			},
			notWant: dated,
		},
	}

	get := func(t *testing.T, c *http.Client, path string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		r, err := http.NewRequestWithContext(ctx, "GET", srv.URL+path, nil)
		if err != nil {
			t.Fatalf("NewRequest: %s", err)
		}
		resp, err := c.Do(r)
		if err != nil {
			t.Fatalf("Get %s: %s", path, err)
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("ReadAll: %s", err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: status: want %d, got %d", path, http.StatusOK, resp.StatusCode)
		}
		return string(b)
	}
	apiRating := func(t *testing.T, body string) rating {
		t.Helper()
		var ci struct {
			Rating rating `json:"rating"`
		}
		if err := json.Unmarshal([]byte(body), &ci); err != nil {
			t.Fatalf("unmarshal %q: %s", body, err)
		}
		return ci.Rating
	}

	for _, cl := range clients {
		t.Run(cl.name, func(t *testing.T) {
			tlsConf := srv.ClientTLSConfig()
			cl.conf(tlsConf)
			c := &http.Client{Transport: &http.Transport{TLSClientConfig: tlsConf, ForceAttemptHTTP2: true}}
			defer c.CloseIdleConnections()

			if got := apiRating(t, get(t, c, "/a/check")); got != cl.rating {
				t.Errorf("JSON rating: want %s, got %s", cl.rating, got)
			}

			jsonp := get(t, c, "/a/check?callback=parseTLS")
			inner, ok := strings.CutPrefix(jsonp, "parseTLS(")
			if !ok {
				t.Fatalf("JSONP body: want parseTLS(...), got %q", jsonp)
			}
			inner, ok = strings.CutSuffix(inner, ");")
			if !ok {
				t.Fatalf("JSONP body: want parseTLS(...);, got %q", jsonp)
			}
			if got := apiRating(t, inner); got != cl.rating {
				t.Errorf("JSONP rating: want %s, got %s", cl.rating, got)
			}

			page := strings.Join(strings.Fields(get(t, c, "/")), " ")
			hero := `<span class="hero-unit-` + string(ratingSpan(cl.rating)) + `">` + string(cl.rating) + `</span>`
			if !strings.Contains(page, hero) {
				t.Errorf("web page: missing %q", hero)
			}
			for _, s := range cl.want {
				if !strings.Contains(page, s) {
					t.Errorf("web page: missing %q", s)
				}
			}
			for _, s := range cl.notWant {
				if strings.Contains(page, s) {
					t.Errorf("web page: should not contain %q", s)
				}
			}
		})
	}
}
