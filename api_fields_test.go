package main

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/csv"
	"encoding/json"
	"expvar"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/go-cmp/cmp"

	howhttptest "github.com/jmhodges/howsmyssl/howhttp/httptest"
	tls "github.com/jmhodges/howsmyssl/tls1274"
	ztls "github.com/zmap/zcrypto/tls"
)

// These tests pin the fields of the API's answer and of the page, other than
// the rating and the findings that decide it, for clients that send what
// Go's own client never does: values no registry names, GREASE, the two NSS
// suites, compression, no supported_groups or signature_algorithms
// extension, and TLS 1.0 or 1.1. Each compares whole lists and texts, so a
// name that changes, an item that is dropped or moved, or a key that goes
// missing from the JSON shows.

// apiFieldHello is a ClientHello written out byte by byte, so that a test can
// leave out extensions that every TLS client here always sends.
type apiFieldHello struct {
	version     uint16 // legacy_version, TLS 1.2 if 0
	suites      []uint16
	compression []uint8  // only "none" if nil
	groups      []uint16 // no supported_groups extension if nil
	sigAlgs     []uint16 // no signature_algorithms extension if nil
	ticket      bool     // an empty session_ticket extension
}

func (h apiFieldHello) marshal(t *testing.T) []byte {
	t.Helper()
	u16s := func(vals ...uint16) []byte {
		var b []byte
		for _, v := range vals {
			b = binary.BigEndian.AppendUint16(b, v)
		}
		return b
	}
	u8Len := func(data []byte) []byte { return append([]byte{uint8(len(data))}, data...) }
	u16Len := func(data []byte) []byte { return append(u16s(uint16(len(data))), data...) }
	ext := func(typ uint16, data []byte) []byte { return append(u16s(typ), u16Len(data)...) }

	random := make([]byte, 32)
	if _, err := rand.Read(random); err != nil {
		t.Fatalf("rand.Read: %s", err)
	}
	version := h.version
	if version == 0 {
		version = tls.VersionTLS12
	}
	compression := h.compression
	if compression == nil {
		compression = []uint8{0}
	}

	var exts []byte
	if h.groups != nil {
		exts = append(exts, ext(10, u16Len(u16s(h.groups...)))...) // supported_groups
		exts = append(exts, ext(11, u8Len([]byte{0}))...)          // ec_point_formats: uncompressed
	}
	if h.sigAlgs != nil {
		exts = append(exts, ext(13, u16Len(u16s(h.sigAlgs...)))...) // signature_algorithms
	}
	if h.ticket {
		exts = append(exts, ext(35, nil)...) // session_ticket, with no ticket in it
	}

	var body []byte
	body = append(body, u16s(version)...)
	body = append(body, random...)
	body = append(body, 0) // no session id
	body = append(body, u16Len(u16s(h.suites...))...)
	body = append(body, u8Len(compression)...)
	if len(exts) != 0 {
		body = append(body, u16Len(exts)...)
	}

	// A handshake message: type 1, client_hello, and a 3 byte length.
	msg := []byte{1, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	return append(msg, body...)
}

// connect finishes a handshake that starts with h and returns the server's
// side of it. zcrypto/tls takes the hello's legacy_version as the highest
// version it will accept. It doesn't split its records at TLS 1.0 here, so
// the server sees what a client open to BEAST sends.
func (h apiFieldHello) connect(t *testing.T) *tls.Conn {
	t.Helper()
	return connectZtls(t, &ztls.Config{
		ExternalClientHello:         h.marshal(t),
		SessionTicketsDisabled:      true,
		DisableTLS10BEASTMitigation: true,
	})
}

// apiFieldJSON returns the API's answer for ci, keyed by field.
func apiFieldJSON(t *testing.T, ci *clientInfo) map[string]json.RawMessage {
	t.Helper()
	b, status, contentType, err := allowedRenderJSON(httptest.NewRequest("GET", "/a/check", nil), ci)
	if err != nil {
		t.Fatalf("allowedRenderJSON: %s", err)
	}
	if status != http.StatusOK || contentType != "application/json" {
		t.Errorf("status and content type: want %d and application/json, got %d and %s", http.StatusOK, status, contentType)
	}
	got := make(map[string]json.RawMessage)
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("json.Unmarshal: %s (%s)", err, b)
	}
	return got
}

// apiFieldPage returns the page for ci.
func apiFieldPage(t *testing.T, ci *clientInfo) string {
	t.Helper()
	index = loadIndex()
	b, status, contentType, err := renderHTML(httptest.NewRequest("GET", "/", nil), ci)
	if err != nil {
		t.Fatalf("renderHTML: %s", err)
	}
	if status != http.StatusOK {
		t.Errorf("status: want %d, got %d", http.StatusOK, status)
	}
	if contentType != "text/html;charset=utf-8" {
		t.Errorf("content type: want text/html;charset=utf-8, got %s", contentType)
	}
	return string(b)
}

// apiFieldSection returns the page's section with the heading h2, from the
// heading to the end of the section.
func apiFieldSection(t *testing.T, page, h2 string) string {
	t.Helper()
	heading := "<h2>" + h2 + "</h2>"
	start := strings.Index(page, heading)
	if start == -1 {
		t.Fatalf("no %q section on the page", h2)
	}
	end := strings.Index(page[start:], "</section>")
	if end == -1 {
		t.Fatalf("the %q section doesn't end", h2)
	}
	return page[start : start+end]
}

var (
	apiFieldItemRE  = regexp.MustCompile(`(?s)<li>(.*?)</li>`)
	apiFieldLabelRE = regexp.MustCompile(`<span class="label (\w+)">(\w+)</span>`)
	apiFieldTagRE   = regexp.MustCompile(`<[^>]*>`)
)

// apiFieldItems returns the text of each list item in a section.
func apiFieldItems(section string) []string {
	items := []string{}
	for _, m := range apiFieldItemRE.FindAllStringSubmatch(section, -1) {
		items = append(items, apiFieldText(m[1]))
	}
	return items
}

// apiFieldText returns the words of some HTML, without its tags, as one line.
func apiFieldText(s string) string {
	return strings.Join(strings.Fields(html.UnescapeString(apiFieldTagRE.ReplaceAllString(s, " "))), " ")
}

// apiFieldLabel returns the first label of a section, as its class and its
// word, like "okay Good".
func apiFieldLabel(section string) string {
	m := apiFieldLabelRE.FindStringSubmatch(section)
	if m == nil {
		return ""
	}
	return m[1] + " " + m[2]
}

// A client's three lists are given back in the order it sent them, each value
// named from its table or written out in hex if the table hasn't got it. The
// insecure suites among them are listed with the words of each reason.
func TestAPIFieldListsKeepOrderAndNames(t *testing.T) {
	// The suites are GREASE, the one the server picks, the two NSS suites
	// that allCipherSuites leaves out, two values that are no suite, a TLS
	// 1.3 suite that TLS 1.2 doesn't use, one suite from each insecure
	// table, and 3DES with a stronger suite after it. The groups and the
	// signature algorithms have GREASE and unnamed values among them too.
	h := apiFieldHello{
		suites: []uint16{
			0x0A0A, 0xCCA8, 0xFEFE, 0xFEFF, 0x00E0, 0xFABC, 0x1301,
			0x0009, 0x0001, 0x0034, 0x0005, 0x000A, 0x002F,
		},
		groups:  []uint16{0x1A1A, 0x11EC, 0x001D, 0x00E0, 0xFE42, 0x0017},
		sigAlgs: []uint16{0x0A0A, 0x0001, 0xFEAB, 0x0804, 0x0401},
	}
	c := h.connect(t)
	if v := c.ConnectionState().Version; v != tls.VersionTLS12 {
		t.Fatalf("negotiated version: want %#04x, got %#04x", tls.VersionTLS12, v)
	}
	ci := pullClientInfo(c, preCutover)

	wantSuites := []string{
		"TLS_GREASE_IS_THE_WORD_0A",
		"TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
		"SSL_RSA_FIPS_WITH_DES_CBC_SHA",
		"SSL_RSA_FIPS_WITH_3DES_EDE_CBC_SHA",
		// Four hex digits, in lower case.
		"Some unknown cipher suite: 0x00e0",
		"Some unknown cipher suite: 0xfabc",
		"TLS_AES_128_GCM_SHA256",
		"TLS_RSA_WITH_DES_CBC_SHA",
		"TLS_RSA_WITH_NULL_MD5",
		"TLS_DH_anon_WITH_AES_128_CBC_SHA",
		"TLS_RSA_WITH_RC4_128_SHA",
		"TLS_RSA_WITH_3DES_EDE_CBC_SHA",
		"TLS_RSA_WITH_AES_128_CBC_SHA",
	}
	wantGroups := []string{
		"GREASE_1A",
		"X25519MLKEM768",
		"x25519",
		"Unknown named group: 0x00e0",
		"Unknown named group: 0xfe42",
		"secp256r1",
	}
	wantSigAlgs := []string{
		"GREASE_0A",
		"Unknown signature scheme: 0x0001",
		"Unknown signature scheme: 0xfeab",
		"rsa_pss_rsae_sha256",
		"rsa_pkcs1_sha256",
	}
	// The reasons are written out here, not taken from their constants: the
	// words are what callers of the API and readers of the page get.
	wantInsecure := map[string][]string{
		"SSL_RSA_FIPS_WITH_DES_CBC_SHA":      {"was meant to die with SSL 3.0 and is of unknown safety"},
		"SSL_RSA_FIPS_WITH_3DES_EDE_CBC_SHA": {"was meant to die with SSL 3.0 and is of unknown safety"},
		"TLS_RSA_WITH_DES_CBC_SHA":           {"uses keys smaller than 128 bits in its encryption"},
		"TLS_RSA_WITH_NULL_MD5":              {"specifies no encryption at all for the connection"},
		"TLS_DH_anon_WITH_AES_128_CBC_SHA":   {"is open to man-in-the-middle attacks because it does not authenticate the server"},
		"TLS_RSA_WITH_RC4_128_SHA":           {"uses RC4 which has insecure biases in its output"},
		"TLS_RSA_WITH_3DES_EDE_CBC_SHA":      {"uses 3DES which is vulnerable to the Sweet32 attack but was not configured as a fallback in the ciphersuite order"},
	}

	if !cmp.Equal(wantSuites, ci.GivenCipherSuites) {
		t.Errorf("GivenCipherSuites: %s", cmp.Diff(wantSuites, ci.GivenCipherSuites))
	}
	if !cmp.Equal(wantGroups, ci.GivenNamedGroups) {
		t.Errorf("GivenNamedGroups: %s", cmp.Diff(wantGroups, ci.GivenNamedGroups))
	}
	if !cmp.Equal(wantSigAlgs, ci.GivenSignatureAlgorithms) {
		t.Errorf("GivenSignatureAlgorithms: %s", cmp.Diff(wantSigAlgs, ci.GivenSignatureAlgorithms))
	}
	if !cmp.Equal(wantInsecure, ci.InsecureCipherSuites) {
		t.Errorf("InsecureCipherSuites: %s", cmp.Diff(wantInsecure, ci.InsecureCipherSuites))
	}

	t.Run("JSON", func(t *testing.T) {
		got := apiFieldJSON(t, ci)
		for key, want := range map[string]any{
			"given_cipher_suites":        wantSuites,
			"given_named_groups":         wantGroups,
			"given_signature_algorithms": wantSigAlgs,
			"insecure_cipher_suites":     wantInsecure,
		} {
			w, err := json.Marshal(want)
			if err != nil {
				t.Fatalf("json.Marshal: %s", err)
			}
			if string(got[key]) != string(w) {
				t.Errorf("%s: want %s, got %s", key, w, got[key])
			}
		}
	})

	t.Run("Page", func(t *testing.T) {
		page := apiFieldPage(t, ci)
		for h2, want := range map[string][]string{
			"Given Cipher Suites":        wantSuites,
			"Given Named Groups":         wantGroups,
			"Given Signature Algorithms": wantSigAlgs,
			// The page lists the insecure suites in the order of their names.
			"Insecure Cipher Suites": {
				"SSL_RSA_FIPS_WITH_3DES_EDE_CBC_SHA: This cipher suite was meant to die with SSL 3.0 and is of unknown safety.",
				"SSL_RSA_FIPS_WITH_DES_CBC_SHA: This cipher suite was meant to die with SSL 3.0 and is of unknown safety.",
				"TLS_DH_anon_WITH_AES_128_CBC_SHA: This cipher suite is open to man-in-the-middle attacks because it does not authenticate the server.",
				"TLS_RSA_WITH_3DES_EDE_CBC_SHA: This cipher suite uses 3DES which is vulnerable to the Sweet32 attack but was not configured as a fallback in the ciphersuite order.",
				"TLS_RSA_WITH_DES_CBC_SHA: This cipher suite uses keys smaller than 128 bits in its encryption.",
				"TLS_RSA_WITH_NULL_MD5: This cipher suite specifies no encryption at all for the connection.",
				"TLS_RSA_WITH_RC4_128_SHA: This cipher suite uses RC4 which has insecure biases in its output.",
			},
		} {
			got := apiFieldItems(apiFieldSection(t, page, h2))
			if !cmp.Equal(want, got) {
				t.Errorf("%s: %s", h2, cmp.Diff(want, got))
			}
		}
	})
}

// A TLS 1.0 client that sends no supported_groups or signature_algorithms
// extension, lists compression, and asks for session tickets gets every
// field of the answer the other way round from Go's own client. The two lists
// it didn't send are empty, not null, and the page says so.
func TestAPIFieldsOfAnOldClient(t *testing.T) {
	h := apiFieldHello{
		version:     tls.VersionTLS10,
		suites:      []uint16{0x002F, 0xFEFE, 0x00E0},
		compression: []uint8{1, 0},
		ticket:      true,
	}
	c := h.connect(t)
	if v := c.ConnectionState().Version; v != tls.VersionTLS10 {
		t.Fatalf("negotiated version: want %#04x, got %#04x", tls.VersionTLS10, v)
	}
	ci := pullClientInfo(c, preCutover)

	if ci.GivenNamedGroups == nil || ci.GivenSignatureAlgorithms == nil {
		t.Errorf("GivenNamedGroups and GivenSignatureAlgorithms: want empty, not nil, got %#v and %#v", ci.GivenNamedGroups, ci.GivenSignatureAlgorithms)
	}

	b, _, _, err := allowedRenderJSON(httptest.NewRequest("GET", "/a/check", nil), ci)
	if err != nil {
		t.Fatalf("allowedRenderJSON: %s", err)
	}
	want := `{"given_cipher_suites":["TLS_RSA_WITH_AES_128_CBC_SHA","SSL_RSA_FIPS_WITH_DES_CBC_SHA","Some unknown cipher suite: 0x00e0"],` +
		`"given_named_groups":[],"given_signature_algorithms":[],` +
		`"post_quantum_key_agreement":false,"ephemeral_keys_supported":false,"session_ticket_supported":true,` +
		`"tls_compression_supported":true,"unknown_cipher_suite_supported":true,"beast_vuln":true,` +
		`"able_to_detect_n_minus_one_splitting":true,` +
		`"insecure_cipher_suites":{"SSL_RSA_FIPS_WITH_DES_CBC_SHA":["was meant to die with SSL 3.0 and is of unknown safety"]},` +
		`"tls_version":"TLS 1.0","rating":"Bad"}`
	if string(b) != want {
		t.Errorf("JSON: %s", cmp.Diff(want, string(b)))
	}

	page := apiFieldPage(t, ci)
	sections := []struct {
		h2, label, text string
	}{
		{"Version", "bad Bad", "Your client is using TLS 1.0, which is very old"},
		{"Post-Quantum Key Agreement", "okay Good", "Your client does not support post-quantum key agreement."},
		{"Ephemeral Key Support", "improvable Improvable", "Ephemeral keys are not used in any of the cipher suites"},
		{"Session Ticket Support", "okay Good", "Session tickets are supported in your client."},
		{"TLS Compression", "bad Bad", "Your TLS client supports compressing the settings"},
		{"Given Signature Algorithms", "", "Your client didn't send any signature algorithms."},
	}
	for _, s := range sections {
		section := apiFieldSection(t, page, s.h2)
		if got := apiFieldLabel(section); got != s.label {
			t.Errorf("%s: want the label %q, got %q", s.h2, s.label, got)
		}
		if got := apiFieldText(section); !strings.Contains(got, s.text) {
			t.Errorf("%s: want it to say %q, got %q", s.h2, s.text, got)
		}
	}
	for _, h2 := range []string{"Given Named Groups", "Given Signature Algorithms"} {
		if got := apiFieldItems(apiFieldSection(t, page, h2)); len(got) != 0 {
			t.Errorf("%s: want no items, got %q", h2, got)
		}
	}
}

// A TLS 1.2 client with ephemeral keys and a post-quantum group that asks for
// no session tickets and lists no compression.
func TestAPIFieldsOfATLS12Client(t *testing.T) {
	h := apiFieldHello{
		suites:  []uint16{0xCCA8},
		groups:  []uint16{0x11EC, 0x001D},
		sigAlgs: []uint16{0x0804, 0x0401},
	}
	c := h.connect(t)
	ci := pullClientInfo(c, preCutover)

	got := apiFieldJSON(t, ci)
	for key, want := range map[string]string{
		"post_quantum_key_agreement": "true",
		"ephemeral_keys_supported":   "true",
		"session_ticket_supported":   "false",
		"tls_compression_supported":  "false",
		"tls_version":                `"TLS 1.2"`,
	} {
		if string(got[key]) != want {
			t.Errorf("%s: want %s, got %s", key, want, got[key])
		}
	}

	page := apiFieldPage(t, ci)
	sections := []struct {
		h2, label, text string
	}{
		{"Version", "okay Good", "Your client is using TLS 1.2."},
		{"Post-Quantum Key Agreement", "okay Good", "Your client supports post-quantum key agreement."},
		{"Ephemeral Key Support", "okay Good", "Ephemeral keys are used in some of the cipher suites"},
		{"Session Ticket Support", "improvable Improvable", "Session tickets are not supported in your client."},
		{"TLS Compression", "okay Good", "Your TLS client does not attempt to compress the settings"},
	}
	for _, s := range sections {
		section := apiFieldSection(t, page, s.h2)
		if got := apiFieldLabel(section); got != s.label {
			t.Errorf("%s: want the label %q, got %q", s.h2, s.label, got)
		}
		if got := apiFieldText(section); !strings.Contains(got, s.text) {
			t.Errorf("%s: want it to say %q, got %q", s.h2, s.text, got)
		}
	}
}

// Each version the server can agree to has its own name, in the answer and on
// the page.
func TestAPIFieldTLSVersion(t *testing.T) {
	tests := []struct {
		version uint16
		want    string
		text    string
	}{
		{tls.VersionTLS10, "TLS 1.0", "Your client is using TLS 1.0, which is very old"},
		{tls.VersionTLS11, "TLS 1.1", "client is using TLS 1.1."},
		{tls.VersionTLS12, "TLS 1.2", "Your client is using TLS 1.2."},
		{tls.VersionTLS13, "TLS 1.3", "Your client is using TLS 1.3, the most modern version"},
	}
	for _, tc := range tests {
		t.Run(tc.want, func(t *testing.T) {
			conf := &tls.Config{MinVersion: tc.version, MaxVersion: tc.version}
			if tc.version < tls.VersionTLS12 {
				conf.CipherSuites = []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA}
			}
			c := connect(t, conf)
			if v := c.ConnectionState().Version; v != tc.version {
				t.Fatalf("negotiated version: want %#04x, got %#04x", tc.version, v)
			}
			ci := pullClientInfo(c, preCutover)
			if ci.TLSVersion != tc.want {
				t.Errorf("TLSVersion: want %s, got %s", tc.want, ci.TLSVersion)
			}
			if got := string(apiFieldJSON(t, ci)["tls_version"]); got != strconv.Quote(tc.want) {
				t.Errorf("tls_version: want %q, got %s", tc.want, got)
			}
			section := apiFieldText(apiFieldSection(t, apiFieldPage(t, ci), "Version"))
			if !strings.Contains(section, tc.text) {
				t.Errorf("Version section: want it to say %q, got %q", tc.text, section)
			}
		})
	}
}

// apiFieldRow is a row of an IANA registry that names nothing: a value, or a
// range of them, that it reserves or leaves unassigned.
type apiFieldRow struct {
	lo, hi uint16
	desc   string
}

// apiFieldRegistry reads one of the IANA registries in testdata/iana. It
// returns the name the registry gives each value it names, and its rows that
// name nothing.
func apiFieldRegistry(t *testing.T, file string, parse func(string) (lo, hi uint16, ok bool)) (map[uint16]string, []apiFieldRow) {
	t.Helper()
	f, err := os.Open("testdata/iana/" + file)
	if err != nil {
		t.Fatalf("os.Open: %s", err)
	}
	defer f.Close()
	rows, err := csv.NewReader(f).ReadAll()
	if err != nil {
		t.Fatalf("reading %s: %s", file, err)
	}
	if len(rows) < 2 || rows[0][0] != "Value" || rows[0][1] != "Description" {
		t.Fatalf("%s: want a Value and a Description column first, got %q", file, rows[0])
	}
	names := make(map[uint16]string)
	var unnamed []apiFieldRow
	for _, row := range rows[1:] {
		lo, hi, ok := parse(row[0])
		if !ok {
			continue
		}
		desc := strings.TrimSuffix(row[1], " (OBSOLETE)")
		if lo != hi || strings.HasPrefix(desc, "Reserved") || desc == "Unassigned" || strings.ContainsAny(desc, " \n") {
			unnamed = append(unnamed, apiFieldRow{lo, hi, desc})
			continue
		}
		names[lo] = desc
	}
	if len(names) < 50 {
		t.Fatalf("%s: only %d names, so it wasn't read right", file, len(names))
	}
	return names, unnamed
}

// apiFieldHex parses a value like 0x0403, a range like 0x0404-0x041F, or a
// cipher suite's two bytes, 0x04,0x03. The cipher suite registry's ranges,
// like 0x00,0x1C-1D or 0x01-09,*, are passed over.
func apiFieldHex(s string) (lo, hi uint16, ok bool) {
	s = strings.ReplaceAll(s, ",0x", "")
	first, last, isRange := strings.Cut(s, "-")
	if !isRange {
		last = first
	}
	if !strings.HasPrefix(first, "0x") || !strings.HasPrefix(last, "0x") {
		return 0, 0, false
	}
	l, err1 := strconv.ParseUint(first[2:], 16, 16)
	h, err2 := strconv.ParseUint(last[2:], 16, 16)
	return uint16(l), uint16(h), err1 == nil && err2 == nil
}

// apiFieldDecimal parses a value like 29, or a range like 45-255.
func apiFieldDecimal(s string) (lo, hi uint16, ok bool) {
	first, last, isRange := strings.Cut(s, "-")
	if !isRange {
		last = first
	}
	l, err1 := strconv.ParseUint(first, 10, 16)
	h, err2 := strconv.ParseUint(last, 10, 16)
	return uint16(l), uint16(h), err1 == nil && err2 == nil
}

// apiFieldUnnamed returns what the registry's rows say of v, if they say
// anything.
func apiFieldUnnamed(rows []apiFieldRow, v uint16) string {
	for _, r := range rows {
		if r.lo <= v && v <= r.hi {
			return r.desc
		}
	}
	return ""
}

// apiFieldGREASE reports whether v is one of the sixteen GREASE values of RFC
// 8701 (0x0A0A, 0x1A1A and so on to 0xFAFA), and gives its high byte.
func apiFieldGREASE(v uint16) (byte, bool) {
	hi, lo := byte(v>>8), byte(v)
	return hi, hi == lo && hi&0x0f == 0x0a
}

// The answer's given_cipher_suites, given_named_groups and
// given_signature_algorithms are named from allCipherSuites, allNamedGroups
// and allSignatureSchemes, which were made from IANA's registries.
// testdata/iana has those registries as IANA served them as CSV on 9 December
// 2026. Every name a registry gives is in its table under the same value and
// spelled the same way, and the table names nothing else but the GREASE values
// of RFC 8701, named by a rule of our own, and the suites listed below. When a
// table is brought up to date, its CSV is too, from
// https://www.iana.org/assignments/tls-parameters/ (tls-parameters-4.csv,
// tls-parameters-8.csv and tls-signaturescheme.csv).
func TestAPIFieldNamesFollowRegistry(t *testing.T) {
	// The suites allCipherSuites names that the registry doesn't. Each was
	// added on purpose; see the comments in all_suites.go.
	unregisteredSuites := map[uint16]string{
		0x0060: "TLS_RSA_EXPORT1024_WITH_RC4_56_MD5",
		0x0061: "TLS_RSA_EXPORT1024_WITH_RC2_CBC_56_MD5",
		0x0062: "TLS_RSA_EXPORT1024_WITH_DES_CBC_SHA",
		0x0063: "TLS_DHE_DSS_EXPORT1024_WITH_DES_CBC_SHA",
		0x0064: "TLS_RSA_EXPORT1024_WITH_RC4_56_SHA",
		0x0065: "TLS_DHE_DSS_EXPORT1024_WITH_RC4_56_SHA",
		0x0066: "TLS_DHE_DSS_WITH_RC4_128_SHA",
		0x0080: "TLS_GOST94-GOST89-GOST89",
		0x0081: "TLS_GOST2001-GOST89-GOST89",
		0x0082: "TLS_GOST94-NULL-GOST94",
		0x0083: "TLS_GOST2001-NULL-GOST94",
		0x16B7: "TLS_CECPQ1_RSA_WITH_CHACHA20_POLY1305_SHA256",
		0x16B8: "TLS_CECPQ1_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
		0x16B9: "TLS_CECPQ1_RSA_WITH_AES_256_GCM_SHA384",
		0x16BA: "TLS_CECPQ1_ECDSA_WITH_AES_256_GCM_SHA384",
		0xCC13: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256_OLD",
		0xCC14: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256_OLD",
		0xCC15: "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256_OLD",
		0xFF85: "TLS_GOST2012256-GOST89-GOST89",
	}
	// The TLS 1.2 hash and signature pairs that the signature registry
	// reserves "for backward compatibility" without naming them. A table may
	// name one only with exactly this name, made from the TLS HashAlgorithm
	// and TLS SignatureAlgorithm registries' names for its two bytes. Any
	// other name, or a name for any other reserved value, is an error.
	tls12SignaturePairs := map[uint16]string{
		0x0101: "rsa_pkcs1_md5",
		0x0102: "dsa_md5",
		0x0103: "ecdsa_md5",
		0x0202: "dsa_sha1",
		0x0301: "rsa_pkcs1_sha224",
		0x0302: "dsa_sha224",
		0x0303: "ecdsa_sha224",
		0x0402: "dsa_sha256",
		0x0502: "dsa_sha384",
		0x0602: "dsa_sha512",
	}
	tables := []struct {
		name         string
		table        map[uint16]string
		file         string
		parse        func(string) (lo, hi uint16, ok bool)
		greaseFormat string
		unregistered map[uint16]string
		reserved     map[uint16]string
	}{
		{"allCipherSuites", allCipherSuites, "tls-parameters-4.csv", apiFieldHex, "TLS_GREASE_IS_THE_WORD_%02X", unregisteredSuites, nil},
		{"allNamedGroups", allNamedGroups, "tls-parameters-8.csv", apiFieldDecimal, "GREASE_%02X", nil, nil},
		{"allSignatureSchemes", allSignatureSchemes, "tls-signaturescheme.csv", apiFieldHex, "GREASE_%02X", nil, tls12SignaturePairs},
	}
	for _, tb := range tables {
		t.Run(tb.name, func(t *testing.T) {
			names, unnamed := apiFieldRegistry(t, tb.file, tb.parse)
			for v, want := range names {
				if got, ok := tb.table[v]; !ok || got != want {
					t.Errorf("%#04x: the registry names it %q, %s has %q", v, want, tb.name, got)
				}
			}
			greases := 0
			for v, got := range tb.table {
				if _, ok := names[v]; ok {
					continue
				}
				if hi, ok := apiFieldGREASE(v); ok {
					greases++
					if want := fmt.Sprintf(tb.greaseFormat, hi); got != want {
						t.Errorf("%#04x: a GREASE value, want %q, got %q", v, want, got)
					}
					continue
				}
				if want, ok := tb.unregistered[v]; ok {
					if got != want {
						t.Errorf("%#04x: want %q, got %q", v, want, got)
					}
					continue
				}
				if want, ok := tb.reserved[v]; ok {
					if got != want {
						t.Errorf("%#04x: a TLS 1.2 hash and signature pair, want %q, got %q", v, want, got)
					}
					if desc := apiFieldUnnamed(unnamed, v); desc != "Reserved for backward compatibility" {
						t.Errorf("%#04x: %s names it %q, and the registry now has %q there", v, tb.name, got, desc)
					}
					continue
				}
				t.Errorf("%#04x: %s names it %q, and the registry names nothing there", v, tb.name, got)
			}
			if greases != 16 {
				t.Errorf("GREASE values: want 16, got %d", greases)
			}
			for v, want := range tb.unregistered {
				if _, ok := tb.table[v]; !ok {
					t.Errorf("%#04x: want %q in %s, it isn't there", v, want, tb.name)
				}
			}
		})
	}
}

// A site that the API refuses gets an answer with an error in tls_version
// that a caller can't take for a version: its first word isn't TLS or SSL,
// and its second, which a check like `tls_version.split(' ')[1] < 1.2` reads,
// is 0.
func TestAPIFieldBlockedSiteAnswer(t *testing.T) {
	got := make(map[string]string)
	if err := json.Unmarshal(disallowedOriginBody, &got); err != nil {
		t.Fatalf("json.Unmarshal: %s", err)
	}
	if want := "See tls_version for the sign up link"; got["error"] != want {
		t.Errorf("error: want %q, got %q", want, got["error"])
	}
	words := strings.Fields(got["tls_version"])
	if len(words) < 2 || words[0] != "Err" || words[1] != "0" {
		t.Errorf("tls_version: want it to start with \"Err 0 \", got %q", got["tls_version"])
	}
	if link := "https://subscriptions.howsmyssl.com/signup"; !strings.Contains(got["tls_version"], link) {
		t.Errorf("tls_version: want the link %s in it, got %q", link, got["tls_version"])
	}
	if len(got) != 2 {
		t.Errorf("want only error and tls_version, got %q", got)
	}
	// And the whole answer, byte for byte, so that the sentence between "Err
	// 0" and the link is pinned too.
	const want = `{"error": "See tls_version for the sign up link", "tls_version": "Err 0 The website calling howsmyssl.com's API has been making many calls and does not have a subscription. See https://subscriptions.howsmyssl.com/signup for how to get one."}`
	if string(disallowedOriginBody) != want {
		t.Errorf("blocked site's answer, diff (-want +got):\n%s", cmp.Diff(want, string(disallowedOriginBody)))
	}
}

// Every answer the page and the API give carries the CORS header that lets
// any site call them from a browser, its own content type, and a
// Content-Length that is the body's length: the page, the API's JSON and
// JSONP, and both of a blocked site's answers. Each goes through the real
// server, over HTTP/1.1 and HTTP/2.
func TestAPIFieldHeadersOnEveryAnswer(t *testing.T) {
	index = loadIndex()
	stats := newStatusStats(new(expvar.Map).Init())
	am := &allowMaps{
		AllowTheseDomains: make(map[string]bool),
		AllowSubdomainsOn: make(map[string]bool),
		BlockedDomains:    map[string]bool{"blocked.example": true},
	}
	ama := &atomic.Pointer[allowMaps]{}
	ama.Store(am)
	oa := newOriginAllower(ama, "testhostname", nullLogClient{}, new(expvar.Map).Init(), newTestLogger(t))
	tm := tlsMux("", "www.howsmyssl.com", "www.howsmyssl.com", makeStaticHandler(stats), handleWeb, oa, newTestLogger(t), newTestLogger(t))
	srv := howhttptest.NewServer(tm)
	t.Cleanup(srv.Close)

	answers := []struct {
		name        string
		path        string
		origin      string
		status      int
		contentType string
	}{
		{"page", "/", "", http.StatusOK, "text/html;charset=utf-8"},
		{"json", "/a/check", "", http.StatusOK, "application/json"},
		{"jsonp", "/a/check?callback=cb", "", http.StatusOK, "application/javascript"},
		{"blocked json", "/a/check", "https://blocked.example", http.StatusBadRequest, "application/json"},
		{"blocked jsonp", "/a/check?callback=cb", "https://blocked.example", http.StatusOK, "application/javascript"},
	}
	for _, proto := range []string{"http/1.1", "h2"} {
		tlsConf := srv.ClientTLSConfig()
		tlsConf.NextProtos = []string{proto}
		// No gzip, so that Content-Length is the handler's own.
		c := &http.Client{Transport: &http.Transport{TLSClientConfig: tlsConf, ForceAttemptHTTP2: proto == "h2", DisableCompression: true}}
		for _, a := range answers {
			t.Run(proto+"/"+a.name, func(t *testing.T) {
				r, err := http.NewRequestWithContext(t.Context(), "GET", srv.URL+a.path, nil)
				if err != nil {
					t.Fatalf("NewRequest: %s", err)
				}
				if a.origin != "" {
					r.Header.Set("Origin", a.origin)
				}
				resp, err := c.Do(r)
				if err != nil {
					t.Fatalf("Do: %s", err)
				}
				defer resp.Body.Close()
				b, err := io.ReadAll(resp.Body)
				if err != nil {
					t.Fatalf("ReadAll: %s", err)
				}
				if resp.StatusCode != a.status {
					t.Errorf("status: want %d, got %d", a.status, resp.StatusCode)
				}
				if got := resp.Header.Values("Access-Control-Allow-Origin"); len(got) != 1 || got[0] != "*" {
					t.Errorf("Access-Control-Allow-Origin: want [*], got %q", got)
				}
				if got := resp.Header.Get("Content-Type"); got != a.contentType {
					t.Errorf("Content-Type: want %q, got %q", a.contentType, got)
				}
				if want := strconv.Itoa(len(b)); resp.Header.Get("Content-Length") != want {
					t.Errorf("Content-Length: want %s, the body's length, got %q", want, resp.Header.Get("Content-Length"))
				}
				if len(b) == 0 {
					t.Errorf("empty body")
				}
			})
		}
	}
}
