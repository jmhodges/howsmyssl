package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	tls "github.com/jmhodges/howsmyssl/tls1274"
	ztls "github.com/zmap/zcrypto/tls"
)

// These tests hold rules of the report that the tests beside them left open.
// None takes the value it checks from the server's own constant for it.

// Every 3DES suite of a run is flagged once a real suite follows the run, not
// only the first of them. TestSweet32 and its neighbours list one 3DES suite
// at a time.
func TestSweet32FlagsEvery3DESSuiteOfARun(t *testing.T) {
	c := connectZtls(t, &ztls.Config{
		CipherSuites: forcedSuitesAtTLS13(
			ztls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
			0xC012, // TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA
			0x0016, // TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA
			0x000A, // TLS_RSA_WITH_3DES_EDE_CBC_SHA
			ztls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
		),
		ForceSuites:      true,
		CurvePreferences: postQuantumTestGroups(),
	})
	ci := pullClientInfo(c)
	wantTLS13WithPostQuantum(t, ci)
	wantGiven := []string{
		"TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
		"TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
		"TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA",
		"TLS_RSA_WITH_3DES_EDE_CBC_SHA",
		"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
	}
	if got := withoutTLS13Suites(ci.GivenCipherSuites); !cmp.Equal(wantGiven, got) {
		t.Fatalf("given cipher suites, the TLS 1.3 ones left out: want %v, got %v", wantGiven, got)
	}
	const reason = "uses 3DES which is vulnerable to the Sweet32 attack but was not configured as a fallback in the ciphersuite order"
	want := map[string][]string{
		"TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA": {reason},
		"TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA":   {reason},
		"TLS_RSA_WITH_3DES_EDE_CBC_SHA":       {reason},
	}
	if diff := cmp.Diff(want, ci.InsecureCipherSuites); diff != "" {
		t.Errorf("InsecureCipherSuites (-want +got):\n%s", diff)
	}
	if ci.Rating != "Bad" {
		t.Errorf("Rating: want Bad, got %s", ci.Rating)
	}
}

// The modes of psk_key_exchange_modes are RFC 8446's numbers, not ours to
// pick: a client sends 0 for psk_ke and 1 for psk_dhe_ke, and no other number
// is a way to use a session ticket. TestSessionTicketsSupported writes each
// mode by the server's own name for it, so it passes whatever number the
// name stands for. A mode counts wherever it stands in the list: a client
// that puts a made-up number last, as RFC 8701 lets it, still takes session
// tickets by the mode before it.
func TestSessionTicketPSKModeNumbers(t *testing.T) {
	st := connect(t, &tls.Config{MinVersion: tls.VersionTLS13}).ConnectionState()
	if st.Version != tls.VersionTLS13 {
		t.Fatalf("negotiated version: want %#04x, got %#04x", tls.VersionTLS13, st.Version)
	}
	// Go's client sends the older session_ticket extension too. Without
	// it, the modes alone decide the answer.
	st.SessionTicketsSupported = false
	for _, tc := range []struct {
		name  string
		modes []uint8
		want  bool
	}{
		{"0, psk_ke", []uint8{0}, true},
		{"1, psk_dhe_ke", []uint8{1}, true},
		{"2, which is no mode", []uint8{2}, false},
		{"0x0B, a GREASE value", []uint8{0x0B}, false},
		{"2 then 0", []uint8{2, 0}, true},
		{"0 then 2", []uint8{0, 2}, true},
		{"1 then 0x0B", []uint8{1, 0x0B}, true},
		{"0x0B, 1, then 0x2A", []uint8{0x0B, 1, 0x2A}, true},
		{"2 then 0x0B, neither a mode", []uint8{2, 0x0B}, false},
		{"no modes", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := st
			st.PSKModes = tc.modes
			if got := clientInfoFromState(st).SessionTicketsSupported; got != tc.want {
				t.Errorf("SessionTicketsSupported for modes %v: want %t, got %t", tc.modes, tc.want, got)
			}
		})
	}
}

// What the report says of an IDEA suite, word for word, in the API's answer
// and on the page. TestIDEAAndExportRC2Suites takes the words from the
// server's own constant, and TestAPIFieldListsKeepOrderAndNames, which writes
// every other reason out, offers no IDEA suite.
func TestIDEASuiteReasonText(t *testing.T) {
	c := connectZtls(t, &ztls.Config{
		CipherSuites: forcedSuitesAtTLS13(
			ztls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
			0x0007, // TLS_RSA_WITH_IDEA_CBC_SHA
		),
		ForceSuites:      true,
		CurvePreferences: postQuantumTestGroups(),
	})
	ci := pullClientInfo(c)
	wantTLS13WithPostQuantum(t, ci)

	const reason = "uses IDEA which has a 64-bit block size and is vulnerable to the Sweet32 attack"
	want := map[string][]string{"TLS_RSA_WITH_IDEA_CBC_SHA": {reason}}
	if diff := cmp.Diff(want, ci.InsecureCipherSuites); diff != "" {
		t.Errorf("InsecureCipherSuites (-want +got):\n%s", diff)
	}

	t.Run("JSON", func(t *testing.T) {
		w, err := json.Marshal(want)
		if err != nil {
			t.Fatalf("json.Marshal: %s", err)
		}
		if got := apiFieldJSON(t, ci)["insecure_cipher_suites"]; string(got) != string(w) {
			t.Errorf("insecure_cipher_suites: want %s, got %s", w, got)
		}
	})

	t.Run("Page", func(t *testing.T) {
		wantItems := []string{"TLS_RSA_WITH_IDEA_CBC_SHA: This cipher suite " + reason + "."}
		got := apiFieldItems(apiFieldSection(t, apiFieldPage(t, ci), "Insecure Cipher Suites"))
		if diff := cmp.Diff(wantItems, got); diff != "" {
			t.Errorf("Insecure Cipher Suites (-want +got):\n%s", diff)
		}
	})
}

// An IDEA suite counts against a client on any connection, not only at
// TLS 1.3, and every IDEA suite of a list is flagged, not only the first.
// TestIDEAAndExportRC2Suites offers one IDEA suite at a time, at TLS 1.3.
func TestIDEASuitesAreFlaggedBelowTLS13AndEachOfThem(t *testing.T) {
	h := apiFieldHello{
		suites:  []uint16{0xCCA8, 0x0007, 0x0021, 0x0025},
		groups:  []uint16{0x11EC, 0x001D},
		sigAlgs: []uint16{0x0804, 0x0401},
	}
	c := h.connect(t)
	if v := c.ConnectionState().Version; v != tls.VersionTLS12 {
		t.Fatalf("negotiated version: want %#04x, got %#04x", tls.VersionTLS12, v)
	}
	ci := pullClientInfo(c)
	const reason = "uses IDEA which has a 64-bit block size and is vulnerable to the Sweet32 attack"
	want := map[string][]string{
		"TLS_RSA_WITH_IDEA_CBC_SHA":  {reason},
		"TLS_KRB5_WITH_IDEA_CBC_SHA": {reason},
		"TLS_KRB5_WITH_IDEA_CBC_MD5": {reason},
	}
	if diff := cmp.Diff(want, ci.InsecureCipherSuites); diff != "" {
		t.Errorf("InsecureCipherSuites (-want +got):\n%s", diff)
	}
}

// 3DES is let off only as a client's last resort. An IDEA suite after it is a
// real suite like any other, so 3DES ahead of IDEA is not the last resort, and
// both are flagged.
func TestSweet32FlagsA3DESSuiteAheadOfIDEA(t *testing.T) {
	h := apiFieldHello{
		suites:  []uint16{0xCCA8, 0x000A, 0x0007},
		groups:  []uint16{0x11EC, 0x001D},
		sigAlgs: []uint16{0x0804, 0x0401},
	}
	ci := pullClientInfo(h.connect(t))
	want := map[string][]string{
		"TLS_RSA_WITH_3DES_EDE_CBC_SHA": {"uses 3DES which is vulnerable to the Sweet32 attack but was not configured as a fallback in the ciphersuite order"},
		"TLS_RSA_WITH_IDEA_CBC_SHA":     {"uses IDEA which has a 64-bit block size and is vulnerable to the Sweet32 attack"},
	}
	if diff := cmp.Diff(want, ci.InsecureCipherSuites); diff != "" {
		t.Errorf("InsecureCipherSuites (-want +got):\n%s", diff)
	}
}

// A TLS 1.3 suite in the middle of a list neither counts as the real suite
// after 3DES nor ends the look for one: clients list their TLS 1.3 suites
// wherever they like, and those can't be used on the connection that 3DES
// would be. A real suite after the TLS 1.3 one still makes the 3DES suite
// more than a last resort. With no real suite after it, it stays unflagged.
// The same holds for a run of 3DES suites: the TLS 1.3 suite drops none of
// them from the look, so a real suite after it has the whole run flagged.
func TestSweet32LooksPastATLS13SuiteAfter3DES(t *testing.T) {
	const reason = "uses 3DES which is vulnerable to the Sweet32 attack but was not configured as a fallback in the ciphersuite order"
	tests := []struct {
		name   string
		suites []uint16
		want   map[string][]string
	}{
		{
			"3DES, a TLS 1.3 suite, then a real suite",
			[]uint16{0xCCA8, 0x000A, 0x1301, 0xC013},
			map[string][]string{"TLS_RSA_WITH_3DES_EDE_CBC_SHA": {reason}},
		},
		{
			"3DES, then only a TLS 1.3 suite",
			[]uint16{0xCCA8, 0x000A, 0x1301},
			map[string][]string{},
		},
		{
			"three 3DES suites, a TLS 1.3 suite, then a real suite",
			[]uint16{0xCCA8, 0xC012, 0x0016, 0x000A, 0x1301, 0xC013},
			map[string][]string{
				"TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA": {reason},
				"TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA":   {reason},
				"TLS_RSA_WITH_3DES_EDE_CBC_SHA":       {reason},
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := apiFieldHello{
				suites:  tc.suites,
				groups:  []uint16{0x11EC, 0x001D},
				sigAlgs: []uint16{0x0804, 0x0401},
			}
			ci := pullClientInfo(h.connect(t))
			if diff := cmp.Diff(tc.want, ci.InsecureCipherSuites); diff != "" {
				t.Errorf("InsecureCipherSuites (-want +got):\n%s", diff)
			}
		})
	}
}

// The IDEA list has every suite whose name says IDEA, and nothing else.
// TestInsecureSuiteTablesFollowSuiteNames holds the older lists to their
// names in the same way, and was written before there was an IDEA list.
func TestIDEASuiteListFollowsSuiteNames(t *testing.T) {
	names := make(map[string]bool)
	for ci, name := range allCipherSuites {
		names[name] = true
		if strings.Contains(name, "_IDEA_") && !ideaCipherSuites[name] {
			t.Errorf("%#04x %s: its name says IDEA, and it isn't in ideaCipherSuites", ci, name)
		}
	}
	for name := range ideaCipherSuites {
		if !names[name] {
			t.Errorf("%s: in ideaCipherSuites, but not in allCipherSuites, so it's never looked up", name)
		}
		if !strings.Contains(name, "_IDEA_") {
			t.Errorf("%s: in ideaCipherSuites, but its name doesn't say IDEA", name)
		}
	}
}
