package main

import (
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	tls "github.com/jmhodges/howsmyssl/tls1274"
)

// A TLS 1.3 client says it can use session tickets by listing a mode in
// psk_key_exchange_modes, and needn't send the older session_ticket
// extension. curl on OpenSSL is one that doesn't. Nothing here may move a
// rating: session tickets aren't part of it.
func TestSessionTicketsSupported(t *testing.T) {
	const grease = 0x0B // one of RFC 8701's values for this extension
	atBad := time.Date(2026, 12, 14, 18, 0, 0, 0, time.UTC)

	check := func(t *testing.T, st tls.ConnectionState, want bool) {
		t.Helper()
		ci := clientInfoFromState(st, preCutover)
		if ci.SessionTicketsSupported != want {
			t.Errorf("SessionTicketsSupported with session_ticket %t and modes %v: want %t, got %t",
				st.SessionTicketsSupported, st.PSKModes, want, ci.SessionTicketsSupported)
		}
		// The modes decide that one answer and no other: the rest of the
		// report is what the same ClientHello gets without them, before and
		// after the cutovers.
		without := st
		without.PSKModes = nil
		for _, now := range []time.Time{preCutover, atBad} {
			wantCI := clientInfoFromState(without, now)
			gotCI := clientInfoFromState(st, now)
			if gotCI.Rating != wantCI.Rating {
				t.Errorf("Rating at %s: want %s (as without the modes), got %s", now, wantCI.Rating, gotCI.Rating)
			}
			gotCI.SessionTicketsSupported = wantCI.SessionTicketsSupported
			if diff := cmp.Diff(wantCI, gotCI); diff != "" {
				t.Errorf("report at %s, but for SessionTicketsSupported (-without the modes +with):\n%s", now, diff)
			}
		}
	}

	// Go's client sends both extensions, even when it only offers TLS 1.3.
	// Its answer was right before the modes were read, and stays.
	t.Run("TLS13BothExtensions", func(t *testing.T) {
		st := connect(t, &tls.Config{MinVersion: tls.VersionTLS13}).ConnectionState()
		if !st.SessionTicketsSupported {
			t.Fatalf("Go's client sent no session_ticket extension")
		}
		if diff := cmp.Diff([]uint8{pskModeDHEKE}, st.PSKModes); diff != "" {
			t.Fatalf("PSKModes from Go's client (-want +got):\n%s", diff)
		}
		check(t, st, true)
	})

	// No client we have to hand sends the modes without session_ticket, so
	// take that real TLS 1.3 ClientHello and say it did.
	t.Run("TLS13ModesOnly", func(t *testing.T) {
		st := connect(t, &tls.Config{MinVersion: tls.VersionTLS13}).ConnectionState()
		st.SessionTicketsSupported = false

		tests := []struct {
			name  string
			modes []uint8
			want  bool
		}{
			{"psk_dhe_ke, as curl sends", []uint8{pskModeDHEKE}, true},
			{"psk_dhe_ke then psk_ke, as GnuTLS sends", []uint8{pskModeDHEKE, pskModeKE}, true},
			{"psk_ke", []uint8{pskModeKE}, true},
			{"GREASE then psk_dhe_ke", []uint8{grease, pskModeDHEKE}, true},
			{"GREASE", []uint8{grease}, false},
			{"an empty list", []uint8{}, false},
			{"no extension", nil, false},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				st.PSKModes = tc.modes
				check(t, st, tc.want)
			})
		}
	})

	// With session tickets off, Go's client sends neither extension: it
	// can't resume, and must go on being told so.
	t.Run("TLS13NoResumption", func(t *testing.T) {
		st := connect(t, &tls.Config{MinVersion: tls.VersionTLS13, SessionTicketsDisabled: true}).ConnectionState()
		if st.Version != tls.VersionTLS13 {
			t.Fatalf("Version: want TLS 1.3, got %#04x", st.Version)
		}
		if st.SessionTicketsSupported || len(st.PSKModes) != 0 {
			t.Fatalf("want neither extension, got session_ticket %t and modes %v", st.SessionTicketsSupported, st.PSKModes)
		}
		check(t, st, false)
	})

	t.Run("TLS12", func(t *testing.T) {
		st := connect(t, &tls.Config{MaxVersion: tls.VersionTLS12}).ConnectionState()
		if len(st.PSKModes) != 0 {
			t.Fatalf("PSKModes: want none from a TLS 1.2 client, got %v", st.PSKModes)
		}
		// session_ticket is the TLS 1.2 client's own way to say it.
		check(t, st, true)

		// A client that can't get a TLS 1.3 handshake can't use a TLS 1.3
		// ticket, whatever modes it lists.
		st.SessionTicketsSupported = false
		check(t, st, false)
		st.PSKModes = []uint8{pskModeKE, pskModeDHEKE}
		check(t, st, false)
	})

	t.Run("TLS12NoResumption", func(t *testing.T) {
		st := connect(t, &tls.Config{MaxVersion: tls.VersionTLS12, SessionTicketsDisabled: true}).ConnectionState()
		if st.SessionTicketsSupported || len(st.PSKModes) != 0 {
			t.Fatalf("want neither extension, got session_ticket %t and modes %v", st.SessionTicketsSupported, st.PSKModes)
		}
		check(t, st, false)
	})
}
