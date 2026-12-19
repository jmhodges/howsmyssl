package main

import (
	stdtls "crypto/tls"
	"io"
	"net"
	"sync/atomic"
	"testing"

	tls "github.com/jmhodges/howsmyssl/tls1274"
	ztls "github.com/zmap/zcrypto/tls"
)

// countingSessionCache counts the sessions it hands back to the client, so a
// test can tell "didn't resume" apart from "had no ticket to offer".
type countingSessionCache struct {
	stdtls.ClientSessionCache
	hits atomic.Int64
}

func (sc *countingSessionCache) Get(key string) (*stdtls.ClientSessionState, bool) {
	s, ok := sc.ClientSessionCache.Get(key)
	if ok && s != nil {
		sc.hits.Add(1)
	}
	return s, ok
}

// countingZSessionCache is countingSessionCache for zcrypto's client.
type countingZSessionCache struct {
	ztls.ClientSessionCache
	hits atomic.Int64
}

func (sc *countingZSessionCache) Get(key string) (*ztls.ClientSessionState, bool) {
	s, ok := sc.ClientSessionCache.Get(key)
	if ok && s != nil {
		sc.hits.Add(1)
	}
	return s, ok
}

// ticketIssuingTLSConfig is the production TLS config with session tickets
// switched back on. Production resumes no session (see makeTLSConfig), but
// the fork's edits on the resumption path are still there, and a test of them
// needs a server that hands out a ticket and takes it back.
func ticketIssuingTLSConfig() *tls.Config {
	conf := makeTLSConfig("config/development_cert.pem", "config/development_key.pem")
	conf.SessionTicketsDisabled = false
	return conf
}

// serverHandshakeWith runs one handshake of the fork's server, under the
// given TLS config, against the given client and returns what each side
// saw. The client keeps reading until the server closes, so that it takes in
// a TLS 1.3 ticket before the next connection.
func serverHandshakeWith(t *testing.T, conf *tls.Config, client func(net.Conn) (any, io.Reader, error)) (tls.ConnectionState, any) {
	t.Helper()
	c, s := net.Pipe()
	srv := tls.Server(s, conf)
	done := make(chan tls.ConnectionState, 1)
	go func() {
		srv.Handshake()
		done <- srv.ConnectionState()
		srv.Close()
	}()
	cs, r, err := client(c)
	read := make(chan struct{})
	go func() {
		io.Copy(io.Discard, r)
		close(read)
	}()
	ss := <-done
	<-read
	c.Close()
	if err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	return ss, cs
}

// TestTLS10FullHandshakeIsNotReportedResumed is the regression test for the
// fork's TLS 1.0 resumption edit in tls1274/handshake_server.go. At TLS 1.0
// the server must do a full handshake even when offered a valid ticket, and
// its ConnectionState must say so: DidResume false, the curve of this
// handshake and not the ticket's, and a TLSUnique. At TLS 1.1 and up a
// server with session tickets on must still resume, and agree with the client
// that it did.
func TestTLS10FullHandshakeIsNotReportedResumed(t *testing.T) {
	conf := ticketIssuingTLSConfig()
	rsaCBC := uint16(stdtls.TLS_RSA_WITH_AES_128_CBC_SHA)
	ecdheCBC := uint16(stdtls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA)
	ecdheGCM := uint16(stdtls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)
	cases := []struct {
		name          string
		vers          uint16
		first, second []uint16
		wantResume    bool
	}{
		{"TLS 1.0, RSA", stdtls.VersionTLS10, []uint16{rsaCBC}, []uint16{rsaCBC}, false},
		{"TLS 1.0, ECDHE", stdtls.VersionTLS10, []uint16{ecdheCBC}, []uint16{ecdheCBC}, false},
		// An ECDHE ticket, then a hello that offers its suite and a
		// plain-RSA CBC suite, which the BEAST pick takes: a full
		// handshake with no curve at all.
		{"TLS 1.0, ECDHE ticket then RSA", stdtls.VersionTLS10, []uint16{ecdheCBC}, []uint16{ecdheCBC, rsaCBC}, false},
		{"TLS 1.1, RSA", stdtls.VersionTLS11, []uint16{rsaCBC}, []uint16{rsaCBC}, true},
		{"TLS 1.1, ECDHE", stdtls.VersionTLS11, []uint16{ecdheCBC}, []uint16{ecdheCBC}, true},
		{"TLS 1.2, ECDHE", stdtls.VersionTLS12, []uint16{ecdheGCM}, []uint16{ecdheGCM}, true},
		{"TLS 1.3", stdtls.VersionTLS13, nil, nil, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cache := &countingSessionCache{ClientSessionCache: stdtls.NewLRUClientSessionCache(4)}
			dial := func(suites []uint16) func(net.Conn) (any, io.Reader, error) {
				return func(c net.Conn) (any, io.Reader, error) {
					cl := stdtls.Client(c, &stdtls.Config{
						InsecureSkipVerify: true,
						ServerName:         "localhost",
						MinVersion:         tc.vers,
						MaxVersion:         tc.vers,
						CipherSuites:       suites,
						ClientSessionCache: cache,
						CurvePreferences:   []stdtls.CurveID{stdtls.CurveP256},
					})
					err := cl.Handshake()
					return cl.ConnectionState(), cl, err
				}
			}
			serverHandshakeWith(t, conf, dial(tc.first))
			before := cache.hits.Load()
			ss, a := serverHandshakeWith(t, conf, dial(tc.second))
			cs := a.(stdtls.ConnectionState)
			if cache.hits.Load() == before {
				t.Fatalf("second connection: the client had no session from the first to offer")
			}
			if cs.DidResume != tc.wantResume {
				t.Errorf("client resumed: want %t, got %t", tc.wantResume, cs.DidResume)
			}
			if ss.DidResume != cs.DidResume {
				t.Errorf("server DidResume %t, but the client saw resumed %t", ss.DidResume, cs.DidResume)
			}
			if ss.CurveID != tls.CurveID(cs.CurveID) {
				t.Errorf("server CurveID %v, client CurveID %v", ss.CurveID, cs.CurveID)
			}
			if tc.vers != stdtls.VersionTLS13 && string(ss.TLSUnique) != string(cs.TLSUnique) {
				t.Errorf("server TLSUnique %x, client TLSUnique %x", ss.TLSUnique, cs.TLSUnique)
			}
		})
	}
}

// TestTLS10FullHandshakeWithoutEMSKeepsTLSUnique is the same at TLS 1.0 for a
// client without extended master secret (zcrypto's leaves it off), where a
// server that wrongly thinks it resumed reports no TLSUnique at all.
func TestTLS10FullHandshakeWithoutEMSKeepsTLSUnique(t *testing.T) {
	conf := ticketIssuingTLSConfig()
	cache := &countingZSessionCache{ClientSessionCache: ztls.NewLRUClientSessionCache(4)}
	dial := func(c net.Conn) (any, io.Reader, error) {
		cl := ztls.Client(c, &ztls.Config{
			InsecureSkipVerify: true,
			ServerName:         "localhost",
			MinVersion:         ztls.VersionTLS10,
			MaxVersion:         ztls.VersionTLS10,
			ClientSessionCache: cache,
		})
		err := cl.Handshake()
		return cl.ConnectionState(), cl, err
	}
	for i := range 2 {
		before := cache.hits.Load()
		ss, a := serverHandshakeWith(t, conf, dial)
		cs := a.(ztls.ConnectionState)
		// Without a session from the first connection to offer, the second
		// one is a full handshake whatever the server does with tickets, and
		// "not resumed" below proves nothing.
		if i == 1 && cache.hits.Load() == before {
			t.Fatalf("connection 2: the client had no session from connection 1 to offer")
		}
		if ss.DidResume || cs.DidResume {
			t.Errorf("connection %d: resumed at TLS 1.0 (server %t, client %t)", i+1, ss.DidResume, cs.DidResume)
		}
		if len(ss.TLSUnique) == 0 || string(ss.TLSUnique) != string(cs.TLSUnique) {
			t.Errorf("connection %d: server TLSUnique %x, client TLSUnique %x", i+1, ss.TLSUnique, cs.TLSUnique)
		}
	}
}
