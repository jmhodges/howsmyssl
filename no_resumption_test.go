package main

import (
	"bufio"
	"crypto/x509"
	"encoding/json"
	"expvar"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jmhodges/howsmyssl/howhttp"
	tls "github.com/jmhodges/howsmyssl/tls1274"
	ztls "github.com/zmap/zcrypto/tls"
	zx509 "github.com/zmap/zcrypto/x509"
)

// TestNoSessionResumption checks that the production TLS config
// (makeTLSConfig) resumes no session at any TLS version: it hands out no
// session ticket, and it gives a full handshake to a client that offers a
// good ticket, made with the server's own ticket key.
//
// To get such a ticket, the test runs a second server that differs from the
// production one only in having session tickets switched on, and gives both
// the same ticket key. A client collects a ticket from that issuer, resumes
// with it there (so we know the ticket is good and that this test can fail),
// offers it to the production server, and then resumes at the issuer once
// more (so we know it still had a good ticket to offer).
//
// Each connection asks for /a/check over the production mux, so the test also
// shows that a client still gets its whole report. Two client libraries are
// used, tls1274 itself and zcrypto's, so the result doesn't rest on one
// implementation's idea of resumption.
func TestNoSessionResumption(t *testing.T) {
	if !serverConf.SessionTicketsDisabled {
		t.Errorf("makeTLSConfig: SessionTicketsDisabled is false, want true")
	}

	// Both servers get their ticket key from keyed, so neither can be left
	// with a key of its own.
	keyed := serverConf.Clone()
	keyed.SetSessionTicketKeys([][32]byte{{1, 2, 3}})
	prodConf := keyed.Clone()
	issuerConf := keyed.Clone()
	issuerConf.SessionTicketsDisabled = false

	prodAddr := noResumptionServer(t, prodConf)
	issuerAddr := noResumptionServer(t, issuerConf)

	versions := []struct {
		name    string
		version uint16
		wantTLS string
		// issuerResumes is whether the ticket-issuing server resumes at
		// this version. Not at TLS 1.0: tls1274 turns that off in its
		// server handshake, for the BEAST check.
		issuerResumes bool
	}{
		{"TLS10", tls.VersionTLS10, "TLS 1.0", false},
		{"TLS11", tls.VersionTLS11, "TLS 1.1", true},
		{"TLS12", tls.VersionTLS12, "TLS 1.2", true},
		{"TLS13", tls.VersionTLS13, "TLS 1.3", true},
	}
	clients := []struct {
		name string
		new  func(version uint16) noResumptionClient
	}{
		{"tls1274", newForkNoResumptionClient},
		{"zcrypto", newZtlsNoResumptionClient},
	}

	for _, cl := range clients {
		for _, v := range versions {
			t.Run(cl.name+"/"+v.name, func(t *testing.T) {
				// A client that has only ever talked to the
				// production server is never given a ticket.
				fresh := cl.new(v.version)
				for i := 1; i <= 2; i++ {
					resumed := fresh.check(t, prodAddr, v.wantTLS)
					if resumed {
						t.Errorf("production server, connection %d of a new client: resumed, want a full handshake", i)
					}
					if fresh.hasSession() {
						t.Errorf("production server, connection %d of a new client: the server handed out a session ticket, want none", i)
					}
				}

				// A client that holds a good ticket, made with the
				// production server's key, gets a full handshake too.
				holder := cl.new(v.version)
				if holder.check(t, issuerAddr, v.wantTLS) {
					t.Fatalf("issuer, first connection: resumed, with no earlier session to resume")
				}
				if !holder.hasSession() {
					t.Fatalf("issuer, first connection: the client was given no session ticket, so the test has nothing to offer the production server")
				}
				if v.issuerResumes {
					if !holder.check(t, issuerAddr, v.wantTLS) {
						t.Fatalf("issuer, second connection: didn't resume, so the ticket isn't known to be good")
					}
					if !holder.hasSession() {
						t.Fatalf("issuer, second connection: the client was given no new session ticket")
					}
				}
				if holder.check(t, prodAddr, v.wantTLS) {
					t.Errorf("production server, client offering a good ticket: resumed, want a full handshake")
				}
				// The client must still hold a good ticket after
				// that, or it had none to offer the production
				// server and the check above showed nothing.
				if v.issuerResumes && !holder.check(t, issuerAddr, v.wantTLS) {
					t.Errorf("issuer, after the production server: didn't resume, so the client isn't known to have offered the production server a good ticket")
				}
			})
		}
	}
}

// noResumptionClient makes connections that all share one session cache.
type noResumptionClient interface {
	// check connects to addr, asks for /a/check, checks the report, and
	// returns whether the connection resumed an earlier session.
	check(t *testing.T, addr, wantTLS string) (resumed bool)
	// hasSession is whether the session cache holds a session to offer
	// on the next connection.
	hasSession() bool
}

type forkNoResumptionClient struct {
	conf *tls.Config
}

func newForkNoResumptionClient(version uint16) noResumptionClient {
	pool := x509.NewCertPool()
	pool.AddCert(rootCA)
	return &forkNoResumptionClient{&tls.Config{
		ServerName:         "localhost",
		RootCAs:            pool,
		MinVersion:         version,
		MaxVersion:         version,
		ClientSessionCache: tls.NewLRUClientSessionCache(-1),
	}}
}

func (fc *forkNoResumptionClient) check(t *testing.T, addr, wantTLS string) bool {
	t.Helper()
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, fc.conf)
	if err != nil {
		t.Fatalf("tls1274 handshake with %s failed: %s", addr, err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	resumed := c.ConnectionState().DidResume
	noResumptionReport(t, c, wantTLS)
	return resumed
}

func (fc *forkNoResumptionClient) hasSession() bool {
	// The cache key is the ServerName, which both servers share.
	s, ok := fc.conf.ClientSessionCache.Get("localhost")
	return ok && s != nil
}

type ztlsNoResumptionClient struct {
	conf *ztls.Config
}

func newZtlsNoResumptionClient(version uint16) noResumptionClient {
	pool := zx509.NewCertPool()
	pool.AddCert(rootCAZtls)
	return &ztlsNoResumptionClient{&ztls.Config{
		ServerName:         "localhost",
		RootCAs:            pool,
		MinVersion:         version,
		MaxVersion:         version,
		ClientSessionCache: ztls.NewLRUClientSessionCache(-1),
	}}
}

func (zc *ztlsNoResumptionClient) check(t *testing.T, addr, wantTLS string) bool {
	t.Helper()
	c, err := ztls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, zc.conf)
	if err != nil {
		t.Fatalf("zcrypto handshake with %s failed: %s", addr, err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	resumed := c.ConnectionState().DidResume
	noResumptionReport(t, c, wantTLS)
	return resumed
}

func (zc *ztlsNoResumptionClient) hasSession() bool {
	s, ok := zc.conf.ClientSessionCache.Get("localhost")
	return ok && s != nil
}

// noResumptionReport asks for /a/check over c and checks the report. It reads
// the whole response, which matters at TLS 1.3: session tickets arrive after
// the handshake, in among the application data.
func noResumptionReport(t *testing.T, c net.Conn, wantTLS string) {
	t.Helper()
	req, err := http.NewRequest("GET", "https://localhost/a/check", nil)
	if err != nil {
		t.Fatalf("NewRequest: %s", err)
	}
	if err := req.Write(c); err != nil {
		t.Fatalf("writing the request: %s", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), req)
	if err != nil {
		t.Fatalf("reading the response: %s", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("reading the response body: %s", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status code: want %d, got %d, body: %s", http.StatusOK, resp.StatusCode, body)
	}
	report := &clientInfo{}
	if err := json.Unmarshal(body, report); err != nil {
		t.Fatalf("unmarshaling the report: %s, body: %s", err, body)
	}
	if report.TLSVersion != wantTLS {
		t.Errorf("tls_version: want %#v, got %#v", wantTLS, report.TLSVersion)
	}
	if len(report.GivenCipherSuites) == 0 {
		t.Errorf("given_cipher_suites: want the client's suites, got none")
	}
	// The answer is about what the client offers, not what the server
	// does with it.
	if !report.SessionTicketsSupported {
		t.Errorf("session_ticket_supported: want true for a client with a session cache, got false")
	}
}

// noResumptionServer serves the production mux over conf, wired the way main
// does it, and returns the address it listens on.
func noResumptionServer(t *testing.T, conf *tls.Config) string {
	t.Helper()
	tl, err := tls.Listen("tcp", "localhost:0", conf)
	if err != nil {
		t.Fatalf("tls.Listen: %s", err)
	}
	li := howhttp.NewListener(tl, new(expvar.Map).Init())

	ama := &atomic.Pointer[allowMaps]{}
	ama.Store(&allowMaps{
		AllowTheseDomains: make(map[string]bool),
		AllowSubdomainsOn: make(map[string]bool),
		BlockedDomains:    make(map[string]bool),
	})
	oa := newOriginAllower(ama, "testhostname", nullLogClient{}, new(expvar.Map).Init(), newTestLogger(t))
	stats := newStatusStats(new(expvar.Map).Init())
	m := tlsMux("", "localhost", "", makeStaticHandler(stats), http.NotFound, oa, newTestLogger(t), newTestLogger(t))

	srv, err := howhttp.NewServer(li, m)
	if err != nil {
		li.Close()
		t.Fatalf("howhttp.NewServer: %s", err)
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve() }()
	t.Cleanup(func() {
		if err := srv.Close(); err != nil {
			t.Errorf("closing the server: %s", err)
		}
		if err := <-serveErr; err != nil && err != http.ErrServerClosed {
			t.Errorf("Serve: %s", err)
		}
	})
	return li.Addr().String()
}
