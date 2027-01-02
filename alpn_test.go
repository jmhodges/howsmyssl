package main

import (
	stdtls "crypto/tls"
	"crypto/x509"
	"encoding/json"
	"expvar"
	"net/http"
	"os"
	"sync/atomic"
	"testing"

	"github.com/jmhodges/howsmyssl/howhttp"
	tls "github.com/jmhodges/howsmyssl/tls1274"
)

// HTTP/2 needs TLS 1.2 or later and a cipher suite it allows, and the HTTP/2
// server refuses any other connection. A client on older TLS or a weaker
// suite that offers both h2 and http/1.1 must get HTTP/1.1, and so an
// answer, as these are the clients the site is for.
//
// The server here has session tickets switched on, which production doesn't,
// so that the second connection at TLS 1.1 and 1.2 is a resumed one: for a
// resumed handshake the fork picks the protocol in a place of its own.
func TestWeakTLSClientsOfferingH2GetHTTP1(t *testing.T) {
	conf := ticketIssuingTLSConfig()
	am := &allowMaps{
		AllowTheseDomains: make(map[string]bool),
		AllowSubdomainsOn: make(map[string]bool),
		BlockedDomains:    make(map[string]bool),
	}
	ama := &atomic.Pointer[allowMaps]{}
	ama.Store(am)
	oa := newOriginAllower(ama, "testhostname", nullLogClient{}, new(expvar.Map).Init(), newTestLogger(t))
	tm := tlsMux("", "www.howsmyssl.com", "", makeStaticHandler(newStatusStats(new(expvar.Map).Init())), http.NotFound, oa, newTestLogger(t), newTestLogger(t))
	li, err := tls.Listen("tcp", "127.0.0.1:0", conf)
	if err != nil {
		t.Fatalf("Listen: %s", err)
	}
	srv, err := howhttp.NewServer(howhttp.NewListener(li, new(expvar.Map).Init()), tm)
	if err != nil {
		t.Fatalf("NewServer: %s", err)
	}
	go srv.Serve()
	t.Cleanup(func() { srv.Close() })

	caPEM, err := os.ReadFile("config/development_ca_cert.pem")
	if err != nil {
		t.Fatalf("reading the development CA: %s", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		t.Fatalf("no certificate in the development CA file")
	}

	for _, tc := range []struct {
		name      string
		vers      uint16
		suite     uint16
		protos    []string
		wantProto string
	}{
		{"TLS 1.0", stdtls.VersionTLS10, stdtls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, []string{"h2", "http/1.1"}, "http/1.1"},
		{"TLS 1.1", stdtls.VersionTLS11, stdtls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, []string{"h2", "http/1.1"}, "http/1.1"},
		{"TLS 1.2 with CBC", stdtls.VersionTLS12, stdtls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256, []string{"h2", "http/1.1"}, "http/1.1"},
		{"TLS 1.2 with RSA key exchange", stdtls.VersionTLS12, stdtls.TLS_RSA_WITH_AES_128_GCM_SHA256, []string{"h2", "http/1.1"}, "http/1.1"},
		{"TLS 1.2 with RC4", stdtls.VersionTLS12, stdtls.TLS_ECDHE_RSA_WITH_RC4_128_SHA, []string{"h2", "http/1.1"}, "http/1.1"},
		{"TLS 1.2 with ECDHE and GCM", stdtls.VersionTLS12, stdtls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, []string{"h2", "http/1.1"}, "h2"},
		{"TLS 1.2 with ECDHE and ChaCha20", stdtls.VersionTLS12, stdtls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305, []string{"h2", "http/1.1"}, "h2"},
		{"TLS 1.3", stdtls.VersionTLS13, 0, []string{"h2", "http/1.1"}, "h2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cc := &stdtls.Config{
				RootCAs:    roots,
				ServerName: "localhost",
				MinVersion: tc.vers,
				MaxVersion: tc.vers,
				NextProtos: tc.protos,
			}
			if tc.suite != 0 {
				cc.CipherSuites = []uint16{tc.suite}
			}
			// The second connection resumes the first's session where the
			// fork allows it, so that both of its handshake paths are seen.
			cc.ClientSessionCache = stdtls.NewLRUClientSessionCache(1)
			for i := range 2 {
				tr := &http.Transport{
					TLSClientConfig:   cc,
					ForceAttemptHTTP2: true,
				}
				resp, err := (&http.Client{Transport: tr}).Get("https://" + li.Addr().String() + "/a/check")
				if err != nil {
					t.Fatalf("connection %d: no answer: %s", i+1, err)
				}
				if got := resp.TLS.NegotiatedProtocol; got != tc.wantProto {
					t.Errorf("connection %d: negotiated %q, want %q", i+1, got, tc.wantProto)
				}
				if i == 1 && tc.vers == stdtls.VersionTLS12 && !resp.TLS.DidResume {
					t.Errorf("connection 2: want a resumed session")
				}
				var answer struct {
					TLSVersion string `json:"tls_version"`
				}
				err = json.NewDecoder(resp.Body).Decode(&answer)
				resp.Body.Close()
				tr.CloseIdleConnections()
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("connection %d: status %d, want 200", i+1, resp.StatusCode)
				}
				if err != nil {
					t.Fatalf("connection %d: the answer isn't JSON: %s", i+1, err)
				}
				if want := actualSupportedVersions[tc.vers]; answer.TLSVersion != want {
					t.Errorf("connection %d: tls_version %q, want %q", i+1, answer.TLSVersion, want)
				}
			}
		})
	}
}
