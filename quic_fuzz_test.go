package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	origtls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net/http/httptest"
	"testing"
	"time"

	tls "github.com/jmhodges/howsmyssl/tls1274"
)

// The fuzz tests here feed what a stranger sends a QUIC server to the code
// that records and rates its hello: the ClientHello, through crypto/tls's
// QUIC API. FuzzHelloRecorder works the store the hellos wait in.

// fuzzCert is a throwaway certificate for the QUIC fuzz servers.
func fuzzCert(tb testing.TB) func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	tb.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		tb.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		tb.Fatal(err)
	}
	cert := &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	return func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return cert, nil }
}

// fuzzSCID is the source connection ID of the fuzz tests' client.
var fuzzSCID = []byte{8, 7, 6, 5, 4, 3, 2, 1}

// quicClientHello returns the ClientHello that crypto/tls's QUIC client
// sends with conf, as the bytes of the Initial CRYPTO stream.
func quicClientHello(tb testing.TB, conf *origtls.Config) []byte {
	tb.Helper()
	q := origtls.QUICClient(&origtls.QUICConfig{TLSConfig: conf})
	// initial_max_data, and initial_source_connection_id, which a server
	// checks against the packets' source connection ID.
	params := []byte{0x04, 0x04, 0x80, 0x01, 0x00, 0x00, 0x0f, byte(len(fuzzSCID))}
	q.SetTransportParameters(append(params, fuzzSCID...))
	if err := q.Start(context.Background()); err != nil {
		tb.Fatal(err)
	}
	defer q.Close()
	var hello []byte
	for e := q.NextEvent(); e.Kind != origtls.QUICNoEvent; e = q.NextEvent() {
		if e.Kind == origtls.QUICWriteData && e.Level == origtls.QUICEncryptionLevelInitial {
			hello = append(hello, e.Data...)
		}
	}
	if len(hello) == 0 {
		tb.Fatal("the QUIC client wrote no ClientHello")
	}
	return hello
}

func quicHelloSeeds(tb testing.TB) [][]byte {
	base := &origtls.Config{ServerName: "localhost", NextProtos: []string{"h3"}, MinVersion: origtls.VersionTLS13}
	classic := base.Clone()
	classic.CurvePreferences = []origtls.CurveID{origtls.X25519, origtls.CurveP256}
	noALPN := base.Clone()
	noALPN.NextProtos = nil
	return [][]byte{
		quicClientHello(tb, base),
		quicClientHello(tb, classic),
		quicClientHello(tb, noALPN),
	}
}

// recordQUICHello hands hello, as the Initial CRYPTO stream, to the QUIC
// server's crypto/tls configuration, and returns the hello it recorded, if
// it recorded one.
func recordQUICHello(t *testing.T, getCert func(*tls.ClientHelloInfo) (*tls.Certificate, error), hello []byte) *quicHello {
	rec := newHelloRecorder()
	q := origtls.QUICServer(&origtls.QUICConfig{TLSConfig: quicTLSConfig(getCert, rec)})
	defer q.Close()
	if err := q.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	drain := func() {
		for e := q.NextEvent(); e.Kind != origtls.QUICNoEvent; e = q.NextEvent() {
			if e.Kind == origtls.QUICTransportParametersRequired {
				q.SetTransportParameters(nil)
			}
		}
	}
	drain()
	err := q.HandleData(origtls.QUICEncryptionLevelInitial, hello)
	drain()
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("handling the hello took %s", d)
	}
	n, size := rec.len()
	if n > 1 || size > quicHelloMaxSize {
		t.Fatalf("one hello left the recorder holding %d hellos, %d bytes", n, size)
	}
	if n == 0 || err != nil {
		return nil
	}
	key, err := helloKey(q.ConnectionState())
	if err != nil {
		t.Fatalf("a hello was recorded, but its key can't be made: %s", err)
	}
	h, ok := rec.take(key)
	if !ok {
		t.Fatalf("the recorded hello isn't under its connection's key")
	}
	for _, l := range []int{len(h.CipherSuites), len(h.SupportedCurves), len(h.SignatureSchemes), len(h.SupportedVersions), len(h.Extensions)} {
		if l > quicHelloListMax {
			t.Fatalf("a recorded hello list has %d entries, over %d", l, quicHelloListMax)
		}
	}
	return h
}

// TestQUICHelloFuzzSeedsRecord checks that FuzzQUICHello's seeds, but the
// last, which offers no ALPN, get as far as a recorded hello.
func TestQUICHelloFuzzSeedsRecord(t *testing.T) {
	getCert := fuzzCert(t)
	for i, s := range quicHelloSeeds(t)[:2] {
		if recordQUICHello(t, getCert, s) == nil {
			t.Errorf("seed %d: no hello recorded", i)
		}
	}
}

// FuzzQUICHello hands hello, as the Initial CRYPTO stream, to the QUIC
// server's crypto/tls configuration, and rates and renders whatever hello it
// records, as the HTTP/3 server would for the connection.
func FuzzQUICHello(f *testing.F) {
	getCert := fuzzCert(f)
	index = loadIndex()
	for _, s := range quicHelloSeeds(f) {
		f.Add(s)
	}
	now := time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)
	f.Fuzz(func(t *testing.T, hello []byte) {
		h := recordQUICHello(t, getCert, hello)
		if h == nil {
			return
		}
		d := pullQUICClientInfo(h, now)
		if d.TLSVersion != "TLS 1.3" {
			t.Errorf("a QUIC handshake recorded TLS version %q", d.TLSVersion)
		}
		if _, err := json.Marshal(d); err != nil {
			t.Fatalf("json.Marshal: %s", err)
		}
		if _, _, _, err := renderHTML(httptest.NewRequest("GET", "/", nil), d); err != nil {
			t.Fatalf("renderHTML: %s", err)
		}
	})
}

// FuzzHelloRecorder runs a program of puts, takes and clock steps against a
// small recorder, with keys and hello sizes the program picks, and checks
// its caps and its accounting after every step.
func FuzzHelloRecorder(f *testing.F) {
	f.Add([]byte{0, 1, 0, 0, 1, 2, 0, 1, 1, 1})
	f.Add(bytes.Repeat([]byte{0, 3, 200, 0}, 40))
	f.Add([]byte{0, 1, 5, 2, 15, 1, 1})
	f.Fuzz(func(t *testing.T, prog []byte) {
		now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		r := newHelloRecorder()
		r.now = func() time.Time { return now }
		r.maxEntries = 8
		r.maxBytes = 2048
		r.ttl = 10 * time.Second
		live := make(map[string]*quicHello) // what a take may return
		for len(prog) >= 2 {
			op, arg := prog[0], prog[1]
			prog = prog[2:]
			switch op % 3 {
			case 0: // put: key of arg%8 bytes of arg, hello sized by the next byte
				var n byte
				if len(prog) > 0 {
					n, prog = prog[0], prog[1:]
				}
				key := bytes.Repeat([]byte{arg}, int(arg%8))
				h := &quicHello{CipherSuites: make([]uint16, int(n)*4)}
				err := r.put(key, h)
				if err == errQUICHelloBig {
					if len(key)+h.size() <= r.maxBytes {
						t.Fatalf("put of %d bytes refused under a %d byte cap", len(key)+h.size(), r.maxBytes)
					}
				} else if err != nil {
					t.Fatalf("put: %s", err)
				} else {
					live[string(key)] = h
				}
			case 1: // take
				key := bytes.Repeat([]byte{arg}, int(arg%8))
				h, ok := r.take(key)
				if ok {
					if live[string(key)] != h {
						t.Fatalf("take of %x returned a hello put under another key", key)
					}
					delete(live, string(key))
				}
			case 2: // the clock steps by arg tenths of a second
				now = now.Add(time.Duration(arg) * 100 * time.Millisecond)
			}

			r.mu.Lock()
			n, b := r.order.Len(), r.bytes
			if len(r.hellos) != n {
				t.Fatalf("the map holds %d hellos, the list %d", len(r.hellos), n)
			}
			sum := 0
			var last time.Time
			for e := r.order.Front(); e != nil; e = e.Next() {
				rh := e.Value.(*recordedHello)
				sum += rh.size
				if r.hellos[rh.key] != e {
					t.Fatalf("the map's entry for %x isn't its list element", rh.key)
				}
				if rh.at.Before(last) {
					t.Fatalf("the list is out of time order")
				}
				last = rh.at
			}
			r.mu.Unlock()
			if n > r.maxEntries || b > r.maxBytes || b != sum || b < 0 {
				t.Fatalf("%d hellos and %d bytes held (they sum to %d); caps %d and %d", n, b, sum, r.maxEntries, r.maxBytes)
			}
		}
	})
}
