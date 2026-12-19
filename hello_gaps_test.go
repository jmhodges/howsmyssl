package main

import (
	"bytes"
	"crypto/x509"
	"expvar"
	"io"
	"net"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/jmhodges/howsmyssl/howhttp"
	tls "github.com/jmhodges/howsmyssl/tls1274"
)

// These tests hold two things that the TLS code hands to the report, and
// that the tests beside them left open.

// Only a first application data record of 0 or 1 bytes is the 1/n-1 split
// that mitigates BEAST. A TLS 1.0 client whose first record holds 2 bytes
// hasn't split, and is open to BEAST. TestBEASTEmptyFirstRecordIsSplitting
// writes the empty record, and Go's client the 1-byte one. zcrypto's client
// writes all 256 bytes at once, which leaves the line between 1 and 2 bytes
// to this test.
func TestBEASTTwoByteFirstRecordIsNotSplitting(t *testing.T) {
	tl, err := tls.Listen("tcp", "localhost:0", serverConf)
	if err != nil {
		t.Fatalf("Listen: %s", err)
	}
	li := howhttp.NewListener(tl, new(expvar.Map).Init())
	defer li.Close()

	const bytesLen = 256
	sent := bytes.Repeat([]byte("a"), bytesLen)
	type res struct {
		conn *tls.Conn
		recv []byte
		err  error
	}
	ch := make(chan res, 1)
	go func() {
		c, err := li.Accept()
		if err != nil {
			ch <- res{err: err}
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		b := make([]byte, bytesLen)
		_, err = io.ReadFull(c, b)
		ch <- res{conn: c.(*howhttp.Conn).Conn, recv: b, err: err}
	}()

	raw, err := net.DialTimeout("tcp", li.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("Dial: %s", err)
	}
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(5 * time.Second))
	rec := &recordingConn{Conn: raw}
	keyLog := new(bytes.Buffer)
	clientConf := &tls.Config{
		ServerName:   "localhost",
		MinVersion:   tls.VersionTLS10,
		MaxVersion:   tls.VersionTLS10,
		CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_CBC_SHA},
		KeyLogWriter: keyLog,
		RootCAs:      x509.NewCertPool(),
	}
	clientConf.RootCAs.AddCert(rootCA)
	c := tls.Client(rec, clientConf)
	if err := c.Handshake(); err != nil {
		t.Fatalf("Handshake: %s", err)
	}
	if c.ConnectionState().CipherSuite != tls.TLS_RSA_WITH_AES_128_CBC_SHA {
		t.Fatalf("CipherSuite: want TLS_RSA_WITH_AES_128_CBC_SHA, got %#04x", c.ConnectionState().CipherSuite)
	}

	w, err := newTLS10ClientWriter(keyLog.String(), rec.readBytes(), rec.writtenBytes())
	if err != nil {
		t.Fatal(err)
	}
	// The client's Finished was record 0 under the new keys.
	if _, err := raw.Write(append(w.seal(1, sent[:2]), w.seal(2, sent[2:])...)); err != nil {
		t.Fatalf("writing the records: %s", err)
	}

	var r res
	select {
	case r = <-ch:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for the server")
	}
	if r.err != nil {
		t.Fatalf("server: %s", r.err)
	}
	if !bytes.Equal(r.recv, sent) {
		t.Fatalf("server read %q, want %q", r.recv, sent)
	}
	ci := pullClientInfo(r.conn)
	if !ci.AbleToDetectNMinusOneSplitting {
		t.Errorf("AbleToDetectNMinusOneSplitting: want true, got false")
	}
	if !ci.BEASTVuln {
		t.Errorf("BEASTVuln: want true for a first record of 2 bytes, got false")
	}
}

// Every mode of a client's psk_key_exchange_modes reaches the report, not
// only the first. RFC 8701 has clients put a made-up mode in that list, and
// one that puts it first still takes session tickets by the mode after it.
// Go's client, the only one in the other tests that sends the extension,
// sends one mode.
func TestPSKModesAfterTheFirstReachTheReport(t *testing.T) {
	const (
		greaseMode = 0x0B // RFC 8701's first reserved mode
		dheKE      = 1    // psk_dhe_ke, RFC 8446 section 4.2.9
	)
	var exts []byte
	exts = append(exts, draftVersionExt(10, draftVersionU16Len(draftVersionU16s(draftVersionX25519MLKEM768)))...) // supported_groups
	exts = append(exts, draftVersionExt(13, draftVersionU16Len(draftVersionU16s(0x0804)))...)                     // signature_algorithms: rsa_pss_rsae_sha256
	exts = append(exts, draftVersionExt(43, draftVersionU8Len(draftVersionU16s(tls.VersionTLS13)))...)            // supported_versions
	exts = append(exts, draftVersionExt(45, draftVersionU8Len([]byte{greaseMode, dheKE}))...)                     // psk_key_exchange_modes
	c, err := tls.ConnFromClientHelloForTesting(draftVersionHello(t, tls.TLS_AES_128_GCM_SHA256, exts), tls.VersionTLS13)
	if err != nil {
		t.Fatal(err)
	}
	st := c.ConnectionState()
	if diff := cmp.Diff([]uint8{greaseMode, dheKE}, st.PSKModes); diff != "" {
		t.Errorf("PSKModes (-want +got):\n%s", diff)
	}
	if st.SessionTicketsSupported {
		t.Fatalf("SessionTicketsSupported: want false from a hello with no session_ticket extension, so that the modes alone decide, got true")
	}
	ci := clientInfoFromState(st)
	if !ci.SessionTicketsSupported {
		t.Errorf("session_ticket_supported: want true for a client whose second mode is psk_dhe_ke, got false")
	}
}
