package main

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"expvar"
	"fmt"
	"hash"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jmhodges/howsmyssl/howhttp"
	tls "github.com/jmhodges/howsmyssl/tls1274"
)

// OpenSSL's TLS 1.0 clients mitigate BEAST with an empty application data
// record before each real one, where browsers send a 1-byte record. The fork
// counts both as the 1/n-1 split. Go's and zcrypto's clients never write an
// empty record, so this test writes the client's records itself after the
// handshake: an empty record, then the 256 bytes that connect sends.
func TestBEASTEmptyFirstRecordIsSplitting(t *testing.T) {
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
	if _, err := raw.Write(append(w.seal(1, nil), w.seal(2, sent)...)); err != nil {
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
	ci := pullClientInfo(r.conn, preCutover)
	if !ci.AbleToDetectNMinusOneSplitting {
		t.Errorf("AbleToDetectNMinusOneSplitting: want true, got false")
	}
	if ci.BEASTVuln {
		t.Errorf("BEASTVuln: want false for an empty first record, got true")
	}
	if ci.Rating != bad {
		t.Errorf("Rating: want %s (TLS 1.0), got %s", bad, ci.Rating)
	}
}

// recordingConn keeps every byte read and written through it.
type recordingConn struct {
	net.Conn
	mu      sync.Mutex
	read    bytes.Buffer
	written bytes.Buffer
}

func (c *recordingConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.mu.Lock()
	c.read.Write(b[:n])
	c.mu.Unlock()
	return n, err
}

func (c *recordingConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.mu.Lock()
	c.written.Write(b[:n])
	c.mu.Unlock()
	return n, err
}

func (c *recordingConn) readBytes() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return bytes.Clone(c.read.Bytes())
}

func (c *recordingConn) writtenBytes() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return bytes.Clone(c.written.Bytes())
}

// tls10ClientWriter seals client records for TLS_RSA_WITH_AES_128_CBC_SHA at
// TLS 1.0 (RFC 2246): HMAC-SHA1 over the sequence number and record header,
// then CBC with the last ciphertext block as the next IV.
type tls10ClientWriter struct {
	macKey []byte
	block  cipher.Block
	iv     []byte
}

func newTLS10ClientWriter(keyLog string, fromServer, fromClient []byte) (*tls10ClientWriter, error) {
	var clientRandom, master []byte
	sc := bufio.NewScanner(strings.NewReader(keyLog))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 3 && f[0] == "CLIENT_RANDOM" {
			clientRandom, _ = hex.DecodeString(f[1])
			master, _ = hex.DecodeString(f[2])
		}
	}
	if len(clientRandom) != 32 || len(master) != 48 {
		return nil, fmt.Errorf("no CLIENT_RANDOM line in the key log %q", keyLog)
	}
	// The server's first record starts with its ServerHello: record header
	// (5), handshake header (4), version (2), then the 32-byte random.
	if len(fromServer) < 43 || fromServer[0] != 22 || fromServer[5] != 2 {
		return nil, fmt.Errorf("the server's first record isn't a ServerHello")
	}
	serverRandom := fromServer[11:43]
	// The client's last record of the handshake is its Finished, and its
	// last ciphertext block is the IV of the next record.
	if len(fromClient) < 16 {
		return nil, fmt.Errorf("the client wrote too little")
	}
	iv := bytes.Clone(fromClient[len(fromClient)-16:])

	seed := append(bytes.Clone(serverRandom), clientRandom...)
	kb := prf10(master, "key expansion", seed, 2*sha1.Size+2*16)
	block, err := aes.NewCipher(kb[2*sha1.Size : 2*sha1.Size+16])
	if err != nil {
		return nil, err
	}
	return &tls10ClientWriter{macKey: kb[:sha1.Size], block: block, iv: iv}, nil
}

func (w *tls10ClientWriter) seal(seq uint64, payload []byte) []byte {
	hdr := []byte{23, 3, 1, 0, 0}
	binary.BigEndian.PutUint16(hdr[3:], uint16(len(payload)))
	mac := hmac.New(sha1.New, w.macKey)
	binary.Write(mac, binary.BigEndian, seq)
	mac.Write(hdr)
	mac.Write(payload)
	pt := append(bytes.Clone(payload), mac.Sum(nil)...)
	pad := 16 - (len(pt)+1)%16
	if pad == 16 {
		pad = 0
	}
	for range pad + 1 {
		pt = append(pt, byte(pad))
	}
	ct := make([]byte, len(pt))
	cipher.NewCBCEncrypter(w.block, w.iv).CryptBlocks(ct, pt)
	w.iv = bytes.Clone(ct[len(ct)-16:])
	binary.BigEndian.PutUint16(hdr[3:], uint16(len(ct)))
	return append(hdr, ct...)
}

// prf10 is the TLS 1.0 and 1.1 PRF: P_MD5 over the secret's first half XOR
// P_SHA1 over its second half (RFC 2246, section 5).
func prf10(secret []byte, label string, seed []byte, n int) []byte {
	half := (len(secret) + 1) / 2
	ls := append([]byte(label), seed...)
	out := pHash(md5.New, secret[:half], ls, n)
	for i, b := range pHash(sha1.New, secret[len(secret)-half:], ls, n) {
		out[i] ^= b
	}
	return out
}

func pHash(h func() hash.Hash, secret, seed []byte, n int) []byte {
	var out []byte
	a := seed
	for len(out) < n {
		m := hmac.New(h, secret)
		m.Write(a)
		a = m.Sum(nil)
		m = hmac.New(h, secret)
		m.Write(a)
		m.Write(seed)
		out = append(out, m.Sum(nil)...)
	}
	return out[:n]
}
