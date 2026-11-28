package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	origtls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"math/big"
	"net"
	"net/http/httptest"
	"testing"
	"time"

	tls "github.com/jmhodges/howsmyssl/tls1274"
	"golang.org/x/net/quic"
)

// The fuzz tests here feed what a stranger sends a QUIC server to the code
// that records and rates its hello: first the ClientHello alone, through
// crypto/tls's QUIC API, then whole Initial packets through a real QUIC
// endpoint. FuzzHelloRecorder works the store the hellos wait in.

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

// QUIC version 1 Initial packet protection, RFC 9001 Section 5, for the
// client's side: enough to send a server Initial packets of our own making.

var quicV1InitialSalt = []byte{
	0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
	0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
}

func hkdfExpandLabel(secret []byte, label string, n int) []byte {
	info := binary.BigEndian.AppendUint16(nil, uint16(n))
	info = append(info, byte(len("tls13 ")+len(label)))
	info = append(info, "tls13 "+label...)
	info = append(info, 0)
	out, err := hkdf.Expand(sha256.New, secret, string(info), n)
	if err != nil {
		panic(err)
	}
	return out
}

type initialSealer struct {
	aead cipher.AEAD
	iv   []byte
	hp   cipher.Block
}

func newInitialSealer(dcid []byte) *initialSealer {
	initial, err := hkdf.Extract(sha256.New, dcid, quicV1InitialSalt)
	if err != nil {
		panic(err)
	}
	secret := hkdfExpandLabel(initial, "client in", 32)
	block, err := aes.NewCipher(hkdfExpandLabel(secret, "quic key", 16))
	if err != nil {
		panic(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	hp, err := aes.NewCipher(hkdfExpandLabel(secret, "quic hp", 16))
	if err != nil {
		panic(err)
	}
	return &initialSealer{aead: aead, iv: hkdfExpandLabel(secret, "quic iv", 12), hp: hp}
}

func appendQUICVarint(b []byte, v uint64) []byte {
	switch {
	case v < 1<<6:
		return append(b, byte(v))
	case v < 1<<14:
		return binary.BigEndian.AppendUint16(b, uint16(v)|0x4000)
	case v < 1<<30:
		return binary.BigEndian.AppendUint32(b, uint32(v)|0x80000000)
	}
	return binary.BigEndian.AppendUint64(b, v|0xc000000000000000)
}

// packet seals payload, a run of QUIC frames, as a client Initial packet
// with packet number pn, padded with PADDING frames to the 1200 bytes a
// client's first datagram must reach.
func (s *initialSealer) packet(dcid, scid []byte, pn uint32, payload []byte) []byte {
	const pnLen = 4
	payload = bytes.Clone(payload)
	for {
		// header ~ 1+4+1+len(dcid)+1+len(scid)+1+2+pnLen, then payload and tag.
		if 7+len(dcid)+len(scid)+2+pnLen+len(payload)+16 >= 1200 {
			break
		}
		payload = append(payload, 0)
	}
	hdr := []byte{0xc0 | (pnLen - 1)}
	hdr = binary.BigEndian.AppendUint32(hdr, 1)
	hdr = append(hdr, byte(len(dcid)))
	hdr = append(hdr, dcid...)
	hdr = append(hdr, byte(len(scid)))
	hdr = append(hdr, scid...)
	hdr = append(hdr, 0) // no token
	length := uint64(pnLen + len(payload) + 16)
	if length < 1<<14 {
		hdr = binary.BigEndian.AppendUint16(hdr, uint16(length)|0x4000)
	} else {
		hdr = binary.BigEndian.AppendUint32(hdr, uint32(length)|0x80000000)
	}
	pnAt := len(hdr)
	hdr = binary.BigEndian.AppendUint32(hdr, pn)

	nonce := bytes.Clone(s.iv)
	for i := range 8 {
		nonce[len(nonce)-1-i] ^= byte(uint64(pn) >> (8 * i))
	}
	pkt := s.aead.Seal(hdr, nonce, payload, hdr)
	var mask [16]byte
	s.hp.Encrypt(mask[:], pkt[pnAt+4:pnAt+4+16])
	pkt[0] ^= mask[0] & 0x0f
	for i := range pnLen {
		pkt[pnAt+i] ^= mask[1+i]
	}
	return pkt
}

// cryptoFrame is a CRYPTO frame with data at offset off.
func cryptoFrame(off uint64, data []byte) []byte {
	b := appendQUICVarint([]byte{0x06}, off)
	b = appendQUICVarint(b, uint64(len(data)))
	return append(b, data...)
}

// maxFuzzFrames is the most frame bytes a fuzz Initial packet holds.
const maxFuzzFrames = 1400

// FuzzQUICInitialPackets sends a real QUIC endpoint, configured as
// listenQUIC configures it, up to three Initial packets whose frames the
// fuzzer picks, all for one new connection. The endpoint runs in other
// goroutines, so a panic there takes the whole fuzz process down, and a
// reply (or a short wait) after each input keeps crashes near their inputs.
func FuzzQUICInitialPackets(f *testing.F) {
	rec := newHelloRecorder()
	ep, err := quic.Listen("udp", "127.0.0.1:0", &quic.Config{
		TLSConfig:               quicTLSConfig(fuzzCert(f), rec),
		MaxBidiRemoteStreams:    16,
		MaxUniRemoteStreams:     8,
		MaxStreamReadBufferSize: 64 << 10,
		MaxConnReadBufferSize:   256 << 10,
		// Short, so the connections fuzzing starts don't pile up.
		HandshakeTimeout: time.Second,
		MaxIdleTimeout:   time.Second,
	})
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		ep.Close(ctx)
	})
	go func() {
		for {
			c, err := ep.Accept(context.Background())
			if err != nil {
				return
			}
			c.Abort(nil)
		}
	}()
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { udp.Close() })
	srvAddr := ep.LocalAddr()
	dst := &net.UDPAddr{IP: srvAddr.Addr().AsSlice(), Port: int(srvAddr.Port())}

	// A hello doesn't fit in one datagram the endpoint reads, so seeds
	// split each hello in two CRYPTO frames, one per packet.
	for _, h := range quicHelloSeeds(f)[:2] {
		cut := min(len(h)/2, 1000)
		a, b := cryptoFrame(0, h[:cut]), cryptoFrame(uint64(cut), h[cut:])
		f.Add(a, b, []byte(nil))
		f.Add(b, a, []byte(nil))
		// A PING and an ACK beside the first piece, and the first piece again.
		f.Add(append([]byte{0x01, 0x02, 0x00, 0x00, 0x00, 0x00}, a...), b, a)
	}
	f.Add([]byte{0x1c, 0x00, 0x00, 0x00}, []byte(nil), []byte(nil)) // CONNECTION_CLOSE

	buf := make([]byte, 2048)
	f.Fuzz(func(t *testing.T, p1, p2, p3 []byte) {
		// Each packet must fit in the 1472 bytes of a datagram that the
		// endpoint reads.
		if len(p1) > maxFuzzFrames || len(p2) > maxFuzzFrames || len(p3) > maxFuzzFrames {
			return
		}
		dcid := make([]byte, 8)
		rand.Read(dcid)
		scid := fuzzSCID
		s := newInitialSealer(dcid)
		for i, p := range [][]byte{p1, p2, p3} {
			if i > 0 && p == nil {
				break
			}
			if _, err := udp.WriteTo(s.packet(dcid, scid, uint32(i), p), dst); err != nil {
				t.Fatal(err)
			}
		}
		// Let the endpoint take the packets in before the next input.
		udp.SetReadDeadline(time.Now().Add(3 * time.Millisecond))
		for {
			if _, _, err := udp.ReadFrom(buf); err != nil {
				break
			}
		}
		if n, b := rec.len(); n > quicHelloMaxEntries || b > quicHelloMaxBytes {
			t.Fatalf("recorder over its caps: %d hellos, %d bytes", n, b)
		}
	})
}

// TestQUICInitialPacketsReachHandshake checks FuzzQUICInitialPackets's
// packet sealing: a real hello in one of its packets gets the server as far
// as recording the hello.
func TestQUICInitialPacketsReachHandshake(t *testing.T) {
	rec := newHelloRecorder()
	ep, err := quic.Listen("udp", "127.0.0.1:0", &quic.Config{TLSConfig: quicTLSConfig(fuzzCert(t), rec)})
	if err != nil {
		t.Fatal(err)
	}
	defer ep.Close(context.Background())
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	srvAddr := ep.LocalAddr()
	dst := &net.UDPAddr{IP: srvAddr.Addr().AsSlice(), Port: int(srvAddr.Port())}

	hello := quicHelloSeeds(t)[0]
	dcid, scid := []byte{1, 2, 3, 4, 5, 6, 7, 8}, fuzzSCID
	s := newInitialSealer(dcid)
	cut := min(len(hello)/2, 1000)
	for i, frames := range [][]byte{cryptoFrame(0, hello[:cut]), cryptoFrame(uint64(cut), hello[cut:])} {
		if len(frames) > maxFuzzFrames {
			t.Fatalf("packet %d holds %d bytes of frames, over %d", i, len(frames), maxFuzzFrames)
		}
		if _, err := udp.WriteTo(s.packet(dcid, scid, uint32(i), frames), dst); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if n, _ := rec.len(); n == 1 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("the server recorded no hello from a sealed Initial packet")
}
