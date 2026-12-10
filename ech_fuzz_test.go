package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"golang.org/x/crypto/cryptobyte"

	"github.com/jmhodges/howsmyssl/echkeys"
	tls "github.com/jmhodges/howsmyssl/tls1274"
)

// The fuzz tests here send the server ClientHellos with an
// encrypted_client_hello extension, the bytes a stranger controls once the
// server has ECH keys. Each runs the fork's real server handshake over a
// scripted connection, so every input runs to its end in one goroutine and
// a hang shows up as a slow input instead of a stuck test.

// echFuzzSetup is the server config, its ECH key and that key's config ID,
// made once per fuzz test.
type echFuzzSetup struct {
	conf     *tls.Config
	key      tls.EncryptedClientHelloKey
	configID uint8
}

func newECHFuzzSetup(tb testing.TB) *echFuzzSetup {
	tb.Helper()
	keyFile, _, err := echkeys.Generate("public.example.com")
	if err != nil {
		tb.Fatalf("echkeys.Generate: %s", err)
	}
	keys, err := echkeys.Parse(keyFile)
	if err != nil {
		tb.Fatalf("echkeys.Parse: %s", err)
	}
	conf := serverConf.Clone()
	conf.EncryptedClientHelloKeys = keys
	return &echFuzzSetup{conf: conf, key: keys[0], configID: keys[0].Config[4]}
}

// echFuzzSuites are the HPKE suites that echkeys.Generate puts in its
// ECHConfig, as (KDF, AEAD) pairs.
var echFuzzSuites = [][2]uint16{
	{hpke.HKDFSHA256().ID(), hpke.AES128GCM().ID()},
	{hpke.HKDFSHA256().ID(), hpke.ChaCha20Poly1305().ID()},
}

// scriptConn is a net.Conn whose reads come from in, and then from what
// next returns for everything the server has written so far, once. Its
// writes are kept in out.
type scriptConn struct {
	in, out bytes.Buffer
	next    func(written []byte) []byte
}

func (c *scriptConn) Read(p []byte) (int, error) {
	if c.in.Len() == 0 && c.next != nil {
		next := c.next
		c.next = nil
		c.in.Write(next(c.out.Bytes()))
	}
	if c.in.Len() == 0 {
		return 0, io.EOF
	}
	return c.in.Read(p)
}

func (c *scriptConn) Write(p []byte) (int, error)        { return c.out.Write(p) }
func (c *scriptConn) Close() error                       { return nil }
func (c *scriptConn) LocalAddr() net.Addr                { return &net.TCPAddr{} }
func (c *scriptConn) RemoteAddr() net.Addr               { return &net.TCPAddr{} }
func (c *scriptConn) SetDeadline(t time.Time) error      { return nil }
func (c *scriptConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *scriptConn) SetWriteDeadline(t time.Time) error { return nil }

// runFuzzHandshake runs the server's handshake over conn, failing tb if it
// takes long enough to look like a hang or a CPU blow-up.
func runFuzzHandshake(tb testing.TB, conf *tls.Config, conn *scriptConn) *tls.Conn {
	tb.Helper()
	srv := tls.Server(conn, conf)
	start := time.Now()
	srv.Handshake()
	if d := time.Since(start); d > 2*time.Second {
		tb.Errorf("server handshake took %s", d)
	}
	return srv
}

// handshakeRecords splits msg into TLS handshake records.
func handshakeRecords(msg []byte) []byte {
	var out []byte
	for len(msg) > 0 {
		n := min(len(msg), 1<<14)
		out = append(out, 22, 3, 1)
		out = binary.BigEndian.AppendUint16(out, uint16(n))
		out = append(out, msg[:n]...)
		msg = msg[n:]
	}
	return out
}

// fuzzOuterHello builds a ClientHello message whose extensions are a usual
// TLS 1.3 set, then extra (raw extension bytes, appended as they are), then
// an encrypted_client_hello extension holding echExt. It returns the message
// and where in it echExt's last payloadLen bytes start.
func fuzzOuterHello(random, sessionID, extra, echExt []byte, payloadLen int) ([]byte, int) {
	var b cryptobyte.Builder
	b.AddUint8(1) // client_hello
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint16(tls.VersionTLS12)
		b.AddBytes(random)
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(sessionID) })
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint16(tls.TLS_AES_128_GCM_SHA256)
			b.AddUint16(tls.TLS_CHACHA20_POLY1305_SHA256)
		})
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint8(0) })
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			addFuzzBaseExtensions(b, "public.example.com", true)
			b.AddBytes(extra)
			b.AddUint16(echExtensionType)
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(echExt) })
		})
	})
	msg := b.BytesOrPanic()
	return msg, len(msg) - payloadLen
}

// addFuzzBaseExtensions adds server_name, supported_groups,
// signature_algorithms, supported_versions and, if withKeyShare, an X25519
// key_share.
func addFuzzBaseExtensions(b *cryptobyte.Builder, serverName string, withKeyShare bool) {
	b.AddUint16(0) // server_name
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint8(0)
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes([]byte(serverName)) })
		})
	})
	b.AddUint16(10) // supported_groups
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint16(uint16(tls.X25519))
			b.AddUint16(uint16(tls.CurveP256))
		})
	})
	b.AddUint16(13) // signature_algorithms
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint16(uint16(tls.ECDSAWithP256AndSHA256))
			b.AddUint16(uint16(tls.PSSWithSHA256))
			b.AddUint16(uint16(tls.PKCS1WithSHA256))
		})
	})
	b.AddUint16(43) // supported_versions
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint16(tls.VersionTLS13) })
	})
	if withKeyShare {
		b.AddUint16(51) // key_share
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
				b.AddUint16(uint16(tls.X25519))
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(fuzzX25519Share) })
			})
		})
	}
}

// fuzzX25519Share is a fixed, valid X25519 public key for key_share.
var fuzzX25519Share = func() []byte {
	k, err := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		panic(err)
	}
	return k.PublicKey().Bytes()
}()

// sealedOuterHello seals inner, an EncodedClientHelloInner, in an outer
// ClientHello's ECH extension. With enc nil (a second ClientHello after a
// HelloRetryRequest) it carries no encapsulated key.
func sealedOuterHello(sender *hpke.Sender, suite [2]uint16, configID uint8, enc, random, sessionID, extra, inner []byte) ([]byte, error) {
	payloadLen := len(inner) + 16
	if payloadLen > 0xffff {
		return nil, errors.New("inner too long")
	}
	var e cryptobyte.Builder
	e.AddUint8(0) // outer
	e.AddUint16(suite[0])
	e.AddUint16(suite[1])
	e.AddUint8(configID)
	e.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(enc) })
	e.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(make([]byte, payloadLen)) })
	ext, err := e.Bytes()
	if err != nil {
		return nil, err
	}
	hello, payloadAt := fuzzOuterHello(random, sessionID, extra, ext, payloadLen)
	sealed, err := sender.Seal(hello[4:], inner)
	if err != nil {
		return nil, err
	}
	copy(hello[payloadAt:], sealed)
	return hello, nil
}

// hrrRandom is the ServerHello random that marks a HelloRetryRequest, RFC
// 8446 Section 4.1.3.
var hrrRandom = []byte{
	0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
	0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
}

// isHRR says whether the server's first record is a HelloRetryRequest.
func isHRR(written []byte) bool {
	// record header (5), handshake header (4), legacy_version (2), random.
	return len(written) >= 5+4+2+32 && written[0] == 22 && written[5] == 2 &&
		bytes.Equal(written[11:43], hrrRandom)
}

// fuzzInner encodes an EncodedClientHelloInner with the given extensions,
// with the inner encrypted_client_hello extension first.
func fuzzInner(exts func(b *cryptobyte.Builder)) []byte {
	var b cryptobyte.Builder
	b.AddUint16(tls.VersionTLS12)
	b.AddBytes(bytes.Repeat([]byte{0x11}, 32))
	b.AddUint8(0) // empty legacy_session_id
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint16(tls.TLS_AES_128_GCM_SHA256)
		b.AddUint16(tls.TLS_AES_256_GCM_SHA384)
	})
	b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint8(0) })
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint16(echExtensionType)
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint8(1) })
		exts(b)
	})
	b.AddBytes(make([]byte, 8)) // padding
	return b.BytesOrPanic()
}

// outerExtensionsExt is an ech_outer_extensions extension naming types.
func outerExtensionsExt(b *cryptobyte.Builder, types ...uint16) {
	b.AddUint16(0xfd00)
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) {
			for _, t := range types {
				b.AddUint16(t)
			}
		})
	})
}

func addECHInnerSeeds(f *testing.F) {
	full := fuzzInner(func(b *cryptobyte.Builder) {
		addFuzzBaseExtensions(b, "localhost", true)
	})
	compressed := fuzzInner(func(b *cryptobyte.Builder) {
		b.AddUint16(0) // server_name
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
				b.AddUint8(0)
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes([]byte("localhost")) })
			})
		})
		outerExtensionsExt(b, 10, 13, 43, 51)
	})
	// No key_share: the server asks again, and the second inner has one.
	noShare := fuzzInner(func(b *cryptobyte.Builder) {
		addFuzzBaseExtensions(b, "localhost", false)
	})
	outOfOrder := fuzzInner(func(b *cryptobyte.Builder) {
		outerExtensionsExt(b, 51, 10)
	})
	padExt := []byte{0, 21, 0, 4, 0, 0, 0, 0} // padding extension, 4 bytes
	f.Add(full, []byte(nil), uint8(0), []byte(nil))
	f.Add(compressed, padExt, uint8(1), []byte(nil))
	f.Add(noShare, []byte(nil), uint8(0), full)
	f.Add(noShare, []byte(nil), uint8(1), compressed)
	f.Add(outOfOrder, []byte(nil), uint8(0), []byte(nil))
	f.Add([]byte{}, []byte(nil), uint8(0), []byte(nil))
}

// FuzzECHInnerHello sends the server an outer ClientHello whose ECH payload
// is inner, sealed to the server's ECH key, so the server always decrypts
// it and decodes and handshakes on what a stranger chose. If the server asks
// again (a HelloRetryRequest) and second isn't empty, the second ClientHello
// seals second the same way.
func FuzzECHInnerHello(f *testing.F) {
	s := newECHFuzzSetup(f)
	kem := hpke.DHKEM(ecdh.X25519())
	priv, err := kem.NewPrivateKey(s.key.PrivateKey)
	if err != nil {
		f.Fatal(err)
	}
	pub := priv.PublicKey()
	info := append([]byte("tls ech\x00"), s.key.Config...)
	random := bytes.Repeat([]byte{0x22}, 32)
	sessionID := bytes.Repeat([]byte{0x33}, 32)

	addECHInnerSeeds(f)
	f.Fuzz(func(t *testing.T, inner, outerExtra []byte, suiteIdx uint8, second []byte) {
		suite := echFuzzSuites[int(suiteIdx)%len(echFuzzSuites)]
		kdf, err := hpke.NewKDF(suite[0])
		if err != nil {
			t.Fatal(err)
		}
		aead, err := hpke.NewAEAD(suite[1])
		if err != nil {
			t.Fatal(err)
		}
		enc, sender, err := hpke.NewSender(pub, kdf, aead, info)
		if err != nil {
			t.Fatal(err)
		}
		hello, err := sealedOuterHello(sender, suite, s.configID, enc, random, sessionID, outerExtra, inner)
		if err != nil || len(hello) > 0xffff {
			return
		}
		conn := &scriptConn{}
		conn.in.Write(handshakeRecords(hello))
		if len(second) > 0 {
			conn.next = func(written []byte) []byte {
				if !isHRR(written) {
					return nil
				}
				hello2, err := sealedOuterHello(sender, suite, s.configID, nil, random, sessionID, outerExtra, second)
				if err != nil {
					return nil
				}
				// A middlebox-compatible change_cipher_spec, then the hello.
				return append([]byte{20, 3, 3, 0, 1, 1}, handshakeRecords(hello2)...)
			}
		}
		runFuzzHandshake(t, s.conf, conn)
	})
}

// FuzzECHOuterExtension sends the server an outer ClientHello whose
// encrypted_client_hello extension holds ext as it is: the parsing of the
// extension, and the HPKE setup on a stranger's encapsulated key and suite.
func FuzzECHOuterExtension(f *testing.F) {
	s := newECHFuzzSetup(f)
	random := bytes.Repeat([]byte{0x22}, 32)
	sessionID := bytes.Repeat([]byte{0x33}, 32)

	ext := func(typ uint8, kdf, aead uint16, id uint8, enc, payload []byte) []byte {
		var b cryptobyte.Builder
		b.AddUint8(typ)
		b.AddUint16(kdf)
		b.AddUint16(aead)
		b.AddUint8(id)
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(enc) })
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(payload) })
		return b.BytesOrPanic()
	}
	f.Add([]byte{1})
	f.Add([]byte{})
	f.Add([]byte{0})
	f.Add(ext(0, 1, 1, s.configID, fuzzX25519Share, make([]byte, 64)))
	f.Add(ext(0, 1, 3, s.configID^1, fuzzX25519Share, make([]byte, 17)))
	f.Add(ext(0, 2, 2, s.configID, make([]byte, 65), nil))
	f.Add(ext(0, 1, 0xffff, s.configID, make([]byte, 32), make([]byte, 16)))
	f.Fuzz(func(t *testing.T, ext []byte) {
		if len(ext) > 0xff00 {
			return
		}
		hello, _ := fuzzOuterHello(random, sessionID, nil, ext, 0)
		conn := &scriptConn{}
		conn.in.Write(handshakeRecords(hello))
		runFuzzHandshake(t, s.conf, conn)
	})
}

// TestECHFuzzHarnessAccepts checks that the fuzz harness's seeds reach what
// they are meant to: a sealed, whole inner hello is accepted, and one with
// no key share gets a HelloRetryRequest and is then accepted.
func TestECHFuzzHarnessAccepts(t *testing.T) {
	s := newECHFuzzSetup(t)
	kem := hpke.DHKEM(ecdh.X25519())
	priv, err := kem.NewPrivateKey(s.key.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	info := append([]byte("tls ech\x00"), s.key.Config...)
	full := fuzzInner(func(b *cryptobyte.Builder) { addFuzzBaseExtensions(b, "localhost", true) })
	noShare := fuzzInner(func(b *cryptobyte.Builder) { addFuzzBaseExtensions(b, "localhost", false) })

	for _, tc := range []struct {
		name          string
		first, second []byte
	}{
		{"whole inner", full, nil},
		{"retry", noShare, full},
	} {
		t.Run(tc.name, func(t *testing.T) {
			suite := echFuzzSuites[0]
			kdf, _ := hpke.NewKDF(suite[0])
			aead, _ := hpke.NewAEAD(suite[1])
			enc, sender, err := hpke.NewSender(priv.PublicKey(), kdf, aead, info)
			if err != nil {
				t.Fatal(err)
			}
			random := bytes.Repeat([]byte{0x22}, 32)
			sessionID := bytes.Repeat([]byte{0x33}, 32)
			hello, err := sealedOuterHello(sender, suite, s.configID, enc, random, sessionID, nil, tc.first)
			if err != nil {
				t.Fatal(err)
			}
			conn := &scriptConn{}
			conn.in.Write(handshakeRecords(hello))
			sawHRR := false
			conn.next = func(written []byte) []byte {
				sawHRR = isHRR(written)
				if !sawHRR || tc.second == nil {
					return nil
				}
				hello2, err := sealedOuterHello(sender, suite, s.configID, nil, random, sessionID, nil, tc.second)
				if err != nil {
					t.Fatal(err)
				}
				return append([]byte{20, 3, 3, 0, 1, 1}, handshakeRecords(hello2)...)
			}
			srv := runFuzzHandshake(t, s.conf, conn)
			if !srv.ConnectionState().ECHAccepted {
				t.Errorf("ECH not accepted")
			}
			if sawHRR != (tc.second != nil) {
				t.Errorf("saw a HelloRetryRequest: %v, want %v", sawHRR, tc.second != nil)
			}
		})
	}
}

// FuzzECHKeyFile reads a key file with echkeys.Parse, which the operator,
// not a client, writes. A file Parse accepts must give keys the server can
// use on a stranger's ECH offer, and AddKey must put one more key in front
// of it.
func FuzzECHKeyFile(f *testing.F) {
	one, _, err := echkeys.Generate("public.example.com")
	if err != nil {
		f.Fatal(err)
	}
	two, _, err := echkeys.AddKey(one, "new.example.com")
	if err != nil {
		f.Fatal(err)
	}
	f.Add(one)
	f.Add(two)
	f.Add([]byte("-----BEGIN ECHCONFIG-----\nAAA=\n-----END ECHCONFIG-----\n"))
	f.Add([]byte{})

	random := bytes.Repeat([]byte{0x22}, 32)
	sessionID := bytes.Repeat([]byte{0x33}, 32)
	f.Fuzz(func(t *testing.T, data []byte) {
		keys, err := echkeys.Parse(data)
		if err != nil {
			return
		}
		conf := serverConf.Clone()
		conf.EncryptedClientHelloKeys = keys
		// An outer ECH offer for whatever config ID: the server must get
		// through every key's config to try it, which fails on a config
		// or private key it can't use.
		var e cryptobyte.Builder
		e.AddUint8(0)
		e.AddUint16(hpke.HKDFSHA256().ID())
		e.AddUint16(hpke.AES128GCM().ID())
		e.AddUint8(keys[0].Config[4])
		e.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(fuzzX25519Share) })
		e.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(make([]byte, 32)) })
		hello, _ := fuzzOuterHello(random, sessionID, nil, e.BytesOrPanic(), 0)
		conn := &scriptConn{}
		conn.in.Write(handshakeRecords(hello))
		srv := tls.Server(conn, conf)
		if err := srv.Handshake(); err != nil && bytes.Contains([]byte(err.Error()), []byte("EncryptedClientHelloKey")) {
			t.Fatalf("echkeys.Parse accepted keys the server can't use: %s", err)
		}

		newFile, _, err := echkeys.AddKey(data, "new.example.com")
		if err != nil {
			if err.Error() == "every config ID is in use" {
				return
			}
			t.Fatalf("AddKey on a file Parse accepts: %s", err)
		}
		newKeys, err := echkeys.Parse(newFile)
		if err != nil {
			t.Fatalf("Parse of AddKey's file: %s", err)
		}
		if len(newKeys) != len(keys)+1 {
			t.Fatalf("AddKey's file has %d keys, want %d", len(newKeys), len(keys)+1)
		}
		for i, k := range newKeys {
			if k.SendAsRetry != (i == 0) {
				t.Errorf("key %d: SendAsRetry = %v", i, k.SendAsRetry)
			}
		}
	})
}
