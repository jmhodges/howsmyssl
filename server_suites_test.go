package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"

	tls "github.com/jmhodges/howsmyssl/tls1274"
)

// The server lists old and weak cipher suites on purpose: a client that has
// nothing better must still be able to connect, or it can't be told what is
// wrong with it. Each suite of that list is one that a client can finish a
// handshake with, and taking a suite off the list would turn those clients
// away without a word. The development certificate has an RSA key, so the
// other tests never use the ECDSA half of the list.

// serverSuiteHandshake finishes a handshake with conf as a client held to
// clientConf, over an in-memory connection, and returns the server's state.
func serverSuiteHandshake(t *testing.T, conf, clientConf *tls.Config) (tls.ConnectionState, error) {
	t.Helper()
	cc, sc := net.Pipe()
	defer cc.Close()
	defer sc.Close()
	deadline := time.Now().Add(10 * time.Second)
	cc.SetDeadline(deadline)
	sc.SetDeadline(deadline)
	server := tls.Server(sc, conf)
	errCh := make(chan error, 1)
	go func() { errCh <- server.Handshake() }()
	client := tls.Client(cc, clientConf)
	clientErr := client.Handshake()
	if clientErr != nil {
		cc.Close()
	}
	serverErr := <-errCh
	if clientErr != nil {
		return tls.ConnectionState{}, clientErr
	}
	if serverErr != nil {
		return tls.ConnectionState{}, serverErr
	}
	return server.ConnectionState(), nil
}

func TestServerFinishesWithEverySuiteItLists(t *testing.T) {
	rsaRoots := x509.NewCertPool()
	rsaRoots.AddCert(rootCA)

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %s", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "localhost"},
		DNSNames:              []string{"localhost"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %s", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %s", err)
	}
	ecdsaCert := &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
	ecdsaRoots := x509.NewCertPool()
	ecdsaRoots.AddCert(leaf)
	// The server's own settings, with nothing changed but the certificate.
	ecdsaConf := serverConf.Clone()
	ecdsaConf.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return ecdsaCert, nil }

	tests := []struct {
		name  string
		suite uint16
		conf  *tls.Config
		roots *x509.CertPool
	}{
		{"TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305", 0xCCA8, serverConf, rsaRoots},
		{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", 0xC02F, serverConf, rsaRoots},
		{"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", 0xC030, serverConf, rsaRoots},
		{"TLS_ECDHE_RSA_WITH_RC4_128_SHA", 0xC011, serverConf, rsaRoots},
		{"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", 0xC013, serverConf, rsaRoots},
		{"TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", 0xC014, serverConf, rsaRoots},
		{"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", 0xC027, serverConf, rsaRoots},
		{"TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA", 0xC012, serverConf, rsaRoots},
		{"TLS_RSA_WITH_AES_128_GCM_SHA256", 0x009C, serverConf, rsaRoots},
		{"TLS_RSA_WITH_AES_256_GCM_SHA384", 0x009D, serverConf, rsaRoots},
		{"TLS_RSA_WITH_RC4_128_SHA", 0x0005, serverConf, rsaRoots},
		{"TLS_RSA_WITH_AES_128_CBC_SHA", 0x002F, serverConf, rsaRoots},
		{"TLS_RSA_WITH_AES_128_CBC_SHA256", 0x003C, serverConf, rsaRoots},
		{"TLS_RSA_WITH_AES_256_CBC_SHA", 0x0035, serverConf, rsaRoots},
		{"TLS_RSA_WITH_3DES_EDE_CBC_SHA", 0x000A, serverConf, rsaRoots},

		{"TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305", 0xCCA9, ecdsaConf, ecdsaRoots},
		{"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", 0xC02B, ecdsaConf, ecdsaRoots},
		{"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", 0xC02C, ecdsaConf, ecdsaRoots},
		{"TLS_ECDHE_ECDSA_WITH_RC4_128_SHA", 0xC007, ecdsaConf, ecdsaRoots},
		{"TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", 0xC009, ecdsaConf, ecdsaRoots},
		{"TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", 0xC023, ecdsaConf, ecdsaRoots},
		{"TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", 0xC00A, ecdsaConf, ecdsaRoots},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			st, err := serverSuiteHandshake(t, tc.conf, &tls.Config{
				ServerName:   "localhost",
				RootCAs:      tc.roots,
				MinVersion:   tls.VersionTLS12,
				MaxVersion:   tls.VersionTLS12,
				CipherSuites: []uint16{tc.suite},
			})
			if err != nil {
				t.Fatalf("a client with only %s (%#04x) couldn't connect: %s", tc.name, tc.suite, err)
			}
			if st.CipherSuite != tc.suite {
				t.Errorf("negotiated suite: want %#04x, got %#04x", tc.suite, st.CipherSuite)
			}
			if st.Version != tls.VersionTLS12 {
				t.Errorf("negotiated version: want TLS 1.2 (%#04x), got %#04x", tls.VersionTLS12, st.Version)
			}
		})
	}
}

// At TLS 1.0 the server takes a plain-RSA CBC suite when the client lists one,
// ahead of its own first choice, since that is the only kind of connection on
// which it can see whether the client splits its records against BEAST. That
// is for TLS 1.0 alone: TLS 1.1 fixed BEAST, and a TLS 1.1 client gets the
// forward-secret suite the server would pick anyway.
func TestServerPicksPlainRSACBCSuiteOnlyAtTLS10(t *testing.T) {
	roots := x509.NewCertPool()
	roots.AddCert(rootCA)
	tests := []struct {
		name    string
		version uint16
		want    uint16
	}{
		{"TLS 1.0", tls.VersionTLS10, 0x002F}, // TLS_RSA_WITH_AES_128_CBC_SHA
		{"TLS 1.1", tls.VersionTLS11, 0xC013}, // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			st, err := serverSuiteHandshake(t, serverConf, &tls.Config{
				ServerName: "localhost",
				RootCAs:    roots,
				MinVersion: tc.version,
				MaxVersion: tc.version,
				CipherSuites: []uint16{
					0xC013, // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
					0x002F, // TLS_RSA_WITH_AES_128_CBC_SHA
				},
			})
			if err != nil {
				t.Fatalf("handshake: %s", err)
			}
			if st.Version != tc.version {
				t.Fatalf("negotiated version: want %#04x, got %#04x", tc.version, st.Version)
			}
			if st.CipherSuite != tc.want {
				t.Errorf("negotiated suite: want %#04x, got %#04x", tc.want, st.CipherSuite)
			}
		})
	}
}
