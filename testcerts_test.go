package main

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	tls "github.com/jmhodges/howsmyssl/tls1274"
	ztls "github.com/zmap/zcrypto/tls"
	zx509 "github.com/zmap/zcrypto/x509"
)

// serverConf, rootCA and rootCAZtls are what the TLS tests serve and trust.
// They use the development certificate's keys and names from ./config, but
// TestMain re-signs both certificates with dates around the time the tests
// run. The committed certificates expire (the leaf on 2027-09-07, the CA in
// 2031), and the clients in the TLS tests check those dates, so serving the
// committed files would fail every TLS test from that day on.
//
// A test that starts its own server from files, with makeTLSConfig or the
// server's -cert flag, uses testCertPath, the re-signed leaf, with
// ./config/development_key.pem, and trusts rootCA.
var (
	serverConf   *tls.Config
	rootCA       *x509.Certificate
	rootCAZtls   *zx509.Certificate
	testCertPath string
)

// testCertLifetime is how long the re-signed certificates stay valid after
// TestMain starts. It only needs to outlast one run of the tests.
const testCertLifetime = 7 * 24 * time.Hour

func TestMain(m *testing.M) {
	os.Exit(runTests(m))
}

func runTests(m *testing.M) int {
	dir, err := os.MkdirTemp("", "howsmyssl-test-certs")
	if err != nil {
		log.Fatalf("MkdirTemp: %s", err)
	}
	defer os.RemoveAll(dir)

	// A failed setup returns instead of calling log.Fatalf, so that the
	// deferred RemoveAll still runs.
	if err := setupTestCerts(dir); err != nil {
		log.Printf("setting up the test certificates: %s", err)
		return 1
	}
	return m.Run()
}

// setupTestCerts sets serverConf, rootCA, rootCAZtls and testCertPath, and
// writes the re-signed leaf into dir.
func setupTestCerts(dir string) error {
	now := time.Now()
	caDER, leafDER, err := resignDevCerts("./config", now.Add(-time.Hour), now.Add(testCertLifetime))
	if err != nil {
		return fmt.Errorf("resignDevCerts: %w", err)
	}
	testCertPath = filepath.Join(dir, "development_cert.pem")
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	if err := os.WriteFile(testCertPath, leafPEM, 0644); err != nil {
		return err
	}
	// makeTLSConfig calls log.Fatalf if the pair doesn't load, so load it
	// here first and fail with an error instead.
	const keyPath = "./config/development_key.pem"
	if _, err := tls.LoadX509KeyPair(testCertPath, keyPath); err != nil {
		return err
	}
	serverConf = makeTLSConfig(testCertPath, keyPath)

	rootCA, err = x509.ParseCertificate(caDER)
	if err != nil {
		return fmt.Errorf("x509.ParseCertificate: %w", err)
	}
	zcerts, err := zx509.ParseCertificates(caDER)
	if err != nil {
		return fmt.Errorf("zx509.ParseCertificates: %w", err)
	}
	rootCAZtls = zcerts[0]
	return nil
}

// resignDevCerts returns DER copies of the development CA and leaf
// certificates in dir, valid from notBefore to notAfter. Each keeps its
// committed key, subject, names and usages: the CA signs itself again with
// development_ca_key.pem, and then signs the leaf.
func resignDevCerts(dir string, notBefore, notAfter time.Time) (caDER, leafDER []byte, err error) {
	caTmpl, err := readCert(filepath.Join(dir, "development_ca_cert.pem"))
	if err != nil {
		return nil, nil, err
	}
	leafTmpl, err := readCert(filepath.Join(dir, "development_cert.pem"))
	if err != nil {
		return nil, nil, err
	}
	caKey, err := readRSAKey(filepath.Join(dir, "development_ca_key.pem"))
	if err != nil {
		return nil, nil, err
	}

	caTmpl.NotBefore, caTmpl.NotAfter = notBefore, notAfter
	caDER, err = x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caTmpl.PublicKey, caKey)
	if err != nil {
		return nil, nil, fmt.Errorf("re-signing the development CA: %w", err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		return nil, nil, err
	}

	leafTmpl.NotBefore, leafTmpl.NotAfter = notBefore, notAfter
	leafDER, err = x509.CreateCertificate(rand.Reader, leafTmpl, ca, leafTmpl.PublicKey, caKey)
	if err != nil {
		return nil, nil, fmt.Errorf("re-signing the development certificate: %w", err)
	}
	return caDER, leafDER, nil
}

func readCert(path string) (*x509.Certificate, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(b)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("%s: no CERTIFICATE PEM block", path)
	}
	return x509.ParseCertificate(block.Bytes)
}

func readRSAKey(path string) (crypto.Signer, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(b)
	if block == nil || block.Type != "RSA PRIVATE KEY" {
		return nil, fmt.Errorf("%s: no RSA PRIVATE KEY PEM block", path)
	}
	return x509.ParsePKCS1PrivateKey(block.Bytes)
}

// TestServedCertIsDevCertResigned pins what TestMain serves: the committed
// development certificate's key, subject and names, signed by the committed
// CA's key, with dates that cover now and end no later than TestMain's
// re-signed copies do.
func TestServedCertIsDevCertResigned(t *testing.T) {
	served, err := serverConf.GetCertificate(&tls.ClientHelloInfo{ServerName: "localhost"})
	if err != nil {
		t.Fatalf("GetCertificate: %s", err)
	}
	leaf, err := x509.ParseCertificate(served.Certificate[0])
	if err != nil {
		t.Fatalf("ParseCertificate: %s", err)
	}
	committedLeaf, err := readCert("./config/development_cert.pem")
	if err != nil {
		t.Fatal(err)
	}
	committedCA, err := readCert("./config/development_ca_cert.pem")
	if err != nil {
		t.Fatal(err)
	}
	checkSame := func(what string, got, committed *x509.Certificate) {
		t.Helper()
		if !got.PublicKey.(interface{ Equal(crypto.PublicKey) bool }).Equal(committed.PublicKey) {
			t.Errorf("%s: public key differs from the committed certificate's", what)
		}
		if got.Subject.String() != committed.Subject.String() {
			t.Errorf("%s: subject %q, want %q", what, got.Subject, committed.Subject)
		}
		if fmt.Sprint(got.DNSNames, got.IPAddresses) != fmt.Sprint(committed.DNSNames, committed.IPAddresses) {
			t.Errorf("%s: names %v %v, want %v %v", what, got.DNSNames, got.IPAddresses, committed.DNSNames, committed.IPAddresses)
		}
		if got.KeyUsage != committed.KeyUsage || fmt.Sprint(got.ExtKeyUsage) != fmt.Sprint(committed.ExtKeyUsage) || got.IsCA != committed.IsCA {
			t.Errorf("%s: usages differ from the committed certificate's", what)
		}
		now := time.Now()
		if now.Before(got.NotBefore) || now.After(got.NotAfter) {
			t.Errorf("%s: valid %s to %s, which doesn't cover now (%s)", what, got.NotBefore, got.NotAfter, now)
		}
		// TestMain's copy expires testCertLifetime after it started. A later
		// expiry, like the committed file's, means the tests aren't serving
		// the re-signed copy, and would break once the committed one expires.
		if got.NotAfter.After(now.Add(testCertLifetime)) {
			t.Errorf("%s: expires %s, later than TestMain's re-signed copy can (%s); is the committed certificate (expiring %s) being served?", what, got.NotAfter, now.Add(testCertLifetime), committed.NotAfter)
		}
	}
	checkSame("served leaf", leaf, committedLeaf)
	checkSame("trusted CA", rootCA, committedCA)
	if err := leaf.CheckSignatureFrom(rootCA); err != nil {
		t.Errorf("served leaf isn't signed by the trusted CA: %s", err)
	}
	if !rootCAZtls.Equal(&zx509.Certificate{Raw: rootCA.Raw}) {
		t.Errorf("rootCAZtls and rootCA are different certificates")
	}
}

// TestTLSTestClientsStillRejectExpiredCerts makes sure that re-signing the
// development certificate didn't take date checks out of the TLS tests: the
// same client setup that connect and connectZtls use accepts the re-signed
// certificate and rejects one whose dates have passed.
func TestTLSTestClientsStillRejectExpiredCerts(t *testing.T) {
	// The expired leaf's dates overlap the trusted CA's (TestMain's start
	// minus an hour onward). zcrypto calls a chain whose dates never overlap
	// "never valid", not expired.
	now := time.Now()
	_, expiredDER, err := resignDevCerts("./config", now.Add(-3*time.Hour), now.Add(-time.Minute))
	if err != nil {
		t.Fatalf("resignDevCerts: %s", err)
	}
	served, err := serverConf.GetCertificate(&tls.ClientHelloInfo{ServerName: "localhost"})
	if err != nil {
		t.Fatalf("GetCertificate: %s", err)
	}
	expired := &tls.Certificate{Certificate: [][]byte{expiredDER}, PrivateKey: served.PrivateKey}

	for _, tc := range []struct {
		name        string
		cert        *tls.Certificate
		wantExpired bool
	}{
		{"current", served, false},
		{"expired", expired, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sconf := serverConf.Clone()
			sconf.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return tc.cert, nil }

			t.Run("tls1274", func(t *testing.T) {
				cconf := &tls.Config{ServerName: "localhost", RootCAs: x509.NewCertPool()}
				cconf.RootCAs.AddCert(rootCA)
				checkHandshake(t, sconf, func(c net.Conn) error { return tls.Client(c, cconf).Handshake() }, tc.wantExpired)
			})
			t.Run("zcrypto", func(t *testing.T) {
				cconf := &ztls.Config{ServerName: "localhost", RootCAs: zx509.NewCertPool()}
				cconf.RootCAs.AddCert(rootCAZtls)
				checkHandshake(t, sconf, func(c net.Conn) error { return ztls.Client(c, cconf).Handshake() }, tc.wantExpired)
			})
		})
	}
}

func checkHandshake(t *testing.T, sconf *tls.Config, clientHandshake func(net.Conn) error, wantExpired bool) {
	t.Helper()
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		// The server's error follows from the client's and isn't checked.
		tls.Server(server, sconf).Handshake()
		server.Close()
	}()
	err := clientHandshake(client)
	client.Close()
	<-serverDone

	if !wantExpired {
		if err != nil {
			t.Errorf("handshake with the re-signed certificate: %s", err)
		}
		return
	}
	var certErr x509.CertificateInvalidError
	var zcertErr zx509.CertificateInvalidError
	switch {
	case err == nil:
		t.Errorf("handshake with an expired certificate succeeded; want it rejected")
	case errors.As(err, &certErr) && certErr.Reason == x509.Expired:
	case errors.As(err, &zcertErr) && zcertErr.Reason == zx509.Expired:
	default:
		t.Errorf("handshake with an expired certificate: want an x509 expiry error, got %T: %s", err, err)
	}
}
