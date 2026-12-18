package howhttp_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	origtls "crypto/tls"
	"crypto/x509"
	"errors"
	"expvar"
	"io"
	"math/big"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jmhodges/howsmyssl/howhttp"
	howhttptest "github.com/jmhodges/howsmyssl/howhttp/httptest"
	tls1274 "github.com/jmhodges/howsmyssl/tls1274"
)

var noopHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})

func TestServer_ShutdownBeforeServe(t *testing.T) {
	hs := howhttptest.NewUnstartedServer(noopHandler)
	t.Cleanup(func() { _ = hs.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := hs.Shutdown(ctx); err != nil {
		t.Errorf("Shutdown: %v", err)
	}

	done := make(chan error, 1)
	go func() { done <- hs.Serve() }()
	select {
	case err := <-done:
		if !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("Serve after Shutdown returned %v, want http.ErrServerClosed", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not return after Shutdown")
	}
}

func TestServer_CloseBeforeServe(t *testing.T) {
	hs := howhttptest.NewUnstartedServer(noopHandler)
	t.Cleanup(func() { _ = hs.Close() })

	if err := hs.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}

	done := make(chan error, 1)
	go func() { done <- hs.Serve() }()
	select {
	case err := <-done:
		if !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("Serve after Close returned %v, want http.ErrServerClosed", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not return after Close")
	}
}

func TestServer_DoubleShutdown(t *testing.T) {
	hs := howhttptest.NewUnstartedServer(noopHandler)
	t.Cleanup(func() { _ = hs.Close() })

	var wg sync.WaitGroup
	wg.Add(2)
	errs := make([]error, 2)
	for i := range errs {
		go func(i int) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			errs[i] = hs.Shutdown(ctx)
		}(i)
	}
	doneAll := make(chan struct{})
	go func() { wg.Wait(); close(doneAll) }()
	select {
	case <-doneAll:
	case <-time.After(3 * time.Second):
		t.Fatal("concurrent Shutdown calls did not return")
	}
	for i, err := range errs {
		if err != nil {
			t.Errorf("Shutdown #%d: %v", i, err)
		}
	}
}

// acceptSignalListener wraps a listener and closes entered the first time
// Accept is called. Only the accept loop that Serve starts calls Accept, so
// once entered is closed, Serve has won its race with Shutdown and Close: a
// Shutdown after that goes down the post-Serve path, not the pre-Serve
// shortcut.
type acceptSignalListener struct {
	net.Listener
	once    sync.Once
	entered chan struct{}
}

func (l *acceptSignalListener) Accept() (net.Conn, error) {
	l.once.Do(func() { close(l.entered) })
	return l.Listener.Accept()
}

// newServingSignalServer returns an unstarted server, like
// howhttptest.NewUnstartedServer, and a channel that is closed once Serve has
// started the accept loop.
func newServingSignalServer(t *testing.T) (*howhttp.Server, <-chan struct{}) {
	t.Helper()
	nl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	li := &acceptSignalListener{
		Listener: howhttp.NewListener(nl, new(expvar.Map).Init()),
		entered:  make(chan struct{}),
	}
	hs, err := howhttp.NewServer(li, noopHandler)
	if err != nil {
		li.Close()
		t.Fatalf("howhttp.NewServer: %v", err)
	}
	t.Cleanup(func() { _ = hs.Close() })
	return hs, li.entered
}

// waitServing waits until Serve has started the accept loop.
func waitServing(t *testing.T, serving <-chan struct{}) {
	t.Helper()
	select {
	case <-serving:
	case <-time.After(10 * time.Second):
		t.Fatal("Serve did not start accepting connections")
	}
}

func TestServer_ServeReturnsErrServerClosed(t *testing.T) {
	hs, serving := newServingSignalServer(t)

	serveErr := make(chan error, 1)
	go func() { serveErr <- hs.Serve() }()

	// Wait for Serve to enter the accept loop, so the test exercises the
	// post-Serve path rather than the pre-Serve shortcut. A sleep here
	// loses the race to Shutdown on a loaded machine.
	waitServing(t, serving)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := hs.Shutdown(ctx); err != nil {
		t.Errorf("Shutdown: %v", err)
	}

	select {
	case err := <-serveErr:
		if !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("Serve returned %v, want http.ErrServerClosed", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not return after Shutdown")
	}
}

func TestServer_RepeatServeReturnsErrServerClosed(t *testing.T) {
	hs, serving := newServingSignalServer(t)

	first := make(chan error, 1)
	go func() { first <- hs.Serve() }()

	// Wait for Serve to enter the accept loop so the test exercises the
	// post-startOnce path, not the pre-Serve fast path.
	waitServing(t, serving)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := hs.Shutdown(ctx); err != nil {
		t.Errorf("Shutdown: %v", err)
	}

	select {
	case err := <-first:
		if !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("first Serve returned %v, want ErrServerClosed", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("first Serve did not return after Shutdown")
	}

	// A second Serve call after the server is done must not block on a
	// drained buffered channel — it has to return the same outcome.
	second := make(chan error, 1)
	go func() { second <- hs.Serve() }()
	select {
	case err := <-second:
		if !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("second Serve returned %v, want ErrServerClosed", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("second Serve hung — Serve is not safe to call after the server has stopped")
	}
}

func TestServer_ConcurrentServeBothReturn(t *testing.T) {
	hs, serving := newServingSignalServer(t)

	var wg sync.WaitGroup
	errs := make([]error, 2)
	wg.Add(len(errs))
	for i := range errs {
		go func(i int) {
			defer wg.Done()
			errs[i] = hs.Serve()
		}(i)
	}

	// Wait until one of the Serve calls has started the accept loop. From
	// then on, both calls are past the pre-Serve shortcut: the other one
	// either already waits for the result or, when it gets there, finds
	// the server started.
	waitServing(t, serving)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := hs.Shutdown(ctx); err != nil {
		t.Errorf("Shutdown: %v", err)
	}

	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("concurrent Serves did not both return after Shutdown")
	}

	for i, err := range errs {
		if !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("Serve #%d returned %v, want ErrServerClosed", i, err)
		}
	}
}

// serveBlockWindow is how long TestServer_ServeBlocksUntilShutdown watches
// Serve, after serving requests, for an early return.
const serveBlockWindow = 250 * time.Millisecond

// TestServer_ServeBlocksUntilShutdown checks Serve's contract on purpose:
// Serve keeps running while the server is up and handling connections, and
// returns http.ErrServerClosed only after Shutdown. The Serve/Shutdown tests
// above rely on that, but none of them would notice a Serve that returns
// early.
func TestServer_ServeBlocksUntilShutdown(t *testing.T) {
	hs, serving, client, url := newTLSServingSignalServer(t)

	serveErr := make(chan error, 1)
	go func() { serveErr <- hs.Serve() }()
	waitServing(t, serving)

	notReturned := func(when string) {
		t.Helper()
		select {
		case err := <-serveErr:
			t.Fatalf("Serve returned %v %s, before Shutdown was called", err, when)
		default:
		}
	}

	// Each request takes a new connection through the accept loop, a TLS
	// handshake and the HTTP/1.1 server, so Serve has to stay up through real
	// traffic, not only an idle listener.
	const requests = 5
	for i := range requests {
		res, err := client.Get(url)
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		_, _ = io.Copy(io.Discard, res.Body)
		res.Body.Close()
		if res.StatusCode != http.StatusOK {
			t.Fatalf("request %d: status %d, want %d", i, res.StatusCode, http.StatusOK)
		}
		notReturned("while serving requests")
	}

	// Nothing signals that Serve has not returned, so the last check is a
	// bounded wait: it catches a Serve that returns on its own shortly after
	// starting or after its last connection.
	select {
	case err := <-serveErr:
		t.Fatalf("Serve returned %v after serving %d requests, before Shutdown was called", err, requests)
	case <-time.After(serveBlockWindow):
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := hs.Shutdown(ctx); err != nil {
		t.Errorf("Shutdown: %v", err)
	}

	select {
	case err := <-serveErr:
		if !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("Serve returned %v after Shutdown, want http.ErrServerClosed", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not return within 2s after Shutdown")
	}
}

// newTLSServingSignalServer is newServingSignalServer over a real TLS
// listener with a fresh self-signed certificate, so the test can send
// requests through it. It returns the unstarted server, the channel that is
// closed once Serve has started the accept loop, an HTTP/1.1 client that
// trusts the server and uses a new connection for each request, and the
// server's URL.
func newTLSServingSignalServer(t *testing.T) (*howhttp.Server, <-chan struct{}, *http.Client, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("x509.CreateCertificate: %v", err)
	}
	leaf, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatalf("x509.ParseCertificate: %v", err)
	}

	nl, err := tls1274.Listen("tcp", "127.0.0.1:0", &tls1274.Config{
		Certificates: []tls1274.Certificate{{Certificate: [][]byte{certDER}, PrivateKey: key, Leaf: leaf}},
		NextProtos:   []string{"http/1.1"},
	})
	if err != nil {
		t.Fatalf("tls1274.Listen: %v", err)
	}
	li := &acceptSignalListener{
		Listener: howhttp.NewListener(nl, new(expvar.Map).Init()),
		entered:  make(chan struct{}),
	}
	hs, err := howhttp.NewServer(li, noopHandler)
	if err != nil {
		li.Close()
		t.Fatalf("howhttp.NewServer: %v", err)
	}
	t.Cleanup(func() { _ = hs.Close() })

	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig:   &origtls.Config{RootCAs: roots, ServerName: "127.0.0.1"},
			DisableKeepAlives: true,
		},
	}
	t.Cleanup(client.CloseIdleConnections)
	return hs, li.entered, client, "https://" + li.Addr().String() + "/"
}

func TestServer_RegisterOnShutdown(t *testing.T) {
	hs := howhttptest.NewUnstartedServer(noopHandler)
	t.Cleanup(func() { _ = hs.Close() })

	fired := make(chan struct{})
	hs.RegisterOnShutdown(func() { close(fired) })

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := hs.Shutdown(ctx); err != nil {
		t.Errorf("Shutdown: %v", err)
	}
	select {
	case <-fired:
	case <-time.After(2 * time.Second):
		t.Fatal("RegisterOnShutdown callback did not fire")
	}
}

// fatalAcceptListener is a net.Listener whose Accept always returns a
// non-retriable error. It counts Close calls so the test can assert the
// underlying listener was released.
type fatalAcceptListener struct {
	err    error
	closes atomic.Int32
}

func (l *fatalAcceptListener) Accept() (net.Conn, error) { return nil, l.err }
func (l *fatalAcceptListener) Close() error              { l.closes.Add(1); return nil }
func (l *fatalAcceptListener) Addr() net.Addr            { return &net.TCPAddr{} }

func TestServer_FatalAcceptClosesRealListener(t *testing.T) {
	li := &fatalAcceptListener{err: errors.New("fatal accept error for test")}
	hs, err := howhttp.NewServer(li, noopHandler)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	serveErr := make(chan error, 1)
	go func() { serveErr <- hs.Serve() }()

	select {
	case <-serveErr:
		// Don't assert on the error class — the accept loop translates the
		// fatal error into an http.ErrServerClosed from h1.Serve. What we
		// care about is that the real listener was closed.
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not return after fatal Accept error")
	}

	if got := li.closes.Load(); got < 1 {
		t.Errorf("realLi.Close call count = %d, want >=1", got)
	}
}

func TestServer_CloseForcesH2(t *testing.T) {
	// Handler that blocks until the request context is cancelled — i.e.
	// until the underlying h2 conn is torn down.
	handlerEntered := make(chan struct{}, 1)
	srv := howhttptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case handlerEntered <- struct{}{}:
		default:
		}
		<-r.Context().Done()
	}))

	// Kick off an h2 request that will hang in the handler.
	reqDone := make(chan error, 1)
	go func() {
		resp, err := srv.Client().Get(srv.URL + "/")
		if err != nil {
			reqDone <- err
			return
		}
		_, err = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		reqDone <- err
	}()

	select {
	case <-handlerEntered:
	case <-time.After(3 * time.Second):
		t.Fatal("handler never entered")
	}

	// Now force-close. Should return quickly even though the handler is
	// still parked.
	closeStart := time.Now()
	if err := srv.Config.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	if elapsed := time.Since(closeStart); elapsed > 2*time.Second {
		t.Errorf("Close took %v, want under 2s", elapsed)
	}

	select {
	case <-reqDone:
	case <-time.After(2 * time.Second):
		t.Fatal("client request did not unblock after Close")
	}
}
