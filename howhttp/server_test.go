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
	"testing/synctest"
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

// memListener is a net.Listener over in-memory connections. Its Accept
// blocks on channels, not on the network, so a Serve waiting in it counts as
// durably blocked inside a synctest bubble: synctest.Wait can return and the
// bubble's fake clock can advance. entered is closed the first time Accept
// is called. Only the accept loop that Serve starts calls Accept, so once
// entered is closed, Serve has won its race with Shutdown and Close: a
// Shutdown after that goes down the post-Serve path, not the pre-Serve
// shortcut.
type memListener struct {
	ch          chan net.Conn
	done        chan struct{}
	closeOnce   sync.Once
	enteredOnce sync.Once
	entered     chan struct{}
}

func newMemListener() *memListener {
	return &memListener{
		ch:      make(chan net.Conn),
		done:    make(chan struct{}),
		entered: make(chan struct{}),
	}
}

func (l *memListener) Accept() (net.Conn, error) {
	l.enteredOnce.Do(func() { close(l.entered) })
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *memListener) Close() error {
	l.closeOnce.Do(func() { close(l.done) })
	return nil
}

func (l *memListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }

// dial returns the client end of a new in-memory connection to the server.
func (l *memListener) dial(ctx context.Context) (net.Conn, error) {
	server, client := net.Pipe()
	select {
	case l.ch <- server:
		return client, nil
	case <-l.done:
		server.Close()
		client.Close()
		return nil, net.ErrClosed
	case <-ctx.Done():
		server.Close()
		client.Close()
		return nil, ctx.Err()
	}
}

// newServingSignalServer returns an unstarted server over a memListener. It
// must be called inside a synctest bubble.
func newServingSignalServer(t *testing.T) (*howhttp.Server, *memListener) {
	t.Helper()
	ml := newMemListener()
	hs, err := howhttp.NewServer(howhttp.NewListener(ml, new(expvar.Map).Init()), noopHandler)
	if err != nil {
		ml.Close()
		t.Fatalf("howhttp.NewServer: %v", err)
	}
	t.Cleanup(func() { _ = hs.Close() })
	return hs, ml
}

// waitServing waits until every goroutine in the bubble is durably blocked
// and then checks that Serve's accept loop is one of them, sitting in
// Accept. No timeout needed: synctest.Wait returns as soon as the bubble
// settles, however loaded the machine is.
func waitServing(t *testing.T, ml *memListener) {
	t.Helper()
	synctest.Wait()
	select {
	case <-ml.entered:
	default:
		t.Fatal("Serve did not start accepting connections")
	}
}

func TestServer_ServeReturnsErrServerClosed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		hs, ml := newServingSignalServer(t)

		serveErr := make(chan error, 1)
		go func() { serveErr <- hs.Serve() }()

		// Wait for Serve to enter the accept loop, so the test exercises
		// the post-Serve path rather than the pre-Serve shortcut.
		waitServing(t, ml)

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
	})
}

func TestServer_RepeatServeReturnsErrServerClosed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		hs, ml := newServingSignalServer(t)

		first := make(chan error, 1)
		go func() { first <- hs.Serve() }()

		// Wait for Serve to enter the accept loop so the test exercises the
		// post-startOnce path, not the pre-Serve fast path.
		waitServing(t, ml)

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

		// A second Serve call after the server is done must not block on
		// a drained buffered channel — it has to return the same outcome.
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
	})
}

func TestServer_ConcurrentServeBothReturn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		hs, ml := newServingSignalServer(t)

		var wg sync.WaitGroup
		errs := make([]error, 2)
		wg.Add(len(errs))
		for i := range errs {
			go func(i int) {
				defer wg.Done()
				errs[i] = hs.Serve()
			}(i)
		}

		// Once the bubble settles, both Serve calls are past the pre-Serve
		// shortcut: one started the accept loop and both wait for the
		// result.
		waitServing(t, ml)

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
	})
}

// serveBlockWindow is how long, on the bubble's fake clock,
// TestServer_ServeBlocksUntilShutdown watches Serve for an early return
// after serving requests. It's longer than every timeout NewServer sets, so
// a Serve that returns when one of them fires is caught, and it costs no
// real time.
const serveBlockWindow = 10 * time.Minute

// TestServer_ServeBlocksUntilShutdown checks Serve's contract on purpose:
// Serve keeps running while the server is up and handling connections, and
// returns http.ErrServerClosed only after Shutdown. The Serve/Shutdown tests
// above rely on that, but none of them would notice a Serve that returns
// early.
func TestServer_ServeBlocksUntilShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		hs, ml, client, url := newTLSServingSignalServer(t)

		serveErr := make(chan error, 1)
		go func() { serveErr <- hs.Serve() }()
		waitServing(t, ml)

		notReturned := func(when string) {
			t.Helper()
			synctest.Wait()
			select {
			case err := <-serveErr:
				t.Fatalf("Serve returned %v %s, before Shutdown was called", err, when)
			default:
			}
		}

		// Each request takes a new connection through the accept loop, a
		// TLS handshake and the HTTP/1.1 server, so Serve has to stay up
		// through real traffic, not only an idle listener.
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

		// Let the fake clock run past every server timeout. Once the
		// bubble settles after that, a Serve that hasn't returned is
		// durably blocked and has nothing left that could wake it.
		time.Sleep(serveBlockWindow)
		notReturned("after serving requests and going idle")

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
	})
}

// newTLSServingSignalServer is newServingSignalServer with TLS on the
// memListener and a fresh self-signed certificate, so the test can send
// requests through it. It returns the unstarted server, its memListener, an
// HTTP/1.1 client that dials the memListener, trusts the server and uses a
// new connection for each request, and the server's URL. It must be called
// inside a synctest bubble, so the certificate is valid on the bubble's
// clock.
func newTLSServingSignalServer(t *testing.T) (*howhttp.Server, *memListener, *http.Client, string) {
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

	ml := newMemListener()
	tl := tls1274.NewListener(ml, &tls1274.Config{
		Certificates: []tls1274.Certificate{{Certificate: [][]byte{certDER}, PrivateKey: key, Leaf: leaf}},
		NextProtos:   []string{"http/1.1"},
	})
	hs, err := howhttp.NewServer(howhttp.NewListener(tl, new(expvar.Map).Init()), noopHandler)
	if err != nil {
		ml.Close()
		t.Fatalf("howhttp.NewServer: %v", err)
	}
	t.Cleanup(func() { _ = hs.Close() })

	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return ml.dial(ctx)
			},
			TLSClientConfig:   &origtls.Config{RootCAs: roots, ServerName: "127.0.0.1"},
			DisableKeepAlives: true,
		},
	}
	t.Cleanup(client.CloseIdleConnections)
	return hs, ml, client, "https://127.0.0.1/"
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
