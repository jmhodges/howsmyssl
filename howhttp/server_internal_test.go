package howhttp

import (
	"context"
	"expvar"
	"net"
	"net/http"
	"testing"
	"time"

	tls "github.com/jmhodges/howsmyssl/tls1274"
	"golang.org/x/net/http2"
)

// TestServeH2BailsWhenShuttingDown is a deterministic test for the
// close-vs-spawn race: a serve() goroutine that finishes its handshake
// after Close has begun must not insert into h2conns or Add to h2wg.
// Doing either could deadlock h2wg.Wait or panic on Add-after-Wait.
func TestServeH2BailsWhenShuttingDown(t *testing.T) {
	s := &Server{
		h1:         &http.Server{},
		h2:         &http2.Server{},
		h2conns:    map[net.Conn]struct{}{},
		serveDone:  make(chan struct{}),
		acceptDone: make(chan struct{}),
	}
	s.inShutdown.Store(true)

	serverPipe, clientPipe := net.Pipe()
	defer clientPipe.Close()

	conn := &Conn{
		Conn:           tls.Server(serverPipe, &tls.Config{}),
		handshakeStats: newHandshakeStats(new(expvar.Map).Init()),
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		s.serveH2(conn)
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("serveH2 did not return promptly when shuttingDown")
	}

	s.h2mu.Lock()
	n := len(s.h2conns)
	s.h2mu.Unlock()
	if n != 0 {
		t.Errorf("h2conns has %d entries, want 0", n)
	}

	// h2wg.Wait must return immediately — Add(1) must not have been called.
	wgDone := make(chan struct{})
	go func() { s.h2wg.Wait(); close(wgDone) }()
	select {
	case <-wgDone:
	case <-time.After(time.Second):
		t.Fatal("h2wg.Wait blocked — Add(1) was called despite shuttingDown")
	}

	// The pipe should be closed from the server side; the client read
	// should see io.ErrClosedPipe.
	if _, err := clientPipe.Read(make([]byte, 1)); err == nil {
		t.Error("expected pipe read to error after serveH2 closed the conn")
	}
}

// TestShutdownWaitsForH2Registration checks that Shutdown does not get past
// an HTTP/2 connection that serveH2 is in the middle of registering: one for
// which serveH2 holds h2mu and has read inShutdown as false, but has not yet
// called h2wg.Add. When Shutdown set inShutdown without taking h2mu, that Add
// could run alongside Shutdown's h2wg.Wait, which the race detector reports
// when it sees it, or after it, which left a connection being served by a
// server whose Shutdown had already returned.
//
// serveH2 has nothing between its check and its Add for a test to hold on
// to, so the test stands in for it by holding h2mu itself.
func TestShutdownWaitsForH2Registration(t *testing.T) {
	li := &pipeListener{
		conf:  &tls.Config{},
		stats: newHandshakeStats(new(expvar.Map).Init()),
		ch:    make(chan net.Conn),
		done:  make(chan struct{}),
	}
	s, err := NewServer(li, http.NotFoundHandler())
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(func() { s.Close() })

	// The first half of serveH2.
	s.h2mu.Lock()
	registering := true
	defer func() {
		if registering {
			s.h2mu.Unlock()
		}
	}()
	if s.shuttingDown() {
		t.Fatal("server is shutting down before Shutdown was called")
	}

	shutdownDone := make(chan error, 1)
	go func() { shutdownDone <- s.Shutdown(context.Background()) }()

	// This server has nothing to drain, so a Shutdown that doesn't wait for
	// the registration returns almost at once. One that does wait shows
	// nothing from outside except that it hasn't returned, so give it a
	// second in which to return wrongly.
	select {
	case <-shutdownDone:
		t.Fatal("Shutdown returned while an HTTP/2 connection was still being registered: its h2wg.Add would come after Shutdown's h2wg.Wait")
	case <-time.After(time.Second):
	}

	// The second half of serveH2, and then the Done that its ServeConn
	// goroutine would do when the connection ended.
	s.h2wg.Add(1)
	s.h2mu.Unlock()
	registering = false
	s.h2wg.Done()

	select {
	case err := <-shutdownDone:
		if err != nil {
			t.Errorf("Shutdown: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Shutdown did not return after the registration finished and its connection ended")
	}
	if !s.shuttingDown() {
		t.Error("server is not marked as shutting down after Shutdown returned")
	}
}
