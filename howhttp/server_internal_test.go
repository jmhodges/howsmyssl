package howhttp

import (
	"context"
	origtls "crypto/tls"
	"expvar"
	"io"
	"net"
	"net/http"
	"runtime"
	"sync"
	"sync/atomic"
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
	s, _ := newPipeServer(t, &tls.Config{})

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

// newPipeServer returns a Server on a pipeListener. Its Serve is not called,
// so nothing accepts connections for it, which is why its listener has no
// counters, and its Shutdown has nothing to drain but what the test itself
// hands to serveH2.
func newPipeServer(t *testing.T, conf *tls.Config) (*Server, *pipeListener) {
	t.Helper()
	li := &pipeListener{
		conf: conf,
		ch:   make(chan net.Conn),
		done: make(chan struct{}),
	}
	s, err := NewServer(li, http.NotFoundHandler())
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s, li
}

// oneConnListener is a net.Listener for a single Accept, which returns its
// one connection.
type oneConnListener struct{ c net.Conn }

func (l oneConnListener) Accept() (net.Conn, error) { return l.c, nil }
func (l oneConnListener) Close() error              { return nil }
func (l oneConnListener) Addr() net.Addr            { return &net.TCPAddr{} }

// listenerConn returns c wrapped as a Listener's Accept wraps it: in a Conn
// that carries the Listener's counters, which a Conn can't be used without.
// A test that gets its Conn here does not have to name the counters or the
// Conn field that holds them.
func listenerConn(t *testing.T, c *tls.Conn) *Conn {
	t.Helper()
	nc, err := NewListener(oneConnListener{c}, new(expvar.Map).Init()).Accept()
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	return nc.(*Conn)
}

// stopOutranRegistration starts stop, which is to lock and unlock mu once on
// its way, and has a stand-in for serveH2 take mu straight from that Unlock.
// It reports whether stop returned while the stand-in was still registering:
// holding mu, having read stopping as false. For Shutdown, that is a
// connection whose h2wg.Add comes after Shutdown's h2wg.Wait.
//
// A goroutine that merely waits for mu would not run until well after the
// Unlock. So this leans on what sync.Mutex does for a waiter that has waited
// over a millisecond and then lost the mutex once more: it goes into
// starvation mode, in which each Unlock hands the mutex straight to the
// longest waiter and yields, so that on one processor the waiter runs before
// the unlocker goes on. With stop and then the stand-in queued on mu, the
// stand-in reads the flag after stop's Unlock and before stop's next
// statement. Two things can spoil that, and then the try shows nothing:
// another processor picking stop up in between, which is why callers hold the
// process to one, and the scheduler preempting the stand-in before its read.
func stopOutranRegistration(t *testing.T, mu *sync.Mutex, stopping func() bool, stop func()) bool {
	t.Helper()
	// Long enough for a goroutine to reach mu.Lock and wait there, and over
	// the millisecond of waiting that starvation mode takes.
	const park = 5 * time.Millisecond

	mu.Lock()
	returned := make(chan struct{})
	go func() {
		defer close(returned)
		stop()
	}()
	time.Sleep(park) // stop should now be waiting for mu.

	outran := make(chan bool, 1)
	go func() {
		// The first half of serveH2.
		mu.Lock()
		defer mu.Unlock()
		if stopping() {
			outran <- false
			return
		}
		// A read of false is right if this got mu ahead of stop: stop then
		// can't return before mu is let go. A stop that has already been
		// through mu returns almost at once, so give it a second to.
		select {
		case <-returned:
			outran <- true
		case <-time.After(time.Second):
			outran <- false
		}
	}()
	time.Sleep(park) // The stand-in should now be waiting for mu, behind stop.

	// This Unlock wakes stop, but locking again at once takes mu back before
	// stop can run. stop finds mu held after its wait of over a millisecond,
	// turns starvation mode on and goes to the front of the queue.
	mu.Unlock()
	mu.Lock()
	time.Sleep(park)
	// This Unlock hands mu to stop, and stop's Unlock hands it to the
	// stand-in.
	mu.Unlock()

	var got bool
	select {
	case got = <-outran:
	case <-time.After(10 * time.Second):
		t.Fatal("the stand-in for serveH2 never got the mutex")
	}
	select {
	case <-returned:
	case <-time.After(10 * time.Second):
		t.Fatal("the stop did not return after the mutex was free")
	}
	return got
}

// TestShutdownSetsInShutdownBeforeUnlockingH2mu checks the half of Shutdown's
// use of h2mu that TestShutdownWaitsForH2Registration can't see: that
// inShutdown is already true when Shutdown lets h2mu go. A Shutdown that
// locks, unlocks and only then sets the flag still waits for a registration
// that is under way. But a serveH2 that takes h2mu just after that Unlock
// reads the flag as false, and its h2wg.Add has nothing to order it against
// Shutdown's h2wg.Wait.
//
// What this test can and can't do:
//
//   - It fails only when Shutdown returns while a stand-in for serveH2 holds
//     h2mu and has read inShutdown as false. While Shutdown sets the flag
//     under h2mu that can't happen, whatever the timing, so the test doesn't
//     fail by chance, short of a machine that stalls for the ten seconds
//     that stopOutranRegistration waits for a Shutdown that hangs.
//   - It catches the wrong order only when the stand-in runs in the gap
//     after Shutdown's Unlock. stopOutranRegistration says how it is put
//     there. One try misses the gap now and then: when it was the first in a
//     new process, 9 times in 10,000, and after that in none of 20,000. So
//     the test makes three, after its tries on the stand-in below. With
//     Shutdown's two lines swapped it failed in 1,000 runs of 1,000, half of
//     them on a busy machine. A miss is a pass.
//   - The method rests on how sync.Mutex and the scheduler hand over in Go
//     1.27, which no Go release promises to keep. So the test first tries
//     the method on a stand-in for a Shutdown with the wrong order, up to
//     three times. If a later Go no longer puts a waiter into that gap, the
//     test skips: it goes quiet, not red, shows as a pass unless run with
//     -v, and checks nothing until someone finds another way in.
func TestShutdownSetsInShutdownBeforeUnlockingH2mu(t *testing.T) {
	// With a second processor to pick Shutdown up once it has handed h2mu
	// over, the stand-in sometimes reads the flag too late to see the gap.
	// No test in this package is parallel, so nothing else slows for it.
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))

	const tries = 3

	wrongOrderCaught := func() bool {
		var mu sync.Mutex
		var stopped atomic.Bool
		return stopOutranRegistration(t, &mu, stopped.Load, func() {
			mu.Lock()
			mu.Unlock()
			stopped.Store(true)
		})
	}
	caught := false
	for i := 0; i < tries && !caught; i++ {
		caught = wrongOrderCaught()
	}
	if !caught {
		t.Skip("sync.Mutex did not hand over from one waiter to the next, so this run can't tell whether Shutdown sets inShutdown before it unlocks h2mu")
	}

	for range tries {
		s, _ := newPipeServer(t, &tls.Config{})
		var err error
		if stopOutranRegistration(t, &s.h2mu, s.shuttingDown, func() { err = s.Shutdown(context.Background()) }) {
			t.Fatal("Shutdown returned while a serveH2 that got h2mu after it had read inShutdown as false: its h2wg.Add would come after Shutdown's h2wg.Wait")
		}
		if err != nil {
			t.Errorf("Shutdown: %v", err)
		}
	}
}

// TestShutdownAfterH2RegistrationHasNoRace runs the real serveH2 and then the
// real Shutdown, the everyday stop with an HTTP/2 connection open, where the
// two tests above stand in for serveH2. What it checks is for the race
// detector to see: that serveH2's h2wg.Add is ordered before Shutdown's
// h2wg.Wait by the server's own locking and by nothing else. A Shutdown that
// doesn't take h2mu, or a serveH2 that calls h2wg.Add after it has let h2mu
// go, fails it with a race report, and only under -race, which is how CI
// runs the tests. Without -race it checks no more than that the connection
// is gone when Shutdown returns.
func TestShutdownAfterH2RegistrationHasNoRace(t *testing.T) {
	s, li := newPipeServer(t, &tls.Config{
		Certificates: []tls.Certificate{selfSignedCert(t)},
		NextProtos:   []string{"h2", "http/1.1"},
	})

	// A connection as serve hands it to serveH2: its handshake done and h2
	// negotiated. The client end reads and throws away what the server
	// writes, since net.Pipe has no buffer.
	serverEnd, clientEnd := net.Pipe()
	defer clientEnd.Close()
	conn := listenerConn(t, tls.Server(serverEnd, li.conf))
	client := origtls.Client(clientEnd, &origtls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{"h2"},
	})
	go func() {
		if err := client.Handshake(); err != nil {
			return
		}
		io.Copy(io.Discard, client)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := conn.HandshakeContext(ctx); err != nil {
		t.Fatalf("server handshake: %v", err)
	}
	if got := conn.ConnectionState().NegotiatedProtocol; got != "h2" {
		t.Fatalf("negotiated protocol %q, want h2", got)
	}

	// The sleep is all that puts the registration before the Shutdown. A
	// wait on h2mu or on a channel here would itself order the Add before
	// the Wait for the race detector, and hide what this test is for. On a
	// machine too slow for serveH2 to run within the sleep, the test passes
	// and has checked nothing.
	go s.serveH2(conn)
	time.Sleep(50 * time.Millisecond)

	// Nothing ends the connection, so Shutdown waits for it until its
	// deadline and then closes it. Its result is not checked: it is that
	// deadline's error, or nil if serveH2 had not yet run and so found the
	// server shutting down.
	ctx, cancel = context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	s.Shutdown(ctx)

	s.h2mu.Lock()
	n := len(s.h2conns)
	s.h2mu.Unlock()
	if n != 0 {
		t.Errorf("h2conns has %d entries after Shutdown returned, want 0", n)
	}
}
