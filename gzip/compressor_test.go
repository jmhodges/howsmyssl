package gzip

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// allCompressors is maxCompressors in gzip.go.
const allCompressors = 8

// stalledClient is a ResponseWriter for a client that has stopped reading. It
// takes room bytes of body, as the buffers of a connection would, and then its
// Write blocks until release is closed.
type stalledClient struct {
	hdr     http.Header
	room    int
	stalled func() // called once, when a Write first blocks
	release <-chan struct{}
	once    sync.Once
	body    bytes.Buffer
}

func (c *stalledClient) Header() http.Header { return c.hdr }
func (c *stalledClient) WriteHeader(int)     {}
func (c *stalledClient) Write(p []byte) (int, error) {
	if len(p) > c.room {
		c.once.Do(c.stalled)
		<-c.release
	} else {
		c.room -= len(p)
	}
	c.body.Write(p)
	return len(p), nil
}

// liveHeap is the size of the heap that is still in use after a collection.
func liveHeap() uint64 {
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapAlloc
}

// noisyBody is n bytes that barely compress, so that the compressed body is
// about n bytes too. It is the same on every run.
func noisyBody(n int) []byte {
	b := make([]byte, n)
	rnd := rand.New(rand.NewSource(1))
	for i := range b {
		b[i] = byte(rnd.Intn(256))
	}
	return b
}

// hexBody is n random hexadecimal digits, which compress to about half their
// size and come out of the compressor in many small pieces. It is the same on
// every run.
func hexBody(n int) []byte {
	b := make([]byte, n)
	rnd := rand.New(rand.NewSource(1))
	for i := range b {
		b[i] = "0123456789abcdef"[rnd.Intn(16)]
	}
	return b
}

func gunzip(t *testing.T, b []byte) []byte {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatalf("gzip.NewReader: %s", err)
	}
	out, err := io.ReadAll(zr)
	if err != nil {
		t.Fatalf("reading the gzip stream: %s", err)
	}
	return out
}

// plainGzip is what compress/gzip makes of the writes in parts.
func plainGzip(parts ...[]byte) []byte {
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	for _, p := range parts {
		zw.Write(p)
	}
	zw.Close()
	return b.Bytes()
}

// gzipRequest is an HTTP/1.1 request that accepts gzip.
func gzipRequest() *http.Request {
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Accept-Encoding", "gzip")
	return r
}

// gzipRequestHTTP2 is gzipRequest as an HTTP/2 server would hand it to a
// handler, with ctx for its context.
func gzipRequestHTTP2(ctx context.Context) *http.Request {
	r := gzipRequest().WithContext(ctx)
	r.Proto, r.ProtoMajor, r.ProtoMinor = "HTTP/2.0", 2, 0
	return r
}

// endedContext is the context of a request that is over.
func endedContext() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}

// returnsInTime reports whether f returns within a long time, as it does not
// when it waits for a compressor that was never given back.
func returnsInTime(f func()) bool {
	done := make(chan struct{})
	go func() {
		defer close(done)
		f()
	}()
	select {
	case <-done:
		return true
	case <-time.After(30 * time.Second):
		return false
	}
}

// within returns what comes next on ch. It fails the test with what if
// nothing has come after a long time.
func within[T any](t *testing.T, ch <-chan T, what string) (next T) {
	t.Helper()
	select {
	case next = <-ch:
	case <-time.After(30 * time.Second):
		t.Fatal(what)
	}
	return next
}

// serveAborted runs h, and returns what h panicked with, or nil if it
// returned. It marks the test as failed if h has not come to an end after a
// long time. Unlike serve it may be called from any goroutine of a test.
func serveAborted(t *testing.T, h http.HandlerFunc, w http.ResponseWriter, r *http.Request) (recovered any) {
	t.Helper()
	if !returnsInTime(func() {
		defer func() { recovered = recover() }()
		h(w, r)
	}) {
		t.Error("the handler did not return: is it waiting for a compressor that was never given back, or giving one back twice?")
		return nil
	}
	return recovered
}

// serve runs h, and fails the test if h panics, or has not returned after a
// long time. It runs h on another goroutine, and must itself be called from
// the test's own.
func serve(t *testing.T, h http.HandlerFunc, w http.ResponseWriter, r *http.Request) {
	t.Helper()
	if recovered := serveAborted(t, h, w, r); recovered != nil {
		t.Errorf("the handler panicked: %v", recovered)
	}
	if t.Failed() {
		t.FailNow()
	}
}

// holdAllCompressors has as many responses as there are compressors take one
// each, at the same time, and keep it. It fails the test if they can't, as
// when an earlier response kept its own. The function it returns has them
// give their compressors back, and waits until they have.
func holdAllCompressors(t *testing.T) (release func()) {
	t.Helper()
	var holding, done sync.WaitGroup
	proceed := make(chan struct{})
	h := GZIPHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Write([]byte("holding"))
		holding.Done()
		<-proceed
	}), nil)
	for range allCompressors {
		holding.Add(1)
		done.Go(func() { h(httptest.NewRecorder(), gzipRequest()) })
	}
	if !returnsInTime(holding.Wait) {
		t.Errorf("%d responses could not each have a compressor at the same time: a compressor was not given back", allCompressors)
	}
	return sync.OnceFunc(func() {
		close(proceed)
		if !returnsInTime(done.Wait) {
			t.Errorf("%d responses that each wanted a compressor at the same time did not all end", allCompressors)
		}
	})
}

// wantCompressorsFree checks that no earlier response kept a compressor.
func wantCompressorsFree(t *testing.T) {
	t.Helper()
	holdAllCompressors(t)()
}

// stallResponses answers responses requests with body, each to a client that
// stops reading, and returns how much more the heap holds while all of them
// are stuck in a write to their clients than it held before. It then lets the
// clients read, and checks what they got.
func stallResponses(t *testing.T, responses int, body []byte) (held int64) {
	t.Helper()
	h := GZIPHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Write(body)
	}), nil)

	// The compressors are kept from one response to the next. Have them all
	// made before measuring, so that they don't count as held by the stalled
	// responses.
	wantCompressorsFree(t)
	before := liveHeap()
	var stalled, done sync.WaitGroup
	release := make(chan struct{})
	clients := make([]*stalledClient, responses)
	for i := range clients {
		stalled.Add(1)
		c := &stalledClient{hdr: http.Header{}, room: 512, stalled: stalled.Done, release: release}
		clients[i] = c
		done.Go(func() { h(c, gzipRequest()) })
	}
	if !returnsInTime(stalled.Wait) {
		close(release)
		t.Fatalf("%d responses with a body larger than their clients' buffers did not all reach a blocked write to the client", responses)
	}
	held = int64(liveHeap()) - int64(before)
	close(release)
	if !returnsInTime(done.Wait) {
		t.Fatalf("%d responses did not all end once their clients read: is a compressor given back twice?", responses)
	}
	for i, c := range clients {
		if got := gunzip(t, c.body.Bytes()); !bytes.Equal(got, body) {
			t.Errorf("response %d: the body the client got doesn't decompress to the handler's (%d bytes, want %d)", i, len(got), len(body))
		}
	}
	return held
}

// TestStalledResponsesHoldNoCompressor checks what compressed responses hold
// in memory while each is stuck writing its body to a client that has stopped
// reading. A response has to be done with its compressor before it writes to
// the client, because that write can block.
func TestStalledResponsesHoldNoCompressor(t *testing.T) {
	const responses = 64
	held := stallResponses(t, responses, noisyBody(16<<10))

	// Each stalled response may hold its compressed body, about 16KB here.
	// The limit leaves room for that many times over.
	if limit := int64(responses) * (256 << 10); held > limit {
		t.Errorf("%d responses stalled in a write to the client held %.1f MB, want under %.1f MB: a stalled response must not hold a compressor",
			responses, float64(held)/(1<<20), float64(limit)/(1<<20))
	}
}

// grownBuffer returns the size of the gzip stream that compress/gzip makes of
// body, and how much memory a buffer has taken by the time it has collected
// that stream.
func grownBuffer(body []byte) (stream, grown int64) {
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	zw.Write(body)
	zw.Close()
	return int64(b.Len()), int64(b.Cap())
}

// TestStalledResponseHoldsItsCompressedBodyOnce checks that a response stuck
// writing to its client holds its compressed body, and not also, or in its
// place, the buffer the body was collected in, which is larger than the body.
func TestStalledResponseHoldsItsCompressedBodyOnce(t *testing.T) {
	const responses = 16
	// A buffer grows in steps, so how much larger than its contents it ends
	// up depends on their size. Of bodies of several sizes, take the one
	// whose buffer ends up the most oversized.
	noise := noisyBody(528 << 10)
	var body []byte
	var compressed, grown int64
	for n := 272 << 10; n <= len(noise); n += 32 << 10 {
		if c, g := grownBuffer(noise[:n]); body == nil || g*compressed > grown*c {
			body, compressed, grown = noise[:n], c, g
		}
	}
	if grown < compressed*5/4 {
		t.Skipf("a buffer that has collected a compressed body of %d bytes takes %d bytes: there is next to nothing beside the body that a response could hold", compressed, grown)
	}
	held := stallResponses(t, responses, body)

	// Halfway between the compressed bodies alone and the buffers that they
	// were collected in.
	if limit := responses * (compressed + grown) / 2; held > limit {
		t.Errorf("%d responses stalled in a write to the client held %.1f MB, want under %.1f MB: their compressed bodies are %.1f MB, and the buffers those were collected in %.1f MB. A stalled response must hold its compressed body once, in no more memory than it needs",
			responses, float64(held)/(1<<20), float64(limit)/(1<<20), float64(responses*compressed)/(1<<20), float64(responses*grown)/(1<<20))
	}
}

// writeRecorder is a ResponseWriter that keeps each Write it gets, and how
// much memory the slice it was given takes up.
type writeRecorder struct {
	hdr    http.Header
	writes [][]byte
	caps   []int
}

func (rec *writeRecorder) Header() http.Header { return rec.hdr }
func (rec *writeRecorder) WriteHeader(int)     {}
func (rec *writeRecorder) Write(p []byte) (int, error) {
	rec.writes = append(rec.writes, bytes.Clone(p))
	rec.caps = append(rec.caps, cap(p))
	return len(p), nil
}

// TestCompressedBodyIsWrittenAfterCompression checks that the first thing a
// compressed response writes to the client is already the whole gzip stream.
// If the gzip stream reached the client in pieces as the compressor produced
// them, the compressor would be waiting on the client between the pieces.
func TestCompressedBodyIsWrittenAfterCompression(t *testing.T) {
	text := hexBody(140000)
	noise := noisyBody(1536 << 10)
	tests := []struct {
		name  string
		parts [][]byte
	}{
		// About 76KB once compressed: enough over 64KB that the buffer it
		// was collected in has grown well past it.
		{"a body that leaves the compressor in many pieces", [][]byte{text[:50000], []byte("some text in the middle"), text[50000:]}},
		// No size of body is too large to be collected whole first.
		{"a body that is large also once compressed", [][]byte{noise[:len(noise)/3], noise[len(noise)/3 : 2*len(noise)/3], noise[2*len(noise)/3:]}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			want := bytes.Join(tt.parts, nil)
			h := GZIPHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/plain")
				for _, p := range tt.parts {
					if _, err := w.Write(p); err != nil {
						t.Errorf("Write: %s", err)
					}
				}
			}), nil)
			rec := &writeRecorder{hdr: http.Header{}}
			serve(t, h, rec, gzipRequest())

			if len(rec.writes) == 0 {
				t.Fatal("nothing was written to the client")
			}
			zr, err := gzip.NewReader(bytes.NewReader(rec.writes[0]))
			if err != nil {
				t.Fatalf("the first write to the client (%d bytes) is not the start of a gzip stream: %s", len(rec.writes[0]), err)
			}
			got, err := io.ReadAll(zr)
			if err != nil {
				t.Fatalf("the first write to the client (%d bytes of %d writes) is not a whole gzip stream: %s", len(rec.writes[0]), len(rec.writes), err)
			}
			if !bytes.Equal(got, want) {
				t.Errorf("the first write to the client decompresses to %d bytes, want the whole body of %d", len(got), len(want))
			}
			if len(rec.writes) != 1 {
				t.Errorf("the compressed body reached the client in %d writes, want 1", len(rec.writes))
			}
			// The slice written is what a response keeps while its client
			// reads. It should be about the size of the compressed body, not
			// of a buffer that grew by doubling to hold it.
			if size, kept := len(rec.writes[0]), rec.caps[0]; kept > size+size/4 {
				t.Errorf("the compressed body is %d bytes, in a slice that keeps %d bytes alive while the client reads", size, kept)
			}
		})
	}
}

// TestCompressedBodyIsPlainGzipOfTheWrites pins the bytes a client gets: what
// compress/gzip makes of the handler's writes, with nothing added and nothing
// left out, also when the handler writes no body at all.
func TestCompressedBodyIsPlainGzipOfTheWrites(t *testing.T) {
	tests := []struct {
		name  string
		parts [][]byte
	}{
		{"no write", nil},
		{"an empty write", [][]byte{{}}},
		{"one small write", [][]byte{[]byte("This is the body")}},
		{"many writes", [][]byte{[]byte("one, "), noisyBody(5000), []byte("two, "), bytes.Repeat([]byte("three "), 20000)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			want := plainGzip(tt.parts...)
			h := GZIPHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/plain")
				w.WriteHeader(http.StatusOK)
				for _, p := range tt.parts {
					w.Write(p)
				}
			}), nil)
			rec := httptest.NewRecorder()
			serve(t, h, rec, gzipRequest())
			if got := rec.Header().Get("Content-Encoding"); got != "gzip" {
				t.Errorf("Content-Encoding = %q, want gzip", got)
			}
			if !bytes.Equal(rec.Body.Bytes(), want) {
				t.Errorf("the client got %d bytes, want the %d that compress/gzip makes of the same writes", rec.Body.Len(), len(want))
			}
		})
	}
}

// TestCompressorsAreBounded checks that only so many responses have a
// compressor at one time, however many are being answered, and that the ones
// that had to wait are answered in full once the others are done, on HTTP/1
// and on HTTP/2.
func TestCompressorsAreBounded(t *testing.T) {
	const responses = 40
	var compressing atomic.Int32
	proceed := make(chan struct{})
	h := GZIPHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		// A response has its compressor from its first compressed write.
		if _, err := w.Write([]byte("first, ")); err != nil {
			t.Errorf("Write: %s", err)
		}
		compressing.Add(1)
		<-proceed
		w.Write([]byte("second"))
	}), nil)

	recs := make([]*httptest.ResponseRecorder, responses)
	var done sync.WaitGroup
	for i := range recs {
		recs[i] = httptest.NewRecorder()
		r := gzipRequest()
		if i%2 == 1 {
			r = gzipRequestHTTP2(context.Background())
		}
		done.Go(func() { h(recs[i], r) })
	}
	// Give every handler the time to get past its first write, if it can:
	// wait until no more have for a while.
	last, quietSince := int32(-1), time.Now()
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if n := compressing.Load(); n != last {
			last, quietSince = n, time.Now()
		} else if n > 0 && time.Since(quietSince) > 500*time.Millisecond {
			break
		}
	}
	if last < 1 || last > allCompressors {
		t.Errorf("%d of %d responses had a compressor at one time, want at least 1 and at most %d", last, responses, allCompressors)
	}

	close(proceed)
	if !returnsInTime(done.Wait) {
		t.Fatal("the responses that waited for a compressor were never answered")
	}
	for i, rec := range recs {
		if got := string(gunzip(t, rec.Body.Bytes())); got != "first, second" {
			t.Errorf("response %d: body %q, want %q", i, got, "first, second")
		}
	}
}

// TestCompressorsAreReused checks that responses that come one after another
// use the compressors that are there, in place of each making its own.
func TestCompressorsAreReused(t *testing.T) {
	const responses = 64
	h := GZIPHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Write([]byte("This is the body"))
	}), nil)
	// Have every compressor made before counting what is allocated.
	wantCompressorsFree(t)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for range responses {
		serve(t, h, httptest.NewRecorder(), gzipRequest())
	}
	runtime.ReadMemStats(&after)

	// A small response allocates its recorder, its request and little else.
	// The limit is several times that.
	if each := (after.TotalAlloc - before.TotalAlloc) / responses; each > 64<<10 {
		t.Errorf("each of %d small responses, one after another, allocated %d KB, want under 64 KB: a response must use a compressor that is there, not make its own", responses, each>>10)
	}
}

// TestNoCompressorIsHeldBeforeTheFirstCompressedWrite checks that a response
// takes its compressor only when it has something to compress. A handler can
// spend a long time before that, for example reading the request's body at
// the client's pace, and a response that is not compressed never needs one.
func TestNoCompressorIsHeldBeforeTheFirstCompressedWrite(t *testing.T) {
	const each = 2 * allCompressors
	body := []byte("This is the body")
	var parked, done sync.WaitGroup
	proceed := make(chan struct{})
	// Everything a handler does before the body, without the body.
	notYet := GZIPHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		parked.Done()
		<-proceed
		w.Write(body)
	}), nil)
	// A body that the filter leaves uncompressed.
	plain := GZIPHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		w.Write(body)
		parked.Done()
		<-proceed
	}), nil)

	notYetRecs := make([]*httptest.ResponseRecorder, each)
	plainRecs := make([]*httptest.ResponseRecorder, each)
	for i := range each {
		notYetRecs[i], plainRecs[i] = httptest.NewRecorder(), httptest.NewRecorder()
		parked.Add(2)
		done.Go(func() { notYet(notYetRecs[i], gzipRequest()) })
		done.Go(func() { plain(plainRecs[i], gzipRequest()) })
	}
	if !returnsInTime(parked.Wait) {
		t.Errorf("%d responses that had compressed nothing yet did not all get as far as their bodies: did they wait for a compressor?", 2*each)
	} else {
		// With all of them parked, every compressor has to be free.
		wantCompressorsFree(t)
	}
	close(proceed)
	if !returnsInTime(done.Wait) {
		t.Fatal("the parked responses were never answered")
	}
	for i := range each {
		if got := gunzip(t, notYetRecs[i].Body.Bytes()); !bytes.Equal(got, body) {
			t.Errorf("compressed response %d: body %q, want %q", i, got, body)
		}
		if got := plainRecs[i].Body.Bytes(); !bytes.Equal(got, body) {
			t.Errorf("uncompressed response %d: body %q, want %q", i, got, body)
		}
	}
}

// TestStalledResponsesDoNotKeepOthersWaiting checks that responses stuck
// writing to their clients, more of them than there are compressors, don't
// keep a later response from being compressed and answered.
func TestStalledResponsesDoNotKeepOthersWaiting(t *testing.T) {
	const stuck = 3 * allCompressors
	body := noisyBody(4 << 10)
	h := GZIPHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Write(body)
	}), nil)

	var stalled, done sync.WaitGroup
	release := make(chan struct{})
	defer func() {
		close(release)
		if !returnsInTime(done.Wait) {
			t.Errorf("%d stalled responses did not all end once their clients read", stuck)
		}
	}()
	for range stuck {
		stalled.Add(1)
		c := &stalledClient{hdr: http.Header{}, room: 512, stalled: stalled.Done, release: release}
		done.Go(func() { h(c, gzipRequest()) })
	}
	answered := make(chan []byte, 1)
	go func() {
		stalled.Wait()
		rec := httptest.NewRecorder()
		h(rec, gzipRequest())
		answered <- rec.Body.Bytes()
	}()
	select {
	case b := <-answered:
		if got := gunzip(t, b); !bytes.Equal(got, body) {
			t.Errorf("the later response's body doesn't decompress to the handler's (%d bytes, want %d)", len(got), len(body))
		}
	case <-time.After(30 * time.Second):
		t.Fatalf("with %d responses stalled in a write to their clients, a later response was not answered", stuck)
	}
}

// TestPanickingHandlerGivesItsCompressorBack checks that a handler that
// panics in the middle of a compressed body doesn't keep its compressor, that
// a write to its response afterwards fails and takes none, and that the
// responses that use the compressor after it get nothing of the body that was
// cut short.
func TestPanickingHandlerGivesItsCompressorBack(t *testing.T) {
	boom := errors.New("boom")
	cut := noisyBody(50 << 10)
	var late http.ResponseWriter
	panics := GZIPHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Write(cut)
		late = w
		panic(boom)
	}), nil)
	for range 3 * allCompressors {
		rec := httptest.NewRecorder()
		if got := serveAborted(t, panics, rec, gzipRequest()); got != boom {
			t.Errorf("recovered %v, want the handler's panic", got)
		}
		if rec.Body.Len() != 0 {
			t.Errorf("a handler that panicked had %d bytes of body written for it", rec.Body.Len())
		}
		if _, err := late.Write([]byte("too late")); err == nil {
			t.Error("a write after the handler panicked: want an error, got none")
		}
		if t.Failed() {
			break
		}
	}
	wantCompressorsFree(t)

	body := []byte("This is the body")
	want := plainGzip(body)
	h := GZIPHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Write(body)
	}), nil)
	for i := range 3 * allCompressors {
		rec := httptest.NewRecorder()
		serve(t, h, rec, gzipRequest())
		if !bytes.Equal(rec.Body.Bytes(), want) {
			t.Errorf("response %d after the handlers that panicked: the client got %d bytes, want the %d that compress/gzip makes of the body alone", i, rec.Body.Len(), len(want))
		}
	}
}

// TestWriteAfterHandlerReturnedTakesNoCompressor checks that a write to a
// compressed response whose handler has already returned fails, and doesn't
// take a compressor that nothing would give back.
func TestWriteAfterHandlerReturnedTakesNoCompressor(t *testing.T) {
	var late http.ResponseWriter
	h := GZIPHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Write([]byte("This is the body"))
		late = w
	}), nil)
	for range 3 * allCompressors {
		rec := httptest.NewRecorder()
		serve(t, h, rec, gzipRequest())
		if _, err := late.Write([]byte("too late")); err == nil {
			t.Error("a write after the handler returned: want an error, got none")
		}
		if got := string(gunzip(t, rec.Body.Bytes())); got != "This is the body" {
			t.Errorf("body %q, want %q", got, "This is the body")
		}
		if t.Failed() {
			break
		}
	}
	wantCompressorsFree(t)
}

// heavyClient is a ResponseWriter with something large attached, to see in the
// heap whether it is still kept after its response is over.
type heavyClient struct {
	*httptest.ResponseRecorder
	ballast []byte
}

// TestIdleCompressorKeepsNothingOfTheLastResponse checks that a compressor
// that is waiting to be used again doesn't keep alive the response that last
// used it, and with it the request and the connection's state.
func TestIdleCompressorKeepsNothingOfTheLastResponse(t *testing.T) {
	const responses = 2 * allCompressors
	const ballast = 4 << 20
	h := GZIPHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Write([]byte("This is the body"))
	}), nil)
	wantCompressorsFree(t)
	before := liveHeap()
	for range responses {
		serve(t, h, &heavyClient{httptest.NewRecorder(), make([]byte, ballast)}, gzipRequest())
	}
	kept := int64(liveHeap()) - int64(before)
	if kept > ballast/2 {
		t.Errorf("after %d responses were over, %.1f MB of them was still kept alive, want next to nothing", responses, float64(kept)/(1<<20))
	}
}

// fetchHalfClosed sends an HTTP/1.1 request for a compressed response to the
// server at addr, closes its sending side of the connection, as a client may
// that has nothing more to send, and returns the body it then reads.
func fetchHalfClosed(addr string) ([]byte, error) {
	c, err := net.Dial("tcp", addr)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(time.Minute))
	if _, err := io.WriteString(c, "GET / HTTP/1.1\r\nHost: "+addr+"\r\nAccept-Encoding: gzip\r\n\r\n"); err != nil {
		return nil, err
	}
	if err := c.(*net.TCPConn).CloseWrite(); err != nil {
		return nil, err
	}
	res, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if got := res.Header.Get("Content-Encoding"); got != "gzip" {
		return nil, errors.New("Content-Encoding is " + got + ", want gzip")
	}
	return io.ReadAll(res.Body)
}

// TestHalfClosedHTTP1ClientGetsItsWholeResponse checks, with a real server
// and a real connection, that a client that closes its sending side of the
// connection after its request, and goes on reading, gets its whole response:
// when a compressor is free for it, and when it first has to wait for one.
func TestHalfClosedHTTP1ClientGetsItsWholeResponse(t *testing.T) {
	body := []byte("This is the body")
	want := plainGzip(body)
	s := httptest.NewServer(GZIPHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Go's server ends the request's context once it has seen the
		// client's close. Write only then: a response that is written
		// before the close is seen would be whole whatever the wait for a
		// compressor made of an ended context. Should the server not end
		// the context, the client is owed its whole response all the same.
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
			t.Log("the server did not end the context of a request whose client closed its sending side")
		}
		w.Header().Set("Content-Type", "text/plain")
		w.Write(body)
	}), nil))
	defer s.Close()
	addr := s.Listener.Addr().String()

	t.Run("a compressor is free", func(t *testing.T) {
		// Were the choice between a free compressor and the ended request
		// made at random, one try would pass half the time.
		for i := range 16 {
			got, err := fetchHalfClosed(addr)
			if err != nil {
				t.Fatalf("try %d: %s", i, err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("try %d: the client got %d bytes of body, want the %d of the compressed body", i, len(got), len(want))
			}
		}
	})

	t.Run("every compressor is taken", func(t *testing.T) {
		release := holdAllCompressors(t)
		defer release()
		type answer struct {
			body []byte
			err  error
		}
		answered := make(chan answer, 1)
		go func() {
			b, err := fetchHalfClosed(addr)
			answered <- answer{b, err}
		}()
		select {
		case a := <-answered:
			t.Fatalf("with every compressor taken, the client was answered (%d bytes of body, error: %v) before one was free", len(a.body), a.err)
		case <-time.After(300 * time.Millisecond):
		}
		release()
		select {
		case a := <-answered:
			if a.err != nil {
				t.Fatal(a.err)
			}
			if !bytes.Equal(a.body, want) {
				t.Errorf("the client got %d bytes of body, want the %d of the compressed body", len(a.body), len(want))
			}
		case <-time.After(30 * time.Second):
			t.Fatal("the client was not answered once a compressor was free")
		}
	})
}

// TestHTTP2RequestsOnARealServer checks, with a real server, the two things
// about HTTP/2 that the wait for a compressor rests on: that an ordinary
// request, whose client has ended its side of the stream, is answered in
// full, and that a request that its client cancels while its response waits
// for a compressor gives up that wait.
func TestHTTP2RequestsOnARealServer(t *testing.T) {
	body := []byte("This is the body")
	waiting := make(chan struct{}, 1)
	writeErr := make(chan error, 1)
	s := httptest.NewUnstartedServer(GZIPHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			t.Errorf("the request came over %s, want HTTP/2", r.Proto)
		}
		w.Header().Set("Content-Type", "text/plain")
		waiting <- struct{}{}
		_, err := w.Write(body)
		writeErr <- err
	}), nil))
	s.EnableHTTP2 = true
	s.StartTLS()
	defer s.Close()
	get := func(ctx context.Context) (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, "GET", s.URL, nil)
		if err != nil {
			return nil, err
		}
		// Asking for gzip here keeps the client from decompressing.
		req.Header.Set("Accept-Encoding", "gzip")
		return s.Client().Do(req)
	}

	ordinary, stop := context.WithTimeout(context.Background(), 30*time.Second)
	defer stop()
	res, err := get(ordinary)
	if err != nil {
		t.Fatal(err)
	}
	within(t, waiting, "an ordinary request did not reach its handler")
	if err := within(t, writeErr, "the Write for an ordinary request did not return"); err != nil {
		t.Errorf("Write for an ordinary request: %s", err)
	}
	assertHeader("Content-Encoding", "gzip", res, t)
	sent, err := io.ReadAll(res.Body)
	res.Body.Close()
	if err != nil {
		t.Fatalf("reading the body of an ordinary request: %s", err)
	}
	if got := gunzip(t, sent); !bytes.Equal(got, body) {
		t.Errorf("an ordinary request got the body %q, want %q", got, body)
	}

	release := holdAllCompressors(t)
	defer release()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	clientDone := make(chan struct{})
	go func() {
		defer close(clientDone)
		if res, err := get(ctx); err == nil {
			res.Body.Close()
		}
	}()
	select {
	case <-waiting:
	case <-time.After(30 * time.Second):
		t.Fatal("the request did not reach its handler")
	}
	select {
	case err := <-writeErr:
		t.Fatalf("with every compressor taken, a Write that needs one returned (error: %v) before one was free", err)
	case <-time.After(200 * time.Millisecond):
	}
	cancel()
	select {
	case err := <-writeErr:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("Write's error after the client cancelled its request = %v, want %v", err, context.Canceled)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("a Write waiting for a compressor didn't return when the client cancelled its request")
	}
	within(t, clientDone, "the client's cancelled request did not come to an end")
	release()
	wantCompressorsFree(t)
}

// TestEndedHTTP1RequestGetsItsWholeResponse checks that an HTTP/1 response
// is compressed and written whole although its request's context has ended.
// Go's HTTP/1 server ends a request's context when the client closes its
// sending side of the connection, and such a client is still reading.
func TestEndedHTTP1RequestGetsItsWholeResponse(t *testing.T) {
	body := []byte("This is the body")
	h := GZIPHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		if _, err := w.Write(body); err != nil {
			t.Errorf("Write with free compressors and an ended request: %s", err)
		}
	}), nil)
	// A response with no body of its own still owes the client the gzip
	// stream of nothing that its Content-Encoding promises.
	noBody := GZIPHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
	}), nil)
	want, wantNoBody := plainGzip(body), plainGzip()
	// Were the choice between a free compressor and the ended request made
	// at random, one try would pass half the time. Many tries don't.
	for i := range 64 {
		rec := httptest.NewRecorder()
		if got := serveAborted(t, h, rec, gzipRequest().WithContext(endedContext())); got != nil {
			t.Errorf("try %d: the response was aborted with %v", i, got)
		}
		if !bytes.Equal(rec.Body.Bytes(), want) {
			t.Errorf("try %d: the client got %d bytes, want the %d of the compressed body", i, rec.Body.Len(), len(want))
		}

		rec = httptest.NewRecorder()
		if got := serveAborted(t, noBody, rec, gzipRequest().WithContext(endedContext())); got != nil {
			t.Errorf("try %d, no body: the response was aborted with %v", i, got)
		}
		if !bytes.Equal(rec.Body.Bytes(), wantNoBody) {
			t.Errorf("try %d, no body: the client got %d bytes, want the %d of an empty gzip stream", i, rec.Body.Len(), len(wantNoBody))
		}
		if t.Failed() {
			break
		}
	}
}

// TestEndedHTTP1RequestWaitsForACompressor checks that an HTTP/1 response
// whose request's context has ended also gets its whole body when it first
// has to wait for a compressor.
func TestEndedHTTP1RequestWaitsForACompressor(t *testing.T) {
	body := []byte("This is the body")
	writeErr := make(chan error, 1)
	h := GZIPHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, err := w.Write(body)
		writeErr <- err
	}), nil)

	release := holdAllCompressors(t)
	defer release()
	rec := httptest.NewRecorder()
	var recovered any
	answered := make(chan struct{})
	go func() {
		defer close(answered)
		recovered = serveAborted(t, h, rec, gzipRequest().WithContext(endedContext()))
	}()
	select {
	case err := <-writeErr:
		t.Fatalf("with every compressor taken, a Write that needs one returned (error: %v) before one was free", err)
	case <-time.After(200 * time.Millisecond):
	}
	release()
	select {
	case err := <-writeErr:
		if err != nil {
			t.Errorf("Write, once a compressor was free: %s", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("a Write waiting for a compressor didn't return when one was free")
	}
	within(t, answered, "the response did not come to an end")
	if recovered != nil {
		t.Errorf("the response was aborted with %v", recovered)
	}
	if !bytes.Equal(rec.Body.Bytes(), plainGzip(body)) {
		t.Errorf("the client got %d bytes, want the %d of the compressed body", rec.Body.Len(), len(plainGzip(body)))
	}
}

// TestEndedHTTP2RequestIsRefusedACompressor checks what becomes of an HTTP/2
// response whose request's context has ended, which is when nothing can be
// written to its stream any more. It gets no compressor, and leaves the line
// for one if it is in it. Its handler is told by the error of its Write, and
// the response is aborted with nothing written for it: what is left of it
// must not pass for a whole response with an empty body.
func TestEndedHTTP2RequestIsRefusedACompressor(t *testing.T) {
	// writes returns a handler that writes a body, and a channel that gets
	// the error of that Write.
	writes := func() (http.HandlerFunc, <-chan error) {
		writeErr := make(chan error, 1)
		return GZIPHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusOK)
			_, err := w.Write([]byte("This is the body"))
			writeErr <- err
		}), nil), writeErr
	}
	noBody := GZIPHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
	}), nil)
	wantRefused := func(t *testing.T, recovered any, rec *httptest.ResponseRecorder) {
		t.Helper()
		if recovered != http.ErrAbortHandler {
			t.Errorf("the response ended with %v, want it aborted with http.ErrAbortHandler", recovered)
		}
		if rec.Body.Len() != 0 {
			t.Errorf("%d bytes of body were written for a response that was refused a compressor, want none", rec.Body.Len())
		}
	}

	t.Run("ended while it waits", func(t *testing.T) {
		h, writeErr := writes()
		release := holdAllCompressors(t)
		defer release()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		rec := httptest.NewRecorder()
		var recovered any
		over := make(chan struct{})
		go func() {
			defer close(over)
			recovered = serveAborted(t, h, rec, gzipRequestHTTP2(ctx))
		}()
		select {
		case err := <-writeErr:
			t.Fatalf("with every compressor taken, a Write that needs one returned (error: %v) before one was free", err)
		case <-time.After(200 * time.Millisecond):
		}
		cancel()
		select {
		case err := <-writeErr:
			if !errors.Is(err, context.Canceled) {
				t.Errorf("Write's error after its request ended = %v, want %v", err, context.Canceled)
			}
		case <-time.After(30 * time.Second):
			t.Fatal("a Write waiting for a compressor didn't return when its request ended")
		}
		within(t, over, "the response did not come to an end")
		wantRefused(t, recovered, rec)
		release()
		wantCompressorsFree(t)
	})

	t.Run("ended before its first write", func(t *testing.T) {
		// More of them than there are compressors, each with a compressor
		// free for it: none may take one, or keep one.
		for range 3 * allCompressors {
			h, writeErr := writes()
			rec := httptest.NewRecorder()
			recovered := serveAborted(t, h, rec, gzipRequestHTTP2(endedContext()))
			if err := within(t, writeErr, "the handler did not get as far as the end of its Write"); !errors.Is(err, context.Canceled) {
				t.Errorf("Write's error for a request that had ended = %v, want %v", err, context.Canceled)
			}
			wantRefused(t, recovered, rec)
			if t.Failed() {
				break
			}
		}
		wantCompressorsFree(t)
	})

	t.Run("ended, and no body", func(t *testing.T) {
		rec := httptest.NewRecorder()
		wantRefused(t, serveAborted(t, noBody, rec, gzipRequestHTTP2(endedContext())), rec)
		wantCompressorsFree(t)
	})
}

// failsOnce is a ResponseWriter whose first Write fails, as a client's
// connection can. It keeps every Write it gets.
type failsOnce struct {
	hdr    http.Header
	writes [][]byte
}

func (c *failsOnce) Header() http.Header { return c.hdr }
func (c *failsOnce) WriteHeader(int)     {}
func (c *failsOnce) Flush()              {}
func (c *failsOnce) Write(p []byte) (int, error) {
	c.writes = append(c.writes, bytes.Clone(p))
	if len(c.writes) == 1 {
		return 0, errors.New("the client's connection failed")
	}
	return len(p), nil
}

// TestFlushedBytesAreNotSentAgainAfterAFailedWrite checks that compressed
// bytes that a flush could not write to the client are given up, and not
// written a second time by the next flush or at the end of the body.
func TestFlushedBytesAreNotSentAgainAfterAFailedWrite(t *testing.T) {
	var firstFlush error
	h := GZIPHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		rc := http.NewResponseController(w)
		w.Write([]byte("first, "))
		firstFlush = rc.Flush()
		w.Write([]byte("second, "))
		rc.Flush()
		w.Write([]byte("third"))
	}), nil)
	c := &failsOnce{hdr: http.Header{}}
	serve(t, h, c, gzipRequest())

	if firstFlush == nil {
		t.Error("Flush, when the write to the client failed: want an error, got none")
	}
	if len(c.writes) == 0 {
		t.Fatal("nothing was written to the client")
	}
	for i, p := range c.writes[1:] {
		if bytes.Contains(p, c.writes[0]) {
			t.Errorf("write %d to the client holds the %d bytes again whose own write had failed", i+2, len(c.writes[0]))
		}
	}
	wantCompressorsFree(t)
}
