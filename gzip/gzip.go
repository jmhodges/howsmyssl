package gzip

import (
	"bytes"
	"compress/gzip"
	"errors"
	"net/http"
	"strconv"
	"strings"
)

// Thanks to Andrew Gerrand for inspiration:
// https://groups.google.com/d/msg/golang-nuts/eVnTcMwNVjM/4vYU8id9Q2UJ
//
// Also, node's Connect library implementation of the compress middleware:
// https://github.com/senchalabs/connect/blob/master/lib/middleware/compress.js
//
// And StackOverflow's explanation of Vary: Accept-Encoding header:
// http://stackoverflow.com/questions/7848796/what-does-varyaccept-encoding-mean

// maxCompressors is how many compressors there are, for every handler that
// GZIPHandler makes together. A compressor is compress/flate's tables, which
// are costly to make and to keep, so there is a fixed number of them, used by
// one response after another. A response that needs a compressor while they
// are all taken waits for one: see waitForCompressor.
//
// A response takes a compressor at its first compressed write or flush, or
// when its handler returns having done neither. It gives it back when its
// handler has returned, before any of the body is sent to the client. So a
// client that is slow to read, or not reading at all, holds no compressor:
// while its response is written to it, it holds the compressed bytes of that
// response.
//
// What a handler does between its first compressed write and its return, it
// does with a compressor held. The handlers of this server have read the
// request and have the body in memory by then, so a compressor is held for
// CPU work alone, and more compressors than CPUs would not answer sooner. The
// one exception is a handler that flushes in the middle of a body: it keeps
// its compressor while the flushed bytes are sent.
const maxCompressors = 8

// A compressor is a gzip writer that one response after another uses. Making
// one for each response would have every response allocate those tables anew.
type compressor struct {
	// gz writes its output to the compressor itself, which passes it on to
	// dst. It is made when the compressor is first used.
	gz *gzip.Writer
	// dst is the buffer of the response that has the compressor, and nil
	// while none has, so that a compressor waiting to be used keeps no
	// reference to the last response.
	dst *bytes.Buffer
}

func (c *compressor) Write(p []byte) (int, error) {
	return c.dst.Write(p)
}

// idleCompressors holds the compressors that no response has.
var idleCompressors = func() chan *compressor {
	idle := make(chan *compressor, maxCompressors)
	for range maxCompressors {
		idle <- &compressor{}
	}
	return idle
}()

// Internal gzipped writer that satisfies both the (body) writer in gzipped format,
// and maintains the rest of the ResponseWriter interface for header manipulation.
// Like the ResponseWriter it wraps, it is for one goroutine at a time, and not
// for use after the handler has returned.
type gzipResponseWriter struct {
	http.ResponseWriter
	r        *http.Request // Keep a hold of the Request, for the filter function
	filtered bool          // Has the request been run through the filter function?
	dogzip   bool          // Should we do GZIP compression for this request?
	filterFn func(http.ResponseWriter, *http.Request) bool

	// comp compresses into buf, never straight to the ResponseWriter, so
	// that a compressor never waits on the client, except while a flush is
	// written: see FlushError. It is nil before the first compressed write
	// or flush, and again once the handler has returned.
	comp *compressor
	// buf is the compressed body that has not been written to the
	// ResponseWriter yet. The whole compressed body is collected here, unless
	// the handler flushes, so this wrapper is for responses of bounded size.
	buf bytes.Buffer
	// handlerDone is set once the handler has returned. A write after that
	// gets no compressor: it would never be given back.
	handlerDone bool
}

// errHandlerDone is the error of a compressed write that comes after the
// handler has returned.
var errHandlerDone = errors.New("gzip: write after the handler returned")

// waitForCompressor returns one of the maxCompressors, once one is free for
// r's response. Whether the end of r's context ends the wait depends on what
// that end says about the client.
//
// On HTTP/1 it doesn't say that the client is gone. net/http also ends the
// context of a request whose client has closed only its sending side of the
// connection, and that client is still reading and is to get its whole
// response. So an HTTP/1 response keeps its place in line whatever its
// context says. The handlers of this server hold a compressor for CPU work
// alone (see maxCompressors), so the line moves. An HTTP/1 connection carries
// one request at a time, so a client has one place in line for each
// connection it has opened, and keeps that place if it closes the connection.
//
// On HTTP/2 a client ends its side of a stream with every request, which
// doesn't end the context. The context that the server gave the request ends
// once the stream is closed: the client has reset it, the server has reset
// it, as it does when a response takes too long to write, or the connection
// is gone. Nothing can be written to a closed stream. (A graceful shutdown of
// the server ends neither protocol's contexts.) A response whose context has
// ended when it asks gets no compressor, also not a free one, and one whose
// context ends while it waits leaves the line. Both get the context's error:
// requests whose streams are closed, many to a connection, must neither
// stand in line ahead of the clients that are there nor be compressed for
// nobody. A context stays ended, so a response that was refused once is
// refused from then on.
//
// The protocol is read from r.ProtoMajor. net/http's HTTP/1 server hands a
// handler one request with a major version of 2, the request line "PRI *
// HTTP/2.0" that opens an HTTP/2 connection. It is treated as HTTP/2 here.
func waitForCompressor(r *http.Request) (*compressor, error) {
	if r.ProtoMajor < 2 {
		return <-idleCompressors, nil
	}
	ctx := r.Context()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case comp := <-idleCompressors:
		return comp, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// gzipWriter returns the gzip writer for the response's body, first waiting
// for a compressor if the response doesn't have one yet. Its error is
// errHandlerDone, or the error that waitForCompressor gave up with.
func (w *gzipResponseWriter) gzipWriter() (*gzip.Writer, error) {
	if w.comp == nil {
		if w.handlerDone {
			return nil, errHandlerDone
		}
		comp, err := waitForCompressor(w.r)
		if err != nil {
			return nil, err
		}
		w.comp = comp
		w.comp.dst = &w.buf
		if w.comp.gz == nil {
			w.comp.gz = gzip.NewWriter(w.comp)
		} else {
			// Reset starts a new gzip stream. Nothing that an earlier
			// response compressed, also one that was cut short, gets
			// into this one.
			w.comp.gz.Reset(w.comp)
		}
	}
	return w.comp.gz, nil
}

// releaseCompressor gives the response's compressor back, if it has one, so
// that another response can have it.
func (w *gzipResponseWriter) releaseCompressor() {
	if w.comp != nil {
		w.comp.dst = nil
		idleCompressors <- w.comp
		w.comp = nil
	}
}

// writeBuffered writes the compressed bytes collected so far to the client.
// They are not kept if that write fails: a later flush must not send them a
// second time.
func (w *gzipResponseWriter) writeBuffered() error {
	_, err := w.ResponseWriter.Write(w.buf.Bytes())
	w.buf.Reset()
	return err
}

// finish ends a compressed body once the handler has returned: it closes the
// gzip stream, gives the compressor back, and only then sends the client what
// was compressed. The order is the point. A write to the client can block,
// and the response must not be holding a compressor while it does.
//
// A response that was refused a compressor has compressed none of its body,
// while its status and headers are those of a whole response. It is aborted,
// the way net/http has a handler abort a response, so that nothing a client
// could take for the whole response goes out.
func (w *gzipResponseWriter) finish() {
	if !w.dogzip {
		return
	}
	gz, err := w.gzipWriter()
	if err != nil {
		panic(http.ErrAbortHandler)
	}
	gz.Close()
	w.releaseCompressor()
	// buf grew by doubling, so as much as half of it is unused. What is kept
	// while the client reads is a copy that is only as large as the body,
	// and buf itself is let go.
	body := bytes.Clone(w.buf.Bytes())
	w.buf = bytes.Buffer{}
	w.ResponseWriter.Write(body)
}

// Make sure the filter function is applied. code is the status the response
// goes out with.
func (w *gzipResponseWriter) applyFilter(code int) {
	if !w.filtered {
		// A partial response carries only some bytes of the file, as its
		// Content-Range or multipart body says. Compressing them would make
		// that wrong, so it goes out as it is.
		partial := code == http.StatusPartialContent
		if w.dogzip = !partial && w.filterFn(w, w.r); w.dogzip {
			setGzipHeaders(w.Header())
		}
		w.filtered = true
	}
}

// Unambiguous Write() implementation (otherwise both ResponseWriter and Writer
// want to claim this method).
func (w *gzipResponseWriter) Write(b []byte) (int, error) {
	w.applyFilter(http.StatusOK)
	if w.dogzip {
		// Write compressed
		gz, err := w.gzipWriter()
		if err != nil {
			return 0, err
		}
		return gz.Write(b)
	}
	// Write uncompressed
	return w.ResponseWriter.Write(b)
}

// Intercept the WriteHeader call to correctly set the GZIP headers.
func (w *gzipResponseWriter) WriteHeader(code int) {
	w.applyFilter(code)
	w.ResponseWriter.WriteHeader(code)
}

// Implement WrapWriter interface
func (w *gzipResponseWriter) WrappedWriter() http.ResponseWriter {
	return w.ResponseWriter
}

// Unwrap returns the underlying http.ResponseWriter so that
// http.ResponseController can reach its optional methods (deadlines, Hijack,
// EnableFullDuplex) through this wrapper.
func (w *gzipResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

// FlushError flushes the compressed bytes buffered in the gzip writer to the
// underlying http.ResponseWriter, and then flushes that. Without it,
// http.ResponseController would find Flush on the underlying writer through
// Unwrap and skip the gzip writer's buffer, sending nothing new to the client.
//
// The body goes on after a flush, so the response keeps its compressor while
// the flushed bytes are written to the client. See maxCompressors.
//
// http.ResponseController prefers FlushError over Flush and Unwrap, so this
// is what it calls.
func (w *gzipResponseWriter) FlushError() error {
	// Decide on compression before the headers go out with the flush, so
	// they match the body that follows.
	w.applyFilter(http.StatusOK)
	if w.dogzip {
		gz, err := w.gzipWriter()
		if err != nil {
			return err
		}
		if err := gz.Flush(); err != nil {
			return err
		}
		if err := w.writeBuffered(); err != nil {
			return err
		}
	}
	return http.NewResponseController(w.ResponseWriter).Flush()
}

// Flush implements http.Flusher for callers that type assert for it instead
// of using http.ResponseController. Use FlushError to see errors.
func (w *gzipResponseWriter) Flush() {
	_ = w.FlushError()
}

var (
	defaultFilterTypes = [...]string{
		"text",
		"javascript",
		"json",
	}
)

// Default filter to check if the response should be GZIPped.
// By default, all text (html, css, xml, ...), javascript and json
// content types are candidates for GZIP.
func defaultFilter(w http.ResponseWriter, r *http.Request) bool {
	hdr := w.Header()
	for _, tp := range defaultFilterTypes {
		ok := HeaderMatch(hdr, "Content-Type", HmContains, tp)
		if ok {
			return true
		}
	}
	return false
}

// GZIPHandlerFunc is the same as GZIPHandler, it is just a convenience
// signature that accepts a func(http.ResponseWriter, *http.Request) instead of
// a http.Handler interface. It saves the boilerplate http.HandlerFunc() cast.
func GZIPHandlerFunc(h http.HandlerFunc, filterFn func(http.ResponseWriter, *http.Request) bool) http.HandlerFunc {
	return GZIPHandler(h, filterFn)
}

// Gzip compression HTTP handler. If the client supports it, it compresses the response
// written by the wrapped handler. The filter function is called when the response is about
// to be written to determine if compression should be applied. If this argument is nil,
// the default filter will GZIP only content types containing /json|text|javascript/.
func GZIPHandler(h http.Handler, filterFn func(http.ResponseWriter, *http.Request) bool) http.HandlerFunc {
	if filterFn == nil {
		filterFn = defaultFilter
	}
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := getGzipWriter(w); ok {
			// Self-awareness, gzip handler is already set up
			h.ServeHTTP(w, r)
			return
		}
		hdr := w.Header()
		setVaryHeader(hdr)

		// Do nothing on a HEAD request
		if r.Method == "HEAD" {
			h.ServeHTTP(w, r)
			return
		}
		if !acceptsGzip(r.Header) {
			// No gzip support from the client, return uncompressed
			h.ServeHTTP(w, r)
			return
		}

		// Prepare a gzip response container
		gzw := &gzipResponseWriter{
			ResponseWriter: w,
			r:              r,
			filterFn:       filterFn,
		}
		// A handler that panics must still give its compressor back, and a
		// write that comes after it must not take another.
		defer func() {
			gzw.handlerDone = true
			gzw.releaseCompressor()
		}()
		h.ServeHTTP(gzw, r)
		// Iff the handler completed successfully (no panic) and GZIP was indeed used, close the gzip stream
		// and write the compressed body to the underlying writer.
		gzw.finish()
	}
}

// Add the vary by "accept-encoding" header if it is not already set.
func setVaryHeader(hdr http.Header) {
	if !HeaderMatch(hdr, "Vary", HmContains, "accept-encoding") {
		hdr.Add("Vary", "Accept-Encoding")
	}
}

// Checks if the client accepts GZIP-encoded responses. Each coding in
// Accept-Encoding may carry a weight, and a weight of zero means the client
// refuses that coding (RFC 9110, section 12.5.3). What the client says about
// gzip itself wins over what it says about "*".
func acceptsGzip(hdr http.Header) bool {
	gzipSeen, gzipOK, starOK := false, false, false
	for _, v := range hdr["Accept-Encoding"] {
		for part := range strings.SplitSeq(v, ",") {
			coding, params, _ := strings.Cut(part, ";")
			wanted := codingWeight(params) > 0
			switch strings.ToLower(strings.TrimSpace(coding)) {
			case "gzip", "x-gzip":
				gzipSeen = true
				gzipOK = gzipOK || wanted
			case "*":
				starOK = starOK || wanted
			}
		}
	}
	if gzipSeen {
		return gzipOK
	}
	return starOK
}

// codingWeight returns the q value among a coding's parameters, or 1 if there
// is none or it can't be read.
func codingWeight(params string) float64 {
	for p := range strings.SplitSeq(params, ";") {
		name, val, ok := strings.Cut(p, "=")
		if !ok || strings.ToLower(strings.TrimSpace(name)) != "q" {
			continue
		}
		q, err := strconv.ParseFloat(strings.TrimSpace(val), 64)
		if err != nil {
			return 1
		}
		return q
	}
	return 1
}

func setGzipHeaders(hdr http.Header) {
	// The content-type will be explicitly set somewhere down the path of handlers
	hdr.Set("Content-Encoding", "gzip")
	hdr.Del("Content-Length")
}

// Helper function to retrieve the gzip writer.
func getGzipWriter(w http.ResponseWriter) (*gzipResponseWriter, bool) {
	gz, ok := GetResponseWriter(w, func(tst http.ResponseWriter) bool {
		_, ok := tst.(*gzipResponseWriter)
		return ok
	})
	if ok {
		return gz.(*gzipResponseWriter), true
	}
	return nil, false
}
