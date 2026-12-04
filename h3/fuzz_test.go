package h3

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"golang.org/x/net/quic"
)

// FuzzDecodeFieldSection decodes a client's HEADERS payload and makes a
// request of it, as readRequest does. What decodes must stay under the size
// limit and survive a round trip through our encoder.
func FuzzDecodeFieldSection(f *testing.F) {
	good := []headerField{{":method", "GET"}, {":scheme", "https"}, {":authority", "localhost"}, {":path", "/a?b=c"}, {"cookie", "a=b"}, {"cookie", "c=d"}}
	f.Add(appendFieldSection(nil, good))
	f.Add([]byte{0, 0, 0xd1, 0xd7, 0x50, 0x01, 'x', 0xc1})              // static GET, https, name ref
	f.Add([]byte{0, 0, 0x5f, 0x1d, 0x8a, 0x9d, 0x29, 0xad, 0x17, 0x18}) // Huffman value
	f.Add([]byte{0, 0, 0x2f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f})
	f.Add([]byte{0x01, 0x00})
	const maxSize = 4096
	f.Fuzz(func(t *testing.T, b []byte) {
		fields, err := decodeFieldSection(b, maxSize)
		if err != nil {
			return
		}
		size := 0
		for _, f := range fields {
			size += len(f.Name) + len(f.Value) + 32
		}
		if size > maxSize {
			t.Fatalf("decoded %d bytes of fields, over the %d byte limit", size, maxSize)
		}
		again, err := decodeFieldSection(appendFieldSection(nil, fields), maxSize)
		if err != nil {
			t.Fatalf("re-encoded fields don't decode: %s", err)
		}
		if len(fields) != 0 || len(again) != 0 {
			if diff := cmp.Diff(fields, again); diff != "" {
				t.Fatalf("round trip (-first +again):\n%s", diff)
			}
		}
		req, err := newRequest(fields)
		if err != nil {
			return
		}
		if req.URL == nil || req.Host == "" || req.Method == "" {
			t.Fatalf("newRequest made an incomplete request: %+v", req)
		}
	})
}

// panicLog is a writer for a Server's ErrorLog that counts the panics it
// logs, which serveRequest recovers from.
type panicLog struct {
	panics atomic.Int64
	last   atomic.Value
}

func (l *panicLog) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte("panic")) {
		l.panics.Add(1)
		l.last.Store(string(p))
	}
	return len(p), nil
}

// FuzzRequestStream sends a real server, over loopback QUIC, a request
// stream of req's bytes, after a unidirectional stream of uni's bytes when
// uni isn't empty. The handler reads the whole body, so the DATA frame
// parsing runs too. A panic in the server's own goroutines takes the fuzz
// process down; one that the request's recover catches is logged, and fails
// the input.
func FuzzRequestStream(f *testing.F) {
	plog := &panicLog{}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, io.LimitReader(r.Body, 1<<20))
		if n > 1<<20 {
			panic("read past the limit")
		}
		io.WriteString(w, "ok")
	})
	srv := &Server{
		Handler:        h,
		MaxHeaderBytes: 4096,
		ReadTimeout:    time.Second,
		WriteTimeout:   2 * time.Second,
		ErrorLog:       log.New(plog, "", 0),
	}
	cert, pool := testCert(f)
	ep, err := quic.Listen("udp", "127.0.0.1:0", &quic.Config{
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{"h3"},
			MinVersion:   tls.VersionTLS13,
		},
		MaxBidiRemoteStreams: 16,
		MaxUniRemoteStreams:  8,
	})
	if err != nil {
		f.Fatal(err)
	}
	go srv.Serve(ep)
	cep, err := quic.Listen("udp", "127.0.0.1:0", nil)
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		cep.Close(ctx)
		srv.Shutdown(ctx)
	})
	clientConf := &quic.Config{
		TLSConfig: &tls.Config{ServerName: "localhost", RootCAs: pool, NextProtos: []string{"h3"}, MinVersion: tls.VersionTLS13},
	}

	good := []headerField{{":method", "POST"}, {":scheme", "https"}, {":authority", "localhost"}, {":path", "/"}}
	data := func(b []byte) []byte { return append(appendFrameHeader(nil, frameData, uint64(len(b))), b...) }
	settings := append([]byte{byte(streamControl)}, appendFrameHeader(nil, frameSettings, 0)...)
	f.Add(headersFrame(good...), []byte(nil))
	f.Add(append(headersFrame(good...), data([]byte("hello"))...), settings)
	f.Add(append(append(headersFrame(good...), data([]byte("a"))...), headersFrame(headerField{"x-trailer", "v"})...), []byte(nil))
	f.Add(append(headersFrame(good...), appendFrameHeader(nil, frameData, 100)...), []byte(nil))
	f.Add(append(appendFrameHeader(nil, 0x21, 3), append([]byte{1, 2, 3}, headersFrame(good...)...)...), []byte{byte(streamQPACKEncoder), 0x3f, 0xe1, 0x1f})
	f.Add(append(headersFrame(good...), appendFrameHeader(nil, frameSettings, 0)...), []byte{0x21})

	var conn *quic.Conn
	f.Fuzz(func(t *testing.T, req, uni []byte) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if conn == nil {
			c, err := cep.Dial(ctx, "udp", ep.LocalAddr().String(), clientConf)
			if err != nil {
				t.Fatalf("Dial: %s", err)
			}
			conn = c
		}
		if len(uni) > 0 {
			st, err := conn.NewSendOnlyStream(ctx)
			if err != nil {
				conn.Abort(nil)
				conn = nil
				return
			}
			st.Write(uni)
			st.Flush()
		}
		st, err := conn.NewStream(ctx)
		if err != nil {
			conn.Abort(nil)
			conn = nil
			return
		}
		st.SetReadContext(ctx)
		st.Write(req)
		st.CloseWrite()
		_, err = io.ReadAll(st)
		st.CloseRead()
		var cce *quic.ConnectionCloseError
		if errors.As(err, &cce) || errors.Is(err, context.DeadlineExceeded) || (err != nil && strings.Contains(err.Error(), "closed")) {
			// The server closed the connection, or it is stuck: start again.
			conn.Abort(nil)
			conn = nil
		}
		if plog.panics.Load() > 0 {
			t.Fatalf("the server recovered from a panic: %s", plog.last.Load())
		}
	})
}
