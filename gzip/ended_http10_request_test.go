package gzip

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestEndedHTTP10RequestGetsItsWholeResponse checks that an HTTP/1.0 request
// counts as HTTP/1 when its context has ended: its response is compressed and
// written whole, as TestEndedHTTP1RequestGetsItsWholeResponse has it for
// HTTP/1.1.
func TestEndedHTTP10RequestGetsItsWholeResponse(t *testing.T) {
	body := []byte("This is the body")
	h := GZIPHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		if _, err := w.Write(body); err != nil {
			t.Errorf("Write with free compressors and an ended request: %s", err)
		}
	}), nil)
	want := plainGzip(body)
	// As in the HTTP/1.1 test: many tries, in case the choice between a
	// free compressor and the ended request is made at random.
	for i := range 64 {
		r := gzipRequest().WithContext(endedContext())
		r.Proto, r.ProtoMajor, r.ProtoMinor = "HTTP/1.0", 1, 0
		rec := httptest.NewRecorder()
		if got := serveAborted(t, h, rec, r); got != nil {
			t.Errorf("try %d: the response was aborted with %v", i, got)
		}
		if !bytes.Equal(rec.Body.Bytes(), want) {
			t.Errorf("try %d: the client got %d bytes, want the %d of the compressed body", i, rec.Body.Len(), len(want))
		}
		if t.Failed() {
			break
		}
	}
	wantCompressorsFree(t)
}
