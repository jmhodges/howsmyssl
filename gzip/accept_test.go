package gzip

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

// Accept-Encoding gives each coding a weight, and a weight of zero means
// "never send me this" (RFC 9110, section 12.5.3). A client that rules gzip
// out must get the plain body.
func TestAcceptEncodingWeights(t *testing.T) {
	const body = "This is the body"
	h := GZIPHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Write([]byte(body))
	}), nil)

	tests := []struct {
		acceptEncoding []string
		gzipped        bool
	}{
		{[]string{"gzip"}, true},
		{[]string{"GZip"}, true},
		{[]string{"x-gzip"}, true},
		{[]string{"gzip, deflate, br"}, true},
		{[]string{"deflate, gzip;q=0.5"}, true},
		{[]string{"gzip; q=1.0"}, true},
		{[]string{"deflate", "gzip"}, true},
		{[]string{"*"}, true},
		{[]string{"br, *;q=0.1"}, true},

		{nil, false},
		{[]string{""}, false},
		{[]string{"identity"}, false},
		{[]string{"deflate, br"}, false},
		{[]string{"gzip;q=0"}, false},
		{[]string{"gzip; q=0.000"}, false},
		{[]string{"identity, gzip;q=0"}, false},
		{[]string{"gzip;q=0, *"}, false},
		{[]string{"*;q=0"}, false},
		{[]string{"identity;q=1, *;q=0"}, false},
	}
	for _, tc := range tests {
		r := httptest.NewRequest("GET", "/", nil)
		for _, v := range tc.acceptEncoding {
			r.Header.Add("Accept-Encoding", v)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		gotGzip := rec.Header().Get("Content-Encoding") == "gzip"
		if gotGzip != tc.gzipped {
			t.Errorf("Accept-Encoding %q: gzipped want %t, got %t", tc.acceptEncoding, tc.gzipped, gotGzip)
		}
		if !gotGzip && rec.Body.String() != body {
			t.Errorf("Accept-Encoding %q: plain body want %q, got %q", tc.acceptEncoding, body, rec.Body.String())
		}
		if rec.Header().Get("Vary") != "Accept-Encoding" {
			t.Errorf("Accept-Encoding %q: Vary want Accept-Encoding, got %q", tc.acceptEncoding, rec.Header().Get("Vary"))
		}
	}
}

// A partial response says which bytes of the file it carries. Compressing
// those bytes afterwards would make that statement false, so a 206 goes out
// as the file server wrote it.
func TestRangeResponseIsNotGzipped(t *testing.T) {
	content := strings.Repeat("body { color: red } ", 200)
	fsys := fstest.MapFS{"a.css": {Data: []byte(content)}}
	h := GZIPHandler(http.FileServer(http.FS(fsys)), nil)

	r := httptest.NewRequest("GET", "/a.css", nil)
	r.Header.Set("Accept-Encoding", "gzip")
	r.Header.Set("Range", "bytes=10-109")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)

	if rec.Code != http.StatusPartialContent {
		t.Fatalf("status: want 206, got %d", rec.Code)
	}
	if got := rec.Header().Get("Content-Range"); got != "bytes 10-109/4000" {
		t.Errorf("Content-Range: got %q", got)
	}
	if got := rec.Header().Get("Content-Encoding"); got != "" {
		t.Errorf("Content-Encoding: want none on a partial response, got %q", got)
	}
	if got := rec.Header().Get("Content-Length"); got != "100" {
		t.Errorf("Content-Length: want 100, got %q", got)
	}
	if got := rec.Body.String(); got != content[10:110] {
		t.Errorf("body: want bytes 10 to 109 of the file, got %d bytes: %q", len(got), got)
	}

	// Several ranges go out as one multipart body, with no Content-Range of
	// its own. The default filter skips its content type, so use a filter
	// that would compress anything.
	all := GZIPHandler(http.FileServer(http.FS(fsys)), func(http.ResponseWriter, *http.Request) bool { return true })
	r = httptest.NewRequest("GET", "/a.css", nil)
	r.Header.Set("Accept-Encoding", "gzip")
	r.Header.Set("Range", "bytes=0-9,20-29")
	rec = httptest.NewRecorder()
	all.ServeHTTP(rec, r)
	if rec.Code != http.StatusPartialContent {
		t.Fatalf("multipart status: want 206, got %d", rec.Code)
	}
	if got := rec.Header().Get("Content-Encoding"); got != "" {
		t.Errorf("multipart Content-Encoding: want none on a partial response, got %q", got)
	}
	if !strings.Contains(rec.Body.String(), content[20:30]) {
		t.Errorf("multipart body: want plain bytes 20 to 29 in it, got %q", rec.Body.String())
	}

	// The whole file is still compressed.
	r = httptest.NewRequest("GET", "/a.css", nil)
	r.Header.Set("Accept-Encoding", "gzip")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Encoding") != "gzip" {
		t.Errorf("whole file: want 200 with gzip, got %d with %q", rec.Code, rec.Header().Get("Content-Encoding"))
	}
}
