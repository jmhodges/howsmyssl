package gzip

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// Accept-Encoding may come as several header lines, which read as one list
// (RFC 9110, section 5.3), and the name of the weight is "q" in either case
// (section 12.4.2). So gzip named on any of the lines is wanted, and "Q=0"
// refuses like "q=0". The grammar gives a coding nothing but a weight, but a
// weight that stands after some other parameter is read all the same:
// codingWeight looks for q among all of a coding's parameters.
// TestAcceptEncodingWeights has gzip on the last of its two lines only, and
// every weight written "q" as a coding's only parameter.
func TestAcceptEncodingLinesAndParameters(t *testing.T) {
	const body = "This is the body"
	h := GZIPHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Write([]byte(body))
	}), nil)

	tests := []struct {
		acceptEncoding []string
		gzipped        bool
	}{
		{[]string{"gzip", "deflate"}, true},
		{[]string{"gzip", "identity"}, true},
		{[]string{"deflate", "gzip", "br"}, true},
		{[]string{"*", "deflate"}, true},
		{[]string{"gzip;Q=1"}, true},
		{[]string{"gzip;x=1;q=0.5"}, true},

		{[]string{"gzip;q=0", "deflate"}, false},
		{[]string{"deflate", "identity"}, false},
		{[]string{"gzip;Q=0"}, false},
		{[]string{"gzip; Q=0.0"}, false},
		{[]string{"*;Q=0"}, false},
		{[]string{"gzip;x=1;q=0"}, false},
		{[]string{"gzip; level=9; q=0"}, false},
		{[]string{"*;x=1;q=0"}, false},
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
	}
}
