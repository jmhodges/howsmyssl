package gzip

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// A q value that can't be read as a number counts as no q value at all, so
// the coding it stands beside is wanted. TestAcceptEncodingWeights gives every
// coding a weight that is a number, or none. A weight is read whole or not at
// all: one that starts as a number and goes on as something else is no number,
// and its leading digits don't count, so "q=0x" refuses nothing.
func TestAcceptEncodingUnreadableWeightIsWanted(t *testing.T) {
	const body = "This is the body"
	h := GZIPHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Write([]byte(body))
	}), nil)

	tests := []struct {
		acceptEncoding string
		gzipped        bool
	}{
		{"gzip;q=abc", true},
		{"gzip;q=", true},
		{"deflate, gzip;q=0.5x", true},
		{"br, *;q=one", true},
		{"gzip;q=0x", true},
		{"gzip;q=0.0x", true},
		{"gzip; q=0abc", true},
		{"br, *;q=0x", true},

		{"gzip;q=0", false},
		{"gzip;q=abc;q=0", true},
		{"gzip;q=0;q=abc", false},
	}
	for _, tc := range tests {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("Accept-Encoding", tc.acceptEncoding)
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
