package main

import (
	"expvar"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestStaticInvalidPathIsNotFound checks that a request under /s/ for a name
// that can't be a file, like one that isn't valid UTF-8, gets a 404 and not a
// 500, and that real files still come back.
func TestStaticInvalidPathIsNotFound(t *testing.T) {
	stats := newStatusStats(new(expvar.Map).Init())
	tm := tlsMux("www.howsmyssl.com", "www.howsmyssl.com", "", makeStaticHandler(stats), http.NotFound, nil, newTestLogger(t), newTestLogger(t))
	tests := []struct {
		path string
		want int
	}{
		{"/s/%ff", http.StatusNotFound},
		{"/s/css/%cb.css", http.StatusNotFound},
		{"/s/%c3%28", http.StatusNotFound},
		{"/s/nope.html", http.StatusNotFound},
		{"/s/about.html", http.StatusOK},
	}
	for _, tc := range tests {
		t.Run(tc.path, func(t *testing.T) {
			r := httptest.NewRequest("GET", "https://www.howsmyssl.com"+tc.path, nil)
			w := httptest.NewRecorder()
			tm.ServeHTTP(w, r)
			if w.Code != tc.want {
				t.Errorf("GET %s: status %d, want %d", tc.path, w.Code, tc.want)
			}
		})
	}
}
