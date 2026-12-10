package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestACMERedirectKeepsEscapes checks that the ACME redirect puts the path in
// Location as the client escaped it, so an escaped "?", "#" or "/" stays part
// of the one path segment, and an escaped control byte never reaches the
// header raw.
func TestACMERedirectKeepsEscapes(t *testing.T) {
	const base = "https://acme.example.net/base"
	tests := []struct {
		path string
		want string
	}{
		{"/.well-known/acme-challenge/tok", base + "/.well-known/acme-challenge/tok"},
		{"/.well-known/acme-challenge/tok?x=1", base + "/.well-known/acme-challenge/tok?x=1"},
		{"/.well-known/acme-challenge/a%3Fb%23c", base + "/.well-known/acme-challenge/a%3Fb%23c"},
		{"/.well-known/acme-challenge/a%2Fb", base + "/.well-known/acme-challenge/a%2Fb"},
		{"/.well-known/acme-challenge/a%00b", base + "/.well-known/acme-challenge/a%00b"},
		{"/.well-known/acme-challenge/a%0D%0Ab", base + "/.well-known/acme-challenge/a%0D%0Ab"},
	}
	for _, tc := range tests {
		t.Run(tc.path, func(t *testing.T) {
			r := httptest.NewRequest("GET", tc.path, nil)
			w := httptest.NewRecorder()
			acmeRedirect(base).ServeHTTP(w, r)
			if w.Code != http.StatusFound {
				t.Errorf("status %d, want %d", w.Code, http.StatusFound)
			}
			if got := w.Header().Get("Location"); got != tc.want {
				t.Errorf("Location %q, want %q", got, tc.want)
			}
		})
	}
}
