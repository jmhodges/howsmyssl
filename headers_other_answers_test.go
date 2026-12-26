package main

import (
	"net/http"
	"os"
	"strconv"
	"testing"

	"github.com/google/go-cmp/cmp"

	howhttptest "github.com/jmhodges/howsmyssl/howhttp/httptest"
)

// TestResponseHeaders asks with GET for the page, the API, static files, the
// health check and a path that isn't there, on a server that answers for
// every host, and wants each to name a content type, whichever. These are the
// answers it doesn't ask for: the API's answer to a POST, both kinds of
// redirect, part of a static file, a range that can't be met, and what a
// server that has a host name of its own says to a request for another host.
// The health check is here again for the type it names. Each answer tells a
// browser not to guess its content type, says exactly what that type is,
// compressed or not, and says "no-store" if, and only if, it describes the
// client's own connection.
func TestResponseHeadersOnOtherAnswers(t *testing.T) {
	bare := apiFieldServer(t)
	named := gzipWireServer(t, "www.howsmyssl.com")

	about, err := os.ReadFile("static/about.html")
	if err != nil {
		t.Fatal(err)
	}
	const (
		html  = "text/html; charset=utf-8"
		plain = "text/plain; charset=utf-8"
	)
	tests := []struct {
		srv         *howhttptest.Server
		q           gzipWireRequest
		status      int
		contentType string
		// cacheControl is the Cache-Control header, or "" for none.
		cacheControl string
	}{
		{srv: bare, q: gzipWireRequest{method: "POST", path: "/a/check"}, status: http.StatusOK,
			contentType: "application/json", cacheControl: "no-store"},
		{srv: bare, q: gzipWireRequest{method: "POST", path: "/a/check?callback=parseTLS"}, status: http.StatusOK,
			contentType: "application/javascript", cacheControl: "no-store"},
		// These are the same for every client, so they may be cached.
		{srv: bare, q: gzipWireRequest{method: "GET", path: "/healthcheck"}, status: http.StatusOK, contentType: plain},
		{srv: bare, q: gzipWireRequest{method: "GET", path: "/.well-known/acme-challenge/abc"}, status: http.StatusFound, contentType: html},
		{srv: bare, q: gzipWireRequest{method: "GET", path: "/s/about.html", rangeHeader: "bytes=10-109"}, status: http.StatusPartialContent, contentType: html},
		{srv: bare, q: gzipWireRequest{method: "GET", path: "/s/about.html", rangeHeader: "bytes=" + strconv.Itoa(len(about)+1) + "-"},
			status: http.StatusRequestedRangeNotSatisfiable, contentType: plain},
		{srv: named, q: gzipWireRequest{method: "GET", path: "/a/check", host: "www.howsmytls.com"}, status: http.StatusMovedPermanently, contentType: html},
		{srv: named, q: gzipWireRequest{method: "GET", path: "/healthcheck", host: "10.0.0.7:10443"}, status: http.StatusOK, contentType: plain},
	}
	for _, proto := range gzipWireProtos {
		for _, tc := range tests {
			for _, acceptEncoding := range []string{"identity", "gzip"} {
				t.Run(proto+"/"+tc.q.String()+"/"+acceptEncoding, func(t *testing.T) {
					resp, _ := gzipWireDo(t, tc.srv, proto, tc.q, acceptEncoding)
					if resp.StatusCode != tc.status {
						t.Fatalf("status: want %d, got %d", tc.status, resp.StatusCode)
					}
					if got := resp.Header.Values("X-Content-Type-Options"); !cmp.Equal([]string{"nosniff"}, got) {
						t.Errorf("X-Content-Type-Options: want [nosniff], got %q", got)
					}
					var wantCacheControl []string
					if tc.cacheControl != "" {
						wantCacheControl = []string{tc.cacheControl}
					}
					if got := resp.Header.Values("Cache-Control"); !cmp.Equal(wantCacheControl, got) {
						t.Errorf("Cache-Control: want %q, got %q", wantCacheControl, got)
					}
					if got := resp.Header.Values("Content-Type"); !cmp.Equal([]string{tc.contentType}, got) {
						t.Errorf("Content-Type: want [%s], got %q", tc.contentType, got)
					}
				})
			}
		}
	}
}
