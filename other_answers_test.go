package main

import (
	"errors"
	"expvar"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/google/go-cmp/cmp"

	howhttptest "github.com/jmhodges/howsmyssl/howhttp/httptest"
)

// The page is served at "/" and nowhere else: any other path that no other
// handler takes gets a 404, with the headers every answer carries, and never
// the report.
func TestWebAnswersNotFoundOffTheRootPath(t *testing.T) {
	index = loadIndex()
	stats := newStatusStats(new(expvar.Map).Init())
	am := &allowMaps{
		AllowTheseDomains: make(map[string]bool),
		AllowSubdomainsOn: make(map[string]bool),
		BlockedDomains:    make(map[string]bool),
	}
	ama := &atomic.Pointer[allowMaps]{}
	ama.Store(am)
	oa := newOriginAllower(ama, "testhostname", nullLogClient{}, new(expvar.Map).Init(), newTestLogger(t))
	tm := tlsMux("", "www.howsmyssl.com", "www.howsmyssl.com", makeStaticHandler(stats), handleWeb, oa, newTestLogger(t), newTestLogger(t))
	for _, path := range []string{"/nope", "/index.html", "/a/", "/a/check/", "/a/check.json", "/healthcheck/"} {
		t.Run(path, func(t *testing.T) {
			w := httptest.NewRecorder()
			tm.ServeHTTP(w, httptest.NewRequest("GET", "https://www.howsmyssl.com"+path, nil))
			if w.Code != http.StatusNotFound {
				t.Errorf("status: want %d, got %d", http.StatusNotFound, w.Code)
			}
			if got := w.Body.String(); got != "404 Not Found\n" {
				t.Errorf("body: want %q, got %q", "404 Not Found\n", got)
			}
			for name, want := range map[string][]string{
				"Connection":                {"close"},
				"Content-Type":              {"text/plain; charset=utf-8"},
				"Strict-Transport-Security": {apiFieldHSTS},
				"Vary":                      {"Accept-Encoding"},
			} {
				if got := w.Header().Values(name); !cmp.Equal(want, got) {
					t.Errorf("%s: want %q, got %q", name, want, got)
				}
			}
		})
	}
}

// When a report can't be rendered, the answer is the same 500 as for a
// request with no TLS connection behind it, and nothing of the half-made
// answer goes out. TestAPIFieldHeadersOnAFailedAnswer covers only the missing
// connection. No report the server builds today fails to render, so the
// renderer here is one that does.
func TestReportAnswers500WhenRenderingFails(t *testing.T) {
	ns := new(expvar.Map).Init()
	stats := newStatusStats(ns)
	failing := func(r *http.Request, rep *connReport) ([]byte, int, string, error) {
		return []byte("half a report"), http.StatusOK, htmlContentType, errors.New("rendering failed, as this test wants")
	}
	srv := howhttptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handleTLSClientInfo(w, r, stats, failing)
	}))
	t.Cleanup(srv.Close)

	resp, err := srv.Client().Get(srv.URL + "/")
	if err != nil {
		t.Fatalf("Get: %s", err)
	}
	b, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("ReadAll: %s", err)
	}
	if resp.StatusCode != http.StatusInternalServerError {
		t.Errorf("status: want %d, got %d", http.StatusInternalServerError, resp.StatusCode)
	}
	if string(b) != "500 Internal Server Error" {
		t.Errorf("body: want %q, got %q", "500 Internal Server Error", b)
	}
	if got := resp.Header.Values("Content-Type"); !cmp.Equal([]string{"text/plain"}, got) {
		t.Errorf("Content-Type: want [text/plain], got %q", got)
	}
	if got := resp.Header.Values("Access-Control-Allow-Origin"); !cmp.Equal([]string{"*"}, got) {
		t.Errorf("Access-Control-Allow-Origin: want [*], got %q", got)
	}
	if got := stats.status5xx.Value(); got != 1 {
		t.Errorf("5xx answers counted: want 1, got %d", got)
	}
	if got := stats.status2xx.Value(); got != 0 {
		t.Errorf("2xx answers counted: want 0, got %d", got)
	}
}

// The health check answers 200 "ok" on the HTTPS server, for the site's own
// host and for any other (a probe asks by IP address), and on the plain HTTP
// server, where the deployment's probes ask it. Every other path of the plain
// HTTP server is a redirect to the site over HTTPS.
func TestHealthcheckAnswers(t *testing.T) {
	tm := tlsMux("www.howsmyssl.com", "www.howsmyssl.com", "", http.NotFoundHandler(), http.NotFound, nil, newTestLogger(t), newTestLogger(t))
	pm := plaintextMux("www.howsmyssl.com", newTestLogger(t))
	for _, tc := range []struct {
		name    string
		handler http.Handler
		url     string
	}{
		{"HTTPS, the site's own host", tm, "https://www.howsmyssl.com/healthcheck"},
		{"HTTPS, another host", tm, "https://10.0.0.7:10443/healthcheck"},
		{"HTTP, the site's own host", pm, "http://www.howsmyssl.com/healthcheck"},
		{"HTTP, another host", pm, "http://10.0.0.7:10080/healthcheck"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			tc.handler.ServeHTTP(w, httptest.NewRequest("GET", tc.url, nil))
			if w.Code != http.StatusOK {
				t.Errorf("status: want %d, got %d", http.StatusOK, w.Code)
			}
			if got := w.Body.String(); got != "ok" {
				t.Errorf("body: want %q, got %q", "ok", got)
			}
		})
	}

	t.Run("HTTP, any other path", func(t *testing.T) {
		w := httptest.NewRecorder()
		pm.ServeHTTP(w, httptest.NewRequest("GET", "http://10.0.0.7:10080/a/check?callback=cb", nil))
		if w.Code != http.StatusMovedPermanently {
			t.Errorf("status: want %d, got %d", http.StatusMovedPermanently, w.Code)
		}
		if got, want := w.Header().Get("Location"), "https://www.howsmyssl.com/a/check?callback=cb"; got != want {
			t.Errorf("Location: want %q, got %q", want, got)
		}
	})
}

// A redirect from another host keeps the Vary value that the gzip handler
// set and adds its own, and a caller that asked for JSON gets an empty JSON
// object as the redirect's body. TestJSONRedirectContentType looks for
// "Accept" in Vary and not at what else is there, and not at the body.
func TestRedirectVaryAndJSONBody(t *testing.T) {
	tm := tlsMux("www.howsmyssl.com", "www.howsmyssl.com", "", http.NotFoundHandler(), http.NotFound, nil, newTestLogger(t), newTestLogger(t))
	for _, tc := range []struct {
		name     string
		accept   string
		wantBody string
	}{
		{"JSON", "application/json", "{}"},
		{"HTML", "text/html", "<a href=\"https://www.howsmyssl.com/a/check\">Moved Permanently</a>.\n\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "https://www.howsmytls.com/a/check", nil)
			r.Header.Set("Accept", tc.accept)
			w := httptest.NewRecorder()
			tm.ServeHTTP(w, r)
			if w.Code != http.StatusMovedPermanently {
				t.Fatalf("status: want %d, got %d", http.StatusMovedPermanently, w.Code)
			}
			if got, want := w.Header().Values("Vary"), []string{"Accept-Encoding", "Accept"}; !cmp.Equal(want, got) {
				t.Errorf("Vary: want %q, got %q", want, got)
			}
			if got := w.Body.String(); got != tc.wantBody {
				t.Errorf("body: want %q, got %q", tc.wantBody, got)
			}
		})
	}
}

// A HEAD request to an ACME challenge path that the server answers itself
// gets Content-Length: 0, like the GET. net/http works the length of an empty
// body out for a GET, and for a HEAD only says what the handler set.
// TestACMERedirect reads the status and the Location of GET answers.
func TestACMEHeadAnswersSayTheirLengthIsZero(t *testing.T) {
	stats := newStatusStats(new(expvar.Map).Init())
	tests := []struct {
		name   string
		acme   string
		path   string
		status int
	}{
		{"no redirect configured", "", "/.well-known/acme-challenge/abc", http.StatusNotFound},
		{"no redirect configured, bare path", "", "/.well-known/acme-challenge/", http.StatusNotFound},
		{"bare path", "https://acme.example.com", "/.well-known/acme-challenge/", http.StatusOK},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tm := tlsMux("", "www.howsmyssl.com", tc.acme, makeStaticHandler(stats), http.NotFound, nil, newTestLogger(t), newTestLogger(t))
			srv := howhttptest.NewServer(tm)
			t.Cleanup(srv.Close)
			for _, method := range []string{"HEAD", "GET"} {
				req, err := http.NewRequest(method, srv.URL+tc.path, nil)
				if err != nil {
					t.Fatal(err)
				}
				// Asked for by name, so that the client doesn't ask for
				// gzip on its own and hide the headers of what it unpacks.
				req.Header.Set("Accept-Encoding", "identity")
				resp, err := srv.Client().Do(req)
				if err != nil {
					t.Fatalf("%s: %s", method, err)
				}
				b, err := io.ReadAll(resp.Body)
				resp.Body.Close()
				if err != nil {
					t.Fatalf("%s: ReadAll: %s", method, err)
				}
				if resp.StatusCode != tc.status {
					t.Errorf("%s: status want %d, got %d", method, tc.status, resp.StatusCode)
				}
				if len(b) != 0 {
					t.Errorf("%s: want an empty body, got %q", method, b)
				}
				if got := resp.Header.Values("Content-Length"); !cmp.Equal([]string{"0"}, got) {
					t.Errorf("%s: Content-Length want [0], got %q", method, got)
				}
			}
		})
	}
}
