package main

import (
	"bytes"
	"compress/gzip"
	"errors"
	"expvar"
	"io"
	"net/http"
	"os"
	"strconv"
	"sync"
	"testing"

	"github.com/google/go-cmp/cmp"

	howhttptest "github.com/jmhodges/howsmyssl/howhttp/httptest"
)

// gzipWireServer runs the real handler tree on a real server. routeHost is
// the host name it answers for, or "" for every host. The page's handler is
// one whose rendering always fails, so that "/" is a 500: the answers of the
// page and the API as they are meant to be have their headers checked in
// TestAPIFieldHeadersOnEveryAnswer.
func gzipWireServer(t *testing.T, routeHost string) *howhttptest.Server {
	t.Helper()
	stats := newStatusStats(new(expvar.Map).Init())
	failing := func(r *http.Request, rep *connReport) ([]byte, int, string, error) {
		return nil, 0, "", errors.New("rendering failed, as this test wants")
	}
	web := func(w http.ResponseWriter, r *http.Request) {
		handleTLSClientInfo(w, r, stats, failing)
	}
	tm := tlsMux(routeHost, "www.howsmyssl.com", "https://acme.example.com", makeStaticHandler(stats), web, nil, newTestLogger(t), newTestLogger(t))
	// As in apiFieldServer: wait for every handler to return after the
	// server is closed, so that no request's log line is written to t after
	// the test has ended.
	var handlers sync.WaitGroup
	srv := howhttptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handlers.Add(1)
		defer handlers.Done()
		tm.ServeHTTP(w, r)
	}))
	t.Cleanup(handlers.Wait)
	t.Cleanup(srv.Close)
	return srv
}

// gzipWireRequest is one request of the tests below.
type gzipWireRequest struct {
	method string
	path   string
	// host is the Host header, or "" for the server's own address.
	host string
	// rangeHeader is the Range header, or "" for none.
	rangeHeader string
}

func (q gzipWireRequest) String() string {
	s := q.method + " " + q.path
	if q.host != "" {
		s += " for host " + q.host
	}
	if q.rangeHeader != "" {
		s += " with Range " + q.rangeHeader
	}
	return s
}

// gzipWireProtos are the protocols each request of the tests below is sent
// over, as ALPN names them.
var gzipWireProtos = []string{"http/1.1", "h2"}

// gzipWireDo sends q over proto with the Accept-Encoding given, on a
// connection of its own, and returns the answer and its body as the server
// sent it: the client neither asks for gzip by itself nor unpacks it, and
// follows no redirect.
func gzipWireDo(t *testing.T, srv *howhttptest.Server, proto string, q gzipWireRequest, acceptEncoding string) (*http.Response, []byte) {
	t.Helper()
	tlsConf := srv.ClientTLSConfig()
	tlsConf.NextProtos = []string{proto}
	tr := &http.Transport{TLSClientConfig: tlsConf, ForceAttemptHTTP2: proto == "h2", DisableCompression: true}
	defer tr.CloseIdleConnections()
	c := &http.Client{
		Transport:     tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	r, err := http.NewRequestWithContext(t.Context(), q.method, srv.URL+q.path, nil)
	if err != nil {
		t.Fatalf("%s: NewRequest: %s", q, err)
	}
	if q.host != "" {
		r.Host = q.host
	}
	r.Header.Set("Accept-Encoding", acceptEncoding)
	if q.rangeHeader != "" {
		r.Header.Set("Range", q.rangeHeader)
	}
	resp, err := c.Do(r)
	if err != nil {
		t.Fatalf("%s, Accept-Encoding %q: %s", q, acceptEncoding, err)
	}
	b, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("%s, Accept-Encoding %q: reading the body after %d bytes: %s", q, acceptEncoding, len(b), err)
	}
	if want := map[string]int{"http/1.1": 1, "h2": 2}[proto]; resp.ProtoMajor != want {
		t.Fatalf("%s: answered over HTTP/%d, want HTTP/%d", q, resp.ProtoMajor, want)
	}
	return resp, b
}

// A client that takes gzip gets every answer with a body compressed, whatever
// its status and whatever sent it: static files and the text file at
// /llms.txt, a file that isn't there, both kinds of redirect, a range that
// can't be met, a report that failed, and the API's answer to a POST. Each
// compressed answer is the plain one in everything else: the same status,
// type and Location, and a body that unpacks to the same bytes.
//
// TestAPIFieldHeadersOnEveryAnswer checks the compressed page and API
// answers to a GET, a 200 and a 400, and the gzip package's own tests
// compress only a 200 of their own handler. Two kinds of answer are not
// compressed, and are not asked for here: a 206, which the gzip package's
// TestRangeResponseIsNotGzipped holds, and a path with "/img/" in it, by a
// rule in tlsMux that no file of the site meets any more.
func TestEveryAnswerWithABodyIsCompressedForAClientThatTakesGzip(t *testing.T) {
	bare := gzipWireServer(t, "")
	named := gzipWireServer(t, "www.howsmyssl.com")
	// The API takes a POST as it takes a GET, and needs the real server.
	api := apiFieldServer(t)

	about, err := os.ReadFile("static/about.html")
	if err != nil {
		t.Fatal(err)
	}
	css, err := os.ReadFile("static/css/site.css")
	if err != nil {
		t.Fatal(err)
	}
	llms, err := os.ReadFile("static/llms.txt")
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		srv    *howhttptest.Server
		q      gzipWireRequest
		status int
		// body is the plain body, or nil where net/http or the server's own
		// handler words it and other tests hold those words.
		body []byte
		// location is the Location header, or "" for none.
		location string
		// contentRange is the Content-Range header, or "" for none.
		contentRange string
	}{
		{srv: bare, q: gzipWireRequest{method: "GET", path: "/s/about.html"}, status: http.StatusOK, body: about},
		{srv: bare, q: gzipWireRequest{method: "GET", path: "/s/css/site.css"}, status: http.StatusOK, body: css},
		{srv: bare, q: gzipWireRequest{method: "GET", path: "/s/llms.txt"}, status: http.StatusOK, body: llms},
		{srv: bare, q: gzipWireRequest{method: "GET", path: "/llms.txt"}, status: http.StatusOK, body: llms},
		{srv: api, q: gzipWireRequest{method: "POST", path: "/a/check"}, status: http.StatusOK},
		{srv: bare, q: gzipWireRequest{method: "GET", path: "/s/nope.html"}, status: http.StatusNotFound},
		{srv: bare, q: gzipWireRequest{method: "GET", path: "/"}, status: http.StatusInternalServerError, body: []byte("500 Internal Server Error")},
		{srv: bare, q: gzipWireRequest{method: "GET", path: "/.well-known/acme-challenge/abc"}, status: http.StatusFound,
			location: "https://acme.example.com/.well-known/acme-challenge/abc"},
		{srv: named, q: gzipWireRequest{method: "GET", path: "/a/check", host: "www.howsmytls.com"}, status: http.StatusMovedPermanently,
			location: "https://www.howsmyssl.com/a/check"},
		{srv: bare, q: gzipWireRequest{method: "GET", path: "/s/about.html", rangeHeader: "bytes=" + strconv.Itoa(len(about)+1) + "-"}, status: http.StatusRequestedRangeNotSatisfiable,
			contentRange: "bytes */" + strconv.Itoa(len(about))},
	}
	for _, proto := range gzipWireProtos {
		for _, tc := range tests {
			t.Run(proto+"/"+tc.q.String(), func(t *testing.T) {
				plain, plainBody := gzipWireDo(t, tc.srv, proto, tc.q, "identity")
				if plain.StatusCode != tc.status {
					t.Fatalf("plain answer's status: want %d, got %d", tc.status, plain.StatusCode)
				}
				if got := plain.Header.Values("Content-Encoding"); len(got) != 0 {
					t.Errorf("plain answer's Content-Encoding: want none, got %q", got)
				}
				if len(plainBody) == 0 {
					t.Fatalf("plain answer has no body")
				}
				if tc.body != nil && !bytes.Equal(plainBody, tc.body) {
					t.Errorf("plain body: want %d bytes, got %d bytes that differ: %q", len(tc.body), len(plainBody), plainBody[:min(len(plainBody), 60)])
				}
				if got, want := plain.Header.Values("Content-Length"), []string{strconv.Itoa(len(plainBody))}; !cmp.Equal(want, got) {
					t.Errorf("plain answer's Content-Length: want %q, got %q", want, got)
				}

				zipped, raw := gzipWireDo(t, tc.srv, proto, tc.q, "gzip")
				if zipped.StatusCode != tc.status {
					t.Errorf("gzipped answer's status: want %d, got %d", tc.status, zipped.StatusCode)
				}
				if got := zipped.Header.Values("Content-Encoding"); !cmp.Equal([]string{"gzip"}, got) {
					t.Fatalf("gzipped answer's Content-Encoding: want [gzip], got %q", got)
				}
				rest := bytes.NewReader(raw)
				zr, err := gzip.NewReader(rest)
				if err != nil {
					t.Fatalf("gzip.NewReader: %s", err)
				}
				// One gzip stream and nothing after it.
				zr.Multistream(false)
				unpacked, err := io.ReadAll(zr)
				if err != nil {
					t.Fatalf("unpacking the gzipped body: %s", err)
				}
				if rest.Len() != 0 {
					t.Errorf("%d bytes follow the gzip stream, want none", rest.Len())
				}
				if !bytes.Equal(unpacked, plainBody) {
					t.Errorf("gzipped body: want the plain answer's %d bytes, got %d bytes that differ", len(plainBody), len(unpacked))
				}
				// net/http adds Content-Length to a short answer by itself. If it
				// is there, it counts the bytes sent, not the plain body's.
				if cl := zipped.Header.Values("Content-Length"); len(cl) != 0 && !cmp.Equal([]string{strconv.Itoa(len(raw))}, cl) {
					t.Errorf("gzipped answer's Content-Length: want none or [%d], the bytes sent, got %q", len(raw), cl)
				}

				for _, resp := range []*http.Response{plain, zipped} {
					which := "plain"
					if resp == zipped {
						which = "gzipped"
					}
					if got := resp.Header.Get("Location"); got != tc.location {
						t.Errorf("%s answer's Location: want %q, got %q", which, tc.location, got)
					}
					if got := resp.Header.Get("Content-Range"); got != tc.contentRange {
						t.Errorf("%s answer's Content-Range: want %q, got %q", which, tc.contentRange, got)
					}
					if got := resp.Header.Values("Strict-Transport-Security"); !cmp.Equal([]string{apiFieldHSTS}, got) {
						t.Errorf("%s answer's Strict-Transport-Security: want [%s], got %q", which, apiFieldHSTS, got)
					}
				}
				if diff := cmp.Diff(plain.Header.Values("Content-Type"), zipped.Header.Values("Content-Type")); diff != "" {
					t.Errorf("Content-Type of the plain and the gzipped answer (-plain +gzipped):\n%s", diff)
				}
				if diff := cmp.Diff(plain.Header.Values("Vary"), zipped.Header.Values("Vary")); diff != "" {
					t.Errorf("Vary of the plain and the gzipped answer (-plain +gzipped):\n%s", diff)
				}
				if got := plain.Header.Values("Vary"); len(got) == 0 || got[0] != "Accept-Encoding" {
					t.Errorf("Vary: want Accept-Encoding first, got %q", got)
				}
			})
		}
	}
}
