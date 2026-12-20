package main

import (
	"bytes"
	"encoding/json"
	"expvar"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"unsafe"

	"github.com/google/go-cmp/cmp"

	howhttptest "github.com/jmhodges/howsmyssl/howhttp/httptest"
	ztls "github.com/zmap/zcrypto/tls"
)

// TestRepeatedSuitesListEachReasonOnce checks that a client listing an
// insecure suite many times gets each of that suite's reasons once, while
// given_cipher_suites still lists every suite the client sent.
func TestRepeatedSuitesListEachReasonOnce(t *testing.T) {
	suites := []uint16{ztls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305}
	for range 100 {
		suites = append(suites, ztls.TLS_RSA_WITH_RC4_128_SHA)
	}
	// Each 3DES suite followed by a non-3DES suite adds the Sweet32 reason.
	for range 100 {
		suites = append(suites, ztls.TLS_RSA_WITH_3DES_EDE_CBC_SHA, ztls.TLS_RSA_WITH_AES_128_CBC_SHA)
	}
	// TLS 1.3 and the post-quantum group leave the rating to the suites.
	clientConf := &ztls.Config{
		CipherSuites:     forcedSuitesAtTLS13(suites...),
		ForceSuites:      true,
		CurvePreferences: postQuantumTestGroups(),
	}
	c := connectZtls(t, clientConf)
	ci := pullClientInfo(c)
	wantTLS13WithPostQuantum(t, ci)

	want := map[string][]string{
		"TLS_RSA_WITH_RC4_128_SHA":      {rc4Reason},
		"TLS_RSA_WITH_3DES_EDE_CBC_SHA": {sweet32Reason},
	}
	if !cmp.Equal(want, ci.InsecureCipherSuites) {
		t.Errorf("insecure cipher suites: %s", cmp.Diff(want, ci.InsecureCipherSuites))
	}
	if given := withoutTLS13Suites(ci.GivenCipherSuites); len(given) != len(suites) {
		t.Errorf("given cipher suites: want %d, got %d", len(suites), len(given))
	}
	if ci.Rating != bad {
		t.Errorf("rating: want %s, got %s", bad, ci.Rating)
	}
}

// TestClientInfoBuiltOncePerConn checks that every request on one HTTP/2
// connection shares one clientInfo, and that separate connections don't.
func TestClientInfoBuiltOncePerConn(t *testing.T) {
	var mu sync.Mutex
	infosByAddr := make(map[string]map[*clientInfo]bool)
	render := func(r *http.Request, rep *connReport) ([]byte, int, string, error) {
		mu.Lock()
		if infosByAddr[r.RemoteAddr] == nil {
			infosByAddr[r.RemoteAddr] = make(map[*clientInfo]bool)
		}
		infosByAddr[r.RemoteAddr][rep.info] = true
		mu.Unlock()
		return allowedRenderJSON(r, rep)
	}
	srv := howhttptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handleTLSClientInfo(w, r, apiStatuses, render)
	}))
	t.Cleanup(srv.Close)

	get := func(t *testing.T, c *http.Client, wantProto int, i int) {
		t.Helper()
		resp, err := c.Get(srv.URL + "/a/check?callback=cb" + strconv.Itoa(i))
		if err != nil {
			t.Errorf("req %d: %s", i, err)
			return
		}
		defer resp.Body.Close()
		if _, err := io.ReadAll(resp.Body); err != nil {
			t.Errorf("req %d: reading body: %s", i, err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Errorf("req %d: status: want 200, got %d", i, resp.StatusCode)
		}
		if resp.ProtoMajor != wantProto {
			t.Errorf("req %d: ProtoMajor: want %d, got %d", i, wantProto, resp.ProtoMajor)
		}
	}

	t.Run("HTTP2", func(t *testing.T) {
		mu.Lock()
		clear(infosByAddr)
		mu.Unlock()
		c := srv.Client()
		// The first request opens the connection, and the rest reuse it,
		// some of them at the same time.
		get(t, c, 2, 0)
		var wg sync.WaitGroup
		for i := 1; i <= 20; i++ {
			wg.Go(func() { get(t, c, 2, i) })
		}
		wg.Wait()

		mu.Lock()
		defer mu.Unlock()
		if len(infosByAddr) != 1 {
			t.Fatalf("connections: want 1, got %d", len(infosByAddr))
		}
		for addr, infos := range infosByAddr {
			if len(infos) != 1 {
				t.Errorf("conn %s: clientInfos built: want 1, got %d", addr, len(infos))
			}
		}
	})

	t.Run("HTTP11", func(t *testing.T) {
		mu.Lock()
		clear(infosByAddr)
		mu.Unlock()
		tlsConf := srv.ClientTLSConfig()
		tlsConf.NextProtos = []string{"http/1.1"}
		c := &http.Client{
			Transport: &http.Transport{TLSClientConfig: tlsConf, DisableKeepAlives: true},
		}
		get(t, c, 1, 0)
		get(t, c, 1, 1)

		mu.Lock()
		defer mu.Unlock()
		if len(infosByAddr) != 2 {
			t.Fatalf("connections: want 2, got %d", len(infosByAddr))
		}
		all := make(map[*clientInfo]bool)
		for _, infos := range infosByAddr {
			for ci := range infos {
				all[ci] = true
			}
		}
		if len(all) != 2 {
			t.Errorf("clientInfos across 2 conns: want 2, got %d", len(all))
		}
	})
}

// TestBodiesRenderedOncePerConn checks that every request on one HTTP/2
// connection is served the page and the JSON rendered once for that
// connection, that a JSONP callback is wrapped around the shared JSON per
// request, and that separate connections don't share bodies.
func TestBodiesRenderedOncePerConn(t *testing.T) {
	index = loadIndex()

	type connBodies struct {
		rep  *connReport
		html map[*byte]bool
		json map[*byte]bool
	}
	var mu sync.Mutex
	byAddr := make(map[string]*connBodies)
	record := func(r *http.Request, rep *connReport, kind string, b []byte) {
		mu.Lock()
		defer mu.Unlock()
		cb := byAddr[r.RemoteAddr]
		if cb == nil {
			cb = &connBodies{rep: rep, html: make(map[*byte]bool), json: make(map[*byte]bool)}
			byAddr[r.RemoteAddr] = cb
		}
		switch kind {
		case "html":
			cb.html[unsafe.SliceData(b)] = true
		case "json":
			cb.json[unsafe.SliceData(b)] = true
		}
	}
	srv := howhttptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var render func(*http.Request, *connReport) ([]byte, int, string, error)
		switch r.URL.Path {
		case "/":
			render = func(r *http.Request, rep *connReport) ([]byte, int, string, error) {
				b, status, ct, err := renderHTML(r, rep)
				record(r, rep, "html", b)
				return b, status, ct, err
			}
		default:
			render = func(r *http.Request, rep *connReport) ([]byte, int, string, error) {
				b, status, ct, err := allowedRenderJSON(r, rep)
				if r.FormValue("callback") == "" {
					record(r, rep, "json", b)
				} else {
					record(r, rep, "jsonp", b)
				}
				return b, status, ct, err
			}
		}
		handleTLSClientInfo(w, r, apiStatuses, render)
	}))
	t.Cleanup(srv.Close)

	type result struct {
		path string
		body []byte
	}
	get := func(t *testing.T, c *http.Client, wantProto int, path string) result {
		t.Helper()
		resp, err := c.Get(srv.URL + path)
		if err != nil {
			t.Errorf("%s: %s", path, err)
			return result{path: path}
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Errorf("%s: reading body: %s", path, err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Errorf("%s: status: want 200, got %d", path, resp.StatusCode)
		}
		if resp.ProtoMajor != wantProto {
			t.Errorf("%s: ProtoMajor: want %d, got %d", path, wantProto, resp.ProtoMajor)
		}
		return result{path: path, body: body}
	}
	// checkBodies checks each response against the page and JSON rendered
	// directly from its connection's clientInfo.
	checkBodies := func(t *testing.T, cb *connBodies, results []result) {
		t.Helper()
		page := new(bytes.Buffer)
		if err := index.Execute(page, cb.rep.info); err != nil {
			t.Fatal(err)
		}
		js, err := json.Marshal(cb.rep.info)
		if err != nil {
			t.Fatal(err)
		}
		for _, res := range results {
			var want []byte
			switch {
			case res.path == "/":
				want = page.Bytes()
			case strings.Contains(res.path, "callback="):
				cbName := strings.SplitN(res.path, "callback=", 2)[1]
				want = fmt.Appendf(nil, "%s(%s);", cbName, js)
			default:
				want = js
			}
			if !bytes.Equal(res.body, want) {
				t.Errorf("%s: body differs from a direct render (got %d bytes, want %d)", res.path, len(res.body), len(want))
			}
		}
	}

	t.Run("HTTP2", func(t *testing.T) {
		mu.Lock()
		clear(byAddr)
		mu.Unlock()
		c := srv.Client()
		// The first request opens the connection, and the rest reuse it, at
		// the same time.
		results := []result{get(t, c, 2, "/")}
		paths := []string{"/"}
		for i := range 10 {
			paths = append(paths, "/", "/a/check", "/a/check?callback=cb"+strconv.Itoa(i))
		}
		var wg sync.WaitGroup
		var rmu sync.Mutex
		for _, p := range paths {
			wg.Go(func() {
				res := get(t, c, 2, p)
				rmu.Lock()
				results = append(results, res)
				rmu.Unlock()
			})
		}
		wg.Wait()

		mu.Lock()
		defer mu.Unlock()
		if len(byAddr) != 1 {
			t.Fatalf("connections: want 1, got %d", len(byAddr))
		}
		for addr, cb := range byAddr {
			if len(cb.html) != 1 {
				t.Errorf("conn %s: pages rendered: want 1, got %d", addr, len(cb.html))
			}
			if len(cb.json) != 1 {
				t.Errorf("conn %s: JSON bodies rendered: want 1, got %d", addr, len(cb.json))
			}
			checkBodies(t, cb, results)
		}
	})

	t.Run("HTTP11", func(t *testing.T) {
		mu.Lock()
		clear(byAddr)
		mu.Unlock()
		tlsConf := srv.ClientTLSConfig()
		tlsConf.NextProtos = []string{"http/1.1"}
		c := &http.Client{
			Transport: &http.Transport{TLSClientConfig: tlsConf, DisableKeepAlives: true},
		}
		get(t, c, 1, "/")
		get(t, c, 1, "/")

		mu.Lock()
		defer mu.Unlock()
		if len(byAddr) != 2 {
			t.Fatalf("connections: want 2, got %d", len(byAddr))
		}
		all := make(map[*byte]bool)
		for _, cb := range byAddr {
			for p := range cb.html {
				all[p] = true
			}
		}
		if len(all) != 2 {
			t.Errorf("pages across 2 conns: want 2, got %d", len(all))
		}
	})
}

// TestJSONPLeavesSharedJSONAlone checks that wrapping a JSONP callback around
// the connection's JSON doesn't change the JSON that later requests get.
func TestJSONPLeavesSharedJSONAlone(t *testing.T) {
	c := connectZtls(t, &ztls.Config{MaxVersion: ztls.VersionTLS12})
	rep := newConnReport(pullClientInfo(c))
	want, err := json.Marshal(rep.info)
	if err != nil {
		t.Fatal(err)
	}
	for _, cb := range []string{"a", "bb", "ccc"} {
		r := httptest.NewRequest("GET", "/a/check?callback="+cb, nil)
		b, status, ct, err := allowedRenderJSON(r, rep)
		if err != nil {
			t.Fatal(err)
		}
		if status != http.StatusOK || ct != "application/javascript" {
			t.Errorf("callback %s: got status %d and content type %q", cb, status, ct)
		}
		if wantB := fmt.Appendf(nil, "%s(%s);", cb, want); !bytes.Equal(b, wantB) {
			t.Errorf("callback %s: body: want %q, got %q", cb, wantB, b)
		}
	}
	r := httptest.NewRequest("GET", "/a/check", nil)
	b, _, ct, err := allowedRenderJSON(r, rep)
	if err != nil {
		t.Fatal(err)
	}
	if ct != "application/json" || !bytes.Equal(b, want) {
		t.Errorf("JSON after JSONP requests: want %q (application/json), got %q (%s)", want, b, ct)
	}
}

// TestClientInfoSameEachTimeBuilt checks that building a connection's client
// info again gives the same client info, which is what lets the requests of a
// connection share the one built for the first of them.
func TestClientInfoSameEachTimeBuilt(t *testing.T) {
	c := connectZtls(t, &ztls.Config{MaxVersion: ztls.VersionTLS12})
	first := pullClientInfo(c)
	for range 5 {
		if again := pullClientInfo(c); !cmp.Equal(first, again) {
			t.Errorf("a client info built again for the same connection differs: %s", cmp.Diff(first, again))
		}
	}
}

// bodyWriteRecorder records where each large Write of a response body points,
// by the connection it was made on. Holding the pointers keeps their slices
// from being freed and their addresses reused.
type bodyWriteRecorder struct {
	http.ResponseWriter
	record func(*byte)
}

func (w *bodyWriteRecorder) Write(b []byte) (int, error) {
	// A callback and the punctuation around the JSON are small. The JSON
	// is not.
	if len(b) >= 512 {
		w.record(unsafe.SliceData(b))
	}
	return w.ResponseWriter.Write(b)
}

// TestJSONPWrittenFromSharedJSON checks that the API writes a JSONP response
// from the JSON rendered once for the connection, with the callback around
// it, and not from a copy of the JSON made for the request.
func TestJSONPWrittenFromSharedJSON(t *testing.T) {
	ama := &atomic.Pointer[allowMaps]{}
	ama.Store(&allowMaps{
		AllowTheseDomains: make(map[string]bool),
		AllowSubdomainsOn: make(map[string]bool),
		BlockedDomains:    make(map[string]bool),
	})
	oa := newOriginAllower(ama, "testhostname", nullLogClient{}, new(expvar.Map).Init(), newTestLogger(t))
	api := &apiHandler{oa: oa, allowLogger: newTestLogger(t)}

	var mu sync.Mutex
	writesByAddr := make(map[string]map[*byte]bool)
	srv := howhttptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		api.ServeHTTP(&bodyWriteRecorder{ResponseWriter: w, record: func(p *byte) {
			mu.Lock()
			defer mu.Unlock()
			if writesByAddr[r.RemoteAddr] == nil {
				writesByAddr[r.RemoteAddr] = make(map[*byte]bool)
			}
			writesByAddr[r.RemoteAddr][p] = true
		}}, r)
	}))
	t.Cleanup(srv.Close)

	get := func(t *testing.T, c *http.Client, path string) (body []byte, contentType string, contentLength int64) {
		t.Helper()
		resp, err := c.Get(srv.URL + path)
		if err != nil {
			t.Errorf("%s: %s", path, err)
			return nil, "", 0
		}
		defer resp.Body.Close()
		body, err = io.ReadAll(resp.Body)
		if err != nil {
			t.Errorf("%s: reading body: %s", path, err)
		}
		if resp.StatusCode != http.StatusOK || resp.ProtoMajor != 2 {
			t.Errorf("%s: want status 200 over HTTP/2, got %d over HTTP/%d", path, resp.StatusCode, resp.ProtoMajor)
		}
		return body, resp.Header.Get("Content-Type"), resp.ContentLength
	}

	c := srv.Client()
	// The first request opens the connection, and the rest reuse it, at
	// the same time.
	js, contentType, _ := get(t, c, "/a/check")
	if contentType != "application/json" || !json.Valid(js) {
		t.Fatalf("/a/check: want JSON, got %q (%s)", js, contentType)
	}
	const callbacks = 20
	var wg sync.WaitGroup
	for i := range callbacks {
		wg.Go(func() {
			cb := "cb" + strconv.Itoa(i)
			path := "/a/check?callback=" + cb
			body, contentType, contentLength := get(t, c, path)
			want := fmt.Appendf(nil, "%s(%s);", cb, js)
			if !bytes.Equal(body, want) {
				t.Errorf("%s: body: want %q, got %q", path, want, body)
			}
			if contentType != "application/javascript" {
				t.Errorf("%s: content type: want application/javascript, got %s", path, contentType)
			}
			if contentLength != int64(len(want)) {
				t.Errorf("%s: Content-Length: want %d, got %d", path, len(want), contentLength)
			}
		})
	}
	wg.Wait()

	mu.Lock()
	defer mu.Unlock()
	if len(writesByAddr) != 1 {
		t.Fatalf("connections: want 1, got %d", len(writesByAddr))
	}
	for addr, writes := range writesByAddr {
		if len(writes) != 1 {
			t.Errorf("conn %s: JSON bodies written for 1 JSON and %d JSONP requests: want 1 shared by all, got %d", addr, callbacks, len(writes))
		}
	}
}
