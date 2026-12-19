package main

import (
	"bytes"
	"expvar"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"testing"
	"time"
)

// TestLLMSTxtOnTheWire fetches /llms.txt from a real server with a client that
// doesn't ask for gzip, so the handler's own Content-Length goes out as is. A
// ResponseRecorder doesn't hold a handler to the length it declares, so
// TestLLMSTxt can't see a wrong one. A real client can: a length one short or
// one long leaves it with no body and an unexpected EOF.
func TestLLMSTxtOnTheWire(t *testing.T) {
	want, err := os.ReadFile("static/llms.txt")
	if err != nil {
		t.Fatalf("reading static/llms.txt: %s", err)
	}

	stats := newStatusStats(new(expvar.Map).Init())
	tm := tlsMux("www.howsmyssl.com", "www.howsmyssl.com", "", makeStaticHandler(stats), http.NotFound, nil, newTestLogger(t), newTestLogger(t))
	srv := httptest.NewServer(tm)
	defer srv.Close()

	client := &http.Client{
		Transport: &http.Transport{DisableCompression: true},
		Timeout:   5 * time.Second,
	}
	defer client.CloseIdleConnections()

	req, err := http.NewRequest("GET", srv.URL+"/llms.txt", nil)
	if err != nil {
		t.Fatalf("NewRequest: %s", err)
	}
	req.Host = "www.howsmyssl.com"
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET /llms.txt: %s", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("status code: want %d, got %d", http.StatusOK, resp.StatusCode)
	}
	if ce := resp.Header.Get("Content-Encoding"); ce != "" {
		t.Errorf("Content-Encoding: want none for a client that didn't ask for gzip, got %#v", ce)
	}
	wantLen := strconv.Itoa(len(want))
	if cl := resp.Header.Get("Content-Length"); cl != wantLen {
		t.Errorf("Content-Length: want %#v (the file's length), got %#v", wantLen, cl)
	}
	got, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("reading the body after %d bytes: %s", len(got), err)
	}
	if len(got) != len(want) {
		t.Errorf("body length: want %d, got %d", len(want), len(got))
	}
	if !bytes.Equal(got, want) {
		t.Errorf("body isn't static/llms.txt: got %d bytes starting %q", len(got), got[:min(len(got), 40)])
	}
}
