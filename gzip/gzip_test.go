package gzip

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestGzipped(t *testing.T) {
	body := "This is the body"
	headers := []string{"gzip", "*", "gzip, deflate, sdch"}

	h := GZIPHandler(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			_, err := w.Write([]byte(body))
			if err != nil {
				panic(err)
			}
		}), nil)
	s := httptest.NewServer(h)
	defer s.Close()

	for _, hdr := range headers {
		t.Logf("running with Accept-Encoding header %s", hdr)
		req, err := http.NewRequest("GET", s.URL, nil)
		if err != nil {
			panic(err)
		}
		req.Header.Set("Accept-Encoding", hdr)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			panic(err)
		}
		assertStatus(http.StatusOK, res.StatusCode, t)
		assertHeader("Content-Encoding", "gzip", res, t)
		assertGzippedBody([]byte(body), res, t)
	}
}

func TestNoGzip(t *testing.T) {
	body := "This is the body"

	gotAccept := make(chan []string, 1)
	h := GZIPHandler(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			gotAccept <- r.Header.Values("Accept-Encoding")
			w.Header().Set("Content-Type", "text/plain")
			_, err := w.Write([]byte(body))
			if err != nil {
				panic(err)
			}
		}), nil)
	s := httptest.NewServer(h)
	defer s.Close()

	// http.DefaultClient's transport adds "Accept-Encoding: gzip" to a
	// request that has none, and then quietly unzips the response and drops
	// its Content-Encoding header. Turn that off, so the request really
	// carries no Accept-Encoding and the checks below see the bytes the
	// server sent.
	client := &http.Client{Transport: &http.Transport{DisableCompression: true}}
	defer client.CloseIdleConnections()

	req, err := http.NewRequest("GET", s.URL, nil)
	if err != nil {
		panic(err)
	}
	res, err := client.Do(req)
	if err != nil {
		panic(err)
	}
	if ae := <-gotAccept; len(ae) != 0 {
		t.Fatalf("the request reached the server with Accept-Encoding %q, want none", ae)
	}
	if res.Uncompressed {
		t.Errorf("the client unzipped the response itself, so the checks below can't see what the server sent")
	}
	assertStatus(http.StatusOK, res.StatusCode, t)
	assertHeader("Content-Encoding", "", res, t)
	assertBody([]byte(body), res, t)
}

func TestNoGzipOnFilter(t *testing.T) {
	body := "This is the body"

	h := GZIPHandler(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "x/x")
			_, err := w.Write([]byte(body))
			if err != nil {
				panic(err)
			}
		}), nil)
	s := httptest.NewServer(h)
	defer s.Close()

	req, err := http.NewRequest("GET", s.URL, nil)
	if err != nil {
		panic(err)
	}
	req.Header.Set("Accept-Encoding", "gzip")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		panic(err)
	}
	assertStatus(http.StatusOK, res.StatusCode, t)
	assertHeader("Content-Encoding", "", res, t)
	assertBody([]byte(body), res, t)
}

func TestNoGzipOnCustomFilter(t *testing.T) {
	body := "This is the body"

	h := GZIPHandler(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			_, err := w.Write([]byte(body))
			if err != nil {
				panic(err)
			}
		}), func(w http.ResponseWriter, r *http.Request) bool {
		return false
	})
	s := httptest.NewServer(h)
	defer s.Close()

	req, err := http.NewRequest("GET", s.URL, nil)
	if err != nil {
		panic(err)
	}
	req.Header.Set("Accept-Encoding", "gzip")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		panic(err)
	}
	assertStatus(http.StatusOK, res.StatusCode, t)
	assertHeader("Content-Encoding", "", res, t)
	assertBody([]byte(body), res, t)
}

func TestGzipOnCustomFilter(t *testing.T) {
	body := "This is the body"

	h := GZIPHandler(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "x/x")
			_, err := w.Write([]byte(body))
			if err != nil {
				panic(err)
			}
		}), func(w http.ResponseWriter, r *http.Request) bool {
		return true
	})
	s := httptest.NewServer(h)
	defer s.Close()

	req, err := http.NewRequest("GET", s.URL, nil)
	if err != nil {
		panic(err)
	}
	req.Header.Set("Accept-Encoding", "gzip")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		panic(err)
	}
	assertStatus(http.StatusOK, res.StatusCode, t)
	assertHeader("Content-Encoding", "gzip", res, t)
	assertGzippedBody([]byte(body), res, t)
}
