package main

import (
	"bytes"
	"expvar"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	howhttptest "github.com/jmhodges/howsmyssl/howhttp/httptest"
)

// countingReader counts the bytes read through it, which for a request body
// is how much of it the client's transport took to send.
type countingReader struct {
	r io.Reader
	n *atomic.Int64
}

func (c countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n.Add(int64(n))
	return n, err
}

func newAPIBodyTestServer(t *testing.T) *howhttptest.Server {
	stats := newStatusStats(new(expvar.Map).Init())
	am := &allowMaps{
		AllowTheseDomains: make(map[string]bool),
		AllowSubdomainsOn: make(map[string]bool),
		BlockedDomains:    make(map[string]bool),
	}
	ama := &atomic.Pointer[allowMaps]{}
	ama.Store(am)
	oa := newOriginAllower(ama, "testhostname", nullLogClient{}, new(expvar.Map).Init(), newTestLogger(t))
	tm := tlsMux("", "www.howsmyssl.com", "", makeStaticHandler(stats), http.NotFound, oa, newTestLogger(t), newTestLogger(t))
	srv := howhttptest.NewServer(tm)
	t.Cleanup(srv.Close)
	return srv
}

func apiBodyTestClient(srv *howhttptest.Server, proto string) *http.Client {
	tlsConf := srv.ClientTLSConfig()
	tlsConf.NextProtos = []string{proto}
	return &http.Client{
		Transport: &http.Transport{
			TLSClientConfig:   tlsConf,
			ForceAttemptHTTP2: proto == "h2",
		},
	}
}

// TestAPIDoesNotReadLargeBodies checks that the API reads only a small part
// of a request body, and leaves nothing of it behind on disk, whatever kind
// of form the body claims to be.
func TestAPIDoesNotReadLargeBodies(t *testing.T) {
	// mime/multipart writes the files of a large form into os.TempDir.
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	srv := newAPIBodyTestServer(t)

	const bodySize = 48 << 20
	// A transport sends some of a body before the server stops taking it:
	// the HTTP/2 flow control window, and socket buffers. A server that
	// reads the body takes all of a form, or 10MB of a URL-encoded one.
	const maxSent = 6 << 20

	multipartBody := func() (io.Reader, string) {
		pr, pw := io.Pipe()
		mw := multipart.NewWriter(pw)
		go func() {
			fw, err := mw.CreateFormFile("file", "file.bin")
			chunk := bytes.Repeat([]byte("a"), 1<<20)
			for i := 0; err == nil && i < bodySize>>20; i++ {
				_, err = fw.Write(chunk)
			}
			if err == nil {
				err = mw.Close()
			}
			pw.CloseWithError(err)
		}()
		return pr, mw.FormDataContentType()
	}
	urlencodedBody := func() (io.Reader, string) {
		return io.MultiReader(
			strings.NewReader("ignored="),
			io.LimitReader(repeatReader('a'), bodySize),
		), "application/x-www-form-urlencoded"
	}

	for _, proto := range []string{"http/1.1", "h2"} {
		for name, makeBody := range map[string]func() (io.Reader, string){
			"multipart":  multipartBody,
			"urlencoded": urlencodedBody,
		} {
			t.Run(proto+"-"+name, func(t *testing.T) {
				c := apiBodyTestClient(srv, proto)
				body, contentType := makeBody()
				sent := &atomic.Int64{}
				req, err := http.NewRequest("POST", srv.URL+"/a/check?callback=parseTLS", countingReader{body, sent})
				if err != nil {
					t.Fatalf("NewRequest: %s", err)
				}
				req.Header.Set("Content-Type", contentType)
				resp, err := c.Do(req)
				// An HTTP/1.1 server may close the connection on a client
				// that is still sending, so an error here is fine.
				if err == nil {
					b, _ := io.ReadAll(resp.Body)
					resp.Body.Close()
					if resp.StatusCode != http.StatusOK {
						t.Errorf("status code, want: %d, got: %d", http.StatusOK, resp.StatusCode)
					}
					// The query string's parameters still work.
					if !strings.HasPrefix(string(b), "parseTLS(") {
						t.Errorf("body, want it to start with the callback from the query string, got: %.40q", b)
					}
				}
				c.CloseIdleConnections()
				if n := sent.Load(); n > maxSent {
					t.Errorf("the server took %d bytes of a %d byte body, want no more than %d", n, bodySize, maxSent)
				}
				ents, err := os.ReadDir(tmp)
				if err != nil {
					t.Fatalf("ReadDir: %s", err)
				}
				for _, e := range ents {
					t.Errorf("the request left a file in the temporary directory: %s", e.Name())
					os.Remove(tmp + "/" + e.Name())
				}
			})
		}
	}
}

// TestAPISmallFormBodyStillWorks checks that a caller that posts the API's
// parameters as a small form, instead of in the query string, still gets
// them read.
func TestAPISmallFormBodyStillWorks(t *testing.T) {
	srv := newAPIBodyTestServer(t)
	for _, proto := range []string{"http/1.1", "h2"} {
		t.Run(proto, func(t *testing.T) {
			c := apiBodyTestClient(srv, proto)
			resp, err := c.PostForm(srv.URL+"/a/check", url.Values{"callback": {"parseTLS"}})
			if err != nil {
				t.Fatalf("PostForm: %s", err)
			}
			defer resp.Body.Close()
			b, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatalf("ReadAll: %s", err)
			}
			if !strings.HasPrefix(string(b), "parseTLS(") {
				t.Errorf("body, want it to start with the callback from the form, got: %.40q", b)
			}
		})
	}
}

type repeatReader byte

func (b repeatReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(b)
	}
	return len(p), nil
}
