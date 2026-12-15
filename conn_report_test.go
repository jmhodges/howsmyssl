package main

import (
	"io"
	"net/http"
	"strconv"
	"sync"
	"testing"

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
		CipherSuites:     suites,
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
	render := func(r *http.Request, data *clientInfo) ([]byte, int, string, error) {
		mu.Lock()
		if infosByAddr[r.RemoteAddr] == nil {
			infosByAddr[r.RemoteAddr] = make(map[*clientInfo]bool)
		}
		infosByAddr[r.RemoteAddr][data] = true
		mu.Unlock()
		return allowedRenderJSON(r, data)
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
