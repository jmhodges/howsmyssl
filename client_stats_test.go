package main

import (
	"bytes"
	"context"
	stdtls "crypto/tls"
	"expvar"
	"flag"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	howhttptest "github.com/jmhodges/howsmyssl/howhttp/httptest"
	tls "github.com/jmhodges/howsmyssl/tls1274"
	ztls "github.com/zmap/zcrypto/tls"
)

// statLine is one line that clientStats wrote, as the tests read it back.
type statLine struct {
	kind, id, name string
	count, total   uint64
	window         time.Duration
}

// statKeys are the only keys a clientStats line may have. A new key here is a
// new thing written about clients: check it against the rules at the top of
// client_stats.go first.
var statKeys = map[string]bool{
	"msg":                true,
	"clientStats.kind":   true,
	"clientStats.id":     true,
	"clientStats.name":   true,
	"clientStats.count":  true,
	"clientStats.total":  true,
	"clientStats.window": true,
}

var statIDRegexp = regexp.MustCompile(`^(0x[0-9a-f]{4})?$`)

// newTestClientStats returns a clientStats and a func that gives the lines
// written so far. The func fails the test if a line has a key outside of
// statKeys, or an id that isn't exactly one 16-bit id or empty.
func newTestClientStats(t *testing.T) (*clientStats, func() []statLine) {
	t.Helper()
	rh := newRecordHandler()
	cs := newClientStats(slog.New(rh).WithGroup("clientStats"))
	lines := func() []statLine {
		t.Helper()
		var out []statLine
		for _, rec := range rh.all() {
			for k := range rec {
				if !statKeys[k] {
					t.Errorf("client stats line has a key it must not have, %q: %v", k, rec)
				}
			}
			if got := rec["msg"].String(); got != "client stats" {
				t.Errorf("msg: want %q, got %q", "client stats", got)
			}
			l := statLine{
				kind:   rec["clientStats.kind"].String(),
				id:     rec["clientStats.id"].String(),
				name:   rec["clientStats.name"].String(),
				count:  rec["clientStats.count"].Uint64(),
				total:  rec["clientStats.total"].Uint64(),
				window: rec["clientStats.window"].Duration(),
			}
			if !statIDRegexp.MatchString(l.id) {
				t.Errorf("id: want one 16-bit id as hex or nothing, got %q", l.id)
			}
			out = append(out, l)
		}
		return out
	}
	return cs, lines
}

// findStat returns the count of the line with the given kind and id-or-name,
// and whether there was exactly one such line.
func findStat(lines []statLine, kind, idOrName string) (uint64, bool) {
	var found []statLine
	for _, l := range lines {
		if l.kind == kind && (l.id == idOrName || (l.id == "" && l.name == idOrName)) {
			found = append(found, l)
		}
	}
	if len(found) != 1 {
		return 0, false
	}
	return found[0].count, true
}

func wantStat(t *testing.T, lines []statLine, kind, idOrName string, want uint64) {
	t.Helper()
	got, ok := findStat(lines, kind, idOrName)
	if !ok {
		t.Errorf("%s %s: want exactly one line with count %d, found none or many in %v", kind, idOrName, want, lines)
		return
	}
	if got != want {
		t.Errorf("%s %s: want count %d, got %d", kind, idOrName, want, got)
	}
}

func wantNoStat(t *testing.T, lines []statLine, kind, idOrName string) {
	t.Helper()
	for _, l := range lines {
		if l.kind == kind && (l.id == idOrName || (l.id == "" && l.name == idOrName)) {
			t.Errorf("%s %s: want no line, got %v", kind, idOrName, l)
		}
	}
}

// statsTestMux is the real TLS mux, with its request and allowance lines
// thrown away.
func statsTestMux(t *testing.T) http.Handler {
	t.Helper()
	index = loadIndex()
	stats := newStatusStats(new(expvar.Map).Init())
	am := &allowMaps{
		AllowTheseDomains: make(map[string]bool),
		AllowSubdomainsOn: make(map[string]bool),
		BlockedDomains:    map[string]bool{"blocked.com": true},
	}
	ama := &atomic.Pointer[allowMaps]{}
	ama.Store(am)
	discard := slog.New(slog.DiscardHandler)
	oa := newOriginAllower(ama, "testhostname", nullLogClient{}, new(expvar.Map).Init(), discard)
	return tlsMux("", "www.howsmyssl.com", "www.howsmyssl.com", makeStaticHandler(stats), handleWeb, oa, discard, discard)
}

// useClientStats makes cs the server's counter for the length of the test.
func useClientStats(t *testing.T, cs *clientStats) {
	t.Helper()
	old := reportStats
	reportStats = cs
	t.Cleanup(func() { reportStats = old })
}

func statsGet(t *testing.T, c *http.Client, url string, header http.Header) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		t.Fatalf("NewRequest: %s", err)
	}
	for k, vs := range header {
		req.Header[k] = vs
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("Do: %s", err)
	}
	defer resp.Body.Close()
	if _, err := io.ReadAll(resp.Body); err != nil {
		t.Fatalf("ReadAll: %s", err)
	}
}

// The counting is off unless asked for: the flag's default is zero, the
// server's counter is nil, and a nil counter takes every call and does
// nothing.
func TestClientStatsOffByDefault(t *testing.T) {
	f := flag.Lookup("clientStatsInterval")
	if f == nil {
		t.Fatalf("no -clientStatsInterval flag")
	}
	if f.DefValue != "0s" {
		t.Errorf("-clientStatsInterval default: want %q, got %q", "0s", f.DefValue)
	}
	if *clientStatsInterval != 0 {
		t.Errorf("clientStatsInterval: want 0, got %s", *clientStatsInterval)
	}
	if reportStats != nil {
		t.Fatalf("reportStats: want nil when the flag is not set, got %v", reportStats)
	}

	srv := howhttptest.NewServer(statsTestMux(t))
	defer srv.Close()
	statsGet(t, srv.Client(), srv.URL+"/a/check", nil)
	statsGet(t, srv.Client(), srv.URL+"/", nil)
	if reportStats != nil {
		t.Errorf("reportStats: want nil after requests, got %v", reportStats)
	}

	var cs *clientStats
	cs.observe(tls.ConnectionState{ClientCipherSuites: []uint16{0x1301}}, okay)
	cs.flush()
	cs.close()
}

// Real handshakes through the real mux are counted by what the client
// offered, once per report built: the page, the API, and the API's answer to
// a blocked origin all build one.
func TestClientStatsCountsRealHandshakes(t *testing.T) {
	cs, lines := newTestClientStats(t)
	useClientStats(t, cs)
	srv := howhttptest.NewServer(statsTestMux(t))
	defer srv.Close()

	// A TLS 1.2 client with one group and no post-quantum, twice.
	tls12Conf := srv.ClientTLSConfig()
	tls12Conf.NextProtos = []string{"http/1.1"}
	tls12Conf.MaxVersion = stdtls.VersionTLS12
	tls12Conf.CipherSuites = []uint16{stdtls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, stdtls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}
	tls12Conf.CurvePreferences = []stdtls.CurveID{stdtls.X25519}
	tls12Client := &http.Client{Transport: &http.Transport{TLSClientConfig: tls12Conf, DisableKeepAlives: true}}
	statsGet(t, tls12Client, srv.URL+"/a/check", nil)
	statsGet(t, tls12Client, srv.URL+"/", nil)

	// A TLS 1.3 client with a post-quantum group, three times, one of them
	// from a blocked origin.
	tls13Conf := srv.ClientTLSConfig()
	tls13Conf.NextProtos = []string{"http/1.1"}
	tls13Conf.MinVersion = stdtls.VersionTLS13
	tls13Conf.CurvePreferences = []stdtls.CurveID{stdtls.X25519MLKEM768, stdtls.X25519}
	tls13Client := &http.Client{Transport: &http.Transport{TLSClientConfig: tls13Conf, DisableKeepAlives: true}}
	statsGet(t, tls13Client, srv.URL+"/a/check", nil)
	statsGet(t, tls13Client, srv.URL+"/", nil)
	statsGet(t, tls13Client, srv.URL+"/a/check", http.Header{"Origin": {"https://blocked.com"}})

	// These build no report, so they are not counted.
	statsGet(t, tls13Client, srv.URL+"/healthcheck", nil)
	statsGet(t, tls13Client, srv.URL+"/s/nope.css", nil)

	if got := lines(); len(got) != 0 {
		t.Fatalf("want nothing written before the window ends, got %v", got)
	}
	cs.flush()
	got := lines()

	wantStat(t, got, statKindTotal, statKindTotal, 5)
	for _, l := range got {
		if l.total != 5 {
			t.Errorf("total: want 5 on every line, got %d on %v", l.total, l)
		}
		if l.count > l.total {
			t.Errorf("count: want at most the total, got %v", l)
		}
		if l.window <= 0 {
			t.Errorf("window: want above zero, got %v", l)
		}
	}

	// TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 and its ECDSA twin, from the TLS
	// 1.2 client only.
	wantStat(t, got, statKindCipherSuite, "0xc02f", 2)
	wantStat(t, got, statKindCipherSuite, "0xc02b", 2)
	// TLS_AES_128_GCM_SHA256, from the TLS 1.3 client only.
	wantStat(t, got, statKindCipherSuite, "0x1301", 3)
	wantNoStat(t, got, statKindCipherSuite, statOtherName)

	wantStat(t, got, statKindGroup, "0x001d", 5) // x25519
	wantStat(t, got, statKindGroup, "0x11ec", 3) // X25519MLKEM768
	wantNoStat(t, got, statKindGroup, statOtherName)

	wantStat(t, got, statKindOfferedVersion, "0x0304", 3)
	wantStat(t, got, statKindOfferedVersion, "0x0303", 2)
	wantStat(t, got, statKindNegotiatedVersion, "0x0304", 3)
	wantStat(t, got, statKindNegotiatedVersion, "0x0303", 2)

	wantStat(t, got, statKindPostQuantum, "yes", 3)
	wantNoStat(t, got, statKindCompression, "yes")

	var ratings, sigSchemes uint64
	for _, l := range got {
		switch l.kind {
		case statKindRating:
			ratings += l.count
		case statKindSignatureScheme:
			sigSchemes++
			if l.count != 5 && l.count != 3 && l.count != 2 {
				t.Errorf("signature scheme count: want one of the client counts, got %v", l)
			}
		}
		if l.kind == statKindCipherSuite && l.id == "0x1301" && l.name != "TLS_AES_128_GCM_SHA256" {
			t.Errorf("name of 0x1301: want %q, got %q", "TLS_AES_128_GCM_SHA256", l.name)
		}
		if l.kind == statKindGroup && l.id == "0x11ec" && l.name != "X25519MLKEM768" {
			t.Errorf("name of 0x11ec: want %q, got %q", "X25519MLKEM768", l.name)
		}
	}
	if ratings != 5 {
		t.Errorf("ratings: want the rating lines to add up to 5, got %d", ratings)
	}
	if sigSchemes == 0 {
		t.Errorf("signature schemes: want a line for each the Go client offers, got none")
	}
}

// What a request carries is in no line: not the client's address, its user
// agent, the calling site, or its API key. This writes the lines as the
// server does, as text, and searches all of it.
func TestClientStatsLinesHoldNothingOfTheRequest(t *testing.T) {
	buf := &lockedBuffer{}
	cs := newClientStats(slog.New(slog.NewTextHandler(buf, nil)).WithGroup("clientStats"))
	useClientStats(t, cs)
	srv := howhttptest.NewServer(statsTestMux(t))
	defer srv.Close()

	const (
		userAgent = "StatsTestAgent-b4d1e5"
		origin    = "https://origin-7c21aa.example"
		referrer  = "https://referrer-91f0de.example/page"
		apiKey    = "apikey-55e0c9"
	)
	h := http.Header{"User-Agent": {userAgent}, "Origin": {origin}, "Referer": {referrer}}
	tlsConf := srv.ClientTLSConfig()
	tlsConf.NextProtos = []string{"http/1.1"}
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: tlsConf, DisableKeepAlives: true}}
	statsGet(t, c, srv.URL+"/a/check?key="+apiKey, h)
	statsGet(t, c, srv.URL+"/?key="+apiKey, h)
	cs.flush()

	out := buf.String()
	if !strings.Contains(out, "clientStats.kind=total") || !strings.Contains(out, "clientStats.count=2") {
		t.Fatalf("want the two reports counted, got:\n%s", out)
	}
	for _, secret := range []string{
		userAgent, "StatsTestAgent",
		origin, "origin-7c21aa",
		referrer, "referrer-91f0de",
		apiKey,
		"127.0.0.1", "::1", "localhost",
		"Go-http-client",
	} {
		if strings.Contains(out, secret) {
			t.Errorf("want no line to hold %q, got:\n%s", secret, out)
		}
	}
	keyRegexp := regexp.MustCompile(`(^| )([A-Za-z.]+)=`)
	allowed := map[string]bool{"time": true, "level": true}
	for k := range statKeys {
		allowed[k] = true
	}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		for _, m := range keyRegexp.FindAllStringSubmatch(line, -1) {
			if !allowed[m[2]] {
				t.Errorf("want only the keys in statKeys, got %q in line: %s", m[2], line)
			}
		}
	}
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// statNames returns every name that a line of the given kind may have.
func statNames(tables ...map[uint16]string) map[string]bool {
	names := map[string]bool{statOtherName: true}
	for _, m := range tables {
		for _, name := range m {
			names[name] = true
		}
	}
	return names
}

// A real ClientHello with ids no table names, GREASE-like and made up, is
// counted in the one "other" line of each kind, and the ids are written
// nowhere.
func TestClientStatsInventedIDsAreOther(t *testing.T) {
	cs, lines := newTestClientStats(t)

	// 0xfffd and 0xeeee are unassigned cipher suites, 0xfe42 and 0xfe43
	// unassigned groups. 0x7f7f is no version of TLS.
	c := connectBranchHello(t, branchHello{
		suites:            []uint16{ztls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305, 0xfffd, 0xeeee},
		compression:       []uint8{0},
		groups:            []uint16{uint16(ztls.X25519), 0xfe42, 0xfe43},
		supportedVersions: []uint16{0x7f7f, tls.VersionTLS12},
	})
	ci := pullClientInfo(c, preCutover)
	if !ci.UnknownCipherSuiteSupported {
		t.Fatalf("want the server to have seen the made-up cipher suites: %#v", ci)
	}
	cs.observe(c.ConnectionState(), ci.Rating)
	cs.flush()
	got := lines()

	wantStat(t, got, statKindTotal, statKindTotal, 1)
	wantStat(t, got, statKindCipherSuite, "0xcca8", 1)
	wantStat(t, got, statKindCipherSuite, statOtherName, 1)
	wantStat(t, got, statKindGroup, "0x001d", 1)
	wantStat(t, got, statKindGroup, statOtherName, 1)
	wantStat(t, got, statKindOfferedVersion, "0x0303", 1)
	wantStat(t, got, statKindOfferedVersion, statOtherName, 1)
	wantStat(t, got, statKindNegotiatedVersion, "0x0303", 1)
	wantStat(t, got, statKindRating, string(bad), 1)
	for _, l := range got {
		for _, invented := range []string{"fffd", "eeee", "fe42", "fe43", "7f7f"} {
			if strings.Contains(strings.ToLower(l.id+l.name), invented) {
				t.Errorf("want the made-up id %s written nowhere, got %v", invented, l)
			}
		}
	}
}

// However many ids clients make up, the lines of a window are at most one
// per id our tables name plus one "other" per kind, and every name in them is
// one of ours. This offers every 16-bit id there is, of every kind.
func TestClientStatsOutputIsBounded(t *testing.T) {
	cs, lines := newTestClientStats(t)

	st := tls.ConnectionState{Version: 0x4242}
	for i := range 1 << 16 {
		st.ClientCipherSuites = append(st.ClientCipherSuites, uint16(i))
		st.SupportedCurves = append(st.SupportedCurves, tls.CurveID(i))
		st.SupportedSignatureAlgorithms = append(st.SupportedSignatureAlgorithms, tls.SignatureScheme(i))
		st.SupportedVersions = append(st.SupportedVersions, uint16(i))
	}
	for i := range 256 {
		st.CompressionMethods = append(st.CompressionMethods, uint8(i))
	}
	cs.observe(st, rating("a rating <that> isn't=one of ours"))
	cs.observe(st, rating(strings.Repeat("x", 1<<16)))
	cs.flush()
	got := lines()

	suiteIDs := make(map[uint16]bool)
	for id := range allCipherSuites {
		suiteIDs[id] = true
	}
	for id := range weirdNSSSuites {
		suiteIDs[id] = true
	}
	wantLines := map[string]int{
		statKindTotal:             1,
		statKindCipherSuite:       len(suiteIDs) + 1,
		statKindGroup:             len(allNamedGroups) + 1,
		statKindSignatureScheme:   len(allSignatureSchemes) + 1,
		statKindOfferedVersion:    len(actualSupportedVersions) + 1,
		statKindNegotiatedVersion: 1,
		statKindRating:            1,
		statKindPostQuantum:       1,
		statKindSessionTickets:    0,
		statKindCompression:       1,
	}
	wantNames := map[string]map[string]bool{
		statKindTotal:             {statKindTotal: true},
		statKindCipherSuite:       statNames(allCipherSuites, weirdNSSSuites),
		statKindGroup:             statNames(allNamedGroups),
		statKindSignatureScheme:   statNames(allSignatureSchemes),
		statKindOfferedVersion:    statNames(actualSupportedVersions),
		statKindNegotiatedVersion: {statOtherName: true},
		statKindRating:            {statOtherName: true},
		statKindPostQuantum:       {"yes": true},
		statKindCompression:       {"yes": true},
	}
	gotLines := make(map[string]int)
	for _, l := range got {
		gotLines[l.kind]++
		if !wantNames[l.kind][l.name] {
			t.Errorf("name: want one from our own tables, got %v", l)
		}
		if l.count != 2 || l.total != 2 {
			t.Errorf("want each feature counted once per report, 2 of 2, got %v", l)
		}
	}
	for kind, want := range wantLines {
		if gotLines[kind] != want {
			t.Errorf("lines of kind %s: want %d, got %d", kind, want, gotLines[kind])
		}
	}
	for kind := range gotLines {
		if _, ok := wantLines[kind]; !ok {
			t.Errorf("lines of a kind that isn't one of ours: %q", kind)
		}
	}

	// A second window of made-up ids alone is the totals line, the "other"
	// line of each kind, and the made-up rating.
	cs.observe(tls.ConnectionState{
		Version:                      0x0001,
		ClientCipherSuites:           []uint16{0xfffd, 0xfffc, 0xfffd},
		SupportedCurves:              []tls.CurveID{0xfe42, 0xfe43},
		SupportedSignatureAlgorithms: []tls.SignatureScheme{0xfe42},
		SupportedVersions:            []uint16{0x7f7f},
	}, rating("nope"))
	cs.flush()
	second := lines()[len(got):]
	if len(second) != 7 {
		t.Errorf("want 7 lines for a report of made-up ids alone, got %d: %v", len(second), second)
	}
	for _, l := range second {
		if l.id != "" || (l.name != statOtherName && l.name != statKindTotal) || l.count != 1 {
			t.Errorf("want only \"other\" lines of count 1, got %v", l)
		}
	}
}

// A feature a client lists twice is counted once, so no count goes above the
// number of reports.
func TestClientStatsCountsAFeatureOncePerReport(t *testing.T) {
	cs, lines := newTestClientStats(t)
	cs.observe(tls.ConnectionState{
		Version:                      tls.VersionTLS13,
		ClientCipherSuites:           []uint16{0x1301, 0x1301, 0x1302, 0x1301},
		SupportedCurves:              []tls.CurveID{tls.X25519, tls.X25519},
		SupportedSignatureAlgorithms: []tls.SignatureScheme{0x0804, 0x0804},
		SupportedVersions:            []uint16{tls.VersionTLS13, tls.VersionTLS13},
		SessionTicketsSupported:      true,
		CompressionMethods:           []uint8{0, 1, 1},
	}, okay)
	cs.flush()
	got := lines()
	wantStat(t, got, statKindCipherSuite, "0x1301", 1)
	wantStat(t, got, statKindCipherSuite, "0x1302", 1)
	wantStat(t, got, statKindGroup, "0x001d", 1)
	wantStat(t, got, statKindSignatureScheme, "0x0804", 1)
	wantStat(t, got, statKindOfferedVersion, "0x0304", 1)
	wantStat(t, got, statKindNegotiatedVersion, "0x0304", 1)
	wantStat(t, got, statKindRating, string(okay), 1)
	wantStat(t, got, statKindSessionTickets, "yes", 1)
	wantStat(t, got, statKindCompression, "yes", 1)
	wantNoStat(t, got, statKindPostQuantum, "yes")
	if len(got) != 10 {
		t.Errorf("want 10 lines, got %d: %v", len(got), got)
	}
}

// Each window starts from zero, and closing writes the last, partial window
// and then counts no more.
func TestClientStatsWindowResetsAndCloseFlushes(t *testing.T) {
	cs, lines := newTestClientStats(t)
	st := tls.ConnectionState{Version: tls.VersionTLS13, ClientCipherSuites: []uint16{0x1301}}

	cs.observe(st, okay)
	cs.observe(st, okay)
	cs.flush()
	first := lines()
	wantStat(t, first, statKindTotal, statKindTotal, 2)
	wantStat(t, first, statKindCipherSuite, "0x1301", 2)

	// An empty window is its totals line alone.
	cs.flush()
	second := lines()[len(first):]
	if len(second) != 1 || second[0].kind != statKindTotal || second[0].count != 0 {
		t.Errorf("want one totals line of zero for an empty window, got %v", second)
	}

	cs.observe(st, okay)
	cs.close()
	third := lines()[len(first)+len(second):]
	wantStat(t, third, statKindTotal, statKindTotal, 1)
	wantStat(t, third, statKindCipherSuite, "0x1301", 1)

	n := len(lines())
	cs.observe(st, okay)
	cs.flush()
	cs.close()
	if got := lines(); len(got) != n {
		t.Errorf("want nothing counted or written after close, got %v", got[n:])
	}
}

// run writes a window each time the ticker fires and stops with its context.
func TestClientStatsRun(t *testing.T) {
	cs, lines := newTestClientStats(t)
	tick := make(chan time.Time)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		cs.run(ctx, tick)
		close(done)
	}()

	cs.observe(tls.ConnectionState{Version: tls.VersionTLS13}, okay)
	tick <- time.Now()
	// The second send is taken only once the first window has been written.
	tick <- time.Now()
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatalf("run did not stop when its context was done")
	}
	got := lines()
	var totals []uint64
	for _, l := range got {
		if l.kind == statKindTotal {
			totals = append(totals, l.count)
		}
	}
	if len(totals) < 1 || totals[0] != 1 {
		t.Errorf("want the first window to hold the one report, got totals %v", totals)
	}
}

// Reports counted while windows end land in exactly one window each, whole:
// in every window each feature's count is that window's total, and the totals
// add up to the reports made. Run with -race.
func TestClientStatsConcurrentObserveAndFlush(t *testing.T) {
	cs, lines := newTestClientStats(t)
	st := tls.ConnectionState{
		Version:                      tls.VersionTLS13,
		ClientCipherSuites:           []uint16{0x1301, 0x1302, 0xfffd},
		SupportedCurves:              []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
		SupportedSignatureAlgorithms: []tls.SignatureScheme{0x0804},
		SupportedVersions:            []uint16{tls.VersionTLS13},
		SessionTicketsSupported:      true,
	}
	const workers, perWorker = 8, 2000
	wg := &sync.WaitGroup{}
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range perWorker {
				cs.observe(st, okay)
			}
		}()
	}
	stop := make(chan struct{})
	flushed := make(chan struct{})
	go func() {
		defer close(flushed)
		for {
			select {
			case <-stop:
				return
			default:
				cs.flush()
			}
		}
	}()
	wg.Wait()
	close(stop)
	<-flushed
	cs.close()

	var sum uint64
	for _, l := range lines() {
		if l.kind == statKindTotal {
			sum += l.count
		}
		if l.count != l.total {
			t.Fatalf("want every line of a window to count all of its reports, got %v", l)
		}
	}
	if sum != workers*perWorker {
		t.Errorf("totals over all windows: want %d, got %d", workers*perWorker, sum)
	}
}

// browserShapedState is about what a browser offers: 16 cipher suites, 5
// groups, 9 signature schemes and 3 versions, with a GREASE value in each.
func browserShapedState() tls.ConnectionState {
	return tls.ConnectionState{
		Version: tls.VersionTLS13,
		ClientCipherSuites: []uint16{
			0x8a8a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030,
			0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
		},
		SupportedCurves:              []tls.CurveID{0x3a3a, 0x11ec, 0x001d, 0x0017, 0x0018},
		SupportedSignatureAlgorithms: []tls.SignatureScheme{0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201},
		SupportedVersions:            []uint16{0x6a6a, tls.VersionTLS13, tls.VersionTLS12},
		CompressionMethods:           []uint8{0},
		SessionTicketsSupported:      true,
	}
}

// The cost that handleTLSClientInfo pays for the counting when it is off, the
// server's default: one nil check.
func BenchmarkClientStatsOff(b *testing.B) {
	if reportStats != nil {
		b.Fatalf("reportStats: want nil")
	}
	st := browserShapedState()
	b.ReportAllocs()
	for b.Loop() {
		if reportStats != nil {
			reportStats.observe(st, okay)
		}
	}
}

func BenchmarkClientStatsOn(b *testing.B) {
	cs := newClientStats(slog.New(slog.DiscardHandler))
	st := browserShapedState()
	b.ReportAllocs()
	for b.Loop() {
		cs.observe(st, okay)
	}
}

func BenchmarkClientStatsOnParallel(b *testing.B) {
	cs := newClientStats(slog.New(slog.DiscardHandler))
	st := browserShapedState()
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			cs.observe(st, okay)
		}
	})
}

// The cost of writing a window's lines, here to the discard handler, for a
// window in which every feature we name was offered.
func BenchmarkClientStatsFlush(b *testing.B) {
	cs := newClientStats(slog.New(slog.NewTextHandler(io.Discard, nil)))
	st := tls.ConnectionState{Version: tls.VersionTLS13}
	for i := range 1 << 16 {
		st.ClientCipherSuites = append(st.ClientCipherSuites, uint16(i))
		st.SupportedCurves = append(st.SupportedCurves, tls.CurveID(i))
		st.SupportedSignatureAlgorithms = append(st.SupportedSignatureAlgorithms, tls.SignatureScheme(i))
		st.SupportedVersions = append(st.SupportedVersions, uint16(i))
	}
	b.ReportAllocs()
	for b.Loop() {
		cs.observe(st, okay)
		cs.flush()
	}
}
