package main

import (
	"bytes"
	"context"
	stdtls "crypto/tls"
	"crypto/x509"
	"encoding/json"
	"expvar"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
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
// statKeys, an id that isn't exactly one 16-bit id or empty, or a number that
// the floors don't allow.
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
			if l.count < statsCountFloor || l.count%statsCountFloor != 0 {
				t.Errorf("count: want a multiple of %d and no less, got %v", statsCountFloor, l)
			}
			if l.total < statsWindowFloor || l.total%statsCountFloor != 0 {
				t.Errorf("total: want a multiple of %d and at least %d, got %v", statsCountFloor, statsWindowFloor, l)
			}
			if l.count > l.total {
				t.Errorf("count: want at most the total, got %v", l)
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

// observeN counts n reports of st with the rating r.
func observeN(cs *clientStats, n int, st tls.ConnectionState, r rating) {
	for range n {
		cs.observe(st, r)
	}
}

// statsGet makes one request and returns the body of the answer.
func statsGet(t *testing.T, c *http.Client, url string, header http.Header) []byte {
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
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("ReadAll: %s", err)
	}
	return body
}

// statsGetRating asks the API for a report and returns the rating in it.
func statsGetRating(t *testing.T, c *http.Client, url string) rating {
	t.Helper()
	var report struct {
		Rating rating `json:"rating"`
	}
	body := statsGet(t, c, url, nil)
	if err := json.Unmarshal(body, &report); err != nil || report.Rating == "" {
		t.Fatalf("want a report with a rating from %s, got err %v and body %s", url, err, body)
	}
	return report.Rating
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

// The flag's value decides what the server starts with: zero is no counter at
// all, a negative interval or one under the minimum is an error that stops
// startup, and anything from the minimum up is a running counter.
func TestStartClientStats(t *testing.T) {
	if minClientStatsInterval < time.Minute {
		t.Errorf("minClientStatsInterval: want at least a minute, got %s", minClientStatsInterval)
	}
	rh := newRecordHandler()
	logger := slog.New(rh).WithGroup("clientStats")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cs, err := startClientStats(ctx, 0, logger)
	if err != nil {
		t.Errorf("interval 0: want no error, got %s", err)
	}
	if cs != nil {
		t.Errorf("interval 0: want no counter, got %v", cs)
	}

	for _, interval := range []time.Duration{
		-time.Hour, -1,
		1, time.Millisecond, time.Second, minClientStatsInterval - 1,
	} {
		cs, err := startClientStats(ctx, interval, logger)
		if cs != nil {
			t.Errorf("interval %s: want no counter, got one", interval)
		}
		if err == nil {
			t.Errorf("interval %s: want an error, got none", interval)
			continue
		}
		if !strings.Contains(err.Error(), "clientStatsInterval") || !strings.Contains(err.Error(), interval.String()) {
			t.Errorf("interval %s: want an error that names the flag and the value, got %q", interval, err)
		}
		if !strings.Contains(err.Error(), minClientStatsInterval.String()) {
			t.Errorf("interval %s: want an error that gives the minimum, %s, got %q", interval, minClientStatsInterval, err)
		}
	}

	for _, interval := range []time.Duration{minClientStatsInterval, time.Hour} {
		cs, err := startClientStats(ctx, interval, logger)
		if err != nil || cs == nil {
			t.Errorf("interval %s: want a counter and no error, got %v and %v", interval, cs, err)
		}
	}
	if got := rh.all(); len(got) != 0 {
		t.Errorf("want nothing written by starting, got %v", got)
	}
}

// Real handshakes through the real mux are counted by what the client
// offered and by the rating its own report got, once per report built: the
// page, the API, and the API's answer to a blocked origin all build one.
func TestClientStatsCountsRealHandshakes(t *testing.T) {
	cs, lines := newTestClientStats(t)
	useClientStats(t, cs)
	origClock := ratingClock
	t.Cleanup(func() { ratingClock = origClock })
	ratingClock = func() time.Time { return preCutover }
	srv := howhttptest.NewServer(statsTestMux(t))
	defer srv.Close()

	// A TLS 1.2 client with one group, no post-quantum and RC4 on offer, 40
	// times.
	tls12Conf := srv.ClientTLSConfig()
	tls12Conf.NextProtos = []string{"http/1.1"}
	tls12Conf.MaxVersion = stdtls.VersionTLS12
	tls12Conf.CipherSuites = []uint16{stdtls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, stdtls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, stdtls.TLS_RSA_WITH_RC4_128_SHA}
	tls12Conf.CurvePreferences = []stdtls.CurveID{stdtls.X25519}
	tls12Client := &http.Client{Transport: &http.Transport{TLSClientConfig: tls12Conf, DisableKeepAlives: true}}
	tls12Rating := statsGetRating(t, tls12Client, srv.URL+"/a/check")
	for range 19 {
		statsGet(t, tls12Client, srv.URL+"/a/check", nil)
	}
	for range 20 {
		statsGet(t, tls12Client, srv.URL+"/", nil)
	}

	// A TLS 1.3 client with a post-quantum group, 60 times, 10 of them from a
	// blocked origin.
	tls13Conf := srv.ClientTLSConfig()
	tls13Conf.NextProtos = []string{"http/1.1"}
	tls13Conf.MinVersion = stdtls.VersionTLS13
	tls13Conf.CurvePreferences = []stdtls.CurveID{stdtls.X25519MLKEM768, stdtls.X25519}
	tls13Client := &http.Client{Transport: &http.Transport{TLSClientConfig: tls13Conf, DisableKeepAlives: true}}
	tls13Rating := statsGetRating(t, tls13Client, srv.URL+"/a/check")
	for range 29 {
		statsGet(t, tls13Client, srv.URL+"/a/check", nil)
	}
	for range 20 {
		statsGet(t, tls13Client, srv.URL+"/", nil)
	}
	for range 10 {
		statsGet(t, tls13Client, srv.URL+"/a/check", http.Header{"Origin": {"https://blocked.com"}})
	}

	// These build no report, so they are not counted.
	statsGet(t, tls13Client, srv.URL+"/healthcheck", nil)
	statsGet(t, tls13Client, srv.URL+"/s/nope.css", nil)

	if got := lines(); len(got) != 0 {
		t.Fatalf("want nothing written before the window ends, got %v", got)
	}
	cs.flush()
	got := lines()

	wantStat(t, got, statKindTotal, statKindTotal, 100)
	for _, l := range got {
		if l.total != 100 {
			t.Errorf("total: want 100 on every line, got %d on %v", l.total, l)
		}
		if l.window <= 0 {
			t.Errorf("window: want above zero, got %v", l)
		}
	}

	// TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, its ECDSA twin and RC4, from the
	// TLS 1.2 client only.
	wantStat(t, got, statKindCipherSuite, "0xc02f", 40)
	wantStat(t, got, statKindCipherSuite, "0xc02b", 40)
	wantStat(t, got, statKindCipherSuite, "0x0005", 40)
	// TLS_AES_128_GCM_SHA256, from the TLS 1.3 client only.
	wantStat(t, got, statKindCipherSuite, "0x1301", 60)
	wantNoStat(t, got, statKindCipherSuite, statOtherName)

	wantStat(t, got, statKindGroup, "0x001d", 100) // x25519
	wantStat(t, got, statKindGroup, "0x11ec", 60)  // X25519MLKEM768
	wantNoStat(t, got, statKindGroup, statOtherName)

	wantStat(t, got, statKindOfferedVersion, "0x0304", 60)
	wantStat(t, got, statKindOfferedVersion, "0x0303", 40)
	wantStat(t, got, statKindNegotiatedVersion, "0x0304", 60)
	wantStat(t, got, statKindNegotiatedVersion, "0x0303", 40)

	wantStat(t, got, statKindPostQuantum, "yes", 60)
	wantNoStat(t, got, statKindCompression, "yes")

	// Each report is counted under the rating that the report itself gave
	// its client, which the two clients here differ in.
	if tls12Rating != bad || tls13Rating != okay {
		t.Fatalf("want the TLS 1.2 client rated %s and the TLS 1.3 one %s, got %s and %s", bad, okay, tls12Rating, tls13Rating)
	}
	wantStat(t, got, statKindRating, string(tls12Rating), 40)
	wantStat(t, got, statKindRating, string(tls13Rating), 60)

	var ratingLines, sigSchemes int
	for _, l := range got {
		switch l.kind {
		case statKindRating:
			ratingLines++
		case statKindSignatureScheme:
			sigSchemes++
			if l.count != 100 && l.count != 60 && l.count != 40 {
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
	if ratingLines != 2 {
		t.Errorf("ratings: want the two rating lines alone, got %d", ratingLines)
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
	for range statsWindowFloor / 2 {
		statsGet(t, c, srv.URL+"/a/check?key="+apiKey, h)
		statsGet(t, c, srv.URL+"/?key="+apiKey, h)
	}
	cs.flush()

	out := buf.String()
	if !strings.Contains(out, "clientStats.kind=total") || !strings.Contains(out, fmt.Sprintf("clientStats.count=%d ", statsWindowFloor)) {
		t.Fatalf("want the %d reports counted, got:\n%s", statsWindowFloor, out)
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
	observeN(cs, 100, c.ConnectionState(), ci.Rating)
	cs.flush()
	got := lines()

	wantStat(t, got, statKindTotal, statKindTotal, 100)
	wantStat(t, got, statKindCipherSuite, "0xcca8", 100)
	wantStat(t, got, statKindCipherSuite, statOtherName, 100)
	wantStat(t, got, statKindGroup, "0x001d", 100)
	wantStat(t, got, statKindGroup, statOtherName, 100)
	wantStat(t, got, statKindOfferedVersion, "0x0303", 100)
	wantStat(t, got, statKindOfferedVersion, statOtherName, 100)
	wantStat(t, got, statKindNegotiatedVersion, "0x0303", 100)
	wantStat(t, got, statKindRating, string(bad), 100)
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
	observeN(cs, 50, st, rating("a rating <that> isn't=one of ours"))
	observeN(cs, 50, st, rating(strings.Repeat("x", 1<<16)))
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
		if l.count != 100 || l.total != 100 {
			t.Errorf("want each feature counted once per report, 100 of 100, got %v", l)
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
	observeN(cs, 100, tls.ConnectionState{
		Version:                      0x0001,
		ClientCipherSuites:           []uint16{0xfffd, 0xfffc, 0xfffd},
		SupportedCurves:              []tls.CurveID{0xfe42, 0xfe43},
		SupportedSignatureAlgorithms: []tls.SignatureScheme{0xfe42},
		SupportedVersions:            []uint16{0x7f7f},
	}, rating("nope"))
	cs.flush()
	second := lines()[len(got):]
	if len(second) != 7 {
		t.Errorf("want 7 lines for reports of made-up ids alone, got %d: %v", len(second), second)
	}
	for _, l := range second {
		if l.id != "" || (l.name != statOtherName && l.name != statKindTotal) || l.count != 100 {
			t.Errorf("want only \"other\" lines of count 100, got %v", l)
		}
	}
}

// A feature a client lists twice is counted once, so no count goes above the
// number of reports.
func TestClientStatsCountsAFeatureOncePerReport(t *testing.T) {
	cs, lines := newTestClientStats(t)
	observeN(cs, 100, tls.ConnectionState{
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
	wantStat(t, got, statKindCipherSuite, "0x1301", 100)
	wantStat(t, got, statKindCipherSuite, "0x1302", 100)
	wantStat(t, got, statKindGroup, "0x001d", 100)
	wantStat(t, got, statKindSignatureScheme, "0x0804", 100)
	wantStat(t, got, statKindOfferedVersion, "0x0304", 100)
	wantStat(t, got, statKindNegotiatedVersion, "0x0304", 100)
	wantStat(t, got, statKindRating, string(okay), 100)
	wantStat(t, got, statKindSessionTickets, "yes", 100)
	wantStat(t, got, statKindCompression, "yes", 100)
	wantNoStat(t, got, statKindPostQuantum, "yes")
	if len(got) != 10 {
		t.Errorf("want 10 lines, got %d: %v", len(got), got)
	}
}

// Each written window starts the next from zero, an empty window writes
// nothing, and closing writes the last, partial window and then counts no
// more.
func TestClientStatsWindowResetsAndCloseFlushes(t *testing.T) {
	cs, lines := newTestClientStats(t)
	st := tls.ConnectionState{Version: tls.VersionTLS13, ClientCipherSuites: []uint16{0x1301}}

	observeN(cs, 200, st, okay)
	cs.flush()
	first := lines()
	wantStat(t, first, statKindTotal, statKindTotal, 200)
	wantStat(t, first, statKindCipherSuite, "0x1301", 200)

	cs.flush()
	if second := lines()[len(first):]; len(second) != 0 {
		t.Errorf("want nothing written for an empty window, got %v", second)
	}

	observeN(cs, 100, st, okay)
	cs.close()
	third := lines()[len(first):]
	wantStat(t, third, statKindTotal, statKindTotal, 100)
	wantStat(t, third, statKindCipherSuite, "0x1301", 100)

	n := len(lines())
	observeN(cs, 200, st, okay)
	cs.flush()
	cs.close()
	if got := lines(); len(got) != n {
		t.Errorf("want nothing counted or written after close, got %v", got[n:])
	}
}

// The floors are what keeps a quiet window from being a list of what its few
// clients offered. If one of these numbers has to go down, the comment on the
// constants and what we tell people about the counts change with it.
func TestClientStatsFloorValues(t *testing.T) {
	if statsCountFloor < 10 {
		t.Errorf("statsCountFloor: want at least 10, got %d", statsCountFloor)
	}
	if statsWindowFloor < 10*statsCountFloor {
		t.Errorf("statsWindowFloor: want at least ten times statsCountFloor, got %d", statsWindowFloor)
	}
}

// A window under the floor is not written, whatever is in it: not at the end
// of an interval, where it goes on counting until it reaches the floor, and
// not at shutdown, where it is dropped.
func TestClientStatsWindowFloor(t *testing.T) {
	st := tls.ConnectionState{Version: tls.VersionTLS13, ClientCipherSuites: []uint16{0x1301}, SessionTicketsSupported: true}

	for _, n := range []int{0, 1, 2, statsCountFloor, statsWindowFloor - 1} {
		cs, lines := newTestClientStats(t)
		observeN(cs, n, st, okay)
		cs.flush()
		if got := lines(); len(got) != 0 {
			t.Errorf("%d reports: want nothing written at the end of an interval, got %v", n, got)
		}
		cs.close()
		if got := lines(); len(got) != 0 {
			t.Errorf("%d reports: want nothing written at shutdown, got %v", n, got)
		}
	}

	// The window that was too small goes on, so no report is lost to a quiet
	// interval, and the line says how long the counting really took.
	cs, lines := newTestClientStats(t)
	observeN(cs, statsWindowFloor-1, st, okay)
	started := time.Now()
	cs.flush()
	time.Sleep(20 * time.Millisecond)
	cs.flush()
	cs.observe(st, okay)
	if got := lines(); len(got) != 0 {
		t.Fatalf("want nothing written before the window ends, got %v", got)
	}
	cs.flush()
	got := lines()
	wantStat(t, got, statKindTotal, statKindTotal, statsWindowFloor)
	wantStat(t, got, statKindCipherSuite, "0x1301", statsWindowFloor)
	wantStat(t, got, statKindSessionTickets, "yes", statsWindowFloor)
	for _, l := range got {
		if l.window < 20*time.Millisecond || l.window > time.Since(started)+time.Second {
			t.Errorf("window: want the time since the counting began, got %v", l)
		}
	}

	// At shutdown a window at the floor is written.
	cs, lines = newTestClientStats(t)
	observeN(cs, statsWindowFloor, st, okay)
	cs.close()
	wantStat(t, lines(), statKindTotal, statKindTotal, statsWindowFloor)
}

// A feature that fewer than statsCountFloor of a window's reports had gets no
// line, of any kind, and every number that is written is rounded to a
// multiple of statsCountFloor.
func TestClientStatsCountFloorAndRounding(t *testing.T) {
	cs, lines := newTestClientStats(t)
	common := tls.ConnectionState{
		Version:                      tls.VersionTLS13,
		ClientCipherSuites:           []uint16{0x1301},
		SupportedCurves:              []tls.CurveID{tls.X25519},
		SupportedSignatureAlgorithms: []tls.SignatureScheme{0x0804},
		SupportedVersions:            []uint16{tls.VersionTLS13},
	}
	// Everything about this client is its own, and there are 9 reports of it.
	rare := tls.ConnectionState{
		Version:                      tls.VersionTLS12,
		ClientCipherSuites:           []uint16{0xc02f, 0xfffd},
		SupportedCurves:              []tls.CurveID{tls.X25519MLKEM768, 0xfe42},
		SupportedSignatureAlgorithms: []tls.SignatureScheme{0x0403, 0xfe42},
		SupportedVersions:            []uint16{tls.VersionTLS12, 0x7f7f},
		SessionTicketsSupported:      true,
		CompressionMethods:           []uint8{1},
	}
	// This one has 10 reports, and differs in one cipher suite.
	atFloor := common
	atFloor.ClientCipherSuites = []uint16{0x1301, 0x1302}
	// And this one 15.
	fifteen := common
	fifteen.ClientCipherSuites = []uint16{0x1301, 0x1303}

	observeN(cs, 100, common, okay)
	observeN(cs, statsCountFloor-1, rare, bad)
	observeN(cs, statsCountFloor, atFloor, okay)
	observeN(cs, 15, fifteen, improvable)
	cs.flush()
	got := lines()

	// 134 reports in all.
	wantStat(t, got, statKindTotal, statKindTotal, 130)
	for _, l := range got {
		if l.total != 130 {
			t.Errorf("total: want 130 on every line, got %v", l)
		}
	}
	wantStat(t, got, statKindCipherSuite, "0x1301", 130) // 125
	wantStat(t, got, statKindCipherSuite, "0x1302", 10)  // 10
	wantStat(t, got, statKindCipherSuite, "0x1303", 20)  // 15
	wantStat(t, got, statKindGroup, "0x001d", 130)       // 125
	wantStat(t, got, statKindSignatureScheme, "0x0804", 130)
	wantStat(t, got, statKindOfferedVersion, "0x0304", 130)
	wantStat(t, got, statKindNegotiatedVersion, "0x0304", 130)
	wantStat(t, got, statKindRating, string(okay), 110)
	wantStat(t, got, statKindRating, string(improvable), 20)

	wantNoStat(t, got, statKindCipherSuite, "0xc02f")
	wantNoStat(t, got, statKindCipherSuite, statOtherName)
	wantNoStat(t, got, statKindGroup, "0x11ec")
	wantNoStat(t, got, statKindGroup, statOtherName)
	wantNoStat(t, got, statKindSignatureScheme, "0x0403")
	wantNoStat(t, got, statKindSignatureScheme, statOtherName)
	wantNoStat(t, got, statKindOfferedVersion, "0x0303")
	wantNoStat(t, got, statKindOfferedVersion, statOtherName)
	wantNoStat(t, got, statKindNegotiatedVersion, "0x0303")
	wantNoStat(t, got, statKindRating, string(bad))
	wantNoStat(t, got, statKindPostQuantum, "yes")
	wantNoStat(t, got, statKindSessionTickets, "yes")
	wantNoStat(t, got, statKindCompression, "yes")
	if len(got) != 10 {
		t.Errorf("want 10 lines, got %d: %v", len(got), got)
	}

	for n, want := range map[uint64]uint64{10: 10, 14: 10, 15: 20, 24: 20, 25: 30, 99: 100, 100: 100, 104: 100, 105: 110, 6004: 6000} {
		if got := roundStat(n); got != want {
			t.Errorf("roundStat(%d): want %d, got %d", n, want, got)
		}
	}
}

// One client that is unlike the rest of its window gets no line of its own,
// and here it moves no other line either: the lines are those of a window in
// which it never was. (It can move the others by one step of the rounding
// when the window's total sits on a rounding edge, which 121 does not.)
func TestClientStatsLoneClientLeavesNoLine(t *testing.T) {
	crowd := browserShapedState()
	lone := tls.ConnectionState{
		Version:                      tls.VersionTLS12,
		ClientCipherSuites:           []uint16{0xc02f, 0x000a, 0x0005, 0xfffd},
		SupportedCurves:              []tls.CurveID{0x0019, 0xfe42},
		SupportedSignatureAlgorithms: []tls.SignatureScheme{0x0203, 0x0603},
		SupportedVersions:            []uint16{tls.VersionTLS12, tls.VersionTLS11},
		CompressionMethods:           []uint8{1},
	}
	strip := func(ls []statLine) []statLine {
		out := make([]statLine, len(ls))
		for i, l := range ls {
			l.window = 0
			out[i] = l
		}
		return out
	}

	without, withoutLines := newTestClientStats(t)
	observeN(without, 120, crowd, okay)
	without.flush()
	want := strip(withoutLines())

	with, withLines := newTestClientStats(t)
	observeN(with, 60, crowd, okay)
	with.observe(lone, bad)
	observeN(with, 60, crowd, okay)
	with.flush()
	got := strip(withLines())

	if len(want) == 0 {
		t.Fatalf("want the crowd's window written")
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("want the same lines with and without the one client,\nwith:    %v\nwithout: %v", got, want)
	}
}

// run ends a window each time the ticker fires and stops with its context.
func TestClientStatsRun(t *testing.T) {
	cs, lines := newTestClientStats(t)
	tick := make(chan time.Time)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		cs.run(ctx, tick)
		close(done)
	}()

	observeN(cs, 100, tls.ConnectionState{Version: tls.VersionTLS13}, okay)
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
	if len(totals) != 1 || totals[0] != 100 {
		t.Errorf("want one window, holding the 100 reports, got totals %v", totals)
	}
}

// Reports counted while windows end land in exactly one window each, whole:
// in every window each feature's count is that window's total, and the totals
// add up to the reports made, as near as the rounding of each window lets
// them. Run with -race.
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

	var sum, windows uint64
	for _, l := range lines() {
		if l.kind == statKindTotal {
			sum += l.count
			windows++
		}
		if l.count != l.total {
			t.Fatalf("want every line of a window to count all of its reports, got %v", l)
		}
	}
	// Each window's total is off by at most half of statsCountFloor, and the
	// last window is dropped if it is under statsWindowFloor.
	slack := windows * statsCountFloor / 2
	if sum+slack+statsWindowFloor <= workers*perWorker || sum > workers*perWorker+slack {
		t.Errorf("totals over %d windows: want %d, give or take the rounding, got %d", windows, workers*perWorker, sum)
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
		b.StopTimer()
		observeN(cs, statsWindowFloor, st, okay)
		b.StartTimer()
		cs.flush()
	}
}

// runMainEnv, when set, makes TestRunMain run main in this process.
const runMainEnv = "HOWSMYSSL_TEST_RUN_MAIN"

// TestRunMain is not a test of its own. TestClientStatsInMain starts this test
// binary again with runMainEnv set and the server's flags, and this runs main
// with them, so that what main itself does with -clientStatsInterval is
// checked.
func TestRunMain(t *testing.T) {
	if os.Getenv(runMainEnv) == "" {
		t.Skip("runs only as the child process of TestClientStatsInMain")
	}
	main()
}

// freeAddr returns a localhost address that nothing listened on a moment ago.
func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "localhost:0")
	if err != nil {
		t.Fatalf("Listen: %s", err)
	}
	defer l.Close()
	_, port, err := net.SplitHostPort(l.Addr().String())
	if err != nil {
		t.Fatalf("SplitHostPort: %s", err)
	}
	// By name, as the development certificate is for the name.
	return net.JoinHostPort("localhost", port)
}

// mainProcess is the server's main, running in a child process.
type mainProcess struct {
	cmd            *exec.Cmd
	url            string
	stdout, stderr *lockedBuffer
	done           chan error
}

func startMainProcess(t *testing.T, args ...string) *mainProcess {
	t.Helper()
	httpsAddr := freeAddr(t)
	args = append([]string{
		"-test.run=^TestRunMain$",
		"-httpsAddr=" + httpsAddr,
		"-vhost=" + httpsAddr,
		"-httpAddr=" + freeAddr(t),
		"-adminAddr=" + freeAddr(t),
	}, args...)
	mp := &mainProcess{
		cmd:    exec.Command(os.Args[0], args...),
		url:    "https://" + httpsAddr,
		stdout: &lockedBuffer{},
		stderr: &lockedBuffer{},
		done:   make(chan error, 1),
	}
	mp.cmd.Env = append(os.Environ(), runMainEnv+"=1")
	mp.cmd.Stdout = mp.stdout
	mp.cmd.Stderr = mp.stderr
	if err := mp.cmd.Start(); err != nil {
		t.Fatalf("starting the server: %s", err)
	}
	go func() { mp.done <- mp.cmd.Wait() }()
	t.Cleanup(func() { mp.cmd.Process.Kill() })
	return mp
}

// lostPort reports whether the server could not listen on one of the
// addresses that freeAddr gave it, because something else took it first.
func (mp *mainProcess) lostPort() bool {
	return strings.Contains(mp.stderr.String(), "address already in use")
}

// exitedMain starts main with args and waits for it to exit by itself.
func exitedMain(t *testing.T, args ...string) (*mainProcess, error) {
	t.Helper()
	for range 5 {
		mp := startMainProcess(t, args...)
		err := mp.wait(t)
		if !mp.lostPort() {
			return mp, err
		}
	}
	t.Fatalf("no free ports for the server in 5 tries")
	return nil, nil
}

// servedMain starts main with args, waits until it answers, asks it for n
// reports, and then stops it the way a deploy does.
func servedMain(t *testing.T, n int, args ...string) *mainProcess {
	t.Helper()
	for range 5 {
		mp := startMainProcess(t, args...)
		if mp.serve(t, n) {
			return mp
		}
	}
	t.Fatalf("no free ports for the server in 5 tries")
	return nil
}

// wait returns how the process ended.
func (mp *mainProcess) wait(t *testing.T) error {
	t.Helper()
	select {
	case err := <-mp.done:
		return err
	case <-time.After(60 * time.Second):
		t.Fatalf("the server did not exit. stdout:\n%s\nstderr:\n%s", mp.stdout, mp.stderr)
		return nil
	}
}

// serve is servedMain for a server that is already started. It returns false
// if the server lost one of its ports before it answered.
func (mp *mainProcess) serve(t *testing.T, n int) bool {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AddCert(rootCA)
	c := &http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &stdtls.Config{RootCAs: pool}},
	}
	deadline := time.Now().Add(60 * time.Second)
	for {
		select {
		case werr := <-mp.done:
			if mp.lostPort() {
				return false
			}
			t.Fatalf("the server exited before it answered: %v. stderr:\n%s", werr, mp.stderr)
		default:
		}
		resp, err := c.Get(mp.url + "/healthcheck")
		if err == nil {
			resp.Body.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the server never answered: %s. stderr:\n%s", err, mp.stderr)
		}
		time.Sleep(50 * time.Millisecond)
	}
	for range n {
		statsGet(t, c, mp.url+"/a/check", nil)
	}
	if err := mp.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("stopping the server: %s", err)
	}
	if err := mp.wait(t); err != nil {
		t.Fatalf("want the server to stop cleanly, got %v. stderr:\n%s", err, mp.stderr)
	}
	return true
}

// What main does with the flag, on the real server in a process of its own:
// without it there is no counter, an interval under the minimum stops
// startup, and with it the last window is written at shutdown if it has
// reached the floor and dropped if it has not.
func TestClientStatsInMain(t *testing.T) {
	if testing.Short() {
		t.Skip("starts the server as a process")
	}
	const statsLine = "clientStats.kind="
	requestLines := func(mp *mainProcess) int {
		return strings.Count(mp.stdout.String(), "requests.requestURL=/a/check ")
	}

	t.Run("Off", func(t *testing.T) {
		t.Parallel()
		mp := servedMain(t, statsWindowFloor)
		if got := requestLines(mp); got != statsWindowFloor {
			t.Errorf("want %d request lines on stdout, got %d", statsWindowFloor, got)
		}
		if out := mp.stdout.String(); strings.Contains(out, statsLine) {
			t.Errorf("want no counts lines without the flag, got:\n%s", out)
		}
	})
	t.Run("ZeroIsOff", func(t *testing.T) {
		t.Parallel()
		mp := servedMain(t, statsWindowFloor, "-clientStatsInterval=0")
		if out := mp.stdout.String(); strings.Contains(out, statsLine) {
			t.Errorf("want no counts lines for an interval of 0, got:\n%s", out)
		}
	})
	for _, interval := range []string{"1ns", "59s", "-1h"} {
		t.Run("Refuses"+interval, func(t *testing.T) {
			t.Parallel()
			mp, err := exitedMain(t, "-clientStatsInterval="+interval)
			if err == nil {
				t.Errorf("want startup to fail for an interval of %s, but the server exited cleanly", interval)
			}
			if errOut := mp.stderr.String(); !strings.Contains(errOut, "clientStatsInterval must") {
				t.Errorf("want a message about the flag on stderr, got:\n%s", errOut)
			}
			if out := mp.stdout.String(); strings.Contains(out, statsLine) {
				t.Errorf("want no counts lines, got:\n%s", out)
			}
		})
	}
	t.Run("LastWindowAtShutdown", func(t *testing.T) {
		t.Parallel()
		// The interval never ends in this test, so the only window is the one
		// that shutdown writes.
		mp := servedMain(t, statsWindowFloor, "-clientStatsInterval=1h")
		out := mp.stdout.String()
		want := fmt.Sprintf("clientStats.kind=total clientStats.id=\"\" clientStats.name=total clientStats.count=%d clientStats.total=%d ", statsWindowFloor, statsWindowFloor)
		if !strings.Contains(out, want) {
			t.Errorf("want the last window's totals line, %q, on stdout, got:\n%s", want, out)
		}
		if got := requestLines(mp); got != statsWindowFloor {
			t.Errorf("want %d request lines on stdout, got %d", statsWindowFloor, got)
		}
	})
	t.Run("LastWindowUnderTheFloor", func(t *testing.T) {
		t.Parallel()
		mp := servedMain(t, statsWindowFloor-1, "-clientStatsInterval=1h")
		if got := requestLines(mp); got != statsWindowFloor-1 {
			t.Errorf("want %d request lines on stdout, got %d", statsWindowFloor-1, got)
		}
		if out := mp.stdout.String(); strings.Contains(out, statsLine) {
			t.Errorf("want a last window under the floor dropped, got:\n%s", out)
		}
	})
}
