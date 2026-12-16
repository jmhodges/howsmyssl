package main

import (
	"crypto/rand"
	"encoding/binary"
	"expvar"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"unsafe"

	howhttptest "github.com/jmhodges/howsmyssl/howhttp/httptest"
	tls "github.com/jmhodges/howsmyssl/tls1274"
	ztls "github.com/zmap/zcrypto/tls"
)

// The tests in this file state rules that the report must keep whatever is
// added to it, where the tests beside the code they check use examples:
//
//   - A client that repeats what it offers gets the client info it would get
//     for offering each thing once, apart from the lists that echo its hello.
//   - A connection is sent one page and one JSON, however many requests it
//     makes.
//   - A client info is built only where a connection's is kept.

// repeatHello is the lists of a TLS 1.2 ClientHello that these tests choose.
// The signature algorithms are sent as signature_algorithms and again as
// signature_algorithms_cert. The rest is fixed: enough for the server to
// finish an ECDHE handshake with the zcrypto/tls client.
type repeatHello struct {
	suites, groups, sigAlgs []uint16
}

// repeatHelloStart is what each list of a repeatHello starts with, so that
// the handshake finishes whatever else is listed.
var repeatHelloStart = repeatHello{
	suites:  []uint16{ztls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305},
	groups:  []uint16{uint16(ztls.X25519), uint16(ztls.CurveP256)},
	sigAlgs: []uint16{0x0804, 0x0401}, // rsa_pss_rsae_sha256, rsa_pkcs1_sha256
}

// with returns h with more of each list after what it has.
func (h repeatHello) with(more repeatHello) repeatHello {
	return repeatHello{
		suites:  slices.Concat(h.suites, more.suites),
		groups:  slices.Concat(h.groups, more.groups),
		sigAlgs: slices.Concat(h.sigAlgs, more.sigAlgs),
	}
}

// repeated returns h with every entry of every list written n times where it
// stands, so that the order of the different entries stays what it was.
func (h repeatHello) repeated(n int) repeatHello {
	each := func(ids []uint16) []uint16 {
		out := make([]uint16, 0, n*len(ids))
		for _, id := range ids {
			for range n {
				out = append(out, id)
			}
		}
		return out
	}
	return repeatHello{suites: each(h.suites), groups: each(h.groups), sigAlgs: each(h.sigAlgs)}
}

// marshal returns the ClientHello as a handshake message, which is what
// zcrypto/tls takes as its Config.ExternalClientHello.
func (h repeatHello) marshal(t *testing.T) []byte {
	t.Helper()
	u16s := func(vals ...uint16) []byte {
		b := make([]byte, 0, 2*len(vals))
		for _, v := range vals {
			b = binary.BigEndian.AppendUint16(b, v)
		}
		return b
	}
	u16Len := func(data []byte) []byte {
		if len(data) > 0xffff {
			t.Fatalf("%d bytes don't fit in a ClientHello list", len(data))
		}
		return append(u16s(uint16(len(data))), data...)
	}
	ext := func(typ uint16, data []byte) []byte { return append(u16s(typ), u16Len(data)...) }

	random := make([]byte, 32)
	if _, err := rand.Read(random); err != nil {
		t.Fatalf("rand.Read: %s", err)
	}

	var exts []byte
	exts = append(exts, ext(10, u16Len(u16s(h.groups...)))...)  // supported_groups
	exts = append(exts, ext(11, []byte{1, 0})...)               // ec_point_formats: uncompressed
	exts = append(exts, ext(13, u16Len(u16s(h.sigAlgs...)))...) // signature_algorithms
	exts = append(exts, ext(50, u16Len(u16s(h.sigAlgs...)))...) // signature_algorithms_cert, the same ones

	var body []byte
	body = append(body, u16s(ztls.VersionTLS12)...)
	body = append(body, random...)
	body = append(body, 0) // no session id
	body = append(body, u16Len(u16s(h.suites...))...)
	body = append(body, 1, 0) // compression methods: none
	body = append(body, u16Len(exts)...)

	// A handshake message: type 1, client_hello, and a 3 byte length.
	msg := []byte{1, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	return append(msg, body...)
}

// clientInfoOf finishes a handshake that starts with h and returns the client
// info of the server's side of it. It fails the test if the server didn't see
// the lists of h as they are.
func clientInfoOf(t *testing.T, h repeatHello) *clientInfo {
	t.Helper()
	c := connectZtls(t, &ztls.Config{
		ExternalClientHello: h.marshal(t),
		// zcrypto/tls panics when it has a session cache and a ClientHello
		// without the supported_versions extension.
		SessionTicketsDisabled: true,
	})
	ci := pullClientInfo(c)
	for _, l := range []struct {
		name      string
		got, want int
	}{
		{"cipher suites", len(ci.GivenCipherSuites), len(h.suites)},
		{"named groups", len(ci.GivenNamedGroups), len(h.groups)},
		{"signature algorithms", len(ci.GivenSignatureAlgorithms), len(h.sigAlgs)},
	} {
		if l.got != l.want {
			t.Fatalf("the server saw %d %s of the %d in the test's ClientHello", l.got, l.name, l.want)
		}
	}
	return ci
}

// jsonName is the name of a clientInfo field in the API's JSON, or its Go
// name if it has none there.
func jsonName(f reflect.StructField) string {
	name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
	if name == "" || name == "-" {
		return f.Name
	}
	return name
}

// checkRepeatsChangeNothing checks the client info of a ClientHello against
// the client info of the same ClientHello with every entry written n times.
//
// The lists that echo the ClientHello, which are the ones the API names
// given_*, must hold each entry of the first n times, in its order. Every
// other field must be equal: whatever howsmyssl works out about a client, it
// works out once, and a client can't make its report longer by saying
// something again.
func checkRepeatsChangeNothing(t *testing.T, once, repeated *clientInfo, n int) {
	t.Helper()
	typ := reflect.TypeFor[clientInfo]()
	a, b := reflect.ValueOf(once).Elem(), reflect.ValueOf(repeated).Elem()
	for i := range typ.NumField() {
		f := typ.Field(i)
		name := jsonName(f)
		if !f.IsExported() {
			t.Fatalf("clientInfo.%s is unexported, so this test can't check that repeats leave it alone", f.Name)
		}
		fa, fb := a.Field(i), b.Field(i)
		if strings.HasPrefix(name, "given_") && f.Type.Kind() == reflect.Slice {
			if fb.Len() != n*fa.Len() {
				t.Errorf("%s: %d entries for a ClientHello, and %d for the same ClientHello with every entry repeated %d times (want %d: each of them %d times)",
					name, fa.Len(), fb.Len(), n, n*fa.Len(), n)
				continue
			}
			for j := range fb.Len() {
				if !reflect.DeepEqual(fa.Index(j/n).Interface(), fb.Index(j).Interface()) {
					t.Errorf("%s: entry %d of the repeated ClientHello is %v, want what it is listed once: %v",
						name, j, fb.Index(j).Interface(), fa.Index(j/n).Interface())
					break
				}
			}
			continue
		}
		if !reflect.DeepEqual(fa.Interface(), fb.Interface()) {
			t.Errorf("%s grows or changes when a client repeats what it offers %d times. It must be what it is for each thing offered once (if it only echoes the ClientHello, name it given_*).\n%s",
				name, n, describeRepeatDiff(fa.Interface(), fb.Interface()))
		}
	}
}

// describeRepeatDiff says how the field value repeated differs from once in
// a few lines, however long the two are.
func describeRepeatDiff(once, repeated any) string {
	const maxLines = 8
	var lines []string
	listed := func(what string, once, repeated []string) {
		counts := make(map[string]int)
		for _, s := range repeated {
			counts[s]++
		}
		wantCounts := make(map[string]int)
		for _, s := range once {
			wantCounts[s]++
		}
		for _, s := range slices.Sorted(maps.Keys(counts)) {
			if counts[s] != wantCounts[s] {
				lines = append(lines, fmt.Sprintf("\t%s%q is listed %d times, want %d", what, s, counts[s], wantCounts[s]))
			}
		}
		for _, s := range slices.Sorted(maps.Keys(wantCounts)) {
			if counts[s] == 0 {
				lines = append(lines, fmt.Sprintf("\t%s%q is not listed, want %d", what, s, wantCounts[s]))
			}
		}
	}
	switch once := once.(type) {
	case []string:
		listed("", once, repeated.([]string))
	case map[string][]string:
		repeated := repeated.(map[string][]string)
		for _, k := range slices.Sorted(maps.Keys(repeated)) {
			listed(k+": ", once[k], repeated[k])
		}
		for _, k := range slices.Sorted(maps.Keys(once)) {
			if _, ok := repeated[k]; !ok {
				lines = append(lines, fmt.Sprintf("\t%s is missing", k))
			}
		}
	}
	if len(lines) == 0 {
		lines = append(lines, fmt.Sprintf("\tonce:     %.300v\n\trepeated: %.300v", once, repeated))
	}
	if len(lines) > maxLines {
		lines = append(lines[:maxLines], fmt.Sprintf("\tand %d more", len(lines)-maxLines))
	}
	return strings.Join(lines, "\n")
}

// TestRepeatsChangeNothingButGivenLists checks that a client that lists a
// cipher suite, a named group or a signature algorithm more than once gets
// the client info it would get for listing it once, with only the given_*
// lists longer. See checkRepeatsChangeNothing.
//
// It doesn't pick the ids. EveryID goes through all 65,536 values of each of
// the three kinds, so the rule holds for an id that howsmyssl learns to say
// something about later, wherever that is added. EveryKnownIDManyTimes
// repeats the ids howsmyssl has a name for far more often, in one ClientHello.
func TestRepeatsChangeNothingButGivenLists(t *testing.T) {
	check := func(t *testing.T, h repeatHello, n int) {
		t.Helper()
		h = repeatHelloStart.with(h)
		once := clientInfoOf(t, h)
		repeated := clientInfoOf(t, h.repeated(n))
		checkRepeatsChangeNothing(t, once, repeated, n)
	}

	t.Run("EveryID", func(t *testing.T) {
		// A ClientHello is at most 64 KB, so the ids are split over as many
		// as it takes to say each twice.
		const (
			repeats  = 2
			perHello = 3900
		)
		for first := 0; first <= 0xffff; first += perHello {
			var ids []uint16
			for id := first; id < first+perHello && id <= 0xffff; id++ {
				// A client that sends TLS_FALLBACK_SCSV and offers less
				// than the server's best version is refused, as it
				// should be, so that one can't be in a hello here.
				if id == int(tls.TLS_FALLBACK_SCSV) {
					continue
				}
				ids = append(ids, uint16(id))
			}
			t.Run(fmt.Sprintf("%#04x", first), func(t *testing.T) {
				check(t, repeatHello{suites: ids, groups: ids, sigAlgs: ids}, repeats)
			})
		}
	})

	t.Run("EveryKnownIDManyTimes", func(t *testing.T) {
		suites := slices.Sorted(maps.Keys(allCipherSuites))
		suites = append(suites, slices.Sorted(maps.Keys(weirdNSSSuites))...)
		suites = slices.DeleteFunc(suites, func(id uint16) bool { return id == tls.TLS_FALLBACK_SCSV })
		h := repeatHello{
			suites:  suites,
			groups:  slices.Sorted(maps.Keys(allNamedGroups)),
			sigAlgs: slices.Sorted(maps.Keys(allSignatureSchemes)),
		}
		// As many times as fit in one ClientHello, which is fewer as the
		// tables grow.
		repeats := 28000 / (len(h.suites) + len(h.groups) + 2*len(h.sigAlgs))
		if repeats < 10 {
			t.Fatalf("the ids howsmyssl has names for fit in one ClientHello only %d times: split them over more than one", repeats)
		}
		check(t, h, repeats)
	})
}

// sharedBodyRecorder records where each large Write of a response body
// points. Holding the pointers keeps their slices from being freed and their
// addresses reused.
//
// It also takes "Connection: close" off the response. The site sends it to
// have clients leave after one response, and these tests are about the
// client that stays.
type sharedBodyRecorder struct {
	http.ResponseWriter
	record func(*byte)
}

func (w *sharedBodyRecorder) WriteHeader(status int) {
	w.Header().Del("Connection")
	w.ResponseWriter.WriteHeader(status)
}

func (w *sharedBodyRecorder) Write(b []byte) (int, error) {
	w.Header().Del("Connection")
	// A callback and the punctuation around the JSON are small. The page
	// and the JSON are not.
	if len(b) >= 512 {
		w.record(unsafe.SliceData(b))
	}
	return w.ResponseWriter.Write(b)
}

// TestConnIsSentOnePageAndOneJSON checks, through the handler the site
// serves, that the requests of one HTTP/2 connection are all written the
// page and the JSON that were rendered once for it: the number of different
// bodies written doesn't grow with the number of requests, whatever kind
// they are.
//
// Responses that the client asked to have gzipped are compressed for each
// request, so the requests here ask for none.
func TestConnIsSentOnePageAndOneJSON(t *testing.T) {
	index = loadIndex()

	ama := &atomic.Pointer[allowMaps]{}
	ama.Store(&allowMaps{
		AllowTheseDomains: make(map[string]bool),
		AllowSubdomainsOn: make(map[string]bool),
		BlockedDomains:    make(map[string]bool),
	})
	quiet := slog.New(slog.DiscardHandler)
	oa := newOriginAllower(ama, "testhostname", nullLogClient{}, new(expvar.Map).Init(), quiet)
	stats := newStatusStats(new(expvar.Map).Init())
	site := tlsMux("", "www.howsmyssl.com", "www.howsmyssl.com", makeStaticHandler(stats), handleWeb, oa, quiet, quiet)

	var mu sync.Mutex
	bodiesByAddr := make(map[string]map[*byte]bool)
	srv := howhttptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		site.ServeHTTP(&sharedBodyRecorder{ResponseWriter: w, record: func(p *byte) {
			mu.Lock()
			defer mu.Unlock()
			if bodiesByAddr[r.RemoteAddr] == nil {
				bodiesByAddr[r.RemoteAddr] = make(map[*byte]bool)
			}
			bodiesByAddr[r.RemoteAddr][p] = true
		}}, r)
	}))
	t.Cleanup(srv.Close)

	c := &http.Client{Transport: &http.Transport{TLSClientConfig: srv.ClientTLSConfig(), ForceAttemptHTTP2: true}}
	t.Cleanup(c.CloseIdleConnections)

	var requests atomic.Int64
	do := func(t *testing.T, method, path string, form string, header ...string) {
		t.Helper()
		var body io.Reader
		if form != "" {
			body = strings.NewReader(form)
		}
		req, err := http.NewRequest(method, srv.URL+path, body)
		if err != nil {
			t.Errorf("%s %s: %s", method, path, err)
			return
		}
		req.Header.Set("Accept-Encoding", "identity")
		if form != "" {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		for i := 0; i+1 < len(header); i += 2 {
			req.Header.Set(header[i], header[i+1])
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Errorf("%s %s: %s", method, path, err)
			return
		}
		defer resp.Body.Close()
		if _, err := io.Copy(io.Discard, resp.Body); err != nil {
			t.Errorf("%s %s: reading body: %s", method, path, err)
		}
		if resp.StatusCode != http.StatusOK || resp.ProtoMajor != 2 {
			t.Errorf("%s %s: want status 200 over HTTP/2, got %d over HTTP/%d", method, path, resp.StatusCode, resp.ProtoMajor)
		}
		requests.Add(1)
	}
	// round makes one request that opens the connection if it isn't open,
	// and then every kind of request for a report several times over, at
	// the same time.
	round := func(t *testing.T) {
		t.Helper()
		do(t, "GET", "/", "")
		var wg sync.WaitGroup
		for i := range 4 {
			cb := "cb" + strconv.Itoa(i)
			for _, f := range []func(){
				func() { do(t, "GET", "/", "") },
				func() { do(t, "HEAD", "/", "") },
				func() { do(t, "GET", "/a/check", "") },
				func() { do(t, "HEAD", "/a/check", "") },
				func() { do(t, "GET", "/a/check?callback="+cb, "") },
				func() { do(t, "POST", "/a/check", "callback="+cb) },
				func() { do(t, "GET", "/a/check", "", "Origin", "https://example.com") },
				func() { do(t, "GET", "/a/check?callback="+cb, "", "Referer", "https://example.com/page") },
			} {
				wg.Go(f)
			}
		}
		wg.Wait()
	}
	check := func(t *testing.T) {
		t.Helper()
		mu.Lock()
		defer mu.Unlock()
		if len(bodiesByAddr) != 1 {
			t.Fatalf("connections: want 1, got %d", len(bodiesByAddr))
		}
		for _, bodies := range bodiesByAddr {
			if len(bodies) != 2 {
				t.Errorf("after %d requests on one connection, %d different pages and JSON bodies had been written to it. Want 2: one page and one JSON, shared by every request.",
					requests.Load(), len(bodies))
			}
		}
	}

	round(t)
	check(t)
	for range 4 {
		round(t)
	}
	check(t)
}

// TestClientInfoBuiltOnlyInConnReport checks that conn_report.go, which
// builds a connection's client info once and keeps it for the connection's
// requests, is the only file that calls pullClientInfo, and that
// clientInfoFromState, which does pullClientInfo's work, is called only by
// it, in client_info.go. Code that calls either anywhere else builds a client
// info of its own, and a handler that does builds one for every request.
func TestClientInfoBuiltOnlyInConnReport(t *testing.T) {
	// The file that may call each func that builds a client info.
	callers := map[string]string{
		"pullClientInfo":      "conn_report.go",
		"clientInfoFromState": "client_info.go",
	}
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	found := make(map[string]int)
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			id, ok := call.Fun.(*ast.Ident)
			if !ok {
				return true
			}
			caller, ok := callers[id.Name]
			if !ok {
				return true
			}
			if name == caller {
				found[id.Name]++
			} else {
				t.Errorf("%s calls %s. Get the connection's client info from connReportFor instead: it is built once for the connection there, and this call builds another.",
					fset.Position(call.Pos()), id.Name)
			}
			return true
		})
	}
	for builder, caller := range callers {
		if found[builder] == 0 {
			t.Errorf("found no call of %s in %s: if the client info is built somewhere else now, this test has to say where", builder, caller)
		}
	}
}
