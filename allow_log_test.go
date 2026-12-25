package main

import (
	"expvar"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"cloud.google.com/go/logging"
	"cloud.google.com/go/logging/apiv2/loggingpb"
	"google.golang.org/protobuf/proto"
)

// recordingLogClient keeps the entries it is given.
type recordingLogClient struct {
	entries chan logging.Entry
}

func (c *recordingLogClient) Log(e logging.Entry) {
	c.entries <- e
}

func (c *recordingLogClient) Flush() error { return nil }

// recordingAllower returns an originAllower that decides by am and logs to
// the recordingLogClient returned with it.
func recordingAllower(t *testing.T, am *allowMaps) (*originAllower, *recordingLogClient) {
	t.Helper()
	ama := &atomic.Pointer[allowMaps]{}
	ama.Store(am)
	rec := &recordingLogClient{entries: make(chan logging.Entry, 1)}
	return newOriginAllower(ama, "testhostname", rec, new(expvar.Map).Init(), newTestLogger(t)), rec
}

// loggedEntry sends r through Allow and returns its log entry as the message
// the Cloud Logging client would send.
func loggedEntry(t *testing.T, r *http.Request) *loggingpb.LogEntry {
	t.Helper()
	oa, rec := recordingAllower(t, &allowMaps{})
	oa.Allow(r)

	var e logging.Entry
	select {
	case e = <-rec.entries:
	case <-time.After(5 * time.Second):
		t.Fatalf("the request was not logged")
	}
	pb, err := logging.ToLogEntry(e, "projects/test")
	if err != nil {
		t.Fatalf("the entry can't be made into what the client sends: %s", err)
	}
	if pb.GetHttpRequest() == nil {
		t.Fatalf("the entry has no request")
	}
	// This is where the client fails on a string that isn't UTF-8.
	if _, err := proto.Marshal(pb); err != nil {
		t.Errorf("the entry can't be sent: %s", err)
	}
	return pb
}

// entryStrings returns every string of a log entry that comes from the
// request, by a name for it.
func entryStrings(t *testing.T, pb *loggingpb.LogEntry) map[string]string {
	t.Helper()
	hr := pb.GetHttpRequest()
	payload := pb.GetJsonPayload().AsMap()
	headers, ok := payload["headers"].(map[string]any)
	if !ok {
		t.Fatalf("the entry's payload has no headers: %v", payload)
	}
	strs := map[string]string{
		"request method": hr.GetRequestMethod(),
		"request url":    hr.GetRequestUrl(),
		"user agent":     hr.GetUserAgent(),
		"referer":        hr.GetReferer(),
		"remote ip":      hr.GetRemoteIp(),
		"server ip":      hr.GetServerIp(),
		"protocol":       hr.GetProtocol(),
		"trace":          strings.TrimPrefix(pb.GetTrace(), "projects/test/traces/"),
		"span id":        pb.GetSpanId(),
		"insert id":      pb.GetInsertId(),
	}
	for name, v := range map[string]any{
		"payload api_key":              payload["api_key"],
		"payload detected_domain":      payload["detected_domain"],
		"payload detected_full_domain": payload["detected_full_domain"],
		"payload rejection_reason":     payload["rejection_reason"],
		"payload origin":               headers["origin"],
		"payload referrer":             headers["referrer"],
		"payload user_agent":           headers["user_agent"],
	} {
		str, ok := v.(string)
		if !ok {
			t.Fatalf("the entry's %s is not a string: %v", name, v)
		}
		strs[name] = str
	}
	return strs
}

// The Cloud Logging client sends entries in batches, and can't send a batch
// that holds a string that isn't UTF-8: every entry in it is lost. So the
// entry of an API request must hold only UTF-8, whatever bytes the request's
// method, headers and query carry.
func TestAllowLogsOnlyUTF8(t *testing.T) {
	tests := []struct {
		name          string
		method        string // set on the request as it is, if not empty
		proto         string // set on the request as it is, if not empty
		target        string
		header        http.Header
		wantMethod    string // GET, if empty
		wantProto     string // HTTP/1.1, if empty
		wantUserAgent string
		wantReferer   string
	}{
		{
			name:          "plain",
			target:        "/a/check?key=abc",
			header:        http.Header{"User-Agent": {"curl/8.5.0"}, "Referer": {"https://example.com/page"}},
			wantUserAgent: "curl/8.5.0",
			wantReferer:   "https://example.com/page",
		},
		{
			name:          "utf-8 kept as it is",
			target:        "/a/check",
			header:        http.Header{"User-Agent": {"caf\u00e9/1.0"}, "Referer": {"https://example.com/caf\u00e9"}},
			wantUserAgent: "caf\u00e9/1.0",
			wantReferer:   "https://example.com/caf\u00e9",
		},
		{
			name:          "user agent in latin-1",
			target:        "/a/check",
			header:        http.Header{"User-Agent": {"caf\xe9/1.0"}},
			wantUserAgent: "caf\ufffd/1.0",
		},
		{
			name:          "user agent of one stray byte",
			target:        "/a/check",
			header:        http.Header{"User-Agent": {"\xff"}, "Referer": {"https://example.com/"}},
			wantUserAgent: "\ufffd",
			wantReferer:   "https://example.com/",
		},
		{
			name:          "referer with stray bytes",
			target:        "/a/check",
			header:        http.Header{"User-Agent": {"curl/8.5.0"}, "Referer": {"https://example.com/\xff\xfe?q=\x80"}},
			wantUserAgent: "curl/8.5.0",
			wantReferer:   "https://example.com/\ufffd?q=\ufffd",
		},
		{
			name:          "both, and an origin, a key and a callback that are not utf-8 either",
			target:        "/a/check?key=%ff&callback=%fe",
			header:        http.Header{"User-Agent": {"x\xffy"}, "Referer": {"\x80"}, "Origin": {"https://exa\xffmple.com"}},
			wantUserAgent: "x\ufffdy",
			wantReferer:   "\ufffd",
		},
		{
			name:          "method with a stray byte",
			method:        "G\xffT",
			target:        "/a/check",
			header:        http.Header{"User-Agent": {"curl/8.5.0"}, "Referer": {"https://example.com/page"}},
			wantMethod:    "G\ufffdT",
			wantUserAgent: "curl/8.5.0",
			wantReferer:   "https://example.com/page",
		},
		{
			name:       "method of one stray byte, and no headers",
			method:     "\x80",
			target:     "/a/check",
			wantMethod: "\ufffd",
		},
		{
			name:          "method in utf-8 kept as it is",
			method:        "caf\u00e9",
			target:        "/a/check",
			header:        http.Header{"User-Agent": {"curl/8.5.0"}},
			wantMethod:    "caf\u00e9",
			wantUserAgent: "curl/8.5.0",
		},
		{
			name:          "protocol with a stray byte",
			proto:         "HTTP/\xff.1",
			target:        "/a/check",
			header:        http.Header{"User-Agent": {"curl/8.5.0"}},
			wantProto:     "HTTP/\ufffd.1",
			wantUserAgent: "curl/8.5.0",
		},
		{
			name:          "everything at once",
			method:        "\xfe",
			proto:         "\xfd",
			target:        "/a/check?key=%ff",
			header:        http.Header{"User-Agent": {"\xfc"}, "Referer": {"\xfb"}, "Origin": {"\xfa"}, "X-Cloud-Trace-Context": {"\xf9"}, "Traceparent": {"\xf8"}},
			wantMethod:    "\ufffd",
			wantProto:     "\ufffd",
			wantUserAgent: "\ufffd",
			wantReferer:   "\ufffd",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", tc.target, nil)
			for k, v := range tc.header {
				r.Header[k] = v
			}
			if tc.method != "" {
				r.Method = tc.method
			}
			if tc.proto != "" {
				r.Proto = tc.proto
			}
			before := r.Header.Clone()
			beforeMethod, beforeProto := r.Method, r.Proto
			pb := loggedEntry(t, r)
			hr := pb.GetHttpRequest()
			for field, v := range entryStrings(t, pb) {
				if !utf8.ValidString(v) {
					t.Errorf("the entry's %s is not UTF-8: %q", field, v)
				}
			}
			for k, v := range pb.GetLabels() {
				if !utf8.ValidString(k) || !utf8.ValidString(v) {
					t.Errorf("the entry's label is not UTF-8: %q: %q", k, v)
				}
			}
			wantMethod, wantProto := tc.wantMethod, tc.wantProto
			if wantMethod == "" {
				wantMethod = "GET"
			}
			if wantProto == "" {
				wantProto = "HTTP/1.1"
			}
			if got := hr.GetRequestMethod(); got != wantMethod {
				t.Errorf("logged method: got %q, want %q", got, wantMethod)
			}
			if got := hr.GetProtocol(); got != wantProto {
				t.Errorf("logged protocol: got %q, want %q", got, wantProto)
			}
			if got := hr.GetUserAgent(); got != tc.wantUserAgent {
				t.Errorf("logged user agent: got %q, want %q", got, tc.wantUserAgent)
			}
			if got := hr.GetReferer(); got != tc.wantReferer {
				t.Errorf("logged referer: got %q, want %q", got, tc.wantReferer)
			}
			js, err := pb.GetJsonPayload().MarshalJSON()
			if err != nil {
				t.Errorf("the entry's payload can't be written out: %s", err)
			} else if !utf8.Valid(js) {
				t.Errorf("the entry's payload is not UTF-8: %q", js)
			}
			for k, v := range before {
				if got := r.Header[k]; len(got) != len(v) || got[0] != v[0] {
					t.Errorf("the request's own %s header was changed: got %q, want %q", k, got, v)
				}
			}
			if r.Method != beforeMethod || r.Proto != beforeProto {
				t.Errorf("the request's own method or protocol was changed: got %q and %q, want %q and %q", r.Method, r.Proto, beforeMethod, beforeProto)
			}
		})
	}
}

// maxLoggedEntryBytes is the most that a log entry may take when it is sent
// in these tests, whatever the request: under a fifth of the 256 KB at which
// Cloud Logging refuses an entry.
const maxLoggedEntryBytes = 48 << 10

// Cloud Logging refuses a log entry that is too large, and Go's HTTP servers
// take a megabyte of request line and headers. So the entry of an API request
// must stay small, whatever the length of what the request carries.
func TestAllowLogsOnlyShortStrings(t *testing.T) {
	// Four hundred kilobytes of a letter that is also a hexadecimal digit, so
	// that the trace header is read as a trace.
	big := strings.Repeat("a", 400<<10)
	cut := big[:maxLoggedStringBytes]
	tests := []struct {
		name   string
		method string // set on the request as it is, if not empty
		proto  string // set on the request as it is, if not empty
		target string
		header http.Header
		want   map[string]string // by entryStrings' names; the others are not checked
	}{
		{
			name:   "nothing long",
			target: "/a/check?key=abc",
			header: http.Header{"User-Agent": {"curl/8.5.0"}, "Referer": {"https://example.com/page"}, "Origin": {"https://example.com"}, "X-Cloud-Trace-Context": {"105445aa7843bc8bf206b12000100000/1;o=1"}},
			want: map[string]string{
				"request method": "GET", "protocol": "HTTP/1.1", "request url": "/a/check?key=abc",
				"user agent": "curl/8.5.0", "referer": "https://example.com/page",
				"trace":           "105445aa7843bc8bf206b12000100000",
				"payload api_key": "abc", "payload origin": "https://example.com",
				"payload referrer": "https://example.com/page", "payload user_agent": "curl/8.5.0",
				"payload detected_domain": "example.com",
			},
		},
		{
			name:   "strings of exactly the most that is logged",
			target: "/a/check?key=" + cut[:maxLoggedStringBytes-len("/a/check?key=")],
			header: http.Header{"User-Agent": {cut}, "Referer": {cut}},
			want: map[string]string{
				"request url": "/a/check?key=" + cut[:maxLoggedStringBytes-len("/a/check?key=")],
				"user agent":  cut, "referer": cut, "payload referrer": cut, "payload user_agent": cut,
			},
		},
		{
			name:   "long referer",
			target: "/a/check",
			header: http.Header{"User-Agent": {"curl/8.5.0"}, "Referer": {"https://example.com/" + big}},
			want: map[string]string{
				"referer":          ("https://example.com/" + big)[:maxLoggedStringBytes],
				"payload referrer": ("https://example.com/" + big)[:maxLoggedStringBytes],
				"user agent":       "curl/8.5.0", "payload detected_domain": "example.com",
			},
		},
		{
			name:   "long user agent",
			target: "/a/check",
			header: http.Header{"User-Agent": {big}},
			want:   map[string]string{"user agent": cut, "payload user_agent": cut},
		},
		{
			name:   "long origin",
			target: "/a/check",
			header: http.Header{"Origin": {"https://example.com/" + big}},
			want: map[string]string{
				"payload origin":          ("https://example.com/" + big)[:maxLoggedStringBytes],
				"payload detected_domain": "example.com",
			},
		},
		{
			name:   "long key",
			target: "/a/check?key=" + big,
			want: map[string]string{
				"request url":     ("/a/check?key=" + big)[:maxLoggedStringBytes],
				"payload api_key": cut,
			},
		},
		{
			name:   "long query after a short key",
			target: "/a/check?key=abc&x=" + big,
			want: map[string]string{
				"request url":     ("/a/check?key=abc&x=" + big)[:maxLoggedStringBytes],
				"payload api_key": "abc",
			},
		},
		{
			name:   "long trace header",
			target: "/a/check",
			header: http.Header{"X-Cloud-Trace-Context": {big + "/1;o=1"}},
			want:   map[string]string{"trace": cut},
		},
		{
			name:   "long traceparent header",
			target: "/a/check",
			header: http.Header{"Traceparent": {"00-" + big}},
			want:   map[string]string{"trace": ""},
		},
		{
			name:   "long method",
			method: big,
			target: "/a/check",
			want:   map[string]string{"request method": cut},
		},
		{
			name:   "long protocol",
			proto:  big,
			target: "/a/check",
			want:   map[string]string{"protocol": cut},
		},
		{
			name:   "long url with stray bytes",
			target: "/a/check?key=abc&x=\xff\xfe" + big,
			want: map[string]string{
				"request url": ("/a/check?key=abc&x=\ufffd" + big)[:maxLoggedStringBytes],
			},
		},
		{
			// The client would put three bytes in place of each of these.
			name:   "short url of stray bytes",
			target: "/a/check?key=abc&x=" + strings.Repeat("\xff", maxLoggedStringBytes-len("/a/check?key=abc&x=")),
			want:   map[string]string{"request url": "/a/check?key=abc&x=\ufffd", "payload api_key": "abc"},
		},
		{
			name:   "short url of stray bytes between letters",
			target: "/a/check?key=abc&x=" + strings.Repeat("a\xff", maxLoggedStringBytes/2-48),
			want: map[string]string{
				// The cut falls after a letter.
				"request url": ("/a/check?key=abc&x=" + strings.Repeat("a\ufffd", maxLoggedStringBytes/2-48))[:maxLoggedStringBytes],
			},
		},
		{
			name:   "long key of bytes that are not text",
			target: "/a/check?key=" + strings.Repeat("%00", maxLoggedStringBytes) + strings.Repeat("%ff", maxLoggedStringBytes),
			want:   map[string]string{"payload api_key": strings.Repeat("\x00", maxLoggedStringBytes)},
		},
		{
			name:   "stray bytes that grow when replaced",
			target: "/a/check",
			header: http.Header{"User-Agent": {strings.Repeat("a\xff", maxLoggedStringBytes)}},
			want: map[string]string{
				"user agent":         strings.Repeat("a\ufffd", maxLoggedStringBytes/4),
				"payload user_agent": strings.Repeat("a\ufffd", maxLoggedStringBytes/4),
			},
		},
		{
			name:   "everything long at once",
			method: big,
			proto:  big,
			target: "/a/check?key=" + big,
			header: http.Header{
				"User-Agent": {big}, "Referer": {"https://example.com/" + big}, "Origin": {"https://example.com/" + big},
				"X-Cloud-Trace-Context": {big}, "Traceparent": {big}, "Accept": {big}, "X-Forwarded-For": {big},
			},
			want: map[string]string{
				"request method": cut, "protocol": cut, "user agent": cut, "trace": cut,
				"payload api_key": cut, "payload user_agent": cut,
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", tc.target, nil)
			for k, v := range tc.header {
				r.Header[k] = v
			}
			r.Host = "localhost"
			if tc.method != "" {
				r.Method = tc.method
			}
			if tc.proto != "" {
				r.Proto = tc.proto
			}
			before := r.Clone(r.Context())
			pb := loggedEntry(t, r)

			strs := entryStrings(t, pb)
			for field, v := range strs {
				if len(v) > maxLoggedStringBytes {
					t.Errorf("the entry's %s is %d bytes long, more than %d", field, len(v), maxLoggedStringBytes)
				}
				if !utf8.ValidString(v) {
					t.Errorf("the entry's %s is not UTF-8", field)
				}
			}
			for field, want := range tc.want {
				got, ok := strs[field]
				if !ok {
					t.Fatalf("the test names a string that entryStrings does not: %s", field)
				}
				if got != want {
					t.Errorf("the entry's %s: got %d bytes, want %d; got %.80q, want %.80q", field, len(got), len(want), got, want)
				}
			}
			if n := proto.Size(pb); n > maxLoggedEntryBytes {
				t.Errorf("the entry as sent is %d bytes long, more than %d", n, maxLoggedEntryBytes)
			}

			if r.Method != before.Method || r.Proto != before.Proto || r.URL.String() != before.URL.String() || r.RequestURI != before.RequestURI {
				t.Errorf("the request's own method, protocol or URL was changed")
			}
			if len(r.Header) != len(before.Header) {
				t.Errorf("the request's own headers were changed: got %d of them, want %d", len(r.Header), len(before.Header))
			}
			for k, v := range before.Header {
				if got := r.Header[k]; len(got) != len(v) || got[0] != v[0] {
					t.Errorf("the request's own %s header was changed", k)
				}
			}
		})
	}
}

// Allow decides on the request as it came, not on what it logs of it.
func TestAllowDecidesOnTheWholeRequest(t *testing.T) {
	// The host comes after more of the header than is logged.
	long := "https://" + strings.Repeat("a", 2*maxLoggedStringBytes) + "@example.com/"
	for _, header := range []string{"Origin", "Referer"} {
		for _, blocked := range []bool{false, true} {
			oa, rec := recordingAllower(t, &allowMaps{BlockedDomains: map[string]bool{"example.com": blocked}})
			r := httptest.NewRequest("GET", "/a/check", nil)
			r.Header.Set(header, long)
			domain, ok := oa.Allow(r)
			if domain != "example.com" || ok == blocked {
				t.Errorf("long %s, blocked %t: got %q and %t, want %q and %t", header, blocked, domain, ok, "example.com", !blocked)
			}
			select {
			case <-rec.entries:
			case <-time.After(5 * time.Second):
				t.Fatalf("the request was not logged")
			}
		}
	}
}

// A request that needs no change is logged as it is, with no copy made.
func TestLoggableRequestKeepsAShortRequest(t *testing.T) {
	r := httptest.NewRequest("GET", "/a/check?key=abc", nil)
	r.Header.Set("User-Agent", "caf\u00e9/1.0")
	r.Header.Set("Referer", "https://example.com/page")
	if loggableRequest(r) != r {
		t.Errorf("a request with nothing long or stray in it was copied")
	}
	r.Header.Set("Referer", strings.Repeat("a", maxLoggedStringBytes))
	if loggableRequest(r) != r {
		t.Errorf("a request with a string of exactly %d bytes was copied", maxLoggedStringBytes)
	}
	r.Header.Set("Referer", strings.Repeat("a", maxLoggedStringBytes+1))
	if loggableRequest(r) == r {
		t.Errorf("a request with a string of %d bytes was not copied", maxLoggedStringBytes+1)
	}
}

func TestLoggableString(t *testing.T) {
	max := maxLoggedStringBytes
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"empty", "", ""},
		{"short", "curl/8.5.0", "curl/8.5.0"},
		{"short utf-8", "caf\u00e9", "caf\u00e9"},
		{"short with a stray byte", "caf\xe9/1.0", "caf\ufffd/1.0"},
		{"short with a run of stray bytes", "a\xff\xfe\xfdb", "a\ufffdb"},
		{"exactly the most", strings.Repeat("a", max), strings.Repeat("a", max)},
		{"one byte more", strings.Repeat("a", max+1), strings.Repeat("a", max)},
		{"a megabyte", strings.Repeat("a", 1<<20), strings.Repeat("a", max)},
		{"exactly the most, ending in a two-byte character", strings.Repeat("a", max-2) + "\u00e9", strings.Repeat("a", max-2) + "\u00e9"},
		{"cut inside a two-byte character", strings.Repeat("a", max-1) + "\u00e9", strings.Repeat("a", max-1)},
		{"cut inside a four-byte character, whose three bytes left make way for one replacement", strings.Repeat("a", max-3) + "\U0001F600", strings.Repeat("a", max-3) + "\ufffd"},
		{"cut inside a four-byte character, with no room for a replacement", strings.Repeat("a", max-2) + "\U0001F600", strings.Repeat("a", max-2)},
		{"cut after a whole four-byte character", strings.Repeat("a", max-4) + "\U0001F600" + "b", strings.Repeat("a", max-4) + "\U0001F600"},
		{"a megabyte of stray bytes", strings.Repeat("\xff", 1<<20), "\ufffd"},
		{"stray bytes that grow when replaced", strings.Repeat("a\xff", max), strings.Repeat("a\ufffd", max/4)},
		{"a stray byte at the end of the most", strings.Repeat("a", max-1) + "\xff", strings.Repeat("a", max-1)},
		{"a stray byte with room for its replacement", strings.Repeat("a", max-3) + "\xff", strings.Repeat("a", max-3) + "\ufffd"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := loggableString(tc.in)
			if got != tc.want {
				t.Errorf("got %d bytes, want %d; got %.40q, want %.40q", len(got), len(tc.want), got, tc.want)
			}
			if len(got) > max {
				t.Errorf("got %d bytes, more than %d", len(got), max)
			}
			if !utf8.ValidString(got) {
				t.Errorf("got a string that is not UTF-8")
			}
			if isLoggableString(tc.in) != (got == tc.in) {
				t.Errorf("isLoggableString says %t of a string that loggableString %s", isLoggableString(tc.in), map[bool]string{true: "kept", false: "changed"}[got == tc.in])
			}
		})
	}
}
