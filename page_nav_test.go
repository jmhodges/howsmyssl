package main

import (
	"expvar"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// The page's title, its stylesheet and the links of its navigation bar are
// outside every section of the report, and no test read them. Each link that
// stays on the site has to be one the server answers: a stylesheet link that
// leads nowhere leaves the page unstyled, and nothing else would say so.
func TestPageTitleStylesheetAndNavLinks(t *testing.T) {
	page := apiFieldPage(t, &clientInfo{Rating: okay, TLSVersion: "TLS 1.3"})

	if want := "<title>How's My SSL?</title>"; strings.Count(page, want) != 1 {
		t.Errorf("want %q once in the page's head, found it %d times", want, strings.Count(page, want))
	}

	sheets := regexp.MustCompile(`<link rel="stylesheet" href="([^"]*)">`).FindAllStringSubmatch(page, -1)
	if len(sheets) != 1 || sheets[0][1] != "/s/css/site.css" {
		t.Fatalf("stylesheet links: want one, to /s/css/site.css, got %v", sheets)
	}

	navStart := strings.Index(page, `<nav aria-label="Main">`)
	navEnd := strings.Index(page, "</nav>")
	if navStart == -1 || navEnd < navStart {
		t.Fatalf("no main navigation bar on the page")
	}
	type link struct{ Href, Text string }
	var got []link
	for _, m := range regexp.MustCompile(`<a [^>]*href="([^"]*)"[^>]*>([^<]*)</a>`).FindAllStringSubmatch(page[navStart:navEnd], -1) {
		got = append(got, link{m[1], m[2]})
	}
	want := []link{
		{"/", "How's My SSL?"},
		{"/", "Home"},
		{"/s/about.html", "About"},
		{"/s/api.html", "API"},
		{"https://blog.howsmyssl.com", "Blog"},
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("links of the navigation bar (-want +got):\n%s", diff)
	}

	stats := newStatusStats(new(expvar.Map).Init())
	tm := tlsMux("www.howsmyssl.com", "www.howsmyssl.com", "", makeStaticHandler(stats), http.NotFound, nil, newTestLogger(t), newTestLogger(t))
	served := map[string]string{
		"/s/css/site.css": "text/css; charset=utf-8",
		"/s/about.html":   "text/html; charset=utf-8",
		"/s/api.html":     "text/html; charset=utf-8",
	}
	local := []string{sheets[0][1]}
	for _, l := range got {
		if strings.HasPrefix(l.Href, "/s/") {
			local = append(local, l.Href)
		}
	}
	for _, href := range local {
		w := httptest.NewRecorder()
		tm.ServeHTTP(w, httptest.NewRequest("GET", "https://www.howsmyssl.com"+href, nil))
		if w.Code != http.StatusOK {
			t.Errorf("GET %s, which the page links to: status want %d, got %d", href, http.StatusOK, w.Code)
		}
		if ct := w.Header().Get("Content-Type"); ct != served[href] {
			t.Errorf("GET %s: Content-Type want %q, got %q", href, served[href], ct)
		}
		if w.Body.Len() == 0 {
			t.Errorf("GET %s: empty body", href)
		}
	}
}
