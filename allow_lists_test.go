package main

import (
	"expvar"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
)

// The two allow lists are how a site with a subscription gets the API's
// answer while its domain, or the domain above it, is on the block list. The
// lists are loaded from a file with the keys the server's loader reads, so a
// key that is renamed, or a list that is loaded into another, fails here too.
//
//   - allow_these_domains lets through the host it names, exactly: not the
//     names below it, and not the names above it.
//   - allow_subdomains_on lets through every name below the one it names,
//     however deep, and not that name itself.
//   - blocked_domains refuses the name it lists and every name below it, also
//     when the name it lists is itself below the site's main domain.
//
// An allow entry is looked up before the block list, so it wins.
func TestOriginAllowerAllowListsWinOverBlockList(t *testing.T) {
	fp := filepath.Join(t.TempDir(), "allowlists.json")
	lists := `{
		"allow_these_domains": ["paid.example.com", "example.org"],
		"allow_subdomains_on": ["example.net", "team.example.info"],
		"blocked_domains": ["example.com", "deep.example.org", "example.net", "example.info"]
	}`
	if err := os.WriteFile(fp, []byte(lists), 0o600); err != nil {
		t.Fatal(err)
	}
	am, err := loadAllowMaps(fp)
	if err != nil {
		t.Fatal(err)
	}
	ama := &atomic.Pointer[allowMaps]{}
	ama.Store(am)
	oa := newOriginAllower(ama, "testhostname", nullLogClient{}, new(expvar.Map).Init(), newTestLogger(t))

	tests := []struct {
		name     string
		site     string
		detected string
		ok       bool
	}{
		// allow_these_domains
		{"an allowed host below a blocked domain", "https://paid.example.com", "example.com", true},
		{"with a port", "https://paid.example.com:8443", "example.com", true},
		{"another host below that blocked domain", "https://other.example.com", "example.com", false},
		{"the blocked domain itself", "https://example.com", "example.com", false},
		{"a name below the allowed host", "https://x.paid.example.com", "example.com", false},
		{"an allowed main domain", "https://example.org", "example.org", true},
		{"a blocked name below an allowed main domain", "https://deep.example.org", "example.org", false},
		{"a name below that blocked name", "https://x.deep.example.org", "example.org", false},
		{"an unlisted name below an allowed main domain", "https://fine.example.org", "example.org", true},

		// allow_subdomains_on
		{"a name below an entry that is also blocked", "https://a.example.net", "example.net", true},
		{"two names below it", "https://b.a.example.net", "example.net", true},
		{"three names below it", "https://c.b.a.example.net", "example.net", true},
		{"the entry itself", "https://example.net", "example.net", false},
		{"a name below an entry that is below a blocked domain", "https://x.team.example.info", "example.info", true},
		{"two names below that entry", "https://y.x.team.example.info", "example.info", true},
		{"that entry itself", "https://team.example.info", "example.info", false},
		{"another name below that blocked domain", "https://other.example.info", "example.info", false},
		{"that blocked domain itself", "https://example.info", "example.info", false},
	}
	for _, header := range []string{"Origin", "Referer"} {
		for _, tc := range tests {
			t.Run(header+"/"+tc.name, func(t *testing.T) {
				r, err := http.NewRequest("GET", "/a/check", nil)
				if err != nil {
					t.Fatalf("unable to make request: %s", err)
				}
				site := tc.site
				if header == "Referer" {
					site += "/some/page?q=1"
				}
				r.Header.Set(header, site)
				detected, ok := oa.Allow(r)
				if detected != tc.detected {
					t.Errorf("%s %q: want detected domain %q, got %q", header, site, tc.detected, detected)
				}
				if ok != tc.ok {
					t.Errorf("%s %q: want allowed %t, got %t", header, site, tc.ok, ok)
				}
			})
		}
	}
}

// An IPv6 address with a zone, like the link-local "fe80::1%eth0", is not
// taken as an IP address, and it is no domain name either, so a site that
// names itself that way is refused. TestOriginAllowerIPSpellings checks that
// a zoned entry of a list is kept as written, which an address with a zone
// is either way.
func TestOriginAllowerRefusesAZonedAddress(t *testing.T) {
	am := &allowMaps{
		AllowTheseDomains: map[string]bool{},
		AllowSubdomainsOn: map[string]bool{},
		BlockedDomains:    map[string]bool{},
	}
	ama := &atomic.Pointer[allowMaps]{}
	ama.Store(am)
	oa := newOriginAllower(ama, "testhostname", nullLogClient{}, new(expvar.Map).Init(), newTestLogger(t))
	for _, origin := range []string{"http://[fe80::1%25eth0]", "http://[fe80::1%25eth0]:8080"} {
		r, err := http.NewRequest("GET", "/a/check", nil)
		if err != nil {
			t.Fatalf("unable to make request: %s", err)
		}
		r.Header.Set("Origin", origin)
		if detected, ok := oa.Allow(r); ok || detected != "" {
			t.Errorf("Origin %q: want it refused with no detected domain, got allowed %t and %q", origin, ok, detected)
		}
	}
	// The same address without its zone is an IP address, and is allowed.
	r, err := http.NewRequest("GET", "/a/check", nil)
	if err != nil {
		t.Fatalf("unable to make request: %s", err)
	}
	r.Header.Set("Origin", "http://[fe80::1]")
	if detected, ok := oa.Allow(r); !ok || detected != "fe80::1" {
		t.Errorf(`Origin "http://[fe80::1]": want it allowed as "fe80::1", got allowed %t and %q`, ok, detected)
	}
}
