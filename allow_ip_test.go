package main

import (
	"expvar"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
)

// A list entry for an IP address matches the address however the list or the
// origin spells it. Browsers send an IPv4-mapped IPv6 address, like
// http://[::ffff:192.0.2.1]:8080/, as "http://[::ffff:c000:201]:8080", which
// is the same host as an entry for 192.0.2.1.
func TestOriginAllowerIPSpellings(t *testing.T) {
	fp := filepath.Join(t.TempDir(), "allowlists.json")
	lists := `{
		"allow_these_domains": ["::FFFF:203.0.113.9"],
		"allow_subdomains_on": [],
		"blocked_domains": ["192.0.2.1", "2001:0DB8:0:0::BAD", "::ffff:198.51.100.7", "example.com", "fe80::1%eth0"]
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
		origin   string
		detected string
		ok       bool
	}{
		// IPv4 entries also block their IPv4-mapped IPv6 forms.
		{"http://192.0.2.1", "192.0.2.1", false},
		{"http://192.0.2.1:8080", "192.0.2.1", false},
		{"http://[::ffff:c000:201]:8080", "192.0.2.1", false},
		{"http://[::ffff:192.0.2.1]:8080", "192.0.2.1", false},
		{"http://[0:0:0:0:0:ffff:c000:201]:8080", "192.0.2.1", false},

		// An entry written as an IPv4-mapped address blocks the IPv4 address
		// too.
		{"http://198.51.100.7", "198.51.100.7", false},
		{"http://[::ffff:c633:6407]:8080", "198.51.100.7", false},

		// IPv6 entries in a long or upper case spelling match the compressed
		// form browsers send.
		{"http://[2001:db8::bad]:8080", "2001:db8::bad", false},
		{"http://[2001:0db8::0bad]:8080", "2001:db8::bad", false},

		// Allow list entries are compared in the same form.
		{"http://203.0.113.9", "203.0.113.9", true},
		{"http://[::ffff:cb00:7109]:8080", "203.0.113.9", true},

		// Addresses on no list stay allowed, and domains are unchanged.
		{"http://192.0.2.2", "192.0.2.2", true},
		{"http://[::ffff:c000:202]:8080", "192.0.2.2", true},
		{"http://[2001:db8::1]:8080", "2001:db8::1", true},
		{"http://example.com", "example.com", false},
		{"http://foo.example.com", "example.com", false},
		{"http://example.org", "example.org", true},
	}
	for _, tc := range tests {
		detected, _, ok := oa.checkDomain(t.Context(), tc.origin)
		if detected != tc.detected || ok != tc.ok {
			t.Errorf("%s: want detected %q and ok %t, got %q and %t", tc.origin, tc.detected, tc.ok, detected, ok)
		}
	}

	// A zoned entry is not an IP address and is kept as written.
	if !am.BlockedDomains["fe80::1%eth0"] {
		t.Errorf("zoned entry was not kept as written: %v", am.BlockedDomains)
	}
}
