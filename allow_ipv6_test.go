package main

import (
	"expvar"
	"sync/atomic"
	"testing"
)

// An IPv6 address in an Origin or Referer is allowed or blocked like any
// other IP address, whether or not a port follows it. A browser leaves the
// port out when it is the scheme's default.
func TestOriginAllowerIPv6WithoutPort(t *testing.T) {
	tests := []struct {
		in, domain string
	}{
		{"http://[2001:db8::1]:8001", "2001:db8::1"},
		{"http://[2001:db8::1]", "2001:db8::1"},
		{"https://[::1]", "::1"},
		{"https://[::1]/page", "::1"},
		{"http://192.0.2.4", "192.0.2.4"},
		{"http://192.0.2.4:80", "192.0.2.4"},
	}
	for _, tc := range tests {
		etldplus1, full, err := effectiveDomain(tc.in)
		if err != nil {
			t.Errorf("%s: want %q, got error: %s", tc.in, tc.domain, err)
			continue
		}
		if etldplus1 != tc.domain || full != tc.domain {
			t.Errorf("%s: want %q for both, got %q and %q", tc.in, tc.domain, etldplus1, full)
		}
	}

	oa := privateAllowerForIPv6(t)
	for _, origin := range []string{"http://[2001:db8::bad]", "http://[2001:db8::bad]:8080"} {
		if _, _, ok := oa.checkDomain(t.Context(), origin); ok {
			t.Errorf("%s: a blocked address was allowed", origin)
		}
	}
	for _, origin := range []string{"http://[2001:db8::1]", "http://[2001:db8::1]:8080"} {
		if _, _, ok := oa.checkDomain(t.Context(), origin); !ok {
			t.Errorf("%s: an address on no list was refused", origin)
		}
	}
}

func privateAllowerForIPv6(t *testing.T) *originAllower {
	t.Helper()
	ama := &atomic.Pointer[allowMaps]{}
	ama.Store(&allowMaps{
		AllowTheseDomains: map[string]bool{},
		AllowSubdomainsOn: map[string]bool{},
		BlockedDomains:    map[string]bool{"2001:db8::bad": true},
	})
	return newOriginAllower(ama, "testhostname", nullLogClient{}, new(expvar.Map).Init(), newTestLogger(t))
}
