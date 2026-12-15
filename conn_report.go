package main

import (
	"net/http"

	"github.com/jmhodges/howsmyssl/howhttp"
	tls "github.com/jmhodges/howsmyssl/tls1274"
)

// connClientInfo returns the client info for the connection tc. It's derived
// only from what the client sent up to its first request (its ClientHello,
// and how it split its first record of application data), so it's built once
// per connection and shared by every request on it (HTTP/2 can send many
// requests on one connection).
//
// The returned *clientInfo is shared, so it must not be modified. Renderers
// read request-specific things, like a JSONP callback, from the request, not
// from the clientInfo.
func connClientInfo(r *http.Request, tc *tls.Conn) *clientInfo {
	memo, ok := howhttp.SmuggledConnMemo(r.Context())
	if !ok {
		return pullClientInfo(tc)
	}
	// memo.Do returns nil only after its func has panicked. pullClientInfo
	// panics only for a connection whose handshake hasn't finished, and no
	// request is read from one before it has.
	return memo.Do(func() any {
		return pullClientInfo(tc)
	}).(*clientInfo)
}
