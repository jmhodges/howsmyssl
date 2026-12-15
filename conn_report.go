package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"sync"

	"github.com/jmhodges/howsmyssl/howhttp"
	tls "github.com/jmhodges/howsmyssl/tls1274"
)

// connReport is the client info of one connection and the response bodies
// rendered from it. Each body is rendered at most once, by the first request
// that needs it.
//
// The clientInfo and the rendered bodies are shared, so they must not be
// modified. Renderers read request-specific things, like a JSONP callback,
// from the request and build a new slice when they need to change a body.
type connReport struct {
	info *clientInfo

	htmlOnce sync.Once
	htmlBody []byte
	htmlErr  error

	jsonOnce sync.Once
	jsonBody []byte
	jsonErr  error
}

func newConnReport(info *clientInfo) *connReport {
	return &connReport{info: info}
}

// html returns the report page. The returned slice must not be modified.
func (rep *connReport) html() ([]byte, error) {
	rep.htmlOnce.Do(func() {
		b := new(bytes.Buffer)
		err := index.Execute(b, rep.info)
		if err != nil {
			rep.htmlErr = err
			return
		}
		rep.htmlBody = b.Bytes()
	})
	return rep.htmlBody, rep.htmlErr
}

// json returns the client info marshalled as JSON. The returned slice must not
// be modified.
func (rep *connReport) json() ([]byte, error) {
	rep.jsonOnce.Do(func() {
		rep.jsonBody, rep.jsonErr = json.Marshal(rep.info)
	})
	return rep.jsonBody, rep.jsonErr
}

// connReportFor returns the connReport for the connection tc. It's derived
// only from what the client sent up to its first request (its ClientHello,
// and how it split its first record of application data), so it's built once
// per connection and shared by every request on it (HTTP/2 can send many
// requests on one connection).
func connReportFor(r *http.Request, tc *tls.Conn) *connReport {
	memo, ok := howhttp.SmuggledConnMemo(r.Context())
	if !ok {
		return newConnReport(pullClientInfo(tc))
	}
	// memo.Do returns nil only after its func has panicked. pullClientInfo
	// panics only for a connection whose handshake hasn't finished, and no
	// request is read from one before it has.
	return memo.Do(func() any {
		return newConnReport(pullClientInfo(tc))
	}).(*connReport)
}
