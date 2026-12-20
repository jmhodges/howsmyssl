package tls

import "errors"

// ConnFromClientHelloForTesting is for howsmyssl's tests only; the server
// never calls it. It parses raw, a ClientHello handshake message (type byte,
// length and body, without the record header) as saved from a real client,
// with the same parser the server uses, and returns a Conn whose
// ConnectionState reports that hello as a finished handshake at version vers.
// That lets a test rate a hello that a real client sent, which no client in
// the tests can reproduce byte for byte.
func ConnFromClientHelloForTesting(raw []byte, vers uint16) (*Conn, error) {
	m := new(clientHelloMsg)
	if !m.unmarshal(raw) {
		return nil, errors.New("tls: ConnFromClientHelloForTesting: not a ClientHello the parser accepts")
	}
	c := &Conn{clientHello: m, vers: vers, haveVers: true, config: &Config{}}
	c.isHandshakeComplete.Store(true)
	return c, nil
}
