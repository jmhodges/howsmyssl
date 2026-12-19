package main

import (
	"fmt"
	"slices"
	"strings"

	tls "github.com/jmhodges/howsmyssl/tls1274"
)

type rating string

const (
	okay       rating = "Probably Okay"
	improvable rating = "Improvable"
	bad        rating = "Bad"
)

type clientInfo struct {
	GivenCipherSuites              []string            `json:"given_cipher_suites"`
	GivenNamedGroups               []string            `json:"given_named_groups"`
	GivenSignatureAlgorithms       []string            `json:"given_signature_algorithms"`
	PostQuantumKeyAgreement        bool                `json:"post_quantum_key_agreement"`
	EphemeralKeysSupported         bool                `json:"ephemeral_keys_supported"`             // good if true
	SessionTicketsSupported        bool                `json:"session_ticket_supported"`             // good if true
	TLSCompressionSupported        bool                `json:"tls_compression_supported"`            // bad if true
	UnknownCipherSuiteSupported    bool                `json:"unknown_cipher_suite_supported"`       // bad if true
	BEASTVuln                      bool                `json:"beast_vuln"`                           // bad if true
	AbleToDetectNMinusOneSplitting bool                `json:"able_to_detect_n_minus_one_splitting"` // neutral
	InsecureCipherSuites           map[string][]string `json:"insecure_cipher_suites"`
	TLSVersion                     string              `json:"tls_version"`
	Rating                         rating              `json:"rating"`
}

const (
	versionTLS13Draft18 = 0x7f00 | 18
	versionTLS13Draft21 = 0x7f00 | 21
	versionTLS13Draft22 = 0x7f00 | 22
	versionTLS13Draft23 = 0x7f00 | 23
	versionTLS13Draft24 = 0x7f00 | 24
	versionTLS13Draft25 = 0x7f00 | 25
	versionTLS13Draft26 = 0x7f00 | 26
	versionTLS13Draft27 = 0x7f00 | 27
	versionTLS13Draft28 = 0x7f00 | 28
	versionTLS13Draft29 = 0x7f00 | 29
	versionTLS13Draft30 = 0x7f00 | 30
	versionTLS13Draft31 = 0x7f00 | 31
	versionTLS13Draft32 = 0x7f00 | 32
	versionTLS13Draft33 = 0x7f00 | 33
)

var actualSupportedVersions = map[uint16]string{
	tls.VersionSSL30:    "SSL 3.0",
	tls.VersionTLS10:    "TLS 1.0",
	tls.VersionTLS11:    "TLS 1.1",
	tls.VersionTLS12:    "TLS 1.2",
	tls.VersionTLS13:    "TLS 1.3",
	versionTLS13Draft18: "TLS 1.3",
	versionTLS13Draft21: "TLS 1.3",
	versionTLS13Draft22: "TLS 1.3",
	versionTLS13Draft23: "TLS 1.3",
	versionTLS13Draft24: "TLS 1.3",
	versionTLS13Draft25: "TLS 1.3",
	versionTLS13Draft26: "TLS 1.3",
	versionTLS13Draft27: "TLS 1.3",
	versionTLS13Draft28: "TLS 1.3",
	versionTLS13Draft29: "TLS 1.3",
	versionTLS13Draft30: "TLS 1.3",
	versionTLS13Draft31: "TLS 1.3",
	versionTLS13Draft32: "TLS 1.3",
	versionTLS13Draft33: "TLS 1.3",
}

func pullClientInfo(c *tls.Conn) *clientInfo {
	return clientInfoFromState(c.ConnectionState())
}

// clientInfoFromState is pullClientInfo without the connection, so that tests
// can describe ClientHellos that none of our test clients will send.
func clientInfoFromState(st tls.ConnectionState) *clientInfo {
	d := &clientInfo{InsecureCipherSuites: make(map[string][]string)}

	if !st.HandshakeComplete {
		panic("given a TLS conn that has not completed its handshake")
	}
	var sweet32Seen []string
	for _, ci := range st.ClientCipherSuites {
		s, found := allCipherSuites[ci]
		if found {
			if strings.Contains(s, "DHE_") {
				d.EphemeralKeysSupported = true
			}
			if cbcSuites[ci] && st.Version <= tls.VersionTLS10 {
				d.BEASTVuln = !st.NMinusOneRecordSplittingDetected
				d.AbleToDetectNMinusOneSplitting = st.AbleToDetectNMinusOneSplitting
			}
			if fewBitCipherSuites[s] {
				addReason(d.InsecureCipherSuites, s, fewBitReason)
			}
			if ideaCipherSuites[s] {
				addReason(d.InsecureCipherSuites, s, ideaReason)
			}
			if nullCipherSuites[s] {
				addReason(d.InsecureCipherSuites, s, nullReason)
			}
			if nullAuthCipherSuites[s] {
				addReason(d.InsecureCipherSuites, s, nullAuthReason)
			}
			if rc4CipherSuites[s] {
				addReason(d.InsecureCipherSuites, s, rc4Reason)
			}
			if sweet32CipherSuites[s] {
				sweet32Seen = append(sweet32Seen, s)
			} else if len(sweet32Seen) != 0 && !metaCipherSuites[ci] && !tls13Suites[ci] {
				for _, seen := range sweet32Seen {
					addReason(d.InsecureCipherSuites, seen, sweet32Reason)
				}
				sweet32Seen = []string{}
			}
		} else {
			w, found := weirdNSSSuites[ci]
			if !found {
				d.UnknownCipherSuiteSupported = true
				s = fmt.Sprintf("Some unknown cipher suite: %#04x", ci)
			} else {
				s = w
				addReason(d.InsecureCipherSuites, s, weirdNSSReason)
			}
		}
		d.GivenCipherSuites = append(d.GivenCipherSuites, s)
	}
	// TLS 1.3 cipher suite names carry no key exchange, so the "DHE_" check
	// above never matches them. Every TLS 1.3 handshake a client can get
	// from a server it has no pre-shared key with is (EC)DHE.
	offersTLS13 := offersTLS13Handshake(st.ClientCipherSuites, st.SupportedVersions)
	if offersTLS13 {
		d.EphemeralKeysSupported = true
	}
	d.PostQuantumKeyAgreement = false
	d.GivenNamedGroups = []string{}
	for _, gid := range st.SupportedCurves {
		id := uint16(gid)
		name, found := allNamedGroups[id]
		if !found {
			name = fmt.Sprintf("Unknown named group: %#04x", id)
		}
		if postQuantumGroups[id] {
			d.PostQuantumKeyAgreement = true
		}
		d.GivenNamedGroups = append(d.GivenNamedGroups, name)
	}

	d.GivenSignatureAlgorithms = renderSignatureSchemes(st.SupportedSignatureAlgorithms)

	d.SessionTicketsSupported = st.SessionTicketsSupported
	// TLS 1.3 replaced the session_ticket extension with
	// psk_key_exchange_modes (RFC 8446, Section 4.2.9): a TLS 1.3 client lists
	// there the ways it will resume from a ticket, and needn't send
	// session_ticket at all. The modes mean nothing to a client that can't
	// get a TLS 1.3 handshake.
	if offersTLS13 && (slices.Contains(st.PSKModes, pskModeKE) || slices.Contains(st.PSKModes, pskModeDHEKE)) {
		d.SessionTicketsSupported = true
	}

	for _, cm := range st.CompressionMethods {
		if cm != 0x0 {
			d.TLSCompressionSupported = true
			break
		}
	}
	vers := st.Version
	d.TLSVersion = actualSupportedVersions[vers]

	// The client is reported and rated by the version it negotiated, and not
	// by its supported_versions extension. This server negotiates the highest
	// version that both sides have, so the only versions a client can list
	// above that one are TLS 1.3 drafts, which no server finishes now.
	if d.TLSVersion == "" {
		d.TLSVersion = "an unknown version of SSL/TLS"
	}

	d.Rating = okay

	if !d.EphemeralKeysSupported {
		d.Rating = improvable
	}

	// Until December 14th, 2026, TLS 1.2, TLS 1.1 and clients without
	// post-quantum key agreement were not yet Bad for that alone.
	if d.TLSCompressionSupported ||
		d.UnknownCipherSuiteSupported ||
		d.BEASTVuln ||
		len(d.InsecureCipherSuites) != 0 ||
		vers <= tls.VersionTLS12 ||
		!d.PostQuantumKeyAgreement {
		d.Rating = bad
	}

	return d
}

// addReason adds reason to suite's reasons in m, unless it's already there. A
// client can list the same suite many times, and the report lists each reason
// once.
func addReason(m map[string][]string, suite, reason string) {
	if !slices.Contains(m[suite], reason) {
		m[suite] = append(m[suite], reason)
	}
}

// offersTLS13Handshake reports whether a ClientHello with the given cipher
// suites and supported_versions extension can be answered with a TLS 1.3
// handshake. It needs both a TLS 1.3 cipher suite and the final TLS 1.3
// version: a TLS 1.3 suite listed by a client that won't negotiate TLS 1.3 is
// never used, and the draft versions are not finished by any server now.
func offersTLS13Handshake(suites, versions []uint16) bool {
	if !slices.Contains(versions, uint16(tls.VersionTLS13)) {
		return false
	}
	return slices.ContainsFunc(suites, func(ci uint16) bool { return tls13Suites[ci] })
}

// The PskKeyExchangeMode values of RFC 8446, Section 4.2.9. Any other value,
// RFC 8701's GREASE ones included, is no way to use a session ticket.
const (
	pskModeKE    uint8 = 0 // psk_ke
	pskModeDHEKE uint8 = 1 // psk_dhe_ke
)

// renderSignatureSchemes maps TLS SignatureScheme codepoints to their IANA
// registry names, falling back to a hex string for unknown values. It always
// returns a non-nil slice so JSON output renders [] rather than null.
func renderSignatureSchemes(schemes []tls.SignatureScheme) []string {
	out := make([]string, 0, len(schemes))
	for _, s := range schemes {
		id := uint16(s)
		name, found := allSignatureSchemes[id]
		if !found {
			name = fmt.Sprintf("Unknown signature scheme: %#04x", id)
		}
		out = append(out, name)
	}
	return out
}
